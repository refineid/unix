// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! `refineid card sign-auth` + `refineid card sign-qualified`.
//!
//! SHA-256/SHA-384 the input file, VERIFY the appropriate PIN, drive the
//! card's sign chain against the chosen FINEID or Estonian eID key slot,
//! write the raw signature to disk, and locally verify it against the
//! public key in the on-card certificate.

use alloc::fmt;
use std::path::PathBuf;

use refineid_apdu::status_word::StatusWord;
use refineid_apdu::{Aid, CardTransport};
use refineid_auth::{
    AuthError, CredentialInputError, Pin1, Pin2, PinChangeRecord, PinOps as _, PinReferenceScheme,
    PinSlot, PinStatus, RetryFloorRefusal, VerifyOutcome, check_retry_floor_with_scheme,
    read_pin_change_record_with_scheme,
};
use refineid_cms::container::{EcdsaP384, RsaPkcs1Sha256, Signature};
use refineid_cms::identity::CommonName;
use refineid_cms::x509::{
    Certificate, EcCurve, OwnedCert, PublicKeyAlgorithm, extract_rsa_public_key,
};
use refineid_digest::{Sha256, Sha384};
use refineid_pace::{Can, PaceError, SmTransport, read_card_access, run_pace};
use refineid_pcsc::{
    PcscBackend, PcscCard, PcscError, ReaderAccessCap, ReaderBackend, ReaderBackendOps as _,
    ReaderFilter, ReaderPickError,
};
use refineid_pkcs15::{
    AuthenticationKeyReference, CertSlot, ChipSerial, DiscoveredAuthenticationProfile,
    DiscoveredQualifiedSignatureProfile, PKCS15_AID, Pkcs15Error, Pkcs15Ops as _,
    QualifiedKeyReference, UnvalidatedCertificate, render_chip_serial,
};
use refineid_sign::{
    KeyRef, QualifiedUnlockError, SignError, SignOps as _, SignScheme, SigningKey,
};

use crate::pin_source::{PinEntryError, PinSource};

/// Whether a [`Pkcs15Error`] indicates an absent certificate slot or file
/// rather than a transport or protocol failure.
pub(crate) const fn is_slot_absent_error<E>(error: &Pkcs15Error<E>) -> bool {
    matches!(
        error,
        Pkcs15Error::Status(StatusWord::FileNotFound | StatusWord::ReferenceDataNotFound)
    )
}

/// Discover and read the Estonian eID authentication certificate and profile.
///
/// Over a PACE secure channel (`secure_channel = true`), only the AID-local
/// `EF.ODF` under `PKCS15_AID` is consulted so the MF is never selected.
pub(crate) fn discover_authentication_certificate<T: CardTransport>(
    transport: &mut T,
    secure_channel: bool,
) -> Result<(UnvalidatedCertificate, DiscoveredAuthenticationProfile), Pkcs15Error<T::Error>> {
    let standard_aid = Aid::from_slice(PKCS15_AID).map_err(Pkcs15Error::Aid)?;
    let profile = match transport.discover_authentication_profile(&standard_aid) {
        Ok(profile) => profile,
        Err(err) if !secure_channel && is_slot_absent_error(&err) => {
            transport.discover_estonian_authentication_profile()?
        }
        Err(err) => return Err(err),
    };
    let cert = transport.read_certificate_at(profile.auth_cert_path())?;
    let aid = profile.application_aid().clone();
    transport.select_application(&aid)?;
    Ok((UnvalidatedCertificate::new(cert.into_bytes()), profile))
}

/// Discover and read the Estonian eID qualified-signature certificate and profile.
///
/// Over a PACE secure channel (`secure_channel = true`), only the AID-local
/// `EF.ODF` under `PKCS15_AID` is consulted so the MF is never selected.
pub(crate) fn discover_qualified_signature_certificate<T: CardTransport>(
    transport: &mut T,
    secure_channel: bool,
) -> Result<(UnvalidatedCertificate, DiscoveredQualifiedSignatureProfile), Pkcs15Error<T::Error>> {
    let standard_aid = Aid::from_slice(PKCS15_AID).map_err(Pkcs15Error::Aid)?;
    let profile = match transport.discover_qualified_signature_profile(&standard_aid) {
        Ok(profile) => profile,
        Err(err) if !secure_channel && is_slot_absent_error(&err) => {
            transport.discover_estonian_qualified_signature_profile()?
        }
        Err(err) => return Err(err),
    };
    let cert = transport.read_certificate_at(profile.sign_cert_path())?;
    let aid = profile.application_aid().clone();
    transport.select_application(&aid)?;
    Ok((UnvalidatedCertificate::new(cert.into_bytes()), profile))
}

/// Key target resolved for one signing operation: fixed scheme reference or
/// EF.PrKDF-discovered reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedKeyTarget {
    /// Fixed FINEID / default EstEID key reference under `SignScheme`.
    Fixed(KeyRef),
    /// EF.PrKDF-discovered authentication key reference.
    DiscoveredAuth(AuthenticationKeyReference),
    /// EF.PrKDF-discovered qualified-signature key reference.
    DiscoveredQualified(QualifiedKeyReference),
}

impl ResolvedKeyTarget {
    /// Wire key-reference byte for display reporting.
    #[must_use]
    pub fn as_u8(self, scheme: SignScheme) -> Option<u8> {
        match self {
            Self::Fixed(key_ref) => key_ref.reference(scheme),
            Self::DiscoveredAuth(key_ref) => Some(key_ref.as_u8()),
            Self::DiscoveredQualified(key_ref) => Some(key_ref.as_u8()),
        }
    }
}

/// Which on-card key slot to sign with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignSlot {
    /// **Auth key** -- TLS client-cert / SSH / agent identity.
    Auth,
    /// **Qualified-signature key** -- non-repudiation per eIDAS QES.
    Qualified,
}

impl SignSlot {
    /// Fixed key reference for this signing slot.
    #[must_use]
    pub const fn fixed_key_ref(self) -> KeyRef {
        match self {
            Self::Auth => KeyRef::Auth,
            Self::Qualified => KeyRef::Sign,
        }
    }

    /// PIN slot that gates use of this signing key.
    const fn pin_slot(self) -> PinSlot {
        match self {
            Self::Auth => PinSlot::Pin1,
            Self::Qualified => PinSlot::Pin2,
        }
    }

    /// PKCS#15 certificate slot whose public key pairs with this signing key.
    const fn cert_slot(self) -> CertSlot {
        match self {
            Self::Auth => CertSlot::Authentication,
            Self::Qualified => CertSlot::Signature,
        }
    }

    /// Human label for the PIN slot.
    const fn pin_label(self) -> &'static str {
        match self {
            Self::Auth => "Basic PIN 1",
            Self::Qualified => "Signature PIN 2",
        }
    }

    /// Human label for the signing slot itself.
    const fn slot_label(self) -> &'static str {
        match self {
            Self::Auth => "auth",
            Self::Qualified => "qualified-signature",
        }
    }
}

/// Inputs.
#[derive(Debug)]
pub struct SignOptions {
    /// Filesystem path to the message bytes to sign.
    pub input: PathBuf,
    /// Where the raw signature is written, created or replaced.
    pub output: PathBuf,
    /// The targeted slot's PIN, obtained after the card is found and
    /// checked, right before VERIFY. Zeroized at function return.
    pub pin: PinSource,
    /// Optional output path for the DER bytes of the on-card cert.
    pub save_cert: Option<PathBuf>,
    /// Optional substring match against reader names.
    pub reader_filter: Option<String>,
    /// Card Access Number for the contactless interface.
    pub can: Option<Can>,
}

/// One reader's worth of sign output.
#[derive(Debug, Clone)]
pub struct SignReport {
    /// PC/SC reader name the sign APDU chain landed against.
    pub reader: String,
    /// Which sign slot the operation targeted.
    pub slot: SignSlot,
    /// The wire key reference byte the card signed under.
    pub key_ref_byte: u8,
    /// Length of the input file in bytes.
    pub input_len: u64,
    /// SHA-256 of the input.
    pub input_sha256: Sha256,
    /// Where the signature was written.
    pub signature_path: PathBuf,
    /// Where the cert DER was written, when `save_cert` was set.
    pub cert_path: Option<PathBuf>,
    /// Signature length in bytes (384 for RSA-3072, 96 for P-384).
    pub signature_len: usize,
    /// Subject CN of the on-card cert, when we could parse it.
    pub cert_subject_cn: Option<CommonName>,
    /// PIN retries reported by the card when VERIFY succeeded.
    pub pin_retries_after: Option<u8>,
    /// Local-verify outcome.
    pub local_verify: LocalVerifyOutcome,
}

/// Whether refineid re-verified the on-card signature against
/// the cert's public key before reporting success.
#[derive(Debug, Clone)]
pub enum LocalVerifyOutcome {
    /// Local cryptographic verification succeeded.
    Ok,
    /// Local verify ran and rejected the signature.
    Failed(String),
    /// Local verify was not performed for this signature.
    Skipped(&'static str),
}

impl LocalVerifyOutcome {
    /// `true` iff the variant is [`LocalVerifyOutcome::Ok`].
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        matches!(self, Self::Ok)
    }

    /// `true` iff the variant is [`LocalVerifyOutcome::Failed`].
    #[must_use]
    pub const fn is_failed(&self) -> bool {
        matches!(self, Self::Failed(_))
    }
}

impl fmt::Display for LocalVerifyOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok => write!(f, "ok"),
            Self::Failed(s) => write!(f, "FAILED: {s}"),
            Self::Skipped(reason) => write!(f, "skipped ({reason})"),
        }
    }
}

/// Error returned from the sign entrypoints.
#[derive(Debug)]
pub enum SignErrorKind {
    /// Reader-selection failure (none / multiple / bad filter).
    ReaderPick(ReaderPickError),
    /// The card in the reader after the PIN prompt is not the card
    /// checked before it, or its serial could not be read again.
    DisplayedCard(String),
    /// PC/SC connect / transmit error.
    Pcsc(PcscError),
    /// Input file I/O failure.
    InputRead {
        /// Filesystem path the read was attempted against.
        path: PathBuf,
        /// Underlying `std::io::Error`.
        source: std::io::Error,
    },
    /// Signature output I/O failure.
    SignatureWrite {
        /// Filesystem path the write was attempted against.
        path: PathBuf,
        /// Underlying `std::io::Error`.
        source: std::io::Error,
    },
    /// VERIFY of the slot's PIN returned a non-Ok outcome.
    PinRejected {
        /// Which sign slot the VERIFY targeted.
        slot: SignSlot,
        /// Card-side outcome.
        outcome: VerifyOutcome,
    },
    /// The retry floor refused the VERIFY.
    RetryFloor(RetryFloorRefusal),
    /// The card requires changing its initial Signature PIN 2 before
    /// document signing is allowed (EstEID 2025 `DF 2F == 00`).
    Pin2ChangeRequired,
    /// PIN entry ended without a PIN; nothing was presented.
    PinEntry(PinEntryError),
    /// Local-policy rejection (PIN length / non-digit) before any APDU went out.
    PinPolicy {
        /// Which sign slot the would-be VERIFY targeted.
        slot: SignSlot,
        /// Specific local-policy failure.
        reason: CredentialInputError,
    },
    /// Card returned an unexpected status word at one of the sign-chain stages.
    SignSw {
        /// Pipeline stage label.
        stage: &'static str,
        /// Card-returned status word per ISO 7816-4 §5.1.3.
        sw: u16,
    },
    /// Card returned a signature with the wrong length.
    UnexpectedSignatureLength(usize),
    /// Signing input cannot be represented by the card command.
    InputTooLong(usize),
    /// Signing input was rejected as a degenerate digest sentinel.
    InvalidSigningInput,
    /// The on-card cert is missing or unparseable.
    CertUnavailable {
        /// Which sign slot the cert read targeted.
        slot: SignSlot,
        /// Human-readable detail.
        detail: String,
    },
    /// Cert was readable but its public key type is not supported.
    UnsupportedKeyType(SignSlot),
    /// Cert carries an EC key on a curve other than secp384r1.
    UnsupportedCurve {
        /// Which sign slot's cert carried the unsupported curve.
        slot: SignSlot,
        /// Curve the cert was issued on.
        curve: EcCurve,
    },
    /// Local verify rejected the card-produced signature.
    LocalVerifyFailed(String),
    /// Lower-level transport / APDU failure.
    Transport(String),
    /// The card sealed PKCS#15 behind PACE and no CAN was provided.
    NeedCan,
    /// PACE failed with the wrong-CAN signature.
    BadCan,
    /// PACE establishment failed for a non-CAN reason.
    Pace(String),
}

impl fmt::Display for SignErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReaderPick(e) => write!(f, "{e}"),
            Self::Pcsc(e) => write!(f, "PC/SC: {e}"),
            Self::DisplayedCard(detail) => write!(f, "displayed card: {detail}"),
            Self::InputRead { path, source } => {
                write!(f, "read input {}: {source}", path.display())
            }
            Self::SignatureWrite { path, source } => {
                write!(f, "write signature {}: {source}", path.display())
            }
            Self::PinRejected {
                slot,
                outcome: VerifyOutcome::WrongPin { retries_left },
            } => write!(
                f,
                "{} rejected (wrong PIN, {retries_left} retries left)",
                slot.pin_label()
            ),
            Self::PinRejected {
                slot,
                outcome: VerifyOutcome::Locked,
            } => write!(
                f,
                "{} is blocked -- card needs a PUK unblock",
                slot.pin_label()
            ),
            Self::PinRejected {
                slot,
                outcome: VerifyOutcome::Other(sw),
            } => write!(
                f,
                "{} verify: unexpected SW={:#06X}",
                slot.pin_label(),
                sw.as_u16()
            ),
            Self::PinRejected {
                outcome: VerifyOutcome::Ok,
                ..
            } => write!(f, "internal: PinRejected(Ok) is not an error state"),
            Self::RetryFloor(refusal) => write!(f, "{refusal}"),
            Self::Pin2ChangeRequired => f.write_str("Change PIN 2 so you can sign documents."),
            Self::PinEntry(e) => write!(f, "{e}"),
            Self::PinPolicy { slot, reason } => {
                write!(f, "{} rejected locally: {reason}", slot.pin_label())
            }
            Self::SignSw { stage, sw } => {
                write!(f, "sign chain failed at {stage}: SW={sw:#06X}")
            }
            Self::UnexpectedSignatureLength(n) => write!(
                f,
                "card returned {n}-byte signature; expected 384 (RSA-3072)"
            ),
            Self::InputTooLong(n) => {
                write!(f, "{n}-byte signing input exceeds the card command length")
            }
            Self::InvalidSigningInput => {
                f.write_str("signing input was rejected as a degenerate digest")
            }
            Self::CertUnavailable { slot, detail } => write!(
                f,
                "{} cert unavailable for local verify: {detail}",
                slot.slot_label()
            ),
            Self::UnsupportedKeyType(slot) => write!(
                f,
                "{} cert has an unsupported key type (not RSA, not ECDSA P-384, or explicit EC params)",
                slot.slot_label()
            ),
            Self::UnsupportedCurve { slot, curve } => write!(
                f,
                "{} cert is EC on {} ({}-bit); refineid currently only signs ECDSA on secp384r1",
                slot.slot_label(),
                curve.label(),
                curve.bits()
            ),
            Self::LocalVerifyFailed(s) => write!(f, "local verify failed: {s}"),
            Self::Transport(s) => write!(f, "transport: {s}"),
            Self::NeedCan => write!(
                f,
                "contactless card: the PKCS#15 application is sealed behind \
                 PACE; enter the CAN printed on the front of a personal card"
            ),
            Self::BadCan => write!(f, "PACE failed: the CAN did not match the card"),
            Self::Pace(s) => write!(f, "PACE: {s}"),
        }
    }
}

impl core::error::Error for SignErrorKind {}

impl From<PcscError> for SignErrorKind {
    fn from(e: PcscError) -> Self {
        Self::Pcsc(e)
    }
}

impl From<ReaderPickError> for SignErrorKind {
    fn from(e: ReaderPickError) -> Self {
        Self::ReaderPick(e)
    }
}

/// A card transport that can power-cycle its card, which PACE needs
/// to start from a clean card.
pub(crate) trait CardReset {
    /// Reset the card in place.
    ///
    /// # Errors
    /// The backend's reset failure.
    fn reset_card(&mut self) -> Result<(), PcscError>;
}

impl CardReset for PcscCard {
    fn reset_card(&mut self) -> Result<(), PcscError> {
        self.reset()
    }
}

/// Dispatch the per-cert sign chain on a verified [`SigningKey`].
fn sign_dispatch_by_alg<T: CardTransport>(
    key: SigningKey<'_, T>,
    slot: SignSlot,
    cert: &Certificate<'_>,
    input_bytes: &[u8],
    input_sha256: Sha256,
) -> Result<(Vec<u8>, LocalVerifyOutcome), SignErrorKind> {
    match cert.spki.algorithm() {
        PublicKeyAlgorithm::Rsa { .. } => {
            let pubkey = extract_rsa_public_key(&cert.spki.to_der())
                .ok_or(SignErrorKind::UnsupportedKeyType(slot))?;
            let raw = key
                .sign_prehashed_sha256_rsa(input_sha256)
                .map_err(sign_err_to_kind)?
                .into_bytes();
            let cms_sig = Signature::<RsaPkcs1Sha256>::new(raw.clone());
            let verify = match pubkey.verify_pkcs1v15_sha256(input_bytes, &cms_sig) {
                Ok(()) => LocalVerifyOutcome::Ok,
                Err(e) => return Err(SignErrorKind::LocalVerifyFailed(format!("{e}"))),
            };
            Ok((raw, verify))
        }
        PublicKeyAlgorithm::Ec(EcCurve::Secp384r1) => {
            let hash_sha384 = Sha384::of(input_bytes);
            let raw = key
                .sign_prehashed_sha384_ecdsa(hash_sha384)
                .map_err(sign_err_to_kind)?
                .into_bytes();
            let pubkey =
                cert.spki
                    .ec_public_key_point()
                    .ok_or_else(|| SignErrorKind::CertUnavailable {
                        slot,
                        detail: "EC public-key point unavailable from cert SPKI".to_owned(),
                    })?;
            let cms_sig = Signature::<EcdsaP384>::new(raw.clone());
            let verify = match pubkey.verify_p384_sha384_raw(cms_sig, hash_sha384) {
                Ok(()) => LocalVerifyOutcome::Ok,
                Err(e) => return Err(SignErrorKind::LocalVerifyFailed(format!("{e}"))),
            };
            Ok((raw, verify))
        }
        PublicKeyAlgorithm::Ec(curve) => Err(SignErrorKind::UnsupportedCurve { slot, curve }),
        PublicKeyAlgorithm::Other => Err(SignErrorKind::UnsupportedKeyType(slot)),
    }
}

/// Drive the full sign flow for one [`SignSlot`].
pub(crate) fn sign_with_slot<B>(
    backend: B,
    slot: SignSlot,
    mut options: SignOptions,
) -> Result<SignReport, SignErrorKind>
where
    B: ReaderBackend<Error = PcscError>,
    B::Transport: CardReset,
{
    let reader_id =
        backend.pick_single_reader(options.reader_filter.clone().map(ReaderFilter::new))?;

    let input_bytes = std::fs::read(&options.input).map_err(|source| SignErrorKind::InputRead {
        path: options.input.clone(),
        source,
    })?;
    let input_len: u64 = u64::try_from(input_bytes.len()).unwrap_or(u64::MAX);
    let input_sha256 = Sha256::of(&input_bytes);

    let mut transport = backend.open_exclusive(&reader_id, ReaderAccessCap::Read)?;

    let chain = match transport.select_pkcs15_application() {
        Ok(()) => sign_chain(
            &mut transport,
            slot,
            false,
            &mut options,
            &input_bytes,
            input_sha256,
        )?,
        Err(Pkcs15Error::Status(StatusWord::SecurityNotSatisfied)) => {
            let Some(can) = options.can.take() else {
                return Err(SignErrorKind::NeedCan);
            };
            transport
                .reset_card()
                .map_err(|e| SignErrorKind::Pace(format!("reset before PACE: {e}")))?;
            transport
                .select_mf()
                .map_err(|e| SignErrorKind::Pace(format!("SELECT MF before PACE: {e}")))?;
            let card_access = read_card_access(&mut transport)
                .map_err(|e| SignErrorKind::Pace(format!("EF.CardAccess: {e}")))?;
            let session =
                run_pace(&mut transport, &card_access, &can).map_err(|e| pace_err_to_kind(&e))?;
            let mut sm = SmTransport::new(transport, session);
            sm.select_pkcs15_application()
                .map_err(|e| SignErrorKind::CertUnavailable {
                    slot,
                    detail: format!("select pkcs15 app under SM: {e}"),
                })?;
            sign_chain(
                &mut sm,
                slot,
                true,
                &mut options,
                &input_bytes,
                input_sha256,
            )?
        }
        Err(e) => {
            return Err(SignErrorKind::CertUnavailable {
                slot,
                detail: format!("select pkcs15 app: {e}"),
            });
        }
    };

    let signature_len = chain.signature_bytes.len();
    std::fs::write(&options.output, &chain.signature_bytes).map_err(|source| {
        SignErrorKind::SignatureWrite {
            path: options.output.clone(),
            source,
        }
    })?;

    let cert_path = if let Some(path) = &options.save_cert {
        std::fs::write(path, chain.cert_der.as_bytes()).map_err(|source| {
            SignErrorKind::SignatureWrite {
                path: path.clone(),
                source,
            }
        })?;
        Some(path.clone())
    } else {
        None
    };

    Ok(SignReport {
        reader: reader_id.as_str().to_owned(),
        slot,
        key_ref_byte: chain.key_ref_byte,
        input_len,
        input_sha256,
        signature_path: options.output,
        cert_path,
        signature_len,
        cert_subject_cn: chain.cert_subject_cn,
        pin_retries_after: chain.pin_retries_after,
        local_verify: chain.local_verify,
    })
}

/// Output of [`sign_chain`].
struct SignChainOutput {
    cert_der: UnvalidatedCertificate,
    cert_subject_cn: Option<CommonName>,
    key_ref_byte: u8,
    pin_retries_after: Option<u8>,
    signature_bytes: Vec<u8>,
    local_verify: LocalVerifyOutcome,
}

fn auth_err_to_sign_kind<TE: fmt::Display>(_slot: SignSlot, error: AuthError<TE>) -> SignErrorKind {
    match error {
        AuthError::ActivationRequired(_)
        | AuthError::ActivationUnconfirmed
        | AuthError::ActivationChannelRefused => SignErrorKind::Transport(error.to_string()),
        AuthError::Transport(t) => SignErrorKind::Transport(format!("{t}")),
        AuthError::Outcome(o) => SignErrorKind::Transport(format!("{o}")),
        AuthError::PinLength(r) => SignErrorKind::Transport(format!("{r}")),
        AuthError::RetryFloor(refusal) => SignErrorKind::RetryFloor(refusal),
        AuthError::Pin2ChangeRequired => SignErrorKind::Pin2ChangeRequired,
        AuthError::UnsupportedSlot { scheme, slot: pin } => {
            SignErrorKind::Transport(format!("{pin:?} is not supported under {scheme:?}"))
        }
        AuthError::PinNotAwaitingActivation(pin) => {
            SignErrorKind::Transport(format!("{pin:?} is not awaiting activation"))
        }
        AuthError::Command(detail) => SignErrorKind::Transport(format!("auth command: {detail}")),
    }
}

fn sign_chain<T: CardTransport>(
    transport: &mut T,
    slot: SignSlot,
    secure_channel: bool,
    options: &mut SignOptions,
    input_bytes: &[u8],
    input_sha256: Sha256,
) -> Result<SignChainOutput, SignErrorKind> {
    let bound = live_token_serial(transport)?;
    let scheme = transport
        .resolve_pin_reference_scheme()
        .map_err(|e| auth_err_to_sign_kind(slot, e))?;

    let (cert_der, discovered_aid, target) = if scheme == PinReferenceScheme::Estonian {
        match slot.cert_slot() {
            CertSlot::Authentication => {
                discover_authentication_certificate(transport, secure_channel).map(
                    |(der, profile)| {
                        (
                            der,
                            Some(profile.application_aid().clone()),
                            ResolvedKeyTarget::DiscoveredAuth(profile.auth_key_reference()),
                        )
                    },
                )
            }
            CertSlot::Signature => {
                discover_qualified_signature_certificate(transport, secure_channel).map(
                    |(der, profile)| {
                        (
                            der,
                            Some(profile.application_aid().clone()),
                            ResolvedKeyTarget::DiscoveredQualified(profile.sign_key_reference()),
                        )
                    },
                )
            }
            other => transport
                .read_certificate(other)
                .map(|der| (der, None, ResolvedKeyTarget::Fixed(slot.fixed_key_ref()))),
        }
    } else {
        let primary = slot.cert_slot();
        let fallback = match primary {
            CertSlot::Authentication => Some(CertSlot::AuthenticationAlt),
            CertSlot::Signature => Some(CertSlot::SignatureAlt),
            _ => None,
        };
        match transport.read_certificate(primary) {
            Ok(der) => Ok((der, None, ResolvedKeyTarget::Fixed(slot.fixed_key_ref()))),
            Err(err) if is_slot_absent_error(&err) && fallback.is_some() => {
                let alt = fallback.unwrap_or(primary);
                transport
                    .read_certificate(alt)
                    .map(|der| (der, None, ResolvedKeyTarget::Fixed(slot.fixed_key_ref())))
            }
            Err(err) => Err(err),
        }
    }
    .map_err(|e| SignErrorKind::CertUnavailable {
        slot,
        detail: format!("read: {e}"),
    })?;

    let cert_owned =
        OwnedCert::from_der(cert_der.as_bytes()).map_err(|e| SignErrorKind::CertUnavailable {
            slot,
            detail: format!("parse: {e}"),
        })?;
    let cert = cert_owned.view();
    let cert_subject_cn = cert.subject.common_name();

    if let Some(aid) = discovered_aid.as_ref()
        && aid.as_bytes() != PKCS15_AID
    {
        transport
            .select_application(aid)
            .map_err(|e| SignErrorKind::Transport(format!("select discovered application: {e}")))?;
    } else if slot == SignSlot::Qualified && scheme == PinReferenceScheme::Organizational {
        transport
            .select_esign_directory()
            .map_err(|e| SignErrorKind::Transport(format!("select DF.ESIGN directory: {e}")))?;
    }

    let status = transport
        .pin_status_with_scheme(scheme, slot.pin_slot())
        .map_err(|e| auth_err_to_sign_kind(slot, e))?;
    check_retry_floor_with_scheme(slot.pin_slot().into(), status, scheme)
        .map_err(SignErrorKind::RetryFloor)?;
    refineid_auth::activation::require_activated(
        transport,
        scheme,
        None,
        Some((slot.pin_slot(), status)),
    )
    .map_err(|e| auth_err_to_sign_kind(slot, e))?;
    let pin_blocked = matches!(status, PinStatus::Locked)
        || matches!(status, PinStatus::Remaining(retries) if retries.is_exhausted());
    if slot == SignSlot::Qualified && scheme == PinReferenceScheme::Estonian && !pin_blocked {
        match read_pin_change_record_with_scheme(transport, scheme, PinSlot::Pin2)
            .map_err(|e| auth_err_to_sign_kind(slot, e))?
        {
            PinChangeRecord::Unchanged => return Err(SignErrorKind::Pin2ChangeRequired),
            PinChangeRecord::Changed | PinChangeRecord::Unreadable => {}
        }
    }

    if live_token_serial(transport)? != bound {
        return Err(SignErrorKind::DisplayedCard(
            CARD_CHANGED_DURING_PROMPT.to_owned(),
        ));
    }
    let raw_pin = options.pin.obtain().map_err(SignErrorKind::PinEntry)?;
    if live_token_serial(transport)? != bound {
        return Err(SignErrorKind::DisplayedCard(
            CARD_CHANGED_DURING_PROMPT.to_owned(),
        ));
    }

    if let Some(aid) = discovered_aid.as_ref()
        && aid.as_bytes() != PKCS15_AID
    {
        transport
            .select_application(aid)
            .map_err(|e| SignErrorKind::Transport(format!("select discovered application: {e}")))?;
    }

    let sign_scheme = SignScheme::from(scheme);
    let key_ref_byte = target.as_u8(sign_scheme).unwrap_or(0);
    let (signature_bytes, local_verify) = match slot {
        SignSlot::Auth => {
            let pin1 = Pin1::reconstruct(raw_pin)
                .map_err(|reason| SignErrorKind::PinPolicy { slot, reason })?;
            let outcome = transport
                .verify_pin1_with_scheme(scheme, pin1)
                .map_err(|e| auth_err_to_sign_kind(slot, e))?;
            match outcome {
                VerifyOutcome::Ok => {}
                rejected @ (VerifyOutcome::WrongPin { .. }
                | VerifyOutcome::Locked
                | VerifyOutcome::Other(_)) => {
                    return Err(SignErrorKind::PinRejected {
                        slot,
                        outcome: rejected,
                    });
                }
            }
            let key = match target {
                ResolvedKeyTarget::DiscoveredAuth(key_ref) => {
                    transport.authentication_key_with_reference(sign_scheme, key_ref)
                }
                ResolvedKeyTarget::Fixed(_) | ResolvedKeyTarget::DiscoveredQualified(_) => {
                    transport.authentication_key(sign_scheme)
                }
            };
            sign_dispatch_by_alg(key, slot, &cert, input_bytes, input_sha256)?
        }
        SignSlot::Qualified => {
            let pin2 = Pin2::reconstruct(raw_pin)
                .map_err(|reason| SignErrorKind::PinPolicy { slot, reason })?;
            let unlocked = match target {
                ResolvedKeyTarget::DiscoveredQualified(key_ref) => {
                    transport.unlock_qualified_key_with_reference(sign_scheme, key_ref, pin2)
                }
                ResolvedKeyTarget::Fixed(_) | ResolvedKeyTarget::DiscoveredAuth(_) => {
                    transport.unlock_qualified_key(sign_scheme, pin2)
                }
            };
            let key = match unlocked {
                Ok(key) => key,
                Err(QualifiedUnlockError::Pin2ChangeRequired) => {
                    return Err(SignErrorKind::Pin2ChangeRequired);
                }
                Err(QualifiedUnlockError::PinRefused(outcome)) => {
                    return Err(SignErrorKind::PinRejected { slot, outcome });
                }
                Err(QualifiedUnlockError::Directory(e)) => {
                    return Err(SignErrorKind::Transport(format!(
                        "select DF.ESIGN directory: {e}"
                    )));
                }
                Err(QualifiedUnlockError::Verify(e)) => {
                    return Err(auth_err_to_sign_kind(slot, e));
                }
            };
            sign_dispatch_by_alg(key, slot, &cert, input_bytes, input_sha256)?
        }
    };

    Ok(SignChainOutput {
        cert_der,
        cert_subject_cn,
        key_ref_byte,
        pin_retries_after: None,
        signature_bytes,
        local_verify,
    })
}

/// The refusal when the card in the reader is not the one the PIN was
/// entered for.
pub(crate) const CARD_CHANGED_DURING_PROMPT: &str = "the card changed while the PIN was entered";

/// The serial of the card in the reader, as EF.TokenInfo names it.
fn live_token_serial<T: CardTransport>(
    transport: &mut T,
) -> Result<Option<ChipSerial>, SignErrorKind> {
    let token = transport.read_token_info().map_err(|error| {
        SignErrorKind::DisplayedCard(format!("cannot re-read EF.TokenInfo: {error}"))
    })?;
    Ok(token.serial_number_hex().cloned().map(render_chip_serial))
}

/// Hoist [`PaceError`] onto [`SignErrorKind`].
fn pace_err_to_kind<TE: fmt::Display>(e: &PaceError<TE>) -> SignErrorKind {
    match e {
        PaceError::Status(_, StatusWord::AuthenticationFailed) | PaceError::AuthMismatch => {
            SignErrorKind::BadCan
        }
        _ => SignErrorKind::Pace(format!("{e}")),
    }
}

/// Hoist [`SignError`] onto [`SignErrorKind`].
fn sign_err_to_kind<TE: fmt::Display>(e: SignError<TE>) -> SignErrorKind {
    match e {
        SignError::Transport(t) => SignErrorKind::Transport(format!("{t}")),
        SignError::Outcome(o) => SignErrorKind::Transport(format!("{o}")),
        SignError::Command(c) => SignErrorKind::Transport(format!("{c}")),
        SignError::Status(stage, sw) => SignErrorKind::SignSw {
            stage,
            sw: sw.as_u16(),
        },
        SignError::UnexpectedSignatureLength { got, .. } => {
            SignErrorKind::UnexpectedSignatureLength(got)
        }
        SignError::MalformedSignature => {
            SignErrorKind::Transport("card returned a degenerate zero signature".to_owned())
        }
        SignError::DegenerateDigest => SignErrorKind::InvalidSigningInput,
        SignError::UnsupportedKey { scheme, key } => {
            SignErrorKind::Transport(format!("{key:?} not supported under {scheme:?}"))
        }
    }
}

/// Auth-slot wrapper kept for the existing CLI subcommand.
///
/// # Errors
/// See [`sign_with_slot`].
pub(crate) fn sign_auth_first(
    backend: PcscBackend,
    options: SignOptions,
) -> Result<SignReport, SignErrorKind> {
    sign_with_slot(backend, SignSlot::Auth, options)
}

/// Qualified-signature wrapper. PIN2-gated.
///
/// # Errors
/// See [`sign_with_slot`].
pub(crate) fn sign_qualified_first(
    backend: PcscBackend,
    options: SignOptions,
) -> Result<SignReport, SignErrorKind> {
    sign_with_slot(backend, SignSlot::Qualified, options)
}

impl fmt::Display for SignReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "reader: {}", self.reader)?;
        writeln!(
            f,
            "slot: {} (key ref {:#04X})",
            self.slot.slot_label(),
            self.key_ref_byte
        )?;
        if let Some(cn) = &self.cert_subject_cn {
            writeln!(f, "cert subject CN: {cn}")?;
        }
        writeln!(f, "input length: {} bytes", self.input_len)?;
        writeln!(f, "input sha256: {}", self.input_sha256)?;
        writeln!(
            f,
            "output: {} ({} bytes)",
            self.signature_path.display(),
            self.signature_len
        )?;
        writeln!(f, "card signature: {} bytes", self.signature_len)?;
        if let Some(p) = &self.cert_path {
            writeln!(f, "cert DER: {}", p.display())?;
        }
        if let Some(r) = self.pin_retries_after {
            writeln!(f, "{} retries after verify: {r}", self.slot.pin_label())?;
        }
        writeln!(
            f,
            "local verify (against on-card {} cert pubkey): {}",
            self.slot.slot_label(),
            self.local_verify,
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{TestResult, check, check_true};
    use refineid_apdu::status_word::PinRetries;
    use refineid_auth::credentials::CredentialRole;
    use refineid_sign::{
        ESTONIAN_QUALIFIED_KEY_REF, KEY_REF_AUTH, KEY_REF_SIGN, ORG_QUALIFIED_KEY_REF,
    };

    #[test]
    fn auth_slot_maps_to_pin1_keyref01_ef4331() -> TestResult {
        let s = SignSlot::Auth;
        for scheme in [
            SignScheme::Citizen,
            SignScheme::Organizational,
            SignScheme::Estonian,
        ] {
            check(
                &s.fixed_key_ref().reference(scheme),
                &Some(KEY_REF_AUTH),
                "auth key ref",
            )?;
        }
        check_true(matches!(s.pin_slot(), PinSlot::Pin1), "auth pin slot")?;
        check_true(
            matches!(s.cert_slot(), CertSlot::Authentication),
            "auth cert slot",
        )?;
        check(&s.pin_label(), &"Basic PIN 1", "auth pin label")?;
        check(&s.slot_label(), &"auth", "auth slot label")
    }

    #[test]
    fn qualified_slot_maps_to_pin2_keyref02_ef4332() -> TestResult {
        let s = SignSlot::Qualified;
        check(
            &s.fixed_key_ref().reference(SignScheme::Citizen),
            &Some(KEY_REF_SIGN),
            "citizen qualified key ref",
        )?;
        check(
            &s.fixed_key_ref().reference(SignScheme::Organizational),
            &Some(ORG_QUALIFIED_KEY_REF),
            "organizational qualified key ref",
        )?;
        check(
            &s.fixed_key_ref().reference(SignScheme::Estonian),
            &Some(ESTONIAN_QUALIFIED_KEY_REF),
            "Estonian qualified key ref",
        )?;
        check_true(matches!(s.pin_slot(), PinSlot::Pin2), "qualified pin slot")?;
        check_true(
            matches!(s.cert_slot(), CertSlot::Signature),
            "qualified cert slot",
        )?;
        check(&s.pin_label(), &"Signature PIN 2", "qualified pin label")?;
        check(
            &s.slot_label(),
            &"qualified-signature",
            "qualified slot label",
        )
    }

    #[test]
    fn local_verify_predicates_separate_ok_failed_skipped() -> TestResult {
        check_true(LocalVerifyOutcome::Ok.is_ok(), "Ok.is_ok")?;
        check_true(!LocalVerifyOutcome::Ok.is_failed(), "Ok.is_failed")?;

        let failed = LocalVerifyOutcome::Failed("nope".to_owned());
        check_true(!failed.is_ok(), "Failed.is_ok")?;
        check_true(failed.is_failed(), "Failed.is_failed")?;

        let skipped = LocalVerifyOutcome::Skipped("ECDSA verify not wired");
        check_true(!skipped.is_ok(), "Skipped.is_ok")?;
        check_true(!skipped.is_failed(), "Skipped.is_failed")
    }

    #[test]
    fn local_verify_display() -> TestResult {
        check(&LocalVerifyOutcome::Ok.to_string(), &"ok".to_owned(), "ok")?;
        check(
            &LocalVerifyOutcome::Failed("bad sig".to_owned()).to_string(),
            &"FAILED: bad sig".to_owned(),
            "failed",
        )?;
        check(
            &LocalVerifyOutcome::Skipped("p384").to_string(),
            &"skipped (p384)".to_owned(),
            "skipped",
        )
    }

    fn pin_retries(n: u8) -> Result<PinRetries, Box<dyn core::error::Error>> {
        PinRetries::from_nibble(n).ok_or_else(|| "bad nibble".into())
    }

    #[test]
    fn pin_rejected_display_renders_slot_and_outcome() -> TestResult {
        const REMAINING_ATTEMPTS: u8 = 2;
        // ISO/IEC 7816-4, status bytes SW1-SW2.
        const REFERENCE_DATA_NOT_FOUND: &str = "0x6A88";
        let wrong = SignErrorKind::PinRejected {
            slot: SignSlot::Auth,
            outcome: VerifyOutcome::WrongPin {
                retries_left: pin_retries(REMAINING_ATTEMPTS)?,
            },
        }
        .to_string();
        check_true(wrong.contains("Basic PIN 1"), "wrong-pin slot label")?;
        check_true(wrong.contains("wrong PIN"), "wrong-pin reason")?;
        check_true(wrong.contains("retries left"), "wrong-pin counter")?;

        let locked = SignErrorKind::PinRejected {
            slot: SignSlot::Qualified,
            outcome: VerifyOutcome::Locked,
        }
        .to_string();
        check_true(locked.contains("Signature PIN 2"), "locked slot label")?;
        check_true(locked.contains("blocked"), "locked reason")?;

        let other = SignErrorKind::PinRejected {
            slot: SignSlot::Auth,
            outcome: VerifyOutcome::Other(StatusWord::ReferenceDataNotFound),
        }
        .to_string();
        check_true(
            other.contains(REFERENCE_DATA_NOT_FOUND),
            "other sw rendered",
        )?;

        let internal = SignErrorKind::PinRejected {
            slot: SignSlot::Auth,
            outcome: VerifyOutcome::Ok,
        }
        .to_string();
        check_true(internal.contains("internal"), "ok-outcome guard")
    }

    #[test]
    fn sign_chain_and_crypto_error_display() -> TestResult {
        // ISO/IEC 7816-4, status bytes SW1-SW2.
        const INCORRECT_DATA: u16 = 0x6A80;
        const EXPECTED_HASH_STATUS: &str = "PSO:HASH: SW=0x6A80";
        const RSA_2048_SIGNATURE_BYTES: usize = 256;
        check_true(
            SignErrorKind::PinPolicy {
                slot: SignSlot::Auth,
                reason: CredentialInputError::NonDigit {
                    role: CredentialRole::Pin1,
                },
            }
            .to_string()
            .contains("Basic PIN 1 rejected locally"),
            "pin policy",
        )?;
        check_true(
            SignErrorKind::SignSw {
                stage: "PSO:HASH",
                sw: INCORRECT_DATA,
            }
            .to_string()
            .contains(EXPECTED_HASH_STATUS),
            "sign sw stage + sw",
        )?;
        check_true(
            SignErrorKind::UnexpectedSignatureLength(RSA_2048_SIGNATURE_BYTES)
                .to_string()
                .contains("256-byte signature; expected 384"),
            "bad sig length",
        )?;
        check_true(
            SignErrorKind::CertUnavailable {
                slot: SignSlot::Auth,
                detail: "read: timeout".to_owned(),
            }
            .to_string()
            .contains("auth cert unavailable for local verify: read: timeout"),
            "cert unavailable",
        )?;
        check_true(
            SignErrorKind::UnsupportedKeyType(SignSlot::Qualified)
                .to_string()
                .contains("qualified-signature cert has an unsupported key type"),
            "unsupported key type",
        )?;
        check_true(
            SignErrorKind::UnsupportedCurve {
                slot: SignSlot::Auth,
                curve: EcCurve::Secp256r1,
            }
            .to_string()
            .contains("only signs ECDSA on secp384r1"),
            "unsupported curve",
        )?;
        check_true(
            SignErrorKind::LocalVerifyFailed("digest mismatch".to_owned())
                .to_string()
                .contains("local verify failed: digest mismatch"),
            "local verify failed",
        )?;
        check_true(
            SignErrorKind::Pin2ChangeRequired
                .to_string()
                .contains("Change PIN 2"),
            "pin2 change required",
        )?;
        check_true(
            SignErrorKind::Transport("reader vanished".to_owned())
                .to_string()
                .contains("transport: reader vanished"),
            "transport",
        )
    }

    #[test]
    fn io_error_display_includes_path() -> TestResult {
        let err = SignErrorKind::InputRead {
            path: PathBuf::from("/tmp/msg"),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "no such file"),
        };
        let s = err.to_string();
        check_true(s.contains("/tmp/msg"), "io error path")?;
        check_true(s.contains("no such file"), "io error source")
    }

    #[test]
    fn sign_err_to_kind_maps_each_variant() -> TestResult {
        // ISO/IEC 7816-4, status bytes SW1-SW2.
        const SECURITY_STATUS_NOT_SATISFIED: u16 = 0x6982;
        const TRUNCATED_SIGNATURE_BYTES: usize = 48;
        const RSA_3072_SIGNATURE_BYTES: usize = 384;
        check_true(
            matches!(
                sign_err_to_kind(SignError::<&str>::Transport("boom")),
                SignErrorKind::Transport(_)
            ),
            "transport",
        )?;
        check_true(
            matches!(
                sign_err_to_kind(SignError::<&str>::Status(
                    "PSO:CDS",
                    StatusWord::SecurityNotSatisfied
                )),
                SignErrorKind::SignSw {
                    stage: "PSO:CDS",
                    sw: SECURITY_STATUS_NOT_SATISFIED
                }
            ),
            "sw",
        )?;
        check_true(
            matches!(
                sign_err_to_kind(SignError::<&str>::UnexpectedSignatureLength {
                    got: TRUNCATED_SIGNATURE_BYTES,
                    expected: RSA_3072_SIGNATURE_BYTES,
                }),
                SignErrorKind::UnexpectedSignatureLength(TRUNCATED_SIGNATURE_BYTES)
            ),
            "unexpected length",
        )
    }

    fn sample_report(cn: Option<CommonName>) -> SignReport {
        const MESSAGE_BYTES: u64 = 11;
        const RSA_3072_SIGNATURE_BYTES: usize = 384;
        SignReport {
            reader: "OMNIKEY 5422".to_owned(),
            slot: SignSlot::Auth,
            key_ref_byte: KEY_REF_AUTH,
            input_len: MESSAGE_BYTES,
            input_sha256: Sha256::of(b"hello world"),
            signature_path: PathBuf::from("/tmp/out.sig"),
            cert_path: Some(PathBuf::from("/tmp/out.crt")),
            signature_len: RSA_3072_SIGNATURE_BYTES,
            cert_subject_cn: cn,
            pin_retries_after: None,
            local_verify: LocalVerifyOutcome::Ok,
        }
    }

    #[test]
    fn sign_report_display_renders_all_present_fields() -> TestResult {
        const EXPECTED_AUTH_SLOT: &str = "slot: auth (key ref 0x01)";
        let cert = OwnedCert::from_der(
            include_bytes!("../test-vectors/dvv-gov-root-ca-g3-rsa.der").as_slice(),
        )
        .map_err(|e| format!("parse anchor: {e}"))?;
        let cn = cert.view().subject.common_name();
        check_true(cn.is_some(), "anchor has a CN")?;

        let s = sample_report(cn).to_string();
        check_true(s.contains("reader: OMNIKEY 5422"), "reader line")?;
        check_true(s.contains(EXPECTED_AUTH_SLOT), "slot line with key ref")?;
        check_true(s.contains("cert subject CN: DVV"), "subject cn line")?;
        check_true(s.contains("input length: 11 bytes"), "input length")?;
        check_true(s.contains("input sha256: "), "input sha256")?;
        check_true(
            s.contains("output: /tmp/out.sig (384 bytes)"),
            "output line",
        )?;
        check_true(
            s.contains("card signature: 384 bytes"),
            "card signature line",
        )?;
        check_true(s.contains("cert DER: /tmp/out.crt"), "cert der line")?;
        check_true(
            s.contains("local verify (against on-card auth cert pubkey): ok"),
            "local verify line",
        )
    }

    #[test]
    fn sign_report_display_omits_absent_optionals() -> TestResult {
        let s = sample_report(None).to_string();
        check_true(!s.contains("cert subject CN:"), "no cn line")?;
        let mut report = sample_report(None);
        report.cert_path = None;
        let s2 = report.to_string();
        check_true(!s2.contains("cert DER:"), "no cert der line")?;
        check_true(!s2.contains("retries after verify"), "no retry line")
    }

    use crate::pin_source::test_support::{counting_source, prompts};
    use crate::test_card::{SyntheticBackend, SyntheticCard, TRIES_BELOW_FLOOR, TRIES_SERVED};
    use crate::test_util::TempDir;

    const MESSAGE: &[u8] = b"synthetic message";

    fn sign_on(
        backend: SyntheticBackend,
    ) -> Result<(Result<SignReport, SignErrorKind>, usize), Box<dyn core::error::Error>> {
        let dir = TempDir::new("sign-pin-late")?;
        let input = dir.write("message.txt", MESSAGE)?;
        let (pin, asked) = counting_source();
        let options = SignOptions {
            input,
            output: dir.path().join("signature.bin"),
            pin,
            save_cert: None,
            reader_filter: None,
            can: None,
        };
        let result = sign_with_slot(backend, SignSlot::Auth, options);
        Ok((result, prompts(&asked)))
    }

    #[test]
    fn no_reader_fails_before_the_pin_is_asked() -> TestResult {
        let backend = SyntheticBackend {
            readers: Vec::new(),
            card: SyntheticCard::with_tries(TRIES_SERVED)?,
        };
        let (result, asked) = sign_on(backend)?;
        check_true(
            matches!(
                result,
                Err(SignErrorKind::ReaderPick(ReaderPickError::NoReaders))
            ),
            "no readers",
        )?;
        check(&asked, &0, "prompts")
    }

    #[test]
    fn no_card_fails_before_the_pin_is_asked() -> TestResult {
        let backend = SyntheticBackend::one_reader(false, SyntheticCard::with_tries(TRIES_SERVED)?);
        let (result, asked) = sign_on(backend)?;
        check_true(
            matches!(
                result,
                Err(SignErrorKind::ReaderPick(ReaderPickError::NoCardPresent))
            ),
            "no card",
        )?;
        check(&asked, &0, "prompts")
    }

    #[test]
    fn retry_floor_refuses_before_the_pin_is_asked() -> TestResult {
        let backend =
            SyntheticBackend::one_reader(true, SyntheticCard::with_tries(TRIES_BELOW_FLOOR)?);
        let (result, asked) = sign_on(backend)?;
        check_true(
            matches!(result, Err(SignErrorKind::RetryFloor(_))),
            "retry floor",
        )?;
        check(&asked, &0, "prompts")
    }

    #[test]
    fn a_served_card_asks_for_the_pin_once() -> TestResult {
        let backend = SyntheticBackend::one_reader(true, SyntheticCard::with_tries(TRIES_SERVED)?);
        let (result, asked) = sign_on(backend)?;
        check_true(
            matches!(
                result,
                Err(SignErrorKind::LocalVerifyFailed(_)
                    | SignErrorKind::UnexpectedSignatureLength(_))
            ),
            "flow passed VERIFY",
        )?;
        check(&asked, &1, "prompts")
    }

    #[test]
    fn estonian_unchanged_initial_pin2_refuses_before_prompting() -> TestResult {
        let card = SyntheticCard::estonian(PinReferenceScheme::Estonian.pin_retry_limit())?;
        let backend = SyntheticBackend::one_reader(true, card.clone());
        let dir = TempDir::new("estonian-sign-qualified")?;
        let input = dir.write("message.txt", MESSAGE)?;
        let (pin, asked) = counting_source();
        let options = SignOptions {
            input,
            output: dir.path().join("signature.bin"),
            pin,
            save_cert: None,
            reader_filter: None,
            can: None,
        };
        let result = sign_with_slot(backend, SignSlot::Qualified, options);
        check_true(
            matches!(result, Err(SignErrorKind::Pin2ChangeRequired)),
            "Estonian unchanged initial PIN 2 refuses signing",
        )?;
        check(&prompts(&asked), &0, "never prompts for PIN2")?;
        check(
            &card.credential_or_sign_apdu_count(),
            &0,
            "zero credential or signing APDUs sent",
        )
    }

    #[test]
    fn estonian_changed_pin2_allows_two_tries_and_refuses_last_try() -> TestResult {
        const TWO_TRIES: u8 = 2;

        let mut allowed_card = SyntheticCard::estonian(TWO_TRIES)?;
        allowed_card.pin2_changed = Some(true);
        let backend = SyntheticBackend::one_reader(true, allowed_card.clone());
        let dir = TempDir::new("estonian-sign-two-tries")?;
        let input = dir.write("message.txt", MESSAGE)?;
        let (pin, asked) = counting_source();
        let options = SignOptions {
            input,
            output: dir.path().join("signature.bin"),
            pin,
            save_cert: None,
            reader_filter: None,
            can: None,
        };
        let result = sign_with_slot(backend, SignSlot::Qualified, options);
        check_true(
            matches!(
                result,
                Err(SignErrorKind::LocalVerifyFailed(_)
                    | SignErrorKind::UnexpectedSignatureLength(_))
            ),
            "changed Estonian PIN 2 at 2 tries proceeds past VERIFY",
        )?;
        check(&prompts(&asked), &1, "prompts once for PIN2")?;
        check(
            &allowed_card.last_mse_key_ref(),
            &crate::test_card::ESTONIAN_DISCOVERED_SIGN_KEY_REF,
            "uses EF.PrKDF-discovered qualified key reference",
        )?;

        let mut floored_card = SyntheticCard::estonian(TRIES_BELOW_FLOOR)?;
        floored_card.pin2_changed = Some(true);
        let backend = SyntheticBackend::one_reader(true, floored_card.clone());
        let dir = TempDir::new("estonian-sign-one-try")?;
        let input = dir.write("message.txt", MESSAGE)?;
        let (pin, asked) = counting_source();
        let options = SignOptions {
            input,
            output: dir.path().join("signature.bin"),
            pin,
            save_cert: None,
            reader_filter: None,
            can: None,
        };
        let result = sign_with_slot(backend, SignSlot::Qualified, options);
        check_true(
            matches!(result, Err(SignErrorKind::RetryFloor(_))),
            "changed Estonian PIN 2 at 1 try refused at retry floor",
        )?;
        check(&prompts(&asked), &0, "never prompts at 1 try")?;
        check(
            &floored_card.credential_or_sign_apdu_count(),
            &0,
            "zero credential or signing APDUs sent at 1 try",
        )
    }

    #[test]
    fn estonian_unreadable_df2f_allows_signing_for_pre_2025_cards() -> TestResult {
        let mut pre_2025 = SyntheticCard::estonian(PinReferenceScheme::Estonian.pin_retry_limit())?;
        pre_2025.pin2_changed = None;
        let backend = SyntheticBackend::one_reader(true, pre_2025.clone());
        let dir = TempDir::new("estonian-pre-2025-sign")?;
        let input = dir.write("message.txt", MESSAGE)?;
        let (pin, asked) = counting_source();
        let options = SignOptions {
            input,
            output: dir.path().join("signature.bin"),
            pin,
            save_cert: None,
            reader_filter: None,
            can: None,
        };
        let result = sign_with_slot(backend, SignSlot::Qualified, options);
        check_true(
            matches!(
                result,
                Err(SignErrorKind::LocalVerifyFailed(_)
                    | SignErrorKind::UnexpectedSignatureLength(_))
            ),
            "pre-2025 card without DF 2F proceeds past VERIFY",
        )?;
        check(&prompts(&asked), &1, "prompts once for PIN2")?;
        check(
            &pre_2025.last_mse_key_ref(),
            &crate::test_card::ESTONIAN_DISCOVERED_SIGN_KEY_REF,
            "uses discovered qualified key reference",
        )
    }

    #[test]
    fn estonian_contactless_sign_chain_never_selects_mf() -> TestResult {
        let mut card = SyntheticCard::estonian(PinReferenceScheme::Estonian.pin_retry_limit())?;
        card.pin2_changed = Some(true);
        card.forbid_mf_select = true;
        let dir = TempDir::new("estonian-pace-sign")?;
        let input = dir.write("message.txt", MESSAGE)?;
        let (pin, asked) = counting_source();
        let mut options = SignOptions {
            input,
            output: dir.path().join("signature.bin"),
            pin,
            save_cert: None,
            reader_filter: None,
            can: None,
        };
        let result = sign_chain(
            &mut card,
            SignSlot::Qualified,
            true,
            &mut options,
            MESSAGE,
            Sha256::of(MESSAGE),
        );
        check_true(
            matches!(
                result,
                Err(SignErrorKind::LocalVerifyFailed(_)
                    | SignErrorKind::UnexpectedSignatureLength(_))
            ),
            "PACE-safe sign_chain proceeds past VERIFY without SELECT MF",
        )?;
        check(&prompts(&asked), &1, "prompts once for PIN2")?;
        check(
            &card.last_mse_key_ref(),
            &crate::test_card::ESTONIAN_DISCOVERED_SIGN_KEY_REF,
            "uses discovered qualified key reference over PACE",
        )
    }
}
