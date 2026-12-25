// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The production SCS signing backend: one card session per
//! operation, the retry floor before any credential, and the
//! operator's own PIN prompt.
//!
//! Every sign prompts: a remembered PIN is never used, on either
//! slot. The prompt names the requesting origin verbatim and the
//! digest the card is about to sign, so the operator sees which site
//! wants a signature and what it is about to sign before typing.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use refineid_apdu::{Aid, CardTransport};
use refineid_auth::{
    AuthError, Pin1, Pin2, PinChangeRecord, PinOps as _, PinReferenceScheme, PinSlot, PinStatus,
    UnvalidatedSecret, VerifyOutcome, check_retry_floor_with_scheme,
    read_pin_change_record_with_scheme,
};
use refineid_cms::container::{
    EcdsaP384, RsaPkcs1Sha256, RsaPkcs1Sha384, RsaPkcs1Sha512, Signature,
};
use refineid_cms::x509::{
    Certificate, EcCurve, OwnedCert, PublicKeyAlgorithm, extract_rsa_public_key,
};
use refineid_digest::{Sha256, Sha384, Sha512};
use refineid_pcsc::{ReaderAccessCap, ReaderBackend, ReaderBackendOps as _};
use refineid_pkcs15::{CertSlot, ChipSerial, PKCS15_AID, Pkcs15Ops as _, render_chip_serial};
use refineid_scs::{
    BackendFailure, HashAlg, KeyAlgorithm, SignPurpose, SignRequest, SigningBackend,
};
use refineid_sign::{
    KeyRef, QualifiedUnlockError, SignError, SignOps as _, SignScheme, SigningKey,
};

use crate::card_sign::{
    ResolvedKeyTarget, discover_authentication_certificate,
    discover_qualified_signature_certificate, is_slot_absent_error,
};
use crate::pin_source::PinEntryError;
use crate::scs_identity::grouped_hex;

/// Sliding-window length for per-origin prompt throttling (60s).
pub const PROMPT_WINDOW_SECONDS: u64 = 60;
/// Maximum PIN prompts one origin may trigger inside one window.
pub const PROMPT_MAXIMUM_PER_WINDOW: usize = 5;
/// Cooldown imposed on an origin after a cancelled or refused PIN prompt (10s).
pub const PROMPT_REFUSAL_COOLDOWN_SECONDS: u64 = 10;
/// Maximum distinct origin buckets held in the prompt rate limiter.
pub const PROMPT_MAX_TRACKED_ORIGINS: usize = 128;
/// Maximum characters displayed for an Origin in the consent prompt.
pub const MAX_ORIGIN_DISPLAY_CHARACTERS: usize = 96;
/// Maximum duration permitted for entering a PIN before timing out.
pub const PROMPT_TIMEOUT: Duration = Duration::from_secs(60);

/// Per-origin timestamps and refusal cooldown tracking.
#[derive(Debug)]
struct OriginBucket {
    timestamps: Vec<Instant>,
    cooldown_until: Option<Instant>,
    last_touched: Instant,
}

/// Sliding-window rate limiter and post-refusal cooldown guarding the SCS PIN prompt.
#[derive(Debug)]
pub struct ScsPromptRateLimiter {
    window: Duration,
    max_per_window: usize,
    refusal_cooldown: Duration,
    buckets: Mutex<HashMap<String, OriginBucket>>,
}

impl Default for ScsPromptRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl ScsPromptRateLimiter {
    /// Creates a rate limiter with standard policy: 60s window, 5 prompts max, 10s cooldown.
    #[must_use]
    pub fn new() -> Self {
        Self::with_bounds(
            Duration::from_secs(PROMPT_WINDOW_SECONDS),
            PROMPT_MAXIMUM_PER_WINDOW,
            Duration::from_secs(PROMPT_REFUSAL_COOLDOWN_SECONDS),
        )
    }

    /// Creates a rate limiter with explicit parameters.
    #[must_use]
    pub fn with_bounds(
        window: Duration,
        max_per_window: usize,
        refusal_cooldown: Duration,
    ) -> Self {
        Self {
            window,
            max_per_window,
            refusal_cooldown,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Checks if a prompt is permitted for `origin` at `now`, recording it if allowed.
    ///
    /// # Errors
    /// Returns a human-readable refusal message when throttled or cooling down.
    pub fn check_and_record_prompt(
        &self,
        origin: Option<&str>,
        now: Instant,
    ) -> Result<(), &'static str> {
        let key = origin.unwrap_or("(no-origin)");
        let mut state = self.buckets.lock().map_err(|_| "limiter lock poisoned")?;
        self.prune(&mut state, now);
        let bucket = state.entry(key.to_owned()).or_insert_with(|| OriginBucket {
            timestamps: Vec::new(),
            cooldown_until: None,
            last_touched: now,
        });
        if let Some(cooldown_until) = bucket.cooldown_until
            && now < cooldown_until
        {
            return Err("signature prompt is cooling down after a cancelled or refused PIN");
        }
        let cutoff = now.checked_sub(self.window).unwrap_or(now);
        bucket.timestamps.retain(|&ts| ts > cutoff);
        if bucket.timestamps.len() >= self.max_per_window {
            return Err("too many signature prompts from this origin; wait before retrying");
        }
        bucket.timestamps.push(now);
        bucket.cooldown_until = None;
        bucket.last_touched = now;
        Ok(())
    }

    /// Records a PIN refusal or cancellation, imposing the post-refusal cooldown.
    pub fn record_refusal(&self, origin: Option<&str>, now: Instant) {
        let key = origin.unwrap_or("(no-origin)");
        let until = now + self.refusal_cooldown;
        if let Ok(mut state) = self.buckets.lock() {
            self.prune(&mut state, now);
            let bucket = state.entry(key.to_owned()).or_insert_with(|| OriginBucket {
                timestamps: Vec::new(),
                cooldown_until: None,
                last_touched: now,
            });
            bucket.cooldown_until = Some(until);
            bucket.last_touched = now;
        }
    }

    fn prune(&self, state: &mut HashMap<String, OriginBucket>, now: Instant) {
        let cutoff = now.checked_sub(self.window).unwrap_or(now);
        state.retain(|_, bucket| {
            bucket.timestamps.retain(|&ts| ts > cutoff);
            let cooled_down = bucket.cooldown_until.is_none_or(|until| now >= until);
            !(bucket.timestamps.is_empty() && cooled_down)
        });
        while state.len() >= PROMPT_MAX_TRACKED_ORIGINS {
            if let Some(oldest_key) = state
                .iter()
                .min_by_key(|(_, b)| b.last_touched)
                .map(|(k, _)| k.clone())
            {
                state.remove(&oldest_key);
            } else {
                break;
            }
        }
    }
}

/// A cached card leaf set, bound strictly to the card's EF.TokenInfo serial.
#[derive(Debug, Clone)]
struct CachedCard {
    serial: Option<ChipSerial>,
    auth_leaf: Option<Vec<u8>>,
    qualified_leaf: Option<Vec<u8>>,
}

/// Ask the operator for the slot's PIN, naming the request.
pub type PromptFn = Box<
    dyn FnMut(PinSlot, Option<&str>, &[u8], &str) -> Result<UnvalidatedSecret, PinEntryError>
        + Send,
>;

/// The SCS signing backend over one reader backend.
pub struct ScsBackend<B> {
    backend: B,
    cached_card: Mutex<Option<CachedCard>>,
    prompt: Mutex<PromptFn>,
    rate_limiter: ScsPromptRateLimiter,
}

impl<B> core::fmt::Debug for ScsBackend<B> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScsBackend").finish_non_exhaustive()
    }
}

impl<B> ScsBackend<B> {
    /// A backend prompting through `prompt`.
    pub fn with_prompt(backend: B, prompt: PromptFn) -> Self {
        Self {
            backend,
            cached_card: Mutex::new(None),
            prompt: Mutex::new(prompt),
            rate_limiter: ScsPromptRateLimiter::new(),
        }
    }

    /// Run the prompt; a poisoned prompt refuses without touching the card.
    fn ask(
        &self,
        slot: PinSlot,
        origin: Option<&str>,
        digest: &[u8],
        hash_name: &str,
    ) -> Result<UnvalidatedSecret, BackendFailure> {
        self.prompt
            .lock()
            .ok()
            .and_then(|mut prompt| prompt(slot, origin, digest, hash_name).ok())
            .ok_or_else(|| BackendFailure::CredentialRefused("PIN entry was cancelled".to_owned()))
    }

    /// The cached leaf for `purpose`, validated against the live card's
    /// EF.TokenInfo serial on every call.
    fn leaf(&self, purpose: SignPurpose) -> Result<Vec<u8>, BackendFailure>
    where
        B: ReaderBackend,
        B::Transport: CardTransport,
    {
        let mut transport = match self.open_card() {
            Ok(t) => t,
            Err(e) => {
                if let Ok(mut held) = self.cached_card.lock() {
                    *held = None;
                }
                return Err(e);
            }
        };
        if transport.select_pkcs15_application().is_err() {
            if let Ok(mut held) = self.cached_card.lock() {
                *held = None;
            }
            return Err(BackendFailure::SigningUnavailable(
                "select application".to_owned(),
            ));
        }
        let live_serial = match live_token_serial(&mut transport) {
            Ok(serial) => serial,
            Err(e) => {
                if let Ok(mut held) = self.cached_card.lock() {
                    *held = None;
                }
                return Err(e);
            }
        };

        // A serial match alone cannot authorize publication on this insertion.
        let scheme = transport
            .resolve_pin_reference_scheme()
            .map_err(map_auth_failure)?;
        refineid_auth::activation::require_activated(&mut transport, scheme, None, None)
            .map_err(map_auth_failure)?;
        if let Ok(mut held) = self.cached_card.lock() {
            if let Some(cached) = held.as_mut()
                && live_serial.is_some()
                && cached.serial == live_serial
            {
                let cached_leaf = match purpose {
                    SignPurpose::Authentication => cached.auth_leaf.clone(),
                    SignPurpose::Qualified => cached.qualified_leaf.clone(),
                };
                if let Some(leaf) = cached_leaf {
                    return Ok(leaf);
                }
                let leaf = read_card_leaf(&mut transport, purpose, scheme)?;
                match purpose {
                    SignPurpose::Authentication => cached.auth_leaf = Some(leaf.clone()),
                    SignPurpose::Qualified => cached.qualified_leaf = Some(leaf.clone()),
                }
                return Ok(leaf);
            }
            let leaf = read_card_leaf(&mut transport, purpose, scheme)?;
            if live_serial.is_some() {
                let mut new_cached = CachedCard {
                    serial: live_serial,
                    auth_leaf: None,
                    qualified_leaf: None,
                };
                match purpose {
                    SignPurpose::Authentication => new_cached.auth_leaf = Some(leaf.clone()),
                    SignPurpose::Qualified => new_cached.qualified_leaf = Some(leaf.clone()),
                }
                *held = Some(new_cached);
            } else {
                *held = None;
            }
            Ok(leaf)
        } else {
            read_card_leaf(&mut transport, purpose, scheme)
        }
    }

    /// Open a card session on the single reader.
    fn open_card(&self) -> Result<B::Transport, BackendFailure>
    where
        B: ReaderBackend,
        B::Transport: CardTransport,
    {
        let reader = self
            .backend
            .pick_single_reader(None)
            .map_err(|_| BackendFailure::SigningUnavailable("no card session".to_owned()))?;
        self.backend
            .open_exclusive(&reader, ReaderAccessCap::Read)
            .map_err(|_| BackendFailure::SigningUnavailable("no card session".to_owned()))
    }
}

/// Credential material resolved for one SCS signing purpose under the card's
/// resolved [`PinReferenceScheme`].
struct ResolvedPurposeCredential {
    leaf: Vec<u8>,
    key_target: ResolvedKeyTarget,
    discovered_aid: Option<Aid>,
}

/// Resolve the certificate leaf, signing key target, and optional
/// application AID for `purpose` under `scheme`.
fn resolve_purpose_credential<T: CardTransport>(
    transport: &mut T,
    purpose: SignPurpose,
    scheme: PinReferenceScheme,
) -> Result<ResolvedPurposeCredential, BackendFailure> {
    match (purpose, scheme) {
        (SignPurpose::Authentication, PinReferenceScheme::Estonian) => {
            let (cert, profile) =
                discover_authentication_certificate(transport, false).map_err(|_| {
                    BackendFailure::SigningUnavailable(
                        "authentication profile unavailable".to_owned(),
                    )
                })?;
            Ok(ResolvedPurposeCredential {
                leaf: cert.as_bytes().to_vec(),
                key_target: ResolvedKeyTarget::DiscoveredAuth(profile.auth_key_reference()),
                discovered_aid: Some(profile.application_aid().clone()),
            })
        }
        (SignPurpose::Qualified, PinReferenceScheme::Estonian) => {
            let (cert, profile) = discover_qualified_signature_certificate(transport, false)
                .map_err(|_| {
                    BackendFailure::SigningUnavailable(
                        "qualified signature profile unavailable".to_owned(),
                    )
                })?;
            Ok(ResolvedPurposeCredential {
                leaf: cert.as_bytes().to_vec(),
                key_target: ResolvedKeyTarget::DiscoveredQualified(profile.sign_key_reference()),
                discovered_aid: Some(profile.application_aid().clone()),
            })
        }
        (SignPurpose::Authentication, _) => {
            let cert = match transport.read_certificate(CertSlot::Authentication) {
                Ok(cert) => cert,
                Err(err) if is_slot_absent_error(&err) => transport
                    .read_certificate(CertSlot::AuthenticationAlt)
                    .map_err(|_| {
                        BackendFailure::SigningUnavailable(
                            "card certificate unavailable".to_owned(),
                        )
                    })?,
                Err(_) => {
                    return Err(BackendFailure::SigningUnavailable(
                        "card certificate unavailable".to_owned(),
                    ));
                }
            };
            Ok(ResolvedPurposeCredential {
                leaf: cert.as_bytes().to_vec(),
                key_target: ResolvedKeyTarget::Fixed(KeyRef::Auth),
                discovered_aid: None,
            })
        }
        (SignPurpose::Qualified, _) => {
            let cert = match transport.read_certificate(CertSlot::Signature) {
                Ok(cert) => cert,
                Err(err) if is_slot_absent_error(&err) => transport
                    .read_certificate(CertSlot::SignatureAlt)
                    .map_err(|_| {
                        BackendFailure::SigningUnavailable(
                            "card certificate unavailable".to_owned(),
                        )
                    })?,
                Err(_) => {
                    return Err(BackendFailure::SigningUnavailable(
                        "card certificate unavailable".to_owned(),
                    ));
                }
            };
            Ok(ResolvedPurposeCredential {
                leaf: cert.as_bytes().to_vec(),
                key_target: ResolvedKeyTarget::Fixed(KeyRef::Sign),
                discovered_aid: None,
            })
        }
    }
}

/// Read the slot's leaf from `transport` using the same scheme-aware resolver
/// as [`ScsBackend::sign_inner`].
fn read_card_leaf<T: CardTransport>(
    transport: &mut T,
    purpose: SignPurpose,
    scheme: PinReferenceScheme,
) -> Result<Vec<u8>, BackendFailure> {
    resolve_purpose_credential(transport, purpose, scheme).map(|resolved| resolved.leaf)
}

impl<B> SigningBackend for ScsBackend<B>
where
    B: ReaderBackend + Send + Sync,
    B::Transport: CardTransport,
{
    fn certificate_chain(&self, purpose: SignPurpose) -> Vec<Vec<u8>> {
        self.leaf(purpose)
            .map(|leaf| vec![leaf])
            .unwrap_or_default()
    }

    fn key_algorithm(&self, purpose: SignPurpose) -> KeyAlgorithm {
        let Ok(leaf) = self.leaf(purpose) else {
            return KeyAlgorithm::Rsa;
        };
        let Ok(owned) = OwnedCert::from_der(&leaf) else {
            return KeyAlgorithm::Rsa;
        };
        match owned.view().spki.algorithm() {
            PublicKeyAlgorithm::Rsa { .. } => KeyAlgorithm::Rsa,
            PublicKeyAlgorithm::Ec(_) => KeyAlgorithm::Ecdsa,
            PublicKeyAlgorithm::Other => KeyAlgorithm::Rsa,
        }
    }

    fn sign(&self, request: SignRequest) -> Result<Vec<u8>, BackendFailure> {
        let now = Instant::now();
        if let Err(reason) = self
            .rate_limiter
            .check_and_record_prompt(request.origin.as_deref(), now)
        {
            return Err(BackendFailure::CredentialRefused(reason.to_owned()));
        }
        let origin = request.origin.clone();
        let outcome = self.sign_inner(request);
        if let Err(BackendFailure::CredentialRefused(_)) = &outcome {
            self.rate_limiter
                .record_refusal(origin.as_deref(), Instant::now());
        }
        outcome.map_err(report_sign_failure)
    }
}

impl<B> ScsBackend<B>
where
    B: ReaderBackend,
    B::Transport: CardTransport,
{
    /// Run one sign ceremony.
    fn sign_inner(&self, request: SignRequest) -> Result<Vec<u8>, BackendFailure> {
        let planned = plan_hash(request.hash, &request.data)?;
        let mut transport = self.open_card()?;
        if transport.select_pkcs15_application().is_err() {
            return Err(BackendFailure::SigningUnavailable(
                "select application".to_owned(),
            ));
        }
        let Some(bound) = live_token_serial(&mut transport)? else {
            return Err(BackendFailure::SigningUnavailable(
                "card serial unavailable".to_owned(),
            ));
        };
        let scheme = transport
            .resolve_pin_reference_scheme()
            .map_err(|_| BackendFailure::SigningUnavailable("sign chain failed".to_owned()))?;
        let ResolvedPurposeCredential {
            leaf,
            key_target,
            discovered_aid,
        } = resolve_purpose_credential(&mut transport, request.purpose, scheme)?;
        if let Some(aid) = discovered_aid.as_ref()
            && aid.as_bytes() != PKCS15_AID
        {
            if transport.select_application(aid).is_err() {
                return Err(BackendFailure::SigningUnavailable(
                    "select application".to_owned(),
                ));
            }
        } else if request.purpose == SignPurpose::Qualified
            && scheme == PinReferenceScheme::Organizational
            && transport.select_esign_directory().is_err()
        {
            return Err(BackendFailure::SigningUnavailable(
                "signature directory unavailable".to_owned(),
            ));
        }
        let slot = match request.purpose {
            SignPurpose::Authentication => PinSlot::Pin1,
            SignPurpose::Qualified => PinSlot::Pin2,
        };
        let status = transport
            .pin_status_with_scheme(scheme, slot)
            .map_err(|_| BackendFailure::SigningUnavailable("sign chain failed".to_owned()))?;
        if check_retry_floor_with_scheme(slot.into(), status, scheme).is_err() {
            return Err(BackendFailure::CredentialRefused(
                "credential retry state refuses the sign".to_owned(),
            ));
        }
        refineid_auth::activation::require_activated(
            &mut transport,
            scheme,
            None,
            Some((slot, status)),
        )
        .map_err(map_auth_failure)?;
        let pin_blocked = matches!(status, PinStatus::Locked)
            || matches!(status, PinStatus::Remaining(retries) if retries.is_exhausted());
        if request.purpose == SignPurpose::Qualified
            && scheme == PinReferenceScheme::Estonian
            && !pin_blocked
        {
            match read_pin_change_record_with_scheme(&mut transport, scheme, PinSlot::Pin2) {
                Ok(PinChangeRecord::Unchanged) => {
                    return Err(BackendFailure::CredentialRefused(
                        "Change PIN 2 so you can sign documents.".to_owned(),
                    ));
                }
                Ok(PinChangeRecord::Changed | PinChangeRecord::Unreadable) => {}
                Err(_) => {
                    refineid_dev_errors::report!(
                        Cli,
                        "SCS PIN 2 state check failed",
                        "status_probe_failed"
                    );
                    return Err(BackendFailure::SigningUnavailable(
                        "sign chain failed".to_owned(),
                    ));
                }
            }
        }
        if live_token_serial(&mut transport)?.as_ref() != Some(&bound) {
            return Err(BackendFailure::SigningUnavailable(
                crate::card_sign::CARD_CHANGED_DURING_PROMPT.to_owned(),
            ));
        }
        self.store_cached_leaf(Some(bound.clone()), request.purpose, &leaf);
        let prompt_digest = request.effective_digest();
        let raw_pin = self.ask(
            slot,
            request.origin.as_deref(),
            &prompt_digest,
            planned.name,
        )?;
        if live_token_serial(&mut transport)?.as_ref() != Some(&bound) {
            return Err(BackendFailure::SigningUnavailable(
                crate::card_sign::CARD_CHANGED_DURING_PROMPT.to_owned(),
            ));
        }
        if let Some(aid) = discovered_aid.as_ref()
            && aid.as_bytes() != PKCS15_AID
            && transport.select_application(aid).is_err()
        {
            return Err(BackendFailure::SigningUnavailable(
                "select application".to_owned(),
            ));
        }

        let owned = OwnedCert::from_der(&leaf).map_err(|_| {
            BackendFailure::SigningUnavailable("card certificate unavailable".to_owned())
        })?;
        let cert = owned.view();
        let sign_scheme = SignScheme::from(scheme);

        match request.purpose {
            SignPurpose::Authentication => {
                let pin1 = Pin1::reconstruct(raw_pin).map_err(|_| {
                    BackendFailure::SigningUnavailable("sign chain failed".to_owned())
                })?;
                match transport
                    .verify_pin1_with_scheme(scheme, pin1)
                    .map_err(map_auth_failure)?
                {
                    VerifyOutcome::Ok => {}
                    VerifyOutcome::WrongPin { retries_left } => {
                        eprintln!("scs: PIN rejected; {retries_left} attempts left");
                        return Err(BackendFailure::CredentialRefused("PIN rejected".to_owned()));
                    }
                    VerifyOutcome::Locked => {
                        return Err(BackendFailure::CredentialRefused(
                            "credential blocked".to_owned(),
                        ));
                    }
                    VerifyOutcome::Other(_) => {
                        return Err(BackendFailure::SigningUnavailable(
                            "sign chain failed".to_owned(),
                        ));
                    }
                }
                let key = match key_target {
                    ResolvedKeyTarget::DiscoveredAuth(key_ref) => {
                        transport.authentication_key_with_reference(sign_scheme, key_ref)
                    }
                    ResolvedKeyTarget::Fixed(_) | ResolvedKeyTarget::DiscoveredQualified(_) => {
                        transport.authentication_key(sign_scheme)
                    }
                };
                sign_with_cert(key, &request, &cert, &planned)
            }
            SignPurpose::Qualified => {
                let pin2 = Pin2::reconstruct(raw_pin).map_err(|_| {
                    BackendFailure::SigningUnavailable("sign chain failed".to_owned())
                })?;
                let unlocked = match key_target {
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
                        return Err(BackendFailure::CredentialRefused(
                            "Change PIN 2 so you can sign documents.".to_owned(),
                        ));
                    }
                    Err(QualifiedUnlockError::PinRefused(VerifyOutcome::WrongPin {
                        retries_left,
                    })) => {
                        eprintln!("scs: PIN rejected; {retries_left} attempts left");
                        return Err(BackendFailure::CredentialRefused("PIN rejected".to_owned()));
                    }
                    Err(QualifiedUnlockError::PinRefused(VerifyOutcome::Locked)) => {
                        return Err(BackendFailure::CredentialRefused(
                            "credential blocked".to_owned(),
                        ));
                    }
                    Err(QualifiedUnlockError::PinRefused(_)) => {
                        return Err(BackendFailure::SigningUnavailable(
                            "sign chain failed".to_owned(),
                        ));
                    }
                    Err(QualifiedUnlockError::Directory(_)) => {
                        return Err(BackendFailure::SigningUnavailable(
                            "signature directory unavailable".to_owned(),
                        ));
                    }
                    Err(QualifiedUnlockError::Verify(err)) => return Err(map_auth_failure(err)),
                };
                sign_with_cert(key, &request, &cert, &planned)
            }
        }
    }
}

fn map_auth_failure<E: core::fmt::Display>(err: AuthError<E>) -> BackendFailure {
    match err {
        AuthError::ActivationRequired(_) => {
            BackendFailure::CredentialRefused("Activate the card in RefineID first.".to_owned())
        }
        AuthError::ActivationUnconfirmed | AuthError::ActivationChannelRefused => {
            BackendFailure::SigningUnavailable("Card activation could not be confirmed.".to_owned())
        }
        AuthError::RetryFloor(_) => {
            BackendFailure::CredentialRefused("credential retry state refuses the sign".to_owned())
        }
        AuthError::Pin2ChangeRequired => {
            BackendFailure::CredentialRefused("Change PIN 2 so you can sign documents.".to_owned())
        }
        AuthError::Transport(_)
        | AuthError::Outcome(_)
        | AuthError::PinLength(_)
        | AuthError::UnsupportedSlot { .. }
        | AuthError::PinNotAwaitingActivation(_)
        | AuthError::Command(_) => {
            BackendFailure::SigningUnavailable("sign chain failed".to_owned())
        }
    }
}

/// A hashed request, ready for the card.
struct PlannedHash {
    name: &'static str,
    value: HashValue,
}

/// The hash as the signing chains take it.
enum HashValue {
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

/// Hash the request data; digests the card does not serve are
/// refused before any session opens.
fn plan_hash(hash: HashAlg, data: &[u8]) -> Result<PlannedHash, BackendFailure> {
    let unsupported = || BackendFailure::SigningUnavailable("unsupported digest".to_owned());
    match hash {
        HashAlg::Sha256 => Ok(PlannedHash {
            name: "SHA256",
            value: HashValue::Sha256(Sha256::of(data)),
        }),
        HashAlg::Sha384 => Ok(PlannedHash {
            name: "SHA384",
            value: HashValue::Sha384(Sha384::of(data)),
        }),
        HashAlg::Sha512 => Ok(PlannedHash {
            name: "SHA512",
            value: HashValue::Sha512(Sha512::of(data)),
        }),
        HashAlg::Sha1 => Err(unsupported()),
    }
}

impl<B> ScsBackend<B>
where
    B: ReaderBackend,
    B::Transport: CardTransport,
{
    fn store_cached_leaf(
        &self,
        live_serial: Option<ChipSerial>,
        purpose: SignPurpose,
        leaf: &[u8],
    ) {
        if let Ok(mut held) = self.cached_card.lock() {
            if let Some(cached) = held.as_mut()
                && live_serial.is_some()
                && cached.serial == live_serial
            {
                match purpose {
                    SignPurpose::Authentication => cached.auth_leaf = Some(leaf.to_vec()),
                    SignPurpose::Qualified => cached.qualified_leaf = Some(leaf.to_vec()),
                }
                return;
            }
            if live_serial.is_some() {
                let mut new_cached = CachedCard {
                    serial: live_serial,
                    auth_leaf: None,
                    qualified_leaf: None,
                };
                match purpose {
                    SignPurpose::Authentication => new_cached.auth_leaf = Some(leaf.to_vec()),
                    SignPurpose::Qualified => new_cached.qualified_leaf = Some(leaf.to_vec()),
                }
                *held = Some(new_cached);
            } else {
                *held = None;
            }
        }
    }
}

/// The serial of the card in the reader, as EF.TokenInfo names it.
fn live_token_serial<T: CardTransport>(
    transport: &mut T,
) -> Result<Option<ChipSerial>, BackendFailure> {
    let token = transport.read_token_info().map_err(|_| {
        BackendFailure::SigningUnavailable("cannot re-read EF.TokenInfo".to_owned())
    })?;
    Ok(token.serial_number_hex().cloned().map(render_chip_serial))
}

/// Sign the planned digest with the verified [`SigningKey`],
/// verified locally before it is handed back.
fn sign_with_cert<T: CardTransport>(
    key: SigningKey<'_, T>,
    request: &SignRequest,
    cert: &Certificate<'_>,
    planned: &PlannedHash,
) -> Result<Vec<u8>, BackendFailure> {
    match cert.spki.algorithm() {
        PublicKeyAlgorithm::Rsa { .. } => sign_rsa(key, request, planned, cert),
        PublicKeyAlgorithm::Ec(EcCurve::Secp384r1) => sign_p384(key, planned, cert),
        PublicKeyAlgorithm::Ec(_) | PublicKeyAlgorithm::Other => Err(
            BackendFailure::SigningUnavailable("unsupported key".to_owned()),
        ),
    }
}

/// RSA sign over `planned`, verified against the SPKI.
fn sign_rsa<T: CardTransport>(
    key: SigningKey<'_, T>,
    request: &SignRequest,
    planned: &PlannedHash,
    cert: &Certificate<'_>,
) -> Result<Vec<u8>, BackendFailure> {
    let raw: Vec<u8> = match &planned.value {
        HashValue::Sha256(digest) => key
            .sign_prehashed_sha256_rsa(*digest)
            .map_err(sign_failure)?
            .into_bytes(),
        HashValue::Sha384(digest) => key
            .sign_prehashed_sha384_rsa(*digest)
            .map_err(sign_failure)?
            .into_bytes(),
        HashValue::Sha512(digest) => key
            .sign_prehashed_sha512_rsa(*digest)
            .map_err(sign_failure)?
            .into_bytes(),
    };
    let public = extract_rsa_public_key(&cert.spki.to_der()).ok_or_else(|| {
        BackendFailure::SigningUnavailable("card certificate unavailable".to_owned())
    })?;
    let verified = match &planned.value {
        HashValue::Sha256(_) => public
            .verify_pkcs1v15_sha256(
                &request.data,
                &Signature::<RsaPkcs1Sha256>::new(raw.clone()),
            )
            .is_ok(),
        HashValue::Sha384(_) => public
            .verify_pkcs1v15_sha384(
                &request.data,
                &Signature::<RsaPkcs1Sha384>::new(raw.clone()),
            )
            .is_ok(),
        HashValue::Sha512(_) => public
            .verify_pkcs1v15_sha512(
                &request.data,
                &Signature::<RsaPkcs1Sha512>::new(raw.clone()),
            )
            .is_ok(),
    };
    if !verified {
        return Err(BackendFailure::SigningUnavailable(
            "signature failed local verification".to_owned(),
        ));
    }
    Ok(raw)
}

/// P-384 ECDSA sign over `planned`, verified against the SPKI.
fn sign_p384<T: CardTransport>(
    key: SigningKey<'_, T>,
    planned: &PlannedHash,
    cert: &Certificate<'_>,
) -> Result<Vec<u8>, BackendFailure> {
    let point = cert.spki.ec_public_key_point().ok_or_else(|| {
        BackendFailure::SigningUnavailable("card certificate unavailable".to_owned())
    })?;
    let signature = match &planned.value {
        HashValue::Sha256(digest) => {
            let raw = key
                .sign_prehashed_sha256_ecdsa(*digest)
                .map_err(sign_failure)?
                .into_bytes();
            if point
                .verify_p384_sha256_raw(Signature::<EcdsaP384>::new(raw.clone()), *digest)
                .is_err()
            {
                return Err(BackendFailure::SigningUnavailable(
                    "signature failed local verification".to_owned(),
                ));
            }
            raw
        }
        HashValue::Sha384(digest) => {
            let raw = key
                .sign_prehashed_sha384_ecdsa(*digest)
                .map_err(sign_failure)?
                .into_bytes();
            if point
                .verify_p384_sha384_raw(Signature::<EcdsaP384>::new(raw.clone()), *digest)
                .is_err()
            {
                return Err(BackendFailure::SigningUnavailable(
                    "signature failed local verification".to_owned(),
                ));
            }
            raw
        }
        HashValue::Sha512(digest) => {
            let raw = key
                .sign_prehashed_sha512_ecdsa(*digest)
                .map_err(sign_failure)?
                .into_bytes();
            if point
                .verify_p384_sha512_raw(Signature::<EcdsaP384>::new(raw.clone()), *digest)
                .is_err()
            {
                return Err(BackendFailure::SigningUnavailable(
                    "signature failed local verification".to_owned(),
                ));
            }
            raw
        }
    };
    Ok(signature)
}

/// A card sign chain failure, without the wire detail.
fn sign_failure<TE: core::fmt::Display>(_: SignError<TE>) -> BackendFailure {
    BackendFailure::SigningUnavailable("sign chain failed".to_owned())
}

/// Report a refused sign on stderr and pass it through.
fn report_sign_failure(failure: BackendFailure) -> BackendFailure {
    eprintln!("scs: sign failed: {failure}");
    failure
}

/// Sanitize an origin string before printing to a terminal.
#[must_use]
pub fn sanitize_origin(origin: &str) -> String {
    let mut out = String::with_capacity(origin.len().min(MAX_ORIGIN_DISPLAY_CHARACTERS));
    for c in origin.chars() {
        if out.chars().count() >= MAX_ORIGIN_DISPLAY_CHARACTERS {
            out.push_str("...");
            break;
        }
        if c.is_ascii_graphic() || c == ' ' {
            out.push(c);
        } else {
            out.push('?');
        }
    }
    out
}

/// The production PIN prompt: consent lines on stderr, echo-off
/// entry with a bounded timeout.
///
/// # Errors
/// Returns [`PinEntryError`] on timeout, cancellation, or read failure.
pub fn prompt_pin(
    slot: PinSlot,
    origin: Option<&str>,
    digest: &[u8],
    hash_name: &str,
) -> Result<UnvalidatedSecret, PinEntryError> {
    let label = match slot {
        PinSlot::Pin1 => "Basic PIN 1",
        PinSlot::Pin2 => "Signature PIN 2",
    };
    eprintln!("SCS signature request");
    match origin {
        Some(origin) => eprintln!("Origin: {}", sanitize_origin(origin)),
        None => eprintln!("Origin: (none - the request sent no Origin header)"),
    }
    eprintln!("Digest ({hash_name}): {}", grouped_hex(digest));
    prompt_pin_with_timeout(&format!("{label}: "), PROMPT_TIMEOUT)
}

fn prompt_pin_with_timeout(
    prompt: &str,
    timeout: Duration,
) -> Result<UnvalidatedSecret, PinEntryError> {
    let prompt_text = prompt.to_owned();
    let (tx, rx) = std::sync::mpsc::channel();
    let _ = std::thread::spawn(move || {
        let result = crate::cli::util::read_pin_bytes(&prompt_text);
        let _ = tx.send(result);
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(bytes)) => Ok(UnvalidatedSecret::from_owned_bytes(bytes.to_vec())),
        Ok(Err(message)) => {
            eprintln!("scs: {message}");
            Err(PinEntryError {
                status: crate::exit_status::ExitStatus::RuntimeFailure,
            })
        }
        Err(_) => {
            eprintln!("\nscs: PIN entry timed out");
            Err(PinEntryError {
                status: crate::exit_status::ExitStatus::RuntimeFailure,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_ORIGIN_DISPLAY_CHARACTERS, PromptFn, ScsBackend, ScsPromptRateLimiter, sanitize_origin,
    };
    use crate::pin_source::PinEntryError;
    use crate::test_card::{
        ALT_CERTIFICATE, CERTIFICATE, SwappableBackend, SyntheticBackend, SyntheticCard,
        TRIES_BELOW_FLOOR, TRIES_SERVED,
    };
    use crate::test_util::{TestResult, check, check_true};
    use refineid_auth::{PinReferenceScheme, UnvalidatedSecret};
    use refineid_digest::Sha256;
    use refineid_scs::{
        BackendFailure, HashAlg, KeyAlgorithm, SignOperation, SignPurpose, SignRequest,
        SigningBackend,
    };
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const MESSAGE: &[u8] = b"synthetic message";
    const ORIGIN: &str = "https://example.com";
    const SYNTHETIC_PIN: &str = "123456";

    type Prompted = (String, Option<String>, Vec<u8>, String);

    fn answering_prompt() -> (PromptFn, Arc<Mutex<Vec<Prompted>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&calls);
        let prompt: PromptFn = Box::new(
            move |slot, origin: Option<&str>, digest: &[u8], hash_name: &str| {
                if let Ok(mut held) = recorded.lock() {
                    held.push((
                        format!("{slot:?}"),
                        origin.map(str::to_owned),
                        digest.to_vec(),
                        hash_name.to_owned(),
                    ));
                }
                Ok(UnvalidatedSecret::from_owned_bytes(
                    SYNTHETIC_PIN.as_bytes().to_vec(),
                ))
            },
        );
        (prompt, calls)
    }

    fn refusing_prompt() -> PromptFn {
        Box::new(|_, _, _, _| {
            Err(PinEntryError {
                status: crate::exit_status::ExitStatus::RuntimeFailure,
            })
        })
    }

    fn prompts(calls: &Arc<Mutex<Vec<Prompted>>>) -> usize {
        calls.lock().map(|held| held.len()).unwrap_or(usize::MAX)
    }

    fn request() -> SignRequest {
        SignRequest {
            purpose: SignPurpose::Authentication,
            hash: HashAlg::Sha256,
            data: MESSAGE.to_vec(),
            origin: Some(ORIGIN.to_owned()),
            operation: SignOperation::AuthenticationChallenge,
            consent_digest: None,
            expected_leaf_cert_sha256: None,
        }
    }

    #[test]
    fn no_reader_fails_before_the_prompt() -> TestResult {
        let backend = ScsBackend::with_prompt(
            SyntheticBackend {
                readers: Vec::new(),
                card: SyntheticCard::with_tries(TRIES_SERVED)?,
            },
            refusing_prompt(),
        );
        check(
            &SigningBackend::sign(&backend, request()),
            &Err(BackendFailure::SigningUnavailable(
                "no card session".to_owned(),
            )),
            "no session",
        )
    }

    #[test]
    fn retry_floor_refuses_before_the_prompt() -> TestResult {
        let (prompt, calls) = answering_prompt();
        let backend = ScsBackend::with_prompt(
            SyntheticBackend::one_reader(true, SyntheticCard::with_tries(TRIES_BELOW_FLOOR)?),
            prompt,
        );
        check(
            &SigningBackend::sign(&backend, request()),
            &Err(BackendFailure::CredentialRefused(
                "credential retry state refuses the sign".to_owned(),
            )),
            "floor",
        )?;
        check(&prompts(&calls), &0, "prompts")
    }

    #[test]
    fn served_card_prompts_once_then_verifies() -> TestResult {
        let (prompt, calls) = answering_prompt();
        let backend = ScsBackend::with_prompt(
            SyntheticBackend::one_reader(true, SyntheticCard::with_tries(TRIES_SERVED)?),
            prompt,
        );
        check(
            &SigningBackend::sign(&backend, request()),
            &Err(BackendFailure::SigningUnavailable(
                "signature failed local verification".to_owned(),
            )),
            "local verify",
        )?;
        check(&prompts(&calls), &1, "prompts")?;
        let held = calls.lock().map_err(|_| "prompt lock")?;
        let [only] = held.as_slice() else {
            return Err("one prompt".into());
        };
        check(&only.1, &Some(ORIGIN.to_owned()), "origin")?;
        check(&only.3, &"SHA256".to_owned(), "hash name")?;
        check(&only.2, &Sha256::of(MESSAGE).as_bytes().to_vec(), "digest")
    }

    #[test]
    fn cancelled_prompt_refuses() -> TestResult {
        let backend = ScsBackend::with_prompt(
            SyntheticBackend::one_reader(true, SyntheticCard::with_tries(TRIES_SERVED)?),
            refusing_prompt(),
        );
        check(
            &SigningBackend::sign(&backend, request()),
            &Err(BackendFailure::CredentialRefused(
                "PIN entry was cancelled".to_owned(),
            )),
            "cancelled",
        )
    }

    #[test]
    fn unsupported_digest_refuses_before_the_prompt() -> TestResult {
        let (prompt, calls) = answering_prompt();
        let backend = ScsBackend::with_prompt(
            SyntheticBackend::one_reader(true, SyntheticCard::with_tries(TRIES_SERVED)?),
            prompt,
        );
        let request = SignRequest {
            hash: HashAlg::Sha1,
            ..request()
        };
        check(
            &SigningBackend::sign(&backend, request),
            &Err(BackendFailure::SigningUnavailable(
                "unsupported digest".to_owned(),
            )),
            "sha1",
        )?;
        check(&prompts(&calls), &0, "prompts")
    }

    #[test]
    fn chain_and_algorithm_serve_the_card() -> TestResult {
        let backend = ScsBackend::with_prompt(
            SyntheticBackend::one_reader(true, SyntheticCard::with_tries(TRIES_SERVED)?),
            refusing_prompt(),
        );
        check(
            &SigningBackend::certificate_chain(&backend, SignPurpose::Authentication),
            &vec![CERTIFICATE.to_vec()],
            "chain",
        )?;
        check(
            &SigningBackend::key_algorithm(&backend, SignPurpose::Authentication),
            &KeyAlgorithm::Rsa,
            "algorithm",
        )
    }

    #[test]
    fn unactivated_card_cannot_reuse_a_cached_leaf_or_prompt() -> TestResult {
        let (prompt, calls) = answering_prompt();
        let card = SyntheticCard::with_tries(TRIES_SERVED)?;
        let reader = SwappableBackend::new(card.clone());
        let backend = ScsBackend::with_prompt(reader.clone(), prompt);
        let purpose = SignPurpose::Authentication;
        check(
            &backend.certificate_chain(purpose),
            &vec![CERTIFICATE.to_vec()],
            "initial leaf",
        )?;
        let mut factory = card;
        factory.pin2_changed = Some(false);
        reader.swap_card(factory.clone());
        check_true(
            backend.certificate_chain(purpose).is_empty(),
            "cached leaf withheld",
        )?;
        check_true(backend.sign(request()).is_err(), "activation required")?;
        check(&prompts(&calls), &0, "no prompt")?;
        check(
            &factory.credential_or_sign_apdu_count(),
            &0,
            "no credentials",
        )
    }

    #[test]
    fn card_swap_invalidates_leaf_cache() -> TestResult {
        let card_a = SyntheticCard::with_tries(TRIES_SERVED)?;
        let card_b = SyntheticCard::card_b(TRIES_SERVED)?;
        let backend_mock = SwappableBackend::new(card_a);
        let scs_backend = ScsBackend::with_prompt(backend_mock.clone(), refusing_prompt());

        let chain_a = SigningBackend::certificate_chain(&scs_backend, SignPurpose::Authentication);
        check(&chain_a, &vec![CERTIFICATE.to_vec()], "card a chain")?;

        backend_mock.swap_card(card_b);

        let chain_b = SigningBackend::certificate_chain(&scs_backend, SignPurpose::Authentication);
        check(&chain_b, &vec![ALT_CERTIFICATE.to_vec()], "card b chain")?;

        backend_mock.remove_card();

        let chain_empty =
            SigningBackend::certificate_chain(&scs_backend, SignPurpose::Authentication);
        check(
            &chain_empty,
            &Vec::<Vec<u8>>::new(),
            "empty chain on card removal",
        )?;

        let card_a_again = SyntheticCard::with_tries(TRIES_SERVED)?;
        backend_mock.swap_card(card_a_again);
        let chain_a_again =
            SigningBackend::certificate_chain(&scs_backend, SignPurpose::Authentication);
        check(
            &chain_a_again,
            &vec![CERTIFICATE.to_vec()],
            "card a reinserted",
        )
    }

    #[test]
    fn origin_sanitization_removes_dangerous_characters_and_bounds_length() -> TestResult {
        check(
            &sanitize_origin("https://example.com"),
            &"https://example.com".to_owned(),
            "normal origin",
        )?;
        check(
            &sanitize_origin("https://example.com\t\nadmin"),
            &"https://example.com??admin".to_owned(),
            "tabs and newlines",
        )?;
        check(
            &sanitize_origin("https://example.com\u{009B}1A"),
            &"https://example.com?1A".to_owned(),
            "C1 CSI",
        )?;
        check(
            &sanitize_origin("https://example.com\u{202E}txt.exe\u{202C}"),
            &"https://example.com?txt.exe?".to_owned(),
            "bidi overrides",
        )?;
        let long_origin = format!("https://{}.example.com", "a".repeat(120));
        let sanitized = sanitize_origin(&long_origin);
        check_true(
            sanitized.len() <= MAX_ORIGIN_DISPLAY_CHARACTERS + 3,
            "bounded length",
        )?;
        check_true(sanitized.ends_with("..."), "ends with ellipsis")
    }

    #[test]
    fn rate_limiter_enforces_window_cap_and_refusal_cooldown() -> TestResult {
        let limiter =
            ScsPromptRateLimiter::with_bounds(Duration::from_secs(60), 3, Duration::from_secs(10));
        let now = Instant::now();

        check_true(
            limiter
                .check_and_record_prompt(Some("https://a.example"), now)
                .is_ok(),
            "prompt 1",
        )?;
        check_true(
            limiter
                .check_and_record_prompt(Some("https://a.example"), now)
                .is_ok(),
            "prompt 2",
        )?;
        check_true(
            limiter
                .check_and_record_prompt(Some("https://a.example"), now)
                .is_ok(),
            "prompt 3",
        )?;

        let fourth = limiter.check_and_record_prompt(Some("https://a.example"), now);
        check(
            &fourth,
            &Err("too many signature prompts from this origin; wait before retrying"),
            "prompt 4 throttled",
        )?;

        check_true(
            limiter
                .check_and_record_prompt(Some("https://b.example"), now)
                .is_ok(),
            "other origin prompt 1",
        )?;

        limiter.record_refusal(Some("https://b.example"), now);
        let in_cooldown = limiter
            .check_and_record_prompt(Some("https://b.example"), now + Duration::from_secs(5));
        check(
            &in_cooldown,
            &Err("signature prompt is cooling down after a cancelled or refused PIN"),
            "in cooldown",
        )?;

        check_true(
            limiter
                .check_and_record_prompt(Some("https://b.example"), now + Duration::from_secs(11))
                .is_ok(),
            "after cooldown",
        )
    }

    #[test]
    fn wrong_pin_returns_constant_refusal_string() -> TestResult {
        let (prompt, calls) = answering_prompt();
        let card = SyntheticCard::with_wrong_pin(3)?;
        let backend = ScsBackend::with_prompt(SyntheticBackend::one_reader(true, card), prompt);
        let outcome = SigningBackend::sign(&backend, request());
        check(
            &outcome,
            &Err(BackendFailure::CredentialRefused("PIN rejected".to_owned())),
            "constant PIN rejected string",
        )?;
        check(&prompts(&calls), &1, "prompts once")
    }

    #[test]
    fn estonian_qualified_sign_fails_closed_before_prompting() -> TestResult {
        let (prompt, calls) = answering_prompt();
        let card = SyntheticCard::estonian(PinReferenceScheme::Estonian.pin_retry_limit())?;
        let backend =
            ScsBackend::with_prompt(SyntheticBackend::one_reader(true, card.clone()), prompt);
        let mut req = request();
        req.purpose = SignPurpose::Qualified;
        let outcome = SigningBackend::sign(&backend, req);
        check(
            &outcome,
            &Err(BackendFailure::CredentialRefused(
                "Change PIN 2 so you can sign documents.".to_owned(),
            )),
            "Estonian unchanged PIN 2 refused before prompting",
        )?;
        check(&prompts(&calls), &0, "never prompts for PIN2")?;
        check(
            &card.credential_or_sign_apdu_count(),
            &0,
            "zero credential or signing APDUs sent",
        )
    }

    #[test]
    fn estonian_certificate_chain_matches_discovered_leaves_for_each_purpose() -> TestResult {
        let (prompt, _calls) = answering_prompt();
        let card = SyntheticCard::estonian(PinReferenceScheme::Estonian.pin_retry_limit())?;
        let backend = ScsBackend::with_prompt(SyntheticBackend::one_reader(true, card), prompt);
        let auth_chain = backend.certificate_chain(SignPurpose::Authentication);
        let qual_chain = backend.certificate_chain(SignPurpose::Qualified);
        check(&auth_chain.len(), &1, "one auth leaf returned")?;
        check(&qual_chain.len(), &1, "one qualified leaf returned")?;
        check_true(
            auth_chain[0] != qual_chain[0],
            "Estonian auth and qualified chains resolve distinct discovered certificates",
        )
    }
}
