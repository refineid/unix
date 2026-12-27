// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Portable application facade for graphical card-management clients.
//!
//! This module exposes user-goal operations without terminal prompts,
//! command-line parsing, file output, or UI-toolkit dependencies. Native
//! desktop clients supply typed secret values at their secure-input boundary
//! and render the returned reports using their platform conventions.

use std::path::PathBuf;

use refineid_auth::{Pin2, Puk};
use refineid_doc_sign::cades::SigningTime;
use refineid_doc_sign::document::Format;
use refineid_doc_sign::pades::{SignatureMetadata, StampLanguage, VisibleSignature};
use refineid_doc_sign::pin::{CardPin, PinEntryError, PinRole, PinSource};
use refineid_doc_sign::remote::PhoneSignOptions;
use refineid_doc_sign::service::reader::{ReaderSignError, SignOptions};
use refineid_doc_sign::service::{
    DocumentRequest, SignErrorKind, SignOutput, SignReport, SignSlot, SigningBuild,
    TimestampCredentials,
};
use refineid_pace::Can;
use refineid_pcsc::{PcscBackend, PcscError, ReaderBackend as _, ReaderFilter};
use refineid_pkcs15::ChipSerial;
use refineid_rapp_core::ids::{CertificateFingerprint, PairId};

use crate::card_check::{CardCheckError, CardCheckOptions, CardCheckReport};
use crate::card_pin::{
    ActivateOptions, ActivateReport, ActivationCardContext, CardPinError, ChangePinCredentials,
    ChangePinReport, UnblockPinReport, UnblockPinTarget, ensure_serial,
};
use crate::phone_sign::PhoneSignFailure;

/// Single-use [`PinSource`] delivering one validated [`Pin2`] straight into
/// `refineid-doc-sign` without extracting raw bytes.
struct SinglePin2(Option<Pin2>);

impl PinSource for SinglePin2 {
    fn pin(&mut self, role: PinRole) -> Result<CardPin, PinEntryError> {
        match role {
            PinRole::Pin2 => self
                .0
                .take()
                .map(CardPin::Pin2)
                .ok_or(PinEntryError::Cancelled),
            PinRole::Pin1 => Err(PinEntryError::Unavailable),
        }
    }

    fn forget(&mut self) {
        self.0 = None;
    }
}

/// Inputs for one visible qualified PDF signature from the graphical client.
#[derive(Debug)]
pub struct PdfSignOptions {
    /// Existing PDF chosen by the user.
    pub input: PathBuf,
    /// Where the signed document goes; distinct from every original.
    pub output: SignOutput,
    /// Qualified-signature PIN, consumed and zeroized by the sign operation.
    pub pin2: Pin2,
    /// Optional CAN for contactless signing.
    pub can: Option<Can>,
    /// Reader shown in the card-manager view.
    pub reader_filter: Option<String>,
    /// Full serial captured when that view inspected the card.
    pub expected_serial: ChipSerial,
    /// Sole qualified RFC 3161 authority selected in the graphical client.
    pub timestamp_authority: String,
    /// Optional in-memory HTTP Basic credentials for that authority.
    pub timestamp_credentials: Option<TimestampCredentials>,
}

/// Inputs for one qualified `ASiC-E` container signature from the
/// graphical client.
///
/// No visible-signature request: the container carries the files
/// unchanged, so there is no signed revision to draw a mark into.
#[derive(Debug)]
pub struct AsicSignOptions {
    /// Existing document of any type chosen by the user.
    pub input: PathBuf,
    /// Further documents to carry in the same container, covered by
    /// the same signature.
    ///
    /// A set signed together is one signature, one PIN use and one
    /// timestamp over all of them, which is the shape `ASiC-E` exists
    /// for; signing them one at a time would attest each separately.
    pub additional_inputs: Vec<PathBuf>,
    /// Where the signed document goes; distinct from every original.
    pub output: SignOutput,
    /// Qualified-signature PIN, consumed and zeroized by the sign operation.
    pub pin2: Pin2,
    /// Optional CAN for contactless signing.
    pub can: Option<Can>,
    /// Reader shown in the card-manager view.
    pub reader_filter: Option<String>,
    /// Full serial captured when that view inspected the card.
    pub expected_serial: ChipSerial,
    /// Sole qualified RFC 3161 authority selected in the graphical client.
    pub timestamp_authority: String,
    /// Optional in-memory HTTP Basic credentials for that authority.
    pub timestamp_credentials: Option<TimestampCredentials>,
}

/// Lightweight PC/SC reader-presence snapshot used only to detect changes.
///
/// The reader names may include unrelated smart cards. Callers must inspect
/// changed readers before treating any card as a supported FINEID card.
///
/// # Errors
/// Returns the PC/SC context or reader-enumeration failure.
pub fn present_readers() -> Result<Vec<String>, PcscError> {
    let mut readers = PcscBackend
        .enumerate()?
        .into_iter()
        .filter(|reader| reader.card_present)
        .map(|reader| reader.id.as_str().to_owned())
        .collect::<Vec<_>>();
    readers.sort_unstable();
    Ok(readers)
}

/// Inspect every connected FINEID card without network access.
///
/// The report includes certificate-derived identity, card metadata, and PIN
/// retry status. A contactless card opens only with `can`, its card access
/// number; without one its inspection fails with
/// [`CardCheckError::NeedCan`].
///
/// # Errors
/// PC/SC enumeration, reader selection, PACE, or card-read failure.
pub fn inspect_cards(
    reader_filter: Option<String>,
    can: Option<&Can>,
) -> Result<Vec<CardCheckReport>, CardCheckError> {
    let options = CardCheckOptions {
        reader_filter,
        offline: true,
        can,
        crl_file: None,
        save_cert_dir: None,
        now: None,
    };
    crate::card_check::check_all(PcscBackend, &options)
}

/// Produce a qualified `PAdES-LTA` signature carrying the seal that asks
/// the reader to check the document's electronic signature.
///
/// The request is bound to the displayed card serial.
/// The original input is read before the destination is written.
///
/// # Errors
/// Reader/card access, card-swap binding, PIN, document construction,
/// timestamp, revocation-evidence, or output-write failure.
pub fn sign_pdf(options: PdfSignOptions) -> Result<SignReport, ReaderSignError> {
    let PdfSignOptions {
        input,
        output,
        pin2,
        can,
        reader_filter,
        expected_serial,
        timestamp_authority,
        timestamp_credentials,
    } = options;
    if let SignOutput::At(path) = &output
        && *path == input
    {
        return Err(SignErrorKind::SignatureWrite {
            path: path.clone(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "signed PDF destination must differ from the original",
            ),
        }
        .into());
    }
    let visible_signature = Some(VisibleSignature::verification(
        StampLanguage::for_process_locale(),
    ));
    let anchors = crate::signer_anchors::for_card(
        reader_filter.as_deref(),
        refineid_doc_sign::now_date_time(),
    );
    let document = pdf_document_request(
        visible_signature,
        timestamp_authority,
        timestamp_credentials,
        anchors.ders,
        anchors.timestamp_ders,
    );
    sign_qualified(
        input,
        output,
        pin2,
        can,
        reader_filter,
        expected_serial,
        document,
    )
}

/// Sign `input` with the qualified-signature key into `document`,
/// presenting the PIN 2 the holder already entered. The card in the
/// reader must be the one whose `expected_serial` the view displayed.
fn sign_qualified(
    input: PathBuf,
    output: SignOutput,
    pin2: Pin2,
    can: Option<Can>,
    reader_filter: Option<String>,
    expected_serial: ChipSerial,
    document: DocumentRequest,
) -> Result<SignReport, ReaderSignError> {
    crate::doc_sign_http::install();
    let mut pin = SinglePin2(Some(pin2));
    refineid_doc_sign::service::reader::sign(
        &PcscBackend,
        SignOptions {
            input,
            output,
            slot: SignSlot::Qualified,
            save_cert: None,
            reader_filter,
            can,
            expected_serial: Some(expected_serial),
            document: Some(document),
        },
        &mut pin,
    )
}

/// Produce an `ASiC-E` container carrying an `XAdES-B-LTA` signature.
///
/// The `.asice`/`.bdoc` format Estonian `DigiDoc` and other Baltic
/// tooling exchanges (`ETSI EN 319 162-1`, `BDOC 2.1`): the file
/// travels unchanged inside the archive beside a signature that
/// covers it, with a signature timestamp, the collected chain and
/// revocation evidence, and an archive timestamp over them. The
/// original input is read before the destination is written.
///
/// # Errors
/// Reader/card access, PIN, document construction, timestamp,
/// revocation-evidence, or output-write failure.
pub fn sign_asice(options: AsicSignOptions) -> Result<SignReport, ReaderSignError> {
    let AsicSignOptions {
        input,
        additional_inputs,
        output,
        pin2,
        can,
        reader_filter,
        expected_serial,
        timestamp_authority,
        timestamp_credentials,
    } = options;
    if let SignOutput::At(path) = &output
        && (*path == input || additional_inputs.contains(path))
    {
        return Err(SignErrorKind::SignatureWrite {
            path: path.clone(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "signed container destination must differ from every original",
            ),
        }
        .into());
    }
    let anchors = crate::signer_anchors::for_card(
        reader_filter.as_deref(),
        refineid_doc_sign::now_date_time(),
    );
    let document = asice_document_request(
        additional_inputs,
        timestamp_authority,
        timestamp_credentials,
        anchors.ders,
        anchors.timestamp_ders,
    );
    sign_qualified(
        input,
        output,
        pin2,
        can,
        reader_filter,
        expected_serial,
        document,
    )
}

/// One document for the paired phone to sign from the graphical client.
#[derive(Debug)]
pub struct PhoneSignDocument {
    /// Existing document chosen by the user; the first file of a
    /// container.
    pub input: PathBuf,
    /// The container's other files, in order; empty for a PDF.
    pub additional_inputs: Vec<PathBuf>,
    /// Where the signed document goes; distinct from every original.
    pub output: SignOutput,
    /// The signed PDF with its seal, or an `ASiC-E` container.
    pub format: Format,
}

/// Sign every document with the card on the phone of `pair_id`, in one
/// request: the holder enters PIN 2 once, on the phone. No PIN passes
/// through this computer. A PDF is signed as [`sign_pdf`] signs it, any
/// other format as [`sign_asice`] does, a container over the
/// document's input and its additional inputs, each bound to the certificate the
/// phone returns rather than to a displayed serial. Trust anchors come
/// strictly from the verified EU Trusted Lists cache.
///
/// # Errors
/// [`PhoneSignFailure`] when nothing was written; once the phone's
/// signatures verified, each document's own outcome is at its position.
pub fn sign_on_phone(
    pair_id: PairId,
    fingerprint: CertificateFingerprint,
    documents: Vec<PhoneSignDocument>,
    timestamp_authority: &str,
) -> Result<Vec<Result<SignReport, SignErrorKind>>, PhoneSignFailure> {
    let anchors = crate::signer_anchors::for_phone(refineid_doc_sign::now_date_time());
    let documents = documents
        .into_iter()
        .map(|document| PhoneSignOptions {
            input: document.input,
            output: document.output,
            document: if document.format == Format::Pades {
                pdf_document_request(
                    Some(VisibleSignature::verification(
                        StampLanguage::for_process_locale(),
                    )),
                    timestamp_authority.to_owned(),
                    None,
                    anchors.ders.clone(),
                    anchors.timestamp_ders.clone(),
                )
            } else {
                asice_document_request(
                    document.additional_inputs,
                    timestamp_authority.to_owned(),
                    None,
                    anchors.ders.clone(),
                    anchors.timestamp_ders.clone(),
                )
            },
        })
        .collect();
    crate::phone_sign::sign_for_card(pair_id, Some(fingerprint), documents)
}

/// The claimed signing time: now.
fn signing_time_now() -> SigningTime {
    let now = refineid_doc_sign::now_date_time();
    SigningTime {
        year: now.year(),
        month: now.month(),
        day: now.day(),
        hour: now.hour(),
        minute: now.minutes(),
        second: now.seconds(),
    }
}

/// An `ASiC-E` with `XAdES` request at level LTA: the evidence and an
/// `ArchiveTimeStamp` over it, the only level a release build writes.
/// `signer_anchors` and `timestamp_anchors` come strictly from the
/// verified EU Trusted Lists ([`crate::signer_anchors`]).
fn asice_document_request(
    additional_inputs: Vec<PathBuf>,
    timestamp_authority: String,
    timestamp_credentials: Option<TimestampCredentials>,
    signer_anchors: Vec<Vec<u8>>,
    timestamp_anchors: Vec<Vec<u8>>,
) -> DocumentRequest {
    DocumentRequest {
        format: Format::AsicEXades,
        additional_inputs,
        signing_time: signing_time_now(),
        metadata: SignatureMetadata::default(),
        archive: true,
        long_term: true,
        signer_anchors,
        timestamp_anchors,
        timestamp_authorities: vec![timestamp_authority],
        timestamp_credentials,
        build: SigningBuild::THIS,
    }
}

/// A `PAdES` request at level LTA, with `signer_anchors` and
/// `timestamp_anchors` as for [`asice_document_request`].
fn pdf_document_request(
    visible_signature: Option<VisibleSignature>,
    timestamp_authority: String,
    timestamp_credentials: Option<TimestampCredentials>,
    signer_anchors: Vec<Vec<u8>>,
    timestamp_anchors: Vec<Vec<u8>>,
) -> DocumentRequest {
    DocumentRequest {
        format: Format::Pades,
        additional_inputs: Vec::new(),
        signing_time: signing_time_now(),
        metadata: SignatureMetadata {
            visible_signature,
            ..SignatureMetadata::default()
        },
        archive: true,
        long_term: true,
        signer_anchors,
        timestamp_anchors,
        timestamp_authorities: vec![timestamp_authority],
        timestamp_credentials,
        build: SigningBuild::THIS,
    }
}

/// Establish the card context needed by a card-activation screen.
///
/// The returned context identifies the card, reports the expected activation
/// code length, and binds later activation to the same reader and card serial.
///
/// # Errors
/// Reader/card access failure, or a card whose activation scheme is undecided.
pub fn prepare_activation(
    reader_filter: Option<&ReaderFilter>,
) -> Result<ActivationCardContext, CardPinError> {
    crate::card_pin::classify_card_for_activation(&PcscBackend, reader_filter)
}

/// Activate the card represented by `context` using typed, zeroizing secrets.
///
/// # Errors
/// Card swap, policy, PC/SC, PKCS#15, or activation transport failure.
pub fn activate(
    context: ActivationCardContext,
    options: ActivateOptions,
) -> Result<ActivateReport, CardPinError> {
    crate::card_pin::activate(context, options)
}

/// Change PIN1 or PIN2 on the displayed card after opening a fresh card session.
///
/// `expected_serial` must be the full serial captured when the caller displayed
/// the card to the operator. A mismatch is refused before the modify APDU.
///
/// # Errors
/// Reader/card access, card-swap, PIN-policy, or transport failure.
pub fn change_pin(
    expected_serial: &ChipSerial,
    reader_filter: Option<&ReaderFilter>,
    credentials: ChangePinCredentials,
) -> Result<ChangePinReport, CardPinError> {
    let session = crate::card_pin::establish_card_session(&PcscBackend, reader_filter)?;
    ensure_serial(expected_serial, &session.bound_serial)?;
    crate::card_pin::change_pin(
        &PcscBackend,
        session.into_pin_management_context(),
        credentials,
    )
}

/// Unblock PIN1 or PIN2 on the displayed card with the typed PUK.
///
/// `expected_serial` is checked before the PUK-bearing modify APDU.
///
/// # Errors
/// Reader/card access, card-swap, PIN-policy, or transport failure.
pub fn unblock_pin(
    expected_serial: &ChipSerial,
    reader_filter: Option<&ReaderFilter>,
    puk: Puk,
    new_pin: UnblockPinTarget,
) -> Result<UnblockPinReport, CardPinError> {
    let session = crate::card_pin::establish_card_session(&PcscBackend, reader_filter)?;
    ensure_serial(expected_serial, &session.bound_serial)?;
    crate::card_pin::unblock_pin(
        &PcscBackend,
        session.into_pin_management_context(),
        puk,
        new_pin,
    )
}

#[cfg(test)]
mod tests {
    use refineid_doc_sign::pades::{StampLanguage, VisibleSignature};
    use refineid_pkcs15::ChipSerial;

    use super::{SigningBuild, asice_document_request, ensure_serial, pdf_document_request};

    /// A synthetic anchor DER: the request carries it as given.
    const ANCHOR: &[u8] = b"synthetic-anchor-der";
    /// A synthetic TSA anchor DER.
    const TSA_ANCHOR: &[u8] = b"synthetic-tsa-anchor-der";

    #[test]
    fn a_release_build_signs_by_the_release_rule() {
        let request = asice_document_request(
            Vec::new(),
            "https://timestamp.sectigo.com/qualified".to_owned(),
            None,
            vec![ANCHOR.to_vec()],
            vec![TSA_ANCHOR.to_vec()],
        );
        #[cfg(debug_assertions)]
        assert_eq!(request.build, SigningBuild::Development);
        #[cfg(not(debug_assertions))]
        assert_eq!(request.build, SigningBuild::Release);
    }

    #[test]
    fn displayed_serial_mismatch_is_refused() {
        let displayed = ChipSerial::new("displayed-card".to_owned());
        let live = ChipSerial::new("replacement-card".to_owned());
        assert!(ensure_serial(&displayed, &live).is_err());
    }

    #[test]
    fn displayed_serial_match_is_accepted() {
        let serial = ChipSerial::new("same-card".to_owned());
        assert!(ensure_serial(&serial, &serial).is_ok());
    }

    #[test]
    fn graphical_pdf_signing_requests_qualified_lta() {
        let request = pdf_document_request(
            Some(VisibleSignature::verification(StampLanguage::English)),
            "https://timestamp.sectigo.com/qualified".to_owned(),
            None,
            vec![ANCHOR.to_vec()],
            vec![TSA_ANCHOR.to_vec()],
        );
        assert_eq!(request.format, refineid_doc_sign::document::Format::Pades);
        assert!(request.archive);
        assert!(request.long_term);
        assert_eq!(request.signer_anchors, [ANCHOR.to_vec()]);
        assert_eq!(request.timestamp_anchors, [TSA_ANCHOR.to_vec()]);
        assert_eq!(request.build, SigningBuild::THIS);
        assert_eq!(
            request.timestamp_authorities,
            ["https://timestamp.sectigo.com/qualified"]
        );
        assert_eq!(
            request.metadata.visible_signature,
            Some(VisibleSignature::verification(StampLanguage::English))
        );
    }

    #[test]
    fn no_visible_signature_is_requested_without_one() {
        let request = pdf_document_request(
            None,
            "https://timestamp.sectigo.com/qualified".to_owned(),
            None,
            Vec::new(),
            Vec::new(),
        );
        assert!(request.metadata.visible_signature.is_none());
    }
}
