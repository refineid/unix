// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Typed data models for GUI state and user intentions.

use core::fmt;
use std::path::PathBuf;

use refineid_auth::{
    CardPinLengths, PinChangeRecord, PinReferenceScheme, PinSlot, PinStatus, UnvalidatedSecret,
    check_retry_floor_with_scheme,
};
use refineid_card_ops::{ActivationCardContext, PinActivation, PinManageSlot};
use refineid_client::card_check::CardCheckReport;
use refineid_cms::identity::{CommonName, holder_line};
use refineid_doc_sign::document::Format;
use refineid_pace::{Can, CanError, UnvalidatedCan};
use refineid_pkcs15::{CertSlot, ChipSerial};
use refineid_rapp_core::ids::{CertificateFingerprint, PairId};
use refineid_rapp_core::profiles::ProfileName;
use refineid_rapp_core::remote::PairSummary;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Secret credential bytes crossing from a GUI toolkit widget into the
/// controller.
///
/// Non-`Clone`, non-`Copy`, zeroized on drop, and redacted in `Debug` so
/// accidental logging of a [`UserIntent`] can never reveal PIN, PUK, or
/// activation digits.
#[derive(ZeroizeOnDrop)]
pub struct GuiSecret(Zeroizing<Vec<u8>>);

impl GuiSecret {
    /// Take ownership of raw bytes captured from a secure GUI input widget.
    #[must_use]
    pub fn from_owned_bytes(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Borrow the raw bytes for pre-submit policy checks inside the controller.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consume into an owned byte buffer (caller retains zeroization discipline).
    pub(crate) fn into_owned_bytes(mut self) -> Vec<u8> {
        core::mem::take(&mut *self.0)
    }

    /// Consume into an [`UnvalidatedSecret`] for single-use reconstruction.
    pub(crate) fn into_unvalidated(self) -> UnvalidatedSecret {
        UnvalidatedSecret::from_owned_bytes(self.into_owned_bytes())
    }

    /// Build a fresh [`UnvalidatedSecret`] for one document in a multi-PDF batch.
    pub(crate) fn to_unvalidated(&self) -> UnvalidatedSecret {
        UnvalidatedSecret::from_owned_bytes(self.0.to_vec())
    }
}

impl fmt::Debug for GuiSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GuiSecret([redacted])")
    }
}

/// Validated 6-digit Card Access Number held in zeroizing memory for the
/// duration of one contactless card presence, so the controller can supply a
/// fresh [`Can`] to inspection and each batch signing session and wipe it as
/// soon as the card leaves.
#[derive(ZeroizeOnDrop)]
pub struct GuiCan(Zeroizing<String>);

impl GuiCan {
    /// Validate `digits` through [`Can::reconstruct`] and take ownership in
    /// zeroizing storage.
    ///
    /// # Errors
    /// Returns [`CanError`] if `digits` is not a valid 6-digit CAN.
    pub fn new(digits: Zeroizing<String>) -> Result<Self, CanError> {
        let _verified: Can = Can::reconstruct(UnvalidatedCan::from_owned_text((*digits).clone()))?;
        Ok(Self(digits))
    }

    /// Reconstruct a fresh [`Can`] for one PC/SC session.
    ///
    /// # Errors
    /// Returns [`CanError`] only if the internal invariant were ever violated.
    pub(crate) fn to_can(&self) -> Result<Can, CanError> {
        Can::reconstruct(UnvalidatedCan::from_owned_text((*self.0).clone()))
    }

    /// Snapshot the zeroizing CAN string so a background signing thread can
    /// release the controller lock before talking to PC/SC.
    pub(crate) fn duplicate_for_session(&self) -> Self {
        Self(Zeroizing::new((*self.0).clone()))
    }
}

impl fmt::Debug for GuiCan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GuiCan([redacted])")
    }
}

/// Where a managed card is read: a reader attached to this computer, or
/// a paired phone over RAPP.
///
/// Only a local card is inspected by this program. A phone's card is
/// listed from the certificate read through the phone and held in
/// memory, its PINs are handled on the phone, and no PIN action applies
/// to it here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardSource {
    /// A card in a PC/SC reader attached to this computer.
    Local,
    /// The pairing and authentication leaf that supplied the displayed identity.
    Phone {
        /// The paired device selected in the card list.
        pair_id: PairId,
        /// The exact authentication certificate read from that pairing.
        fingerprint: CertificateFingerprint,
    },
}

/// A managed smart card detected on the local host or via a remote RAPP pair.
#[derive(Clone, Debug)]
pub struct ManagedCard {
    /// Where the card is read.
    pub source: CardSource,
    /// Authentication certificate subject Common Name, when read.
    pub subject_cn: Option<CommonName>,
    /// Full inspection report.
    pub report: CardCheckReport,
    /// Factory activation context for cards that require initial activation.
    pub activation_context: Option<ActivationCardContext>,
}

/// One activation state each for authentication and signing.
const ACTIVATION_PIN_COUNT: usize = 2;

/// Minimum character length for a trailing identity token (FINEID SATU/PEUIN
/// or Estonian personal code) stripped from a certificate common name.
const MIN_IDENTIFIER_LEN: usize = 6;
/// Maximum character length for a trailing identity token stripped from CN.
const MAX_IDENTIFIER_LEN: usize = 20;

fn is_identifier_token(token: &str) -> bool {
    let len = token.chars().count();
    (MIN_IDENTIFIER_LEN..=MAX_IDENTIFIER_LEN).contains(&len)
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && token.bytes().any(|b| b.is_ascii_digit())
}

fn matches_subject_identifier(peuin: Option<&str>, segment: &str) -> bool {
    let Some(id) = peuin else {
        return false;
    };
    if segment == id {
        return true;
    }
    id.strip_suffix(segment)
        .is_some_and(|prefix| prefix.ends_with('-'))
}

/// The common name without any trailing identifier.
///
/// FINEID citizen certificates format CN as `Surname GivenNames <PEUIN>`,
/// while Estonian eID certificates format CN as
/// `SURNAME,GIVEN NAMES,<personal-code>`. Both forms drop the trailing
/// identifier and join remaining name segments with single spaces, matching
/// macOS `DistinguishedName.cleanedCommonName`.
fn holder_name(common_name: &str, peuin: Option<&str>) -> String {
    let trimmed = common_name.trim();
    if trimmed.contains(',') {
        let segments: Vec<&str> = trimmed
            .split(',')
            .map(str::trim)
            .filter(|segment| !segment.is_empty())
            .collect();
        if segments.len() > 1
            && let Some(last) = segments.last()
            && (matches_subject_identifier(peuin, last) || is_identifier_token(last))
        {
            return segments[..segments.len() - 1].join(" ");
        }
    }
    if let Some(stripped) = peuin
        .and_then(|id| trimmed.strip_suffix(id))
        .and_then(|rest| rest.strip_suffix(' '))
    {
        return stripped.trim_end().to_owned();
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() > 1
        && let Some(last) = parts.last()
        && is_identifier_token(last)
    {
        return parts[..parts.len() - 1].join(" ");
    }
    trimmed.to_owned()
}

const fn pin_change_record(flag: Option<bool>) -> PinChangeRecord {
    match flag {
        Some(true) => PinChangeRecord::Changed,
        Some(false) => PinChangeRecord::Unchanged,
        None => PinChangeRecord::Unreadable,
    }
}

impl ManagedCard {
    /// Person name string.
    #[must_use]
    pub fn person_name(&self) -> String {
        self.report.identity.person_string()
    }

    /// The cardholder line: the certificate subject's common name
    /// without the identifier it ends with, or the person string when
    /// the certificate was not read, followed by the organization when
    /// the subject names one, as an organization card's does.
    #[must_use]
    pub fn display_name(&self) -> String {
        let subject = &self.report.identity.subject;
        let auth_cn = self.subject_cn.as_ref().or_else(|| {
            self.report
                .certs
                .iter()
                .find(|c| c.slot == CertSlot::Authentication)
                .and_then(|c| c.subject_cn.as_ref())
        });
        let name = auth_cn.map_or_else(
            || self.person_name(),
            |cn| holder_name(cn.as_str(), subject.peuin.as_ref().map(AsRef::as_ref)),
        );
        holder_line(name, subject.organization.as_ref())
    }

    /// Whether a change with the current PIN passes the retry floor for
    /// `slot`: within the card profile's safe retry counts, or already
    /// verified (never locked or exhausted).
    #[must_use]
    pub fn pin_change_available(&self, slot: PinSlot, status: Option<&PinStatus>) -> bool {
        let scheme = self.report.pin_reference_scheme;
        status.is_some_and(|&status| {
            !matches!(status, PinStatus::Locked)
                && !matches!(status, PinStatus::Remaining(retries) if retries.is_exhausted())
                && check_retry_floor_with_scheme(slot.into(), status, scheme).is_ok()
        })
    }

    /// Whether the card requires changing its initial Signature PIN 2 before
    /// document signing is allowed (EstEID 2025 `DF 2F == 00`).
    #[must_use]
    pub const fn pin2_requires_change_before_signing(&self) -> bool {
        self.report.pin2_requires_change_before_signing()
    }

    /// Each PIN's activation verdict ([`PinActivation::judge`]), PIN 1 then
    /// PIN 2, under the card's FINEID activation scheme. Estonian eID cards
    /// (and cards without a decided activation scheme) never await factory
    /// activation.
    #[must_use]
    pub fn pin_activation(&self) -> [PinActivation; ACTIVATION_PIN_COUNT] {
        if self.report.pin_reference_scheme == PinReferenceScheme::Estonian {
            return [PinActivation::Activated, PinActivation::Activated];
        }
        let Some(scheme) = self.activation_context.as_ref().and_then(|ctx| ctx.scheme) else {
            return [PinActivation::Activated, PinActivation::Activated];
        };
        let report = &self.report;
        [
            PinActivation::judge(scheme, pin_change_record(report.pin1_changed), report.pin1),
            PinActivation::judge(scheme, pin_change_record(report.pin2_changed), report.pin2),
        ]
    }

    /// Whether factory activation is available: the activation sets
    /// both PINs, so both must await it.
    #[must_use]
    pub fn activation_available(&self) -> bool {
        self.activation_context
            .as_ref()
            .and_then(|ctx| ctx.scheme)
            .is_some()
            && self
                .pin_activation()
                .iter()
                .all(|&verdict| verdict == PinActivation::AwaitsActivation)
    }

    /// Whether the card answers the organization reference numbering
    /// (FINEID S4-2 v4.0 §4.2).
    #[must_use]
    pub fn is_organization_card(&self) -> bool {
        self.report.pin_reference_scheme == PinReferenceScheme::Organizational
    }
}

impl UiState {
    /// Whether the paired phone's card signs: the card in use is the
    /// phone's, which it is only while no reader here holds a card, and
    /// the pairing grants document signing. The
    /// signing then takes PIN 2 on the phone: a driver shows no PIN 2
    /// field and sends [`UserIntent::SignDocuments`] with `pin2: None`.
    #[must_use]
    pub fn phone_signs(&self) -> bool {
        self.selected_card.is_some() && !self.selected_card_is_local && self.signature_supported
    }
}

/// Supported signing output formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignFormat {
    /// PAdES signature embedded in each PDF.
    Pades,
    /// One ASiC-E container over every document.
    AsicE,
}

impl SignFormat {
    /// Whether `document` can carry its own signature: a PDF.
    #[must_use]
    pub fn is_pdf(document: &std::path::Path) -> bool {
        document
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case(PDF_EXTENSION))
    }

    /// The format every one of `documents` can take: each PDF signed in
    /// itself when all are PDFs, one container otherwise.
    #[must_use]
    pub fn shared(documents: &[PathBuf]) -> Self {
        if documents.iter().all(|document| Self::is_pdf(document)) {
            Self::Pades
        } else {
            Self::AsicE
        }
    }
}

/// The file extension of a PDF.
const PDF_EXTENSION: &str = "pdf";

impl From<SignFormat> for Format {
    fn from(f: SignFormat) -> Self {
        match f {
            SignFormat::Pades => Self::Pades,
            SignFormat::AsicE => Self::AsicEXades,
        }
    }
}

/// A pairing ceremony under way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RappPairingState {
    /// The typed pairing code, in two-character clusters ("7K X4 M9").
    pub code: String,
}

/// What the card readers attached to this computer report.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ReaderPresence {
    /// No reader is attached.
    #[default]
    NoReader,
    /// Readers are attached and none holds a card.
    Empty,
    /// A reader holds a card.
    Card,
}

impl ReaderPresence {
    /// The presence a PC/SC presence signature reports: each reader's
    /// name and whether it holds a card.
    #[must_use]
    pub fn from_signature(signature: &[(String, bool)]) -> Self {
        if signature.iter().any(|(_, present)| *present) {
            Self::Card
        } else if signature.is_empty() {
            Self::NoReader
        } else {
            Self::Empty
        }
    }
}

/// A contactless card whose application opens only with its card
/// access number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanRequest {
    /// No number has been tried for the card yet.
    Needed,
    /// The card refused the number last typed.
    Refused,
}

/// The paired phone, as its stored pairing describes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedPhone {
    /// The pair identifier.
    pub pair_id: PairId,
    /// The name the phone is listed under.
    pub name: String,
    /// The platform the phone introduced itself with.
    pub platform: String,
    /// Whether the pairing grants document signing: the phone's card
    /// signs, and PIN 2 is typed on the phone.
    pub signs_documents: bool,
}

impl PairedPhone {
    /// The phone of a pairing that can open a session; `None` for a
    /// pairing that cannot.
    #[must_use]
    pub fn from_summary(summary: &PairSummary) -> Option<Self> {
        summary.usable().then(|| Self {
            pair_id: summary.pair_id,
            name: summary.peer_display_name.clone(),
            platform: summary.peer_platform.clone(),
            signs_documents: summary
                .granted_profiles
                .contains(&ProfileName::DocumentSigning),
        })
    }
}

/// An immutable snapshot of the user interface state.
#[derive(Clone, Debug)]
pub struct UiState {
    /// Application window title.
    pub window_title: String,
    /// Top-level informational or error status message.
    pub status_message: String,
    /// True if an asynchronous card inspection, PIN operation, or sign job is running.
    pub busy: bool,
    /// True specifically while a document signing job is in flight.
    pub signing: bool,
    /// List of detected smart cards.
    pub cards: Vec<ManagedCard>,
    /// Index of currently selected card.
    pub selected_card: Option<usize>,
    /// Serial number of selected card.
    pub card_serial: Option<ChipSerial>,
    /// Whether PIN1 has been changed from its factory value.
    pub pin1_changed: Option<bool>,
    /// Whether PIN2 has been changed from its factory value.
    pub pin2_changed: Option<bool>,

    /// Authentication PIN1 status.
    pub pin1_status: Option<PinStatus>,
    /// Qualified signature PIN2 status.
    pub pin2_status: Option<PinStatus>,
    /// Unblocking code PUK status.
    pub puk_status: Option<PinStatus>,
    /// Whether changing PIN1 is allowed.
    pub pin1_change_available: bool,
    /// Whether changing PIN2 is allowed.
    pub pin2_change_available: bool,
    /// Whether factory activation is available.
    pub activation_available: bool,
    /// Whether unblocking uses an activation PIN.
    pub unblock_uses_activation_code: bool,
    /// Whether the selected card is an organization card (FINEID S4-2
    /// v4.0 §4.2 reference numbering).
    pub organization_card: bool,
    /// Whether the card model supports digital signatures.
    pub signature_supported: bool,
    /// Whether the selected local card requires changing its initial
    /// Signature PIN 2 before document signing is allowed (EstEID 2025).
    pub pin2_requires_change_before_signing: bool,
    /// The PIN and PUK lengths the card in a reader here accepts where
    /// PINs are set, read in its activation session; `None` when they
    /// were not read, and the FINEID bounds apply.
    pub pin_lengths: Option<CardPinLengths>,

    /// Whether a card in a reader attached to this computer was read.
    /// A local card overrides the paired phone.
    pub has_local_card: bool,
    /// Whether the currently selected card is hosted on a local PC/SC reader.
    /// When false (a phone over RAPP), its PINs are handled on the phone.
    pub selected_card_is_local: bool,
    /// What the attached readers report, before any card is read.
    pub reader: ReaderPresence,
    /// A contactless card in a reader asks for its card access number.
    pub can_request: Option<CanRequest>,
    /// A reader holds a card that the inspection, repeated while the
    /// card settled, did not read.
    pub card_unread: bool,

    /// PDF documents queued for signature.
    pub pdf_documents: Vec<PathBuf>,
    /// Active signature format.
    pub sign_format: SignFormat,
    /// Monotonic revision incremented on every document-queue or format change,
    /// binding modal PIN 2 prompts to the exact batch and format shown.
    pub batch_revision: u64,
    /// Outcome of the last signing operation.
    pub sign_result: Option<String>,

    /// Active RAPP phone pairing state.
    pub pairing: Option<RappPairingState>,
    /// The paired phone, while one is paired.
    pub phone: Option<PairedPhone>,
    /// Whether remote use is on: a phone is paired, or the user turned
    /// it on to pair one.
    pub remote_use: bool,
    /// The paired phone reports no card in the card reader attached to it.
    pub phone_reader_empty: bool,
    /// The name of the phone that said it forgot this computer, until a
    /// phone is paired again.
    pub phone_that_forgot: Option<String>,
}

impl Default for UiState {
    fn default() -> Self {
        Self {
            window_title: format!("RefineID {}", refineid_client::VERSION),
            status_message: String::new(),
            busy: false,
            signing: false,
            cards: Vec::new(),
            selected_card: None,
            card_serial: None,
            pin1_changed: None,
            pin2_changed: None,
            pin1_status: None,
            pin2_status: None,
            puk_status: None,
            pin1_change_available: false,
            pin2_change_available: false,
            activation_available: false,
            unblock_uses_activation_code: false,
            organization_card: false,
            signature_supported: false,
            pin2_requires_change_before_signing: false,
            pin_lengths: None,
            has_local_card: false,
            selected_card_is_local: false,
            reader: ReaderPresence::NoReader,
            can_request: None,
            card_unread: false,
            pdf_documents: Vec::new(),
            sign_format: SignFormat::Pades,
            batch_revision: 0,
            sign_result: None,
            pairing: None,
            phone: None,
            remote_use: false,
            phone_reader_empty: false,
            phone_that_forgot: None,
        }
    }
}

/// High-level user actions dispatched from the presentation driver to the controller.
#[derive(Debug)]
pub enum UserIntent {
    /// Factory activation for new cards.
    ActivateCard {
        /// Activation PIN bytes.
        activation_code: GuiSecret,
        /// New PIN1 bytes.
        new_pin1: GuiSecret,
        /// New PIN2 bytes.
        new_pin2: GuiSecret,
        /// Serial of the local card shown when activation was entered.
        expected_serial: Option<ChipSerial>,
    },
    /// Change an existing PIN.
    ChangePin {
        /// Target slot (PIN1 or PIN2).
        slot: PinManageSlot,
        /// Current PIN bytes.
        current_pin: GuiSecret,
        /// New PIN bytes.
        new_pin: GuiSecret,
        /// Serial of the local card shown when the form was filled in.
        expected_serial: Option<ChipSerial>,
    },
    /// Reactivate a locked PIN using the PUK.
    ReactivatePin {
        /// Target slot (PIN1 or PIN2).
        slot: PinManageSlot,
        /// Unblocking PUK bytes.
        puk: GuiSecret,
        /// New PIN bytes.
        new_pin: GuiSecret,
        /// Serial of the local card shown when the form was filled in.
        expected_serial: Option<ChipSerial>,
    },
    /// Open the contactless card in the reader with its card access number.
    EnterCan(GuiCan),
    /// Add documents to the signing queue.
    AddDocuments(Vec<PathBuf>),
    /// Take one document out of the signing queue.
    RemoveDocument(PathBuf),
    /// Clear the signing queue.
    ClearDocuments,
    /// Set signing format (PAdES or ASiC-E).
    SetSignFormat(SignFormat),
    /// Sign all queued documents.
    SignDocuments {
        /// Qualified signature PIN2 bytes for a card in a reader here;
        /// `None` when the paired phone signs, which takes PIN 2 on its
        /// own screen.
        pin2: Option<GuiSecret>,
        /// Chip serial of the local card for which the user opened the
        /// modal PIN 2 prompt; verified before touching PC/SC so a card swap
        /// while the prompt is open cannot present Card A's PIN to Card B.
        expected_serial: Option<ChipSerial>,
        /// Document-queue and format revision captured when the modal PIN 2
        /// prompt opened; verified before signing so a queue or format change
        /// while open cannot sign a different batch.
        expected_batch_revision: Option<u64>,
    },
    /// Pair with the phone showing this code.
    StartPairing {
        /// The code as the user typed it.
        code: String,
    },
    /// Turn remote use on or off. Off forgets the paired phone.
    SetRemoteUse(bool),
    /// Acknowledge and clear the current status/error outcome banner.
    AcknowledgeStatus,
}

#[cfg(test)]
mod tests {
    use super::*;

    use refineid_rapp_core::store::PairingState;

    /// A synthetic pair identifier.
    const PAIR_ID: PairId = PairId::from_array(*b"synthetic-pair-1");

    fn summary(state: PairingState) -> PairSummary {
        PairSummary {
            pair_id: PAIR_ID,
            peer_display_name: "Alpha Phone".to_owned(),
            peer_platform: "Android".to_owned(),
            granted_profiles: Vec::new(),
            state,
        }
    }

    #[test]
    fn the_holder_name_drops_the_identifier_the_common_name_ends_with() {
        assert_eq!(
            holder_name("Tormanen Paivi 12345678N", Some("12345678N")),
            "Tormanen Paivi"
        );
        assert_eq!(
            holder_name("Tormanen Paivi 12345678N", None),
            "Tormanen Paivi"
        );
        assert_eq!(
            holder_name("Tormanen Paivi", Some("12345678N")),
            "Tormanen Paivi"
        );
        assert_eq!(holder_name("12345678N", Some("12345678N")), "12345678N");
        assert_eq!(
            holder_name("SAMPLE,JANE DOE,38001010001", Some("PNOEE-38001010001")),
            "SAMPLE JANE DOE"
        );
        assert_eq!(
            holder_name("SAMPLE,JANE DOE,38001010001", None),
            "SAMPLE JANE DOE"
        );
        // Comma-containing FINEID CN must drop only the trailing ID token, not the given name.
        assert_eq!(
            holder_name("Smith-Jones, Anna 123456789X", Some("123456789X")),
            "Smith-Jones, Anna"
        );
    }

    #[test]
    fn the_readers_report_no_reader_an_empty_reader_or_a_card() {
        assert_eq!(
            ReaderPresence::from_signature(&[]),
            ReaderPresence::NoReader
        );
        let empty = vec![("Synthetic Card Reader".to_owned(), false)];
        assert_eq!(
            ReaderPresence::from_signature(&empty),
            ReaderPresence::Empty
        );
        let card = vec![
            ("Synthetic Card Reader".to_owned(), false),
            ("Second Synthetic Card Reader".to_owned(), true),
        ];
        assert_eq!(ReaderPresence::from_signature(&card), ReaderPresence::Card);
    }

    #[test]
    fn a_pile_with_anything_but_pdfs_is_a_package() {
        let pdfs = vec![
            PathBuf::from("/documents/a.pdf"),
            PathBuf::from("/documents/B.PDF"),
        ];
        assert_eq!(SignFormat::shared(&pdfs), SignFormat::Pades);
        let mixed = vec![
            PathBuf::from("/documents/a.pdf"),
            PathBuf::from("/documents/notes.txt"),
        ];
        assert_eq!(SignFormat::shared(&mixed), SignFormat::AsicE);
        assert_eq!(SignFormat::shared(&[]), SignFormat::Pades);
    }

    #[test]
    fn only_a_usable_pairing_is_a_phone() {
        let phone =
            PairedPhone::from_summary(&summary(PairingState::PairedDisconnected)).expect("phone");
        assert_eq!(phone.name, "Alpha Phone");
        assert!(PairedPhone::from_summary(&summary(PairingState::StorageConfirming)).is_none());
    }
}
