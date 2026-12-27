// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Document signing with the paired phone's card over RAPP.
//!
//! All RAPP signing-batch translation, certificate/signature unpacking, and
//! refusal classification live in [`refineid_rapp_core::phone_sign`]; this
//! module supplies the Unix `RemoteReader` session link ([`PairedPhoneLink`]),
//! local-card precedence check, and CLI [`ExitStatus`] mapping.

use core::fmt;
use std::time::Duration;

use refineid_doc_sign::remote::{PhoneDocumentOutcome, PhoneRefusal, PhoneSignOptions};
use refineid_doc_sign::service::SignErrorKind;
use refineid_pcsc::ReaderBackend as _;
use refineid_rapp_core::ids::{CertificateFingerprint, PairId};
use refineid_rapp_core::operations::{CardOperation, CardOperationResult, CertificateKind};
pub use refineid_rapp_core::phone_sign::{PhoneLink, PhoneSigner, SigningSource};
use refineid_rapp_core::phone_sign::{
    choose_source as core_choose_source, refusal_of_admission, refusal_of_outcome, sign_with_link,
};
use refineid_rapp_core::profiles::ProfileName;
use refineid_rapp_core::remote::{PairSummary, RemoteError, RemoteReader, RemoteSession};

use crate::exit_status::ExitStatus;

/// How long the signer browses for the paired phone and waits for its
/// card, as `phone auth` does.
const DISCOVERY_TIMEOUT: Duration = refineid_rapp_core::remote::PHONE_DISCOVERY_TIMEOUT;

/// The source for a signing: a reader while any reader holds a card,
/// else the paired phone when its pairing is usable and grants
/// document signing, else the reader path.
#[must_use]
pub fn choose_source(card_in_reader: bool, phone: Option<&PairSummary>) -> SigningSource {
    let signing_phone = phone
        .filter(|phone| {
            phone.usable()
                && phone
                    .granted_profiles
                    .contains(&ProfileName::DocumentSigning)
        })
        .map(|phone| phone.pair_id);
    core_choose_source(card_in_reader, signing_phone)
}

/// Whether any reader attached to this computer holds a card. A reader
/// service that cannot be reached holds none.
#[must_use]
pub fn card_in_a_reader() -> bool {
    refineid_pcsc::PcscBackend
        .enumerate()
        .is_ok_and(|readers| readers.iter().any(|reader| reader.card_present))
}

/// The paired phone, as the pairing store records it.
#[must_use]
pub fn paired_phone() -> Option<PairSummary> {
    RemoteReader::open_local().ok()?.phone()
}

/// The source for a signing on this computer now, by [`choose_source`].
#[must_use]
pub fn current_source() -> SigningSource {
    choose_source(card_in_a_reader(), paired_phone().as_ref())
}

/// The paired phone over its session: opened on the first operation,
/// held for the next, closed on drop. The pairing's lock is held with
/// the session, so one program on this computer holds the phone.
#[derive(Debug)]
pub struct PairedPhoneLink {
    /// The pairing store and requester.
    reader: RemoteReader,
    /// The pairing the session serves.
    pair_id: PairId,
    /// The authentication leaf displayed before this session opened, if any.
    displayed: Option<CertificateFingerprint>,
    /// The session, once opened.
    session: Option<RemoteSession>,
}

impl PairedPhoneLink {
    /// The link to the phone of `pair_id`.
    ///
    /// # Errors
    /// [`RemoteError::Store`] when the pairing store cannot be opened.
    pub fn open(pair_id: PairId) -> Result<Self, RemoteError> {
        Ok(Self {
            reader: RemoteReader::open_local()?,
            pair_id,
            displayed: None,
            session: None,
        })
    }
}

fn check_displayed_card(
    displayed: Option<CertificateFingerprint>,
    live: Option<CertificateFingerprint>,
) -> Result<(), RemoteError> {
    if displayed.is_some() && live != displayed {
        return Err(RemoteError::CardChanged);
    }
    Ok(())
}

impl PhoneLink for PairedPhoneLink {
    type Error = RemoteError;

    fn run(&mut self, operation: &CardOperation) -> Result<CardOperationResult, RemoteError> {
        let session = match &mut self.session {
            Some(session) => session,
            None => self.session.insert(
                self.reader
                    .open_session(Some(self.pair_id), DISCOVERY_TIMEOUT)?,
            ),
        };
        check_displayed_card(self.displayed, session.card_fingerprint())?;
        match operation {
            CardOperation::ReadCertificate {
                kind: CertificateKind::Signature,
            } => self.reader.read_document_certificate(session),
            _ => self.reader.execute_on(session, operation),
        }
    }

    fn classify_refusal(error: &RemoteError) -> PhoneRefusal {
        refusal_of(error)
    }
}

impl Drop for PairedPhoneLink {
    fn drop(&mut self) {
        if let Some(session) = self.session.take() {
            self.reader.close_session(session);
        }
    }
}

/// The refusal a Unix [`RemoteError`] stands for.
#[must_use]
pub fn refusal_of(error: &RemoteError) -> PhoneRefusal {
    match error {
        RemoteError::Outcome(outcome) => refusal_of_outcome(outcome),
        RemoteError::Admission(admission) => refusal_of_admission(admission),
        RemoteError::CardAbsent(_) | RemoteError::CardChanged => PhoneRefusal::CardUnavailable,
        RemoteError::Store(_)
        | RemoteError::NotPaired
        | RemoteError::NotFound
        | RemoteError::Withdrawn
        | RemoteError::RevokedByPhone
        | RemoteError::RandomUnavailable
        | RemoteError::Pairing(_)
        | RemoteError::Session(_)
        | RemoteError::Busy => PhoneRefusal::Unreachable,
    }
}

/// A signing on the phone that wrote nothing, wrapping core's
/// [`refineid_rapp_core::phone_sign::PhoneSignFailure`] with Unix CLI display
/// and exit-status rules.
#[derive(Debug)]
pub struct PhoneSignFailure {
    /// Core signing failure carrying [`SignErrorKind`] and optional [`RemoteError`].
    inner: refineid_rapp_core::phone_sign::PhoneSignFailure<RemoteError>,
}

impl PhoneSignFailure {
    /// What the signing flow refused.
    #[must_use]
    pub const fn kind(&self) -> &SignErrorKind {
        &self.inner.kind
    }

    /// The exit status the failure earns: a retry floor is a credential
    /// refusal, as on a local card.
    #[must_use]
    pub const fn exit_status(&self) -> ExitStatus {
        if self.inner.is_retry_floor() {
            ExitStatus::CardCredentialRejected
        } else {
            ExitStatus::RuntimeFailure
        }
    }
}

impl fmt::Display for PhoneSignFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = self.inner.format_message(|cause| {
            if reader_tells(cause) {
                Some(cause.to_string())
            } else if matches!(cause, RemoteError::Session(_)) {
                Some("the connection to the paired phone was lost".to_owned())
            } else {
                None
            }
        });
        f.write_str(&message)
    }
}

/// Whether the reader's own text says best why the phone gave no
/// answer: what to do with the pairing, the phone or its card.
const fn reader_tells(cause: &RemoteError) -> bool {
    matches!(
        cause,
        RemoteError::NotPaired
            | RemoteError::NotFound
            | RemoteError::Withdrawn
            | RemoteError::RevokedByPhone
            | RemoteError::CardAbsent(_)
            | RemoteError::CardChanged
            | RemoteError::Busy
    )
}

/// Sign `documents` with the card on the phone of `pair_id`: one
/// certificate read, then every document in one request, so the holder
/// enters PIN 2 once, on the phone.
///
/// # Errors
/// [`PhoneSignFailure`] when nothing was written; once the phone's
/// signatures verify, each document's own outcome is at its position.
pub fn sign(
    pair_id: PairId,
    documents: Vec<PhoneSignOptions>,
) -> Result<Vec<PhoneDocumentOutcome>, PhoneSignFailure> {
    sign_for_card(pair_id, None, documents)
}

/// A GUI binds the fresh signing session to the identity it showed.
/// A CLI invocation without a displayed card uses the session's own selection.
pub(crate) fn sign_for_card(
    pair_id: PairId,
    displayed: Option<CertificateFingerprint>,
    documents: Vec<PhoneSignOptions>,
) -> Result<Vec<PhoneDocumentOutcome>, PhoneSignFailure> {
    crate::doc_sign_http::install();
    let mut link = PairedPhoneLink::open(pair_id).map_err(|error| PhoneSignFailure {
        inner: refineid_rapp_core::phone_sign::PhoneSignFailure {
            kind: SignErrorKind::Phone(refusal_of(&error)),
            cause: Some(Box::new(error)),
        },
    })?;
    link.displayed = displayed;
    sign_with_link(link, documents).map_err(|inner| PhoneSignFailure { inner })
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_new_session_cannot_substitute_another_card_for_the_displayed_one() {
        let displayed = Some(CertificateFingerprint::of_certificate(b"first"));
        let other = Some(CertificateFingerprint::of_certificate(b"second"));
        assert!(check_displayed_card(displayed, displayed).is_ok());
        for actual in [other, None] {
            assert!(matches!(
                check_displayed_card(displayed, actual),
                Err(RemoteError::CardChanged)
            ));
        }
    }

    use refineid_rapp_core::engine::OperationOutcome;
    use refineid_rapp_core::message::ResultError;
    use refineid_rapp_core::remote::CardRequest;
    use refineid_rapp_core::store::PairingState;

    use super::*;
    use crate::test_util::{TestResult, check};

    const PAIR_ID: [u8; 16] = *b"synthetic-pair-1";

    fn phone(state: PairingState, profiles: Vec<ProfileName>) -> PairSummary {
        PairSummary {
            pair_id: PairId::from_array(PAIR_ID),
            peer_display_name: "Alpha Phone".to_owned(),
            peer_platform: "iOS".to_owned(),
            granted_profiles: profiles,
            state,
        }
    }

    #[test]
    fn a_local_card_outranks_the_phone() -> TestResult {
        let ready = phone(
            PairingState::PairedDisconnected,
            vec![ProfileName::DocumentSigning],
        );
        check(
            &choose_source(true, Some(&ready)),
            &SigningSource::Reader,
            "local card wins",
        )?;
        check(
            &choose_source(false, Some(&ready)),
            &SigningSource::Phone(ready.pair_id),
            "phone chosen without local card",
        )?;
        let auth_only = phone(
            PairingState::PairedDisconnected,
            vec![ProfileName::Authentication],
        );
        check(
            &choose_source(false, Some(&auth_only)),
            &SigningSource::Reader,
            "phone without document-signing grant ignored",
        )
    }

    #[test]
    fn remote_errors_map_to_expected_refusals() -> TestResult {
        check(
            &refusal_of(&RemoteError::CardAbsent(CardRequest::ToPhone)),
            &PhoneRefusal::CardUnavailable,
            "card absent",
        )?;
        check(
            &refusal_of(&RemoteError::Outcome(Box::new(OperationOutcome::Rejected(
                ResultError::UserCancelled,
            )))),
            &PhoneRefusal::Declined,
            "declined",
        )?;
        check(
            &refusal_of(&RemoteError::Busy),
            &PhoneRefusal::Unreachable,
            "busy",
        )
    }
}
