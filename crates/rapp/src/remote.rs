// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The workstation's remote card reader: pairing by code and sessions to
//! the paired phone, over the stream tier and, on FreeBSD, over BLE.
//!
//! This is the surface the CLI, the GUI, the TLS client, and the PKCS#11
//! module use. Pairing browses for custodians in `mode=pairing` and tries
//! the typed code with each one found, in turn (RAPP v26.12.29 section
//! 4.2, "Trying Each Custodian in Pairing Mode"). A session browses for
//! custodians in `mode=session`, dials each, and opens with a routing
//! value that is fresh per dial and keyed by the pairing's static
//! agreement. A custodian that does not hold the pairing closes the
//! connection, and the next one is tried. A withdrawn record announcing the
//! pairing, or a session close carrying `service_withdrawn` or
//! `card_unavailable`, ends the search at once; the withdrawn instance is
//! never dialed, and the pairing is dialed again only when a session
//! record on another instance names it.
//!
//! On FreeBSD a round in which no stream service opened a session ends
//! with one bounded BLE scan, the last resort of the hierarchy
//! specification (section 3): the RAPP advertisers heard are dialed
//! strongest first, each with a fresh BLE routing value (section 2.2.1),
//! and one that does not hold the pairing closes the link. Pairing never
//! runs over BLE, and no BLE address is kept past the round.
//!
//! The phone's word on the pairing comes only inside a session: a close
//! carrying `pairing_revoked` revokes the pairing here at once (RAPP
//! v26.12.29 section 4.6). Forgetting a pairing here destroys its key and
//! record immediately; if a session is currently open, it sends a
//! best-effort `pairing_revoked` close on that session.
//!
//! An open session reports the phone's card, if any (section 8.4), and
//! separate offers for standalone and card-bound travel reads (section
//! 9.4). Only a standalone scan can proceed without a card report showing
//! an identity. A login identity requires a certificate whose fingerprint
//! the phone confirmed on a session. The caller holds it in memory.
//!
//! A reader that follows a [`Withdrawal`] stops when it is raised (section
//! 4.5 item 8): its open session closes with `service_withdrawn`, a dial
//! not yet open closes without a notice, nothing more is dialed, and every
//! pairing stays.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::addresses;

use crate::engine::{
    AdmissionError, OperationOutcome, PairingCandidateSource, PairingConnection,
    PairingSearchError, Requester, RequesterConfig, Session, SessionEnd, SessionError, Withdrawal,
};
use crate::file_store::FilePairingStore;
use crate::ids::{CertificateFingerprint, PairId};
use crate::message::{CardPresence, CardReader, CardStatusMessage, CloseReason};
use crate::operations::{
    CardOperation, CardOperationResult, CertificateKind, ProgressEvent, TravelRequest,
};
use crate::session_lock::{LockError, SessionLock, ceremony_lock_path, session_lock_path};
use crate::store::{PairingRecord, PairingStore, StoreError};
use crate::stream::{
    DiscoveryMode, HintMatch, RoutingPreamble, STREAM_CANDIDATE_ID, StreamService, browse,
    browse_stream_services, browse_stream_services_until, dial,
};
use crate::transport::FrameTransport;
use crate::transport::{TcpFrameTransport, TransportError};
use refineid_rapp::{
    DISPLAY_NAME_MAX_BYTES, DiscoveryKey, DisplayName, PairingState, ProfileName,
    RequesterSessionEnd, RoutingKey, TransportProfile, WithdrawalKey,
};

/// How long one discovery round listens for answers.
const BROWSE_ROUND: Duration = Duration::from_secs(2);
/// How long a command-line search waits for the paired phone to come
/// into sight and open a session: long enough for a phone that is
/// asleep in the holder's pocket when the search starts.
///
/// This host finds the phone over the local network (mDNS and DNS-SD,
/// hierarchy specification section 3.2), and on FreeBSD over BLE as the
/// last resort of each round. The terms, longest first:
///
/// - The holder picks the phone up, unlocks it and brings the RefineID
///   app forward to serve. This is human time no specification
///   bounds; about 20 seconds is an estimate, not a measurement.
/// - A phone whose Wi-Fi dozed reassociates and takes its address
///   again: a few seconds when it was disconnected; while it stays
///   associated in power save, multicast waits only for the next DTIM
///   beacon, a fraction of a second.
/// - The phone registers its service: a random wait of up to 250 ms
///   and three probes 250 ms apart before it may answer (RFC 6762
///   section 8.1), about one second.
/// - The record is seen at the next query: queries go out every
///   `BROWSE_ROUND`, to the group and to the phone's remembered
///   address, so at most one round, two seconds.
///
/// The sum is about 25 seconds; 30 leaves margin. Over BLE: Apple's
/// accessory guidelines have a BLE peripheral advertise every 20 ms for
/// its first 30 seconds, and Android's slowest advertising mode is about
/// one advertisement a second, so a waking phone found over BLE is in
/// sight well within the same bound. The dial and handshake that follow have their own
/// deadlines (`SESSION_RECEIVE_DEADLINE`).
pub const PHONE_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(30);
/// How long pairing waits for each custodian message; the holder may be
/// reading the screen. `CPace` step 2 has the shorter attempt deadline.
const PAIRING_RECEIVE_DEADLINE: Duration = Duration::from_secs(60);
/// How long a session handshake waits for each custodian message.
const SESSION_RECEIVE_DEADLINE: Duration = Duration::from_secs(30);
/// How long a new session waits for the phone's first card report, which
/// it sends right after `session.ready` (section 8.4 item 1), when the
/// discovery time is spent.
const CARD_REPORT_WAIT: Duration = Duration::from_secs(5);
/// The lifetime each request asks for unless the caller bounds it
/// (section 8.1 item 2).
const OPERATION_LIFETIME: Duration = Duration::from_millis(300_000);
/// The transport label of the local network stream tier.
#[cfg(any(debug_assertions, test))]
const STREAM_TRANSPORT_LABEL: &str = "network";
/// The transport label of BLE.
#[cfg(any(debug_assertions, test))]
const BLE_TRANSPORT_LABEL: &str = "bluetooth";
/// The label of a search no attempt of which reached a phone: the tiers
/// searched, none of which carried anything.
#[cfg(all(any(debug_assertions, test), target_os = "freebsd"))]
const SEARCHED_TIERS_LABEL: &str = "searched network and bluetooth";
/// The label of a search no attempt of which reached a phone.
#[cfg(all(any(debug_assertions, test), not(target_os = "freebsd")))]
const SEARCHED_TIERS_LABEL: &str = "searched network";
/// How long the BLE scan of one round listens: as long as one browse
/// round, enough to hear a phone in Android's slowest advertising mode,
/// about one advertisement a second.
#[cfg(target_os = "freebsd")]
const BLE_SCAN_WINDOW: Duration = Duration::from_secs(2);
/// The peer a failed session names when its pair record cannot be read.
pub(crate) const UNKNOWN_PAIRING_LABEL: &str = "unknown pairing";

/// The tier a phone session runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionTier {
    /// The local network stream tier (`fi.refineid.stream`).
    Stream,
    /// BLE GATT (`fi.refineid.rapp.ble`), on FreeBSD.
    Ble,
}

impl SessionTier {
    /// The label a failure on this tier names in the debug error sink.
    #[cfg(any(debug_assertions, test))]
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Stream => STREAM_TRANSPORT_LABEL,
            Self::Ble => BLE_TRANSPORT_LABEL,
        }
    }
}

/// A failed session's cause with its peer and transport: `case` is the
/// error's case name or a fixed text, `peer` the pair record's
/// `peer_display_name` (a device label, never a holder name), and `tier`
/// the tier that carried the failure, or `None` when no attempt reached a
/// phone, which names the tiers searched.
#[cfg(any(debug_assertions, test))]
#[must_use]
pub(crate) fn session_failure_message(case: &str, peer: &str, tier: Option<SessionTier>) -> String {
    let transport = tier.map_or(SEARCHED_TIERS_LABEL, SessionTier::label);
    format!("{case}, {peer}, {transport}")
}

/// The peer a failed session names: the pair record's display name, or
/// [`UNKNOWN_PAIRING_LABEL`] when the record cannot be read. In a release
/// build this names nothing without reading the store.
#[cfg(any(debug_assertions, test))]
#[must_use]
pub(crate) fn pairing_peer_label(store: &impl PairingStore, pair_id: PairId) -> String {
    store
        .get(pair_id)
        .map(|record| record.peer_display_name().as_str().to_owned())
        .unwrap_or_else(|_| UNKNOWN_PAIRING_LABEL.to_owned())
}

/// The peer a failed session names: in a release build nothing is read and
/// [`UNKNOWN_PAIRING_LABEL`] is named without a store lookup.
#[cfg(not(any(debug_assertions, test)))]
#[must_use]
pub(crate) fn pairing_peer_label(store: &impl PairingStore, pair_id: PairId) -> String {
    let _ = (store, pair_id);
    UNKNOWN_PAIRING_LABEL.to_owned()
}

/// Reports a failed session naming its peer and the tier that carried
/// it (see [`session_failure_message`]); in a release build this borrows
/// its inputs and writes nothing.
#[cfg(debug_assertions)]
fn report_session_error(
    event: &'static str,
    peer: &str,
    tier: Option<SessionTier>,
    error: &impl core::fmt::Debug,
) {
    let case = refineid_dev_errors::Cause::case(error);
    let message = session_failure_message(case.as_str(), peer, tier);
    refineid_dev_errors::report!(Rapp, event, name message.as_str());
}

/// Reports a failed session naming its peer and the tier that carried
/// it; in a release build this borrows its inputs and writes nothing.
#[cfg(not(debug_assertions))]
fn report_session_error(
    event: &'static str,
    peer: &str,
    tier: Option<SessionTier>,
    error: &impl core::fmt::Debug,
) {
    let _ = (event, peer, tier, error);
}

/// Why a search opened no session, and the tier of the attempt whose
/// error it is: `None` when no attempt reached a phone.
struct SearchFailure {
    error: RemoteError,
    tier: Option<SessionTier>,
}

impl From<RemoteError> for SearchFailure {
    fn from(error: RemoteError) -> Self {
        Self { error, tier: None }
    }
}

/// One bounded BLE scan for RAPP advertisers. This crate's unit tests
/// hear nothing, so they never scan the computer's adapter or dial a
/// phone in reach.
#[cfg(target_os = "freebsd")]
fn scan_ble(
    window: Duration,
) -> Result<Vec<crate::ble::advertising::RappAdvertiser>, crate::ble::hci::ScanError> {
    #[cfg(not(test))]
    return crate::ble::freebsd::scan(window);
    #[cfg(test)]
    {
        let _ = window;
        Ok(Vec::new())
    }
}

/// The transport a phone session runs on.
#[derive(Debug)]
enum PhoneTransport {
    /// The local network stream tier.
    Stream(TcpFrameTransport),
    /// BLE GATT (`fi.refineid.rapp.ble`).
    #[cfg(target_os = "freebsd")]
    Ble(crate::ble::transport::BleFrameTransport<crate::ble::freebsd::AttSocket>),
}

/// Runs `$body` on the transport inside `$transport`.
macro_rules! on_transport {
    ($transport:expr, $inner:ident => $body:expr) => {
        match $transport {
            PhoneTransport::Stream($inner) => $body,
            #[cfg(target_os = "freebsd")]
            PhoneTransport::Ble($inner) => $body,
        }
    };
}

impl PhoneTransport {
    /// The tier this transport is.
    const fn tier(&self) -> SessionTier {
        match self {
            Self::Stream(_) => SessionTier::Stream,
            #[cfg(target_os = "freebsd")]
            Self::Ble(_) => SessionTier::Ble,
        }
    }
}

impl FrameTransport for PhoneTransport {
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), TransportError> {
        on_transport!(self, inner => inner.send_frame(frame))
    }

    fn receive_frame(&mut self) -> Result<Vec<u8>, TransportError> {
        on_transport!(self, inner => inner.receive_frame())
    }

    fn set_receive_deadline(&mut self, deadline: Duration) -> Result<Duration, TransportError> {
        on_transport!(self, inner => inner.set_receive_deadline(deadline))
    }

    fn profile(&self) -> &str {
        on_transport!(self, inner => FrameTransport::profile(inner))
    }

    fn candidate_id(&self) -> &str {
        on_transport!(self, inner => FrameTransport::candidate_id(inner))
    }
}

impl refineid_rapp::FrameTransport for PhoneTransport {
    type Error = TransportError;

    fn candidate_id(&self) -> &str {
        FrameTransport::candidate_id(self)
    }

    fn send(&mut self, frame: refineid_rapp::BinaryFrame) -> Result<(), Self::Error> {
        on_transport!(self, inner => refineid_rapp::FrameTransport::send(inner, frame))
    }

    fn receive(&mut self) -> Result<Option<refineid_rapp::BinaryFrame>, Self::Error> {
        on_transport!(self, inner => refineid_rapp::FrameTransport::receive(inner))
    }

    fn close(&mut self) -> Result<(), Self::Error> {
        on_transport!(self, inner => refineid_rapp::FrameTransport::close(inner))
    }
}

/// How one dialed connection ended its part in a search.
enum Attempt {
    /// A session that reported its card as the search waits for.
    Opened(Box<Session<PhoneTransport>>),
    /// The phone's word, or a card it reports absent, ends the search.
    Ends(SearchFailure),
    /// This connection failed; the next one is tried.
    Failed(SearchFailure),
}

/// What a new session waits for before it is handed over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CardWait {
    /// A card the phone can serve, within the discovery time.
    Present,
    /// The phone's first card report, present or absent.
    Report,
}

impl CardWait {
    /// Only a standalone scan can start without a reported login card.
    /// The requester checks the scanner offer and grant on the live session.
    const fn for_operation(operation: &CardOperation) -> Self {
        match operation {
            CardOperation::ReadTravelDocument(scan) if scan.fingerprint().is_none() => Self::Report,
            _ => Self::Present,
        }
    }
}

/// The keys one stored pairing uses to find and reach its custodian.
struct PairingKeys {
    discovery: DiscoveryKey,
    routing: RoutingKey,
    withdrawal: WithdrawalKey,
}

impl PairingKeys {
    /// The keys of a usable pairing.
    fn derive(record: &PairingRecord) -> Result<Self, RemoteError> {
        if record.state() != PairingState::PairedDisconnected {
            return Err(RemoteError::NotPaired);
        }
        let pairing = record.pairing();
        Ok(Self {
            discovery: DiscoveryKey::derive(pairing).map_err(|_| RemoteError::NotPaired)?,
            routing: RoutingKey::derive(pairing).map_err(|_| RemoteError::NotPaired)?,
            withdrawal: WithdrawalKey::derive(pairing).map_err(|_| RemoteError::NotPaired)?,
        })
    }

    /// A session preamble for `profile` with a fresh routing value.
    fn session_preamble(&self, profile: TransportProfile) -> Result<RoutingPreamble, RemoteError> {
        self.routing
            .route(profile, |nonce| {
                getrandom::fill(nonce).map_err(|_| refineid_rapp::RandomUnavailable)
            })
            .map(RoutingPreamble::Session)
            .map_err(|_| RemoteError::RandomUnavailable)
    }
}

fn unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// The custodians in pairing mode on the local network, browsed round by
/// round until `deadline`: the endpoints a typed code is tried with, each
/// known by its service instance and dialed at the addresses it last
/// answered from.
struct PairingServices {
    found: Vec<StreamService>,
    deadline: Instant,
}

impl PairingServices {
    /// The record last seen for `instance`.
    fn service(&self, instance: &str) -> Option<&StreamService> {
        self.found
            .iter()
            .find(|service| service.instance == instance)
    }
}

impl PairingCandidateSource for PairingServices {
    type Endpoint = String;
    type Transport = TcpFrameTransport;

    fn discover(&mut self) -> Option<Vec<String>> {
        if Instant::now() >= self.deadline {
            return None;
        }
        let services = browse(DiscoveryMode::Pairing, BROWSE_ROUND);
        let instances = services
            .iter()
            .map(|service| service.instance.clone())
            .collect();
        for service in services {
            self.found
                .retain(|known| known.instance != service.instance);
            self.found.push(service);
        }
        Some(instances)
    }

    fn open(&mut self, instance: &String) -> Option<PairingConnection<TcpFrameTransport>> {
        let service = self.service(instance)?;
        let transport = dial(
            &service.endpoints,
            STREAM_CANDIDATE_ID,
            PAIRING_RECEIVE_DEADLINE,
            &RoutingPreamble::Pairing,
        )
        .ok()?;
        PairingConnection::read(transport).ok()
    }
}

/// The session custodians worth dialing for the pairing keyed by `keys`,
/// best first: those whose rotating hint names the pairing, then those
/// publishing no hints. A custodian whose hints all name other pairings is
/// never dialed, and neither is an instance that announced its withdrawal
/// for the pairing.
///
/// # Errors
/// [`RemoteError::Withdrawn`] when a custodian announced its withdrawal
/// for the pairing and no session record on another instance names it.
fn sessions_for(
    keys: &PairingKeys,
    services: &[StreamService],
) -> Result<Vec<StreamService>, RemoteError> {
    let now = unix_seconds();
    let withdrawn: Vec<String> = services
        .iter()
        .filter(|service| service.withdraws(&keys.withdrawal, now))
        .map(|service| service.instance.clone())
        .collect();
    let (mut named, mut unhinted) = (Vec::new(), Vec::new());
    for service in services {
        if !service.advertises(DiscoveryMode::Session) || withdrawn.contains(&service.instance) {
            continue;
        }
        match service.hint_match(&keys.discovery, now) {
            HintMatch::Named => named.push(service.clone()),
            HintMatch::Unhinted => unhinted.push(service.clone()),
            HintMatch::Other => {}
        }
    }
    if !withdrawn.is_empty() && named.is_empty() {
        return Err(RemoteError::Withdrawn);
    }
    named.extend(unhinted);
    Ok(named)
}

/// The answer of one operation whose session, if it ended, reported itself
/// as `ended`. A delivered result stands; any other ending of a session
/// the phone withdrew or revoked reports that.
fn operation_result(
    outcome: Result<OperationOutcome, AdmissionError>,
    ended: Option<RemoteError>,
) -> Result<CardOperationResult, RemoteError> {
    match (outcome, ended) {
        (Ok(OperationOutcome::Completed(result)), _) => Ok(result),
        (_, Some(ended)) => Err(ended),
        (Ok(other), None) => Err(RemoteError::Outcome(Box::new(other))),
        (Err(error), None) => Err(RemoteError::Admission(error)),
    }
}

/// How a session that ended with `end` reports itself: a withdrawal or a
/// revocation the phone announced, or nothing particular.
const fn ended_by(end: Option<SessionEnd>) -> Option<RemoteError> {
    match end {
        Some(SessionEnd::PeerClose(reason)) => peer_close_error(reason),
        _ => None,
    }
}

/// The phone's close `reason` as the reader reports it by name: its
/// withdrawal, which `card_unavailable` is to this computer too (section
/// 4.5 item 6), and its revocation.
const fn peer_close_error(reason: CloseReason) -> Option<RemoteError> {
    match RequesterSessionEnd::of_received_close(Some(reason)) {
        RequesterSessionEnd::Withdrawn => Some(RemoteError::Withdrawn),
        RequesterSessionEnd::Revoked => Some(RemoteError::RevokedByPhone),
        RequesterSessionEnd::Violation | RequesterSessionEnd::Loss => None,
    }
}

/// Whether the phone's close `reason` ends a dial at once: every reason
/// but a loss's, so a withdrawal, a revocation and a protocol violation
/// are not redialed (section 4.5 item 6).
const fn ends_the_dial(reason: CloseReason) -> bool {
    !matches!(
        RequesterSessionEnd::of_received_close(Some(reason)),
        RequesterSessionEnd::Loss
    )
}

/// A session error as the reader reports it: the phone's withdrawal and
/// its revocation by name, anything else as it came.
fn session_error(error: SessionError) -> RemoteError {
    match error {
        SessionError::ClosedByPeer(reason) => {
            peer_close_error(reason).unwrap_or(RemoteError::Session(error))
        }
        other => RemoteError::Session(other),
    }
}

/// Runs one operation on an open session of any transport, asking the
/// phone to let it expire `lifetime` after the request (section 8.1 item
/// 2); the runner behind [`RemoteReader::execute_on_with_lifetime`].
///
/// # Errors
/// [`RemoteError`] when the phone reports no required card, the operation
/// cannot be admitted, or it ends without a result.
pub fn execute_on_session<Store, Transport>(
    requester: &mut Requester<Store>,
    session: &mut Session<Transport>,
    operation: &CardOperation,
    lifetime: Duration,
) -> Result<CardOperationResult, RemoteError>
where
    Store: PairingStore,
    Transport: FrameTransport,
{
    if CardWait::for_operation(operation) == CardWait::Present
        && session.card_present() != Some(true)
    {
        return Err(RemoteError::CardAbsent(CardRequest::of(
            session.card_status(),
        )));
    }
    let outcome = requester.execute(session, operation, lifetime_ms(lifetime));
    operation_result(outcome, ended_by(session.end()))
}

/// Ask for the qualified certificate on an open document session.
/// Only a selected document permits an on-demand card presentation.
///
/// # Errors
/// Returns [`RemoteError`] if the phone has no card or the read fails.
pub fn read_document_certificate_on_session<Store, Transport>(
    requester: &mut Requester<Store>,
    session: &mut Session<Transport>,
) -> Result<CardOperationResult, RemoteError>
where
    Store: PairingStore,
    Transport: FrameTransport,
{
    if session.card_present() != Some(true) {
        return Err(RemoteError::CardAbsent(CardRequest::of(
            session.card_status(),
        )));
    }
    let outcome = requester.read_document_certificate(session, lifetime_ms(OPERATION_LIFETIME));
    operation_result(outcome, ended_by(session.end()))
}

/// Where the user is asked to give the phone its card (RAPP v26.12.29
/// section 8.4 item 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardRequest {
    /// Into the phone's card reader: the phone's latest `card.status`
    /// reports the card absent and a reader attached.
    InPhoneReader,
    /// To the phone itself, in every other case.
    ToPhone,
}

impl CardRequest {
    /// The request the latest `card.status` on an open session calls for;
    /// a session whose phone has reported nothing asks at the phone.
    #[must_use]
    pub const fn of(status: Option<CardStatusMessage>) -> Self {
        match status {
            Some(CardStatusMessage {
                card: CardPresence::Absent,
                reader: CardReader::Attached,
                ..
            }) => Self::InPhoneReader,
            _ => Self::ToPhone,
        }
    }
}

/// Why a remote reader call ended without its answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemoteError {
    /// The pairing store could not be read or written.
    Store(StoreError),
    /// No stored pairing matches.
    NotPaired,
    /// No custodian advertised a session for the pairing before the
    /// deadline.
    NotFound,
    /// The phone announced that it stopped serving the pairing, or that it
    /// can serve no card (section 4.5 item 6).
    Withdrawn,
    /// The phone told this computer that it forgot it; the pairing is
    /// revoked here and the user pairs again.
    RevokedByPhone,
    /// The phone opened the session but reports no card it can serve;
    /// where the user is asked to give it the card.
    CardAbsent(CardRequest),
    /// The certificate read from the card is not the one the phone
    /// reports serving: the card changed during the read.
    CardChanged,
    /// The system random source failed.
    RandomUnavailable,
    /// The typed code paired with no phone.
    Pairing(PairingSearchError),
    /// No custodian opened a session for the pairing, or the session
    /// ended.
    Session(SessionError),
    /// The operation could not be admitted.
    Admission(AdmissionError),
    /// The operation ended without a result.
    Outcome(Box<OperationOutcome>),
    /// Another program on this computer holds the phone session, or is
    /// pairing.
    Busy,
}

impl core::fmt::Display for RemoteError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Store(error) => write!(f, "pairing store: {error:?}"),
            Self::NotPaired => f.write_str("no paired phone"),
            Self::NotFound => f.write_str("no phone found on the local network"),
            Self::Withdrawn => f.write_str("no remote card is available"),
            Self::RevokedByPhone => f.write_str("the phone forgot this computer; pair it again"),
            Self::CardAbsent(CardRequest::InPhoneReader) => {
                f.write_str("the phone has no card; insert the card into the phone's card reader")
            }
            Self::CardAbsent(CardRequest::ToPhone) => {
                f.write_str("the phone has no card; present the card to the phone")
            }
            Self::CardChanged => f.write_str("the card on the phone changed; try again"),
            Self::RandomUnavailable => f.write_str("the system random source failed"),
            Self::Pairing(error) => write!(f, "pairing: {error}"),
            Self::Session(error) => write!(f, "session: {error}"),
            Self::Admission(error) => write!(f, "operation: {error}"),
            Self::Outcome(outcome) if **outcome == OperationOutcome::Refused => {
                f.write_str("the phone's message was not understood")
            }
            Self::Outcome(outcome) => write!(f, "operation ended: {outcome:?}"),
            Self::Busy => {
                f.write_str("the phone session is held by another program on this computer")
            }
        }
    }
}

impl core::error::Error for RemoteError {}

impl RemoteError {
    /// How this computer treats the end of the session this error ended
    /// (section 4.5 item 6, "How a session ends"); `None` for an error
    /// that ended no session of the phone's.
    #[must_use]
    pub const fn session_end(&self) -> Option<RequesterSessionEnd> {
        match self {
            Self::RevokedByPhone => Some(RequesterSessionEnd::Revoked),
            Self::Withdrawn => Some(RequesterSessionEnd::Withdrawn),
            Self::Session(SessionError::Violation) => Some(RequesterSessionEnd::Violation),
            Self::Session(SessionError::ClosedByPeer(reason)) => {
                Some(RequesterSessionEnd::of_received_close(Some(*reason)))
            }
            Self::Session(SessionError::Transport(_)) => Some(RequesterSessionEnd::Loss),
            _ => None,
        }
    }
}

/// What a stored pairing shows to the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairSummary {
    /// The pair identifier.
    pub pair_id: PairId,
    /// The name the phone last sent for itself.
    pub peer_display_name: String,
    /// The phone's platform label.
    pub peer_platform: String,
    /// The granted credential profiles.
    pub granted_profiles: Vec<ProfileName>,
    /// Where the stored pairing stands: awaiting the phone's storage
    /// confirmation (section 4.3 item 4), or usable.
    pub state: PairingState,
}

impl PairSummary {
    /// Whether the pairing can open a session for the user.
    #[must_use]
    pub fn usable(&self) -> bool {
        self.state == PairingState::PairedDisconnected
    }

    /// The pair identifier as lowercase hex.
    #[must_use]
    pub fn pair_id_hex(&self) -> String {
        self.pair_id
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
}

/// Default stream browse: cooperatively interrupts the mDNS window when a
/// withdrawal handle is attached, and falls back to an unbounded round otherwise.
fn default_browse(
    window: Duration,
    remembered: &[Ipv4Addr],
    withdrawal: Option<&Withdrawal>,
) -> Vec<StreamService> {
    match withdrawal {
        Some(withdrawal) => browse_stream_services_until(window, remembered, withdrawal),
        None => browse_stream_services(window, remembered),
    }
}

/// The workstation's remote reader over its durable pairing store.
#[derive(Debug)]
pub struct RemoteReader {
    requester: Requester<FilePairingStore>,
    /// Optional cooperative withdrawal handle forwarded to TCP frame reads and
    /// mDNS browse rounds so shutdown finishes promptly.
    withdrawal: Option<Withdrawal>,
    /// Browses one round for stream announcements. Tests replace it to
    /// observe lock lifetime without waiting on network discovery.
    browse: fn(Duration, &[Ipv4Addr], Option<&Withdrawal>) -> Vec<StreamService>,
}

/// One open session to a phone that reported its card and scanner status.
/// The pairing's lock is held with it.
#[derive(Debug)]
pub struct RemoteSession {
    session: Session<PhoneTransport>,
    tier: SessionTier,
    _lock: SessionLock,
}

/// Takes `path`, naming the holder of a held lock.
fn take_lock(path: &std::path::Path) -> Result<SessionLock, RemoteError> {
    SessionLock::acquire(path).map_err(|error| match error {
        LockError::Held => RemoteError::Busy,
        LockError::Unavailable => RemoteError::Store(StoreError::WriteRefused),
    })
}

/// A lifetime as the wire's milliseconds.
fn lifetime_ms(lifetime: Duration) -> u64 {
    u64::try_from(lifetime.as_millis()).unwrap_or(u64::MAX)
}

impl RemoteSession {
    /// Whether the phone reports a card it can serve on this session.
    #[must_use]
    pub fn card_present(&self) -> bool {
        self.session.card_present() == Some(true)
    }

    /// Whether the live session grants this selection (§9.4). A standalone
    /// scan requires `travel`. An identity read requires `card_travel` and
    /// the selected authentication fingerprint. Neither offer implies the other.
    #[must_use]
    pub fn can_read_travel(&self, scan: TravelRequest) -> bool {
        self.session.can_read_travel(scan)
    }

    /// The fingerprint of the authentication certificate of the card the
    /// phone reports serving (section 8.4 item 2); `None` while it reports
    /// none.
    #[must_use]
    pub const fn card_fingerprint(&self) -> Option<CertificateFingerprint> {
        let Some(status) = self.session.card_status() else {
            return None;
        };
        match status.card.credential() {
            Some((fingerprint, _)) => Some(fingerprint),
            None => None,
        }
    }

    /// Where the user is asked to give the phone its card, by the phone's
    /// latest report on this session (section 8.4 item 6).
    #[must_use]
    pub const fn card_request(&self) -> CardRequest {
        CardRequest::of(self.session.card_status())
    }

    /// The pairing this session serves.
    #[must_use]
    pub const fn pair_id(&self) -> PairId {
        self.session.pair_id()
    }

    /// The tier that carries this session.
    #[must_use]
    pub const fn tier(&self) -> SessionTier {
        self.tier
    }

    /// How this computer treats the session's end (section 4.5 item 6),
    /// once it ended other than by this computer's own close.
    #[must_use]
    pub fn end_treatment(&self) -> Option<RequesterSessionEnd> {
        self.session.end().and_then(SessionEnd::treatment)
    }
}

/// The platform label this workstation introduces itself with: the
/// operating system's own name (section 4.3 item 3).
#[must_use]
pub const fn local_platform() -> &'static str {
    match std::env::consts::OS.as_bytes() {
        b"linux" => "Linux",
        b"freebsd" => "FreeBSD",
        b"openbsd" => "OpenBSD",
        b"netbsd" => "NetBSD",
        b"macos" => "macOS",
        _ => "Unix",
    }
}

/// This computer's host name without its domain, as the phone lists it:
/// the node name the `uname` system call reports, or `RefineID` when the
/// system has no name of its own. Read once per process: the PKCS#11
/// module runs this inside browsers and PAM, so it spawns no program and
/// does not ask again on its session thread's every round.
#[must_use]
pub fn local_host_name() -> String {
    static HOST_NAME: OnceLock<String> = OnceLock::new();
    HOST_NAME.get_or_init(read_host_name).clone()
}

/// The short host name from `uname`, or `RefineID` for an unset one.
fn read_host_name() -> String {
    let system = rustix::system::uname();
    let printed = system.nodename().to_string_lossy();
    let short = printed.trim().split('.').next().unwrap_or("").trim();
    if short.is_empty()
        || UNSET_HOST_NAMES
            .iter()
            .any(|unset| unset.eq_ignore_ascii_case(short))
    {
        "RefineID".to_owned()
    } else {
        short.to_owned()
    }
}

/// The names a system reports before it has been given one.
const UNSET_HOST_NAMES: [&str; 2] = ["localhost", "(none)"];

/// What joins the operating system's name to the host name in this
/// computer's display name (section 4.3 item 3).
const DISPLAY_NAME_SEPARATOR: &str = " - ";

/// The name this computer gives itself to the phone, `<operating system> -
/// <host name>` (section 4.3 item 3): `Linux - example-host`.
#[must_use]
pub fn local_display_name() -> DisplayName {
    display_name_of(local_platform(), &local_host_name())
}

/// `platform` and `host` joined as a display name, the host name shortened
/// at a character boundary until the whole fits
/// [`DISPLAY_NAME_MAX_BYTES`].
fn display_name_of(platform: &str, host: &str) -> DisplayName {
    let mut name = format!("{platform}{DISPLAY_NAME_SEPARATOR}{host}");
    while name.len() > DISPLAY_NAME_MAX_BYTES {
        name.pop();
    }
    // The platform is never blank, so the name never is.
    DisplayName::parse(name).unwrap_or_else(|_| unreachable!("a platform name is never blank"))
}

impl RemoteReader {
    /// Opens the per-user pairing store, introducing this workstation by
    /// its host name and platform.
    ///
    /// # Errors
    /// [`RemoteError::Store`] when the store cannot be opened.
    pub fn open_local() -> Result<Self, RemoteError> {
        Self::open(local_display_name(), local_platform())
    }

    /// Opens the store in `directory` as this computer without sweeping
    /// it, for a program that reads the records another program keeps.
    ///
    /// # Errors
    /// [`RemoteError::Store`] when the store cannot be opened.
    pub fn open_local_without_sweep(directory: &std::path::Path) -> Result<Self, RemoteError> {
        let store = FilePairingStore::open_without_sweep(directory)
            .map_err(RemoteError::Store)
            .inspect_err(|error| {
                refineid_dev_errors::report!(Rapp, "pairing store not opened", error)
            })?;
        Ok(Self::with_store(
            local_display_name(),
            local_platform(),
            store,
        ))
    }

    /// Opens the per-user pairing store.
    ///
    /// # Errors
    /// [`RemoteError::Store`] when the store cannot be opened.
    pub fn open(display_name: DisplayName, platform: &str) -> Result<Self, RemoteError> {
        let store = FilePairingStore::open_default()
            .map_err(RemoteError::Store)
            .inspect_err(|error| {
                refineid_dev_errors::report!(Rapp, "pairing store not opened", error)
            })?;
        let mut reader = Self::with_store(display_name, platform, store);
        reader.sweep();
        Ok(reader)
    }

    /// Uses `store` for pairings, as it stands.
    #[must_use]
    pub fn with_store(display_name: DisplayName, platform: &str, store: FilePairingStore) -> Self {
        Self {
            requester: Requester::new(
                RequesterConfig {
                    display_name,
                    platform: platform.to_owned(),
                },
                store,
            ),
            withdrawal: None,
            browse: default_browse,
        }
    }

    /// Follows `withdrawal`, this computer's withdrawal from remote use
    /// (section 4.5 item 8), for the program that holds the phone's
    /// session.
    #[must_use]
    pub fn following(mut self, withdrawal: Withdrawal) -> Self {
        self.withdrawal = Some(withdrawal.clone());
        self.requester.follow(withdrawal);
        self
    }

    /// Dials only while this computer has not withdrawn (section 4.5 item
    /// 8).
    fn may_dial(&self) -> Result<(), RemoteError> {
        if self.requester.withdrawn() {
            Err(RemoteError::Session(SessionError::WithdrawnHere))
        } else {
            Ok(())
        }
    }

    /// The owning program's sweep of the store: while no pairing ceremony
    /// runs on this computer, records a past ceremony left unconfirmed are
    /// revoked (section 4.3 item 4). A running ceremony's record is
    /// unconfirmed until its phone answers.
    fn sweep(&mut self) {
        if let Ok(_ceremony) = take_lock(&ceremony_lock_path(self.requester.store().directory())) {
            self.requester.revoke_unconfirmed_pairings();
        }
    }

    /// Every stored pairing, newest first.
    #[must_use]
    pub fn pairs(&self) -> Vec<PairSummary> {
        let store = self.requester.store();
        store
            .pair_ids()
            .into_iter()
            .filter_map(|pair_id| store.get(pair_id).ok())
            .map(|record| PairSummary {
                pair_id: record.pair_id(),
                peer_display_name: record.peer_display_name().as_str().to_owned(),
                peer_platform: record.peer_platform().to_owned(),
                granted_profiles: record.pairing().profiles().to_vec(),
                state: record.state(),
            })
            .collect()
    }

    /// The paired phone: the one pairing that can open a session. A new
    /// pairing supersedes the one before it, so there is at most one.
    #[must_use]
    pub fn phone(&self) -> Option<PairSummary> {
        self.pairs().into_iter().find(PairSummary::usable)
    }

    /// Forgets the paired phone at its user's word (section 4.6): the
    /// pairing's key and record are destroyed immediately. If another
    /// program on this computer holds an open session to it, that program
    /// closes the session with `pairing_revoked` on its next store check.
    ///
    /// # Errors
    /// [`RemoteError::NotPaired`] when no phone is paired, and
    /// [`RemoteError::Store`] when the record cannot be removed.
    pub fn forget(&mut self) -> Result<(), RemoteError> {
        let pair_id = self.phone().ok_or(RemoteError::NotPaired)?.pair_id;
        self.forget_pair(pair_id)
    }

    /// Forgets the pairing `pair_id` immediately, destroying its key and
    /// record; for a caller that must forget the pairing it saw, not
    /// whichever is paired by the time it runs.
    ///
    /// # Errors
    /// [`RemoteError::Store`] when the record cannot be removed.
    pub fn forget_pair(&mut self, pair_id: PairId) -> Result<(), RemoteError> {
        self.requester
            .forget(pair_id)
            .map_err(RemoteError::Store)
            .inspect_err(|error| {
                refineid_dev_errors::report!(Rapp, "pairing not forgotten", error);
            })
    }

    /// Forgets every usable pairing but `kept`, so one phone is paired.
    fn supersede_others(&mut self, kept: PairId) {
        let older: Vec<PairId> = self
            .pairs()
            .into_iter()
            .filter(|pair| pair.usable() && pair.pair_id != kept)
            .map(|pair| pair.pair_id)
            .collect();
        for pair_id in older {
            let _ = self.forget_pair(pair_id);
        }
    }

    /// Pairs with the phone showing `code`, trying each phone in pairing
    /// mode found until `discovery_timeout` passes with none tried (RAPP
    /// v26.12.29 section 4.2, "Trying Each Custodian in Pairing Mode").
    ///
    /// Every profile the offer names is requested and granted; the phone
    /// decides what it grants and the sets must agree.
    ///
    /// One ceremony runs at a time on this computer: the store's pairing
    /// lock is held until this returns.
    ///
    /// # Errors
    /// [`RemoteError::Pairing`] for input that is not a code, a search that
    /// found no phone in pairing mode, a code every phone tried refused,
    /// and a ceremony that failed with the phone holding the code;
    /// [`RemoteError::Busy`] when another program is pairing, and
    /// [`RemoteError::Store`] when the record of a completed ceremony
    /// cannot be written.
    pub fn pair_with_code(
        &mut self,
        code: &str,
        discovery_timeout: Duration,
    ) -> Result<PairSummary, RemoteError> {
        self.pair_with_code_unreported(code, discovery_timeout)
            .inspect_err(|error| refineid_dev_errors::report!(Rapp, "pairing failed", error))
    }

    /// [`Self::pair_with_code`], before its failure is reported.
    fn pair_with_code_unreported(
        &mut self,
        code: &str,
        discovery_timeout: Duration,
    ) -> Result<PairSummary, RemoteError> {
        if crate::offer::normalize_pairing_code(code).is_none() {
            return Err(RemoteError::Pairing(PairingSearchError::InvalidCode));
        }
        let _ceremony = take_lock(&ceremony_lock_path(self.requester.store().directory()))?;
        let mut services = PairingServices {
            found: Vec::new(),
            deadline: Instant::now() + discovery_timeout,
        };
        let (pair_id, _) = self
            .requester
            .pair_with_code(code, &mut services, |_, requested| Some(requested.to_vec()))
            .map_err(RemoteError::Pairing)?;
        self.supersede_others(pair_id);
        self.pairs()
            .into_iter()
            .find(|pair| pair.pair_id == pair_id)
            .ok_or(RemoteError::NotPaired)
    }

    /// Listens once for the phone holding `pair_id` without dialing it.
    /// Returns the service instances in sight whose session records may
    /// serve the pairing (section 8.3, "in sight").
    ///
    /// # Errors
    /// [`RemoteError::NotPaired`] when no usable record names `pair_id`,
    /// and [`RemoteError::Withdrawn`] when the phone announced its
    /// withdrawal for the pairing (section 4.5 item 6).
    pub fn look(&self, pair_id: PairId) -> Result<Vec<String>, RemoteError> {
        let record = self
            .requester
            .store()
            .get(pair_id)
            .map_err(|_| RemoteError::NotPaired)?;
        let keys = PairingKeys::derive(record)?;
        sessions_for(&keys, &self.browse_for(pair_id)).map(|services| {
            services
                .into_iter()
                .map(|service| service.instance)
                .collect()
        })
    }

    /// One browse round for `pair_id`, asking the phone's remembered
    /// addresses directly as well as the network.
    fn browse_for(&self, pair_id: PairId) -> Vec<StreamService> {
        let remembered = addresses::remembered(self.requester.store().directory(), pair_id);
        (self.browse)(BROWSE_ROUND, &remembered, self.withdrawal.as_ref())
    }

    /// Remembers where the phone holding `pair_id` answered from, for the
    /// next browse. Only an address of a private or link-local network is
    /// kept: a remembered address is asked again on whatever network the
    /// computer joins next, and a query must not leave that network.
    fn remember_address(&self, pair_id: PairId, service: &StreamService) {
        let Some(address) = service
            .endpoints
            .iter()
            .filter_map(|endpoint| endpoint.parse::<SocketAddrV4>().ok())
            .find(|address| address.ip().is_private() || address.ip().is_link_local())
        else {
            return;
        };
        addresses::remember(self.requester.store().directory(), pair_id, *address.ip());
    }

    /// Opens a session to the phone holding `pair_id`, or the selected
    /// pairing when `None`, browsing until `discovery_timeout` passes, and
    /// waits for the phone's word on its card (section 8.4). A phone that
    /// first reports no card is given the rest of `discovery_timeout` to
    /// report one, so a card tapped after the dial still serves.
    ///
    /// The pairing's lock is held from here until the session is dropped,
    /// so one program at a time on this computer holds the phone.
    ///
    /// # Errors
    /// [`RemoteError`] when no pairing matches, another program holds the
    /// pairing's session, no phone opens a session for it, the phone
    /// forgot this computer, no card is reported before the timeout, or
    /// this computer withdrew, which ends the search at its next round.
    pub fn open_session(
        &mut self,
        pair_id: Option<PairId>,
        discovery_timeout: Duration,
    ) -> Result<RemoteSession, RemoteError> {
        self.establish(pair_id, discovery_timeout, CardWait::Present)
    }

    /// Opens a session to the phone holding `pair_id`, browsing until
    /// `discovery_timeout` passes, and returns it once the phone has
    /// reported its card, present or absent (section 8.4 item 1): for a
    /// holder that keeps the session open while the phone is in sight and
    /// follows its card reports (section 8.3).
    ///
    /// # Errors
    /// As [`Self::open_session`], and [`RemoteError::CardAbsent`] when the
    /// phone reports nothing of its card.
    pub fn dial_session(
        &mut self,
        pair_id: PairId,
        discovery_timeout: Duration,
    ) -> Result<RemoteSession, RemoteError> {
        self.establish(Some(pair_id), discovery_timeout, CardWait::Report)
    }

    /// Browses, dials and connects to the phone holding `pair_id`, or the
    /// selected pairing when `None`, and waits for its card as `wait` says.
    fn establish(
        &mut self,
        pair_id: Option<PairId>,
        discovery_timeout: Duration,
        wait: CardWait,
    ) -> Result<RemoteSession, RemoteError> {
        #[cfg(debug_assertions)]
        let peer = pair_id.map_or_else(
            || {
                self.phone()
                    .map(|phone| phone.peer_display_name)
                    .unwrap_or_else(|| UNKNOWN_PAIRING_LABEL.to_owned())
            },
            |pair_id| pairing_peer_label(self.requester.store(), pair_id),
        );
        #[cfg(not(debug_assertions))]
        let peer = UNKNOWN_PAIRING_LABEL.to_owned();
        self.establish_unreported(pair_id, discovery_timeout, wait)
            .map_err(|failure| {
                report_session_error(
                    "phone session not opened",
                    &peer,
                    failure.tier,
                    &failure.error,
                );
                failure.error
            })
    }

    /// [`Self::establish`], before its failure is reported.
    fn establish_unreported(
        &mut self,
        pair_id: Option<PairId>,
        discovery_timeout: Duration,
        wait: CardWait,
    ) -> Result<RemoteSession, SearchFailure> {
        self.may_dial()?;
        let pair_id = match pair_id {
            Some(pair_id) => pair_id,
            None => self.phone().ok_or(RemoteError::NotPaired)?.pair_id,
        };
        let record = self
            .requester
            .store()
            .get(pair_id)
            .map_err(|_| RemoteError::NotPaired)?;
        if record.state() != PairingState::PairedDisconnected {
            return Err(RemoteError::NotPaired.into());
        }
        let peer = record.peer_display_name().as_str().to_owned();
        let keys = PairingKeys::derive(record)?;
        let lock = take_lock(&session_lock_path(
            self.requester.store().directory(),
            pair_id,
        ))?;
        let deadline = Instant::now() + discovery_timeout;
        let mut last = SearchFailure::from(RemoteError::NotFound);
        // One round at least, so a dial given no time to browse further
        // tries the phones in sight once.
        let mut first_round = true;
        while first_round || Instant::now() < deadline {
            first_round = false;
            self.may_dial()?;
            for service in sessions_for(&keys, &self.browse_for(pair_id))? {
                self.may_dial()?;
                let Ok(mut transport) = dial(
                    &service.endpoints,
                    STREAM_CANDIDATE_ID,
                    SESSION_RECEIVE_DEADLINE,
                    &keys.session_preamble(TransportProfile::Stream)?,
                ) else {
                    continue;
                };
                if let Some(withdrawal) = &self.withdrawal
                    && transport.set_withdrawal(withdrawal.clone()).is_err()
                {
                    continue;
                }
                match self.attempt(
                    pair_id,
                    &peer,
                    PhoneTransport::Stream(transport),
                    wait,
                    deadline,
                    |reader| reader.remember_address(pair_id, &service),
                ) {
                    Attempt::Opened(session) => {
                        return Ok(RemoteSession {
                            session: *session,
                            tier: SessionTier::Stream,
                            _lock: lock,
                        });
                    }
                    Attempt::Ends(failure) => return Err(failure),
                    Attempt::Failed(failure) => last = failure,
                }
            }
            #[cfg(target_os = "freebsd")]
            if let Some(session) =
                self.ble_round(pair_id, &peer, &keys, wait, deadline, &mut last)?
            {
                return Ok(RemoteSession {
                    session,
                    tier: SessionTier::Ble,
                    _lock: lock,
                });
            }
        }
        Err(last)
    }

    /// The BLE part of one search round (hierarchy specification section
    /// 3): one bounded scan, then each RAPP advertiser heard, strongest
    /// first, with a fresh BLE routing value per connection (section
    /// 2.2.1). A phone that does not hold the pairing closes the link and
    /// the next is tried; a failed attempt leaves its cause in `last`.
    #[cfg(target_os = "freebsd")]
    fn ble_round(
        &mut self,
        pair_id: PairId,
        peer: &str,
        keys: &PairingKeys,
        wait: CardWait,
        deadline: Instant,
        last: &mut SearchFailure,
    ) -> Result<Option<Session<PhoneTransport>>, SearchFailure> {
        self.may_dial()?;
        let advertisers = match scan_ble(BLE_SCAN_WINDOW) {
            Ok(advertisers) => advertisers,
            Err(error) => {
                report_session_error(
                    "phone BLE scan failed",
                    peer,
                    Some(SessionTier::Ble),
                    &error,
                );
                return Ok(None);
            }
        };
        for advertiser in &advertisers {
            self.may_dial()?;
            let preamble = keys.session_preamble(TransportProfile::Ble)?;
            let transport =
                match crate::ble::freebsd::dial(advertiser, &preamble, SESSION_RECEIVE_DEADLINE) {
                    Ok(transport) => transport,
                    Err(error) => {
                        report_session_error(
                            "phone BLE connection failed",
                            peer,
                            Some(SessionTier::Ble),
                            &error,
                        );
                        continue;
                    }
                };
            match self.attempt(
                pair_id,
                peer,
                PhoneTransport::Ble(transport),
                wait,
                deadline,
                |_| {},
            ) {
                Attempt::Opened(session) => return Ok(Some(*session)),
                Attempt::Ends(failure) => return Err(failure),
                Attempt::Failed(failure) => *last = failure,
            }
        }
        Ok(None)
    }

    /// Connects the session on `transport` and waits for its card as
    /// `wait` says; `connected` runs once the handshake succeeded.
    fn attempt(
        &mut self,
        pair_id: PairId,
        peer: &str,
        transport: PhoneTransport,
        wait: CardWait,
        deadline: Instant,
        connected: impl FnOnce(&Self),
    ) -> Attempt {
        let tier = transport.tier();
        let failure = |error| SearchFailure {
            error,
            tier: Some(tier),
        };
        let mut session = match self.requester.connect(pair_id, transport) {
            Ok(session) => {
                connected(self);
                session
            }
            // The phone's word ends the dial (section 4.5 item 6), as
            // does its authenticated violation, which opens no redial.
            Err(error @ SessionError::Violation) => {
                return Attempt::Ends(failure(RemoteError::Session(error)));
            }
            Err(error @ SessionError::ClosedByPeer(reason)) if ends_the_dial(reason) => {
                return Attempt::Ends(failure(session_error(error)));
            }
            Err(error) => {
                report_session_error("phone session attempt failed", peer, Some(tier), &error);
                return Attempt::Failed(failure(RemoteError::Session(error)));
            }
        };
        let reported = match wait {
            CardWait::Present => self.requester.await_card_present(
                &mut session,
                deadline
                    .saturating_duration_since(Instant::now())
                    .max(CARD_REPORT_WAIT),
            ),
            CardWait::Report => self
                .requester
                .await_card_report(&mut session, CARD_REPORT_WAIT),
        };
        match reported {
            Ok(true) => Attempt::Opened(Box::new(session)),
            Ok(false) => {
                let request = CardRequest::of(session.card_status());
                self.requester.disconnect(&mut session, CloseReason::Normal);
                Attempt::Ends(failure(RemoteError::CardAbsent(request)))
            }
            Err(error @ SessionError::Violation) => {
                Attempt::Ends(failure(RemoteError::Session(error)))
            }
            Err(error @ SessionError::ClosedByPeer(reason)) if ends_the_dial(reason) => {
                Attempt::Ends(failure(session_error(error)))
            }
            Err(error) => {
                report_session_error("phone card report not received", peer, Some(tier), &error);
                Attempt::Failed(failure(RemoteError::Session(error)))
            }
        }
    }

    /// Read the qualified leaf for a chosen document on the signing session.
    ///
    /// # Errors
    /// As [`read_document_certificate_on_session`].
    pub fn read_document_certificate(
        &mut self,
        session: &mut RemoteSession,
    ) -> Result<CardOperationResult, RemoteError> {
        let peer = pairing_peer_label(self.requester.store(), session.pair_id());
        let tier = session.tier();
        read_document_certificate_on_session(&mut self.requester, &mut session.session).inspect_err(
            |error| {
                report_session_error("document certificate read failed", &peer, Some(tier), error);
            },
        )
    }

    /// Request the selected fields after checking [`RemoteSession::can_read_travel`].
    /// Pass the exact selection of DG1 fields and images for phone consent.
    /// Use [`Self::dial_session`] for standalone scans. Keep an identity
    /// read bound to the selected fingerprint even when a separate scanner
    /// is available. Return false on any poll or progress event to cancel
    /// and disconnect (§9.4).
    ///
    /// # Errors
    /// [`RemoteError`] on failed admission, rejection, cancellation or loss.
    pub fn read_travel_document(
        &mut self,
        session: &mut RemoteSession,
        scan: TravelRequest,
        keep_reading: impl FnMut(Option<ProgressEvent>) -> bool,
    ) -> Result<CardOperationResult, RemoteError> {
        let outcome = self.requester.read_travel_document(
            &mut session.session,
            scan,
            lifetime_ms(OPERATION_LIFETIME),
            keep_reading,
        );
        operation_result(outcome, ended_by(session.session.end()))
    }

    /// Runs one operation on an open session with the default lifetime.
    ///
    /// # Errors
    /// As [`Self::execute_on_with_lifetime`].
    pub fn execute_on(
        &mut self,
        session: &mut RemoteSession,
        operation: &CardOperation,
    ) -> Result<CardOperationResult, RemoteError> {
        self.execute_on_with_lifetime(session, operation, OPERATION_LIFETIME)
    }

    /// Runs one operation on an open session, asking the phone to let it
    /// expire `lifetime` after the request (section 8.1 item 2).
    ///
    /// # Errors
    /// As [`execute_on_session`].
    pub fn execute_on_with_lifetime(
        &mut self,
        session: &mut RemoteSession,
        operation: &CardOperation,
        lifetime: Duration,
    ) -> Result<CardOperationResult, RemoteError> {
        let peer = pairing_peer_label(self.requester.store(), session.pair_id());
        let tier = session.tier();
        execute_on_session(
            &mut self.requester,
            &mut session.session,
            operation,
            lifetime,
        )
        .inspect_err(|error| {
            report_session_error("card operation failed", &peer, Some(tier), error);
        })
    }

    /// Serves an open session for `wait`: answers the phone's pings,
    /// records its card reports, and keeps the liveness rule of section
    /// 8.3.
    ///
    /// # Errors
    /// [`RemoteError::Withdrawn`] or [`RemoteError::RevokedByPhone`] when
    /// the phone closed the session with that reason, and
    /// [`RemoteError::Session`] when the session ended otherwise, this
    /// computer's withdrawal included.
    pub fn service(
        &mut self,
        session: &mut RemoteSession,
        wait: Duration,
    ) -> Result<(), RemoteError> {
        let peer = pairing_peer_label(self.requester.store(), session.pair_id());
        let tier = session.tier();
        self.requester
            .service(&mut session.session, wait)
            .map_err(session_error)
            .inspect_err(|error| {
                report_session_error("phone session ended", &peer, Some(tier), error);
            })
    }

    /// Closes a session deliberately; an already ended session is left
    /// as it ended.
    pub fn close_session(&mut self, mut session: RemoteSession) {
        self.requester
            .disconnect(&mut session.session, CloseReason::Complete);
    }

    /// Closes `session` as this computer's withdrawal from remote use
    /// (section 4.5 item 8): `session.close` with `service_withdrawn`,
    /// whose echo is awaited at most the quit bound (section 7.1 item 7).
    /// The pairing stays; an already ended session is left as it ended.
    pub fn withdraw_session(&mut self, mut session: RemoteSession) {
        self.requester
            .disconnect(&mut session.session, CloseReason::ServiceWithdrawn);
    }

    /// Closes `session` telling the phone that this computer forgot the
    /// pairing (section 4.6) on a best-effort basis, and ensures the local
    /// pairing record is removed.
    pub fn revoke_in_session(&mut self, mut session: RemoteSession) {
        self.requester.revoke_in_session(&mut session.session);
    }

    /// Runs one operation against the phone holding `pair_id`, or the
    /// selected pairing when `None`, browsing until `discovery_timeout`
    /// passes, on a session opened and closed for it. A standalone scan
    /// waits only for the scanner report, even when no card is present.
    ///
    /// # Errors
    /// [`RemoteError`] when no pairing matches, no phone opens a session for
    /// it, a required card is absent, or the operation ends without a result.
    pub fn execute(
        &mut self,
        pair_id: Option<PairId>,
        operation: &CardOperation,
        discovery_timeout: Duration,
    ) -> Result<CardOperationResult, RemoteError> {
        let mut session = self.establish(
            pair_id,
            discovery_timeout,
            CardWait::for_operation(operation),
        )?;
        let result = self.execute_on(&mut session, operation);
        self.close_session(session);
        result
    }

    /// Reads the authentication certificate through the phone, on a session
    /// opened and closed for it, for the caller to hold in memory.
    ///
    /// # Errors
    /// As [`Self::confirmed_auth_cert`], and as [`Self::open_session`].
    pub fn refresh_auth_cert(
        &mut self,
        pair_id: PairId,
        discovery_timeout: Duration,
    ) -> Result<Vec<u8>, RemoteError> {
        let mut session = self.open_session(Some(pair_id), discovery_timeout)?;
        let result = self.confirmed_auth_cert(&mut session, None);
        self.close_session(session);
        result
    }

    /// The authentication certificate of the card the phone reports
    /// serving on `session` (section 8.4 item 2): `held`, the certificate
    /// the caller holds in memory, when its fingerprint is the reported
    /// one, and otherwise the card's, read afresh on the session and
    /// checked against the report. Nothing is stored.
    ///
    /// # Errors
    /// [`RemoteError::CardAbsent`] while the phone reports no card,
    /// [`RemoteError::CardChanged`] when the certificate read is not the
    /// one reported, and as [`Self::execute_on`] for the read.
    pub fn confirmed_auth_cert(
        &mut self,
        session: &mut RemoteSession,
        held: Option<&[u8]>,
    ) -> Result<Vec<u8>, RemoteError> {
        let peer = pairing_peer_label(self.requester.store(), session.pair_id());
        let tier = session.tier();
        self.confirmed_auth_cert_unreported(session, held)
            .inspect_err(|error| {
                report_session_error("certificate not confirmed", &peer, Some(tier), error);
            })
    }

    /// [`Self::confirmed_auth_cert`], before its failure is reported.
    fn confirmed_auth_cert_unreported(
        &mut self,
        session: &mut RemoteSession,
        held: Option<&[u8]>,
    ) -> Result<Vec<u8>, RemoteError> {
        let reported = session
            .card_fingerprint()
            .ok_or_else(|| RemoteError::CardAbsent(session.card_request()))?;
        if let Some(held) = held
            && CertificateFingerprint::of_certificate(held) == reported
        {
            return Ok(held.to_vec());
        }
        let operation = CardOperation::ReadCertificate {
            kind: CertificateKind::Authentication,
        };
        let CardOperationResult::Certificate(der) = self.execute_on(session, &operation)? else {
            return Err(RemoteError::Outcome(Box::new(OperationOutcome::Refused)));
        };
        if session.card_fingerprint() != Some(CertificateFingerprint::of_certificate(&der)) {
            return Err(RemoteError::CardChanged);
        }
        Ok(der)
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "test fixtures are constructed to be infallible"
)]
mod tests {
    use refineid_rapp::{
        AnnouncementCandidate, DiscoveryKey, InstanceName, PairId, RappCardTravel,
        RappSigningAvailability, ResultError, RoutingKey, TransportProfile, WithdrawalKey,
        WithdrawnRecord, X25519_KEY_SIZE, discovery_epoch, withdrawal_counter,
    };

    use std::time::{Duration, Instant};

    use super::{
        AdmissionError, BLE_TRANSPORT_LABEL, BROWSE_ROUND, CardOperationResult, CardPresence,
        CardReader, CardRequest, CardStatusMessage, CertificateFingerprint, OperationOutcome,
        PairingKeys, PairingSearchError, RemoteError, RemoteReader, SEARCHED_TIERS_LABEL,
        STREAM_TRANSPORT_LABEL, SessionError, SessionTier, StreamService, UNKNOWN_PAIRING_LABEL,
        Withdrawal, lifetime_ms, operation_result, pairing_peer_label, session_failure_message,
        sessions_for, unix_seconds,
    };
    use crate::file_store::{FilePairingStore, path_for};
    use crate::session_lock::{SessionLock, ceremony_lock_path, session_lock_path};
    use crate::store::PairingStore as _;
    use crate::test_fixtures::{PHONE_NAME, record};

    /// The pairing every reader holds.
    const PAIR_ID: [u8; refineid_rapp::PAIR_ID_SIZE] = *b"synthetic-pair-1";
    /// A pairing no reader holds.
    const UNKNOWN_PAIR_ID: [u8; refineid_rapp::PAIR_ID_SIZE] = *b"synthetic-pair-9";
    /// Synthetic static keys for the discovery tests.
    const PEER_PUBLIC: [u8; X25519_KEY_SIZE] = *b"synthetic custodian public key 1";
    const MINE: [u8; X25519_KEY_SIZE] = *b"synthetic requester static key 1";
    const THEIRS: [u8; X25519_KEY_SIZE] = *b"synthetic requester static key 2";
    /// A synthetic authentication certificate.
    const CERTIFICATE: &[u8] = b"synthetic authentication certificate";
    /// A code in the pairing alphabet (section 3.1).
    const CODE: &str = "7KX4M9";
    /// How long a reader that lost the lock race searches.
    const SEARCH: Duration = Duration::from_secs(1);
    /// The pause between looks at a lock another thread releases.
    const LOCK_STEP: Duration = Duration::from_millis(5);
    /// How many looks a released lock is given to settle.
    const LOCK_LOOKS: usize = 10;
    /// A lifetime of whole seconds, and the milliseconds it is sent as.
    const WHOLE_SECONDS: u64 = 90;
    const WHOLE_SECONDS_MS: u64 = 90_000;
    /// A lifetime of a millisecond and a half, sent as one millisecond.
    const SUB_MILLISECOND_MICROS: u64 = 1_500;
    const SUB_MILLISECOND_MS: u64 = 1;

    #[test]
    fn only_a_standalone_scan_can_dial_without_waiting_for_a_login_card() {
        use super::{CardOperation, CardWait, TravelRequest};

        let scan = |fingerprint| {
            CardOperation::ReadTravelDocument(
                TravelRequest::reconstruct(TravelRequest::PORTRAIT, fingerprint).unwrap(),
            )
        };
        let card = CertificateFingerprint::of_certificate(CERTIFICATE);
        assert_eq!(CardWait::for_operation(&scan(None)), CardWait::Report);
        assert_eq!(
            CardWait::for_operation(&scan(Some(card))),
            CardWait::Present
        );
        assert_eq!(
            CardWait::for_operation(&CardOperation::ReadIdentity),
            CardWait::Present
        );
    }

    #[test]
    fn the_phones_reader_is_named_only_for_an_absent_card_beside_an_attached_reader() {
        let present = CardPresence::Present(
            CertificateFingerprint::of_certificate(CERTIFICATE),
            RappSigningAvailability::Available,
            RappCardTravel::Unavailable,
        );
        for (card, reader, request) in [
            (
                CardPresence::Absent,
                CardReader::Attached,
                CardRequest::InPhoneReader,
            ),
            (
                CardPresence::Absent,
                CardReader::Absent,
                CardRequest::ToPhone,
            ),
            (present, CardReader::Attached, CardRequest::ToPhone),
            (present, CardReader::Absent, CardRequest::ToPhone),
        ] {
            for travel in [false, true] {
                assert_eq!(
                    CardRequest::of(Some(CardStatusMessage {
                        card,
                        reader,
                        travel
                    })),
                    request
                );
            }
        }
        assert_eq!(CardRequest::of(None), CardRequest::ToPhone);
    }

    #[test]
    fn an_absent_card_is_asked_for_where_the_phone_can_take_it() {
        assert_eq!(
            RemoteError::CardAbsent(CardRequest::InPhoneReader).to_string(),
            "the phone has no card; insert the card into the phone's card reader"
        );
        assert_eq!(
            RemoteError::CardAbsent(CardRequest::ToPhone).to_string(),
            "the phone has no card; present the card to the phone"
        );
    }

    fn scratch() -> std::path::PathBuf {
        let suffix = getrandom::u64().unwrap();
        std::env::temp_dir().join(format!("refineid-rapp-remote-{suffix:x}"))
    }

    /// A reader over a store in `directory` holding `records`.
    fn reader_with(
        directory: &std::path::Path,
        records: Vec<crate::store::PairingRecord>,
    ) -> RemoteReader {
        let mut store = FilePairingStore::open(directory).unwrap();
        for record in records {
            store.insert(record).unwrap();
        }
        RemoteReader::with_store(desk(), "Linux", store)
    }

    /// The synthetic name of this computer.
    fn desk() -> refineid_rapp::DisplayName {
        super::display_name_of("Linux", "alpha-desk")
    }

    /// A reader over a store in `directory` holding one paired record.
    fn reader_with_pairing(directory: &std::path::Path) -> RemoteReader {
        reader_with(directory, vec![record(PairId::from_array(PAIR_ID))])
    }

    #[test]
    fn looking_listens_without_the_lock_and_names_an_unknown_pairing() {
        let directory = scratch();
        let reader = reader_with_pairing(&directory);
        let pair_id = PairId::from_array(PAIR_ID);
        let held = SessionLock::acquire(&session_lock_path(&directory, pair_id)).unwrap();
        // Listening takes no lock: with the session held elsewhere and no
        // phone announcing this pairing on the test network, none in sight.
        assert_eq!(reader.look(pair_id), Ok(Vec::new()));
        drop(held);
        assert_eq!(reader.look(pair_id), Ok(Vec::new()));
        assert_eq!(
            reader.look(PairId::from_array(UNKNOWN_PAIR_ID)).err(),
            Some(RemoteError::NotPaired)
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn a_forgotten_phone_is_removed_immediately() {
        let directory = scratch();
        let mut reader = reader_with_pairing(&directory);
        let pair_id = PairId::from_array(PAIR_ID);
        assert_eq!(reader.forget(), Ok(()));
        assert_eq!(reader.phone(), None);
        assert!(reader.pairs().is_empty());
        assert!(!path_for(&directory, pair_id).exists());
        assert_eq!(reader.forget(), Err(RemoteError::NotPaired));
        assert_eq!(
            reader.open_session(Some(pair_id), Duration::ZERO).err(),
            Some(RemoteError::NotPaired)
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn this_computer_names_itself_by_its_system_and_host() {
        assert_eq!(desk().as_str(), "Linux - alpha-desk");
        let long_host = "\u{e9}".repeat(refineid_rapp::DISPLAY_NAME_MAX_BYTES);
        let name = super::display_name_of("Linux", &long_host);
        assert!(name.as_str().len() <= refineid_rapp::DISPLAY_NAME_MAX_BYTES);
        assert!(name.as_str().starts_with("Linux - \u{e9}"));
        assert!(
            super::local_display_name()
                .as_str()
                .starts_with(super::local_platform())
        );
    }

    #[test]
    fn a_new_pairing_replacing_the_old_removes_the_old_record() {
        let directory = scratch();
        let (old, new) = (
            PairId::from_array(PAIR_ID),
            PairId::from_array(UNKNOWN_PAIR_ID),
        );
        let mut reader = reader_with(&directory, vec![record(old), record(new)]);
        reader.supersede_others(new);
        assert!(!path_for(&directory, old).exists());
        assert!(path_for(&directory, new).exists());
        assert_eq!(reader.phone().unwrap().pair_id, new);
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn a_session_held_by_another_program_makes_the_pairing_busy() {
        let directory = scratch();
        let mut reader = reader_with_pairing(&directory);
        let pair_id = PairId::from_array(PAIR_ID);
        let held = SessionLock::acquire(&session_lock_path(&directory, pair_id)).unwrap();
        assert_eq!(
            reader.open_session(Some(pair_id), Duration::ZERO).err(),
            Some(RemoteError::Busy)
        );
        drop(held);
        // Released: allow a brief moment for the lock release to settle
        // under heavy parallel test load.
        let mut result = None;
        for _ in 0..LOCK_LOOKS {
            let res = reader.open_session(Some(pair_id), Duration::ZERO).err();
            if res != Some(RemoteError::Busy) {
                result = res;
                break;
            }
            std::thread::sleep(LOCK_STEP);
        }
        assert_eq!(result, Some(RemoteError::NotFound));
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn two_readers_on_one_store_contend_for_the_pairing() {
        /// Upper bound on waiting for the searcher thread to enter browse, so
        /// a broken search never hangs the test runner.
        const PROBE_WAIT: Duration = Duration::from_secs(5);

        #[derive(Default)]
        struct ProbeState {
            entered: bool,
            released: bool,
        }

        #[derive(Default)]
        struct ProbeGate {
            state: std::sync::Mutex<ProbeState>,
            changed: std::sync::Condvar,
        }

        struct ActiveProbeGuard(std::sync::Arc<ProbeGate>);

        impl Drop for ActiveProbeGuard {
            fn drop(&mut self) {
                *ACTIVE_GATE.lock().unwrap() = None;
                let mut state = self.0.state.lock().unwrap();
                state.released = true;
                self.0.changed.notify_all();
            }
        }

        static ACTIVE_GATE: std::sync::Mutex<Option<std::sync::Arc<ProbeGate>>> =
            std::sync::Mutex::new(None);

        fn browse_holding_lock(
            _: Duration,
            _: &[std::net::Ipv4Addr],
            _: Option<&Withdrawal>,
        ) -> Vec<StreamService> {
            let Some(gate) = ACTIVE_GATE.lock().unwrap().clone() else {
                return Vec::new();
            };
            let mut state = gate.state.lock().unwrap();
            if state.entered {
                return Vec::new();
            }
            state.entered = true;
            gate.changed.notify_all();
            let (_guard, _timeout) = gate
                .changed
                .wait_timeout_while(state, PROBE_WAIT, |current| !current.released)
                .unwrap();
            Vec::new()
        }

        fn browse_none(
            _: Duration,
            _: &[std::net::Ipv4Addr],
            _: Option<&Withdrawal>,
        ) -> Vec<StreamService> {
            Vec::new()
        }

        let gate = std::sync::Arc::new(ProbeGate::default());
        *ACTIVE_GATE.lock().unwrap() = Some(std::sync::Arc::clone(&gate));
        let _active_guard = ActiveProbeGuard(std::sync::Arc::clone(&gate));

        let directory = scratch();
        let mut first = reader_with_pairing(&directory);
        first.browse = browse_holding_lock;
        let mut second =
            RemoteReader::with_store(desk(), "Linux", FilePairingStore::open(&directory).unwrap());
        second.browse = browse_none;
        let pair_id = PairId::from_array(PAIR_ID);
        // The first reader acquires the pairing's lock before browsing and
        // holds it across the round until the contending reader has checked.
        let searcher =
            std::thread::spawn(move || first.open_session(Some(pair_id), Duration::ZERO));
        {
            let state = gate.state.lock().unwrap();
            let (_guard, wait_result) = gate
                .changed
                .wait_timeout_while(state, PROBE_WAIT, |current| !current.entered)
                .unwrap();
            assert!(
                !wait_result.timed_out(),
                "first reader did not enter browse within {PROBE_WAIT:?}"
            );
        }
        assert_eq!(
            second.open_session(Some(pair_id), Duration::ZERO).err(),
            Some(RemoteError::Busy)
        );
        {
            let mut state = gate.state.lock().unwrap();
            state.released = true;
            gate.changed.notify_all();
        }
        assert_eq!(searcher.join().unwrap().err(), Some(RemoteError::NotFound));
        let mut released = Some(RemoteError::Busy);
        for _ in 0..LOCK_LOOKS {
            released = second.open_session(Some(pair_id), Duration::ZERO).err();
            if released != Some(RemoteError::Busy) {
                break;
            }
            std::thread::sleep(LOCK_STEP);
        }
        assert_eq!(released, Some(RemoteError::NotFound));
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn a_withdrawn_reader_dials_nothing_and_keeps_the_pairing() {
        let directory = scratch();
        let withdrawal = Withdrawal::new();
        let mut reader = reader_with_pairing(&directory).following(withdrawal.clone());
        let pair_id = PairId::from_array(PAIR_ID);
        withdrawal.raise();
        let started = Instant::now();
        assert_eq!(
            reader.dial_session(pair_id, SEARCH).err(),
            Some(RemoteError::Session(SessionError::WithdrawnHere))
        );
        // No browse round ran.
        assert!(started.elapsed() < BROWSE_ROUND);
        assert!(reader.phone().is_some_and(|phone| phone.usable()));
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn a_withdrawal_ends_a_search_at_its_next_round() {
        /// A search several rounds long.
        const LONG_SEARCH: Duration = Duration::from_secs(10);
        /// How far into the search the computer quits.
        const QUIT_AFTER: Duration = Duration::from_millis(100);
        /// The rounds a search may run before it sees the withdrawal: the
        /// one in progress and its end.
        const ROUNDS_TO_STOP: u32 = 2;
        let directory = scratch();
        let withdrawal = Withdrawal::new();
        let mut reader = reader_with_pairing(&directory).following(withdrawal.clone());
        let pair_id = PairId::from_array(PAIR_ID);
        let quit = std::thread::spawn(move || {
            std::thread::sleep(QUIT_AFTER);
            withdrawal.raise();
        });
        let started = Instant::now();
        let outcome = reader.dial_session(pair_id, LONG_SEARCH);
        quit.join().unwrap();
        assert_eq!(
            outcome.err(),
            Some(RemoteError::Session(SessionError::WithdrawnHere))
        );
        assert!(started.elapsed() < BROWSE_ROUND * ROUNDS_TO_STOP);
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn a_ceremony_held_by_another_program_makes_pairing_busy() {
        let directory = scratch();
        let mut reader = reader_with_pairing(&directory);
        let held = SessionLock::acquire(&ceremony_lock_path(&directory)).unwrap();
        assert_eq!(
            reader.pair_with_code(CODE, Duration::ZERO).err(),
            Some(RemoteError::Busy)
        );
        drop(held);
        assert_eq!(
            reader.pair_with_code(CODE, Duration::ZERO).err(),
            Some(RemoteError::Pairing(PairingSearchError::NoneInPairingMode))
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn a_search_that_tried_no_phone_says_none_was_in_pairing_mode() {
        let directory = scratch();
        let mut reader = reader_with_pairing(&directory);
        let outcome = reader.pair_with_code(CODE, Duration::ZERO).err();
        assert_eq!(
            outcome.map(|error| error.to_string()),
            Some("pairing: no phone in pairing mode was found".to_owned())
        );
        assert_eq!(
            RemoteError::Pairing(PairingSearchError::NotAccepted).to_string(),
            "pairing: the code was not accepted"
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn busy_is_its_own_outcome_and_not_an_unreachable_phone() {
        assert_ne!(RemoteError::Busy, RemoteError::NotFound);
        assert_ne!(RemoteError::Busy, RemoteError::NotPaired);
        assert!(!matches!(RemoteError::Busy, RemoteError::Session(_)));
    }

    #[test]
    fn the_busy_error_names_another_program_on_this_computer() {
        assert_eq!(
            RemoteError::Busy.to_string(),
            "the phone session is held by another program on this computer"
        );
    }

    #[test]
    fn a_lifetime_is_sent_as_whole_milliseconds() {
        assert_eq!(
            lifetime_ms(Duration::from_secs(WHOLE_SECONDS)),
            WHOLE_SECONDS_MS
        );
        assert_eq!(
            lifetime_ms(Duration::from_micros(SUB_MILLISECOND_MICROS)),
            SUB_MILLISECOND_MS
        );
        assert_eq!(lifetime_ms(Duration::MAX), u64::MAX);
    }

    fn keys(local: [u8; X25519_KEY_SIZE]) -> PairingKeys {
        let pair_id = PairId::from_array(PAIR_ID);
        PairingKeys {
            discovery: DiscoveryKey::from_parts(pair_id, &local, &PEER_PUBLIC).unwrap(),
            routing: RoutingKey::from_parts(pair_id, &local, &PEER_PUBLIC).unwrap(),
            withdrawal: WithdrawalKey::from_parts(pair_id, &local, &PEER_PUBLIC).unwrap(),
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn the_local_host_name_is_short_and_never_empty() {
        let name = super::local_host_name();
        assert!(!name.is_empty());
        assert!(!name.contains('.'));
    }

    fn service(instance: &str, txt: &[(&str, String)]) -> StreamService {
        StreamService {
            instance: instance.to_owned(),
            endpoints: vec!["192.0.2.10:47110".to_owned()],
            txt: txt
                .iter()
                .map(|(key, value)| ((*key).to_owned(), value.clone()))
                .collect(),
        }
    }

    fn session(instance: &str, hints: Option<String>) -> StreamService {
        let mut txt = vec![
            ("v", refineid_rapp::WIRE_VERSION_TEXT.to_owned()),
            ("mode", "session".to_owned()),
        ];
        if let Some(hints) = hints {
            txt.push(("hints", hints));
        }
        service(instance, &txt)
    }

    fn withdrawn(instance: &str, key: &WithdrawalKey) -> StreamService {
        let name = InstanceName::new(instance).unwrap();
        let candidate = AnnouncementCandidate {
            hint: key.hint(&name, withdrawal_counter(unix_seconds())),
            last_used_ms: 1,
        };
        let record = WithdrawnRecord::assemble(&[candidate], |bytes| {
            getrandom::fill(bytes).map_err(|_| refineid_rapp::WithdrawalError::RandomUnavailable)
        })
        .unwrap();
        service(instance, &record.txt_entries())
    }

    fn names(services: &[StreamService]) -> Vec<&str> {
        services.iter().map(|svc| svc.instance.as_str()).collect()
    }

    #[test]
    fn another_wire_date_cannot_trigger_a_dial_or_withdrawal() {
        // A well-formed earlier RAPP wire date (discovery hierarchy section 4.3).
        const INCOMPATIBLE_STAMP: &str = "26.12.27";

        let mine = keys(MINE);
        let mut stale = session("refineid-stale", None);
        let mut gone = withdrawn("refineid-gone", &mine.withdrawal);
        for service in [&mut stale, &mut gone] {
            for (key, value) in &mut service.txt {
                if key == "v" {
                    INCOMPATIBLE_STAMP.clone_into(value);
                }
            }
        }
        let current = session("refineid-current", None);
        let found = sessions_for(&mine, &[stale, gone, current]).unwrap();
        assert_eq!(names(&found), ["refineid-current"]);
    }

    #[test]
    fn named_custodians_come_first_and_foreign_ones_are_never_dialed() {
        let mine = keys(MINE);
        let epoch = discovery_epoch(unix_seconds());
        let ordered = sessions_for(
            &mine,
            &[
                session("refineid-unhinted", None),
                session(
                    "refineid-foreign",
                    Some(hex(&keys(THEIRS).discovery.hint(epoch))),
                ),
                session("refineid-mine", Some(hex(&mine.discovery.hint(epoch)))),
            ],
        )
        .unwrap();
        assert_eq!(names(&ordered), ["refineid-mine", "refineid-unhinted"]);
    }

    #[test]
    fn a_withdrawal_for_the_pairing_ends_the_search() {
        let mine = keys(MINE);
        assert_eq!(
            sessions_for(
                &mine,
                &[
                    withdrawn("refineid-gone", &mine.withdrawal),
                    session("refineid-unhinted", None),
                ],
            )
            .map(|found| names(&found).len()),
            Err(RemoteError::Withdrawn)
        );
    }

    #[test]
    fn a_session_record_naming_the_pairing_outranks_its_withdrawal() {
        let mine = keys(MINE);
        let epoch = discovery_epoch(unix_seconds());
        let found = sessions_for(
            &mine,
            &[
                withdrawn("refineid-old", &mine.withdrawal),
                session("refineid-new", Some(hex(&mine.discovery.hint(epoch)))),
            ],
        )
        .unwrap();
        assert_eq!(names(&found), ["refineid-new"]);
    }

    #[test]
    fn another_pairings_withdrawal_is_ignored() {
        let mine = keys(MINE);
        let found = sessions_for(
            &mine,
            &[
                withdrawn("refineid-other", &keys(THEIRS).withdrawal),
                session("refineid-unhinted", None),
            ],
        )
        .unwrap();
        assert_eq!(names(&found), ["refineid-unhinted"]);
    }

    #[test]
    fn a_session_record_on_the_withdrawn_instance_is_never_dialed() {
        let mine = keys(MINE);
        let epoch = discovery_epoch(unix_seconds());
        let stale = session("refineid-gone", Some(hex(&mine.discovery.hint(epoch))));
        assert_eq!(
            sessions_for(
                &mine,
                &[withdrawn("refineid-gone", &mine.withdrawal), stale]
            )
            .map(|found| found.len()),
            Err(RemoteError::Withdrawn)
        );
    }

    #[test]
    fn an_ended_session_reports_its_reason_unless_a_result_arrived() {
        let certificate = CardOperationResult::Certificate(CERTIFICATE.to_vec());
        assert_eq!(
            operation_result(
                Ok(OperationOutcome::Completed(certificate.clone())),
                Some(RemoteError::Withdrawn)
            ),
            Ok(certificate)
        );
        assert_eq!(
            operation_result(Ok(OperationOutcome::Lost), Some(RemoteError::Withdrawn)),
            Err(RemoteError::Withdrawn)
        );
        assert_eq!(
            operation_result(
                Ok(OperationOutcome::Lost),
                Some(RemoteError::RevokedByPhone)
            ),
            Err(RemoteError::RevokedByPhone)
        );
        assert_eq!(
            operation_result(
                Err(AdmissionError::SessionNotHealthy),
                Some(RemoteError::Withdrawn)
            ),
            Err(RemoteError::Withdrawn)
        );
        let cancelled = OperationOutcome::Cancelled(ResultError::OperationExpired);
        assert_eq!(
            operation_result(Ok(cancelled.clone()), None),
            Err(RemoteError::Outcome(Box::new(cancelled)))
        );
    }

    #[test]
    fn every_session_preamble_is_fresh() {
        let mine = keys(MINE);
        assert_ne!(
            mine.session_preamble(TransportProfile::Stream).unwrap(),
            mine.session_preamble(TransportProfile::Stream).unwrap()
        );
        assert_ne!(
            mine.session_preamble(TransportProfile::Ble).unwrap(),
            mine.session_preamble(TransportProfile::Ble).unwrap()
        );
    }

    #[test]
    fn a_failed_session_names_its_peer_and_transport() {
        let directory = scratch();
        let reader = reader_with_pairing(&directory);
        let pair_id = PairId::from_array(PAIR_ID);
        let peer = pairing_peer_label(reader.requester.store(), pair_id);
        assert_eq!(peer, PHONE_NAME);
        let line =
            session_failure_message("Session(HandshakeFailed)", &peer, Some(SessionTier::Stream));
        assert!(line.contains(&peer));
        assert_eq!(
            line,
            format!("Session(HandshakeFailed), {peer}, {STREAM_TRANSPORT_LABEL}")
        );
        let unknown = pairing_peer_label(
            reader.requester.store(),
            PairId::from_array(UNKNOWN_PAIR_ID),
        );
        assert_eq!(unknown, UNKNOWN_PAIRING_LABEL);
        let unknown_line =
            session_failure_message("Session(Transport)", &unknown, Some(SessionTier::Stream));
        assert!(unknown_line.contains(UNKNOWN_PAIRING_LABEL));
        assert!(unknown_line.contains(STREAM_TRANSPORT_LABEL));
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn a_failure_names_the_tier_that_carried_it_or_the_tiers_searched() {
        assert_eq!(
            session_failure_message("RevokedByPhone", PHONE_NAME, Some(SessionTier::Ble)),
            format!("RevokedByPhone, {PHONE_NAME}, {BLE_TRANSPORT_LABEL}")
        );
        let unreached = session_failure_message("NotFound", PHONE_NAME, None);
        assert_eq!(
            unreached,
            format!("NotFound, {PHONE_NAME}, {SEARCHED_TIERS_LABEL}")
        );
        assert_ne!(
            unreached,
            session_failure_message("NotFound", PHONE_NAME, Some(SessionTier::Stream))
        );
    }
}
