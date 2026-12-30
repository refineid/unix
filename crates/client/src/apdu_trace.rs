// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! APDU-level structured tracing for the `pin activate` flow.
//!
//! [`ApduTraceTransport`] is a thin [`CardTransport`] middleware
//! that records every command APDU + its response on stderr in
//! the project's JSON Lines event format (see
//! `Documentation/architecture/observability.md`). It pairs each
//! call with a monotonic step counter so a log scraper can match a
//! tx event with the matching rx event without resorting to
//! ordering by timestamp.
//!
//! Command and response data are redacted at the source. Only
//! public command headers, byte lengths, status words, and
//! transport outcomes reach the event sink; credential APDUs
//! never expose their header or body bytes to tracing.

use refineid_apdu::{
    CardTransport, CommandApdu, CredentialCommand, ResponseApdu, TransportOutcome,
};
use refineid_card_ops::{CardOpsBackend, PinSequenceTransport};
use refineid_pcsc::{
    PcscBackend, PcscCard, PcscError, ReaderAccessCap, ReaderBackend, ReaderId, ReaderInfo,
};

/// Placeholder header string emitted for [`CredentialCommand`] transmissions
/// so credential wire bytes never cross the tracing boundary.
const REDACTED_CREDENTIAL_HEADER: &str = "credential";

/// Transport-layer middleware that records every APDU sent
/// through it as a `card.activate.apdu.{tx,rx}` event pair.
pub struct ApduTraceTransport<T: CardTransport> {
    /// Wrapped transport that does the actual PC/SC I/O.
    inner: T,
    /// Sequential APDU step counter, used as the `step` field
    /// in each emitted `card.activate.apdu.{tx,rx}` event.
    step: u32,
}

impl<T: CardTransport> core::fmt::Debug for ApduTraceTransport<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ApduTraceTransport")
            .field("step", &self.step)
            .field("inner", &"<CardTransport>")
            .finish()
    }
}

impl<T: CardTransport> ApduTraceTransport<T> {
    /// Wrap an already-opened transport in the trace middleware.
    #[must_use]
    pub const fn new(inner: T) -> Self {
        Self { inner, step: 0 }
    }

    /// Reclaim the inner transport.
    pub fn into_inner(self) -> T {
        self.inner
    }

    /// Record the response or transport outcome for one step.
    fn record_outcome(&self, step: &str, outcome: &Result<TransportOutcome, T::Error>) {
        match outcome {
            Ok(TransportOutcome::Response(response)) => {
                Self::emit_response(step, response);
            }
            Ok(other) => {
                Self::emit_non_response(step, other);
            }
            Err(_) => {
                crate::events::CardActivateApduRx {
                    step,
                    response_len: 0,
                    sw: "",
                    transport_outcome: "Error",
                }
                .emit();
            }
        }
    }
}

impl<T: CardTransport> CardTransport for ApduTraceTransport<T> {
    type Error = T::Error;

    fn transmit(&mut self, apdu: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        self.step = self.step.wrapping_add(1);
        let step_str = format!("{}", self.step);
        let bytes = apdu.as_bytes();
        // Never substitute a partial header or data bytes for CLA/INS/P1/P2.
        let header_hex = bytes
            .first_chunk::<{ refineid_apdu::command::APDU_HEADER_LEN }>()
            .map_or_else(|| REDACTED_CREDENTIAL_HEADER.to_owned(), hex::encode);
        crate::events::CardActivateApduTx {
            step: &step_str,
            header_hex: &header_hex,
            command_len: bytes.len(),
        }
        .emit();

        let outcome = self.inner.transmit(apdu);
        self.record_outcome(&step_str, &outcome);
        outcome
    }

    fn transmit_credential(
        &mut self,
        command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        self.step = self.step.wrapping_add(1);
        let step_str = format!("{}", self.step);
        let command_len = command.len();
        crate::events::CardActivateApduTx {
            step: &step_str,
            header_hex: REDACTED_CREDENTIAL_HEADER,
            command_len,
        }
        .emit();

        let outcome = self.inner.transmit_credential(command);
        self.record_outcome(&step_str, &outcome);
        outcome
    }
}

impl<T: CardTransport> ApduTraceTransport<T> {
    /// Emit a `card.activate.apdu.rx` event with the response
    /// length and status word.
    fn emit_response(step: &str, response: &ResponseApdu) {
        let sw_str = format!("{:04X}", response.status_word().as_u16());
        crate::events::CardActivateApduRx {
            step,
            response_len: response.body.len(),
            sw: &sw_str,
            transport_outcome: "",
        }
        .emit();
    }

    /// Emit a `card.activate.apdu.rx` event for a non-response
    /// transport outcome (`NoCard`, `TimeoutUnknownState`,
    /// `CardReset`, etc.) so the trace stays continuous.
    fn emit_non_response(step: &str, outcome: &TransportOutcome) {
        let label = match outcome {
            TransportOutcome::Response(_) => "Response",
            TransportOutcome::NoCard => "NoCard",
            TransportOutcome::TimeoutUnknownState => "TimeoutUnknownState",
            TransportOutcome::CardReset => "CardReset",
            TransportOutcome::ProtocolDesync => "ProtocolDesync",
            TransportOutcome::ReaderRemoved => "ReaderRemoved",
        };
        crate::events::CardActivateApduRx {
            step,
            response_len: 0,
            sw: "",
            transport_outcome: label,
        }
        .emit();
    }
}

/// [`PcscBackend`] wrapper that installs [`ApduTraceTransport`] around the
/// transactional transport of [`CardOpsBackend::run_pin_sequence`].
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TracingPcscBackend;

impl ReaderBackend for TracingPcscBackend {
    type Transport = PcscCard;
    type Error = PcscError;

    fn enumerate(&self) -> Result<Vec<ReaderInfo>, Self::Error> {
        PcscBackend.enumerate()
    }

    fn card_events(&self, reader: &ReaderId) -> Result<u32, Self::Error> {
        PcscBackend.card_events(reader)
    }

    fn open_exclusive(
        &self,
        reader: &ReaderId,
        cap: ReaderAccessCap,
    ) -> Result<Self::Transport, Self::Error> {
        PcscBackend.open_exclusive(reader, cap)
    }
}

impl CardOpsBackend for TracingPcscBackend {
    fn run_pin_sequence<R>(
        &self,
        card: Self::Transport,
        body: impl FnOnce(&mut PinSequenceTransport<'_, Self::Error>) -> R,
    ) -> Result<R, Self::Error> {
        card.pin_sequence(|tx| {
            let mut traced = ApduTraceTransport::new(tx);
            let mut wrapped = PinSequenceTransport::new(&mut traced);
            body(&mut wrapped)
        })
    }

    fn map_error(error: PcscError) -> refineid_card_ops::CardPinError {
        <PcscBackend as CardOpsBackend>::map_error(error)
    }
}
