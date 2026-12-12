// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! `refineid pin change 1|2` / `pin unblock 1|2` / `pin activate [1|2]`.
//!
//! Card-session binding, counter-safe pre-flight gating, retry-floor
//! enforcement, and transactional PIN maintenance live in
//! [`refineid_card_ops`]. This module re-exports those types and adds the
//! Unix client's structured observability events (`card.target`,
//! `card.activate.*`) and APDU header tracing around each operation.

use refineid_auth::{ActivationScheme, PinStatus, Puk};
use refineid_pcsc::{PcscBackend, ReaderFilter};

pub use refineid_card_ops::{
    ActivateOptions, ActivatePreflightOutcome, ActivateReport, ActivationCardContext,
    ActivationEvidence, ActivationInput, ActivationMode, ActivationTarget, BoundCardSession,
    CardPinError, ChangePinCredentials, ChangePinReport, PIN2_CHANGE_NOTICE, PinActivation,
    PinManageSlot, PinManagementCardContext, QualifiedApplication, UnblockGateReport,
    UnblockPinReport, UnblockPinTarget, ensure_serial, judge_activation, pin2_requires_change,
    re_verify_session,
};

use crate::apdu_trace::TracingPcscBackend;

/// Opens and binds a card session on the picked contact reader.
///
/// # Errors
/// As [`refineid_card_ops::establish_card_session`].
pub fn establish_card_session(
    backend: &PcscBackend,
    reader_filter: Option<&ReaderFilter>,
) -> Result<BoundCardSession, CardPinError> {
    refineid_card_ops::establish_card_session(backend, reader_filter)
}

/// Opens and binds a session on the picked contact reader and promotes it into
/// [`ActivationCardContext`].
///
/// # Errors
/// As [`refineid_card_ops::classify_card_for_activation`].
pub fn classify_card_for_activation(
    backend: &PcscBackend,
    reader_filter: Option<&ReaderFilter>,
) -> Result<ActivationCardContext, CardPinError> {
    refineid_card_ops::classify_card_for_activation(backend, reader_filter)
}

/// Runs the counter-safe pre-prompt gate for [`change_pin`].
///
/// # Errors
/// As [`refineid_card_ops::probe_change_gate`].
pub fn probe_change_gate(
    backend: &PcscBackend,
    ctx: &PinManagementCardContext,
    slot: PinManageSlot,
) -> Result<PinStatus, CardPinError> {
    refineid_card_ops::probe_change_gate(backend, ctx, slot)
}

/// Runs the counter-safe pre-prompt gate for [`unblock_pin`].
///
/// # Errors
/// As [`refineid_card_ops::probe_unblock_gate`].
pub fn probe_unblock_gate(
    backend: &PcscBackend,
    ctx: &PinManagementCardContext,
) -> Result<PinStatus, CardPinError> {
    refineid_card_ops::probe_unblock_gate(backend, ctx)
}

/// Runs the counter-safe pre-prompt gate for [`unblock_pin`] and also probes
/// the target PIN slot's current counter-safe status.
///
/// # Errors
/// As [`refineid_card_ops::probe_unblock_gate_for_slot`].
pub fn probe_unblock_gate_for_slot(
    backend: &PcscBackend,
    ctx: &PinManagementCardContext,
    slot: PinManageSlot,
) -> Result<UnblockGateReport, CardPinError> {
    refineid_card_ops::probe_unblock_gate_for_slot(backend, ctx, slot)
}

/// Runs the counter-safe activation pre-flight gate on a read-only session so
/// callers can refuse before prompting for the activation PIN and new PINs.
///
/// Emits `card.activate.preflight.refused` when pre-flight refuses the run.
///
/// # Errors
/// As [`refineid_card_ops::probe_activation_gate`].
pub fn probe_activation_gate(
    backend: &PcscBackend,
    ctx: &ActivationCardContext,
    target: ActivationTarget,
    mode: ActivationMode,
    allow_reactivate: bool,
) -> Result<Option<ActivateReport>, CardPinError> {
    let outcome =
        refineid_card_ops::probe_activation_gate(backend, ctx, target, mode, allow_reactivate)?;
    if let Some(refused) = &outcome {
        emit_preflight_refused(refused);
    }
    Ok(outcome)
}

/// Rotates Basic PIN 1 or Signature PIN 2 inside a single transactional PIN
/// sequence that resets the card on exit, emitting `card.target` first.
///
/// # Errors
/// As [`refineid_card_ops::change_pin`].
pub fn change_pin(
    backend: &PcscBackend,
    ctx: PinManagementCardContext,
    credentials: ChangePinCredentials,
) -> Result<ChangePinReport, CardPinError> {
    let person = ctx.identity().person_string();
    let card_serial = ctx.identity().best_serial().unwrap_or("");
    crate::events::CardTarget {
        device: ctx.reader_id().as_str(),
        card: card_serial,
        person: &person,
    }
    .emit();
    refineid_card_ops::change_pin(backend, ctx, credentials)
}

/// Unblocks and replaces Basic PIN 1 or Signature PIN 2 with the PUK inside a
/// single transactional PIN sequence that resets the card on exit, emitting
/// `card.target` first.
///
/// # Errors
/// As [`refineid_card_ops::unblock_pin`].
pub fn unblock_pin(
    backend: &PcscBackend,
    ctx: PinManagementCardContext,
    puk: Puk,
    new_pin: UnblockPinTarget,
) -> Result<UnblockPinReport, CardPinError> {
    let person = ctx.identity().person_string();
    let card_serial = ctx.identity().best_serial().unwrap_or("");
    crate::events::CardTarget {
        device: ctx.reader_id().as_str(),
        card: card_serial,
        person: &person,
    }
    .emit();
    refineid_card_ops::unblock_pin(backend, ctx, puk, new_pin)
}

/// Runs FINEID factory activation inside a single APDU-traced transactional
/// PIN sequence, emitting `card.target` and the `card.activate.*` audit
/// events.
///
/// # Errors
/// As [`refineid_card_ops::activate`].
pub fn activate(
    ctx: ActivationCardContext,
    options: ActivateOptions,
) -> Result<ActivateReport, CardPinError> {
    let reader_label = ctx.reader_id.as_str().to_owned();
    let person = ctx.identity.person_string();
    let card_serial = ctx.identity.best_serial().unwrap_or("").to_owned();
    let scheme = ctx.scheme;
    crate::events::CardTarget {
        device: &reader_label,
        card: &card_serial,
        person: &person,
    }
    .emit();

    match refineid_card_ops::activate(&TracingPcscBackend, ctx, options) {
        Ok(report) => {
            if report.pin1_outcome.is_none() && report.pin2_outcome.is_none() {
                emit_preflight_refused(&report);
            } else {
                if let Some(scheme) = scheme {
                    emit_scheme_selected(scheme);
                }
                if let Some(outcome) = report.pin1_outcome {
                    let rendered = format!("{outcome:?}");
                    crate::events::CardActivatePin1Set {
                        reader: &report.reader,
                        outcome: &rendered,
                    }
                    .emit();
                }
                if let Some(outcome) = report.pin2_outcome {
                    let rendered = format!("{outcome:?}");
                    crate::events::CardActivatePin2Set {
                        reader: &report.reader,
                        outcome: &rendered,
                    }
                    .emit();
                }
            }
            Ok(report)
        }
        Err(CardPinError::ActivationLengthMismatch { scheme, expected }) => {
            crate::events::CardActivatePreflightLengthMismatch {
                reader: &reader_label,
                activation_scheme: &format!("{scheme:?}"),
                expected_length: &format!("{expected}"),
            }
            .emit();
            Err(CardPinError::ActivationLengthMismatch { scheme, expected })
        }
        Err(error) => Err(error),
    }
}

fn emit_preflight_refused(report: &ActivateReport) {
    let (pin1, pin2) = match report.preflight {
        ActivatePreflightOutcome::AwaitsActivation { pin1, pin2 }
        | ActivatePreflightOutcome::NothingAwaits { pin1, pin2 } => (pin1, pin2),
    };
    let pin1_status = format!("{pin1:?}");
    let pin2_status = format!("{pin2:?}");
    crate::events::CardActivatePreflightRefused {
        reader: &report.reader,
        pin1_status: &pin1_status,
        pin2_status: &pin2_status,
    }
    .emit();
}

fn emit_scheme_selected(activation_scheme: ActivationScheme) {
    let (scheme, apdu_ins, section) = match activation_scheme {
        ActivationScheme::PresetActivationPin => ("preset_activation_pin", "24", "4.6.2"),
        ActivationScheme::ActivationCodeIsPuk => ("activation_code_is_puk", "2c", "4.6.1"),
    };
    crate::events::CardActivateSchemeSelected {
        scheme,
        apdu_ins,
        fineid_s4_1_section: section,
    }
    .emit();
}
