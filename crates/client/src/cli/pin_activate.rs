// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! `pin activate [1|2]` typed arguments.

use std::process::ExitCode;

use refineid_auth::{
    ActivationCode, ActivationScheme, CardPinLengths, ManageOutcome, Pin1, Pin2, UnvalidatedSecret,
};
use refineid_pcsc::{PcscBackend, ReaderFilter};

use super::{ArgParseError, argv::RemainingArgv, verb::VerbTag};
use crate::card_pin::{
    ActivateOptions, ActivateReport, ActivationCardContext, ActivationInput, ActivationMode,
    ActivationTarget, CardPinError, PinManageSlot,
};
use crate::exit_status::ExitStatus;

/// Helpers hosted on a unit struct.
struct PinActivateHelpers;

/// What `refineid pin activate help`
/// prints. The man page refineid(1) carries the same facts.
pub const HELP: &str = "\
usage: refineid pin activate [1|2] [--allow-reactivate] [--reader SUBSTR]

First-time DVV card activation. Prompts for the activation PIN, then
new Basic PIN 1 and Signature PIN 2, or only the PIN named. Prints
nothing on success, except a line on stderr when the other PIN is
still unactivated; -v shows each step.
  --allow-reactivate  run on a card that already looks activated
  --reader S          narrow to readers whose name contains S
The card decides the activation PIN: 8 digits (the PUK) on citizen
cards issued before 13 January 2026 and on organization cards, 7 digits
on citizen cards issued from that day.
WARNING: a wrong activation PIN spends one of its tries.
";

/// Parsed `pin activate [1|2] [--allow-reactivate] [--reader SUBSTR]`
/// arguments.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ActivateArgs {
    /// The PIN to activate: the optional `1|2` argument. `None`
    /// activates both, PIN 1 then PIN 2.
    pub slot: Option<PinManageSlot>,
    /// Override the pre-flight refusal on an apparently-
    /// activated card.
    pub allow_reactivate: bool,
    /// Optional reader-name substring (`--reader SUBSTR`).
    pub reader_filter: Option<String>,
}

/// The prefix of every operator-facing message, after the PIN the
/// invocation activates.
const fn cmd(slot: Option<PinManageSlot>) -> &'static str {
    match slot {
        None => "pin activate",
        Some(PinManageSlot::Pin1) => "pin activate 1",
        Some(PinManageSlot::Pin2) => "pin activate 2",
    }
}

/// The length hint of a new PIN's first prompt: the lengths the card
/// accepts for it; none when the card accepts no length.
fn digit_hint(slot: PinManageSlot, lengths: &CardPinLengths) -> Option<String> {
    let range = match slot {
        PinManageSlot::Pin1 => lengths.pin1().accepted()?,
        PinManageSlot::Pin2 => lengths.pin2().accepted()?,
    };
    Some(if range.min() == range.max() {
        format!("{} digits", range.min())
    } else {
        format!("{}-{} digits", range.min(), range.max())
    })
}

/// The env var consulted for a new PIN; see [`ENV_NEW_PIN1`].
const fn env_new_pin(slot: PinManageSlot) -> &'static str {
    match slot {
        PinManageSlot::Pin1 => ENV_NEW_PIN1,
        PinManageSlot::Pin2 => ENV_NEW_PIN2,
    }
}

/// The PIN a one-PIN activation leaves as it was.
const fn other_pin(slot: PinManageSlot) -> PinManageSlot {
    match slot {
        PinManageSlot::Pin1 => PinManageSlot::Pin2,
        PinManageSlot::Pin2 => PinManageSlot::Pin1,
    }
}

/// Env var consulted (alpha-period debug aid) for the activation entry.
const ENV_ACTIVATION_PIN: &str = "REFINEID_ACTIVATION_PIN";
/// Env var consulted (alpha-period debug aid) for the new PIN1 value.
const ENV_NEW_PIN1: &str = "REFINEID_NEW_PIN1";
/// Env var consulted (alpha-period debug aid) for the new PIN2 value.
const ENV_NEW_PIN2: &str = "REFINEID_NEW_PIN2";

impl ActivateArgs {
    /// Execute the `pin activate` verb. Silent on success; `verbose`
    /// prints the step report. A one-PIN activation that leaves the
    /// other PIN unactivated says so on stderr.
    #[must_use]
    pub fn run(self, verbose: bool) -> ExitCode {
        let Self {
            slot,
            allow_reactivate,
            reader_filter,
        } = self;
        let cmd = cmd(slot);
        let target = slot.map_or(ActivationTarget::Both, ActivationTarget::One);
        let backend = PcscBackend;
        let typed_reader_filter = reader_filter.as_deref().map(ReaderFilter::new);
        let ctx = match crate::card_pin::classify_card_for_activation(
            &backend,
            typed_reader_filter.as_ref(),
        ) {
            Ok(c) => c,
            Err(CardPinError::ReaderPick(pe)) => {
                return super::util::reader_pick_exit(cmd, &pe);
            }
            Err(e) => {
                eprintln!("{cmd}: {e}");
                return ExitStatus::RuntimeFailure.into();
            }
        };
        // Refuse an activated card, an unsupported card, or a counter below
        // the retry floor before prompting.
        match crate::card_pin::probe_activation_gate(
            &backend,
            &ctx,
            target,
            ActivationMode::SelectedSlots,
            allow_reactivate,
        ) {
            Ok(None) => {}
            Ok(Some(refused)) => {
                let status = PinActivateHelpers::activate_outcome_status(&refused);
                super::util::show_outcome(verbose, status == ExitStatus::Ok, &refused);
                return status.into();
            }
            Err(e @ CardPinError::RetryFloor(_)) => {
                eprintln!("{cmd}: {e}");
                return ExitStatus::CardCredentialRejected.into();
            }
            Err(e) => {
                eprintln!("{cmd}: {e}");
                return ExitStatus::RuntimeFailure.into();
            }
        }
        let Some(scheme) = ctx.scheme else {
            eprintln!("{cmd}: {}", CardPinError::ActivationUnsupported);
            return ExitStatus::RuntimeFailure.into();
        };
        PinActivateHelpers::emit_preflight_event(&ctx, scheme);
        let activation_code = match PinActivateHelpers::prompt_activation_pin(cmd, scheme) {
            Ok(p) => p,
            Err(exit) => return exit,
        };
        let lengths = ctx
            .lengths
            .unwrap_or_else(|| CardPinLengths::not_listed(ctx.numbering));
        let prompt_new_pin1 = || -> Result<Pin1, ExitCode> {
            let raw = super::util::new_pin_env_or_prompt_bytes(
                cmd,
                env_new_pin(PinManageSlot::Pin1),
                super::util::pin_name(PinManageSlot::Pin1),
                digit_hint(PinManageSlot::Pin1, &lengths).as_deref(),
            )?;
            Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(raw.to_vec())).map_err(|e| {
                eprintln!("{cmd}: Basic PIN 1: {e}");
                ExitCode::from(ExitStatus::BadInvocation)
            })
        };
        let prompt_new_pin2 = || -> Result<Pin2, ExitCode> {
            let raw = super::util::new_pin_env_or_prompt_bytes(
                cmd,
                env_new_pin(PinManageSlot::Pin2),
                super::util::pin_name(PinManageSlot::Pin2),
                digit_hint(PinManageSlot::Pin2, &lengths).as_deref(),
            )?;
            Pin2::reconstruct(UnvalidatedSecret::from_owned_bytes(raw.to_vec())).map_err(|e| {
                eprintln!("{cmd}: Signature PIN 2: {e}");
                ExitCode::from(ExitStatus::BadInvocation)
            })
        };
        let (new_pin1, new_pin2) = match slot {
            None => {
                let pin1 = match prompt_new_pin1() {
                    Ok(p) => p,
                    Err(exit) => return exit,
                };
                let pin2 = match prompt_new_pin2() {
                    Ok(p) => p,
                    Err(exit) => return exit,
                };
                (Some(pin1), Some(pin2))
            }
            Some(PinManageSlot::Pin1) => match prompt_new_pin1() {
                Ok(p) => (Some(p), None),
                Err(exit) => return exit,
            },
            Some(PinManageSlot::Pin2) => match prompt_new_pin2() {
                Ok(p) => (None, Some(p)),
                Err(exit) => return exit,
            },
        };
        let result = crate::card_pin::activate(
            ctx,
            ActivateOptions {
                activation_code,
                new_pin1,
                new_pin2,
                allow_reactivate,
                mode: ActivationMode::SelectedSlots,
            },
        );
        drop(reader_filter);
        match result {
            Ok(report) => {
                let status = PinActivateHelpers::activate_outcome_status(&report);
                super::util::show_outcome(verbose, status == ExitStatus::Ok, &report);
                if let (ExitStatus::Ok, ActivationTarget::One(done)) = (status, report.target)
                    && report.other_looks_unactivated
                {
                    eprintln!(
                        "{cmd}: {} is not activated; the card is not fully active",
                        super::util::pin_name(other_pin(done))
                    );
                }
                status.into()
            }
            Err(CardPinError::ReaderPick(pe)) => super::util::reader_pick_exit(cmd, &pe),
            Err(
                e @ (CardPinError::PinInput(_)
                | CardPinError::PinLength(_)
                | CardPinError::RetryFloor(_)
                | CardPinError::Pin2ChangeRequired),
            ) => {
                eprintln!("{cmd}: {e}");
                ExitStatus::CardCredentialRejected.into()
            }
            Err(e) => {
                eprintln!("{cmd}: {e}");
                ExitStatus::RuntimeFailure.into()
            }
        }
    }

    /// Parse the post-subcommand argv slice.
    ///
    /// # Errors
    /// [`ArgParseError`] for any shape violation.
    pub fn parse(argv: RemainingArgv) -> Result<Self, ArgParseError> {
        let mut slot: Option<PinManageSlot> = None;
        let mut allow_reactivate = false;
        let mut reader_filter: Option<String> = None;
        let tokens = argv.into_vec();
        let mut iter = tokens.iter();
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--allow-reactivate" => allow_reactivate = true,
                "--reader" => {
                    let value = iter.next().ok_or(ArgParseError::MissingValue {
                        cmd: VerbTag::PinActivate,
                        flag: "--reader",
                    })?;
                    reader_filter = Some(value.clone());
                }
                other => match super::util::pin_number(other) {
                    Some(number) if slot.is_none() => slot = Some(number),
                    _ => {
                        return Err(ArgParseError::Unexpected {
                            cmd: VerbTag::PinActivate,
                            got: other.to_owned(),
                        });
                    }
                },
            }
        }
        Ok(Self {
            slot,
            allow_reactivate,
            reader_filter,
        })
    }
}

impl PinActivateHelpers {
    /// Emit the `card.activate.preflight.ready` JSONL event.
    fn emit_preflight_event(ctx: &ActivationCardContext, scheme: ActivationScheme) {
        let card_issued = ctx.validity_start.map_or_else(String::new, |start| {
            format!(
                "{:04}-{:02}-{:02}",
                start.year(),
                start.month(),
                start.day()
            )
        });
        let activation_pin_length_str = format!("{}", scheme.activation_entry_digit_count());
        let model = ctx.model;
        crate::events::CardActivatePreflightReady {
            card_issued: &card_issued,
            card_type: model.map_or("", |m| m.card_type().as_dvv_label()),
            card_vendor: model.map_or("", |m| m.vendor().as_dvv_label()),
            card_vendor_product: model.map_or("", |m| m.vendor_product()),
            card_vendor_product_version: model.map_or("", |m| m.vendor_product_version()),
            fineid_specification: model.map_or("", |m| m.fineid_specification()),
            fineid_specification_version: model.map_or("", |m| m.fineid_specification_version()),
            activation_pin_length: &activation_pin_length_str,
            wrong_tries_to_lock: "5",
            attempts_this_invocation: "1",
        }
        .emit();
    }

    /// Prompt for the activation entry, validate it against `scheme` at the
    /// trust boundary, and return the zeroizing [`ActivationInput`].
    fn prompt_activation_pin(
        cmd: &str,
        scheme: ActivationScheme,
    ) -> Result<ActivationInput, ExitCode> {
        let mut raw = super::util::pin_env_or_prompt_bytes(
            cmd,
            ENV_ACTIVATION_PIN,
            super::util::PROMPT_ACTIVATION_PIN,
        )?;
        let _verified: ActivationCode =
            ActivationCode::reconstruct(UnvalidatedSecret::from_owned_bytes(raw.to_vec()), scheme)
                .map_err(|e| {
                    eprintln!("{cmd}: activation PIN: {e}");
                    ExitCode::from(ExitStatus::BadInvocation)
                })?;
        ActivationInput::reconstruct(UnvalidatedSecret::from_owned_bytes(core::mem::take(
            &mut *raw,
        )))
        .map_err(|e| {
            eprintln!("{cmd}: activation PIN: {e}");
            ExitCode::from(ExitStatus::BadInvocation)
        })
    }

    /// Translate the [`ActivateReport`] into an [`ExitStatus`].
    fn activate_outcome_status(report: &ActivateReport) -> ExitStatus {
        if report.all_set() {
            return ExitStatus::Ok;
        }
        match (&report.pin1_outcome, &report.pin2_outcome) {
            (None, None) => ExitStatus::NoReaders,
            (o1, o2)
                if matches!(
                    o1,
                    Some(ManageOutcome::WrongCredential { .. } | ManageOutcome::Locked)
                ) || matches!(
                    o2,
                    Some(ManageOutcome::WrongCredential { .. } | ManageOutcome::Locked)
                ) =>
            {
                ExitStatus::CardCredentialRejected
            }
            _ => ExitStatus::RuntimeFailure,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::argv::fixtures::remaining_argv as argv;
    use crate::test_util::{TestResult, check, check_true};

    #[test]
    fn a_card_listing_no_lengths_hints_the_fineid_bounds() -> TestResult {
        let lengths = CardPinLengths::not_listed(refineid_auth::PinReferenceScheme::Citizen);
        check(
            &digit_hint(PinManageSlot::Pin1, &lengths).as_deref(),
            &Some("4-12 digits"),
            "PIN 1 hint",
        )?;
        check(
            &digit_hint(PinManageSlot::Pin2, &lengths).as_deref(),
            &Some("6-12 digits"),
            "PIN 2 hint",
        )
    }

    #[test]
    fn defaults() -> TestResult {
        let a = ActivateArgs::parse(argv(&[]))?;
        check_true(a.slot.is_none(), "both PINs")?;
        check_true(!a.allow_reactivate, "allow_reactivate=false")?;
        check_true(a.reader_filter.is_none(), "reader_filter=None")
    }

    #[test]
    fn parses_allow_reactivate_and_reader() -> TestResult {
        let a = ActivateArgs::parse(argv(&["--allow-reactivate", "--reader", "ACS"]))?;
        check_true(a.allow_reactivate, "allow_reactivate=true")?;
        check(&a.reader_filter.as_deref(), &Some("ACS"), "reader_filter")
    }

    #[test]
    fn parses_optional_pin_number() -> TestResult {
        let a = ActivateArgs::parse(argv(&["2", "--allow-reactivate"]))?;
        check(&a.slot, &Some(PinManageSlot::Pin2), "slot")?;
        check_true(a.allow_reactivate, "allow_reactivate=true")?;
        for bad in [&["3"][..], &["1", "2"]] {
            check_true(
                matches!(
                    ActivateArgs::parse(argv(bad)),
                    Err(ArgParseError::Unexpected { .. })
                ),
                &format!("{bad:?} rejected"),
            )?;
        }
        Ok(())
    }

    #[test]
    fn unknown_flag_rejected() -> TestResult {
        let r = ActivateArgs::parse(argv(&["--enforce-strong"]));
        check_true(
            matches!(r, Err(ArgParseError::Unexpected { .. })),
            "Unexpected(--enforce-strong)",
        )
    }
}
