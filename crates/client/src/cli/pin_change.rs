// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! `pin change 1|2` typed arguments.

use refineid_auth::{ManageOutcome, Pin1, Pin2, UnvalidatedSecret};
use refineid_pcsc::{PcscBackend, ReaderFilter};

use super::{ArgParseError, argv::RemainingArgv, verb::VerbTag};
use crate::card_pin::{CardPinError, ChangePinCredentials, PinManageSlot};

/// What `refineid pin change help` prints. The man page
/// refineid(1) carries the same facts.
pub const HELP: &str = "\
usage: refineid pin change 1|2 [--reader SUBSTR]

Rotate Basic PIN 1 (authentication) or Signature PIN 2 (qualified
signature). Prompts for the current PIN, then the new PIN twice.
Prints nothing on success; -v shows each step.
  --reader S    narrow to readers whose name contains S
";

/// Parsed `pin change 1|2 [--reader SUBSTR]` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangePinArgs {
    /// Which PIN slot to rotate: the `1|2` argument.
    pub slot: PinManageSlot,
    /// Optional reader-name substring (`--reader SUBSTR`).
    pub reader_filter: Option<String>,
}

impl ChangePinArgs {
    /// Execute the `pin change` verb. Silent on success;
    /// `verbose` prints the step report.
    #[must_use]
    pub fn run(self, verbose: bool) -> std::process::ExitCode {
        use crate::exit_status::ExitStatus;
        let Self {
            slot,
            reader_filter,
        } = self;
        let cmd = match slot {
            PinManageSlot::Pin1 => "pin change 1",
            PinManageSlot::Pin2 => "pin change 2",
        };
        let label = super::util::pin_name(slot);
        let backend = PcscBackend;
        let typed_reader_filter = reader_filter.as_deref().map(ReaderFilter::new);
        let session =
            match crate::card_pin::establish_card_session(&backend, typed_reader_filter.as_ref()) {
                Ok(s) => s,
                Err(CardPinError::ReaderPick(pe)) => {
                    return super::util::reader_pick_exit(cmd, &pe);
                }
                Err(e) => {
                    eprintln!("{cmd}: {e}");
                    return ExitStatus::RuntimeFailure.into();
                }
            };
        let ctx = session.into_pin_management_context();
        // A change presents the current PIN, so it is a PIN attempt: refuse
        // a PIN that reads as blocked or never set, or one below the retry
        // floor, before prompting.
        match crate::card_pin::probe_change_gate(&backend, &ctx, slot) {
            Ok(_) => {}
            Err(refusal @ CardPinError::RetryFloor(_)) => {
                eprintln!("{cmd}: {refusal}");
                return ExitStatus::CardCredentialRejected.into();
            }
            Err(error) => {
                eprintln!("{cmd}: {error}");
                return ExitStatus::RuntimeFailure.into();
            }
        }
        let (current_env, new_env) = match slot {
            PinManageSlot::Pin1 => ("REFINEID_CURRENT_PIN1", "REFINEID_NEW_PIN1"),
            PinManageSlot::Pin2 => ("REFINEID_CURRENT_PIN2", "REFINEID_NEW_PIN2"),
        };
        let current_raw = match super::util::pin_env_or_prompt_bytes(
            cmd,
            current_env,
            &format!("current {label}: "),
        ) {
            Ok(p) => p,
            Err(exit) => return exit.into(),
        };
        let new_raw = match super::util::new_pin_env_or_prompt_bytes(cmd, new_env, label, None) {
            Ok(p) => p,
            Err(exit) => return exit,
        };
        let credentials = match slot {
            PinManageSlot::Pin1 => {
                let current = match Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(
                    current_raw.to_vec(),
                )) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("{cmd}: current {label}: {e}");
                        return ExitStatus::BadInvocation.into();
                    }
                };
                let new = match Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(
                    new_raw.to_vec(),
                )) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("{cmd}: new {label}: {e}");
                        return ExitStatus::BadInvocation.into();
                    }
                };
                ChangePinCredentials::Pin1 { current, new }
            }
            PinManageSlot::Pin2 => {
                let current = match Pin2::reconstruct(UnvalidatedSecret::from_owned_bytes(
                    current_raw.to_vec(),
                )) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("{cmd}: current {label}: {e}");
                        return ExitStatus::BadInvocation.into();
                    }
                };
                let new = match Pin2::reconstruct(UnvalidatedSecret::from_owned_bytes(
                    new_raw.to_vec(),
                )) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("{cmd}: new {label}: {e}");
                        return ExitStatus::BadInvocation.into();
                    }
                };
                ChangePinCredentials::Pin2 { current, new }
            }
        };
        drop(current_raw);
        drop(new_raw);
        match crate::card_pin::change_pin(&backend, ctx, credentials) {
            Ok(report) => {
                let succeeded = matches!(report.outcome, ManageOutcome::Ok);
                super::util::show_outcome(verbose, succeeded, &report);
                match report.outcome {
                    ManageOutcome::Ok => ExitStatus::Ok.into(),
                    ManageOutcome::WrongCredential { .. } | ManageOutcome::Locked => {
                        ExitStatus::CardCredentialRejected.into()
                    }
                    ManageOutcome::Other(_) => ExitStatus::RuntimeFailure.into(),
                }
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

    /// Parse the post-subcommand argv slice: the required `1|2`
    /// and the options, in any order.
    ///
    /// # Errors
    /// [`ArgParseError`] for any shape violation.
    pub fn parse(argv: RemainingArgv) -> Result<Self, ArgParseError> {
        let cmd = VerbTag::PinChange;
        let mut slot: Option<PinManageSlot> = None;
        let mut reader_filter: Option<String> = None;
        let tokens = argv.into_vec();
        let mut iter = tokens.iter();
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--reader" => {
                    let value = iter.next().ok_or(ArgParseError::MissingValue {
                        cmd,
                        flag: "--reader",
                    })?;
                    reader_filter = Some(value.clone());
                }
                other => match super::util::pin_number(other) {
                    Some(number) if slot.is_none() => slot = Some(number),
                    _ => {
                        return Err(ArgParseError::Unexpected {
                            cmd,
                            got: other.to_owned(),
                        });
                    }
                },
            }
        }
        let slot = slot.ok_or(ArgParseError::Required {
            cmd,
            name: super::util::PIN_NUMBER,
        })?;
        Ok(Self {
            slot,
            reader_filter,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::argv::fixtures::remaining_argv as argv;
    use crate::test_util::{TestResult, check, check_true};

    #[test]
    fn parses_pin_number_with_no_reader_filter() -> TestResult {
        let a = ChangePinArgs::parse(argv(&["1"]))?;
        check_true(a.reader_filter.is_none(), "reader_filter=None")?;
        check(&a.slot, &PinManageSlot::Pin1, "slot")
    }

    #[test]
    fn parses_reader_filter_before_pin_number() -> TestResult {
        let a = ChangePinArgs::parse(argv(&["--reader", "Synthetic Card Reader", "2"]))?;
        check(
            &a.reader_filter.as_deref(),
            &Some("Synthetic Card Reader"),
            "reader_filter",
        )?;
        check(&a.slot, &PinManageSlot::Pin2, "slot")
    }

    #[test]
    fn pin_number_is_required_and_one_or_two() -> TestResult {
        check_true(
            matches!(
                ChangePinArgs::parse(argv(&[])),
                Err(ArgParseError::Required { .. })
            ),
            "missing number",
        )?;
        for bad in [&["3"][..], &["0"], &["pin1"], &["1", "2"], &["1", "1"]] {
            check_true(
                matches!(
                    ChangePinArgs::parse(argv(bad)),
                    Err(ArgParseError::Unexpected { .. })
                ),
                &format!("{bad:?} rejected"),
            )?;
        }
        Ok(())
    }

    #[test]
    fn unknown_flag_rejected() -> TestResult {
        let r = ChangePinArgs::parse(argv(&["1", "--enforce-strong"]));
        check_true(
            matches!(r, Err(ArgParseError::Unexpected { .. })),
            "Unexpected",
        )
    }

    #[test]
    fn reader_without_value_rejected() -> TestResult {
        let r = ChangePinArgs::parse(argv(&["1", "--reader"]));
        check_true(
            matches!(r, Err(ArgParseError::MissingValue { .. })),
            "MissingValue",
        )
    }
}
