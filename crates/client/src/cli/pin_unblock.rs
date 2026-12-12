// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! `pin unblock 1|2` typed arguments.

use refineid_auth::{ManageOutcome, Pin1, Pin2, PinStatus, Puk, UnvalidatedSecret};
use refineid_pcsc::{PcscBackend, ReaderFilter};

use super::{ArgParseError, argv::RemainingArgv, verb::VerbTag};
use crate::card_pin::{CardPinError, PinManageSlot, UnblockPinTarget};

/// The note printed before the PUK prompt when the target PIN's
/// counter reads no tries left. Where the PIN changed flag is not
/// readable a blocked PIN and a never-set PIN read the same, and the
/// PUK resets either, so the reading is noted, never refused.
fn no_tries_left_note(label: &str, status: Option<PinStatus>) -> Option<String> {
    match status? {
        PinStatus::Remaining(retries) if retries.is_exhausted() => Some(format!(
            "{label} reads {} tries left, blocked or never set; the PUK resets either.",
            retries.get()
        )),
        PinStatus::Remaining(_)
        | PinStatus::Verified
        | PinStatus::NoInfo
        | PinStatus::Locked
        | PinStatus::Other(_) => None,
    }
}

/// What `refineid pin unblock help` prints. The man page
/// refineid(1) carries the same facts.
pub const HELP: &str = "\
usage: refineid pin unblock 1|2 [--reader SUBSTR]

Unblock Basic PIN 1 or Signature PIN 2 with the PUK and set a new PIN.
Prints nothing on success; -v shows each step.
  --reader S  narrow to readers whose name contains S
DANGER: a wrong PUK decrements the PUK counter; exhausting it
permanently bricks the card.
";

/// Parsed `pin unblock 1|2 [--reader SUBSTR]` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnblockPinArgs {
    /// Which PIN slot to unblock: the `1|2` argument.
    pub slot: PinManageSlot,
    /// Optional reader-name substring (`--reader SUBSTR`).
    pub reader_filter: Option<String>,
}

impl UnblockPinArgs {
    /// Execute the `pin unblock` verb. Silent on success;
    /// `verbose` prints the step report.
    #[must_use]
    pub fn run(self, verbose: bool) -> std::process::ExitCode {
        use crate::exit_status::ExitStatus;
        let Self {
            slot,
            reader_filter,
        } = self;
        let cmd = match slot {
            PinManageSlot::Pin1 => "pin unblock 1",
            PinManageSlot::Pin2 => "pin unblock 2",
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
        // The reset presents the PUK: refuse below its retry floor before
        // prompting. The PIN's own counter gates nothing; a reading of no
        // tries left is noted, since it is blocked or never set.
        match crate::card_pin::probe_unblock_gate_for_slot(&backend, &ctx, slot) {
            Ok(gate) => {
                if let Some(note) = no_tries_left_note(label, gate.target_status) {
                    eprintln!("{cmd}: {note}");
                }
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
        let puk_raw = match super::util::prompt_pin_bytes(cmd, super::util::PROMPT_PUK) {
            Ok(p) => p,
            Err(exit) => return exit.into(),
        };
        let puk = match Puk::reconstruct(UnvalidatedSecret::from_owned_bytes(puk_raw.to_vec())) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("{cmd}: PUK: {e}");
                return ExitStatus::BadInvocation.into();
            }
        };
        drop(puk_raw);
        let new_raw = match super::util::prompt_new_pin_pair_bytes(cmd, label, None) {
            Ok(p) => p,
            Err(exit) => return exit,
        };
        let target = match slot {
            PinManageSlot::Pin1 => {
                match Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(new_raw.to_vec())) {
                    Ok(p) => UnblockPinTarget::Pin1(p),
                    Err(e) => {
                        eprintln!("{cmd}: new {label}: {e}");
                        return ExitStatus::BadInvocation.into();
                    }
                }
            }
            PinManageSlot::Pin2 => {
                match Pin2::reconstruct(UnvalidatedSecret::from_owned_bytes(new_raw.to_vec())) {
                    Ok(p) => UnblockPinTarget::Pin2(p),
                    Err(e) => {
                        eprintln!("{cmd}: new {label}: {e}");
                        return ExitStatus::BadInvocation.into();
                    }
                }
            }
        };
        drop(new_raw);
        match crate::card_pin::unblock_pin(&backend, ctx, puk, target) {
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
        let cmd = VerbTag::PinUnblock;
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
    use refineid_apdu::status_word::PinRetries;

    use super::*;
    use crate::cli::argv::fixtures::remaining_argv as argv;
    use crate::test_util::{TestResult, check, check_true};

    /// The `63C0` "0 tries left" answer.
    const NO_TRIES_LEFT: u8 = 0;
    /// A typical non-exhausted retry count.
    const TYPICAL_TRIES: u8 = 3;

    fn remaining(count: u8) -> Result<PinStatus, &'static str> {
        PinRetries::from_nibble(count)
            .map(PinStatus::Remaining)
            .ok_or("tries fit a nibble")
    }

    /// Only a counter at no tries left draws the note: the reading a
    /// blocked and a never-set PIN share.
    #[test]
    fn a_pin_at_no_tries_left_is_noted_not_refused() -> TestResult {
        let label = PinManageSlot::Pin2.label();
        let note = no_tries_left_note(label, Some(remaining(NO_TRIES_LEFT)?)).unwrap_or_default();
        check(
            &note,
            &"Signature PIN 2 reads 0 tries left, blocked or never set; the PUK resets either."
                .to_owned(),
            "note",
        )?;
        for status in [
            None,
            Some(remaining(TYPICAL_TRIES)?),
            Some(PinStatus::Locked),
            Some(PinStatus::Verified),
            Some(PinStatus::NoInfo),
        ] {
            check_true(no_tries_left_note(label, status).is_none(), "no note")?;
        }
        Ok(())
    }

    #[test]
    fn parses_pin_number() -> TestResult {
        let a = UnblockPinArgs::parse(argv(&["1"]))?;
        check_true(a.reader_filter.is_none(), "reader_filter=None")?;
        check(&a.slot, &PinManageSlot::Pin1, "slot")
    }

    #[test]
    fn parses_reader_filter() -> TestResult {
        let a = UnblockPinArgs::parse(argv(&["2", "--reader", "Synthetic Card Reader"]))?;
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
                UnblockPinArgs::parse(argv(&[])),
                Err(ArgParseError::Required { .. })
            ),
            "missing number",
        )?;
        check_true(
            matches!(
                UnblockPinArgs::parse(argv(&["3"])),
                Err(ArgParseError::Unexpected { .. })
            ),
            "3 rejected",
        )
    }

    #[test]
    fn unknown_flag_rejected() -> TestResult {
        let r = UnblockPinArgs::parse(argv(&["1", "--foo"]));
        check_true(
            matches!(r, Err(ArgParseError::Unexpected { .. })),
            "Unexpected",
        )
    }
}
