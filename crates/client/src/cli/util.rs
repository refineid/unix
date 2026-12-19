// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Shared CLI helpers used across multiple verb handlers.
//!
//! The helpers here touch operator I/O (stdin / stdout / stderr)
//! or map the shared [`ReaderPickError`] family to typed
//! [`ExitStatus`] -- both are concerns the verb-specific
//! handlers share via call, not via duplicated logic.

use core::fmt::Display;
use std::io::{self, BufRead as _, IsTerminal, Write};
use std::process::ExitCode;

use refineid_auth::UnvalidatedSecret;
use refineid_pace::{Can, MrzKey, UnvalidatedCan, UnvalidatedMrzKey};
use refineid_pcsc::ReaderPickError;
use zeroize::Zeroizing;

use crate::card_pin::PinManageSlot;
use crate::card_sign::SignSlot;
use crate::exit_status::ExitStatus;
use crate::pin_source::{PinEntryError, PinSource};

/// Prompt for Basic PIN 1.
pub(super) const PROMPT_PIN1: &str = "Basic PIN 1: ";
/// Prompt for Signature PIN 2.
pub(super) const PROMPT_PIN2: &str = "Signature PIN 2: ";
/// Prompt for the PUK.
pub(super) const PROMPT_PUK: &str = "PUK: ";
/// Prompt for the activation PIN of a new card.
pub(super) const PROMPT_ACTIVATION_PIN: &str = "Activation PIN: ";

/// The PIN prompt for the PIN that gates `slot`.
pub(super) const fn sign_pin_prompt(slot: SignSlot) -> &'static str {
    match slot {
        SignSlot::Auth => PROMPT_PIN1,
        SignSlot::Qualified => PROMPT_PIN2,
    }
}

/// The name prompts give the PIN in `slot`: its full DVV name,
/// `Basic PIN 1` or `Signature PIN 2`.
pub(super) const fn pin_name(slot: PinManageSlot) -> &'static str {
    match slot {
        PinManageSlot::Pin1 => "Basic PIN 1",
        PinManageSlot::Pin2 => "Signature PIN 2",
    }
}

/// The argument that names PIN 1 in `pin change`, `pin unblock` and
/// `pin activate`.
const PIN1_NUMBER: &str = "1";
/// The argument that names PIN 2.
const PIN2_NUMBER: &str = "2";
/// What a missing PIN-number argument is called in the error.
pub(super) const PIN_NUMBER: &str = "PIN number (1 or 2)";

/// The PIN a `pin` command's number argument names; `None` for any
/// other token.
pub(super) fn pin_number(token: &str) -> Option<PinManageSlot> {
    match token {
        PIN1_NUMBER => Some(PinManageSlot::Pin1),
        PIN2_NUMBER => Some(PinManageSlot::Pin2),
        _ => None,
    }
}

/// Write an operation's step report to `out` when `verbose`, and
/// nothing otherwise: an operation is silent on success.
///
/// # Errors
/// The write error of `out`.
pub(super) fn write_report(
    out: &mut impl Write,
    verbose: bool,
    report: &impl Display,
) -> io::Result<()> {
    if verbose {
        write!(out, "{report}")?;
    }
    Ok(())
}

/// [`write_report`] to stdout. A failed write is reported on stderr;
/// the operation itself has already succeeded.
pub(super) fn print_report(verbose: bool, report: &impl Display) {
    if let Err(error) = write_report(&mut io::stdout().lock(), verbose, report) {
        eprintln!("{error}");
    }
}

/// Show the report of an operation the card answered: on stdout under
/// `-v` when it succeeded, always on stderr when it failed, since the
/// report then carries the error.
pub(super) fn show_outcome(verbose: bool, succeeded: bool, report: &impl Display) {
    if succeeded {
        print_report(verbose, report);
    } else {
        eprint!("{report}");
    }
}

/// Map a [`ReaderPickError`] to the project's exit-status
/// convention.
///
/// - `NoReaders` -> `NoReaders` (65)
/// - `NoCardPresent` -> `NoCardPresent` (66)
/// - `MultipleReadersNoFilter` / `NoMatchingReader` /
///   `AmbiguousFilter` -> `BadInvocation` (64); the operator
///   resolves these by adjusting argv.
/// - Anything else (`#[non_exhaustive]` enum, future variant)
///   -> `RuntimeFailure` (70).
///
/// Pure mapping (no I/O) so the table is unit-testable on a
/// comparable [`ExitStatus`] rather than the opaque [`ExitCode`]
/// returned by [`reader_pick_exit`].
pub const fn reader_pick_status(err: &ReaderPickError) -> ExitStatus {
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "ReaderPickError is #[non_exhaustive]; today's only fallback is NoFineidCard (probe failure on every card-present reader), and any future variant maps to the catch-all RuntimeFailure (70) exit per the doc comment above."
    )]
    match err {
        ReaderPickError::NoReaders => ExitStatus::NoReaders,
        ReaderPickError::NoCardPresent => ExitStatus::NoCardPresent,
        ReaderPickError::MultipleReadersNoFilter { .. }
        | ReaderPickError::NoMatchingReader { .. }
        | ReaderPickError::AmbiguousFilter { .. } => ExitStatus::BadInvocation,
        _ => ExitStatus::RuntimeFailure,
    }
}

/// Render an operator-facing `cmd: <error>` line to stderr, then
/// map the [`ReaderPickError`] to its process [`ExitCode`] via
/// [`reader_pick_status`].
pub(super) fn reader_pick_exit(cmd: &str, err: &ReaderPickError) -> ExitCode {
    // codeql[rust/cleartext-logging]: Operator CLI prints only ReaderPickError text, never credentials or secrets.
    eprintln!("{cmd}: {err}");
    reader_pick_status(err).into()
}

/// Interactive CAN prompt with TTY detection. The CAN is a secret
/// like the PINs: the terminal echoes nothing, not even a mark per
/// digit, and an error never repeats what was typed.
///
/// Returns `Some(can)` when the operator typed 6 digits and
/// pressed Enter; returns `None` when stdin isn't a TTY (no
/// prompt issued) or when the operator pressed Enter without
/// typing anything. Malformed input (non-empty, non-6-digit)
/// prints a one-line error and re-tries up to twice before
/// falling through to `None`.
#[must_use]
pub fn prompt_can_if_tty() -> Option<Can> {
    let text = prompt_can_text_if_tty()?;
    Can::reconstruct(UnvalidatedCan::from_owned_text(text.as_str().to_owned())).ok()
}

/// Interactive MRZ key prompt (`PACE(MRZ)`) with TTY detection for passports
/// that do not carry a printed CAN.
///
/// Reads document number, date of birth (`YYMMDD`), and date of expiry
/// (`YYMMDD`) without terminal echo and reconstructs a zeroizing [`MrzKey`].
#[must_use]
pub fn prompt_mrz_if_tty() -> Option<MrzKey> {
    if !io::stdin().is_terminal() {
        return None;
    }
    let doc = rpassword::prompt_password("Document number: ").ok()?;
    if doc.trim().is_empty() {
        return None;
    }
    let dob = rpassword::prompt_password("Date of birth (YYMMDD): ").ok()?;
    let expiry = rpassword::prompt_password("Date of expiry (YYMMDD): ").ok()?;
    match MrzKey::reconstruct(UnvalidatedMrzKey::from_fields(doc, dob, expiry)) {
        Ok(key) => Some(key),
        Err(err) => {
            eprintln!("MRZ input invalid: {err}");
            None
        }
    }
}

/// Same interactive CAN prompt as [`prompt_can_if_tty`], returning
/// validated CAN digits inside a [`Zeroizing<String>`] so multi-document
/// batches can reconstruct a fresh [`Can`] per job and wipe the digits on
/// return.
#[must_use]
pub(super) fn prompt_can_text_if_tty() -> Option<Zeroizing<String>> {
    /// Maximum number of CAN re-prompts before giving up. Three
    /// matches the "1 + 2 retries" feel an operator expects.
    const CAN_PROMPT_MAX_TRIES: u32 = 3;

    if !io::stdin().is_terminal() {
        return None;
    }
    let mut tries_left: u32 = CAN_PROMPT_MAX_TRIES;
    while tries_left > 0 {
        tries_left = tries_left.saturating_sub(1);
        let entered = match rpassword::prompt_password("CAN: ") {
            Ok(value) => Zeroizing::new(value),
            Err(error) => {
                eprintln!("CAN prompt failed: {error}");
                return None;
            }
        };
        if entered.is_empty() {
            return None;
        }
        match Can::reconstruct(UnvalidatedCan::from_owned_text(entered.as_str().to_owned())) {
            Ok(_validated) => return Some(entered),
            Err(e) => {
                eprintln!("CAN {e}");
            }
        }
    }
    eprintln!("CAN: too many bad entries");
    None
}

/// Read a PIN or PUK, consulting an environment variable first only when
/// the `pin-env-debug` feature is enabled, otherwise prompting.
///
/// # Errors
/// Propagates [`prompt_pin_bytes`]'s error when the interactive read fails.
pub(super) fn pin_env_or_prompt_bytes(
    cmd: &str,
    env_var: &str,
    prompt: &str,
) -> Result<Zeroizing<Vec<u8>>, ExitStatus> {
    #[cfg(feature = "pin-env-debug")]
    {
        if let Ok(val) = std::env::var(env_var) {
            let bytes = Zeroizing::new(val.into_bytes());
            if !bytes.is_empty() {
                eprintln!("{cmd}: reading {env_var} from environment (alpha-period debug aid)");
                return Ok(bytes);
            }
        }
    }
    #[cfg(not(feature = "pin-env-debug"))]
    let _ = env_var;
    prompt_pin_bytes(cmd, prompt)
}

/// New-PIN counterpart of [`pin_env_or_prompt_bytes`]: env-var first
/// under the `pin-env-debug` feature, otherwise the confirm-twice
/// [`prompt_new_pin_pair_bytes`].
///
/// # Errors
/// Propagates [`prompt_new_pin_pair_bytes`]'s error (stdin failure or
/// new/confirm mismatch) when the interactive read is used.
pub(super) fn new_pin_env_or_prompt_bytes(
    cmd: &str,
    env_var: &str,
    label: &str,
    digit_hint: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>, ExitCode> {
    #[cfg(feature = "pin-env-debug")]
    {
        if let Ok(val) = std::env::var(env_var) {
            let bytes = Zeroizing::new(val.into_bytes());
            if !bytes.is_empty() {
                eprintln!("{cmd}: reading {env_var} from environment (alpha-period debug aid)");
                return Ok(bytes);
            }
        }
    }
    #[cfg(not(feature = "pin-env-debug"))]
    let _ = env_var;
    prompt_new_pin_pair_bytes(cmd, label, digit_hint)
}

/// Prompt for a single PIN / PUK once and fold the stdin /
/// prompt failure into the standard `cmd: <error>` stderr line
/// + `RuntimeFailure` exit.
///
/// # Errors
/// Returns `ExitStatus::RuntimeFailure` when the prompt or
/// stdin read fails.
pub(super) fn prompt_pin_bytes(cmd: &str, prompt: &str) -> Result<Zeroizing<Vec<u8>>, ExitStatus> {
    read_pin_bytes(prompt).map_err(|msg| {
        eprintln!("{cmd}: {msg}");
        ExitStatus::RuntimeFailure
    })
}

/// A [`PinSource`] that runs [`pin_env_or_prompt_bytes`] when the flow
/// reaches the command that presents the PIN and wraps the owned bytes in
/// [`UnvalidatedSecret`].
pub(super) fn pin_source_at_use(
    cmd: &'static str,
    env_var: &'static str,
    prompt: &'static str,
) -> PinSource {
    PinSource::Ask(Box::new(move || {
        pin_env_or_prompt_bytes(cmd, env_var, prompt)
            .map(|mut bytes| UnvalidatedSecret::from_owned_bytes(std::mem::take(&mut *bytes)))
            .map_err(|status| PinEntryError { status })
    }))
}

/// Prompt for a new PIN twice (new + confirm), masked, and
/// return the zeroizing bytes if both entries match.
///
/// # Errors
/// Returns the matching [`ExitCode`] when the operator's input
/// is unusable.
pub(super) fn prompt_new_pin_pair_bytes(
    cmd: &str,
    label: &str,
    digit_hint: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>, ExitCode> {
    let first_prompt = digit_hint.map_or_else(
        || format!("new {label}: "),
        |hint| format!("new {label} ({hint}): "),
    );
    let new1 = prompt_pin_bytes(cmd, &first_prompt)?;
    let new2 = prompt_pin_bytes(cmd, &format!("new {label} (confirm): "))?;
    if new1.as_slice() != new2.as_slice() {
        eprintln!("{cmd}: new {label} entries didn't match");
        return Err(ExitStatus::BadInvocation.into());
    }
    drop(new2);
    Ok(new1)
}

/// Read a PIN from stdin: with no echo at all when stdin is a TTY, so
/// the screen shows neither the digits nor how many there were;
/// line-read when it isn't. Returns the bytes in a [`Zeroizing<Vec<u8>>`].
///
/// # Errors
/// Returns the prompt failure or stdin read failure as a
/// human-readable string. The caller maps it to an exit code.
pub(crate) fn read_pin_bytes(prompt: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let pin_str = if IsTerminal::is_terminal(&io::stdin()) {
        Zeroizing::new(
            rpassword::prompt_password(prompt).map_err(|e| format!("PIN prompt failed: {e}"))?,
        )
    } else {
        let mut line = Zeroizing::new(String::new());
        let stdin = io::stdin();
        {
            let mut guard = stdin.lock();
            let _read_bytes: usize = guard
                .read_line(&mut line)
                .map_err(|e| format!("PIN read from stdin failed: {e}"))?;
        }
        while matches!(line.as_bytes().last(), Some(b'\n' | b'\r')) {
            let _popped: Option<char> = line.pop();
        }
        line
    };
    Ok(Zeroizing::new(pin_str.as_bytes().to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{TestResult, check, check_true};

    /// A synthetic step report.
    const REPORT: &str = "step: done\n";

    #[test]
    fn a_report_is_written_only_when_verbose() -> TestResult {
        let mut quiet = Vec::new();
        write_report(&mut quiet, false, &REPORT)?;
        check_true(quiet.is_empty(), "nothing without verbose")?;
        let mut verbose = Vec::new();
        write_report(&mut verbose, true, &REPORT)?;
        check(
            verbose.as_slice(),
            REPORT.as_bytes(),
            "the report with verbose",
        )
    }

    #[test]
    fn prompts_name_the_pin_in_full() -> TestResult {
        check(
            sign_pin_prompt(SignSlot::Auth),
            "Basic PIN 1: ",
            "auth prompt",
        )?;
        check(
            sign_pin_prompt(SignSlot::Qualified),
            "Signature PIN 2: ",
            "qualified prompt",
        )?;
        check(pin_name(PinManageSlot::Pin1), "Basic PIN 1", "PIN 1 name")?;
        check(
            pin_name(PinManageSlot::Pin2),
            "Signature PIN 2",
            "PIN 2 name",
        )?;
        check(PROMPT_PUK, "PUK: ", "PUK prompt")?;
        check(
            PROMPT_ACTIVATION_PIN,
            "Activation PIN: ",
            "activation prompt",
        )
    }

    #[test]
    fn no_readers_maps_to_no_readers() -> TestResult {
        check(
            &reader_pick_status(&ReaderPickError::NoReaders),
            &ExitStatus::NoReaders,
            "NoReaders",
        )
    }

    #[test]
    fn no_card_present_maps_to_no_card_present() -> TestResult {
        check(
            &reader_pick_status(&ReaderPickError::NoCardPresent),
            &ExitStatus::NoCardPresent,
            "NoCardPresent",
        )
    }

    #[test]
    fn ambiguous_argv_shapes_map_to_bad_invocation() -> TestResult {
        check(
            &reader_pick_status(&ReaderPickError::MultipleReadersNoFilter {
                available: vec!["OMNIKEY".to_owned(), "ACR".to_owned()],
            }),
            &ExitStatus::BadInvocation,
            "MultipleReadersNoFilter",
        )?;
        check(
            &reader_pick_status(&ReaderPickError::NoMatchingReader {
                filter: "zzz".to_owned(),
                available: vec!["OMNIKEY".to_owned()],
            }),
            &ExitStatus::BadInvocation,
            "NoMatchingReader",
        )?;
        check(
            &reader_pick_status(&ReaderPickError::AmbiguousFilter {
                filter: "key".to_owned(),
                matched: vec!["OMNIKEY 1".to_owned(), "OMNIKEY 2".to_owned()],
            }),
            &ExitStatus::BadInvocation,
            "AmbiguousFilter",
        )
    }

    #[test]
    fn no_fineid_card_falls_through_to_runtime_failure() -> TestResult {
        check(
            &reader_pick_status(&ReaderPickError::NoFineidCard {
                available: vec!["YubiKey CCID".to_owned()],
            }),
            &ExitStatus::RuntimeFailure,
            "NoFineidCard",
        )
    }
}
