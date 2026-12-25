// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! CLI for ACR1581 contact and NFC sharing.

use super::{ArgParseError, argv::RemainingArgv, verb::VerbTag};
use crate::{
    exit_status::ExitStatus,
    reader_mode::{self, Mode, ModeError},
};

/// Help for the reader mode command.
pub const HELP: &str = "\
usage: refineid reader mode [status | share | exclusive] [--reader SUBSTR]

Show or set contact and NFC sharing on one ACS ACR1581 reader.
The PC/SC driver must allow CCID escape commands. Changes can persist.
Setting is silent on success. Use -v to show the verified mode.
If NFC stays idle, unplug and reconnect the reader.
  status      show the mode (default)
  share       allow simultaneous contact and NFC use
  exclusive   suspend NFC while a contact card is inserted
  --reader S  select one contact (ICC) interface by name substring
";

/// A read-only query or one explicit request to change modes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReaderModeArgs {
    requested: Option<Mode>,
    filter: Option<String>,
}

impl ReaderModeArgs {
    /// Parse an optional mode and reader filter.
    ///
    /// # Errors
    /// Rejects unknown or repeated arguments and missing reader names.
    pub fn parse(argv: RemainingArgv) -> Result<Self, ArgParseError> {
        let cmd = VerbTag::ReaderMode;
        let mut action = None;
        let mut filter = None;
        let mut it = argv.into_vec().into_iter();
        while let Some(token) = it.next() {
            match token.as_str() {
                "status" if action.is_none() => action = Some(None),
                "share" if action.is_none() => action = Some(Some(Mode::Share)),
                "exclusive" if action.is_none() => action = Some(Some(Mode::Exclusive)),
                "--reader" if filter.is_none() => {
                    let value = it
                        .next()
                        .filter(|v| !v.trim().is_empty() && !v.starts_with('-'))
                        .ok_or(ArgParseError::MissingValue {
                            cmd,
                            flag: "--reader",
                        })?;
                    filter = Some(value);
                }
                _ => return Err(ArgParseError::Unexpected { cmd, got: token }),
            }
        }
        Ok(Self {
            requested: action.flatten(),
            filter,
        })
    }

    /// Print status, or apply and verify a change silently unless verbose.
    #[must_use]
    pub fn run(self, verbose: bool) -> std::process::ExitCode {
        match reader_mode::run(self.requested, self.filter.as_deref()) {
            Ok(mode) => {
                if verbose || self.requested.is_none() {
                    println!("mode: {mode}");
                }
                ExitStatus::Ok.into()
            }
            Err(error) => {
                eprintln!("reader mode: {error}");
                match error {
                    ModeError::NoReaders => ExitStatus::NoReaders.into(),
                    _ => ExitStatus::RuntimeFailure.into(),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(tokens: &[&str]) -> Result<ReaderModeArgs, ArgParseError> {
        ReaderModeArgs::parse(RemainingArgv::from_slice(
            &tokens.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
        ))
    }

    #[test]
    fn only_explicit_modes_request_a_change() {
        for (args, requested) in [
            (&[][..], None),
            (&["status"], None),
            (&["share"], Some(Mode::Share)),
            (&["exclusive"], Some(Mode::Exclusive)),
        ] {
            assert_eq!(parse(args).map(|a| a.requested).ok(), Some(requested));
        }
        assert_eq!(
            parse(&["--reader", "left", "share"]).ok(),
            Some(ReaderModeArgs {
                requested: Some(Mode::Share),
                filter: Some("left".into())
            })
        );
    }

    #[test]
    fn refuse_conflicts_and_incomplete_filters() {
        for args in [
            &["on"][..],
            &["status", "share"],
            &["exclusive", "share"],
            &["--reader"],
            &["--reader", " "],
            &["--reader", "--reader"],
            &["--reader", "left", "--reader", "right"],
        ] {
            assert!(parse(args).is_err());
        }
    }
}
