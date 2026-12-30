// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! CLI selection for one verified ACR1581 reader setting.

use super::{ArgParseError, argv::RemainingArgv, verb::VerbTag};
use crate::exit_status::ExitStatus;
use refineid_pcsc::{
    PcscBackend, ReaderBackend as _, ReaderId,
    acr1581::{Error, Interface, Setting, State},
};

/// Help for `reader mode`.
pub const MODE_HELP: &str = "\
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

/// Help for `reader keyboard`.
pub const KEYBOARD_HELP: &str = "\
usage: refineid reader keyboard [status | on | off] [--reader SUBSTR]

Show or set the USB keyboard on one ACS ACR1581 reader.
The PC/SC driver must allow CCID escape commands.
Reconnect the reader after a change. A phone may hide its on-screen
keyboard when a USB keyboard is connected.
Setting is silent on success. Use -v to show the verified mode.
  status      show the mode (default)
  on          keyboard and smart-card reader
  off         smart-card reader only
  --reader S  select one contactless (PICC) interface by name substring
";

/// One setting and optionally one explicit change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReaderArgs {
    setting: Setting,
    requested: Option<State>,
    filter: Option<String>,
}

impl ReaderArgs {
    /// Parse one action with an optional reader-name filter.
    ///
    /// # Errors
    /// Rejects conflicting actions and repeated, empty or incomplete filters.
    pub fn parse(setting: Setting, argv: RemainingArgv) -> Result<Self, ArgParseError> {
        let cmd = match setting {
            Setting::ContactPriority => VerbTag::ReaderMode,
            Setting::UsbKeyboard => VerbTag::ReaderKeyboard,
        };
        let mut action = None;
        let mut filter = None;
        let mut it = argv.into_vec().into_iter();
        while let Some(token) = it.next() {
            match (setting, token.as_str()) {
                (_, "status") if action.is_none() => action = Some(None),
                (Setting::ContactPriority, "share") | (Setting::UsbKeyboard, "off")
                    if action.is_none() =>
                {
                    action = Some(Some(State::Off))
                }
                (Setting::ContactPriority, "exclusive") | (Setting::UsbKeyboard, "on")
                    if action.is_none() =>
                {
                    action = Some(Some(State::On))
                }
                (_, "--reader") if filter.is_none() => {
                    let value = it
                        .next()
                        .filter(|v| {
                            !v.trim().is_empty()
                                && v != "--reader"
                                && (setting == Setting::UsbKeyboard || !v.starts_with('-'))
                        })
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
            setting,
            requested: action.flatten(),
            filter,
        })
    }

    /// Show status or apply one verified change.
    #[must_use]
    pub fn run(self, verbose: bool) -> std::process::ExitCode {
        let readers = match PcscBackend.enumerate() {
            Ok(list) if list.is_empty() => {
                eprintln!("no PC/SC readers connected");
                return ExitStatus::NoReaders.into();
            }
            Ok(list) => list,
            Err(_) => {
                eprintln!("could not list PC/SC readers");
                return ExitStatus::RuntimeFailure.into();
            }
        };
        let target = match select(
            readers.into_iter().map(|r| r.id),
            self.setting.interface(),
            self.filter.as_deref(),
        ) {
            Ok(target) => target,
            Err(reason) => {
                eprintln!("{reason}");
                return ExitStatus::RuntimeFailure.into();
            }
        };
        match self.setting.configure(&target, self.requested) {
            Ok(state) => {
                if self.requested.is_none() || verbose {
                    match self.setting {
                        Setting::ContactPriority => {
                            let mode = match state {
                                State::Off => "share",
                                State::On => "exclusive",
                            };
                            println!("mode: {mode}");
                        }
                        Setting::UsbKeyboard => {
                            let mode = match state {
                                State::Off => "CCID reader only",
                                State::On => "keyboard + CCID",
                            };
                            println!("host interface: {mode}");
                        }
                    }
                }
                ExitStatus::Ok.into()
            }
            Err(error) => {
                let reason = match error {
                    Error::Read(_) => {
                        "check the reader connection and PC/SC driver support for CCID escape commands"
                    }
                    Error::Changed => "reader or current setting changed",
                    Error::InvalidReport => "unsupported reader mode response",
                    Error::Unconfirmed => {
                        "reader did not confirm the requested mode. Check status before trying again"
                    }
                };
                eprintln!("{reason}");
                ExitStatus::RuntimeFailure.into()
            }
        }
    }
}

fn select(
    readers: impl Iterator<Item = ReaderId>,
    interface: Interface,
    filter: Option<&str>,
) -> Result<ReaderId, &'static str> {
    let mut matching = readers.filter(|id| {
        Interface::from_reader(id.as_str()) == Some(interface)
            && filter.is_none_or(|part| id.as_str().contains(part))
    });
    let target = matching
        .next()
        .ok_or("no matching ACR1581 reader interface")?;
    if matching.next().is_some() {
        return Err("multiple ACR1581 readers match, narrow with --reader");
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(setting: Setting, tokens: &[&str]) -> Result<ReaderArgs, ArgParseError> {
        ReaderArgs::parse(
            setting,
            RemainingArgv::from_slice(&tokens.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()),
        )
    }
    #[test]
    fn keyboard_filter_can_start_with_a_dash() {
        assert_eq!(
            parse(Setting::UsbKeyboard, &["off", "--reader", "-01"]).ok(),
            Some(ReaderArgs {
                setting: Setting::UsbKeyboard,
                requested: Some(State::Off),
                filter: Some("-01".to_owned())
            })
        );
    }

    #[test]
    fn only_a_single_explicit_action_changes_one_setting() {
        for (setting, off, on, other) in [
            (Setting::ContactPriority, "share", "exclusive", "on"),
            (Setting::UsbKeyboard, "off", "on", "share"),
        ] {
            for (args, value) in [
                (&[][..], None),
                (&["status"], None),
                (&[off], Some(State::Off)),
                (&[on], Some(State::On)),
            ] {
                assert_eq!(parse(setting, args).map(|a| a.requested).ok(), Some(value));
            }
            for args in [
                &[other][..],
                &[off, on],
                &["status", on],
                &["--reader"],
                &["--reader", " "],
                &["--reader", "--reader"],
                &["--reader", "left", "--reader", "right"],
            ] {
                assert!(parse(setting, args).is_err());
            }
            assert_eq!(
                parse(setting, &["--reader", "left", on]).ok(),
                Some(ReaderArgs {
                    setting,
                    requested: Some(State::On),
                    filter: Some("left".into())
                })
            );
        }
    }
    #[test]
    fn both_settings_require_one_supported_interface() {
        let readers = [
            "Synthetic Card Reader ACR1581 ICC left",
            "Synthetic Card Reader ACR1581 PICC left",
            "Synthetic Card Reader ACR1581 SAM",
            "Synthetic Card Reader ACR1581U PICC right",
            "Synthetic Card Reader ACR1581U ICC right",
            "Synthetic Card Reader ACR1581X ICC",
            "Synthetic Card Reader PICC",
        ]
        .map(|s| ReaderId::new(s.into()));
        for (interface, expected) in [
            (Interface::Contact, &readers[0]),
            (Interface::Contactless, &readers[1]),
        ] {
            let list = || readers.iter().cloned();
            assert!(select(list(), interface, None).is_err());
            assert!(select(list(), interface, Some("ACR1581X")).is_err());
            assert!(select(list(), interface, Some("SAM")).is_err());
            assert_eq!(
                select(list(), interface, Some("left")).as_ref(),
                Ok(expected)
            );
        }
    }
}
