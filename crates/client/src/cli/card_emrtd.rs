// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! `card emrtd` typed arguments.

use std::path::PathBuf;

use super::{ArgParseError, argv::RemainingArgv, verb::VerbTag};

/// What `refineid card emrtd help`
/// prints. The man page refineid(1) carries the same facts.
pub const HELP: &str = "\
usage: refineid card emrtd [--mrz] [--save-face PATH] [--save-signature PATH]
                           [--reader SUBSTR]
       refineid card emrtd --remote

By default, read a FINEID card or Finnish passport locally. Enter the CAN
or MRZ fields at the terminal. The report covers DG1, DG2, DG7, EF.SOD
hashes, DG14 CA, and DG15 AA.
  --mrz               authenticate via PACE(MRZ) instead of PACE(CAN)
  --save-face P       face image
  --save-signature P  displayed-signature image
  --reader S          narrow to readers whose name contains S

  --remote            request a standalone scan on the paired phone
Use --remote alone. The phone must offer standalone scanning. No login
card is required or selected. Success shows only the document format
(TD1 or TD3) and the DG1 hash match reported by the phone. The command
neither prints nor stores personal data. It requests no images and never
prompts locally for a CAN or MRZ. If the request fails, the command stops.
";

/// The device reading the document handles any credential prompts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmrtdArgs {
    /// Check the document through the paired phone without displaying personal data.
    Remote,
    /// Read the document through a local reader.
    Local {
        /// Authenticate PACE using MRZ fields instead of the CAN.
        use_mrz: bool,
        /// Optional path to save the DG2 face image.
        save_face: Option<PathBuf>,
        /// Optional path to save the DG7 displayed signature image.
        save_signature: Option<PathBuf>,
        /// Optional substring match against reader names.
        reader_filter: Option<String>,
    },
}

impl EmrtdArgs {
    /// Execute the `card emrtd` verb.
    #[must_use]
    pub fn run(self) -> std::process::ExitCode {
        let Self::Local {
            use_mrz,
            save_face,
            save_signature,
            reader_filter,
        } = self
        else {
            return super::remote_emrtd::run();
        };
        let access_key = if use_mrz {
            let Some(mrz) = super::util::prompt_mrz_if_tty() else {
                eprintln!("card emrtd: needs MRZ fields, entered at the terminal prompt");
                return crate::exit_status::ExitStatus::BadInvocation.into();
            };
            crate::card_emrtd::EmrtdAccessKey::Mrz(Box::new(mrz))
        } else {
            let Some(can) = super::util::prompt_can_if_tty() else {
                eprintln!("card emrtd: needs the CAN, entered at the terminal prompt");
                return crate::exit_status::ExitStatus::BadInvocation.into();
            };
            crate::card_emrtd::EmrtdAccessKey::Can(can)
        };
        let backend = refineid_pcsc::PcscBackend;
        let options = crate::card_emrtd::EmrtdReadOptions {
            access_key,
            save_face,
            save_signature,
            reader_filter,
        };
        match crate::card_emrtd::read_first(backend, &options) {
            Ok(report) => {
                print!("{report}");
                crate::exit_status::ExitStatus::Ok.into()
            }
            Err(crate::card_emrtd::EmrtdReadError::ReaderPick(pe)) => {
                super::util::reader_pick_exit("card emrtd", &pe)
            }
            Err(e) => {
                eprintln!("card emrtd: {e}");
                crate::exit_status::ExitStatus::RuntimeFailure.into()
            }
        }
    }

    /// Parse the post-subcommand argv slice.
    ///
    /// # Errors
    /// [`ArgParseError`] for conflicting options, a missing value or an unknown argument.
    pub fn parse(argv: RemainingArgv) -> Result<Self, ArgParseError> {
        let mut use_mrz = false;
        let mut save_face = None;
        let mut save_signature = None;
        let mut reader_filter = None;
        // Never consume --remote as a local option value and prompt here.
        let remote = argv.as_slice().iter().any(|arg| arg == "--remote");
        let local_only = |flag| {
            if remote {
                Err(ArgParseError::Conflict {
                    cmd: VerbTag::CardEmrtd,
                    a: "--remote",
                    b: flag,
                })
            } else {
                Ok(())
            }
        };
        let mut iter = argv.into_iter();
        while let Some(arg) = iter.next() {
            let mut value = |flag| {
                local_only(flag)?;
                iter.next().ok_or(ArgParseError::MissingValue {
                    cmd: VerbTag::CardEmrtd,
                    flag,
                })
            };
            match arg.as_str() {
                "--remote" => {}
                "--mrz" => {
                    local_only("--mrz")?;
                    use_mrz = true;
                }
                "--save-face" => save_face = Some(PathBuf::from(value("--save-face")?)),
                "--save-signature" => {
                    save_signature = Some(PathBuf::from(value("--save-signature")?));
                }
                "--reader" => reader_filter = Some(value("--reader")?),
                other => {
                    return Err(ArgParseError::Unexpected {
                        cmd: VerbTag::CardEmrtd,
                        got: other.to_owned(),
                    });
                }
            }
        }
        if remote {
            return Ok(Self::Remote);
        }
        Ok(Self::Local {
            use_mrz,
            save_face,
            save_signature,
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
    fn parses_no_arguments() -> TestResult {
        check(
            &EmrtdArgs::parse(argv(&[]))?,
            &EmrtdArgs::Local {
                use_mrz: false,
                save_face: None,
                save_signature: None,
                reader_filter: None,
            },
            "local CAN by default",
        )
    }

    #[test]
    fn remote_requests_only_the_phone() -> TestResult {
        check(
            &EmrtdArgs::parse(argv(&["--remote"]))?,
            &EmrtdArgs::Remote,
            "paired phone",
        )
    }

    #[test]
    fn remote_rejects_local_options_in_either_order() -> TestResult {
        for (flag, value) in [
            ("--mrz", None),
            ("--reader", Some("Synthetic Card Reader")),
            ("--save-face", Some("face.jpg")),
            ("--save-signature", Some("signature.jpg")),
        ] {
            let mut local = vec![flag];
            local.extend(value);
            let mut first = vec!["--remote"];
            first.extend_from_slice(&local);
            local.push("--remote");
            for args in [first, local, vec![flag, "--remote"]] {
                check(
                    &EmrtdArgs::parse(argv(&args)),
                    &Err(ArgParseError::Conflict {
                        cmd: VerbTag::CardEmrtd,
                        a: "--remote",
                        b: flag,
                    }),
                    flag,
                )?;
            }
        }
        Ok(())
    }

    #[test]
    fn can_is_not_an_argument() -> TestResult {
        let r = EmrtdArgs::parse(argv(&["--can"]));
        check_true(
            matches!(&r, Err(ArgParseError::Unexpected { got, .. }) if got == "--can"),
            "Unexpected(--can)",
        )
    }

    #[test]
    fn mrz_and_save_paths_recorded() -> TestResult {
        let a = EmrtdArgs::parse(argv(&[
            "--mrz",
            "--reader",
            "Synthetic Card Reader",
            "--save-face",
            "/f",
            "--save-signature",
            "/s",
        ]))?;
        check(
            &a,
            &EmrtdArgs::Local {
                use_mrz: true,
                save_face: Some(PathBuf::from("/f")),
                save_signature: Some(PathBuf::from("/s")),
                reader_filter: Some("Synthetic Card Reader".to_owned()),
            },
            "local MRZ and image paths",
        )
    }
}
