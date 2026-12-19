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

eMRTD file extraction for FINEID cards and Finnish passports: reads DG1,
DG2, DG7, EF.SOD hashes, DG14 CA, and DG15 AA, plus optional image export.
Prompts for the CAN (or MRZ fields when --mrz is given).
  --mrz               authenticate via PACE(MRZ) instead of PACE(CAN)
  --save-face P       face image
  --save-signature P  displayed-signature image
  --reader S          narrow to readers whose name contains S
";

/// Parsed `card emrtd [--mrz] [--save-face PATH] [--save-signature PATH]
/// [--reader SUBSTR]` arguments. The CAN or MRZ key is not an argument: it
/// is read from the terminal when the verb runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmrtdArgs {
    /// Authenticate PACE using MRZ fields (`--mrz`) instead of 6-digit CAN.
    pub use_mrz: bool,
    /// Optional path to save DG2 face image (`--save-face PATH`).
    pub save_face: Option<PathBuf>,
    /// Optional path to save DG7 displayed signature image
    /// (`--save-signature PATH`).
    pub save_signature: Option<PathBuf>,
    /// Optional substring match against reader names
    /// (`--reader SUBSTR`). Tier 0 `String`; presentational
    /// input to `ReaderFilter::new`.
    pub reader_filter: Option<String>,
}

impl EmrtdArgs {
    /// Execute the `card emrtd` verb.
    #[must_use]
    pub fn run(self) -> std::process::ExitCode {
        let Self {
            use_mrz,
            save_face,
            save_signature,
            reader_filter,
        } = self;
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
    /// [`ArgParseError`] for a missing flag value or an unknown
    /// argument.
    pub fn parse(argv: RemainingArgv) -> Result<Self, ArgParseError> {
        let mut use_mrz = false;
        let mut save_face: Option<PathBuf> = None;
        let mut save_signature: Option<PathBuf> = None;
        let mut reader_filter: Option<String> = None;
        let tokens = argv.into_vec();
        let mut iter = tokens.iter();
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--mrz" => {
                    use_mrz = true;
                }
                "--save-face" => {
                    let value = iter.next().ok_or(ArgParseError::MissingValue {
                        cmd: VerbTag::CardEmrtd,
                        flag: "--save-face",
                    })?;
                    save_face = Some(PathBuf::from(value));
                }
                "--save-signature" => {
                    let value = iter.next().ok_or(ArgParseError::MissingValue {
                        cmd: VerbTag::CardEmrtd,
                        flag: "--save-signature",
                    })?;
                    save_signature = Some(PathBuf::from(value));
                }
                "--reader" => {
                    let value = iter.next().ok_or(ArgParseError::MissingValue {
                        cmd: VerbTag::CardEmrtd,
                        flag: "--reader",
                    })?;
                    reader_filter = Some(value.clone());
                }
                other => {
                    return Err(ArgParseError::Unexpected {
                        cmd: VerbTag::CardEmrtd,
                        got: other.to_owned(),
                    });
                }
            }
        }
        Ok(Self {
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
        let a = EmrtdArgs::parse(argv(&[]))?;
        check_true(!a.use_mrz, "use_mrz=false")?;
        check_true(a.save_face.is_none(), "save_face=None")?;
        check_true(a.save_signature.is_none(), "save_signature=None")
    }

    #[test]
    fn can_is_not_an_argument() -> TestResult {
        let r = EmrtdArgs::parse(argv(&["--can", "123456"]));
        check_true(
            matches!(&r, Err(ArgParseError::Unexpected { got, .. }) if got == "--can"),
            "Unexpected(--can)",
        )
    }

    #[test]
    fn mrz_and_save_paths_recorded() -> TestResult {
        let a = EmrtdArgs::parse(argv(&[
            "--mrz",
            "--save-face",
            "/f",
            "--save-signature",
            "/s",
        ]))?;
        check_true(a.use_mrz, "use_mrz=true")?;
        check(&a.save_face, &Some(PathBuf::from("/f")), "save_face")?;
        check(
            &a.save_signature,
            &Some(PathBuf::from("/s")),
            "save_signature",
        )
    }
}
