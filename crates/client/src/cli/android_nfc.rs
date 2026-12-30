// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Read the foreground Android debug app's NFC snapshot over adb.

use crate::exit_status::ExitStatus;
use std::process::{Command, ExitCode, Stdio};

pub(super) const HELP: &str = "\
usage: refineid android nfc

Show the current NFC observation in the foreground RefineID debug app.
Select one adb transport with ANDROID_SERIAL when several are connected.
No card commands are sent.
";

const MARKER: &str = "REFINEID_NFC ";

/// Only accept known fields. Never forward a dumpsys line or adb diagnostic.
fn snapshot(output: &str, verbose: bool) -> Option<String> {
    let mut records = output
        .lines()
        .filter_map(|line| line.trim().strip_prefix(MARKER));
    let record = records.next()?;
    if records.next().is_some() {
        return None;
    }
    let fields = record.split_ascii_whitespace().collect::<Vec<_>>();
    match fields.as_slice() {
        ["WAITING"] => Some("Waiting for a document".into()),
        ["UNAVAILABLE"] => Some("NFC unavailable".into()),
        ["OFF"] => Some("NFC disabled".into()),
        ["CHECKING"] => Some("Checking document".into()),
        ["UNSUPPORTED"] => Some("Unsupported document".into()),
        ["ERROR"] => Some("NFC transport error".into()),
        ["ACTIVE"] => Some("NFC session active".into()),
        ["UNAVAILABLE_FOR_USE"] => Some("Document unavailable for use".into()),
        ["RECOGNIZED", "ORGANIZATION"] => Some("Organization card".into()),
        ["RECOGNIZED", family, tech, profile, entries] => {
            let technology = match *tech {
                "A" => "NFC-A",
                "B" => "NFC-B",
                "UNKNOWN" => "unknown radio type",
                _ => return None,
            };
            let (document, access) = match (*family, *tech, *profile) {
                ("PERSONAL", "A", "PASSPORT") => ("Finnish passport", "CAN"),
                ("PERSONAL", "A", "IDENTITY_CARD") => ("identity card", "CAN"),
                ("PERSONAL", _, "UNKNOWN") => ("unknown document", "CAN"),
                ("ORGANIZATION", _, "UNKNOWN") => ("organization card", "PIN 1"),
                _ => return None,
            };
            let count = entries.parse::<std::num::NonZeroU8>().ok()?;
            let mut line = format!(
                "ISO-DEP ({technology})\nProfile: {document}\nAccess: {access}\nPACE entries: {count}"
            );
            if verbose && *profile == "PASSPORT" {
                use refineid_atr::fineid::FineidCardModel;
                use std::fmt::Write as _;
                for atr in FineidCardModel::FinnishPassport.contactless_atrs() {
                    write!(line, "\nPC/SC reference ATR: {atr}").ok()?;
                }
            }
            Some(line)
        }
        _ => None,
    }
}

pub(super) fn run(verbose: bool) -> ExitCode {
    let result = Command::new("adb")
        .args([
            "shell",
            "dumpsys",
            "activity",
            "fi.refineid.android/.MainActivity",
            "refineid-nfc",
        ])
        .stdin(Stdio::null())
        .output();
    match result {
        Err(_) => eprintln!("android nfc: cannot run adb from PATH"),
        Ok(output) if !output.status.success() => {
            eprintln!("android nfc: select one authorized device with ANDROID_SERIAL")
        }
        Ok(output) => {
            if let Some(text) = std::str::from_utf8(&output.stdout)
                .ok()
                .and_then(|line| snapshot(line, verbose))
            {
                println!("{text}");
                return ExitStatus::Ok.into();
            }
            eprintln!("android nfc: open the current RefineID debug app in the foreground");
        }
    }
    ExitStatus::RuntimeFailure.into()
}

#[cfg(test)]
mod tests {
    use super::snapshot;

    #[test]
    fn only_renders_known_fields() {
        let reply = "ACTIVITY private\n  REFINEID_NFC RECOGNIZED PERSONAL A PASSPORT 2\r\nother";
        assert_eq!(
            snapshot(reply, false).as_deref(),
            Some("ISO-DEP (NFC-A)\nProfile: Finnish passport\nAccess: CAN\nPACE entries: 2")
        );
        assert_eq!(
            snapshot("REFINEID_NFC WAITING", false).as_deref(),
            Some("Waiting for a document")
        );
        assert!(snapshot(reply, true).is_some_and(|s| s.contains("PC/SC reference ATR: ")));
        assert!(
            snapshot("REFINEID_NFC RECOGNIZED ORGANIZATION B UNKNOWN 1", true)
                .is_some_and(|s| s.contains("PIN 1") && !s.contains("ATR"))
        );
        for bad in [
            "",
            "REFINEID_NFC WAITING\nREFINEID_NFC ACTIVE",
            "REFINEID_NFC WAITING secret",
            "REFINEID_NFC RECOGNIZED PERSONAL B PASSPORT 1",
            "REFINEID_NFC RECOGNIZED PERSONAL A UNKNOWN 0",
            "REFINEID_NFC RECOGNIZED PERSONAL A UNKNOWN 256",
        ] {
            assert!(snapshot(bad, false).is_none());
        }
    }
}
