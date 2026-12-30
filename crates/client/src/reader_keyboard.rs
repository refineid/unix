// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! `reader keyboard` -- ACS reader host-interface (keyboard
//! emulation) control.
//!
//! The ACR1581 is a composite USB device that can expose a HID
//! keyboard interface next to its CCID reader interfaces
//! ("keyboard wedge"). iOS suppresses the on-screen keyboard
//! whenever any hardware keyboard is attached, so a reader in
//! wedge mode makes a phone's PIN prompt untypable.
//!
//! The mode is a persistent reader setting, reachable with the
//! `Set Host Interface` escape command (ACR1581U Reference
//! Manual s6.1.14.7-8, sent to the PICC interface):
//!
//! ```text
//! get:  E0 00 00 93 00       ->  E1 00 00 00 01 <mode>
//! set:  E0 00 00 93 01 <mode> -> E1 00 00 00 01 <mode>
//! mode: 00 keyboard only, 01 CCID only, 02 keyboard + CCID
//! ```
//!
//! A mode change takes effect at the next USB enumeration --
//! the operator replugs the reader.

use refineid_pcsc::{PcscBackend, PcscError, ReaderBackend as _, ReaderId, reader_escape};

/// ACR1581U Reference Manual sections 6.1.14.7–8, escape command header.
const ESCAPE_HEADER_BYTES: usize = 5;
/// ACR1581U Reference Manual sections 6.1.14.7–8, successful response prefix.
const HOST_INTERFACE_REPLY: &[u8] = &[0xE1, 0x00, 0x00, 0x00, 0x01];
/// Get Host Interface, ACR1581U Reference Manual section 6.1.14.7.
const GET_HOST_INTERFACE: [u8; ESCAPE_HEADER_BYTES] = [0xE0, 0x00, 0x00, 0x93, 0x00];
/// `Set Host Interface` escape command prefix; the mode byte
/// follows (ACR1581U Reference Manual section 6.1.14.8).
const SET_HOST_INTERFACE: [u8; ESCAPE_HEADER_BYTES] = [0xE0, 0x00, 0x00, 0x93, 0x01];
/// Escape commands go to the contactless interface per the
/// manual ("Escape Command for PICC").
const ESCAPE_SLOT_MARKER: &str = "PICC";

/// ACR1581U Reference Manual sections 6.1.14.7–8, host-interface mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HostInterface {
    /// `00h`: HID keyboard only -- no smart card function at all.
    KeyboardOnly = 0,
    /// `01h`: CCID reader only -- the factory default, and the
    /// mode that makes phones show their on-screen keyboard.
    CcidOnly = 1,
    /// `02h`: HID keyboard + CCID reader -- the wedge mode that
    /// suppresses on-screen keyboards.
    KeyboardAndCcid = 2,
}

impl HostInterface {
    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            value if value == Self::KeyboardOnly.byte() => Some(Self::KeyboardOnly),
            value if value == Self::CcidOnly.byte() => Some(Self::CcidOnly),
            value if value == Self::KeyboardAndCcid.byte() => Some(Self::KeyboardAndCcid),
            _ => None,
        }
    }

    const fn byte(self) -> u8 {
        self as u8
    }

    const fn describe(self) -> &'static str {
        match self {
            Self::KeyboardOnly => "00 keyboard only (no smart card function!)",
            Self::CcidOnly => "01 CCID reader only",
            Self::KeyboardAndCcid => "02 keyboard + CCID (suppresses on-screen keyboards)",
        }
    }
}

/// What `reader keyboard` should do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyboardAction {
    /// Report the current host-interface mode.
    Status,
    /// Set CCID-only (disable the keyboard wedge).
    Off,
    /// Set keyboard + CCID (enable the keyboard wedge).
    On,
}

/// `reader keyboard` failure.
#[derive(Debug)]
pub enum KeyboardError {
    /// No PC/SC readers at all.
    NoReaders,
    /// Readers exist but none matched the filter / PICC marker.
    NoEscapeReader,
    /// Escape transport failure.
    Pcsc(PcscError),
    /// The reader answered, but not in the documented shape.
    BadResponse,
    /// The reader answered a set with a mode other than the one asked.
    NotAccepted,
}

impl core::fmt::Display for KeyboardError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoReaders => write!(f, "no PC/SC readers connected"),
            Self::NoEscapeReader => {
                write!(
                    f,
                    "no contactless (PICC) reader interface found for escape commands"
                )
            }
            Self::Pcsc(e) => write!(f, "escape command failed: {e}"),
            Self::BadResponse => write!(f, "unexpected escape response"),
            Self::NotAccepted => write!(f, "reader did not accept the requested mode"),
        }
    }
}

impl core::error::Error for KeyboardError {}

impl From<PcscError> for KeyboardError {
    fn from(e: PcscError) -> Self {
        Self::Pcsc(e)
    }
}

/// Parse the documented `E1 00 00 00 01 <mode>` response.
fn parse_mode(response: &[u8]) -> Result<HostInterface, KeyboardError> {
    match response.strip_prefix(HOST_INTERFACE_REPLY) {
        Some([mode]) => HostInterface::from_byte(*mode).ok_or(KeyboardError::BadResponse),
        _other => Err(KeyboardError::BadResponse),
    }
}

/// Run the action against every matching PICC reader interface
/// and return the report lines.
///
/// # Errors
/// No readers, no matching PICC interface, escape transport
/// failure, or an undocumented response shape.
pub fn run(
    action: KeyboardAction,
    reader_filter: Option<&str>,
) -> Result<Vec<String>, KeyboardError> {
    let readers = PcscBackend.enumerate()?;
    if readers.is_empty() {
        return Err(KeyboardError::NoReaders);
    }
    let targets: Vec<ReaderId> = readers
        .into_iter()
        .map(|info| info.id)
        .filter(|id| id.as_str().contains(ESCAPE_SLOT_MARKER))
        .filter(|id| reader_filter.is_none_or(|f| id.as_str().contains(f)))
        .collect();
    if targets.is_empty() {
        return Err(KeyboardError::NoEscapeReader);
    }

    let mut lines = Vec::new();
    for reader in &targets {
        let current = parse_mode(&reader_escape(reader, &GET_HOST_INTERFACE)?)?;
        lines.push(reader.as_str().to_owned());
        lines.push(format!("  host interface: {}", current.describe()));

        let wanted = match action {
            KeyboardAction::Status => continue,
            KeyboardAction::Off => HostInterface::CcidOnly,
            KeyboardAction::On => HostInterface::KeyboardAndCcid,
        };
        if current == wanted {
            lines.push("  already in the requested mode; nothing to do".to_owned());
            continue;
        }
        let mut set = SET_HOST_INTERFACE.to_vec();
        set.push(wanted.byte());
        let after = parse_mode(&reader_escape(reader, &set)?)?;
        lines.push(format!("  set host interface: {}", after.describe()));
        if after != wanted {
            return Err(KeyboardError::NotAccepted);
        }
        lines.push("  done -- replug the reader for the change to take effect".to_owned());
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::{HostInterface, parse_mode};

    #[test]
    fn only_a_complete_host_interface_response_is_accepted() {
        // ACR1581U Reference Manual sections 6.1.14.7–8.
        const FACTORY_DEFAULT: &[u8] = &[0xE1, 0, 0, 0, 1, 1];
        const UNKNOWN_MODE: &[u8] = &[0xE1, 0, 0, 0, 1, 3];
        const TRAILING_DATA: &[u8] = &[0xE1, 0, 0, 0, 1, 1, 0];
        assert_eq!(
            parse_mode(FACTORY_DEFAULT).ok(),
            Some(HostInterface::CcidOnly)
        );
        assert!(parse_mode(UNKNOWN_MODE).is_err());
        assert!(parse_mode(TRAILING_DATA).is_err());
        assert!(parse_mode(&[]).is_err());
    }
}
