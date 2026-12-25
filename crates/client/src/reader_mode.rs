// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ACR1581 contact and NFC sharing, configured through the ICC interface.

use refineid_pcsc::{PcscBackend, ReaderBackend as _, ReaderId, reader_escape};

// ACS ACR1581U Reference Manual v1.07 §§6.2.1–6.2.2, Get/Set Exclusive
// Mode (ICC). Both commands return the same complete mode report.
const HEADER_BYTES: usize = 5;
const MODE_FRAME_BYTES: usize = HEADER_BYTES + 1;
const GET: [u8; HEADER_BYTES] = [0xE0, 0x00, 0x00, 0x2B, 0x00];
const SET_SHARE: [u8; MODE_FRAME_BYTES] = [0xE0, 0x00, 0x00, 0x2B, 0x01, 0x00];
const SET_EXCLUSIVE: [u8; MODE_FRAME_BYTES] = [0xE0, 0x00, 0x00, 0x2B, 0x01, 0x01];
const SHARE_REPORT: [u8; MODE_FRAME_BYTES] = [0xE1, 0x00, 0x00, 0x00, 0x01, 0x00];
const EXCLUSIVE_REPORT: [u8; MODE_FRAME_BYTES] = [0xE1, 0x00, 0x00, 0x00, 0x01, 0x01];

/// How the reader handles an inserted contact card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Keep NFC available.
    Share,
    /// Suspend NFC.
    Exclusive,
}

impl core::fmt::Display for Mode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Share => "share",
            Self::Exclusive => "exclusive",
        })
    }
}

/// Failure to select, query or configure a reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeError {
    /// PC/SC could not list readers.
    Enumeration,
    /// PC/SC reported an empty list.
    NoReaders,
    /// No eligible ICC interface matched.
    NoMatch,
    /// More than one eligible interface matched.
    Ambiguous,
    /// The driver rejected or could not deliver a command.
    Transport,
    /// Invalid or undocumented reply.
    BadResponse,
    /// The acknowledgement or the readback disagreed.
    Unconfirmed,
}

impl core::fmt::Display for ModeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Enumeration => "could not list PC/SC readers",
            Self::NoReaders => "no PC/SC readers connected",
            Self::NoMatch => "no matching ACR1581 contact (ICC) interface",
            Self::Ambiguous => "multiple ACR1581 readers match, narrow with --reader",
            Self::Transport => {
                "check the reader connection and PC/SC driver support for CCID escape commands"
            }
            Self::BadResponse => "unexpected reader mode response",
            Self::Unconfirmed => "reader did not confirm the requested mode",
        })
    }
}

impl core::error::Error for ModeError {}

impl TryFrom<Vec<u8>> for Mode {
    type Error = ModeError;

    fn try_from(report: Vec<u8>) -> Result<Self, Self::Error> {
        if report == SHARE_REPORT {
            Ok(Self::Share)
        } else if report == EXCLUSIVE_REPORT {
            Ok(Self::Exclusive)
        } else {
            Err(ModeError::BadResponse)
        }
    }
}

fn select(
    readers: impl Iterator<Item = ReaderId>,
    filter: Option<&str>,
) -> Result<ReaderId, ModeError> {
    let mut matching = readers.filter(|id| {
        let name = id.as_str();
        let mut words = name.split(|c: char| !c.is_ascii_alphanumeric());
        filter.is_none_or(|part| name.contains(part))
            && words.clone().any(|w| matches!(w, "ACR1581" | "ACR1581U"))
            && words.clone().any(|w| w == "ICC")
            && !words.any(|w| matches!(w, "PICC" | "SAM"))
    });
    let target = matching.next().ok_or(ModeError::NoMatch)?;
    if matching.next().is_some() {
        return Err(ModeError::Ambiguous);
    }
    Ok(target)
}

fn configure(
    requested: Option<Mode>,
    mut exchange: impl FnMut(&[u8]) -> Result<Vec<u8>, ModeError>,
) -> Result<Mode, ModeError> {
    let current = Mode::try_from(exchange(&GET)?)?;
    let Some(wanted) = requested.filter(|mode| *mode != current) else {
        return Ok(current);
    };
    let command = match wanted {
        Mode::Share => SET_SHARE,
        Mode::Exclusive => SET_EXCLUSIVE,
    };
    if Mode::try_from(exchange(&command)?)? != wanted || Mode::try_from(exchange(&GET)?)? != wanted
    {
        return Err(ModeError::Unconfirmed);
    }
    Ok(wanted)
}

/// Read the mode and optionally change it on one matching reader.
///
/// # Errors
/// Returns an error on ambiguous selection, transport failure or an
/// unverified response.
pub fn run(requested: Option<Mode>, filter: Option<&str>) -> Result<Mode, ModeError> {
    let readers = PcscBackend
        .enumerate()
        .map_err(|_| ModeError::Enumeration)?;
    if readers.is_empty() {
        return Err(ModeError::NoReaders);
    }
    let target = select(readers.into_iter().map(|info| info.id), filter)?;
    configure(requested, |command| {
        reader_escape(&target, command).map_err(|_| ModeError::Transport)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_unique_contact_interface_can_be_selected() {
        let left = ReaderId::new("Synthetic Card Reader ACR1581 (ICC) left".into());
        let right = ReaderId::new("Synthetic Card Reader ACR1581U ICC right".into());
        let others = [
            "Synthetic Card Reader ACR1581 PICC",
            "Synthetic Card Reader ACR1581 SAM",
            "Synthetic Card Reader ACR1581X ICC",
            "Synthetic Card Reader ICC",
        ]
        .map(|name| ReaderId::new(name.into()));
        assert_eq!(
            select(others.iter().cloned(), None),
            Err(ModeError::NoMatch)
        );
        let readers = others.into_iter().chain([left.clone(), right.clone()]);
        assert_eq!(select(readers.clone(), None), Err(ModeError::Ambiguous));
        assert_eq!(select(readers.clone(), Some("left")), Ok(left));
        assert_eq!(select(readers, Some("right")), Ok(right));
    }

    #[test]
    fn status_and_unchanged_modes_only_read_once() {
        for requested in [None, Some(Mode::Share)] {
            let mut replies = [SHARE_REPORT].into_iter();
            assert_eq!(
                configure(requested, |cmd| {
                    assert_eq!(cmd, GET);
                    replies.next().map(Vec::from).ok_or(ModeError::Transport)
                }),
                Ok(Mode::Share)
            );
            assert!(replies.next().is_none());
        }
    }

    #[test]
    fn changes_in_both_directions_require_a_fresh_read() {
        for (wanted, set, before, after) in [
            (Mode::Share, SET_SHARE, EXCLUSIVE_REPORT, SHARE_REPORT),
            (
                Mode::Exclusive,
                SET_EXCLUSIVE,
                SHARE_REPORT,
                EXCLUSIVE_REPORT,
            ),
        ] {
            let mut script = [(&GET[..], before), (&set[..], after), (&GET[..], after)].into_iter();
            assert_eq!(
                configure(Some(wanted), |cmd| {
                    let (expected, reply) = script.next().ok_or(ModeError::Transport)?;
                    assert_eq!(cmd, expected);
                    Ok(reply.into())
                }),
                Ok(wanted)
            );
            assert!(script.next().is_none());
        }
    }

    #[test]
    fn reject_a_wrong_acknowledgement_or_stale_readback() {
        for reports in [
            &[EXCLUSIVE_REPORT, EXCLUSIVE_REPORT][..],
            &[EXCLUSIVE_REPORT, SHARE_REPORT, EXCLUSIVE_REPORT],
        ] {
            let mut replies = reports.iter();
            assert_eq!(
                configure(Some(Mode::Share), |_| {
                    replies
                        .next()
                        .map(|r| r.to_vec())
                        .ok_or(ModeError::Transport)
                }),
                Err(ModeError::Unconfirmed)
            );
            assert!(replies.next().is_none());
        }
    }

    #[test]
    fn reject_malformed_reports_before_writing() {
        // ACS §6.2 reserves mode values beyond Exclusive.
        const RESERVED: [u8; MODE_FRAME_BYTES] = [0xE1, 0x00, 0x00, 0x00, 0x01, 0x02];
        for reply in [Vec::new(), SET_SHARE.to_vec(), RESERVED.to_vec()] {
            assert_eq!(
                configure(Some(Mode::Share), |cmd| {
                    assert_eq!(cmd, GET);
                    Ok(reply.clone())
                }),
                Err(ModeError::BadResponse)
            );
        }
    }
}
