// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Typed exit status for the `refineid` binary.
//!
//! Replaces scattered `ExitCode::from(64)` / `ExitCode::from(70)`
//! / `ExitCode::from(77)` / ... literals with named variants
//! that carry the documented meaning of each code. The numeric
//! mapping matches the convention block at the top of
//! `bin/refineid.rs`.

use std::process::ExitCode;

/// Process-exit reasons as named variants. The wire byte
/// follows the BSD `sysexits.h` family conventions where they
/// fit:
///
/// - `Ok = 0` -- success.
/// - `VerifyFailed = 1` -- a negative answer: offline verify rejected
///   the signature, or the site answered a login with a 4xx or 5xx status.
/// - `VerifyIndeterminate = 2` -- `document verify` could neither
///   confirm nor reject a signature: nothing is proven wrong, but
///   something the verdict needs could not be established.
/// - `BadInvocation = 64` -- argv shape rejected (= `EX_USAGE`).
/// - `NoReaders = 65` -- PC/SC: no readers connected.
/// - `NoCardPresent = 66` -- readers present but no card.
/// - `RuntimeFailure = 70` -- generic transport / parse / sign
///   failure (= `EX_SOFTWARE`).
/// - `CardCredentialRejected = 77` -- PIN / PUK rejected by the
///   card or local policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ExitStatus {
    /// Success (`0`).
    Ok = 0,
    /// A negative answer: offline `verify` rejected the signature, or
    /// the site answered a login with a 4xx or 5xx status (`1`).
    VerifyFailed = 1,
    /// `document verify` could neither confirm nor reject a signature:
    /// its verdict is indeterminate (`2`).
    VerifyIndeterminate = 2,
    /// argv shape rejected (`64` = `EX_USAGE`).
    BadInvocation = 64,
    /// PC/SC reported zero connected readers (`65`).
    NoReaders = 65,
    /// At least one reader connected but no card present (`66`).
    NoCardPresent = 66,
    /// Generic transport / parse / sign failure
    /// (`70` = `EX_SOFTWARE`).
    RuntimeFailure = 70,
    /// PIN / PUK rejected by the card or by local policy (`77`).
    CardCredentialRejected = 77,
}

impl ExitStatus {
    /// The numeric wire byte the kernel sees.
    #[must_use]
    #[expect(
        clippy::as_conversions,
        reason = "ExitStatus is #[repr(u8)] with explicit discriminants; `self as u8` is the canonical (and only stable) way to read the discriminant"
    )]
    #[inline]
    pub const fn code(self) -> u8 {
        self as u8
    }
}

impl From<ExitStatus> for ExitCode {
    #[inline]
    fn from(status: ExitStatus) -> Self {
        Self::from(status.code())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_match_documented_convention() {
        const EXPECTED_OK: u8 = 0;
        assert_eq!(ExitStatus::Ok.code(), EXPECTED_OK);
        const EXPECTED_VERIFY_FAILED: u8 = 1;
        assert_eq!(ExitStatus::VerifyFailed.code(), EXPECTED_VERIFY_FAILED);
        const EXPECTED_VERIFY_INDETERMINATE: u8 = 2;
        assert_eq!(
            ExitStatus::VerifyIndeterminate.code(),
            EXPECTED_VERIFY_INDETERMINATE
        );
        const EXPECTED_BAD_INVOCATION: u8 = 64;
        assert_eq!(ExitStatus::BadInvocation.code(), EXPECTED_BAD_INVOCATION);
        const EXPECTED_NO_READERS: u8 = 65;
        assert_eq!(ExitStatus::NoReaders.code(), EXPECTED_NO_READERS);
        const EXPECTED_NO_CARD_PRESENT: u8 = 66;
        assert_eq!(ExitStatus::NoCardPresent.code(), EXPECTED_NO_CARD_PRESENT);
        const EXPECTED_RUNTIME_FAILURE: u8 = 70;
        assert_eq!(ExitStatus::RuntimeFailure.code(), EXPECTED_RUNTIME_FAILURE);
        const EXPECTED_CARD_CREDENTIAL_REJECTED: u8 = 77;
        assert_eq!(
            ExitStatus::CardCredentialRejected.code(),
            EXPECTED_CARD_CREDENTIAL_REJECTED
        );
    }
}
