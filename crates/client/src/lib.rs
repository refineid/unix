// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! `RefineID` client library.
//!
//! Surfaces the high-level operations the CLI binary
//! (`refineid`) and GUI crates call. The flagship is
//! [`card_check`]: one walk produces a full per-card report
//! (identity, cert chain with revocation, PIN counters, and
//! optionally the eMRTD layer behind a CAN). Action verbs
//! (sign, decrypt, change-PIN, etc.) live in their own
//! modules.

#![forbid(unsafe_code)]

// PINs read from the environment show in `ps` and reach every child
// process, so the debug aid never builds without debug assertions.
#[cfg(all(feature = "pin-env-debug", not(debug_assertions)))]
compile_error!("the pin-env-debug feature is for debug builds only");

extern crate alloc;

/// The project version string stamped at build time (`YY.M.D.B` or `YY.M.D~MB`).
pub const VERSION: &str = env!("REFINEID_VERSION");

pub mod apdu_trace;
pub mod card_check;
pub mod card_decrypt;
pub mod card_emrtd;
pub mod card_export;
pub mod card_manager;
pub mod card_pin;
pub mod card_pubkey;
pub mod card_sign;
pub mod cert_chain;
pub mod cert_show;
pub mod cli;
#[cfg(feature = "tls-rustls")]
pub mod client_auth;
pub mod doc_sign_http;
pub mod document_verify;
pub mod event_sink;
pub mod events;
pub mod exit_status;
pub mod http;
pub mod phone_sign;
pub mod pin_source;
pub mod reader_keyboard;
pub mod reader_mode;
pub mod scs_backend;
pub mod scs_identity;
pub mod scs_server;
pub mod signer_anchors;
#[cfg(test)]
mod test_card;
pub mod text;
pub mod trusted_lists;
pub mod user_agent;
pub mod verify;
pub mod webeid;

#[cfg(test)]
pub mod test_util {
    //! Test-only assertion helpers shared by every `*::tests` module.

    use core::error::Error;
    use core::fmt::Debug;
    use core::sync::atomic::{AtomicU64, Ordering};
    use std::path::{Path, PathBuf};

    /// `Result` shape every `#[test]` in client `tests` modules returns.
    pub type TestResult = Result<(), Box<dyn Error>>;

    /// Self-cleaning temporary directory for tests that drive file-path entrypoints.
    pub(crate) struct TempDir {
        /// Absolute path to the created directory.
        path: PathBuf,
    }

    impl TempDir {
        /// Create a fresh, empty directory under the OS temp dir.
        ///
        /// # Errors
        /// Propagates the `create_dir_all` I/O error.
        pub(crate) fn new(tag: &str) -> std::io::Result<Self> {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("refineid-test-{tag}-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&path)?;
            Ok(Self { path })
        }

        /// Borrow the directory path.
        pub(crate) fn path(&self) -> &Path {
            &self.path
        }

        /// Write `bytes` to `name` inside the directory and return its full path.
        ///
        /// # Errors
        /// Propagates the `write` I/O error.
        pub(crate) fn write(&self, name: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
            let p = self.path.join(name);
            std::fs::write(&p, bytes)?;
            Ok(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ignored = std::fs::remove_dir_all(&self.path);
        }
    }

    /// `assert_eq!`-style check that maps a mismatch to `Err` instead of panicking.
    ///
    /// # Errors
    /// Returns an `Err` when `actual != expected`.
    #[inline]
    pub(crate) fn check<T: PartialEq + Debug + ?Sized>(
        actual: &T,
        expected: &T,
        label: &str,
    ) -> TestResult {
        if actual == expected {
            Ok(())
        } else {
            Err(format!("{label}: expected {expected:?}, got {actual:?}").into())
        }
    }

    /// `assert!`-style check that maps `cond == false` to `Err`.
    ///
    /// # Errors
    /// Returns an `Err` carrying `label` when `cond` is false.
    #[inline]
    pub(crate) fn check_true(cond: bool, label: &str) -> TestResult {
        if cond {
            Ok(())
        } else {
            Err(format!("{label}: condition was false").into())
        }
    }
}
