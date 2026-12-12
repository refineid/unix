// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The PIN a card flow presents, obtained when the flow reaches the
//! command that needs it.
//!
//! A flow picks the reader, finds the card and runs its checks first;
//! only then does it call [`PinSource::obtain`]. A missing reader, a
//! missing or wrong card, or a counter at the retry floor therefore
//! ends the flow before anyone is asked for a PIN.

use alloc::boxed::Box;
use core::fmt;

use refineid_auth::UnvalidatedSecret;

use crate::exit_status::ExitStatus;

/// PIN entry ended without a PIN. The entry has already told the
/// operator why; `status` is the exit status that outcome maps to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinEntryError {
    /// Exit status for the failed entry.
    pub status: ExitStatus,
}

impl fmt::Display for PinEntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PIN entry ended without a PIN")
    }
}

impl core::error::Error for PinEntryError {}

/// Reads a credential from the operator.
pub type PinPrompt<P = UnvalidatedSecret> = Box<dyn FnMut() -> Result<P, PinEntryError> + Send>;

/// Where a flow gets its PIN.
pub enum PinSource<P = UnvalidatedSecret> {
    /// A prompt the flow runs at the point of use.
    Ask(PinPrompt<P>),
}

impl<P> PinSource<P> {
    /// The PIN to present: the prompt runs now.
    ///
    /// # Errors
    /// The prompt's [`PinEntryError`].
    pub fn obtain(&mut self) -> Result<P, PinEntryError> {
        match self {
            Self::Ask(prompt) => prompt(),
        }
    }
}

impl<P> fmt::Debug for PinSource<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ask(_) => "PinSource::Ask",
        })
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    //! PIN sources that record whether a flow asked.

    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use refineid_auth::UnvalidatedSecret;

    use super::PinSource;

    /// A synthetic PIN, in the shape every PIN slot accepts.
    pub(crate) const SYNTHETIC_PIN: &str = "123456";

    /// A source that counts its prompts and answers with [`SYNTHETIC_PIN`] as
    /// an [`UnvalidatedSecret`].
    pub(crate) fn counting_source() -> (PinSource, Arc<AtomicUsize>) {
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&asked);
        let source = PinSource::Ask(Box::new(move || {
            let _previous: usize = counter.fetch_add(1, Ordering::SeqCst);
            Ok(UnvalidatedSecret::from_owned_bytes(
                SYNTHETIC_PIN.as_bytes().to_vec(),
            ))
        }));
        (source, asked)
    }

    /// How many times the source behind `asked` prompted.
    pub(crate) fn prompts(asked: &Arc<AtomicUsize>) -> usize {
        asked.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{counting_source, prompts};
    use super::*;
    use crate::test_util::{TestResult, check};

    #[test]
    fn ask_prompts_only_when_obtained() -> TestResult {
        let (mut source, asked) = counting_source();
        check(&prompts(&asked), &0, "before obtain")?;
        let _pin: UnvalidatedSecret = source.obtain()?;
        check(&prompts(&asked), &1, "after obtain")
    }

    #[test]
    fn debug_names_the_variant_only() -> TestResult {
        let (source, _asked) = counting_source();
        check(
            &format!("{source:?}"),
            &"PinSource::Ask".to_owned(),
            "debug",
        )
    }
}
