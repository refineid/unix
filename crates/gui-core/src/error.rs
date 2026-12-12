// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Error types for the RefineID GUI core and presentation driver layer.

use std::fmt;

/// An error originating from the GUI core controller or presentation driver.
#[derive(Debug)]
pub enum GuiCoreError {
    /// Card communication or reader error.
    Card(String),
    /// Cryptographic or secret validation error.
    Validation(String),
    /// Signing operation error.
    Signing(String),
    /// RAPP pairing or remote reader error.
    Pairing(String),
    /// Presentation driver initialization or runtime error.
    Driver(String),
    /// IO error.
    Io(std::io::Error),
}

impl fmt::Display for GuiCoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Card(msg) => write!(f, "card error: {msg}"),
            Self::Validation(msg) => write!(f, "validation error: {msg}"),
            Self::Signing(msg) => write!(f, "signing error: {msg}"),
            Self::Pairing(msg) => write!(f, "pairing error: {msg}"),
            Self::Driver(msg) => write!(f, "driver error: {msg}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl std::error::Error for GuiCoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for GuiCoreError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}
