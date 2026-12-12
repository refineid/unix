// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! FLTK presentation driver for RefineID.

pub mod driver;
#[cfg(debug_assertions)]
mod errors;

pub use driver::FltkDriver;
