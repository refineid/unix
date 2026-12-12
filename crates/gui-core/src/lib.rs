// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Headless GUI controller and presentation driver interface for RefineID.
//!
//! Follows the dialogue specification architecture:
//! - [`RefineIdController`]: Manages PC/SC presence, ceremonies, RAPP CPace pairing, and signing.
//! - [`window`]: What the one window shows for a state, shared by every driver.
//! - [`UiDriver`]: Toolkit-independent trait implemented by presentation frontends (GTK 4, etc.).
//! - [`UiState`]: Immutable snapshot of all presentation state.
//! - [`UserIntent`]: Typed user actions dispatched to the controller.

pub mod controller;
pub mod driver;
pub mod error;
pub mod model;
pub mod window;

pub use controller::RefineIdController;
pub use driver::UiDriver;
pub use error::GuiCoreError;
pub use model::{
    CanRequest, CardSource, GuiCan, GuiSecret, ManagedCard, PairedPhone, RappPairingState,
    ReaderPresence, SignFormat, UiState, UserIntent,
};
pub use refineid_client::card_pin::PinManageSlot;
