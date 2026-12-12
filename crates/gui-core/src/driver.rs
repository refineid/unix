// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Presentation driver trait definition.

use std::sync::Arc;

use crate::controller::RefineIdController;
use crate::error::GuiCoreError;
use crate::model::UiState;

/// Presentation driver interface implemented by GUI toolkits.
///
/// The driver is purely responsible for presentation and input dispatch:
/// it receives immutable [`UiState`] updates from the controller, renders them,
/// and dispatches [`UserIntent`](crate::model::UserIntent) actions back to the controller.
pub trait UiDriver: Sized + 'static {
    /// Initialize toolkit resources, window, and layouts.
    ///
    /// # Errors
    /// Returns [`GuiCoreError::Driver`] when the toolkit fails to initialize.
    fn init(&mut self) -> Result<(), GuiCoreError>;

    /// Apply an updated state snapshot to the UI controls.
    fn render(&mut self, state: &UiState);

    /// Enter the toolkit event loop and run until window exit.
    ///
    /// # Errors
    /// Returns [`GuiCoreError::Driver`] when the event loop fails to start or run.
    fn run(self, controller: Arc<RefineIdController>) -> Result<(), GuiCoreError>;
}
