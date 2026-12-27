// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The BLE transport profile `fi.refineid.rapp.ble` for sessions (RAPP
//! v26.12.27 sections 2.2, 5.1 to 5.3; hierarchy specification section
//! 3.3): the requester is the GATT client and the phone the GATT server.
//!
//! Everything but `freebsd` (FreeBSD only) is platform-neutral and runs on synthetic
//! bytes: [`att`] encodes and decodes the ATT PDUs, [`gatt`] runs the
//! connection setup of section 5.2 over an [`gatt::AttBearer`], [`hci`]
//! drives a bounded LE scan over an [`hci::HciChannel`], [`advertising`]
//! reads the advertising reports, and [`transport`] carries RAPP frames
//! as SAR messages (section 5.3). Pairing never runs over BLE: both
//! phone applications refuse a pairing preamble there.

pub mod advertising;
pub mod att;
#[cfg(target_os = "freebsd")]
pub mod freebsd;
pub mod gatt;
pub mod hci;
pub mod transport;
