// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! TLS surface for refineid.
//!
//! [`simple_https`] is the address-pinned, server-authenticated HTTPS
//! client used for public-infrastructure fetches (timestamp authorities,
//! EU trusted lists, validator APIs), backed by `rustls` behind the
//! `tls-rustls` feature.
//!
//! [`http`] parses the HTTP/1.1 response status line and `Location`
//! header; [`framing`] reads bounded response bodies.

pub mod framing;
pub mod http;
pub mod simple_https;
