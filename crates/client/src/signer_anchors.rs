// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The anchors a signing request's long-term material may end at:
//! `DocumentRequest::signer_anchors` and `DocumentRequest::timestamp_anchors`.
//!
//! `refineid/core` ships no national CA root and never persists on-card CA
//! certificates to disk (`core/Documentation/security/certificate-custody.md`).
//! Every signing trust anchor — both certificate-issuing CAs and qualified
//! timestamping authorities — originates strictly from the verified EU Trusted
//! Lists cache rooted in the pinned EU Official Journal LOTL signers
//! ([`crate::trusted_lists`]).

use refineid_doc_sign::x509::DateTime;

use crate::trusted_lists::{AnchorSource, Refresh};

/// The anchors of one signing run and where the EU Trusted Lists stood.
#[derive(Debug)]
pub struct SignerAnchors {
    /// The DER of every certificate-issuing trust anchor, each once.
    pub ders: Vec<Vec<u8>>,
    /// The DER of every timestamping trust anchor, each once.
    pub timestamp_ders: Vec<Vec<u8>>,
    /// Where the trusted lists' anchors came from.
    pub lists: AnchorSource,
}

impl SignerAnchors {
    /// Whether either the certificate-issuing or timestamping anchor set is
    /// empty: `core` refuses a long-term request without verified anchors.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ders.is_empty() || self.timestamp_ders.is_empty()
    }
}

/// The verified EU Trusted List anchors for signing with the paired phone at `now`.
#[must_use]
pub fn for_phone(now: DateTime) -> SignerAnchors {
    from_trusted_lists(now)
}

/// The verified EU Trusted List anchors for signing with a local card at `now`.
///
/// On-card CA files (`EF.4334` / `EF.4336`) are never persisted and never
/// promoted to trust anchors: trust flows strictly from the verified EU
/// Trusted Lists cache.
#[must_use]
pub fn for_card(_reader_filter: Option<&str>, now: DateTime) -> SignerAnchors {
    from_trusted_lists(now)
}

/// Collect deduplicated certificate-issuing and timestamping anchors from the
/// user's verified EU Trusted Lists cache.
fn from_trusted_lists(now: DateTime) -> SignerAnchors {
    let run = crate::trusted_lists::user_anchors(now, Refresh::WhenDue);
    let mut ders: Vec<Vec<u8>> = Vec::new();
    for der in crate::trusted_lists::certificate_issuing_ders(&run.anchors, now) {
        if !ders.contains(&der) {
            ders.push(der);
        }
    }
    let mut timestamp_ders: Vec<Vec<u8>> = Vec::new();
    for der in crate::trusted_lists::timestamping_ders(&run.anchors, now) {
        if !timestamp_ders.contains(&der) {
            timestamp_ders.push(der);
        }
    }
    SignerAnchors {
        ders,
        timestamp_ders,
        lists: run.source,
    }
}
