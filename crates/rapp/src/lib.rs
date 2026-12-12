// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Remote Authorization Proxy Protocol (RAPP) requester Unix adapters.
//!
//! All OS-neutral RAPP v26.11.8 requester protocol logic, framing, mDNS/DNS-SD
//! stream discovery, signing bridge, and pairing codec live in
//! `refineid-rapp-requester` and are re-exported here alongside the Unix
//! workstation adapters: owner-only file pairing storage ([`file_store`]),
//! advisory session locks ([`session_lock`]), remembered peer addresses
//! ([`addresses`]), the persisted remote-use switch ([`remote_use`]), BLE
//! GATT transport ([`ble`]), and the workstation session orchestrator
//! ([`remote`]).

pub use refineid_rapp_requester::{
    PAIRING_SUITE, SESSION_SUITE, WIRE_VERSION, backlog, bridge, clock, engine, ids, limits,
    message, offer, operations, persistence, phone_sign, presence, profiles, store, stream,
    transport, view,
};

pub mod addresses;
pub mod ble;
pub mod file_store;
pub mod remote;
pub mod remote_use;
pub mod session_lock;

#[cfg(test)]
pub(crate) mod test_fixtures {
    use refineid_rapp::{
        DisplayName, EndpointRole, PairId, PairRecord, ProfileName, compute_grants_hash,
        encode_pair_record, generate_pair_key_material,
    };

    use crate::store::PairingRecord;

    /// Format tag identifying a `RefineID` pairing-record blob.
    pub(crate) const PAIRING_BLOB_MAGIC: &[u8] = b"RAPP-pair-record";
    /// Current pairing-record blob encoding revision.
    pub(crate) const PAIRING_BLOB_VERSION: u8 = 12;
    /// Prior revision that framed an authentication certificate after platform.
    pub(crate) const CERTIFICATE_REVISION: u8 = 11;
    /// Presence flag in [`CERTIFICATE_REVISION`] blobs.
    const CERT_PRESENT: u8 = 1;
    /// Synthetic pairing creation timestamp (over 30 days in the past).
    pub(crate) const CREATED_AT_MS: u64 = 1_700_000_000_000;
    /// Synthetic phone display name.
    pub(crate) const PHONE_NAME: &str = "Alpha Phone";
    /// Synthetic phone platform label.
    pub(crate) const PHONE_PLATFORM: &str = "iOS";

    /// A storage-confirmed requester [`PairingRecord`] for `pair_id`.
    pub(crate) fn record(pair_id: PairId) -> PairingRecord {
        let local = generate_pair_key_material().expect("test fixture");
        let peer = generate_pair_key_material().expect("test fixture");
        let profiles = vec![ProfileName::CardStatus];
        let grants_hash = compute_grants_hash(&profiles).expect("test fixture");
        let display_name = DisplayName::parse(PHONE_NAME.to_owned()).expect("test fixture");
        let pair = local
            .with_private_key(|private| {
                PairRecord::new(
                    pair_id,
                    EndpointRole::Requester,
                    *private,
                    *local.public_key(),
                    *peer.public_key(),
                    grants_hash,
                    profiles,
                    display_name,
                    CREATED_AT_MS,
                )
            })
            .expect("test fixture");
        PairingRecord::new(pair, PHONE_PLATFORM.to_owned()).expect("test fixture")
    }

    /// Encodes `record` in the legacy [`CERTIFICATE_REVISION`] format carrying `certificate`.
    pub(crate) fn frame_certificate_revision(
        record: &PairingRecord,
        certificate: &[u8],
    ) -> Vec<u8> {
        fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
            let len = u32::try_from(bytes.len()).expect("short fixture");
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(bytes);
        }
        let pairing = encode_pair_record(record.pairing()).expect("encodable record");
        let mut out = PAIRING_BLOB_MAGIC.to_vec();
        out.push(CERTIFICATE_REVISION);
        push_bytes(&mut out, pairing.as_bytes());
        push_bytes(&mut out, record.peer_platform().as_bytes());
        out.push(CERT_PRESENT);
        push_bytes(&mut out, certificate);
        out
    }
}
