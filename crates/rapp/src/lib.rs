// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Remote Authorization Proxy Protocol (RAPP) requester Unix adapters.
//!
//! All OS-neutral RAPP v26.12.26 requester protocol logic, framing, mDNS/DNS-SD
//! stream discovery, signing bridge, and pairing codec live in
//! `refineid-rapp-requester` and are re-exported here alongside the Unix
//! workstation adapters: owner-only file pairing storage ([`file_store`]),
//! advisory session locks ([`session_lock`]), remembered peer addresses
//! ([`addresses`]), the persisted remote-use switch ([`remote_use`]), BLE
//! GATT transport ([`ble`]), and the workstation session orchestrator
//! ([`remote`]).

pub use refineid_rapp_requester::{
    PAIRING_SUITE, SESSION_SUITE, WIRE_VERSION, bridge, clock, engine, ids, limits, message, offer,
    operations, persistence, phone_sign, presence, profiles, store, stream, transport, view,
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
        generate_pair_key_material,
    };

    use crate::store::PairingRecord;

    /// Format tag identifying a `RefineID` pairing-record blob.
    pub(crate) const PAIRING_BLOB_MAGIC: &[u8] = b"RAPP-pair-record";
    /// Current pairing-record blob encoding revision.
    pub(crate) const PAIRING_BLOB_VERSION: u8 = 13;
    /// Synthetic pairing creation timestamp.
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
}
