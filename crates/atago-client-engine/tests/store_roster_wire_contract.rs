#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::float_arithmetic,
    clippy::fallible_impl_from
)]

//! Byte-contract test: a roster built by `atago-server` must decode and verify with the client
//! codec in `atago-vault-sql` (Fase 12A B3-Server, ADR-0143).

use atago_core::constants::{ED25519_SIG_LEN, HASH_LEN, MLDSA65_PUBKEY_LEN, UUID_LEN};
use atago_server::api_error::ServerError;
use atago_server::roster_signer::StoreRosterSigner;
use atago_server::store_roster::{
    build_signed_store_roster, RawRosterActor, RawRosterCert, RawRosterDevice, RawRosterOwnerKey,
    RawStoreRosterData,
};
use atago_vault_sql::peer_roster::{RosterOwnerKeyStatus, StoreRiskTier, StoreRosterSnapshot};
use ed25519_dalek::{Signer, SigningKey};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TENANT_ID: [u8; UUID_LEN] = [0x12; UUID_LEN];
const ROSTER_SEQ: u64 = 5;
const ISSUED_AT_MICROS: i64 = 1_800_000_000_000_000;
const ROSTER_KEY_SEED: [u8; 32] = [0x75; 32];
const OTHER_KEY_SEED: [u8; 32] = [0x76; 32];
const ACTIVE_CERT_ID: [u8; UUID_LEN] = [0x81; UUID_LEN];
const REVOKED_CERT_ID: [u8; UUID_LEN] = [0x82; UUID_LEN];
const EMPTY_CBOR_MAP: [u8; 1] = [0xA0];

struct FixedKeySigner(SigningKey);

impl StoreRosterSigner for FixedKeySigner {
    fn sign_roster(&self, preimage: &[u8]) -> Result<[u8; ED25519_SIG_LEN], ServerError> {
        Ok(self.0.sign(preimage).to_bytes())
    }
}

fn cert(cert_id: [u8; UUID_LEN], revoked: bool) -> RawRosterCert {
    RawRosterCert {
        cert_id,
        subject_actor_id: [0x41; UUID_LEN],
        cert_cbor: EMPTY_CBOR_MAP.to_vec(),
        owner_sig_ed25519: [0x99; ED25519_SIG_LEN],
        revoked,
    }
}

fn sample_raw() -> RawStoreRosterData {
    RawStoreRosterData {
        tenant_id: TENANT_ID,
        roster_seq: ROSTER_SEQ,
        issued_at_micros: ISSUED_AT_MICROS,
        store_tier: "HIGH_VALUE".to_owned(),
        owner_keys: vec![RawRosterOwnerKey {
            key_id: [0x44; UUID_LEN],
            ed25519_pub: SigningKey::from_bytes(&[0x45; 32])
                .verifying_key()
                .to_bytes(),
            status: "ACTIVE".to_owned(),
        }],
        devices: vec![RawRosterDevice {
            device_id: [0x22; UUID_LEN],
            ed25519_pub: SigningKey::from_bytes(&[0x51; 32])
                .verifying_key()
                .to_bytes(),
            mldsa65_pub: vec![0x52; MLDSA65_PUBKEY_LEN],
            status: "ACTIVE".to_owned(),
            server_device_head_hash: [0x53; HASH_LEN],
        }],
        actors: vec![RawRosterActor {
            actor_id: [0x41; UUID_LEN],
            ed25519_pub: SigningKey::from_bytes(&[0x61; 32])
                .verifying_key()
                .to_bytes(),
            status: "ACTIVE".to_owned(),
        }],
        certs: vec![cert(ACTIVE_CERT_ID, false), cert(REVOKED_CERT_ID, true)],
    }
}

#[test]
fn server_built_roster_decodes_and_verifies_with_client_codec() -> TestResult {
    let signing_key = SigningKey::from_bytes(&ROSTER_KEY_SEED);
    let roster_pub = signing_key.verifying_key().to_bytes();
    let bytes = build_signed_store_roster(&sample_raw(), &FixedKeySigner(signing_key))
        .map_err(|e| format!("{e:?}"))?;

    let snapshot = StoreRosterSnapshot::from_wire_cbor(&bytes)?;
    snapshot.verify_server_signature(&roster_pub)?;

    assert_eq!(snapshot.tenant_id, TENANT_ID);
    assert_eq!(snapshot.roster_seq, ROSTER_SEQ);
    assert_eq!(snapshot.issued_at_micros, ISSUED_AT_MICROS);
    assert_eq!(snapshot.store_tier, StoreRiskTier::HighValue);
    assert_eq!(snapshot.devices.len(), 1);
    assert_eq!(snapshot.actors.len(), 1);
    assert_eq!(snapshot.certs.len(), 2);
    assert_eq!(snapshot.certs.iter().filter(|c| c.revoked).count(), 1);
    assert!(snapshot.revoked_cert_ids.contains(&REVOKED_CERT_ID));
    assert!(!snapshot.revoked_cert_ids.contains(&ACTIVE_CERT_ID));
    assert!(matches!(
        snapshot.owner_keys.first(),
        Some(key) if key.status == RosterOwnerKeyStatus::Active
    ));
    Ok(())
}

#[test]
fn server_built_roster_fails_verification_under_a_different_key() -> TestResult {
    let signing_key = SigningKey::from_bytes(&ROSTER_KEY_SEED);
    let other_pub = SigningKey::from_bytes(&OTHER_KEY_SEED)
        .verifying_key()
        .to_bytes();
    let bytes = build_signed_store_roster(&sample_raw(), &FixedKeySigner(signing_key))
        .map_err(|e| format!("{e:?}"))?;

    let snapshot = StoreRosterSnapshot::from_wire_cbor(&bytes)?;
    assert!(snapshot.verify_server_signature(&other_pub).is_err());
    Ok(())
}
