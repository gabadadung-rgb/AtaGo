//! Scenarios 1 & 2: Offline-LAN LWW convergence, compression rejection, KMS key rotation,
//! historical tombstone verification, and anti-resurrection.

use atago_client_engine::lan_hello::{
    decode_hello_payload, encode_hello_payload, LanHelloPayload, LAN_PII_SYNC_V1,
};
use atago_client_engine::pii_lan::{
    apply_lan_pii_batch, decode_lan_pii_batch, encode_lan_pii_batch, LanPiiApplyContext,
    LanPiiError, LanPiiSyncBatch,
};
use atago_client_engine::pii_ram_index::PiiRamIndex;
use atago_core::pii_envelope::{PiiBody, PiiChannel, PiiRejectCode, PiiServerKey, ServerKeyState};
use atago_vault_sql::pii_store::PiiStoreError;

const AGZ_FRAME_MAGIC: [u8; 4] = *b"AGZ\x01";
const LAN_DICT_ID_V1: u32 = 1;

use crate::harness::{
    frame_cbor, mono_t, open_guarded, SimKeys, SimResult, TempDb, TrustBundles, BASE_NOW_US,
    CASHIER_ID, DEVICE_A, DEVICE_B, OWNER_ID, PARTY_CUSTOMER, SENTINEL_NAME, SENTINEL_PHONE,
    SERVER_KEY_1, SERVER_KEY_2, TENANT_ID,
};

pub fn scenario_1_offline_lan_lww_convergence() -> SimResult {
    let keys = SimKeys::from_seed(0x10)?;
    let owner_pk = keys.owner.verifying_key().to_bytes();
    let k1_pub = keys.server_k1.verifying_key().to_bytes();
    let hello = LanHelloPayload {
        dict_ids: vec![LAN_DICT_ID_V1],
        pii_sync_v: Some(LAN_PII_SYNC_V1),
    };
    let decoded = decode_hello_payload(&encode_hello_payload(&hello)?)?;
    assert_eq!(decoded.pii_sync_v, Some(LAN_PII_SYNC_V1));

    let (cbor_a, h_a) = keys.sign_upsert(
        DEVICE_A,
        CASHIER_ID,
        PARTY_CUSTOMER,
        1,
        BASE_NOW_US,
        (SENTINEL_NAME, Some(SENTINEL_PHONE)),
    )?;
    let (cbor_b, h_b) = keys.sign_upsert(
        DEVICE_B,
        OWNER_ID,
        PARTY_CUSTOMER,
        2,
        BASE_NOW_US + 5_000_000,
        ("Warung Contoh Baru", Some("0800-0000-0001")),
    )?;
    let frame_a = frame_cbor(&cbor_a)?;
    let frame_b = frame_cbor(&cbor_b)?;

    let batch_ab = encode_lan_pii_batch(&LanPiiSyncBatch {
        active_frames: vec![frame_a.clone(), frame_b.clone()],
        tombstones: vec![],
        verify_keys: vec![PiiServerKey {
            key_id: SERVER_KEY_1,
            ed25519_pub: k1_pub,
            state: ServerKeyState::Active,
        }],
    })?;
    let mut compressed = AGZ_FRAME_MAGIC.to_vec();
    compressed.extend_from_slice(&batch_ab);
    assert!(matches!(
        decode_lan_pii_batch(&compressed),
        Err(LanPiiError::CompressionForbidden)
    ));
    assert!(matches!(
        decode_lan_pii_batch(&AGZ_FRAME_MAGIC),
        Err(LanPiiError::CompressionForbidden)
    ));

    let decoded_batch = decode_lan_pii_batch(&batch_ab)?;
    let mut trust_bundle = TrustBundles::build(&keys, owner_pk, vec![]);
    let (dir_a, dir_b) = (TempDb::new("s1a"), TempDb::new("s1b"));
    let (mut ses_a, mut db_a) = open_guarded(&dir_a.0, DEVICE_A, CASHIER_ID, 0x61)?;
    let (mut ses_b, mut db_b) = open_guarded(&dir_b.0, DEVICE_B, OWNER_ID, 0x62)?;
    let (mut ram_a, mut ram_b) = (PiiRamIndex::new(), PiiRamIndex::new());

    let ctx = LanPiiApplyContext {
        trust: &trust_bundle.as_trust(PiiChannel::Lan),
        now_mono: mono_t(10),
        now_wall_us: BASE_NOW_US + 6_000_000,
    };
    let rep_a = apply_lan_pii_batch(&mut db_a, &mut ses_a, &mut ram_a, &ctx, &decoded_batch)?;
    let newer_only = LanPiiSyncBatch {
        active_frames: vec![frame_b],
        tombstones: vec![],
        verify_keys: decoded_batch.verify_keys,
    };
    let rep_b = apply_lan_pii_batch(&mut db_b, &mut ses_b, &mut ram_b, &ctx, &newer_only)?;
    let stale_res = apply_lan_pii_batch(
        &mut db_b,
        &mut ses_b,
        &mut ram_b,
        &ctx,
        &LanPiiSyncBatch {
            active_frames: vec![frame_a],
            tombstones: vec![],
            verify_keys: vec![],
        },
    );
    assert_eq!(rep_a.upserts_applied, 2);
    assert_eq!(rep_b.upserts_applied, 1);
    assert_eq!(
        stale_res,
        Err(LanPiiError::Store(PiiStoreError::Rejected(
            PiiRejectCode::StaleVersion
        )))
    );
    assert_ne!(h_a, h_b);

    let hit_a = ram_a.search("Baru", 5);
    let hit_b = ram_b.search("Baru", 5);
    assert_eq!(hit_a.len(), 1);
    assert_eq!(hit_b.len(), 1);
    assert_eq!(hit_a.first().map(|h| h.version_hash), Some(h_b));
    assert_eq!(hit_b.first().map(|h| h.version_hash), Some(h_b));

    // Confirm same version hash stored in both SQLCipher databases.
    let row_a = db_a.list_active_party_pii(&TENANT_ID)?;
    let row_b = db_b.list_active_party_pii(&TENANT_ID)?;
    assert_eq!(row_a.len(), 1);
    assert_eq!(row_b.len(), 1);
    assert_eq!(
        row_a.first().map(|r| r.version_hash),
        row_b.first().map(|r| r.version_hash)
    );

    trust_bundle.server_keys.clear();
    ram_a.clear_and_zeroize();
    ram_b.clear_and_zeroize();
    assert!(ram_a.is_empty() && ram_b.is_empty());
    Ok(())
}

pub fn scenario_2_erase_key_rotation_anti_resurrection() -> SimResult {
    let keys = SimKeys::from_seed(0x20)?;
    let owner_pk = keys.owner.verifying_key().to_bytes();
    let k1_pub = keys.server_k1.verifying_key().to_bytes();
    let k2_pub = keys.server_k2.verifying_key().to_bytes();

    // Tombstone signed with K1 (later rotated to VerifyOnly), far in the past.
    let tomb_old = keys.sign_tombstone(
        PARTY_CUSTOMER,
        10,
        BASE_NOW_US - 10_000_000_000,
        SERVER_KEY_1,
        &keys.server_k1,
    )?;
    let (upsert_before, _) = keys.sign_upsert(
        DEVICE_A,
        CASHIER_ID,
        PARTY_CUSTOMER,
        11,
        BASE_NOW_US,
        (SENTINEL_NAME, Some(SENTINEL_PHONE)),
    )?;
    let (upsert_after, _) = keys.sign_upsert(
        DEVICE_B,
        CASHIER_ID,
        PARTY_CUSTOMER,
        12,
        BASE_NOW_US + 1_000_000,
        ("Resurrect Attempt", None),
    )?;
    let (raw_erase, _) = keys.sign_env(
        DEVICE_A,
        OWNER_ID,
        PARTY_CUSTOMER,
        13,
        BASE_NOW_US,
        PiiBody::Erase,
    )?;

    let mut trust_bundle = TrustBundles::build(&keys, owner_pk, vec![]);
    // Rotate: K1 -> VerifyOnly, K2 -> Active; simulate old issuing device inactive today.
    if let Some(dev_a) = trust_bundle.devices.first_mut() {
        dev_a.active = false;
    }
    let rotated_keys = vec![
        PiiServerKey {
            key_id: SERVER_KEY_1,
            ed25519_pub: k1_pub,
            state: ServerKeyState::VerifyOnly,
        },
        PiiServerKey {
            key_id: SERVER_KEY_2,
            ed25519_pub: k2_pub,
            state: ServerKeyState::Active,
        },
    ];

    let dir = TempDb::new("s2");
    let (mut ses, mut db) = open_guarded(&dir.0, DEVICE_B, CASHIER_ID, 0x63)?;
    let mut ram = PiiRamIndex::new();
    let ctx = LanPiiApplyContext {
        trust: &trust_bundle.as_trust(PiiChannel::Lan),
        now_mono: mono_t(20),
        now_wall_us: BASE_NOW_US + 2_000_000,
    };

    // Seed an active customer before tombstone arrives.
    let seed_batch = LanPiiSyncBatch {
        active_frames: vec![frame_cbor(&upsert_before)?],
        tombstones: vec![],
        verify_keys: rotated_keys,
    };
    let mut seed_bundle = TrustBundles::build(&keys, owner_pk, vec![]);
    let seed_ctx = LanPiiApplyContext {
        trust: &seed_bundle.as_trust(PiiChannel::Lan),
        now_mono: mono_t(15),
        now_wall_us: BASE_NOW_US + 1_000_000,
    };
    apply_lan_pii_batch(&mut db, &mut ses, &mut ram, &seed_ctx, &seed_batch)?;
    assert_eq!(ram.len(), 1);
    assert_eq!(db.list_active_party_pii(&TENANT_ID)?.len(), 1);

    // Apply historical tombstone via LAN with K1 rotated to VerifyOnly and device_a inactive.
    let tomb_batch = LanPiiSyncBatch {
        active_frames: vec![],
        tombstones: vec![tomb_old],
        verify_keys: vec![],
    };
    let rep = apply_lan_pii_batch(&mut db, &mut ses, &mut ram, &ctx, &tomb_batch)?;
    assert_eq!(rep.tombstones_inserted, 1);
    assert!(ram.is_empty());
    assert!(db.list_active_party_pii(&TENANT_ID)?.is_empty());

    // Anti-resurrection: newer upsert from peer must fail with PartyRefErased.
    let resurrect_res = apply_lan_pii_batch(
        &mut db,
        &mut ses,
        &mut ram,
        &ctx,
        &LanPiiSyncBatch {
            active_frames: vec![frame_cbor(&upsert_after)?],
            tombstones: vec![],
            verify_keys: vec![],
        },
    );
    assert_eq!(
        resurrect_res,
        Err(LanPiiError::Store(PiiStoreError::Rejected(
            PiiRejectCode::PartyRefErased
        )))
    );

    // Raw PiiOp::Erase over LAN must fail with EraseMustBeOnline.
    let erase_res = apply_lan_pii_batch(
        &mut db,
        &mut ses,
        &mut ram,
        &ctx,
        &LanPiiSyncBatch {
            active_frames: vec![frame_cbor(&raw_erase)?],
            tombstones: vec![],
            verify_keys: vec![],
        },
    );
    assert_eq!(
        erase_res,
        Err(LanPiiError::Reject(PiiRejectCode::EraseMustBeOnline))
    );

    // Conflicting verify key material for K1 must fail closed with VerifyKeyConflict.
    let conflict_res = apply_lan_pii_batch(
        &mut db,
        &mut ses,
        &mut ram,
        &ctx,
        &LanPiiSyncBatch {
            active_frames: vec![],
            tombstones: vec![],
            verify_keys: vec![PiiServerKey {
                key_id: SERVER_KEY_1,
                ed25519_pub: k2_pub,
                state: ServerKeyState::Active,
            }],
        },
    );
    assert_eq!(
        conflict_res,
        Err(LanPiiError::Store(PiiStoreError::VerifyKeyConflict))
    );
    seed_bundle.server_keys.clear();
    Ok(())
}
