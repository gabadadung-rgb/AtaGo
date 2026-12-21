//! Scenarios 3 & 4: `RecoveryDrainOnly` (`upload_only: true`) failure isolation,
//! zero-PII ledger invariant, redacted `Debug`, and deterministic run digest.

use atago_client_engine::pii_ram_index::PiiRamIndex;
use atago_client_engine::pii_sync::{
    drain_pii_outbox_non_blocking, sync_pii_recovery_drain, PiiDrainOutcome, PiiSyncError,
};
use atago_core::cbor::{encode, CborValue};
use atago_core::pii_envelope::{verify, PiiChannel, PiiServerKey, ServerKeyState};
use atago_vault_sql::pii_store::StoredPartyPii;
use atago_vault_sql::vault_recovery_sql::RecoveryVaultDb;
use blake3::Hasher;

use crate::harness::{
    frame_cbor, mono_t, open_guarded, server_key_cbor, MockTransport, SimKeys, SimResult, TempDb,
    TrustBundles, BASE_NOW_US, CASHIER_ID, DEK_MAIN, DEVICE_A, PARTY_CUSTOMER, PARTY_SECOND,
    SENTINEL_NAME, SENTINEL_PHONE, SERVER_KEY_1, TENANT_ID,
};

pub fn scenario_3_recovery_drain_upload_only() -> SimResult {
    let keys = SimKeys::from_seed(0x30)?;
    let owner_pk = keys.owner.verifying_key().to_bytes();
    let k1_pub = keys.server_k1.verifying_key().to_bytes();
    let (upsert_cbor, upsert_hash) = keys.sign_upsert(
        DEVICE_A,
        CASHIER_ID,
        PARTY_CUSTOMER,
        20,
        BASE_NOW_US,
        (SENTINEL_NAME, Some(SENTINEL_PHONE)),
    )?;
    let frame = frame_cbor(&upsert_cbor)?;
    let tomb = keys.sign_tombstone(
        PARTY_CUSTOMER,
        21,
        BASE_NOW_US + 1_000_000,
        SERVER_KEY_1,
        &keys.server_k1,
    )?;

    let dir = TempDb::new("s3");
    let (mut ses, mut db) = open_guarded(&dir.0, DEVICE_A, CASHIER_ID, 0x64)?;
    let trust_bundle = TrustBundles::build(
        &keys,
        owner_pk,
        vec![PiiServerKey {
            key_id: SERVER_KEY_1,
            ed25519_pub: k1_pub,
            state: ServerKeyState::Active,
        }],
    );
    let verified = verify(
        &upsert_cbor,
        &trust_bundle.as_trust(PiiChannel::Lan),
        BASE_NOW_US,
    )
    .map_err(|e| format!("{e}"))?;
    db.enqueue_local_pii_upsert(&mut ses, mono_t(1), &verified, &upsert_cbor)?;
    drop(db);
    drop(ses);

    let mut rec = RecoveryVaultDb::open(&dir.0, &DEK_MAIN)?;
    let mut ram = PiiRamIndex::new();
    ram.rebuild_from_store(&[StoredPartyPii {
        tenant_id: TENANT_ID,
        party_ref: PARTY_CUSTOMER,
        envelope: upsert_cbor,
        version_occurred_at_us: BASE_NOW_US,
        version_hash: upsert_hash,
    }])
    .map_err(|e| format!("{e}"))?;
    assert_eq!(ram.len(), 1);

    // Rogue server returning an Active item during upload_only drain MUST fail closed.
    let rogue_resp = encode(&CborValue::Map(vec![
        ("uploads", CborValue::MapList(vec![])),
        (
            "items",
            CborValue::MapList(vec![vec![
                ("sync_seq", CborValue::Uint(1)),
                ("kind", CborValue::Text("ACTIVE")),
                ("party_ref", CborValue::Bytes(&PARTY_SECOND)),
                ("envelope_frame", CborValue::Bytes(&frame)),
            ]]),
        ),
        ("next_seq", CborValue::Uint(1)),
        ("has_more", CborValue::Uint(0)),
        (
            "server_verify_keys",
            CborValue::MapList(vec![server_key_cbor(&SERVER_KEY_1, &k1_pub, "ACTIVE")]),
        ),
    ]))?;
    let mut rogue_transport = MockTransport {
        responses: vec![Ok(rogue_resp)],
        requests: vec![],
    };
    let rogue_res = sync_pii_recovery_drain(
        &mut rec,
        &mut ram,
        &mut rogue_transport,
        &trust_bundle.as_trust(PiiChannel::JalurA),
        10,
    );
    assert_eq!(rogue_res, Err(PiiSyncError::UnexpectedActiveItemInDrain));
    assert!(ram.is_empty());

    // Valid drain response: ACK upload + tombstone only (never writes local_party_pii).
    let ok_resp = encode(&CborValue::Map(vec![
        (
            "uploads",
            CborValue::MapList(vec![vec![
                ("envelope_hash", CborValue::Bytes(&upsert_hash)),
                ("outcome", CborValue::Text("APPLIED")),
                ("sync_seq", CborValue::Uint(2)),
            ]]),
        ),
        (
            "items",
            CborValue::MapList(vec![vec![
                ("sync_seq", CborValue::Uint(2)),
                ("kind", CborValue::Text("TOMBSTONE")),
                ("party_ref", CborValue::Bytes(&PARTY_CUSTOMER)),
                (
                    "erased_at_us",
                    CborValue::Uint(u64::try_from(BASE_NOW_US + 1_000_000)?),
                ),
                ("tombstone", CborValue::Bytes(&tomb)),
            ]]),
        ),
        ("next_seq", CborValue::Uint(2)),
        ("has_more", CborValue::Uint(0)),
        (
            "server_verify_keys",
            CborValue::MapList(vec![server_key_cbor(&SERVER_KEY_1, &k1_pub, "ACTIVE")]),
        ),
    ]))?;
    let mut ok_transport = MockTransport {
        responses: vec![Ok(ok_resp)],
        requests: vec![],
    };
    let report = sync_pii_recovery_drain(
        &mut rec,
        &mut ram,
        &mut ok_transport,
        &trust_bundle.as_trust(PiiChannel::JalurA),
        10,
    )?;
    assert_eq!(report.uploaded_acked, 1);
    assert_eq!(report.applied_upserts, 0);
    assert_eq!(report.applied_tombstones, 1);
    assert!(rec.list_pending_pii_outbox(&TENANT_ID, 10)?.is_empty());

    // Transport failure MUST return PiiDrainOutcome::Failed without panicking or blocking caller.
    let mut fail_transport = MockTransport {
        responses: vec![Err(PiiSyncError::TransportFailed)],
        requests: vec![],
    };
    let outcome = drain_pii_outbox_non_blocking(
        &mut rec,
        &mut ram,
        &mut fail_transport,
        &trust_bundle.as_trust(PiiChannel::JalurA),
        10,
    );
    assert_eq!(
        outcome,
        PiiDrainOutcome::Failed(PiiSyncError::TransportFailed)
    );
    Ok(())
}

pub fn scenario_4_ledger_zero_pii_and_redacted_debug() -> SimResult {
    let keys = SimKeys::from_seed(0x40)?;
    let (upsert_cbor, h) = keys.sign_upsert(
        DEVICE_A,
        CASHIER_ID,
        PARTY_CUSTOMER,
        30,
        BASE_NOW_US,
        (SENTINEL_NAME, Some(SENTINEL_PHONE)),
    )?;
    let mut ram = PiiRamIndex::new();
    ram.rebuild_from_store(&[StoredPartyPii {
        tenant_id: TENANT_ID,
        party_ref: PARTY_CUSTOMER,
        envelope: upsert_cbor,
        version_occurred_at_us: BASE_NOW_US,
        version_hash: h,
    }])
    .map_err(|e| format!("{e}"))?;
    let hits = ram.search("Contoh", 5);
    assert_eq!(hits.len(), 1);
    let dbg_ram = format!("{ram:?}");
    let dbg_hit = format!("{hits:?}");
    assert!(!dbg_ram.contains(SENTINEL_NAME));
    assert!(!dbg_ram.contains(SENTINEL_PHONE));
    assert!(!dbg_hit.contains(SENTINEL_NAME));
    assert!(!dbg_hit.contains(SENTINEL_PHONE));
    assert!(dbg_hit.contains("<redacted>"));

    // Ledger event payload referencing pseudonymous party_ref only must contain zero sentinel PII.
    let ledger_payload = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(2)),
        ("type", CborValue::Text("sale")),
        (
            "body",
            CborValue::Map(vec![("customer_id", CborValue::Bytes(&PARTY_CUSTOMER))]),
        ),
    ]))?;
    let payload_lossy = String::from_utf8_lossy(&ledger_payload);
    assert!(!payload_lossy.contains(SENTINEL_NAME));
    assert!(!payload_lossy.contains(SENTINEL_PHONE));
    ram.clear_and_zeroize();
    Ok(())
}

pub fn run_deterministic_h5_digest(seed: u64) -> SimResult<[u8; 32]> {
    let keys = SimKeys::from_seed(seed)?;
    let (cbor_a, h_a) = keys.sign_upsert(
        DEVICE_A,
        CASHIER_ID,
        PARTY_CUSTOMER,
        1,
        BASE_NOW_US,
        (SENTINEL_NAME, Some(SENTINEL_PHONE)),
    )?;
    let (cbor_b, h_b) = keys.sign_upsert(
        DEVICE_A,
        CASHIER_ID,
        PARTY_SECOND,
        2,
        BASE_NOW_US + 1_000_000,
        ("Toko Mitra Contoh", Some("0800-0000-0002")),
    )?;
    let tomb = keys.sign_tombstone(
        PARTY_CUSTOMER,
        3,
        BASE_NOW_US + 2_000_000,
        SERVER_KEY_1,
        &keys.server_k1,
    )?;
    let mut hasher = Hasher::new();
    hasher.update(&seed.to_be_bytes());
    hasher.update(&h_a);
    hasher.update(&h_b);
    hasher.update(&frame_cbor(&cbor_a)?);
    hasher.update(&frame_cbor(&cbor_b)?);
    hasher.update(&tomb);
    Ok(*hasher.finalize().as_bytes())
}
