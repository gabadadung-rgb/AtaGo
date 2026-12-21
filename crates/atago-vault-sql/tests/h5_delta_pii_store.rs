//! Integration tests for `H5-delta`: PRAGMA hygiene, 4 PII local tables, `pii_store`,
//! `RecoveryVaultDb` cross-checks & `upload_only` drain, and redacted `Debug`.
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use atago_core::argon2id::KdfParams;
use atago_core::constants::{
    ED25519_SEED_LEN, IDLE_LOCK_TIMEOUT_SECS, KDF_MIN_M_COST_KIB, KDF_MIN_P_COST, KDF_MIN_T_COST,
    KDF_SECRET_LEN, MICROS_PER_SEC, MLDSA65_SEED_LEN, UUID_LEN, VAULT_DEK_LEN,
};
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::{ActorId, DeviceId};
use atago_core::pii_envelope::{
    MergeOutcome, PartyState, PiiBody, PiiOp, PiiRejectCode, PiiServerKey, ServerKeyState,
    VerifiedPii, VerifiedTombstone,
};
use atago_core::pin_attempt_store::{PinAttemptStore, StoredPinState};
use atago_core::ports::{DeviceSecretPort, EntropyPort};
use atago_core::signer::{SoftwareEd25519ActorSigner, SoftwareMldsa65DeviceSigner};
use atago_core::vault_blob::{seal_vault, VaultContext};
use atago_core::vault_gate::SubmitPinOutcome;
use atago_core::vault_unlock::VaultSession;
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::pii_store::{
    PendingPiiOutboxEntry, PiiStoreError, StoredPartyPii, StoredPartyTombstone,
};
use atago_vault_sql::vault_recovery_sql::RecoveryVaultDb;
use atago_vault_sql::{inspect_execute_sql, inspect_pragma_state, vacuum};
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const DEK_MAIN: [u8; VAULT_DEK_LEN] = [0x44; VAULT_DEK_LEN];
const TEST_PIN: &[u8] = b"246810";
const TENANT_A: [u8; UUID_LEN] = [0x11; UUID_LEN];
const TENANT_B: [u8; UUID_LEN] = [0x22; UUID_LEN];
const DEVICE_A: [u8; UUID_LEN] = [0x33; UUID_LEN];
const ACTOR_A: [u8; UUID_LEN] = [0x44; UUID_LEN];
const PARTY_1: [u8; UUID_LEN] = [0x55; UUID_LEN];
const PARTY_2: [u8; UUID_LEN] = [0x56; UUID_LEN];
const KEY_1: [u8; UUID_LEN] = [0x61; UUID_LEN];
const KEY_2: [u8; UUID_LEN] = [0x62; UUID_LEN];
const PUB_1: [u8; 32] = [0x71; 32];
const PUB_1_ALT: [u8; 32] = [0x72; 32];
const PUB_2: [u8; 32] = [0x73; 32];
const ZERO_UUID: [u8; UUID_LEN] = [0u8; UUID_LEN];

struct TempDb(PathBuf);

impl TempDb {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("atago_h5d_{tag}_{}_{n}.db", std::process::id()));
        cleanup_path(&path);
        Self(path)
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        cleanup_path(&self.0);
    }
}

fn cleanup_path(path: &Path) {
    let base = path.to_string_lossy();
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let _ = std::fs::remove_file(format!("{base}{suffix}"));
    }
}

struct MemStore(StoredPinState);
impl PinAttemptStore for MemStore {
    fn load(&self) -> Result<StoredPinState, DomainError> {
        Ok(self.0)
    }
    fn persist(&mut self, failures: u8) -> Result<(), DomainError> {
        self.0 = StoredPinState::Provisioned { failures };
        Ok(())
    }
}

struct TestSecret;
impl DeviceSecretPort for TestSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new([0x5A; KDF_SECRET_LEN]))
    }
}

struct TestEntropy(u8);
impl EntropyPort for TestEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        for b in out.iter_mut() {
            self.0 = self.0.wrapping_add(7);
            *b = self.0;
        }
        Ok(())
    }
}

fn t(secs: u64) -> MonotonicMicros {
    MonotonicMicros(MICROS_PER_SEC + secs)
}

type TestGuardedDb = GuardedDb<SoftwareEd25519ActorSigner, SoftwareMldsa65DeviceSigner>;

fn open_guarded(
    path: &Path,
) -> Result<(VaultSession<MemStore>, TestGuardedDb), Box<dyn std::error::Error>> {
    let ctx = VaultContext {
        device_id: &DEVICE_A,
        tenant_id: &TENANT_A,
    };
    let params = KdfParams::new(KDF_MIN_M_COST_KIB, KDF_MIN_T_COST, KDF_MIN_P_COST)?;
    let blob = seal_vault(
        &DEK_MAIN,
        TEST_PIN,
        &ctx,
        params,
        &TestSecret,
        &mut TestEntropy(3),
    )?;
    let mut session = VaultSession::open(
        MemStore(StoredPinState::NotProvisioned),
        IDLE_LOCK_TIMEOUT_SECS,
    )?;
    let outcome = session.unlock_with_pin(blob.as_bytes(), TEST_PIN, &ctx, &TestSecret, t(0))?;
    assert_eq!(outcome, SubmitPinOutcome::Unlocked);
    let device_id = DeviceId::from_bytes(DEVICE_A);
    let actor = SoftwareEd25519ActorSigner::new(
        ActorId::from_bytes(ACTOR_A),
        Zeroizing::new([0x61; ED25519_SEED_LEN]),
    );
    let mldsa =
        SoftwareMldsa65DeviceSigner::new(device_id, Zeroizing::new([0x81; MLDSA65_SEED_LEN]))?;
    let gdb = GuardedDb::open(path, &mut session, device_id, actor, mldsa, t(0))?;
    Ok((session, gdb))
}

fn make_upsert(party_ref: [u8; UUID_LEN], occurred_at_us: i64, hash_byte: u8) -> VerifiedPii {
    VerifiedPii {
        op: PiiOp::Upsert,
        tenant_id: TENANT_A,
        device_id: DEVICE_A,
        actor_id: ACTOR_A,
        party_ref,
        occurred_at_us,
        envelope_hash: [hash_byte; 32],
        body: PiiBody::Upsert {
            display_name: "Warung Contoh".to_owned(),
            contact_phone: Some("0800-0000-0000".to_owned()),
        },
    }
}

fn make_tombstone(party_ref: [u8; UUID_LEN], erased_at: i64, hash_byte: u8) -> VerifiedTombstone {
    VerifiedTombstone {
        tenant_id: TENANT_A,
        party_ref,
        erase_envelope_hash: [hash_byte; 32],
        erased_at,
        server_key_id: KEY_1,
    }
}

#[test]
fn local_db_pragma_readback_enforces_secure_delete_temp_store_and_delete_journal() -> TestResult {
    let tmp = TempDb::new("pragmas");
    let (secure_delete, temp_store, journal_mode) = inspect_pragma_state(&tmp.0, &DEK_MAIN)?;
    assert_eq!(secure_delete, vacuum::SECURE_DELETE_ON);
    assert_eq!(temp_store, vacuum::TEMP_STORE_MEMORY);
    assert_eq!(journal_mode.to_ascii_lowercase(), "delete");
    Ok(())
}

#[test]
fn upsert_lww_idempotency_and_outbox_enqueue_behave_deterministically() -> TestResult {
    let tmp = TempDb::new("upsert_lww");
    let (mut session, mut gdb) = open_guarded(&tmp.0)?;
    let v1 = make_upsert(PARTY_1, 100, 0xA1);
    let v1_env = b"env-v1";
    assert_eq!(
        gdb.enqueue_local_pii_upsert(&mut session, t(1), &v1, v1_env)?,
        MergeOutcome::Apply(PartyState::Active {
            occurred_at_us: 100,
            envelope_hash: [0xA1; 32],
        })
    );
    assert_eq!(
        gdb.enqueue_local_pii_upsert(&mut session, t(2), &v1, v1_env)?,
        MergeOutcome::NoOp
    );
    assert_eq!(gdb.list_pending_pii_outbox(&TENANT_A, 10)?.len(), 1);

    let stale = make_upsert(PARTY_1, 90, 0xFF);
    assert_eq!(
        gdb.apply_verified_pii_upsert(&mut session, t(3), &stale, b"stale"),
        Err(PiiStoreError::Rejected(PiiRejectCode::StaleVersion))
    );

    let newer = make_upsert(PARTY_1, 120, 0xA2);
    assert!(matches!(
        gdb.enqueue_local_pii_upsert(&mut session, t(4), &newer, b"env-v2")?,
        MergeOutcome::Apply(_)
    ));
    assert_eq!(
        gdb.get_party_pii_envelope(&TENANT_A, &PARTY_1)?,
        Some(b"env-v2".to_vec())
    );
    assert_eq!(gdb.list_pending_pii_outbox(&TENANT_A, 10)?.len(), 2);
    assert_eq!(gdb.list_active_party_pii(&TENANT_A)?.len(), 1);
    Ok(())
}

#[test]
fn tombstone_is_absorbing_works_before_upsert_and_clears_outbox() -> TestResult {
    let tmp = TempDb::new("tombstone");
    let (mut session, mut gdb) = open_guarded(&tmp.0)?;

    let ts_first = make_tombstone(PARTY_2, 50, 0xB2);
    assert!(gdb.apply_verified_pii_tombstone(&mut session, t(1), &ts_first, b"tomb-2")?);
    assert!(!gdb.apply_verified_pii_tombstone(&mut session, t(2), &ts_first, b"tomb-2")?);
    assert!(gdb.has_party_tombstone(&TENANT_A, &PARTY_2)?);

    let max_upsert = make_upsert(PARTY_2, i64::MAX, 0xFF);
    assert_eq!(
        gdb.apply_verified_pii_upsert(&mut session, t(3), &max_upsert, b"max-env"),
        Err(PiiStoreError::Rejected(PiiRejectCode::PartyRefErased))
    );

    let v1 = make_upsert(PARTY_1, 100, 0xA1);
    gdb.enqueue_local_pii_upsert(&mut session, t(4), &v1, b"env-1")?;
    assert_eq!(gdb.list_pending_pii_outbox(&TENANT_A, 10)?.len(), 1);

    let ts1 = make_tombstone(PARTY_1, 200, 0xB1);
    assert!(gdb.apply_verified_pii_tombstone(&mut session, t(5), &ts1, b"tomb-1")?);
    assert_eq!(gdb.get_party_pii_envelope(&TENANT_A, &PARTY_1)?, None);
    assert_eq!(gdb.list_pending_pii_outbox(&TENANT_A, 10)?.len(), 0);
    assert_eq!(gdb.list_party_tombstones(&TENANT_A)?.len(), 2);
    assert_eq!(
        gdb.apply_verified_pii_upsert(
            &mut session,
            t(6),
            &make_upsert(PARTY_1, i64::MAX, 0xEE),
            b"x"
        ),
        Err(PiiStoreError::Rejected(PiiRejectCode::PartyRefErased))
    );
    Ok(())
}

#[test]
fn verify_keys_are_append_only_and_sync_seq_is_monotonic() -> TestResult {
    let tmp = TempDb::new("keys_seq");
    let (mut session, mut gdb) = open_guarded(&tmp.0)?;
    let key1 = PiiServerKey {
        key_id: KEY_1,
        ed25519_pub: PUB_1,
        state: ServerKeyState::Active,
    };
    let key2 = PiiServerKey {
        key_id: KEY_2,
        ed25519_pub: PUB_2,
        state: ServerKeyState::Active,
    };
    assert_eq!(
        gdb.upsert_pii_verify_keys(&mut session, t(1), &TENANT_A, &[key1, key2])?,
        2
    );

    let rotated = PiiServerKey {
        key_id: KEY_1,
        ed25519_pub: PUB_1,
        state: ServerKeyState::VerifyOnly,
    };
    assert_eq!(
        gdb.upsert_pii_verify_keys(&mut session, t(2), &TENANT_A, &[rotated])?,
        1
    );

    let conflict = PiiServerKey {
        key_id: KEY_1,
        ed25519_pub: PUB_1_ALT,
        state: ServerKeyState::VerifyOnly,
    };
    assert_eq!(
        gdb.upsert_pii_verify_keys(&mut session, t(3), &TENANT_A, &[conflict]),
        Err(PiiStoreError::VerifyKeyConflict)
    );
    let stored = gdb.list_pii_verify_keys(&TENANT_A)?;
    assert_eq!(stored.len(), 2);
    assert_eq!(
        stored.first().map(|k| k.state),
        Some(ServerKeyState::VerifyOnly)
    );

    assert_eq!(gdb.read_pii_sync_seq()?, 0);
    assert_eq!(gdb.advance_pii_sync_seq(&mut session, t(4), 42)?, 42);
    assert_eq!(gdb.advance_pii_sync_seq(&mut session, t(5), 42)?, 42);
    assert_eq!(
        gdb.advance_pii_sync_seq(&mut session, t(6), 41),
        Err(PiiStoreError::SyncSeqRegression)
    );
    Ok(())
}

#[test]
fn zero_uuid_check_constraints_reject_all_four_pii_tables() -> TestResult {
    let tmp = TempDb::new("zero_uuid");
    let (_session, _gdb) = open_guarded(&tmp.0)?;
    let bad_sqls = [
        "INSERT INTO local_party_pii VALUES (zeroblob(16), X'0102030405060708090a0b0c0d0e0f10', 1, 1, zeroblob(32), X'01');",
        "INSERT INTO local_party_pii VALUES (X'0102030405060708090a0b0c0d0e0f10', zeroblob(16), 1, 1, zeroblob(32), X'01');",
        "INSERT INTO local_party_tombstones VALUES (zeroblob(16), X'0102030405060708090a0b0c0d0e0f10', zeroblob(32), 1, X'01');",
        "INSERT INTO pii_outbox VALUES (zeroblob(32), X'0102030405060708090a0b0c0d0e0f10', zeroblob(16), X'01', 0, NULL);",
        "INSERT INTO local_pii_verify_keys VALUES (X'0102030405060708090a0b0c0d0e0f10', zeroblob(16), zeroblob(32), 0);",
    ];
    for sql in bad_sqls {
        assert!(
            inspect_execute_sql(&tmp.0, &DEK_MAIN, sql).is_err(),
            "expected CHECK rejection for: {sql}"
        );
    }
    assert_eq!(ZERO_UUID, [0u8; 16]);
    Ok(())
}

#[test]
fn recovery_vault_db_cross_checks_all_four_pii_tables_and_drains_upload_only() -> TestResult {
    let tmp = TempDb::new("recovery_pii");
    let (mut session, mut gdb) = open_guarded(&tmp.0)?;
    let v1 = make_upsert(PARTY_1, 100, 0xA1);
    let v2 = make_upsert(PARTY_2, 110, 0xA2);
    gdb.enqueue_local_pii_upsert(&mut session, t(1), &v1, b"env-1")?;
    gdb.enqueue_local_pii_upsert(&mut session, t(2), &v2, b"env-2")?;
    gdb.upsert_pii_verify_keys(
        &mut session,
        t(3),
        &TENANT_A,
        &[PiiServerKey {
            key_id: KEY_1,
            ed25519_pub: PUB_1,
            state: ServerKeyState::Active,
        }],
    )?;
    let ts_existing = make_tombstone([0x57; 16], 50, 0xC1);
    gdb.apply_verified_pii_tombstone(&mut session, t(4), &ts_existing, b"tomb-existing")?;
    drop(gdb);

    let mut rec = RecoveryVaultDb::open(&tmp.0, &DEK_MAIN)?;
    rec.verify_identity(&TENANT_A, &DeviceId::from_bytes(DEVICE_A))?;
    assert!(rec
        .verify_identity(&TENANT_B, &DeviceId::from_bytes(DEVICE_A))
        .is_err());

    let _warnings = rec.purge_for_recovery_drain()?;
    assert_eq!(rec.list_pii_verify_keys(&TENANT_A)?.len(), 1);
    let drain_before = rec.pii_outbox_drain_status(&TENANT_A)?;
    assert_eq!(drain_before.pending_count, 2);
    assert!(!drain_before.is_drained());

    assert!(rec.delete_acked_pii_outbox(&[0xA1; 32])?);
    assert!(rec.mark_pii_outbox_permanent_rejected(&[0xA2; 32], "MALFORMED_ENVELOPE")?);
    let drain_after = rec.pii_outbox_drain_status(&TENANT_A)?;
    assert_eq!(drain_after.pending_count, 0);
    assert_eq!(drain_after.sent_count, 0);
    assert_eq!(drain_after.permanent_failed_count, 1);
    assert!(drain_after.is_drained());

    let drain_ts = make_tombstone(PARTY_1, 300, 0xD1);
    assert!(rec.apply_drain_tombstone(&drain_ts, b"tomb-drain")?);
    drop(rec);

    let (_s2, gdb2) = open_guarded(&tmp.0)?;
    assert!(gdb2.list_active_party_pii(&TENANT_A)?.is_empty());
    assert!(gdb2.has_party_tombstone(&TENANT_A, &PARTY_1)?);
    assert_eq!(gdb2.list_pii_verify_keys(&TENANT_A)?.len(), 1);
    Ok(())
}

#[test]
fn debug_formatting_redacts_pii_envelope_and_tombstone_bytes() {
    let secret_bytes = b"Warung Contoh 0800-0000-0000".to_vec();
    let row = StoredPartyPii {
        tenant_id: TENANT_A,
        party_ref: PARTY_1,
        version_occurred_at_us: 1,
        version_hash: [0xA1; 32],
        envelope: secret_bytes.clone(),
    };
    let tomb = StoredPartyTombstone {
        tenant_id: TENANT_A,
        party_ref: PARTY_1,
        erase_envelope_hash: [0xB1; 32],
        erased_at_us: 2,
        tombstone: secret_bytes.clone(),
    };
    let outbox = PendingPiiOutboxEntry {
        envelope_hash: [0xC1; 32],
        tenant_id: TENANT_A,
        party_ref: PARTY_1,
        envelope: secret_bytes,
    };
    for rendered in [
        format!("{row:?}"),
        format!("{tomb:?}"),
        format!("{outbox:?}"),
    ] {
        assert!(!rendered.contains("Warung Contoh"));
        assert!(!rendered.contains("0800-0000-0000"));
    }
}

#[test]
fn upsert_rejects_erase_op_and_sent_outbox_remains_drainable() -> TestResult {
    let tmp = TempDb::new("erase_op_and_sent");
    let (mut session, mut gdb) = open_guarded(&tmp.0)?;
    let erase_op = VerifiedPii {
        op: PiiOp::Erase,
        tenant_id: TENANT_A,
        device_id: DEVICE_A,
        actor_id: ACTOR_A,
        party_ref: PARTY_1,
        occurred_at_us: 100,
        envelope_hash: [0xE1; 32],
        body: PiiBody::Erase,
    };
    assert_eq!(
        gdb.apply_verified_pii_upsert(&mut session, t(1), &erase_op, b"erase-env"),
        Err(PiiStoreError::InvalidInput)
    );
    assert_eq!(
        gdb.enqueue_local_pii_upsert(&mut session, t(2), &erase_op, b"erase-env"),
        Err(PiiStoreError::InvalidInput)
    );

    let v1 = make_upsert(PARTY_1, 100, 0xF1);
    gdb.enqueue_local_pii_upsert(&mut session, t(3), &v1, b"env-sent")?;
    assert!(gdb.mark_pii_outbox_sent(&mut session, t(4), &[0xF1; 32])?);
    assert_eq!(gdb.pii_outbox_drain_status(&TENANT_A)?.sent_count, 1);
    assert_eq!(gdb.list_pending_pii_outbox(&TENANT_A, 10)?.len(), 1);
    drop(gdb);

    let mut rec = RecoveryVaultDb::open(&tmp.0, &DEK_MAIN)?;
    assert_eq!(rec.list_pending_pii_outbox(&TENANT_A, 10)?.len(), 1);
    assert!(rec.delete_acked_pii_outbox(&[0xF1; 32])?);
    assert!(rec.pii_outbox_drain_status(&TENANT_A)?.is_drained());
    Ok(())
}

#[test]
fn recovery_verify_identity_rejects_foreign_tenant_in_each_pii_table_individually() -> TestResult {
    let device_id = DeviceId::from_bytes(DEVICE_A);
    let cases = [
        "local_party_pii",
        "local_party_tombstones",
        "pii_outbox",
        "local_pii_verify_keys",
    ];
    for table in cases {
        let tmp = TempDb::new(table);
        let (mut session, mut gdb) = open_guarded(&tmp.0)?;
        match table {
            "local_party_pii" => {
                let v = make_upsert(PARTY_1, 100, 0xA1);
                gdb.apply_verified_pii_upsert(&mut session, t(1), &v, b"env-only")?;
            }
            "local_party_tombstones" => {
                let ts = make_tombstone(PARTY_1, 100, 0xB1);
                gdb.apply_verified_pii_tombstone(&mut session, t(1), &ts, b"tomb-only")?;
            }
            "pii_outbox" => {
                let v = make_upsert(PARTY_1, 100, 0xC1);
                gdb.enqueue_local_pii_upsert(&mut session, t(1), &v, b"outbox-only")?;
                drop(gdb);
                inspect_execute_sql(&tmp.0, &DEK_MAIN, "DELETE FROM local_party_pii;")?;
                let rec = RecoveryVaultDb::open(&tmp.0, &DEK_MAIN)?;
                rec.verify_identity(&TENANT_A, &device_id)?;
                assert!(rec.verify_identity(&TENANT_B, &device_id).is_err());
                continue;
            }
            "local_pii_verify_keys" => {
                gdb.upsert_pii_verify_keys(
                    &mut session,
                    t(1),
                    &TENANT_A,
                    &[PiiServerKey {
                        key_id: KEY_1,
                        ed25519_pub: PUB_1,
                        state: ServerKeyState::Active,
                    }],
                )?;
            }
            _ => {}
        }
        drop(gdb);
        let rec = RecoveryVaultDb::open(&tmp.0, &DEK_MAIN)?;
        rec.verify_identity(&TENANT_A, &device_id)?;
        assert!(rec.verify_identity(&TENANT_B, &device_id).is_err());
    }
    Ok(())
}
