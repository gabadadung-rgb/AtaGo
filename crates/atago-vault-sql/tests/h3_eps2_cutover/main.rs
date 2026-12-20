//! H3-epsilon2 cutover tests: fail-closed `LocalDb::open` on legacy Owner tables
//! and atomic `review_inbox_triggers` handling for Quick SKU lifecycle.
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::fallible_impl_from
)]

mod harness;

use std::path::Path;

use atago_core::catalog_lww::{EVENT_TYPE_CATALOG_ITEM_UPSERT, KEY_IS_ACTIVE, KEY_ITEM_ID};
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{ED25519_SEED_LEN, KEY_ACTOR_ID, MLDSA65_SEED_LEN, UUID_LEN};
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId};
use atago_core::ports::EntropyPort;
use atago_core::signer::{
    DeviceSignerPort, SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner,
    SoftwareMldsa65DeviceSigner,
};
use atago_vault_sql::guarded::{AtomicQuickSkuCreateInput, AtomicQuickSkuMergeInput, GuardedDb};
use atago_vault_sql::inspect_query_text;
use atago_vault_sql::provisional_sku::{
    NewProvisionalSku, ProvisionalInsertOutcome, ProvisionalResolution, ResolveProvisionalInput,
    ResolveProvisionalOutcome,
};
use atago_vault_sql::record::SignedRecordInput;
use atago_vault_sql::review_inbox_triggers::list_review_inbox_triggers_in_conn;
use atago_vault_sql::review_resolutions::ReviewQueueKind;
use atago_vault_sql::schema::{
    CREATE_OWNER_AUDIT_QUEUE, CREATE_OWNER_MARGIN_POLICIES, CREATE_OWNER_REVIEW_RESOLUTIONS,
    CREATE_OWNER_SNAPSHOT_BLOB,
};
use harness::*;
use rusqlite::Connection;
use zeroize::Zeroizing;

struct DetEntropy(u8);
impl EntropyPort for DetEntropy {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), DomainError> {
        for b in dest.iter_mut() {
            *b = self.0;
            self.0 = self.0.wrapping_add(17);
        }
        Ok(())
    }
}

fn test_device_signer() -> SoftwareEd25519DeviceSigner {
    SoftwareEd25519DeviceSigner::new(
        DeviceId::from_bytes([0x01; UUID_LEN]),
        Zeroizing::new([0x21; ED25519_SEED_LEN]),
    )
}

fn test_actor_signer() -> SoftwareEd25519ActorSigner {
    SoftwareEd25519ActorSigner::new(
        ActorId::from_bytes([0xA1; UUID_LEN]),
        Zeroizing::new([0x31; ED25519_SEED_LEN]),
    )
}

fn test_mldsa_signer() -> Result<SoftwareMldsa65DeviceSigner, DomainError> {
    SoftwareMldsa65DeviceSigner::new(
        DeviceId::from_bytes([0x01; UUID_LEN]),
        Zeroizing::new([0x41; MLDSA65_SEED_LEN]),
    )
}

fn open_encrypted_conn(path: &Path, dek_bytes: &[u8; 32]) -> Result<Connection, String> {
    let conn = Connection::open(path).map_err(|e| format!("open: {e}"))?;
    let mut hex = String::with_capacity(64);
    for b in dek_bytes {
        hex.push_str(&format!("{b:02x}"));
    }
    conn.execute_batch(&format!("PRAGMA key = \"x'{hex}'\";"))
        .map_err(|e| format!("key: {e}"))?;
    Ok(conn)
}

fn count_quick_sku_triggers(path: &Path, dek_bytes: &[u8; 32]) -> Result<usize, String> {
    let conn = open_encrypted_conn(path, dek_bytes)?;
    let list = list_review_inbox_triggers_in_conn(&conn, &TENANT_A, ReviewQueueKind::QuickSku)
        .map_err(|e| format!("{e:?}"))?;
    Ok(list.len())
}

fn catalog_body(item_id: &[u8; UUID_LEN], active: bool) -> Result<Vec<u8>, DomainError> {
    let actor_bytes = [0xA1u8; UUID_LEN];
    let entries = vec![
        (KEY_ACTOR_ID, CborValue::Bytes(&actor_bytes)),
        (KEY_ITEM_ID, CborValue::Bytes(item_id)),
        (KEY_IS_ACTIVE, CborValue::Uint(u64::from(active))),
    ];
    encode(&CborValue::Map(entries))
}

fn make_signed<'a>(
    event_byte: u8,
    body: &'a [u8],
    at: i64,
) -> Result<SignedRecordInput<'a>, DomainError> {
    Ok(SignedRecordInput {
        event_id: EventId::from_bytes([event_byte; UUID_LEN]),
        schema: 1,
        event_type: EVENT_TYPE_CATALOG_ITEM_UPSERT,
        body_cbor: body,
        occurred_at_micros: at,
        cert_validity: CertValidityWindow::new(at - 1_000_000, at + 86_400_000_000)?,
        step_up: None,
    })
}

fn create_quick_sku_atomic(
    guard: &mut TestGuard,
    session: &mut TestVaultSession,
    entropy: &mut DetEntropy,
    tag: u8,
    at: i64,
    quota: u32,
) -> Result<ProvisionalInsertOutcome, DomainError> {
    let dev = test_device_signer();
    let cashier = actor(0xA1);
    let item_id = item(tag);
    let body = catalog_body(&item_id, true)?;
    let signed = make_signed(tag.wrapping_add(0x40), &body, at)?;
    let provisional = NewProvisionalSku {
        tenant_id: &TENANT_A,
        item_id,
        actor_id: &cashier,
        now_unix_micros: at,
        daily_quota: quota,
    };
    guard.record_provisional_sku_atomic(
        session,
        &dev,
        entropy,
        now(),
        &AtomicQuickSkuCreateInput {
            signed: &signed,
            provisional: &provisional,
        },
    )
}

#[test]
fn local_db_open_rejects_each_of_four_legacy_owner_tables_fail_closed() -> TestResult {
    let cases = [
        ("owner_snapshot_blob", CREATE_OWNER_SNAPSHOT_BLOB),
        ("owner_review_resolutions", CREATE_OWNER_REVIEW_RESOLUTIONS),
        ("owner_margin_policies", CREATE_OWNER_MARGIN_POLICIES),
        ("owner_audit_queue", CREATE_OWNER_AUDIT_QUEUE),
    ];
    for (name, ddl) in cases {
        let dir = TempDirGuard::new(name)?;
        let path = dir.0.join("vault.db");
        {
            let conn = open_encrypted_conn(&path, &dek())?;
            conn.execute_batch(ddl)?;
        }
        let mut session = TestVaultSession::unlocked(DEK_BYTE);
        let res = GuardedDb::open(
            &path,
            &mut session,
            test_device_signer().device_id(),
            test_actor_signer(),
            test_mldsa_signer()?,
            now(),
        );
        assert!(
            matches!(res, Err(DomainError::DatabaseCorrupt)),
            "expected DatabaseCorrupt for legacy table {name}, got {:?}",
            res.err()
        );
    }
    Ok(())
}

#[test]
fn clean_vault_db_opens_with_zero_owner_tables_and_trigger_table() -> TestResult {
    let dir = TempDirGuard::new("clean_vault")?;
    let path = dir.0.join("vault.db");
    let mut session = TestVaultSession::unlocked(DEK_BYTE);
    let _guard = open_guard(&path, &mut session)?;
    let owner_cnt = inspect_query_text(
        &path,
        &dek(),
        "SELECT CAST(COUNT(*) AS TEXT) FROM sqlite_master WHERE type = 'table' \
         AND name IN ('owner_snapshot_blob','owner_review_resolutions','owner_margin_policies','owner_audit_queue');",
    )?;
    assert_eq!(owner_cnt.as_deref(), Some("0"));
    let trigger_tbl = inspect_query_text(
        &path,
        &dek(),
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'review_inbox_triggers';",
    )?;
    assert_eq!(trigger_tbl.as_deref(), Some("review_inbox_triggers"));
    Ok(())
}

#[test]
fn quick_sku_create_merge_and_dismiss_manage_review_inbox_triggers_atomically() -> TestResult {
    let dir = TempDirGuard::new("quick_sku_trigger")?;
    let path = dir.0.join("vault.db");
    let mut session = TestVaultSession::unlocked(DEK_BYTE);
    let mut guard = open_guard(&path, &mut session)?;
    let mut entropy = DetEntropy(3);
    let at = 10 * DAY;

    let inserted = create_quick_sku_atomic(&mut guard, &mut session, &mut entropy, 1, at, 2)?;
    assert!(matches!(
        inserted,
        ProvisionalInsertOutcome::Inserted { .. }
    ));
    let inserted2 = create_quick_sku_atomic(&mut guard, &mut session, &mut entropy, 2, at, 2)?;
    assert!(matches!(
        inserted2,
        ProvisionalInsertOutcome::Inserted { .. }
    ));
    let blocked = create_quick_sku_atomic(&mut guard, &mut session, &mut entropy, 3, at, 2)?;
    assert!(matches!(
        blocked,
        ProvisionalInsertOutcome::QuotaExceeded { .. }
    ));
    assert_eq!(count_quick_sku_triggers(&path, &dek())?, 2);

    let dev = test_device_signer();
    let merge_body = catalog_body(&item(1), false)?;
    let merge_signed = make_signed(0x91, &merge_body, at + 5)?;
    let merge_out = guard.record_merge_quick_sku_atomic(
        &mut session,
        &dev,
        &mut entropy,
        now(),
        &AtomicQuickSkuMergeInput {
            signed: &merge_signed,
            resolve: &ResolveProvisionalInput {
                tenant_id: &TENANT_A,
                item_id: item(1),
                resolution: ProvisionalResolution::MergedInto(item(0x99)),
                resolved_at_micros: at + 5,
            },
        },
    )?;
    assert_eq!(merge_out, ResolveProvisionalOutcome::Resolved);
    assert_eq!(count_quick_sku_triggers(&path, &dek())?, 1);

    let dismiss_out = guard.resolve_provisional_sku(
        &mut session,
        now(),
        &ResolveProvisionalInput {
            tenant_id: &TENANT_A,
            item_id: item(2),
            resolution: ProvisionalResolution::Dismissed,
            resolved_at_micros: at + 10,
        },
    )?;
    assert_eq!(dismiss_out, ResolveProvisionalOutcome::Resolved);
    assert_eq!(count_quick_sku_triggers(&path, &dek())?, 0);
    Ok(())
}
