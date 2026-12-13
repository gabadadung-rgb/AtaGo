//! End-to-end PostgreSQL 18+ integration tests for `atago-auditor` V6 + MMR + daily rollups
//! verification (`ADR-0168`). Executed via `scripts/test_db_auditor.sh`.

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

use atago_auditor::checkpoint_v6_verify::verify_all_checkpoints_v6;
use atago_auditor::db::load_tenant_checkpoint_v6_audit;
use atago_auditor::error::AuditorError;
use atago_auditor::session::AuditorSession;
use atago_core::checkpoint_12b3::{
    compute_checkpoint_snapshot_hash_v6, EpochCheckpointV6AppendDigests, EpochCheckpointV6State,
    V6_APPEND_SALE_STOCK_ALLOCATIONS,
};
use atago_core::checkpoint_12b3_append_rows::{
    sale_stock_allocation_master_row, SaleStockAllocationRow,
};
use atago_core::checkpoint_12b3_digest::compute_append_table_digest;
use atago_core::checkpoint_12b3_rows::{daily_account_rollup_master_row, DailyAccountRollupRow};
use atago_core::constants::{HASH_LEN, UUID_LEN};
use atago_core::ids::Hash32;
use atago_core::mmr::{encode_mmr_peaks, MmrAccumulator};
use postgres::{Client, NoTls};

const TENANT_ID: [u8; UUID_LEN] = [
    0x01, 0x9a, 0x99, 0x06, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];
const SESSION_ID: [u8; UUID_LEN] = [
    0x01, 0x9a, 0x99, 0x06, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01,
];
const DEVICE_ID: [u8; UUID_LEN] = [
    0x01, 0x9a, 0x99, 0x06, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xd1,
];
const ACTOR_ID: [u8; UUID_LEN] = [
    0x01, 0x9a, 0x99, 0x06, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa1,
];
const EVENT_ID_1: [u8; UUID_LEN] = [
    0x01, 0x9a, 0x99, 0x06, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe1,
];
const EVENT_ID_2: [u8; UUID_LEN] = [
    0x01, 0x9a, 0x99, 0x06, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xe2,
];
const LOC_ID: [u8; UUID_LEN] = [
    0x01, 0x9a, 0x99, 0x06, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21,
];
const ITEM_ID: [u8; UUID_LEN] = [
    0x01, 0x9a, 0x99, 0x06, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x31,
];
const ENTRY_ID_1: [u8; UUID_LEN] = [
    0x01, 0x9a, 0x99, 0x06, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x01,
];
const ENTRY_ID_2: [u8; UUID_LEN] = [
    0x01, 0x9a, 0x99, 0x06, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x02,
];
const HASH_1: [u8; HASH_LEN] = [0x11; HASH_LEN];
const HASH_2: [u8; HASH_LEN] = [0x22; HASH_LEN];
const HASH_V5: [u8; HASH_LEN] = [0x55; HASH_LEN];
const SEALED_AT_US: i64 = 8_000_000_000_000;

fn connect_test_db() -> Result<Client, String> {
    let url = std::env::var("ATAGO_TEST_DATABASE_URL")
        .map_err(|_| "ATAGO_TEST_DATABASE_URL wajib disetel".to_owned())?;
    Client::connect(&url, NoTls).map_err(|e| e.to_string())
}

fn seed_v6_tenant_and_checkpoint(client: &mut Client) -> Result<(), String> {
    let tenant: &[u8] = &TENANT_ID;
    let session: &[u8] = &SESSION_ID;
    let device: &[u8] = &DEVICE_ID;
    let actor: &[u8] = &ACTOR_ID;
    let ev1: &[u8] = &EVENT_ID_1;
    let ev2: &[u8] = &EVENT_ID_2;
    let loc: &[u8] = &LOC_ID;
    let item: &[u8] = &ITEM_ID;
    let e1: &[u8] = &ENTRY_ID_1;
    let e2: &[u8] = &ENTRY_ID_2;
    let zero_hash: &[u8] = &[0u8; HASH_LEN];
    let h1: &[u8] = &HASH_1;
    let h2: &[u8] = &HASH_2;
    let pub32: &[u8] = &[0x01; 32];
    let sig64: &[u8] = &[0x02; 64];
    let payload: &[u8] = &[0xa0];

    client
        .execute(
            "INSERT INTO atago.tenants (tenant_id, name) \
             VALUES (encode($1::bytea, 'hex')::uuid, 'V6 Auditor Test') \
             ON CONFLICT (tenant_id) DO NOTHING",
            &[&tenant],
        )
        .map_err(|e| e.to_string())?;
    client
        .execute(
            "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, status, lease_expires_at) \
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', now() + interval '30 days') \
             ON CONFLICT (tenant_id, device_id) DO NOTHING",
            &[&tenant, &device, &pub32],
        )
        .map_err(|e| e.to_string())?;
    client
        .execute(
            "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) \
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE') \
             ON CONFLICT (tenant_id, actor_id) DO NOTHING",
            &[&tenant, &actor, &pub32],
        )
        .map_err(|e| e.to_string())?;
    client
        .execute(
            "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) \
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'OWNER', now() + interval '1 hour') \
             ON CONFLICT (session_id) DO NOTHING",
            &[&session, &tenant, &device, &actor],
        )
        .map_err(|e| e.to_string())?;
    client
        .execute(
            "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub, is_active) \
             VALUES ('v6-test-seal', $1, true) \
             ON CONFLICT (key_id) DO NOTHING",
            &[&pub32],
        )
        .map_err(|e| e.to_string())?;

    // Insert 2 ledger rows, 2 journal entries, 2 daily rollup buckets, 1 sale_stock_allocation.
    let mut seed_tx = client.transaction().map_err(|e| e.to_string())?;
    seed_tx
        .execute(
            "INSERT INTO atago.append_only_ledger \
             (tenant_id, event_id, device_id, prev_event_hash, event_hash, occurred_at_us, payload, seal_key_id, seal_sig, journal_policy) \
             VALUES \
             (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, $4, $5, 1797120000000000, $6, 'v6-test-seal', $7, 'REQUIRED'), \
             (encode($1::bytea, 'hex')::uuid, encode($8::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, $5, $9, 1797120001000000, $6, 'v6-test-seal', $7, 'FORBIDDEN')",
            &[&tenant, &ev1, &device, &zero_hash, &h1, &payload, &sig64, &ev2, &h2],
        )
        .map_err(|e| e.to_string())?;
    seed_tx
        .execute(
            "INSERT INTO atago.ledger_entries \
             (tenant_id, event_id, entry_id, line_no, account_code, side, amount_minor) \
             VALUES \
             (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, 0, '1101', 'DEBIT', 25000), \
             (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 1, '4101', 'CREDIT', 25000)",
            &[&tenant, &ev1, &e1, &e2],
        )
        .map_err(|e| e.to_string())?;
    seed_tx.commit().map_err(|e| e.to_string())?;

    client
        .execute(
            "INSERT INTO atago.daily_account_rollups \
             (tenant_id, location_id, business_date_utc, account_code, debit_minor, credit_minor, entry_count) \
             VALUES \
             (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, DATE '2026-12-13', '1101', 25000, 0, 1), \
             (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, DATE '2026-12-13', '4101', 0, 25000, 1)",
            &[&tenant, &loc],
        )
        .map_err(|e| e.to_string())?;

    client
        .execute(
            "INSERT INTO atago.sale_stock_allocations \
             (tenant_id, sale_event_id, line_no, item_id, location_id, batch_code, expiry_date, qty, cost_minor, costed, needs_review) \
             VALUES \
             (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, 0, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'B1', DATE '2027-06-30', 2.0000, 15000, true, false)",
            &[&tenant, &ev1, &item, &loc],
        )
        .map_err(|e| e.to_string())?;

    let mut mmr = MmrAccumulator::new();
    mmr.push_leaf(&Hash32::from_bytes(HASH_1))
        .map_err(|e| format!("{e:?}"))?;
    mmr.push_leaf(&Hash32::from_bytes(HASH_2))
        .map_err(|e| format!("{e:?}"))?;
    let mmr_root = *mmr.root().map_err(|e| format!("{e:?}"))?.as_bytes();
    let mmr_peaks =
        encode_mmr_peaks(mmr.leaf_count(), mmr.peaks()).map_err(|e| format!("{e:?}"))?;

    let rows = vec![
        daily_account_rollup_master_row(&DailyAccountRollupRow {
            location_id: LOC_ID,
            business_date_utc: "2026-12-13",
            account_code: "1101",
            debit_minor: 25_000,
            credit_minor: 0,
            entry_count: 1,
        })
        .map_err(|e| format!("{e:?}"))?,
        daily_account_rollup_master_row(&DailyAccountRollupRow {
            location_id: LOC_ID,
            business_date_utc: "2026-12-13",
            account_code: "4101",
            debit_minor: 0,
            credit_minor: 25_000,
            entry_count: 1,
        })
        .map_err(|e| format!("{e:?}"))?,
    ];

    let mut append_digests =
        EpochCheckpointV6AppendDigests::empty().map_err(|e| format!("{e:?}"))?;
    let alloc_row = sale_stock_allocation_master_row(&SaleStockAllocationRow {
        sale_event_id: EVENT_ID_1,
        line_no: 0,
        item_id: ITEM_ID,
        location_id: LOC_ID,
        batch_code: "B1",
        expiry_date: "2027-06-30",
        qty: "2.0000",
        cost_minor: 15_000,
        costed: true,
        needs_review: false,
    })
    .map_err(|e| format!("{e:?}"))?;
    append_digests.sale_stock_allocations =
        compute_append_table_digest(V6_APPEND_SALE_STOCK_ALLOCATIONS, &[alloc_row])
            .map_err(|e| format!("{e:?}"))?;

    let v6_hash = *compute_checkpoint_snapshot_hash_v6(
        &Hash32::from_bytes(HASH_V5),
        &EpochCheckpointV6State {
            rows: &rows,
            append_digests: &append_digests,
            mmr_leaf_count: mmr.leaf_count(),
            mmr_peaks: mmr.peaks(),
        },
    )
    .map_err(|e| format!("{e:?}"))?
    .as_bytes();

    let last_server_seq: i64 = client
        .query_one(
            "SELECT MAX(seq) FROM atago.append_only_ledger \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tenant],
        )
        .map_err(|e| e.to_string())?
        .try_get(0)
        .map_err(|e| e.to_string())?;

    let mut tx = client.transaction().map_err(|e| e.to_string())?;
    tx.execute(
        "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex')::uuid::text, true)",
        &[&session],
    )
    .map_err(|e| e.to_string())?;
    let v5_slice: &[u8] = &HASH_V5;
    let v6_slice: &[u8] = &v6_hash;
    let root_slice: &[u8] = &mmr_root;
    let leaf_i64 = i64::try_from(mmr.leaf_count()).map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT INTO atago.projection_epoch_checkpoints \
         (tenant_id, projector_name, epoch_seq, frontier_us, offline_window_us, last_server_seq, \
          snapshot_hash, sealed_at_us, snapshot_hash_v2, snapshot_hash_v3, snapshot_hash_v4, \
          snapshot_hash_v5, snapshot_hash_v6, mmr_leaf_count, mmr_root, mmr_peaks) \
         VALUES \
         (encode($1::bytea, 'hex')::uuid, 'pos_m1_v6_aud', 1, 0, 100, $8, \
          $2, $3, $2, $2, $2, $2, $4, $5, $6, $7)",
        &[
            &tenant,
            &v5_slice,
            &SEALED_AT_US,
            &v6_slice,
            &leaf_i64,
            &root_slice,
            &mmr_peaks,
            &last_server_seq,
        ],
    )
    .map_err(|e| e.to_string())?;

    for row in &rows {
        tx.execute(
            "INSERT INTO atago.projection_epoch_checkpoint_v6_rows \
             (tenant_id, projector_name, epoch_seq, table_name, row_key, canonical_row) \
             VALUES (encode($1::bytea, 'hex')::uuid, 'pos_m1_v6_aud', 1, $2, $3, $4)",
            &[&tenant, &row.table_name, &row.key, &row.canonical_row],
        )
        .map_err(|e| e.to_string())?;
    }
    tx.commit().map_err(|e| e.to_string())?;
    Ok(())
}

#[test]
#[ignore = "requires isolated temporary PostgreSQL 18 cluster via scripts/test_db_auditor.sh"]
fn auditor_verifies_v6_mmr_and_rollups_and_rejects_db_tampering() -> Result<(), String> {
    let mut client = connect_test_db()?;
    seed_v6_tenant_and_checkpoint(&mut client)?;
    let mut auditor = connect_test_db()?;
    auditor
        .batch_execute("SET ROLE atago_auditor;")
        .map_err(|e| e.to_string())?;

    let session = AuditorSession {
        session_id: SESSION_ID,
        tenant_id: TENANT_ID,
    };

    // 1. Clean sealed state passes end-to-end as `atago_auditor` read-only role.
    let loaded =
        load_tenant_checkpoint_v6_audit(&mut auditor, &session).map_err(|e| e.to_string())?;
    assert_eq!(loaded.checkpoints_v6.len(), 1);
    verify_all_checkpoints_v6(&loaded).map_err(|e| e.to_string())?;

    // 2. Tampering `daily_account_rollups` by 1 minor fails closed.
    let tenant: &[u8] = &TENANT_ID;
    client
        .execute(
            "UPDATE atago.daily_account_rollups SET debit_minor = debit_minor + 1 \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND account_code = '1101'",
            &[&tenant],
        )
        .map_err(|e| e.to_string())?;
    let bad_rollup =
        load_tenant_checkpoint_v6_audit(&mut auditor, &session).map_err(|e| e.to_string())?;
    assert!(matches!(
        verify_all_checkpoints_v6(&bad_rollup),
        Err(AuditorError::EpochCheckpointViolation { .. })
    ));
    client
        .execute(
            "UPDATE atago.daily_account_rollups SET debit_minor = debit_minor - 1 \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND account_code = '1101'",
            &[&tenant],
        )
        .map_err(|e| e.to_string())?;

    // 3. Tampering append-only table `sale_stock_allocations` at seq <= last_server_seq fails closed.
    let ev1: &[u8] = &EVENT_ID_1;
    let item: &[u8] = &ITEM_ID;
    let loc: &[u8] = &LOC_ID;
    client
        .execute(
            "INSERT INTO atago.sale_stock_allocations \
             (tenant_id, sale_event_id, line_no, item_id, location_id, batch_code, expiry_date, qty, cost_minor, costed, needs_review) \
             VALUES \
             (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, 1, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'B2', DATE '2027-06-30', 1.0000, 5000, true, false)",
            &[&tenant, &ev1, &item, &loc],
        )
        .map_err(|e| e.to_string())?;
    let bad_append =
        load_tenant_checkpoint_v6_audit(&mut auditor, &session).map_err(|e| e.to_string())?;
    assert!(matches!(
        verify_all_checkpoints_v6(&bad_append),
        Err(AuditorError::EpochCheckpointViolation { .. })
    ));
    Ok(())
}
