//! Scenario 33 parts (d) and (e): Sandbox Training Mode (P5) with 3-path auto-cleanup,
//! 90-Second Phone Rescue (P6) with fail-closed negative tests, and `atago-ffi` mirrors.

use std::fs;
use std::sync::Arc;

use atago_client_engine::sandbox::{
    cleanup_sandbox_dir_safely, SandboxBlockedSideEffect, SANDBOX_DB_FILE_NAME, SANDBOX_DIR_NAME,
    SANDBOX_WATERMARK,
};
use atago_client_engine::{
    ClientEngineError, PhoneRescueRequest, PickingSlipInput, PickingSlipItemInput,
    PrintCopyCounter, WarehouseZone,
};
use atago_core::fulfillment::{
    compute_receipt_qr_commitment, FulfillmentStatus, ReceiptQrCommitmentInput,
};
use atago_core::ids::{DeviceId, ItemId};
use atago_ffi::fulfillment_sandbox_convert::{
    build_ffi_sandbox_status, from_engine_phone_rescue_report,
};
use atago_sim::error::SimError;
use atago_vault_sql::inspect_query_text;
use atago_vault_sql::snapshot::{encode_catalog_snapshot_raw_bytes, CatalogItem, CatalogSnapshot};
use ed25519_dalek::SigningKey;

const QTY_SCALE_I64: i64 = 10_000;

use crate::harness::{
    enroll_and_unlock_owner, map_engine_err, open_fresh_engine, read_dek_main,
    signed_roster_snapshot, FreshEngineSpec, S33Harness, TempDirGuard,
};

pub struct SandboxRescueSummary {
    pub sandbox_watermark_verified: bool,
    pub sandbox_blocked_effects: usize,
    pub sandbox_cleanup_clean: bool,
    pub rescue_restored_items: usize,
    pub rescue_honest_parked_carts: bool,
    pub rescue_forged_rejected: bool,
    pub rescue_rollback_rejected: bool,
}

fn query_count(h: &S33Harness, table: &str) -> Result<Option<String>, SimError> {
    let dek_main = read_dek_main(h)?;
    let sql = format!("SELECT CAST(COUNT(*) AS TEXT) FROM {table};");
    inspect_query_text(&h.dir.path().join("vault.db"), &dek_main, &sql)
        .map_err(|e| SimError::Invariant(format!("query {table}: {e:?}")))
}

fn run_sandbox_training(h: &mut S33Harness) -> Result<(bool, usize, bool), SimError> {
    let item = ItemId::from_bytes(h.rng.derive_uuid(b"s33_sandbox_item"));
    let events_before = query_count(h, "local_events")?;
    let outbox_before = query_count(h, "sync_outbox")?;

    let _loaded = h.engine.enter_sandbox_mode().map_err(map_engine_err)?;
    assert!(h.engine.sandbox_active());
    let status_view = build_ffi_sandbox_status(true, 1, 0);
    assert!(status_view.active);
    assert_eq!(status_view.watermark.as_deref(), Some(SANDBOX_WATERMARK));

    let blocked = [
        SandboxBlockedSideEffect::PaymentGateway,
        SandboxBlockedSideEffect::EdcTerminal,
        SandboxBlockedSideEffect::PpobBiller,
        SandboxBlockedSideEffect::CashDrawerRj11,
        SandboxBlockedSideEffect::ServerSync,
        SandboxBlockedSideEffect::LanPeerSync,
        SandboxBlockedSideEffect::ProductionLedgerWrite,
    ];
    for eff in blocked {
        assert!(matches!(
            h.engine.guard_no_sandbox_side_effect(eff),
            Err(ClientEngineError::SandboxSideEffectBlocked { .. })
        ));
    }

    let qr = compute_receipt_qr_commitment(&ReceiptQrCommitmentInput {
        tenant_id: &h.tenant_id,
        sale_id: &[0x22; 16],
        total_minor: 36_000,
        sig_ed25519: &[0x77; 64],
    });
    let slips = h
        .engine
        .sandbox_build_picking_slips(PickingSlipInput {
            ticket_id: [0x11; 16],
            sale_id: [0x22; 16],
            store_name: "Toko Sembako Jaya".to_owned(),
            status: FulfillmentStatus::PendingPickup,
            items: vec![PickingSlipItemInput {
                item_id: item,
                item_name: "Minyak Latihan 2L".to_owned(),
                qty_ordered_scaled: QTY_SCALE_I64,
                qty_collected_scaled: 0,
                unit_label: "pch".to_owned(),
                zone: WarehouseZone::HeavyWarehouse,
                koli_count: 1,
            }],
            qr_commitment: &qr,
            print_copy_counts: &PrintCopyCounter::new(),
        })
        .map_err(map_engine_err)?;
    let first = slips
        .first()
        .ok_or_else(|| SimError::Invariant("missing sandbox slip".to_owned()))?;
    assert_eq!(
        first.escpos_lines.first().map(String::as_str),
        Some(SANDBOX_WATERMARK)
    );
    assert_eq!(
        first.escpos_lines.last().map(String::as_str),
        Some(SANDBOX_WATERMARK)
    );

    let removed = h.engine.exit_sandbox_mode().map_err(map_engine_err)?;
    assert!(removed);
    assert!(!h.dir.path().join(SANDBOX_DIR_NAME).exists());

    // Simulate leftover crash directory and verify startup cleanup sweeps it idempotently.
    let crash_dir = h.dir.path().join(SANDBOX_DIR_NAME);
    fs::create_dir_all(&crash_dir)?;
    fs::write(crash_dir.join(SANDBOX_DB_FILE_NAME), b"residue")?;
    let swept = cleanup_sandbox_dir_safely(h.dir.path()).map_err(map_engine_err)?;
    assert!(swept);
    assert!(!crash_dir.exists());

    assert_eq!(query_count(h, "local_events")?, events_before);
    assert_eq!(query_count(h, "sync_outbox")?, outbox_before);
    Ok((true, blocked.len(), true))
}

fn run_phone_rescue(h: &S33Harness) -> Result<(usize, bool, bool, bool), SimError> {
    let rescue_dir = TempDirGuard::new(12_033, "rescue")?;
    let dev_id = DeviceId::from_bytes([0x91; 16]);
    let dev_seed = atago_sim::rng::SimRng::new(atago_sim::rng::SimSeed(0x60_33))
        .derive_ed25519_seed(b"s33_rescue_dev");
    let entropy = atago_sim::rng::SimRng::new(atago_sim::rng::SimSeed(0x60_34))
        .fork_entropy(b"s33_rescue_ent");
    let mut engine = open_fresh_engine(FreshEngineSpec {
        dir: rescue_dir.path(),
        device_id: dev_id,
        tenant_id: h.tenant_id,
        location_id: h.location_id,
        owner_pub: h.owner.pub_key(),
        secret: h.secret.clone(),
        device_seed: dev_seed,
        entropy,
        time: h.time.clone(),
        mono_ms: Arc::clone(&h.mono_ms),
    })?;
    enroll_and_unlock_owner(
        &mut engine,
        h.tenant_id,
        &h.owner,
        &h.cashier,
        h.cert_window,
    )?;

    let catalog_raw = encode_catalog_snapshot_raw_bytes(&CatalogSnapshot {
        items: vec![
            CatalogItem {
                item_id: [0x01; 16],
                sku: Some("BRS-5KG".to_owned()),
                item_name: Some("Beras 5kg".to_owned()),
                selling_price_minor: Some(72_000),
                stock_qty_scaled: 20_000,
                oversell_flag: false,
                is_active: true,
            },
            CatalogItem {
                item_id: [0x02; 16],
                sku: Some("GUL-1KG".to_owned()),
                item_name: Some("Gula 1kg".to_owned()),
                selling_price_minor: Some(18_000),
                stock_qty_scaled: 50_000,
                oversell_flag: false,
                is_active: true,
            },
        ],
    })
    .map_err(|e| SimError::Invariant(format!("encode rkyv: {e:?}")))?;
    let srv_pub = SigningKey::from_bytes(&h.server_roster_seed)
        .verifying_key()
        .to_bytes();
    let now_us = h.time.unix_us.load(std::sync::atomic::Ordering::SeqCst);
    let roster_v5 = signed_roster_snapshot(h, 5, now_us)?;

    // Negative 1: forged roster signature rejected fail-closed.
    let mut forged = roster_v5.clone();
    if let Some(sig) = forged.server_roster_sig.as_mut() {
        if let Some(first_byte) = sig.first_mut() {
            *first_byte ^= 0xFF;
        }
    }
    let forged_rejected = matches!(
        engine.execute_phone_rescue(PhoneRescueRequest {
            catalog_snapshot_rkyv: &catalog_raw,
            roster_snapshot: &forged,
            trusted_server_roster_pub: &srv_pub,
            expected_tenant_id: h.tenant_id,
            has_unsynced_local_parked_carts_hint: false,
        }),
        Err(ClientEngineError::PhoneRescueRosterRejected)
    );
    assert!(forged_rejected);

    // Happy path: authentic v5 roster + valid Zero-HPP rkyv snapshot.
    let report = engine
        .execute_phone_rescue(PhoneRescueRequest {
            catalog_snapshot_rkyv: &catalog_raw,
            roster_snapshot: &roster_v5,
            trusted_server_roster_pub: &srv_pub,
            expected_tenant_id: h.tenant_id,
            has_unsynced_local_parked_carts_hint: true,
        })
        .map_err(map_engine_err)?;
    let ffi_report = from_engine_phone_rescue_report(&report);
    assert!(ffi_report.offline_sales_ready_0ms);
    assert!(!ffi_report.parked_carts_recovered);
    assert!(ffi_report.honest_notice.contains("parked_carts"));

    // Negative 2: rollback to seq 4 rejected fail-closed.
    let roster_v4 = signed_roster_snapshot(h, 4, now_us)?;
    let rollback_rejected = matches!(
        engine.execute_phone_rescue(PhoneRescueRequest {
            catalog_snapshot_rkyv: &catalog_raw,
            roster_snapshot: &roster_v4,
            trusted_server_roster_pub: &srv_pub,
            expected_tenant_id: h.tenant_id,
            has_unsynced_local_parked_carts_hint: false,
        }),
        Err(ClientEngineError::PhoneRescueRosterRejected)
    );
    assert!(rollback_rejected);

    Ok((
        report.restored_catalog_items,
        !report.parked_carts_recovered,
        forged_rejected,
        rollback_rejected,
    ))
}

pub fn run_sandbox_and_rescue_flows(h: &mut S33Harness) -> Result<SandboxRescueSummary, SimError> {
    let (sandbox_watermark_verified, sandbox_blocked_effects, sandbox_cleanup_clean) =
        run_sandbox_training(h)?;
    let (
        rescue_restored_items,
        rescue_honest_parked_carts,
        rescue_forged_rejected,
        rescue_rollback_rejected,
    ) = run_phone_rescue(h)?;
    Ok(SandboxRescueSummary {
        sandbox_watermark_verified,
        sandbox_blocked_effects,
        sandbox_cleanup_clean,
        rescue_restored_items,
        rescue_honest_parked_carts,
        rescue_forged_rejected,
        rescue_rollback_rejected,
    })
}
