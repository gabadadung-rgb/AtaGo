//! Deterministic flow for H4 Scenario 4 (`SYNC_OVERDUE`, clock rollback, non-blocking sales).

use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use atago_client_engine::{
    build_sync_overdue_alert, evaluate_sync_overdue_status, Intent, OperationalAlertKind,
    RecoveryActionKind, SyncOverdueSeverity, UnlockOwnerVaultV2Request,
};
use atago_core::clock_drift_check::OfflinePolicy;
use atago_core::constants::MIN_OFFLINE_NORMAL_AGE_MICROS;
use atago_core::ids::ItemId;
use atago_core::vault_policy::VaultTierPolicy;
use atago_core::vault_v2::pin_policy::RequestedPinPolicy;
use atago_core::vault_v2::types::ActorId as V2ActorId;
use atago_vault_sql::vault_recovery_sql::{compute_effective_now_us, SyncOverdueScan};
use zeroize::Zeroizing;

use crate::harness::{
    build_engine, cert_window, enroll_owner_and_unlock, owner_proof, unwrap_dispatch, SimResult,
    TempDir, BASE_UNIX_US, OWNER_ACTOR_BYTES, OWNER_PIN,
};

fn assert_alert_tier(
    scan: SyncOverdueScan,
    policy: OfflinePolicy,
    severity: SyncOverdueSeverity,
    notify_owner: bool,
    title: &str,
) {
    let Some(st) = evaluate_sync_overdue_status(scan, policy) else {
        panic!("expected status {severity:?}");
    };
    assert_eq!(st.severity, severity);
    assert_eq!(st.notify_owner_recommended, notify_owner);
    let alert = build_sync_overdue_alert(st);
    assert_eq!(alert.kind, OperationalAlertKind::SyncOverdue);
    assert_eq!(alert.action, RecoveryActionKind::SyncNow);
    assert_eq!(alert.title, title);
}

fn assert_threshold_matrix(policy: OfflinePolicy, offline_window_us: u64) {
    let strict_w = u64::try_from(MIN_OFFLINE_NORMAL_AGE_MICROS).unwrap_or(0);
    let below = SyncOverdueScan {
        oldest_strict_lww_age_us: Some(strict_w * 49 / 100),
        oldest_offline_pos_age_us: Some(offline_window_us * 49 / 100),
        now_us: BASE_UNIX_US,
        scanned_rows: 2,
    };
    assert_eq!(evaluate_sync_overdue_status(below, policy), None);
    assert_alert_tier(
        SyncOverdueScan {
            oldest_strict_lww_age_us: Some(strict_w * 50 / 100),
            oldest_offline_pos_age_us: None,
            now_us: BASE_UNIX_US,
            scanned_rows: 1,
        },
        policy,
        SyncOverdueSeverity::Warning,
        false,
        "Sinkronisasi disarankan",
    );
    assert_alert_tier(
        SyncOverdueScan {
            oldest_strict_lww_age_us: None,
            oldest_offline_pos_age_us: Some(offline_window_us * 80 / 100),
            now_us: BASE_UNIX_US,
            scanned_rows: 1,
        },
        policy,
        SyncOverdueSeverity::Urgent,
        true,
        "Sinkronisasi segera diperlukan",
    );
    assert_alert_tier(
        SyncOverdueScan {
            oldest_strict_lww_age_us: Some(strict_w),
            oldest_offline_pos_age_us: Some(offline_window_us),
            now_us: BASE_UNIX_US,
            scanned_rows: 2,
        },
        policy,
        SyncOverdueSeverity::Overdue,
        true,
        "Batas waktu sinkronisasi terlewati",
    );
}

pub fn scenario_4_sync_overdue_and_non_blocking_sale() -> SimResult {
    // 1. Default 24h policy & custom 2h policy.
    let default_policy = OfflinePolicy::default();
    let default_w = u64::try_from(default_policy.max_normal_age_micros()).unwrap_or(0);
    assert_threshold_matrix(default_policy, default_w);

    let custom_w_i64 = 2 * 3_600_000_000i64;
    let custom_policy = OfflinePolicy::new(custom_w_i64, 60_000_000)?;
    assert_threshold_matrix(custom_policy, u64::try_from(custom_w_i64).unwrap_or(0));

    // 2. Wall-clock rollback below last_local_occurred_at is clamped monotonically.
    let last_local = BASE_UNIX_US + 3_600_000_000;
    let rolled_back = BASE_UNIX_US - 7_200_000_000;
    assert_eq!(
        compute_effective_now_us(rolled_back, Some(last_local)),
        last_local
    );

    // 3. Live engine test: pending event overdue (+25h) surfaces SyncOverdue alert
    // while cashier sale succeeds (non-blocking).
    let dir = TempDir::new("h4_sim_s4_overdue");
    let mono = Arc::new(AtomicU64::new(1_000));
    let mut engine = build_engine(
        &dir.0,
        Arc::clone(&mono),
        BASE_UNIX_US,
        default_policy,
        Arc::new(AtomicU64::new(0)),
    )?;
    enroll_owner_and_unlock(
        &mut engine,
        VaultTierPolicy::Standard,
        RequestedPinPolicy::BackoffOnly,
    )?;
    let item_id = ItemId::from_bytes([0x02; 16]);
    let _ = unwrap_dispatch(engine.dispatch_local(Intent::UpsertCatalogItem {
        item_id,
        sku: Some("SKU-OVD".to_owned()),
        item_name: Some("Gula Overdue".to_owned()),
        selling_price_minor: Some(15_000),
        is_active: Some(true),
    }))?;
    let _ = engine.dispatch_local(Intent::LockShiftChange);
    drop(engine);

    let mut engine_later = build_engine(
        &dir.0,
        Arc::clone(&mono),
        BASE_UNIX_US + 25 * 3_600_000_000,
        default_policy,
        Arc::new(AtomicU64::new(0)),
    )?;
    let unlocked = unwrap_dispatch(engine_later.dispatch_local(Intent::UnlockOwnerVaultV2(
        UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            pin: Zeroizing::new(OWNER_PIN.to_vec()),
            cert_validity: cert_window()?,
            proof: owner_proof(OWNER_ACTOR_BYTES),
        },
    )))?;
    assert!(unlocked
        .state
        .operational_alerts
        .iter()
        .any(|a| a.kind == OperationalAlertKind::SyncOverdue));

    let _ = unwrap_dispatch(engine_later.dispatch_local(Intent::AddCartItem {
        item_id,
        qty_scaled: 10_000,
    }))?;
    let checkout = unwrap_dispatch(engine_later.dispatch_local(Intent::CheckoutSale {
        cash_received_minor: Some(20_000),
    }))?;
    assert!(checkout.state.last_receipt.is_some());
    Ok(())
}
