//! Fase 12B-5 alpha local tables: legacy upgrade, preset state persistence, and Quick SKU quota (`RFC 12B-5 P1/P2`).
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

mod support_12b5a;

use atago_core::constants::UUID_LEN;
use atago_core::error::DomainError;
use atago_core::ids::ItemId;
use atago_core::pos_m1::QTY_SCALE;
use atago_vault_sql::parked_carts::{AutoIdleCartInput, ParkedCartLine};
use atago_vault_sql::provisional_sku::ProvisionalInsertOutcome;
use atago_vault_sql::{inspect_execute_sql, inspect_query_text};
use support_12b5a::*;

#[test]
fn new_tables_are_created_idempotently_on_legacy_vault_without_touching_old_data() -> TestResult {
    let dir = TempDirGuard::new("upgrade")?;
    let path = dir.0.join("vault.db");
    let mut session = TestVaultSession::unlocked(DEK_BYTE);
    let cashier = actor(0xA1);
    let lines = vec![ParkedCartLine {
        item_id: ItemId::from_bytes([0x71; UUID_LEN]),
        qty_scaled: QTY_SCALE,
    }];
    {
        let mut guard = open_guard(&path, &mut session)?;
        guard.save_auto_idle_cart(
            &mut session,
            now(),
            &AutoIdleCartInput {
                tenant_id: &TENANT_A,
                actor_id: &cashier,
                lines: &lines,
                updated_at_micros: 1_700_000_000_000,
            },
        )?;
    }
    // Simulate a vault created before 12B-5 alpha (none of the four new tables exist).
    inspect_execute_sql(
        &path,
        &dek(),
        "DROP TABLE IF EXISTS tenant_preset_state;
         DROP TABLE IF EXISTS provisional_skus;
         DROP TABLE IF EXISTS onboarding_steps;
         DROP TABLE IF EXISTS owner_review_resolutions;",
    )?;
    for _ in 0..2 {
        let guard = open_guard(&path, &mut session)?;
        let restored = guard.load_auto_idle_cart(&TENANT_A, &cashier)?;
        assert_eq!(restored.map(|c| c.lines), Some(lines.clone()));
    }
    let count = inspect_query_text(
        &path,
        &dek(),
        "SELECT CAST(COUNT(*) AS TEXT) FROM sqlite_master WHERE type = 'table' AND name IN
         ('tenant_preset_state','provisional_skus','onboarding_steps','owner_review_resolutions');",
    )?;
    assert_eq!(count.as_deref(), Some("4"));
    Ok(())
}

#[test]
fn tenant_preset_state_persists_after_reopen_and_rejects_invalid_input() -> TestResult {
    let dir = TempDirGuard::new("preset")?;
    let path = dir.0.join("vault.db");
    let mut session = TestVaultSession::unlocked(DEK_BYTE);
    let mut guard = open_guard(&path, &mut session)?;
    assert!(guard.load_tenant_preset_state(&TENANT_A)?.is_none());

    guard.save_tenant_preset_state(&mut session, now(), &TENANT_A, &sample_state(10))?;
    assert_eq!(
        guard.load_tenant_preset_state(&TENANT_A)?,
        Some(sample_state(10))
    );

    let mut changed = sample_state(20);
    changed.flags.ppob_enabled = true;
    changed.ppob_profile_configured = true;
    changed.cash_rounding_step_minor = 500;
    guard.save_tenant_preset_state(&mut session, now(), &TENANT_A, &changed)?;
    drop(guard);

    let guard = open_guard(&path, &mut session)?;
    assert_eq!(guard.load_tenant_preset_state(&TENANT_A)?, Some(changed));
    assert!(guard.load_tenant_preset_state(&TENANT_B)?.is_none());
    drop(guard);

    let mut guard = open_guard(&path, &mut session)?;
    let mut bad_rounding = sample_state(30);
    bad_rounding.cash_rounding_step_minor = 0;
    let mut empty_id = sample_state(30);
    empty_id.preset_id = String::new();
    let mut spaced_id = sample_state(30);
    spaced_id.preset_id = "SEMBAKO GROSIR".to_string();
    for bad in [bad_rounding, empty_id, spaced_id, sample_state(-1)] {
        assert_eq!(
            guard.save_tenant_preset_state(&mut session, now(), &TENANT_A, &bad),
            Err(DomainError::InvalidPosPayload)
        );
    }
    Ok(())
}

#[test]
fn quick_sku_quota_is_per_actor_per_utc_day_and_survives_clock_rollback() -> TestResult {
    let dir = TempDirGuard::new("quota")?;
    let path = dir.0.join("vault.db");
    let mut session = TestVaultSession::unlocked(DEK_BYTE);
    let mut guard = open_guard(&path, &mut session)?;
    let cashier_a = actor(0xA1);
    let cashier_b = actor(0xB2);
    let day_one = 10 * DAY + 1_000;

    for tag in 1..=20u8 {
        let out = try_insert(
            &mut guard,
            &mut session,
            &TENANT_A,
            &cashier_a,
            tag,
            day_one,
        )?;
        assert_eq!(
            out,
            ProvisionalInsertOutcome::Inserted {
                utc_day_bucket: 10,
                used_today: u32::from(tag)
            }
        );
    }
    let exceeded = ProvisionalInsertOutcome::QuotaExceeded {
        utc_day_bucket: 10,
        quota: QUOTA,
    };
    let at_limit = try_insert(&mut guard, &mut session, &TENANT_A, &cashier_a, 21, day_one)?;
    assert_eq!(at_limit, exceeded);

    // Rewinding the device clock by a full day must not refill the quota.
    let rolled_back = try_insert(
        &mut guard,
        &mut session,
        &TENANT_A,
        &cashier_a,
        22,
        day_one - DAY,
    )?;
    assert_eq!(rolled_back, exceeded);

    // A different cashier and a different tenant each get their own quota.
    let other_actor = try_insert(&mut guard, &mut session, &TENANT_A, &cashier_b, 30, day_one)?;
    assert_eq!(
        other_actor,
        ProvisionalInsertOutcome::Inserted {
            utc_day_bucket: 10,
            used_today: 1
        }
    );
    let other_tenant = try_insert(&mut guard, &mut session, &TENANT_B, &cashier_a, 31, day_one)?;
    assert!(matches!(
        other_tenant,
        ProvisionalInsertOutcome::Inserted { used_today: 1, .. }
    ));

    // A duplicate item never consumes quota; the next UTC day starts a fresh count.
    let again = try_insert(&mut guard, &mut session, &TENANT_A, &cashier_a, 1, day_one)?;
    assert_eq!(again, ProvisionalInsertOutcome::AlreadyExists);
    let next_day = try_insert(
        &mut guard,
        &mut session,
        &TENANT_A,
        &cashier_a,
        23,
        day_one + DAY,
    )?;
    assert_eq!(
        next_day,
        ProvisionalInsertOutcome::Inserted {
            utc_day_bucket: 11,
            used_today: 1
        }
    );
    let usage = guard.provisional_usage_today(&TENANT_A, &cashier_a, day_one + DAY)?;
    assert_eq!((usage.utc_day_bucket, usage.used_today), (11, 1));

    assert_eq!(
        try_insert(&mut guard, &mut session, &TENANT_A, &cashier_a, 0, day_one),
        Err(DomainError::InvalidPosPayload)
    );
    assert_eq!(
        try_insert(&mut guard, &mut session, &TENANT_A, &cashier_a, 40, -1),
        Err(DomainError::InvalidPosPayload)
    );
    Ok(())
}
