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

mod support_12b5a;

use atago_client_engine::{
    preset_spec, ClientEngineError, EnabledCapabilities, IndustryPresetId,
    DEFAULT_CASH_ROUNDING_STEP_MINOR, WIDE_CASH_ROUNDING_STEP_MINOR,
};

use support_12b5a::{
    open_provisioned_engine, unlock_cashier, unlock_owner, ControlledClock, TempDirGuard,
    BASE_UNIX_US,
};

#[test]
fn preset_apply_persists_across_lock_reopen_and_drives_view_state(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("preset_persist")?;
    let clock = ControlledClock::new(10_000_000, BASE_UNIX_US);
    let mut engine = open_provisioned_engine(&tmp, clock)?;

    assert_eq!(
        engine.effective_capabilities(),
        EnabledCapabilities::default()
    );
    assert!(!engine.show_ppob_tab());
    assert_eq!(engine.active_preset_id(), None);
    assert_eq!(
        engine.effective_cash_rounding_step_minor(),
        DEFAULT_CASH_ROUNDING_STEP_MINOR
    );

    unlock_owner(&mut engine)?;
    let stored = engine.owner_apply_industry_preset(IndustryPresetId::SembakoGrosir)?;
    let expected = preset_spec(IndustryPresetId::SembakoGrosir).capabilities;
    assert_eq!(stored.preset_id, IndustryPresetId::SembakoGrosir.as_str());
    assert!(!stored.ppob_profile_configured);
    assert_eq!(
        stored.cash_rounding_step_minor,
        DEFAULT_CASH_ROUNDING_STEP_MINOR
    );
    assert_eq!(engine.effective_capabilities(), expected);
    assert_eq!(engine.view_state().capabilities, expected);
    assert_eq!(
        engine.active_preset_id(),
        Some(IndustryPresetId::SembakoGrosir)
    );
    assert!(!engine.show_ppob_tab());

    let locked = engine.lock_shift_change();
    assert_eq!(locked.state.capabilities, EnabledCapabilities::default());
    assert!(!engine.show_ppob_tab());
    assert_eq!(engine.active_preset_id(), None);

    unlock_cashier(&mut engine)?;
    assert_eq!(engine.effective_capabilities(), expected);
    assert_eq!(engine.view_state().capabilities, expected);
    assert_eq!(
        engine.active_preset_id(),
        Some(IndustryPresetId::SembakoGrosir)
    );
    assert!(!engine.show_ppob_tab());
    assert!(engine.persisted_preset_state()?.is_some());
    Ok(())
}

#[test]
fn option_b_ppob_tab_requires_both_flags_and_hides_when_locked(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("ppob_opt_b")?;
    let clock = ControlledClock::new(10_000_000, BASE_UNIX_US);
    let mut engine = open_provisioned_engine(&tmp, clock)?;

    unlock_owner(&mut engine)?;
    let _ = engine.owner_apply_industry_preset(IndustryPresetId::SembakoGrosir)?;

    let _ = engine.owner_set_ppob_flags(false, false)?;
    assert!(!engine.show_ppob_tab());
    assert!(!engine.view_state().capabilities.ppob_enabled);

    let _ = engine.owner_set_ppob_flags(true, false)?;
    assert!(!engine.show_ppob_tab());
    assert!(engine.view_state().capabilities.ppob_enabled);

    let _ = engine.owner_set_ppob_flags(false, true)?;
    assert!(!engine.show_ppob_tab());
    assert!(!engine.view_state().capabilities.ppob_enabled);

    let _ = engine.owner_set_ppob_flags(true, true)?;
    assert!(engine.show_ppob_tab());
    assert!(engine.view_state().capabilities.ppob_enabled);

    let _ = engine.lock_shift_change();
    assert!(!engine.show_ppob_tab());

    unlock_cashier(&mut engine)?;
    assert!(engine.show_ppob_tab());
    assert!(engine.view_state().capabilities.ppob_enabled);
    Ok(())
}

#[test]
fn owner_capability_override_preserves_preset_id_and_rounding_validates_100_500(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("cap_override")?;
    let clock = ControlledClock::new(10_000_000, BASE_UNIX_US);
    let mut engine = open_provisioned_engine(&tmp, clock)?;

    unlock_owner(&mut engine)?;
    let _ = engine.owner_apply_industry_preset(IndustryPresetId::SembakoGrosir)?;
    let _ = engine.owner_set_ppob_flags(false, true)?;

    let custom = EnabledCapabilities {
        uom_packaging: true,
        fractional_scale_qty: false,
        wholesale_price_tiers: true,
        split_and_credit_payments: false,
        returnable_containers: true,
        ppob_enabled: true,
        fulfillment_picking_slip: false,
        quick_sku_enabled: false,
    };
    let updated = engine.owner_set_capability_flags(custom)?;
    assert_eq!(updated.preset_id, IndustryPresetId::SembakoGrosir.as_str());
    assert!(updated.ppob_profile_configured);
    assert_eq!(engine.effective_capabilities(), custom);
    assert_eq!(engine.view_state().capabilities, custom);
    assert!(engine.show_ppob_tab());
    assert_eq!(
        engine.active_preset_id(),
        Some(IndustryPresetId::SembakoGrosir)
    );

    let wide = engine.owner_set_cash_rounding_step(WIDE_CASH_ROUNDING_STEP_MINOR)?;
    assert_eq!(wide.cash_rounding_step_minor, WIDE_CASH_ROUNDING_STEP_MINOR);
    assert_eq!(
        engine.effective_cash_rounding_step_minor(),
        WIDE_CASH_ROUNDING_STEP_MINOR
    );
    let narrow = engine.owner_set_cash_rounding_step(DEFAULT_CASH_ROUNDING_STEP_MINOR)?;
    assert_eq!(
        narrow.cash_rounding_step_minor,
        DEFAULT_CASH_ROUNDING_STEP_MINOR
    );

    for bad in [-100, 0, 50, 250, 1_000] {
        assert_eq!(
            engine.owner_set_cash_rounding_step(bad),
            Err(ClientEngineError::InvalidCashRoundingStep)
        );
    }
    Ok(())
}

#[test]
fn cashier_and_locked_sessions_are_rejected_fail_closed_on_owner_preset_mutators(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("preset_rbac")?;
    let clock = ControlledClock::new(10_000_000, BASE_UNIX_US);
    let mut engine = open_provisioned_engine(&tmp, clock)?;

    assert_eq!(
        engine.owner_apply_industry_preset(IndustryPresetId::SembakoGrosir),
        Err(ClientEngineError::VaultLocked)
    );
    assert_eq!(
        engine.owner_set_ppob_flags(true, true),
        Err(ClientEngineError::VaultLocked)
    );
    assert_eq!(
        engine.owner_set_capability_flags(EnabledCapabilities::default()),
        Err(ClientEngineError::VaultLocked)
    );
    assert_eq!(
        engine.owner_set_cash_rounding_step(WIDE_CASH_ROUNDING_STEP_MINOR),
        Err(ClientEngineError::VaultLocked)
    );
    assert_eq!(
        engine.persisted_preset_state(),
        Err(ClientEngineError::VaultLocked)
    );

    unlock_cashier(&mut engine)?;
    assert_eq!(
        engine.owner_apply_industry_preset(IndustryPresetId::SembakoGrosir),
        Err(ClientEngineError::OwnerRoleRequired)
    );
    assert_eq!(
        engine.owner_set_ppob_flags(true, true),
        Err(ClientEngineError::OwnerRoleRequired)
    );
    assert_eq!(
        engine.owner_set_capability_flags(EnabledCapabilities::default()),
        Err(ClientEngineError::OwnerRoleRequired)
    );
    assert_eq!(
        engine.owner_set_cash_rounding_step(WIDE_CASH_ROUNDING_STEP_MINOR),
        Err(ClientEngineError::OwnerRoleRequired)
    );
    Ok(())
}
