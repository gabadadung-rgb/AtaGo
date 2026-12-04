use std::sync::{Arc, Mutex};

use atago_ffi::ios::IOS_PROTECTION_LABEL;
use atago_ffi::types::{
    FfiCheckoutRequest, FfiDevicePasscodeStatus, FfiEngineEvent, FfiIosEngineConfig,
    FfiIosSecurityReport, FfiProtectionLevel, FfiSessionLockReason, FfiVaultStatus,
    FfiVaultTierPolicy,
};
use atago_ffi::{FfiClientError, FfiEngineHandle, FfiEngineObserver};

#[derive(Default)]
struct RecordingObserver {
    events: Mutex<Vec<FfiEngineEvent>>,
}

impl FfiEngineObserver for RecordingObserver {
    fn on_event(&self, event: FfiEngineEvent) {
        if let Ok(mut guard) = self.events.lock() {
            guard.push(event);
        }
    }
}

fn valid_ios_config() -> FfiIosEngineConfig {
    FfiIosEngineConfig {
        store_name: "Toko Contoh".to_string(),
        device_id_hex: "0123456789abcdef0123456789abcdef".to_string(),
        tier_policy: FfiVaultTierPolicy::Standard,
        server_base_url: "https://api.atago.example".to_string(),
        spki_pins_sha256: vec![
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
            "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".to_string(),
        ],
        security_report: FfiIosSecurityReport {
            protection_level: FfiProtectionLevel::Hardware,
            passcode_status: FfiDevicePasscodeStatus::Enabled,
            secure_enclave_supported: true,
            biometry_enrolled: true,
        },
    }
}

#[test]
fn ios_rejects_missing_secure_enclave_or_software_fallback() {
    let observer = Arc::new(RecordingObserver::default());
    let mut cfg = valid_ios_config();
    cfg.security_report.protection_level = FfiProtectionLevel::Software;
    let res = FfiEngineHandle::new_ios(cfg, observer.clone());
    assert!(matches!(
        res,
        Err(FfiClientError::HardwareSecurityRequired { .. })
    ));

    let mut cfg2 = valid_ios_config();
    cfg2.security_report.secure_enclave_supported = false;
    let res2 = FfiEngineHandle::new_ios(cfg2, observer);
    assert!(matches!(
        res2,
        Err(FfiClientError::HardwareSecurityRequired { .. })
    ));
}

#[test]
fn ios_rejects_disabled_passcode() {
    let observer = Arc::new(RecordingObserver::default());
    let mut cfg = valid_ios_config();
    cfg.security_report.passcode_status = FfiDevicePasscodeStatus::Disabled;
    let res = FfiEngineHandle::new_ios(cfg, observer);
    assert!(matches!(
        res,
        Err(FfiClientError::HardwareSecurityRequired { .. })
    ));
}

#[test]
fn ios_rejects_insecure_url_or_insufficient_spki_pins() {
    let observer = Arc::new(RecordingObserver::default());
    let mut cfg = valid_ios_config();
    cfg.server_base_url = "http://api.atago.example".to_string();
    let res_http = FfiEngineHandle::new_ios(cfg, observer.clone());
    assert!(matches!(res_http, Err(FfiClientError::InvalidInput { .. })));

    let mut cfg_one_pin = valid_ios_config();
    cfg_one_pin.spki_pins_sha256.truncate(1);
    let res_one = FfiEngineHandle::new_ios(cfg_one_pin, observer.clone());
    assert!(matches!(res_one, Err(FfiClientError::InvalidInput { .. })));

    let mut cfg_dup = valid_ios_config();
    cfg_dup.spki_pins_sha256 = vec![
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
    ];
    let res_dup = FfiEngineHandle::new_ios(cfg_dup, observer);
    assert!(matches!(res_dup, Err(FfiClientError::InvalidInput { .. })));
}

#[test]
fn ios_session_unlock_idle_lock_and_pin_wipe_flow() -> Result<(), FfiClientError> {
    let observer = Arc::new(RecordingObserver::default());
    let handle = FfiEngineHandle::new_ios(valid_ios_config(), observer.clone())?;
    let state = handle.current_state()?;
    assert_eq!(
        state.protection_label.as_deref(),
        Some(IOS_PROTECTION_LABEL)
    );
    assert_eq!(state.vault_status, FfiVaultStatus::NotProvisioned);

    handle.provision_vault(b"123456".to_vec())?;
    let actor_hex = "fedcba9876543210fedcba9876543210".to_string();

    let failed_bio = handle.unlock_with_local_auth(false, actor_hex.clone());
    assert!(matches!(
        failed_bio,
        Err(FfiClientError::SessionLocked { .. })
    ));

    handle.unlock_with_local_auth(true, actor_hex.clone())?;
    let unlocked = handle.current_state()?;
    assert_eq!(unlocked.vault_status, FfiVaultStatus::Unlocked);
    let epoch = unlocked.session_epoch;

    handle.record_activity()?;
    handle.lock_session(FfiSessionLockReason::IdleTimeout)?;
    let stale_checkout = handle.checkout_with_hooks(FfiCheckoutRequest {
        expected_session_epoch: epoch,
        client_intent_id: vec![1; 16],
        cash_received_minor: Some(10_000),
        payment_legs: Vec::new(),
        rounding_minor: 0,
        manual_discount_minor: 0,
        customer_id_hex: None,
        step_up: None,
    });
    assert!(matches!(
        stale_checkout,
        Err(FfiClientError::SessionLocked { .. })
    ));

    for expected in [
        FfiVaultStatus::Locked,
        FfiVaultStatus::Locked,
        FfiVaultStatus::Locked,
        FfiVaultStatus::Locked,
        FfiVaultStatus::WipedLocked,
    ] {
        let status = handle.record_failed_pin_attempt()?;
        assert_eq!(status, expected);
    }
    let after_wipe = handle.unlock_with_pin(b"123456".to_vec(), actor_hex);
    assert!(matches!(
        after_wipe,
        Err(FfiClientError::SessionLocked { .. })
    ));

    let locked_events = observer
        .events
        .lock()
        .map(|g| {
            g.iter()
                .filter(|ev| matches!(ev, FfiEngineEvent::SessionLocked { .. }))
                .count()
        })
        .unwrap_or(0);
    assert_eq!(locked_events, 2);
    Ok(())
}
