//! TDD Red/Green tests for Fase 12B-3I-alpha:
//! - D3 `parked_carts` across 5m idle lock, ShiftChange actor isolation, and PinWipe crypto-shred
//! - D4 neutral Indonesian no-blame operational alerts + 1 recovery action & clean errors
//! - D7 `SPEC-12B3-015` `MAX_ORDER_LABEL_BYTES` boundary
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

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;

use atago_client_engine::{
    build_operational_alerts, ActorCredentials, ClientEngineCore, ClientEngineError,
    EngineRuntimeConfig, Intent, OperationalAlertCounts, OperationalAlertKind,
    ProvisionVaultRequest, RecoveryActionKind, SessionLockReason, StepUpApproverCredentials,
    TimeSource, UnlockVaultRequest, VaultUiStatus,
};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{
    ED25519_SEED_LEN, IDLE_LOCK_TIMEOUT_SECS, KDF_SECRET_LEN, MICROS_PER_SEC, UUID_LEN,
};
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, ItemId};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::pos_m1::QTY_SCALE;
use atago_core::sale_common::{validate_text, MAX_ORDER_LABEL_BYTES};
use atago_core::signer::{SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner};
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform,
};
use zeroize::Zeroizing;

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(name: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("atago_3i_alpha_{name}_{}_{id}", std::process::id()));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
struct ControlledTime {
    mono_us: Arc<AtomicU64>,
    unix_us: Arc<AtomicI64>,
}

impl ControlledTime {
    fn new(mono: u64, unix: i64) -> Self {
        Self {
            mono_us: Arc::new(AtomicU64::new(mono)),
            unix_us: Arc::new(AtomicI64::new(unix)),
        }
    }

    fn advance(&self, delta_us: u64) {
        self.mono_us.fetch_add(delta_us, Ordering::SeqCst);
        let delta_i64 = i64::try_from(delta_us).unwrap_or(0);
        self.unix_us.fetch_add(delta_i64, Ordering::SeqCst);
    }
}

impl TimeSource for ControlledTime {
    fn now_monotonic_micros(&self) -> u64 {
        self.mono_us.load(Ordering::SeqCst)
    }

    fn now_unix_micros(&self) -> i64 {
        self.unix_us.load(Ordering::SeqCst)
    }
}

struct TestSecret;
impl DeviceSecretPort for TestSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new([0x5A; KDF_SECRET_LEN]))
    }
}

struct HwSecurity;
impl DeviceSecurityPort for HwSecurity {
    fn platform(&self) -> VaultPlatform {
        VaultPlatform::Linux
    }
    fn protection_level(&self) -> ProtectionLevel {
        ProtectionLevel::Hardware
    }
    fn passcode_status(&self) -> DevicePasscodeStatus {
        DevicePasscodeStatus::Enabled
    }
    fn memory_stats(&self) -> Option<DeviceMemoryMib> {
        Some(DeviceMemoryMib {
            total_mib: 4096,
            available_mib: 2048,
        })
    }
}

struct DetEntropy(u8);
impl EntropyPort for DetEntropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), DomainError> {
        for slot in buf.iter_mut() {
            self.0 = self.0.wrapping_add(19);
            *slot = self.0;
        }
        Ok(())
    }
}

type TestEngine = ClientEngineCore<
    TestSecret,
    HwSecurity,
    SoftwareEd25519DeviceSigner,
    DetEntropy,
    ControlledTime,
>;

fn make_actor(actor_byte: u8, seed_byte: u8) -> Result<ActorCredentials, DomainError> {
    let signer = SoftwareEd25519ActorSigner::new(
        ActorId::from_bytes([actor_byte; UUID_LEN]),
        Zeroizing::new([seed_byte; ED25519_SEED_LEN]),
    );
    let cert_validity = CertValidityWindow::new(1_600_000_000_000_000, 1_900_000_000_000_000)?;
    Ok(ActorCredentials {
        signer,
        cert_validity,
    })
}

fn setup_engine(
    tag: &str,
) -> Result<(TempDirGuard, ControlledTime, TestEngine, ItemId), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new(tag)?;
    let time = ControlledTime::new(MICROS_PER_SEC, 1_700_000_000_000_000);
    let device_id = DeviceId::from_bytes([0x10; UUID_LEN]);
    let tenant_id = [0x20; UUID_LEN];
    let config = EngineRuntimeConfig::new(
        "Warung Sembako Maju",
        device_id,
        tenant_id,
        dir.0.join("pin_state.bin"),
        dir.0.join("dek.blob"),
        dir.0.join("vault.db"),
    );
    let device_signer =
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0x31; ED25519_SEED_LEN]));
    let mut engine = ClientEngineCore::open(
        config,
        TestSecret,
        HwSecurity,
        device_signer,
        DetEntropy(7),
        time.clone(),
    )?;

    engine
        .dispatch_local(Intent::ProvisionVault(ProvisionVaultRequest {
            pin: Zeroizing::new(b"135790".to_vec()),
        }))
        .map_err(|(e, _)| e)?;
    engine
        .dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: Zeroizing::new(b"135790".to_vec()),
            actor: make_actor(0xA1, 0x61)?,
        }))
        .map_err(|(e, _)| e)?;

    let item_id = ItemId::from_bytes([0x81; UUID_LEN]);
    engine
        .dispatch_local(Intent::UpsertCatalogItem {
            item_id,
            sku: Some("BRS-5KG".to_owned()),
            item_name: Some("Beras Premium 5kg".to_owned()),
            selling_price_minor: Some(72_500),
            is_active: Some(true),
        })
        .map_err(|(e, _)| e)?;
    Ok((dir, time, engine, item_id))
}

#[test]
fn d3_a_cashier_a_idle_lock_five_minutes_preserves_cart_on_same_actor_unlock(
) -> Result<(), Box<dyn std::error::Error>> {
    let (_dir, time, mut engine, item_id) = setup_engine("idle_same_actor")?;

    let added = engine
        .dispatch_local(Intent::AddCartItem {
            item_id,
            qty_scaled: 2 * QTY_SCALE,
        })
        .map_err(|(e, _)| e)?;
    assert_eq!(added.state.cart.total_minor, 145_000);
    assert_eq!(added.state.cart.total_lines, 1);

    // Advance past 5 minutes idle timeout.
    time.advance((IDLE_LOCK_TIMEOUT_SECS + 1) * MICROS_PER_SEC);
    let lock_evt = engine.poll_lock_state();
    assert!(lock_evt.is_some());

    let locked_state = engine.view_state();
    assert_eq!(locked_state.vault_status, VaultUiStatus::Locked);
    assert_eq!(
        locked_state.lock_reason,
        Some(SessionLockReason::IdleTimeout)
    );
    assert!(locked_state.cart.lines.is_empty());
    assert!(locked_state.parked_carts.is_empty());

    // Kasir A unlocks again -> active cart is restored intact.
    let unlocked = engine
        .dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: Zeroizing::new(b"135790".to_vec()),
            actor: make_actor(0xA1, 0x61)?,
        }))
        .map_err(|(e, _)| e)?;
    assert_eq!(unlocked.state.vault_status, VaultUiStatus::Unlocked);
    assert_eq!(unlocked.state.cart.total_lines, 1);
    assert_eq!(unlocked.state.cart.total_minor, 145_000);
    Ok(())
}

#[test]
fn d3_b_idle_lock_then_shift_change_to_cashier_b_never_exposes_cashier_a_cart(
) -> Result<(), Box<dyn std::error::Error>> {
    let (_dir, time, mut engine, item_id) = setup_engine("shift_change_actor_b")?;

    engine
        .dispatch_local(Intent::AddCartItem {
            item_id,
            qty_scaled: QTY_SCALE,
        })
        .map_err(|(e, _)| e)?;

    // Also create a manual parked cart under Kasir A.
    let parked = engine
        .dispatch_local(Intent::ParkActiveCart {
            label: Some("Meja 4".to_owned()),
        })
        .map_err(|(e, _)| e)?;
    assert!(parked.state.cart.lines.is_empty());
    assert_eq!(parked.state.parked_carts.len(), 1);

    // Put another active item in Kasir A's cart and trigger idle lock.
    engine
        .dispatch_local(Intent::AddCartItem {
            item_id,
            qty_scaled: 3 * QTY_SCALE,
        })
        .map_err(|(e, _)| e)?;
    time.advance((IDLE_LOCK_TIMEOUT_SECS + 1) * MICROS_PER_SEC);
    let _ = engine.poll_lock_state();
    let _ = engine.lock_shift_change();

    // Kasir B unlocks on shift handover -> sees NEITHER Kasir A's auto-idle cart NOR parked carts.
    let state_b = engine
        .dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: Zeroizing::new(b"135790".to_vec()),
            actor: make_actor(0xB2, 0x62)?,
        }))
        .map_err(|(e, _)| e)?
        .state;
    assert_eq!(state_b.vault_status, VaultUiStatus::Unlocked);
    assert!(state_b.cart.lines.is_empty());
    assert_eq!(state_b.cart.total_minor, 0);
    assert!(state_b.parked_carts.is_empty());
    Ok(())
}

#[test]
fn d3_c_pin_wipe_crypto_shreds_and_cuts_off_parked_cart_access(
) -> Result<(), Box<dyn std::error::Error>> {
    let (_dir, time, mut engine, item_id) = setup_engine("pin_wipe")?;

    engine
        .dispatch_local(Intent::AddCartItem {
            item_id,
            qty_scaled: QTY_SCALE,
        })
        .map_err(|(e, _)| e)?;
    time.advance((IDLE_LOCK_TIMEOUT_SECS + 1) * MICROS_PER_SEC);
    let _ = engine.poll_lock_state();

    for attempt in 1..=5u8 {
        let res = engine.dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: Zeroizing::new(b"999999".to_vec()),
            actor: make_actor(0xA1, 0x61)?,
        }));
        match res {
            Err((ClientEngineError::InvalidPin { remaining }, _)) => {
                assert_eq!(remaining, 5u8.saturating_sub(attempt));
            }
            Err((ClientEngineError::PinWipeRequired, _)) => {
                assert_eq!(attempt, 5);
            }
            other => {
                return Err(
                    format!("unexpected unlock outcome on attempt {attempt}: {other:?}").into(),
                );
            }
        }
    }

    let wiped_state = engine.view_state();
    assert_eq!(wiped_state.vault_status, VaultUiStatus::WipedLocked);
    assert!(wiped_state.cart.lines.is_empty());
    assert!(wiped_state.parked_carts.is_empty());

    // Even with the previously valid PIN, access to vault & parked carts is permanently severed.
    let retry = engine.dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
        pin: Zeroizing::new(b"135790".to_vec()),
        actor: make_actor(0xA1, 0x61)?,
    }));
    assert!(matches!(
        retry,
        Err((ClientEngineError::PinWipeRequired, _))
    ));
    Ok(())
}

#[test]
fn d4_operational_alerts_map_all_four_statuses_in_neutral_indonesian_without_raw_codes(
) -> Result<(), Box<dyn std::error::Error>> {
    let alerts = build_operational_alerts(OperationalAlertCounts {
        recovery_needed_count: 2,
        quarantine_count: 1,
        pending_causal_count: 3,
        oversell_item_count: 4,
    });
    assert_eq!(alerts.len(), 4);

    let forbidden_tokens = [
        "QUARANTINE",
        "NEEDS_RECOVERY",
        "PENDING_CAUSAL",
        "oversell_flag",
        "REJECT",
        "HPP",
        "margin",
    ];
    for alert in &alerts {
        assert!(!alert.title.trim().is_empty());
        assert!(!alert.message.trim().is_empty());
        assert!(!alert.action_label.trim().is_empty());
        for token in forbidden_tokens {
            assert!(!alert.title.contains(token));
            assert!(!alert.message.contains(token));
            assert!(!alert.action_label.contains(token));
        }
    }

    assert!(alerts.iter().any(|a| {
        a.kind == OperationalAlertKind::QueueRecoveryNeeded
            && a.action == RecoveryActionKind::ResignOrAbandonRecovery
            && a.affected_count == 2
    }));
    assert!(alerts.iter().any(|a| {
        a.kind == OperationalAlertKind::OwnerReviewQuarantine
            && a.action == RecoveryActionKind::NotifyOwnerForReview
            && a.affected_count == 1
    }));
    assert!(alerts.iter().any(|a| {
        a.kind == OperationalAlertKind::PendingCausalReversal
            && a.action == RecoveryActionKind::SyncNow
            && a.affected_count == 3
    }));
    assert!(alerts.iter().any(|a| {
        a.kind == OperationalAlertKind::StockOversellDetected
            && a.action == RecoveryActionKind::ScheduleStockCheck
            && a.affected_count == 4
    }));

    // Verify cleaned Display strings in `ClientEngineError` carry zero raw enum/status jargon.
    let recovery_msg = ClientEngineError::ChainRecoveryBlocking.to_string();
    assert!(!recovery_msg.contains("NEEDS_RECOVERY"));
    assert!(!recovery_msg.contains("REJECT"));
    let lock_msg = ClientEngineError::SessionLocked(SessionLockReason::IdleTimeout).to_string();
    assert!(!lock_msg.contains("IdleTimeout"));
    Ok(())
}

#[test]
fn d4_engine_surfaces_live_oversell_quarantine_and_pending_causal_alerts(
) -> Result<(), Box<dyn std::error::Error>> {
    let (_dir, _time, mut engine, item_id) = setup_engine("live_alerts")?;

    // Sell 1 unit when stock is 0 (allow_oversell = true) -> triggers oversell alert.
    engine
        .dispatch_local(Intent::AddCartItem {
            item_id,
            qty_scaled: QTY_SCALE,
        })
        .map_err(|(e, _)| e)?;
    let sale_out = engine
        .dispatch_local(Intent::CheckoutSale {
            cash_received_minor: Some(75_000),
        })
        .map_err(|(e, _)| e)?;
    let sale_id = sale_out
        .state
        .last_receipt
        .as_ref()
        .map(|r| r.receipt_id)
        .ok_or("sale must issue receipt")?;
    assert!(sale_out
        .state
        .operational_alerts
        .iter()
        .any(|a| a.kind == OperationalAlertKind::StockOversellDetected));

    // Void the un-synced sale -> pending reversal waiting on parent triggers PendingCausalReversal.
    let approver = StepUpApproverCredentials {
        signer: SoftwareEd25519ActorSigner::new(
            ActorId::from_bytes([0xC3; UUID_LEN]),
            Zeroizing::new([0x63; ED25519_SEED_LEN]),
        ),
    };
    let void_out = engine
        .dispatch_local(Intent::VoidSale {
            parent_event_id: sale_id,
            approver,
        })
        .map_err(|(e, _)| e)?;
    assert!(void_out
        .state
        .operational_alerts
        .iter()
        .any(|a| a.kind == OperationalAlertKind::PendingCausalReversal));

    // Report a quarantined event ID -> OwnerReviewQuarantine alert appears.
    let mut q_ids = BTreeSet::new();
    q_ids.insert(EventId::from_bytes([0x99; UUID_LEN]));
    let snap_out = engine
        .dispatch_local(Intent::LoadCatalogSnapshot {
            snapshot: Vec::new(),
            quarantined_ids: q_ids,
        })
        .map_err(|(e, _)| e)?;
    assert!(snap_out
        .state
        .operational_alerts
        .iter()
        .any(|a| a.kind == OperationalAlertKind::OwnerReviewQuarantine));
    Ok(())
}

#[test]
fn d7_order_label_limit_is_64_bytes_ratified() {
    assert_eq!(MAX_ORDER_LABEL_BYTES, 64);
    let ok_64 = "a".repeat(64);
    let bad_65 = "a".repeat(65);
    assert!(validate_text(&ok_64, MAX_ORDER_LABEL_BYTES).is_ok());
    assert!(validate_text(&bad_65, MAX_ORDER_LABEL_BYTES).is_err());
}

#[test]
fn d3_manual_park_resume_discard_protects_active_cart() -> Result<(), Box<dyn std::error::Error>> {
    let (_dir, _time, mut engine, item_id) = setup_engine("manual_park_resume")?;

    engine
        .dispatch_local(Intent::AddCartItem {
            item_id,
            qty_scaled: 2 * QTY_SCALE,
        })
        .map_err(|(e, _)| e)?;
    let parked = engine
        .dispatch_local(Intent::ParkActiveCart {
            label: Some("Antrean 7".to_owned()),
        })
        .map_err(|(e, _)| e)?
        .state;
    assert!(parked.cart.lines.is_empty());
    assert_eq!(parked.parked_carts.len(), 1);
    let summary = parked
        .parked_carts
        .first()
        .ok_or("parked cart summary must exist")?;
    assert_eq!(summary.label, "Antrean 7");
    assert_eq!(summary.total_minor, 145_000);
    let cart_id = summary.cart_id;

    // Resuming while another active cart is open must fail safely without losing items.
    engine
        .dispatch_local(Intent::AddCartItem {
            item_id,
            qty_scaled: QTY_SCALE,
        })
        .map_err(|(e, _)| e)?;
    let blocked = engine.dispatch_local(Intent::ResumeParkedCart { cart_id });
    assert!(matches!(
        blocked,
        Err((ClientEngineError::ActiveCartNotEmpty, _))
    ));

    // Clear active cart, then resume parked cart cleanly.
    engine
        .dispatch_local(Intent::ClearCart)
        .map_err(|(e, _)| e)?;
    let resumed = engine
        .dispatch_local(Intent::ResumeParkedCart { cart_id })
        .map_err(|(e, _)| e)?
        .state;
    assert_eq!(resumed.cart.total_minor, 145_000);
    assert!(resumed.parked_carts.is_empty());

    // Park again and discard explicitly.
    let parked2 = engine
        .dispatch_local(Intent::ParkActiveCart { label: None })
        .map_err(|(e, _)| e)?
        .state;
    let cart_id2 = parked2
        .parked_carts
        .first()
        .ok_or("second parked cart must exist")?
        .cart_id;
    let discarded = engine
        .dispatch_local(Intent::DiscardParkedCart { cart_id: cart_id2 })
        .map_err(|(e, _)| e)?
        .state;
    assert!(discarded.parked_carts.is_empty());
    Ok(())
}
