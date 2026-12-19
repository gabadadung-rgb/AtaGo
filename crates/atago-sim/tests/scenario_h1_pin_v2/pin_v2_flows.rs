//! End-to-end deterministic flows for `scenario_h1_pin_v2` (`ADR-0176` Rev. 3 — D3a + D3b).

use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use atago_client_engine::{
    ChangeOwnerPinV2Request, ClientEngineError, EngineEvent, EnrollCashierV2Request,
    EnrollOwnerV2Request, Intent, SessionLockReason, UnlockOwnerVaultV2Request,
    UnlockVaultV2Request,
};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::vault_policy::VaultTierPolicy;
use atago_core::vault_v2::consts::{
    ACTOR_BACKOFF_3_MS, MAX_BACKOFF_MS, MIN_OWNER_PIN_CHANGE_INTERVAL_MS, SPRAY_BACKOFF_15_MS,
    SPRAY_BACKOFF_16_MS, SPRAY_BACKOFF_17_MS, SPRAY_BACKOFF_18_PLUS_MS, WIPE_THRESHOLD_HIGH_VALUE,
};
use atago_core::vault_v2::error::VaultV2Error;
use atago_core::vault_v2::pin_policy::RequestedPinPolicy;
use atago_core::vault_v2::types::ActorId as V2ActorId;
const KEYRING_V2_FILE_NAME: &str = "vault_keyring_v2.bin";
use zeroize::Zeroizing;

use crate::harness::{build_engine, fast_kdf, owner_proof, TempDir};

const OWNER_SEED: [u8; 32] = [0x91u8; 32];
const OWNER_ID: V2ActorId = V2ActorId([0x01u8; 16]);
const CASHIER_ID: V2ActorId = V2ActorId([0x02u8; 16]);
const BASE_UNIX_US: u64 = 1_700_000_000_000_000;

fn cert_window() -> CertValidityWindow {
    CertValidityWindow::new(1_600_000_000_000_000, 2_000_000_000_000_000).unwrap()
}

fn enroll_owner_and_cashier(engine: &mut crate::harness::SimEngine, tier: VaultTierPolicy) {
    let policy = match tier {
        VaultTierPolicy::HighValue => RequestedPinPolicy::WipeAfter(WIPE_THRESHOLD_HIGH_VALUE),
        _ => RequestedPinPolicy::BackoffOnly,
    };
    engine
        .dispatch_local(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
            owner_actor_id: OWNER_ID,
            owner_pin: Zeroizing::new(b"654321".to_vec()),
            owner_ed25519_seed: Zeroizing::new(OWNER_SEED),
            kdf_params: fast_kdf(),
            tier_policy: tier,
            requested_policy: policy,
        }))
        .unwrap();
    engine
        .dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: OWNER_ID,
            pin: Zeroizing::new(b"654321".to_vec()),
            cert_validity: cert_window(),
            proof: owner_proof(OWNER_SEED, OWNER_ID.0),
        }))
        .unwrap();
    engine
        .dispatch_local(Intent::EnrollCashierV2(EnrollCashierV2Request {
            cashier_actor_id: CASHIER_ID,
            cashier_pin: Zeroizing::new(b"112233".to_vec()),
            cashier_ed25519_seed: Zeroizing::new([0xC2u8; 32]),
            kdf_params: fast_kdf(),
        }))
        .unwrap();
    let _ = engine.dispatch_local(Intent::LockShiftChange);
}

fn try_wrong(
    engine: &mut crate::harness::SimEngine,
    actor_id: V2ActorId,
) -> Result<(), (ClientEngineError, Vec<EngineEvent>)> {
    if actor_id == OWNER_ID {
        return engine
            .dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
                actor_id,
                pin: Zeroizing::new(b"000000".to_vec()),
                cert_validity: cert_window(),
                proof: owner_proof(OWNER_SEED, OWNER_ID.0),
            }))
            .map(|_| ());
    }
    engine
        .dispatch_local(Intent::UnlockVaultV2(UnlockVaultV2Request {
            actor_id,
            pin: Zeroizing::new(b"000000".to_vec()),
            cert_validity: cert_window(),
        }))
        .map(|_| ())
}

pub fn high_value_global_wipe_after_five_failures() {
    let dir = TempDir::new("sim_h1_hv_wipe");
    let mono = Arc::new(AtomicU64::new(10_000));
    let unix = Arc::new(AtomicU64::new(BASE_UNIX_US));
    let destroys = Arc::new(AtomicU64::new(0));
    let mut engine = build_engine(
        &dir,
        VaultTierPolicy::HighValue,
        OWNER_SEED,
        1,
        Arc::clone(&mono),
        unix,
        Arc::clone(&destroys),
    );
    enroll_owner_and_cashier(&mut engine, VaultTierPolicy::HighValue);

    // 4 wrong attempts across actors -> not wiped yet (advance mono past backoff each step).
    assert!(matches!(
        try_wrong(&mut engine, OWNER_ID),
        Err((ClientEngineError::VaultV2(VaultV2Error::WrongPin { .. }), _))
    ));
    mono.fetch_add(MAX_BACKOFF_MS + 1_000, Ordering::Relaxed);
    assert!(matches!(
        try_wrong(&mut engine, CASHIER_ID),
        Err((ClientEngineError::VaultV2(VaultV2Error::WrongPin { .. }), _))
    ));
    mono.fetch_add(MAX_BACKOFF_MS + 1_000, Ordering::Relaxed);
    assert!(matches!(
        try_wrong(&mut engine, OWNER_ID),
        Err((ClientEngineError::VaultV2(VaultV2Error::WrongPin { .. }), _))
    ));
    mono.fetch_add(MAX_BACKOFF_MS + 1_000, Ordering::Relaxed);
    assert!(matches!(
        try_wrong(&mut engine, CASHIER_ID),
        Err((ClientEngineError::VaultV2(VaultV2Error::WrongPin { .. }), _))
    ));
    assert!(dir.0.join(KEYRING_V2_FILE_NAME).exists());

    // 5th global failure triggers wipe, keyring deletion, destroyer call, and SessionLocked(PinWipe).
    mono.fetch_add(MAX_BACKOFF_MS + 1_000, Ordering::Relaxed);
    let (err, events) = try_wrong(&mut engine, OWNER_ID).unwrap_err();
    assert_eq!(err, ClientEngineError::PinWipeRequired);
    assert!(events.iter().any(|e| matches!(
        e,
        EngineEvent::SessionLocked {
            reason: SessionLockReason::PinWipe,
            ..
        }
    )));
    assert!(!dir.0.join(KEYRING_V2_FILE_NAME).exists());
    assert_eq!(destroys.load(Ordering::Relaxed), 1);
}

pub fn backoff_survives_wall_jump_sleep_and_reboot_with_tls_shortcut() {
    let dir = TempDir::new("sim_h1_backoff");
    let mono = Arc::new(AtomicU64::new(10_000));
    let unix = Arc::new(AtomicU64::new(BASE_UNIX_US));
    let destroys = Arc::new(AtomicU64::new(0));
    let mut engine = build_engine(
        &dir,
        VaultTierPolicy::Standard,
        OWNER_SEED,
        2,
        Arc::clone(&mono),
        Arc::clone(&unix),
        destroys,
    );
    enroll_owner_and_cashier(&mut engine, VaultTierPolicy::Standard);
    engine.note_anchored_server_time_micros(i64::try_from(BASE_UNIX_US).unwrap());

    // 3rd failure -> 30s backoff.
    let _ = try_wrong(&mut engine, CASHIER_ID);
    let _ = try_wrong(&mut engine, CASHIER_ID);
    let (err, _) = try_wrong(&mut engine, CASHIER_ID).unwrap_err();
    assert_eq!(
        err,
        ClientEngineError::VaultV2(VaultV2Error::WrongPin {
            backoff_ms: ACTOR_BACKOFF_3_MS
        })
    );

    // Wall-clock jump +5 hours does NOT shorten monotonic backoff.
    unix.fetch_add(5 * 3_600 * 1_000_000, Ordering::Relaxed);
    let (err, _) = try_wrong(&mut engine, CASHIER_ID).unwrap_err();
    assert_eq!(
        err,
        ClientEngineError::PinBackoffActive {
            remaining_ms: ACTOR_BACKOFF_3_MS
        }
    );

    // Simulated reboot (mono goes backward, no fresh post-reboot TLS anchor) resets timer to full 30s.
    engine.clear_ram_anchored_server_time();
    mono.store(100, Ordering::Relaxed);
    let (err, _) = try_wrong(&mut engine, CASHIER_ID).unwrap_err();
    assert_eq!(
        err,
        ClientEngineError::PinBackoffActive {
            remaining_ms: ACTOR_BACKOFF_3_MS
        }
    );

    // Advance 20s -> still locked (10s remaining).
    mono.store(20_100, Ordering::Relaxed);
    let (err, _) = try_wrong(&mut engine, CASHIER_ID).unwrap_err();
    assert_eq!(
        err,
        ClientEngineError::PinBackoffActive {
            remaining_ms: 10_000
        }
    );

    // Fresh post-reboot TLS 1.3 server anchor past lock_started_server_us + 30s shortcuts wait on reboot.
    mono.store(50, Ordering::Relaxed);
    engine.note_anchored_server_time_micros(i64::try_from(BASE_UNIX_US + 31_000_000).unwrap());
    let unlock = engine.dispatch_local(Intent::UnlockVaultV2(UnlockVaultV2Request {
        actor_id: CASHIER_ID,
        pin: Zeroizing::new(b"112233".to_vec()),
        cert_validity: cert_window(),
    }));
    assert!(unlock.is_ok(), "TLS server shortcut failed: {unlock:?}");
}

pub fn per_actor_isolation_and_global_spray_fifteen_plus() {
    let dir = TempDir::new("sim_h1_spray");
    let mono = Arc::new(AtomicU64::new(1_000));
    let unix = Arc::new(AtomicU64::new(BASE_UNIX_US));
    let destroys = Arc::new(AtomicU64::new(0));
    let mut engine = build_engine(
        &dir,
        VaultTierPolicy::Standard,
        OWNER_SEED,
        3,
        Arc::clone(&mono),
        unix,
        destroys,
    );
    enroll_owner_and_cashier(&mut engine, VaultTierPolicy::Standard);

    // 4 cashier failures lock cashier (2m) but do NOT lock Owner.
    for _ in 0..4 {
        let _ = try_wrong(&mut engine, CASHIER_ID);
    }
    let owner_ok = engine.dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
        actor_id: OWNER_ID,
        pin: Zeroizing::new(b"654321".to_vec()),
        cert_validity: cert_window(),
        proof: owner_proof(OWNER_SEED, OWNER_ID.0),
    }));
    assert!(
        owner_ok.is_ok(),
        "owner must not be blocked by 4 cashier failures"
    );
    let _ = engine.dispatch_local(Intent::LockShiftChange);

    // Note: CASHIER_ID occupies 1 of MAX_ACTIVE_CASHIER_SLOTS (7); enroll 6 more cashiers.
    let mut actors = Vec::new();
    for idx in 1..=6u8 {
        let aid = V2ActorId([0x50 + idx; 16]);
        let _ = engine.dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: OWNER_ID,
            pin: Zeroizing::new(b"654321".to_vec()),
            cert_validity: cert_window(),
            proof: owner_proof(OWNER_SEED, OWNER_ID.0),
        }));
        engine
            .dispatch_local(Intent::EnrollCashierV2(EnrollCashierV2Request {
                cashier_actor_id: aid,
                cashier_pin: Zeroizing::new(format!("22334{idx}").into_bytes()),
                cashier_ed25519_seed: Zeroizing::new([0xD0 + idx; 32]),
                kdf_params: fast_kdf(),
            }))
            .unwrap();
        actors.push(aid);
    }
    let _ = engine.dispatch_local(Intent::LockShiftChange);
    // 6 fresh cashiers * 2 failures (1..=12, 0ms) + Owner 2 failures (13..=14, 0ms), then
    // Owner failure 15=5m, 16=30m, 17=1h, 18=4h (WAIT: Owner 3rd/4th actor backoff is 30s/2m < 5m/30m!).
    let mut last_backoff = 0u64;
    for attempt in 1..=18u16 {
        let target = if attempt <= 12 {
            actors[usize::from((attempt - 1) % 6)]
        } else {
            OWNER_ID
        };
        mono.fetch_add(MAX_BACKOFF_MS + 1_000, Ordering::Relaxed);
        let (err, _) = try_wrong(&mut engine, target).unwrap_err();
        match err {
            ClientEngineError::VaultV2(VaultV2Error::WrongPin { backoff_ms }) => {
                last_backoff = backoff_ms;
                if attempt <= 14 {
                    assert_eq!(
                        backoff_ms, 0,
                        "attempt {attempt} should still be 0ms per-actor"
                    );
                } else if attempt == 15 {
                    assert_eq!(backoff_ms, SPRAY_BACKOFF_15_MS);
                } else if attempt == 16 {
                    assert_eq!(backoff_ms, SPRAY_BACKOFF_16_MS);
                } else if attempt == 17 {
                    assert_eq!(backoff_ms, SPRAY_BACKOFF_17_MS);
                } else if attempt == 18 {
                    assert_eq!(backoff_ms, SPRAY_BACKOFF_18_PLUS_MS);
                }
            }
            other => panic!("unexpected error on attempt {attempt}: {other:?}"),
        }
    }
    assert_eq!(last_backoff, SPRAY_BACKOFF_18_PLUS_MS);
}

pub fn missing_or_corrupt_pin_state_fails_closed() {
    // Non-HighValue: missing pin_state locks for 4 hours (MAX_BACKOFF_MS).
    let dir_std = TempDir::new("sim_h1_missing_std");
    let mono_std = Arc::new(AtomicU64::new(5_000));
    let mut std_eng = build_engine(
        &dir_std,
        VaultTierPolicy::Standard,
        OWNER_SEED,
        4,
        Arc::clone(&mono_std),
        Arc::new(AtomicU64::new(BASE_UNIX_US)),
        Arc::new(AtomicU64::new(0)),
    );
    enroll_owner_and_cashier(&mut std_eng, VaultTierPolicy::Standard);
    let _ = fs::remove_file(dir_std.0.join("pin_state.bin"));
    let (err, _) = try_wrong(&mut std_eng, CASHIER_ID).unwrap_err();
    assert_eq!(
        err,
        ClientEngineError::PinBackoffActive {
            remaining_ms: MAX_BACKOFF_MS
        }
    );

    // HighValue: corrupt pin_state triggers immediate wipe.
    let dir_hv = TempDir::new("sim_h1_corrupt_hv");
    let destroys = Arc::new(AtomicU64::new(0));
    let mut hv_eng = build_engine(
        &dir_hv,
        VaultTierPolicy::HighValue,
        OWNER_SEED,
        5,
        Arc::new(AtomicU64::new(5_000)),
        Arc::new(AtomicU64::new(BASE_UNIX_US)),
        Arc::clone(&destroys),
    );
    enroll_owner_and_cashier(&mut hv_eng, VaultTierPolicy::HighValue);
    fs::write(dir_hv.0.join("pin_state.bin"), b"corrupt_bytes").unwrap();
    let (err, _) = try_wrong(&mut hv_eng, OWNER_ID).unwrap_err();
    assert_eq!(err, ClientEngineError::PinWipeRequired);
    assert!(!dir_hv.0.join(KEYRING_V2_FILE_NAME).exists());
    assert_eq!(destroys.load(Ordering::Relaxed), 1);
}

pub fn change_owner_pin_throttle_and_opaque_collision() {
    let dir = TempDir::new("sim_h1_change_pin");
    let mono = Arc::new(AtomicU64::new(10_000));
    let mut engine = build_engine(
        &dir,
        VaultTierPolicy::Standard,
        OWNER_SEED,
        6,
        Arc::clone(&mono),
        Arc::new(AtomicU64::new(BASE_UNIX_US)),
        Arc::new(AtomicU64::new(0)),
    );
    enroll_owner_and_cashier(&mut engine, VaultTierPolicy::Standard);

    // Colliding with Cashier PIN returns opaque error (no cashier actor_id).
    let (err, _) = engine
        .dispatch_local(Intent::ChangeOwnerPinV2(ChangeOwnerPinV2Request {
            owner_actor_id: OWNER_ID,
            old_pin: Zeroizing::new(b"654321".to_vec()),
            new_pin: Zeroizing::new(b"112233".to_vec()),
        }))
        .unwrap_err();
    assert_eq!(
        err,
        ClientEngineError::VaultV2(VaultV2Error::OwnerPinMustDifferFromCashier)
    );
    assert!(!format!("{err}").contains("0202"));

    // Successful unlock does NOT reset the 5-minute owner PIN change throttle.
    assert!(engine
        .dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: OWNER_ID,
            pin: Zeroizing::new(b"654321".to_vec()),
            cert_validity: cert_window(),
            proof: owner_proof(OWNER_SEED, OWNER_ID.0),
        }))
        .is_ok());
    let (throttled, _) = engine
        .dispatch_local(Intent::ChangeOwnerPinV2(ChangeOwnerPinV2Request {
            owner_actor_id: OWNER_ID,
            old_pin: Zeroizing::new(b"654321".to_vec()),
            new_pin: Zeroizing::new(b"778899".to_vec()),
        }))
        .unwrap_err();
    assert!(matches!(
        throttled,
        ClientEngineError::OwnerPinChangeThrottled { .. }
    ));

    // After 5 minutes monotonic, change succeeds.
    mono.fetch_add(MIN_OWNER_PIN_CHANGE_INTERVAL_MS + 1, Ordering::Relaxed);
    assert!(engine
        .dispatch_local(Intent::ChangeOwnerPinV2(ChangeOwnerPinV2Request {
            owner_actor_id: OWNER_ID,
            old_pin: Zeroizing::new(b"654321".to_vec()),
            new_pin: Zeroizing::new(b"778899".to_vec()),
        }))
        .is_ok());
}

pub fn run_deterministic_trace(seed: u64) -> Vec<u64> {
    let dir = TempDir::new(&format!("sim_h1_det_{seed}"));
    let mono = Arc::new(AtomicU64::new(1_000));
    let mut engine = build_engine(
        &dir,
        VaultTierPolicy::Standard,
        OWNER_SEED,
        u8::try_from(seed & 0xFF).unwrap_or(1),
        Arc::clone(&mono),
        Arc::new(AtomicU64::new(BASE_UNIX_US)),
        Arc::new(AtomicU64::new(0)),
    );
    enroll_owner_and_cashier(&mut engine, VaultTierPolicy::Standard);
    let mut out = Vec::new();
    for _ in 0..4 {
        if let Err((ClientEngineError::VaultV2(VaultV2Error::WrongPin { backoff_ms }), _)) =
            try_wrong(&mut engine, CASHIER_ID)
        {
            out.push(backoff_ms);
        }
        mono.fetch_add(200_000, Ordering::Relaxed);
    }
    out
}
