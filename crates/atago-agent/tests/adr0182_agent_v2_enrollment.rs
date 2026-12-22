//! Irisan 3 (`ADR-0182`): `atago-agent` V2 enrollment, `MldsaSeedBlob`, offline cert anti-tamper,
//! software-fallback policy, and ephemeral Zero-HPP supervisor step-up.

mod common;

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use atago_agent::agent_state::{
    encode_hex, load_agent_enrollment_state, load_mldsa_seed_blob,
    validate_software_fallback_policy, verify_local_cert_for_unlock, AgentEnrollmentState,
    EnrolledAgentMetadata, CASHIER_PROFILE_FILE, DEVICE_CERT_CBOR_FILE, MLDSA_SEED_BLOB_FILE,
    SOFTWARE_PROTECTION_LABEL, STAGING_DIR_NAME,
};
use atago_agent::AgentError;
use atago_client_engine::{
    ClientEngineError, ClientEngineHandle, EngineRuntimeConfig, EnrollCashierV2Request,
    EnrollOwnerV2Request, Intent, OsMonotonicClock, OwnerSessionProof, StepUpV2Action,
    StepUpWithPinV2Request, SystemTimeSource, UnlockOwnerVaultV2Request, UnlockVaultV2Request,
    VaultV2SpawnOptions,
};
use atago_core::argon2id::KdfParams;
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{MLDSA65_SEED_LEN, VAULT_DEK_LEN};
use atago_core::ids::{ActorId, DeviceId, ItemId};
use atago_core::mldsa_blob::seal_mldsa_seed;
use atago_core::signer::SoftwareMldsa65DeviceSigner;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform, VaultTierPolicy,
};
use atago_core::vault_v2::error::VaultV2Error;
use atago_core::vault_v2::pin_policy::RequestedPinPolicy;
use atago_core::vault_v2::types::ActorId as V2ActorId;
use atago_vault_platform::{provision_secret, FileDeviceSecret, OsEntropy, StaticSecurityAdapter};
use zeroize::Zeroizing;

const TENANT_ID: [u8; 16] = [0xA1; 16];
const DEVICE_ID: [u8; 16] = [0xB2; 16];
const OWNER_ID: [u8; 16] = [0xC3; 16];
const OWNER_SEED: [u8; 32] = [0xD4; 32];
const CASHIER_ID: [u8; 16] = [0xE5; 16];
const CASHIER_SEED: [u8; 32] = [0xF6; 32];
const SUP_CASHIER_ID: [u8; 16] = [0x17; 16];
const SUP_CASHIER_SEED: [u8; 32] = [0x28; 32];
const SUP_CASHIER_PIN: &[u8] = b"369258";

fn unique_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("atago_adr0182_{label}_{nanos}"));
    let _ = fs::create_dir_all(&dir);
    dir
}

#[test]
fn crash_safe_staging_unenrolled_before_marker_and_corrupt_after_marker() {
    let dir = unique_dir("staging");
    let staging = dir.join(STAGING_DIR_NAME);
    fs::create_dir_all(&staging).expect("create staging");
    fs::write(staging.join("partial.bin"), b"crash").expect("write partial");

    // Crash before enrollment_commit.marker => Unenrolled + leftover staging cleaned.
    assert_eq!(
        load_agent_enrollment_state(&dir),
        AgentEnrollmentState::Unenrolled
    );
    assert!(!staging.exists());

    let owner_pub = common::owner_pubkey_from_seed(OWNER_SEED);
    let now_us = common::now_unix_us();
    let window = CertValidityWindow::new(now_us - 60_000_000, now_us + 60_000_000).expect("win");
    let meta = EnrolledAgentMetadata {
        tenant_id: TENANT_ID,
        device_id: DEVICE_ID,
        store_name: "Warung Irisan 3".to_owned(),
        default_actor_id: CASHIER_ID,
        supervisor_actor_ids: vec![OWNER_ID],
        tier_policy: VaultTierPolicy::Standard,
        owner_pub_hex: encode_hex(&owner_pub),
        display_name: "Siti Kasir".to_owned(),
        role_label: "Kasir".to_owned(),
    };

    common::stage_bundle_for_test(&dir, meta.clone(), &OWNER_SEED, window).expect("commit staging");
    assert_eq!(
        load_agent_enrollment_state(&dir),
        AgentEnrollmentState::Enrolled(meta.clone())
    );

    // Re-enrollment while Enrolled must fail with AgentAlreadyEnrolled (409).
    let err = common::stage_bundle_for_test(&dir, meta, &OWNER_SEED, window).unwrap_err();
    assert_eq!(err, AgentError::AgentAlreadyEnrolled);

    // Missing artifact after marker => CorruptOrIncomplete (503).
    fs::remove_file(dir.join(MLDSA_SEED_BLOB_FILE)).expect("remove blob");
    assert_eq!(
        load_agent_enrollment_state(&dir),
        AgentEnrollmentState::CorruptOrIncomplete
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn offline_cert_anti_tamper_clock_rewind_and_owner_rotation() {
    let dir = unique_dir("cert_tamper");
    let owner_pub = common::owner_pubkey_from_seed(OWNER_SEED);
    let rotated_pub = common::owner_pubkey_from_seed([0x98; 32]);
    let now_us = common::now_unix_us();
    let window =
        CertValidityWindow::new(now_us - 3_600_000_000, now_us + 600_000_000).expect("window");

    let meta = EnrolledAgentMetadata {
        tenant_id: TENANT_ID,
        device_id: DEVICE_ID,
        store_name: "Warung Cert".to_owned(),
        default_actor_id: CASHIER_ID,
        supervisor_actor_ids: vec![OWNER_ID],
        tier_policy: VaultTierPolicy::Standard,
        owner_pub_hex: encode_hex(&owner_pub),
        display_name: "Budi".to_owned(),
        role_label: "Kasir".to_owned(),
    };
    common::stage_bundle_for_test(&dir, meta, &OWNER_SEED, window).expect("stage");

    // Manipulating cashier_profile.json must NOT extend cert validity.
    fs::write(
        dir.join(CASHIER_PROFILE_FILE),
        r#"{"display_name":"Budi","role_label":"Kasir","cert_not_after_us":999999999999999999}"#,
    )
    .expect("tamper profile");

    // Valid right now with trusted owner key.
    let ok = verify_local_cert_for_unlock(
        &dir,
        &TENANT_ID,
        &CASHIER_ID,
        &[owner_pub],
        now_us,
        Some(now_us),
    );
    assert_eq!(ok, Ok(window));

    // Rewinding wall_clock below last_local_occurred_at (> not_after) must still fail!
    let expired = verify_local_cert_for_unlock(
        &dir,
        &TENANT_ID,
        &CASHIER_ID,
        &[owner_pub],
        now_us,
        Some(window.not_after_micros() + 1),
    );
    assert_eq!(expired, Err(AgentError::CertExpiredOffline));

    // Rotated/unknown owner key not in synced roster => 409 OwnerKeyRosterSyncRequired.
    let rot_err = verify_local_cert_for_unlock(
        &dir,
        &TENANT_ID,
        &CASHIER_ID,
        &[rotated_pub],
        now_us,
        Some(now_us),
    );
    assert_eq!(rot_err, Err(AgentError::OwnerKeyRosterSyncRequired));

    // Corrupted CBOR cert bytes must fail closed.
    fs::write(dir.join(DEVICE_CERT_CBOR_FILE), b"\xff\xff").expect("corrupt cert");
    assert!(verify_local_cert_for_unlock(
        &dir,
        &TENANT_ID,
        &CASHIER_ID,
        &[owner_pub],
        now_us,
        None,
    )
    .is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn software_fallback_enforces_kdf_label_ram_and_rejects_high_value() {
    let (kdf, label) = validate_software_fallback_policy(
        ProtectionLevel::Software,
        VaultTierPolicy::Standard,
        1536,
        256,
    )
    .expect("software standard ok");
    assert_eq!(kdf, KdfParams::software_tier());
    assert_eq!(label, Some(SOFTWARE_PROTECTION_LABEL));

    let hv_err = validate_software_fallback_policy(
        ProtectionLevel::Software,
        VaultTierPolicy::HighValue,
        4096,
        2048,
    );
    assert_eq!(hv_err, Err(AgentError::SoftwareFallbackDisallowedHighValue));

    let ram_err = validate_software_fallback_policy(
        ProtectionLevel::Software,
        VaultTierPolicy::Standard,
        1024,
        128,
    );
    assert_eq!(
        ram_err,
        Err(AgentError::SoftwareFallbackDisallowedHighValue)
    );
}

#[tokio::test]
async fn mldsa_seed_blob_73b_and_step_up_supervisor_zero_hpp_v2() {
    let dir = unique_dir("stepup_mldsa");
    let device_id = DeviceId::from_bytes(DEVICE_ID);
    let secret_path = dir.join("device.secret");
    let mut entropy = OsEntropy::new();
    provision_secret(secret_path.clone(), &mut entropy).expect("secret");
    let secret_port = FileDeviceSecret::open(secret_path).expect("open secret");
    let sec = StaticSecurityAdapter::new(
        VaultPlatform::Linux,
        ProtectionLevel::Hardware,
        DevicePasscodeStatus::Enabled,
        Some(DeviceMemoryMib {
            total_mib: 4096,
            available_mib: 2048,
        }),
    );
    let dev_signer =
        atago_core::signer::SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0x31; 32]));
    let owner_pub = common::owner_pubkey_from_seed(OWNER_SEED);
    let mut cfg = EngineRuntimeConfig::new(
        "Warung StepUp V2",
        device_id,
        TENANT_ID,
        dir.join("pin_state.bin"),
        dir.join("vault_keyring_v2.bin"),
        dir.join("vault.db"),
    );
    cfg.worker_tick_millis = 20;
    cfg.trusted_owner_pub = Some(owner_pub);

    let engine = ClientEngineHandle::spawn_with_v2_options(
        cfg,
        secret_port,
        sec,
        dev_signer,
        OsEntropy::new(),
        SystemTimeSource::new(),
        VaultV2SpawnOptions {
            monotonic_clock: Some(Arc::new(OsMonotonicClock)),
            expected_kdf: Some(common::fast_test_kdf()),
            policy: None,
            presealed_mldsa_blob: None,
        },
    )
    .expect("spawn engine");

    let kdf = common::fast_test_kdf();
    let now_us = common::now_unix_us();
    let window = CertValidityWindow::new(now_us - 3_600_000_000, now_us + 86_400_000_000)
        .expect("cert window");

    // 1. Enroll Owner + Cashier (and verify ML-DSA-65 public key is non-zero).
    engine
        .dispatch(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
            owner_actor_id: V2ActorId(OWNER_ID),
            owner_pin: Zeroizing::new(common::TEST_OWNER_PIN.to_vec()),
            owner_ed25519_seed: Zeroizing::new(OWNER_SEED),
            kdf_params: kdf,
            tier_policy: VaultTierPolicy::Standard,
            requested_policy: RequestedPinPolicy::BackoffOnly,
        }))
        .await
        .expect("enroll owner");

    let (owner_cert, owner_sig, _) = common::sign_capability_cert(
        &OWNER_SEED,
        &TENANT_ID,
        &OWNER_ID,
        &[
            atago_client_engine::OWNER_HPP_CAPABILITY_ACTION,
            "approve",
            "sale",
        ],
        window.not_before_micros(),
        window.not_after_micros(),
    )
    .expect("owner cert");

    engine
        .dispatch(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ID),
            pin: Zeroizing::new(common::TEST_OWNER_PIN.to_vec()),
            cert_validity: window,
            proof: OwnerSessionProof::DirectOwnerKey {
                cert_cbor: owner_cert,
                owner_sig_ed25519: owner_sig,
                required_action: atago_client_engine::OWNER_HPP_CAPABILITY_ACTION.to_owned(),
            },
        }))
        .await
        .expect("unlock owner");

    let mldsa_pub = engine.device_mldsa65_public_key().await.expect("mldsa pub");
    assert!(mldsa_pub.iter().any(|b| *b != 0));

    engine
        .dispatch(Intent::EnrollCashierV2(EnrollCashierV2Request {
            cashier_actor_id: V2ActorId(CASHIER_ID),
            cashier_pin: Zeroizing::new(common::TEST_CASHIER_PIN.to_vec()),
            cashier_ed25519_seed: Zeroizing::new(CASHIER_SEED),
            kdf_params: kdf,
        }))
        .await
        .expect("enroll cashier");

    // Lock and unlock as Cashier (no Owner session!).
    engine
        .dispatch(Intent::LockShiftChange)
        .await
        .expect("lock");
    engine
        .dispatch(Intent::UnlockVaultV2(UnlockVaultV2Request {
            actor_id: V2ActorId(CASHIER_ID),
            pin: Zeroizing::new(common::TEST_CASHIER_PIN.to_vec()),
            cert_validity: window,
        }))
        .await
        .expect("unlock cashier");
    assert_eq!(
        engine.current_state().active_actor_id,
        Some(ActorId::from_bytes(CASHIER_ID))
    );

    // Seed one item so step-up price update has a target.
    let item_id = ItemId::from_bytes([0x88; 16]);
    engine
        .dispatch(Intent::UpsertCatalogItem {
            item_id,
            sku: Some("KOPI-1".to_owned()),
            item_name: Some("Kopi Hitam".to_owned()),
            selling_price_minor: Some(5_000),
            is_active: Some(true),
        })
        .await
        .expect("upsert item");

    // 2. Reject self-approval (APPROVER_SAME_AS_ACTOR).
    let same_err = engine
        .dispatch_step_up_with_pin_v2(StepUpWithPinV2Request {
            approver_actor_id: Some(ActorId::from_bytes(CASHIER_ID)),
            pin: Zeroizing::new(common::TEST_CASHIER_PIN.to_vec()),
            allow_owner_fallback: false,
            allowed_supervisor_actor_ids: None,
            action: StepUpV2Action::UpdateCatalogPrice {
                item_id,
                selling_price_minor: Some(6_000),
                is_active: Some(true),
            },
        })
        .await
        .unwrap_err();
    assert_eq!(same_err, ClientEngineError::ApproverSameAsActor);

    // 3. Reject when no cashier supervisor slot exists and allow_owner_fallback=false.
    let no_sup = engine
        .dispatch_step_up_with_pin_v2(StepUpWithPinV2Request {
            approver_actor_id: None,
            pin: Zeroizing::new(common::TEST_OWNER_PIN.to_vec()),
            allow_owner_fallback: false,
            allowed_supervisor_actor_ids: None,
            action: StepUpV2Action::UpdateCatalogPrice {
                item_id,
                selling_price_minor: Some(6_000),
                is_active: Some(true),
            },
        })
        .await
        .unwrap_err();
    assert_eq!(no_sup, ClientEngineError::SupervisorSlotNotEnrolled);

    // 4. Wrong supervisor PIN must drive PinAttemptStore v2 WrongPin.
    let wrong_pin = engine
        .dispatch_step_up_with_pin_v2(StepUpWithPinV2Request {
            approver_actor_id: Some(ActorId::from_bytes(OWNER_ID)),
            pin: Zeroizing::new(b"000000".to_vec()),
            allow_owner_fallback: true,
            allowed_supervisor_actor_ids: None,
            action: StepUpV2Action::UpdateCatalogPrice {
                item_id,
                selling_price_minor: Some(6_000),
                is_active: Some(true),
            },
        })
        .await
        .unwrap_err();
    assert!(matches!(
        wrong_pin,
        ClientEngineError::VaultV2(VaultV2Error::WrongPin { .. })
    ));

    // 5. Owner fallback succeeds while keeping session strictly Cashier (Zero-HPP).
    let st = engine
        .dispatch_step_up_with_pin_v2(StepUpWithPinV2Request {
            approver_actor_id: None,
            pin: Zeroizing::new(common::TEST_OWNER_PIN.to_vec()),
            allow_owner_fallback: true,
            allowed_supervisor_actor_ids: Some(vec![ActorId::from_bytes(OWNER_ID)]),
            action: StepUpV2Action::UpdateCatalogPrice {
                item_id,
                selling_price_minor: Some(6_000),
                is_active: Some(true),
            },
        })
        .await
        .expect("owner fallback step-up");
    assert_eq!(st.active_actor_id, Some(ActorId::from_bytes(CASHIER_ID)));

    // 6. Verify Cashier supervisor slot is prioritized over Owner slot when enrolled.
    engine
        .dispatch(Intent::EnrollCashierV2(EnrollCashierV2Request {
            cashier_actor_id: V2ActorId(SUP_CASHIER_ID),
            cashier_pin: Zeroizing::new(SUP_CASHIER_PIN.to_vec()),
            cashier_ed25519_seed: Zeroizing::new(SUP_CASHIER_SEED),
            kdf_params: kdf,
        }))
        .await
        .expect("enroll supervisor cashier");

    let st2 = engine
        .dispatch_step_up_with_pin_v2(StepUpWithPinV2Request {
            approver_actor_id: None,
            pin: Zeroizing::new(SUP_CASHIER_PIN.to_vec()),
            allow_owner_fallback: true,
            allowed_supervisor_actor_ids: Some(vec![
                ActorId::from_bytes(SUP_CASHIER_ID),
                ActorId::from_bytes(OWNER_ID),
            ]),
            action: StepUpV2Action::UpdateCatalogPrice {
                item_id,
                selling_price_minor: Some(6_500),
                is_active: Some(true),
            },
        })
        .await
        .expect("cashier supervisor step-up prioritized");
    assert_eq!(st2.active_actor_id, Some(ActorId::from_bytes(CASHIER_ID)));

    // 7. MldsaSeedBlob 73-byte seal/load round-trip matches expected ML-DSA-65 public key.
    let expected_seed = [0x42; MLDSA65_SEED_LEN];
    let expected_pub = SoftwareMldsa65DeviceSigner::new(device_id, Zeroizing::new(expected_seed))
        .expect("mldsa signer")
        .public_key_bytes();
    let sealed = seal_mldsa_seed(
        &expected_seed,
        &[0xAB; VAULT_DEK_LEN],
        &device_id,
        &mut entropy,
    )
    .expect("seal");
    assert_eq!(sealed.as_bytes().len(), 73);
    fs::write(dir.join(MLDSA_SEED_BLOB_FILE), sealed.as_bytes()).expect("write blob");
    let loaded = load_mldsa_seed_blob(&dir).expect("load blob");
    assert_eq!(loaded, sealed);
    let reopened = atago_core::mldsa_blob::open_mldsa_seed(
        loaded.as_bytes(),
        &[0xAB; VAULT_DEK_LEN],
        &device_id,
    )
    .expect("open blob");
    let actual_pub = SoftwareMldsa65DeviceSigner::new(device_id, reopened)
        .expect("reopened signer")
        .public_key_bytes();
    assert_eq!(actual_pub, expected_pub);

    engine.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

const PLAIN_CASHIER_B_ID: [u8; 16] = [0x29; 16];
const PLAIN_CASHIER_B_SEED: [u8; 32] = [0x3A; 32];
const PLAIN_CASHIER_B_PIN: &[u8] = b"741852";

#[tokio::test]
async fn default_supervisor_skips_ordinary_cashiers_using_enrollment_metadata() {
    let dir = unique_dir("skip_plain_cashier");
    let device_id = DeviceId::from_bytes(DEVICE_ID);
    let secret_path = dir.join("device.secret");
    let mut entropy = OsEntropy::new();
    provision_secret(secret_path.clone(), &mut entropy).expect("secret");
    let secret_port = FileDeviceSecret::open(secret_path).expect("open secret");
    let sec = StaticSecurityAdapter::new(
        VaultPlatform::Linux,
        ProtectionLevel::Hardware,
        DevicePasscodeStatus::Enabled,
        Some(DeviceMemoryMib {
            total_mib: 4096,
            available_mib: 2048,
        }),
    );
    let dev_signer =
        atago_core::signer::SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0x31; 32]));
    let owner_pub = common::owner_pubkey_from_seed(OWNER_SEED);
    let mut cfg = EngineRuntimeConfig::new(
        "Warung Skip Plain",
        device_id,
        TENANT_ID,
        dir.join("pin_state.bin"),
        dir.join("vault_keyring_v2.bin"),
        dir.join("vault.db"),
    );
    cfg.worker_tick_millis = 20;
    cfg.trusted_owner_pub = Some(owner_pub);
    let kdf = common::fast_test_kdf();
    let engine = ClientEngineHandle::spawn_with_v2_options(
        cfg,
        secret_port,
        sec,
        dev_signer,
        OsEntropy::new(),
        SystemTimeSource::new(),
        VaultV2SpawnOptions {
            monotonic_clock: Some(Arc::new(OsMonotonicClock)),
            expected_kdf: Some(kdf),
            policy: None,
            presealed_mldsa_blob: None,
        },
    )
    .expect("spawn");

    let now_us = common::now_unix_us();
    let window = CertValidityWindow::new(now_us - 3_600_000_000, now_us + 86_400_000_000)
        .expect("cert window");
    let (owner_cert, owner_sig, _) = common::sign_capability_cert(
        &OWNER_SEED,
        &TENANT_ID,
        &OWNER_ID,
        &[
            atago_client_engine::OWNER_HPP_CAPABILITY_ACTION,
            "approve",
            "sale",
        ],
        window.not_before_micros(),
        window.not_after_micros(),
    )
    .expect("owner cert");

    engine
        .dispatch(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
            owner_actor_id: V2ActorId(OWNER_ID),
            owner_pin: Zeroizing::new(common::TEST_OWNER_PIN.to_vec()),
            owner_ed25519_seed: Zeroizing::new(OWNER_SEED),
            kdf_params: kdf,
            tier_policy: VaultTierPolicy::Standard,
            requested_policy: RequestedPinPolicy::BackoffOnly,
        }))
        .await
        .expect("enroll owner");
    engine
        .dispatch(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ID),
            pin: Zeroizing::new(common::TEST_OWNER_PIN.to_vec()),
            cert_validity: window,
            proof: OwnerSessionProof::DirectOwnerKey {
                cert_cbor: owner_cert,
                owner_sig_ed25519: owner_sig,
                required_action: atago_client_engine::OWNER_HPP_CAPABILITY_ACTION.to_owned(),
            },
        }))
        .await
        .expect("unlock owner");

    // Enroll 2 ordinary cashiers (A and B) + 1 designated supervisor cashier (C).
    for (id, pin, seed) in [
        (CASHIER_ID, common::TEST_CASHIER_PIN, CASHIER_SEED),
        (
            PLAIN_CASHIER_B_ID,
            PLAIN_CASHIER_B_PIN,
            PLAIN_CASHIER_B_SEED,
        ),
        (SUP_CASHIER_ID, SUP_CASHIER_PIN, SUP_CASHIER_SEED),
    ] {
        engine
            .dispatch(Intent::EnrollCashierV2(EnrollCashierV2Request {
                cashier_actor_id: V2ActorId(id),
                cashier_pin: Zeroizing::new(pin.to_vec()),
                cashier_ed25519_seed: Zeroizing::new(seed),
                kdf_params: kdf,
            }))
            .await
            .expect("enroll cashier");
    }

    engine
        .dispatch(Intent::LockShiftChange)
        .await
        .expect("lock");
    engine
        .dispatch(Intent::UnlockVaultV2(UnlockVaultV2Request {
            actor_id: V2ActorId(CASHIER_ID),
            pin: Zeroizing::new(common::TEST_CASHIER_PIN.to_vec()),
            cert_validity: window,
        }))
        .await
        .expect("unlock cashier A");

    let item_id = ItemId::from_bytes([0x89; 16]);
    engine
        .dispatch(Intent::UpsertCatalogItem {
            item_id,
            sku: Some("TEH-1".to_owned()),
            item_name: Some("Teh Botol".to_owned()),
            selling_price_minor: Some(4_000),
            is_active: Some(true),
        })
        .await
        .expect("upsert item");

    // 1) With allowed_supervisors = [OWNER_ID], ordinary Cashier B is skipped -> B's PIN fails.
    let err_b = engine
        .dispatch_step_up_with_pin_v2(StepUpWithPinV2Request {
            approver_actor_id: None,
            pin: Zeroizing::new(PLAIN_CASHIER_B_PIN.to_vec()),
            allow_owner_fallback: true,
            allowed_supervisor_actor_ids: Some(vec![ActorId::from_bytes(OWNER_ID)]),
            action: StepUpV2Action::UpdateCatalogPrice {
                item_id,
                selling_price_minor: Some(4_500),
                is_active: Some(true),
            },
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err_b,
        ClientEngineError::VaultV2(VaultV2Error::WrongPin { .. })
    ));

    // Owner fallback PIN succeeds when ordinary Cashier B is excluded.
    let st_owner = engine
        .dispatch_step_up_with_pin_v2(StepUpWithPinV2Request {
            approver_actor_id: None,
            pin: Zeroizing::new(common::TEST_OWNER_PIN.to_vec()),
            allow_owner_fallback: true,
            allowed_supervisor_actor_ids: Some(vec![ActorId::from_bytes(OWNER_ID)]),
            action: StepUpV2Action::UpdateCatalogPrice {
                item_id,
                selling_price_minor: Some(4_500),
                is_active: Some(true),
            },
        })
        .await
        .expect("owner fallback succeeds");
    assert_eq!(
        st_owner.active_actor_id,
        Some(ActorId::from_bytes(CASHIER_ID))
    );

    // 2) With allowed_supervisors = [SUP_CASHIER_ID, OWNER_ID], ordinary Cashier B is still skipped
    //    while designated supervisor Cashier C is selected.
    let err_b2 = engine
        .dispatch_step_up_with_pin_v2(StepUpWithPinV2Request {
            approver_actor_id: None,
            pin: Zeroizing::new(PLAIN_CASHIER_B_PIN.to_vec()),
            allow_owner_fallback: true,
            allowed_supervisor_actor_ids: Some(vec![
                ActorId::from_bytes(SUP_CASHIER_ID),
                ActorId::from_bytes(OWNER_ID),
            ]),
            action: StepUpV2Action::UpdateCatalogPrice {
                item_id,
                selling_price_minor: Some(5_000),
                is_active: Some(true),
            },
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err_b2,
        ClientEngineError::VaultV2(VaultV2Error::WrongPin { .. })
    ));

    let st_sup = engine
        .dispatch_step_up_with_pin_v2(StepUpWithPinV2Request {
            approver_actor_id: None,
            pin: Zeroizing::new(SUP_CASHIER_PIN.to_vec()),
            allow_owner_fallback: true,
            allowed_supervisor_actor_ids: Some(vec![
                ActorId::from_bytes(SUP_CASHIER_ID),
                ActorId::from_bytes(OWNER_ID),
            ]),
            action: StepUpV2Action::UpdateCatalogPrice {
                item_id,
                selling_price_minor: Some(5_000),
                is_active: Some(true),
            },
        })
        .await
        .expect("designated supervisor cashier succeeds");
    assert_eq!(
        st_sup.active_actor_id,
        Some(ActorId::from_bytes(CASHIER_ID))
    );

    engine.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

async fn send_loopback_tls13(
    addr: std::net::SocketAddr,
    ca_path: &std::path::Path,
    raw_http: String,
) -> (u16, String, String) {
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio_openssl::SslStream;

    let mut builder = SslConnector::builder(SslMethod::tls_client()).expect("ssl builder");
    builder.set_ca_file(ca_path).expect("ca file");
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .expect("min tls1.3");
    builder.set_verify(SslVerifyMode::PEER);
    let ssl = builder
        .build()
        .configure()
        .expect("cfg")
        .into_ssl("127.0.0.1")
        .expect("into_ssl");
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let mut tls = SslStream::new(ssl, tcp).expect("ssl stream");
    std::pin::Pin::new(&mut tls)
        .connect()
        .await
        .expect("tls connect");
    tls.write_all(raw_http.as_bytes()).await.expect("write");
    tls.flush().await.expect("flush");
    let mut resp = Vec::new();
    tls.read_to_end(&mut resp).await.expect("read");
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("http split");
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("status");
    (status, head.to_owned(), body.to_owned())
}

fn extract_real_dek_main(
    state_dir: &std::path::Path,
    secret_port: &FileDeviceSecret,
    kdf: KdfParams,
) -> [u8; VAULT_DEK_LEN] {
    use atago_core::vault_v2::consts::{OWNER_BUNDLE_PLAINTEXT_LEN, WIPE_THRESHOLD_HIGH_VALUE};
    use atago_core::vault_v2::error::{ClockError, DestroyError};
    use atago_core::vault_v2::pin_gate::PinGate;
    use atago_core::vault_v2::pin_policy::resolve_policy;
    use atago_core::vault_v2::ports::{
        AnchoredServerTimePort, DeviceSecretDestroyPort, MonotonicClockPort, NoRecoveryRegistered,
    };
    use atago_core::vault_v2::recovery_ops::{
        unlock_into_with_recovery, RecoveryGateOutcome, RecoveryUnlockPorts, RecoveryUnlockRequest,
    };
    use atago_core::vault_v2::types::{
        DestroyOutcome, DeviceId as V2DeviceId, TenantId as V2TenantId,
    };
    use atago_vault_store::vault_recovery_store::{FileRecoveryStore, FileWipeStateStore};
    use atago_vault_store::vault_v2_store::{FileKeyringV2Store, FilePinStateStoreV2};

    struct TestClock;
    impl MonotonicClockPort for TestClock {
        fn now_mono_ms(&self) -> Result<u64, ClockError> {
            Ok(1_000)
        }
    }
    struct NoServerTime;
    impl AnchoredServerTimePort for NoServerTime {
        fn anchored_server_now_micros(&self) -> Option<i64> {
            None
        }
    }
    struct NoDestroy;
    impl DeviceSecretDestroyPort for NoDestroy {
        fn destroy_device_secret(&mut self) -> Result<DestroyOutcome, DestroyError> {
            let _ = WIPE_THRESHOLD_HIGH_VALUE;
            Ok(DestroyOutcome::Destroyed)
        }
    }

    let policy = resolve_policy(
        VaultTierPolicy::Standard,
        RequestedPinPolicy::BackoffOnly,
        &NoRecoveryRegistered,
    )
    .expect("policy");
    let gate = PinGate::new(VaultTierPolicy::Standard, policy, kdf);
    let mut kr = FileKeyringV2Store::new(state_dir);
    let mut ps = FilePinStateStoreV2::new(state_dir);
    let rec = FileRecoveryStore::new(state_dir);
    let mut ws = FileWipeStateStore::new(state_dir);
    let clock = TestClock;
    let stime = NoServerTime;
    let mut destroyer = NoDestroy;
    let mut ports = RecoveryUnlockPorts {
        secret_port,
        clock_port: &clock,
        server_time_port: &stime,
        keyring_store: &mut kr,
        pin_state_store: &mut ps,
        destroy_port: &mut destroyer,
        wipe_state_store: &mut ws,
        recovery: &rec,
    };
    let req = RecoveryUnlockRequest {
        tenant_id: V2TenantId(TENANT_ID),
        device_id: V2DeviceId(DEVICE_ID),
        actor_id: V2ActorId(OWNER_ID),
        pin: common::TEST_OWNER_PIN,
        has_v1_blob: false,
    };
    let mut dst = Zeroizing::new(vec![0u8; OWNER_BUNDLE_PLAINTEXT_LEN]);
    let outcome = unlock_into_with_recovery(&gate, &req, &mut dst, &mut ports).expect("unlock");
    assert!(matches!(outcome, RecoveryGateOutcome::Unlocked { .. }));
    let mut dek = [0u8; VAULT_DEK_LEN];
    dek.copy_from_slice(dst.get(..VAULT_DEK_LEN).expect("dek slice"));
    dek
}

#[tokio::test]
async fn agent_http_checkout_with_presealed_mldsa_blob_admits_production() {
    use atago_agent::{
        AgentConfig, LocalBindMode, LoopbackAgentServer, PosPeripheralHal, PosPrinterTarget,
        VirtualPinPrompter,
    };
    use atago_core::actor_record::{ActorRecord, ActorStatus};
    use atago_core::admit::{admit, AdmitInput};
    use atago_core::admit_profile::AdmitProfile;
    use atago_core::admit_stages::{DeviceStageInput, ShapeInput};
    use atago_core::admit_stages_authorize::AuthorizeInput;
    use atago_core::admit_stages_decide::DecideInput;
    use atago_core::capability_check::CertificateInput;
    use atago_core::cbor::{decode_deterministic, CborValue};
    use atago_core::clock_drift_check::{AdmissionMode, OfflinePolicy};
    use atago_core::constants::{
        KEY_APPROVER_ACTOR_ID, KEY_DEVICE_ID, KEY_DEVICE_PREV_HASH, KEY_EVENT_ID, KEY_OCCURRED_AT,
        KEY_PAYLOAD, KEY_SIG_ACTOR_ED25519, KEY_SIG_APPROVER_ED25519, KEY_SIG_ED25519,
        KEY_SIG_MLDSA65,
    };
    use atago_core::decision::Decision;
    use atago_core::device_record::{DeviceRecord, DeviceStatus};
    use atago_core::envelope::RawEnvelope;
    use atago_core::ids::Hash32;

    let dir = unique_dir("e2e_admit_prod");
    let state_dir = dir.join("state");
    fs::create_dir_all(&state_dir).expect("create state dir");
    let device_id = DeviceId::from_bytes(DEVICE_ID);
    let dev_seed = [0x31u8; 32];
    let owner_pub = common::owner_pubkey_from_seed(OWNER_SEED);
    let dev_pub = common::owner_pubkey_from_seed(dev_seed);
    let cashier_pub = common::owner_pubkey_from_seed(CASHIER_SEED);
    let kdf = common::fast_test_kdf();

    let secret_path = dir.join("device.secret");
    let mut entropy = OsEntropy::new();
    provision_secret(secret_path.clone(), &mut entropy).expect("secret");
    let secret_port = FileDeviceSecret::open(secret_path.clone()).expect("open secret");
    let sec = StaticSecurityAdapter::new(
        VaultPlatform::Linux,
        ProtectionLevel::Hardware,
        DevicePasscodeStatus::Enabled,
        Some(DeviceMemoryMib {
            total_mib: 4096,
            available_mib: 2048,
        }),
    );

    // 1. Provision V2 keyring (Owner + Cashier) and commit enrollment artifacts.
    let mut cfg = EngineRuntimeConfig::new(
        "Warung Admit Prod",
        device_id,
        TENANT_ID,
        state_dir.join("pin_state.bin"),
        state_dir.join("vault_keyring_v2.bin"),
        state_dir.join("vault.db"),
    );
    cfg.worker_tick_millis = 20;
    cfg.trusted_owner_pub = Some(owner_pub);
    let bootstrap_engine = ClientEngineHandle::spawn_with_v2_options(
        cfg.clone(),
        FileDeviceSecret::open(secret_path.clone()).expect("open secret"),
        sec,
        atago_core::signer::SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new(dev_seed)),
        OsEntropy::new(),
        SystemTimeSource::new(),
        VaultV2SpawnOptions {
            monotonic_clock: Some(Arc::new(OsMonotonicClock)),
            expected_kdf: Some(kdf),
            policy: None,
            presealed_mldsa_blob: None,
        },
    )
    .expect("bootstrap spawn");
    let _window = common::enroll_owner_and_cashier_v2(
        &bootstrap_engine,
        &state_dir,
        TENANT_ID,
        device_id,
        "Warung Admit Prod",
        OWNER_ID,
        OWNER_SEED,
        CASHIER_ID,
        CASHIER_SEED,
    )
    .await
    .expect("enroll v2");
    bootstrap_engine.shutdown().await;

    // 2. Seal a known 32-byte ML-DSA-65 seed under the REAL DEK_main and write mldsa_seed.blob.
    let real_dek_main = extract_real_dek_main(&state_dir, &secret_port, kdf);
    let mldsa_seed = [0x5Au8; MLDSA65_SEED_LEN];
    let expected_mldsa_pub =
        SoftwareMldsa65DeviceSigner::new(device_id, Zeroizing::new(mldsa_seed))
            .expect("mldsa signer")
            .public_key_bytes();
    let sealed_blob =
        seal_mldsa_seed(&mldsa_seed, &real_dek_main, &device_id, &mut entropy).expect("seal mldsa");
    assert_eq!(sealed_blob.as_bytes().len(), 73);
    fs::write(state_dir.join(MLDSA_SEED_BLOB_FILE), sealed_blob.as_bytes()).expect("write blob");
    let loaded_blob = load_mldsa_seed_blob(&state_dir).expect("load blob");

    // 3. Spawn fresh engine with presealed_mldsa_blob and start LoopbackAgentServer.
    let engine = ClientEngineHandle::spawn_with_v2_options(
        cfg,
        FileDeviceSecret::open(secret_path).expect("open secret"),
        sec,
        atago_core::signer::SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new(dev_seed)),
        OsEntropy::new(),
        SystemTimeSource::new(),
        VaultV2SpawnOptions {
            monotonic_clock: Some(Arc::new(OsMonotonicClock)),
            expected_kdf: Some(kdf),
            policy: None,
            presealed_mldsa_blob: Some(loaded_blob),
        },
    )
    .expect("spawn with presealed blob");
    let hal = PosPeripheralHal::new(PosPrinterTarget::VirtualBuffer(Default::default()), 1000);
    let server = LoopbackAgentServer::start(
        AgentConfig {
            bind_mode: LocalBindMode::LoopbackOnly { port: 0 },
            allowed_origins: Vec::new(),
            static_ui_dir: dir.join("ui"),
            ui_release_pubkey_ed25519: [0u8; 32],
            state_dir: state_dir.clone(),
            peripheral_timeout_ms: 1000,
        },
        engine.clone(),
        VirtualPinPrompter::with_pin(common::TEST_CASHIER_PIN),
        hal,
    )
    .await
    .expect("start server");

    let addr = server.local_addr();
    let host = format!("127.0.0.1:{}", addr.port());
    let origin = format!("https://{host}");
    let ca_path = server.tls_bundle().root_ca_cert_path.clone();
    let pair_token = server.pairing_token().to_owned();

    let (st_pair, head_pair, _) = send_loopback_tls13(
        addr,
        &ca_path,
        format!(
            "POST /api/v1/session/pair HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nX-Atago-Pairing-Token: {pair_token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(st_pair, 200);
    let cookie = head_pair
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|l| l.split_once(':'))
        .and_then(|(_, v)| v.trim().split(';').next())
        .expect("cookie")
        .trim()
        .to_owned();

    let post = |path: &str, body: &str| {
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nCookie: {cookie}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        send_loopback_tls13(addr, &ca_path, req)
    };
    assert_eq!(post("/api/v1/vault/unlock", "{}").await.0, 200);
    assert_eq!(
        engine.device_mldsa65_public_key().await.expect("pub"),
        expected_mldsa_pub
    );
    let upsert_body = r#"{"item_id":"aa112233445566778899aabbccddeeff","sku":"MIE-1","item_name":"Mie Instan","selling_price_minor":3500,"is_active":true}"#;
    assert_eq!(post("/api/v1/catalog/upsert", upsert_body).await.0, 200);
    assert_eq!(
        post(
            "/api/v1/cart/add",
            r#"{"barcode":"MIE-1","qty_scaled":10000}"#
        )
        .await
        .0,
        200
    );
    let (st_chk, _, body_chk) = post(
        "/api/v1/checkout",
        r#"{"client_intent_id":"90909090909090909090909090909090","cash_received_minor":5000,"print_receipt":false,"open_drawer":false}"#,
    )
    .await;
    assert_eq!(st_chk, 200, "checkout failed: {body_chk}");
    server.shutdown().await;
    engine.shutdown().await;

    // 4. Read the recorded catalog_item_upsert event (first event, prev_hash = ZERO) via
    //    public GuardedDb::open and verify it passes atago_core::admit() under Production!
    struct TestDekSession {
        dek: [u8; VAULT_DEK_LEN],
    }
    impl atago_core::vault_unlock::VaultSessionPort for TestDekSession {
        fn with_dek<R>(
            &mut self,
            _now: atago_core::idle_lock::MonotonicMicros,
            f: impl FnOnce(&[u8; VAULT_DEK_LEN]) -> R,
        ) -> Result<R, atago_core::error::DomainError> {
            Ok(f(&self.dek))
        }
        fn state(
            &mut self,
            _now: atago_core::idle_lock::MonotonicMicros,
        ) -> atago_core::idle_lock::LockState {
            atago_core::idle_lock::LockState::Unlocked
        }
        fn require_unlocked(
            &mut self,
            _now: atago_core::idle_lock::MonotonicMicros,
        ) -> Result<(), atago_core::error::DomainError> {
            Ok(())
        }
        fn touch(
            &mut self,
            _now: atago_core::idle_lock::MonotonicMicros,
        ) -> Result<(), atago_core::error::DomainError> {
            Ok(())
        }
        fn lock_on_shift_change(&mut self) {}
        fn take_key_wipe_request(&mut self) -> bool {
            false
        }
    }
    let mut sess = TestDekSession { dek: real_dek_main };
    let dummy_actor = atago_core::signer::SoftwareEd25519ActorSigner::new(
        ActorId::from_bytes(CASHIER_ID),
        Zeroizing::new(CASHIER_SEED),
    );
    let dummy_mldsa = SoftwareMldsa65DeviceSigner::new(device_id, Zeroizing::new(mldsa_seed))
        .expect("dummy mldsa");
    let guard = atago_vault_sql::guarded::GuardedDb::open(
        &state_dir.join("vault.db"),
        &mut sess,
        device_id,
        dummy_actor,
        dummy_mldsa,
        atago_core::idle_lock::MonotonicMicros(1),
    )
    .expect("open guarded vault.db");
    let pending = guard.list_pending_envelopes(10).expect("list pending");
    assert!(pending.len() >= 2, "expected upsert + sale events");
    let first_cbor = &pending.first().expect("first envelope").envelope_cbor;
    let CborValue::Map(entries) = decode_deterministic(first_cbor).expect("decode env") else {
        panic!("envelope must be CBOR map");
    };
    let get_bytes = |key: &str| -> &[u8] {
        entries
            .iter()
            .find(|(k, _)| *k == key)
            .and_then(|(_, v)| match v {
                CborValue::Bytes(b) => Some(*b),
                _ => None,
            })
            .expect("missing bytes field")
    };
    let sig_mldsa = get_bytes(KEY_SIG_MLDSA65);
    assert!(
        sig_mldsa.iter().any(|b| *b != 0),
        "sig_mldsa65 must be non-zero"
    );
    let occurred_at = entries
        .iter()
        .find(|(k, _)| *k == KEY_OCCURRED_AT)
        .and_then(|(_, v)| match v {
            CborValue::Uint(u) => i64::try_from(*u).ok(),
            _ => None,
        })
        .expect("occurred_at");
    let payload_bytes = get_bytes(KEY_PAYLOAD);
    let cert_cbor = fs::read(state_dir.join(atago_agent::agent_state::DEVICE_CERT_CBOR_FILE))
        .expect("read cert");
    let cert_sig_vec =
        fs::read(state_dir.join(atago_agent::agent_state::DEVICE_CERT_SIG_FILE)).expect("read sig");
    let cert_sig: [u8; 64] = cert_sig_vec.as_slice().try_into().expect("64-byte sig");
    let registry = atago_client_engine::pos_type_registry().expect("registry");
    let device_record = DeviceRecord {
        device_id,
        status: DeviceStatus::Active,
        ed25519_pub: dev_pub,
        mldsa65_pub: expected_mldsa_pub,
    };
    let actor_record = ActorRecord {
        actor_id: ActorId::from_bytes(CASHIER_ID),
        ed25519_pub: cashier_pub,
        status: ActorStatus::Active,
    };
    let offline_policy = OfflinePolicy::new(
        atago_core::constants::DEFAULT_OFFLINE_NORMAL_AGE_MICROS,
        atago_core::constants::DEFAULT_ROLLBACK_TOLERANCE_MICROS,
    )
    .expect("offline policy");
    let input = AdmitInput {
        profile: AdmitProfile::Production,
        shape: ShapeInput {
            envelope: RawEnvelope {
                event_id: get_bytes(KEY_EVENT_ID),
                device_id: get_bytes(KEY_DEVICE_ID),
                device_prev_hash: get_bytes(KEY_DEVICE_PREV_HASH),
                sig_ed25519: get_bytes(KEY_SIG_ED25519),
                sig_mldsa65: sig_mldsa,
                sig_actor_ed25519: get_bytes(KEY_SIG_ACTOR_ED25519),
                sig_approver_ed25519: entries
                    .iter()
                    .find(|(k, _)| *k == KEY_SIG_APPROVER_ED25519)
                    .and_then(|(_, v)| match v {
                        CborValue::Bytes(b) => Some(*b),
                        _ => None,
                    }),
                approver_actor_id: entries
                    .iter()
                    .find(|(k, _)| *k == KEY_APPROVER_ACTOR_ID)
                    .and_then(|(_, v)| match v {
                        CborValue::Bytes(b) => Some(*b),
                        _ => None,
                    }),
            },
            payload: payload_bytes,
            occurred_at_micros: occurred_at,
            registry: &registry,
        },
        device: DeviceStageInput {
            device_record: Some(&device_record),
            actor_record: Some(&actor_record),
            device_head: &Hash32::ZERO,
        },
        authorize: AuthorizeInput {
            tenant_id: &TENANT_ID,
            owner_pub: &owner_pub,
            clock_now_micros: occurred_at + 10_000,
            offline_policy,
            admission_mode: AdmissionMode::Initial {
                prev_device_occurred_at: None,
            },
            actor_cert: Some(CertificateInput {
                bytes: &cert_cbor,
                owner_sig: &cert_sig,
                revoked: false,
            }),
            approver: None,
        },
        decide: DecideInput {
            parent_evidence: None,
        },
    };
    let decision = admit(&input);
    assert_eq!(decision, Decision::AdmitLedger);

    let _ = fs::remove_dir_all(&dir);
}
