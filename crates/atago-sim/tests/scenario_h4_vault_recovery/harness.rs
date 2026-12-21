//! Shared deterministic harness for `scenario_h4_vault_recovery`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use atago_client_engine::engine_core::DispatchOutput;
use atago_client_engine::{
    BeginTenderSagaRequest, ClientEngineCore, ClientEngineError, EnabledCapabilities, EngineEvent,
    EngineRuntimeConfig, EnrollCashierV2Request, EnrollOwnerV2Request, Intent,
    StandaloneEdcSlipInput, TimeSource, UnlockOwnerVaultV2Request, OWNER_HPP_CAPABILITY_ACTION,
};
use atago_core::argon2id::KdfParams;
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::{CertValidityWindow, OfflinePolicy};
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, ED25519_SEED_LEN, KDF_SECRET_LEN,
    KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA, KEY_TENANT_ID,
    VAULT_DEK_LEN,
};
use atago_core::error::DomainError;
use atago_core::ids::{DeviceId, ItemId};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::sale_pricing::{RoundingDirection, TaxMode};
use atago_core::sale_v2::PriceBookCode;
use atago_core::signer::SoftwareEd25519DeviceSigner;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform, VaultTierPolicy,
};
use atago_core::vault_v2::aad::build_slot_aad;
use atago_core::vault_v2::error::{ClockError, DestroyError};
use atago_core::vault_v2::kek::{open_bundle_into, OpenBundleRequest};
use atago_core::vault_v2::keyring_codec::decode_keyring;
use atago_core::vault_v2::pin_policy::RequestedPinPolicy;
use atago_core::vault_v2::ports::{
    DeviceSecretDestroyPort, KeyringV2StorePort, MonotonicClockPort,
};
use atago_core::vault_v2::recovery_ops::{register_recovery_bundle, RegisterRecoveryRequest};
use atago_core::vault_v2::types::{
    ActorId as V2ActorId, DestroyOutcome, DeviceId as V2DeviceId, TenantId as V2TenantId,
};
use atago_core::vault_v2::vault_recovery::RecoveryBundle;
use atago_vault_store::vault_recovery_store::FileRecoveryStore;
use atago_vault_store::vault_v2_store::FileKeyringV2Store;
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

pub const TENANT_ID: [u8; 16] = [0x22; 16];
pub const DEVICE_BYTES: [u8; 16] = [0x11; 16];
pub const LOCATION_ID: [u8; 16] = [0x33; 16];
pub const OWNER_ACTOR_BYTES: [u8; 16] = [0xA1; 16];
pub const CASHIER_ACTOR_BYTES: [u8; 16] = [0xB2; 16];
pub const OWNER_SEED: [u8; 32] = [0x77; 32];
pub const CASHIER_SEED: [u8; 32] = [0x88; 32];
pub const DEVICE_SECRET: [u8; KDF_SECRET_LEN] = [0x55; KDF_SECRET_LEN];
pub const RECOVERY_SECRET: [u8; 32] = [0x44; 32];
pub const RECOVERY_NONCE: [u8; 24] = [0x33; 24];
pub const OWNER_PIN: &[u8] = b"123456";
pub const OWNER_NEW_PIN: &[u8] = b"246810";
pub const CASHIER_PIN: &[u8] = b"654321";
pub const BASE_UNIX_US: i64 = 1_700_000_000_000_000;

pub type SimResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
pub type SimEngine =
    ClientEngineCore<SimSecret, SimSecurity, SoftwareEd25519DeviceSigner, DetEntropy, SimTime>;

pub struct TempDir(pub PathBuf);
impl TempDir {
    pub fn new(prefix: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Copy)]
pub struct SimSecret(pub [u8; KDF_SECRET_LEN]);
impl DeviceSecretPort for SimSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new(self.0))
    }
}

#[derive(Clone, Copy)]
pub struct SimSecurity;
impl DeviceSecurityPort for SimSecurity {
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

pub struct DetEntropy(pub u8);
impl EntropyPort for DetEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        for (i, b) in out.iter_mut().enumerate() {
            *b = self.0.wrapping_add(u8::try_from(i % 251).unwrap_or(0));
        }
        self.0 = self.0.wrapping_add(17);
        Ok(())
    }
}

#[derive(Clone)]
pub struct SimTime {
    pub mono_us: Arc<AtomicU64>,
    pub unix_us: i64,
}
impl TimeSource for SimTime {
    fn now_monotonic_micros(&self) -> u64 {
        self.mono_us.load(Ordering::Relaxed)
    }
    fn now_unix_micros(&self) -> i64 {
        self.unix_us
    }
}

#[derive(Clone)]
pub struct FakeMonoClock(pub Arc<AtomicU64>);
impl MonotonicClockPort for FakeMonoClock {
    fn now_mono_ms(&self) -> Result<u64, ClockError> {
        Ok(self.0.load(Ordering::Relaxed))
    }
}

#[derive(Clone)]
pub struct SpyDestroyer(pub Arc<AtomicU64>);
impl DeviceSecretDestroyPort for SpyDestroyer {
    fn destroy_device_secret(&mut self) -> Result<DestroyOutcome, DestroyError> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(DestroyOutcome::Destroyed)
    }
}

pub fn fast_kdf() -> KdfParams {
    KdfParams::new(8, 1, 1).unwrap_or_else(|_| KdfParams::hardware_tier())
}

pub fn cert_window() -> SimResult<CertValidityWindow> {
    Ok(CertValidityWindow::new(
        1_600_000_000_000_000,
        1_900_000_000_000_000,
    )?)
}

pub fn owner_proof(actor_id: [u8; 16]) -> atago_client_engine::OwnerSessionProof {
    let cert_val = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&TENANT_ID)),
        (KEY_ACTOR_ID, CborValue::Bytes(&actor_id)),
        (
            KEY_ACTIONS,
            CborValue::TextList(vec![OWNER_HPP_CAPABILITY_ACTION]),
        ),
        (KEY_NOT_BEFORE, CborValue::Uint(1_600_000_000_000_000)),
        (KEY_NOT_AFTER, CborValue::Uint(1_900_000_000_000_000)),
    ]);
    let cert_cbor = encode(&cert_val).unwrap_or_default();
    let mut msg = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cert_cbor.len());
    msg.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    msg.extend_from_slice(&cert_cbor);
    let sig = SigningKey::from_bytes(&OWNER_SEED).sign(&msg).to_bytes();
    atago_client_engine::OwnerSessionProof::DirectOwnerKey {
        cert_cbor,
        owner_sig_ed25519: sig,
        required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
    }
}

pub fn build_engine(
    dir: &Path,
    mono_ms: Arc<AtomicU64>,
    unix_us: i64,
    offline_policy: OfflinePolicy,
    destroy_calls: Arc<AtomicU64>,
) -> SimResult<SimEngine> {
    let device_id = DeviceId::from_bytes(DEVICE_BYTES);
    let owner_pub = SigningKey::from_bytes(&OWNER_SEED)
        .verifying_key()
        .to_bytes();
    let cfg = EngineRuntimeConfig::new(
        "Warung Sim H4",
        device_id,
        TENANT_ID,
        dir.join("pin_state.bin"),
        dir.join("dek_blob.bin"),
        dir.join("vault.db"),
    )
    .with_trusted_owner_pub(owner_pub)
    .with_location_id(LOCATION_ID)
    .with_capabilities(EnabledCapabilities::default())
    .with_offline_policy(offline_policy);
    let core = ClientEngineCore::open(
        cfg,
        SimSecret(DEVICE_SECRET),
        SimSecurity,
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0x66; ED25519_SEED_LEN])),
        DetEntropy(9),
        SimTime {
            mono_us: Arc::new(AtomicU64::new(10_000_000)),
            unix_us,
        },
    )?;
    Ok(core
        .with_monotonic_clock(Arc::new(FakeMonoClock(mono_ms)))
        .with_device_secret_destroyer(Box::new(SpyDestroyer(destroy_calls)))
        .with_vault_v2_expected_kdf(fast_kdf()))
}

pub fn unwrap_dispatch(
    res: Result<DispatchOutput, (ClientEngineError, Vec<EngineEvent>)>,
) -> SimResult<DispatchOutput> {
    res.map_err(|(err, _)| Box::new(err) as Box<dyn std::error::Error>)
}

pub fn enroll_owner_and_unlock(
    engine: &mut SimEngine,
    tier: VaultTierPolicy,
    requested_policy: RequestedPinPolicy,
) -> SimResult {
    let _ = unwrap_dispatch(
        engine.dispatch_local(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
            owner_actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            owner_pin: Zeroizing::new(OWNER_PIN.to_vec()),
            owner_ed25519_seed: Zeroizing::new(OWNER_SEED),
            kdf_params: fast_kdf(),
            tier_policy: tier,
            requested_policy,
        })),
    )?;
    let _ = unwrap_dispatch(engine.dispatch_local(Intent::UnlockOwnerVaultV2(
        UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            pin: Zeroizing::new(OWNER_PIN.to_vec()),
            cert_validity: cert_window()?,
            proof: owner_proof(OWNER_ACTOR_BYTES),
        },
    )))?;
    Ok(())
}

pub fn enroll_cashier(engine: &mut SimEngine) -> SimResult {
    let _ = unwrap_dispatch(engine.dispatch_local(Intent::EnrollCashierV2(
        EnrollCashierV2Request {
            cashier_actor_id: V2ActorId(CASHIER_ACTOR_BYTES),
            cashier_pin: Zeroizing::new(CASHIER_PIN.to_vec()),
            cashier_ed25519_seed: Zeroizing::new(CASHIER_SEED),
            kdf_params: fast_kdf(),
        },
    )))?;
    Ok(())
}

pub fn extract_owner_deks(dir: &Path) -> SimResult<([u8; VAULT_DEK_LEN], [u8; VAULT_DEK_LEN])> {
    let kr_store = FileKeyringV2Store::new(dir);
    let raw = kr_store
        .load_bytes()
        .map_err(|e| format!("{e:?}"))?
        .ok_or("missing keyring")?;
    let kr = decode_keyring(&raw, &DEVICE_SECRET)?;
    let slot = kr
        .slots
        .iter()
        .find(|s| s.actor_id == V2ActorId(OWNER_ACTOR_BYTES))
        .ok_or("missing owner slot")?;
    let aad = build_slot_aad(
        V2TenantId(TENANT_ID),
        V2DeviceId(DEVICE_BYTES),
        slot.actor_id,
        slot.role,
    );
    let mut dst = Zeroizing::new([0u8; 96]);
    let ok = open_bundle_into(
        &OpenBundleRequest {
            pin: OWNER_PIN,
            device_secret: &DEVICE_SECRET,
            salt: &slot.salt,
            nonce: &slot.nonce,
            params: slot.kdf_params,
            aad: &aad,
            wrapped: &slot.wrapped_bundle,
        },
        &mut *dst,
    )?;
    if !ok {
        return Err("failed to open owner slot".into());
    }
    let (mut dek_main, mut dek_owner) = ([0u8; 32], [0u8; 32]);
    dek_main.copy_from_slice(&dst[0..32]);
    dek_owner.copy_from_slice(&dst[64..96]);
    Ok((dek_main, dek_owner))
}

pub fn register_recovery_for_dir(
    dir: &Path,
    dek_main: [u8; VAULT_DEK_LEN],
    dek_owner: [u8; VAULT_DEK_LEN],
) -> SimResult<Zeroizing<String>> {
    let mut rec_store = FileRecoveryStore::new(dir);
    let bundle = RecoveryBundle::new(dek_main, dek_owner, OWNER_SEED)?;
    let codes = register_recovery_bundle(
        &RegisterRecoveryRequest {
            tier: VaultTierPolicy::Standard,
            tenant_id: V2TenantId(TENANT_ID),
            device_id: V2DeviceId(DEVICE_BYTES),
            owner_actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            bundle: &bundle,
            recovery_secret: &RECOVERY_SECRET,
            nonce: &RECOVERY_NONCE,
        },
        &mut rec_store,
    )?;
    Ok(codes.code56)
}

pub fn format_grouped_lowercase_code(code56: &str) -> String {
    let mut out = String::from("  ");
    for (i, ch) in code56.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(ch.to_ascii_lowercase());
    }
    out.push_str(" \t");
    out
}

fn begin_and_capture_edc_saga(engine: &mut SimEngine) -> SimResult {
    let _ = unwrap_dispatch(engine.dispatch_local(Intent::BeginTenderSaga(Box::new(
        BeginTenderSagaRequest {
            saga_id: [0x5A; 16],
            order_label: "Saga H4".to_owned(),
            price_book_code: PriceBookCode::WalkIn,
            customer_id: None,
            tax_mode: TaxMode::Exclusive,
            service_charge_bps: 0,
            tax_bps: 0,
            manual_discount_minor: 0,
            rounding_direction: RoundingDirection::None,
            rounding_minor: 0,
            containers: Vec::new(),
            container_sales_minor: 0,
            container_deposit_minor: 0,
        },
    ))))?;
    let _ = unwrap_dispatch(engine.dispatch_local(Intent::CaptureStandaloneEdcLeg {
        amount_minor: 20_000,
        slip: StandaloneEdcSlipInput {
            card_kind: atago_client_engine::EcrCardKind::Debit,
            card_network: "GPN".to_owned(),
            approval_code: "APPR42".to_owned(),
            rrn: "123456789012".to_owned(),
            batch_no: Some("0001".to_owned()),
            trace_no: Some("0001".to_owned()),
        },
    }))?;
    Ok(())
}

pub fn seed_catalog_parked_and_edc_saga(engine: &mut SimEngine) -> SimResult {
    let item_id = ItemId::from_bytes([0x01; 16]);
    let _ = unwrap_dispatch(engine.dispatch_local(Intent::UpsertCatalogItem {
        item_id,
        sku: Some("SKU-H4".to_owned()),
        item_name: Some("Beras H4".to_owned()),
        selling_price_minor: Some(25_000),
        is_active: Some(true),
    }))?;
    let _ = unwrap_dispatch(engine.dispatch_local(Intent::AddCartItem {
        item_id,
        qty_scaled: 10_000,
    }))?;
    let _ = unwrap_dispatch(engine.dispatch_local(Intent::ParkActiveCart {
        label: Some("Tahan H4".to_owned()),
    }))?;
    let _ = unwrap_dispatch(engine.dispatch_local(Intent::AddCartItem {
        item_id,
        qty_scaled: 20_000,
    }))?;
    begin_and_capture_edc_saga(engine)
}
