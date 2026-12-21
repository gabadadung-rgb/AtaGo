//! Integration tests for `H5-eta2` `atago-ffi` PII side-channel adapter (`FfiPiiAdapter`).
//!
//! Verifies:
//! - Full lifecycle: upsert -> case-insensitive RAM search -> lock_and_zeroize -> empty RAM & `VaultLocked`.
//! - Server tombstone apply -> immediate removal from RAM, `Tombstoned` lookup, `PartyRefErased` on upsert.
//! - Owner-only erase frame generation: rejected for Cashier (`OwnerSessionRequired`), succeeds for Owner
//!   with fixed bucket `{256..=4096}` and keeps local data until server tombstone arrives.
//! - Redacted `Debug` and sanitized error messages (`0` sentinel PII leakage).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use atago_client_engine::{
    ClientEngineCore, ClientPiiTombstoneTrust, EngineRuntimeConfig, EnrollCashierV2Request,
    EnrollOwnerV2Request, Intent, OwnedPiiCert, OwnerSessionProof, SystemTimeSource, TimeSource,
    UnlockOwnerVaultV2Request, UnlockVaultV2Request, OWNER_HPP_CAPABILITY_ACTION,
};
use atago_core::argon2id::KdfParams;
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, ED25519_PUBKEY_LEN, ED25519_SEED_LEN,
    ED25519_SIG_LEN, KDF_MIN_M_COST_KIB, KDF_MIN_P_COST, KDF_MIN_T_COST, KEY_ACTIONS, KEY_ACTOR_ID,
    KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA, KEY_TENANT_ID, PII_ERASE_ACTION, UUID_LEN,
};
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId};
use atago_core::pii_envelope::{
    decode_envelope, encode_tombstone, envelope_hash, envelope_preimage, tombstone_preimage,
    unframe_envelope, PiiActor, PiiDevice, PiiServerKey, PiiTombstone, ServerKeyState,
    PII_BUCKET_SIZES,
};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::{
    sign_ed25519_with_seed, SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner,
};
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform, VaultTierPolicy,
};
use atago_core::vault_v2::pin_policy::RequestedPinPolicy;
use atago_core::vault_v2::types::ActorId as V2ActorId;
use atago_ffi::pii::{FfiPiiAdapter, FfiPiiError, FfiPiiLookup, FfiPiiUpsertInput};
use zeroize::Zeroizing;

struct TestSecret;
impl DeviceSecretPort for TestSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; 32]>, DomainError> {
        Ok(Zeroizing::new([0x5A; 32]))
    }
}

struct TestSecurity;
impl DeviceSecurityPort for TestSecurity {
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

struct TestEntropy(u8);
impl EntropyPort for TestEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        for b in out.iter_mut() {
            self.0 = self.0.wrapping_add(13);
            *b = self.0;
        }
        Ok(())
    }
}

type TestResult = Result<(), Box<dyn std::error::Error>>;
type TestEngine = ClientEngineCore<
    TestSecret,
    TestSecurity,
    SoftwareEd25519DeviceSigner,
    TestEntropy,
    SystemTimeSource,
>;

const TENANT_ID: [u8; UUID_LEN] = [0x11; UUID_LEN];
const DEVICE_BYTES: [u8; UUID_LEN] = [0x21; UUID_LEN];
const DEVICE_SEED: [u8; ED25519_SEED_LEN] = [0x22; ED25519_SEED_LEN];
const CASHIER_BYTES: [u8; UUID_LEN] = [0x31; UUID_LEN];
const CASHIER_SEED: [u8; ED25519_SEED_LEN] = [0x32; ED25519_SEED_LEN];
const OWNER_BYTES: [u8; UUID_LEN] = [0x41; UUID_LEN];
const OWNER_SEED: [u8; ED25519_SEED_LEN] = [0x42; ED25519_SEED_LEN];
const SERVER_KEY_ID: [u8; UUID_LEN] = [0x51; UUID_LEN];
const SERVER_KEY_SEED: [u8; ED25519_SEED_LEN] = [0x52; ED25519_SEED_LEN];
const PARTY_1: [u8; UUID_LEN] = [0x61; UUID_LEN];
const OWNER_PIN: &[u8] = b"246810";
const CASHIER_PIN: &[u8] = b"112233";
const SENTINEL_NAME: &str = "Warung Contoh";
const SENTINEL_PHONE: &str = "0800-0000-0000";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Result<Self, std::io::Error> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("atago_h5e2_ffi_{tag}_{}_{n}", std::process::id()));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn pub_from_seed(seed: &[u8; ED25519_SEED_LEN]) -> [u8; ED25519_PUBKEY_LEN] {
    SoftwareEd25519ActorSigner::new(ActorId::from_bytes([0x01; 16]), Zeroizing::new(*seed))
        .public_key_bytes()
}

fn open_engine(dir: &Path) -> Result<TestEngine, Box<dyn std::error::Error>> {
    let device_id = DeviceId::from_bytes(DEVICE_BYTES);
    let device_signer = SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new(DEVICE_SEED));
    let mut cfg = EngineRuntimeConfig::new(
        "Warung Test",
        device_id,
        TENANT_ID,
        dir.join("pin.state"),
        dir.join("dek.blob"),
        dir.join("pos.sqlite"),
    );
    cfg.trusted_owner_pub = Some(pub_from_seed(&OWNER_SEED));
    Ok(ClientEngineCore::open(
        cfg,
        TestSecret,
        TestSecurity,
        device_signer,
        TestEntropy(7),
        SystemTimeSource::new(),
    )?)
}

fn now_us() -> i64 {
    SystemTimeSource::new().now_unix_micros()
}

fn valid_window(now: i64) -> Result<CertValidityWindow, Box<dyn std::error::Error>> {
    Ok(CertValidityWindow::new(
        now.saturating_sub(60_000_000),
        now.saturating_add(3_600_000_000),
    )?)
}

fn enroll_and_unlock_cashier(
    adapter: &mut FfiPiiAdapter<
        TestSecret,
        TestSecurity,
        SoftwareEd25519DeviceSigner,
        TestEntropy,
        SystemTimeSource,
    >,
) -> Result<(SoftwareEd25519ActorSigner, i64), Box<dyn std::error::Error>> {
    let now = now_us();
    let kdf = KdfParams::new(KDF_MIN_M_COST_KIB, KDF_MIN_T_COST, KDF_MIN_P_COST)?;
    let owner_v2 = V2ActorId(OWNER_BYTES);
    let cashier_v2 = V2ActorId(CASHIER_BYTES);
    adapter
        .engine_mut()
        .dispatch_local(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
            owner_actor_id: owner_v2,
            owner_pin: Zeroizing::new(OWNER_PIN.to_vec()),
            owner_ed25519_seed: Zeroizing::new(OWNER_SEED),
            kdf_params: kdf,
            tier_policy: VaultTierPolicy::Standard,
            requested_policy: RequestedPinPolicy::BackoffOnly,
        }))
        .map_err(|(e, _)| e)?;
    let _ = unlock_owner(adapter, now)?;
    adapter
        .engine_mut()
        .dispatch_local(Intent::EnrollCashierV2(EnrollCashierV2Request {
            cashier_actor_id: cashier_v2,
            cashier_pin: Zeroizing::new(CASHIER_PIN.to_vec()),
            cashier_ed25519_seed: Zeroizing::new(CASHIER_SEED),
            kdf_params: kdf,
        }))
        .map_err(|(e, _)| e)?;
    let signer = SoftwareEd25519ActorSigner::new(
        ActorId::from_bytes(CASHIER_BYTES),
        Zeroizing::new(CASHIER_SEED),
    );
    adapter
        .engine_mut()
        .dispatch_local(Intent::UnlockVaultV2(UnlockVaultV2Request {
            actor_id: cashier_v2,
            pin: Zeroizing::new(CASHIER_PIN.to_vec()),
            cert_validity: valid_window(now)?,
        }))
        .map_err(|(e, _)| e)?;
    Ok((signer, now))
}

fn unlock_owner(
    adapter: &mut FfiPiiAdapter<
        TestSecret,
        TestSecurity,
        SoftwareEd25519DeviceSigner,
        TestEntropy,
        SystemTimeSource,
    >,
    now: i64,
) -> Result<SoftwareEd25519ActorSigner, Box<dyn std::error::Error>> {
    let owner_signer = SoftwareEd25519ActorSigner::new(
        ActorId::from_bytes(OWNER_BYTES),
        Zeroizing::new(OWNER_SEED),
    );
    let (cert_cbor, cert_sig) = build_owner_erase_cert(now)?;
    adapter
        .engine_mut()
        .dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_BYTES),
            pin: Zeroizing::new(OWNER_PIN.to_vec()),
            cert_validity: valid_window(now)?,
            proof: OwnerSessionProof::DirectOwnerKey {
                cert_cbor,
                owner_sig_ed25519: cert_sig,
                required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
            },
        }))
        .map_err(|(e, _)| e)?;
    Ok(owner_signer)
}

fn build_owner_erase_cert(
    now: i64,
) -> Result<(Vec<u8>, [u8; ED25519_SIG_LEN]), Box<dyn std::error::Error>> {
    let not_before = u64::try_from(now.saturating_sub(60_000_000))?;
    let not_after = u64::try_from(now.saturating_add(3_600_000_000))?;
    let entries = vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&TENANT_ID)),
        (KEY_ACTOR_ID, CborValue::Bytes(&OWNER_BYTES)),
        (
            KEY_ACTIONS,
            CborValue::TextList(vec![OWNER_HPP_CAPABILITY_ACTION, PII_ERASE_ACTION]),
        ),
        (KEY_NOT_BEFORE, CborValue::Uint(not_before)),
        (KEY_NOT_AFTER, CborValue::Uint(not_after)),
    ];
    let cert_cbor = encode(&CborValue::Map(entries))?;
    let mut preimage = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cert_cbor.len());
    preimage.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    preimage.extend_from_slice(&cert_cbor);
    let sig = sign_ed25519_with_seed(&OWNER_SEED, &preimage);
    Ok((cert_cbor, sig))
}

fn build_server_tombstone(
    erase_frame: &[u8],
    erased_at: i64,
) -> Result<(Vec<u8>, ClientPiiTombstoneTrust), Box<dyn std::error::Error>> {
    let erase_cbor = unframe_envelope(erase_frame).map_err(|e| format!("{e}"))?;
    let env = decode_envelope(erase_cbor).map_err(|e| format!("{e}"))?;
    let preimage = envelope_preimage(&env).map_err(|e| format!("{e}"))?;
    let mut t = PiiTombstone {
        tenant_id: TENANT_ID,
        party_ref: env.party_ref,
        erase_envelope_hash: envelope_hash(&preimage),
        erased_at,
        server_key_id: SERVER_KEY_ID,
        erase_envelope_cbor: erase_cbor.to_vec(),
        sig_server: [0u8; ED25519_SIG_LEN],
    };
    t.sig_server = sign_ed25519_with_seed(&SERVER_KEY_SEED, &tombstone_preimage(&t));
    let tombstone_cbor = encode_tombstone(&t).map_err(|e| format!("{e}"))?;
    let (cert_cbor, cert_sig) = build_owner_erase_cert(erased_at)?;
    let trust = ClientPiiTombstoneTrust {
        owner_pubs: vec![pub_from_seed(&OWNER_SEED)],
        devices: vec![PiiDevice {
            device_id: DEVICE_BYTES,
            ed25519_pub: pub_from_seed(&DEVICE_SEED),
            active: true,
        }],
        actors: vec![PiiActor {
            actor_id: OWNER_BYTES,
            ed25519_pub: pub_from_seed(&OWNER_SEED),
            active: true,
            is_owner: true,
        }],
        certs: vec![OwnedPiiCert {
            subject_actor_id: OWNER_BYTES,
            cert_cbor,
            owner_sig: cert_sig,
            revoked: false,
        }],
    };
    Ok((tombstone_cbor, trust))
}

fn assert_no_sentinel(label: &str, text: &str) {
    assert!(
        !text.contains(SENTINEL_NAME),
        "{label} leaked sentinel name"
    );
    assert!(
        !text.contains(SENTINEL_PHONE),
        "{label} leaked sentinel phone"
    );
}

#[test]
fn ffi_pii_lifecycle_erase_tombstone_and_redaction() -> TestResult {
    let tmp = TempDir::new("lifecycle")?;
    let mut adapter = FfiPiiAdapter::new(open_engine(&tmp.0)?);

    // Locked fail-closed before unlock.
    assert_eq!(
        adapter.search_customers("warung", 10).err(),
        Some(FfiPiiError::VaultLocked)
    );
    assert_eq!(
        adapter.get_customer(PARTY_1).err(),
        Some(FfiPiiError::VaultLocked)
    );

    let (cashier_signer, now) = enroll_and_unlock_cashier(&mut adapter)?;
    let input = FfiPiiUpsertInput {
        party_ref: PARTY_1,
        display_name: Zeroizing::new(SENTINEL_NAME.to_owned()),
        contact_phone: Some(Zeroizing::new(SENTINEL_PHONE.to_owned())),
        occurred_at_us: now,
    };
    assert_no_sentinel("FfiPiiUpsertInput Debug", &format!("{input:?}"));
    let _ = adapter.upsert_customer(input, &cashier_signer)?;
    assert_eq!(adapter.ram_index_len(), 1);

    let hits = adapter.search_customers("wArUnG", 10)?;
    assert_eq!(hits.len(), 1);
    assert_no_sentinel("FfiPiiSearchHit Debug", &format!("{hits:?}"));
    assert_no_sentinel("FfiPiiAdapter Debug", &format!("{adapter:?}"));
    assert_eq!(
        adapter.search_customers("warung", 65).err(),
        Some(FfiPiiError::InvalidInput)
    );

    // Cashier cannot prepare erase frame.
    let err = adapter
        .build_erase_frame(PARTY_1, now, &cashier_signer)
        .err();
    assert_eq!(err, Some(FfiPiiError::OwnerSessionRequired));
    assert_no_sentinel("OwnerSessionRequired Display", &format!("{err:?}"));

    // Lock clears & zeroizes RAM index and fails closed.
    adapter.lock_and_zeroize();
    assert_eq!(adapter.ram_index_len(), 0);
    assert_eq!(
        adapter.search_customers("warung", 10).err(),
        Some(FfiPiiError::VaultLocked)
    );

    // Unlock as Owner -> RAM index rebuilt automatically from local_party_pii.
    let owner_signer = unlock_owner(&mut adapter, now)?;
    assert_eq!(adapter.ram_index_len(), 1);

    // Owner builds fixed-bucket erase frame without deleting local record.
    let erase_frame = adapter.build_erase_frame(PARTY_1, now, &owner_signer)?;
    assert!(PII_BUCKET_SIZES.contains(&erase_frame.len()));
    assert!(matches!(
        adapter.get_customer(PARTY_1)?,
        FfiPiiLookup::Active(_)
    ));

    // Install server verify key and apply verified tombstone.
    let server_key = PiiServerKey {
        key_id: SERVER_KEY_ID,
        ed25519_pub: pub_from_seed(&SERVER_KEY_SEED),
        state: ServerKeyState::Active,
    };
    let _ = adapter.upsert_verify_keys(&[server_key])?;
    let (tombstone_cbor, trust) = build_server_tombstone(&erase_frame, now)?;
    assert!(adapter.apply_tombstone(&tombstone_cbor, &trust)?);

    assert_eq!(adapter.ram_index_len(), 0);
    assert!(adapter.search_customers("warung", 10)?.is_empty());
    assert!(matches!(
        adapter.get_customer(PARTY_1)?,
        FfiPiiLookup::Tombstoned
    ));

    // Subsequent upsert rejected fail-closed with PartyRefErased.
    let blocked = adapter.upsert_customer(
        FfiPiiUpsertInput {
            party_ref: PARTY_1,
            display_name: Zeroizing::new(SENTINEL_NAME.to_owned()),
            contact_phone: Some(Zeroizing::new(SENTINEL_PHONE.to_owned())),
            occurred_at_us: now.saturating_add(1_000),
        },
        &owner_signer,
    );
    assert_eq!(blocked.err(), Some(FfiPiiError::PartyRefErased));
    Ok(())
}
