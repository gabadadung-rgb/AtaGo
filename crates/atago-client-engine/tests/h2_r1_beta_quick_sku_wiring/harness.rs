//! Helper fixtures for `H2-R1-beta` client-engine wiring integration tests.

use std::path::Path;

use atago_client_engine::peer_roster::RosterCertEntry;
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, KDF_SECRET_LEN, KEY_ACTIONS, KEY_ACTOR_ID,
    KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_PAYLOAD, KEY_SCHEMA, KEY_TENANT_ID, MLDSA65_PUBKEY_LEN,
    VAULT_DEK_LEN,
};
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::{ActorId, DeviceId};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::{
    SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner, SoftwareMldsa65DeviceSigner,
};
use atago_core::vault_blob::VaultContext;
use atago_core::vault_gate::SubmitPinOutcome;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform, VaultPolicyOptions,
};
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::inspect_query_text;
use atago_vault_store::io::StdIo;
use atago_vault_store::provision::provision_vault_with_options;
use atago_vault_store::state_store::FilePinStateStore;
use atago_vault_store::vault_v2_store::{FileKeyringV2Store, FilePinStateStoreV2};
use atago_vault_store::DiskVault;
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

use crate::support_12b5a::{TempDirGuard, OWNER_ACTOR_BYTES, TENANT_ID};

pub struct FixedSecret(pub [u8; KDF_SECRET_LEN]);
impl DeviceSecretPort for FixedSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new(self.0))
    }
}

pub struct HwSec;
impl DeviceSecurityPort for HwSec {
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

pub struct DetEnt(pub u8);
impl EntropyPort for DetEnt {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), DomainError> {
        for b in buf.iter_mut() {
            self.0 = self.0.wrapping_add(13);
            *b = self.0;
        }
        Ok(())
    }
}

pub struct PeerFixture {
    _tmp: TempDirGuard,
    pub vault: DiskVault<StdIo>,
    pub guard: GuardedDb<SoftwareEd25519ActorSigner, SoftwareMldsa65DeviceSigner>,
    pub dev: SoftwareEd25519DeviceSigner,
    pub dev_pub: [u8; 32],
    pub mldsa_pub: [u8; MLDSA65_PUBKEY_LEN],
    pub actor_pub: [u8; 32],
    pub ent: DetEnt,
}

pub fn open_peer_fixture(
    name: &str,
    dev_bytes: [u8; 16],
    dev_seed: [u8; 32],
    actor_bytes: [u8; 16],
    actor_seed: [u8; 32],
    ent_seed: u8,
) -> Result<PeerFixture, Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new(name)?;
    let device_id = DeviceId::from_bytes(dev_bytes);
    let actor_id = ActorId::from_bytes(actor_bytes);
    let dek = Zeroizing::new([0x44u8; VAULT_DEK_LEN]);
    let ctx = VaultContext {
        device_id: device_id.as_bytes(),
        tenant_id: &TENANT_ID,
    };
    let secret = FixedSecret([0x55u8; KDF_SECRET_LEN]);
    let mut ent = DetEnt(ent_seed);
    let mut store = FilePinStateStore::open(
        tmp.0.join("pin_state.bin"),
        tmp.0.join("vault_dek.blob"),
        StdIo,
    );
    provision_vault_with_options(
        &mut store,
        &dek,
        b"123456",
        &ctx,
        &secret,
        &HwSec,
        VaultPolicyOptions::default(),
        &mut ent,
    )?;
    let mut vault = DiskVault::open(store, 300)?;
    let now = MonotonicMicros(1_000_000);
    let (outcome, assessment) = vault.unlock_with_options(
        b"123456",
        &ctx,
        &secret,
        &HwSec,
        VaultPolicyOptions::default(),
        now,
    )?;
    assert_eq!(outcome, SubmitPinOutcome::Unlocked);
    let actor = SoftwareEd25519ActorSigner::new(actor_id, Zeroizing::new(actor_seed));
    let guard = GuardedDb::open_with_dek_mldsa_policy(
        &tmp.0.join("local.sqlite"),
        &mut vault,
        device_id,
        actor,
        &assessment,
        &mut ent,
        now,
    )?;
    let mldsa_pub = guard
        .mldsa_public_key()
        .ok_or(DomainError::DeviceMldsaKeyUnavailable)?;
    let dev_pub = SigningKey::from_bytes(&dev_seed).verifying_key().to_bytes();
    let actor_pub = SigningKey::from_bytes(&actor_seed)
        .verifying_key()
        .to_bytes();
    Ok(PeerFixture {
        _tmp: tmp,
        vault,
        guard,
        dev: SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new(dev_seed)),
        dev_pub,
        mldsa_pub,
        actor_pub,
        ent,
    })
}

pub fn lookup<'v, 'a>(
    entries: &'v [(&str, CborValue<'a>)],
    key: &str,
) -> Option<&'v CborValue<'a>> {
    entries.iter().find_map(|(k, v)| (*k == key).then_some(v))
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        out.push(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?);
    }
    Ok(out)
}

pub fn sign_roster_cert(
    cert_id: [u8; 16],
    actor_id: [u8; 16],
    actions: &[&str],
    not_before: i64,
    not_after: i64,
    owner_seed: [u8; 32],
) -> Result<RosterCertEntry, DomainError> {
    let body = encode(&CborValue::Map(vec![
        (KEY_ACTIONS, CborValue::TextList(actions.to_vec())),
        (KEY_ACTOR_ID, CborValue::Bytes(&actor_id)),
        (
            KEY_NOT_AFTER,
            CborValue::Uint(u64::try_from(not_after).unwrap_or(0)),
        ),
        (
            KEY_NOT_BEFORE,
            CborValue::Uint(u64::try_from(not_before).unwrap_or(0)),
        ),
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&TENANT_ID)),
    ]))?;
    let mut msg = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + body.len());
    msg.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    msg.extend_from_slice(&body);
    let sig = SigningKey::from_bytes(&owner_seed).sign(&msg).to_bytes();
    Ok(RosterCertEntry {
        cert_id,
        subject_actor_id: ActorId::from_bytes(actor_id),
        cert_cbor: body,
        owner_sig_ed25519: sig,
        revoked: false,
    })
}

pub fn read_owner_dek_main(dir: &Path) -> Result<[u8; VAULT_DEK_LEN], Box<dyn std::error::Error>> {
    use atago_core::argon2id::KdfParams;
    use atago_core::vault_policy::VaultTierPolicy;
    use atago_core::vault_v2::consts::OWNER_BUNDLE_PLAINTEXT_LEN;
    use atago_core::vault_v2::error::ClockError;
    use atago_core::vault_v2::pin_gate::PinGate;
    use atago_core::vault_v2::pin_policy::{resolve_policy, RequestedPinPolicy};
    use atago_core::vault_v2::ports::{
        AnchoredServerTimePort, DeviceSecretDestroyPort, MonotonicClockPort, NoRecoveryRegistered,
    };
    use atago_core::vault_v2::types::{ActorId as V2ActorId, DestroyOutcome};
    struct DummyDestroy;
    impl DeviceSecretDestroyPort for DummyDestroy {
        fn destroy_device_secret(
            &mut self,
        ) -> Result<DestroyOutcome, atago_core::vault_v2::error::DestroyError> {
            Ok(DestroyOutcome::Unsupported)
        }
    }
    struct NoAnchor;
    impl AnchoredServerTimePort for NoAnchor {
        fn anchored_server_now_micros(&self) -> Option<i64> {
            None
        }
    }
    struct StaticClock;
    impl MonotonicClockPort for StaticClock {
        fn now_mono_ms(&self) -> Result<u64, ClockError> {
            Ok(2_000)
        }
    }
    let pol = resolve_policy(
        VaultTierPolicy::Standard,
        RequestedPinPolicy::BackoffOnly,
        &NoRecoveryRegistered,
    )?;
    let kdf = KdfParams::new(8, 1, 1).unwrap_or_else(|_| KdfParams::hardware_tier());
    let gate = PinGate::new(VaultTierPolicy::Standard, pol, kdf);
    let (mut kr, mut ps) = (FileKeyringV2Store::new(dir), FilePinStateStoreV2::new(dir));
    let mut dst = Zeroizing::new([0u8; OWNER_BUNDLE_PLAINTEXT_LEN]);
    let _ = gate.unlock_into(
        V2ActorId(OWNER_ACTOR_BYTES),
        b"123456",
        dst.as_mut(),
        false,
        &FixedSecret([0xAA; KDF_SECRET_LEN]),
        &StaticClock,
        &NoAnchor,
        &mut kr,
        &mut ps,
        &mut DummyDestroy,
    )?;
    let mut dek_main = [0u8; VAULT_DEK_LEN];
    let slice = dst
        .get(..VAULT_DEK_LEN)
        .ok_or("owner bundle too short for dek_main")?;
    dek_main.copy_from_slice(slice);
    Ok(dek_main)
}

pub fn latest_outbox_payload(
    dir: &TempDirGuard,
    dek: &[u8; VAULT_DEK_LEN],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let sql = "SELECT lower(hex(le.cbor)) FROM local_events le ORDER BY le.created_at DESC, le.event_id DESC LIMIT 1;";
    let hex_cbor =
        inspect_query_text(&dir.0.join("vault.db"), dek, sql)?.ok_or("missing local_events row")?;
    let env_cbor = hex_decode(&hex_cbor)?;
    let root = decode_deterministic(&env_cbor)?;
    let CborValue::Map(entries) = root else {
        return Err("expected envelope map".into());
    };
    match lookup(&entries, KEY_PAYLOAD) {
        Some(CborValue::Bytes(b)) => Ok(b.to_vec()),
        _ => Err("missing payload bytes".into()),
    }
}
