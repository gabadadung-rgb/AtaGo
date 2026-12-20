//! Shared fixtures for `h3_delta_owner_vault` integration tests.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use atago_core::constants::{ED25519_SIG_LEN, MLDSA65_SIG_LEN, UUID_LEN, VAULT_DEK_LEN};
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::ids::{ActorId, DeviceId, EventId, ItemId};
use atago_core::ports::EntropyPort;
use atago_core::signer::{
    SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner, SoftwareMldsa65DeviceSigner,
};
use atago_core::vault_unlock::VaultSessionPort;
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::owner_vault::OwnerVaultSessionPort;
use zeroize::Zeroizing;

pub const DEK_MAIN: [u8; VAULT_DEK_LEN] = [0x11; VAULT_DEK_LEN];
pub const DEK_OWNER: [u8; VAULT_DEK_LEN] = [0x22; VAULT_DEK_LEN];
pub const TENANT_A: [u8; UUID_LEN] = [0xAA; UUID_LEN];
pub const TENANT_B: [u8; UUID_LEN] = [0xBB; UUID_LEN];
pub const DEVICE_A: [u8; UUID_LEN] = [0xD1; UUID_LEN];
pub const DEVICE_B: [u8; UUID_LEN] = [0xD2; UUID_LEN];
pub const OCCURRED_AT_US: i64 = 1_800_000_000_000_000;
pub const SENTINEL_COST: i64 = 7_654_321;

pub struct TempDirGuard {
    pub path: PathBuf,
}

impl TempDirGuard {
    pub fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("atago_h3_delta_{tag}_{}_{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    pub fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

pub struct TestEntropy(pub u8);

impl EntropyPort for TestEntropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), DomainError> {
        for slot in buf {
            *slot = self.0;
            self.0 = self.0.wrapping_add(1);
        }
        Ok(())
    }
}

pub struct MockVaultSession {
    pub dek: [u8; VAULT_DEK_LEN],
    pub unlocked: bool,
    pub wipe_requested: bool,
    pub idle_deadline_us: Option<u64>,
}

impl MockVaultSession {
    pub fn new_unlocked(dek: [u8; VAULT_DEK_LEN]) -> Self {
        Self {
            dek,
            unlocked: true,
            wipe_requested: false,
            idle_deadline_us: None,
        }
    }

    pub fn new_unlocked_with_deadline(dek: [u8; VAULT_DEK_LEN], deadline_us: u64) -> Self {
        Self {
            dek,
            unlocked: true,
            wipe_requested: false,
            idle_deadline_us: Some(deadline_us),
        }
    }

    fn check_deadline(&mut self, now: MonotonicMicros) {
        if let Some(deadline) = self.idle_deadline_us {
            if now.0 >= deadline {
                self.unlocked = false;
            }
        }
    }
}

impl VaultSessionPort for MockVaultSession {
    fn with_dek<R>(
        &mut self,
        now: MonotonicMicros,
        f: impl FnOnce(&[u8; VAULT_DEK_LEN]) -> R,
    ) -> Result<R, DomainError> {
        VaultSessionPort::require_unlocked(self, now)?;
        Ok(f(&self.dek))
    }

    fn state(&mut self, now: MonotonicMicros) -> LockState {
        self.check_deadline(now);
        if self.unlocked {
            LockState::Unlocked
        } else {
            LockState::Locked
        }
    }

    fn require_unlocked(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        self.check_deadline(now);
        if self.unlocked {
            Ok(())
        } else {
            Err(DomainError::VaultLocked)
        }
    }

    fn touch(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        VaultSessionPort::require_unlocked(self, now)
    }

    fn lock_on_shift_change(&mut self) {
        self.unlocked = false;
    }

    fn take_key_wipe_request(&mut self) -> bool {
        let out = self.wipe_requested;
        self.wipe_requested = false;
        out
    }
}

impl OwnerVaultSessionPort for MockVaultSession {
    fn with_owner_dek<R>(
        &mut self,
        now: MonotonicMicros,
        f: impl FnOnce(&[u8; VAULT_DEK_LEN]) -> R,
    ) -> Result<R, DomainError> {
        OwnerVaultSessionPort::require_unlocked(self, now)?;
        Ok(f(&self.dek))
    }

    fn state(&mut self, now: MonotonicMicros) -> LockState {
        VaultSessionPort::state(self, now)
    }

    fn require_unlocked(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        VaultSessionPort::require_unlocked(self, now)
    }

    fn touch(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        VaultSessionPort::touch(self, now)
    }

    fn lock_on_shift_change(&mut self) {
        VaultSessionPort::lock_on_shift_change(self);
    }

    fn take_key_wipe_request(&mut self) -> bool {
        VaultSessionPort::take_key_wipe_request(self)
    }
}

pub fn test_actor_id() -> ActorId {
    ActorId::from_bytes([0xAC; UUID_LEN])
}

pub fn test_device_signer() -> SoftwareEd25519DeviceSigner {
    SoftwareEd25519DeviceSigner::new(DeviceId::from_bytes(DEVICE_A), Zeroizing::new([0x31; 32]))
}

pub fn test_actor_signer() -> SoftwareEd25519ActorSigner {
    SoftwareEd25519ActorSigner::new(test_actor_id(), Zeroizing::new([0x41; 32]))
}

pub fn test_mldsa_signer() -> SoftwareMldsa65DeviceSigner {
    SoftwareMldsa65DeviceSigner::new(DeviceId::from_bytes(DEVICE_A), Zeroizing::new([0x51; 32]))
        .expect("mldsa signer")
}

pub fn open_main_guard(
    path: &Path,
    session: &mut MockVaultSession,
) -> GuardedDb<SoftwareEd25519ActorSigner, SoftwareMldsa65DeviceSigner> {
    GuardedDb::open(
        path,
        session,
        DeviceId::from_bytes(DEVICE_A),
        test_actor_signer(),
        test_mldsa_signer(),
        MonotonicMicros(1_000),
    )
    .expect("open main guard")
}

pub fn item_id(byte: u8) -> ItemId {
    ItemId::from_bytes([byte; UUID_LEN])
}

pub fn event_id(byte: u8) -> EventId {
    EventId::from_bytes([byte; UUID_LEN])
}

pub fn wrap_envelope(event_byte: u8, payload_cbor: &[u8]) -> Vec<u8> {
    use atago_core::cbor::{encode, CborValue};
    use atago_core::constants::{
        KEY_DEVICE_ID, KEY_DEVICE_PREV_HASH, KEY_EVENT_ID, KEY_OCCURRED_AT, KEY_PAYLOAD,
        KEY_SIG_ACTOR_ED25519, KEY_SIG_ED25519, KEY_SIG_MLDSA65,
    };
    let dev_id = [0x99u8; UUID_LEN];
    let ev_id = [event_byte; UUID_LEN];
    let prev = [0u8; 32];
    let sig = [0u8; ED25519_SIG_LEN];
    let pq = [0u8; MLDSA65_SIG_LEN];
    encode(&CborValue::Map(vec![
        (KEY_EVENT_ID, CborValue::Bytes(&ev_id)),
        (KEY_DEVICE_ID, CborValue::Bytes(&dev_id)),
        (KEY_DEVICE_PREV_HASH, CborValue::Bytes(&prev)),
        (KEY_OCCURRED_AT, CborValue::Uint(OCCURRED_AT_US as u64)),
        (KEY_PAYLOAD, CborValue::Bytes(payload_cbor)),
        (KEY_SIG_ED25519, CborValue::Bytes(&sig)),
        (KEY_SIG_MLDSA65, CborValue::Bytes(&pq)),
        (KEY_SIG_ACTOR_ED25519, CborValue::Bytes(&sig)),
    ]))
    .expect("encode envelope")
}
