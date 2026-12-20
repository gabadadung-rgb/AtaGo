//! Helpers and session adapter for `vault_v2` multi-actor keyring flows (`ADR-0176` Rev. 3).

use std::path::{Path, PathBuf};

use atago_core::argon2id::KdfParams;
use atago_core::constants::{ED25519_SEED_LEN, VAULT_DEK_LEN};
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::ports::DeviceSecurityPort;
use atago_core::vault_blob::VaultContext;
use atago_core::vault_policy::{
    ProtectionAssessment, ProtectionLevel, VaultPlatform, VaultTierPolicy,
};
use atago_core::vault_unlock::VaultSessionPort;
use atago_core::vault_v2::consts::{
    CASHIER_BUNDLE_PLAINTEXT_LEN, OWNER_BUNDLE_PLAINTEXT_LEN, WIPE_THRESHOLD_HIGH_VALUE,
};
use atago_core::vault_v2::error::{ClockError, DestroyError, VaultV2Error};
use atago_core::vault_v2::generation::KeyringGeneration;
use atago_core::vault_v2::pin_gate::PinGate;
use atago_core::vault_v2::pin_policy::{resolve_policy, PinFailurePolicy, RequestedPinPolicy};
use atago_core::vault_v2::ports::{
    AnchoredServerTimePort, DeviceSecretDestroyPort, MonotonicClockPort, NoRecoveryRegistered,
};
use atago_core::vault_v2::types::DestroyOutcome;
use atago_vault_platform::{DynSecretMemoryLocker, SharedLockedKeyPage};
use atago_vault_sql::owner_vault::OwnerVaultSessionPort;
use atago_vault_store::atomic_io::write_atomic_durable_with_retry;
use atago_vault_store::constants::VAULT_META_FILE_NAME;
use atago_vault_store::io::StdIo;
use atago_vault_store::vault_meta::VaultProtectionMeta;
use atago_vault_store::vault_v2_store::{detect_dir_generation, KEYRING_V2_FILE_NAME};
use atago_vault_store::DiskVault;
use zeroize::Zeroizing;

use crate::error::ClientEngineError;

pub(super) struct DynClockRef<'a>(pub(super) &'a dyn MonotonicClockPort);

impl MonotonicClockPort for DynClockRef<'_> {
    fn now_mono_ms(&self) -> Result<u64, ClockError> {
        self.0.now_mono_ms()
    }
}

pub(super) struct DynDestroyRef<'a>(pub(super) &'a mut dyn DeviceSecretDestroyPort);

impl DeviceSecretDestroyPort for DynDestroyRef<'_> {
    fn destroy_device_secret(&mut self) -> Result<DestroyOutcome, DestroyError> {
        self.0.destroy_device_secret()
    }
}

pub(super) struct RamServerAnchor(pub(super) Option<i64>);

impl AnchoredServerTimePort for RamServerAnchor {
    fn anchored_server_now_micros(&self) -> Option<i64> {
        self.0
    }
}

/// Minimal idle/rollback tracker for an unlocked `vault_v2` session (independent of V1 `DiskVault`).
#[derive(Debug, Clone, Copy)]
pub(super) struct V2IdleTracker {
    timeout_micros: u64,
    last_activity: Option<u64>,
    key_wipe_pending: bool,
}

impl V2IdleTracker {
    pub(super) fn unlocked(timeout_secs: u64, now: MonotonicMicros) -> Self {
        Self {
            timeout_micros: timeout_secs.saturating_mul(1_000_000),
            last_activity: Some(now.0),
            key_wipe_pending: false,
        }
    }

    pub(super) fn force_lock(&mut self) {
        if self.last_activity.take().is_some() {
            self.key_wipe_pending = true;
        }
    }

    pub(super) fn state(&mut self, now: MonotonicMicros) -> LockState {
        let Some(last) = self.last_activity else {
            return LockState::Locked;
        };
        if now.0 < last || now.0.saturating_sub(last) >= self.timeout_micros {
            self.force_lock();
            return LockState::Locked;
        }
        LockState::Unlocked
    }

    pub(super) fn touch(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        if self.state(now) == LockState::Locked {
            return Err(DomainError::VaultLocked);
        }
        self.last_activity = Some(now.0);
        Ok(())
    }

    pub(super) fn take_key_wipe_request(&mut self) -> bool {
        let pending = self.key_wipe_pending;
        self.key_wipe_pending = false;
        pending
    }
}

pub(super) struct V2VaultSession<'a> {
    pub(super) tracker: &'a mut V2IdleTracker,
    pub(super) key_page: &'a SharedLockedKeyPage<DynSecretMemoryLocker>,
}

impl VaultSessionPort for V2VaultSession<'_> {
    fn with_dek<R>(
        &mut self,
        now: MonotonicMicros,
        f: impl FnOnce(&[u8; VAULT_DEK_LEN]) -> R,
    ) -> Result<R, DomainError> {
        self.require_unlocked(now)?;
        self.key_page.with_dek(f)
    }

    fn state(&mut self, now: MonotonicMicros) -> LockState {
        self.tracker.state(now)
    }

    fn require_unlocked(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        if self.tracker.state(now) == LockState::Locked {
            self.key_page.zeroize_and_unlock();
            return Err(DomainError::VaultLocked);
        }
        Ok(())
    }

    fn touch(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        self.tracker.touch(now)
    }

    fn lock_on_shift_change(&mut self) {
        self.tracker.force_lock();
        self.key_page.zeroize_and_unlock();
    }

    fn take_key_wipe_request(&mut self) -> bool {
        let signal = self.tracker.take_key_wipe_request();
        if signal {
            self.key_page.zeroize_and_unlock();
        }
        signal
    }
}

/// Session adapter providing exclusively `DEK_owner` for `owner_vault.db`.
/// Never touches `key_page` / `DEK_main`.
pub(super) struct V2OwnerVaultSession<'a> {
    pub(super) tracker: &'a mut V2IdleTracker,
    pub(super) owner_page: &'a SharedLockedKeyPage<DynSecretMemoryLocker>,
}

impl OwnerVaultSessionPort for V2OwnerVaultSession<'_> {
    fn with_owner_dek<R>(
        &mut self,
        now: MonotonicMicros,
        f: impl FnOnce(&[u8; VAULT_DEK_LEN]) -> R,
    ) -> Result<R, DomainError> {
        self.require_unlocked(now)?;
        self.owner_page.with_dek(f)
    }

    fn state(&mut self, now: MonotonicMicros) -> LockState {
        self.tracker.state(now)
    }

    fn require_unlocked(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        if self.tracker.state(now) == LockState::Locked {
            self.owner_page.zeroize_and_unlock();
            return Err(DomainError::VaultLocked);
        }
        Ok(())
    }

    fn touch(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        self.tracker.touch(now)
    }

    fn lock_on_shift_change(&mut self) {
        self.tracker.force_lock();
        self.owner_page.zeroize_and_unlock();
    }

    fn take_key_wipe_request(&mut self) -> bool {
        let signal = self.tracker.take_key_wipe_request();
        if signal {
            self.owner_page.zeroize_and_unlock();
        }
        signal
    }
}

/// Unified `VaultSessionPort` dispatching to the active V2 session when unlocked via
/// `vault_v2`, or falling back to the legacy V1 `DiskVault` for V1 Cashier sessions.
pub(super) enum ActiveVaultSession<'a> {
    V2 {
        tracker: &'a mut V2IdleTracker,
        key_page: &'a SharedLockedKeyPage<DynSecretMemoryLocker>,
    },
    V1(&'a mut DiskVault<StdIo>),
}

pub(super) fn make_active_vault_session<'a>(
    v2_idle_tracker: &'a mut Option<V2IdleTracker>,
    key_page: &'a Option<SharedLockedKeyPage<DynSecretMemoryLocker>>,
    vault: &'a mut DiskVault<StdIo>,
) -> ActiveVaultSession<'a> {
    match (v2_idle_tracker.as_mut(), key_page.as_ref()) {
        (Some(tracker), Some(page)) => ActiveVaultSession::V2 {
            tracker,
            key_page: page,
        },
        _ => ActiveVaultSession::V1(vault),
    }
}

impl VaultSessionPort for ActiveVaultSession<'_> {
    fn with_dek<R>(
        &mut self,
        now: MonotonicMicros,
        f: impl FnOnce(&[u8; VAULT_DEK_LEN]) -> R,
    ) -> Result<R, DomainError> {
        match self {
            Self::V2 { tracker, key_page } => {
                let mut v2 = V2VaultSession { tracker, key_page };
                v2.with_dek(now, f)
            }
            Self::V1(vault) => vault.with_dek(now, f),
        }
    }

    fn state(&mut self, now: MonotonicMicros) -> LockState {
        match self {
            Self::V2 { tracker, key_page } => {
                let mut v2 = V2VaultSession { tracker, key_page };
                v2.state(now)
            }
            Self::V1(vault) => vault.state(now),
        }
    }

    fn require_unlocked(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        match self {
            Self::V2 { tracker, key_page } => {
                let mut v2 = V2VaultSession { tracker, key_page };
                v2.require_unlocked(now)
            }
            Self::V1(vault) => vault.require_unlocked(now),
        }
    }

    fn touch(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        match self {
            Self::V2 { tracker, key_page } => {
                let mut v2 = V2VaultSession { tracker, key_page };
                v2.touch(now)
            }
            Self::V1(vault) => vault.touch(now),
        }
    }

    fn lock_on_shift_change(&mut self) {
        match self {
            Self::V2 { tracker, key_page } => {
                let mut v2 = V2VaultSession { tracker, key_page };
                v2.lock_on_shift_change();
            }
            Self::V1(vault) => vault.lock_on_shift_change(),
        }
    }

    fn take_key_wipe_request(&mut self) -> bool {
        match self {
            Self::V2 { tracker, key_page } => {
                let mut v2 = V2VaultSession { tracker, key_page };
                v2.take_key_wipe_request()
            }
            Self::V1(vault) => vault.take_key_wipe_request(),
        }
    }
}

pub(super) struct V2BundleSplit {
    pub(super) dek_main: Zeroizing<[u8; VAULT_DEK_LEN]>,
    pub(super) actor_seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    pub(super) dek_owner: Option<Zeroizing<[u8; VAULT_DEK_LEN]>>,
}

fn copy_fixed_slice<const N: usize>(
    bytes: &[u8],
    start: usize,
) -> Result<Zeroizing<[u8; N]>, VaultV2Error> {
    let end = start.checked_add(N).ok_or(VaultV2Error::InvalidBundle)?;
    let slice = bytes.get(start..end).ok_or(VaultV2Error::InvalidBundle)?;
    let mut out = Zeroizing::new([0u8; N]);
    out.copy_from_slice(slice);
    Ok(out)
}

pub(super) fn split_unlocked_bundle(
    bytes: &[u8],
    expect_owner: bool,
) -> Result<V2BundleSplit, VaultV2Error> {
    let expected_len = if expect_owner {
        OWNER_BUNDLE_PLAINTEXT_LEN
    } else {
        CASHIER_BUNDLE_PLAINTEXT_LEN
    };
    if bytes.len() != expected_len {
        return Err(VaultV2Error::InvalidBundle);
    }
    let dek_main = copy_fixed_slice::<VAULT_DEK_LEN>(bytes, 0)?;
    let actor_seed = copy_fixed_slice::<ED25519_SEED_LEN>(bytes, VAULT_DEK_LEN)?;
    let dek_owner = if expect_owner {
        Some(copy_fixed_slice::<VAULT_DEK_LEN>(
            bytes,
            VAULT_DEK_LEN + ED25519_SEED_LEN,
        )?)
    } else {
        None
    };
    Ok(V2BundleSplit {
        dek_main,
        actor_seed,
        dek_owner,
    })
}

pub(super) fn expected_kdf_for_level(level: ProtectionLevel) -> KdfParams {
    match level {
        ProtectionLevel::Software => KdfParams::software_tier(),
        _ => KdfParams::hardware_tier(),
    }
}

pub(super) fn current_assessment<P: DeviceSecurityPort>(
    security_port: &P,
    tier_policy: VaultTierPolicy,
) -> ProtectionAssessment {
    let platform = security_port.platform();
    let level = security_port.protection_level();
    let is_casual_protection = matches!(platform, VaultPlatform::Windows | VaultPlatform::Linux)
        && level == ProtectionLevel::Software;
    ProtectionAssessment {
        platform,
        level,
        passcode: security_port.passcode_status(),
        tier_policy,
        is_casual_protection,
        required_kdf: expected_kdf_for_level(level),
        windows_fallback_reason: security_port.windows_fallback_reason(),
        linux_fallback_reason: security_port.linux_fallback_reason(),
    }
}

pub(super) fn default_policy_for_tier(
    tier: VaultTierPolicy,
) -> Result<PinFailurePolicy, VaultV2Error> {
    let choice = match tier {
        VaultTierPolicy::HighValue => RequestedPinPolicy::WipeAfter(WIPE_THRESHOLD_HIGH_VALUE),
        _ => RequestedPinPolicy::BackoffOnly,
    };
    resolve_policy(tier, choice, &NoRecoveryRegistered)
}

pub(super) fn check_v2_dir_generation(dir: &Path) -> Result<KeyringGeneration, ClientEngineError> {
    let gen = detect_dir_generation(dir, &mut StdIo)
        .map_err(|_| ClientEngineError::VaultV2(VaultV2Error::PortFailure))?;
    match gen {
        KeyringGeneration::MixedGenerations => {
            Err(ClientEngineError::VaultV2(VaultV2Error::MixedGenerations))
        }
        KeyringGeneration::LegacyPinState => {
            Err(ClientEngineError::VaultV2(VaultV2Error::LegacyPinState))
        }
        other => Ok(other),
    }
}

pub(super) fn load_verified_meta(
    dir: &Path,
    ctx: &VaultContext<'_>,
) -> Result<VaultProtectionMeta, ClientEngineError> {
    let path = dir.join(VAULT_META_FILE_NAME);
    let bytes = std::fs::read(&path)
        .map_err(|_| ClientEngineError::Domain(DomainError::InvalidVaultMeta))?;
    VaultProtectionMeta::decode(&bytes, ctx).map_err(ClientEngineError::Domain)
}

pub(super) fn persist_meta_atomic(
    dir: &Path,
    meta: &VaultProtectionMeta,
    ctx: &VaultContext<'_>,
) -> Result<(), ClientEngineError> {
    let encoded = meta.encode(ctx)?;
    let path = dir.join(VAULT_META_FILE_NAME);
    write_atomic_durable_with_retry(&mut StdIo, &path, &encoded)
        .map_err(|_| ClientEngineError::VaultV2(VaultV2Error::PortFailure))
}

pub(super) fn vault_dir_from_dek_path(dek_blob_path: &Path) -> PathBuf {
    dek_blob_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub(super) fn load_v2_gate(
    dir: &Path,
    ctx: &VaultContext<'_>,
    override_policy: Option<PinFailurePolicy>,
    override_kdf: Option<KdfParams>,
) -> Result<(PinGate, VaultProtectionMeta), ClientEngineError> {
    if !dir.join(KEYRING_V2_FILE_NAME).exists() {
        return Err(ClientEngineError::VaultNotProvisioned);
    }
    let meta = load_verified_meta(dir, ctx)?;
    let policy = match override_policy {
        Some(p) => p,
        None => default_policy_for_tier(meta.tier_policy)?,
    };
    let expected_kdf = override_kdf.unwrap_or_else(|| expected_kdf_for_level(meta.level));
    Ok((PinGate::new(meta.tier_policy, policy, expected_kdf), meta))
}

pub(super) fn populate_owner_dek_page(
    locker: DynSecretMemoryLocker,
    dek_owner: Zeroizing<[u8; VAULT_DEK_LEN]>,
) -> Result<SharedLockedKeyPage<DynSecretMemoryLocker>, ClientEngineError> {
    let page = SharedLockedKeyPage::new_locked(locker);
    page.store_dek(dek_owner)?;
    Ok(page)
}
