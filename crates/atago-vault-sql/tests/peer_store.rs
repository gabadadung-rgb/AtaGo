//! `GuardedDb::store_peer_event` contract (ADR-0142 decision 4).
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

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use atago_core::constants::{KDF_SECRET_LEN, VAULT_DEK_LEN};
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::{ActorId, DeviceId, EventId};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::SoftwareEd25519ActorSigner;
use atago_core::vault_blob::VaultContext;
use atago_core::vault_gate::SubmitPinOutcome;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform, VaultPolicyOptions,
};
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::peer_store::{PeerClockEffect, PeerEventInput, PeerEventStoreOutcome};
use atago_vault_sql::{inspect_execute_sql, inspect_query_text};
use atago_vault_store::io::StdIo;
use atago_vault_store::provision::provision_vault_with_options;
use atago_vault_store::state_store::FilePinStateStore;
use atago_vault_store::DiskVault;
use zeroize::Zeroizing;

static SEQ: AtomicU64 = AtomicU64::new(1);

struct FixedSecret([u8; KDF_SECRET_LEN]);
impl DeviceSecretPort for FixedSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new(self.0))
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
            self.0 = self.0.wrapping_add(13);
            *slot = self.0;
        }
        Ok(())
    }
}

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, DomainError> {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), id));
        std::fs::create_dir_all(&dir).map_err(|_| DomainError::DatabaseUnavailable)?;
        Ok(Self(dir))
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

macro_rules! open_guard {
    ($dir:ident, $vault:ident, $guard:ident) => {
        let $dir = TempDirGuard::new("atago_peer_store")?;
        let device_id = DeviceId::from_bytes([0x11u8; 16]);
        let tenant_id = [0x22u8; 16];
        let actor_id = ActorId::from_bytes([0x33u8; 16]);
        let dek = Zeroizing::new([0x44u8; VAULT_DEK_LEN]);
        let pin = b"123456";
        let ctx = VaultContext {
            device_id: device_id.as_bytes(),
            tenant_id: &tenant_id,
        };
        let secret = FixedSecret([0x55u8; KDF_SECRET_LEN]);
        let security = HwSecurity;
        let mut entropy = DetEntropy(1);
        let mut store = FilePinStateStore::open(
            $dir.0.join("pin_state.bin"),
            $dir.0.join("vault_dek.blob"),
            StdIo,
        );
        provision_vault_with_options(
            &mut store,
            &dek,
            pin,
            &ctx,
            &secret,
            &security,
            VaultPolicyOptions::default(),
            &mut entropy,
        )?;
        let mut $vault = DiskVault::open(store, 300)?;
        let now = MonotonicMicros(1_000_000);
        let (outcome, assessment) = $vault.unlock_with_options(
            pin,
            &ctx,
            &secret,
            &security,
            VaultPolicyOptions::default(),
            now,
        )?;
        assert_eq!(outcome, SubmitPinOutcome::Unlocked);
        let actor = SoftwareEd25519ActorSigner::new(actor_id, Zeroizing::new([0x66u8; 32]));
        #[allow(unused_mut)]
        let mut $guard = GuardedDb::open_with_dek_mldsa_policy(
            &$dir.0.join("local.sqlite"),
            &mut $vault,
            device_id,
            actor,
            &assessment,
            &mut entropy,
            now,
        )?;
    };
}

fn input(dev: u8, ev: u8, occurred: i64, received: i64, env: &[u8]) -> PeerEventInput<'_> {
    PeerEventInput {
        device_id: DeviceId::from_bytes([dev; 16]),
        event_id: EventId::from_bytes([ev; 16]),
        occurred_at_micros: occurred,
        envelope_cbor: env,
        received_at_micros: received,
        clock_warning: false,
    }
}

const OCC: i64 = 1_800_000_000_000_000;
const RCV: i64 = 1_800_000_000_500_000;

#[test]
fn new_event_is_inserted_then_duplicate_is_already_present(
) -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    let env = [0xa0u8];
    assert_eq!(
        guard.store_peer_event(&input(0x51, 0x61, OCC, RCV, &env))?,
        PeerEventStoreOutcome::Inserted
    );
    assert_eq!(
        guard.store_peer_event(&input(0x51, 0x61, OCC, RCV, &env))?,
        PeerEventStoreOutcome::AlreadyPresent
    );
    Ok(())
}

#[test]
fn clock_warning_event_is_stored() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    let env = [0xa0u8];
    let mut warned = input(0x51, 0x62, OCC, RCV, &env);
    warned.clock_warning = true;
    assert_eq!(
        guard.store_peer_event(&warned)?,
        PeerEventStoreOutcome::Inserted
    );
    Ok(())
}

#[test]
fn rejects_negative_occurred_at() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    let env = [0xa0u8];
    assert_eq!(
        guard.store_peer_event(&input(0x51, 0x61, -1, RCV, &env)),
        Err(DomainError::InvalidTimestamp)
    );
    Ok(())
}

#[test]
fn rejects_negative_received_at() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    let env = [0xa0u8];
    assert_eq!(
        guard.store_peer_event(&input(0x51, 0x61, OCC, -1, &env)),
        Err(DomainError::InvalidTimestamp)
    );
    Ok(())
}

#[test]
fn rejects_empty_envelope() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    assert_eq!(
        guard.store_peer_event(&input(0x51, 0x61, OCC, RCV, &[])),
        Err(DomainError::MalformedCbor)
    );
    Ok(())
}

#[test]
fn locked_vault_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    guard.lock_on_shift_change(&mut vault);
    let env = [0xa0u8];
    assert_eq!(
        guard.store_peer_event(&input(0x51, 0x61, OCC, RCV, &env)),
        Err(DomainError::VaultLocked)
    );
    Ok(())
}

#[test]
fn advance_sets_clock_to_event_time() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    let env = [0xa0u8];
    let got = guard.store_peer_event_with_clock(
        &input(0x51, 0x61, OCC, RCV, &env),
        PeerClockEffect::AdvanceToEventTime,
    )?;
    assert_eq!(got, PeerEventStoreOutcome::Inserted);
    assert_eq!(guard.last_local_occurred_at()?, Some(OCC));
    Ok(())
}

#[test]
fn advance_never_lowers_the_clock() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    let env = [0xa0u8];
    guard.store_peer_event_with_clock(
        &input(0x51, 0x61, OCC + 1_000, RCV, &env),
        PeerClockEffect::AdvanceToEventTime,
    )?;
    guard.store_peer_event_with_clock(
        &input(0x51, 0x62, OCC, RCV, &env),
        PeerClockEffect::AdvanceToEventTime,
    )?;
    assert_eq!(guard.last_local_occurred_at()?, Some(OCC + 1_000));
    Ok(())
}

#[test]
fn hold_stores_warned_event_and_leaves_clock_untouched() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    let env = [0xa0u8];
    let before = guard.last_local_occurred_at()?;
    let mut warned = input(0x51, 0x61, OCC, RCV, &env);
    warned.clock_warning = true;
    let got = guard.store_peer_event_with_clock(&warned, PeerClockEffect::Hold)?;
    assert_eq!(got, PeerEventStoreOutcome::Inserted);
    assert_eq!(guard.last_local_occurred_at()?, before);
    Ok(())
}

#[test]
fn duplicate_event_does_not_advance_the_clock() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    let env = [0xa0u8];
    let ev = input(0x51, 0x61, OCC, RCV, &env);
    guard.store_peer_event_with_clock(&ev, PeerClockEffect::Hold)?;
    let before = guard.last_local_occurred_at()?;
    let got = guard.store_peer_event_with_clock(&ev, PeerClockEffect::AdvanceToEventTime)?;
    assert_eq!(got, PeerEventStoreOutcome::AlreadyPresent);
    assert_eq!(guard.last_local_occurred_at()?, before);
    Ok(())
}

#[test]
fn warned_event_cannot_advance_the_clock_and_is_not_stored(
) -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    let env = [0xa0u8];
    let before = guard.last_local_occurred_at()?;
    let mut warned = input(0x51, 0x61, OCC, RCV, &env);
    warned.clock_warning = true;
    assert_eq!(
        guard.store_peer_event_with_clock(&warned, PeerClockEffect::AdvanceToEventTime),
        Err(DomainError::InvalidTimestamp)
    );
    assert_eq!(guard.last_local_occurred_at()?, before);
    assert_eq!(
        guard.store_peer_event_with_clock(&warned, PeerClockEffect::Hold)?,
        PeerEventStoreOutcome::Inserted
    );
    Ok(())
}

#[test]
fn invalid_input_changes_nothing() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    let env = [0xa0u8];
    let before = guard.last_local_occurred_at()?;
    assert_eq!(
        guard.store_peer_event_with_clock(
            &input(0x51, 0x61, -1, RCV, &env),
            PeerClockEffect::AdvanceToEventTime
        ),
        Err(DomainError::InvalidTimestamp)
    );
    assert_eq!(guard.last_local_occurred_at()?, before);
    Ok(())
}

#[test]
fn locked_vault_is_refused_with_clock_effect() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    guard.lock_on_shift_change(&mut vault);
    let env = [0xa0u8];
    assert_eq!(
        guard.store_peer_event_with_clock(
            &input(0x51, 0x61, OCC, RCV, &env),
            PeerClockEffect::AdvanceToEventTime
        ),
        Err(DomainError::VaultLocked)
    );
    Ok(())
}

fn peer_row_count(dir: &TempDirGuard) -> Result<String, Box<dyn std::error::Error>> {
    let dek = [0x44u8; VAULT_DEK_LEN];
    let got = inspect_query_text(
        &dir.0.join("local.sqlite"),
        &dek,
        "SELECT CAST(count(*) AS TEXT) FROM peer_replicated_events",
    )?;
    Ok(got.unwrap_or_default())
}

fn insert_local_event(
    dir: &TempDirGuard,
    event_byte: u8,
) -> Result<(), Box<dyn std::error::Error>> {
    let dek = [0x44u8; VAULT_DEK_LEN];
    let hex = format!("{event_byte:02x}").repeat(16);
    let sql = format!(
        "INSERT INTO local_events(event_id, cbor, created_at) VALUES (x'{hex}', x'a0', 1);"
    );
    inspect_execute_sql(&dir.0.join("local.sqlite"), &dek, &sql)?;
    Ok(())
}

#[test]
fn own_device_event_is_refused_and_not_stored() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    let env = [0xa0u8];
    assert_eq!(
        guard.store_peer_event(&input(0x11, 0x61, OCC, RCV, &env))?,
        PeerEventStoreOutcome::OwnDeviceEvent
    );
    assert_eq!(
        guard.store_peer_event_with_clock(
            &input(0x11, 0x62, OCC, RCV, &env),
            PeerClockEffect::AdvanceToEventTime
        )?,
        PeerEventStoreOutcome::OwnDeviceEvent
    );
    assert_eq!(peer_row_count(&_dir)?, "0");
    Ok(())
}

#[test]
fn event_id_used_by_local_event_is_a_conflict() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    insert_local_event(&_dir, 0x61)?;
    let env = [0xa0u8];
    assert_eq!(
        guard.store_peer_event(&input(0x51, 0x61, OCC, RCV, &env))?,
        PeerEventStoreOutcome::ConflictingEventId
    );
    assert_eq!(peer_row_count(&_dir)?, "0");
    Ok(())
}

#[test]
fn event_id_from_other_peer_device_is_a_conflict() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    let env = [0xa0u8];
    assert_eq!(
        guard.store_peer_event(&input(0x51, 0x61, OCC, RCV, &env))?,
        PeerEventStoreOutcome::Inserted
    );
    assert_eq!(
        guard.store_peer_event(&input(0x52, 0x61, OCC, RCV, &env))?,
        PeerEventStoreOutcome::ConflictingEventId
    );
    assert_eq!(
        guard.store_peer_event(&input(0x51, 0x61, OCC, RCV, &env))?,
        PeerEventStoreOutcome::AlreadyPresent
    );
    assert_eq!(peer_row_count(&_dir)?, "1");
    Ok(())
}

#[test]
fn conflict_never_advances_the_clock() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    let env = [0xa0u8];
    guard.store_peer_event(&input(0x51, 0x61, OCC, RCV, &env))?;
    let before = guard.last_local_occurred_at()?;
    assert_eq!(
        guard.store_peer_event_with_clock(
            &input(0x52, 0x61, OCC + 5_000, RCV, &env),
            PeerClockEffect::AdvanceToEventTime
        )?,
        PeerEventStoreOutcome::ConflictingEventId
    );
    assert_eq!(guard.last_local_occurred_at()?, before);
    Ok(())
}
