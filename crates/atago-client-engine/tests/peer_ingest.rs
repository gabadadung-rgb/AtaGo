//! Peer ingest contract tests: envelope -> bounded peer HLC -> atomic store (ADR-0142, RFC 3).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use atago_client_engine::peer_envelope::PeerEnvelopeError;
use atago_client_engine::peer_hlc::{PeerHlcError, LAN_PEER_DRIFT_BOUND_MICROS};
use atago_client_engine::peer_ingest::{
    ingest_peer_event, plan_peer_ingest, PeerClockInputs, PeerIngestError, PeerIngestOutcome,
};
use atago_client_engine::types::{SessionServerAnchor, TimeSource};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    ED25519_SIG_LEN, KDF_SECRET_LEN, KEY_DEVICE_ID, KEY_DEVICE_PREV_HASH, KEY_EVENT_ID,
    KEY_OCCURRED_AT, KEY_PAYLOAD, KEY_SIG_ACTOR_ED25519, KEY_SIG_ED25519, KEY_SIG_MLDSA65,
    MLDSA65_SIG_LEN, VAULT_DEK_LEN,
};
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
use atago_vault_sql::peer_store::PeerClockEffect;
use atago_vault_store::io::StdIo;
use atago_vault_store::provision::provision_vault_with_options;
use atago_vault_store::state_store::FilePinStateStore;
use atago_vault_store::DiskVault;
use zeroize::Zeroizing;

static SEQ: AtomicU64 = AtomicU64::new(1);

const NOW: i64 = 1_800_000_000_000_000;
const RCV: i64 = NOW + 500_000;
const OWN_DEV: u8 = 0x11;
const PEER_DEV: u8 = 0x51;

struct FakeTime {
    mono: u64,
    unix: i64,
}
impl TimeSource for FakeTime {
    fn now_monotonic_micros(&self) -> u64 {
        self.mono
    }
    fn now_unix_micros(&self) -> i64 {
        self.unix
    }
}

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
        let $dir = TempDirGuard::new("atago_peer_ingest")?;
        let device_id = DeviceId::from_bytes([OWN_DEV; 16]);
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

fn envelope(dev: u8, ev: u8, occurred: i64) -> Result<Vec<u8>, DomainError> {
    let occurred = u64::try_from(occurred).map_err(|_| DomainError::InvalidTimestamp)?;
    let event = [ev; 16];
    let device = [dev; 16];
    let sig_ed = [0x01u8; ED25519_SIG_LEN];
    let sig_ml = [0x02u8; MLDSA65_SIG_LEN];
    let sig_actor = [0x03u8; ED25519_SIG_LEN];
    encode(&CborValue::Map(vec![
        (KEY_EVENT_ID, CborValue::Bytes(&event)),
        (KEY_DEVICE_ID, CborValue::Bytes(&device)),
        (KEY_DEVICE_PREV_HASH, CborValue::Bytes(&[0u8; 32])),
        (KEY_OCCURRED_AT, CborValue::Uint(occurred)),
        (KEY_PAYLOAD, CborValue::Bytes(&[0xa0])),
        (KEY_SIG_ED25519, CborValue::Bytes(&sig_ed)),
        (KEY_SIG_MLDSA65, CborValue::Bytes(&sig_ml)),
        (KEY_SIG_ACTOR_ED25519, CborValue::Bytes(&sig_actor)),
    ]))
}

fn clock() -> PeerClockInputs {
    PeerClockInputs {
        physical_now_us: NOW,
        trusted_anchor_us: None,
    }
}

const PLAUSIBLE: i64 = NOW + 1_000_000;
const WARNED: i64 = NOW + LAN_PEER_DRIFT_BOUND_MICROS + 1_000_000;

#[test]
fn plan_plausible_newer_event_advances_the_clock() -> Result<(), Box<dyn std::error::Error>> {
    let env = envelope(PEER_DEV, 0x61, PLAUSIBLE)?;
    let plan = plan_peer_ingest(&env, RCV, None, clock())?;
    assert_eq!(plan.effect, PeerClockEffect::AdvanceToEventTime);
    assert!(!plan.input.clock_warning);
    assert_eq!(plan.input.device_id, DeviceId::from_bytes([PEER_DEV; 16]));
    assert_eq!(plan.input.event_id, EventId::from_bytes([0x61; 16]));
    assert_eq!(plan.input.occurred_at_micros, PLAUSIBLE);
    assert_eq!(plan.input.received_at_micros, RCV);
    assert_eq!(plan.input.envelope_cbor, env.as_slice());
    Ok(())
}

#[test]
fn plan_not_newer_event_holds_without_warning() -> Result<(), Box<dyn std::error::Error>> {
    let env = envelope(PEER_DEV, 0x61, PLAUSIBLE)?;
    let plan = plan_peer_ingest(&env, RCV, Some(NOW + 2_000_000), clock())?;
    assert_eq!(plan.effect, PeerClockEffect::Hold);
    assert!(!plan.input.clock_warning);
    Ok(())
}

#[test]
fn plan_far_ahead_event_holds_with_warning() -> Result<(), Box<dyn std::error::Error>> {
    let env = envelope(PEER_DEV, 0x61, WARNED)?;
    let plan = plan_peer_ingest(&env, RCV, None, clock())?;
    assert_eq!(plan.effect, PeerClockEffect::Hold);
    assert!(plan.input.clock_warning);
    Ok(())
}

#[test]
fn plan_active_server_anchor_widens_the_plausible_window() -> Result<(), Box<dyn std::error::Error>>
{
    let env = envelope(PEER_DEV, 0x61, NOW + 400_000_000)?;
    let with_anchor = PeerClockInputs {
        physical_now_us: NOW,
        trusted_anchor_us: Some(NOW + 200_000_000),
    };
    let plan = plan_peer_ingest(&env, RCV, None, with_anchor)?;
    assert_eq!(plan.effect, PeerClockEffect::AdvanceToEventTime);
    assert!(!plan.input.clock_warning);
    let without = plan_peer_ingest(&env, RCV, None, clock())?;
    assert!(without.input.clock_warning);
    Ok(())
}

#[test]
fn plan_rejects_malformed_envelope() {
    assert_eq!(
        plan_peer_ingest(&[0xff], RCV, None, clock()).err(),
        Some(PeerIngestError::Envelope(
            PeerEnvelopeError::MalformedEnvelope
        ))
    );
}

#[test]
fn plan_rejects_negative_physical_clock() -> Result<(), Box<dyn std::error::Error>> {
    let env = envelope(PEER_DEV, 0x61, PLAUSIBLE)?;
    let bad = PeerClockInputs {
        physical_now_us: -1,
        trusted_anchor_us: None,
    };
    assert_eq!(
        plan_peer_ingest(&env, RCV, None, bad).err(),
        Some(PeerIngestError::Clock(PeerHlcError::InvalidTimestamp))
    );
    Ok(())
}

#[test]
fn plan_rejects_negative_local_clock_state() -> Result<(), Box<dyn std::error::Error>> {
    let env = envelope(PEER_DEV, 0x61, PLAUSIBLE)?;
    assert_eq!(
        plan_peer_ingest(&env, RCV, Some(-1), clock()).err(),
        Some(PeerIngestError::Clock(PeerHlcError::InvalidLocalState))
    );
    Ok(())
}

#[test]
fn sample_reads_physical_clock_and_server_anchor() {
    let time = FakeTime {
        mono: 5_000_000,
        unix: NOW,
    };
    let without = PeerClockInputs::sample(&time, None);
    assert_eq!(without.physical_now_us, NOW);
    assert_eq!(without.trusted_anchor_us, None);
    let anchor = SessionServerAnchor {
        last_server_now_us: NOW + 10,
        monotonic_at_sync_us: 1_000_000,
    };
    let with = PeerClockInputs::sample(&time, Some(&anchor));
    assert_eq!(with.trusted_anchor_us, Some(NOW + 10 + 4_000_000));
}

#[test]
fn ingest_plausible_event_is_stored_and_advances_the_clock(
) -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    let env = envelope(PEER_DEV, 0x61, PLAUSIBLE)?;
    assert_eq!(
        ingest_peer_event(&guard, &env, RCV, clock())?,
        PeerIngestOutcome::Inserted
    );
    assert_eq!(guard.last_local_occurred_at()?, Some(PLAUSIBLE));
    Ok(())
}

#[test]
fn ingest_far_ahead_event_is_stored_with_warning_and_clock_unchanged(
) -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    let before = guard.last_local_occurred_at()?;
    let env = envelope(PEER_DEV, 0x61, WARNED)?;
    assert_eq!(
        ingest_peer_event(&guard, &env, RCV, clock())?,
        PeerIngestOutcome::InsertedWithClockWarning
    );
    assert_eq!(guard.last_local_occurred_at()?, before);
    Ok(())
}

#[test]
fn ingest_duplicate_is_already_present() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    let env = envelope(PEER_DEV, 0x61, PLAUSIBLE)?;
    ingest_peer_event(&guard, &env, RCV, clock())?;
    assert_eq!(
        ingest_peer_event(&guard, &env, RCV, clock())?,
        PeerIngestOutcome::AlreadyPresent
    );
    assert_eq!(guard.last_local_occurred_at()?, Some(PLAUSIBLE));
    Ok(())
}

#[test]
fn ingest_older_event_keeps_the_newer_local_clock() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    let newer = envelope(PEER_DEV, 0x61, NOW + 2_000_000)?;
    let older = envelope(PEER_DEV, 0x62, PLAUSIBLE)?;
    ingest_peer_event(&guard, &newer, RCV, clock())?;
    assert_eq!(
        ingest_peer_event(&guard, &older, RCV, clock())?,
        PeerIngestOutcome::Inserted
    );
    assert_eq!(guard.last_local_occurred_at()?, Some(NOW + 2_000_000));
    Ok(())
}

#[test]
fn ingest_own_device_event_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    let env = envelope(OWN_DEV, 0x61, PLAUSIBLE)?;
    assert_eq!(
        ingest_peer_event(&guard, &env, RCV, clock())?,
        PeerIngestOutcome::OwnDeviceEvent
    );
    Ok(())
}

#[test]
fn ingest_event_id_from_other_device_is_a_conflict() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    let first = envelope(PEER_DEV, 0x61, PLAUSIBLE)?;
    let clash = envelope(0x52, 0x61, PLAUSIBLE)?;
    ingest_peer_event(&guard, &first, RCV, clock())?;
    assert_eq!(
        ingest_peer_event(&guard, &clash, RCV, clock())?,
        PeerIngestOutcome::ConflictingEventId
    );
    Ok(())
}

#[test]
fn ingest_malformed_envelope_changes_nothing() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    let before = guard.last_local_occurred_at()?;
    assert_eq!(
        ingest_peer_event(&guard, &[0xff], RCV, clock()),
        Err(PeerIngestError::Envelope(
            PeerEnvelopeError::MalformedEnvelope
        ))
    );
    assert_eq!(guard.last_local_occurred_at()?, before);
    Ok(())
}

#[test]
fn ingest_with_locked_vault_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard);
    guard.lock_on_shift_change(&mut vault);
    let env = envelope(PEER_DEV, 0x61, PLAUSIBLE)?;
    assert_eq!(
        ingest_peer_event(&guard, &env, RCV, clock()),
        Err(PeerIngestError::Store(DomainError::VaultLocked))
    );
    Ok(())
}
