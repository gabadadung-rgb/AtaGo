//! LAN bucket row streaming contract (ADR-0142 decision 6, RFC section 4.3).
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

use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{KDF_SECRET_LEN, VAULT_DEK_LEN};
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::{ActorId, DeviceId, EventId, ItemId};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::pos_m1::{
    encode_sale_body, SaleItemLine, SaleJournalIds, SaleSpec, EVENT_TYPE_SALE,
    POS_M1_SCHEMA_VERSION, QTY_SCALE,
};
use atago_core::signer::{
    SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner, SoftwareMldsa65DeviceSigner,
};
use atago_core::vault_blob::VaultContext;
use atago_core::vault_gate::SubmitPinOutcome;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform, VaultPolicyOptions,
};
use atago_core::vault_unlock::VaultSessionPort;
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::inspect_execute_sql;
use atago_vault_sql::lan_bucket_rows::{LanBucketOrigin, LanBucketRowsError};
use atago_vault_sql::peer_store::{PeerEventInput, PeerEventStoreOutcome};
use atago_vault_sql::record::SignedRecordInput;
use atago_vault_sql::recovery::OutboxStatus;
use atago_vault_store::io::StdIo;
use atago_vault_store::provision::provision_vault_with_options;
use atago_vault_store::state_store::FilePinStateStore;
use atago_vault_store::DiskVault;
use zeroize::Zeroizing;

static SEQ: AtomicU64 = AtomicU64::new(1);

const OWN_DEVICE_BYTE: u8 = 0x11;
const PEER_DEVICE_BYTE: u8 = 0x51;
const ACTOR_BYTE: u8 = 0x33;
const NOW_BASE_MICROS: u64 = 1_000_000;
const T0: i64 = 1_800_000_000_000_000;
const CERT_NOT_AFTER: i64 = 9_000_000_000_000_000;

type Guard = GuardedDb<SoftwareEd25519ActorSigner, SoftwareMldsa65DeviceSigner>;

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
    ($dir:ident, $vault:ident, $guard:ident, $signer:ident, $entropy:ident) => {
        let $dir = TempDirGuard::new("atago_lan_rows")?;
        let device_id = DeviceId::from_bytes([OWN_DEVICE_BYTE; 16]);
        let tenant_id = [0x22u8; 16];
        let actor_id = ActorId::from_bytes([ACTOR_BYTE; 16]);
        let dek = Zeroizing::new([0x44u8; VAULT_DEK_LEN]);
        let pin = b"123456";
        let ctx = VaultContext {
            device_id: device_id.as_bytes(),
            tenant_id: &tenant_id,
        };
        let secret = FixedSecret([0x55u8; KDF_SECRET_LEN]);
        let security = HwSecurity;
        let mut $entropy = DetEntropy(1);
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
            &mut $entropy,
        )?;
        let mut $vault = DiskVault::open(store, 300)?;
        let now = MonotonicMicros(NOW_BASE_MICROS);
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
        let $signer = SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0x77u8; 32]));
        #[allow(unused_mut)]
        let mut $guard = GuardedDb::open_with_dek_mldsa_policy(
            &$dir.0.join("local.sqlite"),
            &mut $vault,
            device_id,
            actor,
            &assessment,
            &mut $entropy,
            now,
        )?;
    };
}

#[derive(Debug, PartialEq, Eq)]
struct Seen {
    origin: LanBucketOrigin,
    event_id: EventId,
    at: i64,
    envelope_len: usize,
}

fn collect(guard: &Guard, from: i64, to: i64) -> Result<Vec<Seen>, LanBucketRowsError<()>> {
    let mut out = Vec::new();
    guard.for_each_lan_bucket_row(from, to, |row| {
        out.push(Seen {
            origin: row.origin,
            event_id: row.event_id,
            at: row.occurred_at_us,
            envelope_len: row.envelope_cbor.len(),
        });
        Ok::<(), ()>(())
    })?;
    Ok(out)
}

fn ids(seen: &[Seen]) -> Vec<EventId> {
    seen.iter().map(|row| row.event_id).collect()
}

fn eids(bytes: &[u8]) -> Vec<EventId> {
    bytes
        .iter()
        .map(|b| EventId::from_bytes([*b; 16]))
        .collect()
}

fn record_sale<V: VaultSessionPort>(
    guard: &mut Guard,
    vault: &mut V,
    signer: &SoftwareEd25519DeviceSigner,
    entropy: &mut DetEntropy,
    event_byte: u8,
    occurred: i64,
) -> Result<i64, Box<dyn std::error::Error>> {
    let actor_id = ActorId::from_bytes([ACTOR_BYTE; 16]);
    let line =
        SaleItemLine::from_qty_and_price(ItemId::from_bytes([0x99u8; 16]), QTY_SCALE * 2, 5_000)?;
    let body_cbor = encode_sale_body(&SaleSpec {
        actor_id,
        items: vec![line],
        journal_ids: SaleJournalIds {
            debit_cash_entry_id: [0xa1u8; 16],
            credit_sales_entry_id: [0xa2u8; 16],
        },
    })?;
    let cert = CertValidityWindow::new(0, CERT_NOT_AFTER)?;
    let now = MonotonicMicros(NOW_BASE_MICROS + u64::from(event_byte));
    let effective = guard.record(
        vault,
        signer,
        entropy,
        now,
        &SignedRecordInput {
            event_id: EventId::from_bytes([event_byte; 16]),
            schema: POS_M1_SCHEMA_VERSION,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &body_cbor,
            occurred_at_micros: occurred,
            cert_validity: cert,
            step_up: None,
        },
    )?;
    Ok(effective)
}

fn put_peer(
    guard: &Guard,
    event_byte: u8,
    occurred: i64,
    warned: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let envelope = [0xa0u8];
    let outcome = guard.store_peer_event(&PeerEventInput {
        device_id: DeviceId::from_bytes([PEER_DEVICE_BYTE; 16]),
        event_id: EventId::from_bytes([event_byte; 16]),
        occurred_at_micros: occurred,
        envelope_cbor: &envelope,
        received_at_micros: occurred,
        clock_warning: warned,
    })?;
    assert_eq!(outcome, PeerEventStoreOutcome::Inserted);
    Ok(())
}

fn set_status(
    dir: &TempDirGuard,
    event_byte: u8,
    status: i64,
) -> Result<(), Box<dyn std::error::Error>> {
    let dek = [0x44u8; VAULT_DEK_LEN];
    let hex = format!("{event_byte:02x}").repeat(16);
    let sql = format!("UPDATE sync_outbox SET status = {status} WHERE event_id = x'{hex}';");
    inspect_execute_sql(&dir.0.join("local.sqlite"), &dek, &sql)?;
    Ok(())
}

fn insert_bare_local_event(
    dir: &TempDirGuard,
    event_byte: u8,
    created_at: i64,
) -> Result<(), Box<dyn std::error::Error>> {
    let dek = [0x44u8; VAULT_DEK_LEN];
    let hex = format!("{event_byte:02x}").repeat(16);
    let sql = format!(
        "INSERT INTO local_events(event_id, cbor, created_at) VALUES (x'{hex}', x'a0', {created_at});"
    );
    inspect_execute_sql(&dir.0.join("local.sqlite"), &dek, &sql)?;
    Ok(())
}

#[test]
fn streams_a_local_event_with_its_time_and_envelope() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard, signer, entropy);
    let at = record_sale(&mut guard, &mut vault, &signer, &mut entropy, 0x61, T0)?;
    let seen = collect(&guard, at, at + 1)?;
    assert_eq!(seen.len(), 1);
    let first = seen.first().ok_or("missing row")?;
    assert_eq!(first.origin, LanBucketOrigin::Local);
    assert_eq!(first.event_id, EventId::from_bytes([0x61; 16]));
    assert_eq!(first.at, at);
    assert!(first.envelope_len > 0);
    Ok(())
}

#[test]
fn streams_peer_rows_including_clock_warned_ones() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard, _signer, _entropy);
    put_peer(&guard, 0x71, T0, false)?;
    put_peer(&guard, 0x72, T0 + 5, true)?;
    let seen = collect(&guard, T0, T0 + 10)?;
    assert_eq!(ids(&seen), eids(&[0x71, 0x72]));
    assert!(seen.iter().all(|row| row.origin == LanBucketOrigin::Peer));
    assert!(seen.iter().all(|row| row.envelope_len == 1));
    Ok(())
}

#[test]
fn window_start_is_inclusive_and_end_is_exclusive() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard, _signer, _entropy);
    put_peer(&guard, 0x71, T0, false)?;
    put_peer(&guard, 0x72, T0 + 10, false)?;
    put_peer(&guard, 0x73, T0 + 20, false)?;
    assert_eq!(ids(&collect(&guard, T0 + 10, T0 + 20)?), eids(&[0x72]));
    assert_eq!(
        ids(&collect(&guard, T0, T0 + 21)?),
        eids(&[0x71, 0x72, 0x73])
    );
    Ok(())
}

#[test]
fn rows_are_ordered_by_time_then_event_id_across_both_tables(
) -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard, signer, entropy);
    put_peer(&guard, 0x71, T0 + 10, false)?;
    put_peer(&guard, 0x70, T0 + 10, false)?;
    put_peer(&guard, 0x72, T0 + 30, false)?;
    record_sale(&mut guard, &mut vault, &signer, &mut entropy, 0x61, T0 + 20)?;
    let seen = collect(&guard, T0, T0 + 100)?;
    assert_eq!(ids(&seen), eids(&[0x70, 0x71, 0x61, 0x72]));
    Ok(())
}

#[test]
fn only_pending_sent_and_acked_local_events_are_included() -> Result<(), Box<dyn std::error::Error>>
{
    open_guard!(dir, vault, guard, signer, entropy);
    let plan: [(u8, i64); 6] = [
        (0x61, 0),
        (0x62, 10),
        (0x63, 20),
        (0x64, 30),
        (0x65, 40),
        (0x66, 50),
    ];
    for (byte, offset) in plan {
        record_sale(
            &mut guard,
            &mut vault,
            &signer,
            &mut entropy,
            byte,
            T0 + offset,
        )?;
    }
    set_status(&dir, 0x62, OutboxStatus::Sent as i64)?;
    set_status(&dir, 0x63, OutboxStatus::Acked as i64)?;
    set_status(&dir, 0x64, OutboxStatus::Rejected as i64)?;
    set_status(&dir, 0x65, OutboxStatus::Superseded as i64)?;
    set_status(&dir, 0x66, OutboxStatus::NeedsRecovery as i64)?;
    let seen = collect(&guard, T0, T0 + 1_000)?;
    assert_eq!(ids(&seen), eids(&[0x61, 0x62, 0x63]));
    Ok(())
}

#[test]
fn local_event_without_outbox_row_is_corrupt() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(dir, vault, guard, _signer, _entropy);
    insert_bare_local_event(&dir, 0x61, T0 + 5)?;
    assert_eq!(
        collect(&guard, T0, T0 + 10),
        Err(LanBucketRowsError::Database(DomainError::DatabaseCorrupt))
    );
    Ok(())
}

#[test]
fn unknown_outbox_status_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(dir, vault, guard, signer, entropy);
    let at = record_sale(&mut guard, &mut vault, &signer, &mut entropy, 0x61, T0)?;
    set_status(&dir, 0x61, 99)?;
    assert!(matches!(
        collect(&guard, at, at + 1),
        Err(LanBucketRowsError::Database(_))
    ));
    Ok(())
}

#[test]
fn visitor_error_stops_the_stream() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard, _signer, _entropy);
    put_peer(&guard, 0x71, T0, false)?;
    put_peer(&guard, 0x72, T0 + 1, false)?;
    put_peer(&guard, 0x73, T0 + 2, false)?;
    let mut visited = 0usize;
    let got = guard.for_each_lan_bucket_row(T0, T0 + 100, |_row| {
        visited += 1;
        if visited == 2 {
            Err("stop")
        } else {
            Ok(())
        }
    });
    assert_eq!(got, Err(LanBucketRowsError::Visitor("stop")));
    assert_eq!(visited, 2);
    Ok(())
}

#[test]
fn empty_window_visits_nothing() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard, _signer, _entropy);
    assert!(collect(&guard, T0, T0 + 1)?.is_empty());
    Ok(())
}

#[test]
fn invalid_windows_are_refused() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard, _signer, _entropy);
    let bad = Err(LanBucketRowsError::Database(DomainError::InvalidTimestamp));
    assert_eq!(collect(&guard, -1, 10), bad);
    assert_eq!(collect(&guard, 10, 10), bad);
    assert_eq!(collect(&guard, 10, 5), bad);
    Ok(())
}

#[test]
fn locked_vault_is_refused() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, vault, guard, _signer, _entropy);
    guard.lock_on_shift_change(&mut vault);
    assert_eq!(
        collect(&guard, T0, T0 + 1),
        Err(LanBucketRowsError::Database(DomainError::VaultLocked))
    );
    Ok(())
}
