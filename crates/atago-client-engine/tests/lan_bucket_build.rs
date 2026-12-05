//! LAN bucket builder contract (ADR-0142 decisions 6 and 7, RFC section 4.3).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use atago_client_engine::lan_bucket::{
    bucket_hash, BucketEntry, LanBucketError, LAN_BUCKET_SPAN_MICROS,
};
use atago_client_engine::lan_bucket_build::{
    build_lan_buckets, window_bounds, BucketAccumulator, LanBucketBuildError, LanBucketDigest,
    LAN_BUCKET_MAX_EVENTS, LAN_BUCKET_MAX_WINDOW_BUCKETS,
};
use atago_client_engine::peer_envelope::parse_peer_envelope;
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{
    ED25519_SIG_LEN, KDF_SECRET_LEN, KEY_DEVICE_ID, KEY_DEVICE_PREV_HASH, KEY_EVENT_ID,
    KEY_OCCURRED_AT, KEY_PAYLOAD, KEY_SIG_ACTOR_ED25519, KEY_SIG_ED25519, KEY_SIG_MLDSA65,
    MLDSA65_SIG_LEN, VAULT_DEK_LEN,
};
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
use atago_vault_sql::lan_bucket_rows::LanBucketOrigin;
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
const B0: i64 = T0 / LAN_BUCKET_SPAN_MICROS;
const CERT_NOT_AFTER: i64 = 9_000_000_000_000_000;

type Guard = GuardedDb<SoftwareEd25519ActorSigner, SoftwareMldsa65DeviceSigner>;
type TestResult = Result<(), Box<dyn std::error::Error>>;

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
        let $dir = TempDirGuard::new("atago_lan_build")?;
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

fn entry(byte: u8) -> BucketEntry {
    BucketEntry {
        event_id: EventId::from_bytes([byte; 16]),
        sig_digest: [byte; 32],
    }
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

fn entry_of(envelope_cbor: &[u8]) -> Result<BucketEntry, Box<dyn std::error::Error>> {
    let fields = parse_peer_envelope(envelope_cbor).map_err(|_| "envelope parse failed")?;
    Ok(BucketEntry {
        event_id: fields.event_id,
        sig_digest: fields.sig_digest,
    })
}

fn hash_of(
    bucket: i64,
    entries: &[BucketEntry],
) -> Result<LanBucketDigest, Box<dyn std::error::Error>> {
    let hash = bucket_hash(bucket, entries).map_err(|_| "bucket hash failed")?;
    Ok(LanBucketDigest {
        bucket_id: bucket,
        hash,
    })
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

fn put_peer_raw(guard: &Guard, event_byte: u8, row_at: i64, envelope_cbor: &[u8]) -> TestResult {
    let outcome = guard.store_peer_event(&PeerEventInput {
        device_id: DeviceId::from_bytes([PEER_DEVICE_BYTE; 16]),
        event_id: EventId::from_bytes([event_byte; 16]),
        occurred_at_micros: row_at,
        envelope_cbor,
        received_at_micros: row_at,
        clock_warning: false,
    })?;
    assert_eq!(outcome, PeerEventStoreOutcome::Inserted);
    Ok(())
}

fn put_peer(
    guard: &Guard,
    event_byte: u8,
    at: i64,
) -> Result<BucketEntry, Box<dyn std::error::Error>> {
    let env = envelope(PEER_DEVICE_BYTE, event_byte, at)?;
    put_peer_raw(guard, event_byte, at, &env)?;
    entry_of(&env)
}

fn local_entry(guard: &Guard) -> Result<BucketEntry, Box<dyn std::error::Error>> {
    let mut found: Option<Vec<u8>> = None;
    guard.for_each_lan_bucket_row(T0, T0 + LAN_BUCKET_SPAN_MICROS, |row| {
        if row.origin == LanBucketOrigin::Local {
            found = Some(row.envelope_cbor.to_vec());
        }
        Ok::<(), ()>(())
    })?;
    entry_of(&found.ok_or("no local row")?)
}

fn set_status(dir: &TempDirGuard, event_byte: u8, status: i64) -> TestResult {
    let dek = [0x44u8; VAULT_DEK_LEN];
    let hex = format!("{event_byte:02x}").repeat(16);
    let sql = format!("UPDATE sync_outbox SET status = {status} WHERE event_id = x'{hex}';");
    inspect_execute_sql(&dir.0.join("local.sqlite"), &dek, &sql)?;
    Ok(())
}

// ---- pure window rules ----

#[test]
fn limits_match_adr_decision_7() {
    assert_eq!(LAN_BUCKET_MAX_WINDOW_BUCKETS, 169);
    assert_eq!(LAN_BUCKET_MAX_EVENTS, 10_000);
}

#[test]
fn window_single_bucket_has_inclusive_start_and_exclusive_end() {
    assert_eq!(
        window_bounds(B0, B0),
        Ok((
            B0 * LAN_BUCKET_SPAN_MICROS,
            (B0 + 1) * LAN_BUCKET_SPAN_MICROS
        ))
    );
}

#[test]
fn window_max_width_is_accepted_and_one_more_is_refused() {
    assert!(window_bounds(B0, B0 + LAN_BUCKET_MAX_WINDOW_BUCKETS - 1).is_ok());
    assert_eq!(
        window_bounds(B0, B0 + LAN_BUCKET_MAX_WINDOW_BUCKETS),
        Err(LanBucketBuildError::WindowTooWide)
    );
}

#[test]
fn window_invalid_ranges_are_refused() {
    assert_eq!(window_bounds(-1, 0), Err(LanBucketBuildError::InvalidRange));
    assert_eq!(window_bounds(5, 4), Err(LanBucketBuildError::InvalidRange));
    assert_eq!(
        window_bounds(i64::MAX, i64::MAX),
        Err(LanBucketBuildError::InvalidRange)
    );
}

// ---- pure accumulator rules ----

#[test]
fn accumulator_groups_by_bucket_in_order() -> TestResult {
    let mut acc = BucketAccumulator::new(LAN_BUCKET_MAX_EVENTS);
    acc.push(7, entry(0x01))?;
    acc.push(7, entry(0x02))?;
    acc.push(9, entry(0x03))?;
    let got = acc.finish()?;
    assert_eq!(
        got,
        vec![
            hash_of(7, &[entry(0x01), entry(0x02)])?,
            hash_of(9, &[entry(0x03)])?
        ]
    );
    Ok(())
}

#[test]
fn accumulator_hash_ignores_push_order() -> TestResult {
    let mut forward = BucketAccumulator::new(LAN_BUCKET_MAX_EVENTS);
    forward.push(7, entry(0x01))?;
    forward.push(7, entry(0x02))?;
    let mut backward = BucketAccumulator::new(LAN_BUCKET_MAX_EVENTS);
    backward.push(7, entry(0x02))?;
    backward.push(7, entry(0x01))?;
    assert_eq!(forward.finish()?, backward.finish()?);
    Ok(())
}

#[test]
fn accumulator_refuses_a_bucket_over_the_limit() -> TestResult {
    let mut acc = BucketAccumulator::new(2);
    acc.push(7, entry(0x01))?;
    acc.push(7, entry(0x02))?;
    assert_eq!(
        acc.push(7, entry(0x03)),
        Err(LanBucketBuildError::BucketTooLarge)
    );
    Ok(())
}

#[test]
fn accumulator_limit_applies_per_bucket_not_in_total() -> TestResult {
    let mut acc = BucketAccumulator::new(1);
    acc.push(7, entry(0x01))?;
    acc.push(8, entry(0x02))?;
    assert_eq!(acc.finish()?.len(), 2);
    Ok(())
}

#[test]
fn accumulator_duplicate_event_id_is_refused() -> TestResult {
    let mut acc = BucketAccumulator::new(LAN_BUCKET_MAX_EVENTS);
    acc.push(7, entry(0x01))?;
    acc.push(7, entry(0x01))?;
    assert_eq!(
        acc.finish(),
        Err(LanBucketBuildError::Bucket(
            LanBucketError::DuplicateEventId
        ))
    );
    Ok(())
}

#[test]
fn accumulator_out_of_order_bucket_is_refused() -> TestResult {
    let mut acc = BucketAccumulator::new(LAN_BUCKET_MAX_EVENTS);
    acc.push(9, entry(0x01))?;
    assert_eq!(
        acc.push(7, entry(0x02)),
        Err(LanBucketBuildError::OutOfOrder)
    );
    Ok(())
}

#[test]
fn accumulator_without_rows_finishes_empty() -> TestResult {
    assert!(BucketAccumulator::new(LAN_BUCKET_MAX_EVENTS)
        .finish()?
        .is_empty());
    Ok(())
}

// ---- database-backed builder ----

#[test]
fn empty_database_gives_no_digests() -> TestResult {
    open_guard!(_dir, vault, guard, _signer, _entropy);
    assert!(build_lan_buckets(&guard, B0, B0)?.is_empty());
    Ok(())
}

#[test]
fn local_and_peer_events_in_the_same_hour_share_one_bucket_hash() -> TestResult {
    open_guard!(_dir, vault, guard, signer, entropy);
    let at = record_sale(&mut guard, &mut vault, &signer, &mut entropy, 0x61, T0 + 10)?;
    assert_eq!(at, T0 + 10);
    let peer = put_peer(&guard, 0x71, T0 + 20)?;
    let local = local_entry(&guard)?;
    let expected = hash_of(B0, &[peer, local])?;
    assert_eq!(build_lan_buckets(&guard, B0, B0)?, vec![expected]);
    Ok(())
}

#[test]
fn several_buckets_are_returned_in_ascending_order() -> TestResult {
    open_guard!(_dir, vault, guard, _signer, _entropy);
    let first = put_peer(&guard, 0x71, T0 + 5)?;
    let second = put_peer(&guard, 0x72, T0 + LAN_BUCKET_SPAN_MICROS + 5)?;
    let got = build_lan_buckets(&guard, B0, B0 + 1)?;
    assert_eq!(
        got,
        vec![hash_of(B0, &[first])?, hash_of(B0 + 1, &[second])?]
    );
    Ok(())
}

#[test]
fn rejected_local_events_do_not_form_a_bucket() -> TestResult {
    open_guard!(dir, vault, guard, signer, entropy);
    record_sale(&mut guard, &mut vault, &signer, &mut entropy, 0x61, T0 + 10)?;
    set_status(&dir, 0x61, OutboxStatus::Rejected as i64)?;
    assert!(build_lan_buckets(&guard, B0, B0)?.is_empty());
    Ok(())
}

#[test]
fn row_time_that_differs_from_the_envelope_fails_closed() -> TestResult {
    open_guard!(_dir, vault, guard, _signer, _entropy);
    let env = envelope(PEER_DEVICE_BYTE, 0x71, T0 + 20)?;
    put_peer_raw(&guard, 0x71, T0 + 30, &env)?;
    assert_eq!(
        build_lan_buckets(&guard, B0, B0),
        Err(LanBucketBuildError::EnvelopeMismatch)
    );
    Ok(())
}

#[test]
fn row_event_id_that_differs_from_the_envelope_fails_closed() -> TestResult {
    open_guard!(_dir, vault, guard, _signer, _entropy);
    let env = envelope(PEER_DEVICE_BYTE, 0x72, T0 + 20)?;
    put_peer_raw(&guard, 0x71, T0 + 20, &env)?;
    assert_eq!(
        build_lan_buckets(&guard, B0, B0),
        Err(LanBucketBuildError::EnvelopeMismatch)
    );
    Ok(())
}

#[test]
fn malformed_stored_envelope_fails_closed() -> TestResult {
    open_guard!(_dir, vault, guard, _signer, _entropy);
    put_peer_raw(&guard, 0x71, T0 + 20, &[0xa0])?;
    assert!(matches!(
        build_lan_buckets(&guard, B0, B0),
        Err(LanBucketBuildError::Envelope(_))
    ));
    Ok(())
}

#[test]
fn window_too_wide_is_refused_before_reading() -> TestResult {
    open_guard!(_dir, vault, guard, _signer, _entropy);
    assert_eq!(
        build_lan_buckets(&guard, B0, B0 + LAN_BUCKET_MAX_WINDOW_BUCKETS),
        Err(LanBucketBuildError::WindowTooWide)
    );
    Ok(())
}

#[test]
fn locked_vault_is_refused() -> TestResult {
    open_guard!(_dir, vault, guard, _signer, _entropy);
    guard.lock_on_shift_change(&mut vault);
    assert_eq!(
        build_lan_buckets(&guard, B0, B0),
        Err(LanBucketBuildError::Store(DomainError::VaultLocked))
    );
    Ok(())
}

// ---- real-row valve (ADR-0142 decision 7) ----

fn numbered_id(n: u32) -> [u8; 16] {
    let [b0, b1, b2, b3] = n.to_be_bytes();
    [
        b0, b1, b2, b3, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE,
    ]
}

fn envelope_n(n: u32, occurred: i64) -> Result<Vec<u8>, DomainError> {
    let occurred = u64::try_from(occurred).map_err(|_| DomainError::InvalidTimestamp)?;
    let event = numbered_id(n);
    let device = [PEER_DEVICE_BYTE; 16];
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

fn put_numbered(guard: &Guard, n: u32) -> TestResult {
    let at = T0 + i64::from(n);
    let env = envelope_n(n, at)?;
    let outcome = guard.store_peer_event(&PeerEventInput {
        device_id: DeviceId::from_bytes([PEER_DEVICE_BYTE; 16]),
        event_id: EventId::from_bytes(numbered_id(n)),
        occurred_at_micros: at,
        envelope_cbor: &env,
        received_at_micros: at,
        clock_warning: false,
    })?;
    assert_eq!(outcome, PeerEventStoreOutcome::Inserted);
    Ok(())
}

#[test]
fn bucket_of_exactly_the_limit_passes_and_one_more_is_refused_on_real_rows() -> TestResult {
    open_guard!(_dir, _vault, guard, _signer, _entropy);
    let limit = u32::try_from(LAN_BUCKET_MAX_EVENTS)?;
    for n in 0..limit {
        put_numbered(&guard, n)?;
    }
    assert_eq!(build_lan_buckets(&guard, B0, B0)?.len(), 1);
    put_numbered(&guard, limit)?;
    assert_eq!(
        build_lan_buckets(&guard, B0, B0),
        Err(LanBucketBuildError::BucketTooLarge)
    );
    Ok(())
}
