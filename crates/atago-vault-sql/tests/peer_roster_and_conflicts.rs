//! Contract tests for local store roster persistence, anti-rollback, peer chain heads,
//! equivocation rejection, and two-way cross-table `event_id` uniqueness (ADR-0143).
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

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use atago_core::actor_record::ActorStatus;
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{
    GENESIS_DEVICE_HEAD, KDF_SECRET_LEN, MLDSA65_PUBKEY_LEN, VAULT_DEK_LEN,
};
use atago_core::device_head::next_device_head;
use atago_core::device_record::DeviceStatus;
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::pos_m1::{
    encode_sale_body, SaleItemLine, SaleJournalIds, SaleSpec, EVENT_TYPE_SALE,
    POS_M1_SCHEMA_VERSION, QTY_SCALE,
};
use atago_core::preimage::device_preimage;
use atago_core::signer::{SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner};
use atago_core::vault_blob::VaultContext;
use atago_core::vault_gate::SubmitPinOutcome;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform, VaultPolicyOptions,
};
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::peer_roster::{
    RosterActorEntry, RosterCertEntry, RosterDeviceEntry, RosterOwnerKey, RosterOwnerKeyStatus,
    RosterSaveOutcome, StoreRiskTier, StoreRosterSnapshot, STORE_ROSTER_SCHEMA_V1,
};
use atago_vault_sql::peer_store::{
    PeerClockEffect, PeerEventInput, PeerEventStoreOutcome, VerifiedPeerStoreInput,
};
use atago_vault_sql::record::SignedRecordInput;
use atago_vault_store::io::StdIo;
use atago_vault_store::provision::provision_vault_with_options;
use atago_vault_store::state_store::FilePinStateStore;
use atago_vault_store::DiskVault;
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

static SEQ: AtomicU64 = AtomicU64::new(1);

const NOW_US: i64 = 1_800_000_000_000_000;
const TENANT_ID: [u8; 16] = [0x22u8; 16];
const OWN_DEV: u8 = 0x11;
const PEER_DEV: u8 = 0x51;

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
            self.0 = self.0.wrapping_add(17);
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
    ($dir:ident, $vault:ident, $guard:ident, $dev_byte:expr, $actor_byte:expr) => {
        let $dir = TempDirGuard::new("atago_peer_roster_sql")?;
        let device_id = DeviceId::from_bytes([$dev_byte; 16]);
        let actor_id = ActorId::from_bytes([$actor_byte; 16]);
        let dek = Zeroizing::new([0x44u8; VAULT_DEK_LEN]);
        let pin = b"123456";
        let ctx = VaultContext {
            device_id: device_id.as_bytes(),
            tenant_id: &TENANT_ID,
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

fn sample_roster(
    seq: u64,
    issued_at: i64,
    peer_head: Hash32,
    tier: StoreRiskTier,
) -> StoreRosterSnapshot {
    StoreRosterSnapshot {
        schema: STORE_ROSTER_SCHEMA_V1,
        tenant_id: TENANT_ID,
        roster_seq: seq,
        issued_at_micros: issued_at,
        store_tier: tier,
        owner_keys: vec![RosterOwnerKey {
            key_id: [0x91; 16],
            ed25519_pub: [0x92; 32],
            status: RosterOwnerKeyStatus::Active,
        }],
        devices: vec![RosterDeviceEntry {
            device_id: DeviceId::from_bytes([PEER_DEV; 16]),
            ed25519_pub: [0x52; 32],
            mldsa65_pub: [0x53; MLDSA65_PUBKEY_LEN],
            status: DeviceStatus::Active,
            server_device_head_hash: peer_head,
        }],
        actors: vec![RosterActorEntry {
            actor_id: ActorId::from_bytes([0x34; 16]),
            ed25519_pub: [0x35; 32],
            status: ActorStatus::Active,
        }],
        certs: vec![RosterCertEntry {
            cert_id: [0x81; 16],
            subject_actor_id: ActorId::from_bytes([0x34; 16]),
            cert_cbor: vec![0xa0],
            owner_sig_ed25519: [0x82; 64],
            revoked: false,
        }],
        revoked_cert_ids: BTreeSet::new(),
        server_roster_sig: None,
    }
}

#[test]
fn roster_round_trip_and_anti_rollback_protection() -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, _vault, guard, OWN_DEV, 0x33);
    let genesis = Hash32::from_bytes(GENESIS_DEVICE_HEAD);
    let server_signing_key = SigningKey::from_bytes(&[0x77u8; 32]);
    let server_pub = server_signing_key.verifying_key().to_bytes();

    let mut r2 = sample_roster(2, NOW_US, genesis, StoreRiskTier::Standard);
    let preimage2 = r2.signature_preimage()?;
    r2.server_roster_sig = Some(server_signing_key.sign(&preimage2).to_bytes());
    assert_eq!(
        guard.save_store_roster(&r2, NOW_US + 100, Some(&server_pub))?,
        RosterSaveOutcome::Saved
    );

    let loaded = guard
        .load_store_roster(&TENANT_ID)?
        .ok_or(DomainError::DatabaseCorrupt)?;
    assert_eq!(loaded.snapshot.roster_seq, 2);
    assert_eq!(loaded.snapshot.store_tier, StoreRiskTier::Standard);
    assert_eq!(loaded.received_at_micros, NOW_US + 100);

    let mut r1 = sample_roster(1, NOW_US + 5_000, genesis, StoreRiskTier::Standard);
    r1.server_roster_sig = Some(
        server_signing_key
            .sign(&r1.signature_preimage()?)
            .to_bytes(),
    );
    assert_eq!(
        guard.save_store_roster(&r1, NOW_US + 6_000, Some(&server_pub))?,
        RosterSaveOutcome::RollbackRejected
    );
    let after_rollback = guard
        .load_store_roster(&TENANT_ID)?
        .ok_or(DomainError::DatabaseCorrupt)?;
    assert_eq!(after_rollback.snapshot.roster_seq, 2);

    let mut tampered = r2.clone();
    tampered.roster_seq = 3;
    tampered.server_roster_sig = Some([0xffu8; 64]);
    assert_eq!(
        guard.save_store_roster(&tampered, NOW_US + 7_000, Some(&server_pub)),
        Err(DomainError::BadSignature)
    );
    Ok(())
}

fn valid_peer_envelope(tag: u64) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use atago_core::cbor::{encode, CborValue};
    Ok(encode(&CborValue::Map(vec![(
        "tag",
        CborValue::Uint(tag),
    )]))?)
}

#[test]
fn server_ahead_updates_peer_head_without_rewinding_newer_lan_head(
) -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, _vault, guard, OWN_DEV, 0x33);
    let peer_id = DeviceId::from_bytes([PEER_DEV; 16]);
    let genesis = Hash32::from_bytes(GENESIS_DEVICE_HEAD);

    let r1 = sample_roster(1, NOW_US, genesis, StoreRiskTier::Standard);
    assert_eq!(
        guard.save_store_roster(&r1, NOW_US, None)?,
        RosterSaveOutcome::Saved
    );
    assert_eq!(guard.peer_device_head(&peer_id)?, Some(genesis));

    let pre1 = device_preimage(
        &peer_id,
        &EventId::from_bytes([0x61; 16]),
        &genesis,
        NOW_US,
        &[0xa0],
    );
    let h1 = next_device_head(&pre1)?;
    let env1 = valid_peer_envelope(1)?;
    assert_eq!(
        guard.store_verified_peer_event(&VerifiedPeerStoreInput {
            event: PeerEventInput {
                device_id: peer_id,
                event_id: EventId::from_bytes([0x61; 16]),
                occurred_at_micros: NOW_US,
                envelope_cbor: &env1,
                received_at_micros: NOW_US + 10,
                clock_warning: false,
            },
            expected_prev_head: genesis,
            next_head: h1,
            clock_effect: PeerClockEffect::AdvanceToEventTime,
        })?,
        PeerEventStoreOutcome::Inserted
    );

    let pre2 = device_preimage(
        &peer_id,
        &EventId::from_bytes([0x62; 16]),
        &h1,
        NOW_US + 100,
        &[0xa0],
    );
    let h2 = next_device_head(&pre2)?;
    let env2 = valid_peer_envelope(2)?;
    assert_eq!(
        guard.store_verified_peer_event(&VerifiedPeerStoreInput {
            event: PeerEventInput {
                device_id: peer_id,
                event_id: EventId::from_bytes([0x62; 16]),
                occurred_at_micros: NOW_US + 100,
                envelope_cbor: &env2,
                received_at_micros: NOW_US + 110,
                clock_warning: false,
            },
            expected_prev_head: h1,
            next_head: h2,
            clock_effect: PeerClockEffect::AdvanceToEventTime,
        })?,
        PeerEventStoreOutcome::Inserted
    );
    assert_eq!(guard.peer_device_head(&peer_id)?, Some(h2));

    // Server only knows up to h1 while client already received h2 over LAN: must NOT rewind to h1.
    let r2_server_behind = sample_roster(2, NOW_US + 200, h1, StoreRiskTier::Standard);
    guard.save_store_roster(&r2_server_behind, NOW_US + 200, None)?;
    assert_eq!(guard.peer_device_head(&peer_id)?, Some(h2));

    // Server advances directly to an unseen h5 while this client was offline: must jump to h5.
    let h5 = Hash32::from_bytes([0x55u8; 32]);
    let r3_server_ahead = sample_roster(3, NOW_US + 300, h5, StoreRiskTier::Standard);
    guard.save_store_roster(&r3_server_ahead, NOW_US + 300, None)?;
    assert_eq!(guard.peer_device_head(&peer_id)?, Some(h5));
    Ok(())
}

#[test]
fn equivocating_peer_event_and_local_insert_colliding_with_peer_are_rejected(
) -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, _vault, guard, OWN_DEV, 0x33);
    let peer_id = DeviceId::from_bytes([PEER_DEV; 16]);
    let genesis = Hash32::from_bytes(GENESIS_DEVICE_HEAD);
    let roster = sample_roster(1, NOW_US, genesis, StoreRiskTier::Standard);
    guard.save_store_roster(&roster, NOW_US, None)?;

    let shared_event_id = EventId::from_bytes([0x99u8; 16]);
    let h1 = Hash32::from_bytes([0x12u8; 32]);
    let env_first = valid_peer_envelope(11)?;
    let first_outcome = guard.store_verified_peer_event(&VerifiedPeerStoreInput {
        event: PeerEventInput {
            device_id: peer_id,
            event_id: shared_event_id,
            occurred_at_micros: NOW_US,
            envelope_cbor: &env_first,
            received_at_micros: NOW_US + 10,
            clock_warning: false,
        },
        expected_prev_head: genesis,
        next_head: h1,
        clock_effect: PeerClockEffect::AdvanceToEventTime,
    })?;
    assert_eq!(first_outcome, PeerEventStoreOutcome::Inserted);

    // Same (device_id, event_id) with modified envelope bytes must be rejected as equivocation.
    let env_equiv = valid_peer_envelope(12)?;
    let equiv_outcome = guard.store_verified_peer_event(&VerifiedPeerStoreInput {
        event: PeerEventInput {
            device_id: peer_id,
            event_id: shared_event_id,
            occurred_at_micros: NOW_US,
            envelope_cbor: &env_equiv,
            received_at_micros: NOW_US + 20,
            clock_warning: false,
        },
        expected_prev_head: h1,
        next_head: Hash32::from_bytes([0x13u8; 32]),
        clock_effect: PeerClockEffect::Hold,
    })?;
    assert_eq!(equiv_outcome, PeerEventStoreOutcome::EquivocatingEvent);

    // Two-way cross-table uniqueness: local record with same `event_id` at a completely different
    // timestamp (e.g. 5 hours later) must fail closed even though it targets `local_events`.
    let dev_signer = SoftwareEd25519DeviceSigner::new(
        DeviceId::from_bytes([OWN_DEV; 16]),
        Zeroizing::new([0x19u8; 32]),
    );
    let mut entropy = DetEntropy(9);
    let body = encode_sale_body(&SaleSpec {
        actor_id: ActorId::from_bytes([0x33; 16]),
        items: vec![SaleItemLine::from_qty_and_price(
            atago_core::ids::ItemId::from_bytes([0x77; 16]),
            QTY_SCALE,
            5_000,
        )?],
        journal_ids: SaleJournalIds {
            debit_cash_entry_id: [0x01; 16],
            credit_sales_entry_id: [0x02; 16],
        },
    })?;
    let five_hours_later = NOW_US + (5 * 3_600 * 1_000_000);
    let cert_win = CertValidityWindow::new(NOW_US - 1_000_000, five_hours_later + 1_000_000)?;
    let res = guard.record(
        &mut _vault,
        &dev_signer,
        &mut entropy,
        MonotonicMicros(2_000_000),
        &SignedRecordInput {
            event_id: shared_event_id,
            schema: POS_M1_SCHEMA_VERSION,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &body,
            occurred_at_micros: five_hours_later,
            cert_validity: cert_win,
            step_up: None,
        },
    );
    assert_eq!(res, Err(DomainError::DatabaseFailed));
    Ok(())
}

#[test]
fn wire_cbor_round_trip_and_strict_decode_validation() -> Result<(), Box<dyn std::error::Error>> {
    let genesis = Hash32::from_bytes(GENESIS_DEVICE_HEAD);
    let server_signing_key = SigningKey::from_bytes(&[0x78u8; 32]);
    let mut snap = sample_roster(3, NOW_US, genesis, StoreRiskTier::HighValue);
    let preimage = snap.signature_preimage()?;
    snap.server_roster_sig = Some(server_signing_key.sign(&preimage).to_bytes());

    let encoded = snap.to_wire_cbor()?;
    let decoded = StoreRosterSnapshot::from_wire_cbor(&encoded)?;
    assert_eq!(decoded, snap);

    let bad_cbor = atago_core::cbor::encode(&atago_core::cbor::CborValue::Map(vec![(
        "schema",
        atago_core::cbor::CborValue::Uint(99),
    )]))?;
    assert_eq!(
        StoreRosterSnapshot::from_wire_cbor(&bad_cbor),
        Err(DomainError::InvalidSchemaVersion)
    );
    assert_eq!(
        StoreRosterSnapshot::from_wire_cbor(&[0xff, 0x00]),
        Err(DomainError::MalformedCbor)
    );
    Ok(())
}

#[test]
fn save_store_roster_rejects_same_seq_older_timestamp_and_weak_server_key(
) -> Result<(), Box<dyn std::error::Error>> {
    open_guard!(_dir, _vault, guard, OWN_DEV, 0x33);
    let genesis = Hash32::from_bytes(GENESIS_DEVICE_HEAD);
    let server_signing_key = SigningKey::from_bytes(&[0x79u8; 32]);
    let server_pub = server_signing_key.verifying_key().to_bytes();

    let mut r2 = sample_roster(2, NOW_US, genesis, StoreRiskTier::Standard);
    r2.server_roster_sig = Some(
        server_signing_key
            .sign(&r2.signature_preimage()?)
            .to_bytes(),
    );
    assert_eq!(
        guard.save_store_roster(&r2, NOW_US, Some(&server_pub))?,
        RosterSaveOutcome::Saved
    );

    let mut r2_older_ts = sample_roster(2, NOW_US - 1_000, genesis, StoreRiskTier::Standard);
    r2_older_ts.server_roster_sig = Some(
        server_signing_key
            .sign(&r2_older_ts.signature_preimage()?)
            .to_bytes(),
    );
    assert_eq!(
        guard.save_store_roster(&r2_older_ts, NOW_US + 50, Some(&server_pub))?,
        RosterSaveOutcome::RollbackRejected
    );

    // Weak / all-zero server public key must fail closed
    let weak_pub = [0u8; 32];
    assert!(guard
        .save_store_roster(&r2, NOW_US + 100, Some(&weak_pub))
        .is_err());
    Ok(())
}
