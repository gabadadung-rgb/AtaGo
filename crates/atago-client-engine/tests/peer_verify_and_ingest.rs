//! Fail-closed peer verification, roster freshness policy (30d/14d/21d standard, 14d HighValue),
//! non-blocking local cashier sales, and ClientEngineCore projection integration (ADR-0143).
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
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;

use atago_client_engine::constants::{
    HIGH_VALUE_ROSTER_MAX_AGE_DAYS, HIGH_VALUE_ROSTER_SOFT_WARN_DAYS, MICROS_PER_DAY,
    STANDARD_ROSTER_MAX_AGE_DAYS, STANDARD_ROSTER_SOFT_WARN_STAGE1_DAYS,
    STANDARD_ROSTER_SOFT_WARN_STAGE2_DAYS,
};
use atago_client_engine::peer_ingest::PeerClockInputs;
use atago_client_engine::peer_roster::{
    RosterActorEntry, RosterCertEntry, RosterDeviceEntry, RosterFreshnessLevel, RosterOwnerKey,
    RosterOwnerKeyStatus, StoreRiskTier, StoreRosterSnapshot, STORE_ROSTER_SCHEMA_V1,
};
use atago_client_engine::peer_verify::{
    pos_type_registry, verify_and_ingest_peer_event, PeerVerifyError, VerifiedPeerIngestOutcome,
};
use atago_client_engine::types::{
    ActorCredentials, EngineRuntimeConfig, Intent, ProvisionVaultRequest, TimeSource,
    UnlockVaultRequest,
};
use atago_client_engine::{ClientEngineCore, ClientEngineError, RosterStatusView};
use atago_core::actor_record::ActorStatus;
use atago_core::admit_profile::AdmitProfile;
use atago_core::catalog_lww::LwwWatermark;
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, GENESIS_DEVICE_HEAD, KDF_SECRET_LEN,
    KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA, KEY_SIG_ED25519,
    KEY_SIG_MLDSA65, KEY_TENANT_ID, MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN, VAULT_DEK_LEN,
};
use atago_core::decision::RejectCode;
use atago_core::device_record::DeviceStatus;
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32, ItemId};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::pos_m1::{
    encode_sale_body, encode_sale_reversal_body, SaleItemLine, SaleJournalIds, SaleReversalSpec,
    SaleSpec, EVENT_TYPE_SALE, EVENT_TYPE_SALE_REVERSAL, POS_M1_SCHEMA_VERSION, QTY_SCALE,
};
use atago_core::signer::{SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner};
use atago_core::vault_blob::VaultContext;
use atago_core::vault_gate::SubmitPinOutcome;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform, VaultPolicyOptions,
};
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::projection::LwwCatalogSnapshotItem;
use atago_vault_sql::record::SignedRecordInput;
use atago_vault_store::io::StdIo;
use atago_vault_store::provision::provision_vault_with_options;
use atago_vault_store::state_store::FilePinStateStore;
use atago_vault_store::DiskVault;
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

static SEQ: AtomicU64 = AtomicU64::new(1);

const BASE_NOW_US: i64 = 1_800_000_000_000_000;
const TENANT_ID: [u8; 16] = [0x22u8; 16];
const DEVICE_A: [u8; 16] = [0x11u8; 16];
const DEVICE_B: [u8; 16] = [0x51u8; 16];
const ACTOR_A: [u8; 16] = [0x31u8; 16];
const ACTOR_B: [u8; 16] = [0x32u8; 16];
const APPROVER_B: [u8; 16] = [0x33u8; 16];
const ITEM_BERAS: [u8; 16] = [0x77u8; 16];

#[derive(Clone)]
struct ControlledTime {
    mono_us: Arc<AtomicU64>,
    unix_us: Arc<AtomicI64>,
}
impl ControlledTime {
    fn new(mono: u64, unix: i64) -> Self {
        Self {
            mono_us: Arc::new(AtomicU64::new(mono)),
            unix_us: Arc::new(AtomicI64::new(unix)),
        }
    }
    fn set_unix(&self, unix: i64) {
        self.unix_us.store(unix, Ordering::SeqCst);
    }
}
impl TimeSource for ControlledTime {
    fn now_monotonic_micros(&self) -> u64 {
        self.mono_us.load(Ordering::SeqCst)
    }
    fn now_unix_micros(&self) -> i64 {
        self.unix_us.load(Ordering::SeqCst)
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
            self.0 = self.0.wrapping_add(19);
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

struct DeviceFixture {
    _dir: TempDirGuard,
    vault: DiskVault<StdIo>,
    guard: GuardedDb<SoftwareEd25519ActorSigner, atago_core::signer::SoftwareMldsa65DeviceSigner>,
    dev_signer: SoftwareEd25519DeviceSigner,
    dev_pub: [u8; 32],
    mldsa_pub: [u8; MLDSA65_PUBKEY_LEN],
    actor_pub: [u8; 32],
    entropy: DetEntropy,
}

fn open_device_fixture(
    dev_bytes: [u8; 16],
    dev_seed: [u8; 32],
    actor_bytes: [u8; 16],
    actor_seed: [u8; 32],
    entropy_seed: u8,
) -> Result<DeviceFixture, DomainError> {
    let dir = TempDirGuard::new("atago_peer_verify")?;
    let device_id = DeviceId::from_bytes(dev_bytes);
    let actor_id = ActorId::from_bytes(actor_bytes);
    let dek = Zeroizing::new([0x44u8; VAULT_DEK_LEN]);
    let pin = b"123456";
    let ctx = VaultContext {
        device_id: device_id.as_bytes(),
        tenant_id: &TENANT_ID,
    };
    let secret = FixedSecret([0x55u8; KDF_SECRET_LEN]);
    let security = HwSecurity;
    let mut entropy = DetEntropy(entropy_seed);
    let mut store = FilePinStateStore::open(
        dir.0.join("pin_state.bin"),
        dir.0.join("vault_dek.blob"),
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
    let mut vault = DiskVault::open(store, 300)?;
    let now = MonotonicMicros(1_000_000);
    let (outcome, assessment) = vault.unlock_with_options(
        pin,
        &ctx,
        &secret,
        &security,
        VaultPolicyOptions::default(),
        now,
    )?;
    assert_eq!(outcome, SubmitPinOutcome::Unlocked);
    let actor = SoftwareEd25519ActorSigner::new(actor_id, Zeroizing::new(actor_seed));
    let guard = GuardedDb::open_with_dek_mldsa_policy(
        &dir.0.join("local.sqlite"),
        &mut vault,
        device_id,
        actor,
        &assessment,
        &mut entropy,
        now,
    )?;
    let mldsa_pub = guard
        .mldsa_public_key()
        .ok_or(DomainError::DeviceMldsaKeyUnavailable)?;
    let dev_pub = SigningKey::from_bytes(&dev_seed).verifying_key().to_bytes();
    let actor_pub = SigningKey::from_bytes(&actor_seed)
        .verifying_key()
        .to_bytes();
    Ok(DeviceFixture {
        _dir: dir,
        vault,
        guard,
        dev_signer: SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new(dev_seed)),
        dev_pub,
        mldsa_pub,
        actor_pub,
        entropy,
    })
}

fn sign_cert(
    cert_id: [u8; 16],
    actor_id: [u8; 16],
    actions: &[&str],
    not_before: i64,
    not_after: i64,
    owner_seed: [u8; 32],
    revoked: bool,
) -> Result<RosterCertEntry, DomainError> {
    let cert_cbor = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&TENANT_ID)),
        (KEY_ACTOR_ID, CborValue::Bytes(&actor_id)),
        (KEY_ACTIONS, CborValue::TextList(actions.to_vec())),
        (
            KEY_NOT_BEFORE,
            CborValue::Uint(u64::try_from(not_before).map_err(|_| DomainError::InvalidTimestamp)?),
        ),
        (
            KEY_NOT_AFTER,
            CborValue::Uint(u64::try_from(not_after).map_err(|_| DomainError::InvalidTimestamp)?),
        ),
    ]))?;
    let mut preimage = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cert_cbor.len());
    preimage.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    preimage.extend_from_slice(&cert_cbor);
    let sig = SigningKey::from_bytes(&owner_seed)
        .sign(&preimage)
        .to_bytes();
    Ok(RosterCertEntry {
        cert_id,
        subject_actor_id: ActorId::from_bytes(actor_id),
        cert_cbor,
        owner_sig_ed25519: sig,
        revoked,
    })
}

fn record_peer_sale(
    peer: &mut DeviceFixture,
    event_id: EventId,
    occurred_at_us: i64,
    qty_scaled: u64,
) -> Result<Vec<u8>, DomainError> {
    let body = encode_sale_body(&SaleSpec {
        actor_id: ActorId::from_bytes(ACTOR_B),
        items: vec![SaleItemLine::from_qty_and_price(
            ItemId::from_bytes(ITEM_BERAS),
            qty_scaled,
            10_000,
        )?],
        journal_ids: SaleJournalIds {
            debit_cash_entry_id: [0x01; 16],
            credit_sales_entry_id: [0x02; 16],
        },
    })?;
    let win = CertValidityWindow::new(BASE_NOW_US - 10_000_000, BASE_NOW_US + 60 * MICROS_PER_DAY)?;
    let _ = peer.guard.record(
        &mut peer.vault,
        &peer.dev_signer,
        &mut peer.entropy,
        MonotonicMicros(2_000_000),
        &SignedRecordInput {
            event_id,
            schema: POS_M1_SCHEMA_VERSION,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &body,
            occurred_at_micros: occurred_at_us,
            cert_validity: win,
            step_up: None,
        },
    )?;
    peer.guard
        .read_local_event_cbor(&event_id)?
        .ok_or(DomainError::DatabaseCorrupt)
}

fn replace_envelope_sig(
    raw: &[u8],
    target_key: &str,
    new_sig: &[u8],
) -> Result<Vec<u8>, DomainError> {
    let decoded = decode_deterministic(raw)?;
    let CborValue::Map(entries) = decoded else {
        return Err(DomainError::MalformedCbor);
    };
    let mut owned: Vec<(&str, CborValue<'_>)> = Vec::with_capacity(entries.len());
    for (k, v) in entries {
        if k == target_key {
            owned.push((k, CborValue::Bytes(new_sig)));
        } else {
            owned.push((k, v));
        }
    }
    encode(&CborValue::Map(owned))
}

#[test]
fn verifies_real_mldsa65_ed25519_cert_step_up_and_chain_with_zero_hlc_side_effect_on_reject(
) -> Result<(), Box<dyn std::error::Error>> {
    let receiver = open_device_fixture(DEVICE_A, [0x11; 32], ACTOR_A, [0x12; 32], 1)?;
    let mut peer = open_device_fixture(DEVICE_B, [0x21; 32], ACTOR_B, [0x22; 32], 3)?;
    let owner_active_seed = [0x81u8; 32];
    let owner_grace_seed = [0x82u8; 32];
    let approver_seed = [0x23u8; 32];

    let owner_active_pub = SigningKey::from_bytes(&owner_active_seed)
        .verifying_key()
        .to_bytes();
    let owner_grace_pub = SigningKey::from_bytes(&owner_grace_seed)
        .verifying_key()
        .to_bytes();
    let approver_pub = SigningKey::from_bytes(&approver_seed)
        .verifying_key()
        .to_bytes();

    // Cert for cashier B signed with GRACE owner key (must be accepted!),
    // cert for approver B signed with ACTIVE owner key.
    let win_start = BASE_NOW_US - MICROS_PER_DAY;
    let win_end = BASE_NOW_US + 60 * MICROS_PER_DAY;
    let roster = StoreRosterSnapshot {
        schema: STORE_ROSTER_SCHEMA_V1,
        tenant_id: TENANT_ID,
        roster_seq: 1,
        issued_at_micros: BASE_NOW_US,
        store_tier: StoreRiskTier::Standard,
        owner_keys: vec![
            RosterOwnerKey {
                key_id: [0x01; 16],
                ed25519_pub: owner_active_pub,
                status: RosterOwnerKeyStatus::Active,
            },
            RosterOwnerKey {
                key_id: [0x02; 16],
                ed25519_pub: owner_grace_pub,
                status: RosterOwnerKeyStatus::Grace,
            },
        ],
        devices: vec![RosterDeviceEntry {
            device_id: DeviceId::from_bytes(DEVICE_B),
            ed25519_pub: peer.dev_pub,
            mldsa65_pub: peer.mldsa_pub,
            status: DeviceStatus::Active,
            server_device_head_hash: Hash32::from_bytes(GENESIS_DEVICE_HEAD),
        }],
        actors: vec![
            RosterActorEntry {
                actor_id: ActorId::from_bytes(ACTOR_B),
                ed25519_pub: peer.actor_pub,
                status: ActorStatus::Active,
            },
            RosterActorEntry {
                actor_id: ActorId::from_bytes(APPROVER_B),
                ed25519_pub: approver_pub,
                status: ActorStatus::Active,
            },
        ],
        certs: vec![
            sign_cert(
                [0xc1; 16],
                ACTOR_B,
                &[EVENT_TYPE_SALE, EVENT_TYPE_SALE_REVERSAL],
                win_start,
                win_end,
                owner_grace_seed,
                false,
            )?,
            sign_cert(
                [0xc2; 16],
                APPROVER_B,
                &["approve"],
                win_start,
                win_end,
                owner_active_seed,
                false,
            )?,
        ],
        revoked_cert_ids: BTreeSet::new(),
        server_roster_sig: None,
    };
    receiver
        .guard
        .save_store_roster(&roster, BASE_NOW_US, None)?;

    let ev1_id = EventId::from_bytes([0xe1; 16]);
    let ev1_time = BASE_NOW_US + 5_000_000;
    let ev1_cbor = record_peer_sale(&mut peer, ev1_id, ev1_time, QTY_SCALE)?;

    let ev2_id = EventId::from_bytes([0xe2; 16]);
    let ev2_time = BASE_NOW_US + 6_000_000;
    let sale_cbor = peer
        .guard
        .read_local_event_cbor(&ev1_id)?
        .ok_or(DomainError::DatabaseCorrupt)?;
    let _ = sale_cbor;
    let ev2_cbor = record_peer_sale(&mut peer, ev2_id, ev2_time, 2 * QTY_SCALE)?;

    let reg = pos_type_registry()?;
    let clock = PeerClockInputs {
        physical_now_us: BASE_NOW_US + 7_000_000,
        trusted_anchor_us: None,
    };

    // 1) Zero/bad ML-DSA-65 signature under Production must reject BEFORE advancing HLC!
    let bad_ml = replace_envelope_sig(&ev1_cbor, KEY_SIG_MLDSA65, &[0u8; MLDSA65_SIG_LEN])?;
    assert_eq!(
        verify_and_ingest_peer_event(
            &receiver.guard,
            &TENANT_ID,
            &bad_ml,
            BASE_NOW_US + 7_000_000,
            clock,
            &reg,
            AdmitProfile::Production,
        ),
        Err(PeerVerifyError::Rejected(RejectCode::BadDeviceSig))
    );
    assert_eq!(receiver.guard.last_local_occurred_at()?, None);

    // 2) Bad Ed25519 device signature must reject BEFORE advancing HLC!
    let bad_ed = replace_envelope_sig(&ev1_cbor, KEY_SIG_ED25519, &[0xffu8; 64])?;
    assert_eq!(
        verify_and_ingest_peer_event(
            &receiver.guard,
            &TENANT_ID,
            &bad_ed,
            BASE_NOW_US + 7_000_000,
            clock,
            &reg,
            AdmitProfile::Production,
        ),
        Err(PeerVerifyError::Rejected(RejectCode::BadDeviceSig))
    );
    assert_eq!(receiver.guard.last_local_occurred_at()?, None);

    // 3) Out-of-order ev2 before ev1 fails with DeviceChainGap and leaves HLC untouched!
    assert_eq!(
        verify_and_ingest_peer_event(
            &receiver.guard,
            &TENANT_ID,
            &ev2_cbor,
            BASE_NOW_US + 7_000_000,
            clock,
            &reg,
            AdmitProfile::Production,
        ),
        Err(PeerVerifyError::Rejected(RejectCode::DeviceChainGap))
    );
    assert_eq!(receiver.guard.last_local_occurred_at()?, None);

    // 4) In-order ev1 succeeds, advances HLC, then replay is idempotent (AlreadyPresent), then ev2 succeeds.
    assert_eq!(
        verify_and_ingest_peer_event(
            &receiver.guard,
            &TENANT_ID,
            &ev1_cbor,
            BASE_NOW_US + 7_000_000,
            clock,
            &reg,
            AdmitProfile::Production,
        )?,
        VerifiedPeerIngestOutcome::Inserted
    );
    assert_eq!(receiver.guard.last_local_occurred_at()?, Some(ev1_time));
    assert_eq!(
        verify_and_ingest_peer_event(
            &receiver.guard,
            &TENANT_ID,
            &ev1_cbor,
            BASE_NOW_US + 7_000_000,
            clock,
            &reg,
            AdmitProfile::Production,
        )?,
        VerifiedPeerIngestOutcome::AlreadyPresent
    );
    assert_eq!(
        verify_and_ingest_peer_event(
            &receiver.guard,
            &TENANT_ID,
            &ev2_cbor,
            BASE_NOW_US + 7_000_000,
            clock,
            &reg,
            AdmitProfile::Production,
        )?,
        VerifiedPeerIngestOutcome::Inserted
    );
    assert_eq!(receiver.guard.last_local_occurred_at()?, Some(ev2_time));

    // 5) Step-up reversal missing valid approver fails with StepUpRequired, valid step-up succeeds!
    let ev3_id = EventId::from_bytes([0xe3; 16]);
    let decoded_sale = decode_deterministic(&ev1_cbor)?;
    let CborValue::Map(ref sale_entries) = decoded_sale else {
        return Err(DomainError::MalformedCbor.into());
    };
    let mut sale_payload = Vec::new();
    for (k, v) in sale_entries {
        if *k == atago_core::constants::KEY_PAYLOAD {
            if let CborValue::Bytes(b) = v {
                sale_payload = b.to_vec();
            }
        }
    }
    let rev_body = encode_sale_reversal_body(&SaleReversalSpec {
        actor_id: ActorId::from_bytes(ACTOR_B),
        parent_event_id: ev1_id,
        parent_sale_payload: &sale_payload,
        replacement_entry_ids: vec![[0x11; 16], [0x22; 16]],
    })?;
    let approver_signer = SoftwareEd25519ActorSigner::new(
        ActorId::from_bytes(APPROVER_B),
        Zeroizing::new(approver_seed),
    );
    peer.guard.record(
        &mut peer.vault,
        &peer.dev_signer,
        &mut peer.entropy,
        MonotonicMicros(3_000_000),
        &SignedRecordInput {
            event_id: ev3_id,
            schema: POS_M1_SCHEMA_VERSION,
            event_type: EVENT_TYPE_SALE_REVERSAL,
            body_cbor: &rev_body,
            occurred_at_micros: BASE_NOW_US + 6_500_000,
            cert_validity: CertValidityWindow::new(win_start, win_end)?,
            step_up: Some(atago_vault_sql::record::StepUpApproval {
                approver_signer: &approver_signer,
            }),
        },
    )?;
    let ev3_cbor = peer
        .guard
        .read_local_event_cbor(&ev3_id)?
        .ok_or(DomainError::DatabaseCorrupt)?;
    assert_eq!(
        verify_and_ingest_peer_event(
            &receiver.guard,
            &TENANT_ID,
            &ev3_cbor,
            BASE_NOW_US + 7_000_000,
            clock,
            &reg,
            AdmitProfile::Production,
        )?,
        VerifiedPeerIngestOutcome::Inserted
    );
    Ok(())
}

#[test]
fn rejects_revoked_owner_revoked_cert_suspended_actor_and_stale_peer_device(
) -> Result<(), Box<dyn std::error::Error>> {
    let receiver = open_device_fixture(DEVICE_A, [0x11; 32], ACTOR_A, [0x12; 32], 1)?;
    let mut peer = open_device_fixture(DEVICE_B, [0x21; 32], ACTOR_B, [0x22; 32], 5)?;
    let owner_seed = [0x83u8; 32];
    let owner_pub = SigningKey::from_bytes(&owner_seed)
        .verifying_key()
        .to_bytes();

    let ev_cbor = record_peer_sale(
        &mut peer,
        EventId::from_bytes([0xd1; 16]),
        BASE_NOW_US + 1_000,
        QTY_SCALE,
    )?;
    let reg = pos_type_registry()?;
    let clock = PeerClockInputs {
        physical_now_us: BASE_NOW_US + 2_000,
        trusted_anchor_us: None,
    };

    let cert = sign_cert(
        [0xc9; 16],
        ACTOR_B,
        &[EVENT_TYPE_SALE],
        BASE_NOW_US - MICROS_PER_DAY,
        BASE_NOW_US + 60 * MICROS_PER_DAY,
        owner_seed,
        false,
    )?;

    let mut base_roster = StoreRosterSnapshot {
        schema: STORE_ROSTER_SCHEMA_V1,
        tenant_id: TENANT_ID,
        roster_seq: 1,
        issued_at_micros: BASE_NOW_US,
        store_tier: StoreRiskTier::Standard,
        owner_keys: vec![RosterOwnerKey {
            key_id: [0x01; 16],
            ed25519_pub: owner_pub,
            status: RosterOwnerKeyStatus::Revoked,
        }],
        devices: vec![RosterDeviceEntry {
            device_id: DeviceId::from_bytes(DEVICE_B),
            ed25519_pub: peer.dev_pub,
            mldsa65_pub: peer.mldsa_pub,
            status: DeviceStatus::Active,
            server_device_head_hash: Hash32::from_bytes(GENESIS_DEVICE_HEAD),
        }],
        actors: vec![RosterActorEntry {
            actor_id: ActorId::from_bytes(ACTOR_B),
            ed25519_pub: peer.actor_pub,
            status: ActorStatus::Active,
        }],
        certs: vec![cert.clone()],
        revoked_cert_ids: BTreeSet::new(),
        server_roster_sig: None,
    };

    // 1) Revoked owner key must reject cert authorization.
    receiver
        .guard
        .save_store_roster(&base_roster, BASE_NOW_US, None)?;
    assert_eq!(
        verify_and_ingest_peer_event(
            &receiver.guard,
            &TENANT_ID,
            &ev_cbor,
            BASE_NOW_US + 2_000,
            clock,
            &reg,
            AdmitProfile::Production,
        ),
        Err(PeerVerifyError::Rejected(RejectCode::ForbiddenCapability))
    );

    // 2) Active owner key, but cert_id listed in revoked_cert_ids -> ForbiddenCapability.
    base_roster.roster_seq = 2;
    if let Some(first_key) = base_roster.owner_keys.first_mut() {
        first_key.status = RosterOwnerKeyStatus::Active;
    }
    base_roster.revoked_cert_ids.insert([0xc9; 16]);
    receiver
        .guard
        .save_store_roster(&base_roster, BASE_NOW_US, None)?;
    assert_eq!(
        verify_and_ingest_peer_event(
            &receiver.guard,
            &TENANT_ID,
            &ev_cbor,
            BASE_NOW_US + 2_000,
            clock,
            &reg,
            AdmitProfile::Production,
        ),
        Err(PeerVerifyError::Rejected(RejectCode::ForbiddenCapability))
    );

    // 3) Unrevoked cert, but ActorStatus::Suspended -> ForbiddenCapability.
    base_roster.roster_seq = 3;
    base_roster.revoked_cert_ids.clear();
    if let Some(actor_entry) = base_roster.actors.first_mut() {
        actor_entry.status = ActorStatus::Suspended;
    }
    receiver
        .guard
        .save_store_roster(&base_roster, BASE_NOW_US, None)?;
    assert_eq!(
        verify_and_ingest_peer_event(
            &receiver.guard,
            &TENANT_ID,
            &ev_cbor,
            BASE_NOW_US + 2_000,
            clock,
            &reg,
            AdmitProfile::Production,
        ),
        Err(PeerVerifyError::Rejected(RejectCode::ForbiddenCapability))
    );

    // 4) Active actor & cert, but DeviceStatus::Stale -> PeerStaleOrRevokedBlocked!
    base_roster.roster_seq = 4;
    if let Some(actor_entry) = base_roster.actors.first_mut() {
        actor_entry.status = ActorStatus::Active;
    }
    if let Some(dev_entry) = base_roster.devices.first_mut() {
        dev_entry.status = DeviceStatus::Stale;
    }
    receiver
        .guard
        .save_store_roster(&base_roster, BASE_NOW_US, None)?;
    assert_eq!(
        verify_and_ingest_peer_event(
            &receiver.guard,
            &TENANT_ID,
            &ev_cbor,
            BASE_NOW_US + 2_000,
            clock,
            &reg,
            AdmitProfile::Production,
        ),
        Err(PeerVerifyError::PeerStaleOrRevokedBlocked(
            DeviceStatus::Stale
        ))
    );
    Ok(())
}

#[test]
fn standard_roster_30d_soft_warnings_high_value_14d_and_local_sales_never_blocked_and_projection_updates(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("atago_engine_b3")?;
    let time = ControlledTime::new(1_000_000, BASE_NOW_US);
    let config = EngineRuntimeConfig::new(
        "Warung Maju",
        DeviceId::from_bytes(DEVICE_A),
        TENANT_ID,
        dir.0.join("pin_state.bin"),
        dir.0.join("vault_dek.blob"),
        dir.0.join("local.sqlite"),
    );
    let mut engine = ClientEngineCore::open(
        config,
        FixedSecret([0x55u8; KDF_SECRET_LEN]),
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(
            DeviceId::from_bytes(DEVICE_A),
            Zeroizing::new([0x11u8; 32]),
        ),
        DetEntropy(7),
        time.clone(),
    )?;

    engine
        .dispatch_local(Intent::ProvisionVault(ProvisionVaultRequest {
            pin: Zeroizing::new(b"123456".to_vec()),
        }))
        .map_err(|(e, _)| e)?;
    engine
        .dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: Zeroizing::new(b"123456".to_vec()),
            actor: ActorCredentials {
                signer: SoftwareEd25519ActorSigner::new(
                    ActorId::from_bytes(ACTOR_A),
                    Zeroizing::new([0x12u8; 32]),
                ),
                cert_validity: CertValidityWindow::new(
                    BASE_NOW_US - MICROS_PER_DAY,
                    BASE_NOW_US + 60 * MICROS_PER_DAY,
                )?,
            },
        }))
        .map_err(|(e, _)| e)?;

    let item_id = ItemId::from_bytes(ITEM_BERAS);
    engine
        .dispatch_local(Intent::LoadCatalogSnapshot {
            snapshot: vec![LwwCatalogSnapshotItem {
                item: atago_vault_sql::projection::CatalogCacheSnapshotItem {
                    item_id,
                    sku: Some("BRS-01".to_owned()),
                    item_name: Some("Beras 5kg".to_owned()),
                    selling_price_minor: Some(10_000),
                    stock_qty_scaled: 10 * QTY_SCALE as i64,
                    is_active: true,
                },
                sku_wm: LwwWatermark::default(),
                item_name_wm: LwwWatermark::default(),
                price_wm: LwwWatermark::default(),
                is_active_wm: LwwWatermark::default(),
            }],
            quarantined_ids: BTreeSet::new(),
        })
        .map_err(|(e, _)| e)?;

    let mut peer = open_device_fixture(DEVICE_B, [0x21; 32], ACTOR_B, [0x22; 32], 11)?;
    let owner_seed = [0x84u8; 32];
    let owner_pub = SigningKey::from_bytes(&owner_seed)
        .verifying_key()
        .to_bytes();
    let roster_std = StoreRosterSnapshot {
        schema: STORE_ROSTER_SCHEMA_V1,
        tenant_id: TENANT_ID,
        roster_seq: 1,
        issued_at_micros: BASE_NOW_US,
        store_tier: StoreRiskTier::Standard,
        owner_keys: vec![RosterOwnerKey {
            key_id: [0x01; 16],
            ed25519_pub: owner_pub,
            status: RosterOwnerKeyStatus::Active,
        }],
        devices: vec![RosterDeviceEntry {
            device_id: DeviceId::from_bytes(DEVICE_B),
            ed25519_pub: peer.dev_pub,
            mldsa65_pub: peer.mldsa_pub,
            status: DeviceStatus::Active,
            server_device_head_hash: Hash32::from_bytes(GENESIS_DEVICE_HEAD),
        }],
        actors: vec![RosterActorEntry {
            actor_id: ActorId::from_bytes(ACTOR_B),
            ed25519_pub: peer.actor_pub,
            status: ActorStatus::Active,
        }],
        certs: vec![sign_cert(
            [0xd5; 16],
            ACTOR_B,
            &[EVENT_TYPE_SALE],
            BASE_NOW_US - MICROS_PER_DAY,
            BASE_NOW_US + 60 * MICROS_PER_DAY,
            owner_seed,
            false,
        )?],
        revoked_cert_ids: BTreeSet::new(),
        server_roster_sig: None,
    };
    engine
        .dispatch_local(Intent::LoadStoreRoster {
            snapshot: roster_std.clone(),
            trusted_server_roster_pub: None,
        })
        .map_err(|(e, _)| e)?;

    // Day 14 soft warning Stage 1 (LAN still allowed)
    let day_14 = BASE_NOW_US
        + i64::try_from(STANDARD_ROSTER_SOFT_WARN_STAGE1_DAYS).unwrap_or(14) * MICROS_PER_DAY;
    time.set_unix(day_14);
    let st14: RosterStatusView = engine.view_state().roster_status;
    assert_eq!(st14.level, RosterFreshnessLevel::SoftWarningStage1);
    assert!(st14.lan_peer_sync_allowed);
    assert!(st14.local_sales_allowed);
    assert!(st14.user_notice.is_some());

    // Day 21 soft warning Stage 2 (LAN still allowed)
    let day_21 = BASE_NOW_US
        + i64::try_from(STANDARD_ROSTER_SOFT_WARN_STAGE2_DAYS).unwrap_or(21) * MICROS_PER_DAY;
    time.set_unix(day_21);
    let st21 = engine.view_state().roster_status;
    assert_eq!(st21.level, RosterFreshnessLevel::SoftWarningStage2);
    assert!(st21.lan_peer_sync_allowed);
    assert!(st21.local_sales_allowed);

    // Peer sale of 2 units at day 21 is accepted AND updates active catalog stock from 10 -> 8!
    let peer_sale_ok = record_peer_sale(
        &mut peer,
        EventId::from_bytes([0xf1; 16]),
        day_21 + 1_000,
        2 * QTY_SCALE,
    )?;
    let after_peer = engine
        .dispatch_local(Intent::IngestPeerEnvelope {
            envelope_cbor: peer_sale_ok,
        })
        .map_err(|(e, _)| e)?;
    let beras_stock = after_peer
        .state
        .catalog
        .iter()
        .find(|i| i.item_id == item_id)
        .map(|i| i.stock_qty_scaled);
    assert_eq!(beras_stock, Some(8 * QTY_SCALE as i64));

    // Day 30 Standard: LAN peer sync blocked, BUT local cashier sales MUST still succeed!
    let day_30 =
        BASE_NOW_US + i64::try_from(STANDARD_ROSTER_MAX_AGE_DAYS).unwrap_or(30) * MICROS_PER_DAY;
    time.set_unix(day_30);
    let st30 = engine.view_state().roster_status;
    assert_eq!(st30.level, RosterFreshnessLevel::ExpiredLanSyncBlocked);
    assert!(!st30.lan_peer_sync_allowed);
    assert!(st30.local_sales_allowed);
    assert!(st30.user_notice.is_some());

    let peer_sale_day30 = record_peer_sale(
        &mut peer,
        EventId::from_bytes([0xf2; 16]),
        day_30 + 1_000,
        QTY_SCALE,
    )?;
    let blocked_res = engine.dispatch_local(Intent::IngestPeerEnvelope {
        envelope_cbor: peer_sale_day30.clone(),
    });
    assert!(matches!(
        blocked_res,
        Err((
            ClientEngineError::PeerVerify(PeerVerifyError::RosterTooStale {
                max_age_days: STANDARD_ROSTER_MAX_AGE_DAYS,
                ..
            }),
            _
        ))
    ));

    // Cashier local sale still works at 0ms offline even when roster is 30 days stale!
    engine
        .dispatch_local(Intent::AddCartItem {
            item_id,
            qty_scaled: QTY_SCALE,
        })
        .map_err(|(e, _)| e)?;
    let local_sale_out = engine
        .dispatch_local(Intent::CheckoutSale {
            cash_received_minor: Some(10_000),
        })
        .map_err(|(e, _)| e)?;
    assert_eq!(
        local_sale_out
            .state
            .catalog
            .iter()
            .find(|i| i.item_id == item_id)
            .map(|i| i.stock_qty_scaled),
        Some(7 * QTY_SCALE as i64)
    );

    // HighValue store: soft warning at day 7, hard block for LAN peer ingest at day 14!
    let mut roster_hv = roster_std;
    roster_hv.roster_seq = 2;
    roster_hv.store_tier = StoreRiskTier::HighValue;
    engine
        .dispatch_local(Intent::LoadStoreRoster {
            snapshot: roster_hv,
            trusted_server_roster_pub: None,
        })
        .map_err(|(e, _)| e)?;

    let day_7 =
        BASE_NOW_US + i64::try_from(HIGH_VALUE_ROSTER_SOFT_WARN_DAYS).unwrap_or(7) * MICROS_PER_DAY;
    time.set_unix(day_7);
    assert_eq!(
        engine.view_state().roster_status.level,
        RosterFreshnessLevel::SoftWarningStage1
    );
    assert!(engine.view_state().roster_status.lan_peer_sync_allowed);

    let day_14_hv =
        BASE_NOW_US + i64::try_from(HIGH_VALUE_ROSTER_MAX_AGE_DAYS).unwrap_or(14) * MICROS_PER_DAY;
    time.set_unix(day_14_hv);
    assert_eq!(
        engine.view_state().roster_status.level,
        RosterFreshnessLevel::ExpiredLanSyncBlocked
    );
    assert!(engine.view_state().roster_status.local_sales_allowed);
    let hv_blocked = engine.dispatch_local(Intent::IngestPeerEnvelope {
        envelope_cbor: peer_sale_day30,
    });
    assert!(matches!(
        hv_blocked,
        Err((
            ClientEngineError::PeerVerify(PeerVerifyError::RosterTooStale {
                max_age_days: HIGH_VALUE_ROSTER_MAX_AGE_DAYS,
                ..
            }),
            _
        ))
    ));
    Ok(())
}

// ===== K2-β zstd dictionary training samples (ADR-0164) =====
// Synthetic, deterministic samples produced by production encoders only. No real
// tenant data: the trained dictionary ships inside every client binary.

use atago_client_engine::lan_frames::{
    decode_envelope_batch, encode_envelope_batch, LanEnvelopeBatch,
};
use atago_client_engine::wire_client::encode_ingest_request_from_stored;
use atago_vault_sql::recovery::StoredOutboxEnvelope;
use atago_vault_sql::snapshot::{
    ArchivedCatalogSnapshot, ArchivedOwnerSnapshot, CatalogItem, CatalogSnapshot, OwnerCostRecord,
    OwnerSnapshot,
};

const DICT_SAMPLE_DEVICE: [u8; 16] = [0x61u8; 16];
const DICT_SAMPLE_DEV_SEED: [u8; 32] = [0x62u8; 32];
const DICT_SAMPLE_ACTOR_SEED: [u8; 32] = [0x63u8; 32];
const DICT_SAMPLE_ENTROPY_SEED: u8 = 0x64;
const DICT_SAMPLES_DIR_ENV: &str = "ATAGO_DICT_SAMPLES_DIR";
/// Jalur A batch limit (SAD v0.5.0 §7.1).
const DICT_MAX_INGEST_EVENTS: usize = 250;
/// LAN envelope batch limit (existing LAN frame contract).
const DICT_MAX_LAN_EVENTS: usize = 64;

const DICT_RECORD_NOW: MonotonicMicros = MonotonicMicros(2_000_000);
const DICT_CERT_BACKDATE_US: i64 = 10_000_000;
const DICT_CERT_VALID_DAYS: i64 = 60;
const DICT_SAMPLE_EVENT_SPACING_US: i64 = 30_000_000;
const DICT_PRICE_BASE_MINOR: u64 = 1_000;
const DICT_PRICE_STEP_MINOR: u64 = 500;
const DICT_PRICE_STEPS: u64 = 200;
const DICT_MARGIN_DIVISOR: i64 = 5;
const DICT_MAX_STOCK_UNITS: u64 = 500;
const DICT_MAX_QTY_UNITS: u64 = 5;
const DICT_MAX_SALE_LINES: u64 = 8;
const DICT_SALE_ITEM_POOL: u64 = 500;
const DICT_OVERSELL_EVERY: u64 = 17;
const DICT_INACTIVE_EVERY: u64 = 23;
const DICT_PAGE_ITEM_STRIDE: usize = 1_000;
const DICT_TAG_ITEM: u64 = 1;
const DICT_TAG_EVENT: u64 = 2;
const DICT_TAG_DEBIT: u64 = 3;
const DICT_TAG_CREDIT: u64 = 4;
const DICT_TAG_STOCK: u64 = 5;
const DICT_TAG_ROTATE: u32 = 17;

const DICT_TRAIN_EVENT_POOL: usize = 2_000;
const DICT_TRAIN_CATALOG_PAGES: usize = 300;
const DICT_TRAIN_OWNER_PAGES: usize = 300;
const DICT_TRAIN_MAX_PAGE_ITEMS: usize = 400;
const DICT_TRAIN_INGEST_BODIES: usize = 30;
const DICT_TRAIN_LAN_BATCHES: usize = 30;
/// Max events per training network sample: 25 x ~4.55 KB stays under the
/// 131_072-byte per-sample load limit of `zstd --train`, so samples are not cut.
const DICT_TRAIN_MAX_NET_EVENTS: usize = 25;

const SPLITMIX_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;
const SPLITMIX_MUL_A: u64 = 0xBF58_476D_1CE4_E5B9;
const SPLITMIX_MUL_B: u64 = 0x94D0_49BB_1331_11EB;
const SPLITMIX_SHIFT_A: u32 = 30;
const SPLITMIX_SHIFT_B: u32 = 27;
const SPLITMIX_SHIFT_C: u32 = 31;

const DICT_SKU_PREFIXES: [&str; 6] = ["BRS", "MNY", "GLA", "TLR", "MIE", "SBN"];
const DICT_NAME_WORDS: [&str; 12] = [
    "Beras",
    "Minyak Goreng",
    "Gula Pasir",
    "Telur Ayam",
    "Mie Instan",
    "Sabun Mandi",
    "Kopi Bubuk",
    "Teh Celup",
    "Susu Kental",
    "Kecap Manis",
    "Tepung Terigu",
    "Air Mineral",
];
const DICT_NAME_SIZES: [&str; 5] = ["250 g", "500 g", "1 kg", "1 L", "5 kg"];

type DictResult<T> = Result<T, Box<dyn std::error::Error>>;

fn dict_dbg_err<E: std::fmt::Debug>(err: E) -> Box<dyn std::error::Error> {
    format!("{err:?}").into()
}

fn dict_mix(seed: u64) -> u64 {
    let mut x = seed.wrapping_add(SPLITMIX_GAMMA);
    x = (x ^ (x >> SPLITMIX_SHIFT_A)).wrapping_mul(SPLITMIX_MUL_A);
    x = (x ^ (x >> SPLITMIX_SHIFT_B)).wrapping_mul(SPLITMIX_MUL_B);
    x ^ (x >> SPLITMIX_SHIFT_C)
}

fn dict_id16(tag: u64, n: u64) -> [u8; 16] {
    let hi = dict_mix(n ^ tag.rotate_left(DICT_TAG_ROTATE));
    let lo = dict_mix(hi ^ tag);
    ((u128::from(hi) << u64::BITS) | u128::from(lo)).to_be_bytes()
}

fn dict_pick<'a>(list: &[&'a str], i: usize) -> &'a str {
    i.checked_rem(list.len())
        .and_then(|k| list.get(k))
        .copied()
        .unwrap_or_default()
}

fn dict_price_minor(n: u64) -> u64 {
    DICT_PRICE_BASE_MINOR + (dict_mix(n) % DICT_PRICE_STEPS) * DICT_PRICE_STEP_MINOR
}

/// Bounded by the price constants (max 100_500), so the conversion cannot fail.
fn dict_price_minor_i64(n: u64) -> i64 {
    i64::try_from(dict_price_minor(n)).unwrap_or(0)
}

fn dict_catalog_item(i: usize) -> CatalogItem {
    let n = u64::try_from(i).unwrap_or(u64::MAX);
    let prefix = dict_pick(&DICT_SKU_PREFIXES, i);
    let word = dict_pick(&DICT_NAME_WORDS, i);
    let size = dict_pick(&DICT_NAME_SIZES, i / DICT_NAME_WORDS.len());
    let units = dict_mix(n ^ DICT_TAG_STOCK) % DICT_MAX_STOCK_UNITS;
    CatalogItem {
        item_id: dict_id16(DICT_TAG_ITEM, n),
        sku: Some(format!("{prefix}-{i:05}")),
        item_name: Some(format!("{word} {size}")),
        selling_price_minor: Some(dict_price_minor_i64(n)),
        stock_qty_scaled: i64::try_from(units * QTY_SCALE).unwrap_or(0),
        oversell_flag: n % DICT_OVERSELL_EVERY == 0,
        is_active: n % DICT_INACTIVE_EVERY != 0,
    }
}

fn dict_owner_record(i: usize) -> OwnerCostRecord {
    let n = u64::try_from(i).unwrap_or(u64::MAX);
    let sell = dict_price_minor_i64(n);
    let cost = sell - sell / DICT_MARGIN_DIVISOR;
    let offset = i64::try_from(i).unwrap_or(0);
    OwnerCostRecord {
        item_id: dict_id16(DICT_TAG_ITEM, n),
        cost_price_minor: Some(cost),
        selling_price_minor: Some(sell),
        margin_minor: Some(sell - cost),
        payout_minor: 0,
        cost_hlc_us: BASE_NOW_US
            .saturating_add(offset.saturating_mul(DICT_SAMPLE_EVENT_SPACING_US)),
    }
}

fn dict_sample_catalog_pages(sizes: &[usize]) -> DictResult<Vec<Vec<u8>>> {
    let mut pages = Vec::with_capacity(sizes.len());
    for (page, &size) in sizes.iter().enumerate() {
        let start = page.saturating_mul(DICT_PAGE_ITEM_STRIDE);
        let snap = CatalogSnapshot {
            items: (start..start.saturating_add(size))
                .map(dict_catalog_item)
                .collect(),
        };
        pages.push(rkyv::to_bytes::<rkyv::rancor::Error>(&snap)?.to_vec());
    }
    Ok(pages)
}

fn dict_sample_owner_pages(sizes: &[usize]) -> DictResult<Vec<Vec<u8>>> {
    let mut pages = Vec::with_capacity(sizes.len());
    for (page, &size) in sizes.iter().enumerate() {
        let start = page.saturating_mul(DICT_PAGE_ITEM_STRIDE);
        let snap = OwnerSnapshot {
            items: (start..start.saturating_add(size))
                .map(dict_owner_record)
                .collect(),
        };
        pages.push(rkyv::to_bytes::<rkyv::rancor::Error>(&snap)?.to_vec());
    }
    Ok(pages)
}

fn dict_sale_body(n: u64) -> Result<Vec<u8>, DomainError> {
    let lines = 1 + dict_mix(n) % DICT_MAX_SALE_LINES;
    let base = dict_mix(n ^ DICT_TAG_ITEM) % DICT_SALE_ITEM_POOL;
    let mut items = Vec::new();
    for k in 0..lines {
        let item_n = (base + k) % DICT_SALE_ITEM_POOL;
        let qty_scaled = (1 + dict_mix(item_n ^ n) % DICT_MAX_QTY_UNITS) * QTY_SCALE;
        items.push(SaleItemLine::from_qty_and_price(
            ItemId::from_bytes(dict_id16(DICT_TAG_ITEM, item_n)),
            qty_scaled,
            dict_price_minor(item_n),
        )?);
    }
    encode_sale_body(&SaleSpec {
        actor_id: ActorId::from_bytes(ACTOR_B),
        items,
        journal_ids: SaleJournalIds {
            debit_cash_entry_id: dict_id16(DICT_TAG_DEBIT, n),
            credit_sales_entry_id: dict_id16(DICT_TAG_CREDIT, n),
        },
    })
}

fn dict_sample_open_fixture() -> Result<DeviceFixture, DomainError> {
    open_device_fixture(
        DICT_SAMPLE_DEVICE,
        DICT_SAMPLE_DEV_SEED,
        ACTOR_B,
        DICT_SAMPLE_ACTOR_SEED,
        DICT_SAMPLE_ENTROPY_SEED,
    )
}

fn dict_sample_record_sales(fx: &mut DeviceFixture, count: usize) -> Result<(), DomainError> {
    dict_sample_record_sales_from(fx, 0, count)
}

/// Records `count` synthetic sales with event indices `first..first + count`.
/// Event ids use the absolute index; timestamps use the relative index so they
/// stay inside the certificate validity window.
fn dict_sample_record_sales_from(
    fx: &mut DeviceFixture,
    first: usize,
    count: usize,
) -> Result<(), DomainError> {
    for i in first..first.saturating_add(count) {
        let n = u64::try_from(i).map_err(|_| DomainError::InvalidTimestamp)?;
        let offset =
            i64::try_from(i.saturating_sub(first)).map_err(|_| DomainError::InvalidTimestamp)?;
        let body = dict_sale_body(n)?;
        let win = CertValidityWindow::new(
            BASE_NOW_US - DICT_CERT_BACKDATE_US,
            BASE_NOW_US + DICT_CERT_VALID_DAYS * MICROS_PER_DAY,
        )?;
        let _ = fx.guard.record(
            &mut fx.vault,
            &fx.dev_signer,
            &mut fx.entropy,
            DICT_RECORD_NOW,
            &SignedRecordInput {
                event_id: EventId::from_bytes(dict_id16(DICT_TAG_EVENT, n)),
                schema: POS_M1_SCHEMA_VERSION,
                event_type: EVENT_TYPE_SALE,
                body_cbor: &body,
                occurred_at_micros: BASE_NOW_US
                    .saturating_add(offset.saturating_mul(DICT_SAMPLE_EVENT_SPACING_US)),
                cert_validity: win,
                step_up: None,
            },
        )?;
    }
    Ok(())
}

/// Rolling windows over `envs`; wraps to the start when a window would overflow.
fn dict_sample_batches<F>(
    envs: &[StoredOutboxEnvelope],
    sizes: &[usize],
    max_events: usize,
    mut encode_window: F,
) -> DictResult<Vec<Vec<u8>>>
where
    F: FnMut(&[StoredOutboxEnvelope]) -> DictResult<Vec<u8>>,
{
    let mut out = Vec::with_capacity(sizes.len());
    let mut start = 0usize;
    for &size in sizes {
        if size == 0 || size > max_events || size > envs.len() {
            return Err("ukuran batch sampel tidak sah".into());
        }
        let begin = if start.saturating_add(size) <= envs.len() {
            start
        } else {
            0
        };
        let end = begin.saturating_add(size);
        let window = envs.get(begin..end).ok_or("jendela sampel di luar batas")?;
        out.push(encode_window(window)?);
        start = end;
    }
    Ok(out)
}

fn dict_sample_ingest_bodies(
    envs: &[StoredOutboxEnvelope],
    sizes: &[usize],
) -> DictResult<Vec<Vec<u8>>> {
    dict_sample_batches(envs, sizes, DICT_MAX_INGEST_EVENTS, |window| {
        encode_ingest_request_from_stored(window).map_err(dict_dbg_err)
    })
}

fn dict_sample_lan_batches(
    envs: &[StoredOutboxEnvelope],
    sizes: &[usize],
) -> DictResult<Vec<Vec<u8>>> {
    dict_sample_batches(envs, sizes, DICT_MAX_LAN_EVENTS, |window| {
        let batch = LanEnvelopeBatch {
            envelopes: window.iter().map(|env| env.envelope_cbor.clone()).collect(),
            is_final: false,
        };
        encode_envelope_batch(&batch).map_err(dict_dbg_err)
    })
}

fn dict_sample_sizes(count: usize, max: usize) -> Vec<usize> {
    let bound = u64::try_from(max).unwrap_or(1).max(1);
    (0..count)
        .map(|i| {
            let n = u64::try_from(i).unwrap_or(0);
            1 + usize::try_from(dict_mix(n) % bound).unwrap_or(0)
        })
        .collect()
}

fn dict_sample_write_all(
    dir: &std::path::Path,
    prefix: &str,
    samples: &[Vec<u8>],
) -> DictResult<()> {
    for (i, sample) in samples.iter().enumerate() {
        std::fs::write(dir.join(format!("{prefix}_{i:04}.bin")), sample)?;
    }
    Ok(())
}

fn dict_aligned(page: &[u8]) -> rkyv::util::AlignedVec {
    let mut buf = rkyv::util::AlignedVec::new();
    buf.extend_from_slice(page);
    buf
}

fn dict_mldsa_sig_is_nonzero(envelope_cbor: &[u8]) -> Result<bool, DomainError> {
    let CborValue::Map(entries) = decode_deterministic(envelope_cbor)? else {
        return Err(DomainError::MalformedCbor);
    };
    let sig = entries.iter().find_map(|(k, v)| match v {
        CborValue::Bytes(b) if *k == KEY_SIG_MLDSA65 => Some(*b),
        _ => None,
    });
    Ok(sig.is_some_and(|s| s.len() == MLDSA65_SIG_LEN && s.iter().any(|b| *b != 0)))
}

#[test]
fn dict_samples_catalog_pages_pass_rkyv_validation() -> DictResult<()> {
    let sizes = [1usize, 7, 40];
    let pages = dict_sample_catalog_pages(&sizes)?;
    assert_eq!(pages.len(), sizes.len());
    for (page, size) in pages.iter().zip(sizes) {
        let buf = dict_aligned(page);
        let view = rkyv::access::<ArchivedCatalogSnapshot, rkyv::rancor::Error>(&buf)?;
        assert_eq!(view.items.len(), size);
    }
    Ok(())
}

#[test]
fn dict_samples_owner_pages_pass_rkyv_validation() -> DictResult<()> {
    let sizes = [1usize, 9];
    let pages = dict_sample_owner_pages(&sizes)?;
    assert_eq!(pages.len(), sizes.len());
    for (page, size) in pages.iter().zip(sizes) {
        let buf = dict_aligned(page);
        let view = rkyv::access::<ArchivedOwnerSnapshot, rkyv::rancor::Error>(&buf)?;
        assert_eq!(view.items.len(), size);
    }
    Ok(())
}

#[test]
fn dict_samples_pages_are_deterministic() -> DictResult<()> {
    let sizes = [3usize, 11];
    let catalog = dict_sample_catalog_pages(&sizes)?;
    assert!(!catalog.is_empty());
    assert_eq!(catalog, dict_sample_catalog_pages(&sizes)?);
    let owner = dict_sample_owner_pages(&sizes)?;
    assert!(!owner.is_empty());
    assert_eq!(owner, dict_sample_owner_pages(&sizes)?);
    Ok(())
}

#[test]
fn dict_samples_ingest_bodies_carry_real_mldsa_signatures() -> DictResult<()> {
    let mut fx = dict_sample_open_fixture().map_err(dict_dbg_err)?;
    dict_sample_record_sales(&mut fx, 12).map_err(dict_dbg_err)?;
    let envs = fx
        .guard
        .list_pending_envelopes(DICT_MAX_INGEST_EVENTS)
        .map_err(dict_dbg_err)?;
    assert_eq!(envs.len(), 12);
    for env in &envs {
        assert!(dict_mldsa_sig_is_nonzero(&env.envelope_cbor).map_err(dict_dbg_err)?);
    }
    let sizes = [1usize, 5, 12];
    let bodies = dict_sample_ingest_bodies(&envs, &sizes)?;
    assert_eq!(bodies.len(), sizes.len());
    for body in &bodies {
        let _root = decode_deterministic(body).map_err(dict_dbg_err)?;
    }
    Ok(())
}

#[test]
fn dict_samples_lan_batches_round_trip_within_limit() -> DictResult<()> {
    let mut fx = dict_sample_open_fixture().map_err(dict_dbg_err)?;
    dict_sample_record_sales(&mut fx, DICT_MAX_LAN_EVENTS).map_err(dict_dbg_err)?;
    let envs = fx
        .guard
        .list_pending_envelopes(DICT_MAX_LAN_EVENTS)
        .map_err(dict_dbg_err)?;
    let sizes = [1usize, DICT_MAX_LAN_EVENTS];
    let batches = dict_sample_lan_batches(&envs, &sizes)?;
    assert_eq!(batches.len(), sizes.len());
    for (bytes, size) in batches.iter().zip(sizes) {
        let decoded = decode_envelope_batch(bytes).map_err(dict_dbg_err)?;
        assert_eq!(decoded.envelopes.len(), size);
    }
    Ok(())
}

#[test]
#[ignore = "writes zstd dictionary training samples; run via scripts/train_zstd_dict_v1.sh"]
fn dict_samples_write_training_set() -> DictResult<()> {
    let raw_dir =
        std::env::var_os(DICT_SAMPLES_DIR_ENV).ok_or("ATAGO_DICT_SAMPLES_DIR belum diatur")?;
    let dir = PathBuf::from(raw_dir);
    std::fs::create_dir_all(&dir)?;
    let page_sizes = dict_sample_sizes(DICT_TRAIN_CATALOG_PAGES, DICT_TRAIN_MAX_PAGE_ITEMS);
    dict_sample_write_all(&dir, "catalog", &dict_sample_catalog_pages(&page_sizes)?)?;
    let owner_sizes = dict_sample_sizes(DICT_TRAIN_OWNER_PAGES, DICT_TRAIN_MAX_PAGE_ITEMS);
    dict_sample_write_all(&dir, "owner", &dict_sample_owner_pages(&owner_sizes)?)?;
    let mut fx = dict_sample_open_fixture().map_err(dict_dbg_err)?;
    dict_sample_record_sales(&mut fx, DICT_TRAIN_EVENT_POOL).map_err(dict_dbg_err)?;
    let envs = fx
        .guard
        .list_pending_envelopes(DICT_TRAIN_EVENT_POOL)
        .map_err(dict_dbg_err)?;
    if envs.len() != DICT_TRAIN_EVENT_POOL {
        return Err("jumlah amplop sampel tidak sesuai".into());
    }
    let ingest_sizes = dict_sample_sizes(DICT_TRAIN_INGEST_BODIES, DICT_TRAIN_MAX_NET_EVENTS);
    dict_sample_write_all(
        &dir,
        "ingest",
        &dict_sample_ingest_bodies(&envs, &ingest_sizes)?,
    )?;
    let lan_sizes = dict_sample_sizes(DICT_TRAIN_LAN_BATCHES, DICT_TRAIN_MAX_NET_EVENTS);
    dict_sample_write_all(&dir, "lan", &dict_sample_lan_batches(&envs, &lan_sizes)?)
}

// ----- K2-β dictionary effectiveness on held-out samples (ADR-0164) -----
// Held-out data uses item and event indices far outside the training ranges.
// Item names come from the same synthetic word list as training, so catalog
// numbers are optimistic versus real stores; structure gains are what generalise.

use atago_zstd_frame::{compress_zstd_dict_or_plain, DICT_ID_V1};

/// Mirrors DEFAULT_ZSTD_LEVEL used on the transport path.
const DICT_MEASURE_LEVEL: i32 = 3;
const DICT_HELDOUT_ITEM_BASE: usize = 10_000_000;
const DICT_HELDOUT_EVENT_BASE: usize = 1_000_000;
const DICT_HELDOUT_EVENTS: usize = 5;
const DICT_HELDOUT_PAGE_SIZES: [usize; 2] = [5, 40];
const DICT_HELDOUT_INGEST_SIZES: [usize; 2] = [1, 5];
const DICT_HELDOUT_LAN_SIZES: [usize; 1] = [1];

fn dict_heldout_catalog_page(size: usize) -> DictResult<Vec<u8>> {
    let end = DICT_HELDOUT_ITEM_BASE.saturating_add(size);
    let snap = CatalogSnapshot {
        items: (DICT_HELDOUT_ITEM_BASE..end)
            .map(dict_catalog_item)
            .collect(),
    };
    Ok(rkyv::to_bytes::<rkyv::rancor::Error>(&snap)?.to_vec())
}

fn dict_heldout_owner_page(size: usize) -> DictResult<Vec<u8>> {
    let end = DICT_HELDOUT_ITEM_BASE.saturating_add(size);
    let snap = OwnerSnapshot {
        items: (DICT_HELDOUT_ITEM_BASE..end)
            .map(dict_owner_record)
            .collect(),
    };
    Ok(rkyv::to_bytes::<rkyv::rancor::Error>(&snap)?.to_vec())
}

/// Returns (dictionary frame length incl. 12-byte header, plain zstd frame length).
fn dict_frame_lens(raw: &[u8]) -> DictResult<(usize, usize)> {
    let dict = compress_zstd_dict_or_plain(raw, Some(DICT_ID_V1), DICT_MEASURE_LEVEL)?;
    let plain = compress_zstd_dict_or_plain(raw, None, DICT_MEASURE_LEVEL)?;
    Ok((dict.len(), plain.len()))
}

#[test]
fn dict_v1_shrinks_heldout_cache_pages() -> DictResult<()> {
    for size in DICT_HELDOUT_PAGE_SIZES {
        let pages = [
            ("catalog", dict_heldout_catalog_page(size)?),
            ("owner", dict_heldout_owner_page(size)?),
        ];
        for (kind, page) in &pages {
            let (dict, plain) = dict_frame_lens(page)?;
            eprintln!(
                "ukur {kind} {size} barang: mentah {} B, kamus {dict} B, zstd biasa {plain} B",
                page.len()
            );
            assert!(
                dict < plain,
                "{kind} {size}: kamus {dict} B >= zstd biasa {plain} B"
            );
        }
    }
    Ok(())
}

#[test]
fn dict_v1_heldout_network_frames_report_sizes() -> DictResult<()> {
    let mut fx = dict_sample_open_fixture().map_err(dict_dbg_err)?;
    dict_sample_record_sales_from(&mut fx, DICT_HELDOUT_EVENT_BASE, DICT_HELDOUT_EVENTS)
        .map_err(dict_dbg_err)?;
    let envs = fx
        .guard
        .list_pending_envelopes(DICT_HELDOUT_EVENTS)
        .map_err(dict_dbg_err)?;
    assert_eq!(envs.len(), DICT_HELDOUT_EVENTS);
    let ingest = dict_sample_ingest_bodies(&envs, &DICT_HELDOUT_INGEST_SIZES)?;
    let lan = dict_sample_lan_batches(&envs, &DICT_HELDOUT_LAN_SIZES)?;
    let labelled = ingest
        .iter()
        .zip(DICT_HELDOUT_INGEST_SIZES)
        .map(|(body, n)| ("ingest", n, body))
        .chain(
            lan.iter()
                .zip(DICT_HELDOUT_LAN_SIZES)
                .map(|(body, n)| ("lan", n, body)),
        );
    for (kind, events, body) in labelled {
        let (dict, plain) = dict_frame_lens(body)?;
        eprintln!(
            "ukur {kind} {events} event: mentah {} B, kamus {dict} B, zstd biasa {plain} B",
            body.len()
        );
    }
    Ok(())
}
