//! Fail-closed offline peer event verification and ingestion (`ADR-0143`, `SAD §5`).
//!
//! All cryptographic checks (device Ed25519, ML-DSA-65 under `Production`, actor Ed25519, owner
//! capability cert, step-up approver), journal balance/policy, device standing (`Active`), and
//! chain continuity (`peer_device_heads`) MUST pass before Bounded Peer HLC or SQLite storage runs.

use std::fmt;

use atago_core::actor_record::ActorStatus;
use atago_core::actor_sig_check::check_actor_signature;
use atago_core::admit_profile::AdmitProfile;
use atago_core::capability_check::{check_certificate, CertificateInput};
use atago_core::catalog_lww::register_catalog_lww_types;
use atago_core::cbor::{decode_deterministic, CborValue};
use atago_core::constants::SALE_V2_SCHEMA_VERSION;
use atago_core::constants::{
    APPROVE_ACTION, APPROVE_SIGNATURE_PREFIX, ED25519_SIG_LEN, HASH_LEN, KEY_APPROVER_ACTOR_ID,
    KEY_BODY, KEY_DEVICE_ID, KEY_DEVICE_PREV_HASH, KEY_ENTRIES, KEY_EVENT_ID, KEY_OCCURRED_AT,
    KEY_PAYLOAD, KEY_SIG_ACTOR_ED25519, KEY_SIG_APPROVER_ED25519, KEY_SIG_ED25519, KEY_SIG_MLDSA65,
    MLDSA65_SIG_LEN, UUID_LEN,
};
use atago_core::decision::RejectCode;
use atago_core::device_chain_check::check_device_chain;
use atago_core::device_head::next_device_head;
use atago_core::device_mldsa_sig_check::check_device_mldsa_signature;
use atago_core::device_record::DeviceStatus;
use atago_core::device_sig_check::check_device_signature;
use atago_core::envelope::{check_fixed_lengths, RawEnvelope};
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::journal_check::check_journal;
use atago_core::payload_shape::{decode_payload, PayloadView};
use atago_core::pos_m1::{EVENT_TYPE_SALE, EVENT_TYPE_SALE_REVERSAL, POS_M1_SCHEMA_VERSION};
use atago_core::preimage::device_preimage;
use atago_core::quick_sku_create::register_quick_sku_create_type;
use atago_core::sale_v2::EVENT_TYPE_SALE_AUTHORIZED;
use atago_core::sales_return::register_sales_return_type;
use atago_core::signature::verify_ed25519;
use atago_core::signer::{ActorSignerPort, DeviceMldsaSignerPort};
use atago_core::tender_saga_takeover::register_tender_saga_takeover_type;
use atago_core::type_registry::{
    check_known_type, JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry,
};
use atago_core::type_registry_12b1a::register_12b1a_types;
use atago_core::type_registry_12b2::register_12b2_types;
use atago_core::type_registry_12b4::register_12b4_client_ppob_types;
use atago_core::type_registry_3f::register_3f_types;
use atago_core::type_registry_3h::register_3h_types;
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::peer_store::{PeerEventStoreOutcome, VerifiedPeerStoreInput};

use crate::constants::{HIGH_VALUE_ROSTER_MAX_AGE_DAYS, STANDARD_ROSTER_MAX_AGE_DAYS};
use crate::peer_hlc::PeerHlcError;
use crate::peer_ingest::{plan_peer_ingest, PeerClockInputs, PeerIngestError};
use crate::peer_roster::{
    evaluate_roster_freshness, RosterActorEntry, RosterDeviceEntry, RosterOwnerKeyStatus,
    StoreRiskTier, StoreRosterSnapshot, StoredStoreRoster,
};

const REQUIRED_ENVELOPE_KEYS: usize = 8;
const STEP_UP_ENVELOPE_KEYS: usize = 10;

/// Registry containing all POS M-1, Fase 12B (`12B-1A`, `12B-2`, `sale` v2, `sale_authorized`,
/// `sales_return`, `3F`, `3H`), and Catalog LWW event types (`ADR-0169`).
pub fn pos_type_registry() -> Result<TypeRegistry, DomainError> {
    let mut registry = TypeRegistry::new();
    registry.register_with_all_policies(
        EVENT_TYPE_SALE,
        &[POS_M1_SCHEMA_VERSION, SALE_V2_SCHEMA_VERSION],
        StepUpPolicy::NotRequired,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )?;
    registry.register_with_all_policies(
        EVENT_TYPE_SALE_AUTHORIZED,
        &[SALE_V2_SCHEMA_VERSION],
        StepUpPolicy::Required,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )?;
    registry.register_with_all_policies(
        EVENT_TYPE_SALE_REVERSAL,
        &[POS_M1_SCHEMA_VERSION],
        StepUpPolicy::Required,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )?;
    register_catalog_lww_types(&mut registry)?;
    register_quick_sku_create_type(&mut registry)?;
    register_12b1a_types(&mut registry)?;
    register_12b2_types(&mut registry)?;
    register_sales_return_type(&mut registry)?;
    register_3f_types(&mut registry)?;
    register_3h_types(&mut registry)?;
    register_tender_saga_takeover_type(&mut registry)?;
    register_12b4_client_ppob_types(&mut registry)?;
    Ok(registry)
}

/// Successful outcome after full fail-closed verification and storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifiedPeerIngestOutcome {
    Inserted,
    InsertedWithClockWarning,
    AlreadyPresent,
}

/// Structured fail-closed rejection/blocking errors for peer LAN verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerVerifyError {
    MalformedEnvelope,
    OwnDeviceEvent,
    RosterNotLoaded,
    TenantMismatch,
    RosterTooStale {
        age_days: u64,
        max_age_days: u64,
        tier: StoreRiskTier,
    },
    Rejected(RejectCode),
    PeerStaleOrRevokedBlocked(DeviceStatus),
    EquivocatingEvent,
    ConflictingEventId,
    Clock(PeerHlcError),
    Store(DomainError),
}

impl fmt::Display for PeerVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedEnvelope => {
                write!(f, "Amplop transaksi rekan belum sesuai bentuk yang sah.")
            }
            Self::OwnDeviceEvent => {
                write!(f, "Transaksi dari perangkat ini sendiri tidak masuk lewat jalur rekan.")
            }
            Self::RosterNotLoaded => write!(
                f,
                "Daftar perangkat toko belum tersedia. Muat daftar perangkat dahulu sebelum sinkronisasi LAN."
            ),
            Self::TenantMismatch => {
                write!(f, "Identitas toko pada daftar perangkat tidak cocok dengan sesi aktif.")
            }
            Self::RosterTooStale {
                age_days,
                max_age_days,
                ..
            } => write!(
                f,
                "Daftar perangkat toko berusia {age_days} hari (batas {max_age_days} hari), sehingga sinkronisasi LAN ditahan sementara."
            ),
            Self::Rejected(code) => write!(
                f,
                "Data rekan tidak lolos pemeriksaan kriptografi atau aturan kasir ({}).",
                code.name()
            ),
            Self::PeerStaleOrRevokedBlocked(status) => write!(
                f,
                "Perangkat pengirim sedang berstatus {status:?} pada daftar toko, sehingga sinkronisasi LAN ditolak."
            ),
            Self::EquivocatingEvent => write!(
                f,
                "Terdeteksi dua isi amplop berbeda untuk identitas transaksi yang sama dari perangkat rekan."
            ),
            Self::ConflictingEventId => write!(
                f,
                "Identitas transaksi sudah dipakai oleh transaksi lain pada perangkat ini."
            ),
            Self::Clock(err) => err.fmt(f),
            Self::Store(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for PeerVerifyError {}

struct DecodedEnvelope<'a> {
    payload: &'a [u8],
    occurred_at_us: i64,
    event_id: EventId,
    device_id: DeviceId,
    device_prev_hash: Hash32,
    sig_ed25519: [u8; ED25519_SIG_LEN],
    sig_mldsa65: [u8; MLDSA65_SIG_LEN],
    sig_actor_ed25519: [u8; ED25519_SIG_LEN],
    approver_actor_id: Option<ActorId>,
    sig_approver_ed25519: Option<[u8; ED25519_SIG_LEN]>,
}

fn lookup<'a>(entries: &'a [(&'a str, CborValue<'a>)], key: &str) -> Option<&'a CborValue<'a>> {
    entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
}

fn req_bytes<'a>(
    entries: &'a [(&'a str, CborValue<'a>)],
    key: &str,
) -> Result<&'a [u8], PeerVerifyError> {
    match lookup(entries, key) {
        Some(CborValue::Bytes(raw)) => Ok(*raw),
        _ => Err(PeerVerifyError::MalformedEnvelope),
    }
}

fn opt_bytes<'a>(
    entries: &'a [(&'a str, CborValue<'a>)],
    key: &str,
) -> Result<Option<&'a [u8]>, PeerVerifyError> {
    match lookup(entries, key) {
        None => Ok(None),
        Some(CborValue::Bytes(raw)) => Ok(Some(*raw)),
        Some(_) => Err(PeerVerifyError::MalformedEnvelope),
    }
}

fn fixed<const N: usize>(slice: &[u8]) -> Result<[u8; N], PeerVerifyError> {
    <[u8; N]>::try_from(slice).map_err(|_| PeerVerifyError::Rejected(RejectCode::Malformed))
}

fn build_decoded_envelope<'a>(
    raw: &RawEnvelope<'_>,
    payload: &'a [u8],
    occurred_at_us: i64,
) -> Result<DecodedEnvelope<'a>, PeerVerifyError> {
    Ok(DecodedEnvelope {
        payload,
        occurred_at_us,
        event_id: EventId::from_bytes(fixed::<UUID_LEN>(raw.event_id)?),
        device_id: DeviceId::from_bytes(fixed::<UUID_LEN>(raw.device_id)?),
        device_prev_hash: Hash32::from_bytes(fixed::<HASH_LEN>(raw.device_prev_hash)?),
        sig_ed25519: fixed::<ED25519_SIG_LEN>(raw.sig_ed25519)?,
        sig_mldsa65: fixed::<MLDSA65_SIG_LEN>(raw.sig_mldsa65)?,
        sig_actor_ed25519: fixed::<ED25519_SIG_LEN>(raw.sig_actor_ed25519)?,
        approver_actor_id: raw
            .approver_actor_id
            .map(fixed::<UUID_LEN>)
            .transpose()?
            .map(ActorId::from_bytes),
        sig_approver_ed25519: raw
            .sig_approver_ed25519
            .map(fixed::<ED25519_SIG_LEN>)
            .transpose()?,
    })
}

fn decode_full_envelope<'a>(
    entries: &'a [(&'a str, CborValue<'a>)],
) -> Result<DecodedEnvelope<'a>, PeerVerifyError> {
    let occurred_at_us = match lookup(entries, KEY_OCCURRED_AT) {
        Some(CborValue::Uint(v)) => {
            i64::try_from(*v).map_err(|_| PeerVerifyError::MalformedEnvelope)?
        }
        _ => return Err(PeerVerifyError::MalformedEnvelope),
    };
    let approver_id_opt = opt_bytes(entries, KEY_APPROVER_ACTOR_ID)?;
    let approver_sig_opt = opt_bytes(entries, KEY_SIG_APPROVER_ED25519)?;
    if approver_id_opt.is_some() != approver_sig_opt.is_some() {
        return Err(PeerVerifyError::MalformedEnvelope);
    }
    let expected_keys = if approver_id_opt.is_some() {
        STEP_UP_ENVELOPE_KEYS
    } else {
        REQUIRED_ENVELOPE_KEYS
    };
    if entries.len() != expected_keys {
        return Err(PeerVerifyError::MalformedEnvelope);
    }
    let raw = RawEnvelope {
        event_id: req_bytes(entries, KEY_EVENT_ID)?,
        device_id: req_bytes(entries, KEY_DEVICE_ID)?,
        device_prev_hash: req_bytes(entries, KEY_DEVICE_PREV_HASH)?,
        sig_ed25519: req_bytes(entries, KEY_SIG_ED25519)?,
        sig_mldsa65: req_bytes(entries, KEY_SIG_MLDSA65)?,
        sig_actor_ed25519: req_bytes(entries, KEY_SIG_ACTOR_ED25519)?,
        sig_approver_ed25519: approver_sig_opt,
        approver_actor_id: approver_id_opt,
    };
    let payload = req_bytes(entries, KEY_PAYLOAD)?;
    check_fixed_lengths(&raw).map_err(PeerVerifyError::Rejected)?;
    build_decoded_envelope(&raw, payload, occurred_at_us)
}

fn load_and_check_roster<A: ActorSignerPort, M: DeviceMldsaSignerPort>(
    guard: &GuardedDb<A, M>,
    expected_tenant_id: &[u8; UUID_LEN],
    clock: PeerClockInputs,
) -> Result<StoredStoreRoster, PeerVerifyError> {
    let stored = guard
        .load_store_roster(expected_tenant_id)
        .map_err(PeerVerifyError::Store)?
        .ok_or(PeerVerifyError::RosterNotLoaded)?;
    if stored.snapshot.tenant_id != *expected_tenant_id {
        return Err(PeerVerifyError::TenantMismatch);
    }
    let freshness = evaluate_roster_freshness(Some(&stored), clock.physical_now_us);
    if !freshness.lan_peer_sync_allowed {
        let max_age_days = match stored.snapshot.store_tier {
            StoreRiskTier::Standard => STANDARD_ROSTER_MAX_AGE_DAYS,
            StoreRiskTier::HighValue => HIGH_VALUE_ROSTER_MAX_AGE_DAYS,
        };
        return Err(PeerVerifyError::RosterTooStale {
            age_days: freshness.age_days.unwrap_or(0),
            max_age_days,
            tier: stored.snapshot.store_tier,
        });
    }
    Ok(stored)
}

fn verify_device_sigs<'a>(
    env: &DecodedEnvelope<'_>,
    roster: &'a StoreRosterSnapshot,
    profile: AdmitProfile,
) -> Result<&'a RosterDeviceEntry, PeerVerifyError> {
    let device = roster
        .devices
        .iter()
        .find(|d| d.device_id == env.device_id)
        .ok_or(PeerVerifyError::Rejected(RejectCode::UnknownDevice))?;
    check_device_signature(
        &device.ed25519_pub,
        &env.device_id,
        &env.event_id,
        &env.device_prev_hash,
        env.occurred_at_us,
        env.payload,
        &env.sig_ed25519,
    )
    .map_err(PeerVerifyError::Rejected)?;
    if profile.verifies_mldsa65() {
        check_device_mldsa_signature(
            &device.mldsa65_pub,
            &env.device_id,
            &env.event_id,
            &env.device_prev_hash,
            env.occurred_at_us,
            env.payload,
            &env.sig_mldsa65,
        )
        .map_err(PeerVerifyError::Rejected)?;
    }
    Ok(device)
}

fn verify_actor_sig<'a>(
    env: &DecodedEnvelope<'_>,
    roster: &'a StoreRosterSnapshot,
    view: &PayloadView<'_>,
) -> Result<&'a RosterActorEntry, PeerVerifyError> {
    let actor = roster
        .actors
        .iter()
        .find(|a| a.actor_id == view.actor_id)
        .ok_or(PeerVerifyError::Rejected(RejectCode::BadActorSig))?;
    check_actor_signature(
        &actor.ed25519_pub,
        &env.device_id,
        &env.event_id,
        &env.device_prev_hash,
        env.occurred_at_us,
        env.payload,
        &env.sig_actor_ed25519,
    )
    .map_err(PeerVerifyError::Rejected)?;
    Ok(actor)
}

fn check_journal_and_policy(
    root: &CborValue<'_>,
    policy: JournalPolicy,
) -> Result<(), PeerVerifyError> {
    check_journal(root).map_err(PeerVerifyError::Rejected)?;
    let CborValue::Map(root_entries) = root else {
        return Err(PeerVerifyError::Rejected(RejectCode::Malformed));
    };
    let Some(CborValue::Map(body_entries)) = lookup(root_entries, KEY_BODY) else {
        return Err(PeerVerifyError::Rejected(RejectCode::Malformed));
    };
    let has_entries = lookup(body_entries, KEY_ENTRIES).is_some();
    match (policy, has_entries) {
        (JournalPolicy::Required, false) | (JournalPolicy::Forbidden, true) => {
            Err(PeerVerifyError::Rejected(RejectCode::Unbalanced))
        }
        _ => Ok(()),
    }
}

fn actor_has_valid_cert(
    roster: &StoreRosterSnapshot,
    expected_tenant_id: &[u8; UUID_LEN],
    actor_id: &ActorId,
    action: &str,
    occurred_at_us: i64,
) -> bool {
    roster.certs.iter().any(|cert| {
        if cert.subject_actor_id != *actor_id
            || cert.revoked
            || roster.revoked_cert_ids.contains(&cert.cert_id)
        {
            return false;
        }
        let cert_in = CertificateInput {
            bytes: &cert.cert_cbor,
            owner_sig: &cert.owner_sig_ed25519,
            revoked: false,
        };
        roster.owner_keys.iter().any(|owner_key| {
            matches!(
                owner_key.status,
                RosterOwnerKeyStatus::Active | RosterOwnerKeyStatus::Grace
            ) && check_certificate(
                cert_in,
                &owner_key.ed25519_pub,
                expected_tenant_id,
                actor_id.as_bytes(),
                action,
                occurred_at_us,
            )
            .is_ok()
        })
    })
}

fn verify_step_up_approver(
    env: &DecodedEnvelope<'_>,
    roster: &StoreRosterSnapshot,
    view: &PayloadView<'_>,
) -> Result<(), PeerVerifyError> {
    let (Some(approver_id), Some(approver_sig)) = (env.approver_actor_id, env.sig_approver_ed25519)
    else {
        return Err(PeerVerifyError::Rejected(RejectCode::StepUpRequired));
    };
    if approver_id == view.actor_id {
        return Err(PeerVerifyError::Rejected(RejectCode::StepUpRequired));
    }
    let Some(approver) = roster.actors.iter().find(|a| a.actor_id == approver_id) else {
        return Err(PeerVerifyError::Rejected(RejectCode::StepUpRequired));
    };
    if approver.status != ActorStatus::Active
        || !actor_has_valid_cert(
            roster,
            &roster.tenant_id,
            &approver_id,
            APPROVE_ACTION,
            env.occurred_at_us,
        )
    {
        return Err(PeerVerifyError::Rejected(RejectCode::StepUpRequired));
    }
    let preimage = device_preimage(
        &env.device_id,
        &env.event_id,
        &env.device_prev_hash,
        env.occurred_at_us,
        env.payload,
    );
    let mut msg = Vec::with_capacity(APPROVE_SIGNATURE_PREFIX.len() + preimage.len());
    msg.extend_from_slice(APPROVE_SIGNATURE_PREFIX);
    msg.extend_from_slice(&preimage);
    verify_ed25519(&approver.ed25519_pub, &msg, &approver_sig)
        .map_err(|_| PeerVerifyError::Rejected(RejectCode::StepUpRequired))
}

fn check_authorization_and_step_up(
    env: &DecodedEnvelope<'_>,
    roster: &StoreRosterSnapshot,
    actor: &RosterActorEntry,
    view: &PayloadView<'_>,
    registry: &TypeRegistry,
) -> Result<(), PeerVerifyError> {
    if actor.status != ActorStatus::Active
        || !actor_has_valid_cert(
            roster,
            &roster.tenant_id,
            &view.actor_id,
            view.event_type,
            env.occurred_at_us,
        )
    {
        return Err(PeerVerifyError::Rejected(RejectCode::ForbiddenCapability));
    }
    if registry.requires_step_up(view.event_type) {
        verify_step_up_approver(env, roster, view)?;
    }
    Ok(())
}

fn check_existing_and_chain<A: ActorSignerPort, M: DeviceMldsaSignerPort>(
    guard: &GuardedDb<A, M>,
    env: &DecodedEnvelope<'_>,
    roster_device: &RosterDeviceEntry,
    envelope_cbor: &[u8],
) -> Result<Option<VerifiedPeerIngestOutcome>, PeerVerifyError> {
    match guard
        .classify_existing_peer_event(&env.device_id, &env.event_id, envelope_cbor)
        .map_err(PeerVerifyError::Store)?
    {
        Some(PeerEventStoreOutcome::AlreadyPresent) => {
            return Ok(Some(VerifiedPeerIngestOutcome::AlreadyPresent));
        }
        Some(PeerEventStoreOutcome::EquivocatingEvent) => {
            return Err(PeerVerifyError::EquivocatingEvent);
        }
        Some(PeerEventStoreOutcome::ConflictingEventId) => {
            return Err(PeerVerifyError::ConflictingEventId);
        }
        Some(PeerEventStoreOutcome::OwnDeviceEvent) => {
            return Err(PeerVerifyError::OwnDeviceEvent);
        }
        None | Some(PeerEventStoreOutcome::Inserted) => {}
    }
    let expected_prev_head = guard
        .peer_device_head(&env.device_id)
        .map_err(PeerVerifyError::Store)?
        .unwrap_or(roster_device.server_device_head_hash);
    check_device_chain(&env.device_prev_hash, &expected_prev_head)
        .map_err(PeerVerifyError::Rejected)?;
    Ok(None)
}

fn map_ingest_err(err: PeerIngestError) -> PeerVerifyError {
    match err {
        PeerIngestError::Envelope(_) => PeerVerifyError::MalformedEnvelope,
        PeerIngestError::Clock(c) => PeerVerifyError::Clock(c),
        PeerIngestError::Store(d) => PeerVerifyError::Store(d),
    }
}

fn commit_verified_peer_event<A: ActorSignerPort, M: DeviceMldsaSignerPort>(
    guard: &GuardedDb<A, M>,
    env: &DecodedEnvelope<'_>,
    envelope_cbor: &[u8],
    received_at_us: i64,
    clock: PeerClockInputs,
) -> Result<VerifiedPeerIngestOutcome, PeerVerifyError> {
    let last_local_us = guard
        .last_local_occurred_at()
        .map_err(PeerVerifyError::Store)?;
    let plan = plan_peer_ingest(envelope_cbor, received_at_us, last_local_us, clock)
        .map_err(map_ingest_err)?;
    let preimage = device_preimage(
        &env.device_id,
        &env.event_id,
        &env.device_prev_hash,
        env.occurred_at_us,
        env.payload,
    );
    let next_head = next_device_head(&preimage).map_err(PeerVerifyError::Store)?;
    let clock_warning = plan.input.clock_warning;
    let outcome = guard
        .store_verified_peer_event(&VerifiedPeerStoreInput {
            event: plan.input,
            expected_prev_head: env.device_prev_hash,
            next_head,
            clock_effect: plan.effect,
        })
        .map_err(|err| match err {
            DomainError::LocalDeviceHeadMismatch => {
                PeerVerifyError::Rejected(RejectCode::DeviceChainGap)
            }
            other => PeerVerifyError::Store(other),
        })?;
    match outcome {
        PeerEventStoreOutcome::Inserted => Ok(if clock_warning {
            VerifiedPeerIngestOutcome::InsertedWithClockWarning
        } else {
            VerifiedPeerIngestOutcome::Inserted
        }),
        PeerEventStoreOutcome::AlreadyPresent => Ok(VerifiedPeerIngestOutcome::AlreadyPresent),
        PeerEventStoreOutcome::EquivocatingEvent => Err(PeerVerifyError::EquivocatingEvent),
        PeerEventStoreOutcome::ConflictingEventId => Err(PeerVerifyError::ConflictingEventId),
        PeerEventStoreOutcome::OwnDeviceEvent => Err(PeerVerifyError::OwnDeviceEvent),
    }
}

/// Fail-closed verification and atomic storage of one peer LAN envelope (`ADR-0143`).
pub fn verify_and_ingest_peer_event<A: ActorSignerPort, M: DeviceMldsaSignerPort>(
    guard: &GuardedDb<A, M>,
    expected_tenant_id: &[u8; UUID_LEN],
    envelope_cbor: &[u8],
    received_at_us: i64,
    clock: PeerClockInputs,
    registry: &TypeRegistry,
    profile: AdmitProfile,
) -> Result<VerifiedPeerIngestOutcome, PeerVerifyError> {
    if received_at_us < 0 {
        return Err(PeerVerifyError::Store(DomainError::InvalidTimestamp));
    }
    if clock.physical_now_us < 0 || clock.trusted_anchor_us.is_some_and(|a| a < 0) {
        return Err(PeerVerifyError::Clock(PeerHlcError::InvalidTimestamp));
    }
    let root_val =
        decode_deterministic(envelope_cbor).map_err(|_| PeerVerifyError::MalformedEnvelope)?;
    let CborValue::Map(ref root_entries) = root_val else {
        return Err(PeerVerifyError::MalformedEnvelope);
    };
    let env = decode_full_envelope(root_entries)?;
    if env.device_id == guard.device_id() {
        return Err(PeerVerifyError::OwnDeviceEvent);
    }
    let stored = load_and_check_roster(guard, expected_tenant_id, clock)?;
    let (payload_root, view) = decode_payload(env.payload).map_err(PeerVerifyError::Rejected)?;
    check_known_type(&view, registry).map_err(PeerVerifyError::Rejected)?;
    let roster_device = verify_device_sigs(&env, &stored.snapshot, profile)?;
    let actor = verify_actor_sig(&env, &stored.snapshot, &view)?;
    check_journal_and_policy(&payload_root, registry.journal_policy(view.event_type))?;
    check_authorization_and_step_up(&env, &stored.snapshot, actor, &view, registry)?;
    if roster_device.status != DeviceStatus::Active {
        return Err(PeerVerifyError::PeerStaleOrRevokedBlocked(
            roster_device.status,
        ));
    }
    if let Some(early) = check_existing_and_chain(guard, &env, roster_device, envelope_cbor)? {
        return Ok(early);
    }
    commit_verified_peer_event(guard, &env, envelope_cbor, received_at_us, clock)
}
