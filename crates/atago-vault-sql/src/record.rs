//! Irisan 4E-3 / 4E-3b: signed atomic event recording (SAD 4.1, 4.2, 4.5, 4.6, 4.8, 4.10, 6).
//!
//! One `BEGIN IMMEDIATE` SQL transaction validates `device_id`, reads `device_head`, assembles
//! the exact device preimage, signs with device Ed25519, hedged pure FIPS 204 ML-DSA-65, and
//! actor (+ optional approver), encodes the deterministic CBOR envelope, inserts `local_events`,
//! moves `device_head`, and queues `sync_outbox`. Any failure drops the transaction untouched.

use crate::{map_statement_error, push_hex_digit, LocalDb};
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::{resolve_local_occurred_at, CertValidityWindow};
use atago_core::constants::{
    CASUAL_PROTECTION_LABEL_ID, ED25519_SIG_LEN, GENESIS_DEVICE_HEAD, HASH_LEN,
    KEY_APPROVER_ACTOR_ID, KEY_DEVICE_ID, KEY_DEVICE_PREV_HASH, KEY_EVENT_ID, KEY_OCCURRED_AT,
    KEY_PAYLOAD, KEY_SIG_ACTOR_ED25519, KEY_SIG_APPROVER_ED25519, KEY_SIG_ED25519, KEY_SIG_MLDSA65,
    MLDSA65_SEED_LEN, MLDSA65_SIG_LEN, MLDSA_BLOB_LEN, UUID_LEN, VAULT_DEK_LEN,
};
use atago_core::device_head::next_device_head;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::mldsa_blob::{open_mldsa_seed, seal_mldsa_seed};
use atago_core::payload::encode_validated_payload;
use atago_core::ports::EntropyPort;
use atago_core::preimage::{approve_preimage, device_preimage};
use atago_core::signer::{
    ActorSignerPort, DeviceMldsaSignerPort, DeviceSignerPort, SoftwareMldsa65DeviceSigner,
};
use atago_core::vault_policy::{
    DevicePasscodeStatus, LinuxFallbackReason, ProtectionAssessment, ProtectionLevel,
    VaultPlatform, VaultTierPolicy, WindowsFallbackReason,
};
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};
use zeroize::Zeroizing;

pub(crate) const META_KEY_DEVICE_HEAD: &str = "device_head";
const META_KEY_DEVICE_ID: &str = "device_id";
pub(crate) const META_KEY_MLDSA_BLOB: &str = "mldsa65_seed_blob";
const META_KEY_PROTECTION_PLATFORM: &str = "protection_platform";
const META_KEY_PROTECTION_LEVEL: &str = "protection_level";
const META_KEY_PROTECTION_CASUAL_LABEL: &str = "protection_casual_label";
const META_KEY_DEVICE_PASSCODE: &str = "device_passcode_status";
const META_KEY_PROTECTION_TIER: &str = "protection_tier_policy";
const META_KEY_WINDOWS_FALLBACK: &str = "protection_windows_fallback";
const META_KEY_LINUX_FALLBACK: &str = "protection_linux_fallback";
pub(crate) const META_KEY_LAST_LOCAL_OCCURRED_AT: &str = "last_local_occurred_at";
pub(crate) const OUTBOX_STATUS_PENDING: i64 = 0;
pub(crate) const OUTBOX_STATUS_SENT: i64 = 1;
pub(crate) const OUTBOX_STATUS_ACKED: i64 = 2;
pub(crate) const OUTBOX_STATUS_REJECTED: i64 = 3;
pub(crate) const OUTBOX_STATUS_SUPERSEDED: i64 = 4;
pub(crate) const OUTBOX_STATUS_NEEDS_RECOVERY: i64 = 5;
const OUTBOX_INITIAL_RETRY_COUNT: i64 = 0;
const HEX_CHARS_PER_BYTE: usize = 2;
const DEVICE_ID_HEX_CHARS: usize = UUID_LEN * HEX_CHARS_PER_BYTE;
const HEAD_HEX_CHARS: usize = HASH_LEN * HEX_CHARS_PER_BYTE;
const MLDSA_BLOB_HEX_CHARS: usize = MLDSA_BLOB_LEN * HEX_CHARS_PER_BYTE;
const HEX_RADIX: u32 = 16;
const NIBBLE_BITS: u32 = 4;
const NIBBLE_MASK: u8 = 0x0f;

const SQL_INSERT_EVENT: &str =
    "INSERT INTO local_events(event_id, cbor, created_at) VALUES (?1, ?2, ?3)";
const SQL_UPSERT_META: &str = "INSERT INTO local_meta(key, value) VALUES (?1, ?2)      ON CONFLICT(key) DO UPDATE SET value = excluded.value";
const SQL_SELECT_META: &str = "SELECT value FROM local_meta WHERE key = ?1";
const SQL_INSERT_OUTBOX: &str =
    "INSERT INTO sync_outbox(event_id, status, retry_count) VALUES (?1, ?2, ?3)";

/// Optional second-actor approval for step-up events (SAD 4.8, 5.2).
pub struct StepUpApproval<'a> {
    pub approver_signer: &'a dyn ActorSignerPort,
}

/// Input for assembling, signing, and atomically recording one local event (SAD 4.1–4.8, 6).
pub struct SignedRecordInput<'a> {
    /// Raw 16-byte event ID (ULID or UUIDv7, SAD 4.1).
    pub event_id: EventId,
    /// Payload schema version (>= 1, SAD 4.1).
    pub schema: u64,
    /// Event type name (SAD 4.1).
    pub event_type: &'a str,
    /// Deterministic CBOR map bytes for `body` (must include `actor_id`).
    pub body_cbor: &'a [u8],
    /// Event timestamp in Unix UTC microseconds (no hidden clock, SAD 4.1).
    pub occurred_at_micros: i64,
    /// Validated local capability certificate window (`not_before..=not_after`, ADR-0111 A5).
    pub cert_validity: CertValidityWindow,
    /// Optional second-actor approval for risky step-up events (SAD 4.8).
    pub step_up: Option<StepUpApproval<'a>>,
}

pub(crate) struct SignedSignatures {
    device_ed25519: [u8; ED25519_SIG_LEN],
    device_mldsa65: [u8; MLDSA65_SIG_LEN],
    actor: [u8; ED25519_SIG_LEN],
    approver: Option<(ActorId, [u8; ED25519_SIG_LEN])>,
}

/// Stored device protection report persisted in `local_meta` (SAD section 6, ADR-0104).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredProtectionReport {
    pub platform: String,
    pub level: String,
    pub casual_label: Option<String>,
    pub passcode_status: String,
    pub tier_policy: String,
    pub windows_fallback_reason: Option<String>,
    pub linux_fallback_reason: Option<String>,
}

fn platform_label(platform: VaultPlatform) -> &'static str {
    match platform {
        VaultPlatform::Android => "android",
        VaultPlatform::Ios => "ios",
        VaultPlatform::Windows => "windows",
        VaultPlatform::Linux => "linux",
        _ => "unknown",
    }
}

fn level_label(level: ProtectionLevel) -> &'static str {
    match level {
        ProtectionLevel::Hardware => "hardware",
        ProtectionLevel::Software => "software",
        _ => "unavailable",
    }
}

fn passcode_label(passcode: DevicePasscodeStatus) -> &'static str {
    match passcode {
        DevicePasscodeStatus::Enabled => "enabled",
        DevicePasscodeStatus::Disabled => "disabled",
        DevicePasscodeStatus::Unknown => "unknown",
    }
}

fn tier_label(tier: VaultTierPolicy) -> &'static str {
    match tier {
        VaultTierPolicy::Standard => "standard",
        VaultTierPolicy::HighValue => "high_value",
        _ => "standard",
    }
}

fn fallback_label(reason: Option<WindowsFallbackReason>) -> &'static str {
    match reason {
        None => "",
        Some(WindowsFallbackReason::TpmAbsentOrDisabled) => "tpm_absent_or_disabled",
        Some(WindowsFallbackReason::CngPlatformProviderUnavailable) => {
            "cng_platform_provider_unavailable"
        }
        Some(WindowsFallbackReason::TpmKeyStorageFailed) => "tpm_key_storage_failed",
        _ => "unknown_fallback",
    }
}

fn linux_fallback_label(reason: Option<LinuxFallbackReason>) -> &'static str {
    match reason {
        None => "",
        Some(LinuxFallbackReason::TpmAbsentOrDisabled) => "tpm_absent_or_disabled",
        Some(LinuxFallbackReason::TpmDevicePermissionDenied) => "tpm_device_permission_denied",
        Some(LinuxFallbackReason::TpmKeyStorageFailed) => "tpm_key_storage_failed",
        _ => "unknown_fallback",
    }
}

fn write_protection_meta(
    tx: &Transaction<'_>,
    assessment: &ProtectionAssessment,
) -> Result<(), DomainError> {
    let casual = if assessment.is_casual_protection {
        CASUAL_PROTECTION_LABEL_ID
    } else {
        ""
    };
    upsert_meta(
        tx,
        META_KEY_PROTECTION_PLATFORM,
        platform_label(assessment.platform),
    )?;
    upsert_meta(tx, META_KEY_PROTECTION_LEVEL, level_label(assessment.level))?;
    upsert_meta(tx, META_KEY_PROTECTION_CASUAL_LABEL, casual)?;
    upsert_meta(
        tx,
        META_KEY_DEVICE_PASSCODE,
        passcode_label(assessment.passcode),
    )?;
    upsert_meta(
        tx,
        META_KEY_PROTECTION_TIER,
        tier_label(assessment.tier_policy),
    )?;
    upsert_meta(
        tx,
        META_KEY_WINDOWS_FALLBACK,
        fallback_label(assessment.windows_fallback_reason),
    )?;
    upsert_meta(
        tx,
        META_KEY_LINUX_FALLBACK,
        linux_fallback_label(assessment.linux_fallback_reason),
    )
}

/// Ensures `local_meta.device_id` is initialized or verified, optionally persisting
/// `ProtectionAssessment` atomically in the same SQL transaction (ADR-0104).
pub(crate) fn ensure_or_verify_device_id_with_policy(
    db: &LocalDb,
    expected: &DeviceId,
    assessment: Option<&ProtectionAssessment>,
) -> Result<(), DomainError> {
    let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    match read_meta_text(&tx, META_KEY_DEVICE_ID)? {
        None => {
            let hex = encode_hex_lower(expected.as_bytes());
            upsert_meta(&tx, META_KEY_DEVICE_ID, &hex)?;
        }
        Some(stored) => verify_stored_device_id(&stored, expected)?,
    }
    if let Some(report) = assessment {
        write_protection_meta(&tx, report)?;
    }
    tx.commit().map_err(map_statement_error)
}

/// Reads the persisted protection report from `local_meta` if present.
pub(crate) fn read_protection_report(
    db: &LocalDb,
) -> Result<Option<StoredProtectionReport>, DomainError> {
    let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    let platform = read_meta_text(&tx, META_KEY_PROTECTION_PLATFORM)?;
    let level = read_meta_text(&tx, META_KEY_PROTECTION_LEVEL)?;
    let casual = read_meta_text(&tx, META_KEY_PROTECTION_CASUAL_LABEL)?;
    let passcode = read_meta_text(&tx, META_KEY_DEVICE_PASSCODE)?;
    let tier = read_meta_text(&tx, META_KEY_PROTECTION_TIER)?;
    let fallback = read_meta_text(&tx, META_KEY_WINDOWS_FALLBACK)?;
    let linux_fallback = read_meta_text(&tx, META_KEY_LINUX_FALLBACK)?;
    tx.commit().map_err(map_statement_error)?;
    match (platform, level, passcode) {
        (Some(platform), Some(level), Some(passcode_status)) => Ok(Some(StoredProtectionReport {
            platform,
            level,
            casual_label: casual.filter(|s| !s.is_empty()),
            passcode_status,
            tier_policy: tier.unwrap_or_else(|| String::from("standard")),
            windows_fallback_reason: fallback.filter(|s| !s.is_empty()),
            linux_fallback_reason: linux_fallback.filter(|s| !s.is_empty()),
        })),
        _ => Ok(None),
    }
}

/// Loads the DEK-wrapped ML-DSA-65 seed from `local_meta`, or provisions one on initial open.
pub(crate) fn load_or_provision_mldsa_signer(
    db: &LocalDb,
    dek: &[u8; VAULT_DEK_LEN],
    device_id: &DeviceId,
    entropy: &mut impl EntropyPort,
) -> Result<SoftwareMldsa65DeviceSigner, DomainError> {
    let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    let signer = match read_meta_text(&tx, META_KEY_MLDSA_BLOB)? {
        None => provision_mldsa_signer(&tx, dek, device_id, entropy)?,
        Some(stored) => open_stored_mldsa_signer(&stored, dek, device_id)?,
    };
    tx.commit().map_err(map_statement_error)?;
    Ok(signer)
}

/// Loads an existing DEK-wrapped ML-DSA-65 seed on reopen. Fails closed if the blob is missing.
pub(crate) fn load_existing_mldsa_signer(
    db: &LocalDb,
    dek: &[u8; VAULT_DEK_LEN],
    device_id: &DeviceId,
) -> Result<SoftwareMldsa65DeviceSigner, DomainError> {
    let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    let stored =
        read_meta_text(&tx, META_KEY_MLDSA_BLOB)?.ok_or(DomainError::DeviceMldsaKeyUnavailable)?;
    let signer = open_stored_mldsa_signer(&stored, dek, device_id)?;
    tx.commit().map_err(map_statement_error)?;
    Ok(signer)
}

fn provision_mldsa_signer(
    tx: &Transaction<'_>,
    dek: &[u8; VAULT_DEK_LEN],
    device_id: &DeviceId,
    entropy: &mut impl EntropyPort,
) -> Result<SoftwareMldsa65DeviceSigner, DomainError> {
    let mut seed = Zeroizing::new([0u8; MLDSA65_SEED_LEN]);
    entropy.fill(seed.as_mut_slice())?;
    let blob = seal_mldsa_seed(&seed, dek, device_id, entropy)?;
    let signer = SoftwareMldsa65DeviceSigner::new(*device_id, seed)?;
    let blob_hex = encode_hex_lower(blob.as_bytes());
    upsert_meta(tx, META_KEY_MLDSA_BLOB, &blob_hex)?;
    Ok(signer)
}

fn open_stored_mldsa_signer(
    stored_hex: &str,
    dek: &[u8; VAULT_DEK_LEN],
    device_id: &DeviceId,
) -> Result<SoftwareMldsa65DeviceSigner, DomainError> {
    let mut decoded = [0u8; MLDSA_BLOB_LEN];
    decode_fixed_hex(stored_hex, MLDSA_BLOB_HEX_CHARS, &mut decoded)?;
    let seed = open_mldsa_seed(&decoded, dek, device_id)?;
    SoftwareMldsa65DeviceSigner::new(*device_id, seed)
}

/// Pre-validates timestamps, step-up actor separation, payload CBOR, and Zero-HPP before opening a tx.
pub(crate) fn prepare_signed_record_payload<A: ActorSignerPort>(
    actor_signer: &A,
    input: &SignedRecordInput<'_>,
) -> Result<Vec<u8>, DomainError> {
    if input.occurred_at_micros < 0 {
        return Err(DomainError::InvalidTimestamp);
    }
    let actor_id = actor_signer.actor_id();
    validate_step_up_actor(&actor_id, input.step_up.as_ref())?;
    let payload_cbor =
        encode_validated_payload(input.schema, input.event_type, input.body_cbor, &actor_id)?;
    crate::hpp_guard::validate_zero_hpp_payload_bytes(&payload_cbor)?;
    Ok(payload_cbor)
}

/// Signs and writes one event inside an already-open `BEGIN IMMEDIATE` transaction.
pub(crate) fn record_signed_in_tx<
    D: DeviceSignerPort,
    M: DeviceMldsaSignerPort,
    A: ActorSignerPort,
>(
    tx: &Transaction<'_>,
    device_signer: &D,
    mldsa_signer: &M,
    actor_signer: &A,
    entropy: &mut dyn EntropyPort,
    input: &SignedRecordInput<'_>,
    payload_cbor: &[u8],
) -> Result<i64, DomainError> {
    let device_id = device_signer.device_id();
    if mldsa_signer.device_id() != device_id {
        return Err(DomainError::LocalDeviceIdMismatch);
    }
    verify_tx_device_id(tx, &device_id)?;
    if has_blocking_recovery_rows(tx)? {
        return Err(DomainError::LocalChainRecoveryRequired);
    }
    sign_and_commit_event(
        tx,
        device_signer,
        mldsa_signer,
        actor_signer,
        entropy,
        input,
        payload_cbor,
    )
}

/// Atomically assembles the preimage, signs with device Ed25519, hedged ML-DSA-65, and actor
/// (+ optional approver), encodes the deterministic CBOR envelope, and commits everything.
pub(crate) fn record_signed<D: DeviceSignerPort, M: DeviceMldsaSignerPort, A: ActorSignerPort>(
    db: &LocalDb,
    device_signer: &D,
    mldsa_signer: &M,
    actor_signer: &A,
    entropy: &mut dyn EntropyPort,
    input: &SignedRecordInput<'_>,
) -> Result<i64, DomainError> {
    let payload_cbor = prepare_signed_record_payload(actor_signer, input)?;
    let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    let effective_occurred_at = record_signed_in_tx(
        &tx,
        device_signer,
        mldsa_signer,
        actor_signer,
        entropy,
        input,
        &payload_cbor,
    )?;
    tx.commit().map_err(map_statement_error)?;
    Ok(effective_occurred_at)
}

fn sign_and_commit_event<D: DeviceSignerPort, M: DeviceMldsaSignerPort, A: ActorSignerPort>(
    tx: &Transaction<'_>,
    device_signer: &D,
    mldsa_signer: &M,
    actor_signer: &A,
    entropy: &mut dyn EntropyPort,
    input: &SignedRecordInput<'_>,
    payload_cbor: &[u8],
) -> Result<i64, DomainError> {
    let device_id = device_signer.device_id();
    let prev_head = read_stored_head(tx)?;
    let last_local = read_last_local_occurred_at(tx)?;
    let effective =
        resolve_local_occurred_at(input.occurred_at_micros, last_local, input.cert_validity)?;
    let occurred_at_u64 = u64::try_from(effective).map_err(|_| DomainError::InvalidTimestamp)?;
    let preimage = device_preimage(
        &device_id,
        &input.event_id,
        &prev_head,
        effective,
        payload_cbor,
    );
    let next_head_hex = encode_hex_lower(next_device_head(&preimage)?.as_bytes());
    let sigs = sign_all(
        device_signer,
        mldsa_signer,
        actor_signer,
        entropy,
        input.step_up.as_ref(),
        &preimage,
    )?;
    let envelope_cbor = encode_envelope(
        &input.event_id,
        &device_id,
        &prev_head,
        occurred_at_u64,
        payload_cbor,
        &sigs,
    )?;
    commit_records(
        tx,
        &input.event_id,
        &envelope_cbor,
        effective,
        &next_head_hex,
    )?;
    Ok(effective)
}

pub(crate) fn commit_records(
    tx: &Transaction<'_>,
    event_id: &EventId,
    envelope_cbor: &[u8],
    created_at_micros: i64,
    next_head_hex: &str,
) -> Result<(), DomainError> {
    insert_event(tx, event_id, envelope_cbor, created_at_micros)?;
    upsert_meta(tx, META_KEY_DEVICE_HEAD, next_head_hex)?;
    let hwm = created_at_micros.to_string();
    upsert_meta(tx, META_KEY_LAST_LOCAL_OCCURRED_AT, &hwm)?;
    insert_outbox(tx, event_id)
}

pub(crate) fn read_local_event_cbor(
    db: &LocalDb,
    event_id: &EventId,
) -> Result<Option<Vec<u8>>, DomainError> {
    db.conn
        .query_row(
            "SELECT cbor FROM local_events WHERE event_id = ?1",
            params![event_id.as_bytes().as_slice()],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_statement_error)
}

pub(crate) fn read_db_last_local_occurred_at(db: &LocalDb) -> Result<Option<i64>, DomainError> {
    let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    let val = read_last_local_occurred_at(&tx)?;
    tx.commit().map_err(map_statement_error)?;
    Ok(val)
}

pub(crate) fn read_last_local_occurred_at(
    tx: &Transaction<'_>,
) -> Result<Option<i64>, DomainError> {
    match read_meta_text(tx, META_KEY_LAST_LOCAL_OCCURRED_AT)? {
        None => Ok(None),
        Some(text) => {
            let parsed = text
                .parse::<i64>()
                .map_err(|_| DomainError::DatabaseCorrupt)?;
            if parsed < 0 {
                return Err(DomainError::DatabaseCorrupt);
            }
            Ok(Some(parsed))
        }
    }
}

pub(crate) fn validate_step_up_actor(
    actor_id: &ActorId,
    step_up: Option<&StepUpApproval<'_>>,
) -> Result<(), DomainError> {
    if let Some(approval) = step_up {
        if &approval.approver_signer.actor_id() == actor_id {
            return Err(DomainError::SameActorAndApprover);
        }
    }
    Ok(())
}

pub(crate) fn sign_all<D: DeviceSignerPort, M: DeviceMldsaSignerPort, A: ActorSignerPort>(
    device_signer: &D,
    mldsa_signer: &M,
    actor_signer: &A,
    entropy: &mut dyn EntropyPort,
    step_up: Option<&StepUpApproval<'_>>,
    preimage: &[u8],
) -> Result<SignedSignatures, DomainError> {
    let device_ed25519 = device_signer.sign_device_preimage(preimage)?;
    let device_mldsa65 = mldsa_signer.sign_device_preimage_mldsa65(preimage, entropy)?;
    let actor = actor_signer.sign_actor_preimage(preimage)?;
    let approver = match step_up {
        Some(approval) => {
            let msg = approve_preimage(preimage);
            let sig = approval.approver_signer.sign_approver_preimage(&msg)?;
            Some((approval.approver_signer.actor_id(), sig))
        }
        None => None,
    };
    Ok(SignedSignatures {
        device_ed25519,
        device_mldsa65,
        actor,
        approver,
    })
}

pub(crate) fn encode_envelope(
    event_id: &EventId,
    device_id: &DeviceId,
    device_prev_hash: &Hash32,
    occurred_at: u64,
    payload_cbor: &[u8],
    sigs: &SignedSignatures,
) -> Result<Vec<u8>, DomainError> {
    let mut fields = vec![
        (KEY_EVENT_ID, CborValue::Bytes(event_id.as_bytes())),
        (KEY_DEVICE_ID, CborValue::Bytes(device_id.as_bytes())),
        (
            KEY_DEVICE_PREV_HASH,
            CborValue::Bytes(device_prev_hash.as_bytes()),
        ),
        (KEY_OCCURRED_AT, CborValue::Uint(occurred_at)),
        (KEY_PAYLOAD, CborValue::Bytes(payload_cbor)),
        (KEY_SIG_ED25519, CborValue::Bytes(&sigs.device_ed25519)),
        (KEY_SIG_MLDSA65, CborValue::Bytes(&sigs.device_mldsa65)),
        (KEY_SIG_ACTOR_ED25519, CborValue::Bytes(&sigs.actor)),
    ];
    if let Some((approver_id, approver_sig)) = &sigs.approver {
        fields.push((
            KEY_APPROVER_ACTOR_ID,
            CborValue::Bytes(approver_id.as_bytes()),
        ));
        fields.push((KEY_SIG_APPROVER_ED25519, CborValue::Bytes(approver_sig)));
    }
    encode(&CborValue::Map(fields))
}

pub(crate) fn verify_tx_device_id(
    tx: &Transaction<'_>,
    expected: &DeviceId,
) -> Result<(), DomainError> {
    let stored =
        read_meta_text(tx, META_KEY_DEVICE_ID)?.ok_or(DomainError::LocalDeviceIdMismatch)?;
    verify_stored_device_id(&stored, expected)
}

fn verify_stored_device_id(stored_hex: &str, expected: &DeviceId) -> Result<(), DomainError> {
    let mut decoded = [0u8; UUID_LEN];
    decode_fixed_hex(stored_hex, DEVICE_ID_HEX_CHARS, &mut decoded)?;
    if &decoded != expected.as_bytes() {
        return Err(DomainError::LocalDeviceIdMismatch);
    }
    Ok(())
}

pub(crate) fn read_stored_head(tx: &Transaction<'_>) -> Result<Hash32, DomainError> {
    match read_meta_text(tx, META_KEY_DEVICE_HEAD)? {
        None => Ok(Hash32::from_bytes(GENESIS_DEVICE_HEAD)),
        Some(text) => {
            let mut decoded = [0u8; HASH_LEN];
            decode_fixed_hex(&text, HEAD_HEX_CHARS, &mut decoded)?;
            Ok(Hash32::from_bytes(decoded))
        }
    }
}

pub(crate) fn read_meta_text(
    tx: &Transaction<'_>,
    key: &str,
) -> Result<Option<String>, DomainError> {
    tx.query_row(SQL_SELECT_META, params![key], |row| row.get(0))
        .optional()
        .map_err(map_statement_error)
}

fn decode_fixed_hex(text: &str, expected_chars: usize, out: &mut [u8]) -> Result<(), DomainError> {
    if text.len() != expected_chars {
        return Err(DomainError::DatabaseCorrupt);
    }
    for (slot, pair) in out
        .iter_mut()
        .zip(text.as_bytes().chunks(HEX_CHARS_PER_BYTE))
    {
        let [high, low] = pair else {
            return Err(DomainError::DatabaseCorrupt);
        };
        match (nibble(*high), nibble(*low)) {
            (Some(h), Some(l)) => *slot = (h << NIBBLE_BITS) | l,
            _ => return Err(DomainError::DatabaseCorrupt),
        }
    }
    Ok(())
}

fn nibble(byte: u8) -> Option<u8> {
    if !matches!(byte, b'0'..=b'9' | b'a'..=b'f') {
        return None;
    }
    char::from(byte)
        .to_digit(HEX_RADIX)
        .and_then(|digit| u8::try_from(digit).ok())
}

pub(crate) fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * HEX_CHARS_PER_BYTE);
    for byte in bytes {
        push_hex_digit(&mut hex, byte >> NIBBLE_BITS);
        push_hex_digit(&mut hex, byte & NIBBLE_MASK);
    }
    hex
}

fn insert_event(
    tx: &Transaction<'_>,
    event_id: &EventId,
    envelope_cbor: &[u8],
    created_at_micros: i64,
) -> Result<(), DomainError> {
    let exists_in_peer: i64 = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM peer_replicated_events WHERE event_id = ?1)",
            params![event_id.as_bytes().as_slice()],
            |row| row.get(0),
        )
        .map_err(map_statement_error)?;
    if exists_in_peer != 0 {
        return Err(DomainError::DatabaseFailed);
    }
    tx.execute(
        SQL_INSERT_EVENT,
        params![
            event_id.as_bytes().as_slice(),
            envelope_cbor,
            created_at_micros
        ],
    )
    .map(|_| ())
    .map_err(map_statement_error)
}

pub(crate) fn upsert_meta(tx: &Transaction<'_>, key: &str, value: &str) -> Result<(), DomainError> {
    tx.execute(SQL_UPSERT_META, params![key, value])
        .map(|_| ())
        .map_err(map_statement_error)
}

fn insert_outbox(tx: &Transaction<'_>, event_id: &EventId) -> Result<(), DomainError> {
    tx.execute(
        SQL_INSERT_OUTBOX,
        params![
            event_id.as_bytes().as_slice(),
            OUTBOX_STATUS_PENDING,
            OUTBOX_INITIAL_RETRY_COUNT
        ],
    )
    .map(|_| ())
    .map_err(map_statement_error)
}

fn has_blocking_recovery_rows(tx: &Transaction<'_>) -> Result<bool, DomainError> {
    let found: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM sync_outbox              WHERE status = ?1 OR (status = ?2 AND reject_code = ?3)              LIMIT 1",
            params![
                OUTBOX_STATUS_NEEDS_RECOVERY,
                OUTBOX_STATUS_REJECTED,
                atago_core::decision::RejectCode::DeviceChainGap.name(),
            ],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_statement_error)?;
    Ok(found.is_some())
}
