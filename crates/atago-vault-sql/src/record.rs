//! Irisan 4E-3: signed atomic event recording (SAD sections 4.1, 4.2, 4.5, 4.6, 4.8, 6).
//!
//! One `BEGIN IMMEDIATE` SQL transaction validates `device_id`, reads `device_head`, assembles
//! the exact device preimage, signs with device and actor (+ optional approver), encodes the
//! deterministic CBOR envelope, inserts `local_events`, moves `device_head`, and queues
//! `sync_outbox`. Any failure drops the transaction untouched.
//!
//! `sig_mldsa65` is filled with 3309 zero bytes (`MLDSA65_SIG_LEN`) until client ML-DSA-65 key
//! protection is specified in SAD section 14 (ADR-0034).

use crate::{map_statement_error, push_hex_digit, LocalDb};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    ED25519_SIG_LEN, GENESIS_DEVICE_HEAD, HASH_LEN, KEY_APPROVER_ACTOR_ID, KEY_DEVICE_ID,
    KEY_DEVICE_PREV_HASH, KEY_EVENT_ID, KEY_OCCURRED_AT, KEY_PAYLOAD, KEY_SIG_ACTOR_ED25519,
    KEY_SIG_APPROVER_ED25519, KEY_SIG_ED25519, KEY_SIG_MLDSA65, MLDSA65_SIG_LEN, UUID_LEN,
};
use atago_core::device_head::next_device_head;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::payload::encode_validated_payload;
use atago_core::preimage::{approve_preimage, device_preimage};
use atago_core::signer::{ActorSignerPort, DeviceSignerPort};
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};

const META_KEY_DEVICE_HEAD: &str = "device_head";
const META_KEY_DEVICE_ID: &str = "device_id";
const OUTBOX_STATUS_PENDING: i64 = 0;
const OUTBOX_INITIAL_RETRY_COUNT: i64 = 0;
const HEX_CHARS_PER_BYTE: usize = 2;
const DEVICE_ID_HEX_CHARS: usize = UUID_LEN * HEX_CHARS_PER_BYTE;
const HEAD_HEX_CHARS: usize = HASH_LEN * HEX_CHARS_PER_BYTE;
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
    /// Optional second-actor approval for risky step-up events (SAD 4.8).
    pub step_up: Option<StepUpApproval<'a>>,
}

struct SignedSignatures {
    device: [u8; ED25519_SIG_LEN],
    actor: [u8; ED25519_SIG_LEN],
    approver: Option<(ActorId, [u8; ED25519_SIG_LEN])>,
}

/// Ensures `local_meta.device_id` is initialized on first open or matches `expected` thereafter.
pub(crate) fn ensure_or_verify_device_id(
    db: &LocalDb,
    expected: &DeviceId,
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
    tx.commit().map_err(map_statement_error)
}

/// Atomically assembles the preimage, signs with device and actor (+ optional approver),
/// encodes the deterministic CBOR envelope, and commits event, device head, and outbox.
pub(crate) fn record_signed<D: DeviceSignerPort, A: ActorSignerPort>(
    db: &LocalDb,
    device_signer: &D,
    actor_signer: &A,
    input: &SignedRecordInput<'_>,
) -> Result<(), DomainError> {
    let occurred_at_u64 =
        u64::try_from(input.occurred_at_micros).map_err(|_| DomainError::InvalidTimestamp)?;
    let actor_id = actor_signer.actor_id();
    validate_step_up_actor(&actor_id, input.step_up.as_ref())?;
    let payload_cbor =
        encode_validated_payload(input.schema, input.event_type, input.body_cbor, &actor_id)?;

    let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    let device_id = device_signer.device_id();
    verify_tx_device_id(&tx, &device_id)?;
    let prev_head = read_stored_head(&tx)?;
    let preimage = device_preimage(
        &device_id,
        &input.event_id,
        &prev_head,
        input.occurred_at_micros,
        &payload_cbor,
    );
    let next_head_hex = encode_hex_lower(next_device_head(&preimage)?.as_bytes());
    let sigs = sign_all(
        device_signer,
        actor_signer,
        input.step_up.as_ref(),
        &preimage,
    )?;
    let envelope_cbor = encode_envelope(
        &input.event_id,
        &device_id,
        &prev_head,
        occurred_at_u64,
        &payload_cbor,
        &sigs,
    )?;

    commit_records(
        &tx,
        &input.event_id,
        &envelope_cbor,
        input.occurred_at_micros,
        &next_head_hex,
    )?;
    tx.commit().map_err(map_statement_error)
}

fn commit_records(
    tx: &Transaction<'_>,
    event_id: &EventId,
    envelope_cbor: &[u8],
    created_at_micros: i64,
    next_head_hex: &str,
) -> Result<(), DomainError> {
    insert_event(tx, event_id, envelope_cbor, created_at_micros)?;
    upsert_meta(tx, META_KEY_DEVICE_HEAD, next_head_hex)?;
    insert_outbox(tx, event_id)
}

fn validate_step_up_actor(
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

fn sign_all<D: DeviceSignerPort, A: ActorSignerPort>(
    device_signer: &D,
    actor_signer: &A,
    step_up: Option<&StepUpApproval<'_>>,
    preimage: &[u8],
) -> Result<SignedSignatures, DomainError> {
    let device = device_signer.sign_device_preimage(preimage)?;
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
        device,
        actor,
        approver,
    })
}

fn encode_envelope(
    event_id: &EventId,
    device_id: &DeviceId,
    device_prev_hash: &Hash32,
    occurred_at: u64,
    payload_cbor: &[u8],
    sigs: &SignedSignatures,
) -> Result<Vec<u8>, DomainError> {
    let zero_mldsa = [0u8; MLDSA65_SIG_LEN];
    let mut fields = vec![
        (KEY_EVENT_ID, CborValue::Bytes(event_id.as_bytes())),
        (KEY_DEVICE_ID, CborValue::Bytes(device_id.as_bytes())),
        (
            KEY_DEVICE_PREV_HASH,
            CborValue::Bytes(device_prev_hash.as_bytes()),
        ),
        (KEY_OCCURRED_AT, CborValue::Uint(occurred_at)),
        (KEY_PAYLOAD, CborValue::Bytes(payload_cbor)),
        (KEY_SIG_ED25519, CborValue::Bytes(&sigs.device)),
        (KEY_SIG_MLDSA65, CborValue::Bytes(&zero_mldsa)),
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

fn verify_tx_device_id(tx: &Transaction<'_>, expected: &DeviceId) -> Result<(), DomainError> {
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

fn read_stored_head(tx: &Transaction<'_>) -> Result<Hash32, DomainError> {
    match read_meta_text(tx, META_KEY_DEVICE_HEAD)? {
        None => Ok(Hash32::from_bytes(GENESIS_DEVICE_HEAD)),
        Some(text) => {
            let mut decoded = [0u8; HASH_LEN];
            decode_fixed_hex(&text, HEAD_HEX_CHARS, &mut decoded)?;
            Ok(Hash32::from_bytes(decoded))
        }
    }
}

fn read_meta_text(tx: &Transaction<'_>, key: &str) -> Result<Option<String>, DomainError> {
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

fn encode_hex_lower(bytes: &[u8]) -> String {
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

fn upsert_meta(tx: &Transaction<'_>, key: &str, value: &str) -> Result<(), DomainError> {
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
