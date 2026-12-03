//! Domain packets, role views, payloads, certificates, and worker records for `atago-sim`.

use atago_admit::apply::QuarantineReason;
use atago_admit::inbox::InboxRow;
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, DIRECTION_CREDIT, DIRECTION_DEBIT,
    ED25519_SIG_LEN, KEY_ACCOUNT_CODE, KEY_ACTIONS, KEY_ACTOR_ID, KEY_AMOUNT_MINOR, KEY_BODY,
    KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_REVERSAL_OF,
    KEY_SCHEMA, KEY_TENANT_ID, KEY_TYPE, UUID_LEN,
};
use atago_core::envelope::RawEnvelope;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32, ItemId};
use atago_core::journal_rows::JournalRow;
use atago_core::quarantine_release::{
    quarantine_dismiss_preimage, quarantine_release_preimage, QuarantineDismissCommand,
    QuarantineReleaseCommand,
};
use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};

use crate::error::SimError;

pub const EVENT_TYPE_SALE: &str = "sale";
pub const EVENT_TYPE_VOID: &str = "void";
pub const EVENT_TYPE_PRICE_UPDATE: &str = "price_update";
pub const EVENT_TYPE_NO_JOURNAL_NOTE: &str = "no_journal_note";
pub const EVENT_TYPE_EXPENSE: &str = "expense";
pub const EVENT_TYPE_EXPENSE_REVERSAL: &str = "expense_reversal";

/// Modeled access role boundary matching SAD section 7.5 and 8.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimRole {
    ApiUser,
    AdmitWorker,
    CashierReader,
    OwnerReader,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CashierCatalogView {
    pub item_id: u64,
    pub sku: String,
    pub selling_price_minor: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerCostView {
    pub item_id: u64,
    pub cost_price_minor: i64,
    pub margin_minor: i64,
    pub payout_minor: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LwwCashierCatalogItem {
    pub item_id: ItemId,
    pub sku: Option<String>,
    pub item_name: Option<String>,
    pub selling_price_minor: Option<i64>,
    pub is_active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LwwOwnerCostItem {
    pub item_id: ItemId,
    pub cost_price_minor: Option<i64>,
    pub selling_price_minor: Option<i64>,
    pub margin_minor: Option<i64>,
    pub payout_minor: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCert {
    pub bytes: Vec<u8>,
    pub owner_sig: [u8; ED25519_SIG_LEN],
    pub revoked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeData {
    pub tenant_id: [u8; UUID_LEN],
    pub event_id: EventId,
    pub device_id: DeviceId,
    pub prev_hash: Hash32,
    pub occurred_at_us: i64,
    pub payload: Vec<u8>,
    pub sig_ed25519: [u8; ED25519_SIG_LEN],
    pub sig_mldsa65: Vec<u8>,
    pub sig_actor_ed25519: [u8; ED25519_SIG_LEN],
    pub approver_actor_id: Option<ActorId>,
    pub sig_approver_ed25519: Option<[u8; ED25519_SIG_LEN]>,
}

impl EnvelopeData {
    pub fn as_raw(&self) -> RawEnvelope<'_> {
        RawEnvelope {
            event_id: self.event_id.as_bytes(),
            device_id: self.device_id.as_bytes(),
            device_prev_hash: self.prev_hash.as_bytes(),
            sig_ed25519: &self.sig_ed25519,
            sig_mldsa65: &self.sig_mldsa65,
            sig_actor_ed25519: &self.sig_actor_ed25519,
            sig_approver_ed25519: self.sig_approver_ed25519.as_ref().map(|s| s.as_slice()),
            approver_actor_id: self
                .approver_actor_id
                .as_ref()
                .map(|id| id.as_bytes().as_slice()),
        }
    }

    pub fn to_inbox_row(&self) -> InboxRow {
        InboxRow {
            tenant_id: self.tenant_id,
            event_id: *self.event_id.as_bytes(),
            device_id: *self.device_id.as_bytes(),
            prev_hash: *self.prev_hash.as_bytes(),
            occurred_at_us: self.occurred_at_us,
            payload: self.payload.clone(),
            sig_ed25519: self.sig_ed25519,
            sig_mldsa65: self.sig_mldsa65.clone(),
            sig_actor_ed25519: self.sig_actor_ed25519,
            approver_actor_id: self.approver_actor_id.map(|id| *id.as_bytes()),
            sig_approver_ed25519: self.sig_approver_ed25519,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxItem {
    pub received_seq: u64,
    pub envelope: EnvelopeData,
    pub claimed_by: Option<u64>,
    pub claimed_at_us: Option<i64>,
    pub processed_at_us: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedLedgerRow {
    pub seq: u64,
    pub tenant_id: [u8; UUID_LEN],
    pub event_type: String,
    pub event_id: EventId,
    pub device_id: DeviceId,
    pub occurred_at_us: i64,
    pub prev_event_hash: Hash32,
    pub event_hash: Hash32,
    pub device_prev_hash: Hash32,
    pub reversal_of: Option<EventId>,
    pub entries: Vec<JournalRow>,
    pub seal_sig: [u8; ED25519_SIG_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRow {
    pub event_id: EventId,
    pub device_id: DeviceId,
    pub reversal_of: EventId,
    pub envelope: EnvelopeData,
    pub parked_at_us: i64,
    pub last_attempt_at_us: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantinedRow {
    pub event_id: EventId,
    pub device_id: DeviceId,
    pub occurred_at_us: i64,
    pub reason: QuarantineReason,
    pub reversal_of: Option<EventId>,
    pub envelope: EnvelopeData,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineResolutionRow {
    pub release_id: [u8; UUID_LEN],
    pub event_id: EventId,
    pub actor_id: ActorId,
    pub issued_at_us: i64,
    pub seal_sig: [u8; ED25519_SIG_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineDismissRow {
    pub dismiss_id: [u8; UUID_LEN],
    pub event_id: EventId,
    pub actor_id: ActorId,
    pub reason: String,
    pub issued_at_us: i64,
    pub seal_sig: [u8; ED25519_SIG_LEN],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimOutcome {
    Admitted,
    PendingCausal,
    Quarantined(QuarantineReason),
    Rejected(atago_core::decision::RejectCode),
    AlreadyApplied,
}

pub fn build_cap_cert_and_sig(
    owner_key: &EdSigningKey,
    tenant_id: &[u8; UUID_LEN],
    actor_id: &ActorId,
    actions: &[&str],
    window: CertValidityWindow,
) -> Result<SignedCert, SimError> {
    let not_before = u64::try_from(window.not_before_micros())
        .map_err(|_| SimError::InvalidArg("negative cert not_before".into()))?;
    let not_after = u64::try_from(window.not_after_micros())
        .map_err(|_| SimError::InvalidArg("negative cert not_after".into()))?;
    let bytes = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(tenant_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes())),
        (KEY_ACTIONS, CborValue::TextList(actions.to_vec())),
        (KEY_NOT_BEFORE, CborValue::Uint(not_before)),
        (KEY_NOT_AFTER, CborValue::Uint(not_after)),
    ]))?;
    let msg = [CAP_CERT_SIGNATURE_PREFIX, &bytes].concat();
    let owner_sig = owner_key.sign(&msg).to_bytes();
    Ok(SignedCert {
        bytes,
        owner_sig,
        revoked: false,
    })
}

pub fn sign_quarantine_release(
    actor_key: &EdSigningKey,
    cmd: &QuarantineReleaseCommand<'_>,
) -> Result<[u8; ED25519_SIG_LEN], SimError> {
    let preimage = quarantine_release_preimage(cmd)?;
    Ok(actor_key.sign(&preimage).to_bytes())
}

pub fn sign_quarantine_dismiss(
    actor_key: &EdSigningKey,
    cmd: &QuarantineDismissCommand<'_>,
) -> Result<[u8; ED25519_SIG_LEN], SimError> {
    let preimage = quarantine_dismiss_preimage(cmd)?;
    Ok(actor_key.sign(&preimage).to_bytes())
}

pub fn build_journal_pair<'a>(
    debit_entry_id: &'a [u8; UUID_LEN],
    credit_entry_id: &'a [u8; UUID_LEN],
    debit_account: &'a str,
    credit_account: &'a str,
    debit_minor: u64,
    credit_minor: u64,
) -> CborValue<'a> {
    let debit = vec![
        (KEY_ENTRY_ID, CborValue::Bytes(debit_entry_id)),
        (KEY_ACCOUNT_CODE, CborValue::Text(debit_account)),
        (KEY_DIRECTION, CborValue::Text(DIRECTION_DEBIT)),
        (KEY_AMOUNT_MINOR, CborValue::Uint(debit_minor)),
    ];
    let credit = vec![
        (KEY_ENTRY_ID, CborValue::Bytes(credit_entry_id)),
        (KEY_ACCOUNT_CODE, CborValue::Text(credit_account)),
        (KEY_DIRECTION, CborValue::Text(DIRECTION_CREDIT)),
        (KEY_AMOUNT_MINOR, CborValue::Uint(credit_minor)),
    ];
    CborValue::MapList(vec![debit, credit])
}

pub fn build_sale_body(
    actor_id: &ActorId,
    debit_entry_id: &[u8; UUID_LEN],
    credit_entry_id: &[u8; UUID_LEN],
    debit_minor: u64,
    credit_minor: u64,
    claimed_role: Option<&str>,
) -> Result<Vec<u8>, SimError> {
    let entries = build_journal_pair(
        debit_entry_id,
        credit_entry_id,
        "CASH",
        "SALES",
        debit_minor,
        credit_minor,
    );
    let mut fields = vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes())),
        (KEY_ENTRIES, entries),
        ("total_minor", CborValue::Uint(debit_minor)),
    ];
    if let Some(role) = claimed_role {
        fields.push(("role", CborValue::Text(role)));
    }
    Ok(encode(&CborValue::Map(fields))?)
}

pub fn build_void_body(
    actor_id: &ActorId,
    reversal_of: &EventId,
    debit_entry_id: &[u8; UUID_LEN],
    credit_entry_id: &[u8; UUID_LEN],
    amount_minor: u64,
) -> Result<Vec<u8>, SimError> {
    let entries = build_journal_pair(
        debit_entry_id,
        credit_entry_id,
        "SALES_REV",
        "CASH",
        amount_minor,
        amount_minor,
    );
    Ok(encode(&CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes())),
        (KEY_REVERSAL_OF, CborValue::Bytes(reversal_of.as_bytes())),
        (KEY_ENTRIES, entries),
    ]))?)
}

pub fn build_actor_only_body(
    actor_id: &ActorId,
    extra_key: &str,
    extra_val: u64,
) -> Result<Vec<u8>, SimError> {
    Ok(encode(&CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes())),
        (extra_key, CborValue::Uint(extra_val)),
    ]))?)
}

pub fn build_signed_payload(
    schema: u64,
    event_type: &str,
    body_map_entries: Vec<(&str, CborValue<'_>)>,
) -> Result<Vec<u8>, SimError> {
    Ok(encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(schema)),
        (KEY_TYPE, CborValue::Text(event_type)),
        (KEY_BODY, CborValue::Map(body_map_entries)),
    ]))?)
}

pub fn build_expense_body(
    actor_id: &ActorId,
    debit_entry_id: &[u8; UUID_LEN],
    credit_entry_id: &[u8; UUID_LEN],
    debit_account: &str,
    credit_account: &str,
    amount_minor: u64,
) -> Result<Vec<u8>, SimError> {
    let entries = build_journal_pair(
        debit_entry_id,
        credit_entry_id,
        debit_account,
        credit_account,
        amount_minor,
        amount_minor,
    );
    Ok(encode(&CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes())),
        (KEY_ENTRIES, entries),
    ]))?)
}

pub fn build_general_reversal_body(
    actor_id: &ActorId,
    reversal_of: &EventId,
    debit_entry_id: &[u8; UUID_LEN],
    credit_entry_id: &[u8; UUID_LEN],
    debit_account: &str,
    credit_account: &str,
    amount_minor: u64,
) -> Result<Vec<u8>, SimError> {
    let entries = build_journal_pair(
        debit_entry_id,
        credit_entry_id,
        debit_account,
        credit_account,
        amount_minor,
        amount_minor,
    );
    Ok(encode(&CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes())),
        (KEY_REVERSAL_OF, CborValue::Bytes(reversal_of.as_bytes())),
        (KEY_ENTRIES, entries),
    ]))?)
}

pub fn extract_body_bytes(payload_bytes: &[u8]) -> Result<Vec<u8>, SimError> {
    let root = decode_deterministic(payload_bytes)?;
    let CborValue::Map(entries) = root else {
        return Err(SimError::Invariant("payload not CBOR map".into()));
    };
    for (k, v) in entries {
        if k == KEY_BODY {
            return Ok(encode(&v)?);
        }
    }
    Err(SimError::Invariant("missing body key in payload".into()))
}
