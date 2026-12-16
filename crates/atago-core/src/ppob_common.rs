//! Shared constants, anti-PII BLAKE3 digests, enums, and closed-key CBOR helpers
//! for `body.ext.ppob` (RFC 12B-4 sections 5.1-5.3; ADR-0170; Q1-1b).

use crate::ar_credit_common::validate_distinct_entry_ids;
use crate::cbor::{encode, CborValue};
use crate::constants::{
    EXT_NS_STEP_UP, HASH_LEN, INVENTORY_SCHEMA_VERSION, KEY_ACCOUNT_CODE, KEY_ACTOR_ID,
    KEY_AMOUNT_MINOR, KEY_BODY, KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_EXT, KEY_SCHEMA,
    KEY_TYPE, REQUIRED_ROOT_KEYS, UUID_LEN,
};
use crate::error::DomainError;
use crate::ext_common::{read_bytes16, require_closed_keys, MapView};
use crate::ids::ActorId;
use crate::journal_rows::{extract_journal_rows, JournalRow, JournalSide};
use crate::payload::encode_validated_payload;
use crate::payload_shape::{as_map, lookup};
use crate::sale_journal_match::{
    ACCOUNT_BANK_QRIS, ACCOUNT_BANK_TRANSFER, ACCOUNT_CASH_DRAWER,
    ACCOUNT_CLEARING_DIGITAL_PAYMENT, ACCOUNT_CLEARING_EDC_CREDIT, ACCOUNT_CLEARING_EDC_DEBIT,
};
use crate::shift_cash_common::{
    validate_non_nil_id, validate_required_text, validate_two_account_journal,
};

pub const EXT_NS_PPOB: &str = "ppob";
pub const PPOB_SCHEMA_VERSION: u64 = INVENTORY_SCHEMA_VERSION;

pub const EVENT_TYPE_PPOB_DEPOSIT_TOPUP: &str = "ppob_deposit_topup";
pub const EVENT_TYPE_PPOB_SALE: &str = "ppob_sale";
pub const EVENT_TYPE_PPOB_SETTLED: &str = "ppob_settled";
pub const EVENT_TYPE_PPOB_REFUND: &str = "ppob_refund";

/// PPOB ledger accounts (RFC 12B-4 §2.1); defined locally to keep client crates free of `owner_report`.
pub const ACCOUNT_PPOB_DEPOSIT_BALANCE: &str = "PPOB_DEPOSIT_BALANCE";
pub const ACCOUNT_PPOB_SALES: &str = "PPOB_SALES";
pub const ACCOUNT_PPOB_BILLER_COST: &str = "PPOB_BILLER_COST";

pub const MAX_PPOB_PRODUCT_CODE_BYTES: usize = 32;
pub const MAX_PPOB_TARGET_RAW_BYTES: usize = 64;
pub const MAX_PPOB_SN_RAW_BYTES: usize = 128;

pub const PPOB_TARGET_HASH_PREFIX: &[u8] = b"ATAGO_PPOB_TARGET_V1:";
pub const PPOB_SN_HASH_PREFIX: &[u8] = b"ATAGO_PPOB_SN_V1:";
const TARGET_HASH_FIELD_SEP: &[u8] = b":";
const NIL_HASH: [u8; HASH_LEN] = [0; HASH_LEN];

pub const PRODUCT_KIND_PREPAID: &str = "PREPAID";
pub const PRODUCT_KIND_POSTPAID: &str = "POSTPAID";

pub const METHOD_CASH: &str = "CASH";
pub const METHOD_BANK_QRIS: &str = "BANK_QRIS";
pub const METHOD_BANK_TRANSFER: &str = "BANK_TRANSFER";
pub const METHOD_DIGITAL_CLEARING: &str = "DIGITAL_CLEARING";
pub const METHOD_EDC_DEBIT: &str = "EDC_DEBIT";
pub const METHOD_EDC_CREDIT: &str = "EDC_CREDIT";

/// PPOB product fulfillment model (RFC 12B-4 §5.1 item 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PpobProductKind {
    Prepaid,
    Postpaid,
}

impl PpobProductKind {
    pub const ALLOWED: [&'static str; 2] = [PRODUCT_KIND_PREPAID, PRODUCT_KIND_POSTPAID];

    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Prepaid => PRODUCT_KIND_PREPAID,
            Self::Postpaid => PRODUCT_KIND_POSTPAID,
        }
    }

    pub fn parse_code(raw: &str) -> Result<Self, DomainError> {
        match raw {
            PRODUCT_KIND_PREPAID => Ok(Self::Prepaid),
            PRODUCT_KIND_POSTPAID => Ok(Self::Postpaid),
            _ => Err(DomainError::InvalidPosPayload),
        }
    }
}

/// Paid-in-full customer payment method allowed for `ppob_sale` (RFC 12B-4 §5.1 item 2).
/// `AR_CREDIT` and `CUSTOMER_ADVANCE` are rejected fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PpobPaymentMethod {
    Cash,
    BankQris,
    BankTransfer,
    DigitalClearing,
    EdcDebit,
    EdcCredit,
}

impl PpobPaymentMethod {
    pub const ALLOWED: [&'static str; 6] = [
        METHOD_CASH,
        METHOD_BANK_QRIS,
        METHOD_BANK_TRANSFER,
        METHOD_DIGITAL_CLEARING,
        METHOD_EDC_DEBIT,
        METHOD_EDC_CREDIT,
    ];

    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Cash => METHOD_CASH,
            Self::BankQris => METHOD_BANK_QRIS,
            Self::BankTransfer => METHOD_BANK_TRANSFER,
            Self::DigitalClearing => METHOD_DIGITAL_CLEARING,
            Self::EdcDebit => METHOD_EDC_DEBIT,
            Self::EdcCredit => METHOD_EDC_CREDIT,
        }
    }

    pub const fn debit_account_code(self) -> &'static str {
        match self {
            Self::Cash => ACCOUNT_CASH_DRAWER,
            Self::BankQris => ACCOUNT_BANK_QRIS,
            Self::BankTransfer => ACCOUNT_BANK_TRANSFER,
            Self::DigitalClearing => ACCOUNT_CLEARING_DIGITAL_PAYMENT,
            Self::EdcDebit => ACCOUNT_CLEARING_EDC_DEBIT,
            Self::EdcCredit => ACCOUNT_CLEARING_EDC_CREDIT,
        }
    }

    pub const fn requires_external_ref(self) -> bool {
        matches!(
            self,
            Self::DigitalClearing | Self::EdcDebit | Self::EdcCredit
        )
    }

    pub fn parse_code(raw: &str) -> Result<Self, DomainError> {
        match raw {
            METHOD_CASH => Ok(Self::Cash),
            METHOD_BANK_QRIS => Ok(Self::BankQris),
            METHOD_BANK_TRANSFER => Ok(Self::BankTransfer),
            METHOD_DIGITAL_CLEARING => Ok(Self::DigitalClearing),
            METHOD_EDC_DEBIT => Ok(Self::EdcDebit),
            METHOD_EDC_CREDIT => Ok(Self::EdcCredit),
            _ => Err(DomainError::InvalidPosPayload),
        }
    }
}

/// Customer refund payout method allowed for `ppob_refund` (RFC 12B-4 §5.3 item 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PpobRefundMethod {
    Cash,
    BankTransfer,
}

impl PpobRefundMethod {
    pub const ALLOWED: [&'static str; 2] = [METHOD_CASH, METHOD_BANK_TRANSFER];

    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Cash => METHOD_CASH,
            Self::BankTransfer => METHOD_BANK_TRANSFER,
        }
    }

    pub const fn credit_account_code(self) -> &'static str {
        match self {
            Self::Cash => ACCOUNT_CASH_DRAWER,
            Self::BankTransfer => ACCOUNT_BANK_TRANSFER,
        }
    }

    pub fn parse_code(raw: &str) -> Result<Self, DomainError> {
        match raw {
            METHOD_CASH => Ok(Self::Cash),
            METHOD_BANK_TRANSFER => Ok(Self::BankTransfer),
            _ => Err(DomainError::InvalidPosPayload),
        }
    }
}

/// Decoded envelope of a `body.ext.ppob` payload.
#[derive(Debug)]
pub struct PpobView<'v, 'a> {
    pub actor_id: ActorId,
    pub ext: MapView<'v, 'a>,
    pub ppob: MapView<'v, 'a>,
    pub entries: Vec<JournalRow>,
}

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

/// Validates canonical AtaGo PPOB `product_code` (`1..=32` ASCII bytes `[A-Z0-9_-]`).
pub fn validate_ppob_product_code(code: &str) -> Result<(), DomainError> {
    let bytes = code.as_bytes();
    if !(1..=MAX_PPOB_PRODUCT_CODE_BYTES).contains(&bytes.len()) {
        return Err(invalid());
    }
    if bytes
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
    {
        Ok(())
    } else {
        Err(invalid())
    }
}

/// Rejects an all-zero 32-byte digest.
pub fn validate_non_nil_hash(hash: &[u8; HASH_LEN]) -> Result<(), DomainError> {
    if *hash == NIL_HASH {
        Err(invalid())
    } else {
        Ok(())
    }
}

/// Reads a mandatory 32-byte digest from a CBOR map and rejects all-zero values.
pub fn read_non_nil_hash32(map: MapView<'_, '_>, key: &str) -> Result<[u8; HASH_LEN], DomainError> {
    match lookup(map, key) {
        Some(CborValue::Bytes(raw)) => {
            let arr = <[u8; HASH_LEN]>::try_from(*raw).map_err(|_| invalid())?;
            validate_non_nil_hash(&arr)?;
            Ok(arr)
        }
        _ => Err(invalid()),
    }
}

/// Computes anti-PII `target_hash = BLAKE3("ATAGO_PPOB_TARGET_V1:" || tenant_id || product_code || ":" || raw_target)` (Q1-1b).
pub fn compute_ppob_target_hash(
    tenant_id: &[u8; UUID_LEN],
    product_code: &str,
    raw_target: &str,
) -> Result<[u8; HASH_LEN], DomainError> {
    validate_non_nil_id(tenant_id)?;
    validate_ppob_product_code(product_code)?;
    validate_required_text(raw_target, MAX_PPOB_TARGET_RAW_BYTES)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(PPOB_TARGET_HASH_PREFIX);
    hasher.update(tenant_id);
    hasher.update(product_code.as_bytes());
    hasher.update(TARGET_HASH_FIELD_SEP);
    hasher.update(raw_target.as_bytes());
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(hasher.finalize().as_bytes());
    validate_non_nil_hash(&out)?;
    Ok(out)
}

/// Computes anti-PII `sn_hash = BLAKE3("ATAGO_PPOB_SN_V1:" || tenant_id || intent_id || raw_sn_or_token)` (RFC 12B-4 §5.2).
pub fn compute_ppob_sn_hash(
    tenant_id: &[u8; UUID_LEN],
    intent_id: &[u8; UUID_LEN],
    raw_sn_or_token: &str,
) -> Result<[u8; HASH_LEN], DomainError> {
    validate_non_nil_id(tenant_id)?;
    validate_non_nil_id(intent_id)?;
    validate_required_text(raw_sn_or_token, MAX_PPOB_SN_RAW_BYTES)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(PPOB_SN_HASH_PREFIX);
    hasher.update(tenant_id);
    hasher.update(intent_id);
    hasher.update(raw_sn_or_token.as_bytes());
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(hasher.finalize().as_bytes());
    validate_non_nil_hash(&out)?;
    Ok(out)
}

fn check_root_header(root_map: MapView<'_, '_>, expected_type: &str) -> Result<(), DomainError> {
    if root_map.len() != REQUIRED_ROOT_KEYS.len() {
        return Err(DomainError::MalformedCbor);
    }
    match lookup(root_map, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == PPOB_SCHEMA_VERSION => {}
        _ => return Err(invalid()),
    }
    match lookup(root_map, KEY_TYPE) {
        Some(CborValue::Text(t)) if *t == expected_type => Ok(()),
        _ => Err(invalid()),
    }
}

fn nested_map<'v, 'a>(map: MapView<'v, 'a>, key: &str) -> Result<MapView<'v, 'a>, DomainError> {
    match lookup(map, key) {
        Some(CborValue::Map(entries)) => Ok(entries.as_slice()),
        _ => Err(invalid()),
    }
}

/// Opens `{schema: 1, type, body{actor_id, entries, ext{ppob[, step_up]}}}`.
pub fn open_ppob_ext<'v, 'a>(
    root: &'v CborValue<'a>,
    expected_type: &str,
    allow_step_up: bool,
) -> Result<PpobView<'v, 'a>, DomainError> {
    let root_map = as_map(root).map_err(|_| DomainError::MalformedCbor)?;
    check_root_header(root_map, expected_type)?;
    let body = nested_map(root_map, KEY_BODY)?;
    require_closed_keys(body, &[KEY_ACTOR_ID, KEY_ENTRIES, KEY_EXT])?;
    let actor_raw = read_bytes16(body, KEY_ACTOR_ID)?;
    validate_non_nil_id(&actor_raw)?;
    let ext = nested_map(body, KEY_EXT)?;
    let allowed_ext: &[&str] = if allow_step_up {
        &[EXT_NS_PPOB, EXT_NS_STEP_UP]
    } else {
        &[EXT_NS_PPOB]
    };
    require_closed_keys(ext, allowed_ext)?;
    let ppob = nested_map(ext, EXT_NS_PPOB)?;
    let entries = extract_journal_rows(root).map_err(|_| invalid())?;
    if entries.is_empty() {
        return Err(invalid());
    }
    Ok(PpobView {
        actor_id: ActorId::from_bytes(actor_raw),
        ext,
        ppob,
        entries,
    })
}

fn encode_journal_row(row: &JournalRow) -> Result<Vec<(&'static str, CborValue<'_>)>, DomainError> {
    let amount = u64::try_from(row.amount_minor).map_err(|_| invalid())?;
    Ok(vec![
        (KEY_ACCOUNT_CODE, CborValue::Text(&row.account_code)),
        (KEY_AMOUNT_MINOR, CborValue::Uint(amount)),
        (KEY_DIRECTION, CborValue::Text(row.side.label())),
        (KEY_ENTRY_ID, CborValue::Bytes(&row.entry_id)),
    ])
}

/// Builds a validated 2-row balanced journal (`DEBIT debit_account`, `CREDIT credit_account`).
pub fn build_ppob_two_row_journal(
    debit_account: &str,
    credit_account: &str,
    amount_minor: u64,
    debit_entry_id: [u8; UUID_LEN],
    credit_entry_id: [u8; UUID_LEN],
) -> Result<[JournalRow; 2], DomainError> {
    validate_distinct_entry_ids(&debit_entry_id, &credit_entry_id)?;
    let signed = i64::try_from(amount_minor).map_err(|_| invalid())?;
    if signed <= 0 {
        return Err(invalid());
    }
    Ok([
        JournalRow {
            entry_id: debit_entry_id,
            account_code: String::from(debit_account),
            side: JournalSide::Debit,
            amount_minor: signed,
        },
        JournalRow {
            entry_id: credit_entry_id,
            account_code: String::from(credit_account),
            side: JournalSide::Credit,
            amount_minor: signed,
        },
    ])
}

/// Validates a 2-row PPOB journal including distinct non-nil `entry_id`s.
pub fn validate_ppob_two_row_journal(
    rows: &[JournalRow],
    debit_account: &str,
    credit_account: &str,
    amount_minor: u64,
) -> Result<(), DomainError> {
    let [first, second] = rows else {
        return Err(invalid());
    };
    validate_distinct_entry_ids(&first.entry_id, &second.entry_id)?;
    validate_two_account_journal(rows, debit_account, credit_account, amount_minor)
}

/// Encodes a deterministic CBOR payload for a `body.ext.ppob` journaled event.
pub fn encode_ppob_payload(
    event_type: &str,
    actor_id: &ActorId,
    ppob: CborValue<'_>,
    step_up: Option<CborValue<'_>>,
    entries: &[JournalRow],
) -> Result<Vec<u8>, DomainError> {
    validate_non_nil_id(actor_id.as_bytes())?;
    if entries.is_empty() {
        return Err(invalid());
    }
    let mut ext = vec![(EXT_NS_PPOB, ppob)];
    if let Some(value) = step_up {
        ext.push((EXT_NS_STEP_UP, value));
    }
    let encoded_rows = entries
        .iter()
        .map(encode_journal_row)
        .collect::<Result<Vec<_>, _>>()?;
    let body = CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes())),
        (KEY_ENTRIES, CborValue::MapList(encoded_rows)),
        (KEY_EXT, CborValue::Map(ext)),
    ]);
    let body_bytes = encode(&body)?;
    encode_validated_payload(PPOB_SCHEMA_VERSION, event_type, &body_bytes, actor_id)
}
