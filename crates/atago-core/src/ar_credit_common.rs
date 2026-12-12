//! Shared readers, writers, and types for `body.ext.ar_credit`
//! (RFC 12B-0 v5, chapters 5.2, 9, and 10.6).

use crate::cbor::{encode, CborValue};
use crate::constants::{
    EXT_NS_AR_CREDIT, EXT_NS_STEP_UP, INVENTORY_SCHEMA_VERSION, KEY_ACCOUNT_CODE, KEY_ACTOR_ID,
    KEY_AMOUNT_MINOR, KEY_BODY, KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_EXT, KEY_SCHEMA,
    KEY_TYPE, MAX_AMOUNT_MINOR, REQUIRED_ROOT_KEYS, UUID_LEN,
};
use crate::error::DomainError;
use crate::ext_common::{read_bytes16, require_closed_keys, MapView};
use crate::ext_step_up::{
    parse_required_step_up_with_reason, to_step_up_cbor, StepUpEvidence, StepUpReasonCode,
};
use crate::ids::ActorId;
use crate::journal_rows::{extract_journal_rows, JournalRow};
use crate::payload::encode_validated_payload;
use crate::payload_shape::{as_map, lookup};
use crate::sale_journal_match::{ACCOUNT_BANK_QRIS, ACCOUNT_BANK_TRANSFER, ACCOUNT_CASH_DRAWER};
use crate::shift_cash_common::{validate_non_nil_id, MAX_NOTE_BYTES};
pub use crate::stock_journal_match::ACCOUNT_AP_SUPPLIER;

pub const ACCOUNT_AP_CONSIGNMENT: &str = "AP_CONSIGNMENT";
pub const ACCOUNT_BAD_DEBT_EXPENSE: &str = "BAD_DEBT_EXPENSE";
pub const ACCOUNT_OTHER_INCOME: &str = "OTHER_INCOME";

pub const MAX_PRICE_TIER_CODE_BYTES: usize = 32;
pub const MAX_AR_NOTE_BYTES: usize = MAX_NOTE_BYTES;
pub const MAX_SETTLEMENT_INVOICES: usize = 64;

pub const KEY_CUSTOMER_ID: &str = "customer_id";
pub const KEY_LOCATION_ID: &str = "location_id";
pub const KEY_METHOD_CODE: &str = "method_code";
pub const KEY_NOTE: &str = "note";

pub const METHOD_CASH: &str = "CASH";
pub const METHOD_BANK_QRIS: &str = "BANK_QRIS";
pub const METHOD_BANK_TRANSFER: &str = "BANK_TRANSFER";

pub const CREDIT_STATUS_ACTIVE: &str = "ACTIVE";
pub const CREDIT_STATUS_BLOCKED: &str = "BLOCKED";

/// Customer payment method for deposits and AR settlements (RFC 12B-0 v5, §10.6, D4a).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustomerPaymentMethod {
    Cash,
    BankQris,
    BankTransfer,
}

impl CustomerPaymentMethod {
    pub const ALLOWED: [&'static str; 3] = [METHOD_CASH, METHOD_BANK_QRIS, METHOD_BANK_TRANSFER];

    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Cash => METHOD_CASH,
            Self::BankQris => METHOD_BANK_QRIS,
            Self::BankTransfer => METHOD_BANK_TRANSFER,
        }
    }

    pub const fn debit_account_code(self) -> &'static str {
        match self {
            Self::Cash => ACCOUNT_CASH_DRAWER,
            Self::BankQris => ACCOUNT_BANK_QRIS,
            Self::BankTransfer => ACCOUNT_BANK_TRANSFER,
        }
    }

    pub fn parse_code(raw: &str) -> Result<Self, DomainError> {
        match raw {
            METHOD_CASH => Ok(Self::Cash),
            METHOD_BANK_QRIS => Ok(Self::BankQris),
            METHOD_BANK_TRANSFER => Ok(Self::BankTransfer),
            _ => Err(DomainError::InvalidPosPayload),
        }
    }
}

/// Customer credit status (RFC 12B-0 v5, §10.6, D10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreditStatus {
    Active,
    Blocked,
}

impl CreditStatus {
    pub const ALLOWED: [&'static str; 2] = [CREDIT_STATUS_ACTIVE, CREDIT_STATUS_BLOCKED];

    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Active => CREDIT_STATUS_ACTIVE,
            Self::Blocked => CREDIT_STATUS_BLOCKED,
        }
    }

    pub fn parse_code(raw: &str) -> Result<Self, DomainError> {
        match raw {
            CREDIT_STATUS_ACTIVE => Ok(Self::Active),
            CREDIT_STATUS_BLOCKED => Ok(Self::Blocked),
            _ => Err(DomainError::InvalidPosPayload),
        }
    }
}

/// Decoded envelope of a `body.ext.ar_credit` payload.
#[derive(Debug)]
pub struct ArCreditView<'v, 'a> {
    pub actor_id: ActorId,
    pub ext: MapView<'v, 'a>,
    pub ar_credit: MapView<'v, 'a>,
    pub entries: Vec<JournalRow>,
}

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

/// Validates a non-negative integer bounded by `i64::MAX` (PostgreSQL `BIGINT` safe).
pub fn validate_u63(value: u64) -> Result<(), DomainError> {
    if value <= MAX_AMOUNT_MINOR {
        Ok(())
    } else {
        Err(invalid())
    }
}

/// Validates an optional text field: empty allowed, bounded by `max_bytes`, no control chars.
pub fn validate_optional_note(note: &str) -> Result<(), DomainError> {
    if note.len() <= MAX_AR_NOTE_BYTES && !note.chars().any(char::is_control) {
        Ok(())
    } else {
        Err(invalid())
    }
}

/// Reads an optional text field; an absent key yields `""`.
pub fn read_opt_text_or_empty<'v, 'a>(
    map: MapView<'v, 'a>,
    key: &str,
    max_bytes: usize,
) -> Result<&'a str, DomainError> {
    match lookup(map, key) {
        None => Ok(""),
        Some(CborValue::Text(text))
            if text.len() <= max_bytes && !text.chars().any(char::is_control) =>
        {
            Ok(*text)
        }
        Some(_) => Err(invalid()),
    }
}

fn check_root_header(root_map: MapView<'_, '_>, expected_type: &str) -> Result<(), DomainError> {
    if root_map.len() != REQUIRED_ROOT_KEYS.len() {
        return Err(DomainError::MalformedCbor);
    }
    match lookup(root_map, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == INVENTORY_SCHEMA_VERSION => {}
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

/// Opens `{schema, type, body{actor_id, [entries,] ext{ar_credit[, step_up]}}}`.
pub fn open_ar_credit_ext<'v, 'a>(
    root: &'v CborValue<'a>,
    expected_type: &str,
    allow_step_up: bool,
    has_entries: bool,
) -> Result<ArCreditView<'v, 'a>, DomainError> {
    let root_map = as_map(root).map_err(|_| DomainError::MalformedCbor)?;
    check_root_header(root_map, expected_type)?;
    let body = nested_map(root_map, KEY_BODY)?;
    let allowed_body: &[&str] = if has_entries {
        &[KEY_ACTOR_ID, KEY_ENTRIES, KEY_EXT]
    } else {
        &[KEY_ACTOR_ID, KEY_EXT]
    };
    require_closed_keys(body, allowed_body)?;
    let actor_raw = read_bytes16(body, KEY_ACTOR_ID)?;
    validate_non_nil_id(&actor_raw)?;
    let ext = nested_map(body, KEY_EXT)?;
    let allowed_ext: &[&str] = if allow_step_up {
        &[EXT_NS_AR_CREDIT, EXT_NS_STEP_UP]
    } else {
        &[EXT_NS_AR_CREDIT]
    };
    require_closed_keys(ext, allowed_ext)?;
    let ar_credit = nested_map(ext, EXT_NS_AR_CREDIT)?;
    let entries = if has_entries {
        let rows = extract_journal_rows(root).map_err(|_| invalid())?;
        if rows.is_empty() {
            return Err(invalid());
        }
        rows
    } else {
        Vec::new()
    };
    Ok(ArCreditView {
        actor_id: ActorId::from_bytes(actor_raw),
        ext,
        ar_credit,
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

/// Encodes a deterministic CBOR payload for a `body.ext.ar_credit` event.
pub fn encode_ar_credit_payload(
    event_type: &str,
    actor_id: &ActorId,
    ar_credit: CborValue<'_>,
    step_up: Option<CborValue<'_>>,
    entries: Option<&[JournalRow]>,
) -> Result<Vec<u8>, DomainError> {
    validate_non_nil_id(actor_id.as_bytes())?;
    let mut ext = vec![(EXT_NS_AR_CREDIT, ar_credit)];
    if let Some(value) = step_up {
        ext.push((EXT_NS_STEP_UP, value));
    }
    let mut body = vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes())),
        (KEY_EXT, CborValue::Map(ext)),
    ];
    if let Some(rows) = entries {
        let encoded_rows = rows
            .iter()
            .map(encode_journal_row)
            .collect::<Result<Vec<_>, _>>()?;
        body.push((KEY_ENTRIES, CborValue::MapList(encoded_rows)));
    }
    let body_bytes = encode(&CborValue::Map(body))?;
    encode_validated_payload(INVENTORY_SCHEMA_VERSION, event_type, &body_bytes, actor_id)
}

/// Validates an optional text field bounded by `max_bytes` without control characters.
pub fn validate_optional_text_bounded(text: &str, max_bytes: usize) -> Result<(), DomainError> {
    if text.len() <= max_bytes && !text.chars().any(char::is_control) {
        Ok(())
    } else {
        Err(invalid())
    }
}

/// Builds a `body.ext.step_up` map with `threshold_value = 0` and `observed_value` (ADR-0166 D9a).
pub fn to_zero_threshold_step_up_cbor(
    reason_code: StepUpReasonCode,
    observed_value: u64,
) -> Result<CborValue<'static>, DomainError> {
    let evidence = StepUpEvidence {
        reason_code,
        threshold_value: 0,
        observed_value,
    };
    to_step_up_cbor(&evidence)
}

/// Validates mandatory `body.ext.step_up` with exact reason, `threshold_value == 0`,
/// and `observed_value == expected_observed` (ADR-0166 D9a).
pub fn parse_zero_threshold_step_up(
    ext: MapView<'_, '_>,
    expected_reason: StepUpReasonCode,
    expected_observed: u64,
) -> Result<(), DomainError> {
    let evidence = parse_required_step_up_with_reason(ext, expected_reason)?;
    if evidence.threshold_value != 0 || evidence.observed_value != expected_observed {
        return Err(invalid());
    }
    Ok(())
}

/// Checks that two entry IDs are non-nil and distinct.
pub fn validate_distinct_entry_ids(
    first: &[u8; UUID_LEN],
    second: &[u8; UUID_LEN],
) -> Result<(), DomainError> {
    validate_non_nil_id(first)?;
    validate_non_nil_id(second)?;
    if first == second {
        return Err(invalid());
    }
    Ok(())
}

/// Checks that three entry IDs are non-nil and pairwise distinct.
pub fn validate_distinct_three_entry_ids(
    first: &[u8; UUID_LEN],
    second: &[u8; UUID_LEN],
    third: &[u8; UUID_LEN],
) -> Result<(), DomainError> {
    validate_distinct_entry_ids(first, second)?;
    validate_distinct_entry_ids(first, third)?;
    validate_distinct_entry_ids(second, third)
}
