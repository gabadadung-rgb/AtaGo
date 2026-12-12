//! Customer deposit contract (`customer_deposit_in`,
//! RFC 12B-0 v5, chapters 5.2, 9, and 10.6; ADR-0166 D4a).

use crate::ar_credit_common::{
    encode_ar_credit_payload, open_ar_credit_ext, read_opt_text_or_empty,
    validate_distinct_entry_ids, validate_optional_note, CustomerPaymentMethod, KEY_CUSTOMER_ID,
    KEY_LOCATION_ID, KEY_METHOD_CODE, KEY_NOTE, MAX_AR_NOTE_BYTES,
};
use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{INVENTORY_SCHEMA_VERSION, KEY_AMOUNT_MINOR, UUID_LEN};
use crate::error::DomainError;
use crate::ext_common::{read_bytes16, read_choice, read_u63, require_closed_keys};
use crate::ids::ActorId;
use crate::journal_rows::{JournalRow, JournalSide};
use crate::sale_journal_match::ACCOUNT_CUSTOMER_ADVANCE_LIABILITY;
use crate::shift_cash_common::{
    validate_non_nil_id, validate_positive_minor, validate_two_account_journal,
};
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

pub const EVENT_TYPE_CUSTOMER_DEPOSIT_IN: &str = "customer_deposit_in";

const ALLOWED_KEYS: [&str; 5] = [
    KEY_AMOUNT_MINOR,
    KEY_CUSTOMER_ID,
    KEY_LOCATION_ID,
    KEY_METHOD_CODE,
    KEY_NOTE,
];

/// Domain payload of `customer_deposit_in`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomerDepositIn {
    pub customer_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub amount_minor: u64,
    pub method: CustomerPaymentMethod,
    pub note: String,
}

/// Validates domain fields for `customer_deposit_in`.
pub fn validate_customer_deposit_in(spec: &CustomerDepositIn) -> Result<(), DomainError> {
    validate_non_nil_id(&spec.customer_id)?;
    validate_non_nil_id(&spec.location_id)?;
    validate_positive_minor(spec.amount_minor)?;
    validate_optional_note(&spec.note)
}

/// Registers `customer_deposit_in` (`OfflinePos`, `Required` journal, `NotRequired` step-up).
pub fn register_customer_deposit_in_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_CUSTOMER_DEPOSIT_IN,
        &[INVENTORY_SCHEMA_VERSION],
        StepUpPolicy::NotRequired,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )
}

/// Encodes a deterministic CBOR payload with matching 2-row journal for `customer_deposit_in`.
pub fn encode_customer_deposit_in(
    actor_id: [u8; UUID_LEN],
    spec: &CustomerDepositIn,
    debit_entry_id: [u8; UUID_LEN],
    credit_entry_id: [u8; UUID_LEN],
) -> Result<Vec<u8>, DomainError> {
    validate_customer_deposit_in(spec)?;
    validate_distinct_entry_ids(&debit_entry_id, &credit_entry_id)?;
    let amount_i64 =
        i64::try_from(spec.amount_minor).map_err(|_| DomainError::InvalidPosPayload)?;
    let entries = [
        JournalRow {
            entry_id: debit_entry_id,
            account_code: String::from(spec.method.debit_account_code()),
            side: JournalSide::Debit,
            amount_minor: amount_i64,
        },
        JournalRow {
            entry_id: credit_entry_id,
            account_code: String::from(ACCOUNT_CUSTOMER_ADVANCE_LIABILITY),
            side: JournalSide::Credit,
            amount_minor: amount_i64,
        },
    ];
    let ar_credit = CborValue::Map(vec![
        (KEY_AMOUNT_MINOR, CborValue::Uint(spec.amount_minor)),
        (KEY_CUSTOMER_ID, CborValue::Bytes(&spec.customer_id)),
        (KEY_LOCATION_ID, CborValue::Bytes(&spec.location_id)),
        (KEY_METHOD_CODE, CborValue::Text(spec.method.as_code())),
        (KEY_NOTE, CborValue::Text(&spec.note)),
    ]);
    encode_ar_credit_payload(
        EVENT_TYPE_CUSTOMER_DEPOSIT_IN,
        &ActorId::from_bytes(actor_id),
        ar_credit,
        None,
        Some(&entries),
    )
}

/// Decodes `customer_deposit_in` and verifies its 2-row journal matches `method` and `amount_minor`.
pub fn parse_and_validate_customer_deposit_in_with_journal(
    payload_bytes: &[u8],
) -> Result<(CustomerDepositIn, Vec<JournalRow>), DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_ar_credit_ext(&root, EVENT_TYPE_CUSTOMER_DEPOSIT_IN, false, true)?;
    require_closed_keys(view.ar_credit, &ALLOWED_KEYS)?;
    let raw_method = read_choice(
        view.ar_credit,
        KEY_METHOD_CODE,
        &CustomerPaymentMethod::ALLOWED,
    )?;
    let spec = CustomerDepositIn {
        customer_id: read_bytes16(view.ar_credit, KEY_CUSTOMER_ID)?,
        location_id: read_bytes16(view.ar_credit, KEY_LOCATION_ID)?,
        amount_minor: read_u63(view.ar_credit, KEY_AMOUNT_MINOR)?,
        method: CustomerPaymentMethod::parse_code(raw_method)?,
        note: read_opt_text_or_empty(view.ar_credit, KEY_NOTE, MAX_AR_NOTE_BYTES)?.to_owned(),
    };
    validate_customer_deposit_in(&spec)?;
    validate_two_account_journal(
        &view.entries,
        spec.method.debit_account_code(),
        ACCOUNT_CUSTOMER_ADVANCE_LIABILITY,
        spec.amount_minor,
    )?;
    Ok((spec, view.entries))
}

/// Decodes and validates a `customer_deposit_in` payload (including its journal contract).
pub fn parse_customer_deposit_in(payload_bytes: &[u8]) -> Result<CustomerDepositIn, DomainError> {
    parse_and_validate_customer_deposit_in_with_journal(payload_bytes).map(|(spec, _)| spec)
}
