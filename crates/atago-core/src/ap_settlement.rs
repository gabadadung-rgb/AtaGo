//! Supplier AP settlement contract (`ap_settlement`,
//! RFC 12B-0 v5, chapters 9 and 10.6; ADR-0166 D8, D9a, D13).

use crate::ar_credit_common::{
    encode_ar_credit_payload, open_ar_credit_ext, parse_zero_threshold_step_up,
    read_opt_text_or_empty, to_zero_threshold_step_up_cbor, validate_distinct_entry_ids,
    validate_optional_text_bounded, ACCOUNT_AP_CONSIGNMENT, ACCOUNT_AP_SUPPLIER, KEY_LOCATION_ID,
    KEY_METHOD_CODE,
};
use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{INVENTORY_SCHEMA_VERSION, UUID_LEN};
use crate::error::DomainError;
use crate::ext_common::{read_bytes16, read_choice, read_u63, require_closed_keys};
use crate::ext_step_up::StepUpReasonCode;
use crate::ids::ActorId;
use crate::journal_rows::{JournalRow, JournalSide};
use crate::shift_cash_common::{
    validate_non_nil_id, validate_positive_minor, validate_two_account_journal, TreasuryAccount,
    KEY_EXTERNAL_REF, MAX_EXTERNAL_REF_BYTES,
};
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

pub const EVENT_TYPE_AP_SETTLEMENT: &str = "ap_settlement";

pub const KEY_SETTLEMENT_ID: &str = "settlement_id";
pub const KEY_SUPPLIER_ID: &str = "supplier_id";
pub const KEY_LIABILITY_TYPE: &str = "liability_type";
pub const KEY_PAID_MINOR: &str = "paid_minor";

const ALLOWED_KEYS: [&str; 7] = [
    KEY_EXTERNAL_REF,
    KEY_LIABILITY_TYPE,
    KEY_LOCATION_ID,
    KEY_METHOD_CODE,
    KEY_PAID_MINOR,
    KEY_SETTLEMENT_ID,
    KEY_SUPPLIER_ID,
];

/// Supplier liability account settled by `ap_settlement` (RFC 12B-0 v5 §10.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApLiabilityType {
    ApSupplier,
    ApConsignment,
}

impl ApLiabilityType {
    pub const ALLOWED: [&'static str; 2] = [ACCOUNT_AP_SUPPLIER, ACCOUNT_AP_CONSIGNMENT];

    pub const fn as_code(self) -> &'static str {
        match self {
            Self::ApSupplier => ACCOUNT_AP_SUPPLIER,
            Self::ApConsignment => ACCOUNT_AP_CONSIGNMENT,
        }
    }

    pub fn parse_code(raw: &str) -> Result<Self, DomainError> {
        match raw {
            ACCOUNT_AP_SUPPLIER => Ok(Self::ApSupplier),
            ACCOUNT_AP_CONSIGNMENT => Ok(Self::ApConsignment),
            _ => Err(DomainError::InvalidPosPayload),
        }
    }
}

/// Domain payload of `ap_settlement`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApSettlement {
    pub settlement_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub supplier_id: [u8; UUID_LEN],
    pub liability_type: ApLiabilityType,
    pub paid_minor: u64,
    pub method: TreasuryAccount,
    pub external_ref: String,
}

/// Validates domain fields of `ap_settlement`.
pub fn validate_ap_settlement(spec: &ApSettlement) -> Result<(), DomainError> {
    validate_non_nil_id(&spec.settlement_id)?;
    validate_non_nil_id(&spec.location_id)?;
    validate_non_nil_id(&spec.supplier_id)?;
    validate_positive_minor(spec.paid_minor)?;
    validate_optional_text_bounded(&spec.external_ref, MAX_EXTERNAL_REF_BYTES)
}

/// Registers `ap_settlement` (`OfflinePos`, `Required` journal, `Required` step-up).
pub fn register_ap_settlement_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_AP_SETTLEMENT,
        &[INVENTORY_SCHEMA_VERSION],
        StepUpPolicy::Required,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )
}

/// Encodes a deterministic CBOR payload with matching step-up and 2-row journal for `ap_settlement`.
pub fn encode_ap_settlement(
    actor_id: [u8; UUID_LEN],
    spec: &ApSettlement,
    debit_entry_id: [u8; UUID_LEN],
    credit_entry_id: [u8; UUID_LEN],
) -> Result<Vec<u8>, DomainError> {
    validate_ap_settlement(spec)?;
    validate_distinct_entry_ids(&debit_entry_id, &credit_entry_id)?;
    let amount_i64 = i64::try_from(spec.paid_minor).map_err(|_| DomainError::InvalidPosPayload)?;
    let entries = [
        JournalRow {
            entry_id: debit_entry_id,
            account_code: String::from(spec.liability_type.as_code()),
            side: JournalSide::Debit,
            amount_minor: amount_i64,
        },
        JournalRow {
            entry_id: credit_entry_id,
            account_code: String::from(spec.method.as_str()),
            side: JournalSide::Credit,
            amount_minor: amount_i64,
        },
    ];
    let ar_credit = CborValue::Map(vec![
        (KEY_EXTERNAL_REF, CborValue::Text(&spec.external_ref)),
        (
            KEY_LIABILITY_TYPE,
            CborValue::Text(spec.liability_type.as_code()),
        ),
        (KEY_LOCATION_ID, CborValue::Bytes(&spec.location_id)),
        (KEY_METHOD_CODE, CborValue::Text(spec.method.as_str())),
        (KEY_PAID_MINOR, CborValue::Uint(spec.paid_minor)),
        (KEY_SETTLEMENT_ID, CborValue::Bytes(&spec.settlement_id)),
        (KEY_SUPPLIER_ID, CborValue::Bytes(&spec.supplier_id)),
    ]);
    let step_up = to_zero_threshold_step_up_cbor(StepUpReasonCode::ApSettlement, spec.paid_minor)?;
    encode_ar_credit_payload(
        EVENT_TYPE_AP_SETTLEMENT,
        &ActorId::from_bytes(actor_id),
        ar_credit,
        Some(step_up),
        Some(&entries),
    )
}

/// Decodes `ap_settlement` and verifies step-up evidence and its 2-row journal.
pub fn parse_and_validate_ap_settlement_with_journal(
    payload_bytes: &[u8],
) -> Result<(ApSettlement, Vec<JournalRow>), DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_ar_credit_ext(&root, EVENT_TYPE_AP_SETTLEMENT, true, true)?;
    require_closed_keys(view.ar_credit, &ALLOWED_KEYS)?;
    let raw_liability = read_choice(
        view.ar_credit,
        KEY_LIABILITY_TYPE,
        &ApLiabilityType::ALLOWED,
    )?;
    let raw_method = read_choice(view.ar_credit, KEY_METHOD_CODE, &TreasuryAccount::ALLOWED)?;
    let spec = ApSettlement {
        settlement_id: read_bytes16(view.ar_credit, KEY_SETTLEMENT_ID)?,
        location_id: read_bytes16(view.ar_credit, KEY_LOCATION_ID)?,
        supplier_id: read_bytes16(view.ar_credit, KEY_SUPPLIER_ID)?,
        liability_type: ApLiabilityType::parse_code(raw_liability)?,
        paid_minor: read_u63(view.ar_credit, KEY_PAID_MINOR)?,
        method: TreasuryAccount::parse(raw_method)?,
        external_ref: read_opt_text_or_empty(
            view.ar_credit,
            KEY_EXTERNAL_REF,
            MAX_EXTERNAL_REF_BYTES,
        )?
        .to_owned(),
    };
    validate_ap_settlement(&spec)?;
    parse_zero_threshold_step_up(view.ext, StepUpReasonCode::ApSettlement, spec.paid_minor)?;
    validate_two_account_journal(
        &view.entries,
        spec.liability_type.as_code(),
        spec.method.as_str(),
        spec.paid_minor,
    )?;
    Ok((spec, view.entries))
}

/// Decodes and validates an `ap_settlement` payload (including step-up and journal).
pub fn parse_ap_settlement(payload_bytes: &[u8]) -> Result<ApSettlement, DomainError> {
    parse_and_validate_ap_settlement_with_journal(payload_bytes).map(|(spec, _)| spec)
}
