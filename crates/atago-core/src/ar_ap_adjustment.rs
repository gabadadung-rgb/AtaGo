//! AR/AP adjustment contract (`ar_ap_adjustment`,
//! RFC 12B-0 v5, chapters 9 and 10.6; ADR-0166 D9, D9a).

use crate::ar_credit_common::{
    encode_ar_credit_payload, open_ar_credit_ext, parse_zero_threshold_step_up,
    to_zero_threshold_step_up_cbor, validate_distinct_entry_ids, ACCOUNT_AP_SUPPLIER,
    ACCOUNT_BAD_DEBT_EXPENSE, ACCOUNT_OTHER_INCOME, KEY_LOCATION_ID, KEY_NOTE, MAX_AR_NOTE_BYTES,
};
use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{INVENTORY_SCHEMA_VERSION, KEY_AMOUNT_MINOR, KEY_REASON_CODE, UUID_LEN};
use crate::error::DomainError;
use crate::ext_common::{read_bytes16, read_choice, read_text, read_u63, require_closed_keys};
use crate::ext_step_up::StepUpReasonCode;
use crate::ids::ActorId;
use crate::journal_rows::{JournalRow, JournalSide};
use crate::sale_journal_match::ACCOUNT_AR_RECEIVABLE;
use crate::shift_cash_common::{
    validate_non_nil_id, validate_positive_minor, validate_required_text,
    validate_two_account_journal,
};
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

pub const EVENT_TYPE_AR_AP_ADJUSTMENT: &str = "ar_ap_adjustment";

pub const KEY_ADJUSTMENT_ID: &str = "adjustment_id";
pub const KEY_PARTY_TYPE: &str = "party_type";
pub const KEY_PARTY_ID: &str = "party_id";

pub const PARTY_CUSTOMER_AR: &str = "CUSTOMER_AR";
pub const PARTY_SUPPLIER_AP: &str = "SUPPLIER_AP";

pub const REASON_BAD_DEBT_WRITE_OFF: &str = "BAD_DEBT_WRITE_OFF";
pub const REASON_SETTLEMENT_ROUNDING_WAIVER: &str = "SETTLEMENT_ROUNDING_WAIVER";
pub const REASON_SUPPLIER_REBATE: &str = "SUPPLIER_REBATE";

const ALLOWED_KEYS: [&str; 7] = [
    KEY_ADJUSTMENT_ID,
    KEY_AMOUNT_MINOR,
    KEY_LOCATION_ID,
    KEY_NOTE,
    KEY_PARTY_ID,
    KEY_PARTY_TYPE,
    KEY_REASON_CODE,
];

/// Counterparty category adjusted by `ar_ap_adjustment` (RFC 12B-0 v5 §10.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdjustmentPartyType {
    CustomerAr,
    SupplierAp,
}

impl AdjustmentPartyType {
    pub const ALLOWED: [&'static str; 2] = [PARTY_CUSTOMER_AR, PARTY_SUPPLIER_AP];

    pub const fn as_code(self) -> &'static str {
        match self {
            Self::CustomerAr => PARTY_CUSTOMER_AR,
            Self::SupplierAp => PARTY_SUPPLIER_AP,
        }
    }

    pub fn parse_code(raw: &str) -> Result<Self, DomainError> {
        match raw {
            PARTY_CUSTOMER_AR => Ok(Self::CustomerAr),
            PARTY_SUPPLIER_AP => Ok(Self::SupplierAp),
            _ => Err(DomainError::InvalidPosPayload),
        }
    }
}

/// Closed reason codes for `ar_ap_adjustment` (RFC 12B-0 v5 §10.6; ADR-0166 D9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdjustmentReasonCode {
    BadDebtWriteOff,
    SettlementRoundingWaiver,
    SupplierRebate,
}

impl AdjustmentReasonCode {
    pub const ALLOWED: [&'static str; 3] = [
        REASON_BAD_DEBT_WRITE_OFF,
        REASON_SETTLEMENT_ROUNDING_WAIVER,
        REASON_SUPPLIER_REBATE,
    ];

    pub const fn as_code(self) -> &'static str {
        match self {
            Self::BadDebtWriteOff => REASON_BAD_DEBT_WRITE_OFF,
            Self::SettlementRoundingWaiver => REASON_SETTLEMENT_ROUNDING_WAIVER,
            Self::SupplierRebate => REASON_SUPPLIER_REBATE,
        }
    }

    pub fn parse_code(raw: &str) -> Result<Self, DomainError> {
        match raw {
            REASON_BAD_DEBT_WRITE_OFF => Ok(Self::BadDebtWriteOff),
            REASON_SETTLEMENT_ROUNDING_WAIVER => Ok(Self::SettlementRoundingWaiver),
            REASON_SUPPLIER_REBATE => Ok(Self::SupplierRebate),
            _ => Err(DomainError::InvalidPosPayload),
        }
    }
}

/// Domain payload of `ar_ap_adjustment`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArApAdjustment {
    pub adjustment_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub party_type: AdjustmentPartyType,
    pub party_id: [u8; UUID_LEN],
    pub reason_code: AdjustmentReasonCode,
    pub amount_minor: u64,
    pub note: String,
}

/// Returns `(debit_account, credit_account)` for a valid `(party_type, reason_code)` pair (D9).
pub fn adjustment_journal_accounts(
    party_type: AdjustmentPartyType,
    reason_code: AdjustmentReasonCode,
) -> Result<(&'static str, &'static str), DomainError> {
    match (party_type, reason_code) {
        (
            AdjustmentPartyType::CustomerAr,
            AdjustmentReasonCode::BadDebtWriteOff | AdjustmentReasonCode::SettlementRoundingWaiver,
        ) => Ok((ACCOUNT_BAD_DEBT_EXPENSE, ACCOUNT_AR_RECEIVABLE)),
        (AdjustmentPartyType::SupplierAp, AdjustmentReasonCode::SupplierRebate) => {
            Ok((ACCOUNT_AP_SUPPLIER, ACCOUNT_OTHER_INCOME))
        }
        _ => Err(DomainError::InvalidPosPayload),
    }
}

/// Validates domain fields, mandatory audit note, and closed `(party_type, reason_code)` mapping.
pub fn validate_ar_ap_adjustment(spec: &ArApAdjustment) -> Result<(), DomainError> {
    validate_non_nil_id(&spec.adjustment_id)?;
    validate_non_nil_id(&spec.location_id)?;
    validate_non_nil_id(&spec.party_id)?;
    validate_positive_minor(spec.amount_minor)?;
    validate_required_text(&spec.note, MAX_AR_NOTE_BYTES)?;
    adjustment_journal_accounts(spec.party_type, spec.reason_code)?;
    Ok(())
}

/// Registers `ar_ap_adjustment` (`OfflinePos`, `Required` journal, `Required` step-up).
pub fn register_ar_ap_adjustment_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_AR_AP_ADJUSTMENT,
        &[INVENTORY_SCHEMA_VERSION],
        StepUpPolicy::Required,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )
}

/// Encodes a deterministic CBOR payload with matching step-up and 2-row journal for `ar_ap_adjustment`.
pub fn encode_ar_ap_adjustment(
    actor_id: [u8; UUID_LEN],
    spec: &ArApAdjustment,
    debit_entry_id: [u8; UUID_LEN],
    credit_entry_id: [u8; UUID_LEN],
) -> Result<Vec<u8>, DomainError> {
    validate_ar_ap_adjustment(spec)?;
    validate_distinct_entry_ids(&debit_entry_id, &credit_entry_id)?;
    let (debit_acct, credit_acct) = adjustment_journal_accounts(spec.party_type, spec.reason_code)?;
    let amount_i64 =
        i64::try_from(spec.amount_minor).map_err(|_| DomainError::InvalidPosPayload)?;
    let entries = [
        JournalRow {
            entry_id: debit_entry_id,
            account_code: String::from(debit_acct),
            side: JournalSide::Debit,
            amount_minor: amount_i64,
        },
        JournalRow {
            entry_id: credit_entry_id,
            account_code: String::from(credit_acct),
            side: JournalSide::Credit,
            amount_minor: amount_i64,
        },
    ];
    let ar_credit = CborValue::Map(vec![
        (KEY_ADJUSTMENT_ID, CborValue::Bytes(&spec.adjustment_id)),
        (KEY_AMOUNT_MINOR, CborValue::Uint(spec.amount_minor)),
        (KEY_LOCATION_ID, CborValue::Bytes(&spec.location_id)),
        (KEY_NOTE, CborValue::Text(&spec.note)),
        (KEY_PARTY_ID, CborValue::Bytes(&spec.party_id)),
        (KEY_PARTY_TYPE, CborValue::Text(spec.party_type.as_code())),
        (KEY_REASON_CODE, CborValue::Text(spec.reason_code.as_code())),
    ]);
    let step_up =
        to_zero_threshold_step_up_cbor(StepUpReasonCode::ArApAdjustment, spec.amount_minor)?;
    encode_ar_credit_payload(
        EVENT_TYPE_AR_AP_ADJUSTMENT,
        &ActorId::from_bytes(actor_id),
        ar_credit,
        Some(step_up),
        Some(&entries),
    )
}

/// Decodes `ar_ap_adjustment` and verifies step-up evidence and its 2-row journal.
pub fn parse_and_validate_ar_ap_adjustment_with_journal(
    payload_bytes: &[u8],
) -> Result<(ArApAdjustment, Vec<JournalRow>), DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_ar_credit_ext(&root, EVENT_TYPE_AR_AP_ADJUSTMENT, true, true)?;
    require_closed_keys(view.ar_credit, &ALLOWED_KEYS)?;
    let raw_party = read_choice(
        view.ar_credit,
        KEY_PARTY_TYPE,
        &AdjustmentPartyType::ALLOWED,
    )?;
    let raw_reason = read_choice(
        view.ar_credit,
        KEY_REASON_CODE,
        &AdjustmentReasonCode::ALLOWED,
    )?;
    let spec = ArApAdjustment {
        adjustment_id: read_bytes16(view.ar_credit, KEY_ADJUSTMENT_ID)?,
        location_id: read_bytes16(view.ar_credit, KEY_LOCATION_ID)?,
        party_type: AdjustmentPartyType::parse_code(raw_party)?,
        party_id: read_bytes16(view.ar_credit, KEY_PARTY_ID)?,
        reason_code: AdjustmentReasonCode::parse_code(raw_reason)?,
        amount_minor: read_u63(view.ar_credit, KEY_AMOUNT_MINOR)?,
        note: read_text(view.ar_credit, KEY_NOTE, MAX_AR_NOTE_BYTES)?.to_owned(),
    };
    validate_ar_ap_adjustment(&spec)?;
    parse_zero_threshold_step_up(
        view.ext,
        StepUpReasonCode::ArApAdjustment,
        spec.amount_minor,
    )?;
    let (debit_acct, credit_acct) = adjustment_journal_accounts(spec.party_type, spec.reason_code)?;
    validate_two_account_journal(&view.entries, debit_acct, credit_acct, spec.amount_minor)?;
    Ok((spec, view.entries))
}

/// Decodes and validates an `ar_ap_adjustment` payload (including step-up and journal).
pub fn parse_ar_ap_adjustment(payload_bytes: &[u8]) -> Result<ArApAdjustment, DomainError> {
    parse_and_validate_ar_ap_adjustment_with_journal(payload_bytes).map(|(spec, _)| spec)
}
