//! Customer AR debt settlement contract (`debt_settlement`,
//! RFC 12B-0 v5, chapters 5.2, 9, and 10.6; ADR-0166 D3, D4, D4a, D5).

use std::collections::BTreeSet;

use crate::ar_allocation::SpecificInvoiceAllocation;
use crate::ar_credit_common::{
    encode_ar_credit_payload, open_ar_credit_ext, validate_distinct_entry_ids,
    validate_distinct_three_entry_ids, validate_u63, CustomerPaymentMethod, KEY_CUSTOMER_ID,
    KEY_LOCATION_ID, KEY_METHOD_CODE, MAX_SETTLEMENT_INVOICES,
};
use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{INVENTORY_SCHEMA_VERSION, UUID_LEN};
use crate::error::DomainError;
use crate::ext_common::{
    read_bytes16, read_choice, read_flag, read_rows, read_u63, require_closed_keys, MapView,
};
use crate::ids::ActorId;
use crate::journal_rows::{JournalRow, JournalSide};
use crate::payload_shape::lookup;
use crate::sale_journal_match::{ACCOUNT_AR_RECEIVABLE, ACCOUNT_CUSTOMER_ADVANCE_LIABILITY};
use crate::shift_cash_common::{validate_non_nil_id, validate_positive_minor};
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

pub const EVENT_TYPE_DEBT_SETTLEMENT: &str = "debt_settlement";

pub const KEY_ALLOCATION_MODE: &str = "allocation_mode";
pub const KEY_ALLOW_ADVANCE_CREDIT: &str = "allow_advance_credit";
pub const KEY_PAID_MINOR: &str = "paid_minor";
pub const KEY_SPECIFIC_INVOICES: &str = "specific_invoices";
pub const KEY_SALE_EVENT_ID: &str = "sale_event_id";
pub const KEY_ALLOCATED_MINOR: &str = "allocated_minor";

pub const MODE_FIFO_OLDEST_FIRST: &str = "FIFO_OLDEST_FIRST";
pub const MODE_SPECIFIC_INVOICES: &str = "SPECIFIC_INVOICES";

const ALLOWED_KEYS: [&str; 7] = [
    KEY_ALLOCATION_MODE,
    KEY_ALLOW_ADVANCE_CREDIT,
    KEY_CUSTOMER_ID,
    KEY_LOCATION_ID,
    KEY_METHOD_CODE,
    KEY_PAID_MINOR,
    KEY_SPECIFIC_INVOICES,
];

const ALLOWED_INVOICE_KEYS: [&str; 2] = [KEY_ALLOCATED_MINOR, KEY_SALE_EVENT_ID];

/// Allocation mode of `debt_settlement` (RFC 12B-0 v5 §5.2, §10.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllocationMode {
    FifoOldestFirst,
    SpecificInvoices,
}

impl AllocationMode {
    pub const ALLOWED: [&'static str; 2] = [MODE_FIFO_OLDEST_FIRST, MODE_SPECIFIC_INVOICES];

    pub const fn as_code(self) -> &'static str {
        match self {
            Self::FifoOldestFirst => MODE_FIFO_OLDEST_FIRST,
            Self::SpecificInvoices => MODE_SPECIFIC_INVOICES,
        }
    }

    pub fn parse_code(raw: &str) -> Result<Self, DomainError> {
        match raw {
            MODE_FIFO_OLDEST_FIRST => Ok(Self::FifoOldestFirst),
            MODE_SPECIFIC_INVOICES => Ok(Self::SpecificInvoices),
            _ => Err(DomainError::InvalidPosPayload),
        }
    }
}

/// Credit-side journal breakdown for `debt_settlement` (ADR-0166 D3, D4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DebtSettlementJournalSplit {
    pub ar_minor: u64,
    pub advance_minor: u64,
}

/// Domain payload of `debt_settlement`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebtSettlement {
    pub customer_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub allocation_mode: AllocationMode,
    pub allow_advance_credit: bool,
    pub paid_minor: u64,
    pub method: CustomerPaymentMethod,
    pub specific_invoices: Vec<SpecificInvoiceAllocation>,
}

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

fn sum_specific_invoices(items: &[SpecificInvoiceAllocation]) -> Result<u128, DomainError> {
    if items.is_empty() || items.len() > MAX_SETTLEMENT_INVOICES {
        return Err(invalid());
    }
    let mut seen = BTreeSet::new();
    let mut total: u128 = 0;
    for item in items {
        validate_non_nil_id(&item.sale_event_id)?;
        validate_positive_minor(item.allocated_minor)?;
        if !seen.insert(item.sale_event_id) {
            return Err(invalid());
        }
        total = total
            .checked_add(u128::from(item.allocated_minor))
            .ok_or_else(invalid)?;
    }
    Ok(total)
}

/// Validates domain fields of `debt_settlement` (RFC 12B-0 v5 §10.6; ADR-0166 D3, D5).
pub fn validate_debt_settlement(spec: &DebtSettlement) -> Result<(), DomainError> {
    validate_non_nil_id(&spec.customer_id)?;
    validate_non_nil_id(&spec.location_id)?;
    validate_positive_minor(spec.paid_minor)?;
    match spec.allocation_mode {
        AllocationMode::FifoOldestFirst => {
            if !spec.specific_invoices.is_empty() {
                return Err(invalid());
            }
        }
        AllocationMode::SpecificInvoices => {
            let sum = sum_specific_invoices(&spec.specific_invoices)?;
            let paid = u128::from(spec.paid_minor);
            if spec.allow_advance_credit {
                if sum == 0 || sum > paid {
                    return Err(invalid());
                }
            } else if sum != paid {
                return Err(invalid());
            }
        }
    }
    Ok(())
}

fn validate_journal_split(
    spec: &DebtSettlement,
    split: DebtSettlementJournalSplit,
) -> Result<(), DomainError> {
    validate_positive_minor(split.ar_minor)?;
    validate_u63(split.advance_minor)?;
    if split.advance_minor > 0 && !spec.allow_advance_credit {
        return Err(invalid());
    }
    let total = u128::from(split.ar_minor)
        .checked_add(u128::from(split.advance_minor))
        .ok_or_else(invalid)?;
    if total != u128::from(spec.paid_minor) {
        return Err(invalid());
    }
    if spec.allocation_mode == AllocationMode::SpecificInvoices {
        let specific_sum = sum_specific_invoices(&spec.specific_invoices)?;
        if specific_sum != u128::from(split.ar_minor) {
            return Err(invalid());
        }
    }
    Ok(())
}

fn build_debt_settlement_entries(
    spec: &DebtSettlement,
    split: DebtSettlementJournalSplit,
    debit_entry_id: [u8; UUID_LEN],
    ar_entry_id: [u8; UUID_LEN],
    advance_entry_id: Option<[u8; UUID_LEN]>,
) -> Result<Vec<JournalRow>, DomainError> {
    let paid_i64 = i64::try_from(spec.paid_minor).map_err(|_| invalid())?;
    let ar_i64 = i64::try_from(split.ar_minor).map_err(|_| invalid())?;
    let mut rows = vec![
        JournalRow {
            entry_id: debit_entry_id,
            account_code: String::from(spec.method.debit_account_code()),
            side: JournalSide::Debit,
            amount_minor: paid_i64,
        },
        JournalRow {
            entry_id: ar_entry_id,
            account_code: String::from(ACCOUNT_AR_RECEIVABLE),
            side: JournalSide::Credit,
            amount_minor: ar_i64,
        },
    ];
    match (split.advance_minor, advance_entry_id) {
        (0, None) => {
            validate_distinct_entry_ids(&debit_entry_id, &ar_entry_id)?;
        }
        (adv, Some(adv_id)) if adv > 0 => {
            validate_distinct_three_entry_ids(&debit_entry_id, &ar_entry_id, &adv_id)?;
            let adv_i64 = i64::try_from(adv).map_err(|_| invalid())?;
            rows.push(JournalRow {
                entry_id: adv_id,
                account_code: String::from(ACCOUNT_CUSTOMER_ADVANCE_LIABILITY),
                side: JournalSide::Credit,
                amount_minor: adv_i64,
            });
        }
        _ => return Err(invalid()),
    }
    Ok(rows)
}

/// Registers `debt_settlement` (`OfflinePos`, `Required` journal, `NotRequired` step-up).
pub fn register_debt_settlement_type(registry: &mut TypeRegistry) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_DEBT_SETTLEMENT,
        &[INVENTORY_SCHEMA_VERSION],
        StepUpPolicy::NotRequired,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )
}

/// Encodes a deterministic CBOR payload with matching 2- or 3-row journal for `debt_settlement`.
pub fn encode_debt_settlement(
    actor_id: [u8; UUID_LEN],
    spec: &DebtSettlement,
    split: DebtSettlementJournalSplit,
    debit_entry_id: [u8; UUID_LEN],
    ar_entry_id: [u8; UUID_LEN],
    advance_entry_id: Option<[u8; UUID_LEN]>,
) -> Result<Vec<u8>, DomainError> {
    validate_debt_settlement(spec)?;
    validate_journal_split(spec, split)?;
    let entries =
        build_debt_settlement_entries(spec, split, debit_entry_id, ar_entry_id, advance_entry_id)?;
    let flag: u64 = u64::from(spec.allow_advance_credit);
    let mut ar_fields = vec![
        (
            KEY_ALLOCATION_MODE,
            CborValue::Text(spec.allocation_mode.as_code()),
        ),
        (KEY_ALLOW_ADVANCE_CREDIT, CborValue::Uint(flag)),
        (KEY_CUSTOMER_ID, CborValue::Bytes(&spec.customer_id)),
        (KEY_LOCATION_ID, CborValue::Bytes(&spec.location_id)),
        (KEY_METHOD_CODE, CborValue::Text(spec.method.as_code())),
        (KEY_PAID_MINOR, CborValue::Uint(spec.paid_minor)),
    ];
    if !spec.specific_invoices.is_empty() {
        let rows: Vec<Vec<(&str, CborValue<'_>)>> = spec
            .specific_invoices
            .iter()
            .map(|item| {
                vec![
                    (KEY_ALLOCATED_MINOR, CborValue::Uint(item.allocated_minor)),
                    (KEY_SALE_EVENT_ID, CborValue::Bytes(&item.sale_event_id)),
                ]
            })
            .collect();
        ar_fields.push((KEY_SPECIFIC_INVOICES, CborValue::MapList(rows)));
    }
    encode_ar_credit_payload(
        EVENT_TYPE_DEBT_SETTLEMENT,
        &ActorId::from_bytes(actor_id),
        CborValue::Map(ar_fields),
        None,
        Some(&entries),
    )
}

fn parse_specific_invoices(
    ar_credit: MapView<'_, '_>,
) -> Result<Vec<SpecificInvoiceAllocation>, DomainError> {
    if lookup(ar_credit, KEY_SPECIFIC_INVOICES).is_none() {
        return Ok(Vec::new());
    }
    let rows = read_rows(ar_credit, KEY_SPECIFIC_INVOICES, 0, MAX_SETTLEMENT_INVOICES)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let map = row.as_slice();
        require_closed_keys(map, &ALLOWED_INVOICE_KEYS)?;
        out.push(SpecificInvoiceAllocation {
            sale_event_id: read_bytes16(map, KEY_SALE_EVENT_ID)?,
            allocated_minor: read_u63(map, KEY_ALLOCATED_MINOR)?,
        });
    }
    Ok(out)
}

fn match_debt_settlement_journal(
    rows: &[JournalRow],
    spec: &DebtSettlement,
) -> Result<DebtSettlementJournalSplit, DomainError> {
    if rows.len() != 2 && rows.len() != 3 {
        return Err(invalid());
    }
    let expected_debit = spec.method.debit_account_code();
    let mut debit_minor: Option<u64> = None;
    let mut ar_minor: Option<u64> = None;
    let mut advance_minor: Option<u64> = None;
    for row in rows {
        let amt = u64::try_from(row.amount_minor).map_err(|_| invalid())?;
        validate_positive_minor(amt)?;
        match row.side {
            JournalSide::Debit if row.account_code == expected_debit && debit_minor.is_none() => {
                debit_minor = Some(amt);
            }
            JournalSide::Credit
                if row.account_code == ACCOUNT_AR_RECEIVABLE && ar_minor.is_none() =>
            {
                ar_minor = Some(amt);
            }
            JournalSide::Credit
                if row.account_code == ACCOUNT_CUSTOMER_ADVANCE_LIABILITY
                    && advance_minor.is_none() =>
            {
                advance_minor = Some(amt);
            }
            _ => return Err(invalid()),
        }
    }
    if debit_minor != Some(spec.paid_minor) {
        return Err(invalid());
    }
    let split = DebtSettlementJournalSplit {
        ar_minor: ar_minor.ok_or_else(invalid)?,
        advance_minor: advance_minor.unwrap_or(0),
    };
    validate_journal_split(spec, split)?;
    Ok(split)
}

/// Decodes `debt_settlement` and verifies its journal rows and AR/advance split.
pub fn parse_and_validate_debt_settlement_with_journal(
    payload_bytes: &[u8],
) -> Result<(DebtSettlement, DebtSettlementJournalSplit, Vec<JournalRow>), DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_ar_credit_ext(&root, EVENT_TYPE_DEBT_SETTLEMENT, false, true)?;
    require_closed_keys(view.ar_credit, &ALLOWED_KEYS)?;
    let raw_mode = read_choice(
        view.ar_credit,
        KEY_ALLOCATION_MODE,
        &AllocationMode::ALLOWED,
    )?;
    let raw_method = read_choice(
        view.ar_credit,
        KEY_METHOD_CODE,
        &CustomerPaymentMethod::ALLOWED,
    )?;
    let spec = DebtSettlement {
        customer_id: read_bytes16(view.ar_credit, KEY_CUSTOMER_ID)?,
        location_id: read_bytes16(view.ar_credit, KEY_LOCATION_ID)?,
        allocation_mode: AllocationMode::parse_code(raw_mode)?,
        allow_advance_credit: read_flag(view.ar_credit, KEY_ALLOW_ADVANCE_CREDIT)?,
        paid_minor: read_u63(view.ar_credit, KEY_PAID_MINOR)?,
        method: CustomerPaymentMethod::parse_code(raw_method)?,
        specific_invoices: parse_specific_invoices(view.ar_credit)?,
    };
    validate_debt_settlement(&spec)?;
    let split = match_debt_settlement_journal(&view.entries, &spec)?;
    Ok((spec, split, view.entries))
}

/// Decodes and validates a `debt_settlement` payload (including its journal contract).
pub fn parse_debt_settlement(payload_bytes: &[u8]) -> Result<DebtSettlement, DomainError> {
    parse_and_validate_debt_settlement_with_journal(payload_bytes).map(|(spec, _, _)| spec)
}
