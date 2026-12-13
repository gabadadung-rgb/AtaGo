//! Projection writer for Fase 12B-3F AR open invoices, deterministic settlement allocations,
//! and AR/advance lifecycle hooks on `sale` v2, `sales_return`, and `sale_reversal`
//! (migration `0043`; `SPEC-12B3-010`, ADR-0166 D1..D5, D10, D12).

use atago_core::ar_allocation::{
    plan_fifo_allocation, plan_specific_allocation, InvoiceAllocation, OpenArInvoice,
    SettlementAllocationPlan, SpecificInvoiceAllocation, INVOICE_STATUS_OPEN, INVOICE_STATUS_PAID,
    INVOICE_STATUS_PARTIAL,
};
use atago_core::ar_ap_adjustment::{ArApAdjustment, EVENT_TYPE_AR_AP_ADJUSTMENT};
use atago_core::constants::UUID_LEN;
use atago_core::debt_settlement::{
    parse_and_validate_debt_settlement_with_journal, AllocationMode, EVENT_TYPE_DEBT_SETTLEMENT,
};
use atago_core::ids::EventId;
use atago_core::pos_m1::EVENT_TYPE_SALE_REVERSAL;
use atago_core::sale_pricing::PaymentLegKind;
use atago_core::sale_v2::SaleV2;
use atago_core::sales_return::{RefundMethod, SalesReturn, EVENT_TYPE_SALES_RETURN};
use postgres::Transaction;

use crate::ar_credit_writer::{
    adjust_customer_advance_balance, record_customer_advance_movement, ArCreditEventInput,
    CustomerAdvanceMovement,
};
use crate::error::{map_pg_error, ProjectorError};
use crate::master_writer::{exec, malformed, to_i64};
use crate::pncounter::verify_ledger_entries_match;

/// Status of an AR invoice whose parent sale was fully voided by `sale_reversal`.
pub const INVOICE_STATUS_REVERSED: &str = "REVERSED";

const SQL_INSERT_OPEN_INVOICE: &str = "INSERT INTO atago.ar_open_invoices ( \
     tenant_id, sale_event_id, customer_id, location_id, occurred_at_us, original_minor, \
     remaining_minor, status, needs_review, last_event_id \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
     encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, \
     $5, $6, $6, $7, false, encode($2::bytea, 'hex')::uuid \
 )";

const SQL_LOCK_OPEN_INVOICES_FIFO: &str =
    "SELECT uuid_send(sale_event_id), occurred_at_us, remaining_minor \
 FROM atago.ar_open_invoices \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND customer_id = encode($2::bytea, 'hex')::uuid \
   AND status IN ('OPEN', 'PARTIAL') \
   AND remaining_minor > 0 \
 ORDER BY occurred_at_us ASC, sale_event_id ASC \
 FOR UPDATE";

const SQL_LOCK_SINGLE_INVOICE: &str =
    "SELECT uuid_send(customer_id), original_minor, remaining_minor, status \
 FROM atago.ar_open_invoices \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND sale_event_id = encode($2::bytea, 'hex')::uuid \
 FOR UPDATE";

const SQL_UPDATE_INVOICE_BALANCE: &str = "UPDATE atago.ar_open_invoices \
 SET remaining_minor = $3, \
     status = $4, \
     needs_review = needs_review OR $5, \
     last_event_id = encode($6::bytea, 'hex')::uuid \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND sale_event_id = encode($2::bytea, 'hex')::uuid";

const SQL_LATCH_INVOICE_REVIEW: &str = "UPDATE atago.ar_open_invoices \
 SET needs_review = true, \
     last_event_id = encode($3::bytea, 'hex')::uuid \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND sale_event_id = encode($2::bytea, 'hex')::uuid";

const SQL_INSERT_SETTLEMENT: &str = "INSERT INTO atago.ar_settlements ( \
     tenant_id, event_id, event_type, customer_id, location_id, allocation_mode, method_code, \
     reason_code, allow_advance_credit, paid_minor, ar_minor, advance_minor, applied_minor, \
     unapplied_minor, needs_review, note, occurred_at_us \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, \
     encode($4::bytea, 'hex')::uuid, encode($5::bytea, 'hex')::uuid, $6, $7, $8, $9, \
     $10, $11, $12, $13, $14, $15, $16, $17 \
 )";

const SQL_INSERT_ALLOCATION: &str = "INSERT INTO atago.ar_settlement_allocations ( \
     tenant_id, settlement_event_id, alloc_seq, sale_event_id, customer_id, \
     allocated_minor, remaining_after_minor, occurred_at_us \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, \
     encode($4::bytea, 'hex')::uuid, encode($5::bytea, 'hex')::uuid, $6, $7, $8 \
 )";

/// Input bundle for the `sales_return` AR/advance hook.
pub(crate) struct SalesReturnArInput<'a> {
    pub occurred_at_us: i64,
    pub event_id: &'a EventId,
    pub ret: &'a SalesReturn,
    pub parent_restorable: bool,
    pub force_review: bool,
}

/// Input bundle for the `sale_reversal` v2 AR/advance hook.
pub(crate) struct SaleReversalArInput<'a> {
    pub occurred_at_us: i64,
    pub event_id: &'a EventId,
    pub parent_sale_id: &'a EventId,
    pub sale: &'a SaleV2,
    pub prior_returns: bool,
}

/// Header fields shared by `debt_settlement` (`3F-delta`) and AR `ar_ap_adjustment` (`3F-epsilon`).
pub(crate) struct ArSettlementHeader<'a> {
    pub event_id: &'a EventId,
    pub event_type: &'a str,
    pub customer_id: &'a [u8; UUID_LEN],
    pub location_id: &'a [u8; UUID_LEN],
    pub allocation_mode: AllocationMode,
    pub method_code: &'a str,
    pub reason_code: &'a str,
    pub allow_advance_credit: bool,
    pub paid_minor: u64,
    pub ar_minor: u64,
    pub advance_minor: u64,
    pub note: &'a str,
    pub occurred_at_us: i64,
}

struct LockedInvoice {
    customer_id: [u8; UUID_LEN],
    original_minor: i64,
    remaining_minor: i64,
    status: String,
}

fn bad_db<E>(_: E) -> ProjectorError {
    ProjectorError::InvalidDatabaseValue
}

fn sum_sale_leg(sale: &SaleV2, kind: PaymentLegKind) -> Result<u64, ProjectorError> {
    sale.payment_legs
        .iter()
        .filter(|leg| leg.kind == kind)
        .try_fold(0u64, |acc, leg| {
            acc.checked_add(leg.amount_minor)
                .ok_or(ProjectorError::NumericOverflow)
        })
}

fn lock_single_invoice(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    sale_event_id: &[u8],
) -> Result<Option<LockedInvoice>, ProjectorError> {
    let Some(row) = tx
        .query_opt(SQL_LOCK_SINGLE_INVOICE, &[&tenant, &sale_event_id])
        .map_err(|e| map_pg_error(&e))?
    else {
        return Ok(None);
    };
    let raw_cust: Vec<u8> = row.try_get(0).map_err(bad_db)?;
    let customer_id = <[u8; UUID_LEN]>::try_from(raw_cust).map_err(bad_db)?;
    Ok(Some(LockedInvoice {
        customer_id,
        original_minor: row.try_get(1).map_err(bad_db)?,
        remaining_minor: row.try_get(2).map_err(bad_db)?,
        status: row.try_get(3).map_err(bad_db)?,
    }))
}

fn load_open_invoices_for_update(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    customer_id: &[u8; UUID_LEN],
) -> Result<Vec<OpenArInvoice>, ProjectorError> {
    let cust: &[u8] = customer_id;
    let rows = tx
        .query(SQL_LOCK_OPEN_INVOICES_FIFO, &[&tenant, &cust])
        .map_err(|e| map_pg_error(&e))?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let raw_id: Vec<u8> = row.try_get(0).map_err(bad_db)?;
        let sale_event_id = <[u8; UUID_LEN]>::try_from(raw_id).map_err(bad_db)?;
        let occurred_at_us: i64 = row.try_get(1).map_err(bad_db)?;
        let rem_i64: i64 = row.try_get(2).map_err(bad_db)?;
        let remaining_minor = u64::try_from(rem_i64).map_err(bad_db)?;
        out.push(OpenArInvoice {
            sale_event_id,
            occurred_at_us,
            remaining_minor,
        });
    }
    Ok(out)
}

fn insert_settlement_header(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    header: &ArSettlementHeader<'_>,
    plan: &SettlementAllocationPlan,
) -> Result<(), ProjectorError> {
    let ev: &[u8] = header.event_id.as_bytes();
    let cust: &[u8] = header.customer_id;
    let loc: &[u8] = header.location_id;
    let mode = header.allocation_mode.as_code();
    let paid = to_i64(header.paid_minor)?;
    let ar = to_i64(header.ar_minor)?;
    let adv = to_i64(header.advance_minor)?;
    let applied = to_i64(plan.applied_minor)?;
    let unapplied = to_i64(plan.unapplied_minor)?;
    exec(
        tx,
        SQL_INSERT_SETTLEMENT,
        &[
            &tenant,
            &ev,
            &header.event_type,
            &cust,
            &loc,
            &mode,
            &header.method_code,
            &header.reason_code,
            &header.allow_advance_credit,
            &paid,
            &ar,
            &adv,
            &applied,
            &unapplied,
            &plan.needs_review,
            &header.note,
            &header.occurred_at_us,
        ],
    )
}

fn persist_allocations(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    header: &ArSettlementHeader<'_>,
    allocations: &[InvoiceAllocation],
) -> Result<(), ProjectorError> {
    let ev: &[u8] = header.event_id.as_bytes();
    let cust: &[u8] = header.customer_id;
    let no_review = false;
    for (idx, alloc) in allocations.iter().enumerate() {
        let seq = i32::try_from(idx).map_err(|_| ProjectorError::NumericOverflow)?;
        let sale_b: &[u8] = &alloc.sale_event_id;
        let alloc_i64 = to_i64(alloc.allocated_minor)?;
        let rem_i64 = to_i64(alloc.remaining_after_minor)?;
        let status = alloc.invoice_status.as_code();
        exec(
            tx,
            SQL_UPDATE_INVOICE_BALANCE,
            &[&tenant, &sale_b, &rem_i64, &status, &no_review, &ev],
        )?;
        exec(
            tx,
            SQL_INSERT_ALLOCATION,
            &[
                &tenant,
                &ev,
                &seq,
                &sale_b,
                &cust,
                &alloc_i64,
                &rem_i64,
                &header.occurred_at_us,
            ],
        )?;
    }
    Ok(())
}

/// Applies deterministic AR allocation (`FIFO_OLDEST_FIRST` or `SPECIFIC_INVOICES`) and persists
/// `ar_settlements`, `ar_settlement_allocations`, and `ar_open_invoices` updates (ADR-0166 D1..D5).
pub(crate) fn apply_ar_settlement_allocation(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    header: &ArSettlementHeader<'_>,
    specific: &[SpecificInvoiceAllocation],
) -> Result<(), ProjectorError> {
    if header.occurred_at_us < 0 {
        return Err(ProjectorError::MalformedEventPayload);
    }
    let open = load_open_invoices_for_update(tx, tenant, header.customer_id)?;
    let plan = match header.allocation_mode {
        AllocationMode::FifoOldestFirst => {
            plan_fifo_allocation(&open, header.ar_minor).map_err(malformed)?
        }
        AllocationMode::SpecificInvoices => {
            plan_specific_allocation(&open, specific).map_err(malformed)?
        }
    };
    insert_settlement_header(tx, tenant, header, &plan)?;
    persist_allocations(tx, tenant, header, &plan.allocations)
}

/// Projects a `CUSTOMER_AR` `ar_ap_adjustment` (`BAD_DEBT_WRITE_OFF` or
/// `SETTLEMENT_ROUNDING_WAIVER`) by applying deterministic FIFO allocation across open
/// invoices without crediting customer advance (`allow_advance_credit = false`; ADR-0166 D9).
pub(crate) fn project_ar_adjustment(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    input: &ArCreditEventInput<'_>,
    spec: &ArApAdjustment,
) -> Result<(), ProjectorError> {
    let header = ArSettlementHeader {
        event_id: input.event_id,
        event_type: EVENT_TYPE_AR_AP_ADJUSTMENT,
        customer_id: &spec.party_id,
        location_id: &spec.location_id,
        allocation_mode: AllocationMode::FifoOldestFirst,
        method_code: "",
        reason_code: spec.reason_code.as_code(),
        allow_advance_credit: false,
        paid_minor: spec.amount_minor,
        ar_minor: spec.amount_minor,
        advance_minor: 0,
        note: &spec.note,
        occurred_at_us: input.occurred_at_us,
    };
    apply_ar_settlement_allocation(tx, tenant, &header, &[])
}

/// Projects `debt_settlement`: allocates AR portion across open invoices and credits any explicit
/// overpayment (`advance_minor > 0`) to `customer_advance_balances` + `customer_advance_movements`.
pub(crate) fn project_debt_settlement(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    input: &ArCreditEventInput<'_>,
) -> Result<(), ProjectorError> {
    let (spec, split, expected_rows) =
        parse_and_validate_debt_settlement_with_journal(input.payload).map_err(malformed)?;
    verify_ledger_entries_match(&expected_rows, input.ledger_entries)?;
    let header = ArSettlementHeader {
        event_id: input.event_id,
        event_type: EVENT_TYPE_DEBT_SETTLEMENT,
        customer_id: &spec.customer_id,
        location_id: &spec.location_id,
        allocation_mode: spec.allocation_mode,
        method_code: spec.method.as_code(),
        reason_code: "",
        allow_advance_credit: spec.allow_advance_credit,
        paid_minor: spec.paid_minor,
        ar_minor: split.ar_minor,
        advance_minor: split.advance_minor,
        note: "",
        occurred_at_us: input.occurred_at_us,
    };
    apply_ar_settlement_allocation(tx, tenant, &header, &spec.specific_invoices)?;
    if split.advance_minor > 0 {
        let adv = to_i64(split.advance_minor)?;
        adjust_customer_advance_balance(tx, tenant, &spec.customer_id, adv, input.event_id)?;
        record_customer_advance_movement(
            tx,
            tenant,
            input.event_id,
            &CustomerAdvanceMovement {
                event_type: EVENT_TYPE_DEBT_SETTLEMENT,
                customer_id: &spec.customer_id,
                location_id: &spec.location_id,
                delta_minor: adv,
                method_code: spec.method.as_code(),
                note: "",
                occurred_at_us: input.occurred_at_us,
            },
        )?;
    }
    Ok(())
}

/// Opens an `ar_open_invoices` row for `AR_CREDIT` legs and deducts `CUSTOMER_ADVANCE` legs on
/// schema-2 `sale` / `sale_authorized` projection.
pub(crate) fn apply_sale_ar_and_advance_hooks(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    occurred_at_us: i64,
    event_id: &EventId,
    event_type: &str,
    sale: &SaleV2,
) -> Result<(), ProjectorError> {
    if occurred_at_us < 0 {
        return Err(ProjectorError::MalformedEventPayload);
    }
    let ar_minor = sum_sale_leg(sale, PaymentLegKind::ArCredit)?;
    let adv_minor = sum_sale_leg(sale, PaymentLegKind::CustomerAdvance)?;
    if ar_minor == 0 && adv_minor == 0 {
        return Ok(());
    }
    let cust = sale
        .customer_id
        .ok_or(ProjectorError::MalformedEventPayload)?;
    let cust_b = *cust.as_bytes();
    let loc_b = *sale.location_id.as_bytes();
    if ar_minor > 0 {
        let ev: &[u8] = event_id.as_bytes();
        let (cb, lb): (&[u8], &[u8]) = (&cust_b, &loc_b);
        let ar_i64 = to_i64(ar_minor)?;
        exec(
            tx,
            SQL_INSERT_OPEN_INVOICE,
            &[
                &tenant,
                &ev,
                &cb,
                &lb,
                &occurred_at_us,
                &ar_i64,
                &INVOICE_STATUS_OPEN,
            ],
        )?;
    }
    if adv_minor > 0 {
        let adv_i64 = to_i64(adv_minor)?;
        let neg = adv_i64
            .checked_neg()
            .ok_or(ProjectorError::NumericOverflow)?;
        adjust_customer_advance_balance(tx, tenant, &cust_b, neg, event_id)?;
        record_customer_advance_movement(
            tx,
            tenant,
            event_id,
            &CustomerAdvanceMovement {
                event_type,
                customer_id: &cust_b,
                location_id: &loc_b,
                delta_minor: neg,
                method_code: "",
                note: "",
                occurred_at_us,
            },
        )?;
    }
    Ok(())
}

fn reduce_invoice_for_return(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    input: &SalesReturnArInput<'_>,
) -> Result<bool, ProjectorError> {
    let parent_b: &[u8] = input.ret.original_sale_event_id.as_bytes();
    let ev_b: &[u8] = input.event_id.as_bytes();
    let Some(inv) = lock_single_invoice(tx, tenant, parent_b)? else {
        return Ok(true);
    };
    let cust = input
        .ret
        .customer_id
        .ok_or(ProjectorError::MalformedEventPayload)?;
    let is_open = inv.status == INVOICE_STATUS_OPEN || inv.status == INVOICE_STATUS_PARTIAL;
    if inv.customer_id != *cust.as_bytes() || !is_open {
        exec(tx, SQL_LATCH_INVOICE_REVIEW, &[&tenant, &parent_b, &ev_b])?;
        return Ok(true);
    }
    let rem_u64 = u64::try_from(inv.remaining_minor).map_err(bad_db)?;
    let over = input.ret.total_refund_minor > rem_u64;
    let next_rem = rem_u64.saturating_sub(input.ret.total_refund_minor);
    let next_status = if next_rem == 0 {
        INVOICE_STATUS_PAID
    } else {
        INVOICE_STATUS_PARTIAL
    };
    let next_rem_i64 = to_i64(next_rem)?;
    let review = over || input.force_review;
    exec(
        tx,
        SQL_UPDATE_INVOICE_BALANCE,
        &[
            &tenant,
            &parent_b,
            &next_rem_i64,
            &next_status,
            &review,
            &ev_b,
        ],
    )?;
    Ok(over)
}

/// Applies `AR_CREDIT` / `CUSTOMER_ADVANCE` hooks on `sales_return` (`E-174`).
/// Returns `true` when an AR anomaly occurred that must also flag `sales_return_lines.needs_review`.
pub(crate) fn apply_sales_return_ar_and_advance_hooks(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    input: &SalesReturnArInput<'_>,
) -> Result<bool, ProjectorError> {
    if input.occurred_at_us < 0 {
        return Err(ProjectorError::MalformedEventPayload);
    }
    if !input.parent_restorable {
        if input.ret.refund_method == RefundMethod::ArCredit {
            let parent_b: &[u8] = input.ret.original_sale_event_id.as_bytes();
            let ev_b: &[u8] = input.event_id.as_bytes();
            if lock_single_invoice(tx, tenant, parent_b)?.is_some() {
                exec(tx, SQL_LATCH_INVOICE_REVIEW, &[&tenant, &parent_b, &ev_b])?;
            }
        }
        return Ok(true);
    }
    match input.ret.refund_method {
        RefundMethod::Cash | RefundMethod::BankTransfer => Ok(false),
        RefundMethod::ArCredit => reduce_invoice_for_return(tx, tenant, input),
        RefundMethod::CustomerAdvance => {
            let cust = input
                .ret
                .customer_id
                .ok_or(ProjectorError::MalformedEventPayload)?;
            let amt = to_i64(input.ret.total_refund_minor)?;
            adjust_customer_advance_balance(tx, tenant, cust.as_bytes(), amt, input.event_id)?;
            record_customer_advance_movement(
                tx,
                tenant,
                input.event_id,
                &CustomerAdvanceMovement {
                    event_type: EVENT_TYPE_SALES_RETURN,
                    customer_id: cust.as_bytes(),
                    location_id: input.ret.location_id.as_bytes(),
                    delta_minor: amt,
                    method_code: "",
                    note: "",
                    occurred_at_us: input.occurred_at_us,
                },
            )?;
            Ok(false)
        }
    }
}

/// Closes any `AR_CREDIT` invoice as `REVERSED` (flagging `needs_review` if already touched) and
/// restores any `CUSTOMER_ADVANCE` leg when a schema-2 sale is voided by `sale_reversal`.
pub(crate) fn apply_sale_reversal_ar_and_advance_hooks(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    input: &SaleReversalArInput<'_>,
) -> Result<(), ProjectorError> {
    if input.occurred_at_us < 0 {
        return Err(ProjectorError::MalformedEventPayload);
    }
    let ar_minor = sum_sale_leg(input.sale, PaymentLegKind::ArCredit)?;
    let adv_minor = sum_sale_leg(input.sale, PaymentLegKind::CustomerAdvance)?;
    if ar_minor > 0 {
        let parent_b: &[u8] = input.parent_sale_id.as_bytes();
        let ev_b: &[u8] = input.event_id.as_bytes();
        if let Some(inv) = lock_single_invoice(tx, tenant, parent_b)? {
            let zero = 0i64;
            let review = inv.remaining_minor < inv.original_minor || input.prior_returns;
            exec(
                tx,
                SQL_UPDATE_INVOICE_BALANCE,
                &[
                    &tenant,
                    &parent_b,
                    &zero,
                    &INVOICE_STATUS_REVERSED,
                    &review,
                    &ev_b,
                ],
            )?;
        }
    }
    if adv_minor > 0 {
        let cust = input
            .sale
            .customer_id
            .ok_or(ProjectorError::MalformedEventPayload)?;
        let amt = to_i64(adv_minor)?;
        adjust_customer_advance_balance(tx, tenant, cust.as_bytes(), amt, input.event_id)?;
        record_customer_advance_movement(
            tx,
            tenant,
            input.event_id,
            &CustomerAdvanceMovement {
                event_type: EVENT_TYPE_SALE_REVERSAL,
                customer_id: cust.as_bytes(),
                location_id: input.sale.location_id.as_bytes(),
                delta_minor: amt,
                method_code: "",
                note: "",
                occurred_at_us: input.occurred_at_us,
            },
        )?;
    }
    Ok(())
}
