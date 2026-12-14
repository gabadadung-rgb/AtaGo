//! Pure computation engine for Owner Report 3: AR/AP Aging (Umur Piutang & Utang)
//! with deterministic primary-key cursor pagination
//! (RFC 12B-4 sections 7.1 and 7.2 item 3; ADR-0170 D6, D8).

use std::collections::BTreeMap;

use crate::ar_credit_common::{ACCOUNT_AP_CONSIGNMENT, ACCOUNT_AP_SUPPLIER};
use crate::constants::UUID_LEN;
use crate::owner_report_common::{
    add_rollup_to_map, checked_add_i128, checked_inc_review, checked_inc_u64, i128_to_i64,
    location_matches, net_credit, net_debit, paginate_sorted, resolve_page_limit,
    validate_location_scope, validate_rollup_row, AccountRollupInput, AccountTotals128, CursorPage,
    IsoDate, OwnerReportError,
};
use crate::sale_journal_match::ACCOUNT_AR_RECEIVABLE;

/// Inclusive upper bound (in days past due) for the `1..=30` aging bucket.
pub const AGING_BUCKET_1_TO_30_MAX_DAYS: i64 = 30;
/// Inclusive upper bound (in days past due) for the `31..=60` aging bucket.
pub const AGING_BUCKET_31_TO_60_MAX_DAYS: i64 = 60;
/// Inclusive upper bound (in days past due) for the `61..=90` aging bucket.
pub const AGING_BUCKET_61_TO_90_MAX_DAYS: i64 = 90;

/// Lifecycle status of a row from `atago.ar_open_invoices` (`0043`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArInvoiceStatus {
    Open,
    Partial,
    Paid,
    Reversed,
}

/// Five canonical AR aging buckets (RFC 12B-4 §7.2 item 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgingBucket {
    Current,
    Days1To30,
    Days31To60,
    Days61To90,
    Over90Days,
}

/// Supplier liability type for rows from `atago.supplier_ap_settlements` (`0042`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApLiabilityKind {
    ApSupplier,
    ApConsignment,
}

/// Primary-key cursor for paginated open AR invoices (`sale_event_id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ArAgingCursor {
    pub sale_event_id: [u8; UUID_LEN],
}

/// One invoice row from `atago.ar_open_invoices`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArOpenInvoiceInput {
    pub sale_event_id: [u8; UUID_LEN],
    pub customer_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub due_or_issue_date_utc: String,
    pub original_minor: i64,
    pub remaining_minor: i64,
    pub status: ArInvoiceStatus,
    pub needs_review: bool,
}

/// One advance balance row from `atago.customer_advance_balances` (`0042`, erratum E-185).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomerAdvanceBalanceInput {
    pub customer_id: [u8; UUID_LEN],
    pub location_id: Option<[u8; UUID_LEN]>,
    pub balance_minor: i64,
    pub needs_review: bool,
}

/// One settlement row from `atago.supplier_ap_settlements` (`0042`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupplierApSettlementInput {
    pub event_id: [u8; UUID_LEN],
    pub supplier_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub business_date_utc: String,
    pub liability_kind: ApLiabilityKind,
    pub amount_minor: i64,
    pub needs_review: bool,
}

/// Pure inputs for Report 3 (AR/AP Aging).
#[derive(Debug, Clone)]
pub struct ArApAgingInput<'a> {
    pub as_of_date_utc: &'a str,
    pub location_id: Option<[u8; UUID_LEN]>,
    pub after_cursor: Option<ArAgingCursor>,
    pub limit: Option<usize>,
    pub open_invoices: &'a [ArOpenInvoiceInput],
    pub customer_advance_balances: &'a [CustomerAdvanceBalanceInput],
    pub supplier_ap_settlements: &'a [SupplierApSettlementInput],
    pub rollup_rows: &'a [AccountRollupInput],
}

/// Summary totals across all five AR aging buckets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AgingBucketSummary {
    pub current_minor: i64,
    pub current_count: u64,
    pub days_1_to_30_minor: i64,
    pub days_1_to_30_count: u64,
    pub days_31_to_60_minor: i64,
    pub days_31_to_60_count: u64,
    pub days_61_to_90_minor: i64,
    pub days_61_to_90_count: u64,
    pub over_90_days_minor: i64,
    pub over_90_days_count: u64,
    pub total_open_ar_minor: i64,
    pub total_open_ar_count: u64,
}

/// One paginated open AR invoice detail row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArAgingInvoiceRow {
    pub sale_event_id: [u8; UUID_LEN],
    pub customer_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub due_or_issue_date_utc: String,
    pub original_minor: i64,
    pub remaining_minor: i64,
    pub status: ArInvoiceStatus,
    pub days_past_due: i64,
    pub bucket: AgingBucket,
    pub needs_review: bool,
}

/// Computed Owner Report 3: AR/AP Aging (RFC 12B-4 §7.2 item 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArApAgingReport {
    pub as_of_date_utc: String,
    pub location_id: Option<[u8; UUID_LEN]>,
    pub ar_buckets: AgingBucketSummary,
    pub open_ar_page: CursorPage<ArAgingInvoiceRow, ArAgingCursor>,
    pub ar_ledger_balance_minor: i64,
    pub customer_advance_minor: i64,
    pub ap_supplier_balance_minor: i64,
    pub ap_consignment_balance_minor: i64,
    pub total_ap_balance_minor: i64,
    pub ap_supplier_settled_minor: i64,
    pub ap_consignment_settled_minor: i64,
    pub supplier_settlement_count: u64,
    pub needs_review_count: u64,
}

#[derive(Default)]
struct BucketAccum128 {
    current_minor: i128,
    current_count: u64,
    days_1_to_30_minor: i128,
    days_1_to_30_count: u64,
    days_31_to_60_minor: i128,
    days_31_to_60_count: u64,
    days_61_to_90_minor: i128,
    days_61_to_90_count: u64,
    over_90_days_minor: i128,
    over_90_days_count: u64,
    total_minor: i128,
    total_count: u64,
}

impl BucketAccum128 {
    fn add(&mut self, bucket: AgingBucket, amount_minor: i64) -> Result<(), OwnerReportError> {
        let amt = i128::from(amount_minor);
        match bucket {
            AgingBucket::Current => {
                self.current_minor = checked_add_i128(self.current_minor, amt)?;
                self.current_count = checked_inc_u64(self.current_count)?;
            }
            AgingBucket::Days1To30 => {
                self.days_1_to_30_minor = checked_add_i128(self.days_1_to_30_minor, amt)?;
                self.days_1_to_30_count = checked_inc_u64(self.days_1_to_30_count)?;
            }
            AgingBucket::Days31To60 => {
                self.days_31_to_60_minor = checked_add_i128(self.days_31_to_60_minor, amt)?;
                self.days_31_to_60_count = checked_inc_u64(self.days_31_to_60_count)?;
            }
            AgingBucket::Days61To90 => {
                self.days_61_to_90_minor = checked_add_i128(self.days_61_to_90_minor, amt)?;
                self.days_61_to_90_count = checked_inc_u64(self.days_61_to_90_count)?;
            }
            AgingBucket::Over90Days => {
                self.over_90_days_minor = checked_add_i128(self.over_90_days_minor, amt)?;
                self.over_90_days_count = checked_inc_u64(self.over_90_days_count)?;
            }
        }
        self.total_minor = checked_add_i128(self.total_minor, amt)?;
        self.total_count = checked_inc_u64(self.total_count)?;
        Ok(())
    }

    fn finish(self) -> Result<AgingBucketSummary, OwnerReportError> {
        Ok(AgingBucketSummary {
            current_minor: i128_to_i64(self.current_minor)?,
            current_count: self.current_count,
            days_1_to_30_minor: i128_to_i64(self.days_1_to_30_minor)?,
            days_1_to_30_count: self.days_1_to_30_count,
            days_31_to_60_minor: i128_to_i64(self.days_31_to_60_minor)?,
            days_31_to_60_count: self.days_31_to_60_count,
            days_61_to_90_minor: i128_to_i64(self.days_61_to_90_minor)?,
            days_61_to_90_count: self.days_61_to_90_count,
            over_90_days_minor: i128_to_i64(self.over_90_days_minor)?,
            over_90_days_count: self.over_90_days_count,
            total_open_ar_minor: i128_to_i64(self.total_minor)?,
            total_open_ar_count: self.total_count,
        })
    }
}

/// Classifies `days_past_due = as_of_date_utc - due_or_issue_date_utc` into 5 aging buckets.
pub const fn classify_aging_bucket(days_past_due: i64) -> AgingBucket {
    if days_past_due <= 0 {
        AgingBucket::Current
    } else if days_past_due <= AGING_BUCKET_1_TO_30_MAX_DAYS {
        AgingBucket::Days1To30
    } else if days_past_due <= AGING_BUCKET_31_TO_60_MAX_DAYS {
        AgingBucket::Days31To60
    } else if days_past_due <= AGING_BUCKET_61_TO_90_MAX_DAYS {
        AgingBucket::Days61To90
    } else {
        AgingBucket::Over90Days
    }
}

fn process_open_invoices(
    as_of: IsoDate,
    scope: Option<[u8; UUID_LEN]>,
    invoices: &[ArOpenInvoiceInput],
) -> Result<(AgingBucketSummary, Vec<ArAgingInvoiceRow>, u64), OwnerReportError> {
    let mut accum = BucketAccum128::default();
    let mut open_rows = Vec::new();
    let mut review_count: u64 = 0;

    for inv in invoices {
        if inv.original_minor < 0 || inv.remaining_minor < 0 {
            return Err(OwnerReportError::NegativeAmount);
        }
        let due_date = IsoDate::parse(&inv.due_or_issue_date_utc)?;
        if !location_matches(scope, inv.location_id) {
            continue;
        }
        review_count = checked_inc_review(review_count, inv.needs_review)?;
        if !matches!(inv.status, ArInvoiceStatus::Open | ArInvoiceStatus::Partial)
            || inv.remaining_minor == 0
        {
            continue;
        }
        let days_past_due = as_of.signed_days_since(due_date)?;
        let bucket = classify_aging_bucket(days_past_due);
        accum.add(bucket, inv.remaining_minor)?;
        open_rows.push(ArAgingInvoiceRow {
            sale_event_id: inv.sale_event_id,
            customer_id: inv.customer_id,
            location_id: inv.location_id,
            due_or_issue_date_utc: inv.due_or_issue_date_utc.clone(),
            original_minor: inv.original_minor,
            remaining_minor: inv.remaining_minor,
            status: inv.status,
            days_past_due,
            bucket,
            needs_review: inv.needs_review,
        });
    }

    open_rows.sort_by_key(|row| row.sale_event_id);
    Ok((accum.finish()?, open_rows, review_count))
}

fn sum_customer_advances(
    scope: Option<[u8; UUID_LEN]>,
    advances: &[CustomerAdvanceBalanceInput],
) -> Result<(i64, u64), OwnerReportError> {
    let mut total: i128 = 0;
    let mut review_count: u64 = 0;
    for adv in advances {
        let in_scope = match scope {
            Some(expected) => adv.location_id == Some(expected),
            None => true,
        };
        if !in_scope {
            continue;
        }
        review_count = checked_inc_review(review_count, adv.needs_review)?;
        total = checked_add_i128(total, i128::from(adv.balance_minor))?;
    }
    Ok((i128_to_i64(total)?, review_count))
}

fn sum_ap_settlements(
    as_of: IsoDate,
    scope: Option<[u8; UUID_LEN]>,
    settlements: &[SupplierApSettlementInput],
) -> Result<(i64, i64, u64, u64), OwnerReportError> {
    let mut supplier_sum: i128 = 0;
    let mut consignment_sum: i128 = 0;
    let mut count: u64 = 0;
    let mut review_count: u64 = 0;

    for row in settlements {
        if row.amount_minor < 0 {
            return Err(OwnerReportError::NegativeAmount);
        }
        let date = IsoDate::parse(&row.business_date_utc)?;
        if date > as_of || !location_matches(scope, row.location_id) {
            continue;
        }
        review_count = checked_inc_review(review_count, row.needs_review)?;
        count = checked_inc_u64(count)?;
        match row.liability_kind {
            ApLiabilityKind::ApSupplier => {
                supplier_sum = checked_add_i128(supplier_sum, i128::from(row.amount_minor))?;
            }
            ApLiabilityKind::ApConsignment => {
                consignment_sum = checked_add_i128(consignment_sum, i128::from(row.amount_minor))?;
            }
        }
    }
    Ok((
        i128_to_i64(supplier_sum)?,
        i128_to_i64(consignment_sum)?,
        count,
        review_count,
    ))
}

fn aggregate_ar_ap_rollups(
    as_of: IsoDate,
    scope: Option<[u8; UUID_LEN]>,
    rows: &[AccountRollupInput],
) -> Result<(i64, i64, i64, i64), OwnerReportError> {
    let mut totals: BTreeMap<String, AccountTotals128> = BTreeMap::new();
    for row in rows {
        let date = validate_rollup_row(row)?;
        if date <= as_of && location_matches(scope, row.location_id) {
            add_rollup_to_map(&mut totals, row, None)?;
        }
    }
    let ar_bal = net_debit(&totals, ACCOUNT_AR_RECEIVABLE)?;
    let ap_sup = net_credit(&totals, ACCOUNT_AP_SUPPLIER)?;
    let ap_cons = net_credit(&totals, ACCOUNT_AP_CONSIGNMENT)?;
    let ap_total = checked_add_i128(ap_sup, ap_cons)?;
    Ok((
        i128_to_i64(ar_bal)?,
        i128_to_i64(ap_sup)?,
        i128_to_i64(ap_cons)?,
        i128_to_i64(ap_total)?,
    ))
}

/// Computes Report 3 (AR/AP Aging) purely from validated invoice, advance, AP, and rollup slices.
pub fn compute_ar_ap_aging(
    input: &ArApAgingInput<'_>,
) -> Result<ArApAgingReport, OwnerReportError> {
    let as_of = IsoDate::parse(input.as_of_date_utc)?;
    let scope = validate_location_scope(input.location_id)?;
    let _ = resolve_page_limit(input.limit)?;

    let (ar_buckets, open_rows, inv_reviews) =
        process_open_invoices(as_of, scope, input.open_invoices)?;
    let open_ar_page = paginate_sorted(open_rows, input.after_cursor.as_ref(), input.limit, |r| {
        ArAgingCursor {
            sale_event_id: r.sale_event_id,
        }
    })?;
    let (customer_advance_minor, adv_reviews) =
        sum_customer_advances(scope, input.customer_advance_balances)?;
    let (
        ap_supplier_settled_minor,
        ap_consignment_settled_minor,
        supplier_settlement_count,
        ap_reviews,
    ) = sum_ap_settlements(as_of, scope, input.supplier_ap_settlements)?;
    let (
        ar_ledger_balance_minor,
        ap_supplier_balance_minor,
        ap_consignment_balance_minor,
        total_ap_balance_minor,
    ) = aggregate_ar_ap_rollups(as_of, scope, input.rollup_rows)?;

    let needs_review_count = inv_reviews
        .checked_add(adv_reviews)
        .and_then(|v| v.checked_add(ap_reviews))
        .ok_or(OwnerReportError::AmountOverflow)?;

    Ok(ArApAgingReport {
        as_of_date_utc: input.as_of_date_utc.to_owned(),
        location_id: scope,
        ar_buckets,
        open_ar_page,
        ar_ledger_balance_minor,
        customer_advance_minor,
        ap_supplier_balance_minor,
        ap_consignment_balance_minor,
        total_ap_balance_minor,
        ap_supplier_settled_minor,
        ap_consignment_settled_minor,
        supplier_settlement_count,
        needs_review_count,
    })
}
