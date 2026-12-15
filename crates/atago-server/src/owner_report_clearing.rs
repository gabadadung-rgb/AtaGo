//! Deterministic unsettled clearing matcher (`E-248`) and shared DB loader for Owner Reports 2
//! (Trial Balance) and 5 (Cashier Shift Audit & EDC Settlement Reconciliation).
//!
//! Matching runs strictly per `(location_id, account_code)` across the three monitored clearing
//! accounts (`CLEARING_DIGITAL_PAYMENT`, `CLEARING_EDC_DEBIT`, `CLEARING_EDC_CREDIT`):
//! 1. Exact non-empty trimmed `external_ref` match first (oldest matching leg first).
//! 2. Residual settlement credit allocated FIFO across the oldest remaining active legs; any
//!    over-settlement cleanly floors remaining leg balances at zero.
//!
//! Reversed sales are excluded before matching.

use std::collections::BTreeMap;

use atago_core::constants::UUID_LEN;
use atago_core::digital_payment_common::{
    ClearingChannel, ACCOUNT_CLEARING_DIGITAL_PAYMENT, ACCOUNT_CLEARING_EDC_CREDIT,
    ACCOUNT_CLEARING_EDC_DEBIT, MODE_CLEARING_SETTLEMENT,
};
use atago_core::owner_report_common::{IsoDate, OwnerReportError};
use atago_core::owner_report_trial_balance::UnsettledClearingInput;

use crate::api_error::ServerError;
use crate::owner_report_session::{
    col, run_budgeted_query, uuid_column, RowBudget, VerifiedOwnerReadTx,
};

/// Microseconds in one 24-hour UTC day (`86_400_000_000` us).
pub(crate) const MICROS_PER_UTC_DAY: i64 = 86_400_000_000;

/// SQL expression computing UTC calendar day from `occurred_at_us` via integer day arithmetic.
pub(crate) const UTC_DAY_EXPR_SQL: &str =
    "(DATE '1970-01-01' + (occurred_at_us / 86400000000)::int)";

type BucketKey = ([u8; UUID_LEN], String);

/// Active clearing leg loaded from `atago.sale_payment_legs` (`status = 'ACTIVE'`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveClearingLeg {
    pub sale_event_id: [u8; UUID_LEN],
    pub leg_no: i32,
    pub location_id: [u8; UUID_LEN],
    pub account_code: String,
    pub external_ref: String,
    pub amount_minor: i64,
    pub occurred_at_us: i64,
}

/// Clearing settlement credit loaded from `atago.digital_payment_settlements`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClearingSettlementCredit {
    pub event_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub account_code: String,
    pub external_ref: String,
    pub gross_minor: i64,
    pub occurred_at_us: i64,
}

#[derive(Debug, Clone)]
struct WorkingLeg {
    sale_event_id: [u8; UUID_LEN],
    leg_no: i32,
    external_ref: String,
    occurred_at_us: i64,
    remaining_minor: i64,
}

#[derive(Debug, Clone)]
struct WorkingSettlement {
    event_id: [u8; UUID_LEN],
    external_ref: String,
    occurred_at_us: i64,
    remaining_minor: i64,
}

/// Returns `true` when `account_code` is one of the three monitored clearing accounts.
pub fn is_monitored_clearing_account(account_code: &str) -> bool {
    matches!(
        account_code,
        ACCOUNT_CLEARING_DIGITAL_PAYMENT | ACCOUNT_CLEARING_EDC_DEBIT | ACCOUNT_CLEARING_EDC_CREDIT
    )
}

/// Computes the inclusive end-of-day UTC microsecond timestamp (`23:59:59.999999`) for `date`.
pub fn end_of_utc_day_micros(date: IsoDate) -> Result<i64, ServerError> {
    let days = date.days_since_unix_epoch();
    if days < 0 {
        return Err(ServerError::OwnerReportRejected(
            OwnerReportError::InvalidDate,
        ));
    }
    let next_day = days.checked_add(1).ok_or(ServerError::OwnerReportRejected(
        OwnerReportError::AmountOverflow,
    ))?;
    let next_day_us =
        next_day
            .checked_mul(MICROS_PER_UTC_DAY)
            .ok_or(ServerError::OwnerReportRejected(
                OwnerReportError::AmountOverflow,
            ))?;
    next_day_us
        .checked_sub(1)
        .ok_or(ServerError::OwnerReportRejected(
            OwnerReportError::AmountOverflow,
        ))
}

pub(crate) fn parse_leg_active_status(raw: &str) -> Result<bool, ServerError> {
    match raw {
        "ACTIVE" => Ok(true),
        "REVERSED" => Ok(false),
        _ => Err(ServerError::InvalidDatabaseValue),
    }
}

fn group_legs(
    legs: &[ActiveClearingLeg],
) -> Result<BTreeMap<BucketKey, Vec<WorkingLeg>>, ServerError> {
    let mut map: BTreeMap<BucketKey, Vec<WorkingLeg>> = BTreeMap::new();
    for leg in legs {
        if leg.amount_minor < 0 || leg.occurred_at_us < 0 {
            return Err(ServerError::InvalidDatabaseValue);
        }
        if !is_monitored_clearing_account(&leg.account_code) || leg.amount_minor == 0 {
            continue;
        }
        let key = (leg.location_id, leg.account_code.clone());
        map.entry(key).or_default().push(WorkingLeg {
            sale_event_id: leg.sale_event_id,
            leg_no: leg.leg_no,
            external_ref: leg.external_ref.clone(),
            occurred_at_us: leg.occurred_at_us,
            remaining_minor: leg.amount_minor,
        });
    }
    Ok(map)
}

fn group_settlements(
    settlements: &[ClearingSettlementCredit],
) -> Result<BTreeMap<BucketKey, Vec<WorkingSettlement>>, ServerError> {
    let mut map: BTreeMap<BucketKey, Vec<WorkingSettlement>> = BTreeMap::new();
    for s in settlements {
        if s.gross_minor < 0 || s.occurred_at_us < 0 {
            return Err(ServerError::InvalidDatabaseValue);
        }
        if !is_monitored_clearing_account(&s.account_code) || s.gross_minor == 0 {
            continue;
        }
        let key = (s.location_id, s.account_code.clone());
        map.entry(key).or_default().push(WorkingSettlement {
            event_id: s.event_id,
            external_ref: s.external_ref.clone(),
            occurred_at_us: s.occurred_at_us,
            remaining_minor: s.gross_minor,
        });
    }
    Ok(map)
}

fn apply_exact_ref_pass(
    legs: &mut [WorkingLeg],
    settlements: &mut [WorkingSettlement],
) -> Result<(), ServerError> {
    for settle in settlements.iter_mut() {
        let ref_key = settle.external_ref.trim();
        if ref_key.is_empty() || settle.remaining_minor == 0 {
            continue;
        }
        for leg in legs.iter_mut() {
            if settle.remaining_minor == 0 {
                break;
            }
            if leg.remaining_minor == 0 || leg.external_ref.trim() != ref_key {
                continue;
            }
            let take = settle.remaining_minor.min(leg.remaining_minor);
            leg.remaining_minor = leg
                .remaining_minor
                .checked_sub(take)
                .ok_or(ServerError::InvalidDatabaseValue)?;
            settle.remaining_minor = settle
                .remaining_minor
                .checked_sub(take)
                .ok_or(ServerError::InvalidDatabaseValue)?;
        }
    }
    Ok(())
}

fn apply_fifo_residual_pass(
    legs: &mut [WorkingLeg],
    settlements: &[WorkingSettlement],
) -> Result<(), ServerError> {
    let mut pool: i128 = 0;
    for settle in settlements {
        pool = pool
            .checked_add(i128::from(settle.remaining_minor))
            .ok_or(ServerError::InvalidDatabaseValue)?;
    }
    for leg in legs.iter_mut() {
        if pool == 0 {
            break;
        }
        if leg.remaining_minor == 0 {
            continue;
        }
        let leg_rem = i128::from(leg.remaining_minor);
        let take = pool.min(leg_rem);
        let next_rem = leg_rem
            .checked_sub(take)
            .ok_or(ServerError::InvalidDatabaseValue)?;
        leg.remaining_minor =
            i64::try_from(next_rem).map_err(|_| ServerError::InvalidDatabaseValue)?;
        pool = pool
            .checked_sub(take)
            .ok_or(ServerError::InvalidDatabaseValue)?;
    }
    Ok(())
}

/// Computes remaining unsettled clearing legs per `(location_id, account_code)` (`E-248`).
pub fn compute_unsettled_clearing_items(
    legs: &[ActiveClearingLeg],
    settlements: &[ClearingSettlementCredit],
) -> Result<Vec<UnsettledClearingInput>, ServerError> {
    let leg_buckets = group_legs(legs)?;
    let mut settle_buckets = group_settlements(settlements)?;
    let mut out = Vec::new();

    for ((location_id, account_code), mut bucket_legs) in leg_buckets {
        bucket_legs.sort_by(|a, b| {
            a.occurred_at_us
                .cmp(&b.occurred_at_us)
                .then_with(|| a.sale_event_id.cmp(&b.sale_event_id))
                .then_with(|| a.leg_no.cmp(&b.leg_no))
        });
        let mut bucket_settlements = settle_buckets
            .remove(&(location_id, account_code.clone()))
            .unwrap_or_default();
        bucket_settlements.sort_by(|a, b| {
            a.occurred_at_us
                .cmp(&b.occurred_at_us)
                .then_with(|| a.event_id.cmp(&b.event_id))
        });

        apply_exact_ref_pass(&mut bucket_legs, &mut bucket_settlements)?;
        apply_fifo_residual_pass(&mut bucket_legs, &bucket_settlements)?;

        for leg in bucket_legs {
            if leg.remaining_minor > 0 {
                out.push(UnsettledClearingInput {
                    location_id,
                    account_code: account_code.clone(),
                    external_ref: leg.external_ref,
                    amount_minor: leg.remaining_minor,
                    occurred_at_us: leg.occurred_at_us,
                });
            }
        }
    }

    out.sort_by(|a, b| {
        a.account_code
            .cmp(&b.account_code)
            .then_with(|| a.location_id.cmp(&b.location_id))
            .then_with(|| a.occurred_at_us.cmp(&b.occurred_at_us))
            .then_with(|| a.external_ref.cmp(&b.external_ref))
            .then_with(|| a.amount_minor.cmp(&b.amount_minor))
    });
    Ok(out)
}

fn load_active_clearing_legs(
    tx: &mut VerifiedOwnerReadTx<'_>,
    budget: &mut RowBudget,
    max_occurred_at_us: i64,
    scope: &Option<String>,
) -> Result<Vec<ActiveClearingLeg>, ServerError> {
    let sql = "SELECT uuid_send(sale_event_id), leg_no, uuid_send(location_id), account_code, \
                      external_ref, amount_minor, occurred_at_us \
               FROM atago.sale_payment_legs \
               WHERE status = 'ACTIVE' \
                 AND account_code IN ($1, $2, $3) \
                 AND occurred_at_us <= $4 \
                 AND ($5::text IS NULL OR location_id = $5::text::uuid) \
               ORDER BY occurred_at_us, sale_event_id, leg_no \
               LIMIT $6";
    let limit = budget.query_limit()?;
    let rows = run_budgeted_query(
        tx,
        budget,
        sql,
        &[
            &ACCOUNT_CLEARING_DIGITAL_PAYMENT,
            &ACCOUNT_CLEARING_EDC_DEBIT,
            &ACCOUNT_CLEARING_EDC_CREDIT,
            &max_occurred_at_us,
            scope,
            &limit,
        ],
    )?;
    rows.iter()
        .map(|r| {
            Ok(ActiveClearingLeg {
                sale_event_id: uuid_column(r, 0)?,
                leg_no: col(r, 1)?,
                location_id: uuid_column(r, 2)?,
                account_code: col(r, 3)?,
                external_ref: col(r, 4)?,
                amount_minor: col(r, 5)?,
                occurred_at_us: col(r, 6)?,
            })
        })
        .collect()
}

fn load_clearing_settlements(
    tx: &mut VerifiedOwnerReadTx<'_>,
    budget: &mut RowBudget,
    max_occurred_at_us: i64,
    scope: &Option<String>,
) -> Result<Vec<ClearingSettlementCredit>, ServerError> {
    let sql = "SELECT uuid_send(event_id), uuid_send(location_id), clearing_channel, \
                      external_ref, gross_minor, occurred_at_us \
               FROM atago.digital_payment_settlements \
               WHERE settlement_mode = $1 \
                 AND occurred_at_us <= $2 \
                 AND ($3::text IS NULL OR location_id = $3::text::uuid) \
               ORDER BY occurred_at_us, event_id \
               LIMIT $4";
    let limit = budget.query_limit()?;
    let rows = run_budgeted_query(
        tx,
        budget,
        sql,
        &[
            &MODE_CLEARING_SETTLEMENT,
            &max_occurred_at_us,
            scope,
            &limit,
        ],
    )?;
    rows.iter()
        .map(|r| {
            let channel_raw: String = col(r, 2)?;
            let channel = ClearingChannel::parse_code(&channel_raw)
                .map_err(|_| ServerError::InvalidDatabaseValue)?;
            let account_code = channel
                .clearing_account_code()
                .ok_or(ServerError::InvalidDatabaseValue)?;
            Ok(ClearingSettlementCredit {
                event_id: uuid_column(r, 0)?,
                location_id: uuid_column(r, 1)?,
                account_code: account_code.to_owned(),
                external_ref: col(r, 3)?,
                gross_minor: col(r, 4)?,
                occurred_at_us: col(r, 5)?,
            })
        })
        .collect()
}

/// Loads active clearing legs and `CLEARING_SETTLEMENT` credits under `budget` and matches them
/// into unsettled clearing items ready for `compute_trial_balance` and `compute_shift_audit`.
pub(crate) fn load_unsettled_clearing_items(
    tx: &mut VerifiedOwnerReadTx<'_>,
    budget: &mut RowBudget,
    max_occurred_at_us: i64,
    scope: &Option<String>,
) -> Result<Vec<UnsettledClearingInput>, ServerError> {
    let legs = load_active_clearing_legs(tx, budget, max_occurred_at_us, scope)?;
    let settlements = load_clearing_settlements(tx, budget, max_occurred_at_us, scope)?;
    compute_unsettled_clearing_items(&legs, &settlements)
}
