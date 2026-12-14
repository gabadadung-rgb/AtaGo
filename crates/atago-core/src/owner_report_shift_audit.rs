//! Pure computation engine for Owner Report 5: Cashier Shift Audit & EDC Settlement Slip
//! Reconciliation with deterministic keyset cursor pagination and explicit disclosure of
//! `SPEC-12B2-002..004` known boundaries (RFC 12B-4 sections 7.1 and 7.2 item 5; ADR-0170 D6, D8).

use std::collections::BTreeMap;

use crate::constants::UUID_LEN;
use crate::digital_payment_common::ClearingChannel;
use crate::owner_report_common::{
    checked_add_i128, checked_inc_review, checked_inc_u64, checked_sub_i128, i128_to_i64,
    is_monitored_clearing_account, location_matches, paginate_sorted, resolve_page_limit,
    validate_location_scope, CursorPage, IsoDate, OwnerReportError, ReportDateRange,
    CLEARING_AGING_THRESHOLD_MICROS, MICROS_PER_HOUR,
};
use crate::owner_report_trial_balance::{AgedClearingAlert, UnsettledClearingInput};

/// Explicit disclosure entry for a known Fase 12B-2 boundary (`docs/spec-todo.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShiftAuditKnownLimitation {
    pub spec_id: &'static str,
    pub summary_id: &'static str,
}

/// Mandatory known-limitation disclosures attached to every Shift Audit report (`SPEC-12B2-002..004`).
pub const SHIFT_AUDIT_KNOWN_LIMITATIONS: &[ShiftAuditKnownLimitation] = &[
    ShiftAuditKnownLimitation {
        spec_id: "SPEC-12B2-002",
        summary_id: "Pemeriksaan shift pada tutup harian belum menyaring identitas cabang (location_id); shift cabang lain yang berstatus CLOSED dapat ikut memengaruhi penanda needs_review.",
    },
    ShiftAuditKnownLimitation {
        spec_id: "SPEC-12B2-003",
        summary_id: "Shift cabang pada tanggal yang sama yang tidak dicantumkan pada dokumen tutup harian belum terdeteksi otomatis, dan penjualan setelah tutup harian belum diblokir.",
    },
    ShiftAuditKnownLimitation {
        spec_id: "SPEC-12B2-004",
        summary_id: "Nilai expected_cash_minor pada penutupan shift merupakan klaim dari klien yang diperiksa konsistensi hitungannya dan belum dicocokkan langsung dengan buku besar.",
    },
];

/// Status of a row from `atago.cashier_shifts` (`0037`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShiftAuditStatus {
    Open,
    Closed,
}

/// Physical cash variance direction recorded at `shift_close` (`E-095`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShiftVarianceDirection {
    None,
    Over,
    Short,
}

/// Primary-key cursor for paginated shift audit details (`shift_id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ShiftAuditCursor {
    pub shift_id: [u8; UUID_LEN],
}

/// One shift row from `atago.cashier_shifts` (`0037`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CashierShiftAuditInput {
    pub shift_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub business_date_utc: String,
    pub status: ShiftAuditStatus,
    pub opening_cash_minor: Option<i64>,
    pub expected_cash_minor: Option<i64>,
    pub counted_cash_minor: Option<i64>,
    pub variance_direction: Option<ShiftVarianceDirection>,
    pub variance_minor: Option<i64>,
    pub total_payout_minor: i64,
    pub needs_review: bool,
}

/// One treasury movement row from `atago.treasury_movements` (`0037`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreasuryMovementAuditInput {
    pub event_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub business_date_utc: String,
    pub event_type: String,
    pub debit_account: String,
    pub credit_account: String,
    pub amount_minor: i64,
}

/// One daily close row from `atago.daily_closes` (`0037`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DailyCloseAuditInput {
    pub location_id: [u8; UUID_LEN],
    pub business_date_utc: String,
    pub closed_shift_ids: Vec<[u8; UUID_LEN]>,
    pub total_net_sales_minor: i64,
    pub needs_review: bool,
}

/// One non-cash payment leg summary attached to a cashier shift.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShiftNonCashLegInput {
    pub shift_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub business_date_utc: String,
    pub clearing_channel: ClearingChannel,
    pub amount_minor: i64,
    pub transaction_count: u64,
}

/// Pure inputs for Report 5 (Cashier Shift Audit & EDC Reconciliation).
#[derive(Debug, Clone)]
pub struct ShiftAuditInput<'a> {
    pub from_date_utc: &'a str,
    pub to_date_utc: &'a str,
    pub as_of_micros: i64,
    pub location_id: Option<[u8; UUID_LEN]>,
    pub after_cursor: Option<ShiftAuditCursor>,
    pub limit: Option<usize>,
    pub cashier_shifts: &'a [CashierShiftAuditInput],
    pub treasury_movements: &'a [TreasuryMovementAuditInput],
    pub daily_closes: &'a [DailyCloseAuditInput],
    pub non_cash_legs: &'a [ShiftNonCashLegInput],
    pub unsettled_clearing_items: &'a [UnsettledClearingInput],
}

/// Aggregated non-cash total for one payment channel, ordered by ASCII `clearing_channel.as_code()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonCashChannelRecap {
    pub clearing_channel: ClearingChannel,
    pub total_minor: i64,
    pub transaction_count: u64,
}

/// Summary of one `atago.daily_closes` record within scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DailyCloseAuditSummary {
    pub location_id: [u8; UUID_LEN],
    pub business_date_utc: String,
    pub closed_shift_count: u64,
    pub total_net_sales_minor: i64,
    pub needs_review: bool,
}

/// One paginated shift audit detail row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShiftAuditRow {
    pub shift_id: [u8; UUID_LEN],
    pub location_id: [u8; UUID_LEN],
    pub business_date_utc: String,
    pub status: ShiftAuditStatus,
    pub opening_cash_minor: Option<i64>,
    pub expected_cash_minor: Option<i64>,
    pub counted_cash_minor: Option<i64>,
    pub variance_direction: Option<ShiftVarianceDirection>,
    pub variance_minor: Option<i64>,
    pub signed_variance_minor: i64,
    pub total_payout_minor: i64,
    pub daily_close_included: bool,
    pub daily_close_needs_review: bool,
    pub non_cash_by_channel: Vec<NonCashChannelRecap>,
    pub needs_review: bool,
}

/// Computed Owner Report 5: Cashier Shift Audit & EDC Reconciliation (RFC 12B-4 §7.2 item 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShiftAuditReport {
    pub from_date_utc: String,
    pub to_date_utc: String,
    pub location_id: Option<[u8; UUID_LEN]>,
    pub total_shifts: u64,
    pub open_shift_count: u64,
    pub closed_shift_count: u64,
    pub total_opening_cash_minor: i64,
    pub total_expected_cash_minor: i64,
    pub total_counted_cash_minor: i64,
    pub total_payout_minor: i64,
    pub total_over_variance_minor: i64,
    pub total_short_variance_minor: i64,
    pub net_cash_variance_minor: i64,
    pub treasury_movement_count: u64,
    pub treasury_movement_total_minor: i64,
    pub daily_closes: Vec<DailyCloseAuditSummary>,
    pub total_non_cash_minor: i64,
    pub non_cash_by_channel: Vec<NonCashChannelRecap>,
    pub shifts_page: CursorPage<ShiftAuditRow, ShiftAuditCursor>,
    pub aged_clearing_alerts: Vec<AgedClearingAlert>,
    pub needs_review_count: u64,
    pub known_limitations: &'static [ShiftAuditKnownLimitation],
}

type ChannelAccumMap = BTreeMap<&'static str, (ClearingChannel, i128, u64)>;

struct DailyClosesAggregation {
    summaries: Vec<DailyCloseAuditSummary>,
    shift_close_flags: BTreeMap<[u8; UUID_LEN], bool>,
    review_count: u64,
}

struct NonCashLegsAggregation {
    total_minor: i64,
    report_recap: Vec<NonCashChannelRecap>,
    per_shift: BTreeMap<[u8; UUID_LEN], ChannelAccumMap>,
}

#[derive(Default)]
struct ShiftTotalsAccum128 {
    total_shifts: u64,
    open_shifts: u64,
    closed_shifts: u64,
    opening_cash: i128,
    expected_cash: i128,
    counted_cash: i128,
    payout: i128,
    over_variance: i128,
    short_variance: i128,
    review_count: u64,
}

impl ShiftTotalsAccum128 {
    fn accumulate(
        &mut self,
        sh: &CashierShiftAuditInput,
        over: i128,
        short: i128,
    ) -> Result<(), OwnerReportError> {
        self.total_shifts = checked_inc_u64(self.total_shifts)?;
        match sh.status {
            ShiftAuditStatus::Open => self.open_shifts = checked_inc_u64(self.open_shifts)?,
            ShiftAuditStatus::Closed => self.closed_shifts = checked_inc_u64(self.closed_shifts)?,
        }
        self.opening_cash = checked_add_i128(
            self.opening_cash,
            i128::from(sh.opening_cash_minor.unwrap_or(0)),
        )?;
        self.expected_cash = checked_add_i128(
            self.expected_cash,
            i128::from(sh.expected_cash_minor.unwrap_or(0)),
        )?;
        self.counted_cash = checked_add_i128(
            self.counted_cash,
            i128::from(sh.counted_cash_minor.unwrap_or(0)),
        )?;
        self.payout = checked_add_i128(self.payout, i128::from(sh.total_payout_minor))?;
        self.over_variance = checked_add_i128(self.over_variance, over)?;
        self.short_variance = checked_add_i128(self.short_variance, short)?;
        self.review_count = checked_inc_review(self.review_count, sh.needs_review)?;
        Ok(())
    }
}

fn validate_opt_non_negative(value: Option<i64>) -> Result<(), OwnerReportError> {
    if let Some(v) = value {
        if v < 0 {
            return Err(OwnerReportError::NegativeAmount);
        }
    }
    Ok(())
}

fn validate_shift_amounts(sh: &CashierShiftAuditInput) -> Result<(), OwnerReportError> {
    validate_opt_non_negative(sh.opening_cash_minor)?;
    validate_opt_non_negative(sh.expected_cash_minor)?;
    validate_opt_non_negative(sh.counted_cash_minor)?;
    validate_opt_non_negative(sh.variance_minor)?;
    if sh.total_payout_minor < 0 {
        return Err(OwnerReportError::NegativeAmount);
    }
    Ok(())
}

fn add_channel_accum(
    map: &mut ChannelAccumMap,
    channel: ClearingChannel,
    amount_minor: i64,
    tx_count: u64,
) -> Result<(), OwnerReportError> {
    let key = channel.as_code();
    if let Some((_, sum, count)) = map.get_mut(key) {
        *sum = checked_add_i128(*sum, i128::from(amount_minor))?;
        *count = count
            .checked_add(tx_count)
            .ok_or(OwnerReportError::AmountOverflow)?;
    } else {
        map.insert(key, (channel, i128::from(amount_minor), tx_count));
    }
    Ok(())
}

fn finalize_channel_recap(
    map: ChannelAccumMap,
) -> Result<Vec<NonCashChannelRecap>, OwnerReportError> {
    let mut out = Vec::with_capacity(map.len());
    for (_, (clearing_channel, sum, transaction_count)) in map {
        out.push(NonCashChannelRecap {
            clearing_channel,
            total_minor: i128_to_i64(sum)?,
            transaction_count,
        });
    }
    Ok(out)
}

fn aggregate_daily_closes(
    range: ReportDateRange,
    scope: Option<[u8; UUID_LEN]>,
    rows: &[DailyCloseAuditInput],
) -> Result<DailyClosesAggregation, OwnerReportError> {
    let mut summaries = Vec::new();
    let mut shift_close_flags: BTreeMap<[u8; UUID_LEN], bool> = BTreeMap::new();
    let mut review_count: u64 = 0;

    for row in rows {
        if row.total_net_sales_minor < 0 {
            return Err(OwnerReportError::NegativeAmount);
        }
        let date = IsoDate::parse(&row.business_date_utc)?;
        if !range.contains(date) || !location_matches(scope, row.location_id) {
            continue;
        }
        review_count = checked_inc_review(review_count, row.needs_review)?;
        for shift_id in &row.closed_shift_ids {
            let entry = shift_close_flags.entry(*shift_id).or_insert(false);
            *entry = *entry || row.needs_review;
        }
        let closed_shift_count = u64::try_from(row.closed_shift_ids.len())
            .map_err(|_| OwnerReportError::AmountOverflow)?;
        summaries.push(DailyCloseAuditSummary {
            location_id: row.location_id,
            business_date_utc: row.business_date_utc.clone(),
            closed_shift_count,
            total_net_sales_minor: row.total_net_sales_minor,
            needs_review: row.needs_review,
        });
    }

    summaries.sort_by(|a, b| {
        a.business_date_utc
            .cmp(&b.business_date_utc)
            .then_with(|| a.location_id.cmp(&b.location_id))
            .then_with(|| a.total_net_sales_minor.cmp(&b.total_net_sales_minor))
            .then_with(|| a.closed_shift_count.cmp(&b.closed_shift_count))
            .then_with(|| a.needs_review.cmp(&b.needs_review))
    });
    Ok(DailyClosesAggregation {
        summaries,
        shift_close_flags,
        review_count,
    })
}

fn aggregate_non_cash_legs(
    range: ReportDateRange,
    scope: Option<[u8; UUID_LEN]>,
    legs: &[ShiftNonCashLegInput],
) -> Result<NonCashLegsAggregation, OwnerReportError> {
    let mut report_map = ChannelAccumMap::new();
    let mut per_shift: BTreeMap<[u8; UUID_LEN], ChannelAccumMap> = BTreeMap::new();
    let mut total_minor: i128 = 0;

    for leg in legs {
        if leg.amount_minor < 0 {
            return Err(OwnerReportError::NegativeAmount);
        }
        let date = IsoDate::parse(&leg.business_date_utc)?;
        if !range.contains(date) || !location_matches(scope, leg.location_id) {
            continue;
        }
        total_minor = checked_add_i128(total_minor, i128::from(leg.amount_minor))?;
        add_channel_accum(
            &mut report_map,
            leg.clearing_channel,
            leg.amount_minor,
            leg.transaction_count,
        )?;
        let shift_map = per_shift.entry(leg.shift_id).or_default();
        add_channel_accum(
            shift_map,
            leg.clearing_channel,
            leg.amount_minor,
            leg.transaction_count,
        )?;
    }
    Ok(NonCashLegsAggregation {
        total_minor: i128_to_i64(total_minor)?,
        report_recap: finalize_channel_recap(report_map)?,
        per_shift,
    })
}

fn sum_treasury_movements(
    range: ReportDateRange,
    scope: Option<[u8; UUID_LEN]>,
    rows: &[TreasuryMovementAuditInput],
) -> Result<(u64, i64), OwnerReportError> {
    let mut count: u64 = 0;
    let mut total: i128 = 0;
    for row in rows {
        if row.amount_minor < 0 {
            return Err(OwnerReportError::NegativeAmount);
        }
        let date = IsoDate::parse(&row.business_date_utc)?;
        if !range.contains(date) || !location_matches(scope, row.location_id) {
            continue;
        }
        count = checked_inc_u64(count)?;
        total = checked_add_i128(total, i128::from(row.amount_minor))?;
    }
    Ok((count, i128_to_i64(total)?))
}

fn compute_shift_variance(
    direction: Option<ShiftVarianceDirection>,
    variance_minor: Option<i64>,
) -> Result<(i128, i128, i64), OwnerReportError> {
    let amount = variance_minor.unwrap_or(0);
    match direction {
        Some(ShiftVarianceDirection::Over) => Ok((i128::from(amount), 0, amount)),
        Some(ShiftVarianceDirection::Short) => {
            let neg = checked_sub_i128(0, i128::from(amount))?;
            Ok((0, i128::from(amount), i128_to_i64(neg)?))
        }
        Some(ShiftVarianceDirection::None) | None => Ok((0, 0, 0)),
    }
}

fn process_shifts(
    range: ReportDateRange,
    scope: Option<[u8; UUID_LEN]>,
    shifts: &[CashierShiftAuditInput],
    shift_close_flags: &BTreeMap<[u8; UUID_LEN], bool>,
    mut per_shift_non_cash: BTreeMap<[u8; UUID_LEN], ChannelAccumMap>,
) -> Result<(ShiftTotalsAccum128, Vec<ShiftAuditRow>), OwnerReportError> {
    let mut totals = ShiftTotalsAccum128::default();
    let mut rows = Vec::new();

    for sh in shifts {
        validate_shift_amounts(sh)?;
        let date = IsoDate::parse(&sh.business_date_utc)?;
        if !range.contains(date) || !location_matches(scope, sh.location_id) {
            continue;
        }
        let (over, short, signed_variance_minor) =
            compute_shift_variance(sh.variance_direction, sh.variance_minor)?;
        totals.accumulate(sh, over, short)?;

        let (daily_close_included, daily_close_needs_review) =
            match shift_close_flags.get(&sh.shift_id) {
                Some(flagged) => (true, *flagged),
                None => (false, false),
            };
        let non_cash_by_channel = match per_shift_non_cash.remove(&sh.shift_id) {
            Some(map) => finalize_channel_recap(map)?,
            None => Vec::new(),
        };
        rows.push(ShiftAuditRow {
            shift_id: sh.shift_id,
            location_id: sh.location_id,
            business_date_utc: sh.business_date_utc.clone(),
            status: sh.status,
            opening_cash_minor: sh.opening_cash_minor,
            expected_cash_minor: sh.expected_cash_minor,
            counted_cash_minor: sh.counted_cash_minor,
            variance_direction: sh.variance_direction,
            variance_minor: sh.variance_minor,
            signed_variance_minor,
            total_payout_minor: sh.total_payout_minor,
            daily_close_included,
            daily_close_needs_review,
            non_cash_by_channel,
            needs_review: sh.needs_review,
        });
    }

    rows.sort_by_key(|row| row.shift_id);
    Ok((totals, rows))
}

fn evaluate_shift_aged_clearing(
    as_of_micros: i64,
    scope: Option<[u8; UUID_LEN]>,
    items: &[UnsettledClearingInput],
) -> Result<Vec<AgedClearingAlert>, OwnerReportError> {
    let threshold = i128::from(CLEARING_AGING_THRESHOLD_MICROS);
    let mut alerts = Vec::new();
    for item in items {
        if item.amount_minor < 0 {
            return Err(OwnerReportError::NegativeAmount);
        }
        if item.occurred_at_us < 0 {
            return Err(OwnerReportError::InvalidDate);
        }
        if !location_matches(scope, item.location_id)
            || !is_monitored_clearing_account(&item.account_code)
            || item.amount_minor == 0
        {
            continue;
        }
        let age = checked_sub_i128(i128::from(as_of_micros), i128::from(item.occurred_at_us))?;
        if age > threshold {
            let age_micros = i128_to_i64(age)?;
            let age_hours = age_micros / MICROS_PER_HOUR;
            alerts.push(AgedClearingAlert {
                location_id: item.location_id,
                account_code: item.account_code.clone(),
                external_ref: item.external_ref.clone(),
                amount_minor: item.amount_minor,
                occurred_at_us: item.occurred_at_us,
                age_micros,
                age_hours,
            });
        }
    }
    alerts.sort_by(|a, b| {
        a.account_code
            .cmp(&b.account_code)
            .then_with(|| a.location_id.cmp(&b.location_id))
            .then_with(|| a.occurred_at_us.cmp(&b.occurred_at_us))
            .then_with(|| a.external_ref.cmp(&b.external_ref))
            .then_with(|| a.amount_minor.cmp(&b.amount_minor))
    });
    Ok(alerts)
}

/// Computes Report 5 (Cashier Shift Audit & EDC Settlement Slip Reconciliation) purely from inputs.
pub fn compute_shift_audit(
    input: &ShiftAuditInput<'_>,
) -> Result<ShiftAuditReport, OwnerReportError> {
    let range = ReportDateRange::parse(input.from_date_utc, input.to_date_utc)?;
    if input.as_of_micros < 0 {
        return Err(OwnerReportError::InvalidDate);
    }
    let scope = validate_location_scope(input.location_id)?;
    let _ = resolve_page_limit(input.limit)?;

    let closes = aggregate_daily_closes(range, scope, input.daily_closes)?;
    let non_cash = aggregate_non_cash_legs(range, scope, input.non_cash_legs)?;
    let (treasury_movement_count, treasury_movement_total_minor) =
        sum_treasury_movements(range, scope, input.treasury_movements)?;
    let (totals, shift_rows) = process_shifts(
        range,
        scope,
        input.cashier_shifts,
        &closes.shift_close_flags,
        non_cash.per_shift,
    )?;
    let shifts_page = paginate_sorted(
        shift_rows,
        input.after_cursor.as_ref(),
        input.limit,
        |row| ShiftAuditCursor {
            shift_id: row.shift_id,
        },
    )?;
    let aged_clearing_alerts =
        evaluate_shift_aged_clearing(input.as_of_micros, scope, input.unsettled_clearing_items)?;
    let net_cash_variance = checked_sub_i128(totals.over_variance, totals.short_variance)?;
    let needs_review_count = totals
        .review_count
        .checked_add(closes.review_count)
        .ok_or(OwnerReportError::AmountOverflow)?;

    Ok(ShiftAuditReport {
        from_date_utc: input.from_date_utc.to_owned(),
        to_date_utc: input.to_date_utc.to_owned(),
        location_id: scope,
        total_shifts: totals.total_shifts,
        open_shift_count: totals.open_shifts,
        closed_shift_count: totals.closed_shifts,
        total_opening_cash_minor: i128_to_i64(totals.opening_cash)?,
        total_expected_cash_minor: i128_to_i64(totals.expected_cash)?,
        total_counted_cash_minor: i128_to_i64(totals.counted_cash)?,
        total_payout_minor: i128_to_i64(totals.payout)?,
        total_over_variance_minor: i128_to_i64(totals.over_variance)?,
        total_short_variance_minor: i128_to_i64(totals.short_variance)?,
        net_cash_variance_minor: i128_to_i64(net_cash_variance)?,
        treasury_movement_count,
        treasury_movement_total_minor,
        daily_closes: closes.summaries,
        total_non_cash_minor: non_cash.total_minor,
        non_cash_by_channel: non_cash.report_recap,
        shifts_page,
        aged_clearing_alerts,
        needs_review_count,
        known_limitations: SHIFT_AUDIT_KNOWN_LIMITATIONS,
    })
}
