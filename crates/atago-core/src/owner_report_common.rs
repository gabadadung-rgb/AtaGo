//! Shared pure types, anti-DoS bounds, integer ISO-8601 calendar arithmetic, and fail-closed
//! `i128 -> i64` helpers for multi-branch Owner financial reports (RFC 12B-4 sections 2.1, 7.1,
//! and 7.2; ADR-0170 D6, D8, R4).
//!
//! Pure computation only: no SQL, no I/O, no system clock, no floating-point arithmetic.

use std::collections::BTreeMap;
use std::fmt;

use crate::constants::{
    LEGACY_UNSCOPED_LOCATION_ID, MICROS_PER_SEC, MINS_PER_HOUR, SECS_PER_MINUTE, UUID_LEN,
};
use crate::digital_payment_common::{
    ACCOUNT_CLEARING_DIGITAL_PAYMENT, ACCOUNT_CLEARING_EDC_CREDIT, ACCOUNT_CLEARING_EDC_DEBIT,
};

/// Maximum inclusive date span permitted per owner report request (RFC 12B-4 §7.1).
pub const MAX_REPORT_RANGE_DAYS: u32 = 366;
/// Default cursor page size for paginated owner report listings (RFC 12B-4 §7.1).
pub const DEFAULT_REPORT_PAGE_LIMIT: usize = 100;
/// Maximum cursor page size for paginated owner report listings (RFC 12B-4 §7.1).
pub const MAX_REPORT_PAGE_LIMIT: usize = 1_000;
/// Maximum distinct account codes permitted in a single tenant trial balance (RFC 12B-4 §7.1).
pub const MAX_TRIAL_BALANCE_ACCOUNTS: usize = 256;
/// Clearing settlement aging threshold in hours (strictly `> 48` hours triggers an alert).
pub const CLEARING_AGING_THRESHOLD_HOURS: u64 = 48;
/// Microseconds in one hour (`3_600_000_000` µs).
pub const MICROS_PER_HOUR: i64 = (MINS_PER_HOUR * SECS_PER_MINUTE * MICROS_PER_SEC) as i64;
/// Clearing settlement aging threshold in microseconds (`172_800_000_000` µs).
pub const CLEARING_AGING_THRESHOLD_MICROS: i64 =
    (CLEARING_AGING_THRESHOLD_HOURS * MINS_PER_HOUR * SECS_PER_MINUTE * MICROS_PER_SEC) as i64;

/// PPOB account codes introduced in RFC 12B-4 §2.1 (ADR-0170 R4).
pub const ACCOUNT_PPOB_DEPOSIT_BALANCE: &str = "PPOB_DEPOSIT_BALANCE";
pub const ACCOUNT_PPOB_SALES: &str = "PPOB_SALES";
pub const ACCOUNT_PPOB_BILLER_COST: &str = "PPOB_BILLER_COST";

const ISO_DATE_LEN: usize = 10;
const MIN_CALENDAR_YEAR: u32 = 1;
const MAX_CALENDAR_YEAR: u32 = 9_999;
const UNIX_EPOCH_CIVIL_SHIFT_DAYS: i64 = 719_468;
const DAYS_PER_400_YEAR_ERA: i64 = 146_097;
const YEARS_PER_ERA: i64 = 400;
const DAYS_PER_COMMON_YEAR: i64 = 365;

/// Structured errors for pure Owner report computations (ADR-0170 D8).
///
/// User-facing `Display` text is neutral, no-blame Indonesian and never includes sensitive
/// financial figures or tenant secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerReportError {
    /// Inclusive date span exceeds `MAX_REPORT_RANGE_DAYS` (`366` days).
    RangeTooLarge,
    /// Start date is chronologically after end date (`from_date_utc > to_date_utc`).
    InvalidDateRange,
    /// Page limit is outside `1..=MAX_REPORT_PAGE_LIMIT`.
    InvalidPageLimit,
    /// Distinct account count exceeds `MAX_TRIAL_BALANCE_ACCOUNTS` (`256`).
    TooManyAccounts,
    /// An `i128` accumulation or final `i64` conversion overflowed.
    AmountOverflow,
    /// Cumulative trial balance debits do not equal cumulative credits.
    LedgerImbalance,
    /// A date string is not a valid Gregorian `YYYY-MM-DD` date or a timestamp is negative.
    InvalidDate,
    /// A single-branch location filter used the all-zero UUID.
    InvalidLocationId,
    /// A non-negative report input field carried a negative value.
    NegativeAmount,
}

impl fmt::Display for OwnerReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RangeTooLarge => write!(
                f,
                "Rentang tanggal laporan melebihi batas maksimal 366 hari inklusif."
            ),
            Self::InvalidDateRange => write!(
                f,
                "Tanggal awal laporan tidak boleh lebih lambat daripada tanggal akhir."
            ),
            Self::InvalidPageLimit => write!(
                f,
                "Batas jumlah baris per halaman laporan harus berada antara 1 sampai 1000."
            ),
            Self::TooManyAccounts => write!(
                f,
                "Jumlah akun unik pada neraca saldo melebihi batas maksimal 256 akun."
            ),
            Self::AmountOverflow => write!(
                f,
                "Nilai perhitungan laporan melampaui batas angka aman yang dapat diproses."
            ),
            Self::LedgerImbalance => write!(
                f,
                "Total debit dan total kredit pada neraca saldo tidak seimbang."
            ),
            Self::InvalidDate => write!(
                f,
                "Format tanggal atau waktu laporan belum sesuai kalender UTC YYYY-MM-DD yang sah."
            ),
            Self::InvalidLocationId => write!(
                f,
                "Identitas cabang pada penyaring laporan tidak boleh bernilai kosong."
            ),
            Self::NegativeAmount => write!(
                f,
                "Data masukan laporan memuat nilai negatif pada bidang yang wajib bernilai nol atau lebih."
            ),
        }
    }
}

impl std::error::Error for OwnerReportError {}

/// Returns `true` when `year` is a Gregorian leap year.
pub const fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

const fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn parse_ascii_digits(slice: &str, expected_len: usize) -> Option<u32> {
    if slice.len() != expected_len || !slice.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    slice.parse::<u32>().ok()
}

const fn civil_days_since_unix_epoch(year: u32, month: u32, day: u32) -> i64 {
    let y_raw = year as i64;
    let m_raw = month as i64;
    let d_raw = day as i64;
    let adjusted_year = if m_raw <= 2 { y_raw - 1 } else { y_raw };
    let era = adjusted_year.div_euclid(YEARS_PER_ERA);
    let yoe = adjusted_year.rem_euclid(YEARS_PER_ERA);
    let adjusted_month = if m_raw > 2 { m_raw - 3 } else { m_raw + 9 };
    let doy = (153 * adjusted_month + 2) / 5 + d_raw - 1;
    let doe = yoe * DAYS_PER_COMMON_YEAR + yoe / 4 - yoe / 100 + doy;
    era * DAYS_PER_400_YEAR_ERA + doe - UNIX_EPOCH_CIVIL_SHIFT_DAYS
}

/// Validated Gregorian ISO-8601 date (`YYYY-MM-DD`) backed by integer days since `1970-01-01`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct IsoDate {
    pub year: u32,
    pub month: u32,
    pub day: u32,
    days_since_unix_epoch: i64,
}

impl IsoDate {
    /// Parses and validates a strict `YYYY-MM-DD` Gregorian calendar date.
    pub fn parse(raw: &str) -> Result<Self, OwnerReportError> {
        let bytes = raw.as_bytes();
        if bytes.len() != ISO_DATE_LEN || bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-')
        {
            return Err(OwnerReportError::InvalidDate);
        }
        let year = raw
            .get(0..4)
            .and_then(|s| parse_ascii_digits(s, 4))
            .ok_or(OwnerReportError::InvalidDate)?;
        let month = raw
            .get(5..7)
            .and_then(|s| parse_ascii_digits(s, 2))
            .ok_or(OwnerReportError::InvalidDate)?;
        let day = raw
            .get(8..10)
            .and_then(|s| parse_ascii_digits(s, 2))
            .ok_or(OwnerReportError::InvalidDate)?;
        let max_day = days_in_month(year, month);
        if !(MIN_CALENDAR_YEAR..=MAX_CALENDAR_YEAR).contains(&year)
            || max_day == 0
            || !(1..=max_day).contains(&day)
        {
            return Err(OwnerReportError::InvalidDate);
        }
        let days_since_unix_epoch = civil_days_since_unix_epoch(year, month, day);
        Ok(Self {
            year,
            month,
            day,
            days_since_unix_epoch,
        })
    }

    /// Returns signed whole days relative to `1970-01-01`.
    pub const fn days_since_unix_epoch(self) -> i64 {
        self.days_since_unix_epoch
    }

    /// Returns signed whole days `self - earlier` using checked `i64` arithmetic.
    pub fn signed_days_since(self, earlier: Self) -> Result<i64, OwnerReportError> {
        self.days_since_unix_epoch
            .checked_sub(earlier.days_since_unix_epoch)
            .ok_or(OwnerReportError::AmountOverflow)
    }

    /// Returns the inclusive number of calendar days between `from` and `to`.
    pub fn days_between_inclusive(from: Self, to: Self) -> Result<u32, OwnerReportError> {
        if from > to {
            return Err(OwnerReportError::InvalidDateRange);
        }
        let diff = to
            .days_since_unix_epoch
            .checked_sub(from.days_since_unix_epoch)
            .ok_or(OwnerReportError::RangeTooLarge)?;
        let inclusive = diff.checked_add(1).ok_or(OwnerReportError::RangeTooLarge)?;
        u32::try_from(inclusive).map_err(|_| OwnerReportError::RangeTooLarge)
    }
}

/// Validated inclusive UTC date range (`from <= to` and `inclusive_days <= MAX_REPORT_RANGE_DAYS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportDateRange {
    pub from: IsoDate,
    pub to: IsoDate,
    pub inclusive_days: u32,
}

impl ReportDateRange {
    /// Parses and validates an inclusive UTC report range bounded by `MAX_REPORT_RANGE_DAYS`.
    pub fn parse(from_date_utc: &str, to_date_utc: &str) -> Result<Self, OwnerReportError> {
        let from = IsoDate::parse(from_date_utc)?;
        let to = IsoDate::parse(to_date_utc)?;
        let inclusive_days = IsoDate::days_between_inclusive(from, to)?;
        if inclusive_days > MAX_REPORT_RANGE_DAYS {
            return Err(OwnerReportError::RangeTooLarge);
        }
        Ok(Self {
            from,
            to,
            inclusive_days,
        })
    }

    /// Returns `true` if `date` falls inside `[self.from, self.to]` inclusively.
    pub fn contains(self, date: IsoDate) -> bool {
        date >= self.from && date <= self.to
    }
}

/// One row from `atago.daily_account_rollups` passed into pure report engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountRollupInput {
    pub location_id: [u8; UUID_LEN],
    pub business_date_utc: String,
    pub account_code: String,
    pub debit_minor: i64,
    pub credit_minor: i64,
    pub entry_count: i64,
}

/// One cost allocation row from `atago.sale_stock_allocations` (erratum E-143).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaleCogsAllocationInput {
    pub location_id: [u8; UUID_LEN],
    pub business_date_utc: String,
    pub cost_minor: i64,
    pub is_active: bool,
    pub needs_review: bool,
}

/// One returned-line cost row from `atago.sales_return_lines` (erratum E-143).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReturnCogsRestockInput {
    pub location_id: [u8; UUID_LEN],
    pub business_date_utc: String,
    pub cost_minor: i64,
    pub restocked: bool,
    pub needs_review: bool,
}

/// Overflow-safe `i128` accumulated totals for a single account code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AccountTotals128 {
    pub debit_minor: i128,
    pub credit_minor: i128,
    pub entry_count: i128,
}

/// Generic deterministic keyset cursor page (RFC 12B-4 §7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorPage<T, K> {
    pub items: Vec<T>,
    pub next_cursor: Option<K>,
    pub has_more: bool,
    pub total_matching: u64,
}

/// Validates a pagination page size within `1..=MAX_REPORT_PAGE_LIMIT`.
pub fn validate_page_limit(limit: usize) -> Result<usize, OwnerReportError> {
    if (1..=MAX_REPORT_PAGE_LIMIT).contains(&limit) {
        Ok(limit)
    } else {
        Err(OwnerReportError::InvalidPageLimit)
    }
}

/// Resolves an optional page limit (`None` => `DEFAULT_REPORT_PAGE_LIMIT`) and validates bounds.
pub fn resolve_page_limit(limit: Option<usize>) -> Result<usize, OwnerReportError> {
    validate_page_limit(limit.unwrap_or(DEFAULT_REPORT_PAGE_LIMIT))
}

/// Applies deterministic keyset cursor pagination (`key > after_cursor`) over items already
/// sorted by primary key `K`.
pub fn paginate_sorted<T, K, F>(
    sorted_items: Vec<T>,
    after_cursor: Option<&K>,
    limit: Option<usize>,
    key_of: F,
) -> Result<CursorPage<T, K>, OwnerReportError>
where
    K: Ord + Clone,
    F: Fn(&T) -> K,
{
    let page_limit = resolve_page_limit(limit)?;
    let total_matching =
        u64::try_from(sorted_items.len()).map_err(|_| OwnerReportError::AmountOverflow)?;
    let mut page_items = Vec::new();
    let mut has_more = false;
    for item in sorted_items {
        if let Some(cursor) = after_cursor {
            if key_of(&item) <= *cursor {
                continue;
            }
        }
        if page_items.len() < page_limit {
            page_items.push(item);
        } else {
            has_more = true;
            break;
        }
    }
    let next_cursor = if has_more {
        page_items.last().map(&key_of)
    } else {
        None
    };
    Ok(CursorPage {
        items: page_items,
        next_cursor,
        has_more,
        total_matching,
    })
}

pub(crate) fn is_monitored_clearing_account(account_code: &str) -> bool {
    matches!(
        account_code,
        ACCOUNT_CLEARING_DIGITAL_PAYMENT | ACCOUNT_CLEARING_EDC_DEBIT | ACCOUNT_CLEARING_EDC_CREDIT
    )
}

pub(crate) fn checked_inc_u64(value: u64) -> Result<u64, OwnerReportError> {
    value.checked_add(1).ok_or(OwnerReportError::AmountOverflow)
}

/// Validates an optional branch filter: `None` means tenant-wide consolidation; `Some(loc)`
/// rejects the all-zero UUID.
pub fn validate_location_scope(
    location_id: Option<[u8; UUID_LEN]>,
) -> Result<Option<[u8; UUID_LEN]>, OwnerReportError> {
    if let Some(id) = location_id {
        if id == LEGACY_UNSCOPED_LOCATION_ID {
            return Err(OwnerReportError::InvalidLocationId);
        }
    }
    Ok(location_id)
}

/// Returns `true` when `row_location_id` matches the requested branch scope.
pub fn location_matches(scope: Option<[u8; UUID_LEN]>, row_location_id: [u8; UUID_LEN]) -> bool {
    match scope {
        Some(expected) => row_location_id == expected,
        None => true,
    }
}

/// Overflow-checked addition in `i128`.
pub fn checked_add_i128(lhs: i128, rhs: i128) -> Result<i128, OwnerReportError> {
    lhs.checked_add(rhs).ok_or(OwnerReportError::AmountOverflow)
}

/// Overflow-checked subtraction in `i128`.
pub fn checked_sub_i128(lhs: i128, rhs: i128) -> Result<i128, OwnerReportError> {
    lhs.checked_sub(rhs).ok_or(OwnerReportError::AmountOverflow)
}

/// Fail-closed conversion from `i128` to `i64`.
pub fn i128_to_i64(value: i128) -> Result<i64, OwnerReportError> {
    i64::try_from(value).map_err(|_| OwnerReportError::AmountOverflow)
}

/// Computes `debit_minor - credit_minor` for `account_code` (`0` when absent).
pub fn net_debit(
    totals: &BTreeMap<String, AccountTotals128>,
    account_code: &str,
) -> Result<i128, OwnerReportError> {
    match totals.get(account_code) {
        Some(acc) => checked_sub_i128(acc.debit_minor, acc.credit_minor),
        None => Ok(0),
    }
}

/// Computes `credit_minor - debit_minor` for `account_code` (`0` when absent).
pub fn net_credit(
    totals: &BTreeMap<String, AccountTotals128>,
    account_code: &str,
) -> Result<i128, OwnerReportError> {
    match totals.get(account_code) {
        Some(acc) => checked_sub_i128(acc.credit_minor, acc.debit_minor),
        None => Ok(0),
    }
}

pub(crate) fn checked_inc_review(count: u64, flagged: bool) -> Result<u64, OwnerReportError> {
    if flagged {
        count.checked_add(1).ok_or(OwnerReportError::AmountOverflow)
    } else {
        Ok(count)
    }
}

pub(crate) fn validate_rollup_row(row: &AccountRollupInput) -> Result<IsoDate, OwnerReportError> {
    if row.debit_minor < 0 || row.credit_minor < 0 || row.entry_count < 0 {
        return Err(OwnerReportError::NegativeAmount);
    }
    IsoDate::parse(&row.business_date_utc)
}

pub(crate) fn add_rollup_to_map(
    totals: &mut BTreeMap<String, AccountTotals128>,
    row: &AccountRollupInput,
    max_accounts: Option<usize>,
) -> Result<(), OwnerReportError> {
    if let Some(acc) = totals.get_mut(&row.account_code) {
        acc.debit_minor = checked_add_i128(acc.debit_minor, i128::from(row.debit_minor))?;
        acc.credit_minor = checked_add_i128(acc.credit_minor, i128::from(row.credit_minor))?;
        acc.entry_count = checked_add_i128(acc.entry_count, i128::from(row.entry_count))?;
        return Ok(());
    }
    if let Some(limit) = max_accounts {
        if totals.len() >= limit {
            return Err(OwnerReportError::TooManyAccounts);
        }
    }
    totals.insert(
        row.account_code.clone(),
        AccountTotals128 {
            debit_minor: i128::from(row.debit_minor),
            credit_minor: i128::from(row.credit_minor),
            entry_count: i128::from(row.entry_count),
        },
    );
    Ok(())
}

pub(crate) fn compute_merchandise_cogs<F>(
    scope: Option<[u8; UUID_LEN]>,
    date_matches: F,
    sale_allocs: &[SaleCogsAllocationInput],
    return_restocks: &[ReturnCogsRestockInput],
) -> Result<(i128, u64), OwnerReportError>
where
    F: Fn(IsoDate) -> bool,
{
    let mut sale_cost: i128 = 0;
    let mut review_count: u64 = 0;
    for row in sale_allocs {
        if row.cost_minor < 0 {
            return Err(OwnerReportError::NegativeAmount);
        }
        let date = IsoDate::parse(&row.business_date_utc)?;
        if !date_matches(date) || !location_matches(scope, row.location_id) {
            continue;
        }
        review_count = checked_inc_review(review_count, row.needs_review)?;
        if row.is_active {
            sale_cost = checked_add_i128(sale_cost, i128::from(row.cost_minor))?;
        }
    }
    let mut return_cost: i128 = 0;
    for row in return_restocks {
        if row.cost_minor < 0 {
            return Err(OwnerReportError::NegativeAmount);
        }
        let date = IsoDate::parse(&row.business_date_utc)?;
        if !date_matches(date) || !location_matches(scope, row.location_id) {
            continue;
        }
        review_count = checked_inc_review(review_count, row.needs_review)?;
        if row.restocked {
            return_cost = checked_add_i128(return_cost, i128::from(row.cost_minor))?;
        }
    }
    let cogs = checked_sub_i128(sale_cost, return_cost)?;
    Ok((cogs, review_count))
}
