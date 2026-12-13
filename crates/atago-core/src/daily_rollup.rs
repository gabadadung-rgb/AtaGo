//! Pure UTC business date derivation, location scope policy (ADR-0168 D6 & D7-B1),
//! and overflow-checked accumulator for `atago.daily_account_rollups`.

use std::collections::BTreeMap;

use crate::checkpoint_12b1a::EpochCheckpointMasterRow;
use crate::checkpoint_12b3_rows::{daily_account_rollup_master_row, DailyAccountRollupRow};
use crate::constants::{
    HOURS_PER_DAY, LEGACY_UNSCOPED_LOCATION_ID, MICROS_PER_SEC, MINS_PER_HOUR, SECS_PER_MINUTE,
    UUID_LEN,
};
use crate::error::DomainError;
use crate::journal_rows::{JournalRow, JournalSide};

const MICROS_PER_DAY: i64 =
    (HOURS_PER_DAY * MINS_PER_HOUR * SECS_PER_MINUTE * MICROS_PER_SEC) as i64;
const UNIX_EPOCH_CIVIL_SHIFT_DAYS: i64 = 719_468;
const DAYS_PER_400_YEAR_ERA: i64 = 146_097;
const MIN_ISO_YEAR: i64 = 1970;
const MAX_ISO_YEAR: i64 = 9999;
const ISO_DATE_LEN: usize = 10;

/// Location scope policy for `atago.daily_account_rollups` (ADR-0168 D7-B1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollupLocationScope {
    /// Modern 12B-1/12B-2/12B-3 journaled events: non-nil `location_id` is mandatory (fail-closed).
    StrictBranch([u8; UUID_LEN]),
    /// Legacy POS-M1 schema-1 sales/reversals and generic journal events without `location_id`.
    LegacyUnscoped,
}

/// Resolves the rollup location UUID under ADR-0168 D7-B1.
pub fn resolve_rollup_location(scope: RollupLocationScope) -> Result<[u8; UUID_LEN], DomainError> {
    match scope {
        RollupLocationScope::StrictBranch(id) => {
            if id == LEGACY_UNSCOPED_LOCATION_ID {
                return Err(DomainError::InvalidPosPayload);
            }
            Ok(id)
        }
        RollupLocationScope::LegacyUnscoped => Ok(LEGACY_UNSCOPED_LOCATION_ID),
    }
}

/// Converts a non-negative Unix UTC timestamp in microseconds to `YYYY-MM-DD` (ADR-0168 D6).
pub fn utc_business_date_from_micros(occurred_at_us: i64) -> Result<String, DomainError> {
    if occurred_at_us < 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    let days = occurred_at_us / MICROS_PER_DAY;
    let z = days
        .checked_add(UNIX_EPOCH_CIVIL_SHIFT_DAYS)
        .ok_or(DomainError::InvalidPosPayload)?;
    let era = z.div_euclid(DAYS_PER_400_YEAR_ERA);
    let doe = z.rem_euclid(DAYS_PER_400_YEAR_ERA);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe
        .checked_add(era.checked_mul(400).ok_or(DomainError::InvalidPosPayload)?)
        .ok_or(DomainError::InvalidPosPayload)?;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    if !(MIN_ISO_YEAR..=MAX_ISO_YEAR).contains(&year) {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(format!("{year:04}-{month:02}-{day:02}"))
}

fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Validates an ISO-8601 calendar date string (`YYYY-MM-DD`).
pub fn validate_iso_date(raw: &str) -> Result<(), DomainError> {
    let bytes = raw.as_bytes();
    if bytes.len() != ISO_DATE_LEN || bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return Err(DomainError::MalformedCbor);
    }
    let year = raw
        .get(0..4)
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or(DomainError::MalformedCbor)?;
    let month = raw
        .get(5..7)
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or(DomainError::MalformedCbor)?;
    let day = raw
        .get(8..10)
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or(DomainError::MalformedCbor)?;
    let max_day = days_in_month(year, month);
    if year < 1 || max_day == 0 || day < 1 || day > max_day {
        return Err(DomainError::MalformedCbor);
    }
    Ok(())
}

/// Composite primary key of `atago.daily_account_rollups` (within one tenant).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DailyRollupKey {
    pub location_id: [u8; UUID_LEN],
    pub business_date_utc: String,
    pub account_code: String,
}

/// Aggregated non-negative totals of one `(location_id, business_date_utc, account_code)` bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DailyRollupTotals {
    pub debit_minor: i64,
    pub credit_minor: i64,
    pub entry_count: i64,
}

/// Pure, overflow-checked accumulator for daily account rollups (used in tests, simulator, auditor).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DailyRollupAccumulator {
    buckets: BTreeMap<DailyRollupKey, DailyRollupTotals>,
}

impl DailyRollupAccumulator {
    /// Creates an empty daily rollup accumulator.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the accumulated buckets in deterministic `BTreeMap` order.
    pub fn buckets(&self) -> &BTreeMap<DailyRollupKey, DailyRollupTotals> {
        &self.buckets
    }

    /// Applies one event's journal rows atomically (no partial mutation on validation or overflow).
    pub fn apply_journal_rows(
        &mut self,
        scope: RollupLocationScope,
        occurred_at_us: i64,
        rows: &[JournalRow],
    ) -> Result<(), DomainError> {
        let location_id = resolve_rollup_location(scope)?;
        let business_date_utc = utc_business_date_from_micros(occurred_at_us)?;
        let mut staged: BTreeMap<DailyRollupKey, DailyRollupTotals> = BTreeMap::new();

        for row in rows {
            if row.account_code.trim().is_empty() || row.amount_minor <= 0 {
                return Err(DomainError::InvalidPosPayload);
            }
            let key = DailyRollupKey {
                location_id,
                business_date_utc: business_date_utc.clone(),
                account_code: row.account_code.clone(),
            };
            let current = match staged.get(&key) {
                Some(v) => *v,
                None => self.buckets.get(&key).copied().unwrap_or_default(),
            };
            let updated = add_entry(current, row.side, row.amount_minor)?;
            staged.insert(key, updated);
        }

        for (key, totals) in staged {
            self.buckets.insert(key, totals);
        }
        Ok(())
    }

    /// Verifies that cumulative debits across all buckets equal cumulative credits.
    pub fn verify_balanced(&self) -> Result<(), DomainError> {
        let mut total_debit = 0u128;
        let mut total_credit = 0u128;
        for totals in self.buckets.values() {
            let debit =
                u128::try_from(totals.debit_minor).map_err(|_| DomainError::MalformedCbor)?;
            let credit =
                u128::try_from(totals.credit_minor).map_err(|_| DomainError::MalformedCbor)?;
            total_debit = total_debit
                .checked_add(debit)
                .ok_or(DomainError::CborLengthOverflow)?;
            total_credit = total_credit
                .checked_add(credit)
                .ok_or(DomainError::CborLengthOverflow)?;
        }
        if total_debit != total_credit {
            return Err(DomainError::InvalidPosPayload);
        }
        Ok(())
    }

    /// Encodes all buckets into canonical V6 checkpoint master rows.
    pub fn to_master_rows(&self) -> Result<Vec<EpochCheckpointMasterRow>, DomainError> {
        let mut out = Vec::with_capacity(self.buckets.len());
        for (key, totals) in &self.buckets {
            let debit_minor =
                u64::try_from(totals.debit_minor).map_err(|_| DomainError::MalformedCbor)?;
            let credit_minor =
                u64::try_from(totals.credit_minor).map_err(|_| DomainError::MalformedCbor)?;
            let entry_count =
                u64::try_from(totals.entry_count).map_err(|_| DomainError::MalformedCbor)?;
            out.push(daily_account_rollup_master_row(&DailyAccountRollupRow {
                location_id: key.location_id,
                business_date_utc: &key.business_date_utc,
                account_code: &key.account_code,
                debit_minor,
                credit_minor,
                entry_count,
            })?);
        }
        Ok(out)
    }
}

fn add_entry(
    mut totals: DailyRollupTotals,
    side: JournalSide,
    amount_minor: i64,
) -> Result<DailyRollupTotals, DomainError> {
    match side {
        JournalSide::Debit => {
            totals.debit_minor = totals
                .debit_minor
                .checked_add(amount_minor)
                .ok_or(DomainError::InvalidPosPayload)?;
        }
        JournalSide::Credit => {
            totals.credit_minor = totals
                .credit_minor
                .checked_add(amount_minor)
                .ok_or(DomainError::InvalidPosPayload)?;
        }
    }
    totals.entry_count = totals
        .entry_count
        .checked_add(1)
        .ok_or(DomainError::InvalidPosPayload)?;
    Ok(totals)
}
