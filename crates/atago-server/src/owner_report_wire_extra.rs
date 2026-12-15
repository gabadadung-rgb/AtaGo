//! Deterministic CBOR wire encoding and decoding for Owner Reports 1 (Income Statement),
//! 2 (Trial Balance), and 5 (Cashier Shift Audit & EDC Reconciliation)
//! (Fase 12B-4 gamma 1b; E-106, E-247, E-248, E-261).
//!
//! Uses only the frozen `atago_core::cbor` subset (unsigned integers, bytes, text, maps, lists)
//! with `MAX_OWNER_REPORT_WIRE_PAGE_LIMIT = 256` (Option C1) so every reply round-trips cleanly
//! through `decode_deterministic`.

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::UUID_LEN;
use atago_core::owner_report_common::{OwnerReportError, ReportDateRange};
use atago_core::owner_report_income::{IncomeStatementReport, MdrChannelBreakdown};
use atago_core::owner_report_shift_audit::{
    DailyCloseAuditSummary, NonCashChannelRecap, ShiftAuditCursor, ShiftAuditKnownLimitation,
    ShiftAuditReport, ShiftAuditRow, ShiftAuditStatus, ShiftVarianceDirection,
};
use atago_core::owner_report_trial_balance::{
    AgedClearingAlert, TrialBalanceAccountRow, TrialBalanceReport,
};

use crate::api_error::ServerError;
use crate::owner_report_shift_audit_loader::ShiftAuditExtras;
use crate::owner_report_wire::{
    bool_u64, expect_closed_map, expect_root_v1, lookup, optional_location_scope,
    optional_wire_limit, parse_iso_date_field, push_signed, require_uuid16, u64_nonneg, MapEntries,
    KEY_AFTER_CURSOR, KEY_AS_OF_DATE_UTC, KEY_HAS_MORE, KEY_ITEMS, KEY_LIMIT, KEY_LOCATION_ID,
    KEY_NEEDS_REVIEW, KEY_NEEDS_REVIEW_COUNT, KEY_NEXT_CURSOR, KEY_SCHEMA, KEY_STATUS,
    KEY_TOTAL_MATCHING, MAX_OWNER_REPORT_WIRE_PAGE_LIMIT,
};
use crate::wire_cbor::{KEY_SERVER_NOW_MICROS, WIRE_SCHEMA_V1};

const KEY_FROM_DATE_UTC: &str = "from_date_utc";
const KEY_TO_DATE_UTC: &str = "to_date_utc";
const KEY_SHIFT_ID: &str = "shift_id";
const KEY_BUSINESS_DATE_UTC: &str = "business_date_utc";
const KEY_CLEARING_CHANNEL: &str = "clearing_channel";
const KEY_ACCOUNT_CODE: &str = "account_code";
const KEY_EXTERNAL_REF: &str = "external_ref";
const KEY_AMOUNT_MINOR: &str = "amount_minor";
const KEY_OCCURRED_AT_US: &str = "occurred_at_us";
const KEY_AGE_MICROS: &str = "age_micros";
const KEY_AGE_HOURS: &str = "age_hours";
const KEY_AGED_CLEARING_ALERTS: &str = "aged_clearing_alerts";

const ALLOWED_INCOME_REQ_KEYS: [&str; 4] = [
    KEY_SCHEMA,
    KEY_FROM_DATE_UTC,
    KEY_TO_DATE_UTC,
    KEY_LOCATION_ID,
];

const ALLOWED_TRIAL_BALANCE_REQ_KEYS: [&str; 3] = [KEY_SCHEMA, KEY_AS_OF_DATE_UTC, KEY_LOCATION_ID];

const ALLOWED_SHIFT_AUDIT_REQ_KEYS: [&str; 6] = [
    KEY_SCHEMA,
    KEY_FROM_DATE_UTC,
    KEY_TO_DATE_UTC,
    KEY_LOCATION_ID,
    KEY_AFTER_CURSOR,
    KEY_LIMIT,
];

const ALLOWED_SHIFT_CURSOR_KEYS: [&str; 1] = [KEY_SHIFT_ID];

/// Decoded request for `POST /v1/owner/reports/income-statement`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomeStatementRequest {
    pub from_date_utc: String,
    pub to_date_utc: String,
    pub location_id: Option<[u8; UUID_LEN]>,
}

/// Decoded request for `POST /v1/owner/reports/trial-balance`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrialBalanceRequest {
    pub as_of_date_utc: String,
    pub location_id: Option<[u8; UUID_LEN]>,
}

/// Decoded request for `POST /v1/owner/reports/shift-audit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShiftAuditRequest {
    pub from_date_utc: String,
    pub to_date_utc: String,
    pub location_id: Option<[u8; UUID_LEN]>,
    pub after_cursor: Option<ShiftAuditCursor>,
    pub limit: Option<usize>,
}

fn decode_shift_cursor(entries: MapEntries<'_>) -> Result<Option<ShiftAuditCursor>, ServerError> {
    let Some(val) = lookup(entries, KEY_AFTER_CURSOR) else {
        return Ok(None);
    };
    let cur = expect_closed_map(val, &ALLOWED_SHIFT_CURSOR_KEYS)?;
    Ok(Some(ShiftAuditCursor {
        shift_id: require_uuid16(cur, KEY_SHIFT_ID)?,
    }))
}

/// Decodes deterministic CBOR body for `POST /v1/owner/reports/income-statement`.
pub fn decode_income_statement_request(
    bytes: &[u8],
) -> Result<IncomeStatementRequest, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = expect_root_v1(&root, &ALLOWED_INCOME_REQ_KEYS)?;
    let from_date_utc = parse_iso_date_field(entries, KEY_FROM_DATE_UTC)?;
    let to_date_utc = parse_iso_date_field(entries, KEY_TO_DATE_UTC)?;
    ReportDateRange::parse(&from_date_utc, &to_date_utc)
        .map_err(ServerError::OwnerReportRejected)?;
    Ok(IncomeStatementRequest {
        from_date_utc,
        to_date_utc,
        location_id: optional_location_scope(entries)?,
    })
}

/// Decodes deterministic CBOR body for `POST /v1/owner/reports/trial-balance`.
pub fn decode_trial_balance_request(bytes: &[u8]) -> Result<TrialBalanceRequest, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = expect_root_v1(&root, &ALLOWED_TRIAL_BALANCE_REQ_KEYS)?;
    Ok(TrialBalanceRequest {
        as_of_date_utc: parse_iso_date_field(entries, KEY_AS_OF_DATE_UTC)?,
        location_id: optional_location_scope(entries)?,
    })
}

/// Decodes deterministic CBOR body for `POST /v1/owner/reports/shift-audit`.
pub fn decode_shift_audit_request(bytes: &[u8]) -> Result<ShiftAuditRequest, ServerError> {
    let root = decode_deterministic(bytes).map_err(|_| ServerError::MalformedWirePayload)?;
    let entries = expect_root_v1(&root, &ALLOWED_SHIFT_AUDIT_REQ_KEYS)?;
    let from_date_utc = parse_iso_date_field(entries, KEY_FROM_DATE_UTC)?;
    let to_date_utc = parse_iso_date_field(entries, KEY_TO_DATE_UTC)?;
    ReportDateRange::parse(&from_date_utc, &to_date_utc)
        .map_err(ServerError::OwnerReportRejected)?;
    Ok(ShiftAuditRequest {
        from_date_utc,
        to_date_utc,
        location_id: optional_location_scope(entries)?,
        after_cursor: decode_shift_cursor(entries)?,
        limit: optional_wire_limit(entries)?,
    })
}

fn mdr_channel_cbor(
    row: &MdrChannelBreakdown,
) -> Result<Vec<(&'static str, CborValue<'static>)>, ServerError> {
    let fee = u64_nonneg(row.mdr_fee_minor)?;
    Ok(vec![
        (
            KEY_CLEARING_CHANNEL,
            CborValue::Text(row.clearing_channel.as_code()),
        ),
        ("mdr_fee_minor", CborValue::Uint(fee)),
        ("settlement_count", CborValue::Uint(row.settlement_count)),
    ])
}

fn push_income_signed_fields<'a>(
    entries: &mut Vec<(&'a str, CborValue<'a>)>,
    r: &IncomeStatementReport,
) {
    push_signed(
        entries,
        "gross_sales_minor_abs",
        "gross_sales_minor_negative",
        r.gross_sales_minor,
    );
    push_signed(
        entries,
        "sales_deductions_minor_abs",
        "sales_deductions_minor_negative",
        r.sales_deductions_minor,
    );
    push_signed(
        entries,
        "net_merchandise_revenue_minor_abs",
        "net_merchandise_revenue_minor_negative",
        r.net_merchandise_revenue_minor,
    );
    push_signed(
        entries,
        "net_ppob_revenue_minor_abs",
        "net_ppob_revenue_minor_negative",
        r.net_ppob_revenue_minor,
    );
    push_signed(
        entries,
        "other_operating_income_minor_abs",
        "other_operating_income_minor_negative",
        r.other_operating_income_minor,
    );
    push_signed(
        entries,
        "total_net_revenue_minor_abs",
        "total_net_revenue_minor_negative",
        r.total_net_revenue_minor,
    );
    push_signed(
        entries,
        "merchandise_cogs_minor_abs",
        "merchandise_cogs_minor_negative",
        r.merchandise_cogs_minor,
    );
    push_signed(
        entries,
        "ppob_biller_cost_minor_abs",
        "ppob_biller_cost_minor_negative",
        r.ppob_biller_cost_minor,
    );
    push_signed(
        entries,
        "gross_profit_minor_abs",
        "gross_profit_minor_negative",
        r.gross_profit_minor,
    );
    push_signed(
        entries,
        "mdr_gateway_fee_minor_abs",
        "mdr_gateway_fee_minor_negative",
        r.mdr_gateway_fee_minor,
    );
    push_signed(
        entries,
        "operating_expenses_minor_abs",
        "operating_expenses_minor_negative",
        r.operating_expenses_minor,
    );
    push_signed(
        entries,
        "net_profit_minor_abs",
        "net_profit_minor_negative",
        r.net_profit_minor,
    );
}

/// Encodes `IncomeStatementReport` (Report 1) into deterministic CBOR bytes.
pub fn encode_income_statement_reply(
    report: &IncomeStatementReport,
    server_now_micros: i64,
) -> Result<Vec<u8>, ServerError> {
    let now = u64_nonneg(server_now_micros)?;
    if report.mdr_by_channel.len() > MAX_OWNER_REPORT_WIRE_PAGE_LIMIT {
        return Err(ServerError::ReportSourceTooLarge {
            max: MAX_OWNER_REPORT_WIRE_PAGE_LIMIT,
        });
    }
    let mdr_rows = report
        .mdr_by_channel
        .iter()
        .map(mdr_channel_cbor)
        .collect::<Result<Vec<_>, _>>()?;
    let mut entries = vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_SERVER_NOW_MICROS, CborValue::Uint(now)),
        (KEY_FROM_DATE_UTC, CborValue::Text(&report.from_date_utc)),
        (KEY_TO_DATE_UTC, CborValue::Text(&report.to_date_utc)),
        ("mdr_by_channel", CborValue::MapList(mdr_rows)),
        (
            KEY_NEEDS_REVIEW_COUNT,
            CborValue::Uint(report.needs_review_count),
        ),
    ];
    if let Some(loc) = report.location_id.as_ref() {
        entries.push((KEY_LOCATION_ID, CborValue::Bytes(loc)));
    }
    push_income_signed_fields(&mut entries, report);
    encode(&CborValue::Map(entries)).map_err(|_| ServerError::InternalServerError)
}

fn trial_balance_account_cbor<'a>(
    row: &'a TrialBalanceAccountRow,
) -> Result<Vec<(&'a str, CborValue<'a>)>, ServerError> {
    Ok(vec![
        (KEY_ACCOUNT_CODE, CborValue::Text(&row.account_code)),
        ("debit_minor", CborValue::Uint(u64_nonneg(row.debit_minor)?)),
        (
            "credit_minor",
            CborValue::Uint(u64_nonneg(row.credit_minor)?),
        ),
        (
            "net_debit_minor",
            CborValue::Uint(u64_nonneg(row.net_debit_minor)?),
        ),
        (
            "net_credit_minor",
            CborValue::Uint(u64_nonneg(row.net_credit_minor)?),
        ),
        ("entry_count", CborValue::Uint(u64_nonneg(row.entry_count)?)),
    ])
}

fn aged_clearing_alerts_cbor<'a>(
    alerts: &'a [AgedClearingAlert],
) -> Result<CborValue<'a>, ServerError> {
    if alerts.len() > MAX_OWNER_REPORT_WIRE_PAGE_LIMIT {
        return Err(ServerError::ReportSourceTooLarge {
            max: MAX_OWNER_REPORT_WIRE_PAGE_LIMIT,
        });
    }
    let mut out = Vec::with_capacity(alerts.len());
    for a in alerts {
        out.push(vec![
            (KEY_LOCATION_ID, CborValue::Bytes(&a.location_id)),
            (KEY_ACCOUNT_CODE, CborValue::Text(&a.account_code)),
            (KEY_EXTERNAL_REF, CborValue::Text(&a.external_ref)),
            (
                KEY_AMOUNT_MINOR,
                CborValue::Uint(u64_nonneg(a.amount_minor)?),
            ),
            (
                KEY_OCCURRED_AT_US,
                CborValue::Uint(u64_nonneg(a.occurred_at_us)?),
            ),
            (KEY_AGE_MICROS, CborValue::Uint(u64_nonneg(a.age_micros)?)),
            (KEY_AGE_HOURS, CborValue::Uint(u64_nonneg(a.age_hours)?)),
        ]);
    }
    Ok(CborValue::MapList(out))
}

/// Encodes `TrialBalanceReport` (Report 2) into deterministic CBOR bytes.
pub fn encode_trial_balance_reply(
    report: &TrialBalanceReport,
    server_now_micros: i64,
) -> Result<Vec<u8>, ServerError> {
    let now = u64_nonneg(server_now_micros)?;
    if report.accounts.len() > MAX_OWNER_REPORT_WIRE_PAGE_LIMIT {
        return Err(ServerError::OwnerReportRejected(
            OwnerReportError::TooManyAccounts,
        ));
    }
    let account_rows = report
        .accounts
        .iter()
        .map(trial_balance_account_cbor)
        .collect::<Result<Vec<_>, _>>()?;
    let alerts_cbor = aged_clearing_alerts_cbor(&report.aged_clearing_alerts)?;
    let mut entries = vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_SERVER_NOW_MICROS, CborValue::Uint(now)),
        (KEY_AS_OF_DATE_UTC, CborValue::Text(&report.as_of_date_utc)),
        ("inventory_basis", CborValue::Text(report.inventory_basis)),
        ("accounts", CborValue::MapList(account_rows)),
        (
            "total_debit_minor",
            CborValue::Uint(u64_nonneg(report.total_debit_minor)?),
        ),
        (
            "total_credit_minor",
            CborValue::Uint(u64_nonneg(report.total_credit_minor)?),
        ),
        (KEY_AGED_CLEARING_ALERTS, alerts_cbor),
        (
            KEY_NEEDS_REVIEW_COUNT,
            CborValue::Uint(report.needs_review_count),
        ),
    ];
    if let Some(loc) = report.location_id.as_ref() {
        entries.push((KEY_LOCATION_ID, CborValue::Bytes(loc)));
    }
    push_signed(
        &mut entries,
        "projected_merchandise_cogs_minor_abs",
        "projected_merchandise_cogs_minor_negative",
        report.projected_merchandise_cogs_minor,
    );
    encode(&CborValue::Map(entries)).map_err(|_| ServerError::InternalServerError)
}

const fn shift_status_str(status: ShiftAuditStatus) -> &'static str {
    match status {
        ShiftAuditStatus::Open => "OPEN",
        ShiftAuditStatus::Closed => "CLOSED",
    }
}

const fn variance_dir_str(dir: ShiftVarianceDirection) -> &'static str {
    match dir {
        ShiftVarianceDirection::None => "NONE",
        ShiftVarianceDirection::Over => "OVER",
        ShiftVarianceDirection::Short => "SHORT",
    }
}

fn non_cash_recap_list_cbor(
    recaps: &[NonCashChannelRecap],
) -> Result<CborValue<'static>, ServerError> {
    if recaps.len() > MAX_OWNER_REPORT_WIRE_PAGE_LIMIT {
        return Err(ServerError::ReportSourceTooLarge {
            max: MAX_OWNER_REPORT_WIRE_PAGE_LIMIT,
        });
    }
    let mut rows = Vec::with_capacity(recaps.len());
    for r in recaps {
        rows.push(vec![
            (
                KEY_CLEARING_CHANNEL,
                CborValue::Text(r.clearing_channel.as_code()),
            ),
            ("total_minor", CborValue::Uint(u64_nonneg(r.total_minor)?)),
            ("transaction_count", CborValue::Uint(r.transaction_count)),
        ]);
    }
    Ok(CborValue::MapList(rows))
}

fn daily_closes_cbor<'a>(
    closes: &'a [DailyCloseAuditSummary],
) -> Result<CborValue<'a>, ServerError> {
    if closes.len() > MAX_OWNER_REPORT_WIRE_PAGE_LIMIT {
        return Err(ServerError::ReportSourceTooLarge {
            max: MAX_OWNER_REPORT_WIRE_PAGE_LIMIT,
        });
    }
    let mut rows = Vec::with_capacity(closes.len());
    for c in closes {
        rows.push(vec![
            (KEY_LOCATION_ID, CborValue::Bytes(&c.location_id)),
            (KEY_BUSINESS_DATE_UTC, CborValue::Text(&c.business_date_utc)),
            ("closed_shift_count", CborValue::Uint(c.closed_shift_count)),
            (
                "total_net_sales_minor",
                CborValue::Uint(u64_nonneg(c.total_net_sales_minor)?),
            ),
            (KEY_NEEDS_REVIEW, CborValue::Uint(bool_u64(c.needs_review))),
        ]);
    }
    Ok(CborValue::MapList(rows))
}

fn shift_row_cbor<'a>(
    row: &'a ShiftAuditRow,
) -> Result<Vec<(&'a str, CborValue<'a>)>, ServerError> {
    let mut entries = vec![
        (KEY_SHIFT_ID, CborValue::Bytes(&row.shift_id)),
        (KEY_LOCATION_ID, CborValue::Bytes(&row.location_id)),
        (
            KEY_BUSINESS_DATE_UTC,
            CborValue::Text(&row.business_date_utc),
        ),
        (KEY_STATUS, CborValue::Text(shift_status_str(row.status))),
        (
            "total_payout_minor",
            CborValue::Uint(u64_nonneg(row.total_payout_minor)?),
        ),
        (
            "daily_close_included",
            CborValue::Uint(bool_u64(row.daily_close_included)),
        ),
        (
            "daily_close_needs_review",
            CborValue::Uint(bool_u64(row.daily_close_needs_review)),
        ),
        (
            "non_cash_by_channel",
            non_cash_recap_list_cbor(&row.non_cash_by_channel)?,
        ),
        (
            KEY_NEEDS_REVIEW,
            CborValue::Uint(bool_u64(row.needs_review)),
        ),
    ];
    if let Some(v) = row.opening_cash_minor {
        entries.push(("opening_cash_minor", CborValue::Uint(u64_nonneg(v)?)));
    }
    if let Some(v) = row.expected_cash_minor {
        entries.push(("expected_cash_minor", CborValue::Uint(u64_nonneg(v)?)));
    }
    if let Some(v) = row.counted_cash_minor {
        entries.push(("counted_cash_minor", CborValue::Uint(u64_nonneg(v)?)));
    }
    if let Some(d) = row.variance_direction {
        entries.push(("variance_direction", CborValue::Text(variance_dir_str(d))));
    }
    if let Some(v) = row.variance_minor {
        entries.push(("variance_minor", CborValue::Uint(u64_nonneg(v)?)));
    }
    push_signed(
        &mut entries,
        "signed_variance_minor_abs",
        "signed_variance_minor_negative",
        row.signed_variance_minor,
    );
    Ok(entries)
}

fn shifts_page_cbor<'a>(report: &'a ShiftAuditReport) -> Result<CborValue<'a>, ServerError> {
    let page = &report.shifts_page;
    if page.items.len() > MAX_OWNER_REPORT_WIRE_PAGE_LIMIT {
        return Err(ServerError::InternalServerError);
    }
    let rows = page
        .items
        .iter()
        .map(shift_row_cbor)
        .collect::<Result<Vec<_>, _>>()?;
    let mut entries = vec![
        (KEY_ITEMS, CborValue::MapList(rows)),
        (KEY_HAS_MORE, CborValue::Uint(bool_u64(page.has_more))),
        (KEY_TOTAL_MATCHING, CborValue::Uint(page.total_matching)),
    ];
    if let Some(cur) = page.next_cursor.as_ref() {
        entries.push((
            KEY_NEXT_CURSOR,
            CborValue::Map(vec![(KEY_SHIFT_ID, CborValue::Bytes(&cur.shift_id))]),
        ));
    }
    Ok(CborValue::Map(entries))
}

fn limitations_cbor(items: &'static [ShiftAuditKnownLimitation]) -> CborValue<'static> {
    let rows = items
        .iter()
        .map(|l| {
            vec![
                ("spec_id", CborValue::Text(l.spec_id)),
                ("summary_id", CborValue::Text(l.summary_id)),
            ]
        })
        .collect();
    CborValue::MapList(rows)
}

/// Encodes `ShiftAuditReport` (Report 5) plus unattributed non-cash extras into deterministic CBOR.
pub fn encode_shift_audit_reply(
    report: &ShiftAuditReport,
    extras: &ShiftAuditExtras,
    server_now_micros: i64,
) -> Result<Vec<u8>, ServerError> {
    let now = u64_nonneg(server_now_micros)?;
    let total_reviews = report
        .needs_review_count
        .checked_add(extras.unattributed_review_count)
        .ok_or(ServerError::OwnerReportRejected(
            OwnerReportError::AmountOverflow,
        ))?;
    let mut entries = vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_SERVER_NOW_MICROS, CborValue::Uint(now)),
        (KEY_FROM_DATE_UTC, CborValue::Text(&report.from_date_utc)),
        (KEY_TO_DATE_UTC, CborValue::Text(&report.to_date_utc)),
        ("total_shifts", CborValue::Uint(report.total_shifts)),
        ("open_shift_count", CborValue::Uint(report.open_shift_count)),
        (
            "closed_shift_count",
            CborValue::Uint(report.closed_shift_count),
        ),
        (
            "total_opening_cash_minor",
            CborValue::Uint(u64_nonneg(report.total_opening_cash_minor)?),
        ),
        (
            "total_expected_cash_minor",
            CborValue::Uint(u64_nonneg(report.total_expected_cash_minor)?),
        ),
        (
            "total_counted_cash_minor",
            CborValue::Uint(u64_nonneg(report.total_counted_cash_minor)?),
        ),
        (
            "total_payout_minor",
            CborValue::Uint(u64_nonneg(report.total_payout_minor)?),
        ),
        (
            "total_over_variance_minor",
            CborValue::Uint(u64_nonneg(report.total_over_variance_minor)?),
        ),
        (
            "total_short_variance_minor",
            CborValue::Uint(u64_nonneg(report.total_short_variance_minor)?),
        ),
        (
            "treasury_movement_count",
            CborValue::Uint(report.treasury_movement_count),
        ),
        (
            "treasury_movement_total_minor",
            CborValue::Uint(u64_nonneg(report.treasury_movement_total_minor)?),
        ),
        ("daily_closes", daily_closes_cbor(&report.daily_closes)?),
        (
            "total_non_cash_minor",
            CborValue::Uint(u64_nonneg(report.total_non_cash_minor)?),
        ),
        (
            "non_cash_by_channel",
            non_cash_recap_list_cbor(&report.non_cash_by_channel)?,
        ),
        (
            "unattributed_non_cash_count",
            CborValue::Uint(extras.unattributed_non_cash_count),
        ),
        (
            "unattributed_non_cash_minor",
            CborValue::Uint(u64_nonneg(extras.unattributed_non_cash_minor)?),
        ),
        ("shifts_page", shifts_page_cbor(report)?),
        (
            KEY_AGED_CLEARING_ALERTS,
            aged_clearing_alerts_cbor(&report.aged_clearing_alerts)?,
        ),
        (KEY_NEEDS_REVIEW_COUNT, CborValue::Uint(total_reviews)),
        (
            "known_limitations",
            limitations_cbor(report.known_limitations),
        ),
    ];
    if let Some(loc) = report.location_id.as_ref() {
        entries.push((KEY_LOCATION_ID, CborValue::Bytes(loc)));
    }
    push_signed(
        &mut entries,
        "net_cash_variance_minor_abs",
        "net_cash_variance_minor_negative",
        report.net_cash_variance_minor,
    );
    encode(&CborValue::Map(entries)).map_err(|_| ServerError::InternalServerError)
}
