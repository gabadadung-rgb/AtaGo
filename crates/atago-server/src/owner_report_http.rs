//! Axum HTTP handlers for Owner financial reports (Fase 12B-4 gamma 1a, RFC 12B-4 §8.1, E-249,
//! E-250).
//!
//! Requests follow the Jalur B envelope (TLS 1.3 required, plain `application/cbor` <= 64 KiB,
//! active `OWNER` session verified via `atago_owner_reader`). Responses negotiate optional `zstd`
//! compression via `Accept-Encoding: zstd` with `Vary: accept-encoding` (Option B1); errors are
//! always returned as plain deterministic CBOR.

use std::sync::Arc;

use atago_core::owner_report_aging::{compute_ar_ap_aging, ArApAgingInput};
use atago_core::owner_report_common::IsoDate;
use atago_core::owner_report_income::{compute_income_statement, IncomeStatementInput};
use atago_core::owner_report_inventory::{compute_inventory_valuation, InventoryValuationInput};
use atago_core::owner_report_shift_audit::{compute_shift_audit, ShiftAuditInput};
use atago_core::owner_report_trial_balance::{compute_trial_balance, TrialBalanceInput};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE, VARY};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;

use crate::api_error::ServerError;
use crate::http_transport::{
    cbor_response, error_response, extract_api_session, ApiDbConnector, ServerAppState,
    CONTENT_ENCODING_ZSTD, MEDIA_TYPE_CBOR,
};
use crate::lane_b_session::LaneBSession;
use crate::owner_report_aging_loader::load_aging_sources;
use crate::owner_report_clearing::end_of_utc_day_micros;
use crate::owner_report_income_loader::load_income_sources;
use crate::owner_report_inventory_loader::load_inventory_sources;
use crate::owner_report_session::{read_server_now_micros, OwnerReportConnector};
use crate::owner_report_shift_audit_loader::load_shift_audit_sources;
use crate::owner_report_trial_balance_loader::load_trial_balance_sources;
use crate::owner_report_wire::{
    decode_aging_report_request, decode_inventory_valuation_request, encode_aging_report_reply,
    encode_inventory_valuation_reply,
};
use crate::owner_report_wire_extra::{
    decode_income_statement_request, decode_shift_audit_request, decode_trial_balance_request,
    encode_income_statement_reply, encode_shift_audit_reply, encode_trial_balance_reply,
};
use crate::zstd_codec::{compress_zstd, DEFAULT_ZSTD_LEVEL};

/// Minimum encoded CBOR response bytes before applying negotiated `zstd` compression (Option B1).
pub const OWNER_REPORT_ZSTD_MIN_BYTES: usize = 256;

const CONTENT_ENCODING_IDENTITY: &str = "identity";
const MAX_QVALUE_FRAC_DIGITS: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QWeight {
    Positive,
    Zero,
    Invalid,
}

fn parse_qvalue(raw: &str) -> QWeight {
    if raw == "1" {
        return QWeight::Positive;
    }
    if let Some(frac) = raw.strip_prefix("1.") {
        if frac.len() <= MAX_QVALUE_FRAC_DIGITS && frac.bytes().all(|b| b == b'0') {
            return QWeight::Positive;
        }
        return QWeight::Invalid;
    }
    if raw == "0" {
        return QWeight::Zero;
    }
    if let Some(frac) = raw.strip_prefix("0.") {
        if frac.len() <= MAX_QVALUE_FRAC_DIGITS && frac.bytes().all(|b| b.is_ascii_digit()) {
            return if frac.bytes().any(|b| b != b'0') {
                QWeight::Positive
            } else {
                QWeight::Zero
            };
        }
    }
    QWeight::Invalid
}

fn eval_zstd_entry(entry: &str) -> Option<QWeight> {
    let mut parts = entry.split(';');
    let coding = parts.next()?.trim();
    if !coding.eq_ignore_ascii_case(CONTENT_ENCODING_ZSTD) {
        return None;
    }
    let mut weight: Option<QWeight> = None;
    for param in parts {
        let Some((k, v)) = param.split_once('=') else {
            return Some(QWeight::Invalid);
        };
        if k.trim().eq_ignore_ascii_case("q") {
            if weight.is_some() {
                return Some(QWeight::Invalid);
            }
            weight = Some(parse_qvalue(v.trim()));
        }
    }
    Some(weight.unwrap_or(QWeight::Positive))
}

/// Parses `Accept-Encoding` without floating-point arithmetic; returns `true` iff `zstd` is
/// explicitly listed with a valid non-zero weight and never excluded (`q=0` or malformed).
pub fn accepts_zstd_encoding(headers: &HeaderMap) -> bool {
    let mut accepted = false;
    for header_val in headers.get_all(ACCEPT_ENCODING) {
        let Ok(raw) = header_val.to_str() else {
            return false;
        };
        for entry in raw.split(',') {
            match eval_zstd_entry(entry) {
                None => {}
                Some(QWeight::Positive) => accepted = true,
                Some(QWeight::Zero | QWeight::Invalid) => return false,
            }
        }
    }
    accepted
}

fn maybe_compress_report(
    cbor_bytes: Vec<u8>,
    wants_zstd: bool,
) -> Result<(Vec<u8>, bool), ServerError> {
    if wants_zstd && cbor_bytes.len() >= OWNER_REPORT_ZSTD_MIN_BYTES {
        let compressed = compress_zstd(&cbor_bytes, DEFAULT_ZSTD_LEVEL)?;
        if compressed.len() < cbor_bytes.len() {
            return Ok((compressed, true));
        }
    }
    Ok((cbor_bytes, false))
}

fn finalize_report_response(body: Vec<u8>, compressed: bool) -> Response {
    let mut resp = cbor_response(StatusCode::OK, body);
    resp.headers_mut()
        .insert(VARY, HeaderValue::from_static(ACCEPT_ENCODING.as_str()));
    if compressed {
        resp.headers_mut().insert(
            CONTENT_ENCODING,
            HeaderValue::from_static(CONTENT_ENCODING_ZSTD),
        );
    }
    resp
}

/// Builds a 200 `application/cbor` response with `Vary: accept-encoding` and optional `zstd`
/// compression when negotiated, above threshold, and strictly smaller than raw CBOR bytes.
pub fn build_owner_report_http_response(
    headers: &HeaderMap,
    cbor_bytes: Vec<u8>,
) -> Result<Response, ServerError> {
    let wants_zstd = accepts_zstd_encoding(headers);
    let (body, compressed) = maybe_compress_report(cbor_bytes, wants_zstd)?;
    Ok(finalize_report_response(body, compressed))
}

fn validate_owner_report_headers(headers: &HeaderMap) -> Result<(), ServerError> {
    let raw_ct = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .ok_or(ServerError::UnsupportedMediaType)?;
    let media_type = raw_ct.split(';').next().unwrap_or("").trim();
    if !media_type.eq_ignore_ascii_case(MEDIA_TYPE_CBOR) {
        return Err(ServerError::UnsupportedMediaType);
    }
    if let Some(raw_ce) = headers.get(CONTENT_ENCODING) {
        let ce = raw_ce
            .to_str()
            .map_err(|_| ServerError::UnsupportedLaneBContentEncoding)?
            .trim();
        if !ce.eq_ignore_ascii_case(CONTENT_ENCODING_IDENTITY) {
            return Err(ServerError::UnsupportedLaneBContentEncoding);
        }
    }
    Ok(())
}

fn prepare_owner_report_call<C: ApiDbConnector>(
    state: &ServerAppState<C>,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(LaneBSession, Arc<dyn OwnerReportConnector>, bool), ServerError> {
    if !state.tls_enabled {
        return Err(ServerError::TlsRequiredForLaneB);
    }
    validate_owner_report_headers(headers)?;
    if body.len() > state.max_lane_b_body_bytes {
        return Err(ServerError::LaneBPayloadTooLarge {
            actual: body.len(),
            max: state.max_lane_b_body_bytes,
        });
    }
    let api = extract_api_session(headers)?;
    let session = LaneBSession {
        session_id: api.session_id,
        tenant_id: api.tenant_id,
        device_id: api.device_id,
    };
    let connector = state
        .owner_report_connector
        .as_ref()
        .map(Arc::clone)
        .ok_or(ServerError::OwnerReportConnectorUnavailable)?;
    Ok((session, connector, accepts_zstd_encoding(headers)))
}

async fn run_owner_report_blocking<F>(wants_zstd: bool, op: F) -> Response
where
    F: FnOnce() -> Result<Vec<u8>, ServerError> + Send + 'static,
{
    let res = tokio::task::spawn_blocking(move || {
        let cbor = op()?;
        maybe_compress_report(cbor, wants_zstd)
    })
    .await;
    match res {
        Ok(Ok((body, compressed))) => finalize_report_response(body, compressed),
        Ok(Err(err)) => error_response(&err),
        Err(_) => error_response(&ServerError::InternalServerError),
    }
}

pub(crate) async fn handle_owner_report_aging<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, conn, wants_zstd) = match prepare_owner_report_call(&state, &headers, &body) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    let req = match decode_aging_report_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    run_owner_report_blocking(wants_zstd, move || {
        let mut loaded = None;
        conn.run_owner_read(&session, &mut |tx| {
            let sources = load_aging_sources(tx, &req.as_of_date_utc, req.location_id)?;
            let now = read_server_now_micros(tx)?;
            loaded = Some((sources, now));
            Ok(())
        })?;
        let (sources, now) = loaded.ok_or(ServerError::InternalServerError)?;
        let report = compute_ar_ap_aging(&ArApAgingInput {
            as_of_date_utc: &req.as_of_date_utc,
            location_id: req.location_id,
            after_cursor: req.after_cursor,
            limit: req.limit,
            open_invoices: &sources.open_invoices,
            customer_advance_balances: &sources.customer_advance_balances,
            supplier_ap_settlements: &sources.supplier_ap_settlements,
            rollup_rows: &sources.rollup_rows,
        })
        .map_err(ServerError::OwnerReportRejected)?;
        encode_aging_report_reply(&report, now)
    })
    .await
}

pub(crate) async fn handle_owner_report_inventory_valuation<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, conn, wants_zstd) = match prepare_owner_report_call(&state, &headers, &body) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    let req = match decode_inventory_valuation_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    run_owner_report_blocking(wants_zstd, move || {
        let mut loaded = None;
        conn.run_owner_read(&session, &mut |tx| {
            let sources = load_inventory_sources(tx, &req.as_of_date_utc, req.location_id)?;
            let now = read_server_now_micros(tx)?;
            loaded = Some((sources, now));
            Ok(())
        })?;
        let (sources, now) = loaded.ok_or(ServerError::InternalServerError)?;
        let report = compute_inventory_valuation(&InventoryValuationInput {
            as_of_date_utc: &req.as_of_date_utc,
            location_id: req.location_id,
            oversell_after_cursor: req.oversell_after_cursor,
            expiry_after_cursor: req.expiry_after_cursor,
            limit: req.limit,
            stock_balances: &sources.stock_balances,
            stock_cost_balances: &sources.stock_cost_balances,
            catalog_tracking: &sources.catalog_tracking,
        })
        .map_err(ServerError::OwnerReportRejected)?;
        encode_inventory_valuation_reply(&report, now)
    })
    .await
}

pub(crate) async fn handle_owner_report_income_statement<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, conn, wants_zstd) = match prepare_owner_report_call(&state, &headers, &body) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    let req = match decode_income_statement_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    run_owner_report_blocking(wants_zstd, move || {
        let mut loaded = None;
        conn.run_owner_read(&session, &mut |tx| {
            let sources =
                load_income_sources(tx, &req.from_date_utc, &req.to_date_utc, req.location_id)?;
            let now = read_server_now_micros(tx)?;
            loaded = Some((sources, now));
            Ok(())
        })?;
        let (sources, now) = loaded.ok_or(ServerError::InternalServerError)?;
        let mut report = compute_income_statement(&IncomeStatementInput {
            from_date_utc: &req.from_date_utc,
            to_date_utc: &req.to_date_utc,
            location_id: req.location_id,
            rollup_rows: &sources.rollup_rows,
            sale_cogs_allocations: &sources.sale_cogs_allocations,
            return_cogs_restocks: &sources.return_cogs_restocks,
            mdr_settlements: &sources.mdr_settlements,
        })
        .map_err(ServerError::OwnerReportRejected)?;
        report.needs_review_count = report
            .needs_review_count
            .checked_add(sources.ppob_needs_review_count)
            .ok_or(ServerError::InternalServerError)?;
        encode_income_statement_reply(&report, now)
    })
    .await
}

pub(crate) async fn handle_owner_report_trial_balance<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, conn, wants_zstd) = match prepare_owner_report_call(&state, &headers, &body) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    let req = match decode_trial_balance_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let end_us = match IsoDate::parse(&req.as_of_date_utc)
        .map_err(ServerError::OwnerReportRejected)
        .and_then(end_of_utc_day_micros)
    {
        Ok(us) => us,
        Err(err) => return error_response(&err),
    };
    run_owner_report_blocking(wants_zstd, move || {
        let mut loaded = None;
        conn.run_owner_read(&session, &mut |tx| {
            let now = read_server_now_micros(tx)?;
            let as_of_micros = end_us.min(now);
            let sources =
                load_trial_balance_sources(tx, &req.as_of_date_utc, as_of_micros, req.location_id)?;
            loaded = Some((sources, as_of_micros, now));
            Ok(())
        })?;
        let (sources, as_of_micros, now) = loaded.ok_or(ServerError::InternalServerError)?;
        let report = compute_trial_balance(&TrialBalanceInput {
            as_of_date_utc: &req.as_of_date_utc,
            as_of_micros,
            location_id: req.location_id,
            rollup_rows: &sources.rollup_rows,
            sale_cogs_allocations: &sources.sale_cogs_allocations,
            return_cogs_restocks: &sources.return_cogs_restocks,
            unsettled_clearing_items: &sources.unsettled_clearing_items,
        })
        .map_err(ServerError::OwnerReportRejected)?;
        encode_trial_balance_reply(&report, now)
    })
    .await
}

pub(crate) async fn handle_owner_report_shift_audit<C: ApiDbConnector>(
    State(state): State<ServerAppState<C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (session, conn, wants_zstd) = match prepare_owner_report_call(&state, &headers, &body) {
        Ok(ctx) => ctx,
        Err(err) => return error_response(&err),
    };
    let req = match decode_shift_audit_request(&body) {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };
    let end_us = match IsoDate::parse(&req.to_date_utc)
        .map_err(ServerError::OwnerReportRejected)
        .and_then(end_of_utc_day_micros)
    {
        Ok(us) => us,
        Err(err) => return error_response(&err),
    };
    run_owner_report_blocking(wants_zstd, move || {
        let mut loaded = None;
        conn.run_owner_read(&session, &mut |tx| {
            let now = read_server_now_micros(tx)?;
            let as_of_micros = end_us.min(now);
            let sources = load_shift_audit_sources(
                tx,
                &req.from_date_utc,
                &req.to_date_utc,
                as_of_micros,
                req.location_id,
            )?;
            loaded = Some((sources, as_of_micros, now));
            Ok(())
        })?;
        let (sources, as_of_micros, now) = loaded.ok_or(ServerError::InternalServerError)?;
        let report = compute_shift_audit(&ShiftAuditInput {
            from_date_utc: &req.from_date_utc,
            to_date_utc: &req.to_date_utc,
            as_of_micros,
            location_id: req.location_id,
            after_cursor: req.after_cursor,
            limit: req.limit,
            cashier_shifts: &sources.cashier_shifts,
            treasury_movements: &sources.treasury_movements,
            daily_closes: &sources.daily_closes,
            non_cash_legs: &sources.non_cash_legs,
            unsettled_clearing_items: &sources.unsettled_clearing_items,
        })
        .map_err(ServerError::OwnerReportRejected)?;
        encode_shift_audit_reply(&report, &sources.extras, now)
    })
    .await
}
