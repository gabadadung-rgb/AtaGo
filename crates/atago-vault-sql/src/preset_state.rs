//! Encrypted local `tenant_preset_state` persistence (`RFC 12B-5 P1`).
//!
//! Holds the effective industry preset id, the 8 capability flags, the Owner-set PPOB profile flag,
//! and the cash rounding step so they survive a vault reopen. Carries zero cost (HPP) data.

use atago_core::constants::UUID_LEN;
use atago_core::error::DomainError;
use rusqlite::{params, OptionalExtension};

use crate::{map_statement_error, LocalDb};

/// Maximum UTF-8 byte length of a stored preset identifier.
pub const MAX_PRESET_ID_BYTES: usize = 64;
const FLAG_COLUMN_COUNT: usize = 9;

/// The 8 effective capability flags, mirroring `EnabledCapabilities` without depending on it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StoredCapabilityFlags {
    pub uom_packaging: bool,
    pub fractional_scale_qty: bool,
    pub wholesale_price_tiers: bool,
    pub split_and_credit_payments: bool,
    pub returnable_containers: bool,
    pub ppob_enabled: bool,
    pub fulfillment_picking_slip: bool,
    pub quick_sku_enabled: bool,
}

/// One persisted preset state row, keyed by `tenant_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantPresetState {
    pub preset_id: String,
    pub flags: StoredCapabilityFlags,
    pub ppob_profile_configured: bool,
    pub cash_rounding_step_minor: i64,
    pub updated_at_micros: i64,
}

const SQL_UPSERT: &str = "INSERT INTO tenant_preset_state (
        tenant_id, preset_id, uom_packaging, fractional_scale_qty, wholesale_price_tiers,
        split_and_credit_payments, returnable_containers, ppob_enabled, fulfillment_picking_slip,
        quick_sku_enabled, ppob_profile_configured, cash_rounding_step_minor, updated_at)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
    ON CONFLICT(tenant_id) DO UPDATE SET
        preset_id = excluded.preset_id,
        uom_packaging = excluded.uom_packaging,
        fractional_scale_qty = excluded.fractional_scale_qty,
        wholesale_price_tiers = excluded.wholesale_price_tiers,
        split_and_credit_payments = excluded.split_and_credit_payments,
        returnable_containers = excluded.returnable_containers,
        ppob_enabled = excluded.ppob_enabled,
        fulfillment_picking_slip = excluded.fulfillment_picking_slip,
        quick_sku_enabled = excluded.quick_sku_enabled,
        ppob_profile_configured = excluded.ppob_profile_configured,
        cash_rounding_step_minor = excluded.cash_rounding_step_minor,
        updated_at = excluded.updated_at";

const SQL_SELECT: &str = "SELECT preset_id, uom_packaging, fractional_scale_qty,
        wholesale_price_tiers, split_and_credit_payments, returnable_containers, ppob_enabled,
        fulfillment_picking_slip, quick_sku_enabled, ppob_profile_configured,
        cash_rounding_step_minor, updated_at
    FROM tenant_preset_state WHERE tenant_id = ?1";

fn validate_state(state: &TenantPresetState) -> Result<(), DomainError> {
    let id = state.preset_id.as_bytes();
    let id_ok = !id.is_empty()
        && id.len() <= MAX_PRESET_ID_BYTES
        && id.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if !id_ok || state.cash_rounding_step_minor < 1 || state.updated_at_micros < 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(())
}

/// Inserts or replaces the preset state of `tenant_id` after validating every field.
pub(crate) fn save_tenant_preset_state(
    db: &mut LocalDb,
    tenant_id: &[u8; UUID_LEN],
    state: &TenantPresetState,
) -> Result<(), DomainError> {
    validate_state(state)?;
    let f = &state.flags;
    db.conn
        .execute(
            SQL_UPSERT,
            params![
                tenant_id.as_slice(),
                state.preset_id,
                i64::from(f.uom_packaging),
                i64::from(f.fractional_scale_qty),
                i64::from(f.wholesale_price_tiers),
                i64::from(f.split_and_credit_payments),
                i64::from(f.returnable_containers),
                i64::from(f.ppob_enabled),
                i64::from(f.fulfillment_picking_slip),
                i64::from(f.quick_sku_enabled),
                i64::from(state.ppob_profile_configured),
                state.cash_rounding_step_minor,
                state.updated_at_micros,
            ],
        )
        .map_err(map_statement_error)?;
    Ok(())
}

struct RawPresetRow {
    preset_id: String,
    flags: [i64; FLAG_COLUMN_COUNT],
    rounding: i64,
    updated_at: i64,
}

fn extract_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawPresetRow> {
    let mut flags = [0i64; FLAG_COLUMN_COUNT];
    for (offset, slot) in flags.iter_mut().enumerate() {
        *slot = row.get(offset + 1)?;
    }
    Ok(RawPresetRow {
        preset_id: row.get(0)?,
        flags,
        rounding: row.get(FLAG_COLUMN_COUNT + 1)?,
        updated_at: row.get(FLAG_COLUMN_COUNT + 2)?,
    })
}

fn flag(value: i64) -> Result<bool, DomainError> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(DomainError::DatabaseCorrupt),
    }
}

fn decode(raw: RawPresetRow) -> Result<TenantPresetState, DomainError> {
    let [uom, frac, tiers, split, returnable, ppob, picking, quick, configured] = raw.flags;
    Ok(TenantPresetState {
        preset_id: raw.preset_id,
        flags: StoredCapabilityFlags {
            uom_packaging: flag(uom)?,
            fractional_scale_qty: flag(frac)?,
            wholesale_price_tiers: flag(tiers)?,
            split_and_credit_payments: flag(split)?,
            returnable_containers: flag(returnable)?,
            ppob_enabled: flag(ppob)?,
            fulfillment_picking_slip: flag(picking)?,
            quick_sku_enabled: flag(quick)?,
        },
        ppob_profile_configured: flag(configured)?,
        cash_rounding_step_minor: raw.rounding,
        updated_at_micros: raw.updated_at,
    })
}

/// Loads the preset state of `tenant_id`, if any.
pub(crate) fn load_tenant_preset_state(
    db: &LocalDb,
    tenant_id: &[u8; UUID_LEN],
) -> Result<Option<TenantPresetState>, DomainError> {
    let raw = db
        .conn
        .query_row(SQL_SELECT, params![tenant_id.as_slice()], extract_row)
        .optional()
        .map_err(map_statement_error)?;
    raw.map(decode).transpose()
}
