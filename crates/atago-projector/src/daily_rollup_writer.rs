//! Atomic PostgreSQL writer for `atago.daily_account_rollups` (ADR-0168 D6, D7-B1, D8).
//! Runs in the same transaction as `projected_events` so rollups are updated exactly once.

use atago_core::cbor::CborValue;
use atago_core::constants::{KEY_BODY, KEY_EXT, UUID_LEN};
use atago_core::daily_rollup::{
    resolve_rollup_location, DailyRollupAccumulator, RollupLocationScope,
};
use atago_core::journal_rows::JournalRow;
use postgres::Transaction;

use crate::error::{map_pg_error, ProjectorError};

const KEY_LOCATION_ID: &str = "location_id";

const SQL_UPSERT_DAILY_ROLLUP: &str = "INSERT INTO atago.daily_account_rollups ( \
         tenant_id, location_id, business_date_utc, account_code, \
         debit_minor, credit_minor, entry_count \
     ) VALUES ( \
         encode($1::bytea, 'hex')::uuid, \
         encode($2::bytea, 'hex')::uuid, \
         $3::text::date, \
         $4, $5, $6, $7 \
     ) ON CONFLICT (tenant_id, location_id, business_date_utc, account_code) DO UPDATE SET \
         debit_minor = atago.daily_account_rollups.debit_minor + EXCLUDED.debit_minor, \
         credit_minor = atago.daily_account_rollups.credit_minor + EXCLUDED.credit_minor, \
         entry_count = atago.daily_account_rollups.entry_count + EXCLUDED.entry_count";

fn find_map<'a, 'v>(
    entries: &'v [(&'a str, CborValue<'a>)],
    key: &str,
) -> Result<&'v [(&'a str, CborValue<'a>)], ProjectorError> {
    match entries.iter().find(|(k, _)| *k == key) {
        Some((_, CborValue::Map(m))) => Ok(m.as_slice()),
        _ => Err(ProjectorError::MalformedEventPayload),
    }
}

/// Extracts a mandatory non-nil `body.ext.<ext_ns>.location_id` from a decoded modern event
/// payload (ADR-0168 D7-B1, fail-closed).
pub(crate) fn extract_strict_location_scope(
    root: &CborValue<'_>,
    ext_ns: &str,
) -> Result<RollupLocationScope, ProjectorError> {
    let CborValue::Map(root_entries) = root else {
        return Err(ProjectorError::MalformedEventPayload);
    };
    let body = find_map(root_entries, KEY_BODY)?;
    let ext = find_map(body, KEY_EXT)?;
    let ns_map = find_map(ext, ext_ns)?;
    let Some((_, CborValue::Bytes(raw))) = ns_map.iter().find(|(k, _)| *k == KEY_LOCATION_ID)
    else {
        return Err(ProjectorError::MalformedEventPayload);
    };
    let location_id =
        <[u8; UUID_LEN]>::try_from(*raw).map_err(|_| ProjectorError::MalformedEventPayload)?;
    let scope = RollupLocationScope::StrictBranch(location_id);
    resolve_rollup_location(scope).map_err(|_| ProjectorError::MalformedEventPayload)?;
    Ok(scope)
}

/// Applies one event's journal entries to `atago.daily_account_rollups` atomically in `tx`.
pub(crate) fn apply_daily_account_rollups(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    scope: RollupLocationScope,
    occurred_at_us: i64,
    ledger_entries: &[JournalRow],
) -> Result<(), ProjectorError> {
    if ledger_entries.is_empty() {
        return Ok(());
    }
    let mut acc = DailyRollupAccumulator::new();
    acc.apply_journal_rows(scope, occurred_at_us, ledger_entries)
        .map_err(|_| ProjectorError::MalformedEventPayload)?;
    for (key, delta) in acc.buckets() {
        let loc_bytes: &[u8] = &key.location_id;
        tx.execute(
            SQL_UPSERT_DAILY_ROLLUP,
            &[
                &tenant_bytes,
                &loc_bytes,
                &key.business_date_utc,
                &key.account_code,
                &delta.debit_minor,
                &delta.credit_minor,
                &delta.entry_count,
            ],
        )
        .map_err(|e| map_pg_error(&e))?;
    }
    Ok(())
}
