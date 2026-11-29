//! Idempotent Jalur A ingestion into `atago.sync_inbox` (`atago_api_user`, SAD 7.1).

use atago_core::constants::UUID_LEN;

use crate::api_error::{ensure_batch_bounds, map_pg_error, ServerError};
use crate::protocol::{validate_submission, InboxEventSubmission};
use crate::session::VerifiedApiTx;

/// Outcome of an idempotent Jalur A `sync_inbox` batch insertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestOutcome {
    /// All submitted `event_id`s that are now present in `sync_inbox` (new or duplicate).
    pub accepted_ids: Vec<[u8; UUID_LEN]>,
    /// Subset of `accepted_ids` newly inserted by this call.
    pub newly_inserted_count: usize,
    /// Authoritative PostgreSQL server timestamp in Unix UTC microseconds (ADR-0121).
    pub server_now_micros: i64,
}

const SQL_INSERT_INBOX: &str = "INSERT INTO atago.sync_inbox (
        tenant_id, event_id, device_id, device_prev_hash, occurred_at_us,
        payload, sig_ed25519, sig_mldsa65, sig_actor_ed25519,
        approver_actor_id, sig_approver_ed25519
    ) VALUES (
        encode($1::bytea, 'hex')::uuid,
        encode($2::bytea, 'hex')::uuid,
        encode($3::bytea, 'hex')::uuid,
        $4, $5, $6, $7, $8, $9,
        encode($10::bytea, 'hex')::uuid,
        $11
    )
    ON CONFLICT (tenant_id, event_id) DO NOTHING";

fn validate_batch(
    expected_device_id: &[u8; UUID_LEN],
    events: &[InboxEventSubmission],
) -> Result<(), ServerError> {
    ensure_batch_bounds(events.len(), false)?;
    for event in events {
        validate_submission(event)?;
        if &event.device_id != expected_device_id {
            return Err(ServerError::DeviceSessionMismatch);
        }
    }
    Ok(())
}

/// Validates and inserts up to 250 events into `atago.sync_inbox`.
/// Duplicate `event_id` rows succeed idempotently without modifying the stored payload (SAD 7.1).
pub fn ingest_sync_batch(
    tx: &mut VerifiedApiTx<'_>,
    events: &[InboxEventSubmission],
) -> Result<IngestOutcome, ServerError> {
    let expected_device = tx.device_id();
    validate_batch(&expected_device, events)?;

    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let mut accepted_ids = Vec::with_capacity(events.len());
    let mut newly_inserted_count = 0usize;

    for event in events {
        let event_bytes: &[u8] = &event.event_id;
        let device_bytes: &[u8] = &event.device_id;
        let prev_bytes: &[u8] = &event.device_prev_hash;
        let payload_bytes: &[u8] = &event.payload;
        let dev_sig: &[u8] = &event.sig_ed25519;
        let mldsa_sig: &[u8] = &event.sig_mldsa65;
        let act_sig: &[u8] = &event.sig_actor_ed25519;
        let approver_id = event.approver_actor_id.as_ref().map(|b| b.as_slice());
        let approver_sig = event.sig_approver_ed25519.as_ref().map(|b| b.as_slice());

        let rows = tx
            .transaction()
            .execute(
                SQL_INSERT_INBOX,
                &[
                    &tenant_bytes,
                    &event_bytes,
                    &device_bytes,
                    &prev_bytes,
                    &event.occurred_at_us,
                    &payload_bytes,
                    &dev_sig,
                    &mldsa_sig,
                    &act_sig,
                    &approver_id,
                    &approver_sig,
                ],
            )
            .map_err(|e| map_pg_error(&e))?;

        newly_inserted_count = newly_inserted_count.saturating_add(usize::from(rows == 1));
        accepted_ids.push(event.event_id);
    }

    let now_row = tx
        .transaction()
        .query_one(
            "SELECT CAST(FLOOR(EXTRACT(EPOCH FROM clock_timestamp()) * 1000000) AS bigint)",
            &[],
        )
        .map_err(|e| map_pg_error(&e))?;
    let server_now_micros: i64 = now_row
        .try_get(0)
        .map_err(|_| ServerError::InvalidDatabaseValue)?;
    if server_now_micros < 0 {
        return Err(ServerError::InvalidDatabaseValue);
    }

    Ok(IngestOutcome {
        accepted_ids,
        newly_inserted_count,
        server_now_micros,
    })
}
