//! Jalur A request/reply types and fixed-field boundary validators (SAD 7.1, ADR-0112).

use std::collections::BTreeSet;

use atago_core::cash_payout::EVENT_TYPE_CASH_PAYOUT;
use atago_core::catalog_lww::EVENT_TYPE_CATALOG_PRICE_UPDATE;
use atago_core::constants::{ED25519_SIG_LEN, HASH_LEN, MLDSA65_SIG_LEN, UUID_LEN};
use atago_core::daily_close::EVENT_TYPE_DAILY_CLOSE;
use atago_core::decision::RejectCode;
use atago_core::equity_movement::EVENT_TYPE_EQUITY_MOVEMENT;
use atago_core::initial_stock::EVENT_TYPE_INITIAL_STOCK;
use atago_core::location_upsert::EVENT_TYPE_LOCATION_UPSERT;
use atago_core::payload_shape::decode_payload;
use atago_core::pos_m1::EVENT_TYPE_SALE_REVERSAL;
use atago_core::purchase_return::EVENT_TYPE_PURCHASE_RETURN;
use atago_core::shift_close::EVENT_TYPE_SHIFT_CLOSE;
use atago_core::stock_adjustment::EVENT_TYPE_STOCK_ADJUSTMENT;
use atago_core::stock_transfer::EVENT_TYPE_STOCK_TRANSFER;
use atago_core::treasury_expense::EVENT_TYPE_TREASURY_EXPENSE;
use atago_core::treasury_transfer::EVENT_TYPE_TREASURY_TRANSFER;

use crate::api_error::ServerError;

/// Maximum events accepted or queried in a single Jalur A call (SAD 7.1).
pub const MAX_SYNC_BATCH_LEN: usize = 250;

/// Unvalidated byte slices from an incoming Jalur A event payload.
#[derive(Debug, Clone, Copy)]
pub struct RawInboxEventSubmission<'a> {
    pub event_id: &'a [u8],
    pub device_id: &'a [u8],
    pub device_prev_hash: &'a [u8],
    pub occurred_at_us: i64,
    pub payload: &'a [u8],
    pub sig_ed25519: &'a [u8],
    pub sig_mldsa65: &'a [u8],
    pub sig_actor_ed25519: &'a [u8],
    pub approver_actor_id: Option<&'a [u8]>,
    pub sig_approver_ed25519: Option<&'a [u8]>,
}

/// Validated event submission ready for `atago.sync_inbox` insertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxEventSubmission {
    pub event_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub device_prev_hash: [u8; HASH_LEN],
    pub occurred_at_us: i64,
    pub payload: Vec<u8>,
    pub sig_ed25519: [u8; ED25519_SIG_LEN],
    pub sig_mldsa65: Vec<u8>,
    pub sig_actor_ed25519: [u8; ED25519_SIG_LEN],
    pub approver_actor_id: Option<[u8; UUID_LEN]>,
    pub sig_approver_ed25519: Option<[u8; ED25519_SIG_LEN]>,
}

/// Authoritative server-side chain head and timestamp high-water mark for one device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceHorizon {
    pub device_head_hash: [u8; HASH_LEN],
    pub last_accepted_occurred_at: Option<i64>,
}

/// Per-event server state reported to the device on Jalur A recovery queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerEventStatus {
    Acked,
    Rejected(RejectCode),
    Pending,
    Missing,
}

/// Status of one queried `event_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventStatusEntry {
    pub event_id: [u8; UUID_LEN],
    pub status: ServerEventStatus,
}

/// Result of querying device horizon and event statuses together (SAD 7.1, ADR-0112).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncStatusReply {
    pub horizon: DeviceHorizon,
    pub statuses: Vec<EventStatusEntry>,
    pub server_now_micros: i64,
}

impl SyncStatusReply {
    pub fn acked_ids(&self) -> Vec<[u8; UUID_LEN]> {
        self.statuses
            .iter()
            .filter(|e| matches!(e.status, ServerEventStatus::Acked))
            .map(|e| e.event_id)
            .collect()
    }

    pub fn rejected_entries(&self) -> Vec<([u8; UUID_LEN], RejectCode)> {
        self.statuses
            .iter()
            .filter_map(|e| match e.status {
                ServerEventStatus::Rejected(code) => Some((e.event_id, code)),
                _ => None,
            })
            .collect()
    }

    pub fn pending_ids(&self) -> Vec<[u8; UUID_LEN]> {
        self.statuses
            .iter()
            .filter(|e| matches!(e.status, ServerEventStatus::Pending))
            .map(|e| e.event_id)
            .collect()
    }

    pub fn missing_ids(&self) -> Vec<[u8; UUID_LEN]> {
        self.statuses
            .iter()
            .filter(|e| matches!(e.status, ServerEventStatus::Missing))
            .map(|e| e.event_id)
            .collect()
    }
}

fn fixed_slice<const N: usize>(bytes: &[u8], field: &'static str) -> Result<[u8; N], ServerError> {
    <[u8; N]>::try_from(bytes).map_err(|_| ServerError::InvalidFieldLength { field })
}

/// Validates fixed lengths on raw Jalur A slices without decoding payload semantics (`admit()`'s job).
pub fn validate_raw_submission(
    raw: &RawInboxEventSubmission<'_>,
) -> Result<InboxEventSubmission, ServerError> {
    if raw.payload.is_empty() {
        return Err(ServerError::InvalidFieldLength { field: "payload" });
    }
    if raw.sig_mldsa65.len() != MLDSA65_SIG_LEN {
        return Err(ServerError::InvalidFieldLength {
            field: "sig_mldsa65",
        });
    }
    let (approver_actor_id, sig_approver_ed25519) =
        match (raw.approver_actor_id, raw.sig_approver_ed25519) {
            (Some(actor), Some(sig)) => (
                Some(fixed_slice::<UUID_LEN>(actor, "approver_actor_id")?),
                Some(fixed_slice::<ED25519_SIG_LEN>(sig, "sig_approver_ed25519")?),
            ),
            (None, None) => (None, None),
            _ => return Err(ServerError::UnpairedApproverFields),
        };
    Ok(InboxEventSubmission {
        event_id: fixed_slice::<UUID_LEN>(raw.event_id, "event_id")?,
        device_id: fixed_slice::<UUID_LEN>(raw.device_id, "device_id")?,
        device_prev_hash: fixed_slice::<HASH_LEN>(raw.device_prev_hash, "device_prev_hash")?,
        occurred_at_us: raw.occurred_at_us,
        payload: raw.payload.to_vec(),
        sig_ed25519: fixed_slice::<ED25519_SIG_LEN>(raw.sig_ed25519, "sig_ed25519")?,
        sig_mldsa65: raw.sig_mldsa65.to_vec(),
        sig_actor_ed25519: fixed_slice::<ED25519_SIG_LEN>(
            raw.sig_actor_ed25519,
            "sig_actor_ed25519",
        )?,
        approver_actor_id,
        sig_approver_ed25519,
    })
}

/// Validates structural lengths on an already-typed `InboxEventSubmission`.
pub fn validate_submission(item: &InboxEventSubmission) -> Result<(), ServerError> {
    if item.payload.is_empty() {
        return Err(ServerError::InvalidFieldLength { field: "payload" });
    }
    if item.sig_mldsa65.len() != MLDSA65_SIG_LEN {
        return Err(ServerError::InvalidFieldLength {
            field: "sig_mldsa65",
        });
    }
    if item.approver_actor_id.is_some() != item.sig_approver_ed25519.is_some() {
        return Err(ServerError::UnpairedApproverFields);
    }
    Ok(())
}

/// Default Jalur A event types permitted to carry step-up approver fields (ADR-0023, ADR-0135).
pub fn default_step_up_types() -> BTreeSet<String> {
    BTreeSet::from([
        EVENT_TYPE_SALE_REVERSAL.to_owned(),
        EVENT_TYPE_CATALOG_PRICE_UPDATE.to_owned(),
        EVENT_TYPE_LOCATION_UPSERT.to_owned(),
        EVENT_TYPE_INITIAL_STOCK.to_owned(),
        EVENT_TYPE_STOCK_TRANSFER.to_owned(),
        EVENT_TYPE_STOCK_ADJUSTMENT.to_owned(),
        EVENT_TYPE_PURCHASE_RETURN.to_owned(),
        EVENT_TYPE_SHIFT_CLOSE.to_owned(),
        EVENT_TYPE_CASH_PAYOUT.to_owned(),
        EVENT_TYPE_TREASURY_EXPENSE.to_owned(),
        EVENT_TYPE_TREASURY_TRANSFER.to_owned(),
        EVENT_TYPE_EQUITY_MOVEMENT.to_owned(),
        EVENT_TYPE_DAILY_CLOSE.to_owned(),
    ])
}

/// Validates structural lengths and enforces ADR-0023 Option A approver-field gating.
///
/// Only decodes `item.payload` when `approver_actor_id` is supplied so plain non-approver
/// events missing approver on step-up types still reach `admit()` (`STEP_UP_REQUIRED`).
pub fn validate_submission_step_up(
    item: &InboxEventSubmission,
    step_up_types: &BTreeSet<String>,
) -> Result<(), ServerError> {
    validate_submission(item)?;
    if item.approver_actor_id.is_some() {
        let (_, view) =
            decode_payload(&item.payload).map_err(|_| ServerError::MalformedWirePayload)?;
        if !step_up_types.contains(view.event_type) {
            return Err(ServerError::UnexpectedApproverFields);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use atago_core::constants::MLDSA65_SIG_LEN;
    use atago_core::ids::ActorId;
    use atago_core::payload::encode_validated_payload;

    fn sample_submission(payload: Vec<u8>, with_approver: bool) -> InboxEventSubmission {
        InboxEventSubmission {
            event_id: [0x11; UUID_LEN],
            device_id: [0x22; UUID_LEN],
            device_prev_hash: [0x33; HASH_LEN],
            occurred_at_us: 1_760_000_000_000_000,
            payload,
            sig_ed25519: [0x44; ED25519_SIG_LEN],
            sig_mldsa65: vec![0x55; MLDSA65_SIG_LEN],
            sig_actor_ed25519: [0x66; ED25519_SIG_LEN],
            approver_actor_id: if with_approver {
                Some([0x77; UUID_LEN])
            } else {
                None
            },
            sig_approver_ed25519: if with_approver {
                Some([0x88; ED25519_SIG_LEN])
            } else {
                None
            },
        }
    }

    fn encoded_payload(event_type: &str) -> Result<Vec<u8>, ServerError> {
        let actor = ActorId::from_bytes([0x99; UUID_LEN]);
        let body = atago_core::cbor::encode(&atago_core::cbor::CborValue::Map(vec![(
            "actor_id",
            atago_core::cbor::CborValue::Bytes(actor.as_bytes()),
        )]))
        .map_err(|_| ServerError::MalformedWirePayload)?;
        encode_validated_payload(1, event_type, &body, &actor)
            .map_err(|_| ServerError::MalformedWirePayload)
    }

    #[test]
    fn option_a_rejects_unexpected_approver_and_allows_step_up_types() -> Result<(), ServerError> {
        let types = default_step_up_types();
        let upsert_with_approver = sample_submission(encoded_payload("catalog_item_upsert")?, true);
        assert_eq!(
            validate_submission_step_up(&upsert_with_approver, &types),
            Err(ServerError::UnexpectedApproverFields)
        );

        let bad_cbor_with_approver = sample_submission(vec![0xff, 0x00], true);
        assert_eq!(
            validate_submission_step_up(&bad_cbor_with_approver, &types),
            Err(ServerError::MalformedWirePayload)
        );

        let price_with_approver =
            sample_submission(encoded_payload(EVENT_TYPE_CATALOG_PRICE_UPDATE)?, true);
        assert_eq!(
            validate_submission_step_up(&price_with_approver, &types),
            Ok(())
        );

        let rev_with_approver = sample_submission(encoded_payload(EVENT_TYPE_SALE_REVERSAL)?, true);
        assert_eq!(
            validate_submission_step_up(&rev_with_approver, &types),
            Ok(())
        );

        let plain_dummy = sample_submission(vec![0x01, 0x02], false);
        assert_eq!(validate_submission_step_up(&plain_dummy, &types), Ok(()));
        Ok(())
    }
}
