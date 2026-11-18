//! admit() check #13, reversal parent (SAD 5.1, section 5 row 13; ADR-0024).
//!
//! Pure. An event may name the event it reverses in `body.reversal_of`. The lookup of that
//! parent belongs to the caller (worker): this module only reads the id and turns the lookup
//! result into a verdict. A missing parent is not a rejection: the caller maps
//! `CausalCheck::ParentMissing` to `Decision::PendingCausal`. Every shape defect of the id
//! is MALFORMED (ADR-0024 item 2).

use crate::cbor::CborValue;
use crate::constants::{KEY_BODY, KEY_REVERSAL_OF};
use crate::decision::RejectCode;
use crate::ids::EventId;
use crate::payload_shape::{as_map, lookup};

/// Answer of the caller's lookup of the parent event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParentLookup {
    Found,
    NotFound,
}

/// Verdict of check #13.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CausalCheck {
    NotReversal,
    ParentPresent,
    ParentMissing,
}

/// `reversal_of` is a byte string of exactly 16 bytes (ADR-0024 item 1). Any other type or
/// length fails.
fn read_parent(value: &CborValue<'_>) -> Result<EventId, RejectCode> {
    match value {
        CborValue::Bytes(raw) => EventId::try_from_slice(raw).map_err(|_| RejectCode::Malformed),
        _ => Err(RejectCode::Malformed),
    }
}

/// Reads `body.reversal_of`. Call after check #2 has passed. No key means the event is not a
/// reversal (`Ok(None)`). A root or body that is not a map is a shape defect owned by check
/// #2, so it is MALFORMED here, as in `check_journal`. The comparison with the event's own
/// id is `check_reversal_not_self` (ADR-0041 item 3), which the caller runs after this
/// function and after check #14.
pub fn extract_reversal_parent(root: &CborValue<'_>) -> Result<Option<EventId>, RejectCode> {
    let root_entries = as_map(root)?;
    let body_value = lookup(root_entries, KEY_BODY).ok_or(RejectCode::Malformed)?;
    let body = as_map(body_value)?;
    match lookup(body, KEY_REVERSAL_OF) {
        None => Ok(None),
        Some(value) => read_parent(value).map(Some),
    }
}

/// Turns the parent id and the caller's lookup into a verdict. Infallible: every shape defect
/// was already caught by `extract_reversal_parent`. Without a parent the lookup is ignored.
pub fn check_reversal_parent(parent: Option<EventId>, parent_lookup: ParentLookup) -> CausalCheck {
    match (parent, parent_lookup) {
        (None, _) => CausalCheck::NotReversal,
        (Some(_), ParentLookup::Found) => CausalCheck::ParentPresent,
        (Some(_), ParentLookup::NotFound) => CausalCheck::ParentMissing,
    }
}

/// Rejects a reversal that names its own event as the parent (ADR-0041 item 3). Call after
/// check #14 has cleared the device, in the same position as `extract_reversal_parent`. A
/// REVOKED or STALE device is quarantined by #14 before this check runs (ADR-0027 item 2,
/// ADR-0031 item 2). A shape defect of `reversal_of` is not this function's concern: it is
/// MALFORMED in `read_parent`, which runs before this function in the decide
/// stage (ADR-0024 item 2).
pub fn check_reversal_not_self(
    parent: Option<EventId>,
    event_id: &EventId,
) -> Result<(), RejectCode> {
    match parent {
        Some(found) if found == *event_id => Err(RejectCode::Malformed),
        _ => Ok(()),
    }
}
