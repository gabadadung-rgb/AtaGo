//! admit() check #13, reversal parent (SAD 5.1, section 5 row 13; ADR-0024)
//! and general non-POS journal multiset inversion verifier (ADR-0135).

use std::collections::BTreeSet;

use crate::cbor::CborValue;
use crate::constants::{KEY_BODY, KEY_REVERSAL_OF, UUID_LEN};
use crate::decision::RejectCode;
use crate::error::DomainError;
use crate::ids::EventId;
use crate::journal_rows::{JournalRow, JournalSide};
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

fn read_parent(value: &CborValue<'_>) -> Result<EventId, RejectCode> {
    match value {
        CborValue::Bytes(raw) => EventId::try_from_slice(raw).map_err(|_| RejectCode::Malformed),
        _ => Err(RejectCode::Malformed),
    }
}

/// Reads `body.reversal_of`. Call after check #2 has passed.
pub fn extract_reversal_parent(root: &CborValue<'_>) -> Result<Option<EventId>, RejectCode> {
    let root_entries = as_map(root)?;
    let body_value = lookup(root_entries, KEY_BODY).ok_or(RejectCode::Malformed)?;
    let body = as_map(body_value)?;
    match lookup(body, KEY_REVERSAL_OF) {
        None => Ok(None),
        Some(value) => read_parent(value).map(Some),
    }
}

/// Turns the parent id and the caller's lookup into a verdict.
pub fn check_reversal_parent(parent: Option<EventId>, parent_lookup: ParentLookup) -> CausalCheck {
    match (parent, parent_lookup) {
        (None, _) => CausalCheck::NotReversal,
        (Some(_), ParentLookup::Found) => CausalCheck::ParentPresent,
        (Some(_), ParentLookup::NotFound) => CausalCheck::ParentMissing,
    }
}

/// Rejects a reversal that names its own event as the parent (ADR-0041 item 3).
pub fn check_reversal_not_self(
    parent: Option<EventId>,
    event_id: &EventId,
) -> Result<(), RejectCode> {
    match parent {
        Some(found) if found == *event_id => Err(RejectCode::Malformed),
        _ => Ok(()),
    }
}

fn flipped_side(side: JournalSide) -> JournalSide {
    match side {
        JournalSide::Debit => JournalSide::Credit,
        JournalSide::Credit => JournalSide::Debit,
    }
}

fn side_rank(side: JournalSide) -> u8 {
    match side {
        JournalSide::Debit => 0,
        JournalSide::Credit => 1,
    }
}

/// Verifies that `reversal_entries` is the exact multiset `(account_code, flipped_side, amount_minor)`
/// inversion of `parent_entries` with strictly fresh, disjoint `entry_id`s (ADR-0024, ADR-0135).
pub fn verify_general_reversal_journal(
    parent_entries: &[JournalRow],
    reversal_entries: &[JournalRow],
) -> Result<(), DomainError> {
    if parent_entries.len() < 2 || parent_entries.len() != reversal_entries.len() {
        return Err(DomainError::InvalidPosPayload);
    }
    let mut parent_ids: BTreeSet<[u8; UUID_LEN]> = BTreeSet::new();
    let mut reversal_ids: BTreeSet<[u8; UUID_LEN]> = BTreeSet::new();
    let mut expected: Vec<(&str, JournalSide, i64)> = Vec::with_capacity(parent_entries.len());
    let mut actual: Vec<(&str, JournalSide, i64)> = Vec::with_capacity(reversal_entries.len());

    for row in parent_entries {
        if row.amount_minor <= 0 || !parent_ids.insert(row.entry_id) {
            return Err(DomainError::InvalidPosPayload);
        }
        expected.push((
            row.account_code.as_str(),
            flipped_side(row.side),
            row.amount_minor,
        ));
    }
    for row in reversal_entries {
        if row.amount_minor <= 0
            || parent_ids.contains(&row.entry_id)
            || !reversal_ids.insert(row.entry_id)
        {
            return Err(DomainError::InvalidPosPayload);
        }
        actual.push((row.account_code.as_str(), row.side, row.amount_minor));
    }

    expected.sort_by(|a, b| {
        a.0.cmp(b.0)
            .then_with(|| side_rank(a.1).cmp(&side_rank(b.1)))
            .then_with(|| a.2.cmp(&b.2))
    });
    actual.sort_by(|a, b| {
        a.0.cmp(b.0)
            .then_with(|| side_rank(a.1).cmp(&side_rank(b.1)))
            .then_with(|| a.2.cmp(&b.2))
    });
    if expected == actual {
        Ok(())
    } else {
        Err(DomainError::InvalidPosPayload)
    }
}
