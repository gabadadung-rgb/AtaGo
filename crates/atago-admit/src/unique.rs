//! Classes of `unique_violation` raised while applying an event (SAD 7.3, ADR-0040, ADR-0041).
//!
//! Only a chain fork may start a chain retry. Every other class, and every unknown name, must
//! not: an unknown name fails closed as `Other`. The names below are read from
//! `db/migrations/0004_ledger_and_chain_heads.sql`.

use crate::constants::MAX_CHAIN_RETRIES;

/// `UNIQUE (tenant_id, prev_event_hash)`: another event took this chain position (SAD 7.3 item 4).
pub const CONSTRAINT_CHAIN_FORK: &str = "uq_append_only_ledger_tenant_prev_hash";
/// `UNIQUE (tenant_id, entry_id)` on `ledger_entries` (ADR-0040 item 2).
pub const CONSTRAINT_ENTRY_ID: &str = "uq_ledger_entries_tenant_entry_id";
/// Unique partial index on `(tenant_id, reversal_of)` (ADR-0041 item 1).
pub const CONSTRAINT_DUPLICATE_REVERSAL: &str = "uq_ledger_single_reversal_per_parent";
/// Primary key `(tenant_id, event_id)` of `append_only_ledger`. The SQL does not name it, so this
/// is the PostgreSQL default name. TODO: prove it through `pg_constraint` (Step 6B-2).
pub const CONSTRAINT_EVENT_PK: &str = "append_only_ledger_pkey";

/// What a unique violation means for the worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UniqueViolationKind {
    /// Rollback, read the new head, hash and seal again (SAD 7.3 item 4).
    ChainFork,
    /// The same `entry_id` in another event. Never a chain retry (ADR-0040 item 3).
    /// TODO(spec): the final result for the event is not decided (SAD 14).
    EntryIdCollision,
    /// A second reversal of one parent: quarantine as `DUPLICATE_REVERSAL` (ADR-0041).
    DuplicateReversal,
    /// The `event_id` is already stored: `ALREADY_APPLIED`, the head does not move (SAD 7.3 item 5).
    EventAlreadyStored,
    /// Any other name, including `uq_append_only_ledger_tenant_event_hash`. Fail closed.
    Other,
}

/// Classifies by the exact constraint name. Case and spaces matter. Pass `""` when the database
/// gave no name.
pub fn classify_unique_violation(constraint_name: &str) -> UniqueViolationKind {
    match constraint_name {
        CONSTRAINT_CHAIN_FORK => UniqueViolationKind::ChainFork,
        CONSTRAINT_ENTRY_ID => UniqueViolationKind::EntryIdCollision,
        CONSTRAINT_DUPLICATE_REVERSAL => UniqueViolationKind::DuplicateReversal,
        CONSTRAINT_EVENT_PK => UniqueViolationKind::EventAlreadyStored,
        _ => UniqueViolationKind::Other,
    }
}

/// True only for a chain fork with retries left. `retries_done` counts retries already made.
pub const fn retry_allowed(kind: UniqueViolationKind, retries_done: u8) -> bool {
    matches!(kind, UniqueViolationKind::ChainFork) && retries_done < MAX_CHAIN_RETRIES
}
