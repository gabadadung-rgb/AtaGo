//! Unique violation classes (SAD 7.3, ADR-0040, ADR-0041). Written before the code (red).

use atago_admit::constants::MAX_CHAIN_RETRIES;
use atago_admit::unique::{
    classify_unique_violation, retry_allowed, UniqueViolationKind, CONSTRAINT_CHAIN_FORK,
    CONSTRAINT_DUPLICATE_REVERSAL, CONSTRAINT_ENTRY_ID, CONSTRAINT_EVENT_PK,
};

const LEDGER_SQL: &str = include_str!("../../../db/migrations/0004_ledger_and_chain_heads.sql");

const ALL_KINDS: [UniqueViolationKind; 5] = [
    UniqueViolationKind::ChainFork,
    UniqueViolationKind::EntryIdCollision,
    UniqueViolationKind::DuplicateReversal,
    UniqueViolationKind::EventAlreadyStored,
    UniqueViolationKind::Other,
];

#[test]
fn each_known_name_maps_to_its_class() {
    let cases = [
        (
            "uq_append_only_ledger_tenant_prev_hash",
            UniqueViolationKind::ChainFork,
        ),
        (
            "uq_ledger_entries_tenant_entry_id",
            UniqueViolationKind::EntryIdCollision,
        ),
        (
            "uq_ledger_single_reversal_per_parent",
            UniqueViolationKind::DuplicateReversal,
        ),
        (
            "append_only_ledger_pkey",
            UniqueViolationKind::EventAlreadyStored,
        ),
    ];
    for (name, kind) in cases {
        assert_eq!(classify_unique_violation(name), kind, "{name}");
    }
}

#[test]
fn the_constants_hold_the_literal_names() {
    assert_eq!(
        CONSTRAINT_CHAIN_FORK,
        "uq_append_only_ledger_tenant_prev_hash"
    );
    assert_eq!(CONSTRAINT_ENTRY_ID, "uq_ledger_entries_tenant_entry_id");
    assert_eq!(
        CONSTRAINT_DUPLICATE_REVERSAL,
        "uq_ledger_single_reversal_per_parent"
    );
    assert_eq!(CONSTRAINT_EVENT_PK, "append_only_ledger_pkey");
}

#[test]
fn the_declared_names_exist_in_the_migration() {
    // The primary key name is implicit in the SQL (PostgreSQL default), so it is not checked
    // here. TODO: prove it through pg_constraint in the Step 6B-2 database test.
    for name in [
        CONSTRAINT_CHAIN_FORK,
        CONSTRAINT_ENTRY_ID,
        CONSTRAINT_DUPLICATE_REVERSAL,
    ] {
        assert!(
            LEDGER_SQL.contains(name),
            "{name} not found in migration 0004"
        );
    }
}

#[test]
fn event_hash_uniqueness_is_not_a_chain_fork() {
    let name = "uq_append_only_ledger_tenant_event_hash";
    assert!(LEDGER_SQL.contains(name));
    assert_eq!(classify_unique_violation(name), UniqueViolationKind::Other);
}

#[test]
fn unknown_names_are_other() {
    let names = [
        "",
        " ",
        "UQ_APPEND_ONLY_LEDGER_TENANT_PREV_HASH",
        "uq_append_only_ledger_tenant_prev_hash ",
        " uq_append_only_ledger_tenant_prev_hash",
        "uq_append_only_ledger_tenant_prev_hash_2",
        "uq_append_only_ledger",
        "chk_append_only_ledger_prev_ne_event",
        "sync_inbox_pkey",
        "APPEND_ONLY_LEDGER_PKEY",
    ];
    for name in names {
        assert_eq!(
            classify_unique_violation(name),
            UniqueViolationKind::Other,
            "{name:?}"
        );
    }
}

#[test]
fn only_a_chain_fork_may_retry() {
    for kind in ALL_KINDS {
        if kind == UniqueViolationKind::ChainFork {
            continue;
        }
        for retries in 0..=u8::MAX {
            assert!(!retry_allowed(kind, retries), "{kind:?} at {retries}");
        }
    }
}

#[test]
fn the_retry_budget_is_a_hard_limit() {
    let fork = UniqueViolationKind::ChainFork;
    for retries in 0..MAX_CHAIN_RETRIES {
        assert!(retry_allowed(fork, retries), "retry {retries}");
    }
    for retries in MAX_CHAIN_RETRIES..=u8::MAX {
        assert!(!retry_allowed(fork, retries), "retry {retries}");
    }
}
