//! PostgreSQL SQLSTATE classification tests.
//! Unknown values fail closed and known unique constraints retain their existing classes.

use atago_admit::pg_error::{classify_closed, classify_sqlstate, PgErrorClass};
use atago_admit::unique::{
    UniqueViolationKind, CONSTRAINT_CHAIN_FORK, CONSTRAINT_DUPLICATE_REVERSAL, CONSTRAINT_ENTRY_ID,
    CONSTRAINT_EVENT_PK,
};

#[test]
fn known_unique_constraints_keep_their_existing_classes() {
    let cases = [
        (CONSTRAINT_CHAIN_FORK, UniqueViolationKind::ChainFork),
        (CONSTRAINT_ENTRY_ID, UniqueViolationKind::EntryIdCollision),
        (
            CONSTRAINT_DUPLICATE_REVERSAL,
            UniqueViolationKind::DuplicateReversal,
        ),
        (CONSTRAINT_EVENT_PK, UniqueViolationKind::EventAlreadyStored),
    ];

    for (constraint, expected) in cases {
        assert_eq!(
            classify_sqlstate("23505", Some(constraint)),
            PgErrorClass::Unique(expected)
        );
    }
}

#[test]
fn unknown_or_missing_unique_constraint_fails_closed() {
    let names = [
        None,
        Some(""),
        Some("unknown_constraint"),
        Some("UQ_APPEND_ONLY_LEDGER_TENANT_PREV_HASH"),
        Some(" uq_append_only_ledger_tenant_prev_hash"),
    ];

    for constraint in names {
        assert_eq!(
            classify_sqlstate("23505", constraint),
            PgErrorClass::Unique(UniqueViolationKind::Other)
        );
    }
}

#[test]
fn insufficient_privilege_maps_to_permission_denied() {
    assert_eq!(
        classify_sqlstate("42501", None),
        PgErrorClass::PermissionDenied
    );
}

#[test]
fn connection_exception_class_maps_to_unavailable() {
    for sqlstate in ["08000", "08006"] {
        assert_eq!(classify_sqlstate(sqlstate, None), PgErrorClass::Unavailable);
    }
}

#[test]
fn server_shutdown_maps_to_unavailable() {
    assert_eq!(classify_sqlstate("57P01", None), PgErrorClass::Unavailable);
}

#[test]
fn serialization_and_other_errors_do_not_become_unavailable() {
    for sqlstate in ["40001", "23503", "XX000"] {
        assert_eq!(
            classify_sqlstate(sqlstate, None),
            PgErrorClass::Other(sqlstate.to_owned())
        );
    }
}

#[test]
fn malformed_sqlstates_fail_closed() {
    for sqlstate in ["", "400", "4000a", "abcde", "23505\n"] {
        assert_eq!(
            classify_sqlstate(sqlstate, None),
            PgErrorClass::Other(sqlstate.to_owned())
        );
    }
}

#[test]
fn closed_connection_is_unavailable() {
    assert_eq!(classify_closed(true), Some(PgErrorClass::Unavailable));
}

#[test]
fn open_connection_is_not_classified_as_unavailable() {
    assert_eq!(classify_closed(false), None);
}
