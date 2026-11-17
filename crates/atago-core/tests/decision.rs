//! ADR-0005: enum tertutup hasil admit() dan string keputusan segel.

use atago_core::decision::{Decision, RejectCode};

#[test]
fn reject_code_has_exactly_ten_variants() {
    assert_eq!(RejectCode::ALL.len(), 10);
}

#[test]
fn reject_code_names_match_sad_table_in_order() {
    let names: Vec<&str> = RejectCode::ALL.iter().map(|c| c.name()).collect();
    assert_eq!(
        names,
        vec![
            "MALFORMED",
            "UNKNOWN_TYPE",
            "BAD_DEVICE_SIG",
            "BAD_ACTOR_SIG",
            "UNKNOWN_DEVICE",
            "DEVICE_CHAIN_GAP",
            "CLOCK_DRIFT",
            "UNBALANCED",
            "FORBIDDEN_CAPABILITY",
            "STEP_UP_REQUIRED",
        ]
    );
}

#[test]
fn already_applied_is_not_a_reject_code() {
    assert!(RejectCode::ALL
        .iter()
        .all(|c| c.name() != "ALREADY_APPLIED"));
}

#[test]
fn non_reject_decisions_have_seal_labels() {
    assert_eq!(Decision::AdmitLedger.seal_label(), Some("ADMIT_LEDGER"));
    assert_eq!(Decision::PendingCausal.seal_label(), Some("PENDING_CAUSAL"));
    assert_eq!(Decision::Quarantine.seal_label(), Some("QUARANTINE"));
}

#[test]
fn reject_is_never_sealed() {
    for code in RejectCode::ALL {
        assert_eq!(Decision::Reject(code).seal_label(), None);
    }
}
