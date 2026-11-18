//! admit(): the first failing check wins, for every pair of defects (ADR-0026 item 6, ADR-0027).
//! Each defect is injected alone (it must give its own result) and then in every pair (the
//! earlier check in ORDER must win, whatever order the defects were injected in).
//! The expected results below are written here, not taken from `support`, so the oracle and
//! the code under test do not share a source.
#![cfg(feature = "foundation-ed25519")]

mod common;
mod support;
mod vector_004;
mod vector_tahap_c;
mod vector_tahap_d;

use atago_core::decision::{Decision, RejectCode};
use support::{run, scenario_with, void_scenario_approver_only_in_body, Defect};

type Boxed = Box<dyn std::error::Error>;

/// Execution order of the checks (ADR-0027): #1, #2, #3, #7, #4, #6, #8, #9, #10, #11, #12,
/// #14, #13. The final ADMIT_LEDGER (#15) is the absence of every defect.
const ORDER: [Defect; 13] = [
    Defect::BadLength,        // #1
    Defect::TrailingByte,     // #2
    Defect::UnknownType,      // #3
    Defect::NoDevice,         // #7
    Defect::BadDeviceSig,     // #4
    Defect::BadActorSig,      // #6
    Defect::ChainGap,         // #8
    Defect::ClockDrift,       // #9
    Defect::Unbalanced,       // #10
    Defect::NoCertificate,    // #11
    Defect::StepUpMissing,    // #12
    Defect::DeviceRevoked,    // #14
    Defect::ReversalNoParent, // #13
];

const TESTED_PAIRS: usize = 75; // 13 * 12 / 2 = 78, minus the 3 excluded pairs

fn expected(defect: Defect) -> Decision {
    match defect {
        Defect::BadLength | Defect::TrailingByte => Decision::Reject(RejectCode::Malformed),
        Defect::UnknownType => Decision::Reject(RejectCode::UnknownType),
        Defect::NoDevice => Decision::Reject(RejectCode::UnknownDevice),
        Defect::BadDeviceSig => Decision::Reject(RejectCode::BadDeviceSig),
        Defect::BadActorSig => Decision::Reject(RejectCode::BadActorSig),
        Defect::ChainGap => Decision::Reject(RejectCode::DeviceChainGap),
        Defect::ClockDrift => Decision::Reject(RejectCode::ClockDrift),
        Defect::Unbalanced => Decision::Reject(RejectCode::Unbalanced),
        Defect::NoCertificate => Decision::Reject(RejectCode::ForbiddenCapability),
        Defect::StepUpMissing => Decision::Reject(RejectCode::StepUpRequired),
        Defect::DeviceRevoked => Decision::Quarantine,
        Defect::ReversalNoParent => Decision::PendingCausal,
    }
}

/// Pairs that cannot be tested, with the reason:
/// - #1 and #2 give the same code (MALFORMED), so their order cannot be observed. The order is
///   guaranteed by the `Shaped` type, not by this table.
/// - #3 and #12 contradict each other: the step-up policy comes from the registry entry of the
///   type, and #3 means the registry has no such entry.
/// - #7 and #14 contradict each other: the device status lives on the device record, and #7
///   means there is no record.
fn is_excluded(first: Defect, second: Defect) -> bool {
    matches!(
        (first, second),
        (Defect::BadLength, Defect::TrailingByte)
            | (Defect::UnknownType, Defect::StepUpMissing)
            | (Defect::NoDevice, Defect::DeviceRevoked)
    )
}

fn decide(defects: &[Defect]) -> Result<Decision, Boxed> {
    Ok(run(&scenario_with(defects)?))
}

#[test]
fn the_base_event_is_admitted() -> Result<(), Boxed> {
    assert_eq!(decide(&[])?, Decision::AdmitLedger);
    Ok(())
}

#[test]
fn every_defect_alone_gives_its_own_result() -> Result<(), Boxed> {
    for defect in ORDER {
        assert_eq!(decide(&[defect])?, expected(defect), "defect: {defect:?}");
    }
    Ok(())
}

#[test]
fn the_expected_results_are_distinct_so_the_order_is_observable() {
    let mut seen: Vec<Decision> = Vec::new();
    for defect in ORDER {
        let result = expected(defect);
        if !seen.contains(&result) {
            seen.push(result);
        }
    }
    // 13 defects, and only #1 and #2 share a result.
    assert_eq!(seen.len(), 12);
}

#[test]
fn the_earlier_check_wins_for_every_pair_of_defects() -> Result<(), Boxed> {
    let mut tested = 0usize;
    for (index, first) in ORDER.iter().enumerate() {
        for second in ORDER.iter().skip(index + 1) {
            if is_excluded(*first, *second) {
                continue;
            }
            for injected in [[*first, *second], [*second, *first]] {
                assert_eq!(
                    decide(&injected)?,
                    expected(*first),
                    "pair: {first:?} before {second:?}, injected as {injected:?}"
                );
            }
            tested += 1;
        }
    }
    assert_eq!(tested, TESTED_PAIRS);
    Ok(())
}

#[test]
fn a_malformed_payload_hides_an_unbalanced_journal() -> Result<(), Boxed> {
    let malformed = Decision::Reject(RejectCode::Malformed);
    assert_eq!(
        decide(&[Defect::TrailingByte, Defect::Unbalanced])?,
        malformed
    );
    Ok(())
}

#[test]
fn a_malformed_payload_hides_a_reversal_without_parent() -> Result<(), Boxed> {
    let malformed = Decision::Reject(RejectCode::Malformed);
    assert_eq!(
        decide(&[Defect::TrailingByte, Defect::ReversalNoParent])?,
        malformed
    );
    Ok(())
}

#[test]
fn an_unknown_type_hides_an_unbalanced_journal() -> Result<(), Boxed> {
    let unknown = Decision::Reject(RejectCode::UnknownType);
    assert_eq!(decide(&[Defect::UnknownType, Defect::Unbalanced])?, unknown);
    Ok(())
}

#[test]
fn a_revoked_device_with_broken_crypto_is_rejected_not_quarantined() -> Result<(), Boxed> {
    for (broken, code) in [
        (Defect::BadDeviceSig, RejectCode::BadDeviceSig),
        (Defect::BadActorSig, RejectCode::BadActorSig),
    ] {
        assert_eq!(
            decide(&[Defect::DeviceRevoked, broken])?,
            Decision::Reject(code),
            "broken: {broken:?}"
        );
    }
    Ok(())
}

#[test]
fn the_approver_is_read_from_the_envelope_not_from_the_body() -> Result<(), Boxed> {
    // The signed payload names an approver inside `body`, but the envelope carries none.
    let scenario = void_scenario_approver_only_in_body()?;
    assert_eq!(run(&scenario), Decision::Reject(RejectCode::StepUpRequired));
    Ok(())
}
