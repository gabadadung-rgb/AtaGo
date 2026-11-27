//! Pure tests for pending-causal reprocessing (ADR-0078): depth bound, device head rule K1,
//! and the shape of the reports. No database.
#![allow(clippy::expect_used)]

use atago_admit::admit_material::{for_pending_reprocess, AdmitMaterial};
use atago_admit::constants::{depth_allowed, MAX_REPROCESS_DEPTH};
use atago_admit::error::WorkerError;
use atago_admit::inbox::{InboxRow, MarkOutcome};
use atago_admit::lookup_device::DeviceLookup;
use atago_admit::process_event::{
    Completion, EventResult, PendingEventReport, PendingResult, StuckReason,
};
use atago_core::decision::RejectCode;
use atago_core::device_record::{DeviceRecord, DeviceStatus};
use atago_core::ids::{DeviceId, Hash32};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn inbox(prev: [u8; 32]) -> InboxRow {
    InboxRow {
        tenant_id: [1; 16],
        event_id: [2; 16],
        device_id: [3; 16],
        prev_hash: prev,
        occurred_at_us: 0,
        payload: vec![0xA0],
        sig_ed25519: [0; 64],
        sig_mldsa65: vec![0; 3309],
        sig_actor_ed25519: [0; 64],
        approver_actor_id: None,
        sig_approver_ed25519: None,
    }
}

fn material(head: [u8; 32], with_device: bool) -> AdmitMaterial {
    let device = with_device.then(|| DeviceLookup {
        record: DeviceRecord {
            device_id: DeviceId::from_bytes([3; 16]),
            status: DeviceStatus::Active,
            ed25519_pub: [9; 32],
            mldsa65_pub: [8; 1952],
        },
        head: Hash32::from_bytes(head),
        last_accepted_occurred_at: None,
    });
    AdmitMaterial {
        tenant_id: [1; 16],
        owner_pub: [7; 32],
        device,
        actor: None,
        actor_cert: None,
        approver: None,
        parent: None,
    }
}

#[test]
fn depth_zero_up_to_the_last_level_is_allowed() {
    for depth in 0..MAX_REPROCESS_DEPTH {
        assert!(depth_allowed(depth), "depth {depth} must be allowed");
    }
}

#[test]
fn depth_at_and_above_the_bound_is_refused() {
    assert!(!depth_allowed(MAX_REPROCESS_DEPTH));
    assert!(!depth_allowed(MAX_REPROCESS_DEPTH + 1));
    assert!(!depth_allowed(u8::MAX));
}

#[test]
fn reprocess_uses_the_event_own_prev_hash_as_device_head() -> TestResult {
    let result = for_pending_reprocess(material([0xFF; 32], true), &inbox([0x11; 32]));
    let found = result.device.ok_or("device was dropped")?;
    assert_eq!(found.head, Hash32::from_bytes([0x11; 32]));
    Ok(())
}

#[test]
fn reprocess_changes_only_the_head() -> TestResult {
    let original = material([0xFF; 32], true);
    let result = for_pending_reprocess(original.clone(), &inbox([0x11; 32]));
    let mut expected = original;
    expected.device.as_mut().ok_or("no device in fixture")?.head = Hash32::from_bytes([0x11; 32]);
    assert_eq!(result, expected);
    Ok(())
}

#[test]
fn reprocess_leaves_a_missing_device_missing() {
    let result = for_pending_reprocess(material([0xFF; 32], false), &inbox([0x11; 32]));
    assert!(result.device.is_none());
}

#[test]
fn a_reprocess_reject_is_stuck_and_keeps_its_code() {
    let clock = StuckReason::ReprocessRejected(RejectCode::ClockDrift);
    let sig = StuckReason::ReprocessRejected(RejectCode::BadDeviceSig);
    assert_ne!(clock, sig);
    assert_ne!(clock, StuckReason::AdmissionInconsistent);
}

#[test]
fn reports_carry_the_errors_instead_of_hiding_them() {
    let report = PendingEventReport {
        event_id: [1; 16],
        device_id: [2; 16],
        result: PendingResult::Stuck(StuckReason::ReprocessRejected(RejectCode::ClockDrift)),
        cascaded: Vec::new(),
        cascade_error: Some(WorkerError::ReprocessDepthExceeded),
        mark_error: None,
    };
    assert_eq!(
        report.cascade_error,
        Some(WorkerError::ReprocessDepthExceeded)
    );
    let done = EventResult::Done {
        completion: Completion::Applied,
        mark: MarkOutcome::Marked,
        replayed_pending: vec![report],
        reprocess_error: Some(WorkerError::InvalidDatabaseValue),
    };
    assert!(matches!(
        done,
        EventResult::Done {
            reprocess_error: Some(WorkerError::InvalidDatabaseValue),
            ..
        }
    ));
}
