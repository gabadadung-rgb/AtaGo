//! Pure parts of `apply` and `outcome` (Step 6C-1): event validation, chain hash argument
//! order, outcome text, quarantine labels.

use atago_admit::apply::{ledger_event_hash, validate_event, AdmittedEvent, QuarantineReason};
use atago_admit::inbox::InboxRow;
use atago_admit::outcome::{parse_outcome, ApplyOutcome, InvalidEvent};
use atago_core::chain_hash::compute_event_hash;
use atago_core::decision::{Decision, RejectCode};
use atago_core::ids::Hash32;

const QUARANTINE_SQL: &str = include_str!("../../../db/migrations/0005_quarantine_and_pending.sql");
const MIGRATION_0014_SQL: &str =
    include_str!("../../../db/migrations/0014_offline_window_and_quarantine_release.sql");
const APPLY_SQL: &str = include_str!("../../../db/migrations/0007_apply_admitted.sql");
const TENANT: [u8; 16] = [0x11; 16];

fn inbox(tenant: [u8; 16]) -> InboxRow {
    InboxRow {
        tenant_id: tenant,
        event_id: [0x33; 16],
        device_id: [0x22; 16],
        prev_hash: [0x44; 32],
        occurred_at_us: 0x0102_0304_0506_0708,
        payload: vec![0xa1, 0x02, 0x03],
        sig_ed25519: [0; 64],
        sig_mldsa65: vec![0; 3309],
        sig_actor_ed25519: [0; 64],
        approver_actor_id: None,
        sig_approver_ed25519: None,
    }
}

fn event<'a>(
    decision: Decision,
    row: &'a InboxRow,
    reason: Option<QuarantineReason>,
) -> AdmittedEvent<'a> {
    AdmittedEvent {
        journal_policy: atago_core::type_registry::JournalPolicy::Required,
        decision,
        inbox: row,
        new_device_head: Some(Hash32::ZERO),
        reversal_of: None,
        quarantine_reason: reason,
        rows: &[],
    }
}

#[test]
fn reject_is_never_applied() {
    let row = inbox(TENANT);
    let item = event(Decision::Reject(RejectCode::Malformed), &row, None);
    assert_eq!(
        validate_event(&TENANT, &item),
        Err(InvalidEvent::RejectNotApplicable)
    );
}

#[test]
fn other_tenant_is_refused() {
    let row = inbox([0x99; 16]);
    let item = event(Decision::AdmitLedger, &row, None);
    assert_eq!(
        validate_event(&TENANT, &item),
        Err(InvalidEvent::TenantMismatch)
    );
}

#[test]
fn quarantine_needs_a_reason_and_others_must_not_have_one() {
    let row = inbox(TENANT);
    let reason = Some(QuarantineReason::DuplicateReversal);
    assert_eq!(
        validate_event(&TENANT, &event(Decision::Quarantine, &row, None)),
        Err(InvalidEvent::QuarantineReasonMismatch)
    );
    assert_eq!(
        validate_event(&TENANT, &event(Decision::AdmitLedger, &row, reason)),
        Err(InvalidEvent::QuarantineReasonMismatch)
    );
    assert_eq!(
        validate_event(&TENANT, &event(Decision::Quarantine, &row, reason)),
        Ok(())
    );
    assert_eq!(
        validate_event(&TENANT, &event(Decision::AdmitLedger, &row, None)),
        Ok(())
    );
    assert_eq!(
        validate_event(&TENANT, &event(Decision::PendingCausal, &row, None)),
        Ok(())
    );
}

#[test]
fn ledger_hash_uses_the_sad_4_3_argument_order() {
    let row = inbox(TENANT);
    let prev = Hash32::from_bytes([0x55; 32]);
    let mut manual = Vec::new();
    manual.extend_from_slice(&[0x55; 32]);
    manual.extend_from_slice(&[0x44; 32]);
    manual.extend_from_slice(&[0x33; 16]);
    manual.extend_from_slice(&[0xa1, 0x02, 0x03]);
    manual.extend_from_slice(&0x0102_0304_0506_0708_i64.to_be_bytes());
    assert_eq!(ledger_event_hash(&prev, &row), compute_event_hash(&manual));
}

#[test]
fn ledger_hash_depends_on_the_previous_head() {
    let row = inbox(TENANT);
    let first = ledger_event_hash(&Hash32::ZERO, &row);
    let second = ledger_event_hash(&Hash32::from_bytes([0x01; 32]), &row);
    assert_ne!(first, second);
}

#[test]
fn outcome_text_maps_and_unknown_text_fails_closed() {
    assert_eq!(parse_outcome("APPLIED"), Some(ApplyOutcome::Applied));
    assert_eq!(
        parse_outcome("ALREADY_APPLIED"),
        Some(ApplyOutcome::AlreadyApplied)
    );
    assert_eq!(
        parse_outcome("PENDING_RECORDED"),
        Some(ApplyOutcome::PendingRecorded)
    );
    assert_eq!(
        parse_outcome("QUARANTINED"),
        Some(ApplyOutcome::Quarantined)
    );
    assert_eq!(parse_outcome("applied"), None);
    assert_eq!(parse_outcome(""), None);
}

#[test]
fn outcome_texts_exist_in_apply_admitted() {
    for text in [
        "'APPLIED'",
        "'ALREADY_APPLIED'",
        "'PENDING_RECORDED'",
        "'QUARANTINED'",
    ] {
        assert!(
            APPLY_SQL.contains(text),
            "apply_admitted no longer returns {text}"
        );
    }
}

#[test]
fn quarantine_labels_match_the_schema_check() {
    for reason in [
        QuarantineReason::RevokedOrStaleDevice,
        QuarantineReason::DuplicateReversal,
    ] {
        let quoted = format!("'{}'", reason.label());
        assert!(
            QUARANTINE_SQL.contains(&quoted),
            "{} is not in the CHECK",
            reason.label()
        );
    }
    for reason in [
        QuarantineReason::ClockRollbackSuspected,
        QuarantineReason::OfflineWindowExceeded,
    ] {
        let quoted = format!("'{}'", reason.label());
        assert!(
            MIGRATION_0014_SQL.contains(&quoted),
            "{} is not in migration 0014 CHECK",
            reason.label()
        );
    }
}
