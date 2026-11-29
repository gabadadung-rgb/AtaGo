//! Pure tests for `plan_disposition` (Step 6D-2, ADR-0084). The `Decision` is given directly:
//! the full success path of `admit()` under `Production` is out of reach of this crate.

use atago_admit::apply::QuarantineReason;
use atago_admit::apply_plan::{plan_disposition, ApplyPlan, Disposition};
use atago_admit::error::WorkerError;
use atago_admit::inbox::InboxRow;
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, KEY_ACCOUNT_CODE, KEY_ACTOR_ID, KEY_AMOUNT_MINOR, KEY_BODY,
    KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_REVERSAL_OF, KEY_SCHEMA, KEY_TYPE,
    MLDSA65_SIG_LEN,
};
use atago_core::decision::{
    AdmitOutcome, Decision, QuarantineReason as CoreQuarantineReason, RejectCode,
};
use atago_core::device_head::next_device_head;
use atago_core::ids::{DeviceId, EventId, Hash32};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::preimage::device_preimage;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const EVENT: [u8; 16] = [0x03; 16];
const DEVICE: [u8; 16] = [0x04; 16];
const ACTOR: [u8; 16] = [0x05; 16];
const PARENT: [u8; 16] = [0x07; 16];
const ENTRY_A: [u8; 16] = [0xE1; 16];
const ENTRY_B: [u8; 16] = [0xE2; 16];
const DEVICE_PREV: [u8; 32] = [0x08; 32];
const OCCURRED_AT_US: i64 = 1_700_000_000_000_001;
const AMOUNT: u64 = 1500;

fn entry_row<'a>(
    entry_id: &'a [u8; 16],
    account: &'a str,
    direction: &'a str,
) -> Vec<(&'a str, CborValue<'a>)> {
    vec![
        (KEY_ENTRY_ID, CborValue::Bytes(entry_id)),
        (KEY_ACCOUNT_CODE, CborValue::Text(account)),
        (KEY_DIRECTION, CborValue::Text(direction)),
        (KEY_AMOUNT_MINOR, CborValue::Uint(AMOUNT)),
    ]
}

/// Payload with optional `reversal_of` bytes and optional two balanced journal rows.
fn payload(
    reversal_of: Option<&[u8]>,
    with_entries: bool,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut body = vec![(KEY_ACTOR_ID, CborValue::Bytes(&ACTOR))];
    if let Some(parent) = reversal_of {
        body.push((KEY_REVERSAL_OF, CborValue::Bytes(parent)));
    }
    if with_entries {
        body.push((
            KEY_ENTRIES,
            CborValue::MapList(vec![
                entry_row(&ENTRY_A, "ACC_A", DIRECTION_DEBIT),
                entry_row(&ENTRY_B, "ACC_B", DIRECTION_CREDIT),
            ]),
        ));
    }
    let root = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(1)),
        (KEY_TYPE, CborValue::Text("test.event")),
        (KEY_BODY, CborValue::Map(body)),
    ]);
    Ok(encode(&root)?)
}

fn inbox_with(payload: Vec<u8>) -> InboxRow {
    InboxRow {
        tenant_id: [0x01; 16],
        event_id: EVENT,
        device_id: DEVICE,
        prev_hash: DEVICE_PREV,
        occurred_at_us: OCCURRED_AT_US,
        payload,
        sig_ed25519: [0; 64],
        sig_mldsa65: vec![0; MLDSA65_SIG_LEN],
        sig_actor_ed25519: [0; 64],
        approver_actor_id: None,
        sig_approver_ed25519: None,
    }
}

fn expected_head(inbox: &InboxRow) -> Result<Hash32, Box<dyn std::error::Error>> {
    let preimage = device_preimage(
        &DeviceId::from_bytes(inbox.device_id),
        &EventId::from_bytes(inbox.event_id),
        &Hash32::from_bytes(inbox.prev_hash),
        inbox.occurred_at_us,
        &inbox.payload,
    );
    Ok(next_device_head(&preimage)?)
}

fn outcome_of(decision: Decision) -> AdmitOutcome {
    let quarantine_reason = match decision {
        Decision::Quarantine => Some(CoreQuarantineReason::RevokedOrStaleDevice),
        _ => None,
    };
    AdmitOutcome {
        decision,
        quarantine_reason,
    }
}

fn plan_of(decision: Decision, inbox: &InboxRow) -> Result<ApplyPlan, Box<dyn std::error::Error>> {
    match plan_disposition(
        outcome_of(decision),
        inbox,
        &atago_core::type_registry::TypeRegistry::new(),
    )? {
        Disposition::Apply(plan) => Ok(plan),
        Disposition::Reject(code) => Err(format!("expected a plan, got Reject({code:?})").into()),
    }
}

// ---------- Reject ----------

#[test]
fn every_reject_code_gives_a_reject_and_no_plan() -> TestResult {
    let inbox = inbox_with(payload(None, true)?);
    for code in RejectCode::ALL {
        let disposition = plan_disposition(
            outcome_of(Decision::Reject(code)),
            &inbox,
            &atago_core::type_registry::TypeRegistry::new(),
        )?;
        assert_eq!(disposition, Disposition::Reject(code));
    }
    Ok(())
}

#[test]
fn a_reject_does_not_need_a_readable_payload() -> TestResult {
    let inbox = inbox_with(vec![0xFF, 0x00]);
    let disposition = plan_disposition(
        outcome_of(Decision::Reject(RejectCode::Malformed)),
        &inbox,
        &atago_core::type_registry::TypeRegistry::new(),
    )?;
    assert_eq!(disposition, Disposition::Reject(RejectCode::Malformed));
    Ok(())
}

// ---------- AdmitLedger ----------

#[test]
fn admit_ledger_fills_rows_and_the_device_head() -> TestResult {
    let inbox = inbox_with(payload(None, true)?);
    let plan = plan_of(Decision::AdmitLedger, &inbox)?;
    assert_eq!(plan.decision, Decision::AdmitLedger);
    assert_eq!(plan.new_device_head, Some(expected_head(&inbox)?));
    assert_eq!(plan.reversal_of, None);
    assert_eq!(plan.quarantine_reason, None);
    assert_eq!(
        plan.rows,
        vec![
            JournalRow {
                entry_id: ENTRY_A,
                account_code: "ACC_A".to_owned(),
                side: JournalSide::Debit,
                amount_minor: i64::try_from(AMOUNT)?,
            },
            JournalRow {
                entry_id: ENTRY_B,
                account_code: "ACC_B".to_owned(),
                side: JournalSide::Credit,
                amount_minor: i64::try_from(AMOUNT)?,
            },
        ]
    );
    Ok(())
}

#[test]
fn the_device_head_depends_on_every_preimage_field() -> TestResult {
    let base = inbox_with(payload(None, true)?);
    let base_head = plan_of(Decision::AdmitLedger, &base)?.new_device_head;
    let mut changed = Vec::new();
    let mut other_device = base.clone();
    other_device.device_id = [0x44; 16];
    changed.push(other_device);
    let mut other_event = base.clone();
    other_event.event_id = [0x45; 16];
    changed.push(other_event);
    let mut other_prev = base.clone();
    other_prev.prev_hash = [0x46; 32];
    changed.push(other_prev);
    let mut other_time = base.clone();
    other_time.occurred_at_us = OCCURRED_AT_US + 1;
    changed.push(other_time);
    for inbox in &changed {
        assert_ne!(
            plan_of(Decision::AdmitLedger, inbox)?.new_device_head,
            base_head
        );
    }
    Ok(())
}

#[test]
fn admit_ledger_of_a_reversal_keeps_its_parent_and_rows() -> TestResult {
    let inbox = inbox_with(payload(Some(&PARENT), true)?);
    let plan = plan_of(Decision::AdmitLedger, &inbox)?;
    assert_eq!(plan.reversal_of, Some(EventId::from_bytes(PARENT)));
    assert_eq!(plan.rows.len(), 2);
    Ok(())
}

#[test]
fn admit_ledger_without_entries_passes_empty_rows_through() -> TestResult {
    let inbox = inbox_with(payload(None, false)?);
    let plan = plan_of(Decision::AdmitLedger, &inbox)?;
    assert!(plan.rows.is_empty());
    Ok(())
}

// ---------- PendingCausal ----------

#[test]
fn pending_causal_keeps_the_parent_and_no_rows() -> TestResult {
    let inbox = inbox_with(payload(Some(&PARENT), true)?);
    let plan = plan_of(Decision::PendingCausal, &inbox)?;
    assert_eq!(plan.decision, Decision::PendingCausal);
    assert_eq!(plan.reversal_of, Some(EventId::from_bytes(PARENT)));
    assert!(plan.rows.is_empty());
    assert_eq!(plan.quarantine_reason, None);
    assert_eq!(plan.new_device_head, Some(expected_head(&inbox)?));
    Ok(())
}

#[test]
fn pending_causal_without_a_parent_is_inconsistent() -> TestResult {
    let inbox = inbox_with(payload(None, false)?);
    let result = plan_disposition(
        outcome_of(Decision::PendingCausal),
        &inbox,
        &atago_core::type_registry::TypeRegistry::new(),
    );
    assert_eq!(result, Err(WorkerError::AdmissionInconsistent));
    Ok(())
}

// ---------- Quarantine ----------

#[test]
fn quarantine_has_the_device_reason_and_no_rows() -> TestResult {
    let inbox = inbox_with(payload(None, true)?);
    let plan = plan_of(Decision::Quarantine, &inbox)?;
    assert_eq!(plan.decision, Decision::Quarantine);
    assert_eq!(
        plan.quarantine_reason,
        Some(QuarantineReason::RevokedOrStaleDevice)
    );
    assert!(plan.rows.is_empty());
    assert_eq!(plan.new_device_head, Some(expected_head(&inbox)?));
    Ok(())
}

#[test]
fn quarantine_keeps_a_readable_reversal_parent() -> TestResult {
    let inbox = inbox_with(payload(Some(&PARENT), false)?);
    let plan = plan_of(Decision::Quarantine, &inbox)?;
    assert_eq!(plan.reversal_of, Some(EventId::from_bytes(PARENT)));
    Ok(())
}

#[test]
fn quarantine_with_an_unreadable_reversal_of_has_no_parent_and_is_not_an_error() -> TestResult {
    // Check #14 quarantines before check #13 runs (ADR-0027), so this payload can reach here.
    let inbox = inbox_with(payload(Some(&PARENT[..15]), false)?);
    let plan = plan_of(Decision::Quarantine, &inbox)?;
    assert_eq!(plan.reversal_of, None);
    Ok(())
}

// ---------- states admit() must make impossible ----------

#[test]
fn a_decision_to_apply_with_an_unreadable_payload_is_inconsistent() {
    let inbox = inbox_with(vec![0xFF, 0x00]);
    for decision in [
        Decision::AdmitLedger,
        Decision::PendingCausal,
        Decision::Quarantine,
    ] {
        assert_eq!(
            plan_disposition(
                outcome_of(decision),
                &inbox,
                &atago_core::type_registry::TypeRegistry::new()
            ),
            Err(WorkerError::AdmissionInconsistent),
            "{decision:?}"
        );
    }
}

#[test]
fn admit_ledger_with_an_unreadable_reversal_of_is_inconsistent() -> TestResult {
    let inbox = inbox_with(payload(Some(&PARENT[..15]), false)?);
    assert_eq!(
        plan_disposition(
            outcome_of(Decision::AdmitLedger),
            &inbox,
            &atago_core::type_registry::TypeRegistry::new()
        ),
        Err(WorkerError::AdmissionInconsistent)
    );
    Ok(())
}

#[test]
fn admit_ledger_with_unbalanced_rows_is_inconsistent() -> TestResult {
    let body = vec![
        (KEY_ACTOR_ID, CborValue::Bytes(&ACTOR)),
        (
            KEY_ENTRIES,
            CborValue::MapList(vec![entry_row(&ENTRY_A, "ACC_A", DIRECTION_DEBIT)]),
        ),
    ];
    let root = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(1)),
        (KEY_TYPE, CborValue::Text("test.event")),
        (KEY_BODY, CborValue::Map(body)),
    ]);
    let inbox = inbox_with(encode(&root)?);
    assert_eq!(
        plan_disposition(
            outcome_of(Decision::AdmitLedger),
            &inbox,
            &atago_core::type_registry::TypeRegistry::new()
        ),
        Err(WorkerError::AdmissionInconsistent)
    );
    Ok(())
}

// ---------- as_admitted ----------

#[test]
fn as_admitted_borrows_every_value_of_the_plan() -> TestResult {
    let inbox = inbox_with(payload(Some(&PARENT), true)?);
    let plan = plan_of(Decision::AdmitLedger, &inbox)?;
    let event = plan.as_admitted(&inbox);
    assert_eq!(event.decision, plan.decision);
    assert_eq!(event.new_device_head, plan.new_device_head);
    assert_eq!(event.reversal_of, plan.reversal_of);
    assert_eq!(event.quarantine_reason, plan.quarantine_reason);
    assert_eq!(event.rows, plan.rows.as_slice());
    assert!(std::ptr::eq(event.inbox, &inbox));
    Ok(())
}

#[test]
fn quarantine_maps_rollback_and_offline_window_reasons() -> TestResult {
    let inbox = inbox_with(payload(None, false)?);
    let rollback = plan_disposition(
        AdmitOutcome {
            decision: Decision::Quarantine,
            quarantine_reason: Some(CoreQuarantineReason::ClockRollbackSuspected),
        },
        &inbox,
        &atago_core::type_registry::TypeRegistry::new(),
    )?;
    assert_eq!(
        match rollback {
            Disposition::Apply(p) => p.quarantine_reason,
            Disposition::Reject(c) => return Err(format!("unexpected {c:?}").into()),
        },
        Some(QuarantineReason::ClockRollbackSuspected)
    );

    let offline = plan_disposition(
        AdmitOutcome {
            decision: Decision::Quarantine,
            quarantine_reason: Some(CoreQuarantineReason::OfflineWindowExceeded),
        },
        &inbox,
        &atago_core::type_registry::TypeRegistry::new(),
    )?;
    assert_eq!(
        match offline {
            Disposition::Apply(p) => p.quarantine_reason,
            Disposition::Reject(c) => return Err(format!("unexpected {c:?}").into()),
        },
        Some(QuarantineReason::OfflineWindowExceeded)
    );
    Ok(())
}

#[test]
fn missing_or_unexpected_quarantine_reason_is_inconsistent() -> TestResult {
    let inbox = inbox_with(payload(None, true)?);
    assert_eq!(
        plan_disposition(
            AdmitOutcome {
                decision: Decision::Quarantine,
                quarantine_reason: None,
            },
            &inbox,
            &atago_core::type_registry::TypeRegistry::new(),
        ),
        Err(WorkerError::AdmissionInconsistent)
    );
    assert_eq!(
        plan_disposition(
            AdmitOutcome {
                decision: Decision::AdmitLedger,
                quarantine_reason: Some(CoreQuarantineReason::OfflineWindowExceeded),
            },
            &inbox,
            &atago_core::type_registry::TypeRegistry::new(),
        ),
        Err(WorkerError::AdmissionInconsistent)
    );
    Ok(())
}
