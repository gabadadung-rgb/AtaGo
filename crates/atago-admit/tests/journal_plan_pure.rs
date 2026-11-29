//! Pure tests for the journal policy of a plan (ADR-0120 item 2): `normalize_journal_plan`,
//! `journal_policy_label`, and the policy that `plan_disposition*` reads from the registry.
//! No database. Money-affecting direction: a `Required` event never loses its journal.

use atago_admit::apply::{QuarantineReason, QUARANTINE_REASON_UNEXPECTED_JOURNAL_ROWS};
use atago_admit::apply_plan::{
    plan_disposition, plan_disposition_for_reprocess, ApplyPlan, Disposition,
};
use atago_admit::inbox::InboxRow;
use atago_admit::journal_plan::{
    journal_policy_label, normalize_journal_plan, JOURNAL_POLICY_FORBIDDEN, JOURNAL_POLICY_REQUIRED,
};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, KEY_ACCOUNT_CODE, KEY_ACTOR_ID, KEY_AMOUNT_MINOR, KEY_BODY,
    KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_SCHEMA, KEY_TYPE, MLDSA65_SIG_LEN,
};
use atago_core::decision::{AdmitOutcome, Decision};
use atago_core::ids::{EventId, Hash32};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ACTOR: [u8; 16] = [0x05; 16];
const ENTRY_A: [u8; 16] = [0xE1; 16];
const ENTRY_B: [u8; 16] = [0xE2; 16];
const PARENT: [u8; 16] = [0x07; 16];
const HEAD: [u8; 32] = [0x55; 32];
const TYPE_FORBIDDEN: &str = "catalog_item";
const TYPE_REQUIRED: &str = "sale";
const TYPE_UNREGISTERED: &str = "never_registered";

fn rows() -> Vec<JournalRow> {
    vec![
        JournalRow {
            entry_id: ENTRY_A,
            account_code: "CASH".to_owned(),
            side: JournalSide::Debit,
            amount_minor: 100,
        },
        JournalRow {
            entry_id: ENTRY_B,
            account_code: "SALES".to_owned(),
            side: JournalSide::Credit,
            amount_minor: 100,
        },
    ]
}

fn plan(decision: Decision, policy: JournalPolicy, with_rows: bool) -> ApplyPlan {
    ApplyPlan {
        decision,
        new_device_head: Some(Hash32::from_bytes(HEAD)),
        reversal_of: matches!(decision, Decision::PendingCausal)
            .then(|| EventId::from_bytes(PARENT)),
        quarantine_reason: matches!(decision, Decision::Quarantine)
            .then_some(QuarantineReason::RevokedOrStaleDevice),
        rows: if with_rows { rows() } else { Vec::new() },
        journal_policy: policy,
    }
}

// ---------- normalize_journal_plan: four directions for ADMIT_LEDGER ----------

#[test]
fn required_without_rows_becomes_no_journal_rows_quarantine() -> TestResult {
    let out = normalize_journal_plan(&plan(Decision::AdmitLedger, JournalPolicy::Required, false))?;
    assert_eq!(out.decision, Decision::Quarantine);
    assert_eq!(out.quarantine_reason, Some(QuarantineReason::NoJournalRows));
    assert!(out.rows.is_empty());
    Ok(())
}

#[test]
fn forbidden_with_rows_becomes_unexpected_journal_rows_quarantine() -> TestResult {
    let out = normalize_journal_plan(&plan(Decision::AdmitLedger, JournalPolicy::Forbidden, true))?;
    assert_eq!(out.decision, Decision::Quarantine);
    assert_eq!(
        out.quarantine_reason,
        Some(QuarantineReason::UnexpectedJournalRows)
    );
    assert!(out.rows.is_empty());
    Ok(())
}

#[test]
fn forbidden_without_rows_passes_through_unchanged() -> TestResult {
    let original = plan(Decision::AdmitLedger, JournalPolicy::Forbidden, false);
    assert_eq!(normalize_journal_plan(&original)?, original);
    Ok(())
}

#[test]
fn required_with_rows_passes_through_unchanged() -> TestResult {
    let original = plan(Decision::AdmitLedger, JournalPolicy::Required, true);
    assert_eq!(normalize_journal_plan(&original)?, original);
    Ok(())
}

#[test]
fn other_decisions_pass_through_for_every_policy_and_rows() -> TestResult {
    for policy in [JournalPolicy::Required, JournalPolicy::Forbidden] {
        for decision in [Decision::PendingCausal, Decision::Quarantine] {
            for with_rows in [false, true] {
                let original = plan(decision, policy, with_rows);
                assert_eq!(normalize_journal_plan(&original)?, original);
            }
        }
    }
    Ok(())
}

#[test]
fn quarantine_conversion_keeps_policy_head_and_reversal() -> TestResult {
    let out = normalize_journal_plan(&plan(Decision::AdmitLedger, JournalPolicy::Forbidden, true))?;
    assert_eq!(out.journal_policy, JournalPolicy::Forbidden);
    assert_eq!(out.new_device_head, Some(Hash32::from_bytes(HEAD)));
    let reprocess = ApplyPlan {
        new_device_head: None,
        ..plan(Decision::AdmitLedger, JournalPolicy::Required, false)
    };
    assert_eq!(normalize_journal_plan(&reprocess)?.new_device_head, None);
    Ok(())
}

// ---------- labels and reason text (frozen by migration 0019) ----------

#[test]
fn policy_labels_match_migration_0019() {
    assert_eq!(journal_policy_label(JournalPolicy::Required), "REQUIRED");
    assert_eq!(journal_policy_label(JournalPolicy::Forbidden), "FORBIDDEN");
    assert_eq!(JOURNAL_POLICY_REQUIRED, "REQUIRED");
    assert_eq!(JOURNAL_POLICY_FORBIDDEN, "FORBIDDEN");
}

#[test]
fn unexpected_journal_rows_label_matches_migration_0019() {
    assert_eq!(
        QuarantineReason::UnexpectedJournalRows.label(),
        "UNEXPECTED_JOURNAL_ROWS"
    );
    assert_eq!(
        QUARANTINE_REASON_UNEXPECTED_JOURNAL_ROWS,
        "UNEXPECTED_JOURNAL_ROWS"
    );
}

// ---------- plan_disposition reads the policy from the registry, never from the rows ----------

fn entry_row<'a>(
    entry_id: &'a [u8; 16],
    account: &'a str,
    direction: &'a str,
) -> Vec<(&'a str, CborValue<'a>)> {
    vec![
        (KEY_ENTRY_ID, CborValue::Bytes(entry_id)),
        (KEY_ACCOUNT_CODE, CborValue::Text(account)),
        (KEY_DIRECTION, CborValue::Text(direction)),
        (KEY_AMOUNT_MINOR, CborValue::Uint(100)),
    ]
}

fn inbox_of_type(event_type: &str) -> Result<InboxRow, Box<dyn std::error::Error>> {
    let body = vec![
        (KEY_ACTOR_ID, CborValue::Bytes(&ACTOR)),
        (
            KEY_ENTRIES,
            CborValue::MapList(vec![
                entry_row(&ENTRY_A, "ACC_A", DIRECTION_DEBIT),
                entry_row(&ENTRY_B, "ACC_B", DIRECTION_CREDIT),
            ]),
        ),
    ];
    let root = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(1)),
        (KEY_TYPE, CborValue::Text(event_type)),
        (KEY_BODY, CborValue::Map(body)),
    ]);
    Ok(InboxRow {
        tenant_id: [0x01; 16],
        event_id: [0x03; 16],
        device_id: [0x04; 16],
        prev_hash: [0x08; 32],
        occurred_at_us: 1_700_000_000_000_001,
        payload: encode(&root)?,
        sig_ed25519: [0; 64],
        sig_mldsa65: vec![0; MLDSA65_SIG_LEN],
        sig_actor_ed25519: [0; 64],
        approver_actor_id: None,
        sig_approver_ed25519: None,
    })
}

fn registry() -> Result<TypeRegistry, Box<dyn std::error::Error>> {
    let mut registry = TypeRegistry::new();
    registry.register_with_all_policies(
        TYPE_FORBIDDEN,
        &[1],
        StepUpPolicy::NotRequired,
        TimePolicy::StrictLww,
        JournalPolicy::Forbidden,
    )?;
    registry.register(TYPE_REQUIRED, &[1])?;
    Ok(registry)
}

fn applied(disposition: Disposition) -> Result<ApplyPlan, Box<dyn std::error::Error>> {
    match disposition {
        Disposition::Apply(plan) => Ok(plan),
        Disposition::Reject(code) => Err(format!("unexpected reject {code:?}").into()),
    }
}

fn ledger_outcome() -> AdmitOutcome {
    AdmitOutcome {
        decision: Decision::AdmitLedger,
        quarantine_reason: None,
    }
}

#[test]
fn plan_policy_follows_the_registry_not_the_rows() -> TestResult {
    let registry = registry()?;
    for (event_type, expected) in [
        (TYPE_FORBIDDEN, JournalPolicy::Forbidden),
        (TYPE_REQUIRED, JournalPolicy::Required),
        (TYPE_UNREGISTERED, JournalPolicy::Required),
    ] {
        let inbox = inbox_of_type(event_type)?;
        let plan = applied(plan_disposition(ledger_outcome(), &inbox, &registry)?)?;
        assert_eq!(plan.journal_policy, expected, "type {event_type}");
        assert_eq!(plan.rows.len(), 2, "rows are read regardless of policy");
    }
    Ok(())
}

#[test]
fn reprocess_path_reads_the_same_policy_and_keeps_no_device_head() -> TestResult {
    let registry = registry()?;
    let inbox = inbox_of_type(TYPE_FORBIDDEN)?;
    let plan = applied(plan_disposition_for_reprocess(
        ledger_outcome(),
        &inbox,
        &registry,
    )?)?;
    assert_eq!(plan.journal_policy, JournalPolicy::Forbidden);
    assert_eq!(plan.new_device_head, None);
    Ok(())
}

#[test]
fn forbidden_type_that_carries_rows_is_quarantined_end_to_end() -> TestResult {
    let registry = registry()?;
    let inbox = inbox_of_type(TYPE_FORBIDDEN)?;
    let plan = applied(plan_disposition(ledger_outcome(), &inbox, &registry)?)?;
    let out = normalize_journal_plan(&plan)?;
    assert_eq!(
        out.quarantine_reason,
        Some(QuarantineReason::UnexpectedJournalRows)
    );
    Ok(())
}
