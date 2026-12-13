//! Deterministic simulator scenario for Fase 12B-3F customer credit policies, customer
//! deposits, AR debt settlement, supplier AP settlement, and AR/AP adjustments.

use atago_admit::apply::QuarantineReason;
use atago_core::ap_settlement::{
    encode_ap_settlement, ApLiabilityType, ApSettlement, EVENT_TYPE_AP_SETTLEMENT,
};
use atago_core::ar_ap_adjustment::{
    encode_ar_ap_adjustment, AdjustmentPartyType, AdjustmentReasonCode, ArApAdjustment,
    EVENT_TYPE_AR_AP_ADJUSTMENT,
};
use atago_core::ar_credit_common::{CreditStatus, CustomerPaymentMethod};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, KEY_ACCOUNT_CODE, KEY_ACTOR_ID, KEY_AMOUNT_MINOR, KEY_BODY,
    KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_SCHEMA, KEY_TYPE, MAX_CLOCK_DRIFT_MICROS,
    UUID_LEN,
};
use atago_core::customer_credit_policy_upsert::{
    encode_customer_credit_policy_upsert, CustomerCreditPolicyUpsert,
    EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT,
};
use atago_core::customer_deposit_in::{
    encode_customer_deposit_in, CustomerDepositIn, EVENT_TYPE_CUSTOMER_DEPOSIT_IN,
};
use atago_core::debt_settlement::{
    encode_debt_settlement, AllocationMode, DebtSettlement, DebtSettlementJournalSplit,
    EVENT_TYPE_DEBT_SETTLEMENT,
};
use atago_core::decision::RejectCode;
use atago_core::ids::Hash32;
use atago_core::shift_cash_common::{TreasuryAccount, ACCOUNT_CASH_DRAWER, ACCOUNT_CASH_VAULT};
use atago_vault_sql::record::StepUpApproval;

use crate::client::SimClient;
use crate::error::SimError;
use crate::scenarios::{
    next_entry_pair, next_event_id, record_client, setup_standard_env, RecordSpec, SetupEnv,
    BASE_WALL_MICROS, HOUR_US,
};
use crate::types::{extract_body_bytes, SimOutcome};

const ALL_3F_TYPES: [&str; 5] = [
    EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT,
    EVENT_TYPE_CUSTOMER_DEPOSIT_IN,
    EVENT_TYPE_DEBT_SETTLEMENT,
    EVENT_TYPE_AP_SETTLEMENT,
    EVENT_TYPE_AR_AP_ADJUSTMENT,
];

struct Ids3f {
    customer: [u8; UUID_LEN],
    supplier: [u8; UUID_LEN],
    location: [u8; UUID_LEN],
}

fn provision_3f_client(env: &mut SetupEnv, tag: &str) -> Result<SimClient, SimError> {
    let client = SimClient::provision(&mut env.rng, env.world.tenant_id(), tag, env.mono)?;
    env.world.enroll_device(
        client.device_id(),
        client.device_ed25519_pub(),
        client.device_mldsa65_pub(),
    );
    env.world.enroll_actor_with_cert(
        client.actor_id(),
        client.actor_ed25519_pub(),
        &ALL_3F_TYPES,
        env.cert_window,
    )?;
    Ok(client)
}

fn submit_on_main(
    env: &mut SetupEnv,
    event_type: &str,
    payload: &[u8],
    occurred_at_micros: i64,
    with_step_up: bool,
) -> Result<SimOutcome, SimError> {
    let ev = next_event_id(&mut env.rng);
    let step_up = with_step_up.then_some(StepUpApproval {
        approver_signer: &env.approver_signer,
    });
    let pkt = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev,
            event_type,
            body_cbor: &extract_body_bytes(payload)?,
            occurred_at_micros,
            cert_validity: env.cert_window,
            step_up,
        },
        env.mono,
    )?;
    let idx = env.world.submit_to_inbox(pkt)?;
    env.world.process_inbox_item(idx)
}

fn submit_isolated(
    env: &mut SetupEnv,
    tag: &str,
    event_type: &str,
    payload_fn: impl FnOnce([u8; UUID_LEN]) -> Result<Vec<u8>, SimError>,
    occurred_at_micros: i64,
    with_step_up: bool,
) -> Result<SimOutcome, SimError> {
    let mut c = provision_3f_client(env, tag)?;
    let payload = payload_fn(*c.actor_id().as_bytes())?;
    let ev = next_event_id(&mut env.rng);
    let step_up = with_step_up.then_some(StepUpApproval {
        approver_signer: &env.approver_signer,
    });
    let pkt = record_client(
        &mut c,
        RecordSpec {
            event_id: ev,
            event_type,
            body_cbor: &extract_body_bytes(&payload)?,
            occurred_at_micros,
            cert_validity: env.cert_window,
            step_up,
        },
        env.mono,
    )?;
    let idx = env.world.submit_to_inbox(pkt)?;
    env.world.process_inbox_item(idx)
}

fn sample_policy(customer: [u8; UUID_LEN]) -> CustomerCreditPolicyUpsert {
    CustomerCreditPolicyUpsert {
        customer_id: customer,
        price_tier_code: "GROSIR".into(),
        credit_limit_minor: 1_500_000,
        warning_threshold_bps: 8_000,
        max_container_loan_scaled: 20_000,
        credit_status: CreditStatus::Active,
    }
}

fn run_happy_path(env: &mut SetupEnv, ids: &Ids3f) -> Result<(), SimError> {
    let actor = *env.client.actor_id().as_bytes();
    let p_pol = encode_customer_credit_policy_upsert(actor, &sample_policy(ids.customer))?;
    if submit_on_main(
        env,
        EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT,
        &p_pol,
        BASE_WALL_MICROS + 1_000,
        true,
    )? != SimOutcome::Admitted
    {
        return Err(SimError::Invariant("s26 policy must admit".into()));
    }

    let (d1, d2) = next_entry_pair(&mut env.rng);
    let p_dep = encode_customer_deposit_in(
        actor,
        &CustomerDepositIn {
            customer_id: ids.customer,
            location_id: ids.location,
            amount_minor: 200_000,
            method: CustomerPaymentMethod::Cash,
            note: "DP rutin".into(),
        },
        d1,
        d2,
    )?;
    if submit_on_main(
        env,
        EVENT_TYPE_CUSTOMER_DEPOSIT_IN,
        &p_dep,
        BASE_WALL_MICROS + 2_000,
        false,
    )? != SimOutcome::Admitted
    {
        return Err(SimError::Invariant("s26 deposit_in must admit".into()));
    }

    let (s1, s2) = next_entry_pair(&mut env.rng);
    let p_debt = encode_debt_settlement(
        actor,
        &DebtSettlement {
            customer_id: ids.customer,
            location_id: ids.location,
            allocation_mode: AllocationMode::FifoOldestFirst,
            allow_advance_credit: false,
            paid_minor: 150_000,
            method: CustomerPaymentMethod::BankTransfer,
            specific_invoices: Vec::new(),
        },
        DebtSettlementJournalSplit {
            ar_minor: 150_000,
            advance_minor: 0,
        },
        s1,
        s2,
        None,
    )?;
    if submit_on_main(
        env,
        EVENT_TYPE_DEBT_SETTLEMENT,
        &p_debt,
        BASE_WALL_MICROS + 3_000,
        false,
    )? != SimOutcome::Admitted
    {
        return Err(SimError::Invariant("s26 debt_settlement must admit".into()));
    }

    run_happy_ap_and_adjustments(env, ids, actor)
}

fn run_happy_ap_and_adjustments(
    env: &mut SetupEnv,
    ids: &Ids3f,
    actor: [u8; UUID_LEN],
) -> Result<(), SimError> {
    let (a1, a2) = next_entry_pair(&mut env.rng);
    let p_ap = encode_ap_settlement(
        actor,
        &ApSettlement {
            settlement_id: env.rng.derive_uuid(b"s26_ap_settle"),
            location_id: ids.location,
            supplier_id: ids.supplier,
            liability_type: ApLiabilityType::ApSupplier,
            paid_minor: 400_000,
            method: TreasuryAccount::CashVault,
            external_ref: "BRK-3F".into(),
        },
        a1,
        a2,
    )?;
    if submit_on_main(
        env,
        EVENT_TYPE_AP_SETTLEMENT,
        &p_ap,
        BASE_WALL_MICROS + 4_000,
        true,
    )? != SimOutcome::Admitted
    {
        return Err(SimError::Invariant("s26 ap_settlement must admit".into()));
    }

    let (j1, j2) = next_entry_pair(&mut env.rng);
    let p_adj_ar = encode_ar_ap_adjustment(
        actor,
        &ArApAdjustment {
            adjustment_id: env.rng.derive_uuid(b"s26_adj_ar"),
            location_id: ids.location,
            party_type: AdjustmentPartyType::CustomerAr,
            party_id: ids.customer,
            reason_code: AdjustmentReasonCode::BadDebtWriteOff,
            amount_minor: 25_000,
            note: "penghapusan piutang".into(),
        },
        j1,
        j2,
    )?;
    if submit_on_main(
        env,
        EVENT_TYPE_AR_AP_ADJUSTMENT,
        &p_adj_ar,
        BASE_WALL_MICROS + 5_000,
        true,
    )? != SimOutcome::Admitted
    {
        return Err(SimError::Invariant("s26 customer adj must admit".into()));
    }

    let (k1, k2) = next_entry_pair(&mut env.rng);
    let p_adj_ap = encode_ar_ap_adjustment(
        actor,
        &ArApAdjustment {
            adjustment_id: env.rng.derive_uuid(b"s26_adj_ap"),
            location_id: ids.location,
            party_type: AdjustmentPartyType::SupplierAp,
            party_id: ids.supplier,
            reason_code: AdjustmentReasonCode::SupplierRebate,
            amount_minor: 50_000,
            note: "rabat pemasok".into(),
        },
        k1,
        k2,
    )?;
    if submit_on_main(
        env,
        EVENT_TYPE_AR_AP_ADJUSTMENT,
        &p_adj_ap,
        BASE_WALL_MICROS + 6_000,
        true,
    )? != SimOutcome::Admitted
    {
        return Err(SimError::Invariant("s26 supplier adj must admit".into()));
    }
    Ok(())
}

fn run_abnormal_cases(env: &mut SetupEnv, ids: &Ids3f) -> Result<(), SimError> {
    let (e1, e2) = next_entry_pair(&mut env.rng);
    let sid = env.rng.derive_uuid(b"s26_neg_ap");
    let out_ap = submit_isolated(
        env,
        "s26_neg_ap",
        EVENT_TYPE_AP_SETTLEMENT,
        |actor| {
            Ok(encode_ap_settlement(
                actor,
                &ApSettlement {
                    settlement_id: sid,
                    location_id: ids.location,
                    supplier_id: ids.supplier,
                    liability_type: ApLiabilityType::ApConsignment,
                    paid_minor: 100_000,
                    method: TreasuryAccount::BankTransfer,
                    external_ref: "NO-STEPUP".into(),
                },
                e1,
                e2,
            )?)
        },
        BASE_WALL_MICROS + 7_000,
        false,
    )?;
    if out_ap != SimOutcome::Rejected(RejectCode::StepUpRequired) {
        return Err(SimError::Invariant("ap_settlement needs step-up".into()));
    }

    let (e3, e4) = next_entry_pair(&mut env.rng);
    let aid = env.rng.derive_uuid(b"s26_neg_adj");
    let out_adj = submit_isolated(
        env,
        "s26_neg_adj",
        EVENT_TYPE_AR_AP_ADJUSTMENT,
        |actor| {
            Ok(encode_ar_ap_adjustment(
                actor,
                &ArApAdjustment {
                    adjustment_id: aid,
                    location_id: ids.location,
                    party_type: AdjustmentPartyType::CustomerAr,
                    party_id: ids.customer,
                    reason_code: AdjustmentReasonCode::SettlementRoundingWaiver,
                    amount_minor: 5_000,
                    note: "tanpa persetujuan".into(),
                },
                e3,
                e4,
            )?)
        },
        BASE_WALL_MICROS + 8_000,
        false,
    )?;
    if out_adj != SimOutcome::Rejected(RejectCode::StepUpRequired) {
        return Err(SimError::Invariant("ar_ap_adjustment needs step-up".into()));
    }

    run_abnormal_policy_cases(env, ids)
}

fn run_abnormal_policy_cases(env: &mut SetupEnv, ids: &Ids3f) -> Result<(), SimError> {
    let out_no_step = submit_isolated(
        env,
        "s26_neg_pol_step",
        EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT,
        |actor| {
            Ok(encode_customer_credit_policy_upsert(
                actor,
                &sample_policy(ids.customer),
            )?)
        },
        BASE_WALL_MICROS + 9_000,
        false,
    )?;
    if out_no_step != SimOutcome::Rejected(RejectCode::StepUpRequired) {
        return Err(SimError::Invariant("policy upsert needs step-up".into()));
    }

    let (ej1, ej2) = next_entry_pair(&mut env.rng);
    let out_journal = submit_isolated(
        env,
        "s26_neg_pol_jrn",
        EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT,
        |actor| {
            Ok(encode(&CborValue::Map(vec![
                (KEY_SCHEMA, CborValue::Uint(1)),
                (
                    KEY_TYPE,
                    CborValue::Text(EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT),
                ),
                (
                    KEY_BODY,
                    CborValue::Map(vec![
                        (KEY_ACTOR_ID, CborValue::Bytes(&actor)),
                        (
                            KEY_ENTRIES,
                            CborValue::MapList(vec![
                                vec![
                                    (KEY_ENTRY_ID, CborValue::Bytes(&ej1)),
                                    (KEY_ACCOUNT_CODE, CborValue::Text(ACCOUNT_CASH_VAULT)),
                                    (KEY_DIRECTION, CborValue::Text(DIRECTION_DEBIT)),
                                    (KEY_AMOUNT_MINOR, CborValue::Uint(100)),
                                ],
                                vec![
                                    (KEY_ENTRY_ID, CborValue::Bytes(&ej2)),
                                    (KEY_ACCOUNT_CODE, CborValue::Text(ACCOUNT_CASH_DRAWER)),
                                    (KEY_DIRECTION, CborValue::Text(DIRECTION_CREDIT)),
                                    (KEY_AMOUNT_MINOR, CborValue::Uint(100)),
                                ],
                            ]),
                        ),
                    ]),
                ),
            ]))?)
        },
        BASE_WALL_MICROS + 10_000,
        true,
    )?;
    if out_journal != SimOutcome::Quarantined(QuarantineReason::UnexpectedJournalRows) {
        return Err(SimError::Invariant("policy journal must quarantine".into()));
    }

    let drift_us = i64::try_from(MAX_CLOCK_DRIFT_MICROS).unwrap_or(900_000_000);
    let out_drift = submit_isolated(
        env,
        "s26_neg_pol_drift",
        EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT,
        |actor| {
            Ok(encode_customer_credit_policy_upsert(
                actor,
                &sample_policy(ids.customer),
            )?)
        },
        BASE_WALL_MICROS + drift_us + HOUR_US,
        true,
    )?;
    if out_drift != SimOutcome::Rejected(RejectCode::ClockDrift) {
        return Err(SimError::Invariant("policy drift must reject".into()));
    }
    Ok(())
}

/// Runs Scenario 26 with an explicit seed and returns the deterministic world digest.
pub fn run_3f_scenario_digest(seed: u64) -> Result<Hash32, SimError> {
    let mut env = setup_standard_env(seed, "s26")?;
    let actor = env.client.actor_id();
    env.world.enroll_actor_with_cert(
        actor,
        env.client.actor_ed25519_pub(),
        &ALL_3F_TYPES,
        env.cert_window,
    )?;
    let ids = Ids3f {
        customer: env.rng.derive_uuid(b"s26_cust"),
        supplier: env.rng.derive_uuid(b"s26_sup"),
        location: env.rng.derive_uuid(b"s26_loc"),
    };
    run_happy_path(&mut env, &ids)?;
    run_abnormal_cases(&mut env, &ids)?;
    env.world.verify_invariants_and_digest()
}

/// Scenario 26: Fase 12B-3F customer credit policies, deposits, AR debt settlement,
/// supplier AP settlement, and AR/AP adjustments (normal + abnormal policy enforcement).
pub fn scenario_26_fase12b3f_customer_credit_and_ar_ap() -> Result<(), SimError> {
    let _digest = run_3f_scenario_digest(12_026)?;
    Ok(())
}
