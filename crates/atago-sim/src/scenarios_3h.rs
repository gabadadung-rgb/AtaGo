//! Deterministic simulator scenario for Fase 12B-3G / 3H returnable containers
//! (`container_loan_return`, `container_deposit_refund`, `supplier_container_exchange`).

use atago_admit::apply::QuarantineReason;
use atago_core::ar_credit_common::ACCOUNT_AP_SUPPLIER;
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, INVENTORY_QTY_SCALE, KEY_ACCOUNT_CODE, KEY_ACTOR_ID,
    KEY_AMOUNT_MINOR, KEY_BODY, KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_SCHEMA, KEY_TYPE,
    UUID_LEN,
};
use atago_core::container_common::DepositRefundMethod;
use atago_core::container_deposit_refund::{
    encode_container_deposit_refund, ContainerDepositRefund, ContainerDepositRefundRow,
    EVENT_TYPE_CONTAINER_DEPOSIT_REFUND,
};
use atago_core::container_loan_return::{
    encode_container_loan_return, ContainerLoanReturn, ContainerLoanReturnRow,
    EVENT_TYPE_CONTAINER_LOAN_RETURN,
};
use atago_core::decision::RejectCode;
use atago_core::ids::{Hash32, ItemId};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::shift_cash_common::{ACCOUNT_CASH_DRAWER, ACCOUNT_CASH_VAULT};
use atago_core::supplier_container_exchange::{
    encode_supplier_container_exchange, SupplierContainerExchange, SupplierContainerExchangeRow,
    EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
};
use atago_vault_sql::record::StepUpApproval;

use crate::client::SimClient;
use crate::error::SimError;
use crate::scenarios::{
    next_entry_pair, next_event_id, record_client, setup_standard_env, RecordSpec, SetupEnv,
    BASE_WALL_MICROS,
};
use crate::types::{extract_body_bytes, SimOutcome};

const ACCOUNT_INVENTORY: &str = "INVENTORY";
const UNIT: u64 = INVENTORY_QTY_SCALE;

const ALL_3H_TYPES: [&str; 3] = [
    EVENT_TYPE_CONTAINER_LOAN_RETURN,
    EVENT_TYPE_CONTAINER_DEPOSIT_REFUND,
    EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
];

struct Ids3h {
    customer: [u8; UUID_LEN],
    supplier: [u8; UUID_LEN],
    location: [u8; UUID_LEN],
    item_lpg: ItemId,
    item_galon: ItemId,
}

fn provision_3h_client(env: &mut SetupEnv, tag: &str) -> Result<SimClient, SimError> {
    let client = SimClient::provision(&mut env.rng, env.world.tenant_id(), tag, env.mono)?;
    env.world.enroll_device(
        client.device_id(),
        client.device_ed25519_pub(),
        client.device_mldsa65_pub(),
    );
    env.world.enroll_actor_with_cert(
        client.actor_id(),
        client.actor_ed25519_pub(),
        &ALL_3H_TYPES,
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
    let mut client = provision_3h_client(env, tag)?;
    let payload = payload_fn(*client.actor_id().as_bytes())?;
    let ev = next_event_id(&mut env.rng);
    let step_up = with_step_up.then_some(StepUpApproval {
        approver_signer: &env.approver_signer,
    });
    let pkt = record_client(
        &mut client,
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

fn run_happy_supplier_exchanges(
    env: &mut SetupEnv,
    ids: &Ids3h,
    actor: [u8; UUID_LEN],
) -> Result<(), SimError> {
    // 1. Single-row supplier container exchange (AP_SUPPLIER)
    let (e1, e2) = next_entry_pair(&mut env.rng);
    let ex1_entries = vec![
        JournalRow {
            entry_id: e1,
            account_code: ACCOUNT_INVENTORY.to_owned(),
            side: JournalSide::Debit,
            amount_minor: 200_000,
        },
        JournalRow {
            entry_id: e2,
            account_code: ACCOUNT_AP_SUPPLIER.to_owned(),
            side: JournalSide::Credit,
            amount_minor: 200_000,
        },
    ];
    let p_ex1 = encode_supplier_container_exchange(
        actor,
        &SupplierContainerExchange {
            exchange_id: env.rng.derive_uuid(b"s27_ex1"),
            location_id: ids.location,
            supplier_id: ids.supplier,
            supplier_ref: "SJ-3H-001".into(),
            note: "pengisian awal tabung LPG".into(),
            rows: vec![SupplierContainerExchangeRow {
                container_item_id: ids.item_lpg,
                sent_empty_qty_scaled: 0,
                received_full_qty_scaled: 10 * UNIT,
                line_cost_minor: 200_000,
            }],
        },
        &ex1_entries,
    )?;
    if submit_on_main(
        env,
        EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
        &p_ex1,
        BASE_WALL_MICROS + 1_000,
        false,
    )? != SimOutcome::Admitted
    {
        return Err(SimError::Invariant(
            "s27 supplier exchange 1 must admit".into(),
        ));
    }

    // 2. Multi-row supplier exchange with split credit (CASH_VAULT + AP_SUPPLIER)
    let (s1, s2) = next_entry_pair(&mut env.rng);
    let s3 = env.rng.derive_uuid(b"s27_ex2_e3");
    let ex2_entries = vec![
        JournalRow {
            entry_id: s1,
            account_code: ACCOUNT_INVENTORY.to_owned(),
            side: JournalSide::Debit,
            amount_minor: 350_000,
        },
        JournalRow {
            entry_id: s2,
            account_code: ACCOUNT_CASH_VAULT.to_owned(),
            side: JournalSide::Credit,
            amount_minor: 150_000,
        },
        JournalRow {
            entry_id: s3,
            account_code: ACCOUNT_AP_SUPPLIER.to_owned(),
            side: JournalSide::Credit,
            amount_minor: 200_000,
        },
    ];
    let p_ex2 = encode_supplier_container_exchange(
        actor,
        &SupplierContainerExchange {
            exchange_id: env.rng.derive_uuid(b"s27_ex2"),
            location_id: ids.location,
            supplier_id: ids.supplier,
            supplier_ref: "SJ-3H-002".into(),
            note: "tukar kosong multi wadah bayar parsial".into(),
            rows: vec![
                SupplierContainerExchangeRow {
                    container_item_id: ids.item_lpg,
                    sent_empty_qty_scaled: 4 * UNIT,
                    received_full_qty_scaled: 10 * UNIT,
                    line_cost_minor: 200_000,
                },
                SupplierContainerExchangeRow {
                    container_item_id: ids.item_galon,
                    sent_empty_qty_scaled: 3 * UNIT,
                    received_full_qty_scaled: 10 * UNIT,
                    line_cost_minor: 150_000,
                },
            ],
        },
        &ex2_entries,
    )?;
    if submit_on_main(
        env,
        EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
        &p_ex2,
        BASE_WALL_MICROS + 2_000,
        false,
    )? != SimOutcome::Admitted
    {
        return Err(SimError::Invariant(
            "s27 supplier exchange 2 must admit".into(),
        ));
    }
    Ok(())
}

fn run_happy_customer_container_events(
    env: &mut SetupEnv,
    ids: &Ids3h,
    actor: [u8; UUID_LEN],
) -> Result<(), SimError> {
    // 3. Multi-row customer container loan return (JournalPolicy::Forbidden, no step-up)
    let p_lr = encode_container_loan_return(
        actor,
        &ContainerLoanReturn {
            return_id: env.rng.derive_uuid(b"s27_lr1"),
            location_id: ids.location,
            customer_id: ids.customer,
            note: "pengembalian tabung & galon pinjaman".into(),
            rows: vec![
                ContainerLoanReturnRow {
                    container_item_id: ids.item_lpg,
                    empty_returned_qty_scaled: 2 * UNIT,
                },
                ContainerLoanReturnRow {
                    container_item_id: ids.item_galon,
                    empty_returned_qty_scaled: UNIT,
                },
            ],
        },
    )?;
    if submit_on_main(
        env,
        EVENT_TYPE_CONTAINER_LOAN_RETURN,
        &p_lr,
        BASE_WALL_MICROS + 3_000,
        false,
    )? != SimOutcome::Admitted
    {
        return Err(SimError::Invariant(
            "s27 container_loan_return must admit".into(),
        ));
    }

    // 4. Customer deposit refund via Cash (StepUpPolicy::Required)
    let (r1, r2) = next_entry_pair(&mut env.rng);
    let p_dr_cash = encode_container_deposit_refund(
        actor,
        &ContainerDepositRefund {
            refund_id: env.rng.derive_uuid(b"s27_dr_cash"),
            location_id: ids.location,
            customer_id: Some(ids.customer),
            method: DepositRefundMethod::Cash,
            note: "refund jaminan pelanggan tunai".into(),
            rows: vec![ContainerDepositRefundRow {
                container_item_id: ids.item_lpg,
                empty_returned_qty_scaled: UNIT,
                refund_minor: 50_000,
            }],
        },
        r1,
        r2,
    )?;
    if submit_on_main(
        env,
        EVENT_TYPE_CONTAINER_DEPOSIT_REFUND,
        &p_dr_cash,
        BASE_WALL_MICROS + 4_000,
        true,
    )? != SimOutcome::Admitted
    {
        return Err(SimError::Invariant(
            "s27 deposit_refund cash must admit".into(),
        ));
    }

    // 5. Walk-in deposit refund via BankTransfer (customer_id = None, StepUpPolicy::Required)
    let (w1, w2) = next_entry_pair(&mut env.rng);
    let p_dr_walkin = encode_container_deposit_refund(
        actor,
        &ContainerDepositRefund {
            refund_id: env.rng.derive_uuid(b"s27_dr_walkin"),
            location_id: ids.location,
            customer_id: None,
            method: DepositRefundMethod::BankTransfer,
            note: "refund jaminan walk-in transfer".into(),
            rows: vec![ContainerDepositRefundRow {
                container_item_id: ids.item_galon,
                empty_returned_qty_scaled: 2 * UNIT,
                refund_minor: 70_000,
            }],
        },
        w1,
        w2,
    )?;
    if submit_on_main(
        env,
        EVENT_TYPE_CONTAINER_DEPOSIT_REFUND,
        &p_dr_walkin,
        BASE_WALL_MICROS + 5_000,
        true,
    )? != SimOutcome::Admitted
    {
        return Err(SimError::Invariant(
            "s27 deposit_refund walk-in must admit".into(),
        ));
    }
    Ok(())
}

fn run_abnormal_cases(env: &mut SetupEnv, ids: &Ids3h) -> Result<(), SimError> {
    // A1: container_deposit_refund without approver step-up -> Reject(StepUpRequired)
    let (a1, a2) = next_entry_pair(&mut env.rng);
    let ref_id = env.rng.derive_uuid(b"s27_neg_stepup");
    let out_step = submit_isolated(
        env,
        "s27_neg_stepup",
        EVENT_TYPE_CONTAINER_DEPOSIT_REFUND,
        |actor| {
            Ok(encode_container_deposit_refund(
                actor,
                &ContainerDepositRefund {
                    refund_id: ref_id,
                    location_id: ids.location,
                    customer_id: Some(ids.customer),
                    method: DepositRefundMethod::Cash,
                    note: "tanpa step-up".into(),
                    rows: vec![ContainerDepositRefundRow {
                        container_item_id: ids.item_lpg,
                        empty_returned_qty_scaled: UNIT,
                        refund_minor: 50_000,
                    }],
                },
                a1,
                a2,
            )?)
        },
        BASE_WALL_MICROS + 6_000,
        false,
    )?;
    if out_step != SimOutcome::Rejected(RejectCode::StepUpRequired) {
        return Err(SimError::Invariant(
            "s27 deposit_refund without step-up must reject".into(),
        ));
    }

    // A2: container_loan_return carrying unexpected journal rows -> Quarantined(UnexpectedJournalRows)
    let (ej1, ej2) = next_entry_pair(&mut env.rng);
    let out_unexpected = submit_isolated(
        env,
        "s27_neg_lr_jrn",
        EVENT_TYPE_CONTAINER_LOAN_RETURN,
        |actor| {
            Ok(encode(&CborValue::Map(vec![
                (KEY_SCHEMA, CborValue::Uint(1)),
                (KEY_TYPE, CborValue::Text(EVENT_TYPE_CONTAINER_LOAN_RETURN)),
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
                                    (KEY_AMOUNT_MINOR, CborValue::Uint(1_000)),
                                ],
                                vec![
                                    (KEY_ENTRY_ID, CborValue::Bytes(&ej2)),
                                    (KEY_ACCOUNT_CODE, CborValue::Text(ACCOUNT_CASH_DRAWER)),
                                    (KEY_DIRECTION, CborValue::Text(DIRECTION_CREDIT)),
                                    (KEY_AMOUNT_MINOR, CborValue::Uint(1_000)),
                                ],
                            ]),
                        ),
                    ]),
                ),
            ]))?)
        },
        BASE_WALL_MICROS + 7_000,
        false,
    )?;
    if out_unexpected != SimOutcome::Quarantined(QuarantineReason::UnexpectedJournalRows) {
        return Err(SimError::Invariant(
            "s27 loan_return with journal must quarantine".into(),
        ));
    }

    run_abnormal_journal_cases(env)
}

fn run_abnormal_journal_cases(env: &mut SetupEnv) -> Result<(), SimError> {
    // A3: supplier_container_exchange missing journal rows -> Quarantined(NoJournalRows)
    let out_sup_no_jrn = submit_isolated(
        env,
        "s27_neg_sup_nojrn",
        EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
        |actor| {
            Ok(encode(&CborValue::Map(vec![
                (KEY_SCHEMA, CborValue::Uint(1)),
                (
                    KEY_TYPE,
                    CborValue::Text(EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE),
                ),
                (
                    KEY_BODY,
                    CborValue::Map(vec![(KEY_ACTOR_ID, CborValue::Bytes(&actor))]),
                ),
            ]))?)
        },
        BASE_WALL_MICROS + 8_000,
        false,
    )?;
    if out_sup_no_jrn != SimOutcome::Quarantined(QuarantineReason::NoJournalRows) {
        return Err(SimError::Invariant(
            "s27 supplier_exchange missing journal must quarantine".into(),
        ));
    }

    // A4: supplier_container_exchange with unbalanced journal -> Rejected(Unbalanced)
    let (u1, u2) = next_entry_pair(&mut env.rng);
    let out_unbal = submit_isolated(
        env,
        "s27_neg_sup_unbal",
        EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
        |actor| {
            Ok(encode(&CborValue::Map(vec![
                (KEY_SCHEMA, CborValue::Uint(1)),
                (
                    KEY_TYPE,
                    CborValue::Text(EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE),
                ),
                (
                    KEY_BODY,
                    CborValue::Map(vec![
                        (KEY_ACTOR_ID, CborValue::Bytes(&actor)),
                        (
                            KEY_ENTRIES,
                            CborValue::MapList(vec![
                                vec![
                                    (KEY_ENTRY_ID, CborValue::Bytes(&u1)),
                                    (KEY_ACCOUNT_CODE, CborValue::Text(ACCOUNT_INVENTORY)),
                                    (KEY_DIRECTION, CborValue::Text(DIRECTION_DEBIT)),
                                    (KEY_AMOUNT_MINOR, CborValue::Uint(100_000)),
                                ],
                                vec![
                                    (KEY_ENTRY_ID, CborValue::Bytes(&u2)),
                                    (KEY_ACCOUNT_CODE, CborValue::Text(ACCOUNT_AP_SUPPLIER)),
                                    (KEY_DIRECTION, CborValue::Text(DIRECTION_CREDIT)),
                                    (KEY_AMOUNT_MINOR, CborValue::Uint(90_000)),
                                ],
                            ]),
                        ),
                    ]),
                ),
            ]))?)
        },
        BASE_WALL_MICROS + 9_000,
        false,
    )?;
    if out_unbal != SimOutcome::Rejected(RejectCode::Unbalanced) {
        return Err(SimError::Invariant(
            "s27 supplier_exchange unbalanced journal must reject".into(),
        ));
    }

    // A5: container_deposit_refund with step-up but missing journal -> Quarantined(NoJournalRows)
    let out_dr_no_jrn = submit_isolated(
        env,
        "s27_neg_dr_nojrn",
        EVENT_TYPE_CONTAINER_DEPOSIT_REFUND,
        |actor| {
            Ok(encode(&CborValue::Map(vec![
                (KEY_SCHEMA, CborValue::Uint(1)),
                (
                    KEY_TYPE,
                    CborValue::Text(EVENT_TYPE_CONTAINER_DEPOSIT_REFUND),
                ),
                (
                    KEY_BODY,
                    CborValue::Map(vec![(KEY_ACTOR_ID, CborValue::Bytes(&actor))]),
                ),
            ]))?)
        },
        BASE_WALL_MICROS + 10_000,
        true,
    )?;
    if out_dr_no_jrn != SimOutcome::Quarantined(QuarantineReason::NoJournalRows) {
        return Err(SimError::Invariant(
            "s27 deposit_refund missing journal must quarantine".into(),
        ));
    }
    Ok(())
}

/// Runs Scenario 27 with an explicit seed and returns the deterministic world digest.
pub fn run_3h_scenario_digest(seed: u64) -> Result<Hash32, SimError> {
    let mut env = setup_standard_env(seed, "s27")?;
    let actor = env.client.actor_id();
    env.world.enroll_actor_with_cert(
        actor,
        env.client.actor_ed25519_pub(),
        &ALL_3H_TYPES,
        env.cert_window,
    )?;
    let ids = Ids3h {
        customer: env.rng.derive_uuid(b"s27_cust"),
        supplier: env.rng.derive_uuid(b"s27_sup"),
        location: env.rng.derive_uuid(b"s27_loc"),
        item_lpg: ItemId::from_bytes(env.rng.derive_uuid(b"s27_item_lpg")),
        item_galon: ItemId::from_bytes(env.rng.derive_uuid(b"s27_item_galon")),
    };
    let actor_bytes = *actor.as_bytes();
    run_happy_supplier_exchanges(&mut env, &ids, actor_bytes)?;
    run_happy_customer_container_events(&mut env, &ids, actor_bytes)?;
    run_abnormal_cases(&mut env, &ids)?;
    env.world.verify_invariants_and_digest()
}

/// Scenario 27: Fase 12B-3G / 3H returnable containers lifecycle and policy enforcement.
pub fn scenario_27_fase12b3h_returnable_containers() -> Result<(), SimError> {
    let _digest = run_3h_scenario_digest(12_027)?;
    Ok(())
}
