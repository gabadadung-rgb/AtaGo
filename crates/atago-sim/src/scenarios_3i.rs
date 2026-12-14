//! Deterministic end-to-end simulator scenario for Fase 12B-3I (`ADR-0169` D6):
//! Schema-2 `sale` & `sale_authorized`, `3F` deposit & debt settlement, partial `sales_return`,
//! `sale_reversal` over schema-2 sale, `3H` returnable container cycle, `ClockDrift` recovery
//! (`reconcile_sync_status` + `resign_after_reject`), 5-minute idle lock with SQLCipher
//! `parked_carts` actor isolation, and Zero-HPP enforcement.

use atago_core::ar_credit_common::CustomerPaymentMethod;
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, IDLE_LOCK_TIMEOUT_SECS, INVENTORY_QTY_SCALE,
    KEY_ACCOUNT_CODE, KEY_ACTOR_ID, KEY_AMOUNT_MINOR, KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID,
    KEY_REVERSAL_OF, MICROS_PER_SEC, SALE_V2_SCHEMA_VERSION, UUID_LEN,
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
use atago_core::customer_deposit_in::{
    encode_customer_deposit_in, CustomerDepositIn, EVENT_TYPE_CUSTOMER_DEPOSIT_IN,
};
use atago_core::debt_settlement::{
    encode_debt_settlement, AllocationMode, DebtSettlement, DebtSettlementJournalSplit,
    EVENT_TYPE_DEBT_SETTLEMENT,
};
use atago_core::decision::RejectCode;
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::ids::{ActorId, EventId, Hash32, ItemId};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::pos_m1::{EVENT_TYPE_SALE, EVENT_TYPE_SALE_REVERSAL};
use atago_core::sale_v2::EVENT_TYPE_SALE_AUTHORIZED;
use atago_core::sales_return::EVENT_TYPE_SALES_RETURN;
use atago_core::shift_cash_common::{ACCOUNT_CASH_DRAWER, ACCOUNT_CASH_VAULT};
use atago_core::supplier_container_exchange::{
    encode_supplier_container_exchange, SupplierContainerExchange, SupplierContainerExchangeRow,
    EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
};
use atago_vault_sql::parked_carts::ParkedCartLine;
use atago_vault_sql::record::{SignedRecordInput, StepUpApproval};
use atago_vault_sql::recovery::{
    DeviceHorizon, OutboxStatus, ResignInput, SyncEventStatus, SyncStatusEntry, SyncStatusReply,
};

use crate::error::SimError;
use crate::scenarios::{
    next_entry_pair, next_event_id, setup_standard_env, SetupEnv, BASE_WALL_MICROS,
};
use crate::types::{extract_body_bytes, SimOutcome, SimRole};

const UNIT: u64 = INVENTORY_QTY_SCALE;
const ACCOUNT_SALES: &str = "SALES";
const ACCOUNT_INVENTORY: &str = "INVENTORY";
const ACCOUNT_AR_CUSTOMER: &str = "AR_CUSTOMER";
const ACCOUNT_SALES_RETURN: &str = "SALES_RETURN";

const S29_ACTIONS: [&str; 9] = [
    EVENT_TYPE_SALE,
    EVENT_TYPE_SALE_AUTHORIZED,
    EVENT_TYPE_SALE_REVERSAL,
    EVENT_TYPE_SALES_RETURN,
    EVENT_TYPE_CUSTOMER_DEPOSIT_IN,
    EVENT_TYPE_DEBT_SETTLEMENT,
    EVENT_TYPE_CONTAINER_LOAN_RETURN,
    EVENT_TYPE_CONTAINER_DEPOSIT_REFUND,
    EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
];

struct Ids3i {
    customer: [u8; UUID_LEN],
    supplier: [u8; UUID_LEN],
    location: [u8; UUID_LEN],
    item_rice: ItemId,
    item_lpg: ItemId,
}

fn record_and_admit(
    env: &mut SetupEnv,
    schema: u64,
    event_type: &str,
    body_cbor: &[u8],
    occurred_at_micros: i64,
    with_step_up: bool,
) -> Result<(EventId, SimOutcome), SimError> {
    let event_id = next_event_id(&mut env.rng);
    let step_up = with_step_up.then_some(StepUpApproval {
        approver_signer: &env.approver_signer,
    });
    let (_, pkt) = env.client.record_event(
        &SignedRecordInput {
            event_id,
            schema,
            event_type,
            body_cbor,
            occurred_at_micros,
            cert_validity: env.cert_window,
            step_up,
        },
        env.mono,
    )?;
    let idx = env.world.submit_to_inbox(pkt)?;
    let out = env.world.process_inbox_item(idx)?;
    Ok((event_id, out))
}

fn build_journal_cbor<'a>(
    e1: &'a [u8; UUID_LEN],
    e2: &'a [u8; UUID_LEN],
    debit_acct: &'a str,
    credit_acct: &'a str,
    amount_minor: u64,
) -> CborValue<'a> {
    CborValue::MapList(vec![
        vec![
            (KEY_ACCOUNT_CODE, CborValue::Text(debit_acct)),
            (KEY_AMOUNT_MINOR, CborValue::Uint(amount_minor)),
            (KEY_DIRECTION, CborValue::Text(DIRECTION_DEBIT)),
            (KEY_ENTRY_ID, CborValue::Bytes(e1)),
        ],
        vec![
            (KEY_ACCOUNT_CODE, CborValue::Text(credit_acct)),
            (KEY_AMOUNT_MINOR, CborValue::Uint(amount_minor)),
            (KEY_DIRECTION, CborValue::Text(DIRECTION_CREDIT)),
            (KEY_ENTRY_ID, CborValue::Bytes(e2)),
        ],
    ])
}

fn encode_simple_body(
    actor_id: &ActorId,
    e1: &[u8; UUID_LEN],
    e2: &[u8; UUID_LEN],
    debit_acct: &str,
    credit_acct: &str,
    amount_minor: u64,
) -> Result<Vec<u8>, SimError> {
    Ok(encode(&CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes())),
        (
            KEY_ENTRIES,
            build_journal_cbor(e1, e2, debit_acct, credit_acct, amount_minor),
        ),
    ]))?)
}

fn run_schema2_sales_and_3f_flows(env: &mut SetupEnv, ids: &Ids3i) -> Result<EventId, SimError> {
    let actor = env.client.actor_id();
    let actor_bytes = *actor.as_bytes();

    // 1. Regular Schema-2 `sale` (cash)
    let (e1, e2) = next_entry_pair(&mut env.rng);
    let sale_v2_body =
        encode_simple_body(&actor, &e1, &e2, ACCOUNT_CASH_DRAWER, ACCOUNT_SALES, 45_000)?;
    let (_, out_sale) = record_and_admit(
        env,
        SALE_V2_SCHEMA_VERSION,
        EVENT_TYPE_SALE,
        &sale_v2_body,
        BASE_WALL_MICROS + 1_000,
        false,
    )?;
    if out_sale != SimOutcome::Admitted {
        return Err(SimError::Invariant("s29 schema-2 sale must admit".into()));
    }

    // 2. Schema-2 `sale_authorized` (credit AR + step-up)
    let (e3, e4) = next_entry_pair(&mut env.rng);
    let sale_auth_body =
        encode_simple_body(&actor, &e3, &e4, ACCOUNT_AR_CUSTOMER, ACCOUNT_SALES, 80_000)?;
    let (sale_auth_id, out_auth) = record_and_admit(
        env,
        SALE_V2_SCHEMA_VERSION,
        EVENT_TYPE_SALE_AUTHORIZED,
        &sale_auth_body,
        BASE_WALL_MICROS + 2_000,
        true,
    )?;
    if out_auth != SimOutcome::Admitted {
        return Err(SimError::Invariant(
            "s29 schema-2 sale_authorized must admit".into(),
        ));
    }

    // 3. `3F`: `customer_deposit_in`
    let (e5, e6) = next_entry_pair(&mut env.rng);
    let dep_payload = encode_customer_deposit_in(
        actor_bytes,
        &CustomerDepositIn {
            customer_id: ids.customer,
            location_id: ids.location,
            amount_minor: 50_000,
            method: CustomerPaymentMethod::Cash,
            note: "DP pelanggan S29".to_owned(),
        },
        e5,
        e6,
    )?;
    let (_, out_dep) = record_and_admit(
        env,
        1,
        EVENT_TYPE_CUSTOMER_DEPOSIT_IN,
        &extract_body_bytes(&dep_payload)?,
        BASE_WALL_MICROS + 3_000,
        false,
    )?;
    if out_dep != SimOutcome::Admitted {
        return Err(SimError::Invariant(
            "s29 customer_deposit_in must admit".into(),
        ));
    }

    // 4. `3F`: `debt_settlement` settling AR
    let (e7, e8) = next_entry_pair(&mut env.rng);
    let settle_payload = encode_debt_settlement(
        actor_bytes,
        &DebtSettlement {
            customer_id: ids.customer,
            location_id: ids.location,
            allocation_mode: AllocationMode::FifoOldestFirst,
            allow_advance_credit: false,
            paid_minor: 80_000,
            method: CustomerPaymentMethod::Cash,
            specific_invoices: Vec::new(),
        },
        DebtSettlementJournalSplit {
            ar_minor: 80_000,
            advance_minor: 0,
        },
        e7,
        e8,
        None,
    )?;
    let (_, out_settle) = record_and_admit(
        env,
        1,
        EVENT_TYPE_DEBT_SETTLEMENT,
        &extract_body_bytes(&settle_payload)?,
        BASE_WALL_MICROS + 4_000,
        false,
    )?;
    if out_settle != SimOutcome::Admitted {
        return Err(SimError::Invariant("s29 debt_settlement must admit".into()));
    }

    // 5. Partial `sales_return` (step-up)
    let (e9, e10) = next_entry_pair(&mut env.rng);
    let ret_body = encode_simple_body(
        &actor,
        &e9,
        &e10,
        ACCOUNT_SALES_RETURN,
        ACCOUNT_CASH_DRAWER,
        15_000,
    )?;
    let (_, out_ret) = record_and_admit(
        env,
        1,
        EVENT_TYPE_SALES_RETURN,
        &ret_body,
        BASE_WALL_MICROS + 5_000,
        true,
    )?;
    if out_ret != SimOutcome::Admitted {
        return Err(SimError::Invariant("s29 sales_return must admit".into()));
    }

    Ok(sale_auth_id)
}

fn run_reversal_and_3h_flows(env: &mut SetupEnv, ids: &Ids3i) -> Result<(), SimError> {
    let actor = env.client.actor_id();
    let actor_bytes = *actor.as_bytes();

    // 6. Schema-2 `sale` followed by `sale_reversal` (step-up)
    let (p1, p2) = next_entry_pair(&mut env.rng);
    let parent_body =
        encode_simple_body(&actor, &p1, &p2, ACCOUNT_CASH_DRAWER, ACCOUNT_SALES, 30_000)?;
    let (parent_sale_id, out_parent) = record_and_admit(
        env,
        SALE_V2_SCHEMA_VERSION,
        EVENT_TYPE_SALE,
        &parent_body,
        BASE_WALL_MICROS + 6_000,
        false,
    )?;
    if out_parent != SimOutcome::Admitted {
        return Err(SimError::Invariant(
            "s29 parent schema-2 sale must admit".into(),
        ));
    }

    let (r1, r2) = next_entry_pair(&mut env.rng);
    let rev_body = encode(&CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor.as_bytes())),
        (
            KEY_ENTRIES,
            build_journal_cbor(&r1, &r2, ACCOUNT_SALES, ACCOUNT_CASH_DRAWER, 30_000),
        ),
        (KEY_REVERSAL_OF, CborValue::Bytes(parent_sale_id.as_bytes())),
    ]))?;
    let (_, out_rev) = record_and_admit(
        env,
        1,
        EVENT_TYPE_SALE_REVERSAL,
        &rev_body,
        BASE_WALL_MICROS + 7_000,
        true,
    )?;
    if out_rev != SimOutcome::Admitted {
        return Err(SimError::Invariant(
            "s29 sale_reversal over schema-2 must admit".into(),
        ));
    }

    // 7. `3H`: `container_loan_return` (no journal)
    let loan_ret_payload = encode_container_loan_return(
        actor_bytes,
        &ContainerLoanReturn {
            return_id: env.rng.derive_uuid(b"s29_lr1"),
            location_id: ids.location,
            customer_id: ids.customer,
            note: "Kembali 1 tabung pinjam".to_owned(),
            rows: vec![ContainerLoanReturnRow {
                container_item_id: ids.item_lpg,
                empty_returned_qty_scaled: UNIT,
            }],
        },
    )?;
    let (_, out_lr) = record_and_admit(
        env,
        1,
        EVENT_TYPE_CONTAINER_LOAN_RETURN,
        &extract_body_bytes(&loan_ret_payload)?,
        BASE_WALL_MICROS + 8_000,
        false,
    )?;
    if out_lr != SimOutcome::Admitted {
        return Err(SimError::Invariant(
            "s29 container_loan_return must admit".into(),
        ));
    }

    // 8. `3H`: `container_deposit_refund` (step-up + journal)
    let (d1, d2) = next_entry_pair(&mut env.rng);
    let dep_ref_payload = encode_container_deposit_refund(
        actor_bytes,
        &ContainerDepositRefund {
            refund_id: env.rng.derive_uuid(b"s29_dr1"),
            location_id: ids.location,
            customer_id: Some(ids.customer),
            method: DepositRefundMethod::Cash,
            note: "Refund deposit 1 tabung".to_owned(),
            rows: vec![ContainerDepositRefundRow {
                container_item_id: ids.item_lpg,
                empty_returned_qty_scaled: UNIT,
                refund_minor: 50_000,
            }],
        },
        d1,
        d2,
    )?;
    let (_, out_dr) = record_and_admit(
        env,
        1,
        EVENT_TYPE_CONTAINER_DEPOSIT_REFUND,
        &extract_body_bytes(&dep_ref_payload)?,
        BASE_WALL_MICROS + 9_000,
        true,
    )?;
    if out_dr != SimOutcome::Admitted {
        return Err(SimError::Invariant(
            "s29 container_deposit_refund must admit".into(),
        ));
    }

    // 9. `3H`: `supplier_container_exchange` (journal)
    let (s1, s2) = next_entry_pair(&mut env.rng);
    let sup_ex_payload = encode_supplier_container_exchange(
        actor_bytes,
        &SupplierContainerExchange {
            exchange_id: env.rng.derive_uuid(b"s29_se1"),
            location_id: ids.location,
            supplier_id: ids.supplier,
            supplier_ref: "SJ-S29-001".to_owned(),
            note: "Tukar 10 tabung agen".to_owned(),
            rows: vec![SupplierContainerExchangeRow {
                container_item_id: ids.item_lpg,
                sent_empty_qty_scaled: 10 * UNIT,
                received_full_qty_scaled: 10 * UNIT,
                line_cost_minor: 180_000,
            }],
        },
        &[
            JournalRow {
                entry_id: s1,
                account_code: ACCOUNT_INVENTORY.to_owned(),
                side: JournalSide::Debit,
                amount_minor: 180_000,
            },
            JournalRow {
                entry_id: s2,
                account_code: ACCOUNT_CASH_VAULT.to_owned(),
                side: JournalSide::Credit,
                amount_minor: 180_000,
            },
        ],
    )?;
    let (_, out_se) = record_and_admit(
        env,
        1,
        EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
        &extract_body_bytes(&sup_ex_payload)?,
        BASE_WALL_MICROS + 10_000,
        false,
    )?;
    if out_se != SimOutcome::Admitted {
        return Err(SimError::Invariant(
            "s29 supplier_container_exchange must admit".into(),
        ));
    }

    Ok(())
}

fn run_fault_recovery_and_idle_parked_carts(
    env: &mut SetupEnv,
    ids: &Ids3i,
) -> Result<Hash32, SimError> {
    let actor = env.client.actor_id();
    let other_actor = ActorId::from_bytes(env.rng.derive_uuid(b"s29_cashier_b"));
    let horizon_head = env
        .world
        .device_head(&env.client.device_id())
        .ok_or_else(|| SimError::Invariant("s29 missing device head before recovery".into()))?;
    let horizon_ts = env.world.device_last_occurred_at(&env.client.device_id());

    // 10. ClockDrift fault (+16m) -> Rejected, downstream event -> NeedsRecovery -> resign -> Admitted
    let (b1, b2) = next_entry_pair(&mut env.rng);
    let bad_body =
        encode_simple_body(&actor, &b1, &b2, ACCOUNT_CASH_DRAWER, ACCOUNT_SALES, 12_000)?;
    let bad_ts = BASE_WALL_MICROS + 16 * 60 * (MICROS_PER_SEC as i64);
    let (ev_bad, out_bad) = record_and_admit(
        env,
        SALE_V2_SCHEMA_VERSION,
        EVENT_TYPE_SALE,
        &bad_body,
        bad_ts,
        false,
    )?;
    if out_bad != SimOutcome::Rejected(RejectCode::ClockDrift) {
        return Err(SimError::Invariant(format!(
            "s29 expected ClockDrift reject, got {out_bad:?}"
        )));
    }

    let (d1, d2) = next_entry_pair(&mut env.rng);
    let downstream_body =
        encode_simple_body(&actor, &d1, &d2, ACCOUNT_CASH_DRAWER, ACCOUNT_SALES, 22_000)?;
    let ev_downstream = next_event_id(&mut env.rng);
    let _ = env.client.record_event(
        &SignedRecordInput {
            event_id: ev_downstream,
            schema: SALE_V2_SCHEMA_VERSION,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &downstream_body,
            occurred_at_micros: bad_ts + 1_000,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;

    let reply = SyncStatusReply {
        horizon: DeviceHorizon {
            device_head_hash: horizon_head,
            last_accepted_occurred_at: horizon_ts,
        },
        statuses: vec![
            SyncStatusEntry {
                event_id: ev_bad,
                status: SyncEventStatus::Rejected(RejectCode::ClockDrift),
            },
            SyncStatusEntry {
                event_id: ev_downstream,
                status: SyncEventStatus::Missing,
            },
        ],
        server_now_micros: BASE_WALL_MICROS + 12_000,
    };
    let report = env.client.reconcile_sync_status(env.mono, &reply)?;
    if !report.chain_rebased || report.marked_needs_recovery_count != 1 {
        return Err(SimError::Invariant(
            "s29 expected chain rebase and 1 NeedsRecovery".into(),
        ));
    }
    if env.client.outbox_entry(&ev_downstream)?.map(|e| e.status)
        != Some(OutboxStatus::NeedsRecovery)
    {
        return Err(SimError::Invariant(
            "s29 downstream event must be NeedsRecovery".into(),
        ));
    }

    let ev_resigned = next_event_id(&mut env.rng);
    let (_, pkt_resigned) = env.client.resign_after_reject(
        env.mono,
        &ResignInput {
            original_event_id: ev_downstream,
            new_event_id: ev_resigned,
            occurred_at_micros: BASE_WALL_MICROS + 13_000,
            cert_validity: env.cert_window,
            step_up: None,
        },
    )?;
    let idx_resigned = env.world.submit_to_inbox(pkt_resigned)?;
    if env.world.process_inbox_item(idx_resigned)? != SimOutcome::Admitted {
        return Err(SimError::Invariant(
            "s29 resigned event must admit cleanly".into(),
        ));
    }

    // 11. 5-minute idle lock + SQLCipher `parked_carts` preservation & actor isolation
    let auto_lines = vec![ParkedCartLine {
        item_id: ids.item_rice,
        qty_scaled: 2 * UNIT,
    }];
    let manual_cart_id = env.rng.derive_uuid(b"s29_manual_cart");
    let manual_lines = vec![ParkedCartLine {
        item_id: ids.item_lpg,
        qty_scaled: UNIT,
    }];
    env.client
        .save_auto_idle_cart(env.mono, &auto_lines, BASE_WALL_MICROS + 14_000)?;
    env.client.save_manual_parked_cart(
        env.mono,
        manual_cart_id,
        "Meja 7",
        &manual_lines,
        BASE_WALL_MICROS + 14_500,
    )?;

    let t_idle = MonotonicMicros(env.mono.0 + IDLE_LOCK_TIMEOUT_SECS * MICROS_PER_SEC);
    if env.client.sync_lock(t_idle) != LockState::Locked {
        return Err(SimError::Invariant("s29 expected Locked at 5m idle".into()));
    }
    if env.client.is_open() || env.client.has_actor_key() || env.client.has_mldsa_key() {
        return Err(SimError::Invariant(
            "s29 idle lock must purge DB and keys".into(),
        ));
    }
    if !matches!(
        env.client.load_auto_idle_cart(&actor),
        Err(SimError::Domain(DomainError::VaultLocked))
    ) {
        return Err(SimError::Invariant(
            "s29 parked_carts read while locked must fail closed".into(),
        ));
    }

    // Re-unlock as Cashier A: both AUTO_IDLE and MANUAL carts survive intact; Cashier B sees none.
    let t_reopen = MonotonicMicros(t_idle.0 + 1_000);
    env.client.unlock_and_reopen(t_reopen)?;
    env.mono = t_reopen;

    let restored_auto = env
        .client
        .load_auto_idle_cart(&actor)?
        .ok_or_else(|| SimError::Invariant("s29 auto_idle cart missing after unlock".into()))?;
    if restored_auto.lines != auto_lines {
        return Err(SimError::Invariant(
            "s29 auto_idle cart lines mismatch".into(),
        ));
    }
    if env.client.load_auto_idle_cart(&other_actor)?.is_some()
        || !env
            .client
            .list_manual_parked_carts(&other_actor)?
            .is_empty()
    {
        return Err(SimError::Invariant(
            "s29 parked_carts leaked across actors".into(),
        ));
    }
    let taken_manual = env
        .client
        .take_manual_parked_cart(env.mono, manual_cart_id)?
        .ok_or_else(|| SimError::Invariant("s29 manual cart missing after unlock".into()))?;
    if taken_manual.label != "Meja 7" || taken_manual.lines != manual_lines {
        return Err(SimError::Invariant("s29 manual cart mismatch".into()));
    }

    // 12. Zero-HPP isolation check
    let _cashier_view = env.world.read_cashier_catalog(SimRole::CashierReader)?;
    if env
        .world
        .read_owner_cost_projection(SimRole::CashierReader)
        .is_ok()
    {
        return Err(SimError::Invariant(
            "s29 cashier must never read owner cost projection".into(),
        ));
    }

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ATAGO_SIM_S29_PARKED_V1:");
    hasher.update(&manual_cart_id);
    hasher.update(taken_manual.label.as_bytes());
    Ok(Hash32::from_bytes(*hasher.finalize().as_bytes()))
}

/// Runs Scenario 29 with an explicit seed and returns the deterministic combined 3I digest.
pub fn run_3i_scenario_digest(seed: u64) -> Result<Hash32, SimError> {
    let mut env = setup_standard_env(seed, "s29")?;
    let actor = env.client.actor_id();
    env.world.enroll_actor_with_cert(
        actor,
        env.client.actor_ed25519_pub(),
        &S29_ACTIONS,
        env.cert_window,
    )?;
    let ids = Ids3i {
        customer: env.rng.derive_uuid(b"s29_cust"),
        supplier: env.rng.derive_uuid(b"s29_sup"),
        location: env.rng.derive_uuid(b"s29_loc"),
        item_rice: ItemId::from_bytes(env.rng.derive_uuid(b"s29_rice")),
        item_lpg: ItemId::from_bytes(env.rng.derive_uuid(b"s29_lpg")),
    };

    let _ = run_schema2_sales_and_3f_flows(&mut env, &ids)?;
    run_reversal_and_3h_flows(&mut env, &ids)?;
    let parked_digest = run_fault_recovery_and_idle_parked_carts(&mut env, &ids)?;

    if env.world.ledger().len() != 11 {
        return Err(SimError::Invariant(format!(
            "s29 expected 11 admitted ledger events, got {}",
            env.world.ledger().len()
        )));
    }
    let world_digest = env.world.verify_invariants_and_digest()?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ATAGO_SIM_S29_3I_DIGEST_V1:");
    hasher.update(world_digest.as_bytes());
    hasher.update(parked_digest.as_bytes());
    Ok(Hash32::from_bytes(*hasher.finalize().as_bytes()))
}

/// Scenario 29: Fase 12B-3I end-to-end deterministic multi-flow simulation.
pub fn scenario_29_fase12b3i_end_to_end_multi_flow() -> Result<(), SimError> {
    let _digest = run_3i_scenario_digest(12_029)?;
    Ok(())
}
