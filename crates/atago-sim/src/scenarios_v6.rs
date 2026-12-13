//! Deterministic simulator scenario for Fase 12B-3 Checkpoint Epoch V6, MMR Peaks,
//! and `daily_account_rollups` across modern, reversal, and D7-B1 legacy paths (ADR-0168).

use std::collections::BTreeSet;

use atago_core::ar_credit_common::ACCOUNT_AP_SUPPLIER;
use atago_core::checkpoint_12b3::{
    compute_checkpoint_snapshot_hash_v6, EpochCheckpointV6AppendDigests, EpochCheckpointV6State,
};
use atago_core::constants::{
    INVENTORY_QTY_SCALE, LEGACY_UNSCOPED_LOCATION_ID, MICROS_PER_SEC, UUID_LEN,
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
use atago_core::daily_rollup::{
    resolve_rollup_location, DailyRollupAccumulator, RollupLocationScope,
};
use atago_core::ids::{EventId, Hash32, ItemId};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::mmr::MmrAccumulator;
use atago_core::mmr_proof::{build_mmr_inclusion_proof, verify_mmr_inclusion_proof};
use atago_core::shift_cash_common::ACCOUNT_CASH_VAULT;
use atago_core::supplier_container_exchange::{
    encode_supplier_container_exchange, SupplierContainerExchange, SupplierContainerExchangeRow,
    EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
};
use atago_vault_sql::record::StepUpApproval;

use crate::error::SimError;
use crate::scenarios::{
    next_entry_pair, next_event_id, record_client, setup_standard_env, RecordSpec, SetupEnv,
    BASE_WALL_MICROS, HOUR_US,
};
use crate::types::{
    build_sale_body, build_void_body, extract_body_bytes, SimOutcome, EVENT_TYPE_SALE,
    EVENT_TYPE_VOID,
};

const DAY_US: i64 = 24 * HOUR_US;
const STEP_US: i64 = MICROS_PER_SEC as i64;
const UNIT: u64 = INVENTORY_QTY_SCALE;
const ACCOUNT_INVENTORY: &str = "INVENTORY";
const LEGACY_SALE_MINOR: u64 = 45_000;
const EXCHANGE_DAY1_MINOR: u64 = 90_000;
const EXCHANGE_DAY1_MINOR_I64: i64 = 90_000;
const EXCHANGE_DAY2_MINOR: u64 = 60_000;
const EXCHANGE_DAY2_MINOR_I64: i64 = 60_000;
const DEPOSIT_REFUND_MINOR: u64 = 35_000;
const EXPECTED_LEDGER_EVENTS: usize = 6;
const EXPECTED_MIN_UTC_DATES: usize = 2;

const S28_ACTIONS: [&str; 5] = [
    EVENT_TYPE_SALE,
    EVENT_TYPE_VOID,
    EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
    EVENT_TYPE_CONTAINER_DEPOSIT_REFUND,
    EVENT_TYPE_CONTAINER_LOAN_RETURN,
];

struct IdsV6 {
    customer: [u8; UUID_LEN],
    supplier: [u8; UUID_LEN],
    loc_a: [u8; UUID_LEN],
    loc_b: [u8; UUID_LEN],
    item_lpg: ItemId,
    item_galon: ItemId,
}

fn submit_body(
    env: &mut SetupEnv,
    event_type: &str,
    body_cbor: &[u8],
    occurred_at_micros: i64,
    with_step_up: bool,
) -> Result<EventId, SimError> {
    let ev = next_event_id(&mut env.rng);
    let step_up = with_step_up.then_some(StepUpApproval {
        approver_signer: &env.approver_signer,
    });
    let pkt = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev,
            event_type,
            body_cbor,
            occurred_at_micros,
            cert_validity: env.cert_window,
            step_up,
        },
        env.mono,
    )?;
    let idx = env.world.submit_to_inbox(pkt)?;
    let outcome = env.world.process_inbox_item(idx)?;
    if outcome != SimOutcome::Admitted {
        return Err(SimError::Invariant(format!(
            "s28 expected Admitted for {event_type}, got {outcome:?}"
        )));
    }
    Ok(ev)
}

fn run_legacy_and_reversal_events(env: &mut SetupEnv) -> Result<(), SimError> {
    let actor = env.client.actor_id();
    let (e1, e2) = next_entry_pair(&mut env.rng);
    let sale_body = build_sale_body(&actor, &e1, &e2, LEGACY_SALE_MINOR, LEGACY_SALE_MINOR, None)?;
    let sale_ev = submit_body(env, EVENT_TYPE_SALE, &sale_body, BASE_WALL_MICROS, false)?;

    let (r1, r2) = next_entry_pair(&mut env.rng);
    let void_body = build_void_body(&actor, &sale_ev, &r1, &r2, LEGACY_SALE_MINOR)?;
    let _void_ev = submit_body(
        env,
        EVENT_TYPE_VOID,
        &void_body,
        BASE_WALL_MICROS + STEP_US,
        true,
    )?;
    Ok(())
}

fn run_modern_day1_events(
    env: &mut SetupEnv,
    ids: &IdsV6,
    actor_bytes: [u8; UUID_LEN],
) -> Result<(), SimError> {
    let (e1, e2) = next_entry_pair(&mut env.rng);
    let ex_payload = encode_supplier_container_exchange(
        actor_bytes,
        &SupplierContainerExchange {
            exchange_id: env.rng.derive_uuid(b"s28_ex1"),
            location_id: ids.loc_a,
            supplier_id: ids.supplier,
            supplier_ref: "SJ-V6-001".to_owned(),
            note: "s28 day1 container exchange".to_owned(),
            rows: vec![SupplierContainerExchangeRow {
                container_item_id: ids.item_lpg,
                sent_empty_qty_scaled: UNIT,
                received_full_qty_scaled: UNIT,
                line_cost_minor: EXCHANGE_DAY1_MINOR,
            }],
        },
        &[
            JournalRow {
                entry_id: e1,
                account_code: ACCOUNT_INVENTORY.to_owned(),
                side: JournalSide::Debit,
                amount_minor: EXCHANGE_DAY1_MINOR_I64,
            },
            JournalRow {
                entry_id: e2,
                account_code: ACCOUNT_AP_SUPPLIER.to_owned(),
                side: JournalSide::Credit,
                amount_minor: EXCHANGE_DAY1_MINOR_I64,
            },
        ],
    )?;
    let _ = submit_body(
        env,
        EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
        &extract_body_bytes(&ex_payload)?,
        BASE_WALL_MICROS + 2 * STEP_US,
        false,
    )?;

    let (d1, d2) = next_entry_pair(&mut env.rng);
    let ref_payload = encode_container_deposit_refund(
        actor_bytes,
        &ContainerDepositRefund {
            refund_id: env.rng.derive_uuid(b"s28_dr1"),
            location_id: ids.loc_a,
            customer_id: Some(ids.customer),
            method: DepositRefundMethod::Cash,
            note: "s28 day1 deposit refund".to_owned(),
            rows: vec![ContainerDepositRefundRow {
                container_item_id: ids.item_galon,
                empty_returned_qty_scaled: UNIT,
                refund_minor: DEPOSIT_REFUND_MINOR,
            }],
        },
        d1,
        d2,
    )?;
    let _ = submit_body(
        env,
        EVENT_TYPE_CONTAINER_DEPOSIT_REFUND,
        &extract_body_bytes(&ref_payload)?,
        BASE_WALL_MICROS + 3 * STEP_US,
        true,
    )?;

    let loan_payload = encode_container_loan_return(
        actor_bytes,
        &ContainerLoanReturn {
            return_id: env.rng.derive_uuid(b"s28_lr1"),
            location_id: ids.loc_a,
            customer_id: ids.customer,
            note: "s28 day1 loan return".to_owned(),
            rows: vec![ContainerLoanReturnRow {
                container_item_id: ids.item_lpg,
                empty_returned_qty_scaled: UNIT,
            }],
        },
    )?;
    let _ = submit_body(
        env,
        EVENT_TYPE_CONTAINER_LOAN_RETURN,
        &extract_body_bytes(&loan_payload)?,
        BASE_WALL_MICROS + 4 * STEP_US,
        false,
    )?;
    Ok(())
}

fn run_modern_day2_event(
    env: &mut SetupEnv,
    ids: &IdsV6,
    actor_bytes: [u8; UUID_LEN],
) -> Result<(), SimError> {
    let day2_us = BASE_WALL_MICROS + DAY_US;
    env.world.set_clock_now(day2_us);
    let (e1, e2) = next_entry_pair(&mut env.rng);
    let ex_payload = encode_supplier_container_exchange(
        actor_bytes,
        &SupplierContainerExchange {
            exchange_id: env.rng.derive_uuid(b"s28_ex2"),
            location_id: ids.loc_b,
            supplier_id: ids.supplier,
            supplier_ref: "SJ-V6-002".to_owned(),
            note: "s28 day2 container exchange".to_owned(),
            rows: vec![SupplierContainerExchangeRow {
                container_item_id: ids.item_galon,
                sent_empty_qty_scaled: UNIT,
                received_full_qty_scaled: UNIT,
                line_cost_minor: EXCHANGE_DAY2_MINOR,
            }],
        },
        &[
            JournalRow {
                entry_id: e1,
                account_code: ACCOUNT_INVENTORY.to_owned(),
                side: JournalSide::Debit,
                amount_minor: EXCHANGE_DAY2_MINOR_I64,
            },
            JournalRow {
                entry_id: e2,
                account_code: ACCOUNT_CASH_VAULT.to_owned(),
                side: JournalSide::Credit,
                amount_minor: EXCHANGE_DAY2_MINOR_I64,
            },
        ],
    )?;
    let _ = submit_body(
        env,
        EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
        &extract_body_bytes(&ex_payload)?,
        day2_us,
        false,
    )?;
    Ok(())
}

fn verify_mmr_and_proofs(leaves: &[Hash32]) -> Result<(MmrAccumulator, Hash32), SimError> {
    let mut full_acc = MmrAccumulator::new();
    for leaf in leaves {
        full_acc.push_leaf(leaf)?;
    }
    let full_root = full_acc.root()?;

    let split_at = leaves.len() / 2;
    let mut inc_acc = MmrAccumulator::new();
    for leaf in leaves.iter().take(split_at) {
        inc_acc.push_leaf(leaf)?;
    }
    let mut resumed = MmrAccumulator::from_peaks(inc_acc.leaf_count(), inc_acc.peaks().to_vec())?;
    for leaf in leaves.iter().skip(split_at) {
        resumed.push_leaf(leaf)?;
    }
    if resumed.peaks() != full_acc.peaks() || resumed.root()? != full_root {
        return Err(SimError::Invariant(
            "s28 incremental MMR resume diverged from full replay".into(),
        ));
    }

    for (idx, leaf) in leaves.iter().enumerate() {
        let leaf_index = u64::try_from(idx)
            .map_err(|_| SimError::Invariant("s28 leaf index overflow".into()))?;
        let proof = build_mmr_inclusion_proof(leaves, leaf_index)?;
        verify_mmr_inclusion_proof(&proof, leaf, &full_root)?;
    }
    Ok((full_acc, full_root))
}

fn verify_daily_rollups(env: &SetupEnv, ids: &IdsV6) -> Result<DailyRollupAccumulator, SimError> {
    if resolve_rollup_location(RollupLocationScope::StrictBranch(
        LEGACY_UNSCOPED_LOCATION_ID,
    ))
    .is_ok()
    {
        return Err(SimError::Invariant(
            "s28 D7-B1 StrictBranch must reject nil UUID".into(),
        ));
    }

    let mut acc = DailyRollupAccumulator::new();
    let mut ledger_debit = 0i128;
    let mut ledger_credit = 0i128;
    let mut ledger_count = 0i128;

    for row in env.world.ledger() {
        if row.entries.is_empty() {
            continue;
        }
        let scope = match row.event_type.as_str() {
            EVENT_TYPE_SALE | EVENT_TYPE_VOID => RollupLocationScope::LegacyUnscoped,
            _ if row.occurred_at_us >= BASE_WALL_MICROS + DAY_US => {
                RollupLocationScope::StrictBranch(ids.loc_b)
            }
            _ => RollupLocationScope::StrictBranch(ids.loc_a),
        };
        acc.apply_journal_rows(scope, row.occurred_at_us, &row.entries)?;
        for entry in &row.entries {
            match entry.side {
                JournalSide::Debit => ledger_debit += i128::from(entry.amount_minor),
                JournalSide::Credit => ledger_credit += i128::from(entry.amount_minor),
            }
            ledger_count += 1;
        }
    }

    acc.verify_balanced()?;
    let rollup_debit: i128 = acc
        .buckets()
        .values()
        .map(|v| i128::from(v.debit_minor))
        .sum();
    let rollup_credit: i128 = acc
        .buckets()
        .values()
        .map(|v| i128::from(v.credit_minor))
        .sum();
    let rollup_count: i128 = acc
        .buckets()
        .values()
        .map(|v| i128::from(v.entry_count))
        .sum();
    if rollup_debit != ledger_debit
        || rollup_credit != ledger_credit
        || rollup_count != ledger_count
    {
        return Err(SimError::Invariant(
            "s28 daily_account_rollups totals must match ledger_entries exactly".into(),
        ));
    }

    let locations: BTreeSet<[u8; UUID_LEN]> = acc.buckets().keys().map(|k| k.location_id).collect();
    let dates: BTreeSet<&str> = acc
        .buckets()
        .keys()
        .map(|k| k.business_date_utc.as_str())
        .collect();
    if !locations.contains(&LEGACY_UNSCOPED_LOCATION_ID)
        || !locations.contains(&ids.loc_a)
        || !locations.contains(&ids.loc_b)
        || dates.len() < EXPECTED_MIN_UTC_DATES
    {
        return Err(SimError::Invariant(
            "s28 rollups must cover legacy unscoped, loc_a, loc_b, and >= 2 UTC dates".into(),
        ));
    }
    Ok(acc)
}

/// Runs Scenario 28 with an explicit seed and returns the deterministic combined V6+MMR digest.
pub fn run_v6_scenario_digest(seed: u64) -> Result<Hash32, SimError> {
    let mut env = setup_standard_env(seed, "s28")?;
    let actor = env.client.actor_id();
    env.world.enroll_actor_with_cert(
        actor,
        env.client.actor_ed25519_pub(),
        &S28_ACTIONS,
        env.cert_window,
    )?;
    let ids = IdsV6 {
        customer: env.rng.derive_uuid(b"s28_cust"),
        supplier: env.rng.derive_uuid(b"s28_sup"),
        loc_a: env.rng.derive_uuid(b"s28_loc_a"),
        loc_b: env.rng.derive_uuid(b"s28_loc_b"),
        item_lpg: ItemId::from_bytes(env.rng.derive_uuid(b"s28_lpg")),
        item_galon: ItemId::from_bytes(env.rng.derive_uuid(b"s28_galon")),
    };
    let actor_bytes = *actor.as_bytes();
    run_legacy_and_reversal_events(&mut env)?;
    run_modern_day1_events(&mut env, &ids, actor_bytes)?;
    run_modern_day2_event(&mut env, &ids, actor_bytes)?;

    if env.world.ledger().len() != EXPECTED_LEDGER_EVENTS {
        return Err(SimError::Invariant(format!(
            "s28 expected {EXPECTED_LEDGER_EVENTS} ledger events, got {}",
            env.world.ledger().len()
        )));
    }
    let world_digest = env.world.verify_invariants_and_digest()?;
    let leaves: Vec<Hash32> = env.world.ledger().iter().map(|r| r.event_hash).collect();
    let (mmr_acc, mmr_root) = verify_mmr_and_proofs(&leaves)?;
    let rollup_acc = verify_daily_rollups(&env, &ids)?;

    let rollup_rows = rollup_acc.to_master_rows()?;
    let append_digests = EpochCheckpointV6AppendDigests::empty()?;
    let v6_hash = compute_checkpoint_snapshot_hash_v6(
        &world_digest,
        &EpochCheckpointV6State {
            rows: &rollup_rows,
            append_digests: &append_digests,
            mmr_leaf_count: mmr_acc.leaf_count(),
            mmr_peaks: mmr_acc.peaks(),
        },
    )?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ATAGO_SIM_S28_V6_DIGEST_V1:");
    hasher.update(world_digest.as_bytes());
    hasher.update(mmr_root.as_bytes());
    hasher.update(v6_hash.as_bytes());
    Ok(Hash32::from_bytes(*hasher.finalize().as_bytes()))
}

/// Scenario 28: Fase 12B-3 V6 checkpoint, MMR accumulator/proofs, and `daily_account_rollups`
/// across modern, reversal, and D7-B1 legacy paths.
pub fn scenario_28_fase12b3_v6_mmr_and_daily_rollups() -> Result<(), SimError> {
    let _digest = run_v6_scenario_digest(12_028)?;
    Ok(())
}
