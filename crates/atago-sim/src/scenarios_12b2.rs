//! Deterministic simulator scenario for Fase 12B-2 shift, treasury, equity, and daily close.

use atago_admit::apply::QuarantineReason;
use atago_core::cash_payout::{encode_cash_payout, CashPayoutSpec, EVENT_TYPE_CASH_PAYOUT};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, KEY_ACCOUNT_CODE, KEY_ACTOR_ID, KEY_AMOUNT_MINOR, KEY_BODY,
    KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_SCHEMA, KEY_TYPE, MAX_CLOCK_DRIFT_MICROS,
    UUID_LEN,
};
use atago_core::daily_close::{encode_daily_close, DailyCloseSpec, EVENT_TYPE_DAILY_CLOSE};
use atago_core::decision::RejectCode;
use atago_core::equity_movement::{
    encode_equity_movement, EquityDirection, EquityMovementSpec, EVENT_TYPE_EQUITY_MOVEMENT,
};
use atago_core::ext_step_up::{StepUpEvidence, StepUpReasonCode};
use atago_core::ids::LocationId;
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::shift_cash_common::{
    TreasuryAccount, ACCOUNT_BANK_TRANSFER, ACCOUNT_CASH_DRAWER, ACCOUNT_CASH_OVER_SHORT,
    ACCOUNT_CASH_VAULT, ACCOUNT_OPERATING_EXPENSE, ACCOUNT_OWNER_DRAW, ACCOUNT_OWNER_EQUITY,
};
use atago_core::shift_close::{
    encode_shift_close, ShiftCloseSpec, VarianceDirection, EVENT_TYPE_SHIFT_CLOSE,
};
use atago_core::shift_open::{encode_shift_open, ShiftOpenSpec, EVENT_TYPE_SHIFT_OPEN};
use atago_core::treasury_expense::{
    encode_treasury_expense, TreasuryExpenseSpec, EVENT_TYPE_TREASURY_EXPENSE,
};
use atago_core::treasury_transfer::{
    encode_treasury_transfer, TreasuryTransferSpec, EVENT_TYPE_TREASURY_TRANSFER,
};
use atago_vault_sql::record::StepUpApproval;

use crate::client::SimClient;
use crate::error::SimError;
use crate::scenarios::{
    next_entry_pair, next_event_id, record_client, setup_standard_env, RecordSpec, SetupEnv,
    BASE_WALL_MICROS, HOUR_US,
};
use crate::types::{extract_body_bytes, SimOutcome};

const ALL_12B2_TYPES: [&str; 7] = [
    EVENT_TYPE_SHIFT_OPEN,
    EVENT_TYPE_SHIFT_CLOSE,
    EVENT_TYPE_CASH_PAYOUT,
    EVENT_TYPE_TREASURY_EXPENSE,
    EVENT_TYPE_TREASURY_TRANSFER,
    EVENT_TYPE_EQUITY_MOVEMENT,
    EVENT_TYPE_DAILY_CLOSE,
];

fn jrow(entry_id: [u8; UUID_LEN], account: &str, side: JournalSide, amount: u64) -> JournalRow {
    JournalRow {
        entry_id,
        account_code: account.to_owned(),
        side,
        amount_minor: i64::try_from(amount).unwrap_or(1),
    }
}

fn provision_enrolled_client(env: &mut SetupEnv, tag: &str) -> Result<SimClient, SimError> {
    let client = SimClient::provision(&mut env.rng, env.world.tenant_id(), tag, env.mono)?;
    env.world.enroll_device(
        client.device_id(),
        client.device_ed25519_pub(),
        client.device_mldsa65_pub(),
    );
    env.world.enroll_actor_with_cert(
        client.actor_id(),
        client.actor_ed25519_pub(),
        &ALL_12B2_TYPES,
        env.cert_window,
    )?;
    Ok(client)
}

/// Scenario 25: Fase 12B-2 shift lifecycle, cash payout, treasury expense/transfer,
/// equity movement, and `daily_close` (`StrictLww` + `JournalPolicy::Forbidden` + step-up).
pub fn scenario_25_fase12b2_shift_treasury_and_daily_close() -> Result<(), SimError> {
    let mut env = setup_standard_env(12_025, "s25")?;
    let actor = env.client.actor_id();
    let location_id = LocationId::from_bytes(env.rng.derive_uuid(b"s25_loc"));
    let shift_id = env.rng.derive_uuid(b"s25_shift");

    env.world.enroll_actor_with_cert(
        actor,
        env.client.actor_ed25519_pub(),
        &ALL_12B2_TYPES,
        env.cert_window,
    )?;

    // 1. shift_open: CASH_DRAWER Dr 500_000 / CASH_VAULT Cr 500_000 (OfflinePos, no step-up)
    let (e1, e2) = next_entry_pair(&mut env.rng);
    let open_payload = encode_shift_open(&ShiftOpenSpec {
        actor_id: actor,
        shift_id,
        location_id,
        opening_cash_minor: 500_000,
        entries: vec![
            jrow(e1, ACCOUNT_CASH_DRAWER, JournalSide::Debit, 500_000),
            jrow(e2, ACCOUNT_CASH_VAULT, JournalSide::Credit, 500_000),
        ],
    })?;
    let ev_open = next_event_id(&mut env.rng);
    let pkt_open = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev_open,
            event_type: EVENT_TYPE_SHIFT_OPEN,
            body_cbor: &extract_body_bytes(&open_payload)?,
            occurred_at_micros: BASE_WALL_MICROS + 1_000,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;
    let idx_open = env.world.submit_to_inbox(pkt_open)?;
    if env.world.process_inbox_item(idx_open)? != SimOutcome::Admitted {
        return Err(SimError::Invariant("s25 shift_open must admit".into()));
    }

    // 2. cash_payout: rejected without step-up on isolated client, admitted with step-up on main client
    let mut c_neg1 = provision_enrolled_client(&mut env, "s25_neg1")?;
    let (en1, en2) = next_entry_pair(&mut env.rng);
    let payout_neg_payload = encode_cash_payout(&CashPayoutSpec {
        actor_id: c_neg1.actor_id(),
        shift_id,
        location_id,
        expense_category: "listrik_token".into(),
        amount_minor: 50_000,
        note: "token warung".into(),
        step_up: StepUpEvidence {
            reason_code: StepUpReasonCode::CashPayout,
            threshold_value: 0,
            observed_value: 0,
        },
        entries: vec![
            jrow(en1, ACCOUNT_OPERATING_EXPENSE, JournalSide::Debit, 50_000),
            jrow(en2, ACCOUNT_CASH_DRAWER, JournalSide::Credit, 50_000),
        ],
    })?;
    let ev_payout_no_app = next_event_id(&mut env.rng);
    let pkt_payout_no_app = record_client(
        &mut c_neg1,
        RecordSpec {
            event_id: ev_payout_no_app,
            event_type: EVENT_TYPE_CASH_PAYOUT,
            body_cbor: &extract_body_bytes(&payout_neg_payload)?,
            occurred_at_micros: BASE_WALL_MICROS + 2_000,
            cert_validity: env.cert_window,
            step_up: None,
        },
        env.mono,
    )?;
    let idx_payout_no_app = env.world.submit_to_inbox(pkt_payout_no_app)?;
    if env.world.process_inbox_item(idx_payout_no_app)?
        != SimOutcome::Rejected(RejectCode::StepUpRequired)
    {
        return Err(SimError::Invariant(
            "s25 cash_payout without step-up must reject".into(),
        ));
    }

    let (e3, e4) = next_entry_pair(&mut env.rng);
    let payout_payload = encode_cash_payout(&CashPayoutSpec {
        actor_id: actor,
        shift_id,
        location_id,
        expense_category: "listrik_token".into(),
        amount_minor: 50_000,
        note: "token warung".into(),
        step_up: StepUpEvidence {
            reason_code: StepUpReasonCode::CashPayout,
            threshold_value: 0,
            observed_value: 0,
        },
        entries: vec![
            jrow(e3, ACCOUNT_OPERATING_EXPENSE, JournalSide::Debit, 50_000),
            jrow(e4, ACCOUNT_CASH_DRAWER, JournalSide::Credit, 50_000),
        ],
    })?;
    let ev_payout = next_event_id(&mut env.rng);
    let pkt_payout = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev_payout,
            event_type: EVENT_TYPE_CASH_PAYOUT,
            body_cbor: &extract_body_bytes(&payout_payload)?,
            occurred_at_micros: BASE_WALL_MICROS + 3_000,
            cert_validity: env.cert_window,
            step_up: Some(StepUpApproval {
                approver_signer: &env.approver_signer,
            }),
        },
        env.mono,
    )?;
    let idx_payout = env.world.submit_to_inbox(pkt_payout)?;
    if env.world.process_inbox_item(idx_payout)? != SimOutcome::Admitted {
        return Err(SimError::Invariant("s25 cash_payout must admit".into()));
    }

    // 3. shift_close with cash shortage (expected 450_000, counted 445_000 -> short 5_000)
    let (e5, e6) = next_entry_pair(&mut env.rng);
    let (e7a, e7b) = next_entry_pair(&mut env.rng);
    let close_payload = encode_shift_close(&ShiftCloseSpec {
        actor_id: actor,
        shift_id,
        location_id,
        expected_cash_minor: 450_000,
        counted_cash_minor: 445_000,
        variance_direction: VarianceDirection::Short,
        variance_minor: 5_000,
        step_up: StepUpEvidence {
            reason_code: StepUpReasonCode::ShiftVariance,
            threshold_value: 0,
            observed_value: 5_000,
        },
        entries: vec![
            jrow(e5, ACCOUNT_CASH_VAULT, JournalSide::Debit, 445_000),
            jrow(e6, ACCOUNT_CASH_DRAWER, JournalSide::Credit, 445_000),
            jrow(e7a, ACCOUNT_CASH_OVER_SHORT, JournalSide::Debit, 5_000),
            jrow(e7b, ACCOUNT_CASH_DRAWER, JournalSide::Credit, 5_000),
        ],
    })?;
    let ev_close = next_event_id(&mut env.rng);
    let pkt_close = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev_close,
            event_type: EVENT_TYPE_SHIFT_CLOSE,
            body_cbor: &extract_body_bytes(&close_payload)?,
            occurred_at_micros: BASE_WALL_MICROS + 4_000,
            cert_validity: env.cert_window,
            step_up: Some(StepUpApproval {
                approver_signer: &env.approver_signer,
            }),
        },
        env.mono,
    )?;
    let idx_close = env.world.submit_to_inbox(pkt_close)?;
    if env.world.process_inbox_item(idx_close)? != SimOutcome::Admitted {
        return Err(SimError::Invariant("s25 shift_close must admit".into()));
    }

    // 4. treasury_expense, treasury_transfer, equity_movement (INJECT & DRAW)
    let (e8, e9) = next_entry_pair(&mut env.rng);
    let texp_payload = encode_treasury_expense(&TreasuryExpenseSpec {
        actor_id: actor,
        expense_id: env.rng.derive_uuid(b"s25_texp"),
        location_id,
        source_account: TreasuryAccount::BankTransfer,
        expense_category: "sewa_kios".into(),
        amount_minor: 250_000,
        external_ref: "TRF-001".into(),
        note: "sewa bulanan".into(),
        step_up: StepUpEvidence {
            reason_code: StepUpReasonCode::TreasuryExpense,
            threshold_value: 0,
            observed_value: 0,
        },
        entries: vec![
            jrow(e8, ACCOUNT_OPERATING_EXPENSE, JournalSide::Debit, 250_000),
            jrow(e9, ACCOUNT_BANK_TRANSFER, JournalSide::Credit, 250_000),
        ],
    })?;
    let ev_texp = next_event_id(&mut env.rng);
    let pkt_texp = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev_texp,
            event_type: EVENT_TYPE_TREASURY_EXPENSE,
            body_cbor: &extract_body_bytes(&texp_payload)?,
            occurred_at_micros: BASE_WALL_MICROS + 5_000,
            cert_validity: env.cert_window,
            step_up: Some(StepUpApproval {
                approver_signer: &env.approver_signer,
            }),
        },
        env.mono,
    )?;
    let idx_texp = env.world.submit_to_inbox(pkt_texp)?;
    if env.world.process_inbox_item(idx_texp)? != SimOutcome::Admitted {
        return Err(SimError::Invariant(
            "s25 treasury_expense must admit".into(),
        ));
    }

    let (e10, e11) = next_entry_pair(&mut env.rng);
    let ttrf_payload = encode_treasury_transfer(&TreasuryTransferSpec {
        actor_id: actor,
        transfer_id: env.rng.derive_uuid(b"s25_ttrf"),
        location_id,
        from_account: TreasuryAccount::BankTransfer,
        to_account: TreasuryAccount::CashVault,
        amount_minor: 300_000,
        external_ref: "ATM-002".into(),
        step_up: StepUpEvidence {
            reason_code: StepUpReasonCode::TreasuryTransfer,
            threshold_value: 0,
            observed_value: 0,
        },
        entries: vec![
            jrow(e10, ACCOUNT_CASH_VAULT, JournalSide::Debit, 300_000),
            jrow(e11, ACCOUNT_BANK_TRANSFER, JournalSide::Credit, 300_000),
        ],
    })?;
    let ev_ttrf = next_event_id(&mut env.rng);
    let pkt_ttrf = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev_ttrf,
            event_type: EVENT_TYPE_TREASURY_TRANSFER,
            body_cbor: &extract_body_bytes(&ttrf_payload)?,
            occurred_at_micros: BASE_WALL_MICROS + 6_000,
            cert_validity: env.cert_window,
            step_up: Some(StepUpApproval {
                approver_signer: &env.approver_signer,
            }),
        },
        env.mono,
    )?;
    let idx_ttrf = env.world.submit_to_inbox(pkt_ttrf)?;
    if env.world.process_inbox_item(idx_ttrf)? != SimOutcome::Admitted {
        return Err(SimError::Invariant(
            "s25 treasury_transfer must admit".into(),
        ));
    }

    let (e12, e13) = next_entry_pair(&mut env.rng);
    let eq_inject = encode_equity_movement(&EquityMovementSpec {
        actor_id: actor,
        movement_id: env.rng.derive_uuid(b"s25_eq_in"),
        location_id,
        direction: EquityDirection::Inject,
        account_code: TreasuryAccount::CashVault,
        amount_minor: 1_000_000,
        external_ref: "CAP-01".into(),
        note: "setoran modal".into(),
        step_up: StepUpEvidence {
            reason_code: StepUpReasonCode::EquityMovement,
            threshold_value: 0,
            observed_value: 0,
        },
        entries: vec![
            jrow(e12, ACCOUNT_CASH_VAULT, JournalSide::Debit, 1_000_000),
            jrow(e13, ACCOUNT_OWNER_EQUITY, JournalSide::Credit, 1_000_000),
        ],
    })?;
    let ev_eq_in = next_event_id(&mut env.rng);
    let pkt_eq_in = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev_eq_in,
            event_type: EVENT_TYPE_EQUITY_MOVEMENT,
            body_cbor: &extract_body_bytes(&eq_inject)?,
            occurred_at_micros: BASE_WALL_MICROS + 7_000,
            cert_validity: env.cert_window,
            step_up: Some(StepUpApproval {
                approver_signer: &env.approver_signer,
            }),
        },
        env.mono,
    )?;
    let idx_eq_in = env.world.submit_to_inbox(pkt_eq_in)?;
    if env.world.process_inbox_item(idx_eq_in)? != SimOutcome::Admitted {
        return Err(SimError::Invariant("s25 equity inject must admit".into()));
    }

    let (e14, e15) = next_entry_pair(&mut env.rng);
    let eq_draw = encode_equity_movement(&EquityMovementSpec {
        actor_id: actor,
        movement_id: env.rng.derive_uuid(b"s25_eq_draw"),
        location_id,
        direction: EquityDirection::Draw,
        account_code: TreasuryAccount::BankTransfer,
        amount_minor: 200_000,
        external_ref: "PRIVE-01".into(),
        note: "prive pemilik".into(),
        step_up: StepUpEvidence {
            reason_code: StepUpReasonCode::EquityMovement,
            threshold_value: 0,
            observed_value: 0,
        },
        entries: vec![
            jrow(e14, ACCOUNT_OWNER_DRAW, JournalSide::Debit, 200_000),
            jrow(e15, ACCOUNT_BANK_TRANSFER, JournalSide::Credit, 200_000),
        ],
    })?;
    let ev_eq_draw = next_event_id(&mut env.rng);
    let pkt_eq_draw = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev_eq_draw,
            event_type: EVENT_TYPE_EQUITY_MOVEMENT,
            body_cbor: &extract_body_bytes(&eq_draw)?,
            occurred_at_micros: BASE_WALL_MICROS + 8_000,
            cert_validity: env.cert_window,
            step_up: Some(StepUpApproval {
                approver_signer: &env.approver_signer,
            }),
        },
        env.mono,
    )?;
    let idx_eq_draw = env.world.submit_to_inbox(pkt_eq_draw)?;
    if env.world.process_inbox_item(idx_eq_draw)? != SimOutcome::Admitted {
        return Err(SimError::Invariant("s25 equity draw must admit".into()));
    }

    // 5. daily_close: quarantines journal rows (UnexpectedJournalRows) and StrictLww drift on isolated clients
    let mut c_neg2 = provision_enrolled_client(&mut env, "s25_neg2")?;
    let (ej1, ej2) = next_entry_pair(&mut env.rng);
    let dc_with_journal = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(1)),
        (KEY_TYPE, CborValue::Text(EVENT_TYPE_DAILY_CLOSE)),
        (
            KEY_BODY,
            CborValue::Map(vec![
                (KEY_ACTOR_ID, CborValue::Bytes(c_neg2.actor_id().as_bytes())),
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
    ]))?;
    let ev_dc_journal = next_event_id(&mut env.rng);
    let pkt_dc_journal = record_client(
        &mut c_neg2,
        RecordSpec {
            event_id: ev_dc_journal,
            event_type: EVENT_TYPE_DAILY_CLOSE,
            body_cbor: &extract_body_bytes(&dc_with_journal)?,
            occurred_at_micros: BASE_WALL_MICROS + 9_000,
            cert_validity: env.cert_window,
            step_up: Some(StepUpApproval {
                approver_signer: &env.approver_signer,
            }),
        },
        env.mono,
    )?;
    let idx_dc_journal = env.world.submit_to_inbox(pkt_dc_journal)?;
    if env.world.process_inbox_item(idx_dc_journal)?
        != SimOutcome::Quarantined(QuarantineReason::UnexpectedJournalRows)
    {
        return Err(SimError::Invariant(
            "s25 daily_close with journal must quarantine UnexpectedJournalRows".into(),
        ));
    }

    let mut c_neg3 = provision_enrolled_client(&mut env, "s25_neg3")?;
    let dc_drift_payload = encode_daily_close(&DailyCloseSpec {
        actor_id: c_neg3.actor_id(),
        location_id,
        business_date_utc: "2026-12-08".into(),
        closed_shift_ids: vec![shift_id],
        total_net_sales_minor: 1_250_000,
        step_up: StepUpEvidence {
            reason_code: StepUpReasonCode::DailyClose,
            threshold_value: 0,
            observed_value: 0,
        },
    })?;
    let drift_us = i64::try_from(MAX_CLOCK_DRIFT_MICROS).unwrap_or(900_000_000);
    let ev_dc_drift = next_event_id(&mut env.rng);
    let pkt_dc_drift = record_client(
        &mut c_neg3,
        RecordSpec {
            event_id: ev_dc_drift,
            event_type: EVENT_TYPE_DAILY_CLOSE,
            body_cbor: &extract_body_bytes(&dc_drift_payload)?,
            occurred_at_micros: BASE_WALL_MICROS + drift_us + HOUR_US,
            cert_validity: env.cert_window,
            step_up: Some(StepUpApproval {
                approver_signer: &env.approver_signer,
            }),
        },
        env.mono,
    )?;
    let idx_dc_drift = env.world.submit_to_inbox(pkt_dc_drift)?;
    if env.world.process_inbox_item(idx_dc_drift)? != SimOutcome::Rejected(RejectCode::ClockDrift) {
        return Err(SimError::Invariant(
            "s25 daily_close past StrictLww drift must reject ClockDrift".into(),
        ));
    }

    // 6. Clean daily_close within StrictLww window + approver step-up admits cleanly on main client
    let dc_payload = encode_daily_close(&DailyCloseSpec {
        actor_id: actor,
        location_id,
        business_date_utc: "2026-12-08".into(),
        closed_shift_ids: vec![shift_id],
        total_net_sales_minor: 1_250_000,
        step_up: StepUpEvidence {
            reason_code: StepUpReasonCode::DailyClose,
            threshold_value: 0,
            observed_value: 0,
        },
    })?;
    let ev_dc = next_event_id(&mut env.rng);
    let pkt_dc = record_client(
        &mut env.client,
        RecordSpec {
            event_id: ev_dc,
            event_type: EVENT_TYPE_DAILY_CLOSE,
            body_cbor: &extract_body_bytes(&dc_payload)?,
            occurred_at_micros: BASE_WALL_MICROS + 10_000,
            cert_validity: env.cert_window,
            step_up: Some(StepUpApproval {
                approver_signer: &env.approver_signer,
            }),
        },
        env.mono,
    )?;
    let idx_dc = env.world.submit_to_inbox(pkt_dc)?;
    if env.world.process_inbox_item(idx_dc)? != SimOutcome::Admitted {
        return Err(SimError::Invariant(
            "s25 clean daily_close must admit".into(),
        ));
    }

    env.world.verify_invariants_and_digest()?;
    Ok(())
}
