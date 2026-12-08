//! Edge-case tests for the Fase 12B-2 shift, treasury, equity, and daily-close contracts.
//!
//! Every test pairs a positive control (valid data must pass) with rejection cases, so a
//! rejection can only come from the rule under test and not from malformed fixtures.

use atago_core::cash_payout::{validate_cash_payout, CashPayoutSpec};
use atago_core::constants::{MAX_AMOUNT_MINOR, UUID_LEN};
use atago_core::daily_close::{validate_daily_close, DailyCloseSpec};
use atago_core::equity_movement::{validate_equity_movement, EquityDirection, EquityMovementSpec};
use atago_core::error::DomainError;
use atago_core::ext_step_up::{StepUpEvidence, StepUpReasonCode};
use atago_core::ids::{ActorId, LocationId};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::shift_cash_common::{
    TreasuryAccount, ACCOUNT_BANK_TRANSFER, ACCOUNT_CASH_DRAWER, ACCOUNT_CASH_OVER_SHORT,
    ACCOUNT_CASH_VAULT, ACCOUNT_OPERATING_EXPENSE, ACCOUNT_OWNER_DRAW, ACCOUNT_OWNER_EQUITY,
    MAX_DAILY_CLOSE_SHIFTS,
};
use atago_core::shift_close::{validate_shift_close, ShiftCloseSpec, VarianceDirection};
use atago_core::treasury_expense::{validate_treasury_expense, TreasuryExpenseSpec};
use atago_core::treasury_transfer::{validate_treasury_transfer, TreasuryTransferSpec};

const NIL_ID: [u8; UUID_LEN] = [0; UUID_LEN];

fn id(tag: u8) -> [u8; UUID_LEN] {
    [tag; UUID_LEN]
}

fn actor() -> ActorId {
    ActorId::from_bytes(id(0x11))
}

fn loc() -> LocationId {
    LocationId::from_bytes(id(0x22))
}

fn jrow(tag: u8, account: &str, side: JournalSide, amount_minor: i64) -> JournalRow {
    JournalRow {
        entry_id: id(tag),
        account_code: account.to_owned(),
        side,
        amount_minor,
    }
}

fn step(reason: StepUpReasonCode, threshold: u64, observed: u64) -> StepUpEvidence {
    StepUpEvidence {
        reason_code: reason,
        threshold_value: threshold,
        observed_value: observed,
    }
}

fn to_i64(value: u64) -> Result<i64, DomainError> {
    i64::try_from(value).map_err(|_| DomainError::InvalidPosPayload)
}

fn payout(amount: u64) -> Result<CashPayoutSpec, DomainError> {
    let signed = to_i64(amount)?;
    Ok(CashPayoutSpec {
        actor_id: actor(),
        shift_id: id(0x31),
        location_id: loc(),
        expense_category: "KANTONG_PLASTIK".to_owned(),
        amount_minor: amount,
        note: "beli kresek".to_owned(),
        step_up: step(StepUpReasonCode::CashPayout, 10_000, amount),
        entries: vec![
            jrow(1, ACCOUNT_OPERATING_EXPENSE, JournalSide::Debit, signed),
            jrow(2, ACCOUNT_CASH_DRAWER, JournalSide::Credit, signed),
        ],
    })
}

fn expense(amount: u64) -> Result<TreasuryExpenseSpec, DomainError> {
    let signed = to_i64(amount)?;
    Ok(TreasuryExpenseSpec {
        actor_id: actor(),
        expense_id: id(0x41),
        location_id: loc(),
        source_account: TreasuryAccount::BankTransfer,
        expense_category: "LISTRIK".to_owned(),
        amount_minor: amount,
        external_ref: "PLN-2026-12".to_owned(),
        note: "token listrik".to_owned(),
        step_up: step(StepUpReasonCode::TreasuryExpense, 100_000, amount),
        entries: vec![
            jrow(1, ACCOUNT_OPERATING_EXPENSE, JournalSide::Debit, signed),
            jrow(2, ACCOUNT_BANK_TRANSFER, JournalSide::Credit, signed),
        ],
    })
}

fn transfer(amount: u64) -> Result<TreasuryTransferSpec, DomainError> {
    let signed = to_i64(amount)?;
    Ok(TreasuryTransferSpec {
        actor_id: actor(),
        transfer_id: id(0x51),
        location_id: loc(),
        from_account: TreasuryAccount::CashVault,
        to_account: TreasuryAccount::BankTransfer,
        amount_minor: amount,
        external_ref: "SETOR-BCA-01".to_owned(),
        step_up: step(StepUpReasonCode::TreasuryTransfer, 0, amount),
        entries: vec![
            jrow(1, ACCOUNT_BANK_TRANSFER, JournalSide::Debit, signed),
            jrow(2, ACCOUNT_CASH_VAULT, JournalSide::Credit, signed),
        ],
    })
}

fn equity(
    direction: EquityDirection,
    account: TreasuryAccount,
    amount: u64,
) -> Result<EquityMovementSpec, DomainError> {
    let signed = to_i64(amount)?;
    let entries = match direction {
        EquityDirection::Inject => vec![
            jrow(1, account.as_str(), JournalSide::Debit, signed),
            jrow(2, ACCOUNT_OWNER_EQUITY, JournalSide::Credit, signed),
        ],
        EquityDirection::Draw => vec![
            jrow(1, ACCOUNT_OWNER_DRAW, JournalSide::Debit, signed),
            jrow(2, account.as_str(), JournalSide::Credit, signed),
        ],
    };
    Ok(EquityMovementSpec {
        actor_id: actor(),
        movement_id: id(0x61),
        location_id: loc(),
        direction,
        account_code: account,
        amount_minor: amount,
        external_ref: String::new(),
        note: "uji kasus tepi".to_owned(),
        step_up: step(StepUpReasonCode::EquityMovement, 0, amount),
        entries,
    })
}

fn shift_ids(count: usize) -> Vec<[u8; UUID_LEN]> {
    (1..=count)
        .filter_map(|n| u64::try_from(n).ok())
        .map(|n| {
            let mut bytes = [0u8; UUID_LEN];
            for (slot, byte) in bytes.iter_mut().zip(n.to_be_bytes()) {
                *slot = byte;
            }
            bytes
        })
        .collect()
}

fn daily(shifts: Vec<[u8; UUID_LEN]>) -> DailyCloseSpec {
    DailyCloseSpec {
        actor_id: actor(),
        location_id: loc(),
        business_date_utc: "2026-12-08".to_owned(),
        closed_shift_ids: shifts,
        total_net_sales_minor: 3_450_000,
        step_up: step(StepUpReasonCode::DailyClose, 0, 3_450_000),
    }
}

fn deposit_rows(amount: i64) -> Vec<JournalRow> {
    vec![
        jrow(1, ACCOUNT_CASH_VAULT, JournalSide::Debit, amount),
        jrow(2, ACCOUNT_CASH_DRAWER, JournalSide::Credit, amount),
    ]
}

fn short_rows(amount: i64) -> Vec<JournalRow> {
    vec![
        jrow(3, ACCOUNT_CASH_OVER_SHORT, JournalSide::Debit, amount),
        jrow(4, ACCOUNT_CASH_DRAWER, JournalSide::Credit, amount),
    ]
}

fn over_rows(amount: i64) -> Vec<JournalRow> {
    vec![
        jrow(3, ACCOUNT_CASH_DRAWER, JournalSide::Debit, amount),
        jrow(4, ACCOUNT_CASH_OVER_SHORT, JournalSide::Credit, amount),
    ]
}

fn shift_close(
    expected: u64,
    counted: u64,
    direction: VarianceDirection,
    variance: u64,
    entries: Vec<JournalRow>,
) -> ShiftCloseSpec {
    ShiftCloseSpec {
        actor_id: actor(),
        shift_id: id(0x31),
        location_id: loc(),
        expected_cash_minor: expected,
        counted_cash_minor: counted,
        variance_direction: direction,
        variance_minor: variance,
        step_up: step(StepUpReasonCode::ShiftVariance, 0, variance),
        entries,
    }
}

fn rows_then(mut first: Vec<JournalRow>, second: Vec<JournalRow>) -> Vec<JournalRow> {
    first.extend(second);
    first
}

#[test]
fn zero_amount_is_rejected_for_every_cash_movement() -> Result<(), DomainError> {
    validate_cash_payout(&payout(25_000)?)?;
    validate_treasury_expense(&expense(350_000)?)?;
    validate_treasury_transfer(&transfer(1_000_000)?)?;
    validate_equity_movement(&equity(
        EquityDirection::Inject,
        TreasuryAccount::CashVault,
        2_000,
    )?)?;

    assert!(validate_cash_payout(&payout(0)?).is_err());
    assert!(validate_treasury_expense(&expense(0)?).is_err());
    assert!(validate_treasury_transfer(&transfer(0)?).is_err());
    let zero_equity = equity(EquityDirection::Inject, TreasuryAccount::CashVault, 0)?;
    assert!(validate_equity_movement(&zero_equity).is_err());
    Ok(())
}

#[test]
fn treasury_transfer_nil_id_wrong_step_up_and_reversed_journal_rejected() -> Result<(), DomainError>
{
    validate_treasury_transfer(&transfer(1_000_000)?)?;

    let mut nil_id = transfer(1_000_000)?;
    nil_id.transfer_id = NIL_ID;
    assert!(validate_treasury_transfer(&nil_id).is_err());

    let mut wrong_step = transfer(1_000_000)?;
    wrong_step.step_up.reason_code = StepUpReasonCode::CashPayout;
    assert!(validate_treasury_transfer(&wrong_step).is_err());

    let mut reversed = transfer(1_000_000)?;
    reversed.entries = vec![
        jrow(1, ACCOUNT_CASH_VAULT, JournalSide::Debit, 1_000_000),
        jrow(2, ACCOUNT_BANK_TRANSFER, JournalSide::Credit, 1_000_000),
    ];
    assert!(validate_treasury_transfer(&reversed).is_err());
    Ok(())
}

#[test]
fn equity_movement_nil_id_wrong_step_up_and_bank_account_accepted() -> Result<(), DomainError> {
    let inject_bank = equity(
        EquityDirection::Inject,
        TreasuryAccount::BankTransfer,
        750_000,
    )?;
    validate_equity_movement(&inject_bank)?;
    let draw_bank = equity(
        EquityDirection::Draw,
        TreasuryAccount::BankTransfer,
        750_000,
    )?;
    validate_equity_movement(&draw_bank)?;

    let mut nil_id = equity(
        EquityDirection::Inject,
        TreasuryAccount::CashVault,
        2_000_000,
    )?;
    nil_id.movement_id = NIL_ID;
    assert!(validate_equity_movement(&nil_id).is_err());

    let mut wrong_step = equity(EquityDirection::Draw, TreasuryAccount::CashVault, 500_000)?;
    wrong_step.step_up.reason_code = StepUpReasonCode::CashPayout;
    assert!(validate_equity_movement(&wrong_step).is_err());
    Ok(())
}

#[test]
fn daily_close_shift_count_bounds_and_nil_ids_rejected() -> Result<(), DomainError> {
    validate_daily_close(&daily(shift_ids(1)))?;
    validate_daily_close(&daily(shift_ids(MAX_DAILY_CLOSE_SHIFTS)))?;

    assert!(validate_daily_close(&daily(shift_ids(0))).is_err());
    assert!(validate_daily_close(&daily(shift_ids(MAX_DAILY_CLOSE_SHIFTS + 1))).is_err());
    assert!(validate_daily_close(&daily(vec![NIL_ID])).is_err());

    let mut nil_location = daily(shift_ids(2));
    nil_location.location_id = LocationId::from_bytes(NIL_ID);
    assert!(validate_daily_close(&nil_location).is_err());
    Ok(())
}

#[test]
fn daily_close_bad_dates_wrong_step_up_and_oversized_sales_rejected() -> Result<(), DomainError> {
    validate_daily_close(&daily(shift_ids(2)))?;

    for bad_date in ["2026-12-8", "2026/12/08", "2026-13-01"] {
        let mut spec = daily(shift_ids(2));
        spec.business_date_utc = bad_date.to_owned();
        assert!(validate_daily_close(&spec).is_err(), "date {bad_date}");
    }

    let mut wrong_step = daily(shift_ids(2));
    wrong_step.step_up.reason_code = StepUpReasonCode::CashPayout;
    assert!(validate_daily_close(&wrong_step).is_err());

    let mut at_limit = daily(shift_ids(2));
    at_limit.total_net_sales_minor = MAX_AMOUNT_MINOR;
    validate_daily_close(&at_limit)?;

    let mut over_limit = daily(shift_ids(2));
    over_limit.total_net_sales_minor = MAX_AMOUNT_MINOR + 1;
    assert!(validate_daily_close(&over_limit).is_err());
    Ok(())
}

#[test]
fn shift_close_over_accepted_and_wrong_journal_rows_rejected() -> Result<(), DomainError> {
    let over_ok = shift_close(
        500_000,
        505_000,
        VarianceDirection::Over,
        5_000,
        rows_then(deposit_rows(505_000), over_rows(5_000)),
    );
    validate_shift_close(&over_ok)?;

    let extra_rows = shift_close(
        500_000,
        500_000,
        VarianceDirection::None,
        0,
        rows_then(deposit_rows(500_000), short_rows(1_000)),
    );
    assert!(validate_shift_close(&extra_rows).is_err());

    let missing_variance_pair = shift_close(
        500_000,
        495_000,
        VarianceDirection::Short,
        5_000,
        deposit_rows(495_000),
    );
    assert!(validate_shift_close(&missing_variance_pair).is_err());

    let missing_deposit_pair = shift_close(
        500_000,
        495_000,
        VarianceDirection::Short,
        5_000,
        short_rows(5_000),
    );
    assert!(validate_shift_close(&missing_deposit_pair).is_err());

    let wrong_variance_side = shift_close(
        500_000,
        505_000,
        VarianceDirection::Over,
        5_000,
        rows_then(deposit_rows(505_000), short_rows(5_000)),
    );
    assert!(validate_shift_close(&wrong_variance_side).is_err());
    Ok(())
}

#[test]
fn shift_close_inconsistent_variance_math_rejected() {
    let none_but_counted_differs = shift_close(
        500_000,
        495_000,
        VarianceDirection::None,
        0,
        deposit_rows(495_000),
    );
    assert!(validate_shift_close(&none_but_counted_differs).is_err());

    let none_but_variance_set = shift_close(
        500_000,
        500_000,
        VarianceDirection::None,
        5_000,
        rows_then(deposit_rows(500_000), short_rows(5_000)),
    );
    assert!(validate_shift_close(&none_but_variance_set).is_err());

    let over_but_counted_lower = shift_close(
        500_000,
        495_000,
        VarianceDirection::Over,
        5_000,
        rows_then(deposit_rows(495_000), over_rows(5_000)),
    );
    assert!(validate_shift_close(&over_but_counted_lower).is_err());

    let short_but_zero_variance = shift_close(
        500_000,
        500_000,
        VarianceDirection::Short,
        0,
        deposit_rows(500_000),
    );
    assert!(validate_shift_close(&short_but_zero_variance).is_err());
}
