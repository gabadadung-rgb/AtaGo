use atago_core::cash_payout::{
    encode_cash_payout, parse_cash_payout, validate_cash_payout, CashPayoutSpec,
};
use atago_core::constants::UUID_LEN;
use atago_core::daily_close::{
    encode_daily_close, parse_daily_close, validate_daily_close, DailyCloseSpec,
};
use atago_core::equity_movement::{
    encode_equity_movement, parse_equity_movement, validate_equity_movement, EquityDirection,
    EquityMovementSpec,
};
use atago_core::error::DomainError;
use atago_core::ext_step_up::{StepUpEvidence, StepUpReasonCode};
use atago_core::ids::{ActorId, LocationId};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::shift_cash_common::{
    TreasuryAccount, ACCOUNT_BANK_TRANSFER, ACCOUNT_CASH_DRAWER, ACCOUNT_CASH_OVER_SHORT,
    ACCOUNT_CASH_VAULT, ACCOUNT_OPERATING_EXPENSE, ACCOUNT_OWNER_DRAW, ACCOUNT_OWNER_EQUITY,
};
use atago_core::shift_close::{
    encode_shift_close, parse_shift_close, validate_shift_close, ShiftCloseSpec, VarianceDirection,
};
use atago_core::shift_open::{
    encode_shift_open, parse_shift_open, validate_shift_open, ShiftOpenSpec,
};
use atago_core::treasury_expense::{
    encode_treasury_expense, parse_treasury_expense, validate_treasury_expense, TreasuryExpenseSpec,
};
use atago_core::treasury_transfer::{
    encode_treasury_transfer, parse_treasury_transfer, validate_treasury_transfer,
    TreasuryTransferSpec,
};
use atago_core::type_registry::{JournalPolicy, TimePolicy, TypeRegistry};
use atago_core::type_registry_12b2::register_12b2_types;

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

#[test]
fn registry_registers_all_seven_12b2_types_with_exact_policies() -> Result<(), DomainError> {
    let mut reg = TypeRegistry::new();
    register_12b2_types(&mut reg)?;
    let cases = [
        (
            "shift_open",
            false,
            TimePolicy::OfflinePos,
            JournalPolicy::Required,
        ),
        (
            "shift_close",
            true,
            TimePolicy::OfflinePos,
            JournalPolicy::Required,
        ),
        (
            "cash_payout",
            true,
            TimePolicy::OfflinePos,
            JournalPolicy::Required,
        ),
        (
            "treasury_expense",
            true,
            TimePolicy::OfflinePos,
            JournalPolicy::Required,
        ),
        (
            "treasury_transfer",
            true,
            TimePolicy::OfflinePos,
            JournalPolicy::Required,
        ),
        (
            "equity_movement",
            true,
            TimePolicy::OfflinePos,
            JournalPolicy::Required,
        ),
        (
            "daily_close",
            true,
            TimePolicy::StrictLww,
            JournalPolicy::Forbidden,
        ),
    ];
    for (name, step_up, time, journal) in cases {
        assert_eq!(reg.requires_step_up(name), step_up, "{name}");
        assert_eq!(reg.time_policy(name), time, "{name}");
        assert_eq!(reg.journal_policy(name), journal, "{name}");
    }
    Ok(())
}

#[test]
fn shift_open_roundtrip_and_zero_or_nil_rejected() -> Result<(), DomainError> {
    let spec = ShiftOpenSpec {
        actor_id: actor(),
        shift_id: id(0x31),
        location_id: loc(),
        opening_cash_minor: 150_000,
        entries: vec![
            jrow(1, ACCOUNT_CASH_DRAWER, JournalSide::Debit, 150_000),
            jrow(2, ACCOUNT_CASH_VAULT, JournalSide::Credit, 150_000),
        ],
    };
    let bytes = encode_shift_open(&spec)?;
    assert_eq!(parse_shift_open(&bytes)?, spec);

    let mut zero = spec.clone();
    zero.opening_cash_minor = 0;
    assert!(validate_shift_open(&zero).is_err());

    let mut nil_loc = spec;
    nil_loc.location_id = LocationId::from_bytes([0; UUID_LEN]);
    assert!(validate_shift_open(&nil_loc).is_err());
    Ok(())
}

#[test]
fn shift_close_exact_over_short_and_zero_both_rejected() -> Result<(), DomainError> {
    let exact = ShiftCloseSpec {
        actor_id: actor(),
        shift_id: id(0x31),
        location_id: loc(),
        expected_cash_minor: 500_000,
        counted_cash_minor: 500_000,
        variance_direction: VarianceDirection::None,
        variance_minor: 0,
        step_up: step(StepUpReasonCode::ShiftVariance, 0, 0),
        entries: vec![
            jrow(1, ACCOUNT_CASH_VAULT, JournalSide::Debit, 500_000),
            jrow(2, ACCOUNT_CASH_DRAWER, JournalSide::Credit, 500_000),
        ],
    };
    assert_eq!(parse_shift_close(&encode_shift_close(&exact)?)?, exact);

    let short = ShiftCloseSpec {
        actor_id: actor(),
        shift_id: id(0x31),
        location_id: loc(),
        expected_cash_minor: 500_000,
        counted_cash_minor: 495_000,
        variance_direction: VarianceDirection::Short,
        variance_minor: 5_000,
        step_up: step(StepUpReasonCode::ShiftVariance, 0, 5_000),
        entries: vec![
            jrow(1, ACCOUNT_CASH_VAULT, JournalSide::Debit, 495_000),
            jrow(2, ACCOUNT_CASH_DRAWER, JournalSide::Credit, 495_000),
            jrow(3, ACCOUNT_CASH_OVER_SHORT, JournalSide::Debit, 5_000),
            jrow(4, ACCOUNT_CASH_DRAWER, JournalSide::Credit, 5_000),
        ],
    };
    assert_eq!(parse_shift_close(&encode_shift_close(&short)?)?, short);

    let zero_both = ShiftCloseSpec {
        expected_cash_minor: 0,
        counted_cash_minor: 0,
        variance_direction: VarianceDirection::None,
        variance_minor: 0,
        entries: vec![],
        ..exact
    };
    assert!(validate_shift_close(&zero_both).is_err());
    Ok(())
}

#[test]
fn cash_payout_and_treasury_expense_and_transfer_roundtrip() -> Result<(), DomainError> {
    let payout = CashPayoutSpec {
        actor_id: actor(),
        shift_id: id(0x31),
        location_id: loc(),
        expense_category: "KANTONG_PLASTIK".to_owned(),
        amount_minor: 25_000,
        note: "beli kresek".to_owned(),
        step_up: step(StepUpReasonCode::CashPayout, 10_000, 25_000),
        entries: vec![
            jrow(1, ACCOUNT_OPERATING_EXPENSE, JournalSide::Debit, 25_000),
            jrow(2, ACCOUNT_CASH_DRAWER, JournalSide::Credit, 25_000),
        ],
    };
    assert_eq!(parse_cash_payout(&encode_cash_payout(&payout)?)?, payout);

    let mut blank_cat = payout;
    blank_cat.expense_category = "   ".to_owned();
    assert!(validate_cash_payout(&blank_cat).is_err());

    let expense = TreasuryExpenseSpec {
        actor_id: actor(),
        expense_id: id(0x41),
        location_id: loc(),
        source_account: TreasuryAccount::BankTransfer,
        expense_category: "LISTRIK".to_owned(),
        amount_minor: 350_000,
        external_ref: "PLN-2026-12".to_owned(),
        note: "token listrik".to_owned(),
        step_up: step(StepUpReasonCode::TreasuryExpense, 100_000, 350_000),
        entries: vec![
            jrow(1, ACCOUNT_OPERATING_EXPENSE, JournalSide::Debit, 350_000),
            jrow(2, ACCOUNT_BANK_TRANSFER, JournalSide::Credit, 350_000),
        ],
    };
    assert_eq!(
        parse_treasury_expense(&encode_treasury_expense(&expense)?)?,
        expense
    );

    let mut bad_expense = expense;
    bad_expense.step_up.reason_code = StepUpReasonCode::CashPayout;
    assert!(validate_treasury_expense(&bad_expense).is_err());

    let transfer = TreasuryTransferSpec {
        actor_id: actor(),
        transfer_id: id(0x51),
        location_id: loc(),
        from_account: TreasuryAccount::CashVault,
        to_account: TreasuryAccount::BankTransfer,
        amount_minor: 1_000_000,
        external_ref: "SETOR-BCA-01".to_owned(),
        step_up: step(StepUpReasonCode::TreasuryTransfer, 0, 1_000_000),
        entries: vec![
            jrow(1, ACCOUNT_BANK_TRANSFER, JournalSide::Debit, 1_000_000),
            jrow(2, ACCOUNT_CASH_VAULT, JournalSide::Credit, 1_000_000),
        ],
    };
    assert_eq!(
        parse_treasury_transfer(&encode_treasury_transfer(&transfer)?)?,
        transfer
    );

    let mut same_acct = transfer;
    same_acct.to_account = TreasuryAccount::CashVault;
    assert!(validate_treasury_transfer(&same_acct).is_err());
    Ok(())
}

#[test]
fn equity_movement_and_daily_close_roundtrip_and_rejects_invalid() -> Result<(), DomainError> {
    let inject = EquityMovementSpec {
        actor_id: actor(),
        movement_id: id(0x61),
        location_id: loc(),
        direction: EquityDirection::Inject,
        account_code: TreasuryAccount::CashVault,
        amount_minor: 2_000_000,
        external_ref: "".to_owned(),
        note: "tambahan modal".to_owned(),
        step_up: step(StepUpReasonCode::EquityMovement, 0, 2_000_000),
        entries: vec![
            jrow(1, ACCOUNT_CASH_VAULT, JournalSide::Debit, 2_000_000),
            jrow(2, ACCOUNT_OWNER_EQUITY, JournalSide::Credit, 2_000_000),
        ],
    };
    assert_eq!(
        parse_equity_movement(&encode_equity_movement(&inject)?)?,
        inject
    );

    let draw = EquityMovementSpec {
        direction: EquityDirection::Draw,
        entries: vec![
            jrow(1, ACCOUNT_OWNER_DRAW, JournalSide::Debit, 500_000),
            jrow(2, ACCOUNT_CASH_VAULT, JournalSide::Credit, 500_000),
        ],
        amount_minor: 500_000,
        ..inject
    };
    assert_eq!(
        parse_equity_movement(&encode_equity_movement(&draw)?)?,
        draw
    );

    let mut wrong_side = draw;
    wrong_side.entries[1].account_code = ACCOUNT_OWNER_EQUITY.to_owned();
    assert!(validate_equity_movement(&wrong_side).is_err());

    let daily = DailyCloseSpec {
        actor_id: actor(),
        location_id: loc(),
        business_date_utc: "2026-12-08".to_owned(),
        closed_shift_ids: vec![id(0x31), id(0x32)],
        total_net_sales_minor: 3_450_000,
        step_up: step(StepUpReasonCode::DailyClose, 0, 3_450_000),
    };
    assert_eq!(parse_daily_close(&encode_daily_close(&daily)?)?, daily);

    let mut bad_date = daily.clone();
    bad_date.business_date_utc = "2026-02-30".to_owned();
    assert!(validate_daily_close(&bad_date).is_err());

    let mut dup_shift = daily;
    dup_shift.closed_shift_ids = vec![id(0x31), id(0x31)];
    assert!(validate_daily_close(&dup_shift).is_err());
    Ok(())
}
