//! Pure tests for the `E-248` clearing matcher and UTC end-of-day microsecond helper.

use atago_core::constants::UUID_LEN;
use atago_core::digital_payment_common::{
    ACCOUNT_CLEARING_DIGITAL_PAYMENT, ACCOUNT_CLEARING_EDC_CREDIT, ACCOUNT_CLEARING_EDC_DEBIT,
};
use atago_core::owner_report_common::{IsoDate, OwnerReportError, CLEARING_AGING_THRESHOLD_MICROS};
use atago_core::owner_report_trial_balance::{
    compute_trial_balance, TrialBalanceInput, UnsettledClearingInput,
};
use atago_server::api_error::ServerError;
use atago_server::owner_report_clearing::{
    compute_unsettled_clearing_items, end_of_utc_day_micros, ActiveClearingLeg,
    ClearingSettlementCredit,
};

fn id(tag: u8) -> [u8; UUID_LEN] {
    [tag; UUID_LEN]
}

fn leg(
    sale_tag: u8,
    leg_no: i32,
    loc: [u8; UUID_LEN],
    account_code: &str,
    external_ref: &str,
    amount_minor: i64,
    occurred_at_us: i64,
) -> ActiveClearingLeg {
    ActiveClearingLeg {
        sale_event_id: id(sale_tag),
        leg_no,
        location_id: loc,
        account_code: account_code.to_owned(),
        external_ref: external_ref.to_owned(),
        amount_minor,
        occurred_at_us,
    }
}

fn settle(
    event_tag: u8,
    loc: [u8; UUID_LEN],
    account_code: &str,
    external_ref: &str,
    gross_minor: i64,
    occurred_at_us: i64,
) -> ClearingSettlementCredit {
    ClearingSettlementCredit {
        event_id: id(event_tag),
        location_id: loc,
        account_code: account_code.to_owned(),
        external_ref: external_ref.to_owned(),
        gross_minor,
        occurred_at_us,
    }
}

#[test]
fn exact_external_ref_matches_before_older_unmatched_leg() -> Result<(), Box<dyn std::error::Error>>
{
    let loc = id(0x11);
    let legs = vec![
        leg(
            1,
            0,
            loc,
            ACCOUNT_CLEARING_DIGITAL_PAYMENT,
            "REF-OLD",
            50_000,
            1_000,
        ),
        leg(
            2,
            0,
            loc,
            ACCOUNT_CLEARING_DIGITAL_PAYMENT,
            "REF-NEW",
            75_000,
            2_000,
        ),
    ];
    let settlements = vec![settle(
        10,
        loc,
        ACCOUNT_CLEARING_DIGITAL_PAYMENT,
        " REF-NEW ",
        75_000,
        3_000,
    )];

    let unsettled = compute_unsettled_clearing_items(&legs, &settlements)?;
    assert_eq!(
        unsettled,
        vec![UnsettledClearingInput {
            location_id: loc,
            account_code: ACCOUNT_CLEARING_DIGITAL_PAYMENT.to_owned(),
            external_ref: "REF-OLD".to_owned(),
            amount_minor: 50_000,
            occurred_at_us: 1_000,
        }]
    );
    Ok(())
}

#[test]
fn unmatched_batch_settlement_allocates_fifo_and_floors_over_settlement(
) -> Result<(), Box<dyn std::error::Error>> {
    let loc = id(0x12);
    let legs = vec![
        leg(
            2,
            0,
            loc,
            ACCOUNT_CLEARING_EDC_DEBIT,
            "SLIP-2",
            60_000,
            2_000,
        ),
        leg(
            1,
            0,
            loc,
            ACCOUNT_CLEARING_EDC_DEBIT,
            "SLIP-1",
            40_000,
            1_000,
        ),
        leg(
            3,
            0,
            loc,
            ACCOUNT_CLEARING_EDC_DEBIT,
            "SLIP-3",
            50_000,
            3_000,
        ),
    ];
    let partial = compute_unsettled_clearing_items(
        &legs,
        &[settle(
            20,
            loc,
            ACCOUNT_CLEARING_EDC_DEBIT,
            "BATCH-EOD",
            70_000,
            4_000,
        )],
    )?;
    assert_eq!(
        partial,
        vec![
            UnsettledClearingInput {
                location_id: loc,
                account_code: ACCOUNT_CLEARING_EDC_DEBIT.to_owned(),
                external_ref: "SLIP-2".to_owned(),
                amount_minor: 30_000,
                occurred_at_us: 2_000,
            },
            UnsettledClearingInput {
                location_id: loc,
                account_code: ACCOUNT_CLEARING_EDC_DEBIT.to_owned(),
                external_ref: "SLIP-3".to_owned(),
                amount_minor: 50_000,
                occurred_at_us: 3_000,
            },
        ]
    );

    let over = compute_unsettled_clearing_items(
        &legs,
        &[settle(
            21,
            loc,
            ACCOUNT_CLEARING_EDC_DEBIT,
            "BATCH-OVER",
            200_000,
            5_000,
        )],
    )?;
    assert!(over.is_empty());
    Ok(())
}

#[test]
fn partial_exact_ref_plus_fifo_residual_isolates_branch_and_account(
) -> Result<(), Box<dyn std::error::Error>> {
    let loc_a = id(0x21);
    let loc_b = id(0x22);
    let legs = vec![
        leg(
            1,
            0,
            loc_a,
            ACCOUNT_CLEARING_EDC_CREDIT,
            "REF-A1",
            100_000,
            1_000,
        ),
        leg(
            2,
            0,
            loc_a,
            ACCOUNT_CLEARING_EDC_CREDIT,
            "REF-A2",
            40_000,
            2_000,
        ),
        leg(
            3,
            0,
            loc_b,
            ACCOUNT_CLEARING_EDC_CREDIT,
            "REF-A2",
            40_000,
            2_000,
        ),
        leg(
            4,
            0,
            loc_a,
            ACCOUNT_CLEARING_EDC_DEBIT,
            "REF-A2",
            40_000,
            2_000,
        ),
    ];
    let settlements = vec![settle(
        30,
        loc_a,
        ACCOUNT_CLEARING_EDC_CREDIT,
        "REF-A2",
        65_000,
        5_000,
    )];

    let unsettled = compute_unsettled_clearing_items(&legs, &settlements)?;
    assert_eq!(
        unsettled,
        vec![
            UnsettledClearingInput {
                location_id: loc_a,
                account_code: ACCOUNT_CLEARING_EDC_CREDIT.to_owned(),
                external_ref: "REF-A1".to_owned(),
                amount_minor: 75_000,
                occurred_at_us: 1_000,
            },
            UnsettledClearingInput {
                location_id: loc_b,
                account_code: ACCOUNT_CLEARING_EDC_CREDIT.to_owned(),
                external_ref: "REF-A2".to_owned(),
                amount_minor: 40_000,
                occurred_at_us: 2_000,
            },
            UnsettledClearingInput {
                location_id: loc_a,
                account_code: ACCOUNT_CLEARING_EDC_DEBIT.to_owned(),
                external_ref: "REF-A2".to_owned(),
                amount_minor: 40_000,
                occurred_at_us: 2_000,
            },
        ]
    );
    Ok(())
}

#[test]
fn aged_clearing_threshold_triggers_strictly_above_48_hours(
) -> Result<(), Box<dyn std::error::Error>> {
    let loc = id(0x31);
    let as_of_us: i64 = 1_765_000_000_000_000;
    let exact_48h_us = as_of_us - CLEARING_AGING_THRESHOLD_MICROS;
    let over_48h_us = exact_48h_us - 1;
    let legs = vec![
        leg(
            1,
            0,
            loc,
            ACCOUNT_CLEARING_DIGITAL_PAYMENT,
            "EXACT-48H",
            10_000,
            exact_48h_us,
        ),
        leg(
            2,
            0,
            loc,
            ACCOUNT_CLEARING_DIGITAL_PAYMENT,
            "OVER-48H",
            20_000,
            over_48h_us,
        ),
    ];
    let unsettled = compute_unsettled_clearing_items(&legs, &[])?;
    let report = compute_trial_balance(&TrialBalanceInput {
        as_of_date_utc: "2026-12-15",
        as_of_micros: as_of_us,
        location_id: Some(loc),
        rollup_rows: &[],
        sale_cogs_allocations: &[],
        return_cogs_restocks: &[],
        unsettled_clearing_items: &unsettled,
    })?;
    assert_eq!(report.aged_clearing_alerts.len(), 1);
    let alert = report
        .aged_clearing_alerts
        .first()
        .ok_or("missing expected aged clearing alert")?;
    assert_eq!(alert.external_ref, "OVER-48H");
    assert_eq!(alert.amount_minor, 20_000);
    assert_eq!(alert.age_hours, 48);
    assert_eq!(alert.age_micros, CLEARING_AGING_THRESHOLD_MICROS + 1);
    Ok(())
}

#[test]
fn matcher_and_end_of_day_reject_invalid_inputs_fail_closed(
) -> Result<(), Box<dyn std::error::Error>> {
    let loc = id(0x41);
    assert_eq!(
        compute_unsettled_clearing_items(
            &[leg(
                1,
                0,
                loc,
                ACCOUNT_CLEARING_DIGITAL_PAYMENT,
                "X",
                -1,
                100
            )],
            &[],
        ),
        Err(ServerError::InvalidDatabaseValue)
    );
    assert_eq!(
        compute_unsettled_clearing_items(
            &[],
            &[settle(
                1,
                loc,
                ACCOUNT_CLEARING_DIGITAL_PAYMENT,
                "X",
                -1,
                100
            )],
        ),
        Err(ServerError::InvalidDatabaseValue)
    );
    assert_eq!(
        compute_unsettled_clearing_items(
            &[leg(
                1,
                0,
                loc,
                ACCOUNT_CLEARING_DIGITAL_PAYMENT,
                "X",
                100,
                -1
            )],
            &[],
        ),
        Err(ServerError::InvalidDatabaseValue)
    );

    let epoch = IsoDate::parse("1970-01-01")?;
    assert_eq!(end_of_utc_day_micros(epoch)?, 86_400_000_000 - 1);
    let leap = IsoDate::parse("2024-02-29")?;
    assert_eq!(
        end_of_utc_day_micros(leap)?,
        (leap.days_since_unix_epoch() + 1) * 86_400_000_000 - 1
    );
    let pre_epoch = IsoDate::parse("1969-12-31")?;
    assert_eq!(
        end_of_utc_day_micros(pre_epoch),
        Err(ServerError::OwnerReportRejected(
            OwnerReportError::InvalidDate
        ))
    );
    Ok(())
}
