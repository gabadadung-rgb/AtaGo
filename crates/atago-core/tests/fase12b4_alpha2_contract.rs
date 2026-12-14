//! Contract tests for Fase 12B-4, slice alpha-2 (ADR-0170 D5 and errata E-229).
//!
//! Covers closed-key CBOR parsing, domain validation, deterministic journal generation,
//! and 1:1 journal matching for `digital_payment_settled` across all 3 modes, 5 channels,
//! and 2 settlement bank accounts. Written first (TDD Red).

use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{INVENTORY_SCHEMA_VERSION, MAX_AMOUNT_MINOR, UUID_LEN};
use atago_core::digital_payment::{
    parse_digital_payment_settled, validate_digital_payment_settled, DigitalPaymentSettled,
};
use atago_core::digital_payment_common::{
    ClearingChannel, SettlementBankAccount, SettlementMode, ACCOUNT_BANK_QRIS,
    ACCOUNT_BANK_TRANSFER, ACCOUNT_CLEARING_DIGITAL_PAYMENT, ACCOUNT_CLEARING_EDC_CREDIT,
    ACCOUNT_CLEARING_EDC_DEBIT, ACCOUNT_CUSTOMER_OVERPAYMENT_LIABILITY,
    ACCOUNT_PAYMENT_GATEWAY_FEE, EVENT_TYPE_DIGITAL_PAYMENT_SETTLED,
};
use atago_core::digital_payment_journal_match::{
    build_digital_payment_journal_rows, encode_digital_payment_settled,
    expected_digital_payment_journal_row_count,
    parse_and_validate_digital_payment_settled_with_journal, validate_digital_payment_journal,
};
use atago_core::error::DomainError;
use atago_core::journal_rows::{JournalRow, JournalSide};

fn id(tag: u8) -> [u8; UUID_LEN] {
    [tag; UUID_LEN]
}

fn sort_map<'a>(entries: &mut [(&'a str, CborValue<'a>)]) {
    entries.sort_by(|(a, _), (b, _)| {
        a.len()
            .cmp(&b.len())
            .then_with(|| a.as_bytes().cmp(b.as_bytes()))
    });
}

fn cbor_map<'a>(mut entries: Vec<(&'a str, CborValue<'a>)>) -> CborValue<'a> {
    sort_map(&mut entries);
    CborValue::Map(entries)
}

fn cbor_map_list<'a>(rows: Vec<Vec<(&'a str, CborValue<'a>)>>) -> CborValue<'a> {
    let sorted = rows
        .into_iter()
        .map(|mut row| {
            sort_map(&mut row);
            row
        })
        .collect();
    CborValue::MapList(sorted)
}

struct WireEntry {
    account_code: &'static str,
    direction: &'static str,
    amount_minor: u64,
}

fn wire_entry(account_code: &'static str, direction: &'static str, amount_minor: u64) -> WireEntry {
    WireEntry {
        account_code,
        direction,
        amount_minor,
    }
}

struct WireDraft {
    schema: u64,
    event_type: &'static str,
    actor_id: [u8; UUID_LEN],
    location_id: [u8; UUID_LEN],
    clearing_channel: &'static str,
    settlement_bank_account: &'static str,
    settlement_mode: &'static str,
    external_ref: String,
    gross_minor: u64,
    mdr_fee_minor: u64,
    net_settled_minor: u64,
    intent_id: Option<[u8; UUID_LEN]>,
    note: Option<String>,
    entries: Option<Vec<WireEntry>>,
    extra_dp_key: Option<&'static str>,
    extra_ext_ns: Option<&'static str>,
    extra_body_key: Option<&'static str>,
    include_step_up: bool,
}

impl WireDraft {
    fn static_mdr() -> Self {
        Self {
            schema: INVENTORY_SCHEMA_VERSION,
            event_type: EVENT_TYPE_DIGITAL_PAYMENT_SETTLED,
            actor_id: id(1),
            location_id: id(2),
            clearing_channel: "QRIS_STATIC",
            settlement_bank_account: "BANK_QRIS",
            settlement_mode: "STATIC_MDR_DEDUCTION",
            external_ref: String::from("BATCH-QRIS-20261214-01"),
            gross_minor: 500_000,
            mdr_fee_minor: 3_500,
            net_settled_minor: 496_500,
            intent_id: None,
            note: Some(String::from("Potongan MDR harian QRIS statis")),
            entries: Some(vec![
                wire_entry(ACCOUNT_PAYMENT_GATEWAY_FEE, "DEBIT", 3_500),
                wire_entry(ACCOUNT_BANK_QRIS, "CREDIT", 3_500),
            ]),
            extra_dp_key: None,
            extra_ext_ns: None,
            extra_body_key: None,
            include_step_up: false,
        }
    }

    fn clearing_qris_dynamic() -> Self {
        Self {
            schema: INVENTORY_SCHEMA_VERSION,
            event_type: EVENT_TYPE_DIGITAL_PAYMENT_SETTLED,
            actor_id: id(1),
            location_id: id(2),
            clearing_channel: "QRIS_DYNAMIC",
            settlement_bank_account: "BANK_QRIS",
            settlement_mode: "CLEARING_SETTLEMENT",
            external_ref: String::from("SNAP-QRIS-9901"),
            gross_minor: 100_000,
            mdr_fee_minor: 700,
            net_settled_minor: 99_300,
            intent_id: Some(id(9)),
            note: Some(String::new()),
            entries: Some(vec![
                wire_entry(ACCOUNT_BANK_QRIS, "DEBIT", 99_300),
                wire_entry(ACCOUNT_PAYMENT_GATEWAY_FEE, "DEBIT", 700),
                wire_entry(ACCOUNT_CLEARING_DIGITAL_PAYMENT, "CREDIT", 100_000),
            ]),
            extra_dp_key: None,
            extra_ext_ns: None,
            extra_body_key: None,
            include_step_up: false,
        }
    }

    fn encode_cbor(&self) -> Result<Vec<u8>, DomainError> {
        let mut dp_fields = vec![
            ("location_id", CborValue::Bytes(&self.location_id)),
            ("clearing_channel", CborValue::Text(self.clearing_channel)),
            (
                "settlement_bank_account",
                CborValue::Text(self.settlement_bank_account),
            ),
            ("settlement_mode", CborValue::Text(self.settlement_mode)),
            ("external_ref", CborValue::Text(&self.external_ref)),
            ("gross_minor", CborValue::Uint(self.gross_minor)),
            ("mdr_fee_minor", CborValue::Uint(self.mdr_fee_minor)),
            ("net_settled_minor", CborValue::Uint(self.net_settled_minor)),
        ];
        if let Some(ref intent) = self.intent_id {
            dp_fields.push(("intent_id", CborValue::Bytes(intent)));
        }
        if let Some(ref note) = self.note {
            dp_fields.push(("note", CborValue::Text(note)));
        }
        if let Some(extra) = self.extra_dp_key {
            dp_fields.push((extra, CborValue::Uint(1)));
        }
        let mut ext_fields = vec![("digital_payment", cbor_map(dp_fields))];
        if self.include_step_up {
            ext_fields.push((
                "step_up",
                cbor_map(vec![
                    ("reason_code", CborValue::Text("TENDER_SAGA_TAKEOVER")),
                    ("threshold_value", CborValue::Uint(0)),
                    ("observed_value", CborValue::Uint(1)),
                ]),
            ));
        }
        if let Some(extra_ns) = self.extra_ext_ns {
            ext_fields.push((extra_ns, cbor_map(vec![("ok", CborValue::Uint(1))])));
        }
        let mut body_fields = vec![
            ("actor_id", CborValue::Bytes(&self.actor_id)),
            ("ext", cbor_map(ext_fields)),
        ];
        let entry_ids: Vec<[u8; UUID_LEN]> = self
            .entries
            .as_ref()
            .map(|list| {
                (0..list.len())
                    .map(|i| id(u8::try_from(i + 0x20).unwrap_or(u8::MAX)))
                    .collect()
            })
            .unwrap_or_default();
        if let Some(ref rows) = self.entries {
            let encoded_rows: Vec<Vec<(&str, CborValue<'_>)>> = rows
                .iter()
                .zip(entry_ids.iter())
                .map(|(row, eid)| {
                    vec![
                        ("entry_id", CborValue::Bytes(eid)),
                        ("account_code", CborValue::Text(row.account_code)),
                        ("direction", CborValue::Text(row.direction)),
                        ("amount_minor", CborValue::Uint(row.amount_minor)),
                    ]
                })
                .collect();
            body_fields.push(("entries", cbor_map_list(encoded_rows)));
        }
        if let Some(extra_body) = self.extra_body_key {
            body_fields.push((extra_body, CborValue::Uint(1)));
        }
        let root = cbor_map(vec![
            ("schema", CborValue::Uint(self.schema)),
            ("type", CborValue::Text(self.event_type)),
            ("body", cbor_map(body_fields)),
        ]);
        encode(&root)
    }
}

fn spec_for(
    mode: SettlementMode,
    channel: ClearingChannel,
    bank: SettlementBankAccount,
    gross_minor: u64,
    mdr_fee_minor: u64,
    net_settled_minor: u64,
    intent_id: Option<[u8; UUID_LEN]>,
) -> DigitalPaymentSettled {
    DigitalPaymentSettled {
        location_id: id(2),
        clearing_channel: channel,
        settlement_bank_account: bank,
        settlement_mode: mode,
        external_ref: String::from("REF-20261214-001"),
        gross_minor,
        mdr_fee_minor,
        net_settled_minor,
        intent_id,
        note: String::new(),
    }
}

fn assert_balanced(rows: &[JournalRow]) {
    let mut debit_total: i128 = 0;
    let mut credit_total: i128 = 0;
    for row in rows {
        assert!(row.amount_minor > 0);
        match row.side {
            JournalSide::Debit => debit_total += i128::from(row.amount_minor),
            JournalSide::Credit => credit_total += i128::from(row.amount_minor),
        }
    }
    assert_eq!(debit_total, credit_total);
    assert!(debit_total > 0);
}

// ---------------------------------------------------------------------------------------------
// Happy paths & E-229 STATIC_MDR_DEDUCTION contract
// ---------------------------------------------------------------------------------------------

#[test]
fn static_mdr_deduction_e229_posts_only_mdr_and_never_gross_or_net() -> Result<(), DomainError> {
    let spec = spec_for(
        SettlementMode::StaticMdrDeduction,
        ClearingChannel::QrisStatic,
        SettlementBankAccount::BankQris,
        1_000_000,
        7_000,
        993_000,
        None,
    );
    assert_eq!(expected_digital_payment_journal_row_count(&spec)?, 2);

    let entry_ids = [id(0x11), id(0x12)];
    let rows = build_digital_payment_journal_rows(&spec, &entry_ids)?;
    assert_eq!(rows.len(), 2);
    assert_balanced(&rows);

    for row in &rows {
        assert_eq!(row.amount_minor, 7_000);
        assert_ne!(row.amount_minor, 1_000_000);
        assert_ne!(row.amount_minor, 993_000);
    }
    assert!(rows.iter().any(|r| {
        r.side == JournalSide::Debit
            && r.account_code == ACCOUNT_PAYMENT_GATEWAY_FEE
            && r.amount_minor == 7_000
    }));
    assert!(rows.iter().any(|r| {
        r.side == JournalSide::Credit
            && r.account_code == ACCOUNT_BANK_QRIS
            && r.amount_minor == 7_000
    }));

    let payload = encode_digital_payment_settled(id(1), &spec, &entry_ids)?;
    let (decoded, parsed_rows) = parse_and_validate_digital_payment_settled_with_journal(&payload)?;
    assert_eq!(decoded, spec);
    assert_eq!(parsed_rows, rows);

    // Explicitly reject journals that post gross or net instead of mdr on STATIC_MDR_DEDUCTION.
    let mut bad_gross = WireDraft::static_mdr();
    bad_gross.entries = Some(vec![
        wire_entry(ACCOUNT_PAYMENT_GATEWAY_FEE, "DEBIT", 500_000),
        wire_entry(ACCOUNT_BANK_QRIS, "CREDIT", 500_000),
    ]);
    assert!(
        parse_and_validate_digital_payment_settled_with_journal(&bad_gross.encode_cbor()?).is_err()
    );

    let mut bad_net = WireDraft::static_mdr();
    bad_net.entries = Some(vec![
        wire_entry(ACCOUNT_PAYMENT_GATEWAY_FEE, "DEBIT", 496_500),
        wire_entry(ACCOUNT_BANK_QRIS, "CREDIT", 496_500),
    ]);
    assert!(
        parse_and_validate_digital_payment_settled_with_journal(&bad_net.encode_cbor()?).is_err()
    );

    let mut bad_three_rows = WireDraft::static_mdr();
    bad_three_rows.entries = Some(vec![
        wire_entry(ACCOUNT_BANK_QRIS, "DEBIT", 496_500),
        wire_entry(ACCOUNT_PAYMENT_GATEWAY_FEE, "DEBIT", 3_500),
        wire_entry(ACCOUNT_CLEARING_DIGITAL_PAYMENT, "CREDIT", 500_000),
    ]);
    assert!(parse_and_validate_digital_payment_settled_with_journal(
        &bad_three_rows.encode_cbor()?
    )
    .is_err());
    Ok(())
}

#[test]
fn static_mdr_deduction_rejects_zero_mdr_mdr_equal_gross_and_intent_id() -> Result<(), DomainError>
{
    let zero_mdr = spec_for(
        SettlementMode::StaticMdrDeduction,
        ClearingChannel::QrisStatic,
        SettlementBankAccount::BankQris,
        50_000,
        0,
        50_000,
        None,
    );
    assert!(validate_digital_payment_settled(&zero_mdr).is_err());
    assert!(build_digital_payment_journal_rows(&zero_mdr, &[id(1), id(2)]).is_err());

    let mdr_equals_gross = spec_for(
        SettlementMode::StaticMdrDeduction,
        ClearingChannel::QrisStatic,
        SettlementBankAccount::BankQris,
        50_000,
        50_000,
        0,
        None,
    );
    assert!(validate_digital_payment_settled(&mdr_equals_gross).is_err());

    let with_intent = spec_for(
        SettlementMode::StaticMdrDeduction,
        ClearingChannel::QrisStatic,
        SettlementBankAccount::BankQris,
        50_000,
        500,
        49_500,
        Some(id(7)),
    );
    assert!(validate_digital_payment_settled(&with_intent).is_err());

    let mut draft_with_intent = WireDraft::static_mdr();
    draft_with_intent.intent_id = Some(id(7));
    assert!(parse_digital_payment_settled(&draft_with_intent.encode_cbor()?).is_err());
    Ok(())
}

#[test]
fn clearing_settlement_channels_with_mdr_roundtrip_and_match_accounts() -> Result<(), DomainError> {
    let cases = [
        (
            ClearingChannel::QrisDynamic,
            SettlementBankAccount::BankQris,
            ACCOUNT_BANK_QRIS,
            ACCOUNT_CLEARING_DIGITAL_PAYMENT,
            Some(id(0x31)),
        ),
        (
            ClearingChannel::QrisDynamic,
            SettlementBankAccount::BankTransfer,
            ACCOUNT_BANK_TRANSFER,
            ACCOUNT_CLEARING_DIGITAL_PAYMENT,
            None,
        ),
        (
            ClearingChannel::VirtualAccount,
            SettlementBankAccount::BankTransfer,
            ACCOUNT_BANK_TRANSFER,
            ACCOUNT_CLEARING_DIGITAL_PAYMENT,
            Some(id(0x32)),
        ),
        (
            ClearingChannel::EdcDebit,
            SettlementBankAccount::BankTransfer,
            ACCOUNT_BANK_TRANSFER,
            ACCOUNT_CLEARING_EDC_DEBIT,
            None,
        ),
        (
            ClearingChannel::EdcCredit,
            SettlementBankAccount::BankTransfer,
            ACCOUNT_BANK_TRANSFER,
            ACCOUNT_CLEARING_EDC_CREDIT,
            Some(id(0x33)),
        ),
    ];

    for (channel, bank, expected_bank_acc, expected_clearing_acc, intent_id) in cases {
        let spec = spec_for(
            SettlementMode::ClearingSettlement,
            channel,
            bank,
            250_000,
            2_500,
            247_500,
            intent_id,
        );
        assert_eq!(expected_digital_payment_journal_row_count(&spec)?, 3);
        let ids = [id(0x41), id(0x42), id(0x43)];
        let rows = build_digital_payment_journal_rows(&spec, &ids)?;
        assert_eq!(rows.len(), 3);
        assert_balanced(&rows);
        assert!(rows.iter().any(|r| {
            r.side == JournalSide::Debit
                && r.account_code == expected_bank_acc
                && r.amount_minor == 247_500
        }));
        assert!(rows.iter().any(|r| {
            r.side == JournalSide::Debit
                && r.account_code == ACCOUNT_PAYMENT_GATEWAY_FEE
                && r.amount_minor == 2_500
        }));
        assert!(rows.iter().any(|r| {
            r.side == JournalSide::Credit
                && r.account_code == expected_clearing_acc
                && r.amount_minor == 250_000
        }));

        let payload = encode_digital_payment_settled(id(1), &spec, &ids)?;
        let (decoded, parsed_rows) =
            parse_and_validate_digital_payment_settled_with_journal(&payload)?;
        assert_eq!(decoded, spec);
        assert_eq!(parsed_rows, rows);
    }
    Ok(())
}

#[test]
fn clearing_and_orphan_zero_mdr_use_2_rows_and_forbid_gateway_fee_row() -> Result<(), DomainError> {
    let clearing_zero = spec_for(
        SettlementMode::ClearingSettlement,
        ClearingChannel::EdcDebit,
        SettlementBankAccount::BankTransfer,
        75_000,
        0,
        75_000,
        None,
    );
    assert_eq!(
        expected_digital_payment_journal_row_count(&clearing_zero)?,
        2
    );
    let clearing_rows = build_digital_payment_journal_rows(&clearing_zero, &[id(0x51), id(0x52)])?;
    assert_eq!(clearing_rows.len(), 2);
    assert!(!clearing_rows
        .iter()
        .any(|r| r.account_code == ACCOUNT_PAYMENT_GATEWAY_FEE));
    assert_balanced(&clearing_rows);

    let payload = encode_digital_payment_settled(id(1), &clearing_zero, &[id(0x51), id(0x52)])?;
    let (decoded, _) = parse_and_validate_digital_payment_settled_with_journal(&payload)?;
    assert_eq!(decoded, clearing_zero);

    // Extra PAYMENT_GATEWAY_FEE row when mdr == 0 must be rejected.
    let mut bad_fee = WireDraft::clearing_qris_dynamic();
    bad_fee.gross_minor = 75_000;
    bad_fee.mdr_fee_minor = 0;
    bad_fee.net_settled_minor = 75_000;
    bad_fee.entries = Some(vec![
        wire_entry(ACCOUNT_BANK_QRIS, "DEBIT", 74_999),
        wire_entry(ACCOUNT_PAYMENT_GATEWAY_FEE, "DEBIT", 1),
        wire_entry(ACCOUNT_CLEARING_DIGITAL_PAYMENT, "CREDIT", 75_000),
    ]);
    assert!(
        parse_and_validate_digital_payment_settled_with_journal(&bad_fee.encode_cbor()?).is_err()
    );

    let orphan_zero = spec_for(
        SettlementMode::OrphanOverpayment,
        ClearingChannel::VirtualAccount,
        SettlementBankAccount::BankTransfer,
        120_000,
        0,
        120_000,
        Some(id(0x55)),
    );
    assert_eq!(expected_digital_payment_journal_row_count(&orphan_zero)?, 2);
    let orphan_rows = build_digital_payment_journal_rows(&orphan_zero, &[id(0x53), id(0x54)])?;
    assert_eq!(orphan_rows.len(), 2);
    assert!(!orphan_rows
        .iter()
        .any(|r| r.account_code == ACCOUNT_PAYMENT_GATEWAY_FEE));
    assert!(orphan_rows.iter().any(|r| {
        r.side == JournalSide::Credit
            && r.account_code == ACCOUNT_CUSTOMER_OVERPAYMENT_LIABILITY
            && r.amount_minor == 120_000
    }));
    assert_balanced(&orphan_rows);
    Ok(())
}

#[test]
fn orphan_overpayment_requires_intent_id_and_credits_overpayment_liability(
) -> Result<(), DomainError> {
    let with_mdr = spec_for(
        SettlementMode::OrphanOverpayment,
        ClearingChannel::QrisDynamic,
        SettlementBankAccount::BankQris,
        80_000,
        560,
        79_440,
        Some(id(0x61)),
    );
    let ids = [id(0x62), id(0x63), id(0x64)];
    let payload = encode_digital_payment_settled(id(1), &with_mdr, &ids)?;
    let (decoded, rows) = parse_and_validate_digital_payment_settled_with_journal(&payload)?;
    assert_eq!(decoded, with_mdr);
    assert_eq!(rows.len(), 3);
    assert_balanced(&rows);
    assert!(rows.iter().any(|r| {
        r.side == JournalSide::Credit
            && r.account_code == ACCOUNT_CUSTOMER_OVERPAYMENT_LIABILITY
            && r.amount_minor == 80_000
    }));

    let missing_intent = spec_for(
        SettlementMode::OrphanOverpayment,
        ClearingChannel::QrisDynamic,
        SettlementBankAccount::BankQris,
        80_000,
        560,
        79_440,
        None,
    );
    assert!(validate_digital_payment_settled(&missing_intent).is_err());

    let nil_intent = spec_for(
        SettlementMode::OrphanOverpayment,
        ClearingChannel::QrisDynamic,
        SettlementBankAccount::BankQris,
        80_000,
        560,
        79_440,
        Some([0; UUID_LEN]),
    );
    assert!(validate_digital_payment_settled(&nil_intent).is_err());
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Exhaustive 3 x 5 x 2 matrix (RFC 12B-4 section 4.2)
// ---------------------------------------------------------------------------------------------

#[test]
fn exhaustive_30_mode_channel_bank_matrix_matches_rfc_4_2() -> Result<(), DomainError> {
    let modes = [
        SettlementMode::ClearingSettlement,
        SettlementMode::StaticMdrDeduction,
        SettlementMode::OrphanOverpayment,
    ];
    let channels = [
        ClearingChannel::QrisStatic,
        ClearingChannel::QrisDynamic,
        ClearingChannel::VirtualAccount,
        ClearingChannel::EdcDebit,
        ClearingChannel::EdcCredit,
    ];
    let banks = [
        SettlementBankAccount::BankQris,
        SettlementBankAccount::BankTransfer,
    ];

    let mut valid_count: usize = 0;
    let mut invalid_count: usize = 0;

    for mode in modes {
        for channel in channels {
            for bank in banks {
                let expected_valid = matches!(
                    (mode, channel, bank),
                    (
                        SettlementMode::ClearingSettlement,
                        ClearingChannel::QrisDynamic,
                        SettlementBankAccount::BankQris | SettlementBankAccount::BankTransfer
                    ) | (
                        SettlementMode::ClearingSettlement,
                        ClearingChannel::VirtualAccount
                            | ClearingChannel::EdcDebit
                            | ClearingChannel::EdcCredit,
                        SettlementBankAccount::BankTransfer
                    ) | (
                        SettlementMode::StaticMdrDeduction,
                        ClearingChannel::QrisStatic,
                        SettlementBankAccount::BankQris
                    ) | (
                        SettlementMode::OrphanOverpayment,
                        ClearingChannel::QrisDynamic,
                        SettlementBankAccount::BankQris | SettlementBankAccount::BankTransfer
                    ) | (
                        SettlementMode::OrphanOverpayment,
                        ClearingChannel::VirtualAccount,
                        SettlementBankAccount::BankTransfer
                    )
                );
                let intent_id = match mode {
                    SettlementMode::OrphanOverpayment => Some(id(0x70)),
                    SettlementMode::ClearingSettlement | SettlementMode::StaticMdrDeduction => None,
                };
                let spec = spec_for(mode, channel, bank, 10_000, 100, 9_900, intent_id);
                let result = validate_digital_payment_settled(&spec);
                assert_eq!(
                    result.is_ok(),
                    expected_valid,
                    "unexpected matrix outcome for ({mode:?}, {channel:?}, {bank:?})"
                );
                if expected_valid {
                    valid_count += 1;
                    let count = expected_digital_payment_journal_row_count(&spec)?;
                    let ids: Vec<[u8; UUID_LEN]> = (0..count)
                        .map(|i| id(u8::try_from(0x80 + i).unwrap_or(u8::MAX)))
                        .collect();
                    let payload = encode_digital_payment_settled(id(1), &spec, &ids)?;
                    let (decoded, rows) =
                        parse_and_validate_digital_payment_settled_with_journal(&payload)?;
                    assert_eq!(decoded, spec);
                    assert_balanced(&rows);
                } else {
                    invalid_count += 1;
                }
            }
        }
    }

    assert_eq!(valid_count, 9);
    assert_eq!(invalid_count, 21);
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Arithmetic bounds, negative values, and overflow protection
// ---------------------------------------------------------------------------------------------

#[test]
fn arithmetic_invariants_reject_mismatch_zero_and_overflow() -> Result<(), DomainError> {
    // Boundary accepted: gross == MAX_AMOUNT_MINOR, mdr == 1, net == MAX_AMOUNT_MINOR - 1.
    let at_max = spec_for(
        SettlementMode::ClearingSettlement,
        ClearingChannel::VirtualAccount,
        SettlementBankAccount::BankTransfer,
        MAX_AMOUNT_MINOR,
        1,
        MAX_AMOUNT_MINOR - 1,
        None,
    );
    validate_digital_payment_settled(&at_max)?;
    let rows = build_digital_payment_journal_rows(&at_max, &[id(0x91), id(0x92), id(0x93)])?;
    assert_balanced(&rows);

    let bad_triples = [
        (10_000, 100, 9_899),                        // net < gross - mdr
        (10_000, 100, 9_901),                        // net > gross - mdr
        (10_000, 10_001, 0),                         // mdr > gross
        (10_000, 10_000, 0),                         // mdr == gross (net == 0)
        (0, 0, 0),                                   // all zero
        (MAX_AMOUNT_MINOR + 1, 1, MAX_AMOUNT_MINOR), // gross > i64::MAX
        (MAX_AMOUNT_MINOR, MAX_AMOUNT_MINOR, 0),     // net == 0 at boundary
        (100, u64::MAX, 101),                        // wrapping u64 addition overflow
        (u64::MAX, 1, u64::MAX - 1),                 // gross & net > i64::MAX
    ];
    for (gross, mdr, net) in bad_triples {
        let spec = spec_for(
            SettlementMode::ClearingSettlement,
            ClearingChannel::QrisDynamic,
            SettlementBankAccount::BankQris,
            gross,
            mdr,
            net,
            None,
        );
        assert!(
            validate_digital_payment_settled(&spec).is_err(),
            "triple ({gross}, {mdr}, {net}) must be rejected"
        );
    }

    // Also verify wire CBOR rejects values above i64::MAX and negative CBOR integers.
    let mut wire_overflow = WireDraft::clearing_qris_dynamic();
    wire_overflow.gross_minor = MAX_AMOUNT_MINOR + 1;
    wire_overflow.net_settled_minor = MAX_AMOUNT_MINOR;
    wire_overflow.mdr_fee_minor = 1;
    assert!(parse_digital_payment_settled(&wire_overflow.encode_cbor()?).is_err());

    // Raw CBOR map with a negative integer (major type 1, 0x20 == -1) must fail as MalformedCbor.
    let negative_cbor = [0xa1u8, 0x61, b'a', 0x20];
    assert_eq!(
        parse_and_validate_digital_payment_settled_with_journal(&negative_cbor),
        Err(DomainError::MalformedCbor)
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Text bounds: external_ref & optional note
// ---------------------------------------------------------------------------------------------

#[test]
fn external_ref_and_note_enforce_length_blank_and_control_char_rules() -> Result<(), DomainError> {
    let too_long_ascii = "R".repeat(65);
    let too_long_utf8 = "\u{e9}".repeat(33); // 66 UTF-8 bytes
    let bad_refs = [
        "",
        "   ",
        "\t",
        "REF\n01",
        "REF\r01",
        "REF\0 01",
        "REF\u{7}01",
        too_long_ascii.as_str(),
        too_long_utf8.as_str(),
    ];
    for bad in bad_refs {
        let mut d = WireDraft::static_mdr();
        d.external_ref = bad.to_owned();
        assert!(
            parse_and_validate_digital_payment_settled_with_journal(&d.encode_cbor()?).is_err(),
            "external_ref {bad:?} must be rejected"
        );
    }

    // Exact 64-byte external_ref and omitted note key must succeed.
    let mut exact_max = WireDraft::static_mdr();
    exact_max.external_ref = "R".repeat(64);
    exact_max.note = None;
    let (decoded, _) =
        parse_and_validate_digital_payment_settled_with_journal(&exact_max.encode_cbor()?)?;
    assert_eq!(decoded.external_ref.len(), 64);
    assert_eq!(decoded.note, "");

    // Exact 256-byte note succeeds; 257-byte and control character fail.
    let mut ok_note = WireDraft::static_mdr();
    ok_note.note = Some("N".repeat(256));
    parse_and_validate_digital_payment_settled_with_journal(&ok_note.encode_cbor()?)?;

    let mut long_note = WireDraft::static_mdr();
    long_note.note = Some("N".repeat(257));
    assert!(parse_digital_payment_settled(&long_note.encode_cbor()?).is_err());

    let mut ctrl_note = WireDraft::static_mdr();
    ctrl_note.note = Some(String::from("ok\nbad"));
    assert!(parse_digital_payment_settled(&ctrl_note.encode_cbor()?).is_err());
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Closed keys, forbidden step_up, nil IDs, and header checks
// ---------------------------------------------------------------------------------------------

#[test]
fn nil_ids_foreign_keys_step_up_and_wrong_header_are_rejected() -> Result<(), DomainError> {
    let mut nil_loc = WireDraft::static_mdr();
    nil_loc.location_id = [0; UUID_LEN];
    assert!(parse_digital_payment_settled(&nil_loc.encode_cbor()?).is_err());

    let mut nil_actor = WireDraft::static_mdr();
    nil_actor.actor_id = [0; UUID_LEN];
    assert!(parse_digital_payment_settled(&nil_actor.encode_cbor()?).is_err());

    let mut nil_intent = WireDraft::clearing_qris_dynamic();
    nil_intent.intent_id = Some([0; UUID_LEN]);
    assert!(parse_digital_payment_settled(&nil_intent.encode_cbor()?).is_err());

    let mut with_step_up = WireDraft::static_mdr();
    with_step_up.include_step_up = true;
    assert!(parse_digital_payment_settled(&with_step_up.encode_cbor()?).is_err());

    let mut foreign_ext = WireDraft::static_mdr();
    foreign_ext.extra_ext_ns = Some("inventory");
    assert!(parse_digital_payment_settled(&foreign_ext.encode_cbor()?).is_err());

    let mut foreign_dp = WireDraft::static_mdr();
    foreign_dp.extra_dp_key = Some("provider_name");
    assert!(parse_digital_payment_settled(&foreign_dp.encode_cbor()?).is_err());

    let mut foreign_body = WireDraft::static_mdr();
    foreign_body.extra_body_key = Some("unexpected");
    assert!(parse_digital_payment_settled(&foreign_body.encode_cbor()?).is_err());

    let mut wrong_schema = WireDraft::static_mdr();
    wrong_schema.schema = 2;
    assert!(parse_digital_payment_settled(&wrong_schema.encode_cbor()?).is_err());

    let mut wrong_type = WireDraft::static_mdr();
    wrong_type.event_type = "sale";
    assert!(parse_digital_payment_settled(&wrong_type.encode_cbor()?).is_err());

    let mut no_entries = WireDraft::static_mdr();
    no_entries.entries = None;
    assert!(parse_digital_payment_settled(&no_entries.encode_cbor()?).is_err());
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Journal mismatch, duplicate accounts, reversed sides, non-positive rows, bad entry IDs
// ---------------------------------------------------------------------------------------------

#[test]
fn journal_validation_rejects_imbalance_duplicates_reversed_sides_and_wrong_accounts(
) -> Result<(), DomainError> {
    let spec = spec_for(
        SettlementMode::ClearingSettlement,
        ClearingChannel::EdcCredit,
        SettlementBankAccount::BankTransfer,
        100_000,
        1_500,
        98_500,
        None,
    );

    // Duplicate entry_ids, nil entry_id, and wrong slice length rejected by builder.
    assert!(build_digital_payment_journal_rows(&spec, &[id(1), id(1), id(2)]).is_err());
    assert!(build_digital_payment_journal_rows(&spec, &[[0; UUID_LEN], id(2), id(3)]).is_err());
    assert!(build_digital_payment_journal_rows(&spec, &[id(1), id(2)]).is_err());

    // Negative / zero amount_minor directly on JournalRow rejected.
    let negative_rows = vec![
        JournalRow {
            entry_id: id(1),
            account_code: String::from(ACCOUNT_PAYMENT_GATEWAY_FEE),
            side: JournalSide::Debit,
            amount_minor: -100,
        },
        JournalRow {
            entry_id: id(2),
            account_code: String::from(ACCOUNT_BANK_QRIS),
            side: JournalSide::Credit,
            amount_minor: -100,
        },
    ];
    let static_spec = spec_for(
        SettlementMode::StaticMdrDeduction,
        ClearingChannel::QrisStatic,
        SettlementBankAccount::BankQris,
        10_000,
        100,
        9_900,
        None,
    );
    assert!(validate_digital_payment_journal(&static_spec, &negative_rows).is_err());

    // Reversed sides on STATIC_MDR_DEDUCTION rejected.
    let mut reversed_static = WireDraft::static_mdr();
    reversed_static.entries = Some(vec![
        wire_entry(ACCOUNT_BANK_QRIS, "DEBIT", 3_500),
        wire_entry(ACCOUNT_PAYMENT_GATEWAY_FEE, "CREDIT", 3_500),
    ]);
    assert!(parse_and_validate_digital_payment_settled_with_journal(
        &reversed_static.encode_cbor()?
    )
    .is_err());

    // Unbalanced rows rejected.
    let mut unbalanced = WireDraft::clearing_qris_dynamic();
    unbalanced.entries = Some(vec![
        wire_entry(ACCOUNT_BANK_QRIS, "DEBIT", 99_200),
        wire_entry(ACCOUNT_PAYMENT_GATEWAY_FEE, "DEBIT", 700),
        wire_entry(ACCOUNT_CLEARING_DIGITAL_PAYMENT, "CREDIT", 100_000),
    ]);
    assert!(
        parse_and_validate_digital_payment_settled_with_journal(&unbalanced.encode_cbor()?)
            .is_err()
    );

    // Duplicate account rows (split BANK_QRIS into two rows) rejected.
    let mut duplicate_account = WireDraft::clearing_qris_dynamic();
    duplicate_account.entries = Some(vec![
        wire_entry(ACCOUNT_BANK_QRIS, "DEBIT", 50_000),
        wire_entry(ACCOUNT_BANK_QRIS, "DEBIT", 49_300),
        wire_entry(ACCOUNT_PAYMENT_GATEWAY_FEE, "DEBIT", 700),
        wire_entry(ACCOUNT_CLEARING_DIGITAL_PAYMENT, "CREDIT", 100_000),
    ]);
    assert!(parse_and_validate_digital_payment_settled_with_journal(
        &duplicate_account.encode_cbor()?
    )
    .is_err());

    // Wrong clearing account (EDC_DEBIT posted to CLEARING_EDC_CREDIT) rejected.
    let mut wrong_clearing = WireDraft::clearing_qris_dynamic();
    wrong_clearing.clearing_channel = "EDC_DEBIT";
    wrong_clearing.settlement_bank_account = "BANK_TRANSFER";
    wrong_clearing.entries = Some(vec![
        wire_entry(ACCOUNT_BANK_TRANSFER, "DEBIT", 99_300),
        wire_entry(ACCOUNT_PAYMENT_GATEWAY_FEE, "DEBIT", 700),
        wire_entry(ACCOUNT_CLEARING_EDC_CREDIT, "CREDIT", 100_000),
    ]);
    assert!(parse_and_validate_digital_payment_settled_with_journal(
        &wrong_clearing.encode_cbor()?
    )
    .is_err());

    // Wrong bank account in journal (spec says BANK_QRIS, journal debits BANK_TRANSFER) rejected.
    let mut wrong_bank = WireDraft::clearing_qris_dynamic();
    wrong_bank.entries = Some(vec![
        wire_entry(ACCOUNT_BANK_TRANSFER, "DEBIT", 99_300),
        wire_entry(ACCOUNT_PAYMENT_GATEWAY_FEE, "DEBIT", 700),
        wire_entry(ACCOUNT_CLEARING_DIGITAL_PAYMENT, "CREDIT", 100_000),
    ]);
    assert!(
        parse_and_validate_digital_payment_settled_with_journal(&wrong_bank.encode_cbor()?)
            .is_err()
    );
    Ok(())
}
