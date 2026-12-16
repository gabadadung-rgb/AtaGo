//! Pure contract tests for Fase 12B-4 delta-1 PPOB Non-Custodial events
//! (RFC 12B-4 sections 5.1-5.3, 6.1; ADR-0170; errata Q1-1b).
//!
//! Written first (TDD Red) before implementing `ppob_*` modules in `atago-core`.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::fallible_impl_from
)]

use std::fs;
use std::path::{Path, PathBuf};

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{HASH_LEN, MAX_AMOUNT_MINOR, UUID_LEN};
use atago_core::decision::RejectCode;
use atago_core::error::DomainError;
use atago_core::ids::ActorId;
use atago_core::journal_rows::JournalSide;
use atago_core::owner_report_common::{
    ACCOUNT_PPOB_BILLER_COST as REPORT_PPOB_COST,
    ACCOUNT_PPOB_DEPOSIT_BALANCE as REPORT_PPOB_DEPOSIT, ACCOUNT_PPOB_SALES as REPORT_PPOB_SALES,
};
use atago_core::payload_shape::PayloadView;
use atago_core::ppob_common::{
    compute_ppob_sn_hash, compute_ppob_target_hash, validate_ppob_product_code, PpobPaymentMethod,
    PpobProductKind, PpobRefundMethod, ACCOUNT_PPOB_BILLER_COST, ACCOUNT_PPOB_DEPOSIT_BALANCE,
    ACCOUNT_PPOB_SALES, EVENT_TYPE_PPOB_DEPOSIT_TOPUP, EVENT_TYPE_PPOB_REFUND,
    EVENT_TYPE_PPOB_SALE, EVENT_TYPE_PPOB_SETTLED, PPOB_SN_HASH_PREFIX, PPOB_TARGET_HASH_PREFIX,
};
use atago_core::ppob_deposit_topup::{
    encode_ppob_deposit_topup, parse_and_validate_ppob_deposit_topup_with_journal,
    parse_ppob_deposit_topup, PpobDepositTopup,
};
use atago_core::ppob_refund::{
    encode_ppob_refund, parse_and_validate_ppob_refund_with_journal, parse_ppob_refund, PpobRefund,
};
use atago_core::ppob_sale::{
    encode_ppob_sale, parse_and_validate_ppob_sale_with_journal, parse_ppob_sale, PpobSale,
};
use atago_core::ppob_settled::{
    encode_ppob_settled, parse_and_validate_ppob_settled_with_journal, parse_ppob_settled,
    PpobSettled,
};
use atago_core::shift_cash_common::TreasuryAccount;
use atago_core::type_registry::{check_known_type, JournalPolicy, TimePolicy, TypeRegistry};
use atago_core::type_registry_12b4::{register_12b4_client_ppob_types, register_12b4_types};

const NIL_ID: [u8; UUID_LEN] = [0; UUID_LEN];
const NIL_HASH: [u8; HASH_LEN] = [0; HASH_LEN];

fn id(tag: u8) -> [u8; UUID_LEN] {
    [tag; UUID_LEN]
}

fn sample_topup(source_account: TreasuryAccount) -> PpobDepositTopup {
    PpobDepositTopup {
        location_id: id(0x11),
        topup_id: id(0x12),
        source_account,
        amount_minor: 500_000,
        external_ref: "VA-TOPUP-20261216-001".to_owned(),
        note: "Isi saldo deposit PPOB".to_owned(),
    }
}

fn sample_sale(method: PpobPaymentMethod, ext_ref: &str) -> Result<PpobSale, DomainError> {
    let target_hash = compute_ppob_target_hash(&id(0x01), "PLN_TOKEN_50K", "531234567890")?;
    Ok(PpobSale {
        location_id: id(0x11),
        intent_id: id(0x22),
        product_code: "PLN_TOKEN_50K".to_owned(),
        product_kind: PpobProductKind::Prepaid,
        target_hash,
        payment_method: method,
        payment_external_ref: ext_ref.to_owned(),
        sell_price_minor: 52_500,
        customer_admin_minor: 2_500,
    })
}

fn sample_settled() -> Result<PpobSettled, DomainError> {
    let sn_hash = compute_ppob_sn_hash(&id(0x01), &id(0x22), "1234-5678-9012-3456-7890")?;
    Ok(PpobSettled {
        location_id: id(0x11),
        sale_event_id: id(0x33),
        intent_id: id(0x22),
        product_code: "PLN_TOKEN_50K".to_owned(),
        biller_ref: "BLR-REF-20261216-001".to_owned(),
        biller_cost_minor: 50_150,
        sn_hash,
    })
}

fn sample_refund(method: PpobRefundMethod) -> PpobRefund {
    PpobRefund {
        location_id: id(0x11),
        sale_event_id: id(0x33),
        intent_id: id(0x22),
        refund_method: method,
        refund_minor: 52_500,
        note: "Biller gagal menerbitkan token, dana dikembalikan ke pelanggan".to_owned(),
    }
}

#[test]
fn ppob_account_constants_match_owner_report_common_and_product_code_rules() {
    assert_eq!(ACCOUNT_PPOB_DEPOSIT_BALANCE, REPORT_PPOB_DEPOSIT);
    assert_eq!(ACCOUNT_PPOB_SALES, REPORT_PPOB_SALES);
    assert_eq!(ACCOUNT_PPOB_BILLER_COST, REPORT_PPOB_COST);

    assert!(validate_ppob_product_code("PLN_TOKEN_50K").is_ok());
    assert!(validate_ppob_product_code("PDAM-JKT-01").is_ok());
    assert!(validate_ppob_product_code(&"A".repeat(32)).is_ok());

    for bad in [
        "",
        "pln_50k",
        "PLN 50K",
        "PLN:50K",
        "PLN\n50K",
        &"A".repeat(33),
    ] {
        assert_eq!(
            validate_ppob_product_code(bad),
            Err(DomainError::InvalidPosPayload)
        );
    }
}

#[test]
fn anti_pii_target_and_sn_hashes_match_q1_1b_preimages_and_reject_invalid_inputs(
) -> Result<(), DomainError> {
    let tenant = id(0x01);
    let intent = id(0x22);

    let h_a = compute_ppob_target_hash(&tenant, "PLN_5", "0K08123456")?;
    let h_b = compute_ppob_target_hash(&tenant, "PLN_50K", "08123456")?;
    assert_ne!(
        h_a, h_b,
        "colon delimiter must prevent product_code/target boundary collisions"
    );
    assert_ne!(h_a, NIL_HASH);

    let mut expected_target = blake3::Hasher::new();
    expected_target.update(PPOB_TARGET_HASH_PREFIX);
    expected_target.update(&tenant);
    expected_target.update(b"PLN_5");
    expected_target.update(b":");
    expected_target.update(b"0K08123456");
    assert_eq!(h_a, *expected_target.finalize().as_bytes());

    let sn = compute_ppob_sn_hash(&tenant, &intent, "9988-7766-5544")?;
    let mut expected_sn = blake3::Hasher::new();
    expected_sn.update(PPOB_SN_HASH_PREFIX);
    expected_sn.update(&tenant);
    expected_sn.update(&intent);
    expected_sn.update(b"9988-7766-5544");
    assert_eq!(sn, *expected_sn.finalize().as_bytes());

    assert!(compute_ppob_target_hash(&NIL_ID, "PLN_5", "08123").is_err());
    assert!(compute_ppob_target_hash(&tenant, "bad_code", "08123").is_err());
    assert!(compute_ppob_target_hash(&tenant, "PLN_5", "   ").is_err());
    assert!(compute_ppob_target_hash(&tenant, "PLN_5", "0812\n3").is_err());
    assert!(compute_ppob_target_hash(&tenant, "PLN_5", &"9".repeat(65)).is_err());

    assert!(compute_ppob_sn_hash(&NIL_ID, &intent, "SN1").is_err());
    assert!(compute_ppob_sn_hash(&tenant, &NIL_ID, "SN1").is_err());
    assert!(compute_ppob_sn_hash(&tenant, &intent, "   ").is_err());
    assert!(compute_ppob_sn_hash(&tenant, &intent, "SN\x07").is_err());
    assert!(compute_ppob_sn_hash(&tenant, &intent, &"1".repeat(129)).is_err());
    Ok(())
}

#[test]
fn ppob_deposit_topup_roundtrips_and_rejects_invalid_fields() -> Result<(), DomainError> {
    for src in [TreasuryAccount::CashVault, TreasuryAccount::BankTransfer] {
        let spec = sample_topup(src);
        let bytes = encode_ppob_deposit_topup(id(0xa1), &spec, id(0xd1), id(0xc1))?;
        let (parsed, rows) = parse_and_validate_ppob_deposit_topup_with_journal(&bytes)?;
        assert_eq!(parsed, spec);
        assert_eq!(parse_ppob_deposit_topup(&bytes)?, spec);
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().any(|r| {
            r.side == JournalSide::Debit
                && r.account_code == ACCOUNT_PPOB_DEPOSIT_BALANCE
                && r.amount_minor == 500_000
        }));
        assert!(rows.iter().any(|r| {
            r.side == JournalSide::Credit
                && r.account_code == src.as_str()
                && r.amount_minor == 500_000
        }));
    }

    let mut bad = sample_topup(TreasuryAccount::BankTransfer);
    bad.amount_minor = 0;
    assert!(encode_ppob_deposit_topup(id(0xa1), &bad, id(0xd1), id(0xc1)).is_err());

    let mut bad_max = sample_topup(TreasuryAccount::BankTransfer);
    bad_max.amount_minor = MAX_AMOUNT_MINOR + 1;
    assert!(encode_ppob_deposit_topup(id(0xa1), &bad_max, id(0xd1), id(0xc1)).is_err());

    let mut bad_ref = sample_topup(TreasuryAccount::BankTransfer);
    bad_ref.external_ref = "   ".to_owned();
    assert!(encode_ppob_deposit_topup(id(0xa1), &bad_ref, id(0xd1), id(0xc1)).is_err());

    let ok = sample_topup(TreasuryAccount::CashVault);
    assert!(encode_ppob_deposit_topup(NIL_ID, &ok, id(0xd1), id(0xc1)).is_err());
    assert!(encode_ppob_deposit_topup(id(0xa1), &ok, id(0xd1), id(0xd1)).is_err());
    assert!(encode_ppob_deposit_topup(id(0xa1), &ok, NIL_ID, id(0xc1)).is_err());
    Ok(())
}

#[test]
fn ppob_sale_roundtrips_all_six_methods_and_enforces_zero_hpp_and_refs() -> Result<(), DomainError>
{
    let cases = [
        (PpobPaymentMethod::Cash, "", "CASH_DRAWER"),
        (PpobPaymentMethod::BankQris, "", "BANK_QRIS"),
        (PpobPaymentMethod::BankTransfer, "", "BANK_TRANSFER"),
        (
            PpobPaymentMethod::DigitalClearing,
            "atg_0123456789abcdef",
            "CLEARING_DIGITAL_PAYMENT",
        ),
        (
            PpobPaymentMethod::EdcDebit,
            "BCA:APR123",
            "CLEARING_EDC_DEBIT",
        ),
        (
            PpobPaymentMethod::EdcCredit,
            "BRI:RRN9988",
            "CLEARING_EDC_CREDIT",
        ),
    ];
    for (method, ext_ref, expected_debit) in cases {
        let mut spec = sample_sale(method, ext_ref)?;
        if method == PpobPaymentMethod::BankTransfer {
            spec.product_kind = PpobProductKind::Postpaid;
        }
        let bytes = encode_ppob_sale(id(0xa2), &spec, id(0xd2), id(0xc2))?;
        let (parsed, rows) = parse_and_validate_ppob_sale_with_journal(&bytes)?;
        assert_eq!(parsed, spec);
        assert_eq!(parse_ppob_sale(&bytes)?, spec);
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().any(|r| {
            r.side == JournalSide::Debit
                && r.account_code == expected_debit
                && r.amount_minor == 52_500
        }));
        assert!(rows.iter().any(|r| {
            r.side == JournalSide::Credit
                && r.account_code == ACCOUNT_PPOB_SALES
                && r.amount_minor == 52_500
        }));
    }

    for clearing in [
        PpobPaymentMethod::DigitalClearing,
        PpobPaymentMethod::EdcDebit,
        PpobPaymentMethod::EdcCredit,
    ] {
        let missing_ref = sample_sale(clearing, "   ")?;
        assert!(encode_ppob_sale(id(0xa2), &missing_ref, id(0xd2), id(0xc2)).is_err());
    }

    let mut bad_admin = sample_sale(PpobPaymentMethod::Cash, "")?;
    bad_admin.customer_admin_minor = bad_admin.sell_price_minor;
    assert!(encode_ppob_sale(id(0xa2), &bad_admin, id(0xd2), id(0xc2)).is_err());

    let mut nil_target = sample_sale(PpobPaymentMethod::Cash, "")?;
    nil_target.target_hash = NIL_HASH;
    assert!(encode_ppob_sale(id(0xa2), &nil_target, id(0xd2), id(0xc2)).is_err());

    assert!(PpobPaymentMethod::parse_code("AR_CREDIT").is_err());
    assert!(PpobPaymentMethod::parse_code("CUSTOMER_ADVANCE").is_err());
    Ok(())
}

#[test]
fn ppob_sale_rejects_foreign_biller_cost_or_step_up_wire_keys() -> Result<(), DomainError> {
    let target = compute_ppob_target_hash(&id(0x01), "PLN_TOKEN_50K", "531234567890")?;
    let loc = id(0x11);
    let intent = id(0x22);
    let actor = id(0xa2);
    let dr = id(0xd2);
    let cr = id(0xc2);

    let forged_cost_payload = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text(EVENT_TYPE_PPOB_SALE)),
        (
            "body",
            CborValue::Map(vec![
                ("actor_id", CborValue::Bytes(&actor)),
                (
                    "entries",
                    CborValue::MapList(vec![
                        vec![
                            ("account_code", CborValue::Text("CASH_DRAWER")),
                            ("amount_minor", CborValue::Uint(52_500)),
                            ("direction", CborValue::Text("DEBIT")),
                            ("entry_id", CborValue::Bytes(&dr)),
                        ],
                        vec![
                            ("account_code", CborValue::Text(ACCOUNT_PPOB_SALES)),
                            ("amount_minor", CborValue::Uint(52_500)),
                            ("direction", CborValue::Text("CREDIT")),
                            ("entry_id", CborValue::Bytes(&cr)),
                        ],
                    ]),
                ),
                (
                    "ext",
                    CborValue::Map(vec![(
                        "ppob",
                        CborValue::Map(vec![
                            ("biller_cost_minor", CborValue::Uint(50_000)),
                            ("customer_admin_minor", CborValue::Uint(2_500)),
                            ("intent_id", CborValue::Bytes(&intent)),
                            ("location_id", CborValue::Bytes(&loc)),
                            ("payment_external_ref", CborValue::Text("")),
                            ("payment_method", CborValue::Text("CASH")),
                            ("product_code", CborValue::Text("PLN_TOKEN_50K")),
                            ("product_kind", CborValue::Text("PREPAID")),
                            ("sell_price_minor", CborValue::Uint(52_500)),
                            ("target_hash", CborValue::Bytes(&target)),
                        ]),
                    )]),
                ),
            ]),
        ),
    ]))?;
    assert!(decode_deterministic(&forged_cost_payload).is_ok());
    assert!(parse_ppob_sale(&forged_cost_payload).is_err());
    Ok(())
}

#[test]
fn ppob_settled_and_ppob_refund_roundtrip_and_reject_invalid_cases() -> Result<(), DomainError> {
    let settled = sample_settled()?;
    let settled_bytes = encode_ppob_settled(id(0xa3), &settled, id(0xd3), id(0xc3))?;
    let (parsed_s, rows_s) = parse_and_validate_ppob_settled_with_journal(&settled_bytes)?;
    assert_eq!(parsed_s, settled);
    assert_eq!(parse_ppob_settled(&settled_bytes)?, settled);
    assert!(rows_s.iter().any(|r| {
        r.side == JournalSide::Debit
            && r.account_code == ACCOUNT_PPOB_BILLER_COST
            && r.amount_minor == 50_150
    }));
    assert!(rows_s.iter().any(|r| {
        r.side == JournalSide::Credit
            && r.account_code == ACCOUNT_PPOB_DEPOSIT_BALANCE
            && r.amount_minor == 50_150
    }));

    let mut bad_s = sample_settled()?;
    bad_s.sn_hash = NIL_HASH;
    assert!(encode_ppob_settled(id(0xa3), &bad_s, id(0xd3), id(0xc3)).is_err());

    for (method, credit_acct) in [
        (PpobRefundMethod::Cash, "CASH_DRAWER"),
        (PpobRefundMethod::BankTransfer, "BANK_TRANSFER"),
    ] {
        let refund = sample_refund(method);
        let refund_bytes = encode_ppob_refund(id(0xa4), &refund, id(0xd4), id(0xc4))?;
        let (parsed_r, rows_r) = parse_and_validate_ppob_refund_with_journal(&refund_bytes)?;
        assert_eq!(parsed_r, refund);
        assert_eq!(parse_ppob_refund(&refund_bytes)?, refund);
        assert!(rows_r.iter().any(|r| {
            r.side == JournalSide::Debit
                && r.account_code == ACCOUNT_PPOB_SALES
                && r.amount_minor == 52_500
        }));
        assert!(rows_r.iter().any(|r| {
            r.side == JournalSide::Credit
                && r.account_code == credit_acct
                && r.amount_minor == 52_500
        }));
    }

    let mut bad_note = sample_refund(PpobRefundMethod::Cash);
    bad_note.note = "   ".to_owned();
    assert!(encode_ppob_refund(id(0xa4), &bad_note, id(0xd4), id(0xc4)).is_err());

    let mut long_note = sample_refund(PpobRefundMethod::Cash);
    long_note.note = "x".repeat(257);
    assert!(encode_ppob_refund(id(0xa4), &long_note, id(0xd4), id(0xc4)).is_err());
    Ok(())
}

#[test]
fn registry_separates_server_ppob_settled_from_client_ppob_types() -> Result<(), DomainError> {
    let mut full = TypeRegistry::new();
    register_12b4_types(&mut full)?;
    let actor = ActorId::from_bytes(id(0xaa));

    let full_cases = [
        (EVENT_TYPE_PPOB_DEPOSIT_TOPUP, true),
        (EVENT_TYPE_PPOB_SALE, false),
        (EVENT_TYPE_PPOB_SETTLED, false),
        (EVENT_TYPE_PPOB_REFUND, true),
    ];
    for (event_type, step_up) in full_cases {
        let v1 = PayloadView {
            schema: 1,
            event_type,
            actor_id: actor,
        };
        let v2 = PayloadView {
            schema: 2,
            event_type,
            actor_id: actor,
        };
        assert_eq!(check_known_type(&v1, &full), Ok(()));
        assert_eq!(check_known_type(&v2, &full), Err(RejectCode::UnknownType));
        assert_eq!(full.requires_step_up(event_type), step_up);
        assert_eq!(full.time_policy(event_type), TimePolicy::StrictLww);
        assert_eq!(full.journal_policy(event_type), JournalPolicy::Required);
    }

    let mut client = TypeRegistry::new();
    register_12b4_client_ppob_types(&mut client)?;
    let settled_v1 = PayloadView {
        schema: 1,
        event_type: EVENT_TYPE_PPOB_SETTLED,
        actor_id: actor,
    };
    assert_eq!(
        check_known_type(&settled_v1, &client),
        Err(RejectCode::UnknownType),
        "ppob_settled must never be registered on cashier client registries"
    );
    Ok(())
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_rs_files(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

#[test]
fn zero_hpp_client_crates_never_reference_ppob_settled_or_biller_cost() -> std::io::Result<()> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let crates_dir = manifest_dir
        .parent()
        .ok_or_else(|| std::io::Error::other("missing crates parent directory"))?;
    let forbidden = [
        "ppob_settled",
        "PpobSettled",
        "EVENT_TYPE_PPOB_SETTLED",
        "biller_cost_minor",
        "quoted_biller_cost_minor",
        "latest_biller_cost_minor",
        "PPOB_BILLER_COST",
        "ACCOUNT_PPOB_BILLER_COST",
        "register_12b4_ppob_types",
        "register_12b4_types",
        "owner_report",
    ];
    for crate_name in [
        "atago-client-engine",
        "atago-ffi",
        "atago-agent",
        "atago-wasm",
    ] {
        let mut files = Vec::new();
        collect_rs_files(&crates_dir.join(crate_name).join("src"), &mut files)?;
        for file_path in files {
            let content = fs::read_to_string(&file_path)?;
            for token in forbidden {
                assert!(
                    !content.contains(token),
                    "Zero-HPP violation: forbidden `{token}` in {}",
                    file_path.display()
                );
            }
        }
    }
    Ok(())
}
