//! Contract tests for `ap_settlement` (Fase 12B-3, irisan 3F-beta).

use atago_core::ap_settlement::{
    encode_ap_settlement, parse_and_validate_ap_settlement_with_journal, parse_ap_settlement,
    register_ap_settlement_type, validate_ap_settlement, ApLiabilityType, ApSettlement,
    EVENT_TYPE_AP_SETTLEMENT,
};
use atago_core::ar_credit_common::{ACCOUNT_AP_CONSIGNMENT, ACCOUNT_AP_SUPPLIER};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{MAX_AMOUNT_MINOR, UUID_LEN};
use atago_core::error::DomainError;
use atago_core::journal_rows::JournalSide;
use atago_core::shift_cash_common::{
    TreasuryAccount, ACCOUNT_BANK_TRANSFER, ACCOUNT_CASH_DRAWER, ACCOUNT_CASH_VAULT,
    MAX_EXTERNAL_REF_BYTES,
};
use atago_core::type_registry::{JournalPolicy, TimePolicy, TypeRegistry};
use atago_core::type_registry_3f::register_3f_types;

fn id(tag: u8) -> [u8; UUID_LEN] {
    [tag; UUID_LEN]
}

fn sort_map<'a>(entries: &mut Vec<(&'a str, CborValue<'a>)>) {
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

struct EntryDraft<'a> {
    tag: u8,
    account_code: &'a str,
    direction: &'a str,
    amount_minor: u64,
}

struct ApDraft<'a> {
    schema: u64,
    event_type: &'a str,
    actor_id: [u8; UUID_LEN],
    settlement_id: [u8; UUID_LEN],
    location_id: [u8; UUID_LEN],
    supplier_id: [u8; UUID_LEN],
    liability_type: &'a str,
    paid_minor: u64,
    method_code: &'a str,
    external_ref: Option<&'a str>,
    include_step_up: bool,
    step_up_reason: &'a str,
    threshold_value: u64,
    observed_value: u64,
    entries: Option<Vec<EntryDraft<'a>>>,
    extra_ar_key: Option<(&'a str, CborValue<'a>)>,
}

impl<'a> ApDraft<'a> {
    fn supplier_vault(paid_minor: u64) -> Self {
        Self {
            schema: 1,
            event_type: EVENT_TYPE_AP_SETTLEMENT,
            actor_id: id(0xAA),
            settlement_id: id(0x11),
            location_id: id(0x22),
            supplier_id: id(0x33),
            liability_type: "AP_SUPPLIER",
            paid_minor,
            method_code: "CASH_VAULT",
            external_ref: Some("TRF-001"),
            include_step_up: true,
            step_up_reason: "AP_SETTLEMENT",
            threshold_value: 0,
            observed_value: paid_minor,
            entries: Some(vec![
                EntryDraft {
                    tag: 0x01,
                    account_code: ACCOUNT_AP_SUPPLIER,
                    direction: "DEBIT",
                    amount_minor: paid_minor,
                },
                EntryDraft {
                    tag: 0x02,
                    account_code: ACCOUNT_CASH_VAULT,
                    direction: "CREDIT",
                    amount_minor: paid_minor,
                },
            ]),
            extra_ar_key: None,
        }
    }

    fn encode(&self) -> Result<Vec<u8>, DomainError> {
        let mut ar_entries = vec![
            ("liability_type", CborValue::Text(self.liability_type)),
            ("location_id", CborValue::Bytes(&self.location_id)),
            ("method_code", CborValue::Text(self.method_code)),
            ("paid_minor", CborValue::Uint(self.paid_minor)),
            ("settlement_id", CborValue::Bytes(&self.settlement_id)),
            ("supplier_id", CborValue::Bytes(&self.supplier_id)),
        ];
        if let Some(ext_ref) = self.external_ref {
            ar_entries.push(("external_ref", CborValue::Text(ext_ref)));
        }
        if let Some((k, v)) = &self.extra_ar_key {
            ar_entries.push((*k, v.clone()));
        }

        let mut ext_entries = vec![("ar_credit", cbor_map(ar_entries))];
        if self.include_step_up {
            ext_entries.push((
                "step_up",
                cbor_map(vec![
                    ("observed_value", CborValue::Uint(self.observed_value)),
                    ("reason_code", CborValue::Text(self.step_up_reason)),
                    ("threshold_value", CborValue::Uint(self.threshold_value)),
                ]),
            ));
        }

        let mut body_entries = vec![
            ("actor_id", CborValue::Bytes(&self.actor_id)),
            ("ext", cbor_map(ext_entries)),
        ];
        let entry_ids: Vec<[u8; UUID_LEN]> = self
            .entries
            .as_ref()
            .map(|list| list.iter().map(|e| id(e.tag)).collect())
            .unwrap_or_default();
        if let Some(entries) = &self.entries {
            let entry_maps: Vec<Vec<(&str, CborValue<'_>)>> = entries
                .iter()
                .zip(entry_ids.iter())
                .map(|(e, eid)| {
                    vec![
                        ("account_code", CborValue::Text(e.account_code)),
                        ("amount_minor", CborValue::Uint(e.amount_minor)),
                        ("direction", CborValue::Text(e.direction)),
                        ("entry_id", CborValue::Bytes(eid)),
                    ]
                })
                .collect();
            body_entries.push(("entries", cbor_map_list(entry_maps)));
        }

        let root = cbor_map(vec![
            ("body", cbor_map(body_entries)),
            ("schema", CborValue::Uint(self.schema)),
            ("type", CborValue::Text(self.event_type)),
        ]);
        encode(&root)
    }
}

#[test]
fn registers_ap_settlement_with_contract_policies() -> Result<(), DomainError> {
    let mut single = TypeRegistry::new();
    register_ap_settlement_type(&mut single)?;
    assert!(single.requires_step_up(EVENT_TYPE_AP_SETTLEMENT));
    assert_eq!(
        single.time_policy(EVENT_TYPE_AP_SETTLEMENT),
        TimePolicy::OfflinePos
    );
    assert_eq!(
        single.journal_policy(EVENT_TYPE_AP_SETTLEMENT),
        JournalPolicy::Required
    );

    let mut reg_3f = TypeRegistry::new();
    register_3f_types(&mut reg_3f)?;
    assert!(reg_3f.requires_step_up(EVENT_TYPE_AP_SETTLEMENT));
    assert_eq!(
        reg_3f.journal_policy(EVENT_TYPE_AP_SETTLEMENT),
        JournalPolicy::Required
    );
    Ok(())
}

#[test]
fn round_trips_all_four_liability_and_treasury_combinations() -> Result<(), DomainError> {
    let cases = [
        (
            ApLiabilityType::ApSupplier,
            TreasuryAccount::CashVault,
            ACCOUNT_AP_SUPPLIER,
            ACCOUNT_CASH_VAULT,
            "KW-001",
        ),
        (
            ApLiabilityType::ApSupplier,
            TreasuryAccount::BankTransfer,
            ACCOUNT_AP_SUPPLIER,
            ACCOUNT_BANK_TRANSFER,
            "",
        ),
        (
            ApLiabilityType::ApConsignment,
            TreasuryAccount::CashVault,
            ACCOUNT_AP_CONSIGNMENT,
            ACCOUNT_CASH_VAULT,
            "KONS-77",
        ),
        (
            ApLiabilityType::ApConsignment,
            TreasuryAccount::BankTransfer,
            ACCOUNT_AP_CONSIGNMENT,
            ACCOUNT_BANK_TRANSFER,
            "TRF-998",
        ),
    ];

    for (liability_type, method, debit_acct, credit_acct, ext_ref) in cases {
        let spec = ApSettlement {
            settlement_id: id(0x11),
            location_id: id(0x22),
            supplier_id: id(0x33),
            liability_type,
            paid_minor: 500_000,
            method,
            external_ref: String::from(ext_ref),
        };
        validate_ap_settlement(&spec)?;
        let bytes = encode_ap_settlement(id(0xAA), &spec, id(0x01), id(0x02))?;
        let (parsed, rows) = parse_and_validate_ap_settlement_with_journal(&bytes)?;
        assert_eq!(parsed, spec);
        assert_eq!(rows.len(), 2);
        let debit = rows
            .iter()
            .find(|r| r.side == JournalSide::Debit)
            .ok_or(DomainError::InvalidPosPayload)?;
        let credit = rows
            .iter()
            .find(|r| r.side == JournalSide::Credit)
            .ok_or(DomainError::InvalidPosPayload)?;
        assert_eq!(debit.account_code, debit_acct);
        assert_eq!(credit.account_code, credit_acct);
    }

    let mut omitted_ref = ApDraft::supplier_vault(100_000);
    omitted_ref.external_ref = None;
    let parsed_omitted = parse_ap_settlement(&omitted_ref.encode()?)?;
    assert_eq!(parsed_omitted.external_ref, "");
    Ok(())
}

#[test]
fn rejects_invalid_ap_settlement_fields_step_up_and_journal() -> Result<(), DomainError> {
    let mut nil_supplier = ApDraft::supplier_vault(100_000);
    nil_supplier.supplier_id = [0; UUID_LEN];
    assert!(parse_ap_settlement(&nil_supplier.encode()?).is_err());

    let mut zero_paid = ApDraft::supplier_vault(0);
    zero_paid.paid_minor = 0;
    assert!(parse_ap_settlement(&zero_paid.encode()?).is_err());

    let mut over_paid = ApDraft::supplier_vault(MAX_AMOUNT_MINOR + 1);
    over_paid.observed_value = MAX_AMOUNT_MINOR + 1;
    assert!(parse_ap_settlement(&over_paid.encode()?).is_err());

    let mut bad_method = ApDraft::supplier_vault(100_000);
    bad_method.method_code = ACCOUNT_CASH_DRAWER;
    assert!(parse_ap_settlement(&bad_method.encode()?).is_err());

    let mut bad_liability = ApDraft::supplier_vault(100_000);
    bad_liability.liability_type = "AR_RECEIVABLE";
    assert!(parse_ap_settlement(&bad_liability.encode()?).is_err());

    let long_ref = "R".repeat(MAX_EXTERNAL_REF_BYTES + 1);
    let mut too_long_ref = ApDraft::supplier_vault(100_000);
    too_long_ref.external_ref = Some(&long_ref);
    assert!(parse_ap_settlement(&too_long_ref.encode()?).is_err());

    let mut missing_step_up = ApDraft::supplier_vault(100_000);
    missing_step_up.include_step_up = false;
    assert!(parse_ap_settlement(&missing_step_up.encode()?).is_err());

    let mut wrong_reason = ApDraft::supplier_vault(100_000);
    wrong_reason.step_up_reason = "AR_AP_ADJUSTMENT";
    assert!(parse_ap_settlement(&wrong_reason.encode()?).is_err());

    let mut nonzero_threshold = ApDraft::supplier_vault(100_000);
    nonzero_threshold.threshold_value = 1;
    assert!(parse_ap_settlement(&nonzero_threshold.encode()?).is_err());

    let mut mismatch_observed = ApDraft::supplier_vault(100_000);
    mismatch_observed.observed_value = 99_999;
    assert!(parse_ap_settlement(&mismatch_observed.encode()?).is_err());

    let mut wrong_debit = ApDraft::supplier_vault(100_000);
    wrong_debit.entries = Some(vec![
        EntryDraft {
            tag: 0x01,
            account_code: ACCOUNT_AP_CONSIGNMENT,
            direction: "DEBIT",
            amount_minor: 100_000,
        },
        EntryDraft {
            tag: 0x02,
            account_code: ACCOUNT_CASH_VAULT,
            direction: "CREDIT",
            amount_minor: 100_000,
        },
    ]);
    assert!(parse_and_validate_ap_settlement_with_journal(&wrong_debit.encode()?).is_err());

    let mut pii_key = ApDraft::supplier_vault(100_000);
    pii_key.extra_ar_key = Some(("supplier_name", CborValue::Text("PT Maju")));
    assert!(parse_ap_settlement(&pii_key.encode()?).is_err());
    Ok(())
}
