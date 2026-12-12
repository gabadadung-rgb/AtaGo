//! Contract tests for `customer_deposit_in` (Fase 12B-3, irisan 3F-alpha).

use atago_core::ar_credit_common::{CustomerPaymentMethod, MAX_AR_NOTE_BYTES};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{MAX_AMOUNT_MINOR, UUID_LEN};
use atago_core::customer_deposit_in::{
    encode_customer_deposit_in, parse_and_validate_customer_deposit_in_with_journal,
    parse_customer_deposit_in, register_customer_deposit_in_type, validate_customer_deposit_in,
    CustomerDepositIn, EVENT_TYPE_CUSTOMER_DEPOSIT_IN,
};
use atago_core::error::DomainError;
use atago_core::journal_rows::JournalSide;
use atago_core::sale_journal_match::{
    ACCOUNT_AR_RECEIVABLE, ACCOUNT_BANK_QRIS, ACCOUNT_BANK_TRANSFER, ACCOUNT_CASH_DRAWER,
    ACCOUNT_CUSTOMER_ADVANCE_LIABILITY,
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

struct DepositDraft<'a> {
    schema: u64,
    event_type: &'a str,
    actor_id: [u8; UUID_LEN],
    customer_id: [u8; UUID_LEN],
    location_id: [u8; UUID_LEN],
    amount_minor: u64,
    method_code: &'a str,
    note: Option<&'a str>,
    entries: Option<Vec<EntryDraft<'a>>>,
    extra_ar_key: Option<(&'a str, CborValue<'a>)>,
    extra_ext_key: Option<(&'a str, CborValue<'a>)>,
}

impl<'a> DepositDraft<'a> {
    fn cash(amount_minor: u64) -> Self {
        Self {
            schema: 1,
            event_type: EVENT_TYPE_CUSTOMER_DEPOSIT_IN,
            actor_id: id(0xAA),
            customer_id: id(0x11),
            location_id: id(0x22),
            amount_minor,
            method_code: "CASH",
            note: Some("Uang muka belanja"),
            entries: Some(vec![
                EntryDraft {
                    tag: 0x01,
                    account_code: ACCOUNT_CASH_DRAWER,
                    direction: "DEBIT",
                    amount_minor,
                },
                EntryDraft {
                    tag: 0x02,
                    account_code: ACCOUNT_CUSTOMER_ADVANCE_LIABILITY,
                    direction: "CREDIT",
                    amount_minor,
                },
            ]),
            extra_ar_key: None,
            extra_ext_key: None,
        }
    }

    fn encode(&self) -> Result<Vec<u8>, DomainError> {
        let mut ar_entries = vec![
            ("amount_minor", CborValue::Uint(self.amount_minor)),
            ("customer_id", CborValue::Bytes(&self.customer_id)),
            ("location_id", CborValue::Bytes(&self.location_id)),
            ("method_code", CborValue::Text(self.method_code)),
        ];
        if let Some(note) = self.note {
            ar_entries.push(("note", CborValue::Text(note)));
        }
        if let Some((k, v)) = &self.extra_ar_key {
            ar_entries.push((*k, v.clone()));
        }

        let mut ext_entries = vec![("ar_credit", cbor_map(ar_entries))];
        if let Some((k, v)) = &self.extra_ext_key {
            ext_entries.push((*k, v.clone()));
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
fn registers_customer_deposit_in_with_contract_policies() -> Result<(), DomainError> {
    let mut single = TypeRegistry::new();
    register_customer_deposit_in_type(&mut single)?;
    assert!(!single.requires_step_up(EVENT_TYPE_CUSTOMER_DEPOSIT_IN));
    assert_eq!(
        single.time_policy(EVENT_TYPE_CUSTOMER_DEPOSIT_IN),
        TimePolicy::OfflinePos
    );
    assert_eq!(
        single.journal_policy(EVENT_TYPE_CUSTOMER_DEPOSIT_IN),
        JournalPolicy::Required
    );

    let mut reg_3f = TypeRegistry::new();
    register_3f_types(&mut reg_3f)?;
    assert!(!reg_3f.requires_step_up(EVENT_TYPE_CUSTOMER_DEPOSIT_IN));
    assert_eq!(
        reg_3f.time_policy(EVENT_TYPE_CUSTOMER_DEPOSIT_IN),
        TimePolicy::OfflinePos
    );
    assert_eq!(
        reg_3f.journal_policy(EVENT_TYPE_CUSTOMER_DEPOSIT_IN),
        JournalPolicy::Required
    );
    Ok(())
}

#[test]
fn round_trips_all_three_payment_methods_and_matches_journal() -> Result<(), DomainError> {
    let cases = [
        (CustomerPaymentMethod::Cash, ACCOUNT_CASH_DRAWER, "DP tunai"),
        (CustomerPaymentMethod::BankQris, ACCOUNT_BANK_QRIS, ""),
        (
            CustomerPaymentMethod::BankTransfer,
            ACCOUNT_BANK_TRANSFER,
            "Transfer BCA",
        ),
    ];

    for (method, expected_debit_acct, note_text) in cases {
        let spec = CustomerDepositIn {
            customer_id: id(0x11),
            location_id: id(0x22),
            amount_minor: 250_000,
            method,
            note: String::from(note_text),
        };
        validate_customer_deposit_in(&spec)?;
        let bytes = encode_customer_deposit_in(id(0xAA), &spec, id(0x01), id(0x02))?;
        let (parsed, rows) = parse_and_validate_customer_deposit_in_with_journal(&bytes)?;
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
        assert_eq!(debit.account_code, expected_debit_acct);
        assert_eq!(debit.amount_minor, 250_000);
        assert_eq!(credit.account_code, ACCOUNT_CUSTOMER_ADVANCE_LIABILITY);
        assert_eq!(credit.amount_minor, 250_000);
    }

    let mut omitted_note = DepositDraft::cash(15_000);
    omitted_note.note = None;
    let parsed_omitted = parse_customer_deposit_in(&omitted_note.encode()?)?;
    assert_eq!(parsed_omitted.note, "");
    assert_eq!(parsed_omitted.amount_minor, 15_000);
    Ok(())
}

#[test]
fn rejects_invalid_deposit_fields_and_closed_keys() -> Result<(), DomainError> {
    let mut nil_customer = DepositDraft::cash(10_000);
    nil_customer.customer_id = [0; UUID_LEN];
    assert!(parse_customer_deposit_in(&nil_customer.encode()?).is_err());

    let mut nil_location = DepositDraft::cash(10_000);
    nil_location.location_id = [0; UUID_LEN];
    assert!(parse_customer_deposit_in(&nil_location.encode()?).is_err());

    let mut nil_actor = DepositDraft::cash(10_000);
    nil_actor.actor_id = [0; UUID_LEN];
    assert!(parse_customer_deposit_in(&nil_actor.encode()?).is_err());

    let mut zero_amount = DepositDraft::cash(0);
    zero_amount.amount_minor = 0;
    assert!(parse_customer_deposit_in(&zero_amount.encode()?).is_err());

    let mut over_amount = DepositDraft::cash(MAX_AMOUNT_MINOR + 1);
    over_amount.amount_minor = MAX_AMOUNT_MINOR + 1;
    assert!(parse_customer_deposit_in(&over_amount.encode()?).is_err());

    for bad_method in ["CASH_VAULT", "AR_CREDIT", "cash", ""] {
        let mut draft = DepositDraft::cash(10_000);
        draft.method_code = bad_method;
        assert!(parse_customer_deposit_in(&draft.encode()?).is_err());
    }

    let long_note = "N".repeat(MAX_AR_NOTE_BYTES + 1);
    let mut too_long = DepositDraft::cash(10_000);
    too_long.note = Some(&long_note);
    assert!(parse_customer_deposit_in(&too_long.encode()?).is_err());

    let mut ctrl_note = DepositDraft::cash(10_000);
    ctrl_note.note = Some("DP\nbaris2");
    assert!(parse_customer_deposit_in(&ctrl_note.encode()?).is_err());

    let mut pii_key = DepositDraft::cash(10_000);
    pii_key.extra_ar_key = Some(("phone", CborValue::Text("08123456789")));
    assert!(parse_customer_deposit_in(&pii_key.encode()?).is_err());

    let mut unexpected_step_up = DepositDraft::cash(10_000);
    unexpected_step_up.extra_ext_key = Some((
        "step_up",
        cbor_map(vec![
            ("observed_value", CborValue::Uint(10_000)),
            ("reason_code", CborValue::Text("CUSTOMER_POLICY")),
            ("threshold_value", CborValue::Uint(0)),
        ]),
    ));
    assert!(parse_customer_deposit_in(&unexpected_step_up.encode()?).is_err());

    let mut bad_schema = DepositDraft::cash(10_000);
    bad_schema.schema = 2;
    assert!(parse_customer_deposit_in(&bad_schema.encode()?).is_err());

    let mut bad_type = DepositDraft::cash(10_000);
    bad_type.event_type = "debt_settlement";
    assert!(parse_customer_deposit_in(&bad_type.encode()?).is_err());

    let valid_spec = CustomerDepositIn {
        customer_id: id(0x11),
        location_id: id(0x22),
        amount_minor: 10_000,
        method: CustomerPaymentMethod::Cash,
        note: String::new(),
    };
    assert!(encode_customer_deposit_in([0; UUID_LEN], &valid_spec, id(0x01), id(0x02)).is_err());
    assert!(encode_customer_deposit_in(id(0xAA), &valid_spec, [0; UUID_LEN], id(0x02)).is_err());
    assert!(encode_customer_deposit_in(id(0xAA), &valid_spec, id(0x01), id(0x01)).is_err());
    Ok(())
}

#[test]
fn rejects_journal_mismatches() -> Result<(), DomainError> {
    let mut wrong_debit = DepositDraft::cash(10_000);
    wrong_debit.entries = Some(vec![
        EntryDraft {
            tag: 0x01,
            account_code: ACCOUNT_BANK_TRANSFER,
            direction: "DEBIT",
            amount_minor: 10_000,
        },
        EntryDraft {
            tag: 0x02,
            account_code: ACCOUNT_CUSTOMER_ADVANCE_LIABILITY,
            direction: "CREDIT",
            amount_minor: 10_000,
        },
    ]);
    assert!(parse_and_validate_customer_deposit_in_with_journal(&wrong_debit.encode()?).is_err());

    let mut wrong_credit = DepositDraft::cash(10_000);
    wrong_credit.entries = Some(vec![
        EntryDraft {
            tag: 0x01,
            account_code: ACCOUNT_CASH_DRAWER,
            direction: "DEBIT",
            amount_minor: 10_000,
        },
        EntryDraft {
            tag: 0x02,
            account_code: ACCOUNT_AR_RECEIVABLE,
            direction: "CREDIT",
            amount_minor: 10_000,
        },
    ]);
    assert!(parse_and_validate_customer_deposit_in_with_journal(&wrong_credit.encode()?).is_err());

    let mut swapped_sides = DepositDraft::cash(10_000);
    swapped_sides.entries = Some(vec![
        EntryDraft {
            tag: 0x01,
            account_code: ACCOUNT_CASH_DRAWER,
            direction: "CREDIT",
            amount_minor: 10_000,
        },
        EntryDraft {
            tag: 0x02,
            account_code: ACCOUNT_CUSTOMER_ADVANCE_LIABILITY,
            direction: "DEBIT",
            amount_minor: 10_000,
        },
    ]);
    assert!(parse_and_validate_customer_deposit_in_with_journal(&swapped_sides.encode()?).is_err());

    let mut wrong_amount = DepositDraft::cash(10_000);
    wrong_amount.entries = Some(vec![
        EntryDraft {
            tag: 0x01,
            account_code: ACCOUNT_CASH_DRAWER,
            direction: "DEBIT",
            amount_minor: 9_000,
        },
        EntryDraft {
            tag: 0x02,
            account_code: ACCOUNT_CUSTOMER_ADVANCE_LIABILITY,
            direction: "CREDIT",
            amount_minor: 9_000,
        },
    ]);
    assert!(parse_and_validate_customer_deposit_in_with_journal(&wrong_amount.encode()?).is_err());

    let mut extra_row = DepositDraft::cash(10_000);
    extra_row.entries = Some(vec![
        EntryDraft {
            tag: 0x01,
            account_code: ACCOUNT_CASH_DRAWER,
            direction: "DEBIT",
            amount_minor: 5_000,
        },
        EntryDraft {
            tag: 0x02,
            account_code: ACCOUNT_BANK_QRIS,
            direction: "DEBIT",
            amount_minor: 5_000,
        },
        EntryDraft {
            tag: 0x03,
            account_code: ACCOUNT_CUSTOMER_ADVANCE_LIABILITY,
            direction: "CREDIT",
            amount_minor: 10_000,
        },
    ]);
    assert!(parse_and_validate_customer_deposit_in_with_journal(&extra_row.encode()?).is_err());

    let mut missing_entries = DepositDraft::cash(10_000);
    missing_entries.entries = None;
    assert!(
        parse_and_validate_customer_deposit_in_with_journal(&missing_entries.encode()?).is_err()
    );
    Ok(())
}
