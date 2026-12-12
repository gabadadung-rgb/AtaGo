//! Contract tests for `ar_ap_adjustment` (Fase 12B-3, irisan 3F-beta).

use atago_core::ar_ap_adjustment::{
    encode_ar_ap_adjustment, parse_and_validate_ar_ap_adjustment_with_journal,
    parse_ar_ap_adjustment, register_ar_ap_adjustment_type, validate_ar_ap_adjustment,
    AdjustmentPartyType, AdjustmentReasonCode, ArApAdjustment, EVENT_TYPE_AR_AP_ADJUSTMENT,
};
use atago_core::ar_credit_common::{
    ACCOUNT_AP_CONSIGNMENT, ACCOUNT_AP_SUPPLIER, ACCOUNT_BAD_DEBT_EXPENSE, ACCOUNT_OTHER_INCOME,
    MAX_AR_NOTE_BYTES,
};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{MAX_AMOUNT_MINOR, UUID_LEN};
use atago_core::error::DomainError;
use atago_core::journal_rows::JournalSide;
use atago_core::sale_journal_match::ACCOUNT_AR_RECEIVABLE;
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

struct AdjDraft<'a> {
    schema: u64,
    event_type: &'a str,
    actor_id: [u8; UUID_LEN],
    adjustment_id: [u8; UUID_LEN],
    location_id: [u8; UUID_LEN],
    party_type: &'a str,
    party_id: [u8; UUID_LEN],
    reason_code: &'a str,
    amount_minor: u64,
    note: Option<&'a str>,
    include_step_up: bool,
    step_up_reason: &'a str,
    threshold_value: u64,
    observed_value: u64,
    entries: Option<Vec<EntryDraft<'a>>>,
    extra_ar_key: Option<(&'a str, CborValue<'a>)>,
}

impl<'a> AdjDraft<'a> {
    fn bad_debt(amount_minor: u64) -> Self {
        Self {
            schema: 1,
            event_type: EVENT_TYPE_AR_AP_ADJUSTMENT,
            actor_id: id(0xAA),
            adjustment_id: id(0x11),
            location_id: id(0x22),
            party_type: "CUSTOMER_AR",
            party_id: id(0x33),
            reason_code: "BAD_DEBT_WRITE_OFF",
            amount_minor,
            note: Some("Piutang tak tertagih disetujui pemilik"),
            include_step_up: true,
            step_up_reason: "AR_AP_ADJUSTMENT",
            threshold_value: 0,
            observed_value: amount_minor,
            entries: Some(vec![
                EntryDraft {
                    tag: 0x01,
                    account_code: ACCOUNT_BAD_DEBT_EXPENSE,
                    direction: "DEBIT",
                    amount_minor,
                },
                EntryDraft {
                    tag: 0x02,
                    account_code: ACCOUNT_AR_RECEIVABLE,
                    direction: "CREDIT",
                    amount_minor,
                },
            ]),
            extra_ar_key: None,
        }
    }

    fn encode(&self) -> Result<Vec<u8>, DomainError> {
        let mut ar_entries = vec![
            ("adjustment_id", CborValue::Bytes(&self.adjustment_id)),
            ("amount_minor", CborValue::Uint(self.amount_minor)),
            ("location_id", CborValue::Bytes(&self.location_id)),
            ("party_id", CborValue::Bytes(&self.party_id)),
            ("party_type", CborValue::Text(self.party_type)),
            ("reason_code", CborValue::Text(self.reason_code)),
        ];
        if let Some(note) = self.note {
            ar_entries.push(("note", CborValue::Text(note)));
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
fn registers_ar_ap_adjustment_with_contract_policies() -> Result<(), DomainError> {
    let mut single = TypeRegistry::new();
    register_ar_ap_adjustment_type(&mut single)?;
    assert!(single.requires_step_up(EVENT_TYPE_AR_AP_ADJUSTMENT));
    assert_eq!(
        single.time_policy(EVENT_TYPE_AR_AP_ADJUSTMENT),
        TimePolicy::OfflinePos
    );
    assert_eq!(
        single.journal_policy(EVENT_TYPE_AR_AP_ADJUSTMENT),
        JournalPolicy::Required
    );

    let mut reg_3f = TypeRegistry::new();
    register_3f_types(&mut reg_3f)?;
    assert!(reg_3f.requires_step_up(EVENT_TYPE_AR_AP_ADJUSTMENT));
    assert_eq!(
        reg_3f.journal_policy(EVENT_TYPE_AR_AP_ADJUSTMENT),
        JournalPolicy::Required
    );
    Ok(())
}

#[test]
fn round_trips_all_three_valid_party_reason_mappings() -> Result<(), DomainError> {
    let cases = [
        (
            AdjustmentPartyType::CustomerAr,
            AdjustmentReasonCode::BadDebtWriteOff,
            ACCOUNT_BAD_DEBT_EXPENSE,
            ACCOUNT_AR_RECEIVABLE,
            "Penghapusan piutang macet",
        ),
        (
            AdjustmentPartyType::CustomerAr,
            AdjustmentReasonCode::SettlementRoundingWaiver,
            ACCOUNT_BAD_DEBT_EXPENSE,
            ACCOUNT_AR_RECEIVABLE,
            "Pembulatan pelunasan 500 rupiah",
        ),
        (
            AdjustmentPartyType::SupplierAp,
            AdjustmentReasonCode::SupplierRebate,
            ACCOUNT_AP_SUPPLIER,
            ACCOUNT_OTHER_INCOME,
            "Rabat target pembelian bulanan",
        ),
    ];

    for (party_type, reason_code, expected_debit, expected_credit, note_text) in cases {
        let spec = ArApAdjustment {
            adjustment_id: id(0x11),
            location_id: id(0x22),
            party_type,
            party_id: id(0x33),
            reason_code,
            amount_minor: 25_000,
            note: String::from(note_text),
        };
        validate_ar_ap_adjustment(&spec)?;
        let bytes = encode_ar_ap_adjustment(id(0xAA), &spec, id(0x01), id(0x02))?;
        let (parsed, rows) = parse_and_validate_ar_ap_adjustment_with_journal(&bytes)?;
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
        assert_eq!(debit.account_code, expected_debit);
        assert_eq!(credit.account_code, expected_credit);
    }
    Ok(())
}

#[test]
fn rejects_cross_party_reason_mismatches_and_required_note_violations() -> Result<(), DomainError> {
    let bad_pairs = [
        (
            AdjustmentPartyType::CustomerAr,
            AdjustmentReasonCode::SupplierRebate,
        ),
        (
            AdjustmentPartyType::SupplierAp,
            AdjustmentReasonCode::BadDebtWriteOff,
        ),
        (
            AdjustmentPartyType::SupplierAp,
            AdjustmentReasonCode::SettlementRoundingWaiver,
        ),
    ];
    for (party_type, reason_code) in bad_pairs {
        let bad = ArApAdjustment {
            adjustment_id: id(0x11),
            location_id: id(0x22),
            party_type,
            party_id: id(0x33),
            reason_code,
            amount_minor: 10_000,
            note: String::from("Catatan sah"),
        };
        assert!(validate_ar_ap_adjustment(&bad).is_err());
        assert!(encode_ar_ap_adjustment(id(0xAA), &bad, id(0x01), id(0x02)).is_err());
    }

    let mut missing_note = AdjDraft::bad_debt(10_000);
    missing_note.note = None;
    assert!(parse_ar_ap_adjustment(&missing_note.encode()?).is_err());

    let mut empty_note = AdjDraft::bad_debt(10_000);
    empty_note.note = Some("");
    assert!(parse_ar_ap_adjustment(&empty_note.encode()?).is_err());

    let mut blank_note = AdjDraft::bad_debt(10_000);
    blank_note.note = Some("   ");
    assert!(parse_ar_ap_adjustment(&blank_note.encode()?).is_err());

    let long_note = "A".repeat(MAX_AR_NOTE_BYTES + 1);
    let mut too_long = AdjDraft::bad_debt(10_000);
    too_long.note = Some(&long_note);
    assert!(parse_ar_ap_adjustment(&too_long.encode()?).is_err());

    let mut ctrl_note = AdjDraft::bad_debt(10_000);
    ctrl_note.note = Some("Hapus\npiutang");
    assert!(parse_ar_ap_adjustment(&ctrl_note.encode()?).is_err());

    let mut nil_party = AdjDraft::bad_debt(10_000);
    nil_party.party_id = [0; UUID_LEN];
    assert!(parse_ar_ap_adjustment(&nil_party.encode()?).is_err());

    let mut zero_amount = AdjDraft::bad_debt(0);
    zero_amount.amount_minor = 0;
    assert!(parse_ar_ap_adjustment(&zero_amount.encode()?).is_err());

    let mut over_amount = AdjDraft::bad_debt(MAX_AMOUNT_MINOR + 1);
    over_amount.observed_value = MAX_AMOUNT_MINOR + 1;
    assert!(parse_ar_ap_adjustment(&over_amount.encode()?).is_err());

    let mut missing_step_up = AdjDraft::bad_debt(10_000);
    missing_step_up.include_step_up = false;
    assert!(parse_ar_ap_adjustment(&missing_step_up.encode()?).is_err());

    let mut wrong_reason = AdjDraft::bad_debt(10_000);
    wrong_reason.step_up_reason = "AP_SETTLEMENT";
    assert!(parse_ar_ap_adjustment(&wrong_reason.encode()?).is_err());

    let mut supplier_consignment_journal = AdjDraft::bad_debt(10_000);
    supplier_consignment_journal.party_type = "SUPPLIER_AP";
    supplier_consignment_journal.reason_code = "SUPPLIER_REBATE";
    supplier_consignment_journal.entries = Some(vec![
        EntryDraft {
            tag: 0x01,
            account_code: ACCOUNT_AP_CONSIGNMENT,
            direction: "DEBIT",
            amount_minor: 10_000,
        },
        EntryDraft {
            tag: 0x02,
            account_code: ACCOUNT_OTHER_INCOME,
            direction: "CREDIT",
            amount_minor: 10_000,
        },
    ]);
    assert!(parse_and_validate_ar_ap_adjustment_with_journal(
        &supplier_consignment_journal.encode()?
    )
    .is_err());

    let mut pii_key = AdjDraft::bad_debt(10_000);
    pii_key.extra_ar_key = Some(("party_name", CborValue::Text("Toko X")));
    assert!(parse_ar_ap_adjustment(&pii_key.encode()?).is_err());
    Ok(())
}
