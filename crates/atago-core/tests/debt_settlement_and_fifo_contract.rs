//! Contract tests for `debt_settlement` and deterministic FIFO/SPECIFIC AR allocation
//! (`SPEC-12B3-010`, Fase 12B-3, irisan 3F-beta).

use atago_core::ar_allocation::{
    plan_fifo_allocation, plan_specific_allocation, ArInvoiceStatus, OpenArInvoice,
    SpecificInvoiceAllocation,
};
use atago_core::ar_credit_common::{CustomerPaymentMethod, MAX_SETTLEMENT_INVOICES};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{MAX_AMOUNT_MINOR, UUID_LEN};
use atago_core::debt_settlement::{
    encode_debt_settlement, parse_and_validate_debt_settlement_with_journal, parse_debt_settlement,
    register_debt_settlement_type, validate_debt_settlement, AllocationMode, DebtSettlement,
    DebtSettlementJournalSplit, EVENT_TYPE_DEBT_SETTLEMENT,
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

fn id_with_last(prefix: u8, last: u8) -> [u8; UUID_LEN] {
    let mut out = [prefix; UUID_LEN];
    if let Some(slot) = out.last_mut() {
        *slot = last;
    }
    out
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

struct DebtDraft<'a> {
    schema: u64,
    event_type: &'a str,
    actor_id: [u8; UUID_LEN],
    customer_id: [u8; UUID_LEN],
    location_id: [u8; UUID_LEN],
    allocation_mode: &'a str,
    allow_advance_credit: u64,
    paid_minor: u64,
    method_code: &'a str,
    specific_invoices: Option<Vec<([u8; UUID_LEN], u64)>>,
    entries: Option<Vec<EntryDraft<'a>>>,
    extra_ar_key: Option<(&'a str, CborValue<'a>)>,
    extra_ext_key: Option<(&'a str, CborValue<'a>)>,
}

impl<'a> DebtDraft<'a> {
    fn fifo_cash(paid_minor: u64) -> Self {
        Self {
            schema: 1,
            event_type: EVENT_TYPE_DEBT_SETTLEMENT,
            actor_id: id(0xAA),
            customer_id: id(0x11),
            location_id: id(0x22),
            allocation_mode: "FIFO_OLDEST_FIRST",
            allow_advance_credit: 0,
            paid_minor,
            method_code: "CASH",
            specific_invoices: None,
            entries: Some(vec![
                EntryDraft {
                    tag: 0x01,
                    account_code: ACCOUNT_CASH_DRAWER,
                    direction: "DEBIT",
                    amount_minor: paid_minor,
                },
                EntryDraft {
                    tag: 0x02,
                    account_code: ACCOUNT_AR_RECEIVABLE,
                    direction: "CREDIT",
                    amount_minor: paid_minor,
                },
            ]),
            extra_ar_key: None,
            extra_ext_key: None,
        }
    }

    fn encode(&self) -> Result<Vec<u8>, DomainError> {
        let mut ar_entries = vec![
            ("allocation_mode", CborValue::Text(self.allocation_mode)),
            (
                "allow_advance_credit",
                CborValue::Uint(self.allow_advance_credit),
            ),
            ("customer_id", CborValue::Bytes(&self.customer_id)),
            ("location_id", CborValue::Bytes(&self.location_id)),
            ("method_code", CborValue::Text(self.method_code)),
            ("paid_minor", CborValue::Uint(self.paid_minor)),
        ];
        if let Some(specs) = &self.specific_invoices {
            let rows: Vec<Vec<(&str, CborValue<'_>)>> = specs
                .iter()
                .map(|(sale_id, amt)| {
                    vec![
                        ("allocated_minor", CborValue::Uint(*amt)),
                        ("sale_event_id", CborValue::Bytes(sale_id)),
                    ]
                })
                .collect();
            ar_entries.push(("specific_invoices", cbor_map_list(rows)));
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
fn registers_debt_settlement_and_all_five_3f_types_with_contract_policies(
) -> Result<(), DomainError> {
    let mut single = TypeRegistry::new();
    register_debt_settlement_type(&mut single)?;
    assert!(!single.requires_step_up(EVENT_TYPE_DEBT_SETTLEMENT));
    assert_eq!(
        single.time_policy(EVENT_TYPE_DEBT_SETTLEMENT),
        TimePolicy::OfflinePos
    );
    assert_eq!(
        single.journal_policy(EVENT_TYPE_DEBT_SETTLEMENT),
        JournalPolicy::Required
    );

    let mut reg_3f = TypeRegistry::new();
    register_3f_types(&mut reg_3f)?;
    assert!(!reg_3f.requires_step_up(EVENT_TYPE_DEBT_SETTLEMENT));
    assert_eq!(
        reg_3f.journal_policy(EVENT_TYPE_DEBT_SETTLEMENT),
        JournalPolicy::Required
    );
    Ok(())
}

#[test]
fn round_trips_fifo_and_specific_with_and_without_advance_credit() -> Result<(), DomainError> {
    let methods = [
        (CustomerPaymentMethod::Cash, ACCOUNT_CASH_DRAWER),
        (CustomerPaymentMethod::BankQris, ACCOUNT_BANK_QRIS),
        (CustomerPaymentMethod::BankTransfer, ACCOUNT_BANK_TRANSFER),
    ];
    for (method, expected_debit) in methods {
        let fifo_spec = DebtSettlement {
            customer_id: id(0x11),
            location_id: id(0x22),
            allocation_mode: AllocationMode::FifoOldestFirst,
            allow_advance_credit: false,
            paid_minor: 100_000,
            method,
            specific_invoices: Vec::new(),
        };
        validate_debt_settlement(&fifo_spec)?;
        let split = DebtSettlementJournalSplit {
            ar_minor: 100_000,
            advance_minor: 0,
        };
        let bytes = encode_debt_settlement(id(0xAA), &fifo_spec, split, id(0x01), id(0x02), None)?;
        let (parsed, parsed_split, rows) = parse_and_validate_debt_settlement_with_journal(&bytes)?;
        assert_eq!(parsed, fifo_spec);
        assert_eq!(parsed_split, split);
        assert_eq!(rows.len(), 2);
        let debit = rows
            .iter()
            .find(|r| r.side == JournalSide::Debit)
            .ok_or(DomainError::InvalidPosPayload)?;
        assert_eq!(debit.account_code, expected_debit);
        assert_eq!(debit.amount_minor, 100_000);
    }

    let specific_with_adv = DebtSettlement {
        customer_id: id(0x11),
        location_id: id(0x22),
        allocation_mode: AllocationMode::SpecificInvoices,
        allow_advance_credit: true,
        paid_minor: 150_000,
        method: CustomerPaymentMethod::BankTransfer,
        specific_invoices: vec![
            SpecificInvoiceAllocation {
                sale_event_id: id(0x51),
                allocated_minor: 70_000,
            },
            SpecificInvoiceAllocation {
                sale_event_id: id(0x52),
                allocated_minor: 50_000,
            },
        ],
    };
    let split_adv = DebtSettlementJournalSplit {
        ar_minor: 120_000,
        advance_minor: 30_000,
    };
    let bytes_adv = encode_debt_settlement(
        id(0xAA),
        &specific_with_adv,
        split_adv,
        id(0x01),
        id(0x02),
        Some(id(0x03)),
    )?;
    let (parsed_adv, parsed_split_adv, rows_adv) =
        parse_and_validate_debt_settlement_with_journal(&bytes_adv)?;
    assert_eq!(parsed_adv, specific_with_adv);
    assert_eq!(parsed_split_adv, split_adv);
    assert_eq!(rows_adv.len(), 3);

    let mut fifo_empty_list = DebtDraft::fifo_cash(20_000);
    fifo_empty_list.specific_invoices = Some(Vec::new());
    let parsed_empty = parse_debt_settlement(&fifo_empty_list.encode()?)?;
    assert_eq!(
        parsed_empty.allocation_mode,
        AllocationMode::FifoOldestFirst
    );
    assert!(parsed_empty.specific_invoices.is_empty());
    Ok(())
}

#[test]
fn rejects_invalid_debt_settlement_fields_and_journal_rules() -> Result<(), DomainError> {
    assert_eq!(MAX_SETTLEMENT_INVOICES, 64);

    let mut fifo_with_list = DebtDraft::fifo_cash(50_000);
    fifo_with_list.specific_invoices = Some(vec![(id(0x51), 50_000)]);
    assert!(parse_debt_settlement(&fifo_with_list.encode()?).is_err());

    let mut specific_missing_list = DebtDraft::fifo_cash(50_000);
    specific_missing_list.allocation_mode = "SPECIFIC_INVOICES";
    specific_missing_list.specific_invoices = None;
    assert!(parse_debt_settlement(&specific_missing_list.encode()?).is_err());

    let mut specific_dup_invoice = DebtDraft::fifo_cash(50_000);
    specific_dup_invoice.allocation_mode = "SPECIFIC_INVOICES";
    specific_dup_invoice.specific_invoices = Some(vec![(id(0x51), 25_000), (id(0x51), 25_000)]);
    assert!(parse_debt_settlement(&specific_dup_invoice.encode()?).is_err());

    let mut specific_sum_mismatch = DebtDraft::fifo_cash(50_000);
    specific_sum_mismatch.allocation_mode = "SPECIFIC_INVOICES";
    specific_sum_mismatch.specific_invoices = Some(vec![(id(0x51), 40_000)]);
    assert!(parse_debt_settlement(&specific_sum_mismatch.encode()?).is_err());

    let mut specific_too_many = DebtDraft::fifo_cash(65_000);
    specific_too_many.allocation_mode = "SPECIFIC_INVOICES";
    specific_too_many.specific_invoices = Some(
        (1u8..=65u8)
            .map(|n| (id_with_last(0x70, n), 1_000))
            .collect(),
    );
    assert!(parse_debt_settlement(&specific_too_many.encode()?).is_err());

    let mut advance_without_flag = DebtDraft::fifo_cash(100_000);
    advance_without_flag.allow_advance_credit = 0;
    advance_without_flag.entries = Some(vec![
        EntryDraft {
            tag: 0x01,
            account_code: ACCOUNT_CASH_DRAWER,
            direction: "DEBIT",
            amount_minor: 100_000,
        },
        EntryDraft {
            tag: 0x02,
            account_code: ACCOUNT_AR_RECEIVABLE,
            direction: "CREDIT",
            amount_minor: 80_000,
        },
        EntryDraft {
            tag: 0x03,
            account_code: ACCOUNT_CUSTOMER_ADVANCE_LIABILITY,
            direction: "CREDIT",
            amount_minor: 20_000,
        },
    ]);
    assert!(
        parse_and_validate_debt_settlement_with_journal(&advance_without_flag.encode()?).is_err()
    );

    let mut pure_advance_rejected = DebtDraft::fifo_cash(100_000);
    pure_advance_rejected.allow_advance_credit = 1;
    pure_advance_rejected.entries = Some(vec![
        EntryDraft {
            tag: 0x01,
            account_code: ACCOUNT_CASH_DRAWER,
            direction: "DEBIT",
            amount_minor: 100_000,
        },
        EntryDraft {
            tag: 0x02,
            account_code: ACCOUNT_CUSTOMER_ADVANCE_LIABILITY,
            direction: "CREDIT",
            amount_minor: 100_000,
        },
    ]);
    assert!(
        parse_and_validate_debt_settlement_with_journal(&pure_advance_rejected.encode()?).is_err()
    );

    let mut bad_flag = DebtDraft::fifo_cash(50_000);
    bad_flag.allow_advance_credit = 2;
    assert!(parse_debt_settlement(&bad_flag.encode()?).is_err());

    let mut pii_key = DebtDraft::fifo_cash(50_000);
    pii_key.extra_ar_key = Some(("customer_name", CborValue::Text("Ani")));
    assert!(parse_debt_settlement(&pii_key.encode()?).is_err());

    let mut unexpected_step_up = DebtDraft::fifo_cash(50_000);
    unexpected_step_up.extra_ext_key = Some((
        "step_up",
        cbor_map(vec![
            ("observed_value", CborValue::Uint(50_000)),
            ("reason_code", CborValue::Text("CUSTOMER_POLICY")),
            ("threshold_value", CborValue::Uint(0)),
        ]),
    ));
    assert!(parse_debt_settlement(&unexpected_step_up.encode()?).is_err());
    Ok(())
}

#[test]
fn fifo_allocation_is_deterministic_with_tie_breaker_and_option_a_overpayment(
) -> Result<(), DomainError> {
    let inv_newer = OpenArInvoice {
        sale_event_id: id_with_last(0x10, 0x01),
        occurred_at_us: 2_000,
        remaining_minor: 40_000,
    };
    let inv_tie_high = OpenArInvoice {
        sale_event_id: id_with_last(0x10, 0x20),
        occurred_at_us: 1_000,
        remaining_minor: 30_000,
    };
    let inv_tie_low = OpenArInvoice {
        sale_event_id: id_with_last(0x10, 0x10),
        occurred_at_us: 1_000,
        remaining_minor: 30_000,
    };
    let inv_zero = OpenArInvoice {
        sale_event_id: id_with_last(0x10, 0x05),
        occurred_at_us: 500,
        remaining_minor: 0,
    };

    let order_a = [inv_newer, inv_tie_high, inv_zero, inv_tie_low];
    let order_b = [inv_tie_low, inv_zero, inv_newer, inv_tie_high];

    let plan_a = plan_fifo_allocation(&order_a, 45_000)?;
    let plan_b = plan_fifo_allocation(&order_b, 45_000)?;
    assert_eq!(plan_a, plan_b);
    assert_eq!(plan_a.applied_minor, 45_000);
    assert_eq!(plan_a.unapplied_minor, 0);
    assert!(!plan_a.needs_review);
    assert_eq!(plan_a.allocations.len(), 2);

    let first = plan_a
        .allocations
        .first()
        .ok_or(DomainError::InvalidPosPayload)?;
    let second = plan_a
        .allocations
        .get(1)
        .ok_or(DomainError::InvalidPosPayload)?;
    assert_eq!(first.sale_event_id, inv_tie_low.sale_event_id);
    assert_eq!(first.allocated_minor, 30_000);
    assert_eq!(first.remaining_after_minor, 0);
    assert_eq!(first.invoice_status, ArInvoiceStatus::Paid);
    assert_eq!(second.sale_event_id, inv_tie_high.sale_event_id);
    assert_eq!(second.allocated_minor, 15_000);
    assert_eq!(second.remaining_after_minor, 15_000);
    assert_eq!(second.invoice_status, ArInvoiceStatus::Partial);

    let overpay = plan_fifo_allocation(&order_a, 125_000)?;
    assert_eq!(overpay.applied_minor, 100_000);
    assert_eq!(overpay.unapplied_minor, 25_000);
    assert!(overpay.needs_review);
    assert_eq!(overpay.allocations.len(), 3);

    let ahead_of_invoice = plan_fifo_allocation(&[], 50_000)?;
    assert_eq!(ahead_of_invoice.applied_minor, 0);
    assert_eq!(ahead_of_invoice.unapplied_minor, 50_000);
    assert!(ahead_of_invoice.needs_review);
    assert!(ahead_of_invoice.allocations.is_empty());

    assert!(plan_fifo_allocation(&order_a, 0).is_err());
    assert!(plan_fifo_allocation(&order_a, MAX_AMOUNT_MINOR + 1).is_err());
    let dup = [inv_tie_low, inv_tie_low];
    assert!(plan_fifo_allocation(&dup, 10_000).is_err());
    Ok(())
}

#[test]
fn specific_allocation_handles_exact_partial_missing_and_excess_option_a() -> Result<(), DomainError>
{
    let inv_a = OpenArInvoice {
        sale_event_id: id(0x31),
        occurred_at_us: 1_000,
        remaining_minor: 40_000,
    };
    let inv_b = OpenArInvoice {
        sale_event_id: id(0x32),
        occurred_at_us: 2_000,
        remaining_minor: 30_000,
    };

    let clean = plan_specific_allocation(
        &[inv_a, inv_b],
        &[
            SpecificInvoiceAllocation {
                sale_event_id: id(0x32),
                allocated_minor: 10_000,
            },
            SpecificInvoiceAllocation {
                sale_event_id: id(0x31),
                allocated_minor: 40_000,
            },
        ],
    )?;
    assert!(!clean.needs_review);
    assert_eq!(clean.applied_minor, 50_000);
    assert_eq!(clean.unapplied_minor, 0);
    assert_eq!(clean.allocations.len(), 2);

    let option_a = plan_specific_allocation(
        &[inv_a],
        &[
            SpecificInvoiceAllocation {
                sale_event_id: id(0x31),
                allocated_minor: 55_000,
            },
            SpecificInvoiceAllocation {
                sale_event_id: id(0x99),
                allocated_minor: 20_000,
            },
        ],
    )?;
    assert!(option_a.needs_review);
    assert_eq!(option_a.applied_minor, 40_000);
    assert_eq!(option_a.unapplied_minor, 35_000);
    assert_eq!(option_a.allocations.len(), 1);
    let alloc = option_a
        .allocations
        .first()
        .ok_or(DomainError::InvalidPosPayload)?;
    assert_eq!(alloc.invoice_status, ArInvoiceStatus::Paid);
    assert_eq!(alloc.remaining_after_minor, 0);

    assert!(plan_specific_allocation(&[inv_a], &[]).is_err());
    assert!(plan_specific_allocation(
        &[inv_a],
        &[
            SpecificInvoiceAllocation {
                sale_event_id: id(0x31),
                allocated_minor: 10_000,
            },
            SpecificInvoiceAllocation {
                sale_event_id: id(0x31),
                allocated_minor: 10_000,
            },
        ],
    )
    .is_err());
    Ok(())
}
