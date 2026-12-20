//! Layer-3 wire CBOR dump probe: encodes real payloads via `atago_core`,
//! decodes them with `decode_deterministic`, and recursively checks every
//! CBOR map key against Annex A Table A.1 and the PII denylist.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use atago_core::ar_credit_common::{CreditStatus, CustomerPaymentMethod};
use atago_core::catalog_lww::{encode_catalog_item_upsert_payload, CatalogItemUpsertSpec};
use atago_core::cbor::{decode_deterministic, CborValue};
use atago_core::customer_credit_policy_upsert::{
    encode_customer_credit_policy_upsert, CustomerCreditPolicyUpsert,
};
use atago_core::customer_deposit_in::{encode_customer_deposit_in, CustomerDepositIn};
use atago_core::debt_settlement::{
    encode_debt_settlement, AllocationMode, DebtSettlement, DebtSettlementJournalSplit,
};
use atago_core::ids::{ActorId, ItemId};
use atago_core::ppob_common::{compute_ppob_target_hash, PpobPaymentMethod, PpobProductKind};
use atago_core::ppob_sale::{encode_ppob_sale, PpobSale};
use atago_core::quick_sku_create::{
    encode_quick_sku_create_payload, format_quick_sku_code, QuickSkuCreateSpec,
};

use crate::parser::parse_a1_table;
use crate::scanner::denylist_match;

const ANNEX_A_REL_PATH: &str = "docs/rfc/party-pii-sidechannel-v1-annex-a-inventory.md";

fn id(byte: u8) -> [u8; 16] {
    [byte; 16]
}

fn collect_map_keys(value: &CborValue<'_>, out: &mut BTreeSet<String>) {
    match value {
        CborValue::Map(entries) => {
            for (k, v) in entries {
                out.insert((*k).to_string());
                collect_map_keys(v, out);
            }
        }
        CborValue::MapList(rows) => {
            for row in rows {
                for (k, v) in row {
                    out.insert((*k).to_string());
                    collect_map_keys(v, out);
                }
            }
        }
        CborValue::Uint(_) | CborValue::Text(_) | CborValue::Bytes(_) | CborValue::TextList(_) => {}
    }
}

fn load_a1_wire_keys() -> Result<BTreeSet<String>, String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(ANNEX_A_REL_PATH);
    let md = fs::read_to_string(&path).map_err(|e| format!("failed to read Annex A: {e}"))?;
    let a1 = parse_a1_table(&md)?;
    Ok(a1.into_iter().map(|e| e.wire_key).collect())
}

fn encode_probe_policy() -> Result<Vec<u8>, String> {
    encode_customer_credit_policy_upsert(
        id(0x01),
        &CustomerCreditPolicyUpsert {
            customer_id: id(0x02),
            price_tier_code: "RETAIL".to_string(),
            credit_limit_minor: 500_000,
            warning_threshold_bps: 8_000,
            max_container_loan_scaled: 10_000,
            credit_status: CreditStatus::Active,
        },
    )
    .map_err(|e| format!("encode customer_credit_policy_upsert failed: {e:?}"))
}

fn encode_probe_deposit() -> Result<Vec<u8>, String> {
    encode_customer_deposit_in(
        id(0x01),
        &CustomerDepositIn {
            customer_id: id(0x02),
            location_id: id(0x03),
            amount_minor: 100_000,
            method: CustomerPaymentMethod::Cash,
            note: "deposit ref".to_string(),
        },
        id(0x11),
        id(0x12),
    )
    .map_err(|e| format!("encode customer_deposit_in failed: {e:?}"))
}

fn encode_probe_settlement() -> Result<Vec<u8>, String> {
    encode_debt_settlement(
        id(0x01),
        &DebtSettlement {
            customer_id: id(0x02),
            location_id: id(0x03),
            allocation_mode: AllocationMode::FifoOldestFirst,
            allow_advance_credit: false,
            paid_minor: 50_000,
            method: CustomerPaymentMethod::Cash,
            specific_invoices: Vec::new(),
        },
        DebtSettlementJournalSplit {
            ar_minor: 50_000,
            advance_minor: 0,
        },
        id(0x21),
        id(0x22),
        None,
    )
    .map_err(|e| format!("encode debt_settlement failed: {e:?}"))
}

fn encode_probe_ppob() -> Result<Vec<u8>, String> {
    let target_hash = compute_ppob_target_hash(&id(0x09), "PLN20", "080000000000")
        .map_err(|e| format!("compute_ppob_target_hash failed: {e:?}"))?;
    encode_ppob_sale(
        id(0x01),
        &PpobSale {
            location_id: id(0x03),
            intent_id: id(0x31),
            product_code: "PLN20".to_string(),
            product_kind: PpobProductKind::Prepaid,
            target_hash,
            payment_method: PpobPaymentMethod::Cash,
            payment_external_ref: String::new(),
            sell_price_minor: 22_000,
            customer_admin_minor: 2_000,
        },
        id(0x32),
        id(0x33),
    )
    .map_err(|e| format!("encode ppob_sale failed: {e:?}"))
}

fn encode_probe_catalog() -> Result<Vec<u8>, String> {
    encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: ActorId::from_bytes(id(0x01)),
        item_id: ItemId::from_bytes(id(0x41)),
        sku: Some("BRS-5KG".to_string()),
        item_name: Some("Beras Contoh 5 kg".to_string()),
        selling_price_minor: Some(75_000),
        cost_price_minor: Some(68_000),
        payout_minor: None,
        is_active: Some(true),
    })
    .map_err(|e| format!("encode catalog_item_upsert failed: {e:?}"))
}

fn encode_probe_quick_sku() -> Result<Vec<u8>, String> {
    let item_id = ItemId::from_bytes(id(0x51));
    encode_quick_sku_create_payload(&QuickSkuCreateSpec {
        actor_id: ActorId::from_bytes(id(0x01)),
        item_id,
        sku: format_quick_sku_code(&item_id),
        item_name: "Gula Contoh 1 kg".to_string(),
        selling_price_minor: 18_000,
    })
    .map_err(|e| format!("encode quick_sku_create failed: {e:?}"))
}

#[test]
fn dump_probe_real_cbor_payloads_match_annex_a_and_denylist() -> Result<(), String> {
    let a1_keys = load_a1_wire_keys()?;
    let payloads = vec![
        ("customer_credit_policy_upsert", encode_probe_policy()?),
        ("customer_deposit_in", encode_probe_deposit()?),
        ("debt_settlement", encode_probe_settlement()?),
        ("ppob_sale", encode_probe_ppob()?),
        ("catalog_item_upsert", encode_probe_catalog()?),
        ("quick_sku_create", encode_probe_quick_sku()?),
    ];
    let mut violations = Vec::new();
    for (event_name, bytes) in payloads {
        let decoded = decode_deterministic(&bytes)
            .map_err(|e| format!("decode_deterministic failed for {event_name}: {e:?}"))?;
        let mut keys = BTreeSet::new();
        collect_map_keys(&decoded, &mut keys);
        assert!(!keys.is_empty(), "{event_name} decoded zero keys");
        for key in keys {
            if let Some(hit) = denylist_match(&key) {
                violations.push(format!("{event_name}: denylist hit `{hit}` on key `{key}`"));
            }
            if !a1_keys.contains(&key) {
                violations.push(format!("{event_name}: unregistered wire key `{key}`"));
            }
        }
    }
    assert!(
        violations.is_empty(),
        "H2-gamma dump probe violations:\n{}",
        violations.join("\n")
    );
    Ok(())
}
