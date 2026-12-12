//! Contract tests for `customer_credit_policy_upsert` (Fase 12B-3, irisan 3F-alpha).

use atago_core::ar_credit_common::{CreditStatus, MAX_PRICE_TIER_CODE_BYTES};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{MAX_AMOUNT_MINOR, MAX_RATE_BPS, UUID_LEN};
use atago_core::customer_credit_policy_upsert::{
    encode_customer_credit_policy_upsert, parse_customer_credit_policy_upsert,
    register_customer_credit_policy_upsert_type, validate_customer_credit_policy_upsert,
    CustomerCreditPolicyUpsert, EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT,
};
use atago_core::error::DomainError;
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

struct PolicyDraft<'a> {
    schema: u64,
    event_type: &'a str,
    actor_id: [u8; UUID_LEN],
    customer_id: [u8; UUID_LEN],
    price_tier_code: &'a str,
    credit_limit_minor: u64,
    warning_threshold_bps: u64,
    max_container_loan_scaled: u64,
    credit_status: &'a str,
    include_step_up: bool,
    step_up_reason: &'a str,
    threshold_value: u64,
    observed_value: u64,
    include_entries: bool,
    extra_ar_key: Option<(&'a str, CborValue<'a>)>,
    extra_ext_key: Option<(&'a str, CborValue<'a>)>,
    extra_body_key: Option<(&'a str, CborValue<'a>)>,
}

impl<'a> PolicyDraft<'a> {
    fn active(limit: u64) -> Self {
        Self {
            schema: 1,
            event_type: EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT,
            actor_id: id(0xAA),
            customer_id: id(0x11),
            price_tier_code: "WARUNG",
            credit_limit_minor: limit,
            warning_threshold_bps: 8_000,
            max_container_loan_scaled: 20_000,
            credit_status: "ACTIVE",
            include_step_up: true,
            step_up_reason: "CUSTOMER_POLICY",
            threshold_value: 0,
            observed_value: limit,
            include_entries: false,
            extra_ar_key: None,
            extra_ext_key: None,
            extra_body_key: None,
        }
    }

    fn encode(&self) -> Result<Vec<u8>, DomainError> {
        let mut ar_entries = vec![
            (
                "credit_limit_minor",
                CborValue::Uint(self.credit_limit_minor),
            ),
            ("credit_status", CborValue::Text(self.credit_status)),
            ("customer_id", CborValue::Bytes(&self.customer_id)),
            (
                "max_container_loan_scaled",
                CborValue::Uint(self.max_container_loan_scaled),
            ),
            ("price_tier_code", CborValue::Text(self.price_tier_code)),
            (
                "warning_threshold_bps",
                CborValue::Uint(self.warning_threshold_bps),
            ),
        ];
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
        if let Some((k, v)) = &self.extra_ext_key {
            ext_entries.push((*k, v.clone()));
        }

        let e1 = id(0x01);
        let e2 = id(0x02);
        let mut body_entries = vec![
            ("actor_id", CborValue::Bytes(&self.actor_id)),
            ("ext", cbor_map(ext_entries)),
        ];
        if self.include_entries {
            body_entries.push((
                "entries",
                cbor_map_list(vec![
                    vec![
                        ("account_code", CborValue::Text("CASH_DRAWER")),
                        ("amount_minor", CborValue::Uint(100)),
                        ("direction", CborValue::Text("DEBIT")),
                        ("entry_id", CborValue::Bytes(&e1)),
                    ],
                    vec![
                        (
                            "account_code",
                            CborValue::Text("CUSTOMER_ADVANCE_LIABILITY"),
                        ),
                        ("amount_minor", CborValue::Uint(100)),
                        ("direction", CborValue::Text("CREDIT")),
                        ("entry_id", CborValue::Bytes(&e2)),
                    ],
                ]),
            ));
        }
        if let Some((k, v)) = &self.extra_body_key {
            body_entries.push((*k, v.clone()));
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
fn registers_customer_credit_policy_upsert_with_contract_policies() -> Result<(), DomainError> {
    let mut single = TypeRegistry::new();
    register_customer_credit_policy_upsert_type(&mut single)?;
    assert!(single.requires_step_up(EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT));
    assert_eq!(
        single.time_policy(EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT),
        TimePolicy::StrictLww
    );
    assert_eq!(
        single.journal_policy(EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT),
        JournalPolicy::Forbidden
    );

    let mut reg_3f = TypeRegistry::new();
    register_3f_types(&mut reg_3f)?;
    assert!(reg_3f.requires_step_up(EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT));
    assert_eq!(
        reg_3f.time_policy(EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT),
        TimePolicy::StrictLww
    );
    assert_eq!(
        reg_3f.journal_policy(EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT),
        JournalPolicy::Forbidden
    );
    Ok(())
}

#[test]
fn round_trips_active_and_blocked_policies_including_boundary_values() -> Result<(), DomainError> {
    let zero_limit = CustomerCreditPolicyUpsert {
        customer_id: id(0x11),
        price_tier_code: String::from("UMUM"),
        credit_limit_minor: 0,
        warning_threshold_bps: 0,
        max_container_loan_scaled: 0,
        credit_status: CreditStatus::Active,
    };
    validate_customer_credit_policy_upsert(&zero_limit)?;
    let encoded_zero = encode_customer_credit_policy_upsert(id(0xAA), &zero_limit)?;
    let parsed_zero = parse_customer_credit_policy_upsert(&encoded_zero)?;
    assert_eq!(parsed_zero, zero_limit);

    let custom_tier_32 = "TIER_CUSTOM_GROSIR_VIP_32_BYTES1";
    assert_eq!(custom_tier_32.len(), MAX_PRICE_TIER_CODE_BYTES);
    let max_blocked = CustomerCreditPolicyUpsert {
        customer_id: id(0x22),
        price_tier_code: String::from(custom_tier_32),
        credit_limit_minor: MAX_AMOUNT_MINOR,
        warning_threshold_bps: MAX_RATE_BPS,
        max_container_loan_scaled: MAX_AMOUNT_MINOR,
        credit_status: CreditStatus::Blocked,
    };
    validate_customer_credit_policy_upsert(&max_blocked)?;
    let encoded_max = encode_customer_credit_policy_upsert(id(0xBB), &max_blocked)?;
    let parsed_max = parse_customer_credit_policy_upsert(&encoded_max)?;
    assert_eq!(parsed_max, max_blocked);
    Ok(())
}

#[test]
fn rejects_invalid_policy_fields_and_bounds() -> Result<(), DomainError> {
    let mut nil_customer = PolicyDraft::active(500_000);
    nil_customer.customer_id = [0; UUID_LEN];
    assert!(parse_customer_credit_policy_upsert(&nil_customer.encode()?).is_err());

    let mut nil_actor = PolicyDraft::active(500_000);
    nil_actor.actor_id = [0; UUID_LEN];
    assert!(parse_customer_credit_policy_upsert(&nil_actor.encode()?).is_err());

    let mut empty_tier = PolicyDraft::active(500_000);
    empty_tier.price_tier_code = "";
    assert!(parse_customer_credit_policy_upsert(&empty_tier.encode()?).is_err());

    let mut blank_tier = PolicyDraft::active(500_000);
    blank_tier.price_tier_code = "   ";
    assert!(parse_customer_credit_policy_upsert(&blank_tier.encode()?).is_err());

    let long_tier = "T".repeat(MAX_PRICE_TIER_CODE_BYTES + 1);
    let mut too_long = PolicyDraft::active(500_000);
    too_long.price_tier_code = &long_tier;
    assert!(parse_customer_credit_policy_upsert(&too_long.encode()?).is_err());

    let mut ctrl_tier = PolicyDraft::active(500_000);
    ctrl_tier.price_tier_code = "UMUM\n";
    assert!(parse_customer_credit_policy_upsert(&ctrl_tier.encode()?).is_err());

    let mut over_bps = PolicyDraft::active(500_000);
    over_bps.warning_threshold_bps = MAX_RATE_BPS + 1;
    assert!(parse_customer_credit_policy_upsert(&over_bps.encode()?).is_err());

    let mut over_limit = PolicyDraft::active(MAX_AMOUNT_MINOR + 1);
    over_limit.observed_value = MAX_AMOUNT_MINOR + 1;
    assert!(parse_customer_credit_policy_upsert(&over_limit.encode()?).is_err());

    let mut over_container = PolicyDraft::active(500_000);
    over_container.max_container_loan_scaled = MAX_AMOUNT_MINOR + 1;
    assert!(parse_customer_credit_policy_upsert(&over_container.encode()?).is_err());

    for bad_status in ["SUSPENDED", "active", "blocked", ""] {
        let mut draft = PolicyDraft::active(500_000);
        draft.credit_status = bad_status;
        assert!(parse_customer_credit_policy_upsert(&draft.encode()?).is_err());
    }

    let valid_spec = CustomerCreditPolicyUpsert {
        customer_id: id(0x11),
        price_tier_code: String::from("UMUM"),
        credit_limit_minor: 100_000,
        warning_threshold_bps: 8_000,
        max_container_loan_scaled: 0,
        credit_status: CreditStatus::Active,
    };
    assert!(encode_customer_credit_policy_upsert([0; UUID_LEN], &valid_spec).is_err());
    Ok(())
}

#[test]
fn rejects_entries_step_up_and_closed_key_violations() -> Result<(), DomainError> {
    let mut with_entries = PolicyDraft::active(500_000);
    with_entries.include_entries = true;
    assert!(parse_customer_credit_policy_upsert(&with_entries.encode()?).is_err());

    let mut missing_step_up = PolicyDraft::active(500_000);
    missing_step_up.include_step_up = false;
    assert!(parse_customer_credit_policy_upsert(&missing_step_up.encode()?).is_err());

    let mut wrong_reason = PolicyDraft::active(500_000);
    wrong_reason.step_up_reason = "AP_SETTLEMENT";
    assert!(parse_customer_credit_policy_upsert(&wrong_reason.encode()?).is_err());

    let mut nonzero_threshold = PolicyDraft::active(500_000);
    nonzero_threshold.threshold_value = 1;
    assert!(parse_customer_credit_policy_upsert(&nonzero_threshold.encode()?).is_err());

    let mut mismatch_observed = PolicyDraft::active(500_000);
    mismatch_observed.observed_value = 499_999;
    assert!(parse_customer_credit_policy_upsert(&mismatch_observed.encode()?).is_err());

    let mut pii_key = PolicyDraft::active(500_000);
    pii_key.extra_ar_key = Some(("customer_name", CborValue::Text("Budi")));
    assert!(parse_customer_credit_policy_upsert(&pii_key.encode()?).is_err());

    let mut extra_ext = PolicyDraft::active(500_000);
    extra_ext.extra_ext_key = Some(("inventory", CborValue::Map(vec![])));
    assert!(parse_customer_credit_policy_upsert(&extra_ext.encode()?).is_err());

    let mut extra_body = PolicyDraft::active(500_000);
    extra_body.extra_body_key = Some(("extra", CborValue::Uint(1)));
    assert!(parse_customer_credit_policy_upsert(&extra_body.encode()?).is_err());

    let mut bad_schema = PolicyDraft::active(500_000);
    bad_schema.schema = 2;
    assert!(parse_customer_credit_policy_upsert(&bad_schema.encode()?).is_err());

    let mut bad_type = PolicyDraft::active(500_000);
    bad_type.event_type = "customer_deposit_in";
    assert!(parse_customer_credit_policy_upsert(&bad_type.encode()?).is_err());
    Ok(())
}
