//! Customer credit policy upsert contract (`customer_credit_policy_upsert`,
//! RFC 12B-0 v5, chapters 5.1, 9, and 10.6; ADR-0166 D9a, D10).

use crate::ar_credit_common::{
    encode_ar_credit_payload, open_ar_credit_ext, validate_u63, CreditStatus, KEY_CUSTOMER_ID,
    MAX_PRICE_TIER_CODE_BYTES,
};
use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::{INVENTORY_SCHEMA_VERSION, MAX_RATE_BPS, UUID_LEN};
use crate::error::DomainError;
use crate::ext_common::{read_bytes16, read_choice, read_text, read_u63, require_closed_keys};
use crate::ext_step_up::{
    parse_required_step_up_with_reason, to_step_up_cbor, StepUpEvidence, StepUpReasonCode,
};
use crate::ids::ActorId;
use crate::shift_cash_common::{validate_non_nil_id, validate_required_text};
use crate::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};

pub const EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT: &str = "customer_credit_policy_upsert";

const KEY_PRICE_TIER_CODE: &str = "price_tier_code";
const KEY_CREDIT_LIMIT_MINOR: &str = "credit_limit_minor";
const KEY_WARNING_THRESHOLD_BPS: &str = "warning_threshold_bps";
const KEY_MAX_CONTAINER_LOAN_SCALED: &str = "max_container_loan_scaled";
const KEY_CREDIT_STATUS: &str = "credit_status";

const ALLOWED_KEYS: [&str; 6] = [
    KEY_CREDIT_LIMIT_MINOR,
    KEY_CREDIT_STATUS,
    KEY_CUSTOMER_ID,
    KEY_MAX_CONTAINER_LOAN_SCALED,
    KEY_PRICE_TIER_CODE,
    KEY_WARNING_THRESHOLD_BPS,
];

/// Domain payload of `customer_credit_policy_upsert` (no PII, pseudonymous `customer_id`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomerCreditPolicyUpsert {
    pub customer_id: [u8; UUID_LEN],
    pub price_tier_code: String,
    pub credit_limit_minor: u64,
    pub warning_threshold_bps: u64,
    pub max_container_loan_scaled: u64,
    pub credit_status: CreditStatus,
}

/// Validates domain fields and bounds for `customer_credit_policy_upsert`.
pub fn validate_customer_credit_policy_upsert(
    spec: &CustomerCreditPolicyUpsert,
) -> Result<(), DomainError> {
    validate_non_nil_id(&spec.customer_id)?;
    validate_required_text(&spec.price_tier_code, MAX_PRICE_TIER_CODE_BYTES)?;
    validate_u63(spec.credit_limit_minor)?;
    if spec.warning_threshold_bps > MAX_RATE_BPS {
        return Err(DomainError::InvalidPosPayload);
    }
    validate_u63(spec.max_container_loan_scaled)
}

/// Registers `customer_credit_policy_upsert` (`StrictLww`, `Forbidden` journal, `Required` step-up).
pub fn register_customer_credit_policy_upsert_type(
    registry: &mut TypeRegistry,
) -> Result<(), DomainError> {
    registry.register_with_all_policies(
        EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT,
        &[INVENTORY_SCHEMA_VERSION],
        StepUpPolicy::Required,
        TimePolicy::StrictLww,
        JournalPolicy::Forbidden,
    )
}

/// Encodes a deterministic CBOR payload for `customer_credit_policy_upsert`.
pub fn encode_customer_credit_policy_upsert(
    actor_id: [u8; UUID_LEN],
    spec: &CustomerCreditPolicyUpsert,
) -> Result<Vec<u8>, DomainError> {
    validate_customer_credit_policy_upsert(spec)?;
    let ar_credit = CborValue::Map(vec![
        (
            KEY_CREDIT_LIMIT_MINOR,
            CborValue::Uint(spec.credit_limit_minor),
        ),
        (
            KEY_CREDIT_STATUS,
            CborValue::Text(spec.credit_status.as_code()),
        ),
        (KEY_CUSTOMER_ID, CborValue::Bytes(&spec.customer_id)),
        (
            KEY_MAX_CONTAINER_LOAN_SCALED,
            CborValue::Uint(spec.max_container_loan_scaled),
        ),
        (KEY_PRICE_TIER_CODE, CborValue::Text(&spec.price_tier_code)),
        (
            KEY_WARNING_THRESHOLD_BPS,
            CborValue::Uint(spec.warning_threshold_bps),
        ),
    ]);
    let step_up = StepUpEvidence {
        reason_code: StepUpReasonCode::CustomerPolicy,
        threshold_value: 0,
        observed_value: spec.credit_limit_minor,
    };
    encode_ar_credit_payload(
        EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT,
        &ActorId::from_bytes(actor_id),
        ar_credit,
        Some(to_step_up_cbor(&step_up)?),
        None,
    )
}

/// Decodes and validates a `customer_credit_policy_upsert` CBOR payload.
pub fn parse_customer_credit_policy_upsert(
    payload_bytes: &[u8],
) -> Result<CustomerCreditPolicyUpsert, DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_ar_credit_ext(&root, EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT, true, false)?;
    require_closed_keys(view.ar_credit, &ALLOWED_KEYS)?;
    let raw_status = read_choice(view.ar_credit, KEY_CREDIT_STATUS, &CreditStatus::ALLOWED)?;
    let spec = CustomerCreditPolicyUpsert {
        customer_id: read_bytes16(view.ar_credit, KEY_CUSTOMER_ID)?,
        price_tier_code: read_text(
            view.ar_credit,
            KEY_PRICE_TIER_CODE,
            MAX_PRICE_TIER_CODE_BYTES,
        )?
        .to_owned(),
        credit_limit_minor: read_u63(view.ar_credit, KEY_CREDIT_LIMIT_MINOR)?,
        warning_threshold_bps: read_u63(view.ar_credit, KEY_WARNING_THRESHOLD_BPS)?,
        max_container_loan_scaled: read_u63(view.ar_credit, KEY_MAX_CONTAINER_LOAN_SCALED)?,
        credit_status: CreditStatus::parse_code(raw_status)?,
    };
    validate_customer_credit_policy_upsert(&spec)?;
    let step_up = parse_required_step_up_with_reason(view.ext, StepUpReasonCode::CustomerPolicy)?;
    if step_up.threshold_value != 0 || step_up.observed_value != spec.credit_limit_minor {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(spec)
}
