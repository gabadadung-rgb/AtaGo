//! Deterministic `mock_sim` payment gateway adapter for integration tests and `atago-sim`
//! (RFC 12B-4 §3.2 item 1c; errata E-252, E-255, E-257; ADR-0170).
//!
//! Strictly forbidden under `ServerRuntimeProfile::Production` (fail-closed at construction
//! and on every port call). Uses explicit `now_us` parameters with no hidden wall clock.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard};

use atago_core::constants::MAX_AMOUNT_MINOR;
use atago_core::digital_payment_common::{ClearingChannel, SettlementBankAccount};
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sha::sha256;
use openssl::sign::Signer;
use zeroize::Zeroizing;

use crate::payment_gateway_error::PaymentGatewayError;
use crate::payment_gateway_port::{constant_time_eq, PaymentGatewayPort};
use crate::payment_gateway_types::{
    validate_non_empty_text, validate_non_nil_uuid, validate_profile_for_intent_creation,
    validate_profile_for_status_or_webhook, validate_settlement_detail, GatewayCancelIntentRequest,
    GatewayCancelOutcome, GatewayCreateIntentRequest, GatewayCreateIntentResponse,
    GatewayQueryStatusRequest, GatewaySettlementDetail, GatewayStatusReport, GatewayWebhookEvent,
    GatewayWebhookHeader, GatewayWebhookRequest, PaymentIntentChannel, PaymentIntentStatus,
    ServerRuntimeProfile, WebhookSourceKind, MAX_DELIVERY_KEY_BYTES, MAX_GATEWAY_REF_BYTES,
    MAX_INTENT_TTL_US, MAX_PAYMENT_INSTRUCTION_BYTES, MAX_SUB_ACCOUNT_ID_BYTES,
    MAX_WEBHOOK_CLOCK_SKEW_US, MAX_WEBHOOK_PAYLOAD_BYTES, MIN_INTENT_TTL_US,
    MOCK_SIM_PROVIDER_CODE, MOCK_SIM_SIGNATURE_HEADER, MOCK_SIM_TIMESTAMP_HEADER,
};

const WEBHOOK_MAC_DOMAIN: &[u8] = b"ATAGO_MOCK_SIM_WEBHOOK_V1:";
const WEBHOOK_SECRET_LEN: usize = 32;
const WEBHOOK_HEX_SIGNATURE_LEN: usize = 64;
const VA_PREFIX: &str = "8800";

type IntentKey = (String, String);

#[derive(Debug, Clone)]
struct MockIntentRecord {
    channel: PaymentIntentChannel,
    gross_minor: u64,
    status: PaymentIntentStatus,
    expires_at_us: i64,
    paid_at_us: Option<i64>,
    settlement: Option<GatewaySettlementDetail>,
}

/// Deterministic webhook fixture input for `MockSimPaymentGateway::build_signed_webhook`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockSimWebhookInput {
    pub provider_sub_account_id: String,
    pub external_ref: String,
    pub delivery_key: String,
    pub status: PaymentIntentStatus,
    pub paid_at_us: Option<i64>,
    pub settlement: Option<GatewaySettlementDetail>,
}

/// Deterministic in-memory `mock_sim` gateway adapter (test/simulation profile only).
pub struct MockSimPaymentGateway {
    profile: ServerRuntimeProfile,
    webhook_secret: Zeroizing<[u8; WEBHOOK_SECRET_LEN]>,
    intents: Mutex<BTreeMap<IntentKey, MockIntentRecord>>,
}

impl fmt::Debug for MockSimPaymentGateway {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let intent_count = self.intents.lock().map(|m| m.len()).unwrap_or(0);
        f.debug_struct("MockSimPaymentGateway")
            .field("profile", &self.profile)
            .field("webhook_secret", &"[REDACTED]")
            .field("intent_count", &intent_count)
            .finish()
    }
}

impl MockSimPaymentGateway {
    /// Constructs a `mock_sim` adapter, failing closed in `ServerRuntimeProfile::Production`.
    pub fn new(
        profile: ServerRuntimeProfile,
        webhook_secret: [u8; WEBHOOK_SECRET_LEN],
    ) -> Result<Self, PaymentGatewayError> {
        if profile.is_production() {
            return Err(PaymentGatewayError::MockAdapterForbiddenInProduction);
        }
        if webhook_secret == [0u8; WEBHOOK_SECRET_LEN] {
            return Err(PaymentGatewayError::InvalidField {
                field: "webhook_secret",
            });
        }
        Ok(Self {
            profile,
            webhook_secret: Zeroizing::new(webhook_secret),
            intents: Mutex::new(BTreeMap::new()),
        })
    }

    fn guard_simulation_profile(&self) -> Result<(), PaymentGatewayError> {
        if self.profile.is_production() {
            return Err(PaymentGatewayError::MockAdapterForbiddenInProduction);
        }
        Ok(())
    }

    fn lock_intents(
        &self,
    ) -> Result<MutexGuard<'_, BTreeMap<IntentKey, MockIntentRecord>>, PaymentGatewayError> {
        self.intents
            .lock()
            .map_err(|_| PaymentGatewayError::InternalStatePoisoned)
    }

    /// Simulates buyer payment (`PENDING -> PAID`) without generating settlement amounts.
    pub fn simulate_mark_paid(
        &self,
        provider_sub_account_id: &str,
        external_ref: &str,
        paid_at_us: i64,
    ) -> Result<(), PaymentGatewayError> {
        self.guard_simulation_profile()?;
        if paid_at_us < 0 {
            return Err(PaymentGatewayError::InvalidField {
                field: "paid_at_us",
            });
        }
        let mut intents = self.lock_intents()?;
        let record = lookup_intent_mut(&mut intents, provider_sub_account_id, external_ref)?;
        if record.status != PaymentIntentStatus::Pending {
            return Err(PaymentGatewayError::InvalidStatusTransition {
                from: record.status,
                to: PaymentIntentStatus::Paid,
            });
        }
        record.status = PaymentIntentStatus::Paid;
        record.paid_at_us = Some(paid_at_us);
        Ok(())
    }

    /// Simulates vendor settlement (`PENDING|PAID -> SETTLED`) with explicit verified amounts.
    pub fn simulate_mark_settled(
        &self,
        provider_sub_account_id: &str,
        external_ref: &str,
        detail: GatewaySettlementDetail,
    ) -> Result<(), PaymentGatewayError> {
        self.guard_simulation_profile()?;
        validate_settlement_detail(&detail)?;
        let mut intents = self.lock_intents()?;
        let record = lookup_intent_mut(&mut intents, provider_sub_account_id, external_ref)?;
        if !matches!(
            record.status,
            PaymentIntentStatus::Pending | PaymentIntentStatus::Paid
        ) {
            return Err(PaymentGatewayError::InvalidStatusTransition {
                from: record.status,
                to: PaymentIntentStatus::Settled,
            });
        }
        if detail.clearing_channel != record.channel.clearing_channel() {
            return Err(PaymentGatewayError::InvalidChannelBankCombination);
        }
        if detail.gross_minor != record.gross_minor {
            return Err(PaymentGatewayError::InvalidSettlementMath);
        }
        record.status = PaymentIntentStatus::Settled;
        record.settlement = Some(detail);
        Ok(())
    }

    /// Simulates intent expiry (`PENDING -> EXPIRED`).
    pub fn simulate_expire(
        &self,
        provider_sub_account_id: &str,
        external_ref: &str,
    ) -> Result<(), PaymentGatewayError> {
        self.guard_simulation_profile()?;
        let mut intents = self.lock_intents()?;
        let record = lookup_intent_mut(&mut intents, provider_sub_account_id, external_ref)?;
        if record.status != PaymentIntentStatus::Pending {
            return Err(PaymentGatewayError::InvalidStatusTransition {
                from: record.status,
                to: PaymentIntentStatus::Expired,
            });
        }
        record.status = PaymentIntentStatus::Expired;
        Ok(())
    }

    /// Builds a signed deterministic webhook request fixture (including late/orphan events).
    pub fn build_signed_webhook(
        &self,
        input: &MockSimWebhookInput,
        timestamp_us: i64,
    ) -> Result<(Vec<GatewayWebhookHeader>, Vec<u8>), PaymentGatewayError> {
        self.guard_simulation_profile()?;
        if timestamp_us < 0 {
            return Err(PaymentGatewayError::InvalidField {
                field: "timestamp_us",
            });
        }
        validate_webhook_input(input)?;
        let body = encode_webhook_body(input);
        if body.len() > MAX_WEBHOOK_PAYLOAD_BYTES {
            return Err(PaymentGatewayError::WebhookPayloadTooLarge {
                actual: body.len(),
                max: MAX_WEBHOOK_PAYLOAD_BYTES,
            });
        }
        let signature_hex = compute_webhook_mac_hex(&self.webhook_secret, timestamp_us, &body)?;
        let headers = vec![
            GatewayWebhookHeader {
                name: MOCK_SIM_TIMESTAMP_HEADER.to_owned(),
                value: timestamp_us.to_string(),
            },
            GatewayWebhookHeader {
                name: MOCK_SIM_SIGNATURE_HEADER.to_owned(),
                value: signature_hex,
            },
        ];
        Ok((headers, body))
    }
}

impl PaymentGatewayPort for MockSimPaymentGateway {
    fn provider_code(&self) -> &'static str {
        MOCK_SIM_PROVIDER_CODE
    }

    fn is_simulation_adapter(&self) -> bool {
        true
    }

    fn create_intent(
        &self,
        req: &GatewayCreateIntentRequest,
    ) -> Result<GatewayCreateIntentResponse, PaymentGatewayError> {
        self.guard_simulation_profile()?;
        validate_create_intent_request(req)?;
        let expires_at_us = req
            .now_us
            .checked_add(req.ttl_us)
            .ok_or(PaymentGatewayError::InvalidField { field: "ttl_us" })?;
        let key = (
            req.profile.provider_sub_account_id.clone(),
            req.external_ref.clone(),
        );
        let mut intents = self.lock_intents()?;
        if intents.contains_key(&key) {
            return Err(PaymentGatewayError::DuplicateExternalRef);
        }
        let instruction = build_deterministic_instruction(
            req.channel,
            &req.profile.provider_sub_account_id,
            &req.external_ref,
            req.gross_minor,
        )?;
        intents.insert(
            key,
            MockIntentRecord {
                channel: req.channel,
                gross_minor: req.gross_minor,
                status: PaymentIntentStatus::Pending,
                expires_at_us,
                paid_at_us: None,
                settlement: None,
            },
        );
        Ok(GatewayCreateIntentResponse {
            provider_code: MOCK_SIM_PROVIDER_CODE.to_owned(),
            provider_sub_account_id: req.profile.provider_sub_account_id.clone(),
            external_ref: req.external_ref.clone(),
            channel: req.channel,
            status: PaymentIntentStatus::Pending,
            payment_instruction: instruction,
            expires_at_us,
        })
    }

    fn query_status(
        &self,
        req: &GatewayQueryStatusRequest,
    ) -> Result<GatewayStatusReport, PaymentGatewayError> {
        self.guard_simulation_profile()?;
        validate_profile_for_status_or_webhook(&req.profile, MOCK_SIM_PROVIDER_CODE)?;
        validate_non_empty_text(&req.external_ref, MAX_GATEWAY_REF_BYTES, "external_ref")?;
        if req.now_us < 0 {
            return Err(PaymentGatewayError::InvalidField { field: "now_us" });
        }
        let mut intents = self.lock_intents()?;
        let record = lookup_intent_mut(
            &mut intents,
            &req.profile.provider_sub_account_id,
            &req.external_ref,
        )?;
        apply_deterministic_expiry(record, req.now_us);
        Ok(GatewayStatusReport {
            provider_code: MOCK_SIM_PROVIDER_CODE.to_owned(),
            provider_sub_account_id: req.profile.provider_sub_account_id.clone(),
            external_ref: req.external_ref.clone(),
            status: record.status,
            source_kind: WebhookSourceKind::ActivePull,
            paid_at_us: record.paid_at_us,
            settlement: record.settlement.clone(),
        })
    }

    fn cancel_intent(
        &self,
        req: &GatewayCancelIntentRequest,
    ) -> Result<GatewayCancelOutcome, PaymentGatewayError> {
        self.guard_simulation_profile()?;
        validate_profile_for_status_or_webhook(&req.profile, MOCK_SIM_PROVIDER_CODE)?;
        validate_non_empty_text(&req.external_ref, MAX_GATEWAY_REF_BYTES, "external_ref")?;
        if req.now_us < 0 {
            return Err(PaymentGatewayError::InvalidField { field: "now_us" });
        }
        let mut intents = self.lock_intents()?;
        let record = lookup_intent_mut(
            &mut intents,
            &req.profile.provider_sub_account_id,
            &req.external_ref,
        )?;
        apply_deterministic_expiry(record, req.now_us);
        if !record.status.is_cancellable() {
            return Err(PaymentGatewayError::IntentNotCancellable {
                current_status: record.status,
            });
        }
        record.status = PaymentIntentStatus::Cancelled;
        Ok(GatewayCancelOutcome {
            external_ref: req.external_ref.clone(),
            status: PaymentIntentStatus::Cancelled,
            cancelled_at_us: req.now_us,
        })
    }

    fn verify_and_parse_webhook(
        &self,
        req: &GatewayWebhookRequest<'_>,
    ) -> Result<GatewayWebhookEvent, PaymentGatewayError> {
        self.guard_simulation_profile()?;
        if req.provider_code != MOCK_SIM_PROVIDER_CODE {
            return Err(PaymentGatewayError::ProviderMismatch);
        }
        if req.raw_body.len() > MAX_WEBHOOK_PAYLOAD_BYTES {
            return Err(PaymentGatewayError::WebhookPayloadTooLarge {
                actual: req.raw_body.len(),
                max: MAX_WEBHOOK_PAYLOAD_BYTES,
            });
        }
        let timestamp_us = parse_and_verify_timestamp(req.headers, req.received_at_us)?;
        let sig_header = find_unique_header(req.headers, MOCK_SIM_SIGNATURE_HEADER)?;
        if sig_header.len() != WEBHOOK_HEX_SIGNATURE_LEN {
            return Err(PaymentGatewayError::WebhookInvalidSignature);
        }
        let expected_hex =
            compute_webhook_mac_hex(&self.webhook_secret, timestamp_us, req.raw_body)?;
        if !constant_time_eq(expected_hex.as_bytes(), sig_header.as_bytes()) {
            return Err(PaymentGatewayError::WebhookInvalidSignature);
        }
        let payload_sha256 = sha256(req.raw_body);
        decode_webhook_body(req.raw_body, payload_sha256)
    }
}

fn validate_create_intent_request(
    req: &GatewayCreateIntentRequest,
) -> Result<(), PaymentGatewayError> {
    validate_profile_for_intent_creation(&req.profile, MOCK_SIM_PROVIDER_CODE, req.location_id)?;
    validate_non_nil_uuid(&req.intent_id, "intent_id")?;
    validate_non_empty_text(&req.external_ref, MAX_GATEWAY_REF_BYTES, "external_ref")?;
    if req.gross_minor == 0 || req.gross_minor > MAX_AMOUNT_MINOR {
        return Err(PaymentGatewayError::InvalidField {
            field: "gross_minor",
        });
    }
    if !(MIN_INTENT_TTL_US..=MAX_INTENT_TTL_US).contains(&req.ttl_us) {
        return Err(PaymentGatewayError::InvalidField { field: "ttl_us" });
    }
    if req.now_us < 0 {
        return Err(PaymentGatewayError::InvalidField { field: "now_us" });
    }
    Ok(())
}

fn lookup_intent_mut<'a>(
    intents: &'a mut BTreeMap<IntentKey, MockIntentRecord>,
    provider_sub_account_id: &str,
    external_ref: &str,
) -> Result<&'a mut MockIntentRecord, PaymentGatewayError> {
    intents
        .get_mut(&(provider_sub_account_id.to_owned(), external_ref.to_owned()))
        .ok_or(PaymentGatewayError::IntentNotFound)
}

fn apply_deterministic_expiry(record: &mut MockIntentRecord, now_us: i64) {
    if record.status == PaymentIntentStatus::Pending && now_us >= record.expires_at_us {
        record.status = PaymentIntentStatus::Expired;
    }
}

fn build_deterministic_instruction(
    channel: PaymentIntentChannel,
    sub_account: &str,
    external_ref: &str,
    gross_minor: u64,
) -> Result<String, PaymentGatewayError> {
    let seed = format!(
        "{}:{sub_account}:{external_ref}:{gross_minor}",
        channel.as_code()
    );
    let digest = sha256(seed.as_bytes());
    let instruction = match channel {
        PaymentIntentChannel::DynamicQris => {
            let tag = encode_hex_lower(&digest);
            format!("000201010212MOCKQRIS:{sub_account}:{external_ref}:{gross_minor}:{tag}")
        }
        PaymentIntentChannel::VirtualAccount => {
            let mut digits = String::from(VA_PREFIX);
            for byte in digest.iter().take(6) {
                let d = byte % 100;
                digits.push_str(&format!("{d:02}"));
            }
            digits
        }
    };
    if instruction.len() > MAX_PAYMENT_INSTRUCTION_BYTES {
        return Err(PaymentGatewayError::InvalidField {
            field: "payment_instruction",
        });
    }
    Ok(instruction)
}

fn validate_webhook_input(input: &MockSimWebhookInput) -> Result<(), PaymentGatewayError> {
    validate_non_empty_text(
        &input.provider_sub_account_id,
        MAX_SUB_ACCOUNT_ID_BYTES,
        "provider_sub_account_id",
    )?;
    validate_non_empty_text(&input.external_ref, MAX_GATEWAY_REF_BYTES, "external_ref")?;
    validate_non_empty_text(&input.delivery_key, MAX_DELIVERY_KEY_BYTES, "delivery_key")?;
    if let Some(paid_at) = input.paid_at_us {
        if paid_at < 0 {
            return Err(PaymentGatewayError::InvalidField {
                field: "paid_at_us",
            });
        }
    }
    let expects_settlement = matches!(
        input.status,
        PaymentIntentStatus::Settled | PaymentIntentStatus::OrphanOverpaid
    );
    match (expects_settlement, input.settlement.as_ref()) {
        (true, Some(detail)) => validate_settlement_detail(detail)?,
        (true, None) => return Err(PaymentGatewayError::InvalidSettlementMath),
        (false, Some(_)) => return Err(PaymentGatewayError::WebhookMalformedPayload),
        (false, None) => {}
    }
    Ok(())
}

fn encode_webhook_body(input: &MockSimWebhookInput) -> Vec<u8> {
    let mut out = String::new();
    out.push_str("provider_sub_account_id=");
    out.push_str(&input.provider_sub_account_id);
    out.push('\n');
    out.push_str("external_ref=");
    out.push_str(&input.external_ref);
    out.push('\n');
    out.push_str("delivery_key=");
    out.push_str(&input.delivery_key);
    out.push('\n');
    out.push_str("status=");
    out.push_str(input.status.as_code());
    out.push('\n');
    if let Some(paid_at) = input.paid_at_us {
        out.push_str("paid_at_us=");
        out.push_str(&paid_at.to_string());
        out.push('\n');
    }
    if let Some(ref s) = input.settlement {
        append_settlement_lines(&mut out, s);
    }
    out.into_bytes()
}

fn append_settlement_lines(out: &mut String, detail: &GatewaySettlementDetail) {
    out.push_str("clearing_channel=");
    out.push_str(detail.clearing_channel.as_code());
    out.push('\n');
    out.push_str("settlement_bank_account=");
    out.push_str(detail.settlement_bank_account.as_code());
    out.push('\n');
    out.push_str("gross_minor=");
    out.push_str(&detail.gross_minor.to_string());
    out.push('\n');
    out.push_str("mdr_fee_minor=");
    out.push_str(&detail.mdr_fee_minor.to_string());
    out.push('\n');
    out.push_str("net_settled_minor=");
    out.push_str(&detail.net_settled_minor.to_string());
    out.push('\n');
    out.push_str("settled_at_us=");
    out.push_str(&detail.settled_at_us.to_string());
    out.push('\n');
    out.push_str("settlement_ref=");
    out.push_str(&detail.settlement_ref);
    out.push('\n');
}

fn parse_and_verify_timestamp(
    headers: &[GatewayWebhookHeader],
    received_at_us: i64,
) -> Result<i64, PaymentGatewayError> {
    if received_at_us < 0 {
        return Err(PaymentGatewayError::WebhookTimestampOutOfWindow);
    }
    let raw_ts = find_unique_header(headers, MOCK_SIM_TIMESTAMP_HEADER)?;
    let header_ts = raw_ts
        .parse::<i64>()
        .map_err(|_| PaymentGatewayError::WebhookTimestampOutOfWindow)?;
    if header_ts < 0 {
        return Err(PaymentGatewayError::WebhookTimestampOutOfWindow);
    }
    let delta = i128::from(received_at_us) - i128::from(header_ts);
    if delta.abs() > i128::from(MAX_WEBHOOK_CLOCK_SKEW_US) {
        return Err(PaymentGatewayError::WebhookTimestampOutOfWindow);
    }
    Ok(header_ts)
}

fn find_unique_header<'a>(
    headers: &'a [GatewayWebhookHeader],
    expected_name: &'static str,
) -> Result<&'a str, PaymentGatewayError> {
    let mut found: Option<&'a str> = None;
    for header in headers {
        if header.name.eq_ignore_ascii_case(expected_name) {
            if found.is_some() {
                return Err(PaymentGatewayError::WebhookMalformedPayload);
            }
            found = Some(header.value.as_str());
        }
    }
    found.ok_or(PaymentGatewayError::WebhookMissingHeader {
        header: expected_name,
    })
}

fn compute_webhook_mac_hex(
    secret: &[u8; WEBHOOK_SECRET_LEN],
    timestamp_us: i64,
    body: &[u8],
) -> Result<String, PaymentGatewayError> {
    let pkey = PKey::hmac(secret).map_err(|_| PaymentGatewayError::CryptoFailure)?;
    let mut signer = Signer::new(MessageDigest::sha256(), &pkey)
        .map_err(|_| PaymentGatewayError::CryptoFailure)?;
    signer
        .update(WEBHOOK_MAC_DOMAIN)
        .map_err(|_| PaymentGatewayError::CryptoFailure)?;
    signer
        .update(timestamp_us.to_string().as_bytes())
        .map_err(|_| PaymentGatewayError::CryptoFailure)?;
    signer
        .update(b"\n")
        .map_err(|_| PaymentGatewayError::CryptoFailure)?;
    signer
        .update(body)
        .map_err(|_| PaymentGatewayError::CryptoFailure)?;
    let mac = signer
        .sign_to_vec()
        .map_err(|_| PaymentGatewayError::CryptoFailure)?;
    Ok(encode_hex_lower(&mac))
}

const fn nibble_to_hex(nibble: u8) -> u8 {
    match nibble & 0x0f {
        0..=9 => b'0' + (nibble & 0x0f),
        v => b'a' + (v - 10),
    }
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(nibble_to_hex(byte >> 4)));
        out.push(char::from(nibble_to_hex(byte)));
    }
    out
}

fn parse_kv_lines(raw_body: &[u8]) -> Result<BTreeMap<String, String>, PaymentGatewayError> {
    let text =
        std::str::from_utf8(raw_body).map_err(|_| PaymentGatewayError::WebhookMalformedPayload)?;
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            return Err(PaymentGatewayError::WebhookMalformedPayload);
        };
        if key.is_empty() || map.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err(PaymentGatewayError::WebhookMalformedPayload);
        }
    }
    Ok(map)
}

fn take_required_str(
    map: &mut BTreeMap<String, String>,
    key: &str,
) -> Result<String, PaymentGatewayError> {
    map.remove(key)
        .ok_or(PaymentGatewayError::WebhookMalformedPayload)
}

fn decode_webhook_body(
    raw_body: &[u8],
    payload_sha256: [u8; 32],
) -> Result<GatewayWebhookEvent, PaymentGatewayError> {
    let mut map = parse_kv_lines(raw_body)?;
    let provider_sub_account_id = take_required_str(&mut map, "provider_sub_account_id")?;
    let external_ref = take_required_str(&mut map, "external_ref")?;
    let delivery_key = take_required_str(&mut map, "delivery_key")?;
    let status_raw = take_required_str(&mut map, "status")?;
    let status = PaymentIntentStatus::parse_code(&status_raw)
        .map_err(|_| PaymentGatewayError::WebhookMalformedPayload)?;
    let paid_at_us = match map.remove("paid_at_us") {
        Some(raw) => Some(
            raw.parse::<i64>()
                .map_err(|_| PaymentGatewayError::WebhookMalformedPayload)?,
        ),
        None => None,
    };
    let settlement = parse_optional_settlement(&mut map)?;
    if !map.is_empty() {
        return Err(PaymentGatewayError::WebhookMalformedPayload);
    }
    let input = MockSimWebhookInput {
        provider_sub_account_id: provider_sub_account_id.clone(),
        external_ref: external_ref.clone(),
        delivery_key: delivery_key.clone(),
        status,
        paid_at_us,
        settlement: settlement.clone(),
    };
    validate_webhook_input(&input)?;
    Ok(GatewayWebhookEvent {
        provider_code: MOCK_SIM_PROVIDER_CODE.to_owned(),
        provider_sub_account_id,
        external_ref,
        delivery_key,
        payload_sha256,
        source_kind: WebhookSourceKind::Webhook,
        status,
        paid_at_us,
        settlement,
    })
}

fn parse_optional_settlement(
    map: &mut BTreeMap<String, String>,
) -> Result<Option<GatewaySettlementDetail>, PaymentGatewayError> {
    let keys = [
        "clearing_channel",
        "settlement_bank_account",
        "gross_minor",
        "mdr_fee_minor",
        "net_settled_minor",
        "settled_at_us",
        "settlement_ref",
    ];
    let present = keys.iter().filter(|k| map.contains_key(**k)).count();
    if present == 0 {
        return Ok(None);
    }
    if present != keys.len() {
        return Err(PaymentGatewayError::WebhookMalformedPayload);
    }
    let clearing_channel =
        ClearingChannel::parse_code(&take_required_str(map, "clearing_channel")?)
            .map_err(|_| PaymentGatewayError::WebhookMalformedPayload)?;
    let settlement_bank_account =
        SettlementBankAccount::parse_code(&take_required_str(map, "settlement_bank_account")?)
            .map_err(|_| PaymentGatewayError::WebhookMalformedPayload)?;
    let gross_minor = take_required_str(map, "gross_minor")?
        .parse::<u64>()
        .map_err(|_| PaymentGatewayError::WebhookMalformedPayload)?;
    let mdr_fee_minor = take_required_str(map, "mdr_fee_minor")?
        .parse::<u64>()
        .map_err(|_| PaymentGatewayError::WebhookMalformedPayload)?;
    let net_settled_minor = take_required_str(map, "net_settled_minor")?
        .parse::<u64>()
        .map_err(|_| PaymentGatewayError::WebhookMalformedPayload)?;
    let settled_at_us = take_required_str(map, "settled_at_us")?
        .parse::<i64>()
        .map_err(|_| PaymentGatewayError::WebhookMalformedPayload)?;
    let settlement_ref = take_required_str(map, "settlement_ref")?;
    let detail = GatewaySettlementDetail {
        clearing_channel,
        settlement_bank_account,
        gross_minor,
        mdr_fee_minor,
        net_settled_minor,
        settled_at_us,
        settlement_ref,
    };
    validate_settlement_detail(&detail)?;
    Ok(Some(detail))
}
