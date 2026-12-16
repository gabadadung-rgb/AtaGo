//! Signed webhook verification and negative security checks for `MockSimPaymentGateway`.

use atago_server::payment_gateway_error::PaymentGatewayError;
use atago_server::payment_gateway_mock::{MockSimPaymentGateway, MockSimWebhookInput};
use atago_server::payment_gateway_port::PaymentGatewayPort;
use atago_server::payment_gateway_types::{
    GatewaySettlementDetail, GatewayWebhookEvent, GatewayWebhookHeader, GatewayWebhookRequest,
    PaymentIntentStatus, MAX_WEBHOOK_CLOCK_SKEW_US, MAX_WEBHOOK_PAYLOAD_BYTES,
    MOCK_SIM_PROVIDER_CODE, MOCK_SIM_SIGNATURE_HEADER,
};
use atago_sim::error::SimError;

fn map_gw_err(err: PaymentGatewayError) -> SimError {
    SimError::Invariant(format!("payment gateway error: {err:?}"))
}

fn tamper_signature_headers(headers: &[GatewayWebhookHeader]) -> Vec<GatewayWebhookHeader> {
    headers
        .iter()
        .map(|hdr| {
            if hdr.name.eq_ignore_ascii_case(MOCK_SIM_SIGNATURE_HEADER) {
                GatewayWebhookHeader {
                    name: hdr.name.clone(),
                    value: "0".repeat(64),
                }
            } else {
                hdr.clone()
            }
        })
        .collect()
}

fn assert_tampered_signature_rejected(
    gateway: &MockSimPaymentGateway,
    headers: &[GatewayWebhookHeader],
    body: &[u8],
    ts_us: i64,
) -> Result<(), SimError> {
    let bad_headers = tamper_signature_headers(headers);
    if !matches!(
        gateway.verify_and_parse_webhook(&GatewayWebhookRequest {
            provider_code: MOCK_SIM_PROVIDER_CODE,
            headers: &bad_headers,
            raw_body: body,
            received_at_us: ts_us,
        }),
        Err(PaymentGatewayError::WebhookInvalidSignature)
    ) {
        return Err(SimError::Invariant(
            "tampered webhook signature must be rejected".into(),
        ));
    }
    Ok(())
}

fn assert_expired_and_oversized_rejected(
    gateway: &MockSimPaymentGateway,
    headers: &[GatewayWebhookHeader],
    body: &[u8],
    ts_us: i64,
) -> Result<(), SimError> {
    if !matches!(
        gateway.verify_and_parse_webhook(&GatewayWebhookRequest {
            provider_code: MOCK_SIM_PROVIDER_CODE,
            headers,
            raw_body: body,
            received_at_us: ts_us.saturating_add(MAX_WEBHOOK_CLOCK_SKEW_US + 1),
        }),
        Err(PaymentGatewayError::WebhookTimestampOutOfWindow)
    ) {
        return Err(SimError::Invariant(
            "expired webhook timestamp must be rejected".into(),
        ));
    }
    let oversized = vec![b'a'; MAX_WEBHOOK_PAYLOAD_BYTES + 1];
    if !matches!(
        gateway.verify_and_parse_webhook(&GatewayWebhookRequest {
            provider_code: MOCK_SIM_PROVIDER_CODE,
            headers,
            raw_body: &oversized,
            received_at_us: ts_us,
        }),
        Err(PaymentGatewayError::WebhookPayloadTooLarge { .. })
    ) {
        return Err(SimError::Invariant(
            "oversized >64 KiB webhook payload must be rejected".into(),
        ));
    }
    Ok(())
}

pub fn verify_settled_webhook_and_guards(
    gateway: &MockSimPaymentGateway,
    sub_account: &str,
    external_ref: &str,
    paid_ts: i64,
    settled_ts: i64,
    detail: GatewaySettlementDetail,
) -> Result<GatewayWebhookEvent, SimError> {
    let input = MockSimWebhookInput {
        provider_sub_account_id: sub_account.to_owned(),
        external_ref: external_ref.to_owned(),
        delivery_key: "deliv-s30-qris-01".to_owned(),
        status: PaymentIntentStatus::Settled,
        paid_at_us: Some(paid_ts),
        settlement: Some(detail),
    };
    let (headers, body) = gateway
        .build_signed_webhook(&input, settled_ts)
        .map_err(map_gw_err)?;
    let verified = gateway
        .verify_and_parse_webhook(&GatewayWebhookRequest {
            provider_code: MOCK_SIM_PROVIDER_CODE,
            headers: &headers,
            raw_body: &body,
            received_at_us: settled_ts,
        })
        .map_err(map_gw_err)?;
    if verified.status != PaymentIntentStatus::Settled || verified.external_ref != external_ref {
        return Err(SimError::Invariant("verified webhook mismatch".into()));
    }
    assert_tampered_signature_rejected(gateway, &headers, &body, settled_ts)?;
    assert_expired_and_oversized_rejected(gateway, &headers, &body, settled_ts)?;
    Ok(verified)
}

pub fn verify_orphan_webhook_for_cancelled_intent(
    gateway: &MockSimPaymentGateway,
    sub_account: &str,
    external_ref: &str,
    settled_ts: i64,
    detail: GatewaySettlementDetail,
) -> Result<GatewayWebhookEvent, SimError> {
    let input = MockSimWebhookInput {
        provider_sub_account_id: sub_account.to_owned(),
        external_ref: external_ref.to_owned(),
        delivery_key: "deliv-s30-orphan-01".to_owned(),
        status: PaymentIntentStatus::OrphanOverpaid,
        paid_at_us: Some(settled_ts),
        settlement: Some(detail),
    };
    let (headers, body) = gateway
        .build_signed_webhook(&input, settled_ts)
        .map_err(map_gw_err)?;
    let verified = gateway
        .verify_and_parse_webhook(&GatewayWebhookRequest {
            provider_code: MOCK_SIM_PROVIDER_CODE,
            headers: &headers,
            raw_body: &body,
            received_at_us: settled_ts,
        })
        .map_err(map_gw_err)?;
    if verified.status != PaymentIntentStatus::OrphanOverpaid
        || verified.external_ref != external_ref
    {
        return Err(SimError::Invariant(
            "verified orphan webhook mismatch".into(),
        ));
    }
    Ok(verified)
}
