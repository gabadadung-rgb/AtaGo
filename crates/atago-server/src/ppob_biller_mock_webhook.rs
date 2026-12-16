//! Webhook HMAC signing, constant-time verification, and body parsing for `MockSimPpobBiller`.

use std::collections::BTreeMap;

use atago_core::constants::MAX_AMOUNT_MINOR;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sha::sha256;
use openssl::sign::Signer;

use crate::payment_gateway_port::constant_time_eq;
use crate::payment_gateway_types::{
    GatewayWebhookHeader, GatewayWebhookRequest, MAX_SUB_ACCOUNT_ID_BYTES,
    MAX_WEBHOOK_CLOCK_SKEW_US, MAX_WEBHOOK_PAYLOAD_BYTES, MOCK_SIM_SIGNATURE_HEADER,
    MOCK_SIM_TIMESTAMP_HEADER,
};
use crate::ppob_biller_error::PpobBillerError;
use crate::ppob_biller_types::{
    require_valid_serial_or_token, validate_delivery_and_ref, validate_ppob_text, PpobBillerStatus,
    PpobWebhookEvent, MOCK_PPOB_PROVIDER_CODE,
};

const PPOB_WEBHOOK_MAC_DOMAIN: &[u8] = b"ATAGO_MOCK_PPOB_WEBHOOK_V1:";
const WEBHOOK_HEX_SIGNATURE_LEN: usize = 64;

pub(crate) fn compute_ppob_webhook_hmac_hex(
    secret: &[u8],
    timestamp_str: &str,
    raw_body: &[u8],
) -> Result<String, PpobBillerError> {
    let pkey = PKey::hmac(secret).map_err(|_| PpobBillerError::CryptoFailure)?;
    let mut signer =
        Signer::new(MessageDigest::sha256(), &pkey).map_err(|_| PpobBillerError::CryptoFailure)?;
    signer
        .update(PPOB_WEBHOOK_MAC_DOMAIN)
        .and_then(|()| signer.update(timestamp_str.as_bytes()))
        .and_then(|()| signer.update(b":"))
        .and_then(|()| signer.update(raw_body))
        .map_err(|_| PpobBillerError::CryptoFailure)?;
    let mac = signer
        .sign_to_vec()
        .map_err(|_| PpobBillerError::CryptoFailure)?;
    Ok(hex_encode_lower(&mac))
}

pub(crate) fn verify_mock_ppob_webhook(
    secret: &[u8],
    req: &GatewayWebhookRequest<'_>,
) -> Result<PpobWebhookEvent, PpobBillerError> {
    if req.provider_code != MOCK_PPOB_PROVIDER_CODE {
        return Err(PpobBillerError::ProviderMismatch);
    }
    if req.raw_body.len() > MAX_WEBHOOK_PAYLOAD_BYTES {
        return Err(PpobBillerError::WebhookPayloadTooLarge {
            actual: req.raw_body.len(),
            max: MAX_WEBHOOK_PAYLOAD_BYTES,
        });
    }
    let ts_str = find_header_ci(req.headers, MOCK_SIM_TIMESTAMP_HEADER).ok_or(
        PpobBillerError::WebhookMissingHeader {
            header: MOCK_SIM_TIMESTAMP_HEADER,
        },
    )?;
    let sig_str = find_header_ci(req.headers, MOCK_SIM_SIGNATURE_HEADER).ok_or(
        PpobBillerError::WebhookMissingHeader {
            header: MOCK_SIM_SIGNATURE_HEADER,
        },
    )?;
    let ts_us: i64 = ts_str
        .parse()
        .map_err(|_| PpobBillerError::WebhookMalformedPayload)?;
    if req.received_at_us.abs_diff(ts_us) > MAX_WEBHOOK_CLOCK_SKEW_US as u64 {
        return Err(PpobBillerError::WebhookTimestampOutOfWindow);
    }
    if sig_str.len() != WEBHOOK_HEX_SIGNATURE_LEN {
        return Err(PpobBillerError::WebhookInvalidSignature);
    }
    let expected_hex = compute_ppob_webhook_hmac_hex(secret, ts_str, req.raw_body)?;
    if !constant_time_eq(
        sig_str.to_ascii_lowercase().as_bytes(),
        expected_hex.as_bytes(),
    ) {
        return Err(PpobBillerError::WebhookInvalidSignature);
    }
    parse_webhook_kv_body(req.raw_body)
}

fn find_header_ci<'a>(headers: &'a [GatewayWebhookHeader], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

fn parse_webhook_kv_body(raw_body: &[u8]) -> Result<PpobWebhookEvent, PpobBillerError> {
    let text =
        std::str::from_utf8(raw_body).map_err(|_| PpobBillerError::WebhookMalformedPayload)?;
    let mut map = BTreeMap::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        let (k, v) = line
            .split_once('=')
            .ok_or(PpobBillerError::WebhookMalformedPayload)?;
        if map.insert(k, v).is_some() {
            return Err(PpobBillerError::WebhookMalformedPayload);
        }
    }
    let sub = req_kv(&map, "provider_sub_agent_id")?;
    let ext_ref = req_kv(&map, "external_ref")?;
    let deliv = req_kv(&map, "delivery_key")?;
    let status = PpobBillerStatus::parse_code(req_kv(&map, "status")?)?;
    let observed_at_us: i64 = req_kv(&map, "observed_at_us")?
        .parse()
        .map_err(|_| PpobBillerError::WebhookMalformedPayload)?;
    validate_delivery_and_ref(deliv, ext_ref)?;
    validate_ppob_text(sub, MAX_SUB_ACCOUNT_ID_BYTES, "provider_sub_agent_id")?;
    let biller_cost_minor = parse_opt_cost(map.get("biller_cost_minor").copied())?;
    let serial_or_token = map.get("serial_or_token").copied().map(str::to_owned);
    if status == PpobBillerStatus::Success {
        if biller_cost_minor.is_none() {
            return Err(PpobBillerError::InvalidField {
                field: "biller_cost_minor",
            });
        }
        require_valid_serial_or_token(serial_or_token.as_deref())?;
    }
    Ok(PpobWebhookEvent {
        biller_provider_code: MOCK_PPOB_PROVIDER_CODE.to_owned(),
        provider_sub_agent_id: sub.to_owned(),
        external_ref: ext_ref.to_owned(),
        delivery_key: deliv.to_owned(),
        payload_sha256: sha256(raw_body),
        status,
        biller_cost_minor,
        serial_or_token,
        observed_at_us,
    })
}

fn req_kv<'a>(map: &BTreeMap<&'a str, &'a str>, key: &str) -> Result<&'a str, PpobBillerError> {
    map.get(key)
        .copied()
        .ok_or(PpobBillerError::WebhookMalformedPayload)
}

fn parse_opt_cost(raw: Option<&str>) -> Result<Option<u64>, PpobBillerError> {
    match raw {
        None => Ok(None),
        Some(v) => {
            let cost: u64 = v
                .parse()
                .map_err(|_| PpobBillerError::WebhookMalformedPayload)?;
            if cost == 0 || cost > MAX_AMOUNT_MINOR {
                return Err(PpobBillerError::InvalidField {
                    field: "biller_cost_minor",
                });
            }
            Ok(Some(cost))
        }
    }
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: [u8; 16] = *b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        if let (Some(&c1), Some(&c2)) =
            (HEX.get(usize::from(b >> 4)), HEX.get(usize::from(b & 0x0f)))
        {
            out.push(char::from(c1));
            out.push(char::from(c2));
        }
    }
    out
}
