//! Cross-crate wire & cryptographic roundtrip tests between `atago-wasm` (Web Class B)
//! and `atago-server` Jalur B / `WEB_VIRTUAL_TERMINAL` protocol decoders/encoders (`ADR-0141`).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing
)]

use atago_core::cbor::{encode, CborValue};
use atago_core::chain_hash::compute_event_hash;
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER,
    KEY_NOT_BEFORE, KEY_SCHEMA, KEY_TENANT_ID, MLDSA65_PUBKEY_LEN, UUID_LEN,
};
use atago_core::pos_m1::parse_sale_payload;
use atago_server::lane_b_protocol::verify_cert_issuance;
use atago_server::lane_b_vt_events::{
    decode_vt_event_request, encode_vt_event_reply, VtEventReply,
};
use atago_server::lane_b_vt_policy::{
    decode_enroll_vt_device_request, decode_set_vt_policy_request, decode_vt_challenge_request,
    encode_set_vt_policy_reply, encode_vt_challenge_reply, SetTenantVtPolicyReply,
    VtChallengeReply,
};
use atago_server::lane_b_wire::decode_issue_cert_request;
use atago_wasm::lane_b_codec::{
    decode_set_vt_policy_reply_cbor, decode_vt_challenge_reply_cbor, decode_vt_event_reply_cbor,
    encode_enroll_vt_device_request_cbor, encode_issue_cap_cert_request_cbor,
    encode_set_vt_policy_request_cbor, encode_vt_challenge_request_cbor,
    encode_vt_event_request_cbor,
};
use atago_wasm::readonly_verify::{
    evaluate_tenant_vt_policy, verify_capability_cert_readonly,
    verify_capability_cert_with_revoked_digests_readonly,
};
use atago_wasm::receipt_projector::{
    build_receipt_preview_readonly, encode_vt_sale_payload_readonly,
};
use atago_wasm::types::{
    EnrollVtDeviceWireInput, IssueCapCertWireInput, TenantVtPolicyState, VtEventWireInput,
    WebCartLine, WebErrorCode, WebFido2AssertionInput,
};
use atago_wasm::{
    atago_wasm_last_error_code, atago_wasm_push_cert_byte, atago_wasm_push_pub_byte,
    atago_wasm_push_sig_byte, atago_wasm_push_tenant_byte, atago_wasm_reset_buffers,
    atago_wasm_verify_loaded_sale_cert,
};
use ed25519_dalek::{Signer, SigningKey};

#[test]
fn signed_capability_cert_verifies_when_active_and_fails_closed_when_revoked() {
    let owner_sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let owner_pub = owner_sk.verifying_key().to_bytes();
    let tenant_id = [0x11u8; UUID_LEN];
    let actor_id = [0x22u8; UUID_LEN];
    let cert_id = [0x33u8; UUID_LEN];

    let cert_cbor = match encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&tenant_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(&actor_id)),
        (KEY_ACTIONS, CborValue::TextList(vec!["sale"])),
        (KEY_NOT_BEFORE, CborValue::Uint(1_000)),
        (KEY_NOT_AFTER, CborValue::Uint(9_000)),
    ])) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    };

    let mut sign_msg = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cert_cbor.len());
    sign_msg.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    sign_msg.extend_from_slice(&cert_cbor);
    let owner_sig = owner_sk.sign(&sign_msg).to_bytes();

    // 1. Server-side issuance request encoded by `atago-wasm` decodes and verifies cleanly.
    let issue_wire = match encode_issue_cap_cert_request_cbor(&IssueCapCertWireInput {
        cert_id: &cert_id,
        subject_actor_id: &actor_id,
        cert_cbor: &cert_cbor,
        owner_sig_ed25519: &owner_sig,
    }) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    };
    let decoded_issue = match decode_issue_cert_request(&issue_wire) {
        Ok(req) => req,
        Err(_) => unreachable!(),
    };
    assert!(verify_cert_issuance(&decoded_issue, &owner_pub, &tenant_id).is_ok());

    // 2. Active certificate (`is_revoked = false`) passes both Rust and C-ABI verification.
    let report = match verify_capability_cert_readonly(
        &cert_cbor, &owner_sig, &owner_pub, &tenant_id, "sale", 5_000, false,
    ) {
        Ok(r) => r,
        Err(_) => unreachable!(),
    };
    assert!(report.valid);
    assert_eq!(report.actor_id, actor_id);

    assert_eq!(atago_wasm_reset_buffers(), 0);
    for b in &cert_cbor {
        assert_eq!(atago_wasm_push_cert_byte(*b), 0);
    }
    for b in &owner_sig {
        assert_eq!(atago_wasm_push_sig_byte(*b), 0);
    }
    for b in &owner_pub {
        assert_eq!(atago_wasm_push_pub_byte(*b), 0);
    }
    for b in &tenant_id {
        assert_eq!(atago_wasm_push_tenant_byte(*b), 0);
    }
    assert_eq!(atago_wasm_verify_loaded_sale_cert(5_000, 0), 0);
    assert_eq!(atago_wasm_last_error_code(), 0);

    // 3. Revoked certificate (`is_revoked = true` or matching CRL BLAKE3 digest) fails closed.
    assert_eq!(
        verify_capability_cert_readonly(
            &cert_cbor, &owner_sig, &owner_pub, &tenant_id, "sale", 5_000, true,
        ),
        Err(WebErrorCode::InvalidCapabilityCert)
    );
    let cert_digest = *compute_event_hash(&cert_cbor).as_bytes();
    assert_eq!(
        verify_capability_cert_with_revoked_digests_readonly(
            &cert_cbor,
            &owner_sig,
            &owner_pub,
            &tenant_id,
            "sale",
            5_000,
            &[cert_digest],
        ),
        Err(WebErrorCode::InvalidCapabilityCert)
    );
    assert_eq!(
        atago_wasm_verify_loaded_sale_cert(5_000, 1),
        -WebErrorCode::InvalidCapabilityCert.as_i32()
    );
}

#[test]
fn lane_b_vt_policy_enroll_challenge_and_event_wire_roundtrip_with_server() {
    let tenant_id = [0x10u8; UUID_LEN];
    let device_id = [0x20u8; UUID_LEN];
    let actor_id = [0x30u8; UUID_LEN];
    let approver_id = [0x31u8; UUID_LEN];
    let event_id = [0x40u8; UUID_LEN];

    // 1. Policy request (`atago-wasm` -> `atago-server`) & reply (`atago-server` -> `atago-wasm`)
    let policy_req_bytes = match encode_set_vt_policy_request_cbor(true) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    };
    let parsed_policy_req = match decode_set_vt_policy_request(&policy_req_bytes) {
        Ok(r) => r,
        Err(_) => unreachable!(),
    };
    assert!(parsed_policy_req.enabled);

    let std_reply_bytes = match encode_set_vt_policy_reply(&SetTenantVtPolicyReply {
        tenant_id,
        vault_tier_policy: String::from("STANDARD"),
        web_virtual_terminal_enabled: true,
        server_now_micros: 1_700_000_000_000_000,
    }) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    };
    let decoded_std = match decode_set_vt_policy_reply_cbor(&std_reply_bytes) {
        Ok(r) => r,
        Err(_) => unreachable!(),
    };
    assert_eq!(
        evaluate_tenant_vt_policy(
            &decoded_std.vault_tier_policy,
            decoded_std.web_virtual_terminal_enabled,
        ),
        Ok(TenantVtPolicyState::EnabledStandardOnly)
    );

    let hv_reply_bytes = match encode_set_vt_policy_reply(&SetTenantVtPolicyReply {
        tenant_id,
        vault_tier_policy: String::from("HIGH_VALUE"),
        web_virtual_terminal_enabled: true,
        server_now_micros: 1_700_000_000_000_000,
    }) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    };
    let decoded_hv = match decode_set_vt_policy_reply_cbor(&hv_reply_bytes) {
        Ok(r) => r,
        Err(_) => unreachable!(),
    };
    assert_eq!(
        evaluate_tenant_vt_policy(
            &decoded_hv.vault_tier_policy,
            decoded_hv.web_virtual_terminal_enabled,
        ),
        Err(WebErrorCode::HighValueTenantForbidden)
    );

    // 2. Virtual terminal device enrollment (`atago-wasm` -> `atago-server`)
    let dev_sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let dev_pub = dev_sk.verifying_key().to_bytes();
    let mldsa_pub = [0x77u8; MLDSA65_PUBKEY_LEN];
    let enroll_bytes = match encode_enroll_vt_device_request_cbor(&EnrollVtDeviceWireInput {
        device_id: &device_id,
        ed25519_pub: &dev_pub,
        mldsa65_pub: &mldsa_pub,
        lease_expires_at_us: 1_800_000_000_000_000,
    }) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    };
    let decoded_enroll = match decode_enroll_vt_device_request(&enroll_bytes) {
        Ok(r) => r,
        Err(_) => unreachable!(),
    };
    assert_eq!(decoded_enroll.device_id, device_id);
    assert_eq!(decoded_enroll.ed25519_pub, dev_pub);
    assert_eq!(decoded_enroll.mldsa65_pub.len(), MLDSA65_PUBKEY_LEN);

    // 3. FIDO2 challenge request & reply roundtrip
    let ch_req_bytes = match encode_vt_challenge_request_cbor(&tenant_id, &device_id, &actor_id) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    };
    let decoded_ch_req = match decode_vt_challenge_request(&ch_req_bytes) {
        Ok(r) => r,
        Err(_) => unreachable!(),
    };
    assert_eq!(decoded_ch_req.actor_id, actor_id);

    let challenge_id = [0x61u8; UUID_LEN];
    let challenge_nonce = [0x62u8; 32];
    let ch_reply_bytes = match encode_vt_challenge_reply(&VtChallengeReply {
        tenant_id,
        device_id,
        actor_id,
        challenge_id,
        challenge: challenge_nonce,
        expires_at_us: 1_700_000_060_000_000,
        server_now_micros: 1_700_000_000_000_000,
    }) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    };
    let decoded_ch_reply = match decode_vt_challenge_reply_cbor(&ch_reply_bytes) {
        Ok(r) => r,
        Err(_) => unreachable!(),
    };
    assert_eq!(decoded_ch_reply.challenge, challenge_nonce);

    // 4. Receipt projection + POS M-1 sale payload + dual-witness VT event wire roundtrip
    let lines = vec![WebCartLine {
        item_id: [0x88u8; UUID_LEN],
        sku: String::from("BRS-25KG"),
        item_name: String::from("Beras 25kg"),
        unit_price_minor: 350_000,
        qty_scaled: 20_000, // 2.0000 -> Rp 700.000
    }];
    let preview = match build_receipt_preview_readonly(&lines, 500_000) {
        Ok(p) => p,
        Err(_) => unreachable!(),
    };
    assert_eq!(preview.total_minor, 700_000);
    assert!(preview.step_up_required);

    let sale_payload = match encode_vt_sale_payload_readonly(
        &actor_id,
        &lines,
        &[0x91u8; UUID_LEN],
        &[0x92u8; UUID_LEN],
    ) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    };

    let actor_assertion = WebFido2AssertionInput {
        actor_id: &actor_id,
        challenge_id: &challenge_id,
        credential_id: &[0xA1u8; 24],
        authenticator_data: &[0xA2u8; 37],
        client_data_json: b"{\"type\":\"webauthn.get\",\"challenge\":\"test\"}",
        signature: &[0xA3u8; 64],
        user_verified: true,
    };
    let approver_challenge_id = [0x63u8; UUID_LEN];
    let approver_assertion = WebFido2AssertionInput {
        actor_id: &approver_id,
        challenge_id: &approver_challenge_id,
        credential_id: &[0xB1u8; 24],
        authenticator_data: &[0xB2u8; 37],
        client_data_json: b"{\"type\":\"webauthn.get\",\"challenge\":\"app\"}",
        signature: &[0xB3u8; 64],
        user_verified: true,
    };

    let event_wire_bytes = match encode_vt_event_request_cbor(&VtEventWireInput {
        tenant_id: &tenant_id,
        device_id: &device_id,
        event_id: &event_id,
        payload_cbor: &sale_payload,
        actor: actor_assertion,
        approver: Some(approver_assertion),
    }) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    };

    let server_event_req = match decode_vt_event_request(&event_wire_bytes) {
        Ok(r) => r,
        Err(_) => unreachable!(),
    };
    assert_eq!(server_event_req.tenant_id, tenant_id);
    assert_eq!(server_event_req.device_id, device_id);
    assert_eq!(server_event_req.event_id, event_id);
    assert_eq!(server_event_req.actor.actor_id, actor_id);
    assert_eq!(
        server_event_req.approver.as_ref().map(|a| a.actor_id),
        Some(approver_id)
    );

    let parsed_sale = match parse_sale_payload(&server_event_req.payload) {
        Ok(s) => s,
        Err(_) => unreachable!(),
    };
    assert_eq!(parsed_sale.total_minor, 700_000);

    // 5. Server `VtEventReply` decodes cleanly inside `atago-wasm`
    let actor_witness_id = [0xC1u8; UUID_LEN];
    let approver_witness_id = [0xC2u8; UUID_LEN];
    let server_reply_bytes = match encode_vt_event_reply(&VtEventReply {
        tenant_id,
        device_id,
        event_id,
        device_prev_hash: [0x00u8; 32],
        device_head_hash: [0xD1u8; 32],
        occurred_at_us: 1_700_000_001_000_000,
        actor_witness_id,
        approver_witness_id: Some(approver_witness_id),
        server_now_micros: 1_700_000_001_000_250,
    }) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    };
    let wasm_decoded_reply = match decode_vt_event_reply_cbor(&server_reply_bytes) {
        Ok(r) => r,
        Err(_) => unreachable!(),
    };
    assert_eq!(wasm_decoded_reply.actor_witness_id, actor_witness_id);
    assert_eq!(
        wasm_decoded_reply.approver_witness_id,
        Some(approver_witness_id)
    );
}
