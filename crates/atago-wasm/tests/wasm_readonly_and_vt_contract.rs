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

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER,
    KEY_NOT_BEFORE, KEY_SCHEMA, KEY_TENANT_ID, MLDSA65_PUBKEY_LEN, UUID_LEN,
};
use atago_core::ids::{DeviceId, EventId, Hash32};
use atago_core::pos_m1::{parse_sale_payload, parse_sale_reversal_payload};
use atago_core::preimage::device_preimage;
use atago_wasm::lane_b_codec::{
    decode_set_vt_policy_reply_cbor, decode_vt_challenge_reply_cbor, decode_vt_event_reply_cbor,
    encode_enroll_vt_device_request_cbor, encode_issue_cap_cert_request_cbor,
    encode_set_vt_policy_request_cbor, encode_vt_challenge_request_cbor,
    encode_vt_event_request_cbor,
};
use atago_wasm::readonly_verify::{
    compute_chain_hash_readonly, compute_device_head_readonly, evaluate_tenant_vt_policy,
    validate_deterministic_payload_readonly, verify_capability_cert_readonly,
};
use atago_wasm::receipt_projector::{
    build_receipt_preview_readonly, encode_vt_sale_payload_readonly,
    encode_vt_sale_reversal_payload_readonly,
};
use atago_wasm::types::{
    EnrollVtDeviceWireInput, IssueCapCertWireInput, TenantVtPolicyState, VtEventWireInput,
    WebCartLine, WebErrorCode, WebFido2AssertionInput,
};
use atago_wasm::{
    atago_wasm_abi_version, atago_wasm_last_error_code, atago_wasm_push_cert_byte,
    atago_wasm_push_pub_byte, atago_wasm_push_sig_byte, atago_wasm_push_tenant_byte,
    atago_wasm_reset_buffers, atago_wasm_verify_loaded_sale_cert, ATAGO_WASM_ABI_VERSION,
};

#[test]
fn tenant_vt_policy_rejects_high_value_and_disabled() {
    assert_eq!(
        evaluate_tenant_vt_policy("HIGH_VALUE", true),
        Err(WebErrorCode::HighValueTenantForbidden)
    );
    assert_eq!(
        evaluate_tenant_vt_policy("HIGH_VALUE", false),
        Err(WebErrorCode::HighValueTenantForbidden)
    );
    assert_eq!(
        evaluate_tenant_vt_policy("STANDARD", false),
        Err(WebErrorCode::WebVirtualTerminalDisabled)
    );
    assert_eq!(
        evaluate_tenant_vt_policy("STANDARD", true),
        Ok(TenantVtPolicyState::EnabledStandardOnly)
    );
}

#[test]
fn receipt_preview_computes_exact_integer_subtotals_and_step_up() {
    let lines = vec![
        WebCartLine {
            item_id: [0x11u8; UUID_LEN],
            sku: String::from("BRS-5KG"),
            item_name: String::from("Beras 5kg"),
            unit_price_minor: 72_500,
            qty_scaled: 20_000, // 2.0000
        },
        WebCartLine {
            item_id: [0x22u8; UUID_LEN],
            sku: String::from("GLP-1KG"),
            item_name: String::from("Gula Pasir 1kg"),
            unit_price_minor: 18_000,
            qty_scaled: 5_000, // 0.5000
        },
    ];

    let preview = match build_receipt_preview_readonly(&lines, 150_000) {
        Ok(p) => p,
        Err(_) => unreachable!(),
    };
    assert_eq!(preview.total_minor, 154_000);
    assert_eq!(preview.total_items_count, 2);
    assert!(preview.step_up_required);

    let no_step_up = match build_receipt_preview_readonly(&lines, 200_000) {
        Ok(p) => p,
        Err(_) => unreachable!(),
    };
    assert!(!no_step_up.step_up_required);
}

#[test]
fn receipt_preview_rejects_fractional_minor_remainder_and_overflow() {
    let non_integral = vec![WebCartLine {
        item_id: [0x33u8; UUID_LEN],
        sku: String::from("TEST"),
        item_name: String::from("Pecahan"),
        unit_price_minor: 3,
        qty_scaled: 1, // 3 * 1 / 10_000 != 0 remainder
    }];
    assert_eq!(
        build_receipt_preview_readonly(&non_integral, 0),
        Err(WebErrorCode::InvalidQuantityOrAmount)
    );

    let overflow = vec![WebCartLine {
        item_id: [0x44u8; UUID_LEN],
        sku: String::from("MAX"),
        item_name: String::from("Overflow"),
        unit_price_minor: i64::MAX,
        qty_scaled: 20_000,
    }];
    assert_eq!(
        build_receipt_preview_readonly(&overflow, 0),
        Err(WebErrorCode::AmountOverflow)
    );
}

#[test]
fn sale_and_sale_reversal_cbor_builders_roundtrip_with_atago_core() {
    let actor = [0xA1u8; UUID_LEN];
    let sale_event_id = [0xE1u8; UUID_LEN];
    let lines = vec![WebCartLine {
        item_id: [0x55u8; UUID_LEN],
        sku: String::from("MYK-2L"),
        item_name: String::from("Minyak Goreng 2L"),
        unit_price_minor: 36_000,
        qty_scaled: 10_000,
    }];

    let sale_cbor = match encode_vt_sale_payload_readonly(
        &actor,
        &lines,
        &[0xD1u8; UUID_LEN],
        &[0xC1u8; UUID_LEN],
    ) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    };
    assert_eq!(validate_deterministic_payload_readonly(&sale_cbor), Ok(()));
    let decoded_sale = match parse_sale_payload(&sale_cbor) {
        Ok(s) => s,
        Err(_) => unreachable!(),
    };
    assert_eq!(decoded_sale.total_minor, 36_000);

    let reversal_cbor = match encode_vt_sale_reversal_payload_readonly(
        &actor,
        &sale_event_id,
        &sale_cbor,
        &[[0xD2u8; UUID_LEN], [0xC2u8; UUID_LEN]],
    ) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    };
    let decoded_rev = match parse_sale_reversal_payload(&reversal_cbor) {
        Ok(r) => r,
        Err(_) => unreachable!(),
    };
    assert_eq!(decoded_rev.reversal_of.as_bytes(), &sale_event_id);
}

#[test]
fn vt_event_wire_codec_enforces_fido2_uv_and_distinct_approver() {
    let tenant = [0x10u8; UUID_LEN];
    let device = [0x20u8; UUID_LEN];
    let event = [0x30u8; UUID_LEN];
    let actor = [0x40u8; UUID_LEN];
    let lines = vec![WebCartLine {
        item_id: [0x55u8; UUID_LEN],
        sku: String::from("KOPI"),
        item_name: String::from("Kopi Sachet"),
        unit_price_minor: 2_500,
        qty_scaled: 40_000,
    }];
    let payload = match encode_vt_sale_payload_readonly(
        &actor,
        &lines,
        &[0x61u8; UUID_LEN],
        &[0x62u8; UUID_LEN],
    ) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    };

    let unverified_actor = WebFido2AssertionInput {
        actor_id: &actor,
        challenge_id: &[0x70u8; UUID_LEN],
        credential_id: &[0x71u8; 24],
        authenticator_data: &[0x72u8; 37],
        client_data_json: b"{\"type\":\"webauthn.get\"}",
        signature: &[0x73u8; 64],
        user_verified: false,
    };
    assert_eq!(
        encode_vt_event_request_cbor(&VtEventWireInput {
            tenant_id: &tenant,
            device_id: &device,
            event_id: &event,
            payload_cbor: &payload,
            actor: unverified_actor,
            approver: None,
        }),
        Err(WebErrorCode::Fido2UserVerificationRequired)
    );

    let verified_actor = WebFido2AssertionInput {
        actor_id: &actor,
        challenge_id: &[0x70u8; UUID_LEN],
        credential_id: &[0x71u8; 24],
        authenticator_data: &[0x72u8; 37],
        client_data_json: b"{\"type\":\"webauthn.get\"}",
        signature: &[0x73u8; 64],
        user_verified: true,
    };
    let same_approver = WebFido2AssertionInput {
        actor_id: &actor,
        challenge_id: &[0x80u8; UUID_LEN],
        credential_id: &[0x81u8; 24],
        authenticator_data: &[0x82u8; 37],
        client_data_json: b"{\"type\":\"webauthn.get\"}",
        signature: &[0x83u8; 64],
        user_verified: true,
    };
    assert_eq!(
        encode_vt_event_request_cbor(&VtEventWireInput {
            tenant_id: &tenant,
            device_id: &device,
            event_id: &event,
            payload_cbor: &payload,
            actor: verified_actor.clone(),
            approver: Some(same_approver),
        }),
        Err(WebErrorCode::ApproverMustDifferFromActor)
    );

    let distinct_approver = WebFido2AssertionInput {
        actor_id: &[0x99u8; UUID_LEN],
        challenge_id: &[0x80u8; UUID_LEN],
        credential_id: &[0x81u8; 24],
        authenticator_data: &[0x82u8; 37],
        client_data_json: b"{\"type\":\"webauthn.get\"}",
        signature: &[0x83u8; 64],
        user_verified: true,
    };
    let encoded_wire = match encode_vt_event_request_cbor(&VtEventWireInput {
        tenant_id: &tenant,
        device_id: &device,
        event_id: &event,
        payload_cbor: &payload,
        actor: verified_actor,
        approver: Some(distinct_approver),
    }) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    };
    assert!(decode_deterministic(&encoded_wire).is_ok());
}

#[test]
fn lane_b_policy_challenge_and_reply_codecs_decode_deterministic_cbor() {
    let policy_req = match encode_set_vt_policy_request_cbor(true) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    };
    assert!(decode_deterministic(&policy_req).is_ok());

    let tenant = [0x11u8; UUID_LEN];
    let device = [0x22u8; UUID_LEN];
    let actor = [0x33u8; UUID_LEN];
    let ch_req = match encode_vt_challenge_request_cbor(&tenant, &device, &actor) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    };
    assert!(decode_deterministic(&ch_req).is_ok());

    let policy_reply_cbor = match encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("tenant_id", CborValue::Bytes(&tenant)),
        ("vault_tier_policy", CborValue::Text("STANDARD")),
        ("web_virtual_terminal_enabled", CborValue::Uint(1)),
        ("server_now_micros", CborValue::Uint(1_700_000_000_000_000)),
    ])) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    };
    let parsed_policy = match decode_set_vt_policy_reply_cbor(&policy_reply_cbor) {
        Ok(p) => p,
        Err(_) => unreachable!(),
    };
    assert_eq!(parsed_policy.tenant_id, tenant);
    assert!(parsed_policy.web_virtual_terminal_enabled);

    let ch_id = [0x44u8; UUID_LEN];
    let ch_bytes = [0x55u8; 32];
    let ch_reply_cbor = match encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("tenant_id", CborValue::Bytes(&tenant)),
        ("device_id", CborValue::Bytes(&device)),
        ("actor_id", CborValue::Bytes(&actor)),
        ("challenge_id", CborValue::Bytes(&ch_id)),
        ("challenge", CborValue::Bytes(&ch_bytes)),
        ("expires_at_us", CborValue::Uint(1_700_000_060_000_000)),
        ("server_now_micros", CborValue::Uint(1_700_000_000_000_000)),
    ])) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    };
    let parsed_ch = match decode_vt_challenge_reply_cbor(&ch_reply_cbor) {
        Ok(c) => c,
        Err(_) => unreachable!(),
    };
    assert_eq!(parsed_ch.challenge_id, ch_id);
    assert_eq!(parsed_ch.challenge, ch_bytes);

    let ev_id = [0x66u8; UUID_LEN];
    let prev_h = [0x00u8; 32];
    let head_h = [0x77u8; 32];
    let act_wid = [0x88u8; UUID_LEN];
    let app_wid = [0x99u8; UUID_LEN];
    let ev_reply_cbor = match encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("tenant_id", CborValue::Bytes(&tenant)),
        ("device_id", CborValue::Bytes(&device)),
        ("event_id", CborValue::Bytes(&ev_id)),
        ("device_prev_hash", CborValue::Bytes(&prev_h)),
        ("device_head_hash", CborValue::Bytes(&head_h)),
        ("occurred_at_us", CborValue::Uint(1_700_000_001_000_000)),
        ("actor_witness_id", CborValue::Bytes(&act_wid)),
        ("approver_witness_id", CborValue::Bytes(&app_wid)),
        ("server_now_micros", CborValue::Uint(1_700_000_001_000_500)),
    ])) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    };
    let parsed_ev = match decode_vt_event_reply_cbor(&ev_reply_cbor) {
        Ok(e) => e,
        Err(_) => unreachable!(),
    };
    assert_eq!(parsed_ev.actor_witness_id, act_wid);
    assert_eq!(parsed_ev.approver_witness_id, Some(app_wid));
}

#[test]
fn readonly_hashes_and_wasm_abi_reject_forged_certificates() {
    assert_eq!(atago_wasm_abi_version(), ATAGO_WASM_ABI_VERSION);

    let tenant = [0x11u8; UUID_LEN];
    let actor = [0x22u8; UUID_LEN];
    let cert_cbor = match encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&tenant)),
        (KEY_ACTOR_ID, CborValue::Bytes(&actor)),
        (KEY_ACTIONS, CborValue::TextList(vec!["sale"])),
        (KEY_NOT_BEFORE, CborValue::Uint(100)),
        (KEY_NOT_AFTER, CborValue::Uint(1_000)),
    ])) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    };

    // RFC 8032 test 1 valid public key with forged signature must be rejected fail-closed.
    let valid_pub: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];
    let forged_sig = [0xABu8; 64];
    assert_eq!(
        verify_capability_cert_readonly(
            &cert_cbor,
            &forged_sig,
            &valid_pub,
            &tenant,
            "sale",
            500,
            false
        ),
        Err(WebErrorCode::InvalidCapabilityCert)
    );

    assert_eq!(atago_wasm_reset_buffers(), 0);
    for b in &cert_cbor {
        assert_eq!(atago_wasm_push_cert_byte(*b), 0);
    }
    for b in &forged_sig {
        assert_eq!(atago_wasm_push_sig_byte(*b), 0);
    }
    for b in &valid_pub {
        assert_eq!(atago_wasm_push_pub_byte(*b), 0);
    }
    for b in &tenant {
        assert_eq!(atago_wasm_push_tenant_byte(*b), 0);
    }
    let abi_res = atago_wasm_verify_loaded_sale_cert(500, 0);
    assert_eq!(abi_res, -WebErrorCode::InvalidCapabilityCert.as_i32());
    assert_eq!(
        atago_wasm_last_error_code(),
        WebErrorCode::InvalidCapabilityCert.as_i32()
    );

    // Device head & chain hash deterministic computation
    let lines = vec![WebCartLine {
        item_id: [0x55u8; UUID_LEN],
        sku: String::from("TEST"),
        item_name: String::from("Item"),
        unit_price_minor: 10_000,
        qty_scaled: 10_000,
    }];
    let payload = match encode_vt_sale_payload_readonly(
        &actor,
        &lines,
        &[0x61u8; UUID_LEN],
        &[0x62u8; UUID_LEN],
    ) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    };
    let dev_id = DeviceId::from_bytes([0x33u8; UUID_LEN]);
    let ev_id = EventId::from_bytes([0x44u8; UUID_LEN]);
    let pre = device_preimage(&dev_id, &ev_id, &Hash32::ZERO, 500, &payload);
    let head = match compute_device_head_readonly(&pre) {
        Ok(h) => h,
        Err(_) => unreachable!(),
    };
    assert_ne!(head, [0u8; 32]);

    let chain_h = match compute_chain_hash_readonly(
        &[0u8; 32],
        &[0u8; 32],
        &[0x44u8; UUID_LEN],
        &payload,
        500,
    ) {
        Ok(h) => h,
        Err(_) => unreachable!(),
    };
    assert_ne!(chain_h, [0u8; 32]);

    // Ensure CAP_CERT_SIGNATURE_PREFIX & enrollment codecs compile and validate lengths
    assert_eq!(CAP_CERT_SIGNATURE_PREFIX.len(), 18);
    assert!(
        encode_enroll_vt_device_request_cbor(&EnrollVtDeviceWireInput {
            device_id: &[0x22u8; UUID_LEN],
            ed25519_pub: &valid_pub,
            mldsa65_pub: &[0x11u8; MLDSA65_PUBKEY_LEN],
            lease_expires_at_us: 1_800_000_000_000_000,
        })
        .is_ok()
    );
    assert!(encode_issue_cap_cert_request_cbor(&IssueCapCertWireInput {
        cert_id: &[0x77u8; UUID_LEN],
        subject_actor_id: &actor,
        cert_cbor: &cert_cbor,
        owner_sig_ed25519: &forged_sig,
    })
    .is_ok());
}
