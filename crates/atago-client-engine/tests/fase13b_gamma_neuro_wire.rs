use atago_client_engine::{
    decode_client_ai_extract_reply, decode_client_ai_usage_status_reply,
    encode_client_ai_extract_request, encode_client_ai_policy_upsert_request,
    encode_client_ai_usage_status_request, ClientAiPolicyUpsertInput,
};
use atago_neuro_runtime::{
    build_allowlist_redaction_preview, confirm_vlm_payload, BoundedRedactedCrop, NormalizedBox,
    ReceiptZoneInput, ReceiptZoneRow,
};
use atago_server::heavy_brain_types::{AiExtractLinesReply, AiExtractedLine, AiUsageStatusReply};
use atago_server::heavy_brain_wire::{
    compute_ai_request_blake3, decode_ai_extract_lines_request, decode_ai_policy_upsert_request,
    decode_ai_usage_status_request, encode_ai_extract_lines_reply, encode_ai_usage_status_reply,
};

#[test]
fn client_and_server_ai_wire_and_request_blake3_match_bit_for_bit_including_512kib_crops() {
    let input = ReceiptZoneInput {
        line_zone_y_min: 1_000,
        line_zone_y_max: 8_000,
        rows: vec![
            ReceiptZoneRow {
                row_index: 0,
                bbox: NormalizedBox::new(100, 2_000, 7_000, 500).expect("box"),
                item_text: "Indomie Goreng 0812-1111-2222".to_owned(),
                qty_text: "5".to_owned(),
                uom_text: "bks".to_owned(),
                price_text: "17500".to_owned(),
            },
            ReceiptZoneRow {
                row_index: 1,
                bbox: NormalizedBox::new(100, 3_000, 7_000, 500).expect("box"),
                item_text: "Gula Pasir 1kg".to_owned(),
                qty_text: "2".to_owned(),
                uom_text: "kg".to_owned(),
                price_text: "35000".to_owned(),
            },
        ],
        crops: (0..4u32)
            .map(|idx| BoundedRedactedCrop {
                hole_id: idx + 1,
                bbox: NormalizedBox::new(100, 2_000 + (idx as u16) * 500, 1_000, 400).expect("cb"),
                luma_bytes: vec![(idx as u8).wrapping_add(0x30); 131_072],
            })
            .collect(),
    };

    let preview = build_allowlist_redaction_preview(&input).expect("preview");
    let digest = preview.preview_digest;
    let confirmed = confirm_vlm_payload(preview, true, true, digest).expect("confirm");

    let wire_req = encode_client_ai_extract_request(&confirmed).expect("client encode");
    let server_req = decode_ai_extract_lines_request(&wire_req).expect("server decode");
    assert_eq!(server_req.request_blake3, *confirmed.request_blake3());
    assert_eq!(
        compute_ai_request_blake3(&server_req.lines, &server_req.crops),
        *confirmed.request_blake3()
    );
    assert_eq!(server_req.lines.len(), 2);
    assert_eq!(server_req.crops.len(), 4);
    assert!(!server_req.lines[0].item_text.contains("0812"));

    let server_reply = AiExtractLinesReply {
        provider_code: "mock_sim_vlm".to_owned(),
        request_blake3: server_req.request_blake3,
        cache_hit: false,
        output_tokens: 112,
        requests_used: 1,
        daily_request_quota: 100,
        lines: vec![AiExtractedLine {
            row_index: 0,
            item_text: "Indomie Goreng <REDACTED>".to_owned(),
            qty_text: "5".to_owned(),
            uom_text: "bks".to_owned(),
            price_text: "17500".to_owned(),
            confidence_bps: 9_400,
        }],
        server_now_micros: 1_750_000_000_000_000,
    };
    let wire_reply = encode_ai_extract_lines_reply(&server_reply).expect("server enc reply");
    let client_reply = decode_client_ai_extract_reply(&wire_reply).expect("client dec reply");
    assert_eq!(client_reply.request_blake3, *confirmed.request_blake3());
    assert_eq!(client_reply.lines.len(), 1);
    assert_eq!(client_reply.output_tokens, 112);

    let pol_wire = encode_client_ai_policy_upsert_request(&ClientAiPolicyUpsertInput {
        enabled: true,
        provider_code: "mock_sim_vlm".to_owned(),
        daily_request_quota: 250,
        max_output_tokens: 1024,
        dedup_ttl_secs: 3600,
    })
    .expect("pol enc");
    let srv_pol = decode_ai_policy_upsert_request(&pol_wire).expect("pol dec");
    assert!(srv_pol.enabled);
    assert_eq!(srv_pol.daily_request_quota, 250);

    let usage_req = encode_client_ai_usage_status_request().expect("u req");
    decode_ai_usage_status_request(&usage_req).expect("srv u dec");
    let usage_wire = encode_ai_usage_status_reply(&AiUsageStatusReply {
        enabled: true,
        provider_code: "mock_sim_vlm".to_owned(),
        daily_request_quota: 250,
        max_output_tokens: 1024,
        dedup_ttl_secs: 3600,
        requests_used: 3,
        cache_hits: 2,
        tokens_used: 384,
        server_now_micros: 1_750_000_000_000_000,
    })
    .expect("u enc");
    let client_usage = decode_client_ai_usage_status_reply(&usage_wire).expect("u dec");
    assert_eq!(client_usage.requests_used, 3);
    assert_eq!(client_usage.cache_hits, 2);
    assert_eq!(client_usage.tokens_used, 384);
}
