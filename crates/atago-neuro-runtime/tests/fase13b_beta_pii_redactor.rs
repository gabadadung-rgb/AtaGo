use atago_neuro_runtime::{
    build_allowlist_redaction_preview, confirm_vlm_payload, BoundedRedactedCrop,
    ConfirmedCloudVlmPayload, NeuroRuntimeError, NormalizedBox, ReceiptZoneInput, ReceiptZoneRow,
};

fn row(idx: u16, y: u16, h: u16, item: &str, qty: &str, uom: &str, price: &str) -> ReceiptZoneRow {
    ReceiptZoneRow {
        row_index: idx,
        bbox: NormalizedBox::new(100, y, 8_000, h).expect("box"),
        item_text: item.to_owned(),
        qty_text: qty.to_owned(),
        uom_text: uom.to_owned(),
        price_text: price.to_owned(),
    }
}

#[test]
fn allowlist_prunes_header_footer_scrubs_pii_and_enforces_opt_in_confirmation() {
    let input = ReceiptZoneInput {
        line_zone_y_min: 2_000,
        line_zone_y_max: 7_500,
        rows: vec![
            // Outside top zone (header store/customer)
            row(0, 500, 400, "Toko Makmur Jl Merdeka", "", "", ""),
            // Inside zone but identity/account keyword -> pruned
            row(1, 2_200, 400, "Pelanggan: Budi Santoso", "", "", ""),
            row(2, 2_700, 400, "Rek BCA 1234567890", "", "", ""),
            // Legitimate item with residual phone + email + NIK -> scrubbed
            row(
                3,
                3_500,
                500,
                "Indomie Goreng 0812-3456-7890 budi@warung.id 3201123456780001",
                "2",
                "bks",
                "7000",
            ),
            // Legitimate item with space-separated phone -> scrubbed
            row(
                4,
                4_500,
                500,
                "Minyak 1L +62 812 9988 7766",
                "1",
                "btl",
                "18000",
            ),
            // Outside bottom zone (footer)
            row(5, 8_000, 400, "Terima kasih telah berbelanja", "", "", ""),
        ],
        crops: vec![BoundedRedactedCrop {
            hole_id: 1,
            bbox: NormalizedBox::new(200, 3_500, 2_000, 500).expect("crop box"),
            luma_bytes: vec![0x55; 64],
        }],
    };

    let preview = build_allowlist_redaction_preview(&input).expect("preview ok");
    assert_eq!(preview.pruned_row_count, 4);
    assert_eq!(preview.lines.len(), 2);
    assert_eq!(preview.redaction_count, 4);

    let l0 = &preview.lines[0].item_text;
    assert!(!l0.contains("0812"));
    assert!(!l0.contains("budi@warung.id"));
    assert!(!l0.contains("3201123456780001"));
    assert!(l0.contains("Indomie Goreng"));
    assert!(l0.contains("<REDACTED>"));

    let l1 = &preview.lines[1].item_text;
    assert!(!l1.contains("+62"));
    assert!(!l1.contains("9988"));
    assert!(l1.contains("Minyak 1L"));

    // Debug output must not leak raw receipt item text.
    let dbg = format!("{preview:?}");
    assert!(!dbg.contains("Indomie"));

    // Opt-in disabled fails closed.
    assert_eq!(
        confirm_vlm_payload(preview.clone(), false, true, preview.preview_digest),
        Err(NeuroRuntimeError::CloudOptInDisabled)
    );
    // Missing human confirmation fails closed.
    assert_eq!(
        confirm_vlm_payload(preview.clone(), true, false, preview.preview_digest),
        Err(NeuroRuntimeError::HumanConfirmationRequired)
    );
    // Wrong preview digest fails closed.
    assert_eq!(
        confirm_vlm_payload(preview.clone(), true, true, [0xAA; 32]),
        Err(NeuroRuntimeError::PreviewDigestMismatch)
    );

    // Approved confirmation succeeds and wire round-trips cleanly.
    let expected_digest = preview.preview_digest;
    let confirmed = confirm_vlm_payload(preview, true, true, expected_digest).expect("confirmed");
    let wire = confirmed.encode_wire().expect("encode");
    let decoded = ConfirmedCloudVlmPayload::decode_wire(&wire).expect("decode");
    assert_eq!(decoded, confirmed);
}

#[test]
fn rejects_crops_outside_item_zone_and_oversized_crops() {
    let outside = ReceiptZoneInput {
        line_zone_y_min: 2_000,
        line_zone_y_max: 7_000,
        rows: vec![row(0, 3_000, 400, "Gula Pasir 1kg", "1", "kg", "17500")],
        crops: vec![BoundedRedactedCrop {
            hole_id: 7,
            bbox: NormalizedBox::new(100, 1_000, 500, 500).expect("box"),
            luma_bytes: vec![1u8; 16],
        }],
    };
    assert_eq!(
        build_allowlist_redaction_preview(&outside),
        Err(NeuroRuntimeError::CropOutsideAllowedZone)
    );

    let oversize = ReceiptZoneInput {
        line_zone_y_min: 2_000,
        line_zone_y_max: 7_000,
        rows: vec![row(0, 3_000, 400, "Gula Pasir 1kg", "1", "kg", "17500")],
        crops: vec![BoundedRedactedCrop {
            hole_id: 8,
            bbox: NormalizedBox::new(100, 3_000, 500, 500).expect("box"),
            luma_bytes: vec![1u8; 131_073],
        }],
    };
    assert_eq!(
        build_allowlist_redaction_preview(&oversize),
        Err(NeuroRuntimeError::RedactedCropTooLarge)
    );
}
