//! End-to-end Cashier Zero-HPP, Owner Deferred VLM Inbox, Cloud VLM 1:1 wire, & PinWipe flows
//! for Scenario 32 (ADR-0173).

use std::fs;
use std::sync::Arc;

use atago_client_engine::{
    decode_client_ai_extract_reply, encode_client_ai_extract_request, ClientEngineError,
    CropAssistCorrectionRequest, DraftApplyOutcome, EnqueueDeferredVlmRequest, Intent,
    OwnerSessionProof, UnlockOwnerVaultV2Request, UnlockVaultV2Request,
    OWNER_HPP_CAPABILITY_ACTION,
};
use atago_core::ids::ItemId;
use atago_core::pos_m1::EVENT_TYPE_SALE;
use atago_core::vault_v2::types::ActorId as V2ActorId;
use atago_neuro_core::{
    BootstrapItemDraft, CropBbox, DraftLine, DraftTicket, DraftTotals, FieldProof, LinePricing,
    MatchedSku, SourceTier, TypedHole, TypedHoleKind,
};
use atago_neuro_memory::{CASHIER_DB_FILENAME, OWNER_DB_FILENAME};
use atago_neuro_runtime::{
    BoundedRedactedCrop, NeuroOperatingMode, NormalizedBox, ReceiptZoneInput, ReceiptZoneRow,
};
use atago_server::heavy_brain_error::HeavyBrainError;
use atago_server::heavy_brain_mock::{MockSimVlm, MOCK_SIM_VLM_PROVIDER_CODE};
use atago_server::heavy_brain_port::{HeavyBrainAdapterRegistry, HeavyBrainServerPort};
use atago_server::heavy_brain_types::{AiExtractLinesReply, HeavyBrainExtractCall};
use atago_server::heavy_brain_wire::{
    compute_ai_request_blake3, decode_ai_extract_lines_request, encode_ai_extract_lines_reply,
};
use atago_server::payment_gateway_types::ServerRuntimeProfile;
use atago_sim::error::SimError;
use zeroize::Zeroizing;

use crate::harness::{map_engine_err, sign_owner_cert, S32Harness, BASE_WALL_MICROS, S32_PIN};

/// Deterministic-only summary (explicitly excludes CSPRNG XChaCha20 nonce/ciphertext bytes).
pub struct NeuroE2eSummary {
    pub cart_qty_scaled: u64,
    pub cart_grand_total_minor: i64,
    pub bootstrap_grand_total_minor: i64,
    pub vlm_request_blake3: [u8; 32],
    pub vlm_preview_digest: [u8; 32],
    pub vlm_redaction_count: u32,
    pub vlm_output_tokens: u32,
    pub extracted_item_text: String,
    pub pin_wipe_purged_both_dbs: bool,
}

fn ensure(cond: bool, msg: &str) -> Result<(), SimError> {
    if cond {
        Ok(())
    } else {
        Err(SimError::Invariant(msg.to_owned()))
    }
}

pub fn run_cashier_owner_cloud_and_pin_wipe(
    h: &mut S32Harness,
) -> Result<NeuroE2eSummary, SimError> {
    let active_item_id = ItemId::from_bytes(h.rng.derive_uuid(b"s32_active_item"));
    let inactive_item_id = ItemId::from_bytes(h.rng.derive_uuid(b"s32_inactive_item"));
    let unit_price = 3_500i64 + i64::try_from(h.rng.next_u64() % 500).unwrap_or(0);
    let cart_total = unit_price.saturating_mul(2);

    h.time.tick_secs(1);
    h.engine
        .dispatch_local(Intent::UpsertCatalogItem {
            item_id: active_item_id,
            sku: Some("IND-S32".to_owned()),
            item_name: Some("Indomie Goreng S32".to_owned()),
            selling_price_minor: Some(unit_price),
            is_active: Some(true),
        })
        .map_err(|(e, _)| map_engine_err(e))?;
    h.time.tick_secs(1);
    h.engine
        .dispatch_local(Intent::UpsertCatalogItem {
            item_id: inactive_item_id,
            sku: Some("OLD-S32".to_owned()),
            item_name: Some("Produk Nonaktif".to_owned()),
            selling_price_minor: Some(5_000),
            is_active: Some(false),
        })
        .map_err(|(e, _)| map_engine_err(e))?;

    let snap_hash = h
        .engine
        .current_neuro_catalog_snapshot_hash()
        .map_err(map_engine_err)?;
    let cashier_epoch = h.engine.active_neuro_epoch();
    let proof = FieldProof::new(
        CropBbox::new(100, 100, 2_000, 400).map_err(|e| SimError::Invariant(e.to_string()))?,
        SourceTier::Tier0Exact,
        9_700,
        cashier_epoch,
        snap_hash,
    )
    .map_err(|e| SimError::Invariant(e.to_string()))?;

    // 1. Cashier SaleCart draft -> confirmation gate + double-tap idempotency.
    let sale_draft_id = h.rng.derive_uuid(b"s32_sale_draft");
    let sale_line = DraftLine::new(
        MatchedSku::catalog_item(*active_item_id.as_bytes())
            .map_err(|e| SimError::Invariant(e.to_string()))?,
        20_000,
        "pcs".to_owned(),
        LinePricing {
            unit_price_minor: unit_price,
            line_discount_minor: 0,
            line_total_minor: cart_total,
        },
        false,
        proof,
    )
    .map_err(|e| SimError::Invariant(e.to_string()))?;
    let totals = DraftTotals::new(cart_total, 0, 0, 0, 0, cart_total)
        .map_err(|e| SimError::Invariant(e.to_string()))?;
    h.engine
        .stage_neuro_draft_ticket(
            sale_draft_id,
            DraftTicket::SaleCart {
                lines: vec![sale_line],
                totals,
                ticket_proof: proof,
            },
        )
        .map_err(map_engine_err)?;
    ensure(
        matches!(
            h.engine
                .confirm_draft_ticket(sale_draft_id, cashier_epoch, false),
            Err(ClientEngineError::NeuroDraftConfirmationRequired)
        ),
        "unconfirmed SaleCart must fail closed",
    )?;
    let first_confirm = h
        .engine
        .confirm_draft_ticket(sale_draft_id, cashier_epoch, true)
        .map_err(map_engine_err)?;
    let second_confirm = h
        .engine
        .confirm_draft_ticket(sale_draft_id, cashier_epoch, true)
        .map_err(map_engine_err)?;
    ensure(
        first_confirm
            == DraftApplyOutcome::SaleCartStaged {
                draft_id: sale_draft_id,
                added_lines: 1,
                grand_total_minor: cart_total,
                idempotent_replay: false,
            },
        "first confirm must stage 1 line",
    )?;
    ensure(
        second_confirm
            == DraftApplyOutcome::SaleCartStaged {
                draft_id: sale_draft_id,
                added_lines: 1,
                grand_total_minor: cart_total,
                idempotent_replay: true,
            },
        "second confirm must be idempotent replay",
    )?;
    let view = h.engine.view_state();
    let cart_qty_scaled = view.cart.lines.first().map_or(0, |l| l.qty_scaled);
    ensure(
        view.cart.lines.len() == 1 && cart_qty_scaled == 20_000,
        "double-tap must never duplicate cart quantity",
    )?;

    // 2. Cashier 1-tap Crop-Assist rejects inactive/unknown SKU, writes alias only to cashier DB.
    let hole_draft_id = h.rng.derive_uuid(b"s32_hole_draft");
    let hole = TypedHole::new(
        1,
        TypedHoleKind::UnresolvedSku,
        CropBbox::new(100, 200, 1_000, 300).map_err(|e| SimError::Invariant(e.to_string()))?,
        "indomi s32".to_owned(),
        proof,
    )
    .map_err(|e| SimError::Invariant(e.to_string()))?;
    h.engine
        .stage_neuro_draft_ticket(
            hole_draft_id,
            DraftTicket::ClarificationRequired {
                holes: vec![hole],
                ticket_proof: proof,
            },
        )
        .map_err(map_engine_err)?;
    ensure(
        matches!(
            h.engine
                .apply_crop_assist_correction(CropAssistCorrectionRequest {
                    draft_id: hole_draft_id,
                    hole_id: 1,
                    expected_epoch: cashier_epoch,
                    corrected_text: "indomi s32".to_owned(),
                    matched_item_id: Some(*inactive_item_id.as_bytes()),
                    alias_weight_bps: 9_000,
                    crystallize: None,
                }),
            Err(ClientEngineError::ItemInactive)
        ),
        "crop-assist must reject inactive SKU",
    )?;
    let crop_out = h
        .engine
        .apply_crop_assist_correction(CropAssistCorrectionRequest {
            draft_id: hole_draft_id,
            hole_id: 1,
            expected_epoch: cashier_epoch,
            corrected_text: "indomi s32".to_owned(),
            matched_item_id: Some(*active_item_id.as_bytes()),
            alias_weight_bps: 9_500,
            crystallize: None,
        })
        .map_err(map_engine_err)?;
    ensure(
        crop_out.alias_persisted && crop_out.remaining_holes == 0,
        "crop-assist must persist alias and resolve hole",
    )?;
    ensure(
        h.dir.path().join(CASHIER_DB_FILENAME).exists()
            && !h.dir.path().join(OWNER_DB_FILENAME).exists(),
        "cashier crop-assist must never create neuro_owner.db",
    )?;

    // 3. Cashier denied Owner-only PII redaction & Deferred VLM Inbox.
    let zone = ReceiptZoneInput {
        line_zone_y_min: 1_000,
        line_zone_y_max: 8_000,
        rows: vec![
            ReceiptZoneRow {
                row_index: 0,
                bbox: NormalizedBox::new(100, 300, 5_000, 300)
                    .map_err(|e| SimError::Invariant(e.to_string()))?,
                item_text: "Pelanggan: Pak Budi WA 081234567890".to_owned(),
                qty_text: String::new(),
                uom_text: String::new(),
                price_text: String::new(),
            },
            ReceiptZoneRow {
                row_index: 1,
                bbox: NormalizedBox::new(100, 2_200, 7_000, 500)
                    .map_err(|e| SimError::Invariant(e.to_string()))?,
                item_text: "Semen Tiga Roda 50kg 081234567890".to_owned(),
                qty_text: "10".to_owned(),
                uom_text: "sak".to_owned(),
                price_text: "65000".to_owned(),
            },
        ],
        crops: vec![BoundedRedactedCrop {
            hole_id: 1,
            bbox: NormalizedBox::new(100, 2_200, 2_000, 500)
                .map_err(|e| SimError::Invariant(e.to_string()))?,
            luma_bytes: vec![0x3Cu8; 64],
        }],
    };
    let denied_preview_id = h.rng.derive_uuid(b"s32_denied_preview");
    ensure(
        matches!(
            h.engine.preview_vlm_redaction(denied_preview_id, &zone),
            Err(ClientEngineError::OwnerRoleRequired)
        ),
        "cashier must be denied preview_vlm_redaction",
    )?;
    ensure(
        matches!(
            h.engine.list_deferred_vlm_inbox(10),
            Err(ClientEngineError::OwnerRoleRequired)
        ),
        "cashier must be denied list_deferred_vlm_inbox",
    )?;

    // 4. Shift-change -> Owner unlock -> BootstrapAndStockIn handoff + Deferred VLM Inbox.
    let _ = h.engine.lock_shift_change();
    let (owner_cert, owner_sig) = sign_owner_cert(
        &h.owner_seed,
        h.world.tenant_id(),
        *h.owner.actor_id.as_bytes(),
        vec![EVENT_TYPE_SALE, OWNER_HPP_CAPABILITY_ACTION],
    )?;
    h.engine
        .dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(*h.owner.actor_id.as_bytes()),
            pin: Zeroizing::new(S32_PIN.to_vec()),
            cert_validity: h.cert_window,
            proof: OwnerSessionProof::DirectOwnerKey {
                cert_cbor: owner_cert,
                owner_sig_ed25519: owner_sig,
                required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
            },
        }))
        .map_err(|(e, _)| map_engine_err(e))?;

    let owner_epoch = h.engine.active_neuro_epoch();
    ensure(
        owner_epoch > cashier_epoch,
        "owner neuro epoch must strictly increase",
    )?;
    let owner_proof = FieldProof::new(
        CropBbox::new(100, 100, 2_000, 400).map_err(|e| SimError::Invariant(e.to_string()))?,
        SourceTier::Tier0Exact,
        9_600,
        owner_epoch,
        snap_hash,
    )
    .map_err(|e| SimError::Invariant(e.to_string()))?;

    let boot_id = h.rng.derive_uuid(b"s32_bootstrap_draft");
    let boot_item = BootstrapItemDraft::new(
        "Semen Tiga Roda 50kg".to_owned(),
        "sak".to_owned(),
        72_000,
        100_000,
        Some(65_000),
        owner_proof,
    )
    .map_err(|e| SimError::Invariant(e.to_string()))?;
    h.engine
        .stage_neuro_draft_ticket(
            boot_id,
            DraftTicket::BootstrapAndStockIn {
                supplier_label: Some("TB Makmur".to_owned()),
                items: vec![boot_item],
                totals: DraftTotals::new(650_000, 0, 0, 0, 0, 650_000)
                    .map_err(|e| SimError::Invariant(e.to_string()))?,
                ticket_proof: owner_proof,
            },
        )
        .map_err(map_engine_err)?;
    let boot_out = h
        .engine
        .confirm_draft_ticket(boot_id, owner_epoch, true)
        .map_err(map_engine_err)?;
    ensure(
        boot_out
            == DraftApplyOutcome::OwnerBootstrapHandoff {
                draft_id: boot_id,
                supplier_label: Some("TB Makmur".to_owned()),
                item_count: 1,
                grand_total_minor: 650_000,
                idempotent_replay: false,
            },
        "expected OwnerBootstrapHandoff",
    )?;

    // 5. Owner PII redaction -> XChaCha20-Poly1305 Deferred VLM Inbox -> 0 plaintext on disk.
    let preview_id = h.rng.derive_uuid(b"s32_vlm_preview");
    let queue_id = h.rng.derive_uuid(b"s32_vlm_queue");
    let prev = h
        .engine
        .preview_vlm_redaction(preview_id, &zone)
        .map_err(map_engine_err)?;
    ensure(
        prev.pruned_row_count == 1 && prev.redaction_count == 1,
        "expected 1 pruned header row and 1 scrubbed phone token",
    )?;
    let _queued = h
        .engine
        .enqueue_deferred_vlm_confirmed(EnqueueDeferredVlmRequest {
            preview_id,
            queue_id,
            expected_epoch: owner_epoch,
            cloud_opt_in_enabled: true,
            confirmed_by_human: true,
            confirmed_preview_digest: prev.preview_digest,
        })
        .map_err(map_engine_err)?;

    let raw_owner_db = fs::read(h.dir.path().join(OWNER_DB_FILENAME))?;
    ensure(
        !raw_owner_db.windows(5).any(|w| w == b"Semen")
            && !raw_owner_db.windows(12).any(|w| w == b"081234567890"),
        "neuro_owner.db on disk must never contain plaintext receipt or PII bytes",
    )?;

    // 6. Reconnect: unseal AEAD -> 1:1 client/server CBOR wire -> Production guard + MockSimVlm.
    let opened = h
        .engine
        .open_deferred_vlm_payload(queue_id)
        .map_err(map_engine_err)?;
    ensure(
        *opened.request_blake3() == prev.request_blake3
            && *opened.preview_digest() == prev.preview_digest,
        "unsealed deferred VLM payload digest mismatch",
    )?;
    let wire_req = encode_client_ai_extract_request(&opened).map_err(map_engine_err)?;
    let server_req = decode_ai_extract_lines_request(&wire_req)
        .map_err(|e| SimError::Invariant(format!("server decode failed: {e:?}")))?;
    ensure(
        server_req.request_blake3 == *opened.request_blake3()
            && compute_ai_request_blake3(&server_req.lines, &server_req.crops)
                == *opened.request_blake3(),
        "client/server request_blake3 must match bit-for-bit",
    )?;

    ensure(
        matches!(
            MockSimVlm::new(ServerRuntimeProfile::Production),
            Err(HeavyBrainError::MockAdapterForbiddenInProduction)
        ),
        "Production profile must reject MockSimVlm construction fail-closed",
    )?;
    let mock = Arc::new(
        MockSimVlm::new(ServerRuntimeProfile::TestSimulation)
            .map_err(|e| SimError::Invariant(e.to_string()))?,
    );
    let mut prod_reg = HeavyBrainAdapterRegistry::new(ServerRuntimeProfile::Production);
    ensure(
        prod_reg.register(Arc::clone(&mock) as Arc<dyn HeavyBrainServerPort>)
            == Err(HeavyBrainError::MockAdapterForbiddenInProduction),
        "Production registry must reject MockSimVlm fail-closed",
    )?;

    let mut sim_reg = HeavyBrainAdapterRegistry::new(ServerRuntimeProfile::TestSimulation);
    sim_reg
        .register(mock as Arc<dyn HeavyBrainServerPort>)
        .map_err(|e| SimError::Invariant(e.to_string()))?;
    let adapter = sim_reg
        .resolve(MOCK_SIM_VLM_PROVIDER_CODE)
        .map_err(|e| SimError::Invariant(e.to_string()))?;
    let extracted = adapter
        .extract_lines(&HeavyBrainExtractCall {
            request_blake3: server_req.request_blake3,
            lines: &server_req.lines,
            crops: &server_req.crops,
            max_output_tokens: 512,
        })
        .map_err(|e| SimError::Invariant(e.to_string()))?;
    let server_reply_cbor = encode_ai_extract_lines_reply(&AiExtractLinesReply {
        provider_code: MOCK_SIM_VLM_PROVIDER_CODE.to_owned(),
        request_blake3: server_req.request_blake3,
        cache_hit: false,
        output_tokens: extracted.output_tokens,
        requests_used: 1,
        daily_request_quota: 100,
        lines: extracted.lines,
        server_now_micros: BASE_WALL_MICROS,
    })
    .map_err(|e| SimError::Invariant(format!("encode reply failed: {e:?}")))?;
    let client_reply =
        decode_client_ai_extract_reply(&server_reply_cbor).map_err(map_engine_err)?;
    let extracted_item_text = client_reply
        .lines
        .first()
        .map(|l| l.item_text.clone())
        .ok_or_else(|| SimError::Invariant("missing extracted line".into()))?;
    ensure(
        !extracted_item_text.contains("081234567890"),
        "extracted line must remain free of scrubbed PII",
    )?;

    // 7. Downgrade Owner -> Cashier, verify 2x crash guard, then PinWipe purges BOTH neuro DBs.
    h.engine
        .dispatch_local(Intent::DowngradeToCashier)
        .map_err(|(e, _)| map_engine_err(e))?;
    ensure(
        h.engine.active_neuro_epoch() > owner_epoch,
        "downgrade must advance neuro epoch",
    )?;
    ensure(
        matches!(
            h.engine.list_deferred_vlm_inbox(10),
            Err(ClientEngineError::OwnerRoleRequired)
        ),
        "downgraded cashier must lose access to Owner VLM inbox",
    )?;
    ensure(
        h.engine.record_neuro_worker_crash() == NeuroOperatingMode::Active
            && h.engine.record_neuro_worker_crash() == NeuroOperatingMode::DegradedManualTier0,
        "client engine 2x crash guard must degrade to DegradedManualTier0",
    )?;

    for i in 0..5u64 {
        h.mono_ms
            .store(10_000 + i * 600_000, std::sync::atomic::Ordering::Relaxed);
        let _ = h
            .engine
            .dispatch_local(Intent::UnlockVaultV2(UnlockVaultV2Request {
                actor_id: V2ActorId(*h.cashier.actor_id.as_bytes()),
                pin: Zeroizing::new(b"000000".to_vec()),
                cert_validity: h.cert_window,
            }));
    }
    let pin_wipe_purged_both_dbs = !h.dir.path().join(CASHIER_DB_FILENAME).exists()
        && !h.dir.path().join(OWNER_DB_FILENAME).exists();
    ensure(
        pin_wipe_purged_both_dbs,
        "PinWipe must physically purge both neuro_cashier.db and neuro_owner.db",
    )?;

    Ok(NeuroE2eSummary {
        cart_qty_scaled,
        cart_grand_total_minor: cart_total,
        bootstrap_grand_total_minor: 650_000,
        vlm_request_blake3: prev.request_blake3,
        vlm_preview_digest: prev.preview_digest,
        vlm_redaction_count: prev.redaction_count,
        vlm_output_tokens: client_reply.output_tokens,
        extracted_item_text,
        pin_wipe_purged_both_dbs,
    })
}
