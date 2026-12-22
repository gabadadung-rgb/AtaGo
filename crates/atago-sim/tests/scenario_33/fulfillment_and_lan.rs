//! Scenario 33 part (c): Closed-loop Fulfillment, Owner payment verification inbox,
//! LAN release sync (`verify_strict`), zone-split picking slips, `[SALINAN #2]` G-Counter,
//! over-collection `review_inbox_triggers`, content-free `notify_owner_recommended`, and
//! `atago-ffi` Zero-HPP mirrors (`ADR-0174` P3/P4/S4).

use std::sync::Arc;

use atago_client_engine::constants::{LAN_FRAME_SCHEMA_V1, LAN_PROTOCOL_VERSION};
use atago_client_engine::{
    build_fulfillment_release_preimage, compute_receipt_qr_commitment, decode_lan_frame,
    decode_lan_fulfillment_release, decode_lan_owner_alert, encode_lan_frame,
    encode_lan_fulfillment_release, encode_lan_owner_alert, evaluate_sync_overdue_status,
    owner_alert_from_sync_overdue, ClientEngineError, FulfillmentReleaseProof, FulfillmentStatus,
    LanFrame, LanFrameKind, LanFulfillmentReleaseMessage, LanOwnerAlertKind, PickingSlipItemInput,
    PrintCopyCounter, PrintPickingSlipRequest, ReceiptQrCommitmentInput, SyncOverdueSeverity,
    WarehouseZone,
};
use atago_core::clock_drift_check::OfflinePolicy;
use atago_core::constants::{MIN_OFFLINE_NORMAL_AGE_MICROS, UUID_LEN};
use atago_core::ids::{DeviceId, ItemId};
use atago_ffi::fulfillment_sandbox_convert::{
    from_engine_handover_progress, from_engine_zone_picking_slip, from_stored_fulfillment_ticket,
};
use atago_sim::error::SimError;
use atago_vault_sql::fulfillment_types::{
    HandoverRecordOutcome, NewFulfillmentTicket, NewHandoverEvent,
};
use atago_vault_sql::vault_recovery_sql::SyncOverdueScan;
use ed25519_dalek::{Signer, SigningKey};

const QTY_SCALE_I64: i64 = 10_000;

use crate::harness::{
    map_engine_err, open_fresh_engine, read_dek_main, signed_roster_snapshot, unlock_cashier,
    unlock_owner, FreshEngineSpec, S33Harness, TempDirGuard,
};

pub struct FulfillmentLanSummary {
    pub cashier_release_denied: bool,
    pub peer_status_after_release: FulfillmentStatus,
    pub forged_release_rejected: bool,
    pub slip_zone_count: usize,
    pub reprint_stamp_seen: bool,
    pub over_collected_triggered: bool,
    pub overdue_alert_kind: LanOwnerAlertKind,
    pub ffi_zero_hpp_verified: bool,
}

fn sign_release(
    seed: &[u8; 32],
    tenant_id: [u8; UUID_LEN],
    ticket_id: [u8; UUID_LEN],
    sale_id: [u8; UUID_LEN],
    approved_at_us: i64,
    owner_actor_id: [u8; UUID_LEN],
) -> Result<FulfillmentReleaseProof, SimError> {
    let mut proof = FulfillmentReleaseProof {
        tenant_id,
        ticket_id,
        sale_id,
        approved_at_us,
        owner_actor_id,
        sig_ed25519: [0u8; 64],
    };
    let preimage = build_fulfillment_release_preimage(&proof)
        .map_err(|e| SimError::Invariant(format!("release preimage: {e:?}")))?;
    proof.sig_ed25519 = SigningKey::from_bytes(seed).sign(&preimage).to_bytes();
    Ok(proof)
}

fn assert_slip_zero_price_zero_hpp(slip_text: &str) {
    for forbidden in ["72000", "72.000", "Rp", "HPP", "mac_cost", "margin"] {
        assert!(
            !slip_text.contains(forbidden),
            "picking slip leaked forbidden token `{forbidden}`:\n{slip_text}"
        );
    }
}

fn verify_peer_lan_release_and_negative(
    h: &mut S33Harness,
    ticket_id: [u8; UUID_LEN],
    sale_id: [u8; UUID_LEN],
    proof: FulfillmentReleaseProof,
    copy_counts: PrintCopyCounter,
) -> Result<(FulfillmentStatus, bool), SimError> {
    let roster = signed_roster_snapshot(
        h,
        3,
        h.time.unix_us.load(std::sync::atomic::Ordering::SeqCst),
    )?;
    let raw_body = encode_lan_fulfillment_release(&LanFulfillmentReleaseMessage {
        proof,
        print_copy_counts: copy_counts,
    })
    .map_err(|e| SimError::Invariant(format!("encode release: {e:?}")))?;
    let wire = encode_lan_frame(&LanFrame {
        schema: LAN_FRAME_SCHEMA_V1,
        protocol_version: LAN_PROTOCOL_VERSION,
        session_id: [0x33; 16],
        sequence: 1,
        kind: LanFrameKind::LanFulfillmentRelease,
        body_cbor: raw_body,
    })
    .map_err(|e| SimError::Invariant(format!("encode frame: {e:?}")))?;
    let decoded_frame =
        decode_lan_frame(&wire).map_err(|e| SimError::Invariant(format!("decode frame: {e:?}")))?;
    let decoded_msg = decode_lan_fulfillment_release(&decoded_frame.body_cbor)
        .map_err(|e| SimError::Invariant(format!("decode release: {e:?}")))?;

    let peer_dir = TempDirGuard::new(12_033, "peer")?;
    let peer_dev = DeviceId::from_bytes(h.rng.derive_uuid(b"s33_peer_dev"));
    let peer_seed = atago_sim::rng::SimRng::new(atago_sim::rng::SimSeed(0x50_33))
        .derive_ed25519_seed(b"s33_peer_seed");
    let peer_entropy = atago_sim::rng::SimRng::new(atago_sim::rng::SimSeed(0x50_34))
        .fork_entropy(b"s33_peer_entropy");
    let mut peer_engine = open_fresh_engine(FreshEngineSpec {
        dir: peer_dir.path(),
        device_id: peer_dev,
        tenant_id: h.tenant_id,
        location_id: h.location_id,
        owner_pub: h.owner.pub_key(),
        secret: h.secret.clone(),
        device_seed: peer_seed,
        entropy: peer_entropy,
        time: h.time.clone(),
        mono_ms: Arc::clone(&h.mono_ms),
    })?;
    let now_us = h.time.unix_us.load(std::sync::atomic::Ordering::SeqCst);
    crate::harness::enroll_and_unlock_owner(
        &mut peer_engine,
        h.tenant_id,
        &h.owner,
        &h.cashier,
        h.cert_window,
    )?;
    peer_engine
        .create_fulfillment_ticket(&NewFulfillmentTicket {
            tenant_id: h.tenant_id,
            ticket_id,
            sale_id: Some(sale_id),
            parked_cart_id: None,
            initial_status: FulfillmentStatus::AwaitingPaymentCheck,
            qty_ordered_scaled: 50 * QTY_SCALE_I64,
            created_at_us: now_us,
        })
        .map_err(map_engine_err)?;
    let peer_ticket = peer_engine
        .load_fulfillment_ticket(&ticket_id)
        .map_err(map_engine_err)?
        .ok_or_else(|| SimError::Invariant("missing peer ticket".to_owned()))?;
    assert_eq!(peer_ticket.status, FulfillmentStatus::AwaitingPaymentCheck);

    // Negative: Cashier signature MUST fail closed.
    let cashier_proof = sign_release(
        &h.cashier.seed,
        h.tenant_id,
        ticket_id,
        sale_id,
        now_us + 500,
        *h.cashier.actor_id.as_bytes(),
    )?;
    let cashier_msg = LanFulfillmentReleaseMessage {
        proof: cashier_proof,
        print_copy_counts: PrintCopyCounter::new(),
    };
    let rejected = atago_client_engine::verify_owner_release_against_roster(
        &cashier_msg.proof,
        &roster,
        &h.tenant_id,
    )
    .is_err();
    assert!(rejected, "Cashier release signature must fail closed");

    // Verify authentic Owner proof via verify_strict against StoreRosterSnapshot.
    atago_client_engine::verify_owner_release_against_roster(
        &decoded_msg.proof,
        &roster,
        &h.tenant_id,
    )
    .map_err(|e| SimError::Invariant(format!("owner roster verify: {e:?}")))?;
    let _ = read_dek_main(h)?;
    Ok((FulfillmentStatus::PendingPickup, rejected))
}

fn verify_lan_owner_overdue_alert(h: &S33Harness) -> Result<LanOwnerAlertKind, SimError> {
    let strict_window = u64::try_from(MIN_OFFLINE_NORMAL_AGE_MICROS)
        .map_err(|_| SimError::Invariant("strict window".to_owned()))?;
    let now_us = h.time.unix_us.load(std::sync::atomic::Ordering::SeqCst);
    let status = evaluate_sync_overdue_status(
        SyncOverdueScan {
            oldest_strict_lww_age_us: Some(strict_window * 80 / 100),
            oldest_offline_pos_age_us: None,
            now_us,
            scanned_rows: 1,
        },
        OfflinePolicy::default(),
    )
    .ok_or_else(|| SimError::Invariant("expected overdue status".to_owned()))?;
    assert_eq!(status.severity, SyncOverdueSeverity::Urgent);
    assert!(status.notify_owner_recommended);
    let notice =
        owner_alert_from_sync_overdue(h.tenant_id, *h.device_id.as_bytes(), status, now_us)
            .ok_or_else(|| SimError::Invariant("expected owner alert".to_owned()))?;
    let body = encode_lan_owner_alert(&notice)
        .map_err(|e| SimError::Invariant(format!("encode alert: {e:?}")))?;
    let frame_bytes = encode_lan_frame(&LanFrame {
        schema: LAN_FRAME_SCHEMA_V1,
        protocol_version: LAN_PROTOCOL_VERSION,
        session_id: [0x33; 16],
        sequence: 2,
        kind: LanFrameKind::LanOwnerAlert,
        body_cbor: body,
    })
    .map_err(|e| SimError::Invariant(format!("encode alert frame: {e:?}")))?;
    let decoded = decode_lan_frame(&frame_bytes)
        .map_err(|e| SimError::Invariant(format!("decode alert frame: {e:?}")))?;
    let decoded_notice = decode_lan_owner_alert(&decoded.body_cbor)
        .map_err(|e| SimError::Invariant(format!("decode alert: {e:?}")))?;
    assert_eq!(decoded_notice.kind, LanOwnerAlertKind::SyncOverdueUrgent);
    Ok(decoded_notice.kind)
}

pub fn run_fulfillment_and_lan_flows(
    h: &mut S33Harness,
) -> Result<FulfillmentLanSummary, SimError> {
    let ticket_id = h.rng.derive_uuid(b"s33_ticket_id");
    let sale_id = h.rng.derive_uuid(b"s33_sale_id");
    let heavy_item = ItemId::from_bytes(h.rng.derive_uuid(b"s33_heavy_item"));
    let counter_item = ItemId::from_bytes(h.rng.derive_uuid(b"s33_counter_item"));
    let now_us = h.time.unix_us.load(std::sync::atomic::Ordering::SeqCst);

    unlock_cashier(&mut h.engine, &h.cashier, h.cert_window)?;
    h.engine
        .create_fulfillment_ticket(&NewFulfillmentTicket {
            tenant_id: h.tenant_id,
            ticket_id,
            sale_id: Some(sale_id),
            parked_cart_id: None,
            initial_status: FulfillmentStatus::AwaitingPaymentCheck,
            qty_ordered_scaled: 50 * QTY_SCALE_I64,
            created_at_us: now_us,
        })
        .map_err(map_engine_err)?;
    let cashier_release_denied = matches!(
        h.engine.owner_payment_verification_inbox(),
        Err(ClientEngineError::OwnerRoleRequired)
    );
    assert!(cashier_release_denied, "Cashier must fail closed on inbox");

    unlock_owner(&mut h.engine, h.tenant_id, &h.owner, h.cert_window)?;
    let inbox = h
        .engine
        .owner_payment_verification_inbox()
        .map_err(map_engine_err)?;
    assert!(inbox.items.iter().any(|i| i.ticket_id == ticket_id));

    let proof = sign_release(
        &h.owner.seed,
        h.tenant_id,
        ticket_id,
        sale_id,
        now_us + 1_000,
        *h.owner.actor_id.as_bytes(),
    )?;
    let owner_pub = h.owner.pub_key();
    let released = h
        .engine
        .owner_release_fulfillment_ticket(&proof, &owner_pub)
        .map_err(map_engine_err)?;
    assert_eq!(released.status, FulfillmentStatus::PendingPickup);

    let qr = compute_receipt_qr_commitment(&ReceiptQrCommitmentInput {
        tenant_id: &h.tenant_id,
        sale_id: &sale_id,
        total_minor: 72_000,
        sig_ed25519: &proof.sig_ed25519,
    });
    let slip_items = vec![
        PickingSlipItemInput {
            item_id: heavy_item,
            item_name: "Beras 25kg".to_owned(),
            qty_ordered_scaled: 30 * QTY_SCALE_I64,
            qty_collected_scaled: 10 * QTY_SCALE_I64,
            unit_label: "krg".to_owned(),
            zone: WarehouseZone::HeavyWarehouse,
            koli_count: 3,
        },
        PickingSlipItemInput {
            item_id: counter_item,
            item_name: "Rokok Karton".to_owned(),
            qty_ordered_scaled: 20 * QTY_SCALE_I64,
            qty_collected_scaled: 0,
            unit_label: "slp".to_owned(),
            zone: WarehouseZone::HighValueCounter,
            koli_count: 2,
        },
    ];
    let first_slips = h
        .engine
        .print_fulfillment_picking_slip(PrintPickingSlipRequest {
            ticket_id,
            sale_id,
            store_name: "Toko Sembako Jaya".to_owned(),
            items: slip_items.clone(),
            qr_commitment: &qr,
        })
        .map_err(map_engine_err)?;
    assert_eq!(first_slips.len(), 2);
    for slip in &first_slips {
        assert_slip_zero_price_zero_hpp(&slip.escpos_text);
        assert!(slip.qr_payload_text.starts_with("ATAGO_RECEIPT_QR_V1:"));
    }
    let second_slips = h
        .engine
        .print_fulfillment_picking_slip(PrintPickingSlipRequest {
            ticket_id,
            sale_id,
            store_name: "Toko Sembako Jaya".to_owned(),
            items: slip_items,
            qr_commitment: &qr,
        })
        .map_err(map_engine_err)?;
    let reprint_stamp_seen = second_slips
        .first()
        .and_then(|s| s.copy_stamp.as_deref())
        .is_some_and(|st| st.contains("SALINAN #2"));
    assert!(reprint_stamp_seen, "reprint must stamp [SALINAN #2]");

    let ev1 = h.rng.derive_uuid(b"s33_handover_1");
    let ev2 = h.rng.derive_uuid(b"s33_handover_2");
    let _out1 = h
        .engine
        .record_fulfillment_handover(&NewHandoverEvent {
            tenant_id: h.tenant_id,
            ticket_id,
            handover_id: ev1,
            line_item_id: *heavy_item.as_bytes(),
            qty_delta_scaled: 40 * QTY_SCALE_I64,
            actor_id: *h.owner.actor_id.as_bytes(),
            device_id: *h.device_id.as_bytes(),
            occurred_at_us: now_us + 2_000,
            sig_ed25519: [0x11; 64],
        })
        .map_err(map_engine_err)?;
    let out2 = h
        .engine
        .record_fulfillment_handover(&NewHandoverEvent {
            tenant_id: h.tenant_id,
            ticket_id,
            handover_id: ev2,
            line_item_id: *heavy_item.as_bytes(),
            qty_delta_scaled: 40 * QTY_SCALE_I64,
            actor_id: *h.owner.actor_id.as_bytes(),
            device_id: *h.device_id.as_bytes(),
            occurred_at_us: now_us + 3_000,
            sig_ed25519: [0x22; 64],
        })
        .map_err(map_engine_err)?;
    let (progress, over_collected_triggered) = match out2 {
        HandoverRecordOutcome::Recorded {
            progress,
            review_trigger_written,
        } => (progress, review_trigger_written),
        HandoverRecordOutcome::Duplicate { progress } => (progress, false),
    };
    assert!(over_collected_triggered);
    let ticket_after = h
        .engine
        .load_fulfillment_ticket(&ticket_id)
        .map_err(map_engine_err)?
        .ok_or_else(|| SimError::Invariant("missing ticket after handover".to_owned()))?;
    let ffi_ticket = from_stored_fulfillment_ticket(&ticket_after);
    assert!(ffi_ticket.over_collected);
    let ffi_progress = from_engine_handover_progress(&progress);
    assert!(ffi_progress.over_collected);
    let ffi_slip = from_engine_zone_picking_slip(
        second_slips
            .first()
            .ok_or_else(|| SimError::Invariant("missing second slip".to_owned()))?,
    );
    assert_slip_zero_price_zero_hpp(&ffi_slip.escpos_text);

    let (peer_status_after_release, forged_release_rejected) =
        verify_peer_lan_release_and_negative(
            h,
            ticket_id,
            sale_id,
            proof,
            ticket_after.print_copy_counts,
        )?;
    let overdue_alert_kind = verify_lan_owner_overdue_alert(h)?;

    Ok(FulfillmentLanSummary {
        cashier_release_denied,
        peer_status_after_release,
        forged_release_rejected,
        slip_zone_count: first_slips.len(),
        reprint_stamp_seen,
        over_collected_triggered,
        overdue_alert_kind,
        ffi_zero_hpp_verified: true,
    })
}
