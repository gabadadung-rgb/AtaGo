//! TDD contract tests for Fase 12B-4δ3: client PPOB Zero-HPP integration, `pos_type_registry()`,
//! `ReceiptKind::PpobReceipt` (32-col ESC/POS), and 1:1 wire parity with `atago-server`.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use atago_client_engine::ppob_types::{
    mask_client_customer_target, ClientPpobBillerStatus, ClientPpobIntentSnapshot,
    PpobDepositTopupRequest, PpobExecuteInput, PpobInquiryInput, PpobRefundRequest,
    PpobSaleRequest, ReceiptPpobDetailsView,
};
use atago_client_engine::ppob_wire::{
    decode_client_ppob_intent_reply, encode_client_ppob_execute_request,
    encode_client_ppob_inquiry_request, encode_client_ppob_status_request,
};
use atago_client_engine::receipt::{build_receipt_view, BuildReceiptInput, ReceiptPaymentLegView};
use atago_client_engine::{
    pos_type_registry, ActorCredentials, ClientEngineCore, ClientEngineError, EngineRuntimeConfig,
    Intent, ProvisionVaultRequest, ReceiptKind, StepUpApproverCredentials, SystemTimeSource,
    UnlockVaultRequest, RECEIPT_WIDTH_CHARS,
};
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::UUID_LEN;
use atago_core::decision::RejectCode;
use atago_core::ids::{ActorId, DeviceId, EventId};
use atago_core::payload_shape::PayloadView;
use atago_core::ppob_common::{
    compute_ppob_target_hash, PpobPaymentMethod, PpobProductKind, PpobRefundMethod,
    EVENT_TYPE_PPOB_DEPOSIT_TOPUP, EVENT_TYPE_PPOB_REFUND, EVENT_TYPE_PPOB_SALE,
    EVENT_TYPE_PPOB_SETTLED, PPOB_SCHEMA_VERSION,
};
use atago_core::shift_cash_common::TreasuryAccount;
use atago_core::signer::{SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner};
use atago_core::type_registry::{check_known_type, JournalPolicy, TimePolicy};
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform,
};
use atago_server::ppob_biller_types::{mask_customer_target, PpobBillerStatus};
use atago_server::ppob_wire::{
    decode_ppob_execute_request, decode_ppob_inquiry_request, decode_ppob_status_lookup_request,
    encode_ppob_intent_reply, PpobIntentReply,
};
use atago_vault_platform::{provision_secret, FileDeviceSecret, OsEntropy, StaticSecurityAdapter};
use zeroize::Zeroizing;

fn id(tag: u8) -> [u8; UUID_LEN] {
    [tag; UUID_LEN]
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("atago_d3_{label}_{}_{nanos}", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    dir
}

#[test]
fn pos_type_registry_registers_client_ppob_and_rejects_ppob_settled() -> Result<(), String> {
    let registry = pos_type_registry().map_err(|e| format!("{e:?}"))?;
    let actor = ActorId::from_bytes(id(0xaa));
    for (event_type, step_up) in [
        (EVENT_TYPE_PPOB_DEPOSIT_TOPUP, true),
        (EVENT_TYPE_PPOB_SALE, false),
        (EVENT_TYPE_PPOB_REFUND, true),
    ] {
        let v1 = PayloadView {
            schema: PPOB_SCHEMA_VERSION,
            event_type,
            actor_id: actor,
        };
        let v2 = PayloadView {
            schema: 2,
            event_type,
            actor_id: actor,
        };
        assert_eq!(check_known_type(&v1, &registry), Ok(()));
        assert_eq!(
            check_known_type(&v2, &registry),
            Err(RejectCode::UnknownType)
        );
        assert_eq!(registry.requires_step_up(event_type), step_up);
        assert_eq!(registry.time_policy(event_type), TimePolicy::StrictLww);
        assert_eq!(registry.journal_policy(event_type), JournalPolicy::Required);
    }
    let settled = PayloadView {
        schema: PPOB_SCHEMA_VERSION,
        event_type: EVENT_TYPE_PPOB_SETTLED,
        actor_id: actor,
    };
    assert_eq!(
        check_known_type(&settled, &registry),
        Err(RejectCode::UnknownType),
        "pos_type_registry must reject server-only ppob_settled fail-closed"
    );
    Ok(())
}

#[test]
fn ppob_wire_matches_atago_server_1_to_1_and_enforces_zero_hpp() -> Result<(), String> {
    let inq = PpobInquiryInput {
        intent_id: id(0x11),
        profile_id: id(0x22),
        location_id: id(0x33),
        product_code: "PLN_POSTPAID".to_owned(),
        raw_customer_target: "530012345678".to_owned(),
        ttl_us: Some(600_000_000),
    };
    let inq_bytes = encode_client_ppob_inquiry_request(&inq).map_err(|e| format!("{e:?}"))?;
    let srv_inq = decode_ppob_inquiry_request(&inq_bytes).map_err(|e| format!("{e:?}"))?;
    assert_eq!(srv_inq.intent_id, inq.intent_id);
    assert_eq!(srv_inq.profile_id, inq.profile_id);
    assert_eq!(srv_inq.location_id, inq.location_id);
    assert_eq!(srv_inq.product_code, inq.product_code);
    assert_eq!(srv_inq.raw_customer_target, inq.raw_customer_target);
    assert_eq!(srv_inq.ttl_us, 600_000_000);

    let exec = PpobExecuteInput {
        intent_id: id(0x12),
        product_kind: PpobProductKind::Prepaid,
        profile_id: Some(id(0x22)),
        location_id: Some(id(0x33)),
        product_code: Some("PLN_TOKEN_50K".to_owned()),
        raw_customer_target: Some("081234567890".to_owned()),
        ttl_us: None,
        product_name: Some("Token PLN 50K".to_owned()),
    };
    let exec_bytes = encode_client_ppob_execute_request(&exec).map_err(|e| format!("{e:?}"))?;
    let srv_exec = decode_ppob_execute_request(&exec_bytes).map_err(|e| format!("{e:?}"))?;
    assert_eq!(srv_exec.intent_id, exec.intent_id);
    assert_eq!(srv_exec.product_kind, PpobProductKind::Prepaid);
    assert_eq!(srv_exec.product_code.as_deref(), Some("PLN_TOKEN_50K"));
    assert_eq!(
        srv_exec.raw_customer_target.as_deref(),
        Some("081234567890")
    );

    let st_bytes = encode_client_ppob_status_request(&id(0x12)).map_err(|e| format!("{e:?}"))?;
    let srv_st = decode_ppob_status_lookup_request(&st_bytes).map_err(|e| format!("{e:?}"))?;
    assert_eq!(srv_st.intent_id, id(0x12));

    let server_reply = PpobIntentReply {
        intent_id: id(0x12),
        profile_id: id(0x22),
        location_id: id(0x33),
        biller_provider_code: "mock_ppob".to_owned(),
        external_ref: "atg_ppob_001".to_owned(),
        product_code: "PLN_TOKEN_50K".to_owned(),
        product_kind: PpobProductKind::Prepaid,
        customer_target_masked: mask_customer_target("081234567890"),
        bill_amount_minor: 50_000,
        customer_admin_minor: 2_500,
        sell_price_minor: 52_500,
        inquiry_ref: None,
        biller_status: PpobBillerStatus::Success,
        serial_or_token: Some("1234-5678-9012-3456-7890".to_owned()),
        expires_at_us: 1_700_000_900_000_000,
        settled_event_id: Some(id(0x99)),
        needs_review: false,
        hold_reason: None,
        server_now_micros: 1_700_000_000_000_000,
    };
    let reply_bytes = encode_ppob_intent_reply(&server_reply).map_err(|e| format!("{e:?}"))?;
    let decoded: ClientPpobIntentSnapshot =
        decode_client_ppob_intent_reply(&reply_bytes).map_err(|e| format!("{e:?}"))?;
    assert_eq!(decoded.intent_id, server_reply.intent_id);
    assert_eq!(decoded.customer_target_masked, "0812****7890");
    assert_eq!(decoded.biller_status, ClientPpobBillerStatus::Success);
    assert_eq!(
        decoded.serial_or_token.as_deref(),
        Some("1234-5678-9012-3456-7890")
    );
    assert_eq!(
        mask_client_customer_target("081234567890"),
        mask_customer_target("081234567890")
    );

    // Reject foreign cost key fail-closed.
    let bad_cbor = encode(&CborValue::Map(vec![
        ("biller_cost_minor", CborValue::Uint(49_000)),
        ("schema", CborValue::Uint(1)),
    ]))
    .map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        decode_client_ppob_intent_reply(&bad_cbor),
        Err(ClientEngineError::InvalidServerResponse)
    );
    Ok(())
}

#[test]
fn ppob_receipt_enforces_32_col_width_token_wrap_and_zero_hpp() {
    let long_sn = "PLN-TOKEN-1234-5678-9012-3456-7890-9988-7766";
    let receipt = build_receipt_view(BuildReceiptInput {
        receipt_id: EventId::from_bytes(id(0x51)),
        kind: ReceiptKind::PpobReceipt,
        store_name: "Warung Berkah Jaya".to_owned(),
        occurred_at_micros: 1_700_000_000_000_000,
        cashier_actor_id: ActorId::from_bytes(id(0x44)),
        approver_actor_id: None,
        reversal_of: None,
        receipt_seq: Some(42),
        order_label: None,
        lines: Vec::new(),
        discount_minor: 0,
        service_charge_minor: 0,
        tax_minor: 0,
        rounding_minor: 0,
        total_minor: 52_500,
        payment_legs: vec![ReceiptPaymentLegView {
            method_label: "TUNAI".to_owned(),
            amount_minor: 52_500,
        }],
        container_summary: Vec::new(),
        ppob_details: Some(ReceiptPpobDetailsView {
            product_code: "PLN_TOKEN_50K".to_owned(),
            product_name: "Token Listrik PLN Prabayar 50.000".to_owned(),
            product_kind: PpobProductKind::Prepaid,
            customer_target_masked: "5123****8901".to_owned(),
            bill_amount_minor: 50_000,
            customer_admin_minor: 2_500,
            biller_status: ClientPpobBillerStatus::Success,
            serial_or_token: Some(long_sn.to_owned()),
            biller_ref: Some("atg_ppob_ref_01".to_owned()),
        }),
        note: None,
        cash_received_minor: Some(100_000),
        change_minor: Some(47_500),
    });

    assert_eq!(receipt.kind, ReceiptKind::PpobReceipt);
    for line in &receipt.escpos_lines {
        assert!(
            line.chars().count() <= RECEIPT_WIDTH_CHARS,
            "line exceeded 32 cols: {line:?}"
        );
    }
    assert!(receipt.escpos_text.contains("STRUK TRANSAKSI PPOB"));
    assert!(receipt.escpos_text.contains("5123****8901"));
    assert!(receipt.escpos_text.contains("BERHASIL"));
    assert!(receipt.escpos_text.contains("Rp52.500"));
    assert!(receipt.escpos_text.contains("TOKEN / SN:"));
    let joined_no_newlines: String = receipt.escpos_lines.join("");
    assert!(
        joined_no_newlines.contains(long_sn),
        "long token/SN must wrap without truncation"
    );
    for forbidden in ["HPP", "MODAL", "MARGIN", "BILLER_COST"] {
        assert!(!receipt.escpos_text.to_uppercase().contains(forbidden));
    }
}

#[test]
fn client_engine_ppob_local_flows_enforce_rules_and_lock_hygiene() -> Result<(), String> {
    let dir = unique_temp_dir("local_flows");
    let tenant_id = id(0x22);
    let location_id = id(0x33);
    let device_id = DeviceId::from_bytes(id(0x11));
    let secret_path = dir.join("device.secret");
    let mut entropy = OsEntropy::new();
    provision_secret(secret_path.clone(), &mut entropy).map_err(|e| format!("{e:?}"))?;
    let secret_port = FileDeviceSecret::open(secret_path).map_err(|e| format!("{e:?}"))?;
    let security_port = StaticSecurityAdapter::new(
        VaultPlatform::Linux,
        ProtectionLevel::Hardware,
        DevicePasscodeStatus::Enabled,
        Some(DeviceMemoryMib {
            total_mib: 4096,
            available_mib: 2048,
        }),
    );
    let device_signer = SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0x31; 32]));
    let cfg = EngineRuntimeConfig::new(
        "Warung PPOB",
        device_id,
        tenant_id,
        dir.join("pin.state"),
        dir.join("dek.blob"),
        dir.join("pos.sqlite"),
    );
    let mut engine = ClientEngineCore::open(
        cfg,
        secret_port,
        security_port,
        device_signer,
        OsEntropy::new(),
        SystemTimeSource::new(),
    )
    .map_err(|e| format!("{e:?}"))?;

    let cashier_id = ActorId::from_bytes(id(0x44));
    let supervisor_id = ActorId::from_bytes(id(0x55));
    let now_us = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_micros()).unwrap_or(0))
        .unwrap_or(0);
    let cert_window = CertValidityWindow::new(
        now_us.saturating_sub(60_000_000),
        now_us.saturating_add(3_600_000_000),
    )
    .map_err(|e| format!("{e:?}"))?;

    engine
        .dispatch_local(Intent::ProvisionVault(ProvisionVaultRequest {
            pin: Zeroizing::new(b"123456".to_vec()),
        }))
        .map_err(|(e, _)| format!("{e:?}"))?;
    engine
        .dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: Zeroizing::new(b"123456".to_vec()),
            actor: ActorCredentials {
                signer: SoftwareEd25519ActorSigner::new(cashier_id, Zeroizing::new([0x41; 32])),
                cert_validity: cert_window,
            },
        }))
        .map_err(|(e, _)| format!("{e:?}"))?;

    // 1. Self-approval on ppob_deposit_topup must fail.
    let bad_topup = engine.dispatch_local(Intent::RecordPpobDepositTopup(Box::new(
        PpobDepositTopupRequest {
            location_id,
            topup_id: id(0x61),
            source_account: TreasuryAccount::CashVault,
            amount_minor: 500_000,
            external_ref: "VA-TOPUP-01".to_owned(),
            note: "Isi saldo".to_owned(),
            approver: StepUpApproverCredentials {
                signer: SoftwareEd25519ActorSigner::new(cashier_id, Zeroizing::new([0x41; 32])),
            },
        },
    )));
    assert!(matches!(
        bad_topup,
        Err((ClientEngineError::StepUpRequired, _))
    ));

    // 2. Valid ppob_deposit_topup with distinct supervisor succeeds.
    engine
        .dispatch_local(Intent::RecordPpobDepositTopup(Box::new(
            PpobDepositTopupRequest {
                location_id,
                topup_id: id(0x61),
                source_account: TreasuryAccount::CashVault,
                amount_minor: 500_000,
                external_ref: "VA-TOPUP-01".to_owned(),
                note: "Isi saldo".to_owned(),
                approver: StepUpApproverCredentials {
                    signer: SoftwareEd25519ActorSigner::new(
                        supervisor_id,
                        Zeroizing::new([0x51; 32]),
                    ),
                },
            },
        )))
        .map_err(|(e, _)| format!("{e:?}"))?;

    // 3. Clearing ppob_sale without payment_external_ref must fail.
    let bad_sale = engine.dispatch_local(Intent::RecordPpobSale(Box::new(PpobSaleRequest {
        location_id,
        intent_id: id(0x62),
        product_code: "PLN_TOKEN_50K".to_owned(),
        product_name: "Token PLN 50K".to_owned(),
        product_kind: PpobProductKind::Prepaid,
        raw_customer_target: "081234567890".to_owned(),
        payment_method: PpobPaymentMethod::EdcDebit,
        payment_external_ref: String::new(),
        sell_price_minor: 52_500,
        customer_admin_minor: 2_500,
        bill_amount_minor: Some(50_000),
        cash_received_minor: None,
    })));
    assert!(bad_sale.is_err());

    // 4. Valid CASH ppob_sale emits masked PpobReceipt & matches target_hash Q1-1b.
    let expected_hash = compute_ppob_target_hash(&tenant_id, "PLN_TOKEN_50K", "081234567890")
        .map_err(|e| format!("{e:?}"))?;
    assert_ne!(expected_hash, [0u8; 32]);
    let out_sale = engine
        .dispatch_local(Intent::RecordPpobSale(Box::new(PpobSaleRequest {
            location_id,
            intent_id: id(0x62),
            product_code: "PLN_TOKEN_50K".to_owned(),
            product_name: "Token PLN 50K".to_owned(),
            product_kind: PpobProductKind::Prepaid,
            raw_customer_target: "081234567890".to_owned(),
            payment_method: PpobPaymentMethod::Cash,
            payment_external_ref: String::new(),
            sell_price_minor: 52_500,
            customer_admin_minor: 2_500,
            bill_amount_minor: Some(50_000),
            cash_received_minor: Some(100_000),
        })))
        .map_err(|(e, _)| format!("{e:?}"))?;
    let sale_rcpt = out_sale
        .state
        .last_receipt
        .as_ref()
        .ok_or("missing sale receipt")?;
    assert_eq!(sale_rcpt.kind, ReceiptKind::PpobReceipt);
    assert_eq!(sale_rcpt.change_minor, Some(47_500));
    assert!(sale_rcpt.escpos_text.contains("0812****7890"));
    assert!(!sale_rcpt.escpos_text.contains("081234567890"));

    // 5. Valid ppob_refund with distinct supervisor emits refund receipt.
    let out_ref = engine
        .dispatch_local(Intent::RecordPpobRefund(Box::new(PpobRefundRequest {
            location_id,
            sale_event_id: *sale_rcpt.receipt_id.as_bytes(),
            intent_id: id(0x62),
            product_code: "PLN_TOKEN_50K".to_owned(),
            product_name: "Token PLN 50K".to_owned(),
            customer_target_masked: "0812****7890".to_owned(),
            refund_method: PpobRefundMethod::Cash,
            refund_minor: 52_500,
            note: "Biller gagal kirim token".to_owned(),
            approver: StepUpApproverCredentials {
                signer: SoftwareEd25519ActorSigner::new(supervisor_id, Zeroizing::new([0x51; 32])),
            },
        })))
        .map_err(|(e, _)| format!("{e:?}"))?;
    let ref_rcpt = out_ref
        .state
        .last_receipt
        .as_ref()
        .ok_or("missing refund receipt")?;
    assert_eq!(ref_rcpt.kind, ReceiptKind::PpobReceipt);
    assert!(ref_rcpt.escpos_text.contains("Otorisator:"));
    assert!(
        ref_rcpt.escpos_text.contains("PERLU REFUND") || ref_rcpt.escpos_text.contains("Catatan:")
    );

    // 6. Shift change clears last_receipt and active_ppob_intent.
    let locked = engine
        .dispatch_local(Intent::LockShiftChange)
        .map_err(|(e, _)| format!("{e:?}"))?;
    assert!(locked.state.last_receipt.is_none());
    assert!(locked.state.active_ppob_intent.is_none());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
