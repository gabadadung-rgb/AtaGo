//! Integration tests for Fase 12B-3I-beta (D2 & D5):
//! - Two-action regular cash happy path (`AddCartItem` -> `CheckoutSale`)
//! - Schema-2 `sale` & `sale_authorized` with split payment (`CustomerAdvance` + `ArCredit` + `Cash`),
//!   tax, service charge, discount, rounding, `order_label`, `body.ext.container` + container credit split,
//!   and strict `client_intent_id` idempotency (`12B-0 v5 §3.1`)
//! - `VoidSale` supporting schema-2 `sale` and `sale_authorized` + local stock restoration
//! - Single-intent flows: `RecordSalesReturn`, `RecordCustomerDeposit`, `RecordDebtSettlement`,
//!   `RecordContainerLoanReturn`, `RecordContainerDepositRefund`, `RecordSupplierContainerExchange`
//! - Real `atago_core::admit()` Production verification of recorded envelopes + 8 `ReceiptKind` + Zero-HPP
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::float_arithmetic,
    clippy::fallible_impl_from
)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;

use atago_client_engine::{
    pos_type_registry, ActorCredentials, ClientEngineCore, ClientEngineError,
    ContainerDepositRefundRequest, ContainerLoanReturnRequest, CustomerDepositRequest,
    DebtSettlementRequest, EnabledCapabilities, EngineRuntimeConfig, Intent, PaymentLegInput,
    PaymentMethodKind, ProvisionVaultRequest, ReceiptKind, ReceiptViewState, SaleV2CheckoutRequest,
    SalesReturnLineInput, SalesReturnRequest, StepUpApproverCredentials, StepUpMetadata,
    StepUpReason, SupplierContainerExchangeRequest, TimeSource, UnlockVaultRequest,
};
use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::admit::{admit, AdmitInput};
use atago_core::admit_profile::AdmitProfile;
use atago_core::admit_stages::{DeviceStageInput, ShapeInput};
use atago_core::admit_stages_authorize::{ApproverMaterial, AuthorizeInput, CertificateInput};
use atago_core::admit_stages_decide::DecideInput;
use atago_core::ar_allocation::SpecificInvoiceAllocation;
use atago_core::ar_credit_common::CustomerPaymentMethod;
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::clock_drift_check::{AdmissionMode, CertValidityWindow, OfflinePolicy};
use atago_core::constants::{
    APPROVE_ACTION, CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, ED25519_SEED_LEN,
    ED25519_SIG_LEN, KDF_SECRET_LEN, KEY_ACTIONS, KEY_ACTOR_ID, KEY_APPROVER_ACTOR_ID,
    KEY_DEVICE_ID, KEY_DEVICE_PREV_HASH, KEY_EVENT_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE,
    KEY_OCCURRED_AT, KEY_PAYLOAD, KEY_SCHEMA, KEY_SIG_ACTOR_ED25519, KEY_SIG_APPROVER_ED25519,
    KEY_SIG_ED25519, KEY_SIG_MLDSA65, KEY_TENANT_ID, MICROS_PER_SEC, UUID_LEN,
};
use atago_core::container_common::DepositRefundMethod;
use atago_core::container_deposit_refund::{
    parse_and_validate_container_deposit_refund_with_journal, ContainerDepositRefundRow,
    EVENT_TYPE_CONTAINER_DEPOSIT_REFUND,
};
use atago_core::container_loan_return::{
    parse_container_loan_return, ContainerLoanReturnRow, EVENT_TYPE_CONTAINER_LOAN_RETURN,
};
use atago_core::customer_deposit_in::{
    parse_and_validate_customer_deposit_in_with_journal, EVENT_TYPE_CUSTOMER_DEPOSIT_IN,
};
use atago_core::debt_settlement::{
    parse_and_validate_debt_settlement_with_journal, AllocationMode, EVENT_TYPE_DEBT_SETTLEMENT,
};
use atago_core::decision::Decision;
use atago_core::device_head::next_device_head;
use atago_core::device_record::{DeviceRecord, DeviceStatus};
use atago_core::envelope::RawEnvelope;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, Hash32, ItemId};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::pos_m1::{EVENT_TYPE_SALE_REVERSAL, QTY_SCALE};
use atago_core::preimage::device_preimage;
use atago_core::sale_container::ContainerRow;
use atago_core::sale_journal_match::parse_and_validate_sale_v2_with_journal;
use atago_core::sale_pricing::{RoundingDirection, TaxMode};
use atago_core::sale_v2::{PriceBookCode, EVENT_TYPE_SALE_AUTHORIZED, EVENT_TYPE_SALE_V2};
use atago_core::sales_return::{RefundMethod, EVENT_TYPE_SALES_RETURN};
use atago_core::sales_return_journal_match::parse_and_validate_sales_return_with_journal;
use atago_core::signer::{SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner};
use atago_core::supplier_container_exchange::{
    parse_and_validate_supplier_container_exchange_with_journal, SupplierContainerExchangeRow,
    EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
};
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform,
};
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(name: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("atago_3i_beta_{name}_{}_{id}", std::process::id()));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
struct ControlledTime {
    mono_us: Arc<AtomicU64>,
    unix_us: Arc<AtomicI64>,
}

impl ControlledTime {
    fn new(mono: u64, unix: i64) -> Self {
        Self {
            mono_us: Arc::new(AtomicU64::new(mono)),
            unix_us: Arc::new(AtomicI64::new(unix)),
        }
    }

    fn step_one_second(&self) {
        self.mono_us.fetch_add(MICROS_PER_SEC, Ordering::SeqCst);
        self.unix_us
            .fetch_add(i64::try_from(MICROS_PER_SEC).unwrap_or(0), Ordering::SeqCst);
    }
}

impl TimeSource for ControlledTime {
    fn now_monotonic_micros(&self) -> u64 {
        self.mono_us.load(Ordering::SeqCst)
    }

    fn now_unix_micros(&self) -> i64 {
        self.unix_us.load(Ordering::SeqCst)
    }
}

struct TestSecret;
impl DeviceSecretPort for TestSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new([0x5A; KDF_SECRET_LEN]))
    }
}

struct HwSecurity;
impl DeviceSecurityPort for HwSecurity {
    fn platform(&self) -> VaultPlatform {
        VaultPlatform::Linux
    }
    fn protection_level(&self) -> ProtectionLevel {
        ProtectionLevel::Hardware
    }
    fn passcode_status(&self) -> DevicePasscodeStatus {
        DevicePasscodeStatus::Enabled
    }
    fn memory_stats(&self) -> Option<DeviceMemoryMib> {
        Some(DeviceMemoryMib {
            total_mib: 4096,
            available_mib: 2048,
        })
    }
}

struct DetEntropy(u8);
impl EntropyPort for DetEntropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), DomainError> {
        for slot in buf.iter_mut() {
            self.0 = self.0.wrapping_add(23);
            *slot = self.0;
        }
        Ok(())
    }
}

type TestEngine = ClientEngineCore<
    TestSecret,
    HwSecurity,
    SoftwareEd25519DeviceSigner,
    DetEntropy,
    ControlledTime,
>;

fn make_actor(actor_byte: u8, seed_byte: u8) -> Result<ActorCredentials, DomainError> {
    let signer = SoftwareEd25519ActorSigner::new(
        ActorId::from_bytes([actor_byte; UUID_LEN]),
        Zeroizing::new([seed_byte; ED25519_SEED_LEN]),
    );
    let cert_validity = CertValidityWindow::new(1_600_000_000_000_000, 1_900_000_000_000_000)?;
    Ok(ActorCredentials {
        signer,
        cert_validity,
    })
}

fn make_approver() -> StepUpApproverCredentials {
    StepUpApproverCredentials {
        signer: SoftwareEd25519ActorSigner::new(
            ActorId::from_bytes([0xC3; UUID_LEN]),
            Zeroizing::new([0x63; ED25519_SEED_LEN]),
        ),
    }
}

fn make_signed_cert(
    owner_sk: &SigningKey,
    tenant_id: &[u8; UUID_LEN],
    actor_id: &[u8; UUID_LEN],
    actions: &[&str],
) -> Result<(Vec<u8>, [u8; ED25519_SIG_LEN]), DomainError> {
    let cbor = encode(&CborValue::Map(vec![
        (KEY_ACTIONS, CborValue::TextList(actions.to_vec())),
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id)),
        (KEY_NOT_AFTER, CborValue::Uint(1_900_000_000_000_000)),
        (KEY_NOT_BEFORE, CborValue::Uint(1_600_000_000_000_000)),
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(tenant_id)),
    ]))?;
    let mut msg = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cbor.len());
    msg.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    msg.extend_from_slice(&cbor);
    let sig = owner_sk.sign(&msg).to_bytes();
    Ok((cbor, sig))
}

struct BetaHarness {
    _dir: TempDirGuard,
    time: ControlledTime,
    engine: TestEngine,
    item_rice: ItemId,
    item_lpg: ItemId,
}

fn setup_engine(tag: &str) -> Result<BetaHarness, Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new(tag)?;
    let time = ControlledTime::new(MICROS_PER_SEC, 1_700_000_000_000_000);
    let device_id = DeviceId::from_bytes([0x10; UUID_LEN]);
    let tenant_id = [0x20; UUID_LEN];
    let location_id = [0x30; UUID_LEN];
    let config = EngineRuntimeConfig::new(
        "Warung Sembako Maju",
        device_id,
        tenant_id,
        dir.0.join("pin_state.bin"),
        dir.0.join("dek.blob"),
        dir.0.join("vault.db"),
    )
    .with_location_id(location_id)
    .with_capabilities(EnabledCapabilities {
        uom_packaging: true,
        fractional_scale_qty: true,
        wholesale_price_tiers: true,
        split_and_credit_payments: true,
        returnable_containers: true,
        ..EnabledCapabilities::default()
    });
    let device_signer =
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0x31; ED25519_SEED_LEN]));
    let mut engine = ClientEngineCore::open(
        config,
        TestSecret,
        HwSecurity,
        device_signer,
        DetEntropy(11),
        time.clone(),
    )?;

    engine
        .dispatch_local(Intent::ProvisionVault(ProvisionVaultRequest {
            pin: Zeroizing::new(b"135790".to_vec()),
        }))
        .map_err(|(e, _)| e)?;
    engine
        .dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: Zeroizing::new(b"135790".to_vec()),
            actor: make_actor(0xA1, 0x61)?,
        }))
        .map_err(|(e, _)| e)?;

    let item_rice = ItemId::from_bytes([0x81; UUID_LEN]);
    let item_lpg = ItemId::from_bytes([0x82; UUID_LEN]);
    engine
        .dispatch_local(Intent::UpsertCatalogItem {
            item_id: item_rice,
            sku: Some("BRS-5KG".to_owned()),
            item_name: Some("Beras Premium 5kg".to_owned()),
            selling_price_minor: Some(70_000),
            is_active: Some(true),
        })
        .map_err(|(e, _)| e)?;
    engine
        .dispatch_local(Intent::UpsertCatalogItem {
            item_id: item_lpg,
            sku: Some("LPG-3KG".to_owned()),
            item_name: Some("Gas LPG 3kg".to_owned()),
            selling_price_minor: Some(25_000),
            is_active: Some(true),
        })
        .map_err(|(e, _)| e)?;
    Ok(BetaHarness {
        _dir: dir,
        time,
        engine,
        item_rice,
        item_lpg,
    })
}

fn assert_receipt_zero_hpp(receipt: &ReceiptViewState) {
    let forbidden = ["HPP", "hpp", "modal", "margin", "cost_price", "COGS"];
    let debug_dump = format!("{receipt:?}");
    for tok in forbidden {
        assert!(!receipt.escpos_text.contains(tok), "receipt leaked {tok}");
        assert!(!debug_dump.contains(tok), "receipt debug leaked {tok}");
    }
}

#[test]
fn d2_two_action_regular_cash_happy_path_remains_zero_friction(
) -> Result<(), Box<dyn std::error::Error>> {
    let BetaHarness {
        _dir,
        mut engine,
        item_rice,
        ..
    } = setup_engine("two_action_cash")?;
    assert!(engine.view_state().capabilities.split_and_credit_payments);

    // Action 1: add item
    engine
        .dispatch_local(Intent::AddCartItem {
            item_id: item_rice,
            qty_scaled: QTY_SCALE,
        })
        .map_err(|(e, _)| e)?;

    // Action 2: pay cash
    let out = engine
        .dispatch_local(Intent::CheckoutSale {
            cash_received_minor: Some(100_000),
        })
        .map_err(|(e, _)| e)?;
    let receipt = out
        .state
        .last_receipt
        .as_ref()
        .ok_or("checkout must produce receipt")?;
    assert_eq!(receipt.kind, ReceiptKind::Sale);
    assert_eq!(receipt.total_minor, 70_000);
    assert_eq!(receipt.cash_received_minor, Some(100_000));
    assert_eq!(receipt.change_minor, Some(30_000));
    assert_receipt_zero_hpp(receipt);
    Ok(())
}

#[test]
fn d5_schema2_sale_authorized_with_credit_advance_container_split_idempotency_and_void(
) -> Result<(), Box<dyn std::error::Error>> {
    let BetaHarness {
        _dir,
        time,
        mut engine,
        item_rice,
        item_lpg,
    } = setup_engine("sale_v2_full")?;
    let customer_id = [0xD1; UUID_LEN];

    engine
        .dispatch_local(Intent::AddCartItem {
            item_id: item_rice,
            qty_scaled: QTY_SCALE,
        })
        .map_err(|(e, _)| e)?;
    engine
        .dispatch_local(Intent::AddCartItem {
            item_id: item_lpg,
            qty_scaled: 2 * QTY_SCALE,
        })
        .map_err(|(e, _)| e)?;

    let intent_id = [0xE1; UUID_LEN];
    let build_req = |label: &str, with_step_up: bool| SaleV2CheckoutRequest {
        client_intent_id: intent_id,
        order_label: label.to_owned(),
        price_book_code: PriceBookCode::WalkIn,
        customer_id: Some(customer_id),
        tax_mode: TaxMode::Exclusive,
        service_charge_bps: 0,
        tax_bps: 1_000,
        manual_discount_minor: 10_000,
        rounding_direction: RoundingDirection::None,
        rounding_minor: 0,
        cash_received_minor: Some(60_000),
        payment_legs: vec![
            PaymentLegInput {
                method: PaymentMethodKind::Cash,
                amount_minor: 51_000,
            },
            PaymentLegInput {
                method: PaymentMethodKind::CustomerAdvance,
                amount_minor: 20_000,
            },
            PaymentLegInput {
                method: PaymentMethodKind::ArCredit,
                amount_minor: 50_000,
            },
        ],
        containers: vec![ContainerRow {
            container_item_id: item_lpg,
            sold_full_qty_scaled: 2 * QTY_SCALE,
            empty_returned_qty_scaled: 0,
            bought_or_deposit_qty_scaled: QTY_SCALE,
            loan_qty_scaled: QTY_SCALE,
        }],
        container_sales_minor: 0,
        container_deposit_minor: 25_000,
        step_up: with_step_up.then(|| {
            (
                make_approver(),
                StepUpMetadata {
                    reason: StepUpReason::DiscountOverThreshold,
                    threshold_value: 5_000,
                    observed_value: 10_000,
                },
            )
        }),
    };

    let first_out = engine
        .dispatch_local(Intent::CheckoutSaleV2(Box::new(build_req(
            "Warung Pak Budi",
            true,
        ))))
        .map_err(|(e, _)| e)?;
    let receipt = first_out
        .state
        .last_receipt
        .clone()
        .ok_or("sale_authorized must issue receipt")?;
    assert_eq!(receipt.kind, ReceiptKind::Sale);
    assert_eq!(receipt.total_minor, 121_000);
    assert_eq!(receipt.discount_minor, 10_000);
    assert_eq!(receipt.tax_minor, 11_000);
    assert_eq!(receipt.receipt_seq, Some(1));
    assert_eq!(receipt.order_label.as_deref(), Some("Warung Pak Budi"));
    assert_eq!(receipt.payment_legs.len(), 3);
    assert_eq!(receipt.container_summary.len(), 1);
    assert_eq!(receipt.change_minor, Some(9_000));
    assert_receipt_zero_hpp(&receipt);

    let sale_payload = engine
        .read_recorded_payload(&receipt.receipt_id)?
        .ok_or("recorded sale_authorized payload must exist")?;
    let (parsed_sale, totals, _) =
        parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_AUTHORIZED, &sale_payload)?;
    assert_eq!(parsed_sale.receipt_seq, 1);
    assert_eq!(totals.net_payable_minor, 121_000);

    // Idempotent replay with identical client_intent_id & parameters returns same receipt without new event.
    let outbox_before = first_out.state.outbox.pending_count;
    let replay_out = engine
        .dispatch_local(Intent::CheckoutSaleV2(Box::new(build_req(
            "Warung Pak Budi",
            true,
        ))))
        .map_err(|(e, _)| e)?;
    assert_eq!(replay_out.state.outbox.pending_count, outbox_before);
    assert_eq!(
        replay_out.state.last_receipt.as_ref().map(|r| r.receipt_id),
        Some(receipt.receipt_id)
    );

    // Same client_intent_id with modified parameters MUST fail with IdempotencyConflict.
    let conflict_res = engine.dispatch_local(Intent::CheckoutSaleV2(Box::new(build_req(
        "Berubah", false,
    ))));
    assert!(matches!(
        conflict_res,
        Err((ClientEngineError::IdempotencyConflict, _))
    ));

    // Voiding a schema-2 `sale_authorized` succeeds and restores local catalog stock to 0.
    time.step_one_second();
    let void_out = engine
        .dispatch_local(Intent::VoidSale {
            parent_event_id: receipt.receipt_id,
            approver: make_approver(),
        })
        .map_err(|(e, _)| e)?;
    let void_receipt = void_out
        .state
        .last_receipt
        .as_ref()
        .ok_or("void must issue receipt")?;
    assert_eq!(void_receipt.kind, ReceiptKind::SaleReversal);
    assert_eq!(void_receipt.reversal_of, Some(receipt.receipt_id));
    assert_receipt_zero_hpp(void_receipt);
    let rice_stock = void_out
        .state
        .catalog
        .iter()
        .find(|i| i.item_id == item_rice)
        .map(|i| i.stock_qty_scaled);
    assert_eq!(rice_stock, Some(0));
    Ok(())
}

#[test]
fn d5_all_special_single_intents_produce_valid_cbor_receipts_and_pass_real_admit(
) -> Result<(), Box<dyn std::error::Error>> {
    let BetaHarness {
        _dir,
        time,
        mut engine,
        item_rice,
        item_lpg,
    } = setup_engine("all_special_flows")?;
    let customer_id = [0xD2; UUID_LEN];
    let supplier_id = [0xD9; UUID_LEN];

    // 1. Schema-2 plain sale via CheckoutSaleWithHooks (split Cash + ArCredit)
    engine
        .dispatch_local(Intent::AddCartItem {
            item_id: item_rice,
            qty_scaled: 2 * QTY_SCALE,
        })
        .map_err(|(e, _)| e)?;
    let sale_out = engine
        .dispatch_local(Intent::CheckoutSaleWithHooks {
            client_intent_id: [0xF1; UUID_LEN],
            cash_received_minor: Some(100_000),
            payment_legs: vec![
                PaymentLegInput {
                    method: PaymentMethodKind::Cash,
                    amount_minor: 90_000,
                },
                PaymentLegInput {
                    method: PaymentMethodKind::ArCredit,
                    amount_minor: 50_000,
                },
            ],
            rounding_minor: 0,
            manual_discount_minor: 0,
            customer_id: Some(customer_id),
            step_up: None,
        })
        .map_err(|(e, _)| e)?;
    let sale_id = sale_out
        .state
        .last_receipt
        .as_ref()
        .map(|r| r.receipt_id)
        .ok_or("sale receipt missing")?;
    let sale_payload = engine
        .read_recorded_payload(&sale_id)?
        .ok_or("sale payload missing")?;
    let _ = parse_and_validate_sale_v2_with_journal(EVENT_TYPE_SALE_V2, &sale_payload)?;

    // 2. Partial return (`sales_return`, step-up required, restock=true restores 1 unit locally)
    time.step_one_second();
    let ret_out = engine
        .dispatch_local(Intent::RecordSalesReturn(Box::new(SalesReturnRequest {
            original_sale_event_id: sale_id,
            refund_method: RefundMethod::ArCredit,
            customer_id: Some(customer_id),
            tax_refund_minor: 0,
            lines: vec![SalesReturnLineInput {
                item_id: item_rice,
                uom_code: "PCS".to_owned(),
                qty_scaled: QTY_SCALE,
                base_qty_scaled: QTY_SCALE,
                refund_minor: 30_000,
                restock: true,
                serial_numbers: Vec::new(),
            }],
            approver: make_approver(),
        })))
        .map_err(|(e, _)| e)?;
    let ret_receipt = ret_out
        .state
        .last_receipt
        .as_ref()
        .ok_or("sales_return receipt missing")?;
    assert_eq!(ret_receipt.kind, ReceiptKind::SalesReturn);
    assert_eq!(ret_receipt.total_minor, 30_000);
    assert_receipt_zero_hpp(ret_receipt);
    let rice_after_return = ret_out
        .state
        .catalog
        .iter()
        .find(|i| i.item_id == item_rice)
        .map(|i| i.stock_qty_scaled);
    assert_eq!(rice_after_return, Some(-i64::try_from(QTY_SCALE)?));
    let ret_payload = engine
        .read_recorded_payload(&ret_receipt.receipt_id)?
        .ok_or("sales_return payload missing")?;
    let _ = parse_and_validate_sales_return_with_journal(&ret_payload)?;

    // 3. Customer deposit (`customer_deposit_in`)
    time.step_one_second();
    let dep_out = engine
        .dispatch_local(Intent::RecordCustomerDeposit(CustomerDepositRequest {
            customer_id,
            amount_minor: 40_000,
            method: CustomerPaymentMethod::Cash,
            note: "Titip uang muka".to_owned(),
        }))
        .map_err(|(e, _)| e)?;
    let dep_receipt = dep_out
        .state
        .last_receipt
        .as_ref()
        .ok_or("deposit receipt missing")?;
    assert_eq!(dep_receipt.kind, ReceiptKind::CustomerDeposit);
    assert_receipt_zero_hpp(dep_receipt);
    let dep_payload = engine
        .read_recorded_payload(&dep_receipt.receipt_id)?
        .ok_or("deposit payload missing")?;
    let _ = parse_and_validate_customer_deposit_in_with_journal(&dep_payload)?;

    // 4. Debt settlement (`debt_settlement`, specific invoice)
    time.step_one_second();
    let set_out = engine
        .dispatch_local(Intent::RecordDebtSettlement(DebtSettlementRequest {
            customer_id,
            allocation_mode: AllocationMode::SpecificInvoices,
            allow_advance_credit: false,
            paid_minor: 20_000,
            ar_minor: 20_000,
            advance_minor: 0,
            method: CustomerPaymentMethod::BankQris,
            specific_invoices: vec![SpecificInvoiceAllocation {
                sale_event_id: *sale_id.as_bytes(),
                allocated_minor: 20_000,
            }],
        }))
        .map_err(|(e, _)| e)?;
    let set_receipt = set_out
        .state
        .last_receipt
        .as_ref()
        .ok_or("settlement receipt missing")?;
    assert_eq!(set_receipt.kind, ReceiptKind::DebtSettlement);
    assert_receipt_zero_hpp(set_receipt);
    let set_payload = engine
        .read_recorded_payload(&set_receipt.receipt_id)?
        .ok_or("settlement payload missing")?;
    let _ = parse_and_validate_debt_settlement_with_journal(&set_payload)?;

    // 5. Container loan return (`container_loan_return`, Forbidden journal)
    time.step_one_second();
    let loan_out = engine
        .dispatch_local(Intent::RecordContainerLoanReturn(
            ContainerLoanReturnRequest {
                customer_id,
                note: "Kembali tabung pinjam".to_owned(),
                rows: vec![ContainerLoanReturnRow {
                    container_item_id: item_lpg,
                    empty_returned_qty_scaled: QTY_SCALE,
                }],
            },
        ))
        .map_err(|(e, _)| e)?;
    let loan_receipt = loan_out
        .state
        .last_receipt
        .as_ref()
        .ok_or("loan return receipt missing")?;
    assert_eq!(loan_receipt.kind, ReceiptKind::ContainerLoanReturn);
    assert_receipt_zero_hpp(loan_receipt);
    let loan_payload = engine
        .read_recorded_payload(&loan_receipt.receipt_id)?
        .ok_or("loan return payload missing")?;
    let _ = parse_container_loan_return(&loan_payload)?;

    // 6. Container deposit refund (`container_deposit_refund`, step-up required)
    time.step_one_second();
    let ref_out = engine
        .dispatch_local(Intent::RecordContainerDepositRefund(Box::new(
            ContainerDepositRefundRequest {
                customer_id: Some(customer_id),
                method: DepositRefundMethod::Cash,
                note: "Refund jaminan galon".to_owned(),
                rows: vec![ContainerDepositRefundRow {
                    container_item_id: item_lpg,
                    empty_returned_qty_scaled: QTY_SCALE,
                    refund_minor: 25_000,
                }],
                approver: make_approver(),
            },
        )))
        .map_err(|(e, _)| e)?;
    let ref_receipt = ref_out
        .state
        .last_receipt
        .as_ref()
        .ok_or("deposit refund receipt missing")?;
    assert_eq!(ref_receipt.kind, ReceiptKind::ContainerDepositRefund);
    assert_receipt_zero_hpp(ref_receipt);
    let ref_payload = engine
        .read_recorded_payload(&ref_receipt.receipt_id)?
        .ok_or("deposit refund payload missing")?;
    let _ = parse_and_validate_container_deposit_refund_with_journal(&ref_payload)?;

    // 7. Supplier container exchange (`supplier_container_exchange`, split credit)
    time.step_one_second();
    let ex_out = engine
        .dispatch_local(Intent::RecordSupplierContainerExchange(
            SupplierContainerExchangeRequest {
                supplier_id,
                supplier_ref: "DO-LPG-01".to_owned(),
                note: "Tukar tabung ke agen".to_owned(),
                rows: vec![SupplierContainerExchangeRow {
                    container_item_id: item_lpg,
                    sent_empty_qty_scaled: 2 * QTY_SCALE,
                    received_full_qty_scaled: 2 * QTY_SCALE,
                    line_cost_minor: 36_000,
                }],
                cash_drawer_minor: 16_000,
                cash_vault_minor: 0,
                ap_supplier_minor: 20_000,
            },
        ))
        .map_err(|(e, _)| e)?;
    let ex_receipt = ex_out
        .state
        .last_receipt
        .as_ref()
        .ok_or("supplier exchange receipt missing")?;
    assert_eq!(ex_receipt.kind, ReceiptKind::SupplierContainerExchange);
    assert_receipt_zero_hpp(ex_receipt);
    let ex_payload = engine
        .read_recorded_payload(&ex_receipt.receipt_id)?
        .ok_or("supplier exchange payload missing")?;
    let _ = parse_and_validate_supplier_container_exchange_with_journal(&ex_payload)?;

    // Verify all 7 recorded envelopes pass real `atago_core::admit()` in Production mode!
    let registry = pos_type_registry()?;
    let mldsa_pub = engine.device_mldsa65_public_key()?;
    let device_pub = SoftwareEd25519DeviceSigner::new(
        DeviceId::from_bytes([0x10; UUID_LEN]),
        Zeroizing::new([0x31; ED25519_SEED_LEN]),
    )
    .public_key_bytes();
    let actor_pub = make_actor(0xA1, 0x61)?.signer.public_key_bytes();
    let approver_pub = make_approver().signer.public_key_bytes();
    let owner_sk = SigningKey::from_bytes(&[0x99; ED25519_SEED_LEN]);
    let owner_pub = owner_sk.verifying_key().to_bytes();

    let all_actions = [
        EVENT_TYPE_SALE_V2,
        EVENT_TYPE_SALE_AUTHORIZED,
        EVENT_TYPE_SALE_REVERSAL,
        EVENT_TYPE_SALES_RETURN,
        EVENT_TYPE_CUSTOMER_DEPOSIT_IN,
        EVENT_TYPE_DEBT_SETTLEMENT,
        EVENT_TYPE_CONTAINER_LOAN_RETURN,
        EVENT_TYPE_CONTAINER_DEPOSIT_REFUND,
        EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
    ];
    let (actor_cert_cbor, actor_cert_sig) = make_signed_cert(
        &owner_sk,
        &[0x20; UUID_LEN],
        &[0xA1; UUID_LEN],
        &all_actions,
    )?;
    let (approver_cert_cbor, approver_cert_sig) = make_signed_cert(
        &owner_sk,
        &[0x20; UUID_LEN],
        &[0xC3; UUID_LEN],
        &[APPROVE_ACTION],
    )?;

    let dev_rec = DeviceRecord {
        device_id: DeviceId::from_bytes([0x10; UUID_LEN]),
        status: DeviceStatus::Active,
        ed25519_pub: device_pub,
        mldsa65_pub: mldsa_pub,
    };
    let actor_rec = ActorRecord {
        actor_id: ActorId::from_bytes([0xA1; UUID_LEN]),
        status: ActorStatus::Active,
        ed25519_pub: actor_pub,
    };
    let approver_rec = ActorRecord {
        actor_id: ActorId::from_bytes([0xC3; UUID_LEN]),
        status: ActorStatus::Active,
        ed25519_pub: approver_pub,
    };

    let recorded_ids = [
        sale_id,
        ret_receipt.receipt_id,
        dep_receipt.receipt_id,
        set_receipt.receipt_id,
        loan_receipt.receipt_id,
        ref_receipt.receipt_id,
        ex_receipt.receipt_id,
    ];
    let mut prev_occ: Option<i64> = None;
    for event_id in recorded_ids {
        let raw_env = engine
            .read_recorded_envelope(&event_id)?
            .ok_or("recorded envelope must exist")?;
        let CborValue::Map(entries) = decode_deterministic(&raw_env)? else {
            return Err("envelope must be map".into());
        };
        let get_bytes = |key: &str| -> Result<&[u8], Box<dyn std::error::Error>> {
            entries
                .iter()
                .find(|(k, _)| *k == key)
                .and_then(|(_, v)| match v {
                    CborValue::Bytes(b) => Some(*b),
                    _ => None,
                })
                .ok_or_else(|| format!("missing bytes key {key}").into())
        };
        let occ_u64 = entries
            .iter()
            .find(|(k, _)| *k == KEY_OCCURRED_AT)
            .and_then(|(_, v)| match v {
                CborValue::Uint(u) => Some(*u),
                _ => None,
            })
            .ok_or("missing occurred_at")?;
        let occ = i64::try_from(occ_u64)?;
        let dev_prev = get_bytes(KEY_DEVICE_PREV_HASH)?;
        let payload = get_bytes(KEY_PAYLOAD)?;
        let approver_id = entries
            .iter()
            .find(|(k, _)| *k == KEY_APPROVER_ACTOR_ID)
            .and_then(|(_, v)| match v {
                CborValue::Bytes(b) => Some(*b),
                _ => None,
            });
        let approver_sig = entries
            .iter()
            .find(|(k, _)| *k == KEY_SIG_APPROVER_ED25519)
            .and_then(|(_, v)| match v {
                CborValue::Bytes(b) => Some(*b),
                _ => None,
            });
        let device_head = Hash32::from_bytes(<[u8; 32]>::try_from(dev_prev)?);
        let raw = RawEnvelope {
            device_id: get_bytes(KEY_DEVICE_ID)?,
            event_id: get_bytes(KEY_EVENT_ID)?,
            device_prev_hash: dev_prev,
            sig_ed25519: get_bytes(KEY_SIG_ED25519)?,
            sig_mldsa65: get_bytes(KEY_SIG_MLDSA65)?,
            sig_actor_ed25519: get_bytes(KEY_SIG_ACTOR_ED25519)?,
            approver_actor_id: approver_id,
            sig_approver_ed25519: approver_sig,
        };
        let decision = admit(&AdmitInput {
            profile: AdmitProfile::Production,
            shape: ShapeInput {
                envelope: raw,
                payload,
                occurred_at_micros: occ,
                registry: &registry,
            },
            device: DeviceStageInput {
                device_record: Some(&dev_rec),
                actor_record: Some(&actor_rec),
                device_head: &device_head,
            },
            authorize: AuthorizeInput {
                tenant_id: &[0x20; UUID_LEN],
                owner_pub: &owner_pub,
                clock_now_micros: occ,
                offline_policy: OfflinePolicy::default(),
                admission_mode: AdmissionMode::Initial {
                    prev_device_occurred_at: prev_occ,
                },
                actor_cert: Some(CertificateInput {
                    bytes: &actor_cert_cbor,
                    owner_sig: &actor_cert_sig,
                    revoked: false,
                }),
                approver: approver_id.map(|_| ApproverMaterial {
                    record: &approver_rec,
                    cert: CertificateInput {
                        bytes: &approver_cert_cbor,
                        owner_sig: &approver_cert_sig,
                        revoked: false,
                    },
                }),
            },
            decide: DecideInput {
                parent_evidence: None,
            },
        });
        assert_eq!(
            decision,
            Decision::AdmitLedger,
            "event must pass real admit()"
        );
        let pre = device_preimage(
            &DeviceId::from_bytes([0x10; UUID_LEN]),
            &event_id,
            &device_head,
            occ,
            payload,
        );
        let _ = next_device_head(&pre)?;
        prev_occ = Some(occ);
    }
    Ok(())
}
