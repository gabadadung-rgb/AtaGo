//! Schema-2 `sale` / `sale_authorized` checkout, idempotency, and schema-2 `sale_reversal` (`3I-beta`).

use std::collections::BTreeMap;

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{
    EXT_NS_CONTAINER, EXT_NS_SEMBAKO_PACK, EXT_NS_STEP_UP, KEY_ACCOUNT_CODE, KEY_ACTOR_ID,
    KEY_AMOUNT_MINOR, KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_EXT, KEY_OBSERVED_VALUE,
    KEY_REASON_CODE, KEY_REVERSAL_OF, KEY_THRESHOLD_VALUE, SALE_V2_SCHEMA_VERSION, UUID_LEN,
};
use atago_core::ext_step_up::StepUpReasonCode;
use atago_core::ids::{ActorId, EventId};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::payload::encode_validated_payload;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::pos_m1::{
    parse_sale_reversal_payload, verify_reversal_journal_entries, EVENT_TYPE_SALE_REVERSAL,
    POS_M1_SCHEMA_VERSION,
};
use atago_core::sale_container::ContainerRow;
use atago_core::sale_journal_match::{
    parse_and_validate_sale_v2_with_journal, ACCOUNT_AR_RECEIVABLE, ACCOUNT_BANK_QRIS,
    ACCOUNT_BANK_TRANSFER, ACCOUNT_CASH_DRAWER, ACCOUNT_CLEARING_DIGITAL_PAYMENT,
    ACCOUNT_CLEARING_EDC_CREDIT, ACCOUNT_CLEARING_EDC_DEBIT, ACCOUNT_CONTAINER_DEPOSIT,
    ACCOUNT_CONTAINER_SALES, ACCOUNT_CUSTOMER_ADVANCE_LIABILITY, ACCOUNT_ROUNDING_GAIN,
    ACCOUNT_ROUNDING_LOSS, ACCOUNT_SALES, ACCOUNT_SALES_DISCOUNT, ACCOUNT_SERVICE_CHARGE_PAYABLE,
    ACCOUNT_TAX_PAYABLE,
};
use atago_core::sale_pricing::{RoundingDirection, TaxMode};
use atago_core::sale_v2::{PriceBookCode, SaleV2, EVENT_TYPE_SALE_AUTHORIZED, EVENT_TYPE_SALE_V2};
use atago_core::signer::{ActorSignerPort, DeviceSignerPort};
use atago_vault_sql::record::{SignedRecordInput, StepUpApproval};

use super::{build_sale_and_receipt_lines, CachedIntentReceipt, CatalogLabelMap, ClientEngineCore};
use crate::error::ClientEngineError;
use crate::receipt::{
    build_receipt_view, BuildReceiptInput, ReceiptContainerSummaryView, ReceiptKind,
    ReceiptLineView, ReceiptPaymentLegView, ReceiptViewState,
};
use crate::types::{
    CartLineView, EngineEvent, PaymentLegInput, PaymentMethodKind, SaleV2CheckoutRequest,
    StepUpApproverCredentials, StepUpMetadata, StepUpReason, TimeSource,
};

const INTENT_DIGEST_PREFIX: &[u8] = b"ATAGO_INTENT_V1:";
const BPS_SCALE: u128 = 10_000;
const DIR_DEBIT: &str = "DEBIT";
const DIR_CREDIT: &str = "CREDIT";

pub(super) struct ComputedBill {
    pub(super) gross_items_minor: u64,
    pub(super) service_charge_minor: u64,
    pub(super) tax_minor: u64,
    pub(super) net_payable_minor: u64,
}

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    pub(super) fn handle_checkout_sale_v2(
        &mut self,
        req: SaleV2CheckoutRequest,
        events: &mut Vec<EngineEvent>,
    ) -> Result<(), ClientEngineError> {
        let digest = compute_sale_v2_intent_digest(&req)?;
        if let Some(cached) = self.intent_receipts.get(&req.client_intent_id).cloned() {
            let cart_conflict = !self.cart.is_empty() && self.cart != cached.cart;
            if cached.digest != digest || cart_conflict {
                return Err(ClientEngineError::IdempotencyConflict);
            }
            self.last_receipt = Some(cached.receipt.clone());
            events.push(EngineEvent::ReceiptIssued {
                session_epoch: self.session_epoch,
                receipt: cached.receipt,
            });
            return Ok(());
        }
        if self.cart.is_empty() {
            return Err(ClientEngineError::EmptyCart);
        }
        let location_id = self.require_configured_location()?;
        let (now, occurred_at, actor_id, cert_validity) = self.prepare_signed_write()?;
        let cart_snapshot = self.cart.clone();
        let cart_view = self.build_cart_view()?;
        if cart_view.lines.is_empty() || cart_view.total_minor <= 0 {
            return Err(ClientEngineError::EmptyCart);
        }
        let (_, receipt_lines) = build_sale_and_receipt_lines(&cart_view.lines)?;
        let bill = compute_v2_bill(&cart_view.lines, &req)?;
        let change_minor = compute_v2_cash_change(&req, bill.net_payable_minor)?;
        let receipt_seq = self.next_receipt_seq();
        let event_type = if req.step_up.is_some() {
            EVENT_TYPE_SALE_AUTHORIZED
        } else {
            EVENT_TYPE_SALE_V2
        };
        let entries = self.build_v2_journal_rows(&req, &bill)?;
        let body_cbor = encode_sale_v2_body(
            actor_id,
            location_id,
            receipt_seq,
            &cart_view.lines,
            &req,
            &bill,
            &entries,
        )?;
        let full_payload =
            encode_validated_payload(SALE_V2_SCHEMA_VERSION, event_type, &body_cbor, &actor_id)?;
        let _ = parse_and_validate_sale_v2_with_journal(event_type, &full_payload)
            .map_err(map_v2_validation_error)?;

        let sale_event_id = self.fresh_event_id(occurred_at)?;
        let approver_id = req.step_up.as_ref().map(|(a, _)| a.signer.actor_id());
        let step_up_approval = req.step_up.as_ref().map(|(a, _)| StepUpApproval {
            approver_signer: &a.signer,
        });
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = super::vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        let committed_at = guard.record(
            &mut session,
            &self.device_signer,
            &mut self.entropy,
            now,
            &SignedRecordInput {
                event_id: sale_event_id,
                schema: SALE_V2_SCHEMA_VERSION,
                event_type,
                body_cbor: &body_cbor,
                occurred_at_micros: occurred_at,
                cert_validity,
                step_up: step_up_approval,
            },
        )?;
        let container_summary = self.build_container_summary(&req.containers);
        self.cart.clear();
        self.persist_active_cart_auto_idle(now)?;
        self.rebuild_active_projection(now)?;

        let receipt = assemble_sale_v2_receipt(SaleV2ReceiptArgs {
            receipt_id: sale_event_id,
            store_name: self.config.store_name.clone(),
            occurred_at_micros: committed_at,
            cashier_actor_id: actor_id,
            approver_actor_id: approver_id,
            receipt_seq,
            lines: receipt_lines,
            req: &req,
            bill: &bill,
            container_summary,
            change_minor,
        })?;
        self.intent_receipts.insert(
            req.client_intent_id,
            CachedIntentReceipt {
                digest,
                cart: cart_snapshot,
                receipt: receipt.clone(),
            },
        );
        self.last_receipt = Some(receipt.clone());
        events.push(EngineEvent::ReceiptIssued {
            session_epoch: self.session_epoch,
            receipt,
        });
        self.touch_unlocked(now)
    }

    pub(super) fn handle_void_sale_v2(
        &mut self,
        parent_event_id: EventId,
        parent_event_type: &str,
        parent_payload: &[u8],
        item_names: &CatalogLabelMap,
        approver: StepUpApproverCredentials,
        events: &mut Vec<EngineEvent>,
    ) -> Result<(), ClientEngineError> {
        let (now, occurred_at, actor_id, cert_validity) = self.prepare_signed_write()?;
        let approver_id = approver.signer.actor_id();
        let (sale_v2, totals, parent_entries) =
            parse_and_validate_sale_v2_with_journal(parent_event_type, parent_payload)
                .map_err(|_| ClientEngineError::ParentSaleNotReversible)?;
        let mut replacement_ids = Vec::with_capacity(parent_entries.len());
        for _ in 0..parent_entries.len() {
            replacement_ids.push(self.fresh_uuidv7_bytes(occurred_at)?);
        }
        let body_cbor = encode_flipped_reversal_body(
            actor_id,
            parent_event_id,
            &parent_entries,
            &replacement_ids,
        )?;
        let full_payload = encode_validated_payload(
            POS_M1_SCHEMA_VERSION,
            EVENT_TYPE_SALE_REVERSAL,
            &body_cbor,
            &actor_id,
        )?;
        let decoded_rev = parse_sale_reversal_payload(&full_payload)?;
        verify_reversal_journal_entries(&parent_entries, &decoded_rev.entries)?;

        let reversal_event_id = self.fresh_event_id(occurred_at)?;
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = super::vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        let committed_at = guard.record(
            &mut session,
            &self.device_signer,
            &mut self.entropy,
            now,
            &SignedRecordInput {
                event_id: reversal_event_id,
                schema: POS_M1_SCHEMA_VERSION,
                event_type: EVENT_TYPE_SALE_REVERSAL,
                body_cbor: &body_cbor,
                occurred_at_micros: occurred_at,
                cert_validity,
                step_up: Some(StepUpApproval {
                    approver_signer: &approver.signer,
                }),
            },
        )?;
        self.rebuild_active_projection(now)?;
        let receipt = assemble_void_v2_receipt(VoidV2ReceiptArgs {
            reversal_event_id,
            parent_event_id,
            store_name: self.config.store_name.clone(),
            occurred_at_micros: committed_at,
            actor_id,
            approver_id,
            sale_v2: &sale_v2,
            net_payable_minor: totals.net_payable_minor,
            item_names,
        })?;
        self.last_receipt = Some(receipt.clone());
        events.push(EngineEvent::ReceiptIssued {
            session_epoch: self.session_epoch,
            receipt,
        });
        self.touch_unlocked(now)
    }

    pub(super) fn require_configured_location(&self) -> Result<[u8; UUID_LEN], ClientEngineError> {
        let Some(loc) = self.config.location_id else {
            return Err(ClientEngineError::LocationNotConfigured);
        };
        if loc == [0u8; UUID_LEN] {
            return Err(ClientEngineError::LocationNotConfigured);
        }
        Ok(loc)
    }

    pub(super) fn next_receipt_seq(&mut self) -> u64 {
        self.receipt_seq_counter = self.receipt_seq_counter.saturating_add(1);
        self.receipt_seq_counter
    }

    pub(super) fn build_v2_journal_rows(
        &mut self,
        req: &SaleV2CheckoutRequest,
        bill: &ComputedBill,
    ) -> Result<Vec<JournalRow>, ClientEngineError> {
        let mut debits: BTreeMap<&'static str, i64> = BTreeMap::new();
        for leg in &req.payment_legs {
            if leg.amount_minor <= 0 {
                return Err(ClientEngineError::InvalidPaymentPlan);
            }
            let acct = payment_method_account(leg.method);
            let slot = debits.entry(acct).or_insert(0);
            *slot = slot
                .checked_add(leg.amount_minor)
                .ok_or(ClientEngineError::InvalidPaymentPlan)?;
        }
        if req.manual_discount_minor > 0 {
            let disc = i64::try_from(req.manual_discount_minor)
                .map_err(|_| ClientEngineError::InvalidPaymentPlan)?;
            debits.insert(ACCOUNT_SALES_DISCOUNT, disc);
        }
        if req.rounding_direction == RoundingDirection::Loss && req.rounding_minor > 0 {
            let loss = i64::try_from(req.rounding_minor)
                .map_err(|_| ClientEngineError::InvalidPaymentPlan)?;
            debits.insert(ACCOUNT_ROUNDING_LOSS, loss);
        }
        let mut credits: BTreeMap<&'static str, i64> = BTreeMap::new();
        add_v2_credit_rows(req, bill, &mut credits)?;

        let entry_ts = self.time_source.now_unix_micros();
        let mut rows = Vec::with_capacity(debits.len() + credits.len());
        for (acct, amount) in debits {
            rows.push(JournalRow {
                entry_id: self.fresh_uuidv7_bytes(entry_ts)?,
                account_code: acct.to_owned(),
                side: JournalSide::Debit,
                amount_minor: amount,
            });
        }
        for (acct, amount) in credits {
            rows.push(JournalRow {
                entry_id: self.fresh_uuidv7_bytes(entry_ts)?,
                account_code: acct.to_owned(),
                side: JournalSide::Credit,
                amount_minor: amount,
            });
        }
        Ok(rows)
    }

    pub(super) fn build_container_summary(
        &self,
        rows: &[ContainerRow],
    ) -> Vec<ReceiptContainerSummaryView> {
        let catalog_rows = self
            .guard
            .as_ref()
            .and_then(|g| g.active_cashier_catalog_cache().ok())
            .unwrap_or_default();
        let mut names = BTreeMap::new();
        for row in catalog_rows {
            if let Some(name) = row.item_name {
                names.insert(row.item_id, name);
            }
        }
        rows.iter()
            .map(|r| ReceiptContainerSummaryView {
                container_item_id: r.container_item_id,
                item_name: names
                    .get(&r.container_item_id)
                    .cloned()
                    .unwrap_or_else(|| "Wadah Tukar".to_owned()),
                sold_full_qty_scaled: r.sold_full_qty_scaled,
                empty_returned_qty_scaled: r.empty_returned_qty_scaled,
                bought_or_deposit_qty_scaled: r.bought_or_deposit_qty_scaled,
                loan_qty_scaled: r.loan_qty_scaled,
            })
            .collect()
    }
}

pub(super) fn convert_hooks_to_sale_v2(
    client_intent_id: [u8; UUID_LEN],
    cash_received_minor: Option<i64>,
    payment_legs: Vec<PaymentLegInput>,
    rounding_minor: i64,
    manual_discount_minor: i64,
    customer_id: Option<[u8; UUID_LEN]>,
    step_up: Option<(StepUpApproverCredentials, StepUpMetadata)>,
) -> Result<SaleV2CheckoutRequest, ClientEngineError> {
    if manual_discount_minor < 0 {
        return Err(ClientEngineError::InvalidPaymentPlan);
    }
    let (rounding_direction, rounding_abs) = match rounding_minor.cmp(&0) {
        std::cmp::Ordering::Equal => (RoundingDirection::None, 0u64),
        std::cmp::Ordering::Greater => (RoundingDirection::Gain, rounding_minor.unsigned_abs()),
        std::cmp::Ordering::Less => (RoundingDirection::Loss, rounding_minor.unsigned_abs()),
    };
    Ok(SaleV2CheckoutRequest {
        client_intent_id,
        order_label: String::new(),
        price_book_code: PriceBookCode::WalkIn,
        customer_id,
        tax_mode: TaxMode::None,
        service_charge_bps: 0,
        tax_bps: 0,
        manual_discount_minor: manual_discount_minor.unsigned_abs(),
        rounding_direction,
        rounding_minor: rounding_abs,
        cash_received_minor,
        payment_legs,
        containers: Vec::new(),
        container_sales_minor: 0,
        container_deposit_minor: 0,
        step_up,
    })
}

fn add_v2_credit_rows(
    req: &SaleV2CheckoutRequest,
    bill: &ComputedBill,
    credits: &mut BTreeMap<&'static str, i64>,
) -> Result<(), ClientEngineError> {
    let sales_credit_u64 = match req.tax_mode {
        TaxMode::Inclusive if bill.tax_minor > 0 => bill
            .gross_items_minor
            .checked_sub(bill.tax_minor)
            .ok_or(ClientEngineError::InvalidPaymentPlan)?,
        _ => bill.gross_items_minor,
    };
    let container_total = req
        .container_sales_minor
        .checked_add(req.container_deposit_minor)
        .ok_or(ClientEngineError::InvalidPaymentPlan)?;
    if container_total > sales_credit_u64 {
        return Err(ClientEngineError::InvalidPaymentPlan);
    }
    let remaining_sales = sales_credit_u64 - container_total;
    if remaining_sales > 0 {
        credits.insert(
            ACCOUNT_SALES,
            i64::try_from(remaining_sales).map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
        );
    }
    if req.container_sales_minor > 0 {
        credits.insert(
            ACCOUNT_CONTAINER_SALES,
            i64::try_from(req.container_sales_minor)
                .map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
        );
    }
    if req.container_deposit_minor > 0 {
        credits.insert(
            ACCOUNT_CONTAINER_DEPOSIT,
            i64::try_from(req.container_deposit_minor)
                .map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
        );
    }
    if bill.service_charge_minor > 0 {
        credits.insert(
            ACCOUNT_SERVICE_CHARGE_PAYABLE,
            i64::try_from(bill.service_charge_minor)
                .map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
        );
    }
    if bill.tax_minor > 0 {
        credits.insert(
            ACCOUNT_TAX_PAYABLE,
            i64::try_from(bill.tax_minor).map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
        );
    }
    if req.rounding_direction == RoundingDirection::Gain && req.rounding_minor > 0 {
        credits.insert(
            ACCOUNT_ROUNDING_GAIN,
            i64::try_from(req.rounding_minor).map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
        );
    }
    Ok(())
}

pub(super) fn compute_v2_bill(
    lines: &[CartLineView],
    req: &SaleV2CheckoutRequest,
) -> Result<ComputedBill, ClientEngineError> {
    let mut gross: u128 = 0;
    for line in lines {
        let sub = u64::try_from(line.subtotal_minor)
            .map_err(|_| ClientEngineError::InvalidPaymentPlan)?;
        gross = gross
            .checked_add(u128::from(sub))
            .ok_or(ClientEngineError::InvalidPaymentPlan)?;
    }
    let gross_u64 = u64::try_from(gross).map_err(|_| ClientEngineError::InvalidPaymentPlan)?;
    let after_disc = gross_u64
        .checked_sub(req.manual_discount_minor)
        .ok_or(ClientEngineError::InvalidPaymentPlan)?;
    let sc_u64 = divide_half_up(
        u128::from(after_disc) * u128::from(req.service_charge_bps),
        BPS_SCALE,
    )?;
    let bruto = after_disc
        .checked_add(sc_u64)
        .ok_or(ClientEngineError::InvalidPaymentPlan)?;
    let tax_u64 = match req.tax_mode {
        TaxMode::None => {
            if req.tax_bps != 0 {
                return Err(ClientEngineError::InvalidPaymentPlan);
            }
            0
        }
        TaxMode::Exclusive => {
            divide_half_up(u128::from(bruto) * u128::from(req.tax_bps), BPS_SCALE)?
        }
        TaxMode::Inclusive => divide_half_up(
            u128::from(bruto) * u128::from(req.tax_bps),
            BPS_SCALE + u128::from(req.tax_bps),
        )?,
    };
    let added_tax = if req.tax_mode == TaxMode::Exclusive {
        tax_u64
    } else {
        0
    };
    let pre_round = bruto
        .checked_add(added_tax)
        .ok_or(ClientEngineError::InvalidPaymentPlan)?;
    let net_payable_minor = match req.rounding_direction {
        RoundingDirection::None => {
            if req.rounding_minor != 0 {
                return Err(ClientEngineError::InvalidPaymentPlan);
            }
            pre_round
        }
        RoundingDirection::Gain => pre_round
            .checked_add(req.rounding_minor)
            .ok_or(ClientEngineError::InvalidPaymentPlan)?,
        RoundingDirection::Loss => pre_round
            .checked_sub(req.rounding_minor)
            .ok_or(ClientEngineError::InvalidPaymentPlan)?,
    };
    Ok(ComputedBill {
        gross_items_minor: gross_u64,
        service_charge_minor: sc_u64,
        tax_minor: tax_u64,
        net_payable_minor,
    })
}

fn divide_half_up(numerator: u128, denom: u128) -> Result<u64, ClientEngineError> {
    if denom == 0 {
        return Err(ClientEngineError::InvalidPaymentPlan);
    }
    let half = denom / 2;
    let rounded = numerator
        .checked_add(half)
        .ok_or(ClientEngineError::InvalidPaymentPlan)?
        / denom;
    u64::try_from(rounded).map_err(|_| ClientEngineError::InvalidPaymentPlan)
}

pub(super) fn compute_v2_cash_change(
    req: &SaleV2CheckoutRequest,
    net_payable_minor: u64,
) -> Result<Option<i64>, ClientEngineError> {
    let mut cash_leg_total: i64 = 0;
    for leg in &req.payment_legs {
        if leg.method == PaymentMethodKind::Cash {
            cash_leg_total = cash_leg_total
                .checked_add(leg.amount_minor)
                .ok_or(ClientEngineError::InvalidPaymentPlan)?;
        }
    }
    let Some(cash_received) = req.cash_received_minor else {
        return Ok(None);
    };
    let required_cash = if cash_leg_total > 0 {
        cash_leg_total
    } else {
        i64::try_from(net_payable_minor).map_err(|_| ClientEngineError::InvalidPaymentPlan)?
    };
    if cash_received < required_cash {
        return Err(ClientEngineError::InsufficientCashReceived);
    }
    Ok(Some(cash_received - required_cash))
}

pub(super) struct SaleV2BodyWithRefsArgs<'a> {
    pub(super) actor_id: ActorId,
    pub(super) location_id: [u8; UUID_LEN],
    pub(super) receipt_seq: u64,
    pub(super) cart_lines: &'a [CartLineView],
    pub(super) req: &'a SaleV2CheckoutRequest,
    pub(super) external_refs: &'a [String],
    pub(super) bill: &'a ComputedBill,
    pub(super) entries: &'a [JournalRow],
}

pub(super) fn encode_sale_v2_body_with_refs(
    args: &SaleV2BodyWithRefsArgs<'_>,
) -> Result<Vec<u8>, ClientEngineError> {
    let line_maps = build_v2_line_maps(args.cart_lines)?;
    let leg_maps = build_v2_leg_maps_with_refs(&args.req.payment_legs, args.external_refs)?;
    encode_sale_v2_body_inner(
        args.actor_id,
        args.location_id,
        args.receipt_seq,
        (line_maps, leg_maps),
        args.req,
        args.bill,
        args.entries,
    )
}

fn encode_sale_v2_body(
    actor_id: ActorId,
    location_id: [u8; UUID_LEN],
    receipt_seq: u64,
    cart_lines: &[CartLineView],
    req: &SaleV2CheckoutRequest,
    bill: &ComputedBill,
    entries: &[JournalRow],
) -> Result<Vec<u8>, ClientEngineError> {
    let line_maps = build_v2_line_maps(cart_lines)?;
    let leg_maps = build_v2_leg_maps(&req.payment_legs)?;
    encode_sale_v2_body_inner(
        actor_id,
        location_id,
        receipt_seq,
        (line_maps, leg_maps),
        req,
        bill,
        entries,
    )
}

type LineAndLegMaps<'a> = (
    Vec<Vec<(&'static str, CborValue<'a>)>>,
    Vec<Vec<(&'static str, CborValue<'a>)>>,
);

fn encode_sale_v2_body_inner<'a>(
    actor_id: ActorId,
    location_id: [u8; UUID_LEN],
    receipt_seq: u64,
    maps: LineAndLegMaps<'a>,
    req: &'a SaleV2CheckoutRequest,
    bill: &ComputedBill,
    entries: &'a [JournalRow],
) -> Result<Vec<u8>, ClientEngineError> {
    let (line_maps, leg_maps) = maps;
    let mut pack_fields = vec![
        ("client_intent_id", CborValue::Bytes(&req.client_intent_id)),
        ("lines", CborValue::MapList(line_maps)),
        ("location_id", CborValue::Bytes(&location_id)),
        (
            "manual_discount_minor",
            CborValue::Uint(req.manual_discount_minor),
        ),
        ("order_label", CborValue::Text(&req.order_label)),
        ("payment_legs", CborValue::MapList(leg_maps)),
        ("policy_epoch", CborValue::Uint(0)),
        (
            "price_book_code",
            CborValue::Text(price_book_str(req.price_book_code)),
        ),
        ("receipt_seq", CborValue::Uint(receipt_seq)),
        (
            "rounding_direction",
            CborValue::Text(rounding_dir_str(req.rounding_direction)),
        ),
        ("rounding_minor", CborValue::Uint(req.rounding_minor)),
        (
            "service_charge_bps",
            CborValue::Uint(req.service_charge_bps),
        ),
        (
            "service_charge_minor",
            CborValue::Uint(bill.service_charge_minor),
        ),
        ("tax_bps", CborValue::Uint(req.tax_bps)),
        ("tax_minor", CborValue::Uint(bill.tax_minor)),
        ("tax_mode", CborValue::Text(tax_mode_str(req.tax_mode))),
    ];
    if let Some(ref cid) = req.customer_id {
        pack_fields.push(("customer_id", CborValue::Bytes(cid)));
    }

    let mut ext_fields = vec![(EXT_NS_SEMBAKO_PACK, CborValue::Map(pack_fields))];
    if let Some((_, meta)) = &req.step_up {
        let threshold = u64::try_from(meta.threshold_value)
            .map_err(|_| ClientEngineError::InvalidPaymentPlan)?;
        let observed = u64::try_from(meta.observed_value)
            .map_err(|_| ClientEngineError::InvalidPaymentPlan)?;
        ext_fields.push((
            EXT_NS_STEP_UP,
            CborValue::Map(vec![
                (KEY_OBSERVED_VALUE, CborValue::Uint(observed)),
                (
                    KEY_REASON_CODE,
                    CborValue::Text(step_up_reason_code(meta.reason).as_str()),
                ),
                (KEY_THRESHOLD_VALUE, CborValue::Uint(threshold)),
            ]),
        ));
    }
    if !req.containers.is_empty() {
        let container_rows: Vec<Vec<(&str, CborValue<'_>)>> = req
            .containers
            .iter()
            .map(|r| {
                vec![
                    (
                        "bought_or_deposit_qty_scaled",
                        CborValue::Uint(r.bought_or_deposit_qty_scaled),
                    ),
                    (
                        "container_item_id",
                        CborValue::Bytes(r.container_item_id.as_bytes()),
                    ),
                    (
                        "empty_returned_qty_scaled",
                        CborValue::Uint(r.empty_returned_qty_scaled),
                    ),
                    ("loan_qty_scaled", CborValue::Uint(r.loan_qty_scaled)),
                    (
                        "sold_full_qty_scaled",
                        CborValue::Uint(r.sold_full_qty_scaled),
                    ),
                ]
            })
            .collect();
        ext_fields.push((
            EXT_NS_CONTAINER,
            CborValue::Map(vec![
                ("containers", CborValue::MapList(container_rows)),
                ("location_id", CborValue::Bytes(&location_id)),
            ]),
        ));
    }

    let entry_maps = encode_journal_row_maps(entries)?;
    let body = CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes())),
        (KEY_ENTRIES, CborValue::MapList(entry_maps)),
        (KEY_EXT, CborValue::Map(ext_fields)),
    ]);
    let bytes = encode(&body)?;
    let _ = decode_deterministic(&bytes)?;
    Ok(bytes)
}

fn build_v2_line_maps<'a>(
    lines: &'a [CartLineView],
) -> Result<Vec<Vec<(&'static str, CborValue<'a>)>>, ClientEngineError> {
    let mut out = Vec::with_capacity(lines.len());
    for line in lines {
        let unit_price =
            u64::try_from(line.unit_price_minor).map_err(|_| ClientEngineError::InvalidQuantity)?;
        let sub =
            u64::try_from(line.subtotal_minor).map_err(|_| ClientEngineError::InvalidQuantity)?;
        out.push(vec![
            ("base_qty_scaled", CborValue::Uint(line.qty_scaled)),
            ("item_id", CborValue::Bytes(line.item_id.as_bytes())),
            ("line_discount_minor", CborValue::Uint(0)),
            ("line_net_minor", CborValue::Uint(sub)),
            ("line_subtotal_minor", CborValue::Uint(sub)),
            ("qty_scaled", CborValue::Uint(line.qty_scaled)),
            ("serial_numbers", CborValue::TextList(Vec::new())),
            ("unit_price_minor", CborValue::Uint(unit_price)),
            ("uom_code", CborValue::Text(&line.uom_code)),
        ]);
    }
    Ok(out)
}

fn build_v2_leg_maps_with_refs<'a>(
    legs: &[PaymentLegInput],
    refs: &'a [String],
) -> Result<Vec<Vec<(&'static str, CborValue<'a>)>>, ClientEngineError> {
    if legs.len() != refs.len() {
        return Err(ClientEngineError::InvalidPaymentPlan);
    }
    let mut out = Vec::with_capacity(legs.len());
    for (leg, ext_ref) in legs.iter().zip(refs.iter()) {
        let amount =
            u64::try_from(leg.amount_minor).map_err(|_| ClientEngineError::InvalidPaymentPlan)?;
        out.push(vec![
            ("amount_minor", CborValue::Uint(amount)),
            ("external_ref", CborValue::Text(ext_ref.as_str())),
            (
                "method_code",
                CborValue::Text(payment_method_code(leg.method)),
            ),
        ]);
    }
    Ok(out)
}

fn build_v2_leg_maps(
    legs: &[PaymentLegInput],
) -> Result<Vec<Vec<(&'static str, CborValue<'static>)>>, ClientEngineError> {
    let mut out = Vec::with_capacity(legs.len());
    for leg in legs {
        let amount =
            u64::try_from(leg.amount_minor).map_err(|_| ClientEngineError::InvalidPaymentPlan)?;
        out.push(vec![
            ("amount_minor", CborValue::Uint(amount)),
            ("external_ref", CborValue::Text("")),
            (
                "method_code",
                CborValue::Text(payment_method_code(leg.method)),
            ),
        ]);
    }
    Ok(out)
}

pub(super) fn encode_journal_row_maps<'a>(
    entries: &'a [JournalRow],
) -> Result<Vec<Vec<(&'static str, CborValue<'a>)>>, ClientEngineError> {
    let mut out = Vec::with_capacity(entries.len());
    for row in entries {
        let amount =
            u64::try_from(row.amount_minor).map_err(|_| ClientEngineError::InvalidPaymentPlan)?;
        let dir = match row.side {
            JournalSide::Debit => DIR_DEBIT,
            JournalSide::Credit => DIR_CREDIT,
        };
        out.push(vec![
            (KEY_ACCOUNT_CODE, CborValue::Text(&row.account_code)),
            (KEY_AMOUNT_MINOR, CborValue::Uint(amount)),
            (KEY_DIRECTION, CborValue::Text(dir)),
            (KEY_ENTRY_ID, CborValue::Bytes(&row.entry_id)),
        ]);
    }
    Ok(out)
}

fn encode_flipped_reversal_body(
    actor_id: ActorId,
    parent_event_id: EventId,
    parent_entries: &[JournalRow],
    replacement_ids: &[[u8; UUID_LEN]],
) -> Result<Vec<u8>, ClientEngineError> {
    let mut flipped = Vec::with_capacity(parent_entries.len());
    for (row, new_id) in parent_entries.iter().zip(replacement_ids.iter()) {
        let side = match row.side {
            JournalSide::Debit => JournalSide::Credit,
            JournalSide::Credit => JournalSide::Debit,
        };
        flipped.push(JournalRow {
            entry_id: *new_id,
            account_code: row.account_code.clone(),
            side,
            amount_minor: row.amount_minor,
        });
    }
    let entry_maps = encode_journal_row_maps(&flipped)?;
    let body = CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes())),
        (KEY_ENTRIES, CborValue::MapList(entry_maps)),
        (
            KEY_REVERSAL_OF,
            CborValue::Bytes(parent_event_id.as_bytes()),
        ),
    ]);
    let bytes = encode(&body)?;
    let _ = decode_deterministic(&bytes)?;
    Ok(bytes)
}

fn compute_sale_v2_intent_digest(
    req: &SaleV2CheckoutRequest,
) -> Result<[u8; 32], ClientEngineError> {
    let leg_maps = build_v2_leg_maps(&req.payment_legs)?;
    let container_maps: Vec<Vec<(&str, CborValue<'_>)>> = req
        .containers
        .iter()
        .map(|r| {
            vec![
                ("b", CborValue::Uint(r.bought_or_deposit_qty_scaled)),
                ("e", CborValue::Uint(r.empty_returned_qty_scaled)),
                ("i", CborValue::Bytes(r.container_item_id.as_bytes())),
                ("l", CborValue::Uint(r.loan_qty_scaled)),
                ("s", CborValue::Uint(r.sold_full_qty_scaled)),
            ]
        })
        .collect();
    let mut fields = vec![
        ("cid", CborValue::Bytes(&req.client_intent_id)),
        ("cd", CborValue::Uint(req.container_deposit_minor)),
        ("cs", CborValue::Uint(req.container_sales_minor)),
        ("ct", CborValue::MapList(container_maps)),
        ("disc", CborValue::Uint(req.manual_discount_minor)),
        ("lbl", CborValue::Text(&req.order_label)),
        ("legs", CborValue::MapList(leg_maps)),
        ("pb", CborValue::Text(price_book_str(req.price_book_code))),
        (
            "rd",
            CborValue::Text(rounding_dir_str(req.rounding_direction)),
        ),
        ("rm", CborValue::Uint(req.rounding_minor)),
        ("sc", CborValue::Uint(req.service_charge_bps)),
        ("tb", CborValue::Uint(req.tax_bps)),
        ("tm", CborValue::Text(tax_mode_str(req.tax_mode))),
    ];
    if let Some(ref cust) = req.customer_id {
        fields.push(("cust", CborValue::Bytes(cust)));
    }
    if let Some((_, meta)) = &req.step_up {
        fields.push((
            "su",
            CborValue::Text(step_up_reason_code(meta.reason).as_str()),
        ));
    }
    let cbor = encode(&CborValue::Map(fields))?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(INTENT_DIGEST_PREFIX);
    hasher.update(&cbor);
    Ok(*hasher.finalize().as_bytes())
}

struct SaleV2ReceiptArgs<'a> {
    receipt_id: EventId,
    store_name: String,
    occurred_at_micros: i64,
    cashier_actor_id: ActorId,
    approver_actor_id: Option<ActorId>,
    receipt_seq: u64,
    lines: Vec<ReceiptLineView>,
    req: &'a SaleV2CheckoutRequest,
    bill: &'a ComputedBill,
    container_summary: Vec<ReceiptContainerSummaryView>,
    change_minor: Option<i64>,
}

fn assemble_sale_v2_receipt(
    args: SaleV2ReceiptArgs<'_>,
) -> Result<ReceiptViewState, ClientEngineError> {
    let SaleV2ReceiptArgs {
        receipt_id,
        store_name,
        occurred_at_micros,
        cashier_actor_id,
        approver_actor_id,
        receipt_seq,
        lines,
        req,
        bill,
        container_summary,
        change_minor,
    } = args;
    let signed_rounding =
        match req.rounding_direction {
            RoundingDirection::None => 0i64,
            RoundingDirection::Gain => i64::try_from(req.rounding_minor)
                .map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
            RoundingDirection::Loss => -i64::try_from(req.rounding_minor)
                .map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
        };
    let payment_legs = req
        .payment_legs
        .iter()
        .map(|leg| ReceiptPaymentLegView {
            method_label: payment_method_label(leg.method).to_owned(),
            amount_minor: leg.amount_minor,
        })
        .collect();
    Ok(build_receipt_view(BuildReceiptInput {
        receipt_id,
        kind: ReceiptKind::Sale,
        store_name,
        occurred_at_micros,
        cashier_actor_id,
        approver_actor_id,
        reversal_of: None,
        receipt_seq: Some(receipt_seq),
        order_label: (!req.order_label.is_empty()).then(|| req.order_label.clone()),
        lines,
        discount_minor: i64::try_from(req.manual_discount_minor)
            .map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
        service_charge_minor: i64::try_from(bill.service_charge_minor)
            .map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
        tax_minor: i64::try_from(bill.tax_minor)
            .map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
        rounding_minor: signed_rounding,
        total_minor: i64::try_from(bill.net_payable_minor)
            .map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
        payment_legs,
        container_summary,
        ppob_details: None,
        note: None,
        cash_received_minor: req.cash_received_minor,
        change_minor,
    }))
}

struct VoidV2ReceiptArgs<'a> {
    reversal_event_id: EventId,
    parent_event_id: EventId,
    store_name: String,
    occurred_at_micros: i64,
    actor_id: ActorId,
    approver_id: ActorId,
    sale_v2: &'a SaleV2,
    net_payable_minor: u64,
    item_names: &'a CatalogLabelMap,
}

fn assemble_void_v2_receipt(
    args: VoidV2ReceiptArgs<'_>,
) -> Result<ReceiptViewState, ClientEngineError> {
    let VoidV2ReceiptArgs {
        reversal_event_id,
        parent_event_id,
        store_name,
        occurred_at_micros,
        actor_id,
        approver_id,
        sale_v2,
        net_payable_minor,
        item_names,
    } = args;
    let mut receipt_lines = Vec::with_capacity(sale_v2.lines.len());
    for line in &sale_v2.lines {
        let (sku, item_name) = item_names
            .get(&line.item_id)
            .cloned()
            .unwrap_or_else(|| (None, "Barang POS".to_owned()));
        receipt_lines.push(ReceiptLineView {
            item_id: line.item_id,
            sku,
            item_name,
            qty_scaled: line.qty_scaled,
            unit_price_minor: i64::try_from(line.unit_price_minor)
                .map_err(|_| ClientEngineError::InvalidQuantity)?,
            subtotal_minor: i64::try_from(line.line_net_minor)
                .map_err(|_| ClientEngineError::InvalidQuantity)?,
        });
    }
    Ok(build_receipt_view(BuildReceiptInput {
        receipt_id: reversal_event_id,
        kind: ReceiptKind::SaleReversal,
        store_name,
        occurred_at_micros,
        cashier_actor_id: actor_id,
        approver_actor_id: Some(approver_id),
        reversal_of: Some(parent_event_id),
        receipt_seq: Some(sale_v2.receipt_seq),
        order_label: (!sale_v2.order_label.is_empty()).then(|| sale_v2.order_label.clone()),
        lines: receipt_lines,
        discount_minor: 0,
        service_charge_minor: 0,
        tax_minor: 0,
        rounding_minor: 0,
        total_minor: i64::try_from(net_payable_minor)
            .map_err(|_| ClientEngineError::InvalidQuantity)?,
        payment_legs: Vec::new(),
        container_summary: Vec::new(),
        ppob_details: None,
        note: None,
        cash_received_minor: None,
        change_minor: None,
    }))
}

fn map_v2_validation_error(err: atago_core::error::DomainError) -> ClientEngineError {
    ClientEngineError::Domain(err)
}

const fn price_book_str(code: PriceBookCode) -> &'static str {
    match code {
        PriceBookCode::WalkIn => "WALK_IN",
        PriceBookCode::Gofood => "GOFOOD",
        PriceBookCode::Grabfood => "GRABFOOD",
        PriceBookCode::Reseller => "RESELLER",
    }
}

const fn tax_mode_str(mode: TaxMode) -> &'static str {
    match mode {
        TaxMode::None => "NONE",
        TaxMode::Exclusive => "EXCLUSIVE",
        TaxMode::Inclusive => "INCLUSIVE",
    }
}

const fn rounding_dir_str(dir: RoundingDirection) -> &'static str {
    match dir {
        RoundingDirection::None => "NONE",
        RoundingDirection::Gain => "GAIN",
        RoundingDirection::Loss => "LOSS",
    }
}

pub(super) const fn payment_method_code(method: PaymentMethodKind) -> &'static str {
    match method {
        PaymentMethodKind::Cash => "CASH",
        PaymentMethodKind::BankQris => "BANK_QRIS",
        PaymentMethodKind::BankTransfer => "BANK_TRANSFER",
        PaymentMethodKind::ArCredit => "AR_CREDIT",
        PaymentMethodKind::CustomerAdvance => "CUSTOMER_ADVANCE",
        PaymentMethodKind::DigitalClearing => "DIGITAL_CLEARING",
        PaymentMethodKind::EdcDebit => "EDC_DEBIT",
        PaymentMethodKind::EdcCredit => "EDC_CREDIT",
    }
}

pub(super) fn parse_payment_method_code(
    code: &str,
) -> Result<PaymentMethodKind, ClientEngineError> {
    match code {
        "CASH" => Ok(PaymentMethodKind::Cash),
        "BANK_QRIS" => Ok(PaymentMethodKind::BankQris),
        "BANK_TRANSFER" => Ok(PaymentMethodKind::BankTransfer),
        "AR_CREDIT" => Ok(PaymentMethodKind::ArCredit),
        "CUSTOMER_ADVANCE" => Ok(PaymentMethodKind::CustomerAdvance),
        "DIGITAL_CLEARING" => Ok(PaymentMethodKind::DigitalClearing),
        "EDC_DEBIT" => Ok(PaymentMethodKind::EdcDebit),
        "EDC_CREDIT" => Ok(PaymentMethodKind::EdcCredit),
        _ => Err(ClientEngineError::InvalidPaymentPlan),
    }
}

const fn payment_method_account(method: PaymentMethodKind) -> &'static str {
    match method {
        PaymentMethodKind::Cash => ACCOUNT_CASH_DRAWER,
        PaymentMethodKind::BankQris => ACCOUNT_BANK_QRIS,
        PaymentMethodKind::BankTransfer => ACCOUNT_BANK_TRANSFER,
        PaymentMethodKind::ArCredit => ACCOUNT_AR_RECEIVABLE,
        PaymentMethodKind::CustomerAdvance => ACCOUNT_CUSTOMER_ADVANCE_LIABILITY,
        PaymentMethodKind::DigitalClearing => ACCOUNT_CLEARING_DIGITAL_PAYMENT,
        PaymentMethodKind::EdcDebit => ACCOUNT_CLEARING_EDC_DEBIT,
        PaymentMethodKind::EdcCredit => ACCOUNT_CLEARING_EDC_CREDIT,
    }
}

pub(super) const fn payment_method_label(method: PaymentMethodKind) -> &'static str {
    match method {
        PaymentMethodKind::Cash => "Tunai",
        PaymentMethodKind::BankQris => "QRIS",
        PaymentMethodKind::BankTransfer => "Transfer",
        PaymentMethodKind::ArCredit => "Kasbon",
        PaymentMethodKind::CustomerAdvance => "Uang Muka",
        PaymentMethodKind::DigitalClearing => "Pembayaran Digital",
        PaymentMethodKind::EdcDebit => "EDC Debit",
        PaymentMethodKind::EdcCredit => "EDC Kredit",
    }
}

const fn step_up_reason_code(reason: StepUpReason) -> StepUpReasonCode {
    match reason {
        StepUpReason::DiscountOverThreshold => StepUpReasonCode::DiscountOverThreshold,
        StepUpReason::OpenPriceBelowMin => StepUpReasonCode::OpenPriceBelowMin,
        StepUpReason::RoundingOverThreshold => StepUpReasonCode::RoundingOverThreshold,
        StepUpReason::CreditLimitExceeded => StepUpReasonCode::CreditLimitExceeded,
        StepUpReason::OverdueAccountOverride => StepUpReasonCode::OverdueOverride,
        StepUpReason::NegativeStockOverride => StepUpReasonCode::NegativeStockOverride,
        StepUpReason::ContainerLoanOverThreshold => StepUpReasonCode::ContainerLoanOverThreshold,
        StepUpReason::StockAdjustmentOverThreshold => StepUpReasonCode::StockAdjustment,
    }
}
