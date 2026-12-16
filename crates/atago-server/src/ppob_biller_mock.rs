//! Deterministic `mock_ppob` PPOB biller adapter for integration tests and `atago-sim`
//! (RFC 12B-4 §5; errata E-257, E-267; ADR-0170 §15).
//!
//! Strictly forbidden under `ServerRuntimeProfile::Production` (fail-closed at construction
//! and on every port call). Uses explicit `now_us` parameters with no hidden wall clock.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard};

use atago_core::constants::MAX_AMOUNT_MINOR;
use atago_core::ppob_common::PpobProductKind;
use zeroize::Zeroizing;

use crate::payment_gateway_types::{
    GatewayWebhookHeader, GatewayWebhookRequest, ServerRuntimeProfile, MAX_GATEWAY_REF_BYTES,
    MAX_SUB_ACCOUNT_ID_BYTES, MOCK_SIM_SIGNATURE_HEADER, MOCK_SIM_TIMESTAMP_HEADER,
};
use crate::ppob_biller_error::PpobBillerError;
use crate::ppob_biller_mock_webhook::{compute_ppob_webhook_hmac_hex, verify_mock_ppob_webhook};
use crate::ppob_biller_port::PpobBillerPort;
use crate::ppob_biller_types::{
    mask_customer_target, require_valid_serial_or_token, validate_delivery_and_ref,
    validate_non_nil_ppob_uuid, validate_ppob_text, validate_ppob_ttl, validate_product_code_field,
    validate_profile_for_ppob_action, validate_profile_for_ppob_reconciliation, PpobBillerStatus,
    PpobExecuteRequest, PpobExecuteResponse, PpobInquiryRequest, PpobInquiryResponse,
    PpobQueryStatusRequest, PpobStatusReport, PpobWebhookEvent, MAX_CUSTOMER_TARGET_BYTES,
    MAX_INQUIRY_REF_BYTES, MAX_VENDOR_SKU_BYTES, MOCK_PPOB_PROVIDER_CODE,
};

const WEBHOOK_SECRET_LEN: usize = 32;

type OrderKey = (String, String);
type BillKey = (String, String);

#[derive(Debug, Clone)]
struct SeededPostpaidBill {
    bill_amount_minor: u64,
    quoted_biller_cost_minor: u64,
}

#[derive(Debug, Clone)]
struct MockPpobOrder {
    inquiry_ref: Option<String>,
    expires_at_us: i64,
    status: PpobBillerStatus,
    biller_cost_minor: Option<u64>,
    serial_or_token: Option<String>,
    observed_at_us: i64,
}

/// Deterministic webhook fixture input for `MockSimPpobBiller::build_signed_webhook`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockPpobWebhookInput {
    pub provider_sub_agent_id: String,
    pub external_ref: String,
    pub delivery_key: String,
    pub status: PpobBillerStatus,
    pub biller_cost_minor: Option<u64>,
    pub serial_or_token: Option<String>,
    pub observed_at_us: i64,
}

/// Signed webhook fixture returned by `MockSimPpobBiller::build_signed_webhook`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedMockPpobWebhook {
    pub headers: Vec<GatewayWebhookHeader>,
    pub raw_body: Vec<u8>,
}

#[derive(Default)]
struct MockPpobState {
    postpaid_bills: BTreeMap<BillKey, SeededPostpaidBill>,
    orders: BTreeMap<OrderKey, MockPpobOrder>,
}

/// Deterministic in-memory `mock_ppob` biller adapter (test/simulation profile only).
pub struct MockSimPpobBiller {
    profile: ServerRuntimeProfile,
    webhook_secret: Zeroizing<[u8; WEBHOOK_SECRET_LEN]>,
    state: Mutex<MockPpobState>,
}

impl fmt::Debug for MockSimPpobBiller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.state.lock().map(|s| s.orders.len()).unwrap_or(0);
        f.debug_struct("MockSimPpobBiller")
            .field("profile", &self.profile)
            .field("webhook_secret", &"[REDACTED]")
            .field("order_count", &count)
            .finish()
    }
}

impl MockSimPpobBiller {
    /// Constructs a `mock_ppob` adapter, failing closed in `ServerRuntimeProfile::Production`.
    pub fn new(
        profile: ServerRuntimeProfile,
        webhook_secret: [u8; WEBHOOK_SECRET_LEN],
    ) -> Result<Self, PpobBillerError> {
        if profile.is_production() {
            return Err(PpobBillerError::MockAdapterForbiddenInProduction);
        }
        if webhook_secret == [0u8; WEBHOOK_SECRET_LEN] {
            return Err(PpobBillerError::InvalidField {
                field: "webhook_secret",
            });
        }
        Ok(Self {
            profile,
            webhook_secret: Zeroizing::new(webhook_secret),
            state: Mutex::new(MockPpobState::default()),
        })
    }

    fn guard_profile(&self) -> Result<(), PpobBillerError> {
        if self.profile.is_production() {
            return Err(PpobBillerError::MockAdapterForbiddenInProduction);
        }
        Ok(())
    }

    fn lock_state(&self) -> Result<MutexGuard<'_, MockPpobState>, PpobBillerError> {
        self.state
            .lock()
            .map_err(|_| PpobBillerError::InternalStatePoisoned)
    }

    /// Seeds a deterministic POSTPAID bill quote for `(vendor_sku_code, raw_customer_target)`.
    pub fn seed_postpaid_bill(
        &self,
        vendor_sku_code: &str,
        raw_customer_target: &str,
        bill_amount_minor: u64,
        quoted_biller_cost_minor: u64,
    ) {
        if let Ok(mut guard) = self.state.lock() {
            guard.postpaid_bills.insert(
                (vendor_sku_code.to_owned(), raw_customer_target.to_owned()),
                SeededPostpaidBill {
                    bill_amount_minor,
                    quoted_biller_cost_minor,
                },
            );
        }
    }

    /// Simulates biller completion (`SUCCESS`) with authoritative cost and non-empty SN/token.
    pub fn simulate_mark_success(
        &self,
        provider_sub_agent_id: &str,
        external_ref: &str,
        biller_cost_minor: u64,
        serial_or_token: &str,
        observed_at_us: i64,
    ) -> Result<(), PpobBillerError> {
        self.guard_profile()?;
        if biller_cost_minor == 0 || biller_cost_minor > MAX_AMOUNT_MINOR {
            return Err(PpobBillerError::InvalidField {
                field: "biller_cost_minor",
            });
        }
        let sn = require_valid_serial_or_token(Some(serial_or_token))?;
        let mut guard = self.lock_state()?;
        let rec = guard
            .orders
            .get_mut(&(provider_sub_agent_id.to_owned(), external_ref.to_owned()))
            .ok_or(PpobBillerError::IntentNotFound)?;
        rec.status = PpobBillerStatus::Success;
        rec.biller_cost_minor = Some(biller_cost_minor);
        rec.serial_or_token = Some(sn.to_owned());
        rec.observed_at_us = observed_at_us;
        Ok(())
    }

    /// Simulates biller failure (`FAILED`) for an existing order.
    pub fn simulate_mark_failed(
        &self,
        provider_sub_agent_id: &str,
        external_ref: &str,
        observed_at_us: i64,
    ) -> Result<(), PpobBillerError> {
        self.guard_profile()?;
        let mut guard = self.lock_state()?;
        let rec = guard
            .orders
            .get_mut(&(provider_sub_agent_id.to_owned(), external_ref.to_owned()))
            .ok_or(PpobBillerError::IntentNotFound)?;
        rec.status = PpobBillerStatus::Failed;
        rec.biller_cost_minor = None;
        rec.serial_or_token = None;
        rec.observed_at_us = observed_at_us;
        Ok(())
    }

    /// Builds a signed `mock_ppob` webhook fixture for testing verification and replay paths.
    pub fn build_signed_webhook(
        &self,
        input: &MockPpobWebhookInput,
        timestamp_us: i64,
    ) -> Result<SignedMockPpobWebhook, PpobBillerError> {
        self.guard_profile()?;
        validate_delivery_and_ref(&input.delivery_key, &input.external_ref)?;
        validate_ppob_text(
            &input.provider_sub_agent_id,
            MAX_SUB_ACCOUNT_ID_BYTES,
            "provider_sub_agent_id",
        )?;
        let mut lines = vec![
            format!("provider_sub_agent_id={}", input.provider_sub_agent_id),
            format!("external_ref={}", input.external_ref),
            format!("delivery_key={}", input.delivery_key),
            format!("status={}", input.status.as_code()),
            format!("observed_at_us={}", input.observed_at_us),
        ];
        if let Some(cost) = input.biller_cost_minor {
            lines.push(format!("biller_cost_minor={cost}"));
        }
        if let Some(sn) = &input.serial_or_token {
            lines.push(format!("serial_or_token={sn}"));
        }
        let raw_body = lines.join("\n").into_bytes();
        let ts_str = timestamp_us.to_string();
        let sig_hex =
            compute_ppob_webhook_hmac_hex(self.webhook_secret.as_slice(), &ts_str, &raw_body)?;
        Ok(SignedMockPpobWebhook {
            headers: vec![
                GatewayWebhookHeader {
                    name: MOCK_SIM_TIMESTAMP_HEADER.to_owned(),
                    value: ts_str,
                },
                GatewayWebhookHeader {
                    name: MOCK_SIM_SIGNATURE_HEADER.to_owned(),
                    value: sig_hex,
                },
            ],
            raw_body,
        })
    }
}

impl PpobBillerPort for MockSimPpobBiller {
    fn provider_code(&self) -> &'static str {
        MOCK_PPOB_PROVIDER_CODE
    }

    fn is_simulation_adapter(&self) -> bool {
        true
    }

    fn inquiry(&self, req: &PpobInquiryRequest) -> Result<PpobInquiryResponse, PpobBillerError> {
        self.guard_profile()?;
        if req.profile.biller_provider_code != MOCK_PPOB_PROVIDER_CODE {
            return Err(PpobBillerError::ProviderMismatch);
        }
        validate_profile_for_ppob_action(&req.profile, req.location_id)?;
        validate_non_nil_ppob_uuid(&req.intent_id, "intent_id")?;
        validate_ppob_text(&req.external_ref, MAX_GATEWAY_REF_BYTES, "external_ref")?;
        validate_product_code_field(&req.product_code)?;
        validate_ppob_text(
            &req.vendor_sku_code,
            MAX_VENDOR_SKU_BYTES,
            "vendor_sku_code",
        )?;
        validate_ppob_text(
            &req.raw_customer_target,
            MAX_CUSTOMER_TARGET_BYTES,
            "raw_customer_target",
        )?;
        validate_ppob_ttl(req.ttl_us)?;
        let expires_at_us = req
            .now_us
            .checked_add(req.ttl_us)
            .ok_or(PpobBillerError::InvalidField { field: "ttl_us" })?;
        let mut guard = self.lock_state()?;
        let bill = guard
            .postpaid_bills
            .get(&(req.vendor_sku_code.clone(), req.raw_customer_target.clone()))
            .cloned()
            .ok_or(PpobBillerError::InquiryBillNotFound)?;
        let order_key = (
            req.profile.provider_sub_agent_id.clone(),
            req.external_ref.clone(),
        );
        if guard.orders.contains_key(&order_key) {
            return Err(PpobBillerError::DuplicateExternalRef);
        }
        let inquiry_ref = format!("INQ_{}", &req.external_ref);
        validate_ppob_text(&inquiry_ref, MAX_INQUIRY_REF_BYTES, "inquiry_ref")?;
        guard.orders.insert(
            order_key,
            MockPpobOrder {
                inquiry_ref: Some(inquiry_ref.clone()),
                expires_at_us,
                status: PpobBillerStatus::Pending,
                biller_cost_minor: None,
                serial_or_token: None,
                observed_at_us: req.now_us,
            },
        );
        Ok(PpobInquiryResponse {
            biller_provider_code: MOCK_PPOB_PROVIDER_CODE.to_owned(),
            external_ref: req.external_ref.clone(),
            inquiry_ref,
            customer_target_masked: mask_customer_target(&req.raw_customer_target),
            bill_amount_minor: bill.bill_amount_minor,
            quoted_biller_cost_minor: bill.quoted_biller_cost_minor,
            expires_at_us,
        })
    }

    fn execute(&self, req: &PpobExecuteRequest) -> Result<PpobExecuteResponse, PpobBillerError> {
        self.guard_profile()?;
        if req.profile.biller_provider_code != MOCK_PPOB_PROVIDER_CODE {
            return Err(PpobBillerError::ProviderMismatch);
        }
        validate_profile_for_ppob_action(&req.profile, req.location_id)?;
        validate_ppob_text(&req.external_ref, MAX_GATEWAY_REF_BYTES, "external_ref")?;
        validate_product_code_field(&req.product_code)?;
        validate_ppob_text(
            &req.vendor_sku_code,
            MAX_VENDOR_SKU_BYTES,
            "vendor_sku_code",
        )?;
        if req.sell_price_minor == 0 || req.sell_price_minor > MAX_AMOUNT_MINOR {
            return Err(PpobBillerError::InvalidField {
                field: "sell_price_minor",
            });
        }
        let order_key = (
            req.profile.provider_sub_agent_id.clone(),
            req.external_ref.clone(),
        );
        let mut guard = self.lock_state()?;
        let rec = match req.product_kind {
            PpobProductKind::Postpaid => {
                let expected_ref =
                    req.inquiry_ref
                        .as_deref()
                        .ok_or(PpobBillerError::InvalidField {
                            field: "inquiry_ref",
                        })?;
                let existing = guard
                    .orders
                    .get(&order_key)
                    .ok_or(PpobBillerError::IntentNotFound)?;
                if existing.inquiry_ref.as_deref() != Some(expected_ref) {
                    return Err(PpobBillerError::InvalidField {
                        field: "inquiry_ref",
                    });
                }
                if existing.status == PpobBillerStatus::Pending
                    && req.now_us > existing.expires_at_us
                {
                    return Err(PpobBillerError::IntentExpired);
                }
                existing.clone()
            }
            PpobProductKind::Prepaid => {
                let raw =
                    req.raw_customer_target
                        .as_deref()
                        .ok_or(PpobBillerError::InvalidField {
                            field: "raw_customer_target",
                        })?;
                validate_ppob_text(raw, MAX_CUSTOMER_TARGET_BYTES, "raw_customer_target")?;
                guard
                    .orders
                    .entry(order_key)
                    .or_insert_with(|| MockPpobOrder {
                        inquiry_ref: None,
                        expires_at_us: req.now_us.saturating_add(900_000_000),
                        status: PpobBillerStatus::Pending,
                        biller_cost_minor: None,
                        serial_or_token: None,
                        observed_at_us: req.now_us,
                    })
                    .clone()
            }
        };
        if rec.status == PpobBillerStatus::Success {
            require_valid_serial_or_token(rec.serial_or_token.as_deref())?;
        }
        Ok(PpobExecuteResponse {
            biller_provider_code: MOCK_PPOB_PROVIDER_CODE.to_owned(),
            external_ref: req.external_ref.clone(),
            biller_status: rec.status,
            biller_cost_minor: rec.biller_cost_minor,
            serial_or_token: rec.serial_or_token,
            observed_at_us: rec.observed_at_us,
        })
    }

    fn query_status(
        &self,
        req: &PpobQueryStatusRequest,
    ) -> Result<PpobStatusReport, PpobBillerError> {
        self.guard_profile()?;
        if req.profile.biller_provider_code != MOCK_PPOB_PROVIDER_CODE {
            return Err(PpobBillerError::ProviderMismatch);
        }
        validate_profile_for_ppob_reconciliation(&req.profile)?;
        validate_ppob_text(&req.external_ref, MAX_GATEWAY_REF_BYTES, "external_ref")?;
        let guard = self.lock_state()?;
        let rec = guard
            .orders
            .get(&(
                req.profile.provider_sub_agent_id.clone(),
                req.external_ref.clone(),
            ))
            .ok_or(PpobBillerError::IntentNotFound)?;
        if rec.status == PpobBillerStatus::Success {
            require_valid_serial_or_token(rec.serial_or_token.as_deref())?;
        }
        Ok(PpobStatusReport {
            biller_provider_code: MOCK_PPOB_PROVIDER_CODE.to_owned(),
            provider_sub_agent_id: req.profile.provider_sub_agent_id.clone(),
            external_ref: req.external_ref.clone(),
            status: rec.status,
            biller_cost_minor: rec.biller_cost_minor,
            serial_or_token: rec.serial_or_token.clone(),
            observed_at_us: rec.observed_at_us,
        })
    }

    fn verify_and_parse_webhook(
        &self,
        req: &GatewayWebhookRequest<'_>,
    ) -> Result<PpobWebhookEvent, PpobBillerError> {
        self.guard_profile()?;
        verify_mock_ppob_webhook(self.webhook_secret.as_slice(), req)
    }
}
