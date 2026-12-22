//! Zero-HPP PPOB Non-Custodial loopback IPC routes and JSON serializers for `atago-agent`
//! (`RFC 12B-4 §5`, `12B-4δ3`).

use std::collections::BTreeMap;

use atago_client_engine::{
    ClientPpobIntentSnapshot, Intent, PpobDepositTopupV2Input, PpobExecuteInput, PpobInquiryInput,
    PpobRefundV2Input, PpobSaleRequest, ReceiptPpobDetailsView, StepUpV2Action,
    StepUpWithPinV2Request,
};
use atago_core::ppob_common::{PpobPaymentMethod, PpobProductKind, PpobRefundMethod};
use atago_core::shift_cash_common::TreasuryAccount;

use crate::config::AgentError;
use crate::ipc_router::{
    agent_err_to_http, engine_err_to_http, hex16, json_ok_response, json_quote, opt_bool, opt_i64,
    opt_string, parse_hex_uuid, parse_json_object_bounded, req_u64, serialize_app_view_state,
    HttpRawResponse, JsonVal, LocalAgentRuntime,
};
use crate::pin_dialog::{OsPinPromptPort, PinPromptPurpose};

fn req_uuid(map: &BTreeMap<String, JsonVal>, key: &str) -> Result<[u8; 16], AgentError> {
    match map.get(key) {
        Some(JsonVal::Str(s)) => parse_hex_uuid(s),
        _ => Err(AgentError::PeripheralIoFailed(format!(
            "Field '{key}' wajib berupa UUID hex 32 karakter."
        ))),
    }
}

fn opt_uuid(map: &BTreeMap<String, JsonVal>, key: &str) -> Result<Option<[u8; 16]>, AgentError> {
    match map.get(key) {
        None | Some(JsonVal::Null) => Ok(None),
        Some(JsonVal::Str(s)) if !s.trim().is_empty() => parse_hex_uuid(s).map(Some),
        _ => Err(AgentError::PeripheralIoFailed(format!(
            "Field '{key}' bukan UUID hex valid."
        ))),
    }
}

fn req_str(map: &BTreeMap<String, JsonVal>, key: &str) -> Result<String, AgentError> {
    match map.get(key) {
        Some(JsonVal::Str(s)) => Ok(s.clone()),
        _ => Err(AgentError::PeripheralIoFailed(format!(
            "Field wajib '{key}' tidak valid atau hilang."
        ))),
    }
}

fn opt_u64(map: &BTreeMap<String, JsonVal>, key: &str) -> Result<Option<u64>, AgentError> {
    match map.get(key) {
        None | Some(JsonVal::Null) => Ok(None),
        Some(JsonVal::Uint(u)) => Ok(Some(*u)),
        Some(JsonVal::Int(v)) if *v >= 0 => u64::try_from(*v)
            .map(Some)
            .map_err(|_| AgentError::PeripheralIoFailed("Nilai u64 tidak valid.".to_owned())),
        _ => Err(AgentError::PeripheralIoFailed(
            "Tipe field bilangan bulat tidak sesuai.".to_owned(),
        )),
    }
}

fn parse_product_kind(raw: &str) -> Result<PpobProductKind, AgentError> {
    PpobProductKind::parse_code(raw)
        .map_err(|_| AgentError::PeripheralIoFailed("Jenis produk PPOB tidak valid.".to_owned()))
}

fn parse_payment_method(raw: &str) -> Result<PpobPaymentMethod, AgentError> {
    PpobPaymentMethod::parse_code(raw).map_err(|_| {
        AgentError::PeripheralIoFailed("Metode pembayaran PPOB harus lunas dan valid.".to_owned())
    })
}

fn parse_refund_method(raw: &str) -> Result<PpobRefundMethod, AgentError> {
    PpobRefundMethod::parse_code(raw)
        .map_err(|_| AgentError::PeripheralIoFailed("Metode refund PPOB tidak valid.".to_owned()))
}

fn parse_treasury_account(raw: &str) -> Result<TreasuryAccount, AgentError> {
    match raw {
        "CASH_VAULT" => Ok(TreasuryAccount::CashVault),
        "BANK_TRANSFER" => Ok(TreasuryAccount::BankTransfer),
        _ => Err(AgentError::PeripheralIoFailed(
            "Akun sumber top-up deposit PPOB tidak valid.".to_owned(),
        )),
    }
}

fn opt_json_str(val: Option<&str>) -> String {
    val.map_or_else(|| "null".to_owned(), json_quote)
}

/// Serializes optional `ReceiptPpobDetailsView` as sanitized Zero-HPP JSON.
pub(crate) fn serialize_opt_ppob_details(details: Option<&ReceiptPpobDetailsView>) -> String {
    let Some(d) = details else {
        return "null".to_owned();
    };
    format!(
        "{{\"product_code\":{},\"product_name\":{},\"product_kind\":{},\"customer_target_masked\":{},\"bill_amount_minor\":{},\"customer_admin_minor\":{},\"biller_status\":{},\"serial_or_token\":{},\"biller_ref\":{}}}",
        json_quote(&d.product_code),
        json_quote(&d.product_name),
        json_quote(d.product_kind.as_code()),
        json_quote(&d.customer_target_masked),
        d.bill_amount_minor,
        d.customer_admin_minor,
        json_quote(d.biller_status.as_code()),
        opt_json_str(d.serial_or_token.as_deref()),
        opt_json_str(d.biller_ref.as_deref()),
    )
}

/// Serializes optional `ClientPpobIntentSnapshot` as sanitized Zero-HPP JSON.
pub(crate) fn serialize_opt_ppob_intent(snap: Option<&ClientPpobIntentSnapshot>) -> String {
    let Some(s) = snap else {
        return "null".to_owned();
    };
    let settled = s
        .settled_event_id
        .as_ref()
        .map_or_else(|| "null".to_owned(), |id| json_quote(&hex16(id)));
    format!(
        "{{\"intent_id\":{},\"profile_id\":{},\"location_id\":{},\"biller_provider_code\":{},\"external_ref\":{},\"product_code\":{},\"product_kind\":{},\"customer_target_masked\":{},\"bill_amount_minor\":{},\"customer_admin_minor\":{},\"sell_price_minor\":{},\"inquiry_ref\":{},\"biller_status\":{},\"serial_or_token\":{},\"expires_at_us\":{},\"settled_event_id\":{},\"needs_review\":{},\"hold_reason\":{},\"server_now_micros\":{}}}",
        json_quote(&hex16(&s.intent_id)),
        json_quote(&hex16(&s.profile_id)),
        json_quote(&hex16(&s.location_id)),
        json_quote(&s.biller_provider_code),
        json_quote(&s.external_ref),
        json_quote(&s.product_code),
        json_quote(s.product_kind.as_code()),
        json_quote(&s.customer_target_masked),
        s.bill_amount_minor,
        s.customer_admin_minor,
        s.sell_price_minor,
        opt_json_str(s.inquiry_ref.as_deref()),
        json_quote(s.biller_status.as_code()),
        opt_json_str(s.serial_or_token.as_deref()),
        s.expires_at_us,
        settled,
        s.needs_review,
        opt_json_str(s.hold_reason.as_deref()),
        s.server_now_micros,
    )
}

impl<P> LocalAgentRuntime<P>
where
    P: OsPinPromptPort + 'static,
{
    async fn finish_ppob_with_peripherals(
        &self,
        state: &atago_client_engine::AppViewState,
        print_receipt: bool,
        open_drawer: bool,
    ) -> HttpRawResponse {
        let mut warnings = Vec::new();
        let mut printed = false;
        if print_receipt {
            if let Some(receipt) = state.last_receipt.as_ref() {
                match self.peripheral_hal.print_receipt(receipt).await {
                    Ok(ok) => printed = ok,
                    Err(err) => warnings.push(err.to_string()),
                }
            }
        }
        let mut drawer_opened = false;
        if open_drawer {
            match self.peripheral_hal.kick_cash_drawer().await {
                Ok(ok) => drawer_opened = ok,
                Err(err) => warnings.push(err.to_string()),
            }
        }
        let warn_json = if warnings.is_empty() {
            "null".to_owned()
        } else {
            json_quote(&warnings.join(" | "))
        };
        json_ok_response(
            format!(
                "{{\"ok\":true,\"printed\":{printed},\"drawer_opened\":{drawer_opened},\"printer_warning\":{warn_json},\"state\":{}}}",
                serialize_app_view_state(state)
            ),
            None,
        )
    }

    pub(crate) async fn route_ppob_inquiry(&self, body: &[u8]) -> HttpRawResponse {
        let map = match parse_json_object_bounded(body) {
            Ok(m) => m,
            Err(err) => return agent_err_to_http(&err),
        };
        let input = match (
            req_uuid(&map, "intent_id"),
            req_uuid(&map, "profile_id"),
            req_uuid(&map, "location_id"),
            req_str(&map, "product_code"),
            req_str(&map, "raw_customer_target"),
            opt_i64(&map, "ttl_us"),
        ) {
            (Ok(intent_id), Ok(profile_id), Ok(location_id), Ok(code), Ok(target), Ok(ttl)) => {
                PpobInquiryInput {
                    intent_id,
                    profile_id,
                    location_id,
                    product_code: code,
                    raw_customer_target: target,
                    ttl_us: ttl,
                }
            }
            (Err(e), _, _, _, _, _)
            | (_, Err(e), _, _, _, _)
            | (_, _, Err(e), _, _, _)
            | (_, _, _, Err(e), _, _)
            | (_, _, _, _, Err(e), _)
            | (_, _, _, _, _, Err(e)) => return agent_err_to_http(&e),
        };
        match self
            .engine
            .dispatch(Intent::PpobInquiry(Box::new(input)))
            .await
        {
            Ok(state) => json_ok_response(
                format!(
                    "{{\"ok\":true,\"state\":{}}}",
                    serialize_app_view_state(&state)
                ),
                None,
            ),
            Err(err) => engine_err_to_http(&err),
        }
    }

    pub(crate) async fn route_ppob_execute(&self, body: &[u8]) -> HttpRawResponse {
        let map = match parse_json_object_bounded(body) {
            Ok(m) => m,
            Err(err) => return agent_err_to_http(&err),
        };
        let print_receipt = opt_bool(&map, "print_receipt").unwrap_or(false);
        let input = match build_execute_input(&map) {
            Ok(i) => i,
            Err(err) => return agent_err_to_http(&err),
        };
        match self
            .engine
            .dispatch(Intent::ExecutePpobOrder(Box::new(input)))
            .await
        {
            Ok(state) => {
                self.finish_ppob_with_peripherals(&state, print_receipt, false)
                    .await
            }
            Err(err) => engine_err_to_http(&err),
        }
    }

    pub(crate) async fn route_ppob_status(&self, body: &[u8]) -> HttpRawResponse {
        let map = match parse_json_object_bounded(body) {
            Ok(m) => m,
            Err(err) => return agent_err_to_http(&err),
        };
        let intent_id = match req_uuid(&map, "intent_id") {
            Ok(id) => id,
            Err(err) => return agent_err_to_http(&err),
        };
        let print_receipt = opt_bool(&map, "print_receipt").unwrap_or(false);
        match self
            .engine
            .dispatch(Intent::PollPpobOrderStatus { intent_id })
            .await
        {
            Ok(state) => {
                self.finish_ppob_with_peripherals(&state, print_receipt, false)
                    .await
            }
            Err(err) => engine_err_to_http(&err),
        }
    }

    pub(crate) async fn route_ppob_sale(&self, body: &[u8]) -> HttpRawResponse {
        let map = match parse_json_object_bounded(body) {
            Ok(m) => m,
            Err(err) => return agent_err_to_http(&err),
        };
        let print_receipt = opt_bool(&map, "print_receipt").unwrap_or(false);
        let open_drawer = opt_bool(&map, "open_drawer").unwrap_or(false);
        let req = match build_sale_request(&map) {
            Ok(r) => r,
            Err(err) => return agent_err_to_http(&err),
        };
        match self
            .engine
            .dispatch(Intent::RecordPpobSale(Box::new(req)))
            .await
        {
            Ok(state) => {
                self.finish_ppob_with_peripherals(&state, print_receipt, open_drawer)
                    .await
            }
            Err(err) => engine_err_to_http(&err),
        }
    }

    pub(crate) async fn route_ppob_refund(&self, body: &[u8]) -> HttpRawResponse {
        let map = match parse_json_object_bounded(body) {
            Ok(m) => m,
            Err(err) => return agent_err_to_http(&err),
        };
        let print_receipt = opt_bool(&map, "print_receipt").unwrap_or(false);
        let requested_approver = match opt_uuid(&map, "approver_actor_id") {
            Ok(opt) => opt.map(atago_core::ids::ActorId::from_bytes),
            Err(err) => return agent_err_to_http(&err),
        };
        let pin = match self
            .pin_prompter
            .prompt_pin(&PinPromptPurpose::StepUpApproval {
                action_label: "Pengembalian Dana Transaksi PPOB".to_owned(),
            })
            .await
        {
            Ok(p) => p,
            Err(err) => return agent_err_to_http(&err),
        };
        let input = match build_refund_v2_input(&map) {
            Ok(r) => r,
            Err(err) => return agent_err_to_http(&err),
        };
        let allow_owner_fallback = opt_bool(&map, "allow_owner_fallback").unwrap_or(true);
        match self
            .engine
            .dispatch_step_up_with_pin_v2(StepUpWithPinV2Request {
                approver_actor_id: requested_approver,
                pin,
                allow_owner_fallback,
                allowed_supervisor_actor_ids: self.allowed_supervisor_actor_ids(),
                action: StepUpV2Action::RecordPpobRefund(Box::new(input)),
            })
            .await
        {
            Ok(state) => {
                self.finish_ppob_with_peripherals(&state, print_receipt, false)
                    .await
            }
            Err(err) => engine_err_to_http(&err),
        }
    }

    pub(crate) async fn route_ppob_deposit_topup(&self, body: &[u8]) -> HttpRawResponse {
        let map = match parse_json_object_bounded(body) {
            Ok(m) => m,
            Err(err) => return agent_err_to_http(&err),
        };
        let requested_approver = match opt_uuid(&map, "approver_actor_id") {
            Ok(opt) => opt.map(atago_core::ids::ActorId::from_bytes),
            Err(err) => return agent_err_to_http(&err),
        };
        let pin = match self
            .pin_prompter
            .prompt_pin(&PinPromptPurpose::StepUpApproval {
                action_label: "Isi Saldo Deposit PPOB".to_owned(),
            })
            .await
        {
            Ok(p) => p,
            Err(err) => return agent_err_to_http(&err),
        };
        let input = match build_topup_v2_input(&map) {
            Ok(r) => r,
            Err(err) => return agent_err_to_http(&err),
        };
        let allow_owner_fallback = opt_bool(&map, "allow_owner_fallback").unwrap_or(true);
        match self
            .engine
            .dispatch_step_up_with_pin_v2(StepUpWithPinV2Request {
                approver_actor_id: requested_approver,
                pin,
                allow_owner_fallback,
                allowed_supervisor_actor_ids: self.allowed_supervisor_actor_ids(),
                action: StepUpV2Action::RecordPpobDepositTopup(Box::new(input)),
            })
            .await
        {
            Ok(state) => json_ok_response(
                format!(
                    "{{\"ok\":true,\"state\":{}}}",
                    serialize_app_view_state(&state)
                ),
                None,
            ),
            Err(err) => engine_err_to_http(&err),
        }
    }
}

fn build_execute_input(map: &BTreeMap<String, JsonVal>) -> Result<PpobExecuteInput, AgentError> {
    Ok(PpobExecuteInput {
        intent_id: req_uuid(map, "intent_id")?,
        product_kind: parse_product_kind(&req_str(map, "product_kind")?)?,
        profile_id: opt_uuid(map, "profile_id")?,
        location_id: opt_uuid(map, "location_id")?,
        product_code: opt_string(map, "product_code"),
        raw_customer_target: opt_string(map, "raw_customer_target"),
        ttl_us: opt_i64(map, "ttl_us")?,
        product_name: opt_string(map, "product_name"),
    })
}

fn build_sale_request(map: &BTreeMap<String, JsonVal>) -> Result<PpobSaleRequest, AgentError> {
    Ok(PpobSaleRequest {
        location_id: req_uuid(map, "location_id")?,
        intent_id: req_uuid(map, "intent_id")?,
        product_code: req_str(map, "product_code")?,
        product_name: req_str(map, "product_name")?,
        product_kind: parse_product_kind(&req_str(map, "product_kind")?)?,
        raw_customer_target: req_str(map, "raw_customer_target")?,
        payment_method: parse_payment_method(&req_str(map, "payment_method")?)?,
        payment_external_ref: opt_string(map, "payment_external_ref").unwrap_or_default(),
        sell_price_minor: req_u64(map, "sell_price_minor")?,
        customer_admin_minor: req_u64(map, "customer_admin_minor")?,
        bill_amount_minor: opt_u64(map, "bill_amount_minor")?,
        cash_received_minor: opt_i64(map, "cash_received_minor")?,
    })
}

fn build_refund_v2_input(map: &BTreeMap<String, JsonVal>) -> Result<PpobRefundV2Input, AgentError> {
    Ok(PpobRefundV2Input {
        location_id: req_uuid(map, "location_id")?,
        sale_event_id: req_uuid(map, "sale_event_id")?,
        intent_id: req_uuid(map, "intent_id")?,
        product_code: req_str(map, "product_code")?,
        product_name: req_str(map, "product_name")?,
        customer_target_masked: req_str(map, "customer_target_masked")?,
        refund_method: parse_refund_method(&req_str(map, "refund_method")?)?,
        refund_minor: req_u64(map, "refund_minor")?,
        note: req_str(map, "note")?,
    })
}

fn build_topup_v2_input(
    map: &BTreeMap<String, JsonVal>,
) -> Result<PpobDepositTopupV2Input, AgentError> {
    Ok(PpobDepositTopupV2Input {
        location_id: req_uuid(map, "location_id")?,
        topup_id: req_uuid(map, "topup_id")?,
        source_account: parse_treasury_account(&req_str(map, "source_account")?)?,
        amount_minor: req_u64(map, "amount_minor")?,
        external_ref: req_str(map, "external_ref")?,
        note: opt_string(map, "note").unwrap_or_default(),
    })
}
