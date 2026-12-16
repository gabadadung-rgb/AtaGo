//! Scenario 30 `MockSimPaymentGateway` lifecycle, expiry, cancellation, and evidence collection.

use atago_core::constants::{MICROS_PER_SEC, UUID_LEN};
use atago_core::digital_payment_common::{ClearingChannel, SettlementBankAccount};
use atago_server::payment_gateway_error::PaymentGatewayError;
use atago_server::payment_gateway_mock::MockSimPaymentGateway;
use atago_server::payment_gateway_port::PaymentGatewayPort;
use atago_server::payment_gateway_types::{
    GatewayCancelIntentRequest, GatewayCreateIntentRequest, GatewayCreateIntentResponse,
    GatewayQueryStatusRequest, GatewaySettlementDetail, GatewayStatusReport, GatewayWebhookEvent,
    PaymentIntentChannel, PaymentIntentStatus, ProfileLifecycleStatus, ProviderRoutingMode,
    ServerRuntimeProfile, TenantPaymentProfileSpec, WebhookSourceKind, MIN_INTENT_TTL_US,
    MOCK_SIM_PROVIDER_CODE,
};
use atago_sim::error::SimError;

use crate::gateway_webhooks::{
    verify_orphan_webhook_for_cancelled_intent, verify_settled_webhook_and_guards,
};
use crate::harness::S30Harness;

const INTENT_TTL_US: i64 = 900_000_000;
const EXPIRE_ADVANCE_SECS: u64 = (MIN_INTENT_TTL_US as u64) / MICROS_PER_SEC;
const QRIS_DYN_GROSS: u64 = 50_000;
const QRIS_DYN_MDR: u64 = 350;
const QRIS_DYN_NET: u64 = 49_650;
const VA_GROSS: u64 = 60_000;
const VA_MDR: u64 = 2_500;
const VA_NET: u64 = 57_500;
const CANCEL_ORPHAN_GROSS: u64 = 25_000;
const CANCEL_ORPHAN_MDR: u64 = 175;
const CANCEL_ORPHAN_NET: u64 = 24_825;
const EXPIRE_INTENT_GROSS: u64 = 15_000;

const REF_QRIS_DYN: &str = "atg_s30_qris_dyn_01";
const REF_VA: &str = "atg_s30_va_01";
const REF_CANCEL_ORPHAN: &str = "atg_s30_cancel_01";
const REF_EXPIRE: &str = "atg_s30_expire_01";

pub struct GatewayEvidence {
    pub qris_dyn_instruction: String,
    pub va_instruction: String,
    pub qris_dyn_intent_id: [u8; UUID_LEN],
    pub qris_dyn_webhook: GatewayWebhookEvent,
    pub va_intent_id: [u8; UUID_LEN],
    pub va_status: GatewayStatusReport,
    pub orphan_intent_id: [u8; UUID_LEN],
    pub orphan_webhook: GatewayWebhookEvent,
    pub expired_intent_verified: bool,
}

struct IntentParams<'a> {
    intent_id: [u8; UUID_LEN],
    location_id: [u8; UUID_LEN],
    channel: PaymentIntentChannel,
    external_ref: &'a str,
    gross_minor: u64,
    ttl_us: i64,
    now_us: i64,
}

fn map_gw_err(err: PaymentGatewayError) -> SimError {
    SimError::Invariant(format!("payment gateway error: {err:?}"))
}

fn build_profile(h: &mut S30Harness) -> TenantPaymentProfileSpec {
    TenantPaymentProfileSpec {
        tenant_id: h.world.tenant_id(),
        profile_id: h.rng.derive_uuid(b"s30_gw_profile_id"),
        location_id: Some(h.location_id),
        routing_mode: ProviderRoutingMode::PlatformSubAccount,
        provider_code: MOCK_SIM_PROVIDER_CODE.to_owned(),
        provider_sub_account_id: "sub_s30_warung_01".to_owned(),
        masked_payout_account: "BCA ****8899".to_owned(),
        lifecycle_status: ProfileLifecycleStatus::Active,
        encrypted_credentials_blob: None,
    }
}

fn open_mock_gateway_and_check_e257(
    h: &mut S30Harness,
    profile: &TenantPaymentProfileSpec,
) -> Result<MockSimPaymentGateway, SimError> {
    let secret = h.rng.derive_32(b"s30_mock_webhook_secret");
    if !matches!(
        MockSimPaymentGateway::new(ServerRuntimeProfile::Production, secret),
        Err(PaymentGatewayError::MockAdapterForbiddenInProduction)
    ) {
        return Err(SimError::Invariant(
            "MockSimPaymentGateway must reject Production profile".into(),
        ));
    }
    let gateway = MockSimPaymentGateway::new(ServerRuntimeProfile::TestSimulation, secret)
        .map_err(map_gw_err)?;
    let mut bad_profile = profile.clone();
    bad_profile.routing_mode = ProviderRoutingMode::TenantOwnedCredentials;
    let bad_res = gateway.create_intent(&GatewayCreateIntentRequest {
        profile: bad_profile,
        intent_id: h.rng.derive_uuid(b"s30_bad_intent"),
        location_id: h.location_id,
        channel: PaymentIntentChannel::DynamicQris,
        external_ref: "atg_s30_bad_01".to_owned(),
        gross_minor: 10_000,
        ttl_us: INTENT_TTL_US,
        now_us: h.time.unix(),
    });
    if !matches!(
        bad_res,
        Err(PaymentGatewayError::TenantOwnedCredentialsUnsupported)
    ) {
        return Err(SimError::Invariant(
            "TENANT_OWNED_CREDENTIALS must be rejected".into(),
        ));
    }
    Ok(gateway)
}

fn create_intent(
    gateway: &MockSimPaymentGateway,
    profile: &TenantPaymentProfileSpec,
    p: IntentParams<'_>,
) -> Result<GatewayCreateIntentResponse, SimError> {
    gateway
        .create_intent(&GatewayCreateIntentRequest {
            profile: profile.clone(),
            intent_id: p.intent_id,
            location_id: p.location_id,
            channel: p.channel,
            external_ref: p.external_ref.to_owned(),
            gross_minor: p.gross_minor,
            ttl_us: p.ttl_us,
            now_us: p.now_us,
        })
        .map_err(map_gw_err)
}

const fn initial_intent_specs() -> [(PaymentIntentChannel, &'static str, u64, i64); 4] {
    [
        (
            PaymentIntentChannel::DynamicQris,
            REF_QRIS_DYN,
            QRIS_DYN_GROSS,
            INTENT_TTL_US,
        ),
        (
            PaymentIntentChannel::VirtualAccount,
            REF_VA,
            VA_GROSS,
            INTENT_TTL_US,
        ),
        (
            PaymentIntentChannel::DynamicQris,
            REF_CANCEL_ORPHAN,
            CANCEL_ORPHAN_GROSS,
            INTENT_TTL_US,
        ),
        (
            PaymentIntentChannel::DynamicQris,
            REF_EXPIRE,
            EXPIRE_INTENT_GROSS,
            MIN_INTENT_TTL_US,
        ),
    ]
}

fn create_initial_intents(
    gateway: &MockSimPaymentGateway,
    profile: &TenantPaymentProfileSpec,
    location_id: [u8; UUID_LEN],
    ids: [[u8; UUID_LEN]; 4],
    now_us: i64,
) -> Result<(String, String), SimError> {
    let mut out = Vec::with_capacity(4);
    for (intent_id, (channel, external_ref, gross_minor, ttl_us)) in
        ids.into_iter().zip(initial_intent_specs())
    {
        let p = IntentParams {
            intent_id,
            location_id,
            channel,
            external_ref,
            gross_minor,
            ttl_us,
            now_us,
        };
        out.push(create_intent(gateway, profile, p)?.payment_instruction);
    }
    let mut it = out.into_iter();
    let qris = it
        .next()
        .ok_or_else(|| SimError::Invariant("missing qris".into()))?;
    let va = it
        .next()
        .ok_or_else(|| SimError::Invariant("missing va".into()))?;
    Ok((qris, va))
}

fn assert_intent_expired_and_locked(
    gateway: &MockSimPaymentGateway,
    profile: &TenantPaymentProfileSpec,
    after_ttl: i64,
) -> Result<bool, SimError> {
    let expired_q = gateway
        .query_status(&GatewayQueryStatusRequest {
            profile: profile.clone(),
            external_ref: REF_EXPIRE.to_owned(),
            now_us: after_ttl,
        })
        .map_err(map_gw_err)?;
    let cancel_expired = gateway.cancel_intent(&GatewayCancelIntentRequest {
        profile: profile.clone(),
        external_ref: REF_EXPIRE.to_owned(),
        now_us: after_ttl,
    });
    let expired_ok = expired_q.status == PaymentIntentStatus::Expired
        && matches!(
            cancel_expired,
            Err(PaymentGatewayError::IntentNotCancellable {
                current_status: PaymentIntentStatus::Expired
            })
        );
    if !expired_ok {
        return Err(SimError::Invariant("intent expiry guard failed".into()));
    }
    Ok(expired_ok)
}

fn verify_cancel_and_expiry_guards(
    gateway: &MockSimPaymentGateway,
    profile: &TenantPaymentProfileSpec,
    h: &mut S30Harness,
    now_us: i64,
) -> Result<(bool, i64), SimError> {
    let cancel_c = gateway
        .cancel_intent(&GatewayCancelIntentRequest {
            profile: profile.clone(),
            external_ref: REF_CANCEL_ORPHAN.to_owned(),
            now_us,
        })
        .map_err(map_gw_err)?;
    if cancel_c.status != PaymentIntentStatus::Cancelled {
        return Err(SimError::Invariant("intent C must be Cancelled".into()));
    }
    h.time.advance_seconds(EXPIRE_ADVANCE_SECS);
    let after_ttl = h.time.unix();
    let expired_ok = assert_intent_expired_and_locked(gateway, profile, after_ttl)?;
    Ok((expired_ok, after_ttl))
}

fn mark_paid_and_guard_cancel(
    gateway: &MockSimPaymentGateway,
    profile: &TenantPaymentProfileSpec,
    paid_ts: i64,
) -> Result<(), SimError> {
    gateway
        .simulate_mark_paid(&profile.provider_sub_account_id, REF_QRIS_DYN, paid_ts)
        .map_err(map_gw_err)?;
    let cancel_a = gateway.cancel_intent(&GatewayCancelIntentRequest {
        profile: profile.clone(),
        external_ref: REF_QRIS_DYN.to_owned(),
        now_us: paid_ts,
    });
    if !matches!(
        cancel_a,
        Err(PaymentGatewayError::IntentNotCancellable {
            current_status: PaymentIntentStatus::Paid
        })
    ) {
        return Err(SimError::Invariant(
            "paid intent A must not be cancellable".into(),
        ));
    }
    Ok(())
}

fn build_settled_details(settled_ts: i64) -> (GatewaySettlementDetail, GatewaySettlementDetail) {
    let detail_a = GatewaySettlementDetail {
        clearing_channel: ClearingChannel::QrisDynamic,
        settlement_bank_account: SettlementBankAccount::BankQris,
        gross_minor: QRIS_DYN_GROSS,
        mdr_fee_minor: QRIS_DYN_MDR,
        net_settled_minor: QRIS_DYN_NET,
        settled_at_us: settled_ts,
        settlement_ref: "STL-S30-QRIS-01".to_owned(),
    };
    let detail_b = GatewaySettlementDetail {
        clearing_channel: ClearingChannel::VirtualAccount,
        settlement_bank_account: SettlementBankAccount::BankTransfer,
        gross_minor: VA_GROSS,
        mdr_fee_minor: VA_MDR,
        net_settled_minor: VA_NET,
        settled_at_us: settled_ts,
        settlement_ref: "STL-S30-VA-01".to_owned(),
    };
    (detail_a, detail_b)
}

fn settle_and_pull_va(
    gateway: &MockSimPaymentGateway,
    profile: &TenantPaymentProfileSpec,
    settled_ts: i64,
) -> Result<(GatewaySettlementDetail, GatewayStatusReport), SimError> {
    let (detail_a, detail_b) = build_settled_details(settled_ts);
    let sub = &profile.provider_sub_account_id;
    gateway
        .simulate_mark_settled(sub, REF_QRIS_DYN, detail_a.clone())
        .map_err(map_gw_err)?;
    gateway
        .simulate_mark_settled(sub, REF_VA, detail_b)
        .map_err(map_gw_err)?;
    let pull_b = gateway
        .query_status(&GatewayQueryStatusRequest {
            profile: profile.clone(),
            external_ref: REF_VA.to_owned(),
            now_us: settled_ts,
        })
        .map_err(map_gw_err)?;
    if pull_b.status != PaymentIntentStatus::Settled
        || pull_b.source_kind != WebhookSourceKind::ActivePull
    {
        return Err(SimError::Invariant("ActivePull VA status mismatch".into()));
    }
    Ok((detail_a, pull_b))
}

fn build_orphan_detail(settled_ts: i64) -> GatewaySettlementDetail {
    GatewaySettlementDetail {
        clearing_channel: ClearingChannel::QrisDynamic,
        settlement_bank_account: SettlementBankAccount::BankQris,
        gross_minor: CANCEL_ORPHAN_GROSS,
        mdr_fee_minor: CANCEL_ORPHAN_MDR,
        net_settled_minor: CANCEL_ORPHAN_NET,
        settled_at_us: settled_ts,
        settlement_ref: "STL-S30-ORPHAN-01".to_owned(),
    }
}

fn collect_webhooks(
    gateway: &MockSimPaymentGateway,
    sub: &str,
    paid_ts: i64,
    settled_ts: i64,
    detail_a: GatewaySettlementDetail,
) -> Result<(GatewayWebhookEvent, GatewayWebhookEvent), SimError> {
    let qris_wh = verify_settled_webhook_and_guards(
        gateway,
        sub,
        REF_QRIS_DYN,
        paid_ts,
        settled_ts,
        detail_a,
    )?;
    let orphan_wh = verify_orphan_webhook_for_cancelled_intent(
        gateway,
        sub,
        REF_CANCEL_ORPHAN,
        settled_ts,
        build_orphan_detail(settled_ts),
    )?;
    Ok((qris_wh, orphan_wh))
}

pub fn run_gateway_flows(h: &mut S30Harness) -> Result<GatewayEvidence, SimError> {
    let profile = build_profile(h);
    let ids = [
        h.rng.derive_uuid(b"s30_intent_a"),
        h.rng.derive_uuid(b"s30_intent_b"),
        h.rng.derive_uuid(b"s30_intent_c"),
        h.rng.derive_uuid(b"s30_intent_e"),
    ];
    let gateway = open_mock_gateway_and_check_e257(h, &profile)?;
    let now_us = h.time.unix();
    let (qris_dyn_instruction, va_instruction) =
        create_initial_intents(&gateway, &profile, h.location_id, ids, now_us)?;
    let (expired_intent_verified, paid_ts) =
        verify_cancel_and_expiry_guards(&gateway, &profile, h, now_us)?;
    mark_paid_and_guard_cancel(&gateway, &profile, paid_ts)?;
    h.time.advance_seconds(2);
    let settled_ts = h.time.unix();
    let (detail_a, va_status) = settle_and_pull_va(&gateway, &profile, settled_ts)?;
    let (qris_dyn_webhook, orphan_webhook) = collect_webhooks(
        &gateway,
        &profile.provider_sub_account_id,
        paid_ts,
        settled_ts,
        detail_a,
    )?;
    let [qris_dyn_intent_id, va_intent_id, orphan_intent_id, _] = ids;
    Ok(GatewayEvidence {
        qris_dyn_instruction,
        va_instruction,
        qris_dyn_intent_id,
        qris_dyn_webhook,
        va_intent_id,
        va_status,
        orphan_intent_id,
        orphan_webhook,
        expired_intent_verified,
    })
}
