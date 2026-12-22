//! `12B-5γ3a` integration tests:
//! - Zone-split picking slip (32-col ESC/POS, `TOTAL KOLI`, *Titip Sisa*, QR `ATAGO_RECEIPT_QR_V1:`,
//!   `[SALINAN #N]`, zero price / zero HPP / zero PII).
//! - `OwnerPaymentVerificationInbox` & Owner-only Ed25519 release wiring in `ClientEngineCore`.
//! - Cashier atomic handover `over_collected = true` + `review_inbox_triggers` (`OVERSELL`).
//! - Loopback mTLS 1.3 LAN P2P 2-peer replication for `LanFulfillmentRelease` (with
//!   `StoreRosterSnapshot` `ACTIVE`/`GRACE` verification & G-Counter merge) and content-free
//!   `LanOwnerAlert` (`notify_owner_recommended`, `SYNC_OVERDUE >= 80%`).
//! - Fail-closed negative cases (forged/1-bit-flip sig, Cashier key, REVOKED Owner key, wrong
//!   tenant, smuggled `AGZ\x01`).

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

#[path = "support_12b5a/mod.rs"]
mod support;

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use atago_client_engine::constants::{
    LAN_FRAME_SCHEMA_V1, LAN_PROTOCOL_VERSION, LAN_SESSION_ID_LEN, RECEIPT_WIDTH_CHARS,
};
use atago_client_engine::diagnostics::{
    evaluate_sync_overdue_status, SyncOverdueSeverity, SyncOverdueStatus,
};
use atago_client_engine::fulfillment_guard::{
    build_fulfillment_release_preimage, compute_receipt_qr_commitment, FulfillmentReleaseProof,
    FulfillmentStatus, PrintCopyCounter, ReceiptQrCommitmentInput,
};
use atago_client_engine::fulfillment_lan::{
    apply_lan_fulfillment_release, decode_lan_fulfillment_release, decode_lan_owner_alert,
    encode_lan_fulfillment_release, encode_lan_owner_alert, owner_alert_from_sync_overdue,
    verify_owner_release_against_roster, LanFulfillmentError, LanFulfillmentReleaseMessage,
    LanOwnerAlertKind,
};
use atago_client_engine::lan_body_codec::{
    unwrap_body_from_wire, wrap_body_for_wire, LanBodyError,
};
use atago_client_engine::lan_certificate::{
    issue_lan_device_certificate, LanCertificateIssueInput, StaticRosterVerifier,
};
use atago_client_engine::lan_transport::{
    decode_lan_frame_with_dict, encode_lan_frame_with_dict, LanAddressMode, LanFrame, LanFrameKind,
    LanPeerAddress, LanTlsMaterials, LanTransportConfig, LanTransportPort, OpenSslLanTransport,
    SoftwareEd25519LanTlsKey,
};
use atago_client_engine::picking_slip::{
    build_zone_split_picking_slips, PickingSlipInput, PickingSlipItemInput, WarehouseZone,
};
use atago_client_engine::{ClientEngineError, PrintPickingSlipRequest};
use atago_core::clock_drift_check::OfflinePolicy;
use atago_core::constants::{
    ED25519_PUBKEY_LEN, ED25519_SEED_LEN, ED25519_SIG_LEN, MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN,
    UUID_LEN, VAULT_DEK_LEN,
};
use atago_core::device_record::DeviceStatus;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::ids::{DeviceId, Hash32, ItemId};
use atago_core::ports::EntropyPort;
use atago_core::pos_m1::QTY_SCALE;
use atago_core::signer::{sign_ed25519_with_seed, ActorSignerPort, DeviceMldsaSignerPort};
use atago_core::vault_unlock::VaultSessionPort;
use atago_vault_sql::fulfillment_types::{
    HandoverRecordOutcome, NewFulfillmentTicket, NewHandoverEvent,
};
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::peer_roster::{
    RosterDeviceEntry, RosterOwnerKey, RosterOwnerKeyStatus, StoreRiskTier, StoreRosterSnapshot,
    StoredStoreRoster, STORE_ROSTER_SCHEMA_V1,
};
use atago_vault_sql::vault_recovery_sql::SyncOverdueScan;
use atago_zstd_frame::{compress_zstd_dict_or_plain, DICT_ID_V1};
use ed25519_dalek::SigningKey;
use openssl::pkey::{Id, PKey};
use zeroize::Zeroizing;

use support::{
    open_provisioned_engine, unlock_cashier, unlock_owner, ControlledClock, TempDirGuard,
    BASE_UNIX_US, CASHIER_ACTOR_BYTES, CASHIER_SEED, DEVICE_ID_BYTES, OWNER_ACTOR_BYTES,
    OWNER_SEED, TENANT_ID,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TICKET_ID: [u8; UUID_LEN] = [0xA1; UUID_LEN];
const SALE_ID: [u8; UUID_LEN] = [0xB1; UUID_LEN];
const SALE_ID_2: [u8; UUID_LEN] = [0xB2; UUID_LEN];
const ITEM_RICE: [u8; UUID_LEN] = [0xC1; UUID_LEN];
const ITEM_OIL: [u8; UUID_LEN] = [0xC2; UUID_LEN];
const HANDOVER_1: [u8; UUID_LEN] = [0xD1; UUID_LEN];
const HANDOVER_2: [u8; UUID_LEN] = [0xD2; UUID_LEN];
const OTHER_DEVICE: [u8; UUID_LEN] = [0xE2; UUID_LEN];
const OTHER_TENANT: [u8; UUID_LEN] = [0xFE; UUID_LEN];
const KEY_ID_OWNER_ACTIVE: [u8; UUID_LEN] = [0x01; UUID_LEN];
const KEY_ID_OWNER_GRACE: [u8; UUID_LEN] = [0x02; UUID_LEN];
const KEY_ID_OWNER_REVOKED: [u8; UUID_LEN] = [0x03; UUID_LEN];
const LAN_SESSION_ID: [u8; LAN_SESSION_ID_LEN] = [0x55; LAN_SESSION_ID_LEN];
const TEST_DEK: [u8; 32] = [0x3C; 32];
const SCALE: i64 = QTY_SCALE as i64;
const GRACE_OWNER_SEED: [u8; ED25519_SEED_LEN] = [0x88; ED25519_SEED_LEN];
const REVOKED_OWNER_SEED: [u8; ED25519_SEED_LEN] = [0x99; ED25519_SEED_LEN];
const LAN_DEV_A_SEED: [u8; ED25519_SEED_LEN] = [0x41; ED25519_SEED_LEN];
const LAN_DEV_B_SEED: [u8; ED25519_SEED_LEN] = [0x42; ED25519_SEED_LEN];
const LAN_DEV_A_ID: [u8; UUID_LEN] = [0x1A; UUID_LEN];
const LAN_DEV_B_ID: [u8; UUID_LEN] = [0x1B; UUID_LEN];
const FORBIDDEN_PRICE_MARKERS: [&str; 8] = [
    "Rp",
    "125000",
    "125.000",
    "mac_cost",
    "last_supplier_cost",
    "min_margin_bps",
    "HPP",
    "Budi Santoso",
];

fn pubkey_of(seed: &[u8; ED25519_SEED_LEN]) -> [u8; ED25519_PUBKEY_LEN] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

fn sign_release_proof(
    seed: &[u8; ED25519_SEED_LEN],
    tenant_id: [u8; UUID_LEN],
    ticket_id: [u8; UUID_LEN],
    sale_id: [u8; UUID_LEN],
    approved_at_us: i64,
    owner_actor_id: [u8; UUID_LEN],
) -> Result<FulfillmentReleaseProof, Box<dyn std::error::Error>> {
    let mut proof = FulfillmentReleaseProof {
        tenant_id,
        ticket_id,
        sale_id,
        approved_at_us,
        owner_actor_id,
        sig_ed25519: [0u8; ED25519_SIG_LEN],
    };
    let preimage = build_fulfillment_release_preimage(&proof)?;
    proof.sig_ed25519 = sign_ed25519_with_seed(seed, &preimage);
    Ok(proof)
}

fn sample_qr() -> atago_client_engine::ReceiptQrCommitment {
    compute_receipt_qr_commitment(&ReceiptQrCommitmentInput {
        tenant_id: &TENANT_ID,
        sale_id: &SALE_ID,
        total_minor: 125_000,
        sig_ed25519: &[0x7A; ED25519_SIG_LEN],
    })
}

fn sample_items() -> Vec<PickingSlipItemInput> {
    vec![
        PickingSlipItemInput {
            item_id: ItemId::from_bytes(ITEM_RICE),
            item_name: "Beras Ramos 50kg".to_owned(),
            qty_ordered_scaled: 100 * SCALE,
            qty_collected_scaled: 40 * SCALE,
            unit_label: "sak".to_owned(),
            zone: WarehouseZone::HeavyWarehouse,
            koli_count: 100,
        },
        PickingSlipItemInput {
            item_id: ItemId::from_bytes(ITEM_OIL),
            item_name: "Minyak Goreng 2L".to_owned(),
            qty_ordered_scaled: 10 * SCALE,
            qty_collected_scaled: 0,
            unit_label: "dus".to_owned(),
            zone: WarehouseZone::HeavyWarehouse,
            koli_count: 10,
        },
        PickingSlipItemInput {
            item_id: ItemId::from_bytes([0xC3; UUID_LEN]),
            item_name: "Rokok Premium Slop".to_owned(),
            qty_ordered_scaled: 5 * SCALE,
            qty_collected_scaled: 2 * SCALE,
            unit_label: "slop".to_owned(),
            zone: WarehouseZone::HighValueCounter,
            koli_count: 5,
        },
    ]
}

fn assert_clean_slip_text(text: &str) {
    for marker in FORBIDDEN_PRICE_MARKERS {
        assert!(
            !text.contains(marker),
            "picking slip must not contain forbidden marker `{marker}`: {text}"
        );
    }
}

fn assert_32_col(lines: &[String]) {
    for line in lines {
        assert!(
            line.chars().count() <= RECEIPT_WIDTH_CHARS,
            "ESC/POS line exceeded 32 chars ({}): `{line}`",
            line.chars().count()
        );
    }
}

#[test]
fn picking_slip_splits_zones_tracks_titip_sisa_and_hides_prices() -> TestResult {
    let qr = sample_qr();
    let mut counter = PrintCopyCounter::new();
    counter.increment(DEVICE_ID_BYTES)?;
    counter.increment(OTHER_DEVICE)?;

    let slips = build_zone_split_picking_slips(PickingSlipInput {
        ticket_id: TICKET_ID,
        sale_id: SALE_ID,
        store_name: "Toko Sembako Jaya".to_owned(),
        status: FulfillmentStatus::PartiallyCollected,
        items: sample_items(),
        qr_commitment: &qr,
        print_copy_counts: &counter,
    })?;
    assert_eq!(slips.len(), 2);

    let heavy = slips.first().ok_or("missing heavy zone slip")?;
    assert_eq!(heavy.zone, WarehouseZone::HeavyWarehouse);
    assert_eq!(heavy.total_koli, 110);
    assert!(heavy.has_titip_sisa);
    assert_eq!(heavy.copy_stamp.as_deref(), Some("[SALINAN #2]"));
    assert!(heavy.qr_payload_text.starts_with("ATAGO_RECEIPT_QR_V1:"));
    assert!(heavy.escpos_text.contains("TOTAL KOLI: 110"));
    assert!(heavy.escpos_text.contains("[SALINAN #2]"));
    assert!(heavy.escpos_text.contains("AMBIL:40 SISA:60 sak"));
    assert!(heavy.escpos_text.contains("TITIP SISA AKTIF"));
    assert!(heavy.escpos_text.contains("ATAGO_RECEIPT_QR_V1:"));
    assert_clean_slip_text(&heavy.escpos_text);
    assert_32_col(&heavy.escpos_lines);

    let high = slips.get(1).ok_or("missing high-value zone slip")?;
    assert_eq!(high.zone, WarehouseZone::HighValueCounter);
    assert_eq!(high.total_koli, 5);
    assert!(high.has_titip_sisa);
    assert!(high.escpos_text.contains("TOTAL KOLI: 5"));
    assert!(high.escpos_text.contains("AMBIL:2 SISA:3 slop"));
    assert_clean_slip_text(&high.escpos_text);
    assert_32_col(&high.escpos_lines);
    Ok(())
}

#[test]
fn picking_slip_rejects_koli_overflow_and_mismatched_qr() -> TestResult {
    let qr = sample_qr();
    let counter = PrintCopyCounter::new();
    let overflow_items = vec![
        PickingSlipItemInput {
            item_id: ItemId::from_bytes(ITEM_RICE),
            item_name: "A".to_owned(),
            qty_ordered_scaled: SCALE,
            qty_collected_scaled: 0,
            unit_label: "sak".to_owned(),
            zone: WarehouseZone::HeavyWarehouse,
            koli_count: u64::MAX,
        },
        PickingSlipItemInput {
            item_id: ItemId::from_bytes(ITEM_OIL),
            item_name: "B".to_owned(),
            qty_ordered_scaled: SCALE,
            qty_collected_scaled: 0,
            unit_label: "sak".to_owned(),
            zone: WarehouseZone::HeavyWarehouse,
            koli_count: 1,
        },
    ];
    assert!(build_zone_split_picking_slips(PickingSlipInput {
        ticket_id: TICKET_ID,
        sale_id: SALE_ID,
        store_name: "Toko".to_owned(),
        status: FulfillmentStatus::PendingPickup,
        items: overflow_items,
        qr_commitment: &qr,
        print_copy_counts: &counter,
    })
    .is_err());

    assert!(build_zone_split_picking_slips(PickingSlipInput {
        ticket_id: TICKET_ID,
        sale_id: SALE_ID_2,
        store_name: "Toko".to_owned(),
        status: FulfillmentStatus::PendingPickup,
        items: sample_items(),
        qr_commitment: &qr,
        print_copy_counts: &counter,
    })
    .is_err());
    Ok(())
}

#[test]
fn engine_owner_inbox_release_reprint_and_cashier_oversell_handover() -> TestResult {
    let tmp = TempDirGuard::new("gamma3a_engine")?;
    let clock = ControlledClock::new(1_000, BASE_UNIX_US);
    let mut engine = open_provisioned_engine(&tmp, clock)?;
    let owner_pub = pubkey_of(&OWNER_SEED);
    let qr = sample_qr();

    // Locked session fails closed.
    assert!(matches!(
        engine.owner_payment_verification_inbox(),
        Err(ClientEngineError::VaultLocked)
    ));

    // Cashier creates an AwaitingPaymentCheck ticket.
    unlock_cashier(&mut engine)?;
    engine.create_fulfillment_ticket(&NewFulfillmentTicket {
        tenant_id: TENANT_ID,
        ticket_id: TICKET_ID,
        sale_id: Some(SALE_ID),
        parked_cart_id: None,
        initial_status: FulfillmentStatus::AwaitingPaymentCheck,
        qty_ordered_scaled: 80 * SCALE,
        created_at_us: BASE_UNIX_US,
    })?;

    // Cashier cannot read OwnerPaymentVerificationInbox or release tickets.
    let valid_proof = sign_release_proof(
        &OWNER_SEED,
        TENANT_ID,
        TICKET_ID,
        SALE_ID,
        BASE_UNIX_US + 5_000,
        OWNER_ACTOR_BYTES,
    )?;
    assert!(matches!(
        engine.owner_payment_verification_inbox(),
        Err(ClientEngineError::OwnerRoleRequired)
    ));
    assert!(matches!(
        engine.owner_release_fulfillment_ticket(&valid_proof, &owner_pub),
        Err(ClientEngineError::OwnerRoleRequired)
    ));
    let _ = engine.lock_shift_change();

    // Owner unlocks, sees the ticket in inbox, and releases it with Ed25519 proof.
    unlock_owner(&mut engine)?;
    let inbox = engine.owner_payment_verification_inbox()?;
    assert_eq!(inbox.pending_count(), 1);
    assert_eq!(inbox.items.first().map(|i| i.ticket_id), Some(TICKET_ID));

    let released = engine.owner_release_fulfillment_ticket(&valid_proof, &owner_pub)?;
    assert_eq!(released.status, FulfillmentStatus::PendingPickup);
    assert_eq!(
        engine.owner_payment_verification_inbox()?.pending_count(),
        0
    );

    // First print is original (no [SALINAN #N]); second print stamps [SALINAN #2].
    let first_slips = engine.print_fulfillment_picking_slip(PrintPickingSlipRequest {
        ticket_id: TICKET_ID,
        sale_id: SALE_ID,
        store_name: "Toko Pilot".to_owned(),
        items: sample_items(),
        qr_commitment: &qr,
    })?;
    let first_heavy = first_slips.first().ok_or("missing first slip")?;
    assert_eq!(first_heavy.copy_stamp, None);
    assert!(!first_heavy.escpos_text.contains("[SALINAN #"));

    let second_slips = engine.print_fulfillment_picking_slip(PrintPickingSlipRequest {
        ticket_id: TICKET_ID,
        sale_id: SALE_ID,
        store_name: "Toko Pilot".to_owned(),
        items: sample_items(),
        qr_commitment: &qr,
    })?;
    let second_heavy = second_slips.first().ok_or("missing second slip")?;
    assert_eq!(second_heavy.copy_stamp.as_deref(), Some("[SALINAN #2]"));
    assert!(second_heavy.escpos_text.contains("[SALINAN #2]"));
    assert_clean_slip_text(&second_heavy.escpos_text);
    let _ = engine.lock_shift_change();

    // Cashier records parallel handovers exceeding ordered qty -> over_collected + OVERSELL trigger.
    unlock_cashier(&mut engine)?;
    let out1 = engine.record_fulfillment_handover(&NewHandoverEvent {
        tenant_id: TENANT_ID,
        ticket_id: TICKET_ID,
        handover_id: HANDOVER_1,
        line_item_id: ITEM_RICE,
        qty_delta_scaled: 50 * SCALE,
        actor_id: CASHIER_ACTOR_BYTES,
        device_id: DEVICE_ID_BYTES,
        occurred_at_us: BASE_UNIX_US + 10_000,
        sig_ed25519: [0x11; ED25519_SIG_LEN],
    })?;
    assert!(matches!(
        out1,
        HandoverRecordOutcome::Recorded {
            progress,
            review_trigger_written: false
        } if progress.derived_status == FulfillmentStatus::PartiallyCollected
            && progress.remaining_scaled == 30 * SCALE
    ));
    let out2 = engine.record_fulfillment_handover(&NewHandoverEvent {
        tenant_id: TENANT_ID,
        ticket_id: TICKET_ID,
        handover_id: HANDOVER_2,
        line_item_id: ITEM_RICE,
        qty_delta_scaled: 40 * SCALE,
        actor_id: CASHIER_ACTOR_BYTES,
        device_id: OTHER_DEVICE,
        occurred_at_us: BASE_UNIX_US + 20_000,
        sig_ed25519: [0x22; ED25519_SIG_LEN],
    })?;
    assert!(matches!(
        out2,
        HandoverRecordOutcome::Recorded {
            progress,
            review_trigger_written: true
        } if progress.over_collected && progress.derived_status == FulfillmentStatus::HandedOver
    ));
    let stored = engine
        .load_fulfillment_ticket(&TICKET_ID)?
        .ok_or("missing ticket")?;
    assert!(stored.over_collected);
    let _ = engine.lock_shift_change();
    Ok(())
}

struct DummyActorSigner;
impl ActorSignerPort for DummyActorSigner {
    fn actor_id(&self) -> atago_core::ids::ActorId {
        atago_core::ids::ActorId::from_bytes(CASHIER_ACTOR_BYTES)
    }
    fn sign_actor_preimage(
        &self,
        _: &[u8],
    ) -> Result<[u8; ED25519_SIG_LEN], atago_core::error::DomainError> {
        Ok([0u8; ED25519_SIG_LEN])
    }
    fn sign_approver_preimage(
        &self,
        _: &[u8],
    ) -> Result<[u8; ED25519_SIG_LEN], atago_core::error::DomainError> {
        Ok([0u8; ED25519_SIG_LEN])
    }
}

struct DummyMldsaSigner;
impl DeviceMldsaSignerPort for DummyMldsaSigner {
    fn device_id(&self) -> DeviceId {
        DeviceId::from_bytes(LAN_DEV_B_ID)
    }
    fn public_key_bytes(&self) -> [u8; MLDSA65_PUBKEY_LEN] {
        [0x13; MLDSA65_PUBKEY_LEN]
    }
    fn sign_device_preimage_mldsa65(
        &self,
        _: &[u8],
        _: &mut dyn EntropyPort,
    ) -> Result<[u8; MLDSA65_SIG_LEN], atago_core::error::DomainError> {
        Ok([0u8; MLDSA65_SIG_LEN])
    }
}

struct AlwaysUnlockedVault;
impl VaultSessionPort for AlwaysUnlockedVault {
    fn with_dek<R>(
        &mut self,
        _: MonotonicMicros,
        f: impl FnOnce(&[u8; VAULT_DEK_LEN]) -> R,
    ) -> Result<R, atago_core::error::DomainError> {
        Ok(f(&TEST_DEK))
    }
    fn state(&mut self, _: MonotonicMicros) -> LockState {
        LockState::Unlocked
    }
    fn require_unlocked(
        &mut self,
        _: MonotonicMicros,
    ) -> Result<(), atago_core::error::DomainError> {
        Ok(())
    }
    fn touch(&mut self, _: MonotonicMicros) -> Result<(), atago_core::error::DomainError> {
        Ok(())
    }
    fn lock_on_shift_change(&mut self) {}
    fn take_key_wipe_request(&mut self) -> bool {
        false
    }
}

fn test_roster(tenant_id: [u8; UUID_LEN]) -> StoreRosterSnapshot {
    StoreRosterSnapshot {
        schema: STORE_ROSTER_SCHEMA_V1,
        tenant_id,
        roster_seq: 7,
        issued_at_micros: BASE_UNIX_US,
        store_tier: StoreRiskTier::Standard,
        owner_keys: vec![
            RosterOwnerKey {
                key_id: KEY_ID_OWNER_ACTIVE,
                ed25519_pub: pubkey_of(&OWNER_SEED),
                status: RosterOwnerKeyStatus::Active,
            },
            RosterOwnerKey {
                key_id: KEY_ID_OWNER_GRACE,
                ed25519_pub: pubkey_of(&GRACE_OWNER_SEED),
                status: RosterOwnerKeyStatus::Grace,
            },
            RosterOwnerKey {
                key_id: KEY_ID_OWNER_REVOKED,
                ed25519_pub: pubkey_of(&REVOKED_OWNER_SEED),
                status: RosterOwnerKeyStatus::Revoked,
            },
        ],
        devices: vec![
            RosterDeviceEntry {
                device_id: DeviceId::from_bytes(LAN_DEV_A_ID),
                ed25519_pub: pubkey_of(&LAN_DEV_A_SEED),
                mldsa65_pub: [0x12; 1952],
                status: DeviceStatus::Active,
                server_device_head_hash: Hash32::from_bytes([0u8; 32]),
            },
            RosterDeviceEntry {
                device_id: DeviceId::from_bytes(LAN_DEV_B_ID),
                ed25519_pub: pubkey_of(&LAN_DEV_B_SEED),
                mldsa65_pub: [0x13; 1952],
                status: DeviceStatus::Active,
                server_device_head_hash: Hash32::from_bytes([0u8; 32]),
            },
        ],
        actors: Vec::new(),
        certs: Vec::new(),
        revoked_cert_ids: BTreeSet::new(),
        server_roster_sig: Some([0x44; ED25519_SIG_LEN]),
    }
}

fn lan_materials(
    dev_id: [u8; UUID_LEN],
    seed: [u8; ED25519_SEED_LEN],
) -> Result<LanTlsMaterials, Box<dyn std::error::Error>> {
    let device_id = DeviceId::from_bytes(dev_id);
    let key = PKey::private_key_from_raw_bytes(&seed, Id::ED25519)?;
    let (cert_pem, _) = issue_lan_device_certificate(
        &key,
        &LanCertificateIssueInput {
            tenant_id: TENANT_ID,
            device_id,
            roster_seq: 7,
            store_tier: StoreRiskTier::Standard,
            not_before_us: BASE_UNIX_US - 60_000_000,
        },
    )?;
    Ok(LanTlsMaterials {
        certificate_pem: cert_pem,
        device_key: Arc::new(SoftwareEd25519LanTlsKey::new(
            device_id,
            Zeroizing::new(seed),
        )),
    })
}

#[tokio::test]
async fn lan_p2p_loopback_mtls_transfers_owner_release_and_sync_overdue_alert() -> TestResult {
    let roster = test_roster(TENANT_ID);
    let stored_roster = StoredStoreRoster {
        snapshot: roster.clone(),
        received_at_micros: BASE_UNIX_US,
    };
    let verifier_a = Arc::new(StaticRosterVerifier::new(
        stored_roster.clone(),
        BASE_UNIX_US,
    ));
    let verifier_b = Arc::new(StaticRosterVerifier::new(stored_roster, BASE_UNIX_US));
    let mat_a = lan_materials(LAN_DEV_A_ID, LAN_DEV_A_SEED)?;
    let mat_b = lan_materials(LAN_DEV_B_ID, LAN_DEV_B_SEED)?;

    let reservation =
        std::net::TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))?;
    let bound_addr = reservation.local_addr()?;
    drop(reservation);

    let transport = OpenSslLanTransport;
    let cfg = LanTransportConfig {
        listen_address: bound_addr,
        mode: LanAddressMode::TestLoopback,
    };
    let listener = transport.listen(cfg, mat_b, verifier_b).await?;

    // Prepare Owner release message + G-Counter counts from Device A.
    let proof = sign_release_proof(
        &OWNER_SEED,
        TENANT_ID,
        TICKET_ID,
        SALE_ID,
        BASE_UNIX_US + 1_000,
        OWNER_ACTOR_BYTES,
    )?;
    let mut remote_counts = PrintCopyCounter::new();
    remote_counts.increment(LAN_DEV_A_ID)?;
    remote_counts.increment(LAN_DEV_A_ID)?;
    let release_body = encode_lan_fulfillment_release(&LanFulfillmentReleaseMessage {
        proof,
        print_copy_counts: remote_counts,
    })?;

    // Prepare H4 notify_owner_recommended wire alert (Urgent == 80%).
    let strict_window = u64::try_from(atago_core::constants::MIN_OFFLINE_NORMAL_AGE_MICROS)?;
    let status_urgent = evaluate_sync_overdue_status(
        SyncOverdueScan {
            oldest_strict_lww_age_us: Some(strict_window * 80 / 100),
            oldest_offline_pos_age_us: None,
            now_us: BASE_UNIX_US,
            scanned_rows: 1,
        },
        OfflinePolicy::default(),
    )
    .ok_or("expected urgent status")?;
    assert_eq!(status_urgent.severity, SyncOverdueSeverity::Urgent);
    assert!(status_urgent.notify_owner_recommended);
    let alert_notice =
        owner_alert_from_sync_overdue(TENANT_ID, LAN_DEV_A_ID, status_urgent, BASE_UNIX_US + 2_000)
            .ok_or("expected owner alert notice")?;
    assert_eq!(alert_notice.kind, LanOwnerAlertKind::SyncOverdueUrgent);
    let alert_body = encode_lan_owner_alert(&alert_notice)?;

    // Warning (50%) must NOT emit a LAN notify_owner_recommended alert.
    let status_warning = SyncOverdueStatus {
        severity: SyncOverdueSeverity::Warning,
        notify_owner_recommended: false,
        oldest_strict_lww_age_us: Some(2 * 86_400_000_000),
        oldest_offline_pos_age_us: None,
    };
    assert!(owner_alert_from_sync_overdue(
        TENANT_ID,
        LAN_DEV_A_ID,
        status_warning,
        BASE_UNIX_US + 2_000,
    )
    .is_none());

    let accept_task = tokio::spawn(async move {
        let mut session = listener.accept().await?;
        session.exchange_hello().await?;
        let f1 = session.receive().await?;
        let f2 = session.receive().await?;
        Ok::<_, atago_client_engine::LanTransportError>((f1, f2))
    });

    let peer_addr = LanPeerAddress {
        host: bound_addr.ip(),
        port: bound_addr.port(),
    };
    let mut client = transport
        .connect(peer_addr, LanAddressMode::TestLoopback, mat_a, verifier_a)
        .await?;
    client.exchange_hello().await?;
    client
        .send_body(LanFrameKind::LanFulfillmentRelease, release_body)
        .await?;
    client
        .send_body(LanFrameKind::LanOwnerAlert, alert_body)
        .await?;

    let (rx_release, rx_alert) = accept_task.await??;
    assert_eq!(rx_release.kind, LanFrameKind::LanFulfillmentRelease);
    assert_eq!(rx_alert.kind, LanFrameKind::LanOwnerAlert);

    let decoded_release = decode_lan_fulfillment_release(&rx_release.body_cbor)?;
    let decoded_alert = decode_lan_owner_alert(&rx_alert.body_cbor)?;
    assert_eq!(decoded_alert, alert_notice);

    // Apply on Peer B's GuardedDb (which already printed copy #1 locally).
    let tmp = TempDirGuard::new("gamma3a_peer_b")?;
    let mut vault = AlwaysUnlockedVault;
    let now = MonotonicMicros(5_000);
    let mut guard = GuardedDb::open(
        &tmp.0.join("vault.db"),
        &mut vault,
        DeviceId::from_bytes(LAN_DEV_B_ID),
        DummyActorSigner,
        DummyMldsaSigner,
        now,
    )?;
    guard.create_fulfillment_ticket(
        &mut vault,
        now,
        &NewFulfillmentTicket {
            tenant_id: TENANT_ID,
            ticket_id: TICKET_ID,
            sale_id: Some(SALE_ID),
            parked_cart_id: None,
            initial_status: FulfillmentStatus::AwaitingPaymentCheck,
            qty_ordered_scaled: 10 * SCALE,
            created_at_us: BASE_UNIX_US,
        },
    )?;
    guard.increment_print_copy(
        &mut vault,
        now,
        &TENANT_ID,
        &TICKET_ID,
        LAN_DEV_B_ID,
        BASE_UNIX_US,
    )?;

    let updated = apply_lan_fulfillment_release(
        &mut guard,
        &mut vault,
        now,
        &TENANT_ID,
        &roster,
        &decoded_release,
    )?;
    assert_eq!(updated.status, FulfillmentStatus::PendingPickup);
    // G-Counter merge: local DEV_B=1 + remote DEV_A=2 => total 3 ([SALINAN #3]).
    assert_eq!(updated.print_copy_counts.total_copies(), 3);
    assert_eq!(
        updated.print_copy_counts.copy_stamp().as_deref(),
        Some("[SALINAN #3]")
    );
    Ok(())
}

#[test]
fn lan_release_rejects_forged_cashier_revoked_wrong_tenant_and_agz() -> TestResult {
    let roster = test_roster(TENANT_ID);

    // GRACE Owner key is accepted.
    let grace_proof = sign_release_proof(
        &GRACE_OWNER_SEED,
        TENANT_ID,
        TICKET_ID,
        SALE_ID,
        BASE_UNIX_US + 10,
        OWNER_ACTOR_BYTES,
    )?;
    assert!(verify_owner_release_against_roster(&grace_proof, &roster, &TENANT_ID).is_ok());

    // 1-bit flip rejected fail-closed.
    let mut flipped = grace_proof;
    if let Some(byte) = flipped.sig_ed25519.first_mut() {
        *byte ^= 0x01;
    }
    assert_eq!(
        verify_owner_release_against_roster(&flipped, &roster, &TENANT_ID),
        Err(LanFulfillmentError::RosterOwnerKeyRejected)
    );

    // Cashier key rejected fail-closed.
    let cashier_proof = sign_release_proof(
        &CASHIER_SEED,
        TENANT_ID,
        TICKET_ID,
        SALE_ID,
        BASE_UNIX_US + 10,
        CASHIER_ACTOR_BYTES,
    )?;
    assert_eq!(
        verify_owner_release_against_roster(&cashier_proof, &roster, &TENANT_ID),
        Err(LanFulfillmentError::RosterOwnerKeyRejected)
    );

    // REVOKED Owner key rejected fail-closed.
    let revoked_proof = sign_release_proof(
        &REVOKED_OWNER_SEED,
        TENANT_ID,
        TICKET_ID,
        SALE_ID,
        BASE_UNIX_US + 10,
        OWNER_ACTOR_BYTES,
    )?;
    assert_eq!(
        verify_owner_release_against_roster(&revoked_proof, &roster, &TENANT_ID),
        Err(LanFulfillmentError::RosterOwnerKeyRejected)
    );

    // Wrong tenant rejected fail-closed and leaves local DB unchanged.
    let tmp = TempDirGuard::new("gamma3a_neg")?;
    let mut vault = AlwaysUnlockedVault;
    let now = MonotonicMicros(100);
    let mut guard = GuardedDb::open(
        &tmp.0.join("vault.db"),
        &mut vault,
        DeviceId::from_bytes(LAN_DEV_B_ID),
        DummyActorSigner,
        DummyMldsaSigner,
        now,
    )?;
    guard.create_fulfillment_ticket(
        &mut vault,
        now,
        &NewFulfillmentTicket {
            tenant_id: TENANT_ID,
            ticket_id: TICKET_ID,
            sale_id: Some(SALE_ID),
            parked_cart_id: None,
            initial_status: FulfillmentStatus::AwaitingPaymentCheck,
            qty_ordered_scaled: 10 * SCALE,
            created_at_us: BASE_UNIX_US,
        },
    )?;
    let wrong_tenant_proof = sign_release_proof(
        &OWNER_SEED,
        OTHER_TENANT,
        TICKET_ID,
        SALE_ID,
        BASE_UNIX_US + 10,
        OWNER_ACTOR_BYTES,
    )?;
    assert_eq!(
        apply_lan_fulfillment_release(
            &mut guard,
            &mut vault,
            MonotonicMicros(100),
            &TENANT_ID,
            &roster,
            &LanFulfillmentReleaseMessage {
                proof: wrong_tenant_proof,
                print_copy_counts: PrintCopyCounter::new(),
            },
        ),
        Err(LanFulfillmentError::TenantMismatch)
    );
    let untouched = guard
        .load_fulfillment_ticket(&TENANT_ID, &TICKET_ID)?
        .ok_or("ticket missing")?;
    assert_eq!(untouched.status, FulfillmentStatus::AwaitingPaymentCheck);

    // Smuggled AGZ\x01 rejected fail-closed on codecs and lan_body_codec.
    let valid_release = encode_lan_fulfillment_release(&LanFulfillmentReleaseMessage {
        proof: grace_proof,
        print_copy_counts: PrintCopyCounter::new(),
    })?;
    let smuggled_release = compress_zstd_dict_or_plain(&valid_release, Some(DICT_ID_V1), 3)?;
    assert_eq!(
        decode_lan_fulfillment_release(&smuggled_release),
        Err(LanFulfillmentError::CompressionForbidden)
    );
    assert_eq!(
        decode_lan_owner_alert(&smuggled_release),
        Err(LanFulfillmentError::CompressionForbidden)
    );
    for kind in [
        LanFrameKind::LanFulfillmentRelease,
        LanFrameKind::LanOwnerAlert,
    ] {
        assert_eq!(
            wrap_body_for_wire(&kind, &valid_release, Some(DICT_ID_V1))?,
            valid_release
        );
        assert_eq!(
            unwrap_body_from_wire(&kind, &smuggled_release, Some(DICT_ID_V1)),
            Err(LanBodyError::InvalidBody)
        );
        let wire = encode_lan_frame_with_dict(
            &LanFrame {
                schema: LAN_FRAME_SCHEMA_V1,
                protocol_version: LAN_PROTOCOL_VERSION,
                session_id: LAN_SESSION_ID,
                sequence: 1,
                kind,
                body_cbor: valid_release.clone(),
            },
            Some(DICT_ID_V1),
        )?;
        assert!(decode_lan_frame_with_dict(&wire, Some(DICT_ID_V1)).is_ok());
    }
    Ok(())
}
