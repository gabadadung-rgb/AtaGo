//! Integration tests for `H2-R1-beta` client-engine wiring: `pos_type_registry()`,
//! `create_quick_sku` -> `quick_sku_create` + `admit_with_outcome` (`Production`, 2h age),
//! `owner_merge_quick_sku` (`catalog_item_upsert`), and LAN P2P peer verification/projection.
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

mod harness;
#[path = "../support_12b5a/mod.rs"]
mod support_12b5a;

use std::collections::BTreeSet;

use atago_client_engine::peer_ingest::PeerClockInputs;
use atago_client_engine::peer_roster::{
    RosterActorEntry, RosterDeviceEntry, RosterOwnerKey, RosterOwnerKeyStatus, StoreRiskTier,
    StoreRosterSnapshot, STORE_ROSTER_SCHEMA_V1,
};
use atago_client_engine::peer_verify::{
    pos_type_registry, verify_and_ingest_peer_event, VerifiedPeerIngestOutcome,
};
use atago_client_engine::{
    ClientEngineError, IndustryPresetId, Intent, MergeQuickSkuRequest, QuickSkuRequest,
};
use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::admit::{admit_with_outcome, AdmitInput};
use atago_core::admit_profile::AdmitProfile;
use atago_core::admit_stages::{DeviceStageInput, ShapeInput};
use atago_core::admit_stages_authorize::{AuthorizeInput, CertificateInput};
use atago_core::admit_stages_decide::DecideInput;
use atago_core::catalog_lww::{
    parse_catalog_item_upsert_payload, LwwWatermark, EVENT_TYPE_CATALOG_ITEM_UPSERT,
};
use atago_core::cbor::{decode_deterministic, CborValue};
use atago_core::clock_drift_check::{AdmissionMode, CertValidityWindow, OfflinePolicy};
use atago_core::constants::{
    GENESIS_DEVICE_HEAD, KEY_EVENT_ID, KEY_OCCURRED_AT, KEY_PAYLOAD, KEY_SIG_ACTOR_ED25519,
    KEY_SIG_ED25519, KEY_SIG_MLDSA65, MICROS_PER_SEC, UUID_LEN,
};
use atago_core::decision::Decision;
use atago_core::device_record::{DeviceRecord, DeviceStatus};
use atago_core::envelope::RawEnvelope;
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::{ActorId, EventId, Hash32, ItemId};
use atago_core::payload_shape::{decode_payload, PayloadView};
use atago_core::quick_sku_create::{
    encode_quick_sku_create_body, format_quick_sku_code, parse_quick_sku_create_payload,
    QuickSkuCreateSpec, EVENT_TYPE_QUICK_SKU_CREATE, QUICK_SKU_CREATE_SCHEMA_VERSION,
};
use atago_core::signer::DeviceSignerPort;
use atago_core::type_registry::{check_known_type, JournalPolicy, TimePolicy};
use atago_vault_sql::projection::{CatalogCacheSnapshotItem, LwwCatalogSnapshotItem};
use atago_vault_sql::record::SignedRecordInput;
use ed25519_dalek::SigningKey;

use harness::{
    latest_outbox_payload, lookup, open_peer_fixture, read_owner_dek_main, sign_roster_cert,
};
use support_12b5a::{
    open_provisioned_engine, unlock_cashier, unlock_owner, ControlledClock, TempDirGuard,
    BASE_UNIX_US, DAY_US, TENANT_ID,
};

const TWO_HOURS_US: i64 = 2 * 3600 * 1_000_000;

#[test]
fn pos_type_registry_registers_quick_sku_create_and_keeps_catalog_upsert(
) -> Result<(), Box<dyn std::error::Error>> {
    let reg = pos_type_registry()?;
    assert_eq!(
        reg.time_policy(EVENT_TYPE_QUICK_SKU_CREATE),
        TimePolicy::OfflinePos
    );
    assert_eq!(
        reg.journal_policy(EVENT_TYPE_QUICK_SKU_CREATE),
        JournalPolicy::Forbidden
    );
    assert!(!reg.requires_step_up(EVENT_TYPE_QUICK_SKU_CREATE));
    let view = PayloadView {
        schema: QUICK_SKU_CREATE_SCHEMA_VERSION,
        event_type: EVENT_TYPE_QUICK_SKU_CREATE,
        actor_id: ActorId::from_bytes([0x01; 16]),
    };
    assert!(check_known_type(&view, &reg).is_ok());
    assert_eq!(
        reg.time_policy(EVENT_TYPE_CATALOG_ITEM_UPSERT),
        TimePolicy::StrictLww
    );
    Ok(())
}

#[test]
fn create_quick_sku_rejects_custom_sku_and_merge_keeps_catalog_upsert(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("h2_r1_beta_engine")?;
    let clock = ControlledClock::new(10_000_000, BASE_UNIX_US);
    let mut engine = open_provisioned_engine(&tmp, clock)?;

    unlock_owner(&mut engine)?;
    let _ = engine.owner_apply_industry_preset(IndustryPresetId::SembakoGrosir)?;
    let _ = engine.lock_shift_change();

    unlock_cashier(&mut engine)?;
    let custom_err = engine.create_quick_sku(QuickSkuRequest {
        sku: Some("CUSTOM-123".to_owned()),
        item_name: "Barang Bebas".to_owned(),
        selling_price_minor: 15_000,
        duplicate_check_acknowledged: true,
    });
    assert_eq!(
        custom_err,
        Err(ClientEngineError::Domain(DomainError::InvalidPosPayload))
    );

    let first = engine.create_quick_sku(QuickSkuRequest {
        sku: None,
        item_name: "Teh Botol Sosro".to_owned(),
        selling_price_minor: 6_000,
        duplicate_check_acknowledged: true,
    })?;
    let second = engine.create_quick_sku(QuickSkuRequest {
        sku: Some("   ".to_owned()),
        item_name: "Air Mineral 600ml".to_owned(),
        selling_price_minor: 4_000,
        duplicate_check_acknowledged: true,
    })?;
    let first_sku = format_quick_sku_code(&first.item_id);
    let second_sku = format_quick_sku_code(&second.item_id);
    assert_ne!(first_sku, second_sku);

    let view = engine.view_state();
    let row_first = view
        .catalog
        .iter()
        .find(|item| item.item_id == first.item_id)
        .ok_or("first quick sku missing from view_state")?;
    assert_eq!(row_first.sku.as_deref(), Some(first_sku.as_str()));

    let dek_arr = read_owner_dek_main(&tmp.0)?;
    let payload_cbor = latest_outbox_payload(&tmp, &dek_arr)?;
    let (_, pview) = decode_payload(&payload_cbor).map_err(|_| "decode_payload failed")?;
    assert_eq!(pview.event_type, EVENT_TYPE_QUICK_SKU_CREATE);
    let spec = parse_quick_sku_create_payload(&payload_cbor)?;
    assert_eq!(spec.sku, second_sku);
    assert_eq!(spec.item_name, "Air Mineral 600ml");
    assert_eq!(spec.selling_price_minor, 4_000);

    let canonical_id = ItemId::from_bytes([0x9a; UUID_LEN]);
    let _ = engine.lock_shift_change();
    unlock_owner(&mut engine)?;
    engine
        .dispatch_local(Intent::UpsertCatalogItem {
            item_id: canonical_id,
            sku: Some("CANON-TEH".to_owned()),
            item_name: Some("Teh Botol Canonical".to_owned()),
            selling_price_minor: Some(6_000),
            is_active: Some(true),
        })
        .map_err(|(e, _)| e)?;
    let _ = engine.owner_merge_quick_sku(MergeQuickSkuRequest {
        provisional_item_id: second.item_id,
        canonical_item_id: canonical_id,
        alias_text: None,
        alias_weight_bps: None,
    })?;
    let merge_payload = latest_outbox_payload(&tmp, &dek_arr)?;
    let (_, merge_view) = decode_payload(&merge_payload).map_err(|_| "decode merge failed")?;
    assert_eq!(merge_view.event_type, EVENT_TYPE_CATALOG_ITEM_UPSERT);
    let parsed_merge = parse_catalog_item_upsert_payload(&merge_payload)?;
    assert_eq!(parsed_merge.item_id, second.item_id);
    assert_eq!(parsed_merge.is_active, Some(false));
    assert!(engine
        .view_state()
        .catalog
        .iter()
        .all(|item| item.item_id != second.item_id));
    Ok(())
}

#[test]
fn quick_sku_create_passes_production_admit_at_2h_and_lan_peer_verify(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut peer_a = open_peer_fixture(
        "h2_r1_beta_pa",
        [0x41; 16],
        [0x42; 32],
        [0x43; 16],
        [0x44; 32],
        0x45,
    )?;
    let mut peer_b = open_peer_fixture(
        "h2_r1_beta_pb",
        [0x51; 16],
        [0x52; 32],
        [0x53; 16],
        [0x54; 32],
        0x55,
    )?;
    let owner_seed = [0x99u8; 32];
    let owner_pub = SigningKey::from_bytes(&owner_seed)
        .verifying_key()
        .to_bytes();
    let cert = sign_roster_cert(
        [0xc7; 16],
        [0x43; 16],
        &[EVENT_TYPE_QUICK_SKU_CREATE],
        0,
        BASE_UNIX_US + 30 * DAY_US,
        owner_seed,
    )?;
    let roster = StoreRosterSnapshot {
        schema: STORE_ROSTER_SCHEMA_V1,
        tenant_id: TENANT_ID,
        roster_seq: 1,
        issued_at_micros: BASE_UNIX_US,
        store_tier: StoreRiskTier::Standard,
        owner_keys: vec![RosterOwnerKey {
            key_id: [0x01; 16],
            ed25519_pub: owner_pub,
            status: RosterOwnerKeyStatus::Active,
        }],
        devices: vec![RosterDeviceEntry {
            device_id: peer_a.dev.device_id(),
            ed25519_pub: peer_a.dev_pub,
            mldsa65_pub: peer_a.mldsa_pub,
            status: DeviceStatus::Active,
            server_device_head_hash: Hash32::from_bytes(GENESIS_DEVICE_HEAD),
        }],
        actors: vec![RosterActorEntry {
            actor_id: ActorId::from_bytes([0x43; 16]),
            ed25519_pub: peer_a.actor_pub,
            status: ActorStatus::Active,
        }],
        certs: vec![cert.clone()],
        revoked_cert_ids: BTreeSet::new(),
        server_roster_sig: None,
    };
    peer_b
        .guard
        .save_store_roster(&roster, BASE_UNIX_US, None)?;

    let new_item = ItemId::from_bytes([0x7a; 16]);
    let existing_item = ItemId::from_bytes([0x7b; 16]);
    let new_sku = format_quick_sku_code(&new_item);
    let cert_win = CertValidityWindow::new(0, BASE_UNIX_US + 30 * DAY_US)?;
    let body_new = encode_quick_sku_create_body(&QuickSkuCreateSpec {
        actor_id: ActorId::from_bytes([0x43; 16]),
        item_id: new_item,
        sku: new_sku.clone(),
        item_name: "Kerupuk Udang".to_owned(),
        selling_price_minor: 8_000,
    })?;
    let ev1 = EventId::from_bytes([0xe1; 16]);
    let _ = peer_a.guard.record(
        &mut peer_a.vault,
        &peer_a.dev,
        &mut peer_a.ent,
        MonotonicMicros(2_000_000),
        &SignedRecordInput {
            event_id: ev1,
            schema: QUICK_SKU_CREATE_SCHEMA_VERSION,
            event_type: EVENT_TYPE_QUICK_SKU_CREATE,
            body_cbor: &body_new,
            occurred_at_micros: BASE_UNIX_US + 1_000,
            cert_validity: cert_win,
            step_up: None,
        },
    )?;
    let ev1_cbor = peer_a
        .guard
        .read_local_event_cbor(&ev1)?
        .ok_or("missing ev1")?;

    let env_root = decode_deterministic(&ev1_cbor)?;
    let CborValue::Map(env_map) = env_root else {
        return Err("expected map".into());
    };
    let req_bytes = |k: &str| -> Result<&[u8], Box<dyn std::error::Error>> {
        match lookup(&env_map, k) {
            Some(CborValue::Bytes(b)) => Ok(b),
            _ => Err(format!("missing {k}").into()),
        }
    };
    let occurred_at = match lookup(&env_map, KEY_OCCURRED_AT) {
        Some(CborValue::Uint(v)) => i64::try_from(*v)?,
        _ => return Err("missing occurred_at".into()),
    };
    let reg = pos_type_registry()?;
    let device_rec = DeviceRecord {
        device_id: peer_a.dev.device_id(),
        ed25519_pub: peer_a.dev_pub,
        mldsa65_pub: peer_a.mldsa_pub,
        status: DeviceStatus::Active,
    };
    let actor_rec = ActorRecord {
        actor_id: ActorId::from_bytes([0x43; 16]),
        ed25519_pub: peer_a.actor_pub,
        status: ActorStatus::Active,
    };
    let outcome = admit_with_outcome(&AdmitInput {
        profile: AdmitProfile::Production,
        shape: ShapeInput {
            envelope: RawEnvelope {
                event_id: req_bytes(KEY_EVENT_ID)?,
                device_id: req_bytes("device_id")?,
                device_prev_hash: req_bytes("device_prev_hash")?,
                sig_ed25519: req_bytes(KEY_SIG_ED25519)?,
                sig_mldsa65: req_bytes(KEY_SIG_MLDSA65)?,
                sig_actor_ed25519: req_bytes(KEY_SIG_ACTOR_ED25519)?,
                sig_approver_ed25519: None,
                approver_actor_id: None,
            },
            payload: req_bytes(KEY_PAYLOAD)?,
            occurred_at_micros: occurred_at,
            registry: &reg,
        },
        device: DeviceStageInput {
            device_record: Some(&device_rec),
            actor_record: Some(&actor_rec),
            device_head: &Hash32::from_bytes(GENESIS_DEVICE_HEAD),
        },
        authorize: AuthorizeInput {
            tenant_id: &TENANT_ID,
            owner_pub: &owner_pub,
            clock_now_micros: occurred_at + TWO_HOURS_US,
            offline_policy: OfflinePolicy::default(),
            admission_mode: AdmissionMode::Initial {
                prev_device_occurred_at: None,
            },
            actor_cert: Some(CertificateInput {
                bytes: &cert.cert_cbor,
                owner_sig: &cert.owner_sig_ed25519,
                revoked: false,
            }),
            approver: None,
        },
        decide: DecideInput {
            parent_evidence: None,
        },
    });
    assert_eq!(outcome.decision, Decision::AdmitLedger);

    let body_existing = encode_quick_sku_create_body(&QuickSkuCreateSpec {
        actor_id: ActorId::from_bytes([0x43; 16]),
        item_id: existing_item,
        sku: format_quick_sku_code(&existing_item),
        item_name: "Percobaan Timpa".to_owned(),
        selling_price_minor: 999,
    })?;
    let ev2 = EventId::from_bytes([0xe2; 16]);
    let _ = peer_a.guard.record(
        &mut peer_a.vault,
        &peer_a.dev,
        &mut peer_a.ent,
        MonotonicMicros(3_000_000),
        &SignedRecordInput {
            event_id: ev2,
            schema: QUICK_SKU_CREATE_SCHEMA_VERSION,
            event_type: EVENT_TYPE_QUICK_SKU_CREATE,
            body_cbor: &body_existing,
            occurred_at_micros: BASE_UNIX_US + 2_000,
            cert_validity: cert_win,
            step_up: None,
        },
    )?;
    let ev2_cbor = peer_a
        .guard
        .read_local_event_cbor(&ev2)?
        .ok_or("missing ev2")?;
    let now_us = BASE_UNIX_US + 5 * i64::try_from(MICROS_PER_SEC).unwrap_or(1_000_000);
    let clock = PeerClockInputs {
        physical_now_us: now_us,
        trusted_anchor_us: None,
    };
    assert_eq!(
        verify_and_ingest_peer_event(
            &peer_b.guard,
            &TENANT_ID,
            &ev1_cbor,
            now_us,
            clock,
            &reg,
            AdmitProfile::Production,
        )?,
        VerifiedPeerIngestOutcome::Inserted
    );
    assert_eq!(
        verify_and_ingest_peer_event(
            &peer_b.guard,
            &TENANT_ID,
            &ev2_cbor,
            now_us,
            clock,
            &reg,
            AdmitProfile::Production,
        )?,
        VerifiedPeerIngestOutcome::Inserted
    );

    let snap = vec![LwwCatalogSnapshotItem {
        item: CatalogCacheSnapshotItem {
            item_id: existing_item,
            sku: Some("KEEP-SKU".to_owned()),
            item_name: Some("Barang Asli Peer B".to_owned()),
            selling_price_minor: Some(25_000),
            stock_qty_scaled: 10_000,
            is_active: true,
        },
        sku_wm: LwwWatermark::default(),
        item_name_wm: LwwWatermark::default(),
        price_wm: LwwWatermark::default(),
        is_active_wm: LwwWatermark::default(),
    }];
    let _ = peer_b.guard.rebuild_projection_cache_with_lww(
        &mut peer_b.vault,
        MonotonicMicros(4_000_000),
        &snap,
        &BTreeSet::new(),
    )?;

    let got_new = peer_b
        .guard
        .catalog_cache_item(&new_item)?
        .ok_or("missing new")?;
    assert_eq!(got_new.sku.as_deref(), Some(new_sku.as_str()));
    assert_eq!(got_new.item_name.as_deref(), Some("Kerupuk Udang"));
    assert_eq!(got_new.selling_price_minor, Some(8_000));
    assert!(got_new.is_active);

    let got_existing = peer_b
        .guard
        .catalog_cache_item(&existing_item)?
        .ok_or("missing existing")?;
    assert_eq!(got_existing.sku.as_deref(), Some("KEEP-SKU"));
    assert_eq!(
        got_existing.item_name.as_deref(),
        Some("Barang Asli Peer B")
    );
    assert_eq!(got_existing.selling_price_minor, Some(25_000));
    Ok(())
}
