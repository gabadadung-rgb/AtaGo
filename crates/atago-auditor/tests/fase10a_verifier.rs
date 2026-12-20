//! Red-phase tests for Fase 10A (`ADR-0135`):
//! - General non-POS reversal verification in `verify_audit_snapshot`
//! - `catalog_price_update` step-up enforcement in `AuditOptions::default()`
//! - `AuditEpochCheckpointV2` verification in `verify_audit_snapshot_v2`

use std::collections::BTreeMap;

use atago_auditor::error::AuditorError;
use atago_auditor::verifier::{
    verify_audit_snapshot, verify_audit_snapshot_v2, AuditActor, AuditChainHead, AuditDevice,
    AuditEpochCheckpoint, AuditEpochCheckpointV2, AuditInboxRow, AuditInput, AuditJournalEntry,
    AuditLedgerRow, AuditOptions, AuditSealKey, DeviceKind, JournalPolicyKind,
};
use atago_core::catalog_lww::{
    encode_catalog_item_upsert_payload, encode_catalog_price_update_payload, CatalogItemUpsertSpec,
    CatalogPriceUpdateSpec,
};
use atago_core::cbor::{encode, CborValue};
use atago_core::chain_hash::compute_event_hash;
use atago_core::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, ED25519_SIG_LEN, GENESIS_DEVICE_HEAD, HASH_LEN,
    KEY_ACCOUNT_CODE, KEY_ACTOR_ID, KEY_AMOUNT_MINOR, KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID,
    KEY_REVERSAL_OF, MIN_SCHEMA_VERSION, MLDSA65_RND_LEN, MLDSA65_SEED_LEN, QUARANTINE_TTL_MICROS,
    UUID_LEN,
};
use atago_core::decision::Decision;
use atago_core::device_head::next_device_head;
use atago_core::epoch_checkpoint::{
    compute_checkpoint_snapshot_hash, compute_checkpoint_snapshot_hash_v2,
    EpochCheckpointCatalogEntry, EpochCheckpointCostEntry, EpochCheckpointJournalEvent,
    EpochCheckpointJournalRow, EpochCheckpointSaleState, EpochSnapshotHeader,
};
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32, ItemId};
use atago_core::payload::encode_validated_payload;
use atago_core::ports::EntropyPort;
use atago_core::preimage::{approve_preimage, chain_preimage, device_preimage};
use atago_core::seal::seal_preimage;
use atago_core::signer::{DeviceMldsaSignerPort, SoftwareMldsa65DeviceSigner};
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct FixedEntropy([u8; MLDSA65_RND_LEN]);

impl EntropyPort for FixedEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        for (idx, dst) in out.iter_mut().enumerate() {
            *dst = self.0.get(idx % self.0.len()).copied().unwrap_or(0x5a);
        }
        Ok(())
    }
}

fn id_with(tag: u8) -> [u8; UUID_LEN] {
    let mut b = [0x10u8; UUID_LEN];
    b[0] = tag;
    b[15] = tag;
    b
}

struct SignedEventParams<'a> {
    event_id: [u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
    dev_ed: &'a SigningKey,
    dev_mldsa: &'a SoftwareMldsa65DeviceSigner,
    dev_prev: [u8; HASH_LEN],
    actor_ed: &'a SigningKey,
    approver: Option<([u8; UUID_LEN], &'a SigningKey)>,
    occurred_at_us: i64,
    payload: Vec<u8>,
}

fn sign_inbox_event(p: SignedEventParams<'_>) -> TestResult<(AuditInboxRow, [u8; HASH_LEN])> {
    let dev_pre = device_preimage(
        &DeviceId::from_bytes(p.device_id),
        &EventId::from_bytes(p.event_id),
        &Hash32::from_bytes(p.dev_prev),
        p.occurred_at_us,
        &p.payload,
    );
    let mut entropy = FixedEntropy([0x3c; MLDSA65_RND_LEN]);
    let sig_mldsa = p
        .dev_mldsa
        .sign_device_preimage_mldsa65(&dev_pre, &mut entropy)?;
    let sig_ed25519 = p.dev_ed.sign(&dev_pre).to_bytes();
    let sig_actor_ed25519 = p.actor_ed.sign(&dev_pre).to_bytes();
    let (approver_actor_id, sig_approver_ed25519) = match p.approver {
        Some((id, key)) => (
            Some(id),
            Some(key.sign(&approve_preimage(&dev_pre)).to_bytes()),
        ),
        None => (None, None),
    };
    let next_head = *next_device_head(&dev_pre)?.as_bytes();
    Ok((
        AuditInboxRow {
            event_id: p.event_id,
            device_id: p.device_id,
            device_prev_hash: p.dev_prev,
            occurred_at_us: p.occurred_at_us,
            payload: p.payload,
            sig_ed25519,
            sig_mldsa65: sig_mldsa.to_vec(),
            sig_actor_ed25519,
            approver_actor_id,
            sig_approver_ed25519,
        },
        next_head,
    ))
}

fn admit_row(
    tenant_id: [u8; UUID_LEN],
    seq: i64,
    prev_hash: [u8; HASH_LEN],
    inbox: &AuditInboxRow,
    reversal_of: Option<[u8; UUID_LEN]>,
    journal_policy: JournalPolicyKind,
    seal_key: &SigningKey,
) -> TestResult<AuditLedgerRow> {
    let pre = chain_preimage(
        &Hash32::from_bytes(prev_hash),
        &Hash32::from_bytes(inbox.device_prev_hash),
        &EventId::from_bytes(inbox.event_id),
        &inbox.payload,
        inbox.occurred_at_us,
    );
    let event_hash = *compute_event_hash(&pre).as_bytes();
    let seal_bytes = seal_preimage(
        Decision::AdmitLedger,
        &tenant_id,
        &DeviceId::from_bytes(inbox.device_id),
        &EventId::from_bytes(inbox.event_id),
        &Hash32::from_bytes(prev_hash),
        &Hash32::from_bytes(event_hash),
    )
    .ok_or("seal_preimage failed")?;
    let seal_sig: [u8; ED25519_SIG_LEN] = seal_key.sign(&seal_bytes).to_bytes();
    Ok(AuditLedgerRow {
        seq,
        event_id: inbox.event_id,
        device_id: inbox.device_id,
        prev_event_hash: prev_hash,
        event_hash,
        occurred_at_us: inbox.occurred_at_us,
        payload: inbox.payload.clone(),
        reversal_of,
        seal_key_id: "seal_v1".to_owned(),
        seal_sig,
        journal_policy,
    })
}

fn encode_journal_payload(
    actor_id: [u8; UUID_LEN],
    event_id: [u8; UUID_LEN],
    event_type: &str,
    reversal_of: Option<[u8; UUID_LEN]>,
    lines: &[([u8; UUID_LEN], &str, &str, u64)],
) -> TestResult<(Vec<u8>, Vec<AuditJournalEntry>)> {
    let mut cbor_list = Vec::with_capacity(lines.len());
    let mut db_entries = Vec::with_capacity(lines.len());
    for (idx, (eid, acc, dir, amt)) in lines.iter().enumerate() {
        cbor_list.push(vec![
            (KEY_ENTRY_ID, CborValue::Bytes(eid)),
            (KEY_ACCOUNT_CODE, CborValue::Text(acc)),
            (KEY_DIRECTION, CborValue::Text(dir)),
            (KEY_AMOUNT_MINOR, CborValue::Uint(*amt)),
        ]);
        db_entries.push(AuditJournalEntry {
            event_id,
            entry_id: *eid,
            line_no: i32::try_from(idx)?,
            account_code: (*acc).to_owned(),
            side: (*dir).to_owned(),
            amount_minor: i64::try_from(*amt)?,
        });
    }
    let mut map = vec![
        (KEY_ACTOR_ID, CborValue::Bytes(&actor_id)),
        (KEY_ENTRIES, CborValue::MapList(cbor_list)),
    ];
    if let Some(ref p) = reversal_of {
        map.push((KEY_REVERSAL_OF, CborValue::Bytes(p)));
    }
    let body = encode(&CborValue::Map(map))?;
    let payload = encode_validated_payload(
        MIN_SCHEMA_VERSION,
        event_type,
        &body,
        &ActorId::from_bytes(actor_id),
    )?;
    Ok((payload, db_entries))
}

struct SnapshotFixture {
    input: AuditInput,
    cp_v2: AuditEpochCheckpointV2,
    dev_ed: SigningKey,
    dev_mldsa: SoftwareMldsa65DeviceSigner,
    seal_key: SigningKey,
    cashier_ed: SigningKey,
    owner_ed: SigningKey,
    dev_head: [u8; HASH_LEN],
}

fn build_fase10a_fixture() -> TestResult<SnapshotFixture> {
    let tenant_id = id_with(0x01);
    let seal_key = SigningKey::from_bytes(&[0x11u8; 32]);
    let dev_id = id_with(0x21);
    let dev_ed = SigningKey::from_bytes(&[0x21u8; 32]);
    let dev_mldsa = SoftwareMldsa65DeviceSigner::new(
        DeviceId::from_bytes(dev_id),
        Zeroizing::new([0x31u8; MLDSA65_SEED_LEN]),
    )?;
    let cashier_id = id_with(0x41);
    let cashier_ed = SigningKey::from_bytes(&[0x41u8; 32]);
    let owner_id = id_with(0x42);
    let owner_ed = SigningKey::from_bytes(&[0x42u8; 32]);
    let item_id = ItemId::from_bytes(id_with(0x55));

    let ev1 = id_with(0xa1);
    let p1 = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: ActorId::from_bytes(cashier_id),
        item_id,
        sku: Some("MIE-01".to_owned()),
        item_name: Some("Mie Goreng".to_owned()),
        selling_price_minor: Some(3_500),
        cost_price_minor: Some(2_800),
        payout_minor: None,
        is_active: Some(true),
    })?;
    let (in1, h1) = sign_inbox_event(SignedEventParams {
        event_id: ev1,
        device_id: dev_id,
        dev_ed: &dev_ed,
        dev_mldsa: &dev_mldsa,
        dev_prev: GENESIS_DEVICE_HEAD,
        actor_ed: &cashier_ed,
        approver: None,
        occurred_at_us: 1_000,
        payload: p1,
    })?;
    let l1 = admit_row(
        tenant_id,
        1,
        [0u8; HASH_LEN],
        &in1,
        None,
        JournalPolicyKind::Forbidden,
        &seal_key,
    )?;

    let ev2 = id_with(0xa2);
    let p2 = encode_catalog_price_update_payload(&CatalogPriceUpdateSpec {
        actor_id: ActorId::from_bytes(cashier_id),
        item_id,
        selling_price_minor: Some(4_000),
        cost_price_minor: None,
        payout_minor: None,
        is_active: None,
    })?;
    let (in2, h2) = sign_inbox_event(SignedEventParams {
        event_id: ev2,
        device_id: dev_id,
        dev_ed: &dev_ed,
        dev_mldsa: &dev_mldsa,
        dev_prev: h1,
        actor_ed: &cashier_ed,
        approver: Some((owner_id, &owner_ed)),
        occurred_at_us: 2_000,
        payload: p2,
    })?;
    let l2 = admit_row(
        tenant_id,
        2,
        l1.event_hash,
        &in2,
        None,
        JournalPolicyKind::Forbidden,
        &seal_key,
    )?;

    let ev3 = id_with(0xa3);
    let (p3, mut entries) = encode_journal_payload(
        cashier_id,
        ev3,
        "expense",
        None,
        &[
            (id_with(0xe1), "LISTRIK", DIRECTION_DEBIT, 50_000),
            (id_with(0xe2), "CASH", DIRECTION_CREDIT, 50_000),
        ],
    )?;
    let (in3, h3) = sign_inbox_event(SignedEventParams {
        event_id: ev3,
        device_id: dev_id,
        dev_ed: &dev_ed,
        dev_mldsa: &dev_mldsa,
        dev_prev: h2,
        actor_ed: &cashier_ed,
        approver: None,
        occurred_at_us: 3_000,
        payload: p3,
    })?;
    let l3 = admit_row(
        tenant_id,
        3,
        l2.event_hash,
        &in3,
        None,
        JournalPolicyKind::Required,
        &seal_key,
    )?;

    let ev4 = id_with(0xa4);
    let (p4, e4) = encode_journal_payload(
        cashier_id,
        ev4,
        "expense_reversal",
        Some(ev3),
        &[
            (id_with(0xe3), "CASH", DIRECTION_DEBIT, 50_000),
            (id_with(0xe4), "LISTRIK", DIRECTION_CREDIT, 50_000),
        ],
    )?;
    entries.extend(e4);
    let (in4, h4) = sign_inbox_event(SignedEventParams {
        event_id: ev4,
        device_id: dev_id,
        dev_ed: &dev_ed,
        dev_mldsa: &dev_mldsa,
        dev_prev: h3,
        actor_ed: &cashier_ed,
        approver: Some((owner_id, &owner_ed)),
        occurred_at_us: 4_000,
        payload: p4,
    })?;
    let l4 = admit_row(
        tenant_id,
        4,
        l3.event_hash,
        &in4,
        Some(ev3),
        JournalPolicyKind::Required,
        &seal_key,
    )?;

    let hdr_v1 = EpochSnapshotHeader {
        tenant_id: &tenant_id,
        projector_name: "pos_m1_catalog",
        epoch_seq: 1,
        frontier_us: 4_000,
        offline_window_us: QUARANTINE_TTL_MICROS,
        last_server_seq: 4,
    };
    let snap_v1 = *compute_checkpoint_snapshot_hash(&hdr_v1, &[], &[])?.as_bytes();
    let cat_rows = vec![EpochCheckpointCatalogEntry {
        item_id,
        sku: Some("MIE-01".to_owned()),
        sku_hlc_us: 1_000,
        sku_event_id: EventId::from_bytes(ev1),
        item_name: Some("Mie Goreng".to_owned()),
        item_name_hlc_us: 1_000,
        item_name_event_id: EventId::from_bytes(ev1),
        selling_price_minor: Some(4_000),
        price_hlc_us: 2_000,
        price_event_id: EventId::from_bytes(ev2),
        is_active: true,
        is_active_hlc_us: 1_000,
        is_active_event_id: EventId::from_bytes(ev1),
    }];
    let cost_rows = vec![EpochCheckpointCostEntry {
        item_id,
        cost_price_minor: Some(2_800),
        selling_price_minor: Some(4_000),
        margin_minor: Some(1_200),
        payout_minor: 0,
        cost_hlc_us: 1_000,
        cost_event_id: EventId::from_bytes(ev1),
        price_hlc_us: 2_000,
        price_event_id: EventId::from_bytes(ev2),
        payout_hlc_us: 0,
        payout_event_id: EventId::from_bytes([0u8; UUID_LEN]),
    }];
    let journal_rows = vec![
        EpochCheckpointJournalEvent {
            event_id: EventId::from_bytes(ev3),
            state: EpochCheckpointSaleState::Reversed,
            entries: vec![],
        },
        EpochCheckpointJournalEvent {
            event_id: EventId::from_bytes(ev4),
            state: EpochCheckpointSaleState::Active,
            entries: vec![
                EpochCheckpointJournalRow {
                    account_code: "CASH".to_owned(),
                    direction: DIRECTION_DEBIT.to_owned(),
                    amount_minor: 50_000,
                },
                EpochCheckpointJournalRow {
                    account_code: "LISTRIK".to_owned(),
                    direction: DIRECTION_CREDIT.to_owned(),
                    amount_minor: 50_000,
                },
            ],
        },
    ];
    let snap_v2 = *compute_checkpoint_snapshot_hash_v2(
        &hdr_v1,
        &[],
        &[],
        &cat_rows,
        &cost_rows,
        &journal_rows,
    )?
    .as_bytes();

    let cp_v1 = AuditEpochCheckpoint {
        projector_name: "pos_m1_catalog".to_owned(),
        epoch_seq: 1,
        frontier_us: 4_000,
        offline_window_us: QUARANTINE_TTL_MICROS,
        last_server_seq: 4,
        snapshot_hash: snap_v1,
        sealed_at_us: 8_000_000_000_000,
        items: vec![],
        sales: vec![],
    };
    let cp_v2 = AuditEpochCheckpointV2 {
        projector_name: "pos_m1_catalog".to_owned(),
        epoch_seq: 1,
        frontier_us: 4_000,
        offline_window_us: QUARANTINE_TTL_MICROS,
        last_server_seq: 4,
        snapshot_hash_v2: snap_v2,
        catalog_entries: cat_rows,
        cost_entries: cost_rows,
        journal_events: journal_rows,
    };

    let input = AuditInput {
        tenant_id,
        chain_head: Some(AuditChainHead {
            head_event_id: l4.event_id,
            head_event_hash: l4.event_hash,
        }),
        ledger: vec![l1, l2, l3, l4],
        inbox_rows: vec![in1, in2, in3, in4],
        journal_entries: entries,
        seal_keys: vec![AuditSealKey {
            key_id: "seal_v1".to_owned(),
            ed25519_pub: seal_key.verifying_key().to_bytes(),
            is_active: true,
        }],
        devices: vec![AuditDevice {
            device_id: dev_id,
            ed25519_pub: dev_ed.verifying_key().to_bytes(),
            mldsa65_pub: Some(dev_mldsa.public_key_bytes().to_vec()),
            device_head_hash: h4,
            device_kind: DeviceKind::OfflineVault,
        }],
        actors: vec![
            AuditActor {
                actor_id: cashier_id,
                ed25519_pub: cashier_ed.verifying_key().to_bytes(),
            },
            AuditActor {
                actor_id: owner_id,
                ed25519_pub: owner_ed.verifying_key().to_bytes(),
            },
        ],
        webauthn_creds: vec![],
        witnesses: vec![],
        parked_events: vec![],
        epoch_checkpoints: vec![cp_v1],
        quarantine_expirations: vec![],
        pending_expirations: vec![],
        active_pending_timestamps: vec![],
        active_releasable_quarantine_timestamps: vec![],
    };
    let _ = BTreeMap::<[u8; UUID_LEN], u8>::new();
    Ok(SnapshotFixture {
        input,
        cp_v2,
        dev_ed,
        dev_mldsa,
        seal_key,
        cashier_ed,
        owner_ed,
        dev_head: h4,
    })
}

#[test]
fn verifier_accepts_valid_catalog_lww_general_reversal_and_v2_checkpoint() -> TestResult {
    let fx = build_fase10a_fixture()?;
    let rep = verify_audit_snapshot_v2(&fx.input, &[fx.cp_v2], &AuditOptions::default())?;
    assert_eq!(rep.total_ledger_events, 4);
    Ok(())
}

#[test]
fn verifier_rejects_missing_step_up_on_catalog_price_update() -> TestResult {
    let mut fx = build_fase10a_fixture()?;
    if let Some(in2) = fx.input.inbox_rows.get_mut(1) {
        in2.approver_actor_id = None;
        in2.sig_approver_ed25519 = None;
    }
    assert!(matches!(
        verify_audit_snapshot(&fx.input, &AuditOptions::default()),
        Err(AuditorError::StepUpApproverViolation { .. })
    ));
    Ok(())
}

#[test]
fn verifier_rejects_unflipped_or_chained_non_pos_reversal() -> TestResult {
    let mut fx = build_fase10a_fixture()?;
    let ev_bad = id_with(0xa5);
    let ev3 = id_with(0xa3);
    let ev4 = id_with(0xa4);
    let last = fx.input.ledger.last().ok_or("missing last")?.clone();
    let (p_bad, e_bad) = encode_journal_payload(
        id_with(0x41),
        ev_bad,
        "expense_reversal",
        Some(ev4),
        &[
            (id_with(0xe5), "LISTRIK", DIRECTION_DEBIT, 50_000),
            (id_with(0xe6), "CASH", DIRECTION_CREDIT, 50_000),
        ],
    )?;
    let (in_bad, h5) = sign_inbox_event(SignedEventParams {
        event_id: ev_bad,
        device_id: id_with(0x21),
        dev_ed: &fx.dev_ed,
        dev_mldsa: &fx.dev_mldsa,
        dev_prev: fx.dev_head,
        actor_ed: &fx.cashier_ed,
        approver: Some((id_with(0x42), &fx.owner_ed)),
        occurred_at_us: 5_000,
        payload: p_bad,
    })?;
    let l5 = admit_row(
        fx.input.tenant_id,
        5,
        last.event_hash,
        &in_bad,
        Some(ev4),
        JournalPolicyKind::Required,
        &fx.seal_key,
    )?;
    fx.input.ledger.push(l5.clone());
    fx.input.inbox_rows.push(in_bad);
    fx.input.journal_entries.extend(e_bad);
    fx.input.chain_head = Some(AuditChainHead {
        head_event_id: l5.event_id,
        head_event_hash: l5.event_hash,
    });
    if let Some(d) = fx.input.devices.get_mut(0) {
        d.device_head_hash = h5;
    }
    assert!(matches!(
        verify_audit_snapshot(&fx.input, &AuditOptions::default()),
        Err(AuditorError::ReversalIntegrityError { .. })
    ));

    // Also test tampered v2 checkpoint on clean base fixture
    let mut fx2 = build_fase10a_fixture()?;
    if let Some(c) = fx2.cp_v2.cost_entries.get_mut(0) {
        c.margin_minor = Some(1);
    }
    assert!(matches!(
        verify_audit_snapshot_v2(&fx2.input, &[fx2.cp_v2], &AuditOptions::default()),
        Err(AuditorError::EpochCheckpointViolation { .. })
    ));
    let _ = ev3;
    Ok(())
}

fn quick_sku_test_payload(
    actor_id: [u8; UUID_LEN],
    item_id: [u8; UUID_LEN],
    name: &str,
    price: i64,
) -> TestResult<Vec<u8>> {
    use atago_core::quick_sku_create::{
        encode_quick_sku_create_payload, format_quick_sku_code, QuickSkuCreateSpec,
    };
    let item = ItemId::from_bytes(item_id);
    Ok(encode_quick_sku_create_payload(&QuickSkuCreateSpec {
        actor_id: ActorId::from_bytes(actor_id),
        item_id: item,
        sku: format_quick_sku_code(&item),
        item_name: name.to_owned(),
        selling_price_minor: price,
    })?)
}

fn build_quick_sku_v2_checkpoint(
    tenant_id: [u8; UUID_LEN],
    ev1: [u8; UUID_LEN],
    item_id: [u8; UUID_LEN],
    sku: &str,
    last_seq: u64,
) -> TestResult<AuditEpochCheckpointV2> {
    let header = EpochSnapshotHeader {
        tenant_id: &tenant_id,
        projector_name: "pos_m1_catalog",
        epoch_seq: 1,
        frontier_us: 3_500,
        offline_window_us: QUARANTINE_TTL_MICROS,
        last_server_seq: last_seq,
    };
    let cat = vec![EpochCheckpointCatalogEntry {
        item_id: ItemId::from_bytes(item_id),
        sku: Some(sku.to_owned()),
        sku_hlc_us: 1_000,
        sku_event_id: EventId::from_bytes(ev1),
        item_name: Some("Es Teh".to_owned()),
        item_name_hlc_us: 1_000,
        item_name_event_id: EventId::from_bytes(ev1),
        selling_price_minor: Some(4_000),
        price_hlc_us: 1_000,
        price_event_id: EventId::from_bytes(ev1),
        is_active: false,
        is_active_hlc_us: 3_000,
        is_active_event_id: EventId::from_bytes(id_with(0xb3)),
    }];
    let costs = vec![EpochCheckpointCostEntry {
        item_id: ItemId::from_bytes(item_id),
        cost_price_minor: None,
        selling_price_minor: Some(4_000),
        margin_minor: None,
        payout_minor: 0,
        cost_hlc_us: 0,
        cost_event_id: EventId::from_bytes([0u8; UUID_LEN]),
        price_hlc_us: 1_000,
        price_event_id: EventId::from_bytes(ev1),
        payout_hlc_us: 0,
        payout_event_id: EventId::from_bytes([0u8; UUID_LEN]),
    }];
    let snap_v2 =
        *compute_checkpoint_snapshot_hash_v2(&header, &[], &[], &cat, &costs, &[])?.as_bytes();
    Ok(AuditEpochCheckpointV2 {
        projector_name: "pos_m1_catalog".to_owned(),
        epoch_seq: 1,
        frontier_us: 3_500,
        offline_window_us: QUARANTINE_TTL_MICROS,
        last_server_seq: i64::try_from(last_seq)?,
        snapshot_hash_v2: snap_v2,
        catalog_entries: cat,
        cost_entries: costs,
        journal_events: Vec::new(),
    })
}

#[test]
fn verifier_accepts_quick_sku_create_noop_and_deactivation_in_v2_checkpoint() -> TestResult {
    let mut fx = build_fase10a_fixture()?;
    fx.input.ledger.clear();
    fx.input.inbox_rows.clear();
    fx.input.journal_entries.clear();
    fx.input.epoch_checkpoints.clear();
    fx.dev_head = GENESIS_DEVICE_HEAD;

    let item_id = id_with(0x77);
    let ev1 = id_with(0xb1);
    let ev2 = id_with(0xb2);
    let ev3 = id_with(0xb3);
    let sku = atago_core::quick_sku_create::format_quick_sku_code(&ItemId::from_bytes(item_id));
    let payloads = [
        (
            ev1,
            1_000,
            quick_sku_test_payload(id_with(0x41), item_id, "Es Teh", 4_000)?,
        ),
        (
            ev2,
            2_000,
            quick_sku_test_payload(id_with(0x41), item_id, "Harus NoOp", 9_000)?,
        ),
        (
            ev3,
            3_000,
            encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
                actor_id: ActorId::from_bytes(id_with(0x41)),
                item_id: ItemId::from_bytes(item_id),
                sku: None,
                item_name: None,
                selling_price_minor: None,
                cost_price_minor: None,
                payout_minor: None,
                is_active: Some(false),
            })?,
        ),
    ];
    let mut prev_hash = [0u8; HASH_LEN];
    for (idx, (ev, ts, payload)) in payloads.into_iter().enumerate() {
        let (inbox, next_dev) = sign_inbox_event(SignedEventParams {
            event_id: ev,
            device_id: id_with(0x21),
            dev_ed: &fx.dev_ed,
            dev_mldsa: &fx.dev_mldsa,
            dev_prev: fx.dev_head,
            actor_ed: &fx.cashier_ed,
            approver: None,
            occurred_at_us: ts,
            payload,
        })?;
        fx.dev_head = next_dev;
        let seq = i64::try_from(idx + 1)?;
        let row = admit_row(
            fx.input.tenant_id,
            seq,
            prev_hash,
            &inbox,
            None,
            JournalPolicyKind::Forbidden,
            &fx.seal_key,
        )?;
        prev_hash = row.event_hash;
        fx.input.chain_head = Some(AuditChainHead {
            head_event_id: row.event_id,
            head_event_hash: row.event_hash,
        });
        fx.input.inbox_rows.push(inbox);
        fx.input.ledger.push(row);
    }
    if let Some(d) = fx.input.devices.get_mut(0) {
        d.device_head_hash = fx.dev_head;
    }
    let cp = build_quick_sku_v2_checkpoint(fx.input.tenant_id, ev1, item_id, &sku, 3)?;
    let hdr_v1 = EpochSnapshotHeader {
        tenant_id: &fx.input.tenant_id,
        projector_name: "pos_m1_catalog",
        epoch_seq: 1,
        frontier_us: 3_500,
        offline_window_us: QUARANTINE_TTL_MICROS,
        last_server_seq: 3,
    };
    let snap_v1 = *compute_checkpoint_snapshot_hash(&hdr_v1, &[], &[])?.as_bytes();
    fx.input.epoch_checkpoints.push(AuditEpochCheckpoint {
        projector_name: "pos_m1_catalog".to_owned(),
        epoch_seq: 1,
        frontier_us: 3_500,
        offline_window_us: QUARANTINE_TTL_MICROS,
        last_server_seq: 3,
        snapshot_hash: snap_v1,
        sealed_at_us: 8_000_000_000_000,
        items: Vec::new(),
        sales: Vec::new(),
    });
    verify_audit_snapshot_v2(&fx.input, &[cp], &AuditOptions::default())?;
    Ok(())
}

fn setup_single_quick_sku_v2_case(
    with_reversal_of: Option<[u8; UUID_LEN]>,
    with_journal: bool,
) -> TestResult<(AuditInput, AuditEpochCheckpointV2)> {
    let mut fx = build_fase10a_fixture()?;
    fx.input.ledger.clear();
    fx.input.inbox_rows.clear();
    fx.input.journal_entries.clear();
    fx.input.epoch_checkpoints.clear();
    fx.dev_head = GENESIS_DEVICE_HEAD;

    let item_id = id_with(0x78);
    let ev1 = id_with(0xc1);
    let sku = atago_core::quick_sku_create::format_quick_sku_code(&ItemId::from_bytes(item_id));
    let payload = quick_sku_test_payload(id_with(0x41), item_id, "Teh Manis", 4_000)?;
    let (inbox, next_dev) = sign_inbox_event(SignedEventParams {
        event_id: ev1,
        device_id: id_with(0x21),
        dev_ed: &fx.dev_ed,
        dev_mldsa: &fx.dev_mldsa,
        dev_prev: fx.dev_head,
        actor_ed: &fx.cashier_ed,
        approver: None,
        occurred_at_us: 1_000,
        payload,
    })?;
    let policy = if with_journal {
        JournalPolicyKind::Required
    } else {
        JournalPolicyKind::Forbidden
    };
    let row = admit_row(
        fx.input.tenant_id,
        1,
        [0u8; HASH_LEN],
        &inbox,
        with_reversal_of,
        policy,
        &fx.seal_key,
    )?;
    if with_journal {
        fx.input.journal_entries.push(AuditJournalEntry {
            event_id: ev1,
            entry_id: id_with(0xd1),
            line_no: 0,
            account_code: "CASH".to_owned(),
            side: DIRECTION_DEBIT.to_owned(),
            amount_minor: 4_000,
        });
        fx.input.journal_entries.push(AuditJournalEntry {
            event_id: ev1,
            entry_id: id_with(0xd2),
            line_no: 1,
            account_code: "SALES".to_owned(),
            side: DIRECTION_CREDIT.to_owned(),
            amount_minor: 4_000,
        });
    }
    fx.input.chain_head = Some(AuditChainHead {
        head_event_id: row.event_id,
        head_event_hash: row.event_hash,
    });
    fx.input.inbox_rows.push(inbox);
    fx.input.ledger.push(row);
    if let Some(d) = fx.input.devices.get_mut(0) {
        d.device_head_hash = next_dev;
    }
    let hdr_v1 = EpochSnapshotHeader {
        tenant_id: &fx.input.tenant_id,
        projector_name: "pos_m1_catalog",
        epoch_seq: 1,
        frontier_us: 3_500,
        offline_window_us: QUARANTINE_TTL_MICROS,
        last_server_seq: 1,
    };
    let snap_v1 = *compute_checkpoint_snapshot_hash(&hdr_v1, &[], &[])?.as_bytes();
    fx.input.epoch_checkpoints.push(AuditEpochCheckpoint {
        projector_name: "pos_m1_catalog".to_owned(),
        epoch_seq: 1,
        frontier_us: 3_500,
        offline_window_us: QUARANTINE_TTL_MICROS,
        last_server_seq: 1,
        snapshot_hash: snap_v1,
        sealed_at_us: 8_000_000_000_000,
        items: Vec::new(),
        sales: Vec::new(),
    });
    let cp = build_quick_sku_v2_checkpoint(fx.input.tenant_id, ev1, item_id, &sku, 1)?;
    Ok((fx.input, cp))
}

#[test]
fn verifier_rejects_quick_sku_create_with_journal_or_reversal_of() -> TestResult {
    let (inp_journal, cp_journal) = setup_single_quick_sku_v2_case(None, true)?;
    let err_journal =
        verify_audit_snapshot_v2(&inp_journal, &[cp_journal], &AuditOptions::default());
    assert!(
        err_journal.is_err(),
        "quick_sku_create dengan entri jurnal harus ditolak"
    );

    let (inp_rev, cp_rev) = setup_single_quick_sku_v2_case(Some(id_with(0xc9)), false)?;
    let err_rev = verify_audit_snapshot_v2(&inp_rev, &[cp_rev], &AuditOptions::default());
    assert!(
        err_rev.is_err(),
        "quick_sku_create dengan reversal_of harus ditolak"
    );
    Ok(())
}
