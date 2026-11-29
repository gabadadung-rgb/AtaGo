//! Integration tests for Irisan B4 (ADR-0112): post-REJECT local chain recovery,
//! HLC rollback recovery, write blocking, reversal safety, step-up matching, and schema migration.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{
    GENESIS_DEVICE_HEAD, KEY_ACTOR_ID, KEY_APPROVER_ACTOR_ID, KEY_DEVICE_PREV_HASH,
    KEY_OCCURRED_AT, KEY_REVERSAL_OF, KEY_SIG_APPROVER_ED25519, MICROS_PER_SEC, UUID_LEN,
};
use atago_core::decision::RejectCode;
use atago_core::device_head::next_device_head;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, EventId, Hash32};
use atago_core::preimage::{approve_preimage, device_preimage};
use atago_core::signer::{ActorSignerPort, DeviceSignerPort, SoftwareEd25519ActorSigner};
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::record::{SignedRecordInput, StepUpApproval};
use atago_vault_sql::recovery::{
    DeviceHorizon, OutboxStatus, ResignInput, SyncEventStatus, SyncStatusEntry, SyncStatusReply,
};
use common::{
    actor_signer, approver_signer, count_rows, device_signer, fixture, hex, mldsa_signer,
    raw_execute, sale_body_cbor, stored_envelope_cbor, stored_head, t, TempDb, TestEntropy,
    OCCURRED_AT_MICROS,
};
use zeroize::Zeroizing;

fn cert_window() -> CertValidityWindow {
    CertValidityWindow::new(
        0,
        OCCURRED_AT_MICROS + 10 * 365 * 24 * 3600 * i64::try_from(MICROS_PER_SEC).unwrap(),
    )
    .unwrap()
}

fn eid(b: u8) -> EventId {
    EventId::from_bytes([b; UUID_LEN])
}

fn reversal_body_cbor(actor: &ActorId, target: &EventId) -> Vec<u8> {
    encode(&CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor.as_bytes())),
        (KEY_REVERSAL_OF, CborValue::Bytes(target.as_bytes())),
    ]))
    .unwrap()
}

fn rec_sale_at(
    g: &mut GuardedDb<SoftwareEd25519ActorSigner, atago_core::signer::SoftwareMldsa65DeviceSigner>,
    s: &mut atago_core::vault_unlock::VaultSession<common::MemStore>,
    step: u64,
    event_byte: u8,
    occurred_at_micros: i64,
) -> Result<i64, DomainError> {
    let body = sale_body_cbor(&actor_signer().actor_id(), 10_000);
    let input = SignedRecordInput {
        event_id: eid(event_byte),
        schema: 1,
        event_type: "sale",
        body_cbor: &body,
        occurred_at_micros,
        cert_validity: cert_window(),
        step_up: None,
    };
    let mut ent = TestEntropy(event_byte);
    g.record(s, &device_signer(), &mut ent, t(step), &input)
}

fn envelope_field_bytes<'a>(entries: &'a [(&'a str, CborValue<'a>)], key: &str) -> &'a [u8] {
    entries
        .iter()
        .find_map(|(k, v)| match v {
            CborValue::Bytes(b) if *k == key => Some(*b),
            _ => None,
        })
        .unwrap()
}

fn envelope_head(db: &TempDb, event_byte: u8) -> Hash32 {
    let raw = stored_envelope_cbor(db, event_byte);
    let CborValue::Map(entries) = decode_deterministic(&raw).unwrap() else {
        panic!("expected CBOR map");
    };
    let prev = <[u8; 32]>::try_from(envelope_field_bytes(&entries, KEY_DEVICE_PREV_HASH)).unwrap();
    let occ = entries
        .iter()
        .find_map(|(k, v)| match v {
            CborValue::Uint(u) if *k == KEY_OCCURRED_AT => Some(*u),
            _ => None,
        })
        .unwrap();
    let payload = envelope_field_bytes(&entries, atago_core::constants::KEY_PAYLOAD);
    let pre = device_preimage(
        &device_signer().device_id(),
        &eid(event_byte),
        &Hash32::from_bytes(prev),
        i64::try_from(occ).unwrap(),
        payload,
    );
    next_device_head(&pre).unwrap()
}

fn envelope_prev_hash(db: &TempDb, event_byte: u8) -> Hash32 {
    let raw = stored_envelope_cbor(db, event_byte);
    let CborValue::Map(entries) = decode_deterministic(&raw).unwrap() else {
        panic!("expected CBOR map");
    };
    let prev = <[u8; 32]>::try_from(envelope_field_bytes(&entries, KEY_DEVICE_PREV_HASH)).unwrap();
    Hash32::from_bytes(prev)
}

#[test]
fn legacy_outbox_schema_migrates_safely_on_open() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("legacy_mig");
    let dev = device_signer();

    {
        let mut g = GuardedDb::open(
            &tmp.0,
            &mut s,
            dev.device_id(),
            actor_signer(),
            mldsa_signer(),
            t(0),
        )
        .unwrap();
        rec_sale_at(&mut g, &mut s, 1, 0x01, OCCURRED_AT_MICROS).unwrap();
    }

    raw_execute(
        &tmp,
        "DROP TABLE sync_outbox;
         CREATE TABLE sync_outbox (
             event_id BLOB PRIMARY KEY,
             status INTEGER NOT NULL,
             retry_count INTEGER NOT NULL DEFAULT 0
         );
         INSERT INTO sync_outbox (event_id, status, retry_count)
         VALUES (X'01010101010101010101010101010101', 1, 3);",
    );

    let g = GuardedDb::open(
        &tmp.0,
        &mut s,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(2),
    )
    .unwrap();
    let entry = g.outbox_entry(&eid(0x01)).unwrap().unwrap();
    assert_eq!(entry.status, OutboxStatus::Sent);
    assert_eq!(entry.retry_count, 3);
    assert_eq!(entry.reject_code, None);
    assert_eq!(entry.superseded_by, None);
}

#[test]
fn reconcile_reject_rewinds_blocks_record_resigns_and_allows_continuation() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("reconcile_resign");
    let dev = device_signer();
    let mut g = GuardedDb::open(
        &tmp.0,
        &mut s,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

    rec_sale_at(&mut g, &mut s, 1, 0x11, OCCURRED_AT_MICROS + 10).unwrap();
    rec_sale_at(&mut g, &mut s, 2, 0x12, OCCURRED_AT_MICROS + 20).unwrap();
    rec_sale_at(&mut g, &mut s, 3, 0x13, OCCURRED_AT_MICROS + 30).unwrap();
    let h1 = envelope_head(&tmp, 0x11);

    let reply = SyncStatusReply {
        horizon: DeviceHorizon {
            device_head_hash: h1,
            last_accepted_occurred_at: Some(OCCURRED_AT_MICROS + 10),
        },
        statuses: vec![
            SyncStatusEntry {
                event_id: eid(0x11),
                status: SyncEventStatus::Acked,
            },
            SyncStatusEntry {
                event_id: eid(0x12),
                status: SyncEventStatus::Rejected(RejectCode::Unbalanced),
            },
            SyncStatusEntry {
                event_id: eid(0x13),
                status: SyncEventStatus::Pending,
            },
        ],
        server_now_micros: OCCURRED_AT_MICROS + 100,
    };
    let report = g.reconcile_sync_status(&mut s, t(3), &reply).unwrap();
    assert!(report.chain_rebased);
    assert_eq!(report.acked_count, 1);
    assert_eq!(report.rejected_count, 1);
    assert_eq!(report.marked_needs_recovery_count, 1);

    assert_eq!(
        stored_head(&tmp).as_deref(),
        Some(hex(h1.as_bytes()).as_str())
    );
    assert_eq!(
        g.last_local_occurred_at().unwrap(),
        Some(OCCURRED_AT_MICROS + 100)
    );
    assert_eq!(
        g.outbox_entry(&eid(0x12)).unwrap().unwrap().reject_code,
        Some(RejectCode::Unbalanced)
    );
    assert_eq!(
        g.outbox_entry(&eid(0x13)).unwrap().unwrap().status,
        OutboxStatus::NeedsRecovery
    );

    // New writes are blocked until recovery completes.
    assert_eq!(
        rec_sale_at(&mut g, &mut s, 4, 0x14, OCCURRED_AT_MICROS + 40).err(),
        Some(DomainError::LocalChainRecoveryRequired)
    );

    // Root REJECT (Unbalanced) cannot be auto-resigned.
    let mut ent = TestEntropy(99);
    let bad_resign = ResignInput {
        original_event_id: eid(0x12),
        new_event_id: eid(0x92),
        occurred_at_micros: OCCURRED_AT_MICROS + 45,
        cert_validity: cert_window(),
        step_up: None,
    };
    assert_eq!(
        g.resign_after_reject(&mut s, &dev, &mut ent, t(5), &bad_resign)
            .err(),
        Some(DomainError::RecoverySourceNotRecoverable)
    );

    // Downstream NEEDS_RECOVERY event resigns cleanly onto H1 with a fresh event_id.
    let ok_resign = ResignInput {
        original_event_id: eid(0x13),
        new_event_id: eid(0x33),
        occurred_at_micros: OCCURRED_AT_MICROS + 150,
        cert_validity: cert_window(),
        step_up: None,
    };
    let eff = g
        .resign_after_reject(&mut s, &dev, &mut ent, t(6), &ok_resign)
        .unwrap();
    assert_eq!(eff, OCCURRED_AT_MICROS + 150);

    // local_events remains append-only (3 original + 1 resigned = 4).
    assert_eq!(count_rows(&tmp, "local_events"), "4");
    let old_e3 = g.outbox_entry(&eid(0x13)).unwrap().unwrap();
    assert_eq!(old_e3.status, OutboxStatus::Superseded);
    assert_eq!(old_e3.superseded_by, Some(eid(0x33)));
    assert_eq!(
        g.outbox_entry(&eid(0x33)).unwrap().unwrap().status,
        OutboxStatus::Pending
    );
    assert_eq!(envelope_prev_hash(&tmp, 0x33), h1);

    let h3_new = envelope_head(&tmp, 0x33);
    assert_eq!(
        stored_head(&tmp).as_deref(),
        Some(hex(h3_new.as_bytes()).as_str())
    );

    // Subsequent new record now succeeds and chains onto H3'.
    rec_sale_at(&mut g, &mut s, 7, 0x14, OCCURRED_AT_MICROS + 60).unwrap();
    assert_eq!(envelope_prev_hash(&tmp, 0x14), h3_new);
}

#[test]
fn device_chain_gap_and_abandon_control_write_block() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("gap_abandon");
    let dev = device_signer();
    let mut g = GuardedDb::open(
        &tmp.0,
        &mut s,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

    rec_sale_at(&mut g, &mut s, 1, 0x21, OCCURRED_AT_MICROS + 10).unwrap();
    rec_sale_at(&mut g, &mut s, 2, 0x22, OCCURRED_AT_MICROS + 20).unwrap();
    rec_sale_at(&mut g, &mut s, 3, 0x23, OCCURRED_AT_MICROS + 30).unwrap();
    rec_sale_at(&mut g, &mut s, 4, 0x24, OCCURRED_AT_MICROS + 40).unwrap();
    let h1 = envelope_head(&tmp, 0x21);

    let reply = SyncStatusReply {
        horizon: DeviceHorizon {
            device_head_hash: h1,
            last_accepted_occurred_at: Some(OCCURRED_AT_MICROS + 10),
        },
        statuses: vec![
            SyncStatusEntry {
                event_id: eid(0x21),
                status: SyncEventStatus::Acked,
            },
            SyncStatusEntry {
                event_id: eid(0x22),
                status: SyncEventStatus::Rejected(RejectCode::Malformed),
            },
            SyncStatusEntry {
                event_id: eid(0x23),
                status: SyncEventStatus::Rejected(RejectCode::DeviceChainGap),
            },
            SyncStatusEntry {
                event_id: eid(0x24),
                status: SyncEventStatus::Pending,
            },
        ],
        server_now_micros: OCCURRED_AT_MICROS + 100,
    };
    g.reconcile_sync_status(&mut s, t(5), &reply).unwrap();

    // Resigning E3 (Rejected(DeviceChainGap)) succeeds, but E4 is still NEEDS_RECOVERY.
    let mut ent = TestEntropy(10);
    g.resign_after_reject(
        &mut s,
        &dev,
        &mut ent,
        t(6),
        &ResignInput {
            original_event_id: eid(0x23),
            new_event_id: eid(0x63),
            occurred_at_micros: OCCURRED_AT_MICROS + 50,
            cert_validity: cert_window(),
            step_up: None,
        },
    )
    .unwrap();

    assert_eq!(
        rec_sale_at(&mut g, &mut s, 7, 0x25, OCCURRED_AT_MICROS + 60).err(),
        Some(DomainError::LocalChainRecoveryRequired)
    );

    // Abandoning E2 (Malformed) is refused; abandoning E4 (NeedsRecovery) succeeds.
    assert_eq!(
        g.abandon_recovery_event(&mut s, t(8), eid(0x22)).err(),
        Some(DomainError::RecoverySourceNotRecoverable)
    );
    g.abandon_recovery_event(&mut s, t(9), eid(0x24)).unwrap();
    let e4_out = g.outbox_entry(&eid(0x24)).unwrap().unwrap();
    assert_eq!(e4_out.status, OutboxStatus::Superseded);
    assert_eq!(e4_out.superseded_by, None);

    // Now new recording succeeds.
    rec_sale_at(&mut g, &mut s, 10, 0x25, OCCURRED_AT_MICROS + 70).unwrap();
}

#[test]
fn clock_drift_reconcile_restores_hlc_both_after_acked_and_at_genesis() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("hlc_reset");
    let dev = device_signer();
    let mut g = GuardedDb::open(
        &tmp.0,
        &mut s,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

    let t1 = OCCURRED_AT_MICROS + 10;
    let t_future = OCCURRED_AT_MICROS + 2_000_000_000;
    rec_sale_at(&mut g, &mut s, 1, 0x31, t1).unwrap();
    rec_sale_at(&mut g, &mut s, 2, 0x32, t_future).unwrap();
    rec_sale_at(&mut g, &mut s, 3, 0x33, t_future + 5).unwrap();
    let h1 = envelope_head(&tmp, 0x31);

    g.reconcile_sync_status(
        &mut s,
        t(4),
        &SyncStatusReply {
            horizon: DeviceHorizon {
                device_head_hash: h1,
                last_accepted_occurred_at: Some(t1),
            },
            statuses: vec![
                SyncStatusEntry {
                    event_id: eid(0x31),
                    status: SyncEventStatus::Acked,
                },
                SyncStatusEntry {
                    event_id: eid(0x32),
                    status: SyncEventStatus::Rejected(RejectCode::ClockDrift),
                },
            ],
            server_now_micros: OCCURRED_AT_MICROS + 100,
        },
    )
    .unwrap();
    assert_eq!(
        g.last_local_occurred_at().unwrap(),
        Some(OCCURRED_AT_MICROS + 100)
    );

    let mut ent = TestEntropy(33);
    let repaired_ts = g
        .resign_after_reject(
            &mut s,
            &dev,
            &mut ent,
            t(5),
            &ResignInput {
                original_event_id: eid(0x33),
                new_event_id: eid(0x73),
                occurred_at_micros: t1 + 100,
                cert_validity: cert_window(),
                step_up: None,
            },
        )
        .unwrap();
    assert_eq!(repaired_ts, t1 + 100);

    // Genesis event rejected with CLOCK_DRIFT clears `last_local_occurred_at` when horizon has None.
    let tmp_gen = TempDb::new("hlc_genesis_reset");
    let mut g_gen = GuardedDb::open(
        &tmp_gen.0,
        &mut s,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(6),
    )
    .unwrap();
    rec_sale_at(&mut g_gen, &mut s, 7, 0x41, t_future).unwrap();
    g_gen
        .reconcile_sync_status(
            &mut s,
            t(8),
            &SyncStatusReply {
                horizon: DeviceHorizon {
                    device_head_hash: Hash32::from_bytes(GENESIS_DEVICE_HEAD),
                    last_accepted_occurred_at: None,
                },
                statuses: vec![SyncStatusEntry {
                    event_id: eid(0x41),
                    status: SyncEventStatus::Rejected(RejectCode::ClockDrift),
                }],
                server_now_micros: 0,
            },
        )
        .unwrap();
    assert_eq!(g_gen.last_local_occurred_at().unwrap(), Some(t_future));
    assert_eq!(
        stored_head(&tmp_gen).as_deref(),
        Some(hex(&GENESIS_DEVICE_HEAD).as_str())
    );
    let next_body = sale_body_cbor(&actor_signer().actor_id(), 10_000);
    let mut next_ent = TestEntropy(0x42);
    let next_occ = g_gen.last_local_occurred_at().unwrap().unwrap_or(t1) + 100;
    let eff_42 = g_gen
        .record(
            &mut s,
            &device_signer(),
            &mut next_ent,
            t(9),
            &SignedRecordInput {
                event_id: eid(0x42),
                schema: 1,
                event_type: "sale",
                body_cbor: &next_body,
                occurred_at_micros: next_occ,
                cert_validity: cert_window(),
                step_up: None,
            },
        )
        .unwrap();
    assert_eq!(eff_42, next_occ);
}

#[test]
fn resign_enforces_reversal_safety_actor_and_step_up_matching() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("reversal_stepup");
    let dev = device_signer();
    let act = actor_signer();
    let app = approver_signer();
    let mut g = GuardedDb::open(
        &tmp.0,
        &mut s,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

    // E1 valid, E2 rejected, E3 = normal sale, E4 = reversal of E2, E5 = reversal of E3, E6 = step-up sale
    rec_sale_at(&mut g, &mut s, 1, 0x51, OCCURRED_AT_MICROS + 10).unwrap();
    rec_sale_at(&mut g, &mut s, 2, 0x52, OCCURRED_AT_MICROS + 20).unwrap();
    rec_sale_at(&mut g, &mut s, 3, 0x53, OCCURRED_AT_MICROS + 30).unwrap();
    let rev_e2 = reversal_body_cbor(&act.actor_id(), &eid(0x52));
    g.record(
        &mut s,
        &dev,
        &mut TestEntropy(54),
        t(4),
        &SignedRecordInput {
            event_id: eid(0x54),
            schema: 1,
            event_type: "void_sale",
            body_cbor: &rev_e2,
            occurred_at_micros: OCCURRED_AT_MICROS + 40,
            cert_validity: cert_window(),
            step_up: None,
        },
    )
    .unwrap();
    let rev_e3 = reversal_body_cbor(&act.actor_id(), &eid(0x53));
    g.record(
        &mut s,
        &dev,
        &mut TestEntropy(55),
        t(5),
        &SignedRecordInput {
            event_id: eid(0x55),
            schema: 1,
            event_type: "void_sale",
            body_cbor: &rev_e3,
            occurred_at_micros: OCCURRED_AT_MICROS + 50,
            cert_validity: cert_window(),
            step_up: None,
        },
    )
    .unwrap();
    let body_stepup = sale_body_cbor(&act.actor_id(), 99_000);
    g.record(
        &mut s,
        &dev,
        &mut TestEntropy(56),
        t(6),
        &SignedRecordInput {
            event_id: eid(0x56),
            schema: 1,
            event_type: "void_sale",
            body_cbor: &body_stepup,
            occurred_at_micros: OCCURRED_AT_MICROS + 60,
            cert_validity: cert_window(),
            step_up: Some(StepUpApproval {
                approver_signer: &app,
            }),
        },
    )
    .unwrap();

    let h1 = envelope_head(&tmp, 0x51);
    g.reconcile_sync_status(
        &mut s,
        t(7),
        &SyncStatusReply {
            horizon: DeviceHorizon {
                device_head_hash: h1,
                last_accepted_occurred_at: Some(OCCURRED_AT_MICROS + 10),
            },
            statuses: vec![
                SyncStatusEntry {
                    event_id: eid(0x51),
                    status: SyncEventStatus::Acked,
                },
                SyncStatusEntry {
                    event_id: eid(0x52),
                    status: SyncEventStatus::Rejected(RejectCode::Unbalanced),
                },
            ],
            server_now_micros: OCCURRED_AT_MICROS + 100,
        },
    )
    .unwrap();

    let mut ent = TestEntropy(11);
    // Reversal of Rejected E2 cannot be re-signed.
    assert_eq!(
        g.resign_after_reject(
            &mut s,
            &dev,
            &mut ent,
            t(8),
            &ResignInput {
                original_event_id: eid(0x54),
                new_event_id: eid(0x94),
                occurred_at_micros: OCCURRED_AT_MICROS + 70,
                cert_validity: cert_window(),
                step_up: None,
            },
        )
        .err(),
        Some(DomainError::RecoveryReversalTargetRejected)
    );

    // Resign E3 -> E3', making E3 Superseded; then E5 (reversal of old E3) is also blocked!
    g.resign_after_reject(
        &mut s,
        &dev,
        &mut ent,
        t(9),
        &ResignInput {
            original_event_id: eid(0x53),
            new_event_id: eid(0x93),
            occurred_at_micros: OCCURRED_AT_MICROS + 75,
            cert_validity: cert_window(),
            step_up: None,
        },
    )
    .unwrap();
    assert_eq!(
        g.resign_after_reject(
            &mut s,
            &dev,
            &mut ent,
            t(10),
            &ResignInput {
                original_event_id: eid(0x55),
                new_event_id: eid(0x95),
                occurred_at_micros: OCCURRED_AT_MICROS + 80,
                cert_validity: cert_window(),
                step_up: None,
            },
        )
        .err(),
        Some(DomainError::RecoveryReversalTargetRejected)
    );

    // Step-up E6 fails without matching StepUpApproval, succeeds with matching approver.
    assert_eq!(
        g.resign_after_reject(
            &mut s,
            &dev,
            &mut ent,
            t(11),
            &ResignInput {
                original_event_id: eid(0x56),
                new_event_id: eid(0x96),
                occurred_at_micros: OCCURRED_AT_MICROS + 85,
                cert_validity: cert_window(),
                step_up: None,
            },
        )
        .err(),
        Some(DomainError::ActorKeyUnavailable)
    );
    let wrong_approver = SoftwareEd25519ActorSigner::new(
        ActorId::from_bytes([0x99; UUID_LEN]),
        Zeroizing::new([0x77; 32]),
    );
    assert_eq!(
        g.resign_after_reject(
            &mut s,
            &dev,
            &mut ent,
            t(12),
            &ResignInput {
                original_event_id: eid(0x56),
                new_event_id: eid(0x96),
                occurred_at_micros: OCCURRED_AT_MICROS + 86,
                cert_validity: cert_window(),
                step_up: Some(StepUpApproval {
                    approver_signer: &wrong_approver,
                }),
            },
        )
        .err(),
        Some(DomainError::ActorKeyUnavailable)
    );
    g.resign_after_reject(
        &mut s,
        &dev,
        &mut ent,
        t(13),
        &ResignInput {
            original_event_id: eid(0x56),
            new_event_id: eid(0x96),
            occurred_at_micros: OCCURRED_AT_MICROS + 90,
            cert_validity: cert_window(),
            step_up: Some(StepUpApproval {
                approver_signer: &app,
            }),
        },
    )
    .unwrap();

    // Verify step-up signature on resigned envelope E96.
    let raw_96 = stored_envelope_cbor(&tmp, 0x96);
    let CborValue::Map(entries_96) = decode_deterministic(&raw_96).unwrap() else {
        panic!("expected CBOR map");
    };
    assert_eq!(
        envelope_field_bytes(&entries_96, KEY_APPROVER_ACTOR_ID),
        app.actor_id().as_bytes()
    );
    let occ_96 = entries_96
        .iter()
        .find_map(|(k, v)| match v {
            CborValue::Uint(u) if *k == KEY_OCCURRED_AT => Some(*u),
            _ => None,
        })
        .unwrap();
    let pre_96 = device_preimage(
        &dev.device_id(),
        &eid(0x96),
        &envelope_prev_hash(&tmp, 0x96),
        i64::try_from(occ_96).unwrap(),
        envelope_field_bytes(&entries_96, atago_core::constants::KEY_PAYLOAD),
    );
    let approver_sig: [u8; 64] = envelope_field_bytes(&entries_96, KEY_SIG_APPROVER_ED25519)
        .try_into()
        .unwrap();
    atago_core::signature::verify_ed25519(
        &app.public_key_bytes(),
        &approve_preimage(&pre_96),
        &approver_sig,
    )
    .unwrap();

    // Reopen with different actor -> ActorKeyUnavailable on resigning E5 (still NeedsRecovery).
    g.reopen(&mut s, approver_signer(), mldsa_signer(), t(14))
        .unwrap();
    assert_eq!(
        g.resign_after_reject(
            &mut s,
            &dev,
            &mut ent,
            t(15),
            &ResignInput {
                original_event_id: eid(0x55),
                new_event_id: eid(0x95),
                occurred_at_micros: OCCURRED_AT_MICROS + 95,
                cert_validity: cert_window(),
                step_up: None,
            },
        )
        .err(),
        Some(DomainError::ActorKeyUnavailable)
    );
}

#[test]
fn anti_rollback_pending_noop_idempotency_and_multi_round_recovery() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("anti_rollback_multi");
    let dev = device_signer();
    let mut g = GuardedDb::open(
        &tmp.0,
        &mut s,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

    rec_sale_at(&mut g, &mut s, 1, 0x61, OCCURRED_AT_MICROS + 10).unwrap();
    rec_sale_at(&mut g, &mut s, 2, 0x62, OCCURRED_AT_MICROS + 20).unwrap();
    rec_sale_at(&mut g, &mut s, 3, 0x63, OCCURRED_AT_MICROS + 30).unwrap();
    let h1 = envelope_head(&tmp, 0x61);
    let h3 = envelope_head(&tmp, 0x63);

    // 1. Partial sync with PENDING only never triggers rebase.
    let pending_report = g
        .reconcile_sync_status(
            &mut s,
            t(4),
            &SyncStatusReply {
                horizon: DeviceHorizon {
                    device_head_hash: h1,
                    last_accepted_occurred_at: Some(OCCURRED_AT_MICROS + 10),
                },
                statuses: vec![
                    SyncStatusEntry {
                        event_id: eid(0x61),
                        status: SyncEventStatus::Acked,
                    },
                    SyncStatusEntry {
                        event_id: eid(0x62),
                        status: SyncEventStatus::Pending,
                    },
                ],
                server_now_micros: OCCURRED_AT_MICROS + 100,
            },
        )
        .unwrap();
    assert!(!pending_report.chain_rebased);
    assert_eq!(
        stored_head(&tmp).as_deref(),
        Some(hex(h3.as_bytes()).as_str())
    );

    // 2. Rollback attack: horizon before already-Acked E1 or unknown bogus hash must fail atomically.
    assert_eq!(
        g.reconcile_sync_status(
            &mut s,
            t(5),
            &SyncStatusReply {
                horizon: DeviceHorizon {
                    device_head_hash: Hash32::from_bytes(GENESIS_DEVICE_HEAD),
                    last_accepted_occurred_at: None,
                },
                statuses: vec![SyncStatusEntry {
                    event_id: eid(0x62),
                    status: SyncEventStatus::Rejected(RejectCode::Unbalanced),
                }],
                server_now_micros: OCCURRED_AT_MICROS + 100,
            },
        )
        .err(),
        Some(DomainError::LocalChainRecoveryMismatch)
    );
    // Tx rolled back: E2 stays Pending, device_head stays H3.
    assert_eq!(
        g.outbox_entry(&eid(0x62)).unwrap().unwrap().status,
        OutboxStatus::Pending
    );
    assert_eq!(
        stored_head(&tmp).as_deref(),
        Some(hex(h3.as_bytes()).as_str())
    );

    assert_eq!(
        g.reconcile_sync_status(
            &mut s,
            t(6),
            &SyncStatusReply {
                horizon: DeviceHorizon {
                    device_head_hash: Hash32::from_bytes([0xAB; 32]),
                    last_accepted_occurred_at: Some(OCCURRED_AT_MICROS + 10),
                },
                statuses: vec![SyncStatusEntry {
                    event_id: eid(0x62),
                    status: SyncEventStatus::Rejected(RejectCode::Unbalanced),
                }],
                server_now_micros: OCCURRED_AT_MICROS + 100,
            },
        )
        .err(),
        Some(DomainError::LocalChainRecoveryMismatch)
    );

    // 3. Round 1 legitimate reconcile & idempotent repeat.
    let round1 = SyncStatusReply {
        horizon: DeviceHorizon {
            device_head_hash: h1,
            last_accepted_occurred_at: Some(OCCURRED_AT_MICROS + 10),
        },
        statuses: vec![SyncStatusEntry {
            event_id: eid(0x62),
            status: SyncEventStatus::Rejected(RejectCode::Unbalanced),
        }],
        server_now_micros: OCCURRED_AT_MICROS + 100,
    };
    assert!(
        g.reconcile_sync_status(&mut s, t(7), &round1)
            .unwrap()
            .chain_rebased
    );
    let repeat = g.reconcile_sync_status(&mut s, t(8), &round1).unwrap();
    assert!(!repeat.chain_rebased);
    assert_eq!(repeat.acked_count, 0);
    assert_eq!(repeat.rejected_count, 0);

    // 4. Resign E3 -> E3', record E4 & E5, then Round 2 reject on E4 cleanly skips dead [E2, E3].
    let mut ent = TestEntropy(22);
    g.resign_after_reject(
        &mut s,
        &dev,
        &mut ent,
        t(9),
        &ResignInput {
            original_event_id: eid(0x63),
            new_event_id: eid(0x83),
            occurred_at_micros: OCCURRED_AT_MICROS + 40,
            cert_validity: cert_window(),
            step_up: None,
        },
    )
    .unwrap();
    let h3_new = envelope_head(&tmp, 0x83);

    rec_sale_at(&mut g, &mut s, 10, 0x64, OCCURRED_AT_MICROS + 50).unwrap();
    rec_sale_at(&mut g, &mut s, 11, 0x65, OCCURRED_AT_MICROS + 60).unwrap();

    let round2 = g
        .reconcile_sync_status(
            &mut s,
            t(12),
            &SyncStatusReply {
                horizon: DeviceHorizon {
                    device_head_hash: h3_new,
                    last_accepted_occurred_at: Some(OCCURRED_AT_MICROS + 40),
                },
                statuses: vec![
                    SyncStatusEntry {
                        event_id: eid(0x83),
                        status: SyncEventStatus::Acked,
                    },
                    SyncStatusEntry {
                        event_id: eid(0x64),
                        status: SyncEventStatus::Rejected(RejectCode::Unbalanced),
                    },
                ],
                server_now_micros: OCCURRED_AT_MICROS + 100,
            },
        )
        .unwrap();
    assert!(round2.chain_rebased);
    assert_eq!(round2.marked_needs_recovery_count, 1);
    assert_eq!(
        stored_head(&tmp).as_deref(),
        Some(hex(h3_new.as_bytes()).as_str())
    );
    assert_eq!(
        g.outbox_entry(&eid(0x65)).unwrap().unwrap().status,
        OutboxStatus::NeedsRecovery
    );
}
