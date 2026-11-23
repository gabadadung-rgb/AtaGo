//! Irisan 4E-3: signed recording, actor key zeroization, device_id validation, step-up approval,
//! and end-to-end Scenario 15 (SAD 4.1–4.9, 6, section 9).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{
    ED25519_SEED_LEN, ED25519_SIG_LEN, KEY_ACTOR_ID, KEY_APPROVER_ACTOR_ID, KEY_DEVICE_ID,
    KEY_DEVICE_PREV_HASH, KEY_EVENT_ID, KEY_OCCURRED_AT, KEY_PAYLOAD, KEY_SIG_ACTOR_ED25519,
    KEY_SIG_APPROVER_ED25519, KEY_SIG_ED25519, KEY_SIG_MLDSA65, MLDSA65_SIG_LEN, UUID_LEN,
};
use atago_core::device_head::next_device_head;
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::preimage::{approve_preimage, device_preimage};
use atago_core::signature::verify_ed25519;
use atago_core::signer::{
    ActorSignerPort, DeviceSignerPort, SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner,
};
use atago_core::vault_unlock::VaultSession;
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::record::{SignedRecordInput, StepUpApproval};
use common::{
    actor_signer, approver_signer, count_rows, device_signer, fixture, hex, raw_execute,
    sale_body_cbor, stored_envelope_cbor, stored_head, t, MemStore, TempDb, OCCURRED_AT_MICROS,
    TIMEOUT_MICROS,
};
use zeroize::Zeroizing;

fn rec_sale(
    g: &mut GuardedDb<SoftwareEd25519ActorSigner>,
    s: &mut VaultSession<MemStore>,
    now: MonotonicMicros,
    event_byte: u8,
) -> Result<(), DomainError> {
    let actor = actor_signer();
    let body = sale_body_cbor(&actor.actor_id(), 25_000);
    let input = SignedRecordInput {
        event_id: EventId::from_bytes([event_byte; UUID_LEN]),
        schema: 1,
        event_type: "sale",
        body_cbor: &body,
        occurred_at_micros: OCCURRED_AT_MICROS,
        step_up: None,
    };
    g.record(s, &device_signer(), now, &input)
}

fn assert_nothing_written(db: &TempDb) {
    assert_eq!(count_rows(db, "local_events"), "0");
    assert_eq!(count_rows(db, "sync_outbox"), "0");
}

fn find_bytes<'a>(entries: &'a [(&'a str, CborValue<'a>)], key: &str) -> &'a [u8] {
    entries
        .iter()
        .find_map(|(k, v)| match v {
            CborValue::Bytes(b) if *k == key => Some(*b),
            _ => None,
        })
        .unwrap()
}

fn find_uint(entries: &[(&str, CborValue<'_>)], key: &str) -> u64 {
    entries
        .iter()
        .find_map(|(k, v)| match v {
            CborValue::Uint(u) if *k == key => Some(*u),
            _ => None,
        })
        .unwrap()
}

// 1. Locked session cannot open GuardedDb; actor signer is dropped.
#[test]
fn open_fails_when_session_is_locked() {
    let fx = fixture().unwrap();
    let mut s = fx.new_session().unwrap();
    let tmp = TempDb::new("neverunlocked");
    let dev = device_signer();
    let result = GuardedDb::open(&tmp.0, &mut s, dev.device_id(), actor_signer(), t(0));
    assert_eq!(result.err(), Some(DomainError::VaultLocked));
}

// 2. Genesis event records deterministic CBOR envelope with valid device + actor Ed25519 signatures.
#[test]
fn genesis_event_signs_and_verifies_full_envelope() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("genesis");
    let dev = device_signer();
    let act = actor_signer();
    let mut g = GuardedDb::open(&tmp.0, &mut s, dev.device_id(), actor_signer(), t(0)).unwrap();

    rec_sale(&mut g, &mut s, t(1), 0x11).unwrap();

    assert_eq!(count_rows(&tmp, "local_events"), "1");
    assert_eq!(count_rows(&tmp, "sync_outbox"), "1");

    let raw_cbor = stored_envelope_cbor(&tmp, 0x11);
    let CborValue::Map(entries) = decode_deterministic(&raw_cbor).unwrap() else {
        panic!("envelope must be deterministic CBOR map");
    };
    assert_eq!(find_bytes(&entries, KEY_EVENT_ID), &[0x11; UUID_LEN]);
    assert_eq!(
        find_bytes(&entries, KEY_DEVICE_ID),
        dev.device_id().as_bytes()
    );
    assert_eq!(find_bytes(&entries, KEY_DEVICE_PREV_HASH), &[0u8; 32]);
    assert_eq!(
        find_uint(&entries, KEY_OCCURRED_AT),
        u64::try_from(OCCURRED_AT_MICROS).unwrap()
    );
    assert_eq!(
        find_bytes(&entries, KEY_SIG_MLDSA65),
        &[0u8; MLDSA65_SIG_LEN]
    );

    let payload = find_bytes(&entries, KEY_PAYLOAD);
    let expected_preimage = device_preimage(
        &dev.device_id(),
        &EventId::from_bytes([0x11; UUID_LEN]),
        &Hash32::ZERO,
        OCCURRED_AT_MICROS,
        payload,
    );
    let dev_sig: [u8; ED25519_SIG_LEN] = find_bytes(&entries, KEY_SIG_ED25519).try_into().unwrap();
    let act_sig: [u8; ED25519_SIG_LEN] = find_bytes(&entries, KEY_SIG_ACTOR_ED25519)
        .try_into()
        .unwrap();
    verify_ed25519(&dev.public_key_bytes(), &expected_preimage, &dev_sig).unwrap();
    verify_ed25519(&act.public_key_bytes(), &expected_preimage, &act_sig).unwrap();

    let expected_head = hex(next_device_head(&expected_preimage).unwrap().as_bytes());
    assert_eq!(stored_head(&tmp).as_deref(), Some(expected_head.as_str()));
}

// 3. Second event automatically chains on the stored head.
#[test]
fn second_event_chains_on_stored_device_head() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("chain");
    let dev = device_signer();
    let mut g = GuardedDb::open(&tmp.0, &mut s, dev.device_id(), actor_signer(), t(0)).unwrap();

    rec_sale(&mut g, &mut s, t(1), 0x11).unwrap();
    let head_after_first = stored_head(&tmp).unwrap();
    rec_sale(&mut g, &mut s, t(2), 0x12).unwrap();

    assert_eq!(count_rows(&tmp, "local_events"), "2");
    let raw_second = stored_envelope_cbor(&tmp, 0x12);
    let CborValue::Map(entries) = decode_deterministic(&raw_second).unwrap() else {
        panic!("expected map");
    };
    assert_eq!(
        hex(find_bytes(&entries, KEY_DEVICE_PREV_HASH)),
        head_after_first
    );
}

// 4. Step-up event signs approver signature with ATAGO_APPROVE_V1: prefix and distinct approver.
#[test]
fn step_up_event_records_verifiable_approver_signature() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("stepup");
    let dev = device_signer();
    let approver = approver_signer();
    let mut g = GuardedDb::open(&tmp.0, &mut s, dev.device_id(), actor_signer(), t(0)).unwrap();

    let body = sale_body_cbor(&actor_signer().actor_id(), 500_000);
    let input = SignedRecordInput {
        event_id: EventId::from_bytes([0x21; UUID_LEN]),
        schema: 1,
        event_type: "void_sale",
        body_cbor: &body,
        occurred_at_micros: OCCURRED_AT_MICROS,
        step_up: Some(StepUpApproval {
            approver_signer: &approver,
        }),
    };
    g.record(&mut s, &dev, t(1), &input).unwrap();

    let raw = stored_envelope_cbor(&tmp, 0x21);
    let CborValue::Map(entries) = decode_deterministic(&raw).unwrap() else {
        panic!("expected map");
    };
    assert_eq!(
        find_bytes(&entries, KEY_APPROVER_ACTOR_ID),
        approver.actor_id().as_bytes()
    );
    let preimage = device_preimage(
        &dev.device_id(),
        &EventId::from_bytes([0x21; UUID_LEN]),
        &Hash32::ZERO,
        OCCURRED_AT_MICROS,
        find_bytes(&entries, KEY_PAYLOAD),
    );
    let app_msg = approve_preimage(&preimage);
    let app_sig: [u8; ED25519_SIG_LEN] = find_bytes(&entries, KEY_SIG_APPROVER_ED25519)
        .try_into()
        .unwrap();
    verify_ed25519(&approver.public_key_bytes(), &app_msg, &app_sig).unwrap();
}

// 5. Same actor and approver is rejected (SAD 4.8).
#[test]
fn same_actor_and_approver_is_rejected() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("sameapprover");
    let dev = device_signer();
    let same = actor_signer();
    let mut g = GuardedDb::open(&tmp.0, &mut s, dev.device_id(), actor_signer(), t(0)).unwrap();

    let body = sale_body_cbor(&same.actor_id(), 500_000);
    let input = SignedRecordInput {
        event_id: EventId::from_bytes([0x22; UUID_LEN]),
        schema: 1,
        event_type: "void_sale",
        body_cbor: &body,
        occurred_at_micros: OCCURRED_AT_MICROS,
        step_up: Some(StepUpApproval {
            approver_signer: &same,
        }),
    };
    let err = g.record(&mut s, &dev, t(1), &input).unwrap_err();
    assert_eq!(err, DomainError::SameActorAndApprover);
    assert_nothing_written(&tmp);
}

// 6. Device ID mismatch is refused at open and at record.
#[test]
fn device_id_mismatch_is_refused() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("devmismatch");
    let dev = device_signer();
    let mut g = GuardedDb::open(&tmp.0, &mut s, dev.device_id(), actor_signer(), t(0)).unwrap();

    let wrong_dev = SoftwareEd25519DeviceSigner::new(
        DeviceId::from_bytes([0x99; UUID_LEN]),
        Zeroizing::new([0x55; ED25519_SEED_LEN]),
    );
    let body = sale_body_cbor(&actor_signer().actor_id(), 10_000);
    let input = SignedRecordInput {
        event_id: EventId::from_bytes([0x31; UUID_LEN]),
        schema: 1,
        event_type: "sale",
        body_cbor: &body,
        occurred_at_micros: OCCURRED_AT_MICROS,
        step_up: None,
    };
    assert_eq!(
        g.record(&mut s, &wrong_dev, t(1), &input),
        Err(DomainError::LocalDeviceIdMismatch)
    );
    assert_nothing_written(&tmp);

    drop(g);
    let reopen_wrong = GuardedDb::open(
        &tmp.0,
        &mut s,
        DeviceId::from_bytes([0x99; UUID_LEN]),
        actor_signer(),
        t(2),
    );
    assert_eq!(reopen_wrong.err(), Some(DomainError::LocalDeviceIdMismatch));
}

// 7. Body actor_id mismatch and forbidden keys are rejected.
#[test]
fn body_actor_mismatch_and_forbidden_keys_are_rejected() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("badbody");
    let dev = device_signer();
    let mut g = GuardedDb::open(&tmp.0, &mut s, dev.device_id(), actor_signer(), t(0)).unwrap();

    let other_actor_body = sale_body_cbor(&ActorId::from_bytes([0x88; UUID_LEN]), 10_000);
    let bad_actor = SignedRecordInput {
        event_id: EventId::from_bytes([0x41; UUID_LEN]),
        schema: 1,
        event_type: "sale",
        body_cbor: &other_actor_body,
        occurred_at_micros: OCCURRED_AT_MICROS,
        step_up: None,
    };
    assert_eq!(
        g.record(&mut s, &dev, t(1), &bad_actor),
        Err(DomainError::ActorKeyUnavailable)
    );

    let forbidden_body = encode(&CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(&[0x30; UUID_LEN])),
        ("sig_fake", CborValue::Bytes(&[0u8; 4])),
    ]))
    .unwrap();
    let bad_key = SignedRecordInput {
        event_id: EventId::from_bytes([0x42; UUID_LEN]),
        schema: 1,
        event_type: "sale",
        body_cbor: &forbidden_body,
        occurred_at_micros: OCCURRED_AT_MICROS,
        step_up: None,
    };
    assert_eq!(
        g.record(&mut s, &dev, t(2), &bad_key),
        Err(DomainError::MalformedCbor)
    );
    assert_nothing_written(&tmp);
}

// 8. Negative timestamp is rejected.
#[test]
fn negative_timestamp_is_rejected() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("negtime");
    let dev = device_signer();
    let mut g = GuardedDb::open(&tmp.0, &mut s, dev.device_id(), actor_signer(), t(0)).unwrap();

    let body = sale_body_cbor(&actor_signer().actor_id(), 10_000);
    let input = SignedRecordInput {
        event_id: EventId::from_bytes([0x51; UUID_LEN]),
        schema: 1,
        event_type: "sale",
        body_cbor: &body,
        occurred_at_micros: -1,
        step_up: None,
    };
    assert_eq!(
        g.record(&mut s, &dev, t(1), &input),
        Err(DomainError::InvalidTimestamp)
    );
    assert_nothing_written(&tmp);
}

// 9. Damaged stored head fails closed with DatabaseCorrupt.
#[test]
fn damaged_stored_head_fails_closed() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("badhead");
    let dev = device_signer();
    let mut g = GuardedDb::open(&tmp.0, &mut s, dev.device_id(), actor_signer(), t(0)).unwrap();

    for value in [
        "AB".repeat(32),
        "ab".repeat(31),
        "zz".repeat(32),
        String::new(),
    ] {
        raw_execute(
            &tmp,
            &format!(
                "INSERT OR REPLACE INTO local_meta(key, value) VALUES ('device_head', '{value}')"
            ),
        );
        assert_eq!(
            rec_sale(&mut g, &mut s, t(1), 0x11),
            Err(DomainError::DatabaseCorrupt)
        );
        assert_nothing_written(&tmp);
    }
}

// 10. Scenario 15 (SAD section 9): idle 5 minutes drops DB connection AND wipes actor key from RAM
// until PIN is entered again and reopen binds a fresh actor key.
#[test]
fn scenario_15_idle_limit_drops_db_and_actor_key_until_pin_reentry() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("scenario15");
    let dev = device_signer();
    let mut g = GuardedDb::open(&tmp.0, &mut s, dev.device_id(), actor_signer(), t(0)).unwrap();
    assert!(g.is_open());
    assert!(g.has_actor_key());

    // One microsecond before idle limit still works.
    rec_sale(&mut g, &mut s, t(TIMEOUT_MICROS - 1), 0x11).unwrap();
    assert_eq!(count_rows(&tmp, "local_events"), "1");

    // Reaching idle limit closes SQLCipher AND purges actor key.
    let at_limit = t(2 * TIMEOUT_MICROS - 1);
    assert_eq!(
        rec_sale(&mut g, &mut s, at_limit, 0x12),
        Err(DomainError::VaultLocked)
    );
    assert!(!g.is_open());
    assert!(!g.has_actor_key());
    assert_eq!(count_rows(&tmp, "local_events"), "1");

    // Reopen without PIN entry fails; after PIN entry + reopen, recording resumes.
    let later = t(2 * TIMEOUT_MICROS + 10);
    assert_eq!(
        g.reopen(&mut s, actor_signer(), later),
        Err(DomainError::VaultLocked)
    );
    fx.unlock(&mut s, later).unwrap();
    g.reopen(&mut s, actor_signer(), later).unwrap();
    assert!(g.is_open());
    assert!(g.has_actor_key());

    rec_sale(&mut g, &mut s, t(2 * TIMEOUT_MICROS + 11), 0x12).unwrap();
    assert_eq!(count_rows(&tmp, "local_events"), "2");
}

// 11. Shift change immediately purges both SQLCipher connection and actor key.
#[test]
fn shift_change_purges_connection_and_actor_key() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("shift");
    let dev = device_signer();
    let mut g = GuardedDb::open(&tmp.0, &mut s, dev.device_id(), actor_signer(), t(0)).unwrap();

    g.lock_on_shift_change(&mut s);

    assert!(!g.is_open());
    assert!(!g.has_actor_key());
    assert_eq!(
        rec_sale(&mut g, &mut s, t(1), 0x11),
        Err(DomainError::VaultLocked)
    );
    assert_nothing_written(&tmp);
}

// 12. sync_lock purges both SQLCipher connection and actor key upon expiry.
#[test]
fn sync_lock_purges_connection_and_actor_key() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("synclock");
    let dev = device_signer();
    let mut g = GuardedDb::open(&tmp.0, &mut s, dev.device_id(), actor_signer(), t(0)).unwrap();

    assert_eq!(
        g.sync_lock(&mut s, t(TIMEOUT_MICROS - 1)),
        LockState::Unlocked
    );
    assert!(g.is_open());
    assert!(g.has_actor_key());

    assert_eq!(
        g.sync_lock(&mut s, t(2 * TIMEOUT_MICROS)),
        LockState::Locked
    );
    assert!(!g.is_open());
    assert!(!g.has_actor_key());
}

// 13. Atomicity: outbox primary-key collision rolls back event insert and device_head.
#[test]
fn failed_outbox_insert_rolls_back_event_and_head() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("atomic");
    let dev = device_signer();
    let mut g = GuardedDb::open(&tmp.0, &mut s, dev.device_id(), actor_signer(), t(0)).unwrap();

    rec_sale(&mut g, &mut s, t(1), 0x11).unwrap();
    let head_before = stored_head(&tmp);
    let clash = "12".repeat(UUID_LEN);
    raw_execute(
        &tmp,
        &format!(
            "INSERT INTO sync_outbox(event_id, status, retry_count) VALUES (X'{clash}', 0, 0)"
        ),
    );

    assert_eq!(
        rec_sale(&mut g, &mut s, t(2), 0x12),
        Err(DomainError::DatabaseFailed)
    );
    assert_eq!(count_rows(&tmp, "local_events"), "1");
    assert_eq!(stored_head(&tmp), head_before);
}
