//! Irisan 4E-3 / 4E-3b: signed recording (Ed25519 + hedged ML-DSA-65), key zeroization,
//! device_id validation, step-up approval, admit() Production verification, and Scenario 15.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::admit::{admit, AdmitInput};
use atago_core::admit_profile::AdmitProfile;
use atago_core::admit_stages::{DeviceStageInput, ShapeInput};
use atago_core::admit_stages_authorize::{AuthorizeInput, CertificateInput};
use atago_core::admit_stages_decide::DecideInput;
use atago_core::capability_check::cert_window_from_cbor;
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::clock_drift_check::{AdmissionMode, CertValidityWindow, OfflinePolicy};
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, ED25519_SEED_LEN, ED25519_SIG_LEN,
    KEY_ACTIONS, KEY_ACTOR_ID, KEY_APPROVER_ACTOR_ID, KEY_DEVICE_ID, KEY_DEVICE_PREV_HASH,
    KEY_EVENT_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_OCCURRED_AT, KEY_PAYLOAD, KEY_SCHEMA,
    KEY_SIG_ACTOR_ED25519, KEY_SIG_APPROVER_ED25519, KEY_SIG_ED25519, KEY_SIG_MLDSA65,
    KEY_TENANT_ID, MAX_CLOCK_DRIFT_MICROS, MLDSA65_SEED_LEN, MLDSA65_SIG_LEN, UUID_LEN,
};
use atago_core::decision::{Decision, RejectCode};
use atago_core::device_head::next_device_head;
use atago_core::device_record::{DeviceRecord, DeviceStatus};
use atago_core::envelope::RawEnvelope;
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::mldsa_signature::verify_mldsa65;
use atago_core::preimage::{approve_preimage, device_preimage};
use atago_core::signature::verify_ed25519;
use atago_core::signer::{
    ActorSignerPort, DeviceMldsaSignerPort, DeviceSignerPort, SoftwareEd25519ActorSigner,
    SoftwareEd25519DeviceSigner, SoftwareMldsa65DeviceSigner,
};
use atago_core::type_registry::TypeRegistry;
use atago_core::vault_unlock::VaultSession;
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::record::{SignedRecordInput, StepUpApproval};
use common::{
    actor_signer, approver_signer, count_rows, device_signer, fixture, hex, mldsa_signer,
    raw_execute, sale_body_cbor, stored_envelope_cbor, stored_head, stored_mldsa_blob, t,
    FailingEntropy, MemStore, TempDb, TestEntropy, OCCURRED_AT_MICROS, TENANT_BYTE, TIMEOUT_MICROS,
};
use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
use zeroize::Zeroizing;

fn test_cert_window() -> CertValidityWindow {
    CertValidityWindow::new(0, OCCURRED_AT_MICROS + 365 * 24 * 60 * 60 * 1_000_000).unwrap()
}

fn rec_sale<M: DeviceMldsaSignerPort>(
    g: &mut GuardedDb<SoftwareEd25519ActorSigner, M>,
    s: &mut VaultSession<MemStore>,
    now: MonotonicMicros,
    event_byte: u8,
) -> Result<i64, DomainError> {
    let actor = actor_signer();
    let body = sale_body_cbor(&actor.actor_id(), 25_000);
    let input = SignedRecordInput {
        event_id: EventId::from_bytes([event_byte; UUID_LEN]),
        schema: 1,
        event_type: "sale",
        body_cbor: &body,
        occurred_at_micros: OCCURRED_AT_MICROS,
        cert_validity: test_cert_window(),
        step_up: None,
    };
    let mut ent = TestEntropy(event_byte);
    g.record(s, &device_signer(), &mut ent, now, &input)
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

// 1. Locked session cannot open GuardedDb; actor and ML-DSA signers are dropped.
#[test]
fn open_fails_when_session_is_locked() {
    let fx = fixture().unwrap();
    let mut s = fx.new_session().unwrap();
    let tmp = TempDb::new("neverunlocked");
    let dev = device_signer();
    let result = GuardedDb::open(
        &tmp.0,
        &mut s,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    );
    assert_eq!(result.err(), Some(DomainError::VaultLocked));
}

// 2. Genesis event records deterministic CBOR envelope with valid Ed25519 + ML-DSA-65 signatures.
#[test]
fn genesis_event_signs_and_verifies_full_envelope() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("genesis");
    let dev = device_signer();
    let mldsa = mldsa_signer();
    let act = actor_signer();
    let mut g = GuardedDb::open(
        &tmp.0,
        &mut s,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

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

    let mldsa_sig: [u8; MLDSA65_SIG_LEN] =
        find_bytes(&entries, KEY_SIG_MLDSA65).try_into().unwrap();
    assert_ne!(mldsa_sig, [0u8; MLDSA65_SIG_LEN]);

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
    verify_mldsa65(&mldsa.public_key_bytes(), &expected_preimage, &mldsa_sig).unwrap();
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
    let mut g = GuardedDb::open(
        &tmp.0,
        &mut s,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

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
    let mldsa = mldsa_signer();
    let approver = approver_signer();
    let mut g = GuardedDb::open(
        &tmp.0,
        &mut s,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

    let body = sale_body_cbor(&actor_signer().actor_id(), 500_000);
    let input = SignedRecordInput {
        event_id: EventId::from_bytes([0x21; UUID_LEN]),
        schema: 1,
        event_type: "void_sale",
        body_cbor: &body,
        occurred_at_micros: OCCURRED_AT_MICROS,
        cert_validity: test_cert_window(),
        step_up: Some(StepUpApproval {
            approver_signer: &approver,
        }),
    };
    let mut ent = TestEntropy(44);
    g.record(&mut s, &dev, &mut ent, t(1), &input).unwrap();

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
    let mldsa_sig: [u8; MLDSA65_SIG_LEN] =
        find_bytes(&entries, KEY_SIG_MLDSA65).try_into().unwrap();
    verify_ed25519(&approver.public_key_bytes(), &app_msg, &app_sig).unwrap();
    verify_mldsa65(&mldsa.public_key_bytes(), &preimage, &mldsa_sig).unwrap();
}

// 5. Same actor and approver is rejected (SAD 4.8).
#[test]
fn same_actor_and_approver_is_rejected() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("sameapprover");
    let dev = device_signer();
    let same = actor_signer();
    let mut g = GuardedDb::open(
        &tmp.0,
        &mut s,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

    let body = sale_body_cbor(&same.actor_id(), 500_000);
    let input = SignedRecordInput {
        event_id: EventId::from_bytes([0x22; UUID_LEN]),
        schema: 1,
        event_type: "void_sale",
        body_cbor: &body,
        occurred_at_micros: OCCURRED_AT_MICROS,
        cert_validity: test_cert_window(),
        step_up: Some(StepUpApproval {
            approver_signer: &same,
        }),
    };
    let mut ent = TestEntropy(11);
    let err = g.record(&mut s, &dev, &mut ent, t(1), &input).unwrap_err();
    assert_eq!(err, DomainError::SameActorAndApprover);
    assert_nothing_written(&tmp);
}

// 6. Device ID mismatch is refused at open (Ed25519 & ML-DSA) and at record.
#[test]
fn device_id_mismatch_is_refused() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("devmismatch");
    let dev = device_signer();

    let wrong_mldsa = SoftwareMldsa65DeviceSigner::new(
        DeviceId::from_bytes([0x99; UUID_LEN]),
        Zeroizing::new([0x82; MLDSA65_SEED_LEN]),
    )
    .unwrap();
    let open_wrong_mldsa = GuardedDb::open(
        &tmp.0,
        &mut s,
        dev.device_id(),
        actor_signer(),
        wrong_mldsa,
        t(0),
    );
    assert_eq!(
        open_wrong_mldsa.err(),
        Some(DomainError::LocalDeviceIdMismatch)
    );

    let mut g = GuardedDb::open(
        &tmp.0,
        &mut s,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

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
        cert_validity: test_cert_window(),
        step_up: None,
    };
    let mut ent = TestEntropy(7);
    assert_eq!(
        g.record(&mut s, &wrong_dev, &mut ent, t(1), &input),
        Err(DomainError::LocalDeviceIdMismatch)
    );
    assert_nothing_written(&tmp);

    drop(g);
    let wrong_mldsa_match_open = SoftwareMldsa65DeviceSigner::new(
        DeviceId::from_bytes([0x99; UUID_LEN]),
        Zeroizing::new([0x83; MLDSA65_SEED_LEN]),
    )
    .unwrap();
    let reopen_wrong = GuardedDb::open(
        &tmp.0,
        &mut s,
        DeviceId::from_bytes([0x99; UUID_LEN]),
        actor_signer(),
        wrong_mldsa_match_open,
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
    let mut g = GuardedDb::open(
        &tmp.0,
        &mut s,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

    let other_actor_body = sale_body_cbor(&ActorId::from_bytes([0x88; UUID_LEN]), 10_000);
    let bad_actor = SignedRecordInput {
        event_id: EventId::from_bytes([0x41; UUID_LEN]),
        schema: 1,
        event_type: "sale",
        body_cbor: &other_actor_body,
        occurred_at_micros: OCCURRED_AT_MICROS,
        cert_validity: test_cert_window(),
        step_up: None,
    };
    let mut ent = TestEntropy(19);
    assert_eq!(
        g.record(&mut s, &dev, &mut ent, t(1), &bad_actor),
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
        cert_validity: test_cert_window(),
        step_up: None,
    };
    assert_eq!(
        g.record(&mut s, &dev, &mut ent, t(2), &bad_key),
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
    let mut g = GuardedDb::open(
        &tmp.0,
        &mut s,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

    let body = sale_body_cbor(&actor_signer().actor_id(), 10_000);
    let input = SignedRecordInput {
        event_id: EventId::from_bytes([0x51; UUID_LEN]),
        schema: 1,
        event_type: "sale",
        body_cbor: &body,
        occurred_at_micros: -1,
        cert_validity: test_cert_window(),
        step_up: None,
    };
    let mut ent = TestEntropy(29);
    assert_eq!(
        g.record(&mut s, &dev, &mut ent, t(1), &input),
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
    let mut g = GuardedDb::open(
        &tmp.0,
        &mut s,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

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

// 10. Scenario 15 (SAD section 9): idle 5 minutes drops DB connection AND wipes actor + ML-DSA
// keys from RAM until PIN is entered again and reopen restores keys.
#[test]
fn scenario_15_idle_limit_drops_db_and_actor_key_until_pin_reentry() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("scenario15");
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
    assert!(g.is_open());
    assert!(g.has_actor_key());
    assert!(g.has_mldsa_key());

    // One microsecond before idle limit still works.
    rec_sale(&mut g, &mut s, t(TIMEOUT_MICROS - 1), 0x11).unwrap();
    assert_eq!(count_rows(&tmp, "local_events"), "1");

    // Reaching idle limit closes SQLCipher AND purges actor + ML-DSA keys.
    let at_limit = t(2 * TIMEOUT_MICROS - 1);
    assert_eq!(
        rec_sale(&mut g, &mut s, at_limit, 0x12),
        Err(DomainError::VaultLocked)
    );
    assert!(!g.is_open());
    assert!(!g.has_actor_key());
    assert!(!g.has_mldsa_key());
    assert_eq!(count_rows(&tmp, "local_events"), "1");

    // Reopen without PIN entry fails; after PIN entry + reopen, recording resumes.
    let later = t(2 * TIMEOUT_MICROS + 10);
    assert_eq!(
        g.reopen(&mut s, actor_signer(), mldsa_signer(), later),
        Err(DomainError::VaultLocked)
    );
    fx.unlock(&mut s, later).unwrap();
    g.reopen(&mut s, actor_signer(), mldsa_signer(), later)
        .unwrap();
    assert!(g.is_open());
    assert!(g.has_actor_key());
    assert!(g.has_mldsa_key());

    rec_sale(&mut g, &mut s, t(2 * TIMEOUT_MICROS + 11), 0x12).unwrap();
    assert_eq!(count_rows(&tmp, "local_events"), "2");
}

// 11. Shift change immediately purges SQLCipher connection, actor key, and ML-DSA key.
#[test]
fn shift_change_purges_connection_and_actor_key() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("shift");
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

    g.lock_on_shift_change(&mut s);

    assert!(!g.is_open());
    assert!(!g.has_actor_key());
    assert!(!g.has_mldsa_key());
    assert_eq!(
        rec_sale(&mut g, &mut s, t(1), 0x11),
        Err(DomainError::VaultLocked)
    );
    assert_nothing_written(&tmp);
}

// 12. sync_lock purges SQLCipher connection, actor key, and ML-DSA key upon expiry.
#[test]
fn sync_lock_purges_connection_and_actor_key() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("synclock");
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

    assert_eq!(
        g.sync_lock(&mut s, t(TIMEOUT_MICROS - 1)),
        LockState::Unlocked
    );
    assert!(g.is_open());
    assert!(g.has_actor_key());
    assert!(g.has_mldsa_key());

    assert_eq!(
        g.sync_lock(&mut s, t(2 * TIMEOUT_MICROS)),
        LockState::Locked
    );
    assert!(!g.is_open());
    assert!(!g.has_actor_key());
    assert!(!g.has_mldsa_key());
}

// 13. Atomicity: outbox primary-key collision rolls back event insert and device_head.
#[test]
fn failed_outbox_insert_rolls_back_event_and_head() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("atomic");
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

// 14. End-to-end: envelopes produced with DEK-wrapped ML-DSA-65 pass admit() under Production,
// and bit-flips or zero ML-DSA-65 signatures are rejected with BadDeviceSig.
#[test]
fn end_to_end_envelope_passes_admit_production_and_rejects_bad_mldsa() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("e2eadmit");
    let dev = device_signer();
    let act = actor_signer();
    let mut provision_ent = TestEntropy(17);
    let mut g = GuardedDb::open_with_dek_mldsa(
        &tmp.0,
        &mut s,
        dev.device_id(),
        actor_signer(),
        &mut provision_ent,
        t(0),
    )
    .unwrap();
    let mldsa_pub = g.mldsa_public_key().unwrap();

    rec_sale(&mut g, &mut s, t(1), 0x11).unwrap();
    rec_sale(&mut g, &mut s, t(2), 0x12).unwrap();

    let tenant_id = [TENANT_BYTE; UUID_LEN];
    let owner_signing = EdSigningKey::from_bytes(&[0x91; ED25519_SEED_LEN]);
    let owner_pub = owner_signing.verifying_key().to_bytes();
    let cert_bytes = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_ACTOR_ID, CborValue::Bytes(act.actor_id().as_bytes())),
        (KEY_TENANT_ID, CborValue::Bytes(&tenant_id)),
        (KEY_ACTIONS, CborValue::TextList(vec!["sale"])),
        (KEY_NOT_BEFORE, CborValue::Uint(0)),
        (
            KEY_NOT_AFTER,
            CborValue::Uint(u64::try_from(OCCURRED_AT_MICROS + 60_000_000).unwrap()),
        ),
    ]))
    .unwrap();
    let mut cert_msg = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cert_bytes.len());
    cert_msg.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    cert_msg.extend_from_slice(&cert_bytes);
    let cert_sig = owner_signing.sign(&cert_msg).to_bytes();

    let mut registry = TypeRegistry::new();
    registry.register("sale", &[1]).unwrap();
    let device_rec = DeviceRecord {
        device_id: dev.device_id(),
        status: DeviceStatus::Active,
        ed25519_pub: dev.public_key_bytes(),
        mldsa65_pub: mldsa_pub,
    };
    let actor_rec = ActorRecord {
        actor_id: act.actor_id(),
        ed25519_pub: act.public_key_bytes(),
        status: ActorStatus::Active,
    };

    let raw1 = stored_envelope_cbor(&tmp, 0x11);
    let CborValue::Map(e1) = decode_deterministic(&raw1).unwrap() else {
        panic!("expected map");
    };
    let payload1 = find_bytes(&e1, KEY_PAYLOAD);
    let preimage1 = device_preimage(
        &dev.device_id(),
        &EventId::from_bytes([0x11; UUID_LEN]),
        &Hash32::ZERO,
        OCCURRED_AT_MICROS,
        payload1,
    );
    let head1 = next_device_head(&preimage1).unwrap();

    let raw2 = stored_envelope_cbor(&tmp, 0x12);
    let CborValue::Map(e2) = decode_deterministic(&raw2).unwrap() else {
        panic!("expected map");
    };

    for (entries, head) in [(&e1, &Hash32::ZERO), (&e2, &head1)] {
        let input = AdmitInput {
            profile: AdmitProfile::Production,
            shape: ShapeInput {
                envelope: RawEnvelope {
                    event_id: find_bytes(entries, KEY_EVENT_ID),
                    device_id: find_bytes(entries, KEY_DEVICE_ID),
                    device_prev_hash: find_bytes(entries, KEY_DEVICE_PREV_HASH),
                    sig_ed25519: find_bytes(entries, KEY_SIG_ED25519),
                    sig_mldsa65: find_bytes(entries, KEY_SIG_MLDSA65),
                    sig_actor_ed25519: find_bytes(entries, KEY_SIG_ACTOR_ED25519),
                    sig_approver_ed25519: None,
                    approver_actor_id: None,
                },
                payload: find_bytes(entries, KEY_PAYLOAD),
                occurred_at_micros: i64::try_from(find_uint(entries, KEY_OCCURRED_AT)).unwrap(),
                registry: &registry,
            },
            device: DeviceStageInput {
                device_record: Some(&device_rec),
                actor_record: Some(&actor_rec),
                device_head: head,
            },
            authorize: AuthorizeInput {
                tenant_id: &tenant_id,
                owner_pub: &owner_pub,
                clock_now_micros: OCCURRED_AT_MICROS,
                offline_policy: OfflinePolicy::default(),
                admission_mode: AdmissionMode::Initial {
                    prev_device_occurred_at: None,
                },
                actor_cert: Some(CertificateInput {
                    bytes: &cert_bytes,
                    owner_sig: &cert_sig,
                    revoked: false,
                }),
                approver: None,
            },
            decide: DecideInput {
                parent_evidence: None,
            },
        };
        assert_eq!(admit(&input), Decision::AdmitLedger);
    }

    // Tampered ML-DSA signature (1-bit flip) -> BadDeviceSig.
    let mut flipped_mldsa = find_bytes(&e1, KEY_SIG_MLDSA65).to_vec();
    flipped_mldsa[0] ^= 0x01;
    let tampered_input = AdmitInput {
        profile: AdmitProfile::Production,
        shape: ShapeInput {
            envelope: RawEnvelope {
                event_id: find_bytes(&e1, KEY_EVENT_ID),
                device_id: find_bytes(&e1, KEY_DEVICE_ID),
                device_prev_hash: find_bytes(&e1, KEY_DEVICE_PREV_HASH),
                sig_ed25519: find_bytes(&e1, KEY_SIG_ED25519),
                sig_mldsa65: &flipped_mldsa,
                sig_actor_ed25519: find_bytes(&e1, KEY_SIG_ACTOR_ED25519),
                sig_approver_ed25519: None,
                approver_actor_id: None,
            },
            payload: find_bytes(&e1, KEY_PAYLOAD),
            occurred_at_micros: i64::try_from(find_uint(&e1, KEY_OCCURRED_AT)).unwrap(),
            registry: &registry,
        },
        device: DeviceStageInput {
            device_record: Some(&device_rec),
            actor_record: Some(&actor_rec),
            device_head: &Hash32::ZERO,
        },
        authorize: AuthorizeInput {
            tenant_id: &tenant_id,
            owner_pub: &owner_pub,
            clock_now_micros: OCCURRED_AT_MICROS,
            offline_policy: OfflinePolicy::default(),
            admission_mode: AdmissionMode::Initial {
                prev_device_occurred_at: None,
            },
            actor_cert: Some(CertificateInput {
                bytes: &cert_bytes,
                owner_sig: &cert_sig,
                revoked: false,
            }),
            approver: None,
        },
        decide: DecideInput {
            parent_evidence: None,
        },
    };
    assert_eq!(
        admit(&tampered_input),
        Decision::Reject(RejectCode::BadDeviceSig)
    );

    // All-zero ML-DSA signature -> BadDeviceSig under Production.
    let zero_mldsa = [0u8; MLDSA65_SIG_LEN];
    let mut zero_input = tampered_input;
    zero_input.shape.envelope.sig_mldsa65 = &zero_mldsa;
    assert_eq!(
        admit(&zero_input),
        Decision::Reject(RejectCode::BadDeviceSig)
    );
}

// 15. DEK-wrapped ML-DSA seed survives idle lock + reopen, and missing blob fails closed.
#[test]
fn dek_wrapped_mldsa_survives_idle_lock_and_fails_closed_if_blob_missing() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("dekpersist");
    let dev = device_signer();
    let mut ent = TestEntropy(73);
    let mut g = GuardedDb::open_with_dek_mldsa(
        &tmp.0,
        &mut s,
        dev.device_id(),
        actor_signer(),
        &mut ent,
        t(0),
    )
    .unwrap();
    let pub_initial = g.mldsa_public_key().unwrap();
    assert!(stored_mldsa_blob(&tmp).is_some());

    rec_sale(&mut g, &mut s, t(1), 0x11).unwrap();

    // Expire idle lock.
    let expired = t(TIMEOUT_MICROS + 10);
    assert_eq!(g.sync_lock(&mut s, expired), LockState::Locked);
    assert!(!g.is_open());
    assert!(!g.has_actor_key());
    assert!(!g.has_mldsa_key());

    // Unlock and reopen via DEK-wrapped seed; public key must remain identical.
    fx.unlock(&mut s, expired).unwrap();
    g.reopen_with_dek_mldsa(&mut s, actor_signer(), expired)
        .unwrap();
    assert_eq!(g.mldsa_public_key(), Some(pub_initial));

    let occurred2 = rec_sale(&mut g, &mut s, t(TIMEOUT_MICROS + 11), 0x12).unwrap();
    assert_eq!(occurred2, OCCURRED_AT_MICROS + 1);
    let raw2 = stored_envelope_cbor(&tmp, 0x12);
    let CborValue::Map(e2) = decode_deterministic(&raw2).unwrap() else {
        panic!("expected map");
    };
    let head1 = next_device_head(&device_preimage(
        &dev.device_id(),
        &EventId::from_bytes([0x11; UUID_LEN]),
        &Hash32::ZERO,
        OCCURRED_AT_MICROS,
        find_bytes(
            match &decode_deterministic(&stored_envelope_cbor(&tmp, 0x11)).unwrap() {
                CborValue::Map(e1) => e1,
                _ => panic!("expected map"),
            },
            KEY_PAYLOAD,
        ),
    ))
    .unwrap();
    let preimage2 = device_preimage(
        &dev.device_id(),
        &EventId::from_bytes([0x12; UUID_LEN]),
        &head1,
        occurred2,
        find_bytes(&e2, KEY_PAYLOAD),
    );
    let mldsa_sig2: [u8; MLDSA65_SIG_LEN] = find_bytes(&e2, KEY_SIG_MLDSA65).try_into().unwrap();
    verify_mldsa65(&pub_initial, &preimage2, &mldsa_sig2).unwrap();

    // If persisted blob is deleted, reopen_with_dek_mldsa must fail closed (never rotate silently).
    g.lock_on_shift_change(&mut s);
    raw_execute(
        &tmp,
        "DELETE FROM local_meta WHERE key = 'mldsa65_seed_blob'",
    );
    let later = t(TIMEOUT_MICROS + 20);
    fx.unlock(&mut s, later).unwrap();
    let err = g
        .reopen_with_dek_mldsa(&mut s, actor_signer(), later)
        .unwrap_err();
    assert_eq!(err, DomainError::DeviceMldsaKeyUnavailable);
    assert!(!g.is_open());
    assert!(!g.has_actor_key());
    assert!(!g.has_mldsa_key());
}

// 16. Failing EntropyPort during ML-DSA signing rolls back atomically.
#[test]
fn entropy_failure_during_mldsa_signing_rolls_back_atomically() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("entropyfail");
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

    let body = sale_body_cbor(&actor_signer().actor_id(), 25_000);
    let input = SignedRecordInput {
        event_id: EventId::from_bytes([0x61; UUID_LEN]),
        schema: 1,
        event_type: "sale",
        body_cbor: &body,
        occurred_at_micros: OCCURRED_AT_MICROS,
        cert_validity: test_cert_window(),
        step_up: None,
    };
    let mut failing = FailingEntropy;
    assert_eq!(
        g.record(&mut s, &dev, &mut failing, t(1), &input),
        Err(DomainError::EntropyUnavailable)
    );
    assert_nothing_written(&tmp);
    assert_eq!(stored_head(&tmp), None);
}

// 17. Local clock guard rejects events outside the capability certificate window atomically.
#[test]
fn local_clock_guard_enforces_certificate_window_bounds() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("certwin");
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

    let win = CertValidityWindow::new(OCCURRED_AT_MICROS, OCCURRED_AT_MICROS + 10_000).unwrap();
    let body = sale_body_cbor(&actor_signer().actor_id(), 15_000);
    let mut ent = TestEntropy(77);

    let too_early = SignedRecordInput {
        event_id: EventId::from_bytes([0xA1; UUID_LEN]),
        schema: 1,
        event_type: "sale",
        body_cbor: &body,
        occurred_at_micros: OCCURRED_AT_MICROS - 1,
        cert_validity: win,
        step_up: None,
    };
    assert_eq!(
        g.record(&mut s, &dev, &mut ent, t(1), &too_early),
        Err(DomainError::OutsideCertificateWindow)
    );
    assert_nothing_written(&tmp);
    assert_eq!(g.last_local_occurred_at().unwrap(), None);

    let too_late = SignedRecordInput {
        event_id: EventId::from_bytes([0xA2; UUID_LEN]),
        schema: 1,
        event_type: "sale",
        body_cbor: &body,
        occurred_at_micros: OCCURRED_AT_MICROS + 10_001,
        cert_validity: win,
        step_up: None,
    };
    assert_eq!(
        g.record(&mut s, &dev, &mut ent, t(2), &too_late),
        Err(DomainError::OutsideCertificateWindow)
    );
    assert_nothing_written(&tmp);

    let at_end = SignedRecordInput {
        event_id: EventId::from_bytes([0xA3; UUID_LEN]),
        schema: 1,
        event_type: "sale",
        body_cbor: &body,
        occurred_at_micros: OCCURRED_AT_MICROS + 10_000,
        cert_validity: win,
        step_up: None,
    };
    assert_eq!(
        g.record(&mut s, &dev, &mut ent, t(3), &at_end).unwrap(),
        OCCURRED_AT_MICROS + 10_000
    );
    let hlc_over = SignedRecordInput {
        event_id: EventId::from_bytes([0xA4; UUID_LEN]),
        schema: 1,
        event_type: "sale",
        body_cbor: &body,
        occurred_at_micros: OCCURRED_AT_MICROS + 10_000,
        cert_validity: win,
        step_up: None,
    };
    assert_eq!(
        g.record(&mut s, &dev, &mut ent, t(4), &hlc_over),
        Err(DomainError::OutsideCertificateWindow)
    );
    assert_eq!(count_rows(&tmp, "local_events"), "1");
    assert_eq!(
        g.last_local_occurred_at().unwrap(),
        Some(OCCURRED_AT_MICROS + 10_000)
    );
}

// 18. HLC advances monotonically for <=15m clock rollback and holds writes for >15m rollback.
#[test]
fn local_clock_hlc_handles_rollback_within_15m_and_blocks_over_15m() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("hlcguard");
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

    let t1 = rec_sale(&mut g, &mut s, t(1), 0xB1).unwrap();
    assert_eq!(t1, OCCURRED_AT_MICROS);
    assert_eq!(g.last_local_occurred_at().unwrap(), Some(t1));

    let drift_i64 = i64::try_from(MAX_CLOCK_DRIFT_MICROS).unwrap();
    let body = sale_body_cbor(&actor_signer().actor_id(), 30_000);
    let mut ent = TestEntropy(88);
    let rollback_15m = SignedRecordInput {
        event_id: EventId::from_bytes([0xB2; UUID_LEN]),
        schema: 1,
        event_type: "sale",
        body_cbor: &body,
        occurred_at_micros: t1 - drift_i64,
        cert_validity: test_cert_window(),
        step_up: None,
    };
    let t2 = g
        .record(&mut s, &dev, &mut ent, t(2), &rollback_15m)
        .unwrap();
    assert_eq!(t2, t1 + 1);
    assert_eq!(g.last_local_occurred_at().unwrap(), Some(t2));
    let raw2 = stored_envelope_cbor(&tmp, 0xB2);
    let CborValue::Map(e2) = decode_deterministic(&raw2).unwrap() else {
        panic!("expected map");
    };
    assert_eq!(find_uint(&e2, KEY_OCCURRED_AT), u64::try_from(t2).unwrap());

    let head_before = stored_head(&tmp);
    let too_far_back = SignedRecordInput {
        event_id: EventId::from_bytes([0xB3; UUID_LEN]),
        schema: 1,
        event_type: "sale",
        body_cbor: &body,
        occurred_at_micros: t2 - drift_i64 - 1,
        cert_validity: test_cert_window(),
        step_up: None,
    };
    let err = g
        .record(&mut s, &dev, &mut ent, t(3), &too_far_back)
        .unwrap_err();
    assert_eq!(err, DomainError::LocalClockSkewTooLarge);
    let msg = err.to_string();
    assert!(msg.contains("15 menit") && msg.contains("cocokkan"));
    assert_eq!(count_rows(&tmp, "local_events"), "2");
    assert_eq!(count_rows(&tmp, "sync_outbox"), "2");
    assert_eq!(stored_head(&tmp), head_before);
    assert_eq!(g.last_local_occurred_at().unwrap(), Some(t2));
}

// 19. Corrupt or negative last_local_occurred_at in local_meta fails closed.
#[test]
fn damaged_last_local_occurred_at_fails_closed() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("badhlc");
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

    for bad in ["not-an-integer", "-1"] {
        raw_execute(
            &tmp,
            &format!(
                "INSERT OR REPLACE INTO local_meta(key, value) VALUES ('last_local_occurred_at', '{bad}')"
            ),
        );
        assert_eq!(
            g.last_local_occurred_at(),
            Err(DomainError::DatabaseCorrupt)
        );
        assert_eq!(
            rec_sale(&mut g, &mut s, t(1), 0xC1),
            Err(DomainError::DatabaseCorrupt)
        );
        assert_nothing_written(&tmp);
    }
}

// 20. Certificate CBOR parser feeds GuardedDb::record window accurately.
#[test]
fn cert_window_from_cbor_drives_guarded_record() {
    let fx = fixture().unwrap();
    let mut s = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("cborcertwin");
    let dev = device_signer();
    let act = actor_signer();
    let mut g = GuardedDb::open(
        &tmp.0,
        &mut s,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

    let tenant_id = [TENANT_BYTE; UUID_LEN];
    let cert_bytes = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_ACTOR_ID, CborValue::Bytes(act.actor_id().as_bytes())),
        (KEY_TENANT_ID, CborValue::Bytes(&tenant_id)),
        (KEY_ACTIONS, CborValue::TextList(vec!["sale"])),
        (
            KEY_NOT_BEFORE,
            CborValue::Uint(u64::try_from(OCCURRED_AT_MICROS).unwrap()),
        ),
        (
            KEY_NOT_AFTER,
            CborValue::Uint(u64::try_from(OCCURRED_AT_MICROS + 5_000).unwrap()),
        ),
    ]))
    .unwrap();
    let win = cert_window_from_cbor(&cert_bytes).unwrap();
    let body = sale_body_cbor(&act.actor_id(), 10_000);
    let mut ent = TestEntropy(99);
    let inside = SignedRecordInput {
        event_id: EventId::from_bytes([0xD1; UUID_LEN]),
        schema: 1,
        event_type: "sale",
        body_cbor: &body,
        occurred_at_micros: OCCURRED_AT_MICROS + 5_000,
        cert_validity: win,
        step_up: None,
    };
    assert_eq!(
        g.record(&mut s, &dev, &mut ent, t(1), &inside).unwrap(),
        OCCURRED_AT_MICROS + 5_000
    );
}
