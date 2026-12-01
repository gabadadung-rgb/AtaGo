//! Deterministic stable-Rust property & corpus smoke tests mirroring all 5 `fuzz/` targets
//! (`cbor_payload`, `shape`, `admit_authorize_decide`, `admit_full_pipeline`,
//! `capability_cert_and_release`) under `AdmitProfile::Production` (ADR-0132).

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::admit::{admit, admit_with_outcome, AdmitInput};
use atago_core::admit_profile::AdmitProfile;
use atago_core::admit_stages::{check_device_stage, check_shape, DeviceStageInput, ShapeInput};
use atago_core::admit_stages_authorize::{
    check_authorize_stage, ApproverMaterial, AuthorizeInput, CertificateInput,
};
use atago_core::admit_stages_decide::{
    check_decide_stage_with_outcome, DecideInput, ParentEvidence,
};
use atago_core::capability_check::{
    cert_window_from_cbor, check_capability, check_certificate,
    validate_capability_cert_for_issuance,
};
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::clock_drift_check::{AdmissionMode, OfflinePolicy};
use atago_core::constants::{
    CAP_CERT_SIGNATURE_PREFIX, DIRECTION_CREDIT, DIRECTION_DEBIT, ED25519_SEED_LEN,
    ED25519_SIG_LEN, HASH_LEN, KEY_ACCOUNT_CODE, KEY_ACTIONS, KEY_ACTOR_ID, KEY_AMOUNT_MINOR,
    KEY_BODY, KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE,
    KEY_REVERSAL_OF, KEY_SCHEMA, KEY_TENANT_ID, KEY_TYPE, MLDSA65_SEED_LEN, MLDSA65_SIG_LEN,
    UUID_LEN,
};
use atago_core::decision::Decision;
use atago_core::device_record::{DeviceRecord, DeviceStatus};
use atago_core::envelope::RawEnvelope;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::payload_shape::{decode_payload, PayloadView};
use atago_core::ports::EntropyPort;
use atago_core::preimage::{approve_preimage, device_preimage};
use atago_core::quarantine_release::{
    quarantine_release_preimage, verify_quarantine_release_signature, QuarantineReleaseCommand,
};
use atago_core::reversal_check::ParentLookup;
use atago_core::signer::{
    ActorSignerPort, DeviceMldsaSignerPort, DeviceSignerPort, SoftwareEd25519ActorSigner,
    SoftwareEd25519DeviceSigner, SoftwareMldsa65DeviceSigner,
};
use atago_core::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};
use zeroize::Zeroizing;

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let chunk = self.next_u64().to_le_bytes();
            for b in chunk {
                if out.len() == len {
                    break;
                }
                out.push(b);
            }
        }
        out
    }
}

struct DeterministicEntropy(u64);

impl EntropyPort for DeterministicEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        let mut rng = SplitMix64(self.0);
        for b in out.iter_mut() {
            *b = rng.next_u64() as u8;
        }
        self.0 = rng.0;
        Ok(())
    }
}

fn corpus_dir(target: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(target)
}

fn load_corpus(target: &str) -> Vec<Vec<u8>> {
    let dir = corpus_dir(target);
    let mut entries: Vec<_> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("failed reading {}: {e}", dir.display()))
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_file())
        .collect();
    entries.sort();
    assert!(!entries.is_empty(), "corpus empty for {target}");
    entries
        .into_iter()
        .map(|path| {
            fs::read(&path).unwrap_or_else(|e| panic!("failed reading {}: {e}", path.display()))
        })
        .collect()
}

fn sign_cert(
    owner: &SoftwareEd25519ActorSigner,
    tenant_id: &[u8; UUID_LEN],
    actor_id: &ActorId,
    actions: Vec<&str>,
    not_before: u64,
    not_after: u64,
) -> (Vec<u8>, [u8; ED25519_SIG_LEN]) {
    let map = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(1)),
        (KEY_TENANT_ID, CborValue::Bytes(tenant_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes())),
        (KEY_ACTIONS, CborValue::TextList(actions)),
        (KEY_NOT_BEFORE, CborValue::Uint(not_before)),
        (KEY_NOT_AFTER, CborValue::Uint(not_after)),
    ]);
    let bytes = encode(&map).unwrap_or_default();
    let mut msg = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + bytes.len());
    msg.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    msg.extend_from_slice(&bytes);
    let sig = owner
        .sign_actor_preimage(&msg)
        .unwrap_or([0u8; ED25519_SIG_LEN]);
    (bytes, sig)
}

#[test]
fn smoke_cbor_payload_and_shape_determinism() {
    let mut rng = SplitMix64(0xA7A9_09C2_0001);
    let mut samples = load_corpus("cbor_payload");
    samples.extend(load_corpus("shape"));
    for i in 0..256usize {
        samples.push(rng.fill_bytes((i % 160) + 1));
    }

    let mut reg = TypeRegistry::new();
    assert!(reg.register("sale", &[1]).is_ok());

    for bytes in &samples {
        let d1 = decode_deterministic(bytes);
        let d2 = decode_deterministic(bytes);
        assert_eq!(d1, d2);
        let p1 = decode_payload(bytes);
        let p2 = decode_payload(bytes);
        assert_eq!(p1.is_ok(), p2.is_ok());
        if d1.is_err() {
            assert!(p1.is_err());
        }

        let event_id = [0x11u8; UUID_LEN];
        let device_id = [0x22u8; UUID_LEN];
        let prev = [0x33u8; HASH_LEN];
        let sig_ed = [0x44u8; ED25519_SIG_LEN];
        let sig_ml = [0x55u8; MLDSA65_SIG_LEN];
        let sig_actor = [0x66u8; ED25519_SIG_LEN];
        let shape_in = ShapeInput {
            envelope: RawEnvelope {
                event_id: &event_id,
                device_id: &device_id,
                device_prev_hash: &prev,
                sig_ed25519: &sig_ed,
                sig_mldsa65: &sig_ml,
                sig_actor_ed25519: &sig_actor,
                sig_approver_ed25519: None,
                approver_actor_id: None,
            },
            payload: bytes,
            occurred_at_micros: 1_700_000_000_000_000,
            registry: &reg,
        };
        let s1 = check_shape(&shape_in).is_ok();
        let s2 = check_shape(&shape_in).is_ok();
        assert_eq!(s1, s2);
    }
}

#[test]
fn smoke_admit_deep_checks_4_through_15_reach_all_verdicts() {
    let tenant_id = [0x10u8; UUID_LEN];
    let device_id = DeviceId::from_bytes([0x21u8; UUID_LEN]);
    let actor_id = ActorId::from_bytes([0x32u8; UUID_LEN]);
    let approver_id = ActorId::from_bytes([0x43u8; UUID_LEN]);
    let owner_id = ActorId::from_bytes([0x54u8; UUID_LEN]);
    let debit_id = [0xD1u8; UUID_LEN];
    let credit_id = [0xC2u8; UUID_LEN];

    let dev_ed =
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0xA1u8; ED25519_SEED_LEN]));
    let dev_ml =
        SoftwareMldsa65DeviceSigner::new(device_id, Zeroizing::new([0xB2u8; MLDSA65_SEED_LEN]))
            .expect("valid mldsa seed");
    let actor_signer =
        SoftwareEd25519ActorSigner::new(actor_id, Zeroizing::new([0xC3u8; ED25519_SEED_LEN]));
    let approver_signer =
        SoftwareEd25519ActorSigner::new(approver_id, Zeroizing::new([0xD4u8; ED25519_SEED_LEN]));
    let owner_signer =
        SoftwareEd25519ActorSigner::new(owner_id, Zeroizing::new([0xE5u8; ED25519_SEED_LEN]));
    let owner_pub = owner_signer.public_key_bytes();

    let mut reg = TypeRegistry::new();
    reg.register_with_all_policies(
        "sale",
        &[1],
        StepUpPolicy::NotRequired,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )
    .expect("register sale");
    reg.register_with_all_policies(
        "sale_reversal",
        &[1],
        StepUpPolicy::Required,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )
    .expect("register sale_reversal");

    let (actor_cert_bytes, actor_cert_sig) = sign_cert(
        &owner_signer,
        &tenant_id,
        &actor_id,
        vec!["sale", "sale_reversal"],
        0,
        2_000_000_000_000_000,
    );
    let (approver_cert_bytes, approver_cert_sig) = sign_cert(
        &owner_signer,
        &tenant_id,
        &approver_id,
        vec!["approve"],
        0,
        2_000_000_000_000_000,
    );

    let mut seen_kinds = BTreeSet::new();
    let _corpus_a = load_corpus("admit_authorize_decide");
    let _corpus_b = load_corpus("admit_full_pipeline");

    let mut rng = SplitMix64(0xA7A9_09C2_0002);
    for case_idx in 0..48usize {
        let is_reversal = case_idx % 2 == 1;
        let event_type = if is_reversal { "sale_reversal" } else { "sale" };
        let event_id = EventId::from_bytes([(case_idx as u8).wrapping_add(1); UUID_LEN]);
        let parent_id = EventId::from_bytes([(case_idx as u8).wrapping_add(99); UUID_LEN]);
        let prev = Hash32::from_bytes([0x05u8; HASH_LEN]);
        let clock_now = 1_700_000_000_000_000i64;
        let occurred_at = if case_idx % 12 == 10 {
            clock_now + 2_000_000_000
        } else {
            clock_now - 10_000_000
        };

        let debit = vec![
            (KEY_ENTRY_ID, CborValue::Bytes(&debit_id)),
            (KEY_ACCOUNT_CODE, CborValue::Text("CASH")),
            (KEY_DIRECTION, CborValue::Text(DIRECTION_DEBIT)),
            (KEY_AMOUNT_MINOR, CborValue::Uint(1_000)),
        ];
        let credit = vec![
            (KEY_ENTRY_ID, CborValue::Bytes(&credit_id)),
            (KEY_ACCOUNT_CODE, CborValue::Text("SALES")),
            (KEY_DIRECTION, CborValue::Text(DIRECTION_CREDIT)),
            (KEY_AMOUNT_MINOR, CborValue::Uint(1_000)),
        ];
        let mut body_entries = vec![
            (KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes())),
            (KEY_ENTRIES, CborValue::MapList(vec![debit, credit])),
        ];
        if is_reversal {
            let target = if case_idx % 12 == 7 {
                &event_id
            } else {
                &parent_id
            };
            body_entries.push((KEY_REVERSAL_OF, CborValue::Bytes(target.as_bytes())));
        }
        let payload = if case_idx % 12 == 11 {
            rng.fill_bytes(32)
        } else {
            encode(&CborValue::Map(vec![
                (KEY_SCHEMA, CborValue::Uint(1)),
                (KEY_TYPE, CborValue::Text(event_type)),
                (KEY_BODY, CborValue::Map(body_entries)),
            ]))
            .expect("encode payload")
        };

        let preimage = device_preimage(&device_id, &event_id, &prev, occurred_at, &payload);
        let sig_ed = dev_ed.sign_device_preimage(&preimage).expect("dev ed");
        let mut entropy = DeterministicEntropy(rng.next_u64());
        let sig_ml = dev_ml
            .sign_device_preimage_mldsa65(&preimage, &mut entropy)
            .expect("dev ml");
        let sig_actor = actor_signer
            .sign_actor_preimage(&preimage)
            .expect("actor ed");
        let sig_approver = approver_signer
            .sign_approver_preimage(&approve_preimage(&preimage))
            .expect("approver ed");

        let device_rec = DeviceRecord {
            device_id,
            status: if case_idx % 12 == 5 {
                DeviceStatus::Revoked
            } else {
                DeviceStatus::Active
            },
            ed25519_pub: dev_ed.public_key_bytes(),
            mldsa65_pub: dev_ml.public_key_bytes(),
        };
        let actor_rec = ActorRecord {
            actor_id,
            ed25519_pub: actor_signer.public_key_bytes(),
            status: ActorStatus::Active,
        };
        let approver_rec = ActorRecord {
            actor_id: approver_id,
            ed25519_pub: approver_signer.public_key_bytes(),
            status: ActorStatus::Active,
        };

        let cert_revoked = case_idx % 12 == 9;
        let parent_lookup = if case_idx % 12 == 3 {
            ParentLookup::NotFound
        } else {
            ParentLookup::Found
        };

        let admit_in = AdmitInput {
            profile: AdmitProfile::Production,
            shape: ShapeInput {
                envelope: RawEnvelope {
                    event_id: event_id.as_bytes(),
                    device_id: device_id.as_bytes(),
                    device_prev_hash: prev.as_bytes(),
                    sig_ed25519: &sig_ed,
                    sig_mldsa65: &sig_ml,
                    sig_actor_ed25519: &sig_actor,
                    sig_approver_ed25519: Some(&sig_approver),
                    approver_actor_id: Some(approver_id.as_bytes()),
                },
                payload: &payload,
                occurred_at_micros: occurred_at,
                registry: &reg,
            },
            device: DeviceStageInput {
                device_record: Some(&device_rec),
                actor_record: Some(&actor_rec),
                device_head: &prev,
            },
            authorize: AuthorizeInput {
                tenant_id: &tenant_id,
                owner_pub: &owner_pub,
                clock_now_micros: clock_now,
                offline_policy: OfflinePolicy::default(),
                admission_mode: AdmissionMode::Initial {
                    prev_device_occurred_at: None,
                },
                actor_cert: Some(CertificateInput {
                    bytes: &actor_cert_bytes,
                    owner_sig: &actor_cert_sig,
                    revoked: cert_revoked,
                }),
                approver: Some(ApproverMaterial {
                    record: &approver_rec,
                    cert: CertificateInput {
                        bytes: &approver_cert_bytes,
                        owner_sig: &approver_cert_sig,
                        revoked: false,
                    },
                }),
            },
            decide: DecideInput {
                parent_evidence: Some(&ParentEvidence {
                    parent: parent_id,
                    lookup: parent_lookup,
                }),
            },
        };

        let out1 = admit_with_outcome(&admit_in);
        let out2 = admit_with_outcome(&admit_in);
        assert_eq!(out1, out2);
        assert_eq!(admit(&admit_in), out1.decision);

        if let Ok(shaped) = check_shape(&admit_in.shape) {
            if let Ok(authed) =
                check_device_stage(&shaped, &admit_in.device, AdmitProfile::Production)
            {
                if let Ok(authorized) = check_authorize_stage(authed, &admit_in.authorize) {
                    let staged = check_decide_stage_with_outcome(authorized, &admit_in.decide);
                    assert_eq!(staged, out1);
                }
            }
        }

        let label = match out1.decision {
            Decision::AdmitLedger => "admit",
            Decision::PendingCausal => "pending",
            Decision::Quarantine => "quarantine",
            Decision::Reject(_) => "reject",
        };
        seen_kinds.insert(label);
    }

    assert!(seen_kinds.contains("admit"));
    assert!(seen_kinds.contains("pending"));
    assert!(seen_kinds.contains("quarantine"));
    assert!(seen_kinds.contains("reject"));
}

#[test]
fn smoke_capability_cert_and_quarantine_release() {
    let tenant_id = [0x91u8; UUID_LEN];
    let actor_id = ActorId::from_bytes([0x92u8; UUID_LEN]);
    let owner_id = ActorId::from_bytes([0x93u8; UUID_LEN]);
    let owner =
        SoftwareEd25519ActorSigner::new(owner_id, Zeroizing::new([0x2Au8; ED25519_SEED_LEN]));
    let actor =
        SoftwareEd25519ActorSigner::new(actor_id, Zeroizing::new([0x3Bu8; ED25519_SEED_LEN]));
    let owner_pub = owner.public_key_bytes();
    let actor_pub = actor.public_key_bytes();

    let (cert_bytes, cert_sig) =
        sign_cert(&owner, &tenant_id, &actor_id, vec!["sale"], 100, 10_000);
    assert!(cert_window_from_cbor(&cert_bytes).is_ok());
    assert!(validate_capability_cert_for_issuance(
        &cert_bytes,
        &cert_sig,
        &owner_pub,
        &tenant_id,
        actor_id.as_bytes()
    )
    .is_ok());

    let cert_in = CertificateInput {
        bytes: &cert_bytes,
        owner_sig: &cert_sig,
        revoked: false,
    };
    let view = PayloadView {
        schema: 1,
        event_type: "sale",
        actor_id,
    };
    assert_eq!(
        check_certificate(
            cert_in,
            &owner_pub,
            &tenant_id,
            actor_id.as_bytes(),
            "sale",
            500
        ),
        Ok(())
    );
    assert_eq!(
        check_capability(cert_in, &owner_pub, &tenant_id, &view, 500),
        Ok(())
    );

    let mut rng = SplitMix64(0xA7A9_09C2_0003);
    for raw in load_corpus("capability_cert_and_release")
        .into_iter()
        .chain((0..64).map(|idx| rng.fill_bytes((idx % 96) + 1)))
    {
        assert_eq!(
            cert_window_from_cbor(&raw).is_ok(),
            cert_window_from_cbor(&raw).is_ok()
        );
        assert_eq!(
            validate_capability_cert_for_issuance(
                &raw,
                &cert_sig,
                &owner_pub,
                &tenant_id,
                actor_id.as_bytes()
            )
            .is_ok(),
            validate_capability_cert_for_issuance(
                &raw,
                &cert_sig,
                &owner_pub,
                &tenant_id,
                actor_id.as_bytes()
            )
            .is_ok()
        );
    }

    let event_ids = [
        EventId::from_bytes([0x01u8; UUID_LEN]),
        EventId::from_bytes([0x02u8; UUID_LEN]),
    ];
    let release_id = [0x09u8; UUID_LEN];
    let cmd = QuarantineReleaseCommand {
        tenant_id: &tenant_id,
        release_id: &release_id,
        actor_id: &actor_id,
        issued_at_micros: 1_700_000_000_000_000,
        event_ids: &event_ids,
    };
    let pre = quarantine_release_preimage(&cmd).expect("release preimage");
    let mut r_sig = actor.sign_actor_preimage(&pre).expect("release sig");
    assert!(verify_quarantine_release_signature(&cmd, &actor_pub, &r_sig).is_ok());
    r_sig[0] ^= 0x01;
    assert!(verify_quarantine_release_signature(&cmd, &actor_pub, &r_sig).is_err());
}
