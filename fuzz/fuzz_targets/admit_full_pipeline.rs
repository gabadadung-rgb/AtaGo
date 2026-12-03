#![no_main]
//! Target D: full `admit_with_outcome()` and `admit()` pipeline under both unstructured raw
//! slicing (mode 0) and signed-envelope mutation (mode 1) (ADR-0132).

use std::sync::OnceLock;

use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::admit::{admit, admit_with_outcome, AdmitInput};
use atago_core::admit_profile::AdmitProfile;
use atago_core::admit_stages::{DeviceStageInput, ShapeInput};
use atago_core::admit_stages_authorize::{AuthorizeInput, CertificateInput};
use atago_core::admit_stages_decide::{DecideInput, ParentEvidence};
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::{AdmissionMode, OfflinePolicy};
use atago_core::constants::{
    CAP_CERT_SIGNATURE_PREFIX, DIRECTION_CREDIT, DIRECTION_DEBIT, ED25519_PUBKEY_LEN,
    ED25519_SEED_LEN, ED25519_SIG_LEN, HASH_LEN, KEY_ACCOUNT_CODE, KEY_ACTIONS, KEY_ACTOR_ID,
    KEY_AMOUNT_MINOR, KEY_BODY, KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_NOT_AFTER,
    KEY_NOT_BEFORE, KEY_SCHEMA, KEY_TENANT_ID, KEY_TYPE, MLDSA65_SEED_LEN, MLDSA65_SIG_LEN,
    UUID_LEN,
};
use atago_core::device_record::{DeviceRecord, DeviceStatus};
use atago_core::envelope::RawEnvelope;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::ports::EntropyPort;
use atago_core::preimage::device_preimage;
use atago_core::reversal_check::ParentLookup;
use atago_core::signer::{
    ActorSignerPort, DeviceMldsaSignerPort, DeviceSignerPort, SoftwareEd25519ActorSigner,
    SoftwareEd25519DeviceSigner, SoftwareMldsa65DeviceSigner,
};
use atago_core::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};
use libfuzzer_sys::fuzz_target;
use zeroize::Zeroizing;

struct DeterministicEntropy(u64);

impl EntropyPort for DeterministicEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        for chunk in out.chunks_mut(8) {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            for (dst, src) in chunk.iter_mut().zip(z.to_le_bytes().iter()) {
                *dst = *src;
            }
        }
        Ok(())
    }
}

struct Keys {
    tenant_id: [u8; UUID_LEN],
    device_id: DeviceId,
    actor_id: ActorId,
    dev_ed: SoftwareEd25519DeviceSigner,
    dev_ml: SoftwareMldsa65DeviceSigner,
    actor_signer: SoftwareEd25519ActorSigner,
    owner_signer: SoftwareEd25519ActorSigner,
    owner_pub: [u8; ED25519_PUBKEY_LEN],
}

fn keys() -> &'static Keys {
    static CACHE: OnceLock<Keys> = OnceLock::new();
    CACHE.get_or_init(|| {
        let tenant_id = [0x11u8; UUID_LEN];
        let device_id = DeviceId::from_bytes([0x22u8; UUID_LEN]);
        let actor_id = ActorId::from_bytes([0x33u8; UUID_LEN]);
        let owner_id = ActorId::from_bytes([0x44u8; UUID_LEN]);
        let dev_ed =
            SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0x12u8; ED25519_SEED_LEN]));
        let dev_ml =
            SoftwareMldsa65DeviceSigner::new(device_id, Zeroizing::new([0x34u8; MLDSA65_SEED_LEN]))
                .unwrap_or_else(|_| std::process::abort());
        let actor_signer =
            SoftwareEd25519ActorSigner::new(actor_id, Zeroizing::new([0x56u8; ED25519_SEED_LEN]));
        let owner_signer =
            SoftwareEd25519ActorSigner::new(owner_id, Zeroizing::new([0x78u8; ED25519_SEED_LEN]));
        let owner_pub = owner_signer.public_key_bytes();
        Keys {
            tenant_id,
            device_id,
            actor_id,
            dev_ed,
            dev_ml,
            actor_signer,
            owner_signer,
            owner_pub,
        }
    })
}

fn take_slice<'a>(buf: &mut &'a [u8], max_len: usize) -> &'a [u8] {
    let take = buf.len().min(max_len);
    let (head, rest) = buf.split_at(take);
    *buf = rest;
    head
}

fn run_raw_mode(data: &[u8]) {
    let k = keys();
    let mut cur = data;
    let event_id = take_slice(&mut cur, UUID_LEN);
    let device_id = take_slice(&mut cur, UUID_LEN);
    let prev = take_slice(&mut cur, HASH_LEN);
    let sig_ed = take_slice(&mut cur, ED25519_SIG_LEN);
    let sig_actor = take_slice(&mut cur, ED25519_SIG_LEN);
    let ml_len = MLDSA65_SIG_LEN.min(cur.len());
    let sig_ml = take_slice(&mut cur, ml_len);
    let cert_bytes = take_slice(&mut cur, 128);
    let payload = cur;

    let mut registry = TypeRegistry::new();
    let _ = registry.register("sale", &[1]);

    let device_rec = DeviceRecord {
        device_id: k.device_id,
        status: DeviceStatus::Active,
        ed25519_pub: k.dev_ed.public_key_bytes(),
        mldsa65_pub: k.dev_ml.public_key_bytes(),
    };
    let actor_rec = ActorRecord {
        actor_id: k.actor_id,
        ed25519_pub: k.actor_signer.public_key_bytes(),
        status: ActorStatus::Active,
    };
    let zero_hash = Hash32::from_bytes([0u8; HASH_LEN]);
    let owner_sig = [0u8; ED25519_SIG_LEN];
    let input = AdmitInput {
        profile: AdmitProfile::Production,
        shape: ShapeInput {
            envelope: RawEnvelope {
                event_id,
                device_id,
                device_prev_hash: prev,
                sig_ed25519: sig_ed,
                sig_mldsa65: sig_ml,
                sig_actor_ed25519: sig_actor,
                sig_approver_ed25519: None,
                approver_actor_id: None,
            },
            payload,
            occurred_at_micros: 1_700_000_000_000_000,
            registry: &registry,
        },
        device: DeviceStageInput {
            device_record: Some(&device_rec),
            actor_record: Some(&actor_rec),
            device_head: &zero_hash,
        },
        authorize: AuthorizeInput {
            tenant_id: &k.tenant_id,
            owner_pub: &k.owner_pub,
            clock_now_micros: 1_700_000_000_000_000,
            offline_policy: OfflinePolicy::default(),
            admission_mode: AdmissionMode::Initial {
                prev_device_occurred_at: None,
            },
            actor_cert: Some(CertificateInput {
                bytes: cert_bytes,
                owner_sig: &owner_sig,
                revoked: false,
            }),
            approver: None,
        },
        decide: DecideInput {
            parent_evidence: None,
        },
    };
    let out1 = admit_with_outcome(&input);
    let out2 = admit_with_outcome(&input);
    assert_eq!(out1, out2);
    assert_eq!(admit(&input), out1.decision);
}

fn run_signed_mode(data: &[u8]) {
    let k = keys();
    let flags = data.get(1).copied().unwrap_or(0);
    let tail = data.get(2..).unwrap_or(&[]);

    let mut registry = TypeRegistry::new();
    let _ = registry.register_with_all_policies(
        "sale",
        &[1],
        StepUpPolicy::NotRequired,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    );

    let event_id = EventId::from_bytes([flags.max(1); UUID_LEN]);
    let prev = Hash32::from_bytes([0u8; HASH_LEN]);
    let occurred_at = 1_700_000_000_000_000i64.saturating_add(i64::from(flags) * 1_000_000);
    let clock_now = 1_700_000_010_000_000i64;
    let debit_id = [0xD1u8; UUID_LEN];
    let credit_id = [0xC2u8; UUID_LEN];

    let payload = if flags & 1 == 0 {
        let debit = vec![
            (KEY_ENTRY_ID, CborValue::Bytes(&debit_id)),
            (KEY_ACCOUNT_CODE, CborValue::Text("CASH")),
            (KEY_DIRECTION, CborValue::Text(DIRECTION_DEBIT)),
            (KEY_AMOUNT_MINOR, CborValue::Uint(500)),
        ];
        let credit = vec![
            (KEY_ENTRY_ID, CborValue::Bytes(&credit_id)),
            (KEY_ACCOUNT_CODE, CborValue::Text("SALES")),
            (KEY_DIRECTION, CborValue::Text(DIRECTION_CREDIT)),
            (KEY_AMOUNT_MINOR, CborValue::Uint(500)),
        ];
        let body = CborValue::Map(vec![
            (KEY_ACTOR_ID, CborValue::Bytes(k.actor_id.as_bytes())),
            (KEY_ENTRIES, CborValue::MapList(vec![debit, credit])),
            ("memo", CborValue::Bytes(tail)),
        ]);
        let root = CborValue::Map(vec![
            (KEY_SCHEMA, CborValue::Uint(1)),
            (KEY_TYPE, CborValue::Text("sale")),
            (KEY_BODY, body),
        ]);
        encode(&root).unwrap_or_else(|_| tail.to_vec())
    } else {
        tail.to_vec()
    };

    let preimage = device_preimage(&k.device_id, &event_id, &prev, occurred_at, &payload);
    let sig_ed = k
        .dev_ed
        .sign_device_preimage(&preimage)
        .unwrap_or([0u8; ED25519_SIG_LEN]);
    let mut ent = DeterministicEntropy(u64::from(flags).wrapping_add(7));
    let sig_ml = k
        .dev_ml
        .sign_device_preimage_mldsa65(&preimage, &mut ent)
        .unwrap_or([0u8; MLDSA65_SIG_LEN]);
    let sig_actor = k
        .actor_signer
        .sign_actor_preimage(&preimage)
        .unwrap_or([0u8; ED25519_SIG_LEN]);

    let cert_map = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(1)),
        (KEY_TENANT_ID, CborValue::Bytes(&k.tenant_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(k.actor_id.as_bytes())),
        (KEY_ACTIONS, CborValue::TextList(vec!["sale"])),
        (KEY_NOT_BEFORE, CborValue::Uint(0)),
        (KEY_NOT_AFTER, CborValue::Uint(2_000_000_000_000_000)),
    ]);
    let cert_bytes = encode(&cert_map).unwrap_or_default();
    let mut cert_msg = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cert_bytes.len());
    cert_msg.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    cert_msg.extend_from_slice(&cert_bytes);
    let owner_sig = k
        .owner_signer
        .sign_actor_preimage(&cert_msg)
        .unwrap_or([0u8; ED25519_SIG_LEN]);

    let device_rec = DeviceRecord {
        device_id: k.device_id,
        status: if flags & 2 == 0 {
            DeviceStatus::Active
        } else {
            DeviceStatus::Stale
        },
        ed25519_pub: k.dev_ed.public_key_bytes(),
        mldsa65_pub: k.dev_ml.public_key_bytes(),
    };
    let actor_rec = ActorRecord {
        actor_id: k.actor_id,
        ed25519_pub: k.actor_signer.public_key_bytes(),
        status: ActorStatus::Active,
    };
    let parent_ev = ParentEvidence {
        parent: event_id,
        lookup: ParentLookup::Found,
    };

    let input = AdmitInput {
        profile: AdmitProfile::Production,
        shape: ShapeInput {
            envelope: RawEnvelope {
                event_id: event_id.as_bytes(),
                device_id: k.device_id.as_bytes(),
                device_prev_hash: prev.as_bytes(),
                sig_ed25519: &sig_ed,
                sig_mldsa65: &sig_ml,
                sig_actor_ed25519: &sig_actor,
                sig_approver_ed25519: None,
                approver_actor_id: None,
            },
            payload: &payload,
            occurred_at_micros: occurred_at,
            registry: &registry,
        },
        device: DeviceStageInput {
            device_record: Some(&device_rec),
            actor_record: Some(&actor_rec),
            device_head: &prev,
        },
        authorize: AuthorizeInput {
            tenant_id: &k.tenant_id,
            owner_pub: &k.owner_pub,
            clock_now_micros: clock_now,
            offline_policy: OfflinePolicy::default(),
            admission_mode: AdmissionMode::Initial {
                prev_device_occurred_at: None,
            },
            actor_cert: Some(CertificateInput {
                bytes: &cert_bytes,
                owner_sig: &owner_sig,
                revoked: flags & 4 != 0,
            }),
            approver: None,
        },
        decide: DecideInput {
            parent_evidence: Some(&parent_ev),
        },
    };
    let out1 = admit_with_outcome(&input);
    let out2 = admit_with_outcome(&input);
    assert_eq!(out1, out2);
    assert_eq!(admit(&input), out1.decision);
}

fuzz_target!(|data: &[u8]| {
    if data.first().copied().unwrap_or(0) & 1 == 0 {
        run_raw_mode(data);
    } else {
        run_signed_mode(data);
    }
});
