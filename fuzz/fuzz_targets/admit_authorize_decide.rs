#![no_main]
//! Target C: deep fuzzing checks #4-#15 (check_device_stage, check_authorize_stage,
//! check_decide_stage_with_outcome) using cached deterministic fixture keys so inputs
//! reliably penetrate past #4-#8 into #9-#15 (ADR-0132).

use std::sync::OnceLock;

use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::admit_profile::AdmitProfile;
use atago_core::admit_stages::{check_device_stage, check_shape, DeviceStageInput, ShapeInput};
use atago_core::admit_stages_authorize::{
    check_authorize_stage, ApproverMaterial, AuthorizeInput, CertificateInput,
};
use atago_core::admit_stages_decide::{
    check_decide_stage_with_outcome, DecideInput, ParentEvidence,
};
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::{AdmissionMode, OfflinePolicy};
use atago_core::constants::{
    CAP_CERT_SIGNATURE_PREFIX, DIRECTION_CREDIT, DIRECTION_DEBIT, ED25519_PUBKEY_LEN,
    ED25519_SEED_LEN, ED25519_SIG_LEN, KEY_ACCOUNT_CODE, KEY_ACTIONS, KEY_ACTOR_ID,
    KEY_AMOUNT_MINOR, KEY_BODY, KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_NOT_AFTER,
    KEY_NOT_BEFORE, KEY_REVERSAL_OF, KEY_SCHEMA, KEY_TENANT_ID, KEY_TYPE, MLDSA65_SEED_LEN,
    MLDSA65_SIG_LEN, UUID_LEN,
};
use atago_core::device_record::{DeviceRecord, DeviceStatus};
use atago_core::envelope::RawEnvelope;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::ports::EntropyPort;
use atago_core::preimage::{approve_preimage, device_preimage};
use atago_core::reversal_check::ParentLookup;
use atago_core::signer::{
    ActorSignerPort, DeviceMldsaSignerPort, DeviceSignerPort, SoftwareEd25519ActorSigner,
    SoftwareEd25519DeviceSigner, SoftwareMldsa65DeviceSigner,
};
use atago_core::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};
use libfuzzer_sys::fuzz_target;
use zeroize::Zeroizing;

const HEADER_LEN: usize = 24;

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

struct FixtureKeys {
    tenant_id: [u8; UUID_LEN],
    device_id: DeviceId,
    actor_id: ActorId,
    approver_id: ActorId,
    dev_ed: SoftwareEd25519DeviceSigner,
    dev_ml: SoftwareMldsa65DeviceSigner,
    actor_signer: SoftwareEd25519ActorSigner,
    approver_signer: SoftwareEd25519ActorSigner,
    owner_signer: SoftwareEd25519ActorSigner,
    owner_pub: [u8; ED25519_PUBKEY_LEN],
}

fn fixture_keys() -> &'static FixtureKeys {
    static KEYS: OnceLock<FixtureKeys> = OnceLock::new();
    KEYS.get_or_init(|| {
        let tenant_id = [0x10u8; UUID_LEN];
        let device_id = DeviceId::from_bytes([0x21u8; UUID_LEN]);
        let actor_id = ActorId::from_bytes([0x32u8; UUID_LEN]);
        let approver_id = ActorId::from_bytes([0x43u8; UUID_LEN]);
        let owner_id = ActorId::from_bytes([0x54u8; UUID_LEN]);

        let dev_ed =
            SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0xA1u8; ED25519_SEED_LEN]));
        let dev_ml =
            SoftwareMldsa65DeviceSigner::new(device_id, Zeroizing::new([0xB2u8; MLDSA65_SEED_LEN]))
                .unwrap_or_else(|_| core::process::abort());
        let actor_signer =
            SoftwareEd25519ActorSigner::new(actor_id, Zeroizing::new([0xC3u8; ED25519_SEED_LEN]));
        let approver_signer = SoftwareEd25519ActorSigner::new(
            approver_id,
            Zeroizing::new([0xD4u8; ED25519_SEED_LEN]),
        );
        let owner_signer =
            SoftwareEd25519ActorSigner::new(owner_id, Zeroizing::new([0xE5u8; ED25519_SEED_LEN]));
        let owner_pub = owner_signer.public_key_bytes();

        FixtureKeys {
            tenant_id,
            device_id,
            actor_id,
            approver_id,
            dev_ed,
            dev_ml,
            actor_signer,
            approver_signer,
            owner_signer,
            owner_pub,
        }
    })
}

fn read_i64_be(slice: &[u8]) -> i64 {
    let mut buf = [0u8; 8];
    for (dst, src) in buf.iter_mut().zip(slice.iter()) {
        *dst = *src;
    }
    i64::from_be_bytes(buf)
}

fn build_cert(
    keys: &FixtureKeys,
    subject: ActorId,
    actions: Vec<&str>,
    not_before: i64,
    not_after: i64,
) -> (Vec<u8>, [u8; ED25519_SIG_LEN]) {
    let nb_u64 = u64::try_from(not_before.max(0)).unwrap_or(0);
    let na_u64 = u64::try_from(not_after.max(0)).unwrap_or(0);
    let cert_map = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(1)),
        (KEY_TENANT_ID, CborValue::Bytes(&keys.tenant_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(subject.as_bytes())),
        (KEY_ACTIONS, CborValue::TextList(actions)),
        (KEY_NOT_BEFORE, CborValue::Uint(nb_u64)),
        (KEY_NOT_AFTER, CborValue::Uint(na_u64)),
    ]);
    let bytes = encode(&cert_map).unwrap_or_default();
    let mut msg = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + bytes.len());
    msg.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    msg.extend_from_slice(&bytes);
    let sig = keys
        .owner_signer
        .sign_actor_preimage(&msg)
        .unwrap_or([0u8; ED25519_SIG_LEN]);
    (bytes, sig)
}

fn build_fuzzed_payload(
    keys: &FixtureKeys,
    event_type: &str,
    self_reversal: bool,
    with_reversal_parent: bool,
    with_entries: bool,
    event_id: &EventId,
    parent_id: &EventId,
    extra: &[u8],
) -> Vec<u8> {
    let debit_id = [0xD1u8; UUID_LEN];
    let credit_id = [0xC2u8; UUID_LEN];
    let mut body_entries: Vec<(&str, CborValue<'_>)> =
        vec![(KEY_ACTOR_ID, CborValue::Bytes(keys.actor_id.as_bytes()))];
    if with_reversal_parent {
        let rev_target = if self_reversal { event_id } else { parent_id };
        body_entries.push((KEY_REVERSAL_OF, CborValue::Bytes(rev_target.as_bytes())));
    }
    let debit_row = vec![
        (KEY_ENTRY_ID, CborValue::Bytes(&debit_id)),
        (KEY_ACCOUNT_CODE, CborValue::Text("CASH")),
        (KEY_DIRECTION, CborValue::Text(DIRECTION_DEBIT)),
        (KEY_AMOUNT_MINOR, CborValue::Uint(1_000)),
    ];
    let credit_row = vec![
        (KEY_ENTRY_ID, CborValue::Bytes(&credit_id)),
        (KEY_ACCOUNT_CODE, CborValue::Text("SALES")),
        (KEY_DIRECTION, CborValue::Text(DIRECTION_CREDIT)),
        (KEY_AMOUNT_MINOR, CborValue::Uint(1_000)),
    ];
    let junk_row = vec![("junk", CborValue::Bytes(extra))];
    if with_entries {
        if extra.first().copied().unwrap_or(0) & 1 == 0 {
            body_entries.push((KEY_ENTRIES, CborValue::MapList(vec![debit_row, credit_row])));
        } else {
            body_entries.push((KEY_ENTRIES, CborValue::MapList(vec![junk_row])));
        }
    }
    let root = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(1)),
        (KEY_TYPE, CborValue::Text(event_type)),
        (KEY_BODY, CborValue::Map(body_entries)),
    ]);
    encode(&root).unwrap_or_else(|_| extra.to_vec())
}

fn run_once(data: &[u8]) -> Option<(bool, String)> {
    if data.len() < HEADER_LEN {
        return None;
    }
    let keys = fixture_keys();
    let flags = u16::from_be_bytes([data[0], data[1]]);
    let mode_byte = data[2];
    let status_byte = data[3];
    let occurred_at = read_i64_be(&data[4..12]);
    let clock_now = read_i64_be(&data[12..20]);
    let delta_window = read_i64_be(&data[16..24]);
    let tail = &data[HEADER_LEN..];

    let mut registry = TypeRegistry::new();
    let _ = registry.register_with_all_policies(
        "sale",
        &[1],
        StepUpPolicy::NotRequired,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    );
    let _ = registry.register_with_all_policies(
        "sale_reversal",
        &[1],
        StepUpPolicy::Required,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    );

    let event_type = if flags & 1 == 0 {
        "sale"
    } else {
        "sale_reversal"
    };
    let event_id = EventId::from_bytes([mode_byte; UUID_LEN]);
    let parent_id = EventId::from_bytes([status_byte.wrapping_add(1); UUID_LEN]);
    let device_prev = Hash32::from_bytes([0x01u8; 32]);

    let payload = if flags & (1 << 1) != 0 {
        tail.to_vec()
    } else {
        build_fuzzed_payload(
            keys,
            event_type,
            flags & (1 << 2) != 0,
            flags & (1 << 3) != 0,
            flags & (1 << 4) != 0,
            &event_id,
            &parent_id,
            tail,
        )
    };

    let preimage = device_preimage(
        &keys.device_id,
        &event_id,
        &device_prev,
        occurred_at,
        &payload,
    );
    let mut sig_dev_ed = keys
        .dev_ed
        .sign_device_preimage(&preimage)
        .unwrap_or([0u8; ED25519_SIG_LEN]);
    let mut entropy = DeterministicEntropy(u64::from(flags).wrapping_add(1));
    let mut sig_dev_ml = keys
        .dev_ml
        .sign_device_preimage_mldsa65(&preimage, &mut entropy)
        .unwrap_or([0u8; MLDSA65_SIG_LEN]);
    let mut sig_actor = keys
        .actor_signer
        .sign_actor_preimage(&preimage)
        .unwrap_or([0u8; ED25519_SIG_LEN]);
    let app_preimage = approve_preimage(&preimage);
    let mut sig_approver = keys
        .approver_signer
        .sign_approver_preimage(&app_preimage)
        .unwrap_or([0u8; ED25519_SIG_LEN]);

    if flags & (1 << 5) != 0 {
        sig_dev_ed[0] ^= 0x01;
    }
    if flags & (1 << 6) != 0 {
        sig_dev_ml[0] ^= 0x01;
    }
    if flags & (1 << 7) != 0 {
        sig_actor[0] ^= 0x01;
    }
    if flags & (1 << 8) != 0 {
        sig_approver[0] ^= 0x01;
    }

    let device_status = match status_byte % 3 {
        0 => DeviceStatus::Active,
        1 => DeviceStatus::Stale,
        _ => DeviceStatus::Revoked,
    };
    let actor_status = match (status_byte >> 2) % 3 {
        0 => ActorStatus::Active,
        1 => ActorStatus::Suspended,
        _ => ActorStatus::Revoked,
    };
    let device_rec = DeviceRecord {
        device_id: keys.device_id,
        status: device_status,
        ed25519_pub: keys.dev_ed.public_key_bytes(),
        mldsa65_pub: keys.dev_ml.public_key_bytes(),
    };
    let actor_rec = ActorRecord {
        actor_id: keys.actor_id,
        ed25519_pub: keys.actor_signer.public_key_bytes(),
        status: actor_status,
    };
    let approver_rec = ActorRecord {
        actor_id: keys.approver_id,
        ed25519_pub: keys.approver_signer.public_key_bytes(),
        status: ActorStatus::Active,
    };

    let (actor_cert_bytes, actor_cert_sig) = build_cert(
        keys,
        keys.actor_id,
        vec!["sale", "sale_reversal"],
        occurred_at.saturating_sub(delta_window.abs().min(100_000)),
        occurred_at.saturating_add(delta_window.abs().min(100_000)),
    );
    let (approver_cert_bytes, approver_cert_sig) =
        build_cert(keys, keys.approver_id, vec!["approve"], 0, i64::MAX / 2);

    let shape_in = ShapeInput {
        envelope: RawEnvelope {
            event_id: event_id.as_bytes(),
            device_id: keys.device_id.as_bytes(),
            device_prev_hash: device_prev.as_bytes(),
            sig_ed25519: &sig_dev_ed,
            sig_mldsa65: &sig_dev_ml,
            sig_actor_ed25519: &sig_actor,
            sig_approver_ed25519: if flags & (1 << 9) == 0 {
                Some(&sig_approver)
            } else {
                None
            },
            approver_actor_id: if flags & (1 << 9) == 0 {
                Some(keys.approver_id.as_bytes())
            } else {
                None
            },
        },
        payload: &payload,
        occurred_at_micros: occurred_at,
        registry: &registry,
    };

    let shaped = match check_shape(&shape_in) {
        Ok(s) => s,
        Err(code) => return Some((false, format!("shape:{code:?}"))),
    };
    let device_in = DeviceStageInput {
        device_record: if flags & (1 << 10) == 0 {
            Some(&device_rec)
        } else {
            None
        },
        actor_record: if flags & (1 << 11) == 0 {
            Some(&actor_rec)
        } else {
            None
        },
        device_head: &device_prev,
    };
    let authed = match check_device_stage(&shaped, &device_in, AdmitProfile::Production) {
        Ok(a) => a,
        Err(code) => return Some((false, format!("device:{code:?}"))),
    };

    let raw_cert_override = if flags & (1 << 12) != 0 {
        tail
    } else {
        &actor_cert_bytes
    };
    let admission_mode = if mode_byte & 1 == 0 {
        AdmissionMode::Initial {
            prev_device_occurred_at: Some(occurred_at.saturating_sub(1_000)),
        }
    } else {
        AdmissionMode::PendingReprocess {
            parked_at_micros: clock_now,
        }
    };
    let auth_in = AuthorizeInput {
        tenant_id: &keys.tenant_id,
        owner_pub: &keys.owner_pub,
        clock_now_micros: clock_now,
        offline_policy: OfflinePolicy::default(),
        admission_mode,
        actor_cert: Some(CertificateInput {
            bytes: raw_cert_override,
            owner_sig: &actor_cert_sig,
            revoked: flags & (1 << 13) != 0,
        }),
        approver: Some(ApproverMaterial {
            record: &approver_rec,
            cert: CertificateInput {
                bytes: &approver_cert_bytes,
                owner_sig: &approver_cert_sig,
                revoked: flags & (1 << 14) != 0,
            },
        }),
    };
    let authorized = match check_authorize_stage(authed, &auth_in) {
        Ok(a) => a,
        Err(code) => return Some((false, format!("auth:{code:?}"))),
    };
    let parent_ev = ParentEvidence {
        parent: parent_id,
        lookup: if flags & (1 << 15) == 0 {
            ParentLookup::Found
        } else {
            ParentLookup::NotFound
        },
    };
    let outcome = check_decide_stage_with_outcome(
        authorized,
        &DecideInput {
            parent_evidence: Some(&parent_ev),
        },
    );
    Some((true, format!("{outcome:?}")))
}

fuzz_target!(|data: &[u8]| {
    let first = run_once(data);
    let second = run_once(data);
    assert_eq!(first, second, "admit_authorize_decide non-deterministic");
});
