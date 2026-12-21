//! H5-gamma comprehensive tests for `atago_core::pii_envelope` (RFC `party-pii-sidechannel-v1`,
//! Addendum H5-beta B.1, B.2): canonical codec, framing, live and historical verification,
//! merge convergence, Debug redaction and architecture isolation.

use atago_core::capability_check;
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::CAP_CERT_SIGNATURE_PREFIX;
use atago_core::pii_envelope::{
    decode_envelope, decode_tombstone, encode_envelope, encode_tombstone, envelope_hash,
    envelope_preimage, frame_envelope, merge, tombstone_preimage, unframe_envelope, verify,
    verify_tombstone, MergeOutcome, PartyState, PiiActor, PiiBody, PiiCert, PiiChannel, PiiDevice,
    PiiEnvelope, PiiOp, PiiRejectCode, PiiServerKey, PiiTombstone, PiiTrust, ServerKeyState,
    VerifiedPii, PII_BUCKET_SIZES,
};
use ed25519_dalek::{Signer, SigningKey};
use std::fs;
use std::path::{Path, PathBuf};

const TENANT: [u8; 16] = [1; 16];
const DEVICE: [u8; 16] = [2; 16];
const CASHIER: [u8; 16] = [3; 16];
const OWNER: [u8; 16] = [4; 16];
const PARTY: [u8; 16] = [5; 16];
const SERVER_KID: [u8; 16] = [6; 16];
const NOW: i64 = 1_767_225_600_000_000;
const DRIFT: i64 = 900_000_000;
const NAME: &str = "Warung Contoh";
const PHONE: &str = "0800-0000-0000";

fn sk(tag: u8) -> SigningKey {
    SigningKey::from_bytes(&[tag; 32])
}

fn pubkey(key: &SigningKey) -> [u8; 32] {
    key.verifying_key().to_bytes()
}

struct StoredCert {
    actor: [u8; 16],
    bytes: Vec<u8>,
    sig: [u8; 64],
    revoked: bool,
}

struct Fx {
    devices: Vec<PiiDevice>,
    actors: Vec<PiiActor>,
    owner_pubs: Vec<[u8; 32]>,
    server_keys: Vec<PiiServerKey>,
    certs: Vec<StoredCert>,
}

fn make_cert(actor: [u8; 16], actions: &[&str], not_before: u64, not_after: u64) -> StoredCert {
    let bytes = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("tenant_id", CborValue::Bytes(&TENANT)),
        ("actor_id", CborValue::Bytes(&actor)),
        ("actions", CborValue::TextList(actions.to_vec())),
        ("not_before", CborValue::Uint(not_before)),
        ("not_after", CborValue::Uint(not_after)),
    ]))
    .unwrap();
    let msg = [CAP_CERT_SIGNATURE_PREFIX, &bytes].concat();
    let sig = sk(10).sign(&msg).to_bytes();
    StoredCert {
        actor,
        bytes,
        sig,
        revoked: false,
    }
}

const FAR: u64 = 4_000_000_000_000_000;

impl Fx {
    fn new() -> Self {
        Fx {
            devices: vec![PiiDevice {
                device_id: DEVICE,
                ed25519_pub: pubkey(&sk(11)),
                active: true,
            }],
            actors: vec![
                PiiActor {
                    actor_id: CASHIER,
                    ed25519_pub: pubkey(&sk(12)),
                    active: true,
                    is_owner: false,
                },
                PiiActor {
                    actor_id: OWNER,
                    ed25519_pub: pubkey(&sk(13)),
                    active: true,
                    is_owner: true,
                },
            ],
            owner_pubs: vec![pubkey(&sk(10))],
            server_keys: vec![PiiServerKey {
                key_id: SERVER_KID,
                ed25519_pub: pubkey(&sk(14)),
                state: ServerKeyState::Active,
            }],
            certs: vec![
                make_cert(CASHIER, &["pii_upsert"], 1, FAR),
                make_cert(OWNER, &["pii_upsert", "pii_erase"], 1, FAR),
            ],
        }
    }

    fn with<R>(&self, channel: PiiChannel, f: impl FnOnce(&PiiTrust<'_>) -> R) -> R {
        let certs: Vec<PiiCert<'_>> = self
            .certs
            .iter()
            .map(|c| PiiCert {
                subject_actor_id: c.actor,
                cert_cbor: &c.bytes,
                owner_sig: &c.sig,
                revoked: c.revoked,
            })
            .collect();
        let trust = PiiTrust {
            tenant_id: TENANT,
            channel,
            devices: &self.devices,
            actors: &self.actors,
            certs: &certs,
            owner_pubs: &self.owner_pubs,
            server_keys: &self.server_keys,
        };
        f(&trust)
    }

    fn check(
        &self,
        channel: PiiChannel,
        bytes: &[u8],
        now: i64,
    ) -> Result<VerifiedPii, PiiRejectCode> {
        self.with(channel, |t| verify(bytes, t, now))
    }
}

fn blank(actor: [u8; 16], body: PiiBody, occurred_at: i64, nonce: u8) -> PiiEnvelope {
    PiiEnvelope {
        tenant_id: TENANT,
        device_id: DEVICE,
        actor_id: actor,
        party_ref: PARTY,
        nonce_128: [nonce; 16],
        occurred_at,
        body,
        sig_device: [0; 64],
        sig_actor: [0; 64],
    }
}

fn sign_env(mut env: PiiEnvelope, actor_key: &SigningKey) -> PiiEnvelope {
    let pre = envelope_preimage(&env).unwrap();
    env.sig_device = sk(11).sign(&pre).to_bytes();
    env.sig_actor = actor_key.sign(&pre).to_bytes();
    env
}

fn upsert_body() -> PiiBody {
    PiiBody::Upsert {
        display_name: NAME.to_owned(),
        contact_phone: Some(PHONE.to_owned()),
    }
}

fn upsert_env(occurred_at: i64) -> PiiEnvelope {
    sign_env(blank(CASHIER, upsert_body(), occurred_at, 7), &sk(12))
}

fn erase_env(occurred_at: i64) -> PiiEnvelope {
    sign_env(blank(OWNER, PiiBody::Erase, occurred_at, 8), &sk(13))
}

fn cbor_of(env: &PiiEnvelope) -> Vec<u8> {
    encode_envelope(env).unwrap()
}

// ---------------------------------------------------------------- canonical codec

#[test]
fn roundtrip_is_bit_identical_and_phone_optional() {
    let env = upsert_env(NOW);
    let bytes = cbor_of(&env);
    let decoded = decode_envelope(&bytes).unwrap();
    assert_eq!(decoded, env);
    assert_eq!(encode_envelope(&decoded).unwrap(), bytes);
    let no_phone = sign_env(
        blank(
            CASHIER,
            PiiBody::Upsert {
                display_name: NAME.to_owned(),
                contact_phone: None,
            },
            NOW,
            9,
        ),
        &sk(12),
    );
    let raw = cbor_of(&no_phone);
    assert!(!raw.windows(13).any(|w| w == b"contact_phone"));
    assert_eq!(decode_envelope(&raw).unwrap(), no_phone);
}

fn base_entries<'a>(env: &'a PiiEnvelope, body: CborValue<'a>) -> Vec<(&'a str, CborValue<'a>)> {
    vec![
        ("schema", CborValue::Uint(1)),
        ("op", CborValue::Uint(1)),
        ("tenant_id", CborValue::Bytes(&env.tenant_id)),
        ("device_id", CborValue::Bytes(&env.device_id)),
        ("actor_id", CborValue::Bytes(&env.actor_id)),
        ("party_ref", CborValue::Bytes(&env.party_ref)),
        ("nonce_128", CborValue::Bytes(&env.nonce_128)),
        ("occurred_at", CborValue::Uint(NOW as u64)),
        ("body", body),
        ("sig_device_ed25519", CborValue::Bytes(&env.sig_device)),
        ("sig_actor_ed25519", CborValue::Bytes(&env.sig_actor)),
    ]
}

fn up_body<'a>(kind: u64) -> CborValue<'a> {
    CborValue::Map(vec![
        ("party_kind", CborValue::Uint(kind)),
        ("display_name", CborValue::Text(NAME)),
    ])
}

fn set<'a>(entries: &mut [(&'a str, CborValue<'a>)], key: &str, value: CborValue<'a>) {
    for entry in entries.iter_mut() {
        if entry.0 == key {
            entry.1 = value;
            return;
        }
    }
    panic!("missing key {key}");
}

fn raw(entries: Vec<(&str, CborValue<'_>)>) -> Vec<u8> {
    encode(&CborValue::Map(entries)).unwrap()
}

#[test]
fn decode_rejects_bad_structure_with_precise_codes() {
    let env = upsert_env(NOW);
    let decode = |e: Vec<(&str, CborValue<'_>)>| decode_envelope(&raw(e));

    assert!(decode(base_entries(&env, up_body(1))).is_ok());

    let mut e = base_entries(&env, up_body(1));
    set(&mut e, "schema", CborValue::Uint(2));
    assert_eq!(decode(e), Err(PiiRejectCode::UnsupportedSchema));

    for kind in [0u64, 2, 3, 99] {
        let e = base_entries(&env, up_body(kind));
        assert_eq!(
            decode(e),
            Err(PiiRejectCode::UnsupportedPartyKind),
            "kind {kind}"
        );
    }

    let zero = [0u8; 16];
    let mut e = base_entries(&env, up_body(1));
    set(&mut e, "nonce_128", CborValue::Bytes(&zero));
    assert_eq!(decode(e), Err(PiiRejectCode::InvalidNonce));

    let mut e = base_entries(&env, up_body(1));
    set(&mut e, "op", CborValue::Uint(3));
    assert_eq!(decode(e), Err(PiiRejectCode::MalformedEnvelope));

    let mut e = base_entries(&env, up_body(1));
    e.push(("extra", CborValue::Uint(1)));
    assert_eq!(decode(e), Err(PiiRejectCode::MalformedEnvelope));

    let mut e = base_entries(&env, up_body(1));
    e.pop();
    assert_eq!(decode(e), Err(PiiRejectCode::MalformedEnvelope));

    let mut e = base_entries(&env, up_body(1));
    set(&mut e, "occurred_at", CborValue::Uint(1u64 << 63));
    assert_eq!(decode(e), Err(PiiRejectCode::MalformedEnvelope));

    let short = [1u8; 15];
    let mut e = base_entries(&env, up_body(1));
    set(&mut e, "tenant_id", CborValue::Bytes(&short));
    assert_eq!(decode(e), Err(PiiRejectCode::MalformedEnvelope));

    let mut e = base_entries(&env, up_body(1));
    set(&mut e, "sig_device_ed25519", CborValue::Bytes(&[0u8; 63]));
    assert_eq!(decode(e), Err(PiiRejectCode::MalformedEnvelope));
}

#[test]
fn decode_validates_body_rules() {
    let env = upsert_env(NOW);
    let long_name = "n".repeat(129);
    let long_phone = "9".repeat(33);
    let cases: Vec<CborValue<'_>> = vec![
        body_with("", None),
        body_with(&long_name, None),
        body_with("Warung\nContoh", None),
        body_with(NAME, Some("")),
        body_with(NAME, Some(&long_phone)),
        body_with(NAME, Some("0800\t0000")),
        CborValue::Map(vec![("party_kind", CborValue::Uint(1))]),
        CborValue::Uint(1),
    ];
    for body in cases {
        let bytes = raw(base_entries(&env, body));
        assert_eq!(
            decode_envelope(&bytes),
            Err(PiiRejectCode::MalformedEnvelope)
        );
    }
    let max_name = "n".repeat(128);
    let max_phone = "9".repeat(32);
    let ok = raw(base_entries(&env, body_with(&max_name, Some(&max_phone))));
    assert!(decode_envelope(&ok).is_ok());
}

fn body_with<'a>(name: &'a str, phone: Option<&'a str>) -> CborValue<'a> {
    let mut m = vec![
        ("party_kind", CborValue::Uint(1)),
        ("display_name", CborValue::Text(name)),
    ];
    if let Some(p) = phone {
        m.push(("contact_phone", CborValue::Text(p)));
    }
    CborValue::Map(m)
}

#[test]
fn erase_body_must_be_exactly_party_kind() {
    let env = erase_env(NOW);
    let mk = |kind: u64, extra: bool| {
        let mut m = vec![("party_kind", CborValue::Uint(kind))];
        if extra {
            m.push(("display_name", CborValue::Text(NAME)));
        }
        let mut e = base_entries(&env, CborValue::Map(m));
        set(&mut e, "op", CborValue::Uint(2));
        decode_envelope(&raw(e))
    };
    assert!(mk(1, false).is_ok());
    assert_eq!(mk(2, false), Err(PiiRejectCode::UnsupportedPartyKind));
    assert_eq!(mk(1, true), Err(PiiRejectCode::MalformedEnvelope));
}

#[test]
fn decode_rejects_non_canonical_and_garbage() {
    let bytes = cbor_of(&upsert_env(NOW));
    assert_eq!(decode_envelope(&[]), Err(PiiRejectCode::MalformedEnvelope));
    assert_eq!(
        decode_envelope(&[0xf6]),
        Err(PiiRejectCode::MalformedEnvelope)
    );
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        decode_envelope(&trailing),
        Err(PiiRejectCode::MalformedEnvelope)
    );
    let mut truncated = bytes.clone();
    truncated.pop();
    assert_eq!(
        decode_envelope(&truncated),
        Err(PiiRejectCode::MalformedEnvelope)
    );
    let mut indefinite = bytes;
    indefinite[0] = 0xbf;
    assert_eq!(
        decode_envelope(&indefinite),
        Err(PiiRejectCode::MalformedEnvelope)
    );
    assert_eq!(
        decode_envelope(&vec![0u8; 4097]),
        Err(PiiRejectCode::PayloadTooLarge)
    );
}

#[test]
fn encode_rejects_invalid_fields() {
    let mut env = upsert_env(NOW);
    env.nonce_128 = [0; 16];
    assert_eq!(encode_envelope(&env), Err(PiiRejectCode::InvalidNonce));
    assert_eq!(envelope_preimage(&env), Err(PiiRejectCode::InvalidNonce));
    let mut env = upsert_env(NOW);
    env.occurred_at = -1;
    assert_eq!(encode_envelope(&env), Err(PiiRejectCode::MalformedEnvelope));
    let mut env = upsert_env(NOW);
    env.body = PiiBody::Upsert {
        display_name: String::new(),
        contact_phone: None,
    };
    assert_eq!(encode_envelope(&env), Err(PiiRejectCode::MalformedEnvelope));
}

#[test]
fn preimage_layout_and_hash_are_stable() {
    let env = upsert_env(NOW);
    let pre = envelope_preimage(&env).unwrap();
    assert_eq!(&pre[..13], b"ATAGO_PII_V1:");
    assert_eq!(&pre[13..15], &[1, 1]);
    assert_eq!(&pre[15..31], &TENANT);
    assert_eq!(&pre[79..95], &env.nonce_128);
    assert_eq!(&pre[95..103], &NOW.to_be_bytes());
    assert_eq!(envelope_hash(&pre), *blake3::hash(&pre).as_bytes());
    let e2 = erase_env(NOW);
    assert_eq!(&envelope_preimage(&e2).unwrap()[13..15], &[1, 2]);
    // The hash binds the nonce and is independent of the signatures and of padding.
    let mut other = blank(CASHIER, upsert_body(), NOW, 77);
    other = sign_env(other, &sk(12));
    assert_ne!(
        envelope_hash(&envelope_preimage(&other).unwrap()),
        envelope_hash(&pre)
    );
}

// ---------------------------------------------------------------- framing

#[test]
fn frame_bucket_boundaries() {
    for (len, bucket) in [
        (1usize, 256usize),
        (254, 256),
        (255, 512),
        (510, 512),
        (511, 1024),
    ] {
        let f = frame_envelope(&vec![0xAB; len]).unwrap();
        assert_eq!(f.len(), bucket, "len {len}");
        assert_eq!(unframe_envelope(&f).unwrap(), &vec![0xAB; len][..]);
    }
    assert_eq!(frame_envelope(&vec![1; 4094]).unwrap().len(), 4096);
    assert_eq!(
        frame_envelope(&vec![1; 4095]),
        Err(PiiRejectCode::PayloadTooLarge)
    );
    assert_eq!(frame_envelope(&[]), Err(PiiRejectCode::MalformedEnvelope));
    assert_eq!(PII_BUCKET_SIZES, [256, 512, 1024, 2048, 4096]);
}

#[test]
fn unframe_is_fail_closed() {
    let good = frame_envelope(&[0xAB; 40]).unwrap();
    assert!(unframe_envelope(&good).is_ok());

    let mut dirty = good.clone();
    let last = dirty.len() - 1;
    dirty[last] = 1;
    assert_eq!(unframe_envelope(&dirty), Err(PiiRejectCode::InvalidPadding));
    let mut dirty_first = good.clone();
    dirty_first[42] = 0x80;
    assert_eq!(
        unframe_envelope(&dirty_first),
        Err(PiiRejectCode::InvalidPadding)
    );

    let mut non_minimal = vec![0u8; 512];
    non_minimal[1] = 40;
    assert_eq!(
        unframe_envelope(&non_minimal),
        Err(PiiRejectCode::InvalidPadding)
    );

    for size in [0usize, 1, 2, 255, 257, 300, 513, 4095] {
        assert_eq!(
            unframe_envelope(&vec![0u8; size]),
            Err(PiiRejectCode::InvalidPadding),
            "size {size}"
        );
    }
    assert_eq!(
        unframe_envelope(&vec![0u8; 4097]),
        Err(PiiRejectCode::PayloadTooLarge)
    );

    let mut zero_len = vec![0u8; 256];
    zero_len[0] = 0;
    assert_eq!(
        unframe_envelope(&zero_len),
        Err(PiiRejectCode::InvalidPadding)
    );
    let mut overrun = vec![0u8; 256];
    overrun[0] = 0x01;
    overrun[1] = 0x00;
    assert_eq!(
        unframe_envelope(&overrun),
        Err(PiiRejectCode::InvalidPadding)
    );
}

// ---------------------------------------------------------------- live verification

#[test]
fn live_upsert_and_erase_succeed() {
    let fx = Fx::new();
    let up = fx
        .check(PiiChannel::JalurA, &cbor_of(&upsert_env(NOW)), NOW)
        .unwrap();
    assert_eq!(up.op, PiiOp::Upsert);
    assert_eq!(up.party_ref, PARTY);
    let pre = envelope_preimage(&upsert_env(NOW)).unwrap();
    assert_eq!(up.envelope_hash, envelope_hash(&pre));
    let er = fx
        .check(PiiChannel::JalurB, &cbor_of(&erase_env(NOW)), NOW)
        .unwrap();
    assert_eq!(er.op, PiiOp::Erase);
    for ch in [PiiChannel::JalurA, PiiChannel::JalurB, PiiChannel::Lan] {
        assert!(fx.check(ch, &cbor_of(&upsert_env(NOW)), NOW).is_ok());
    }
}

#[test]
fn live_rejects_inactive_unknown_and_foreign_parties() {
    let bytes = cbor_of(&upsert_env(NOW));
    let mut fx = Fx::new();
    fx.devices[0].active = false;
    assert_eq!(
        fx.check(PiiChannel::JalurA, &bytes, NOW),
        Err(PiiRejectCode::DeviceNotActive)
    );
    let mut fx = Fx::new();
    fx.actors[0].active = false;
    assert_eq!(
        fx.check(PiiChannel::JalurA, &bytes, NOW),
        Err(PiiRejectCode::DeviceNotActive)
    );
    let mut fx = Fx::new();
    fx.devices.clear();
    assert_eq!(
        fx.check(PiiChannel::JalurA, &bytes, NOW),
        Err(PiiRejectCode::DeviceNotActive)
    );
    let mut fx = Fx::new();
    fx.actors.remove(0);
    assert_eq!(
        fx.check(PiiChannel::JalurA, &bytes, NOW),
        Err(PiiRejectCode::DeviceNotActive)
    );
    let fx = Fx::new();
    let foreign = fx.with(PiiChannel::JalurA, |t| {
        let mut other = *t;
        other.tenant_id = [9; 16];
        verify(&bytes, &other, NOW)
    });
    assert_eq!(foreign, Err(PiiRejectCode::MalformedEnvelope));
}

#[test]
fn live_rejects_bad_signatures_and_wrong_keys() {
    let fx = Fx::new();
    let mut env = upsert_env(NOW);
    env.sig_device[0] ^= 1;
    assert_eq!(
        fx.check(PiiChannel::JalurA, &cbor_of(&env), NOW),
        Err(PiiRejectCode::InvalidSignature)
    );
    let mut env = upsert_env(NOW);
    env.sig_actor[63] ^= 0x80;
    assert_eq!(
        fx.check(PiiChannel::JalurA, &cbor_of(&env), NOW),
        Err(PiiRejectCode::InvalidSignature)
    );
    let swapped = sign_env(blank(CASHIER, upsert_body(), NOW, 7), &sk(99));
    assert_eq!(
        fx.check(PiiChannel::JalurA, &cbor_of(&swapped), NOW),
        Err(PiiRejectCode::InvalidSignature)
    );
}

#[test]
fn every_single_bit_flip_of_signed_cbor_is_rejected() {
    let fx = Fx::new();
    let bytes = cbor_of(&upsert_env(NOW));
    assert!(fx.check(PiiChannel::JalurA, &bytes, NOW).is_ok());
    for index in 0..bytes.len() {
        for bit in [0u8, 3, 7] {
            let mut mutated = bytes.clone();
            mutated[index] ^= 1 << bit;
            assert!(
                fx.check(PiiChannel::JalurA, &mutated, NOW).is_err(),
                "flip byte {index} bit {bit} was accepted"
            );
        }
    }
}

#[test]
fn preimage_bit_flips_invalidate_signatures() {
    let env = upsert_env(NOW);
    let pre = envelope_preimage(&env).unwrap();
    let key = pubkey(&sk(11));
    let fx = Fx::new();
    assert!(fx.devices[0].ed25519_pub == key);
    for index in 0..pre.len() {
        let mut mutated = pre.clone();
        mutated[index] ^= 0x01;
        let verifying = ed25519_dalek::VerifyingKey::from_bytes(&key).unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(&env.sig_device);
        assert!(
            verifying.verify_strict(&mutated, &sig).is_err(),
            "preimage byte {index}"
        );
    }
}

#[test]
fn capability_rules() {
    let bytes = cbor_of(&upsert_env(NOW));
    let mut fx = Fx::new();
    fx.certs.clear();
    assert_eq!(
        fx.check(PiiChannel::JalurA, &bytes, NOW),
        Err(PiiRejectCode::MissingCapability)
    );

    let mut fx = Fx::new();
    fx.certs[0] = make_cert(CASHIER, &["sale"], 1, FAR);
    assert_eq!(
        fx.check(PiiChannel::JalurA, &bytes, NOW),
        Err(PiiRejectCode::MissingCapability)
    );

    let mut fx = Fx::new();
    fx.certs[0].revoked = true;
    assert_eq!(
        fx.check(PiiChannel::JalurA, &bytes, NOW),
        Err(PiiRejectCode::MissingCapability)
    );

    let mut fx = Fx::new();
    fx.certs[0] = make_cert(CASHIER, &["pii_upsert"], 1, (NOW - 1) as u64);
    assert_eq!(
        fx.check(PiiChannel::JalurA, &bytes, NOW),
        Err(PiiRejectCode::MissingCapability)
    );

    let mut fx = Fx::new();
    fx.certs[0] = make_cert(CASHIER, &["pii_upsert"], (NOW + 1) as u64, FAR);
    assert_eq!(
        fx.check(PiiChannel::JalurA, &bytes, NOW),
        Err(PiiRejectCode::MissingCapability)
    );

    let mut fx = Fx::new();
    fx.owner_pubs = vec![pubkey(&sk(55))];
    assert_eq!(
        fx.check(PiiChannel::JalurA, &bytes, NOW),
        Err(PiiRejectCode::MissingCapability)
    );

    let mut fx = Fx::new();
    fx.certs[0] = make_cert(OWNER, &["pii_upsert"], 1, FAR);
    assert_eq!(
        fx.check(PiiChannel::JalurA, &bytes, NOW),
        Err(PiiRejectCode::MissingCapability)
    );

    // A grace owner key still validates (second entry of the trusted list).
    let mut fx = Fx::new();
    fx.owner_pubs = vec![pubkey(&sk(55)), pubkey(&sk(10))];
    assert!(fx.check(PiiChannel::JalurA, &bytes, NOW).is_ok());
}

#[test]
fn erase_rules_channel_owner_and_drift() {
    let fx = Fx::new();
    let bytes = cbor_of(&erase_env(NOW));
    for ch in [PiiChannel::JalurA, PiiChannel::Lan] {
        assert_eq!(
            fx.check(ch, &bytes, NOW),
            Err(PiiRejectCode::EraseMustBeOnline)
        );
    }
    assert!(fx.check(PiiChannel::JalurB, &bytes, NOW).is_ok());

    let mut cashier_erase = sign_env(blank(CASHIER, PiiBody::Erase, NOW, 8), &sk(12));
    let mut fx2 = Fx::new();
    fx2.certs[0] = make_cert(CASHIER, &["pii_upsert", "pii_erase"], 1, FAR);
    assert_eq!(
        fx2.check(PiiChannel::JalurB, &cbor_of(&cashier_erase), NOW),
        Err(PiiRejectCode::MissingCapability)
    );
    cashier_erase.body = PiiBody::Erase;

    let mut fx3 = Fx::new();
    fx3.certs[1] = make_cert(OWNER, &["pii_upsert"], 1, FAR);
    assert_eq!(
        fx3.check(PiiChannel::JalurB, &bytes, NOW),
        Err(PiiRejectCode::MissingCapability)
    );

    for delta in [DRIFT, -DRIFT] {
        let b = cbor_of(&erase_env(NOW + delta));
        assert!(
            fx.check(PiiChannel::JalurB, &b, NOW).is_ok(),
            "delta {delta}"
        );
    }
    for delta in [DRIFT + 1, -DRIFT - 1] {
        let b = cbor_of(&erase_env(NOW + delta));
        assert_eq!(
            fx.check(PiiChannel::JalurB, &b, NOW),
            Err(PiiRejectCode::ClockDrift)
        );
    }
}

#[test]
fn upsert_drift_only_rejects_the_future() {
    let fx = Fx::new();
    assert!(fx
        .check(PiiChannel::JalurA, &cbor_of(&upsert_env(NOW + DRIFT)), NOW)
        .is_ok());
    assert_eq!(
        fx.check(
            PiiChannel::JalurA,
            &cbor_of(&upsert_env(NOW + DRIFT + 1)),
            NOW
        ),
        Err(PiiRejectCode::ClockDrift)
    );
    // Offline devices: arbitrarily old upserts stay valid (cert window permitting).
    assert!(fx
        .check(PiiChannel::JalurA, &cbor_of(&upsert_env(1_000)), NOW)
        .is_ok());
}

// ---------------------------------------------------------------- merge

fn verified(op: PiiOp, at: i64, hash_byte: u8) -> VerifiedPii {
    VerifiedPii {
        op,
        tenant_id: TENANT,
        device_id: DEVICE,
        actor_id: CASHIER,
        party_ref: PARTY,
        occurred_at_us: at,
        envelope_hash: [hash_byte; 32],
        body: PiiBody::Erase,
    }
}

fn active(at: i64, h: u8) -> PartyState {
    PartyState::Active {
        occurred_at_us: at,
        envelope_hash: [h; 32],
    }
}

#[test]
fn merge_lww_between_upserts() {
    let up = |at, h| verified(PiiOp::Upsert, at, h);
    assert_eq!(
        merge(&PartyState::Absent, &up(10, 5)),
        Ok(MergeOutcome::Apply(active(10, 5)))
    );
    assert_eq!(merge(&active(10, 5), &up(10, 5)), Ok(MergeOutcome::NoOp));
    assert_eq!(
        merge(&active(10, 5), &up(11, 0)),
        Ok(MergeOutcome::Apply(active(11, 0)))
    );
    assert_eq!(
        merge(&active(10, 5), &up(10, 6)),
        Ok(MergeOutcome::Apply(active(10, 6)))
    );
    assert_eq!(
        merge(&active(10, 5), &up(10, 4)),
        Err(PiiRejectCode::StaleVersion)
    );
    assert_eq!(
        merge(&active(10, 5), &up(9, 255)),
        Err(PiiRejectCode::StaleVersion)
    );
}

#[test]
fn merge_erased_is_absorbing_regardless_of_timestamp() {
    for at in [0, 1, NOW, NOW * 1000, i64::MAX] {
        assert_eq!(
            merge(&PartyState::Erased, &verified(PiiOp::Upsert, at, 1)),
            Err(PiiRejectCode::PartyRefErased),
            "at {at}"
        );
    }
    assert_eq!(
        merge(&PartyState::Erased, &verified(PiiOp::Erase, 5, 1)),
        Ok(MergeOutcome::NoOp)
    );
    assert_eq!(
        merge(&active(i64::MAX, 255), &verified(PiiOp::Erase, 1, 0)),
        Ok(MergeOutcome::Apply(PartyState::Erased))
    );
    assert_eq!(
        merge(&PartyState::Absent, &verified(PiiOp::Erase, 1, 0)),
        Ok(MergeOutcome::Apply(PartyState::Erased))
    );
}

// ---------------------------------------------------------------- tombstone

fn make_tombstone(erase: &PiiEnvelope, server: &SigningKey) -> (PiiTombstone, Vec<u8>) {
    let pre = envelope_preimage(erase).unwrap();
    let mut ts = PiiTombstone {
        tenant_id: TENANT,
        party_ref: PARTY,
        erase_envelope_hash: envelope_hash(&pre),
        erased_at: NOW + 5,
        server_key_id: SERVER_KID,
        erase_envelope_cbor: cbor_of(erase),
        sig_server: [0; 64],
    };
    ts.sig_server = server.sign(&tombstone_preimage(&ts)).to_bytes();
    let bytes = encode_tombstone(&ts).unwrap();
    (ts, bytes)
}

fn historical(fx: &Fx, bytes: &[u8]) -> Result<(), PiiRejectCode> {
    fx.with(PiiChannel::Lan, |t| verify_tombstone(bytes, t))
        .map(|_| ())
}

#[test]
fn tombstone_layout_and_roundtrip() {
    let (ts, bytes) = make_tombstone(&erase_env(NOW), &sk(14));
    let pre = tombstone_preimage(&ts);
    assert_eq!(&pre[..23], b"ATAGO_PII_TOMBSTONE_V1:");
    assert_eq!(pre[23], 1);
    assert_eq!(pre.len(), 23 + 1 + 16 + 16 + 32 + 8 + 16);
    assert_eq!(decode_tombstone(&bytes).unwrap(), ts);
    assert_eq!(encode_tombstone(&ts).unwrap(), bytes);
    assert!(historical(&Fx::new(), &bytes).is_ok());
}

#[test]
fn tombstone_survives_rotation_and_deactivation_while_live_intake_does_not() {
    let erase = erase_env(NOW);
    let (_, bytes) = make_tombstone(&erase, &sk(14));
    let mut fx = Fx::new();
    fx.devices[0].active = false;
    fx.actors.iter_mut().for_each(|a| a.active = false);
    fx.certs.iter_mut().for_each(|c| c.revoked = true);
    fx.server_keys[0].state = ServerKeyState::VerifyOnly;
    assert_eq!(
        fx.check(PiiChannel::JalurB, &cbor_of(&erase), NOW),
        Err(PiiRejectCode::DeviceNotActive)
    );
    assert!(historical(&fx, &bytes).is_ok());
    // Years later: the live drift window is irrelevant for historical verification.
    assert!(historical(&fx, &bytes).is_ok());
    let far_future = NOW + 3 * 365 * 86_400 * 1_000_000;
    assert_eq!(
        Fx::new().check(PiiChannel::JalurB, &cbor_of(&erase), far_future),
        Err(PiiRejectCode::ClockDrift)
    );
}

#[test]
fn tombstone_rejections() {
    let erase = erase_env(NOW);
    let (ts, bytes) = make_tombstone(&erase, &sk(14));

    let mut fx = Fx::new();
    fx.server_keys.clear();
    assert_eq!(
        historical(&fx, &bytes),
        Err(PiiRejectCode::InvalidSignature)
    );

    let mut fx = Fx::new();
    fx.server_keys[0].ed25519_pub = pubkey(&sk(77));
    assert_eq!(
        historical(&fx, &bytes),
        Err(PiiRejectCode::InvalidSignature)
    );

    let mut tampered = ts.clone();
    tampered.sig_server[5] ^= 1;
    let b = encode_tombstone(&tampered).unwrap();
    assert_eq!(
        historical(&Fx::new(), &b),
        Err(PiiRejectCode::InvalidSignature)
    );

    let mut tampered = ts.clone();
    tampered.erased_at += 1;
    let b = encode_tombstone(&tampered).unwrap();
    assert_eq!(
        historical(&Fx::new(), &b),
        Err(PiiRejectCode::InvalidSignature)
    );

    let resign = |mut t: PiiTombstone| {
        t.sig_server = sk(14).sign(&tombstone_preimage(&t)).to_bytes();
        encode_tombstone(&t).unwrap()
    };
    let mut wrong_hash = ts.clone();
    wrong_hash.erase_envelope_hash[0] ^= 1;
    assert_eq!(
        historical(&Fx::new(), &resign(wrong_hash)),
        Err(PiiRejectCode::MalformedEnvelope)
    );
    let mut wrong_party = ts.clone();
    wrong_party.party_ref = [0x77; 16];
    assert_eq!(
        historical(&Fx::new(), &resign(wrong_party)),
        Err(PiiRejectCode::MalformedEnvelope)
    );
    let mut wrong_tenant = ts.clone();
    wrong_tenant.tenant_id = [0x78; 16];
    assert_eq!(
        historical(&Fx::new(), &resign(wrong_tenant)),
        Err(PiiRejectCode::MalformedEnvelope)
    );

    let upsert_inside = {
        let mut t = ts.clone();
        let up = upsert_env(NOW);
        t.erase_envelope_cbor = cbor_of(&up);
        t.erase_envelope_hash = envelope_hash(&envelope_preimage(&up).unwrap());
        resign(t)
    };
    assert_eq!(
        historical(&Fx::new(), &upsert_inside),
        Err(PiiRejectCode::MalformedEnvelope)
    );

    let mut fx = Fx::new();
    fx.certs[1] = make_cert(OWNER, &["pii_erase"], 1, (NOW - 1) as u64);
    assert_eq!(
        historical(&fx, &bytes),
        Err(PiiRejectCode::MissingCapability)
    );
    let mut fx = Fx::new();
    fx.owner_pubs.clear();
    assert_eq!(
        historical(&fx, &bytes),
        Err(PiiRejectCode::MissingCapability)
    );
    let mut fx = Fx::new();
    fx.devices.clear();
    assert_eq!(historical(&fx, &bytes), Err(PiiRejectCode::DeviceNotActive));

    let fx = Fx::new();
    let foreign = fx.with(PiiChannel::Lan, |t| {
        let mut other = *t;
        other.tenant_id = [0x79; 16];
        verify_tombstone(&bytes, &other).map(|_| ())
    });
    assert_eq!(foreign, Err(PiiRejectCode::MalformedEnvelope));

    assert_eq!(
        decode_tombstone(&vec![0u8; 8193]),
        Err(PiiRejectCode::PayloadTooLarge)
    );
    assert_eq!(
        decode_tombstone(&[0xa0]),
        Err(PiiRejectCode::MalformedEnvelope)
    );
    for index in 0..bytes.len() {
        let mut m = bytes.clone();
        m[index] ^= 0x04;
        assert!(
            historical(&Fx::new(), &m).is_err(),
            "tombstone byte {index}"
        );
    }
}

// ---------------------------------------------------------------- redaction

#[test]
fn debug_output_never_contains_raw_pii() {
    let env = upsert_env(NOW);
    let verified_pii = Fx::new()
        .check(PiiChannel::JalurA, &cbor_of(&env), NOW)
        .unwrap();
    let (ts, _) = make_tombstone(&erase_env(NOW), &sk(14));
    let renders = [
        format!("{env:?}"),
        format!("{env:#?}"),
        format!("{:?}", env.body),
        format!("{verified_pii:?}"),
        format!("{verified_pii:#?}"),
        format!("{ts:?}"),
        format!("{:?}", Some(&env)),
        format!("{:?}", vec![env.clone()]),
    ];
    for text in renders {
        assert!(!text.contains(NAME), "name leaked: {text}");
        assert!(!text.contains(PHONE), "phone leaked: {text}");
        assert!(!text.contains("Warung"), "partial name leaked: {text}");
    }
    assert!(format!("{:?}", env.body).contains("<redacted>"));
}

#[test]
fn reject_codes_are_distinct_and_stable() {
    use PiiRejectCode::*;
    let all = [
        MalformedEnvelope,
        InvalidPadding,
        UnsupportedSchema,
        UnsupportedPartyKind,
        InvalidNonce,
        InvalidSignature,
        DeviceNotActive,
        MissingCapability,
        ClockDrift,
        EraseMustBeOnline,
        PiiEraseBlockedActiveAr,
        PiiEraseBlockedAdvanceBalance,
        PiiEraseBlockedActiveContainer,
        SyncNotSettled,
        PartyRefErased,
        StaleVersion,
        PayloadTooLarge,
    ];
    assert_eq!(all.len(), 17);
    let names: std::collections::BTreeSet<&str> = all.iter().map(|c| c.as_str()).collect();
    assert_eq!(names.len(), 17);
    assert_eq!(
        PiiEraseBlockedActiveAr.as_str(),
        "PII_ERASE_BLOCKED_ACTIVE_AR"
    );
    assert_eq!(
        PiiEraseBlockedAdvanceBalance.to_string(),
        "PII_ERASE_BLOCKED_ADVANCE_BALANCE"
    );
    assert_eq!(
        PiiEraseBlockedActiveContainer.as_str(),
        "PII_ERASE_BLOCKED_ACTIVE_CONTAINER"
    );
    assert_eq!(SyncNotSettled.as_str(), "SYNC_NOT_SETTLED");
}

// ---------------------------------------------------------------- architecture isolation

fn src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rs_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn contains_token(text: &str, token: &str) -> bool {
    let is_ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(token).any(|(pos, _)| {
        let before = text[..pos].chars().next_back();
        let after = text[pos + token.len()..].chars().next();
        !before.is_some_and(is_ident) && !after.is_some_and(is_ident)
    })
}

#[test]
fn pii_envelope_never_references_admit_chain_or_ledger_enums() {
    let mut files = Vec::new();
    rs_files(&src_dir().join("pii_envelope"), &mut files);
    assert!(files.len() >= 10, "expected the full module, got {files:?}");
    for file in files {
        let text = fs::read_to_string(&file).unwrap();
        for token in [
            "admit",
            "device_prev_hash",
            "device_head",
            "Decision",
            "RejectCode",
        ] {
            assert!(
                !contains_token(&text, token),
                "{} uses `{token}`",
                file.display()
            );
        }
    }
}

#[test]
fn ledger_modules_never_import_pii_envelope() {
    let mut files = Vec::new();
    rs_files(&src_dir(), &mut files);
    let module_dir = src_dir().join("pii_envelope");
    let mut checked_names = Vec::new();
    for file in files {
        if file.starts_with(&module_dir) || file.file_name().is_some_and(|n| n == "lib.rs") {
            continue;
        }
        let text = fs::read_to_string(&file).unwrap();
        assert!(
            !text.contains("pii_envelope"),
            "{} references pii_envelope",
            file.display()
        );
        checked_names.push(file.file_name().unwrap().to_string_lossy().into_owned());
    }
    let must_have = |prefix: &str| checked_names.iter().any(|n| n.starts_with(prefix));
    for prefix in [
        "admit",
        "type_registry",
        "checkpoint_",
        "epoch_checkpoint",
        "payload",
        "envelope",
    ] {
        assert!(must_have(prefix), "scan did not cover `{prefix}*`");
    }
}

#[test]
fn certificate_check_is_shared_with_admit_capability_logic() {
    // Same primitive as admit() check #11: a cert for another tenant is never accepted.
    let cert = make_cert(CASHIER, &["pii_upsert"], 1, FAR);
    let input = capability_check::CertificateInput {
        bytes: &cert.bytes,
        owner_sig: &cert.sig,
        revoked: false,
    };
    let owner = pubkey(&sk(10));
    assert!(capability_check::check_certificate(
        input,
        &owner,
        &TENANT,
        &CASHIER,
        "pii_upsert",
        NOW
    )
    .is_ok());
    assert!(capability_check::check_certificate(
        input,
        &owner,
        &[9; 16],
        &CASHIER,
        "pii_upsert",
        NOW
    )
    .is_err());
}
