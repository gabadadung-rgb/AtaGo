//! Golden Vector `VE-007` (H5-gamma, `party-pii-sidechannel-v1` Addendum H5-beta B.1).
//!
//! Expected bytes in `pii_envelope_data.rs` come from the independent script
//! `/tmp/hitung_vektor_pii_envelope.py` (pure-Python BLAKE3 + `cryptography` Ed25519 + a
//! hand-written CBOR encoder), never from this crate. Byte arrays only (`[u8; N]`).

mod pii_envelope_data;

use atago_core::pii_envelope::{
    decode_envelope, decode_tombstone, encode_envelope, encode_tombstone, envelope_hash,
    envelope_preimage, frame_envelope, tombstone_preimage, unframe_envelope, verify,
    verify_tombstone, PiiActor, PiiBody, PiiCert, PiiChannel, PiiDevice, PiiEnvelope,
    PiiRejectCode, PiiServerKey, PiiTombstone, PiiTrust, ServerKeyState,
};
use ed25519_dalek::{Signer, SigningKey};
use pii_envelope_data as d;

const BLAKE3_EMPTY: [u8; 32] = [
    0xaf, 0x13, 0x49, 0xb9, 0xf5, 0xf9, 0xa1, 0xa6, 0xa0, 0x40, 0x4d, 0xea, 0x36, 0xdc, 0xc9, 0x49,
    0x9b, 0xcb, 0x25, 0xc9, 0xad, 0xc1, 0x12, 0xb7, 0xcc, 0x9a, 0x93, 0xca, 0xe4, 0x1f, 0x32, 0x62,
];

fn key(seed: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(seed)
}

fn public(seed: &[u8; 32]) -> [u8; 32] {
    key(seed).verifying_key().to_bytes()
}

fn upsert() -> PiiEnvelope {
    PiiEnvelope {
        tenant_id: d::TENANT_ID,
        device_id: d::DEVICE_ID,
        actor_id: d::CASHIER_ACTOR_ID,
        party_ref: d::PARTY_REF,
        nonce_128: d::NONCE_UPSERT,
        occurred_at: d::OCCURRED_AT_UPSERT,
        body: PiiBody::Upsert {
            display_name: "Warung Contoh".to_owned(),
            contact_phone: Some("0800-0000-0000".to_owned()),
        },
        sig_device: d::SIG_DEVICE_UPSERT,
        sig_actor: d::SIG_ACTOR_UPSERT,
    }
}

fn erase() -> PiiEnvelope {
    PiiEnvelope {
        tenant_id: d::TENANT_ID,
        device_id: d::DEVICE_ID,
        actor_id: d::OWNER_ACTOR_ID,
        party_ref: d::PARTY_REF,
        nonce_128: d::NONCE_ERASE,
        occurred_at: d::OCCURRED_AT_ERASE,
        body: PiiBody::Erase,
        sig_device: d::SIG_DEVICE_ERASE,
        sig_actor: d::SIG_ACTOR_ERASE,
    }
}

fn tombstone() -> PiiTombstone {
    PiiTombstone {
        tenant_id: d::TENANT_ID,
        party_ref: d::PARTY_REF,
        erase_envelope_hash: d::ENVELOPE_HASH_ERASE,
        erased_at: d::ERASED_AT,
        server_key_id: d::SERVER_KEY_ID,
        erase_envelope_cbor: d::CBOR_ERASE.to_vec(),
        sig_server: d::SIG_SERVER,
    }
}

struct Fixture {
    devices: [PiiDevice; 1],
    actors: [PiiActor; 2],
    owner_pubs: [[u8; 32]; 1],
    server_keys: [PiiServerKey; 1],
    certs: [PiiCert<'static>; 2],
}

fn fixture() -> Fixture {
    Fixture {
        devices: [PiiDevice {
            device_id: d::DEVICE_ID,
            ed25519_pub: public(&d::SEED_DEVICE),
            active: true,
        }],
        actors: [
            PiiActor {
                actor_id: d::CASHIER_ACTOR_ID,
                ed25519_pub: public(&d::SEED_CASHIER),
                active: true,
                is_owner: false,
            },
            PiiActor {
                actor_id: d::OWNER_ACTOR_ID,
                ed25519_pub: public(&d::SEED_OWNER_ACTOR),
                active: true,
                is_owner: true,
            },
        ],
        owner_pubs: [public(&d::SEED_OWNER_ROOT)],
        server_keys: [PiiServerKey {
            key_id: d::SERVER_KEY_ID,
            ed25519_pub: public(&d::SEED_SERVER),
            state: ServerKeyState::Active,
        }],
        certs: [
            PiiCert {
                subject_actor_id: d::CASHIER_ACTOR_ID,
                cert_cbor: &d::CERT_CASHIER,
                owner_sig: &d::CERT_CASHIER_SIG,
                revoked: false,
            },
            PiiCert {
                subject_actor_id: d::OWNER_ACTOR_ID,
                cert_cbor: &d::CERT_OWNER,
                owner_sig: &d::CERT_OWNER_SIG,
                revoked: false,
            },
        ],
    }
}

fn trust(fx: &Fixture, channel: PiiChannel) -> PiiTrust<'_> {
    PiiTrust {
        tenant_id: d::TENANT_ID,
        channel,
        devices: &fx.devices,
        actors: &fx.actors,
        certs: &fx.certs,
        owner_pubs: &fx.owner_pubs,
        server_keys: &fx.server_keys,
    }
}

#[test]
fn ve007_blake3_kat_matches_crate() {
    assert_eq!(envelope_hash(&[]), BLAKE3_EMPTY);
}

#[test]
fn ve007_upsert_preimage_cbor_and_hash() -> Result<(), PiiRejectCode> {
    let env = upsert();
    assert_eq!(envelope_preimage(&env)?, d::PREIMAGE_UPSERT.to_vec());
    assert_eq!(encode_envelope(&env)?, d::CBOR_UPSERT.to_vec());
    assert_eq!(envelope_hash(&d::PREIMAGE_UPSERT), d::ENVELOPE_HASH_UPSERT);
    assert_eq!(decode_envelope(&d::CBOR_UPSERT)?, env);
    Ok(())
}

#[test]
fn ve007_erase_preimage_cbor_and_hash() -> Result<(), PiiRejectCode> {
    let env = erase();
    assert_eq!(envelope_preimage(&env)?, d::PREIMAGE_ERASE.to_vec());
    assert_eq!(encode_envelope(&env)?, d::CBOR_ERASE.to_vec());
    assert_eq!(envelope_hash(&d::PREIMAGE_ERASE), d::ENVELOPE_HASH_ERASE);
    assert_eq!(decode_envelope(&d::CBOR_ERASE)?, env);
    Ok(())
}

#[test]
fn ve007_deterministic_ed25519_signatures_match_independent_script() {
    let pre_u = d::PREIMAGE_UPSERT;
    assert_eq!(
        key(&d::SEED_DEVICE).sign(&pre_u).to_bytes(),
        d::SIG_DEVICE_UPSERT
    );
    assert_eq!(
        key(&d::SEED_CASHIER).sign(&pre_u).to_bytes(),
        d::SIG_ACTOR_UPSERT
    );
    let pre_e = d::PREIMAGE_ERASE;
    assert_eq!(
        key(&d::SEED_DEVICE).sign(&pre_e).to_bytes(),
        d::SIG_DEVICE_ERASE
    );
    assert_eq!(
        key(&d::SEED_OWNER_ACTOR).sign(&pre_e).to_bytes(),
        d::SIG_ACTOR_ERASE
    );
    let ts_pre = d::TOMBSTONE_PREIMAGE;
    assert_eq!(key(&d::SEED_SERVER).sign(&ts_pre).to_bytes(), d::SIG_SERVER);
}

#[test]
fn ve007_bucket_frames_256_and_512() -> Result<(), PiiRejectCode> {
    let frame_512 = frame_envelope(&d::CBOR_UPSERT)?;
    assert_eq!(frame_512, d::FRAME_UPSERT.to_vec());
    assert_eq!(frame_512.len(), 512);
    assert_eq!(unframe_envelope(&frame_512)?, &d::CBOR_UPSERT[..]);
    let frame_256 = frame_envelope(&d::SAMPLE_CBOR_SMALL)?;
    assert_eq!(frame_256, d::FRAME_256_SAMPLE.to_vec());
    assert_eq!(frame_256.len(), 256);
    assert_eq!(unframe_envelope(&frame_256)?, &d::SAMPLE_CBOR_SMALL[..]);
    Ok(())
}

#[test]
fn ve007_tombstone_preimage_and_cbor() -> Result<(), PiiRejectCode> {
    let ts = tombstone();
    assert_eq!(tombstone_preimage(&ts), d::TOMBSTONE_PREIMAGE.to_vec());
    assert_eq!(encode_tombstone(&ts)?, d::CBOR_TOMBSTONE.to_vec());
    assert_eq!(decode_tombstone(&d::CBOR_TOMBSTONE)?, ts);
    Ok(())
}

#[test]
fn ve007_golden_bytes_pass_live_and_historical_verification() -> Result<(), PiiRejectCode> {
    let fx = fixture();
    let now = d::OCCURRED_AT_ERASE;
    let up = verify(&d::CBOR_UPSERT, &trust(&fx, PiiChannel::JalurA), now)?;
    assert_eq!(up.envelope_hash, d::ENVELOPE_HASH_UPSERT);
    let er = verify(&d::CBOR_ERASE, &trust(&fx, PiiChannel::JalurB), now)?;
    assert_eq!(er.envelope_hash, d::ENVELOPE_HASH_ERASE);
    let ts = verify_tombstone(&d::CBOR_TOMBSTONE, &trust(&fx, PiiChannel::Lan))?;
    assert_eq!(ts.erase_envelope_hash, d::ENVELOPE_HASH_ERASE);
    assert_eq!(ts.erased_at, d::ERASED_AT);
    Ok(())
}
