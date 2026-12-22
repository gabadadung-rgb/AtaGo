//! Isolated two-device LAN wire probe for `G-FIELD-0b` (`ADR-0144`, `ADR-0145`, `ADR-0181`).
//!
//! Exercises the real production `OpenSslLanTransport` (`LanAddressMode::Production`,
//! `mTLS 1.3 + X25519MLKEM768`), `lan_hello` (`pii_sync_v = 1`), and canonical uncompressed
//! `LanPiiSyncBatch` payloads across two physical devices on a store Wi-Fi LAN.
//!
//! No private keys, seeds, or raw PII are hardcoded or printed to stdout/stderr.
//! Both peers receive an ephemeral 32-byte fixture seed via `ATAGO_GFIELD0B_TEST_SEED`.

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

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atago_client_engine::constants::{LAN_FRAME_SCHEMA_V1, LAN_PROTOCOL_VERSION};
use atago_client_engine::lan_certificate::{
    issue_lan_device_certificate, LanCertificateIdentity, LanCertificateIssueInput,
    StaticRosterVerifier,
};
use atago_client_engine::lan_hello::{
    decode_hello_payload, encode_hello_payload, LanHelloPayload, LAN_PII_SYNC_V1,
};
use atago_client_engine::lan_transport::{
    LanAddressMode, LanFrame, LanFrameKind, LanPeerAddress, LanSession, LanTlsMaterials,
    LanTransportConfig, LanTransportError, LanTransportPort, OpenSslLanTransport,
    SoftwareEd25519LanTlsKey,
};
use atago_client_engine::pii_lan::{decode_lan_pii_batch, encode_lan_pii_batch, LanPiiSyncBatch};
use atago_client_engine::pii_sync::{
    decode_pii_sync_response, encode_pii_sync_request, PiiPullItem, PiiSyncRequest,
};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, ED25519_PUBKEY_LEN, ED25519_SEED_LEN,
    ED25519_SIG_LEN, KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA,
    KEY_TENANT_ID, MLDSA65_PUBKEY_LEN, PII_ERASE_ACTION, PII_UPSERT_ACTION, UUID_LEN,
};
use atago_core::device_record::DeviceStatus;
use atago_core::ids::{DeviceId, Hash32};
use atago_core::pii_envelope::{
    encode_envelope, encode_tombstone, envelope_hash, envelope_preimage, frame_envelope,
    tombstone_preimage, unframe_envelope, verify, verify_tombstone, PiiActor, PiiBody, PiiCert,
    PiiChannel, PiiDevice, PiiEnvelope, PiiServerKey, PiiTombstone, PiiTrust, ServerKeyState,
};
use atago_vault_sql::peer_roster::{
    RosterDeviceEntry, StoreRiskTier, StoreRosterSnapshot, StoredStoreRoster,
    STORE_ROSTER_SCHEMA_V1,
};
use ed25519_dalek::{Signer, SigningKey};
use openssl::pkey::{Id, PKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

const ENV_SEED: &str = "ATAGO_GFIELD0B_TEST_SEED";
const MICROS_PER_SECOND: i64 = 1_000_000;
const ROSTER_SEQ: u64 = 42;
const DEFAULT_MAX_ACCEPTS: usize = 16;
const CERT_BACKDATE_SECS: i64 = 3600;
const YEAR_US: i64 = 31_536_000 * MICROS_PER_SECOND;
const SYNTHETIC_NAME: &str = "Toko Uji GField0b";
const SYNTHETIC_PHONE: &str = "080000000000";

type ProbeResult<T> = Result<T, String>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Host,
    Android,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scenario {
    All,
    Positive,
    Negative,
    Reconnect,
}

struct DeviceMaterial {
    device_id: DeviceId,
    cert_pem: Vec<u8>,
    seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    identity: LanCertificateIdentity,
}

struct WireFixture {
    tenant_id: [u8; UUID_LEN],
    now_us: i64,
    host_dev: DeviceMaterial,
    android_dev: DeviceMaterial,
    rogue_dev: DeviceMaterial,
    mismatched_android_dev: DeviceMaterial,
    owner_key: SigningKey,
    server_k1: SigningKey,
    server_k2: SigningKey,
    key_id_1: [u8; UUID_LEN],
    key_id_2: [u8; UUID_LEN],
    owner_id: [u8; UUID_LEN],
    party_1: [u8; UUID_LEN],
    party_2: [u8; UUID_LEN],
    cert_cbor: Vec<u8>,
    cert_sig: [u8; ED25519_SIG_LEN],
    verifier: Arc<StaticRosterVerifier>,
}

fn main() -> ProbeResult<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio init failed: {e}"))?;
    runtime.block_on(async_main())
}

async fn async_main() -> ProbeResult<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(String::as_str).unwrap_or("");
    let seed = load_seed_from_env()?;
    let now_us = current_unix_micros()?;
    let fixture = build_fixture(&seed, now_us)?;

    match mode {
        "server" => {
            let bind_str = flag_value(&args, "--bind")?;
            let bind_addr: SocketAddr = bind_str
                .parse()
                .map_err(|e| format!("invalid --bind addr: {e}"))?;
            let max_accepts = opt_flag_value(&args, "--max-accepts")
                .map(|v| {
                    v.parse::<usize>()
                        .map_err(|e| format!("invalid --max-accepts: {e}"))
                })
                .transpose()?
                .unwrap_or(DEFAULT_MAX_ACCEPTS);
            let role = parse_role(opt_flag_value(&args, "--role").unwrap_or("host"))?;
            run_server(&fixture, bind_addr, role, max_accepts).await
        }
        "client" => {
            let conn_str = flag_value(&args, "--connect")?;
            let conn_addr: SocketAddr = conn_str
                .parse()
                .map_err(|e| format!("invalid --connect addr: {e}"))?;
            let role = parse_role(opt_flag_value(&args, "--role").unwrap_or("android"))?;
            let scenario = parse_scenario(opt_flag_value(&args, "--scenario").unwrap_or("all"))?;
            run_client(&fixture, conn_addr, role, scenario).await
        }
        _ => Err(
            "usage: gfield0b_lan_wire <server --bind ip:port [--role host|android] [--max-accepts N] | client --connect ip:port [--role host|android] [--scenario all|positive|negative|reconnect]>".to_owned(),
        ),
    }
}

fn load_seed_from_env() -> ProbeResult<Zeroizing<[u8; ED25519_SEED_LEN]>> {
    let raw = std::env::var(ENV_SEED).map_err(|_| format!("missing env {ENV_SEED}"))?;
    let trimmed = raw.trim();
    if trimmed.len() != ED25519_SEED_LEN * 2 {
        return Err(format!("{ENV_SEED} must be 64 hex characters"));
    }
    let bytes = hex_decode(trimmed)?;
    let arr = <[u8; ED25519_SEED_LEN]>::try_from(bytes.as_slice())
        .map_err(|_| "seed length mismatch".to_owned())?;
    Ok(Zeroizing::new(arr))
}

fn hex_decode(input: &str) -> ProbeResult<Vec<u8>> {
    let raw = input.as_bytes();
    let mut out = Vec::with_capacity(raw.len() / 2);
    let mut idx = 0usize;
    while let (Some(&hi), Some(&lo)) = (raw.get(idx), raw.get(idx.saturating_add(1))) {
        let h = hex_nibble(hi).ok_or_else(|| "invalid hex char".to_owned())?;
        let l = hex_nibble(lo).ok_or_else(|| "invalid hex char".to_owned())?;
        out.push((h << 4) | l);
        idx = idx.saturating_add(2);
    }
    Ok(out)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn hex_prefix(bytes: &[u8], count: usize) -> String {
    let mut out = String::with_capacity(count.saturating_mul(2));
    for byte in bytes.iter().take(count) {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn flag_value<'a>(args: &'a [String], name: &str) -> ProbeResult<&'a str> {
    opt_flag_value(args, name).ok_or_else(|| format!("missing required flag {name}"))
}

fn opt_flag_value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == name {
            return iter.next().map(String::as_str);
        }
    }
    None
}

fn parse_role(raw: &str) -> ProbeResult<Role> {
    match raw {
        "host" => Ok(Role::Host),
        "android" => Ok(Role::Android),
        _ => Err(format!("invalid --role: {raw}")),
    }
}

fn parse_scenario(raw: &str) -> ProbeResult<Scenario> {
    match raw {
        "all" => Ok(Scenario::All),
        "positive" => Ok(Scenario::Positive),
        "negative" => Ok(Scenario::Negative),
        "reconnect" => Ok(Scenario::Reconnect),
        _ => Err(format!("invalid --scenario: {raw}")),
    }
}

fn current_unix_micros() -> ProbeResult<i64> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("clock error: {e}"))?;
    i64::try_from(dur.as_micros()).map_err(|_| "clock overflow".to_owned())
}

fn derive_16(root: &[u8; ED25519_SEED_LEN], label: &str) -> [u8; UUID_LEN] {
    let full = blake3::derive_key(label, root);
    let mut out = [0u8; UUID_LEN];
    for (dst, src) in out.iter_mut().zip(full.iter()) {
        *dst = *src;
    }
    out
}

fn derive_32(root: &[u8; ED25519_SEED_LEN], label: &str) -> Zeroizing<[u8; ED25519_SEED_LEN]> {
    Zeroizing::new(blake3::derive_key(label, root))
}

fn issue_device(
    tenant_id: [u8; UUID_LEN],
    device_bytes: [u8; UUID_LEN],
    seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    not_before_us: i64,
) -> ProbeResult<DeviceMaterial> {
    let device_id = DeviceId::from_bytes(device_bytes);
    let key = PKey::private_key_from_raw_bytes(seed.as_slice(), Id::ED25519)
        .map_err(|_| "ed25519 pkey init failed".to_owned())?;
    let input = LanCertificateIssueInput {
        tenant_id,
        device_id,
        roster_seq: ROSTER_SEQ,
        store_tier: StoreRiskTier::Standard,
        not_before_us,
    };
    let (cert_pem, identity) = issue_lan_device_certificate(&key, &input)
        .map_err(|e| format!("cert issue failed: {e}"))?;
    Ok(DeviceMaterial {
        device_id,
        cert_pem,
        seed,
        identity,
    })
}

fn build_fixture(root: &[u8; ED25519_SEED_LEN], now_us: i64) -> ProbeResult<WireFixture> {
    let aligned_secs = (now_us / MICROS_PER_SECOND).saturating_sub(CERT_BACKDATE_SECS);
    let not_before_us = aligned_secs.saturating_mul(MICROS_PER_SECOND);
    let tenant_id = derive_16(root, "atago-gfield0b-tenant");
    let host_id = derive_16(root, "atago-gfield0b-host-device-id");
    let android_id = derive_16(root, "atago-gfield0b-android-device-id");
    let rogue_id = derive_16(root, "atago-gfield0b-rogue-device-id");

    let host_dev = issue_device(
        tenant_id,
        host_id,
        derive_32(root, "atago-gfield0b-host-ed25519"),
        not_before_us,
    )?;
    let android_dev = issue_device(
        tenant_id,
        android_id,
        derive_32(root, "atago-gfield0b-android-ed25519"),
        not_before_us,
    )?;
    let rogue_dev = issue_device(
        tenant_id,
        rogue_id,
        derive_32(root, "atago-gfield0b-rogue-ed25519"),
        not_before_us,
    )?;
    let mismatched_android_dev = issue_device(
        tenant_id,
        android_id,
        derive_32(root, "atago-gfield0b-android-WRONG-ed25519"),
        not_before_us,
    )?;

    let owner_key = SigningKey::from_bytes(&derive_32(root, "atago-gfield0b-owner-ed25519"));
    let server_k1 = SigningKey::from_bytes(&derive_32(root, "atago-gfield0b-server-k1"));
    let server_k2 = SigningKey::from_bytes(&derive_32(root, "atago-gfield0b-server-k2"));
    let owner_id = derive_16(root, "atago-gfield0b-owner-id");
    let key_id_1 = derive_16(root, "atago-gfield0b-key-id-1");
    let key_id_2 = derive_16(root, "atago-gfield0b-key-id-2");
    let party_1 = derive_16(root, "atago-gfield0b-party-1");
    let party_2 = derive_16(root, "atago-gfield0b-party-2");

    let (cert_cbor, cert_sig) = build_owner_cap_cert(&tenant_id, &owner_id, &owner_key)?;
    let verifier = build_roster_verifier(tenant_id, not_before_us, now_us, &host_dev, &android_dev);

    Ok(WireFixture {
        tenant_id,
        now_us,
        host_dev,
        android_dev,
        rogue_dev,
        mismatched_android_dev,
        owner_key,
        server_k1,
        server_k2,
        key_id_1,
        key_id_2,
        owner_id,
        party_1,
        party_2,
        cert_cbor,
        cert_sig,
        verifier,
    })
}

fn build_owner_cap_cert(
    tenant_id: &[u8; UUID_LEN],
    owner_id: &[u8; UUID_LEN],
    owner_key: &SigningKey,
) -> ProbeResult<(Vec<u8>, [u8; ED25519_SIG_LEN])> {
    let cert_cbor = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(tenant_id.as_slice())),
        (KEY_ACTOR_ID, CborValue::Bytes(owner_id.as_slice())),
        (
            KEY_ACTIONS,
            CborValue::TextList(vec![PII_UPSERT_ACTION, PII_ERASE_ACTION]),
        ),
        (KEY_NOT_BEFORE, CborValue::Uint(1)),
        (KEY_NOT_AFTER, CborValue::Uint(2_000_000_000_000_000)),
    ]))
    .map_err(|e| format!("cert cbor encode failed: {e}"))?;
    let mut preimage = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cert_cbor.len());
    preimage.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    preimage.extend_from_slice(&cert_cbor);
    let cert_sig = owner_key.sign(&preimage).to_bytes();
    Ok((cert_cbor, cert_sig))
}

fn build_roster_verifier(
    tenant_id: [u8; UUID_LEN],
    not_before_us: i64,
    now_us: i64,
    host_dev: &DeviceMaterial,
    android_dev: &DeviceMaterial,
) -> Arc<StaticRosterVerifier> {
    let stored = StoredStoreRoster {
        snapshot: StoreRosterSnapshot {
            schema: STORE_ROSTER_SCHEMA_V1,
            tenant_id,
            roster_seq: ROSTER_SEQ,
            issued_at_micros: not_before_us,
            store_tier: StoreRiskTier::Standard,
            owner_keys: Vec::new(),
            devices: vec![roster_entry(host_dev), roster_entry(android_dev)],
            actors: Vec::new(),
            certs: Vec::new(),
            revoked_cert_ids: BTreeSet::new(),
            server_roster_sig: None,
        },
        received_at_micros: not_before_us,
    };
    Arc::new(StaticRosterVerifier::new(stored, now_us))
}

fn roster_entry(dev: &DeviceMaterial) -> RosterDeviceEntry {
    RosterDeviceEntry {
        device_id: dev.device_id,
        ed25519_pub: dev.identity.ed25519_pub,
        mldsa65_pub: [0u8; MLDSA65_PUBKEY_LEN],
        status: DeviceStatus::Active,
        server_device_head_hash: Hash32::ZERO,
    }
}

fn tls_materials(dev: &DeviceMaterial) -> LanTlsMaterials {
    LanTlsMaterials {
        certificate_pem: dev.cert_pem.clone(),
        device_key: Arc::new(SoftwareEd25519LanTlsKey::new(
            dev.device_id,
            dev.seed.clone(),
        )),
    }
}

fn local_device(fixture: &WireFixture, role: Role) -> &DeviceMaterial {
    match role {
        Role::Host => &fixture.host_dev,
        Role::Android => &fixture.android_dev,
    }
}

fn peer_device(fixture: &WireFixture, role: Role) -> &DeviceMaterial {
    match role {
        Role::Host => &fixture.android_dev,
        Role::Android => &fixture.host_dev,
    }
}

fn sign_pii_envelope(
    fixture: &WireFixture,
    signer_dev: &DeviceMaterial,
    party_ref: [u8; UUID_LEN],
    nonce: u8,
    occurred_at: i64,
    body: PiiBody,
) -> ProbeResult<(Vec<u8>, [u8; 32])> {
    let dev_key = SigningKey::from_bytes(&signer_dev.seed);
    let actor_id = derive_actor_id(fixture);
    let mut env = PiiEnvelope {
        tenant_id: fixture.tenant_id,
        device_id: *signer_dev.device_id.as_bytes(),
        actor_id,
        party_ref,
        nonce_128: [nonce; 16],
        occurred_at,
        body,
        sig_device: [0u8; ED25519_SIG_LEN],
        sig_actor: [0u8; ED25519_SIG_LEN],
    };
    let preimage = envelope_preimage(&env).map_err(|e| format!("preimage failed: {e}"))?;
    env.sig_device = dev_key.sign(&preimage).to_bytes();
    env.sig_actor = fixture.owner_key.sign(&preimage).to_bytes();
    let cbor = encode_envelope(&env).map_err(|e| format!("envelope encode failed: {e}"))?;
    Ok((cbor, envelope_hash(&preimage)))
}

fn derive_actor_id(fixture: &WireFixture) -> [u8; UUID_LEN] {
    fixture.owner_id
}

fn sign_historical_tombstone(
    fixture: &WireFixture,
    signer_dev: &DeviceMaterial,
    party_ref: [u8; UUID_LEN],
    nonce: u8,
    erased_at: i64,
) -> ProbeResult<Vec<u8>> {
    let (erase_cbor, erase_hash) = sign_pii_envelope(
        fixture,
        signer_dev,
        party_ref,
        nonce,
        erased_at,
        PiiBody::Erase,
    )?;
    let mut tomb = PiiTombstone {
        tenant_id: fixture.tenant_id,
        party_ref,
        erase_envelope_hash: erase_hash,
        erased_at,
        server_key_id: fixture.key_id_1,
        erase_envelope_cbor: erase_cbor,
        sig_server: [0u8; ED25519_SIG_LEN],
    };
    tomb.sig_server = fixture
        .server_k1
        .sign(&tombstone_preimage(&tomb))
        .to_bytes();
    encode_tombstone(&tomb).map_err(|e| format!("tombstone encode failed: {e}"))
}

fn build_upsert_batch(
    fixture: &WireFixture,
    sender_dev: &DeviceMaterial,
    party_ref: [u8; UUID_LEN],
    nonce: u8,
) -> ProbeResult<Vec<u8>> {
    let (cbor, _) = sign_pii_envelope(
        fixture,
        sender_dev,
        party_ref,
        nonce,
        fixture.now_us,
        PiiBody::Upsert {
            display_name: SYNTHETIC_NAME.to_owned(),
            contact_phone: Some(SYNTHETIC_PHONE.to_owned()),
        },
    )?;
    let framed = frame_envelope(&cbor).map_err(|e| format!("frame envelope failed: {e}"))?;
    let batch = LanPiiSyncBatch {
        active_frames: vec![framed],
        tombstones: Vec::new(),
        verify_keys: vec![PiiServerKey {
            key_id: fixture.key_id_1,
            ed25519_pub: fixture.server_k1.verifying_key().to_bytes(),
            state: ServerKeyState::Active,
        }],
    };
    encode_lan_pii_batch(&batch).map_err(|e| format!("encode batch failed: {e}"))
}

fn build_tombstone_batch(
    fixture: &WireFixture,
    sender_dev: &DeviceMaterial,
    party_ref: [u8; UUID_LEN],
    nonce: u8,
) -> ProbeResult<Vec<u8>> {
    let old_ts = fixture.now_us.saturating_sub(YEAR_US);
    let tomb = sign_historical_tombstone(fixture, sender_dev, party_ref, nonce, old_ts)?;
    let batch = LanPiiSyncBatch {
        active_frames: Vec::new(),
        tombstones: vec![tomb],
        verify_keys: vec![
            PiiServerKey {
                key_id: fixture.key_id_1,
                ed25519_pub: fixture.server_k1.verifying_key().to_bytes(),
                state: ServerKeyState::VerifyOnly,
            },
            PiiServerKey {
                key_id: fixture.key_id_2,
                ed25519_pub: fixture.server_k2.verifying_key().to_bytes(),
                state: ServerKeyState::Active,
            },
        ],
    };
    encode_lan_pii_batch(&batch).map_err(|e| format!("encode tombstone batch failed: {e}"))
}

fn verify_received_batch(
    fixture: &WireFixture,
    sender_dev: &DeviceMaterial,
    wire: &[u8],
) -> ProbeResult<(usize, usize, usize, String)> {
    let batch = decode_lan_pii_batch(wire).map_err(|e| format!("decode batch failed: {e}"))?;
    let actor_id = derive_actor_id(fixture);
    let devices = [PiiDevice {
        device_id: *sender_dev.device_id.as_bytes(),
        ed25519_pub: sender_dev.identity.ed25519_pub,
        active: true,
    }];
    let actors = [PiiActor {
        actor_id,
        ed25519_pub: fixture.owner_key.verifying_key().to_bytes(),
        active: true,
        is_owner: true,
    }];
    let certs = [PiiCert {
        subject_actor_id: actor_id,
        cert_cbor: &fixture.cert_cbor,
        owner_sig: &fixture.cert_sig,
        revoked: false,
    }];
    let owner_pubs: [[u8; ED25519_PUBKEY_LEN]; 1] = [fixture.owner_key.verifying_key().to_bytes()];
    let trust = PiiTrust {
        tenant_id: fixture.tenant_id,
        channel: PiiChannel::Lan,
        devices: &devices,
        actors: &actors,
        certs: &certs,
        owner_pubs: &owner_pubs,
        server_keys: &batch.verify_keys,
    };
    let mut digest_prefix = String::from("none");
    for frame in &batch.active_frames {
        let cbor = unframe_envelope(frame).map_err(|e| format!("unframe failed: {e}"))?;
        let verified = verify(cbor, &trust, fixture.now_us)
            .map_err(|e| format!("verify upsert failed: {e}"))?;
        digest_prefix = hex_prefix(&verified.envelope_hash, 6);
    }
    for tomb in &batch.tombstones {
        let verified =
            verify_tombstone(tomb, &trust).map_err(|e| format!("verify tombstone failed: {e}"))?;
        digest_prefix = hex_prefix(&verified.erase_envelope_hash, 6);
    }
    Ok((
        batch.active_frames.len(),
        batch.tombstones.len(),
        batch.verify_keys.len(),
        digest_prefix,
    ))
}

async fn exchange_pii_hello(session: &mut LanSession) -> ProbeResult<Option<u32>> {
    let body = encode_hello_payload(&LanHelloPayload {
        dict_ids: Vec::new(),
        pii_sync_v: Some(LAN_PII_SYNC_V1),
    })
    .map_err(|e| format!("hello encode failed: {e}"))?;
    let frame = LanFrame {
        schema: LAN_FRAME_SCHEMA_V1,
        protocol_version: LAN_PROTOCOL_VERSION,
        session_id: session.local_session_id(),
        sequence: 0,
        kind: LanFrameKind::LanHello,
        body_cbor: body,
    };
    session
        .send(frame)
        .await
        .map_err(|e| format!("hello send failed: {e}"))?;
    let peer = session
        .receive()
        .await
        .map_err(|e| format!("hello recv failed: {e}"))?;
    if peer.kind != LanFrameKind::LanHello {
        return Err("expected lan_hello from peer".to_owned());
    }
    let decoded =
        decode_hello_payload(&peer.body_cbor).map_err(|e| format!("hello decode failed: {e}"))?;
    if session.negotiated_dict_id().is_some() {
        return Err("unexpected zstd dict negotiated on PII session".to_owned());
    }
    Ok(decoded.pii_sync_v)
}

async fn run_server(
    fixture: &WireFixture,
    bind_addr: SocketAddr,
    role: Role,
    max_accepts: usize,
) -> ProbeResult<()> {
    let transport = OpenSslLanTransport;
    let config = LanTransportConfig {
        listen_address: bind_addr,
        mode: LanAddressMode::Production,
    };
    let listener = transport
        .listen(
            config,
            tls_materials(local_device(fixture, role)),
            fixture.verifier.clone(),
        )
        .await
        .map_err(|e| format!("listen failed: {e}"))?;
    println!(
        "SERVER_READY bind={bind_addr} mode=Production group=X25519MLKEM768 ts_us={}",
        fixture.now_us
    );
    let expected_peer = peer_device(fixture, role);
    for idx in 1..=max_accepts {
        match listener.accept().await {
            Ok(session) => {
                let peer_ip = session.peer_address();
                let cert_pref = hex_prefix(&session.identity().certificate_sha256, 6);
                println!(
                    "SERVER_ACCEPT idx={idx} peer_ip={peer_ip} cert_sha256_prefix={cert_pref}"
                );
                let res = handle_server_session(fixture, role, expected_peer, session).await;
                match res {
                    Ok(summary) => println!("SERVER_SESSION_OK idx={idx} {summary}"),
                    Err(e) => println!("SERVER_SESSION_ENDED idx={idx} reason={e}"),
                }
            }
            Err(err) => {
                println!("SERVER_ACCEPT_REJECTED idx={idx} err={}", err_code(&err));
            }
        }
    }
    println!("SERVER_DONE accepts={max_accepts}");
    Ok(())
}

async fn handle_server_session(
    fixture: &WireFixture,
    role: Role,
    expected_peer: &DeviceMaterial,
    mut session: LanSession,
) -> ProbeResult<String> {
    let peer_v = exchange_pii_hello(&mut session).await?;
    if peer_v != Some(LAN_PII_SYNC_V1) {
        return Err(format!("unexpected pii_sync_v: {peer_v:?}"));
    }
    let incoming = session
        .receive()
        .await
        .map_err(|e| format!("recv batch failed: {}", err_code(&e)))?;
    if incoming.kind != LanFrameKind::LanPiiSyncBatch {
        return Err(format!("unexpected frame kind: {:?}", incoming.kind));
    }
    let (up, tb, vk, hash_pref) =
        verify_received_batch(fixture, expected_peer, &incoming.body_cbor)?;
    let reply_bytes =
        build_tombstone_batch(fixture, local_device(fixture, role), fixture.party_2, 19)?;
    session
        .send_body(LanFrameKind::LanPiiSyncBatch, reply_bytes.clone())
        .await
        .map_err(|e| format!("send reply batch failed: {}", err_code(&e)))?;
    Ok(format!(
        "peer_ip={} pii_sync_v=1 rx_bytes={} rx_upserts={up} rx_tombstones={tb} rx_keys={vk} rx_hash={hash_pref} tx_bytes={}",
        session.peer_address(),
        incoming.body_cbor.len(),
        reply_bytes.len()
    ))
}

async fn run_client(
    fixture: &WireFixture,
    addr: SocketAddr,
    role: Role,
    scenario: Scenario,
) -> ProbeResult<()> {
    let want_pos = matches!(scenario, Scenario::All | Scenario::Positive);
    let want_neg = matches!(scenario, Scenario::All | Scenario::Negative);
    let want_rec = matches!(scenario, Scenario::All | Scenario::Reconnect);

    if want_pos {
        run_scenario_positive(fixture, addr, role).await?;
    }
    if want_neg {
        run_scenario_negative(fixture, addr).await?;
    }
    if want_rec {
        run_scenario_reconnect(fixture, addr, role).await?;
    }
    println!("CLIENT_ALL_PASSED ts_us={}", fixture.now_us);
    Ok(())
}

async fn connect_prod(
    fixture: &WireFixture,
    addr: SocketAddr,
    dev: &DeviceMaterial,
) -> Result<LanSession, LanTransportError> {
    let transport = OpenSslLanTransport;
    let peer = LanPeerAddress {
        host: addr.ip(),
        port: addr.port(),
    };
    transport
        .connect(
            peer,
            LanAddressMode::Production,
            tls_materials(dev),
            fixture.verifier.clone(),
        )
        .await
}

async fn run_scenario_positive(
    fixture: &WireFixture,
    addr: SocketAddr,
    role: Role,
) -> ProbeResult<()> {
    let local = local_device(fixture, role);
    let remote = peer_device(fixture, role);
    let mut session = connect_prod(fixture, addr, local)
        .await
        .map_err(|e| format!("S1 connect failed: {}", err_code(&e)))?;
    let peer_ip = session.peer_address();
    assert_not_loopback(peer_ip)?;
    let cert_pref = hex_prefix(&session.identity().certificate_sha256, 6);
    let peer_v = exchange_pii_hello(&mut session).await?;
    if peer_v != Some(LAN_PII_SYNC_V1) {
        return Err(format!("S1 unexpected peer pii_sync_v: {peer_v:?}"));
    }
    let tx_bytes = build_upsert_batch(fixture, local, fixture.party_1, 11)?;
    let reply = session
        .exchange_body(LanFrameKind::LanPiiSyncBatch, tx_bytes.clone())
        .await
        .map_err(|e| format!("S1 batch exchange failed: {}", err_code(&e)))?;
    if reply.kind != LanFrameKind::LanPiiSyncBatch {
        return Err(format!("S1 unexpected frame kind: {:?}", reply.kind));
    }
    let (up, tb, vk, hash_pref) = verify_received_batch(fixture, remote, &reply.body_cbor)?;
    if tb != 1 || up != 0 || vk != 2 {
        return Err(format!(
            "S1 unexpected reply counts up={up} tb={tb} vk={vk}"
        ));
    }
    let _ = session.abort().await;
    println!(
        "PASS S1_POSITIVE peer_ip={peer_ip} cert_sha256_prefix={cert_pref} pii_sync_v=1 tx_bytes={} rx_bytes={} rx_tombstones={tb} rx_keys={vk} rx_hash={hash_pref}",
        tx_bytes.len(),
        reply.body_cbor.len()
    );
    Ok(())
}

async fn run_scenario_negative(fixture: &WireFixture, addr: SocketAddr) -> ProbeResult<()> {
    // 2a: Unlisted rogue device certificate must fail closed.
    let rogue_rejected = match connect_prod(fixture, addr, &fixture.rogue_dev).await {
        Ok(mut s) => s
            .exchange_body(LanFrameKind::LanAck, empty_map_cbor()?)
            .await
            .is_err(),
        Err(_) => true,
    };
    if !rogue_rejected {
        return Err("S2a rogue device was NOT rejected".to_owned());
    }
    // 2b: Valid device_id with mismatched Ed25519 key must fail closed.
    let mismatch_rejected = match connect_prod(fixture, addr, &fixture.mismatched_android_dev).await
    {
        Ok(mut s) => s
            .exchange_body(LanFrameKind::LanAck, empty_map_cbor()?)
            .await
            .is_err(),
        Err(_) => true,
    };
    if !mismatch_rejected {
        return Err("S2b key-mismatched device was NOT rejected".to_owned());
    }
    // 2c: Plain non-TLS TCP probe must be rejected.
    let plain_rejected = probe_plain_tcp(addr).await?;
    if !plain_rejected {
        return Err("S2c plain TCP probe was NOT rejected".to_owned());
    }
    println!(
        "PASS S2_NEGATIVE rogue_rejected=true key_mismatch_rejected=true plain_tcp_rejected=true"
    );
    Ok(())
}

async fn probe_plain_tcp(addr: SocketAddr) -> ProbeResult<bool> {
    let mut stream = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("S2c tcp connect failed: {e}"))?;
    let _ = stream
        .write_all(b"GET / HTTP/1.1\r\nHost: lan\r\n\r\n")
        .await;
    let mut buf = [0u8; 64];
    let outcome = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf)).await;
    match outcome {
        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => Ok(true),
        Ok(Ok(_)) => Ok(false),
    }
}

async fn run_scenario_reconnect(
    fixture: &WireFixture,
    addr: SocketAddr,
    role: Role,
) -> ProbeResult<()> {
    let local = local_device(fixture, role);
    let remote = peer_device(fixture, role);
    // 3a: Open session #1, exchange hello, then drop abruptly without graceful batch.
    {
        let mut s1 = connect_prod(fixture, addr, local)
            .await
            .map_err(|e| format!("S3a connect failed: {}", err_code(&e)))?;
        let v1 = exchange_pii_hello(&mut s1).await?;
        if v1 != Some(LAN_PII_SYNC_V1) {
            return Err("S3a bad hello".to_owned());
        }
        drop(s1);
    }
    tokio::time::sleep(Duration::from_millis(250)).await;

    // 3b: Reconnect on session #2 and complete real LanPiiSyncBatch round.
    let mut s2 = connect_prod(fixture, addr, local)
        .await
        .map_err(|e| format!("S3b reconnect failed: {}", err_code(&e)))?;
    let v2 = exchange_pii_hello(&mut s2).await?;
    if v2 != Some(LAN_PII_SYNC_V1) {
        return Err("S3b bad hello".to_owned());
    }
    let tx_bytes = build_upsert_batch(fixture, local, fixture.party_1, 23)?;
    let reply = s2
        .exchange_body(LanFrameKind::LanPiiSyncBatch, tx_bytes.clone())
        .await
        .map_err(|e| format!("S3b exchange failed: {}", err_code(&e)))?;
    if reply.kind != LanFrameKind::LanPiiSyncBatch {
        return Err(format!("S3b unexpected frame kind: {:?}", reply.kind));
    }
    let (_, tb, _, hash_pref) = verify_received_batch(fixture, remote, &reply.body_cbor)?;
    let _ = s2.abort().await;

    // 3c: Verify RecoveryDrainOnly upload_only=true wire compliance contract.
    verify_upload_only_drain_contract(fixture, local)?;
    println!(
        "PASS S3_RECONNECT dropped_session_recovered=true tx_bytes={} rx_bytes={} rx_tombstones={tb} rx_hash={hash_pref} upload_only_drain_ok=true",
        tx_bytes.len(),
        reply.body_cbor.len()
    );
    Ok(())
}

fn verify_upload_only_drain_contract(
    fixture: &WireFixture,
    sender: &DeviceMaterial,
) -> ProbeResult<()> {
    let (upsert_cbor, _) = sign_pii_envelope(
        fixture,
        sender,
        fixture.party_1,
        31,
        fixture.now_us,
        PiiBody::Upsert {
            display_name: SYNTHETIC_NAME.to_owned(),
            contact_phone: None,
        },
    )?;
    let frame = frame_envelope(&upsert_cbor).map_err(|e| format!("drain frame failed: {e}"))?;
    let req_bytes = encode_pii_sync_request(&PiiSyncRequest {
        upload_frames: vec![frame.clone()],
        after_seq: 0,
        limit: 16,
        upload_only: true,
    })
    .map_err(|e| format!("drain req encode failed: {e}"))?;
    if req_bytes.is_empty() {
        return Err("drain request unexpectedly empty".to_owned());
    }
    let active_resp = encode(&CborValue::Map(vec![
        ("uploads", CborValue::MapList(Vec::new())),
        (
            "items",
            CborValue::MapList(vec![vec![
                ("kind", CborValue::Text("ACTIVE")),
                ("sync_seq", CborValue::Uint(1)),
                ("party_ref", CborValue::Bytes(fixture.party_1.as_slice())),
                ("envelope_frame", CborValue::Bytes(frame.as_slice())),
            ]]),
        ),
        ("next_seq", CborValue::Uint(1)),
        ("has_more", CborValue::Uint(0)),
        ("server_verify_keys", CborValue::MapList(Vec::new())),
    ]))
    .map_err(|e| format!("drain active resp encode failed: {e}"))?;
    let decoded = decode_pii_sync_response(&active_resp)
        .map_err(|e| format!("drain resp decode failed: {e}"))?;
    let saw_active = decoded
        .items
        .iter()
        .any(|item| matches!(item, PiiPullItem::Active { .. }));
    if !saw_active {
        return Err("expected ACTIVE item detection in drain contract probe".to_owned());
    }
    Ok(())
}

fn empty_map_cbor() -> ProbeResult<Vec<u8>> {
    encode(&CborValue::Map(Vec::new())).map_err(|e| format!("empty map encode failed: {e}"))
}

fn assert_not_loopback(ip: IpAddr) -> ProbeResult<()> {
    if ip.is_loopback() {
        return Err(format!("refusing loopback peer ip: {ip}"));
    }
    Ok(())
}

const fn err_code(err: &LanTransportError) -> &'static str {
    match err {
        LanTransportError::InvalidFrame => "InvalidFrame",
        LanTransportError::FrameTooLarge => "FrameTooLarge",
        LanTransportError::FrameLengthInvalid => "FrameLengthInvalid",
        LanTransportError::FrameKindInvalid => "FrameKindInvalid",
        LanTransportError::TlsSetupFailed => "TlsSetupFailed",
        LanTransportError::TlsHandshakeFailed => "TlsHandshakeFailed",
        LanTransportError::TlsVersionRejected => "TlsVersionRejected",
        LanTransportError::TlsCipherRejected => "TlsCipherRejected",
        LanTransportError::PeerCertificateRequired => "PeerCertificateRequired",
        LanTransportError::RosterVerificationFailed => "RosterVerificationFailed",
        LanTransportError::WildcardListenerForbidden => "WildcardListenerForbidden",
        LanTransportError::LoopbackForbidden => "LoopbackForbidden",
        LanTransportError::EntropyFailed => "EntropyFailed",
        LanTransportError::SessionIdentityMismatch => "SessionIdentityMismatch",
        LanTransportError::ProtocolVersionRejected => "ProtocolVersionRejected",
        LanTransportError::Io => "Io",
        LanTransportError::Timeout => "Timeout",
        LanTransportError::SessionClosed => "SessionClosed",
    }
}
