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
use std::net::SocketAddr;
use std::sync::Arc;

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, ED25519_PUBKEY_LEN, ED25519_SIG_LEN, HASH_LEN, KEY_ACTIONS,
    KEY_ACTOR_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA, KEY_TENANT_ID,
    MAX_CBOR_COLLECTION_ELEMENTS, MLDSA65_PUBKEY_LEN, UUID_LEN,
};
use atago_core::signature::verify_ed25519;
use atago_server::api_error::ServerError;
use atago_server::http_transport::{
    build_jalur_a_router, ApiDbConnector, ServerAppState, CONTENT_ENCODING_ZSTD, HEADER_DEVICE_ID,
    HEADER_TENANT_ID, MEDIA_TYPE_CBOR, ROUTE_SYNC_ROSTER,
};
use atago_server::roster_signer::StoreRosterSigner;
use atago_server::session::{ApiSession, VerifiedApiTx};
use atago_server::store_roster::{
    build_signed_store_roster, RawRosterActor, RawRosterCert, RawRosterDevice, RawRosterOwnerKey,
    RawStoreRosterData, STORE_ROSTER_SCHEMA_V1, STORE_ROSTER_SIG_PREFIX,
};
use atago_server::wire_cbor::decode_roster_request;
use ed25519_dalek::{Signer, SigningKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TENANT_ID: [u8; UUID_LEN] = [0x11; UUID_LEN];
const DEVICE_ID: [u8; UUID_LEN] = [0x22; UUID_LEN];
const ACTOR_ID: [u8; UUID_LEN] = [0x33; UUID_LEN];
const ISSUED_AT_US: i64 = 1_800_000_000_000_000;
const DAY_US: i64 = 24 * 60 * 60 * 1_000_000;

struct MockRosterSigner(SigningKey);

impl StoreRosterSigner for MockRosterSigner {
    fn sign_roster(&self, preimage: &[u8]) -> Result<[u8; ED25519_SIG_LEN], ServerError> {
        Ok(self.0.sign(preimage).to_bytes())
    }
}

struct RejectingSessionConnector;

impl ApiDbConnector for RejectingSessionConnector {
    fn run_in_session<F, T>(&self, _session: &ApiSession, _op: F) -> Result<T, ServerError>
    where
        F: FnOnce(&mut VerifiedApiTx<'_>) -> Result<T, ServerError> + Send,
        T: Send,
    {
        Err(ServerError::SessionNotActive)
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn sample_cert_cbor(
    tenant_id: [u8; 16],
    actor_id: [u8; 16],
    not_before: i64,
    not_after: i64,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let nb = u64::try_from(not_before)?;
    let na = u64::try_from(not_after)?;
    let root = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&tenant_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(&actor_id)),
        (KEY_ACTIONS, CborValue::TextList(vec!["sale"])),
        (KEY_NOT_BEFORE, CborValue::Uint(nb)),
        (KEY_NOT_AFTER, CborValue::Uint(na)),
    ]);
    Ok(encode(&root)?)
}

fn sample_raw_roster(cert_count: usize) -> Result<RawStoreRosterData, Box<dyn std::error::Error>> {
    let mut certs = Vec::with_capacity(cert_count);
    for idx in 0..cert_count {
        let mut cert_id = [0x80u8; 16];
        let idx_bytes = u32::try_from(idx)?.to_be_bytes();
        if let Some(tail) = cert_id.get_mut(12..16) {
            tail.copy_from_slice(&idx_bytes);
        }
        let cert_cbor = sample_cert_cbor(
            TENANT_ID,
            ACTOR_ID,
            ISSUED_AT_US - 10 * DAY_US,
            ISSUED_AT_US + 30 * DAY_US,
        )?;
        certs.push(RawRosterCert {
            cert_id,
            subject_actor_id: ACTOR_ID,
            cert_cbor,
            owner_sig_ed25519: [0x99; ED25519_SIG_LEN],
            revoked: idx == 0,
        });
    }
    Ok(RawStoreRosterData {
        tenant_id: TENANT_ID,
        roster_seq: 7,
        issued_at_micros: ISSUED_AT_US,
        store_tier: "STANDARD".to_owned(),
        owner_keys: vec![RawRosterOwnerKey {
            key_id: [0x44; UUID_LEN],
            ed25519_pub: SigningKey::from_bytes(&[0x45; 32])
                .verifying_key()
                .to_bytes(),
            status: "ACTIVE".to_owned(),
        }],
        devices: vec![RawRosterDevice {
            device_id: DEVICE_ID,
            ed25519_pub: [0x51; ED25519_PUBKEY_LEN],
            mldsa65_pub: vec![0x52; MLDSA65_PUBKEY_LEN],
            status: "ACTIVE".to_owned(),
            server_device_head_hash: [0x53; HASH_LEN],
        }],
        actors: vec![RawRosterActor {
            actor_id: ACTOR_ID,
            ed25519_pub: [0x61; ED25519_PUBKEY_LEN],
            status: "ACTIVE".to_owned(),
        }],
        certs,
    })
}

fn find_field<'a>(entries: &'a [(&'a str, CborValue<'a>)], key: &str) -> Option<&'a CborValue<'a>> {
    entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
}

#[test]
fn build_signed_store_roster_matches_wire_contract_and_sig_preimage() -> TestResult {
    let raw = sample_raw_roster(2)?;
    let signing_key = SigningKey::from_bytes(&[0x7Au8; 32]);
    let roster_pub = signing_key.verifying_key().to_bytes();
    let signer = MockRosterSigner(signing_key);

    let signed_cbor = build_signed_store_roster(&raw, &signer)?;
    let root = decode_deterministic(&signed_cbor)?;
    let CborValue::Map(entries) = root else {
        return Err("root roster bukan map CBOR".into());
    };

    assert_eq!(
        find_field(&entries, "schema"),
        Some(&CborValue::Uint(STORE_ROSTER_SCHEMA_V1))
    );
    assert_eq!(
        find_field(&entries, "roster_seq"),
        Some(&CborValue::Uint(7))
    );
    assert_eq!(
        find_field(&entries, "store_tier"),
        Some(&CborValue::Text("STANDARD"))
    );

    let sig = match find_field(&entries, "server_roster_sig") {
        Some(CborValue::Bytes(b)) => *b,
        _ => return Err("server_roster_sig tidak ada".into()),
    };
    let unsigned_entries: Vec<(&str, CborValue<'_>)> = entries
        .iter()
        .filter(|(k, _)| *k != "server_roster_sig")
        .cloned()
        .collect();
    let unsigned_cbor = encode(&CborValue::Map(unsigned_entries))?;
    let mut preimage = Vec::from(STORE_ROSTER_SIG_PREFIX);
    preimage.extend_from_slice(&unsigned_cbor);
    verify_ed25519(
        &roster_pub,
        &preimage,
        &<[u8; ED25519_SIG_LEN]>::try_from(sig)?,
    )?;

    // Check packed revoked_cert_ids contains cert idx 0
    let mut expected_revoked = [0x80u8; 16];
    if let Some(tail) = expected_revoked.get_mut(12..16) {
        tail.copy_from_slice(&0u32.to_be_bytes());
    }
    assert_eq!(
        find_field(&entries, "revoked_cert_ids"),
        Some(&CborValue::Bytes(&expected_revoked))
    );
    Ok(())
}

#[test]
fn empty_owner_keys_stay_empty_and_bad_mldsa_length_fails_closed() -> TestResult {
    let mut raw = sample_raw_roster(1)?;
    raw.owner_keys.clear();
    let signer = MockRosterSigner(SigningKey::from_bytes(&[0x7B; 32]));

    let bytes = build_signed_store_roster(&raw, &signer)?;
    let CborValue::Map(entries) = decode_deterministic(&bytes)? else {
        return Err("bukan map CBOR".into());
    };
    assert!(matches!(
        find_field(&entries, "owner_keys"),
        Some(CborValue::TextList(items)) if items.is_empty()
    ));

    if let Some(device) = raw.devices.first_mut() {
        device.mldsa65_pub = vec![0x52; 32];
    }
    assert_eq!(
        build_signed_store_roster(&raw, &signer),
        Err(ServerError::InvalidDatabaseValue)
    );
    Ok(())
}

#[test]
fn cert_pruning_runs_only_over_256_and_preserves_revoked_ids() -> TestResult {
    let mut raw = sample_raw_roster(MAX_CBOR_COLLECTION_ELEMENTS)?;
    // Add 3 ancient expired certs (`not_after < issued_at - 90 days`), one of which is revoked.
    for idx in 0..3u32 {
        let mut cert_id = [0xA0u8; 16];
        if let Some(tail) = cert_id.get_mut(12..16) {
            tail.copy_from_slice(&idx.to_be_bytes());
        }
        let ancient_after = ISSUED_AT_US - (120 * DAY_US);
        let cert_cbor = sample_cert_cbor(
            TENANT_ID,
            ACTOR_ID,
            ancient_after - 10 * DAY_US,
            ancient_after,
        )?;
        raw.certs.push(RawRosterCert {
            cert_id,
            subject_actor_id: ACTOR_ID,
            cert_cbor,
            owner_sig_ed25519: [0x88; ED25519_SIG_LEN],
            revoked: idx == 1,
        });
    }

    let signer = MockRosterSigner(SigningKey::from_bytes(&[0x7C; 32]));
    let bytes = build_signed_store_roster(&raw, &signer)?;
    let CborValue::Map(entries) = decode_deterministic(&bytes)? else {
        return Err("bukan map CBOR".into());
    };
    let Some(CborValue::MapList(certs)) = find_field(&entries, "certs") else {
        return Err("certs bukan MapList".into());
    };
    assert_eq!(certs.len(), MAX_CBOR_COLLECTION_ELEMENTS);

    let Some(CborValue::Bytes(revoked_packed)) = find_field(&entries, "revoked_cert_ids") else {
        return Err("revoked_cert_ids tidak ada".into());
    };
    let mut seen = BTreeSet::new();
    for chunk in revoked_packed.chunks_exact(UUID_LEN) {
        seen.insert(<[u8; UUID_LEN]>::try_from(chunk)?);
    }
    assert_eq!(seen.len(), 2);

    // If still > 256 active/recent certs, fail closed
    let extra_cbor = sample_cert_cbor(
        TENANT_ID,
        ACTOR_ID,
        ISSUED_AT_US - DAY_US,
        ISSUED_AT_US + DAY_US,
    )?;
    raw.certs.push(RawRosterCert {
        cert_id: [0xFE; 16],
        subject_actor_id: ACTOR_ID,
        cert_cbor: extra_cbor,
        owner_sig_ed25519: [0x88; ED25519_SIG_LEN],
        revoked: false,
    });
    assert!(build_signed_store_roster(&raw, &signer).is_err());
    Ok(())
}

#[test]
fn decode_roster_request_validates_schema_strictly() -> TestResult {
    let valid = encode(&CborValue::Map(vec![("schema", CborValue::Uint(1))]))?;
    assert_eq!(decode_roster_request(&valid), Ok(()));

    let wrong_schema = encode(&CborValue::Map(vec![("schema", CborValue::Uint(2))]))?;
    assert_eq!(
        decode_roster_request(&wrong_schema),
        Err(ServerError::MalformedWirePayload)
    );

    let extra_key = encode(&CborValue::Map(vec![
        ("extra", CborValue::Uint(1)),
        ("schema", CborValue::Uint(1)),
    ]))?;
    assert_eq!(
        decode_roster_request(&extra_key),
        Err(ServerError::MalformedWirePayload)
    );
    Ok(())
}

async fn send_post_roster(addr: SocketAddr) -> Result<u16, Box<dyn std::error::Error>> {
    let req_cbor = encode(&CborValue::Map(vec![("schema", CborValue::Uint(1))]))?;
    let body = zstd::bulk::compress(&req_cbor, 3)?;
    let sess_hex = hex_lower(&[0xAA; 16]);
    let tenant_hex = hex_lower(&TENANT_ID);
    let device_hex = hex_lower(&DEVICE_ID);
    let lines = [
        format!("POST {ROUTE_SYNC_ROSTER} HTTP/1.1"),
        format!("Host: {addr}"),
        format!("Authorization: Bearer {sess_hex}"),
        format!("{HEADER_TENANT_ID}: {tenant_hex}"),
        format!("{HEADER_DEVICE_ID}: {device_hex}"),
        format!("Content-Type: {MEDIA_TYPE_CBOR}"),
        format!("Content-Encoding: {CONTENT_ENCODING_ZSTD}"),
        format!("Content-Length: {}", body.len()),
        "Connection: close".to_owned(),
    ];
    let head = format!("{}\r\n\r\n", lines.join("\r\n"));
    let mut stream = TcpStream::connect(addr).await?;
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await?;
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await?;
    let text = String::from_utf8_lossy(&resp);
    let status_line = text.lines().next().ok_or("status line kosong")?;
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or("kode HTTP tidak ditemukan")?
        .parse()?;
    Ok(code)
}

#[tokio::test]
async fn http_sync_roster_returns_503_when_signer_unconfigured_and_401_when_configured(
) -> TestResult {
    let state_no_signer = ServerAppState::new(Arc::new(RejectingSessionConnector));
    let listener1 = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let addr1 = listener1.local_addr()?;
    let app1 = build_jalur_a_router(state_no_signer);
    let srv1 = tokio::spawn(async move {
        let _ = axum::serve(listener1, app1).await;
    });
    assert_eq!(send_post_roster(addr1).await?, 503);
    srv1.abort();

    let signer = Arc::new(MockRosterSigner(SigningKey::from_bytes(&[0x7Du8; 32])));
    let state_with_signer =
        ServerAppState::new(Arc::new(RejectingSessionConnector)).with_roster_signer(signer);
    let listener2 = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let addr2 = listener2.local_addr()?;
    let app2 = build_jalur_a_router(state_with_signer);
    let srv2 = tokio::spawn(async move {
        let _ = axum::serve(listener2, app2).await;
    });
    assert_eq!(send_post_roster(addr2).await?, 401);
    srv2.abort();
    Ok(())
}
