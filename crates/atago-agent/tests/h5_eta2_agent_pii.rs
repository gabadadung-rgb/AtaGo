//! Integration tests for `H5-eta2` `atago-agent` loopback HTTP PII side-channel routes.
//!
//! Verifies:
//! - `Cache-Control: no-store` on all PII success and error responses.
//! - Rejects `Content-Encoding: zstd` / `gzip` (`415`), URL query strings (`400`), oversized body (`413`).
//! - Cashier unlocked session can `upsert`, `search` (case-insensitive), `get`.
//! - Locked vault rejects PII routes fail-closed (`423`).
//! - Owner erase route (`POST /api/v1/owner/pii/erase/prepare`) rejects Cashier with `403`.
//! - `POST /api/v1/pii/tombstone/apply` purges active PII & RAM; subsequent upsert returns `409 PARTY_REF_ERASED`.
//! - Zero sentinel leakage (`"Warung Contoh"`, `"0800-0000-0000"`) in error responses.
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing
)]

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::{SystemTime, UNIX_EPOCH};

use atago_agent::{
    AgentConfig, LocalBindMode, LoopbackAgentServer, MemoryActorCredentialStore, PosPeripheralHal,
    PosPrinterTarget, VirtualPinPrompter,
};
use atago_client_engine::{ClientEngineHandle, EngineRuntimeConfig, SystemTimeSource, TimeSource};
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, ED25519_PUBKEY_LEN, ED25519_SEED_LEN,
    ED25519_SIG_LEN, KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA,
    KEY_TENANT_ID, PII_ERASE_ACTION, UUID_LEN,
};
use atago_core::ids::{ActorId, DeviceId};
use atago_core::pii_envelope::{
    encode_envelope, encode_tombstone, envelope_hash, envelope_preimage, tombstone_preimage,
    PiiBody, PiiEnvelope, PiiServerKey, PiiTombstone, ServerKeyState,
};
use atago_core::signer::{
    sign_ed25519_with_seed, SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner,
};
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform,
};
use atago_vault_platform::{provision_secret, FileDeviceSecret, OsEntropy, StaticSecurityAdapter};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_openssl::SslStream;
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TENANT_ID: [u8; UUID_LEN] = [0x22; UUID_LEN];
const DEVICE_BYTES: [u8; UUID_LEN] = [0x11; UUID_LEN];
const DEVICE_SEED: [u8; ED25519_SEED_LEN] = [0x33; ED25519_SEED_LEN];
const CASHIER_BYTES: [u8; UUID_LEN] = [0x44; UUID_LEN];
const CASHIER_SEED: [u8; ED25519_SEED_LEN] = [0x66; ED25519_SEED_LEN];
const OWNER_BYTES: [u8; UUID_LEN] = [0x77; UUID_LEN];
const OWNER_SEED: [u8; ED25519_SEED_LEN] = [0x78; ED25519_SEED_LEN];
const SERVER_KEY_ID: [u8; UUID_LEN] = [0x88; UUID_LEN];
const SERVER_KEY_SEED: [u8; ED25519_SEED_LEN] = [0x89; ED25519_SEED_LEN];
const PARTY_1: [u8; UUID_LEN] = [0x55; UUID_LEN];
const SENTINEL_NAME: &str = "Warung Contoh";
const SENTINEL_PHONE: &str = "0800-0000-0000";

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "atago_h5e2_agent_{label}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct LoopbackClient<'a> {
    addr: SocketAddr,
    ca_path: &'a Path,
    host: &'a str,
    origin: &'a str,
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn pub_from_seed(seed: &[u8; ED25519_SEED_LEN]) -> [u8; ED25519_PUBKEY_LEN] {
    SoftwareEd25519ActorSigner::new(ActorId::from_bytes([0x01; 16]), Zeroizing::new(*seed))
        .public_key_bytes()
}

fn build_tls_connector(ca_path: &Path) -> Result<SslConnector, String> {
    let mut builder = SslConnector::builder(SslMethod::tls_client()).map_err(|e| e.to_string())?;
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|e| e.to_string())?;
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|e| e.to_string())?;
    builder.set_verify(SslVerifyMode::PEER);
    builder.set_ca_file(ca_path).map_err(|e| e.to_string())?;
    Ok(builder.build())
}

fn parse_http_response(raw: &[u8]) -> (u16, String, String) {
    let resp_str = String::from_utf8_lossy(raw).into_owned();
    let (head, body) = resp_str.split_once("\r\n\r\n").unwrap_or((&resp_str, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_owned(), body.to_owned())
}

impl LoopbackClient<'_> {
    async fn send_extra(
        &self,
        method: &str,
        auth_header: &str,
        extra_hdr: &str,
        path: &str,
        body: &str,
    ) -> Result<(u16, String, String), String> {
        let connector = build_tls_connector(self.ca_path)?;
        let tcp = TcpStream::connect(self.addr)
            .await
            .map_err(|e| e.to_string())?;
        let mut cfg = connector.configure().map_err(|e| e.to_string())?;
        cfg.set_use_server_name_indication(false);
        cfg.set_verify_hostname(false);
        cfg.param_mut()
            .set_ip(self.addr.ip())
            .map_err(|e| e.to_string())?;
        let ssl = cfg.into_ssl("127.0.0.1").map_err(|e| e.to_string())?;
        let mut tls = SslStream::new(ssl, tcp).map_err(|e| e.to_string())?;
        Pin::new(&mut tls)
            .connect()
            .await
            .map_err(|e| e.to_string())?;
        let raw_http = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nOrigin: {}\r\n{auth_header}\r\n{extra_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.host,
            self.origin,
            body.len()
        );
        tls.write_all(raw_http.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        tls.flush().await.map_err(|e| e.to_string())?;
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp)
            .await
            .map_err(|e| e.to_string())?;
        Ok(parse_http_response(&resp))
    }

    async fn post(
        &self,
        cookie: &str,
        path: &str,
        body: &str,
    ) -> Result<(u16, String, String), String> {
        self.send_extra("POST", cookie, "", path, body).await
    }
}

fn spawn_test_engine(dir: &Path) -> Result<ClientEngineHandle, String> {
    let device_id = DeviceId::from_bytes(DEVICE_BYTES);
    let secret_path = dir.join("device.secret");
    let mut entropy = OsEntropy::new();
    provision_secret(secret_path.clone(), &mut entropy).map_err(|e| format!("{e:?}"))?;
    let secret_port = FileDeviceSecret::open(secret_path).map_err(|e| format!("{e:?}"))?;
    let security_port = StaticSecurityAdapter::new(
        VaultPlatform::Linux,
        ProtectionLevel::Hardware,
        DevicePasscodeStatus::Enabled,
        Some(DeviceMemoryMib {
            total_mib: 4096,
            available_mib: 2048,
        }),
    );
    let device_signer = SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new(DEVICE_SEED));
    let mut cfg = EngineRuntimeConfig::new(
        "Warung H5 Eta2",
        device_id,
        TENANT_ID,
        dir.join("pin.state"),
        dir.join("dek.blob"),
        dir.join("pos.sqlite"),
    );
    cfg.worker_tick_millis = 20;
    ClientEngineHandle::spawn(
        cfg,
        secret_port,
        security_port,
        device_signer,
        OsEntropy::new(),
        SystemTimeSource::new(),
    )
    .map_err(|e| format!("{e:?}"))
}

fn build_cred_store() -> Result<MemoryActorCredentialStore, String> {
    let now_us = SystemTimeSource::new().now_unix_micros();
    let window = CertValidityWindow::new(
        now_us.saturating_sub(60_000_000),
        now_us.saturating_add(3_600_000_000),
    )
    .map_err(|e| format!("{e:?}"))?;
    let store = MemoryActorCredentialStore::new();
    store
        .register_actor(
            ActorId::from_bytes(CASHIER_BYTES),
            Zeroizing::new(CASHIER_SEED),
            window,
            false,
        )
        .map_err(|e| format!("{e:?}"))?;
    Ok(store)
}

async fn start_agent_server(
    dir: &Path,
    engine: ClientEngineHandle,
) -> Result<LoopbackAgentServer<VirtualPinPrompter, MemoryActorCredentialStore>, String> {
    let hal = PosPeripheralHal::new(PosPrinterTarget::VirtualBuffer(Default::default()), 1000);
    LoopbackAgentServer::start(
        AgentConfig {
            bind_mode: LocalBindMode::LoopbackOnly { port: 0 },
            allowed_origins: Vec::new(),
            static_ui_dir: dir.join("ui"),
            ui_release_pubkey_ed25519: [0u8; 32],
            state_dir: dir.join("state"),
            peripheral_timeout_ms: 1000,
        },
        engine,
        VirtualPinPrompter::with_pin(b"123456"),
        build_cred_store()?,
        hal,
    )
    .await
    .map_err(|e| format!("{e:?}"))
}

fn extract_cookie(headers: &str) -> Result<String, String> {
    headers
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|l| l.split_once(':'))
        .and_then(|(_, v)| v.trim().split(';').next())
        .map(|s| format!("Cookie: {}", s.trim()))
        .ok_or_else(|| "missing session cookie".to_owned())
}

fn assert_no_store_and_no_sentinel(label: &str, headers: &str, body: &str, check_sentinel: bool) {
    let lower = headers.to_ascii_lowercase();
    assert!(
        lower.contains("cache-control: no-store"),
        "{label} missing Cache-Control: no-store: {headers}"
    );
    if check_sentinel {
        assert!(
            !body.contains(SENTINEL_NAME),
            "{label} leaked sentinel name"
        );
        assert!(
            !body.contains(SENTINEL_PHONE),
            "{label} leaked sentinel phone"
        );
    }
}

fn build_tombstone_json(now_us: i64) -> Result<String, Box<dyn std::error::Error>> {
    let mut env = PiiEnvelope {
        tenant_id: TENANT_ID,
        device_id: DEVICE_BYTES,
        actor_id: OWNER_BYTES,
        party_ref: PARTY_1,
        nonce_128: [0x99; 16],
        occurred_at: now_us,
        body: PiiBody::Erase,
        sig_device: [0u8; ED25519_SIG_LEN],
        sig_actor: [0u8; ED25519_SIG_LEN],
    };
    let pre = envelope_preimage(&env).map_err(|e| format!("{e}"))?;
    env.sig_device = sign_ed25519_with_seed(&DEVICE_SEED, &pre);
    env.sig_actor = sign_ed25519_with_seed(&OWNER_SEED, &pre);
    let erase_cbor = encode_envelope(&env).map_err(|e| format!("{e}"))?;
    let mut t = PiiTombstone {
        tenant_id: TENANT_ID,
        party_ref: PARTY_1,
        erase_envelope_hash: envelope_hash(&pre),
        erased_at: now_us,
        server_key_id: SERVER_KEY_ID,
        erase_envelope_cbor: erase_cbor,
        sig_server: [0u8; ED25519_SIG_LEN],
    };
    t.sig_server = sign_ed25519_with_seed(&SERVER_KEY_SEED, &tombstone_preimage(&t));
    let tombstone_cbor = encode_tombstone(&t).map_err(|e| format!("{e}"))?;

    let not_before = u64::try_from(now_us.saturating_sub(60_000_000))?;
    let not_after = u64::try_from(now_us.saturating_add(3_600_000_000))?;
    let cert_cbor = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&TENANT_ID)),
        (KEY_ACTOR_ID, CborValue::Bytes(&OWNER_BYTES)),
        (KEY_ACTIONS, CborValue::TextList(vec![PII_ERASE_ACTION])),
        (KEY_NOT_BEFORE, CborValue::Uint(not_before)),
        (KEY_NOT_AFTER, CborValue::Uint(not_after)),
    ]))?;
    let mut cert_pre = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cert_cbor.len());
    cert_pre.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    cert_pre.extend_from_slice(&cert_cbor);
    let cert_sig = sign_ed25519_with_seed(&OWNER_SEED, &cert_pre);

    Ok(format!(
        "{{\"tombstone_hex\":\"{}\",\"owner_pub_hex\":\"{}\",\"device_id\":\"{}\",\"device_pub_hex\":\"{}\",\"actor_id\":\"{}\",\"actor_pub_hex\":\"{}\",\"actor_is_owner\":true,\"cert_cbor_hex\":\"{}\",\"cert_owner_sig_hex\":\"{}\"}}",
        hex_encode(&tombstone_cbor),
        hex_encode(&pub_from_seed(&OWNER_SEED)),
        hex_encode(&DEVICE_BYTES),
        hex_encode(&pub_from_seed(&DEVICE_SEED)),
        hex_encode(&OWNER_BYTES),
        hex_encode(&pub_from_seed(&OWNER_SEED)),
        hex_encode(&cert_cbor),
        hex_encode(&cert_sig),
    ))
}

#[tokio::test]
async fn agent_pii_routes_enforce_hygiene_auth_and_tombstone_purge() -> TestResult {
    let tmp = TempDir::new("routes")?;
    let engine = spawn_test_engine(&tmp.0)?;
    let server = start_agent_server(&tmp.0, engine.clone()).await?;
    let addr = server.local_addr();
    let host = format!("127.0.0.1:{}", addr.port());
    let origin = format!("https://{host}");
    let ca_path = server.tls_bundle().root_ca_cert_path.clone();
    let client = LoopbackClient {
        addr,
        ca_path: &ca_path,
        host: &host,
        origin: &origin,
    };

    let pair_hdr = format!("X-Atago-Pairing-Token: {}", server.pairing_token());
    let (st_pair, head_pair, _) = client
        .send_extra("POST", &pair_hdr, "", "/api/v1/session/pair", "")
        .await?;
    assert_eq!(st_pair, 200);
    let cookie = extract_cookie(&head_pair)?;

    // Provision (still locked) -> PII routes fail closed with 423 + no-store.
    let (st_prov, _, _) = client.post(&cookie, "/api/v1/vault/provision", "").await?;
    assert_eq!(st_prov, 200);
    let (st_lk, hd_lk, bd_lk) = client
        .post(&cookie, "/api/v1/pii/search", "{\"query\":\"warung\"}")
        .await?;
    assert_eq!(st_lk, 423);
    assert_no_store_and_no_sentinel("locked search", &hd_lk, &bd_lk, true);

    // Hygiene rejections: Content-Encoding zstd/gzip -> 415, query string -> 400, oversized -> 413.
    let (st_zstd, hd_zstd, bd_zstd) = client
        .send_extra(
            "POST",
            &cookie,
            "Content-Encoding: zstd\r\n",
            "/api/v1/pii/search",
            "{}",
        )
        .await?;
    assert_eq!(st_zstd, 415);
    assert_no_store_and_no_sentinel("zstd", &hd_zstd, &bd_zstd, true);

    let (st_gzip, hd_gzip, bd_gzip) = client
        .send_extra(
            "POST",
            &cookie,
            "Content-Encoding: gzip\r\n",
            "/api/v1/pii/search",
            "{}",
        )
        .await?;
    assert_eq!(st_gzip, 415);
    assert_no_store_and_no_sentinel("gzip", &hd_gzip, &bd_gzip, true);

    let (st_qs, hd_qs, bd_qs) = client
        .post(&cookie, "/api/v1/pii/search?query=Warung", "{}")
        .await?;
    assert_eq!(st_qs, 400);
    assert_no_store_and_no_sentinel("query string", &hd_qs, &bd_qs, true);

    let big_body = format!("{{\"query\":\"{}\"}}", "a".repeat(17 * 1024));
    let (st_big, hd_big, bd_big) = client
        .post(&cookie, "/api/v1/pii/search", &big_body)
        .await?;
    assert_eq!(st_big, 413);
    assert_no_store_and_no_sentinel("oversized", &hd_big, &bd_big, true);

    // Unlock cashier -> upsert / search / get succeed.
    let (st_un, _, _) = client.post(&cookie, "/api/v1/vault/unlock", "{}").await?;
    assert_eq!(st_un, 200);
    let now_us = SystemTimeSource::new().now_unix_micros();
    let party_hex = hex_encode(&PARTY_1);
    let upsert_body = format!(
        "{{\"party_ref\":\"{party_hex}\",\"display_name\":\"{SENTINEL_NAME}\",\"contact_phone\":\"{SENTINEL_PHONE}\",\"occurred_at_us\":{now_us}}}"
    );
    let (st_up, hd_up, bd_up) = client
        .post(&cookie, "/api/v1/pii/upsert", &upsert_body)
        .await?;
    assert_eq!(st_up, 200, "upsert failed: {bd_up}");
    assert_no_store_and_no_sentinel("upsert", &hd_up, &bd_up, true);

    let (st_sr, hd_sr, bd_sr) = client
        .post(
            &cookie,
            "/api/v1/pii/search",
            "{\"query\":\"wArUnG\",\"limit\":10}",
        )
        .await?;
    assert_eq!(st_sr, 200);
    assert_no_store_and_no_sentinel("search", &hd_sr, &bd_sr, false);
    assert!(bd_sr.contains(SENTINEL_NAME));

    let get_body = format!("{{\"party_ref\":\"{party_hex}\"}}");
    let (st_get, hd_get, bd_get) = client.post(&cookie, "/api/v1/pii/get", &get_body).await?;
    assert_eq!(st_get, 200);
    assert_no_store_and_no_sentinel("get", &hd_get, &bd_get, false);
    assert!(bd_get.contains("\"ACTIVE\""));

    // Owner erase route rejects Cashier with 403.
    let (st_ow, hd_ow, bd_ow) = client
        .post(&cookie, "/api/v1/owner/pii/erase/prepare", &get_body)
        .await?;
    assert_eq!(st_ow, 403);
    assert_no_store_and_no_sentinel("owner erase", &hd_ow, &bd_ow, true);

    // Install server verify key & apply tombstone -> search/get purged, upsert blocked 409.
    let _ = engine
        .pii_upsert_verify_keys(vec![PiiServerKey {
            key_id: SERVER_KEY_ID,
            ed25519_pub: pub_from_seed(&SERVER_KEY_SEED),
            state: ServerKeyState::Active,
        }])
        .await?;
    let tomb_body = build_tombstone_json(now_us)?;
    let (st_tb, hd_tb, bd_tb) = client
        .post(&cookie, "/api/v1/pii/tombstone/apply", &tomb_body)
        .await?;
    assert_eq!(st_tb, 200, "tombstone apply failed: {bd_tb}");
    assert_no_store_and_no_sentinel("tombstone", &hd_tb, &bd_tb, true);

    let (st_sr2, _, bd_sr2) = client
        .post(&cookie, "/api/v1/pii/search", "{\"query\":\"warung\"}")
        .await?;
    assert_eq!(st_sr2, 200);
    assert!(bd_sr2.contains("\"hits\":[]"));

    let (st_get2, _, bd_get2) = client.post(&cookie, "/api/v1/pii/get", &get_body).await?;
    assert_eq!(st_get2, 200);
    assert!(bd_get2.contains("\"TOMBSTONED\""));

    let (st_up2, hd_up2, bd_up2) = client
        .post(&cookie, "/api/v1/pii/upsert", &upsert_body)
        .await?;
    assert_eq!(st_up2, 409);
    assert!(bd_up2.contains("PARTY_REF_ERASED"));
    assert_no_store_and_no_sentinel("upsert after tombstone", &hd_up2, &bd_up2, true);

    server.shutdown().await;
    engine.shutdown().await;
    Ok(())
}
