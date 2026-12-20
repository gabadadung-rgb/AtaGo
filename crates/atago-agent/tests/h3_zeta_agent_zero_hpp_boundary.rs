//! Negative boundary tests for `atago-agent` Zero-HPP & Owner-vault isolation (`H3-zeta`).
//!
//! Verifies that Cashier IPC routes never leak HPP or H3 Owner-vault tokens, never create
//! `owner_vault.db`, fail closed on Owner-only route probes, and keep `PinPromptPurpose`
//! free of any Owner unlock variant.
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
    AgentConfig, LocalBindMode, LoopbackAgentServer, MemoryActorCredentialStore, PinPromptPurpose,
    PosPeripheralHal, PosPrinterTarget, VirtualPinPrompter,
};
use atago_client_engine::{ClientEngineHandle, EngineRuntimeConfig, SystemTimeSource};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::ids::{ActorId, DeviceId};
use atago_core::signer::SoftwareEd25519DeviceSigner;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform,
};
use atago_vault_platform::{provision_secret, FileDeviceSecret, OsEntropy, StaticSecurityAdapter};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_openssl::SslStream;
use zeroize::Zeroizing;

const FORBIDDEN_IPC_TOKENS: [&str; 14] = [
    "owner_vault",
    "OwnerVault",
    "OwnerGuardedDb",
    "OwnerVaultDb",
    "DEK_owner",
    "owner_snapshot_blob",
    "owner_meta",
    "owner_dek_page",
    "cost_price_minor",
    "unit_cost_minor",
    "margin_minor",
    "biller_cost_minor",
    "min_margin_bps",
    "mac_cost",
];

const OWNER_PROBE_ROUTES: [(&str, &str); 5] = [
    ("POST", "/api/v1/owner/unlock"),
    ("POST", "/api/v1/owner_vault/unlock"),
    ("GET", "/api/v1/owner/state"),
    ("POST", "/api/v1/owner/review/resolve"),
    ("POST", "/api/v1/vault/unlock-owner"),
];

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "atago_h3_zeta_agent_{label}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct LoopbackClient<'a> {
    addr: SocketAddr,
    ca_path: &'a Path,
    host: &'a str,
    origin: &'a str,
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
    async fn send(
        &self,
        method: &str,
        auth_header: &str,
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
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nOrigin: {}\r\n{auth_header}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
}

fn spawn_test_engine(dir: &Path) -> Result<ClientEngineHandle, String> {
    let device_id = DeviceId::from_bytes([0x11; 16]);
    let tenant_id = [0x22; 16];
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
    let device_signer = SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0x33; 32]));
    let mut cfg = EngineRuntimeConfig::new(
        "Warung H3 Zeta",
        device_id,
        tenant_id,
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
    let now_us = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_micros()).unwrap_or(0))
        .unwrap_or(0);
    let window = CertValidityWindow::new(
        now_us.saturating_sub(60_000_000),
        now_us.saturating_add(3_600_000_000),
    )
    .map_err(|e| format!("{e:?}"))?;
    let store = MemoryActorCredentialStore::new();
    store
        .register_actor(
            ActorId::from_bytes([0x44; 16]),
            Zeroizing::new([0x66; 32]),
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

fn assert_no_forbidden_tokens(label: &str, body: &str) {
    for token in FORBIDDEN_IPC_TOKENS {
        assert!(
            !body.contains(token),
            "{label} leaked forbidden token `{token}`: {body}"
        );
    }
}

fn assert_no_owner_vault_file(dir: &Path) -> Result<(), std::io::Error> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            assert!(
                !name.contains("owner_vault"),
                "cashier flow must never create owner vault file: {name}"
            );
        }
        if path.is_dir() {
            assert_no_owner_vault_file(&path)?;
        }
    }
    Ok(())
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

async fn verify_cashier_session_and_status(
    client: &LoopbackClient<'_>,
    pair_token: &str,
) -> Result<String, String> {
    let pair_hdr = format!("X-Atago-Pairing-Token: {pair_token}");
    let (st_pair, head_pair, body_pair) = client
        .send("POST", &pair_hdr, "/api/v1/session/pair", "")
        .await?;
    assert_eq!(st_pair, 200);
    assert_no_forbidden_tokens("pair", &body_pair);
    let cookie = extract_cookie(&head_pair)?;

    for (method, path, body) in [
        ("POST", "/api/v1/vault/provision", ""),
        ("POST", "/api/v1/vault/unlock", "{}"),
        ("GET", "/api/v1/state", ""),
    ] {
        let (st, _, resp) = client.send(method, &cookie, path, body).await?;
        assert_eq!(st, 200, "{path} failed: {resp}");
        assert_no_forbidden_tokens(path, &resp);
    }
    Ok(cookie)
}

async fn verify_owner_routes_fail_closed(
    client: &LoopbackClient<'_>,
    cookie: &str,
) -> Result<(), String> {
    for (method, route) in OWNER_PROBE_ROUTES {
        let (status, _, body) = client.send(method, cookie, route, "{}").await?;
        assert!(
            status >= 400,
            "Owner-only route {method} {route} must fail closed, got {status}: {body}"
        );
        assert_no_forbidden_tokens(route, &body);
    }
    Ok(())
}

#[test]
fn pin_prompt_purpose_has_no_owner_unlock_variant() {
    let variants = [
        PinPromptPurpose::InitialProvision,
        PinPromptPurpose::UnlockCashier,
        PinPromptPurpose::StepUpApproval {
            action_label: "void".to_owned(),
        },
    ];
    for purpose in &variants {
        match purpose {
            PinPromptPurpose::InitialProvision
            | PinPromptPurpose::UnlockCashier
            | PinPromptPurpose::StepUpApproval { .. } => {}
        }
        let title = purpose.dialog_title();
        let msg = purpose.dialog_message();
        assert!(!title.to_ascii_lowercase().contains("owner"));
        assert!(!msg.to_ascii_lowercase().contains("owner"));
        assert_no_forbidden_tokens("PinPromptPurpose.title", title);
        assert_no_forbidden_tokens("PinPromptPurpose.message", &msg);
    }
}

#[tokio::test]
async fn agent_cashier_flows_and_owner_probes_enforce_zero_hpp_and_fail_closed() -> TestResult {
    let tmp = TempDir::new("boundary")?;
    let engine = spawn_test_engine(&tmp.path)?;
    let server = start_agent_server(&tmp.path, engine.clone()).await?;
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
    let cookie = verify_cashier_session_and_status(&client, server.pairing_token()).await?;
    verify_owner_routes_fail_closed(&client, &cookie).await?;
    assert_no_owner_vault_file(&tmp.path)?;
    server.shutdown().await;
    engine.shutdown().await;
    Ok(())
}
