//! End-to-end security & POS lifecycle tests for `atago-agent` (`ADR-0139`).

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use atago_agent::{
    load_verified_static_asset, AgentConfig, AgentError, LanTransportCipherMode, LocalBindMode,
    LoopbackAgentServer, MemoryActorCredentialStore, PosPeripheralHal, PosPrinterTarget,
    VirtualPinPrompter, ESC_POS_DRAWER_KICK_PIN2, ESC_POS_INIT, LOCAL_SESSION_COOKIE_NAME,
    STRICT_WEB_UI_CSP,
};
use atago_client_engine::{ClientEngineHandle, EngineRuntimeConfig, SystemTimeSource};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::ids::{ActorId, DeviceId};
use atago_core::signer::SoftwareEd25519DeviceSigner;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform,
};
use atago_vault_platform::{provision_secret, FileDeviceSecret, OsEntropy, StaticSecurityAdapter};
use ed25519_dalek::{Signer, SigningKey};
use openssl::sha::sha256;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_openssl::SslStream;
use zeroize::Zeroizing;

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "atago_agent_{label}_{}_{nanos}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&dir);
    dir
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: [u8; 16] = *b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn setup_signed_static_ui(ui_dir: &Path) -> [u8; 32] {
    let _ = fs::create_dir_all(ui_dir);
    let html_bytes = b"<!doctype html><html><head><title>AtaGO POS</title></head><body><h1>Kasir AtaGO</h1></body></html>";
    let html_path = ui_dir.join("index.html");
    fs::write(&html_path, html_bytes).expect("write index.html");

    let digest = sha256(html_bytes);
    let manifest = format!("{}  index.html\n", hex_lower(&digest));
    fs::write(ui_dir.join("manifest.txt"), manifest.as_bytes()).expect("write manifest.txt");

    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let sig = signing_key.sign(manifest.as_bytes());
    fs::write(ui_dir.join("manifest.sig"), sig.to_bytes()).expect("write manifest.sig");
    signing_key.verifying_key().to_bytes()
}

async fn send_tls13_raw_request(
    addr: SocketAddr,
    ca_cert_path: &Path,
    raw_http: &str,
) -> Result<(u16, String, String), String> {
    let mut builder = SslConnector::builder(SslMethod::tls_client()).map_err(|e| e.to_string())?;
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|e| e.to_string())?;
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|e| e.to_string())?;
    builder.set_verify(SslVerifyMode::PEER);
    builder
        .set_ca_file(ca_cert_path)
        .map_err(|e| e.to_string())?;
    let connector = builder.build();

    let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let mut cfg = connector.configure().map_err(|e| e.to_string())?;
    cfg.set_use_server_name_indication(false);
    cfg.set_verify_hostname(false);
    cfg.param_mut()
        .set_ip(addr.ip())
        .map_err(|e| e.to_string())?;

    let ssl = cfg.into_ssl("127.0.0.1").map_err(|e| e.to_string())?;
    let mut tls = SslStream::new(ssl, tcp).map_err(|e| e.to_string())?;
    Pin::new(&mut tls)
        .connect()
        .await
        .map_err(|e| e.to_string())?;

    tls.write_all(raw_http.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    tls.flush().await.map_err(|e| e.to_string())?;

    let mut resp = Vec::new();
    tls.read_to_end(&mut resp)
        .await
        .map_err(|e| e.to_string())?;
    let resp_str = String::from_utf8_lossy(&resp).into_owned();
    let (head, body) = resp_str.split_once("\r\n\r\n").unwrap_or((&resp_str, ""));
    let status_line = head.lines().next().unwrap_or("");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    Ok((status_code, head.to_owned(), body.to_owned()))
}

#[test]
fn rejects_insecure_non_loopback_unspecified_bind() {
    let mode = LocalBindMode::LanEncrypted {
        bind_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        port: 8443,
        cipher_mode: LanTransportCipherMode::MutualTls13,
    };
    assert_eq!(
        mode.validated_socket_addr(),
        Err(AgentError::InsecureNonLoopbackBindRejected)
    );
}

#[test]
fn static_ui_enforces_ed25519_manifest_and_blocks_tampering_and_traversal() {
    let dir = unique_temp_dir("static_ui");
    let ui_dir = dir.join("ui");
    let pubkey = setup_signed_static_ui(&ui_dir);

    let ok_asset = load_verified_static_asset(&ui_dir, "/", &pubkey).expect("valid index.html");
    assert_eq!(ok_asset.content_type, "text/html; charset=utf-8");
    assert_eq!(ok_asset.csp_header, STRICT_WEB_UI_CSP);

    // Path traversal attempt must fail closed.
    assert_eq!(
        load_verified_static_asset(&ui_dir, "/../Cargo.toml", &pubkey),
        Err(AgentError::StaticUiIntegrityFailed)
    );

    // Tampering with index.html after signing must fail SHA-256 verification.
    fs::write(ui_dir.join("index.html"), b"<script>evil()</script>").expect("tamper html");
    assert_eq!(
        load_verified_static_asset(&ui_dir, "/index.html", &pubkey),
        Err(AgentError::StaticUiIntegrityFailed)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn end_to_end_pos_lifecycle_over_tls13_loopback() {
    let dir = unique_temp_dir("e2e_pos");
    let ui_dir = dir.join("ui");
    let state_dir = dir.join("agent_state");
    let pubkey = setup_signed_static_ui(&ui_dir);

    let device_id = DeviceId::from_bytes([0x11; 16]);
    let tenant_id = [0x22; 16];
    let secret_path = dir.join("device.secret");
    let mut entropy = OsEntropy::new();
    provision_secret(secret_path.clone(), &mut entropy).expect("provision device secret");
    let secret_port = FileDeviceSecret::open(secret_path).expect("open device secret");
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

    let mut engine_cfg = EngineRuntimeConfig::new(
        "Warung Sembako Berkah",
        device_id,
        tenant_id,
        dir.join("pin.state"),
        dir.join("dek.blob"),
        dir.join("pos.sqlite"),
    );
    engine_cfg.worker_tick_millis = 20;

    let engine = ClientEngineHandle::spawn(
        engine_cfg,
        secret_port,
        security_port,
        device_signer,
        OsEntropy::new(),
        SystemTimeSource::new(),
    )
    .expect("spawn engine");

    let cashier_id = ActorId::from_bytes([0x44; 16]);
    let supervisor_id = ActorId::from_bytes([0x55; 16]);
    let now_us = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_micros()).unwrap_or(0))
        .unwrap_or(0);
    let cert_window = CertValidityWindow::new(
        now_us.saturating_sub(60_000_000),
        now_us.saturating_add(3_600_000_000),
    )
    .expect("cert window");

    let cred_store = MemoryActorCredentialStore::new();
    cred_store
        .register_actor(cashier_id, Zeroizing::new([0x66; 32]), cert_window, false)
        .expect("register cashier");
    cred_store
        .register_actor(supervisor_id, Zeroizing::new([0x77; 32]), cert_window, true)
        .expect("register supervisor");

    let printer_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let hal = PosPeripheralHal::new(
        PosPrinterTarget::VirtualBuffer(Arc::clone(&printer_buf)),
        1000,
    );
    let pin_prompter = VirtualPinPrompter::with_pin(b"123456");

    let agent_cfg = AgentConfig {
        bind_mode: LocalBindMode::LoopbackOnly { port: 0 },
        allowed_origins: Vec::new(),
        static_ui_dir: ui_dir,
        ui_release_pubkey_ed25519: pubkey,
        state_dir,
        peripheral_timeout_ms: 1000,
    };

    let server =
        LoopbackAgentServer::start(agent_cfg, engine.clone(), pin_prompter, cred_store, hal)
            .await
            .expect("start loopback agent server");

    let addr = server.local_addr();
    let port = addr.port();
    let ca_path = server.tls_bundle().root_ca_cert_path.clone();
    let pairing_token = server.pairing_token().to_owned();
    let origin = format!("https://127.0.0.1:{port}");
    let host = format!("127.0.0.1:{port}");

    // 1. Reject TLS 1.2 handshake before any HTTP bytes are exchanged.
    let mut tls12_builder =
        SslConnector::builder(SslMethod::tls_client()).expect("tls12 connector builder");
    tls12_builder
        .set_max_proto_version(Some(SslVersion::TLS1_2))
        .expect("set max tls1.2");
    tls12_builder.set_verify(SslVerifyMode::NONE);
    let tls12_conn = tls12_builder.build();
    let tcp12 = TcpStream::connect(addr).await.expect("tcp connect");
    let mut cfg12 = tls12_conn.configure().expect("cfg12");
    cfg12.set_use_server_name_indication(false);
    cfg12.set_verify_hostname(false);
    let ssl12 = cfg12.into_ssl("127.0.0.1").expect("into_ssl 12");
    let mut stream12 = SslStream::new(ssl12, tcp12).expect("ssl stream 12");
    assert!(
        Pin::new(&mut stream12).connect().await.is_err(),
        "TLS 1.2 must be rejected"
    );

    // 2. Serve Ed25519-verified Web UI index.html over TLS 1.3.
    let (st_ui, head_ui, body_ui) = send_tls13_raw_request(
        addr,
        &ca_path,
        &format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
    )
    .await
    .expect("GET /");
    assert_eq!(st_ui, 200);
    assert!(head_ui.contains("Content-Security-Policy:"));
    assert!(body_ui.contains("Kasir AtaGO"));

    // 3. Reject unauthenticated API access and evil Origin (DNS rebinding).
    let (st_unauth, _, _) = send_tls13_raw_request(
        addr,
        &ca_path,
        &format!("GET /api/v1/state HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nConnection: close\r\n\r\n"),
    )
    .await
    .expect("unauth GET state");
    assert_eq!(st_unauth, 403);

    let (st_evil, _, _) = send_tls13_raw_request(
        addr,
        &ca_path,
        &format!(
            "POST /api/v1/session/pair HTTP/1.1\r\nHost: {host}\r\nOrigin: https://evil.example\r\nX-Atago-Pairing-Token: {pairing_token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await
    .expect("evil origin pair");
    assert_eq!(st_evil, 403);

    // 4. Exchange pairing token for HttpOnly; Secure; SameSite=Strict session cookie.
    let (st_pair, head_pair, _) = send_tls13_raw_request(
        addr,
        &ca_path,
        &format!(
            "POST /api/v1/session/pair HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nX-Atago-Pairing-Token: {pairing_token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await
    .expect("valid pair");
    assert_eq!(st_pair, 200);
    let set_cookie_line = head_pair
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .expect("Set-Cookie header");
    assert!(set_cookie_line.contains(LOCAL_SESSION_COOKIE_NAME));
    assert!(set_cookie_line.contains("HttpOnly"));
    assert!(set_cookie_line.contains("Secure"));
    assert!(set_cookie_line.contains("SameSite=Strict"));
    let cookie_pair = set_cookie_line
        .split_once(':')
        .map(|(_, v)| v.trim().split(';').next().unwrap_or("").trim().to_owned())
        .expect("cookie kv");

    // 5. Provision & Unlock vault using ONLY HttpOnly cookie (PIN captured via OS modal gate).
    let (st_prov, _, body_prov) = send_tls13_raw_request(
        addr,
        &ca_path,
        &format!(
            "POST /api/v1/vault/provision HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nCookie: {cookie_pair}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await
    .expect("provision");
    assert_eq!(st_prov, 200, "provision body: {body_prov}");
    assert!(
        !body_prov.contains("123456"),
        "PIN must never appear in HTTP JSON"
    );

    let (st_unlock, _, body_unlock) = send_tls13_raw_request(
        addr,
        &ca_path,
        &format!(
            "POST /api/v1/vault/unlock HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nCookie: {cookie_pair}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    )
    .await
    .expect("unlock");
    assert_eq!(st_unlock, 200, "unlock body: {body_unlock}");
    assert!(body_unlock.contains("\"vault_status\":\"UNLOCKED\""));
    assert!(!body_unlock.contains("123456"));

    // 6. Upsert catalog item & scan barcode into cart.
    let item_hex = "aa112233445566778899aabbccddeeff";
    let upsert_body = format!(
        "{{\"item_id\":\"{item_hex}\",\"sku\":\"BRS-5KG\",\"item_name\":\"Beras Ramos 5kg\",\"selling_price_minor\":68000,\"is_active\":true}}"
    );
    let (st_cat, _, _) = send_tls13_raw_request(
        addr,
        &ca_path,
        &format!(
            "POST /api/v1/catalog/upsert HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nCookie: {cookie_pair}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{upsert_body}",
            upsert_body.len()
        ),
    )
    .await
    .expect("upsert catalog");
    assert_eq!(st_cat, 200);

    let add_body = "{\"barcode\":\"BRS-5KG\",\"qty_scaled\":20000}";
    let (st_add, _, body_add) = send_tls13_raw_request(
        addr,
        &ca_path,
        &format!(
            "POST /api/v1/cart/add HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nCookie: {cookie_pair}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{add_body}",
            add_body.len()
        ),
    )
    .await
    .expect("add by barcode");
    assert_eq!(st_add, 200);
    assert!(body_add.contains("\"total_minor\":136000"));

    // 7. Checkout sale with idempotency key + ESC/POS receipt print + cash drawer kick.
    let intent_id = "102030405060708090a0b0c0d0e0f001";
    let checkout_body = format!(
        "{{\"client_intent_id\":\"{intent_id}\",\"cash_received_minor\":150000,\"print_receipt\":true,\"open_drawer\":true}}"
    );
    let (st_chk, _, body_chk) = send_tls13_raw_request(
        addr,
        &ca_path,
        &format!(
            "POST /api/v1/checkout HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nCookie: {cookie_pair}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{checkout_body}",
            checkout_body.len()
        ),
    )
    .await
    .expect("checkout");
    assert_eq!(st_chk, 200, "checkout body: {body_chk}");
    assert!(body_chk.contains("\"sale_committed\":true"));
    assert!(body_chk.contains("\"printed\":true"));
    assert!(body_chk.contains("\"drawer_opened\":true"));
    assert!(body_chk.contains("\"change_minor\":14000"));

    // Conflicting duplicate client_intent_id must return 409 Conflict.
    let conflict_body = format!(
        "{{\"client_intent_id\":\"{intent_id}\",\"cash_received_minor\":200000,\"print_receipt\":false,\"open_drawer\":false}}"
    );
    let (st_conf, _, _) = send_tls13_raw_request(
        addr,
        &ca_path,
        &format!(
            "POST /api/v1/checkout HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nCookie: {cookie_pair}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{conflict_body}",
            conflict_body.len()
        ),
    )
    .await
    .expect("checkout conflict");
    assert_eq!(st_conf, 409);

    // Verify ESC/POS buffer received init bytes, receipt text, and drawer kick pulse.
    {
        let raw_escpos = printer_buf.lock().expect("lock printer buf");
        assert!(raw_escpos.starts_with(&ESC_POS_INIT));
        assert!(raw_escpos
            .windows(ESC_POS_DRAWER_KICK_PIN2.len())
            .any(|w| w == ESC_POS_DRAWER_KICK_PIN2));
        let printed_str = String::from_utf8_lossy(&raw_escpos);
        assert!(printed_str.contains("STRUK PENJUALAN"));
        assert!(printed_str.contains("Beras Ramos 5kg"));
    }

    // 8. Lock vault on shift change and verify RAM session is wiped.
    let (st_lock, _, body_lock) = send_tls13_raw_request(
        addr,
        &ca_path,
        &format!(
            "POST /api/v1/vault/lock HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nCookie: {cookie_pair}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await
    .expect("lock vault");
    assert_eq!(st_lock, 200);
    assert!(body_lock.contains("\"vault_status\":\"LOCKED\""));
    assert!(!body_lock.contains("Beras Ramos 5kg"));

    server.shutdown().await;
    engine.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}
