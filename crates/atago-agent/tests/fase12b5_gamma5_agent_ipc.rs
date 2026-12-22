//! Loopback TLS 1.3 IPC tests for Fase 12B-5γ5 Zero-HPP fulfillment, Sandbox Training Mode
//! (including fail-closed side-effect blocking & cleanup), and 90-Second Phone Rescue.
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
use atago_client_engine::sandbox::{SANDBOX_DIR_NAME, SANDBOX_WATERMARK};
use atago_client_engine::{
    compute_receipt_qr_commitment, ClientEngineHandle, EngineRuntimeConfig, FulfillmentStatus,
    ReceiptQrCommitmentInput, SystemTimeSource,
};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::ids::{ActorId, DeviceId};
use atago_core::signer::SoftwareEd25519DeviceSigner;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform,
};
use atago_vault_platform::{provision_secret, FileDeviceSecret, OsEntropy, StaticSecurityAdapter};
use atago_vault_sql::fulfillment_types::NewFulfillmentTicket;
use atago_vault_sql::peer_roster::{StoreRiskTier, StoreRosterSnapshot, STORE_ROSTER_SCHEMA_V1};
use atago_vault_sql::snapshot::{encode_catalog_snapshot_raw_bytes, CatalogItem, CatalogSnapshot};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_openssl::SslStream;
use zeroize::Zeroizing;

const TENANT_ID: [u8; 16] = [0x22; 16];
const ACTOR_ID: [u8; 16] = [0x44; 16];
const ITEM_ID: [u8; 16] = [0x01; 16];
const FORBIDDEN_HPP_TOKENS: [&str; 8] = [
    "owner_vault",
    "OwnerVault",
    "DEK_owner",
    "cost_price_minor",
    "unit_cost_minor",
    "margin_minor",
    "min_margin_bps",
    "mac_cost",
];

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Result<Self, std::io::Error> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let p = std::env::temp_dir().join(format!(
            "atago_g5_agent_{label}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&p)?;
        Ok(Self(p))
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn assert_no_hpp(label: &str, body: &str) {
    for tok in FORBIDDEN_HPP_TOKENS {
        assert!(!body.contains(tok), "{label} leaked `{tok}`: {body}");
    }
}

struct LoopbackClient<'a> {
    addr: SocketAddr,
    ca_path: &'a Path,
    host: &'a str,
    origin: &'a str,
}

impl LoopbackClient<'_> {
    async fn send(
        &self,
        method: &str,
        auth: &str,
        path: &str,
        body: &str,
    ) -> Result<(u16, String, String), String> {
        let mut b = SslConnector::builder(SslMethod::tls_client()).map_err(|e| e.to_string())?;
        b.set_min_proto_version(Some(SslVersion::TLS1_3))
            .map_err(|e| e.to_string())?;
        b.set_max_proto_version(Some(SslVersion::TLS1_3))
            .map_err(|e| e.to_string())?;
        b.set_verify(SslVerifyMode::PEER);
        b.set_ca_file(self.ca_path).map_err(|e| e.to_string())?;
        let connector = b.build();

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
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nOrigin: {}\r\n{auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.host,
            self.origin,
            body.len()
        );
        tls.write_all(req.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        tls.flush().await.map_err(|e| e.to_string())?;
        let mut raw = Vec::new();
        tls.read_to_end(&mut raw).await.map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        Ok((status, head.to_owned(), resp_body.to_owned()))
    }
}

fn spawn_test_engine(dir: &Path) -> Result<ClientEngineHandle, String> {
    let device_id = DeviceId::from_bytes([0x11; 16]);
    let secret_path = dir.join("device.secret");
    provision_secret(secret_path.clone(), &mut OsEntropy::new()).map_err(|e| format!("{e:?}"))?;
    let secret = FileDeviceSecret::open(secret_path).map_err(|e| format!("{e:?}"))?;
    let sec = StaticSecurityAdapter::new(
        VaultPlatform::Linux,
        ProtectionLevel::Hardware,
        DevicePasscodeStatus::Enabled,
        Some(DeviceMemoryMib {
            total_mib: 4096,
            available_mib: 2048,
        }),
    );
    let signer = SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0x33; 32]));
    let mut cfg = EngineRuntimeConfig::new(
        "Warung Gamma5",
        device_id,
        TENANT_ID,
        dir.join("pin.state"),
        dir.join("dek.blob"),
        dir.join("pos.sqlite"),
    );
    cfg.worker_tick_millis = 20;
    ClientEngineHandle::spawn(
        cfg,
        secret,
        sec,
        signer,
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
            ActorId::from_bytes(ACTOR_ID),
            Zeroizing::new([0x66; 32]),
            window,
            false,
        )
        .map_err(|e| format!("{e:?}"))?;
    Ok(store)
}

fn build_signed_roster(
    seed: &[u8; 32],
    seq: u64,
) -> Result<(StoreRosterSnapshot, [u8; 32]), String> {
    let key = ed25519_dalek::SigningKey::from_bytes(seed);
    let mut roster = StoreRosterSnapshot {
        schema: STORE_ROSTER_SCHEMA_V1,
        tenant_id: TENANT_ID,
        roster_seq: seq,
        issued_at_micros: 1_700_000_000_000_000,
        store_tier: StoreRiskTier::Standard,
        owner_keys: Vec::new(),
        devices: Vec::new(),
        actors: Vec::new(),
        certs: Vec::new(),
        revoked_cert_ids: std::collections::BTreeSet::new(),
        server_roster_sig: None,
    };
    let preimage = roster.signature_preimage().map_err(|e| format!("{e:?}"))?;
    use ed25519_dalek::Signer;
    roster.server_roster_sig = Some(key.sign(&preimage).to_bytes());
    Ok((roster, key.verifying_key().to_bytes()))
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

#[tokio::test]
async fn gamma5_agent_ipc_fulfillment_sandbox_and_phone_rescue_zero_hpp() -> TestResult {
    let tmp = TempDir::new("ipc")?;
    let engine = spawn_test_engine(&tmp.0)?;
    let hal = PosPeripheralHal::new(PosPrinterTarget::VirtualBuffer(Default::default()), 1000);
    let server = LoopbackAgentServer::start(
        AgentConfig {
            bind_mode: LocalBindMode::LoopbackOnly { port: 0 },
            allowed_origins: Vec::new(),
            static_ui_dir: tmp.0.join("ui"),
            ui_release_pubkey_ed25519: [0u8; 32],
            state_dir: tmp.0.join("state"),
            peripheral_timeout_ms: 1000,
        },
        engine.clone(),
        VirtualPinPrompter::with_pin(b"123456"),
        build_cred_store()?,
        hal,
    )
    .await?;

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
    let (st, head, _) = client
        .send("POST", &pair_hdr, "/api/v1/session/pair", "")
        .await?;
    assert_eq!(st, 200);
    let cookie = extract_cookie(&head)?;
    assert_eq!(
        client
            .send("POST", &cookie, "/api/v1/vault/provision", "")
            .await?
            .0,
        200
    );
    assert_eq!(
        client
            .send("POST", &cookie, "/api/v1/vault/unlock", "{}")
            .await?
            .0,
        200
    );

    // 1) Phone Rescue via IPC
    let snap = CatalogSnapshot {
        items: vec![CatalogItem {
            item_id: ITEM_ID,
            sku: Some("BRS-5KG".to_owned()),
            item_name: Some("Beras 5kg".to_owned()),
            selling_price_minor: Some(70_000),
            stock_qty_scaled: 50_000,
            oversell_flag: false,
            is_active: true,
        }],
    };
    let snap_bytes = encode_catalog_snapshot_raw_bytes(&snap)?;
    let (roster, srv_pub) = build_signed_roster(&[0x99; 32], 3)?;
    let rescue_body = format!(
        "{{\"catalog_snapshot_hex\":\"{}\",\"roster_snapshot_cbor_hex\":\"{}\",\"trusted_server_roster_pub_hex\":\"{}\",\"expected_tenant_id\":\"{}\",\"has_unsynced_local_parked_carts_hint\":true}}",
        hex_encode(&snap_bytes),
        hex_encode(&roster.to_wire_cbor()?),
        hex_encode(&srv_pub),
        hex_encode(&TENANT_ID),
    );
    let (st, _, body) = client
        .send("POST", &cookie, "/api/v1/rescue/phone", &rescue_body)
        .await?;
    assert_eq!(st, 200, "phone rescue failed: {body}");
    assert!(body.contains("\"parked_carts_recovered\":false"));
    assert!(body.contains("parked_carts"));
    assert_no_hpp("rescue", &body);

    // 2) Fulfillment read + handover + picking slip (Zero-Price, Zero-HPP)
    let ticket_id = [0xaa; 16];
    let sale_id = [0xbb; 16];
    engine
        .create_fulfillment_ticket(NewFulfillmentTicket {
            ticket_id,
            tenant_id: TENANT_ID,
            sale_id: Some(sale_id),
            parked_cart_id: None,
            initial_status: FulfillmentStatus::PendingPickup,
            qty_ordered_scaled: 20_000,
            created_at_us: 1_000_000,
        })
        .await?;
    let (st, _, body) = client
        .send(
            "POST",
            &cookie,
            "/api/v1/fulfillment/ticket/get",
            &format!("{{\"ticket_id\":\"{}\"}}", hex_encode(&ticket_id)),
        )
        .await?;
    assert_eq!(st, 200, "ticket get failed: {body}");
    assert!(body.contains("PENDING_PICKUP"));
    assert_no_hpp("ticket_get", &body);

    let ho_body = format!(
        "{{\"handover_id\":\"{}\",\"ticket_id\":\"{}\",\"tenant_id\":\"{}\",\"line_item_id\":\"{}\",\"actor_id\":\"{}\",\"qty_delta_scaled\":10000,\"occurred_at_us\":2000000,\"sig_hex\":\"{}\"}}",
        hex_encode(&[0xcc; 16]),
        hex_encode(&ticket_id),
        hex_encode(&TENANT_ID),
        hex_encode(&ITEM_ID),
        hex_encode(&ACTOR_ID),
        hex_encode(&[0x55; 64]),
    );
    let (st, _, body) = client
        .send("POST", &cookie, "/api/v1/fulfillment/handover", &ho_body)
        .await?;
    assert_eq!(st, 200, "handover failed: {body}");
    assert!(body.contains("PARTIALLY_COLLECTED"));
    assert_no_hpp("handover", &body);

    let qr = compute_receipt_qr_commitment(&ReceiptQrCommitmentInput {
        tenant_id: &TENANT_ID,
        sale_id: &sale_id,
        total_minor: 140_000,
        sig_ed25519: &[0x77; 64],
    });
    let slip_body = format!(
        "{{\"ticket_id\":\"{}\",\"sale_id\":\"{}\",\"store_name\":\"Warung Gamma5\",\"item_id\":\"{}\",\"item_name\":\"Beras 5kg\",\"qty_ordered_scaled\":20000,\"qty_collected_scaled\":10000,\"unit_label\":\"karung\",\"zone\":\"HEAVY_WAREHOUSE\",\"koli_count\":2,\"qr_total_minor\":140000,\"qr_hash_hex\":\"{}\"}}",
        hex_encode(&ticket_id),
        hex_encode(&sale_id),
        hex_encode(&ITEM_ID),
        hex_encode(&qr.hash_8byte),
    );
    let (st, _, body) = client
        .send(
            "POST",
            &cookie,
            "/api/v1/fulfillment/picking-slip",
            &slip_body,
        )
        .await?;
    assert_eq!(st, 200, "picking slip failed: {body}");
    assert!(body.contains("ATAGO_RECEIPT_QR_V1:"));
    assert!(body.contains("TOTAL KOLI"));
    assert!(!body.contains("Rp "));
    assert_no_hpp("picking_slip", &body);

    // 3) Sandbox enter, block RJ11 drawer + PPOB, sale watermark, picking slip watermark, exit cleanup
    let (st, _, body) = client
        .send("POST", &cookie, "/api/v1/sandbox/enter", "{}")
        .await?;
    assert_eq!(st, 200, "sandbox enter failed: {body}");
    assert!(body.contains(SANDBOX_WATERMARK));
    assert!(tmp.0.join(SANDBOX_DIR_NAME).exists());

    let (st, _, body) = client
        .send("POST", &cookie, "/api/v1/peripheral/open-drawer", "{}")
        .await?;
    assert_eq!(st, 409, "drawer must be blocked in sandbox: {body}");
    assert!(body.contains("SANDBOX_SIDE_EFFECT_BLOCKED"));

    let (st, _, body) = client
        .send("POST", &cookie, "/api/v1/ppob/inquiry", "{}")
        .await?;
    assert_eq!(st, 409, "PPOB must be blocked in sandbox: {body}");
    assert!(body.contains("SANDBOX_SIDE_EFFECT_BLOCKED"));

    let (st, _, body) = client
        .send(
            "POST",
            &cookie,
            "/api/v1/sandbox/sale",
            &format!(
                "{{\"item_id\":\"{}\",\"qty_scaled\":10000,\"cash_received_minor\":100000}}",
                hex_encode(&ITEM_ID)
            ),
        )
        .await?;
    assert_eq!(st, 200, "sandbox sale failed: {body}");
    assert!(body.contains(SANDBOX_WATERMARK));
    assert_no_hpp("sandbox_sale", &body);

    let (st, _, body) = client
        .send("POST", &cookie, "/api/v1/sandbox/picking-slip", &slip_body)
        .await?;
    assert_eq!(st, 200, "sandbox picking slip failed: {body}");
    assert!(body.contains(SANDBOX_WATERMARK));
    assert_no_hpp("sandbox_picking_slip", &body);

    let (st, _, body) = client
        .send("POST", &cookie, "/api/v1/sandbox/exit", "{}")
        .await?;
    assert_eq!(st, 200, "sandbox exit failed: {body}");
    assert!(body.contains("\"active\":false"));
    assert!(!tmp.0.join(SANDBOX_DIR_NAME).exists());

    server.shutdown().await;
    engine.shutdown().await;
    Ok(())
}
