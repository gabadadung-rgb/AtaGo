//! End-to-end TLS 1.3 loopback IPC & ESC/POS 32-column PPOB receipt tests for `atago-agent`.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use atago_agent::{
    AgentConfig, LocalBindMode, LoopbackAgentServer, MemoryActorCredentialStore, PosPeripheralHal,
    PosPrinterTarget, VirtualPinPrompter, ESC_POS_DRAWER_KICK_PIN2, ESC_POS_INIT,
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

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "atago_agent_d3_{label}_{}_{nanos}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&dir);
    dir
}

struct LoopbackTlsClient<'a> {
    addr: SocketAddr,
    ca_path: &'a Path,
    host: &'a str,
    origin: &'a str,
}

impl LoopbackTlsClient<'_> {
    async fn post(
        &self,
        auth_header: &str,
        path: &str,
        body: &str,
    ) -> Result<(u16, String, String), String> {
        let mut builder =
            SslConnector::builder(SslMethod::tls_client()).map_err(|e| e.to_string())?;
        builder
            .set_min_proto_version(Some(SslVersion::TLS1_3))
            .map_err(|e| e.to_string())?;
        builder
            .set_max_proto_version(Some(SslVersion::TLS1_3))
            .map_err(|e| e.to_string())?;
        builder.set_verify(SslVerifyMode::PEER);
        builder
            .set_ca_file(self.ca_path)
            .map_err(|e| e.to_string())?;
        let connector = builder.build();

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
            "POST {path} HTTP/1.1\r\nHost: {}\r\nOrigin: {}\r\n{auth_header}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
        let resp_str = String::from_utf8_lossy(&resp).into_owned();
        let (head, resp_body) = resp_str.split_once("\r\n\r\n").unwrap_or((&resp_str, ""));
        let status: u16 = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        Ok((status, head.to_owned(), resp_body.to_owned()))
    }
}

fn extract_json_str(body: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let start = body.find(&needle)? + needle.len();
    let rest = body.get(start..)?;
    let end = rest.find('"')?;
    Some(rest.get(..end)?.to_owned())
}

#[tokio::test]
async fn agent_ppob_routes_and_escpos_receipt_enforce_zero_hpp() -> Result<(), String> {
    let dir = unique_temp_dir("ppob_e2e");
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
    let mut engine_cfg = EngineRuntimeConfig::new(
        "Warung PPOB Agent",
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
    .map_err(|e| format!("{e:?}"))?;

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
    .map_err(|e| format!("{e:?}"))?;
    let cred_store = MemoryActorCredentialStore::new();
    cred_store
        .register_actor(cashier_id, Zeroizing::new([0x66; 32]), cert_window, false)
        .map_err(|e| format!("{e:?}"))?;
    cred_store
        .register_actor(supervisor_id, Zeroizing::new([0x77; 32]), cert_window, true)
        .map_err(|e| format!("{e:?}"))?;

    let printer_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let hal = PosPeripheralHal::new(
        PosPrinterTarget::VirtualBuffer(Arc::clone(&printer_buf)),
        1000,
    );
    let server = LoopbackAgentServer::start(
        AgentConfig {
            bind_mode: LocalBindMode::LoopbackOnly { port: 0 },
            allowed_origins: Vec::new(),
            static_ui_dir: dir.join("ui"),
            ui_release_pubkey_ed25519: [0u8; 32],
            state_dir: dir.join("state"),
            peripheral_timeout_ms: 1000,
        },
        engine.clone(),
        VirtualPinPrompter::with_pin(b"123456"),
        cred_store,
        hal,
    )
    .await
    .map_err(|e| format!("{e:?}"))?;

    let addr = server.local_addr();
    let host = format!("127.0.0.1:{}", addr.port());
    let origin = format!("https://{host}");
    let ca_path = server.tls_bundle().root_ca_cert_path.clone();
    let client = LoopbackTlsClient {
        addr,
        ca_path: &ca_path,
        host: &host,
        origin: &origin,
    };
    let pair_hdr = format!("X-Atago-Pairing-Token: {}", server.pairing_token());

    let (st_pair, head_pair, _) = client.post(&pair_hdr, "/api/v1/session/pair", "").await?;
    assert_eq!(st_pair, 200);
    let cookie = head_pair
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
        .and_then(|l| l.split_once(':'))
        .and_then(|(_, v)| v.trim().split(';').next())
        .map(|s| format!("Cookie: {}", s.trim()))
        .ok_or("missing session cookie")?;

    let (st_prov, _, _) = client.post(&cookie, "/api/v1/vault/provision", "").await?;
    assert_eq!(st_prov, 200);
    let (st_unl, _, _) = client.post(&cookie, "/api/v1/vault/unlock", "{}").await?;
    assert_eq!(st_unl, 200);

    // 1. Deposit top-up via Step-Up PIN gate.
    let topup_body = r#"{"location_id":"33333333333333333333333333333333","topup_id":"61616161616161616161616161616161","source_account":"CASH_VAULT","amount_minor":500000,"external_ref":"VA-TOPUP-01","note":"Topup awal"}"#;
    let (st_topup, _, body_topup) = client
        .post(&cookie, "/api/v1/ppob/deposit-topup", topup_body)
        .await?;
    assert_eq!(st_topup, 200, "topup body: {body_topup}");

    // 2. PPOB sale + ESC/POS 32-col print + drawer kick.
    let sale_body = r#"{"location_id":"33333333333333333333333333333333","intent_id":"62626262626262626262626262626262","product_code":"PLN_TOKEN_50K","product_name":"Token PLN 50K","product_kind":"PREPAID","raw_customer_target":"081234567890","payment_method":"CASH","payment_external_ref":"","sell_price_minor":52500,"customer_admin_minor":2500,"bill_amount_minor":50000,"cash_received_minor":100000,"print_receipt":true,"open_drawer":true}"#;
    let (st_sale, _, body_sale) = client.post(&cookie, "/api/v1/ppob/sale", sale_body).await?;
    assert_eq!(st_sale, 200, "sale body: {body_sale}");
    assert!(body_sale.contains("\"kind\":\"PPOB_RECEIPT\""));
    assert!(body_sale.contains("\"customer_target_masked\":\"0812****7890\""));
    assert!(!body_sale.contains("081234567890"));
    assert!(!body_sale.to_lowercase().contains("biller_cost"));
    assert!(body_sale.contains("\"printed\":true"));
    assert!(body_sale.contains("\"drawer_opened\":true"));
    let sale_event_id = extract_json_str(&body_sale, "receipt_id").ok_or("missing receipt_id")?;

    // 3. PPOB refund via Step-Up PIN gate + print.
    let refund_body = format!(
        r#"{{"location_id":"33333333333333333333333333333333","sale_event_id":"{sale_event_id}","intent_id":"62626262626262626262626262626262","product_code":"PLN_TOKEN_50K","product_name":"Token PLN 50K","customer_target_masked":"0812****7890","refund_method":"CASH","refund_minor":52500,"note":"Biller gagal kirim","print_receipt":true}}"#
    );
    let (st_ref, _, body_ref) = client
        .post(&cookie, "/api/v1/ppob/refund", &refund_body)
        .await?;
    assert_eq!(st_ref, 200, "refund body: {body_ref}");
    assert!(body_ref.contains("\"kind\":\"PPOB_RECEIPT\""));

    {
        let raw_escpos = printer_buf.lock().map_err(|_| "lock buf".to_owned())?;
        assert!(raw_escpos.starts_with(&ESC_POS_INIT));
        assert!(raw_escpos
            .windows(ESC_POS_DRAWER_KICK_PIN2.len())
            .any(|w| w == ESC_POS_DRAWER_KICK_PIN2));
        let printed = String::from_utf8_lossy(&raw_escpos);
        assert!(printed.contains("STRUK TRANSAKSI PPOB"));
        assert!(printed.contains("0812****7890"));
        assert!(!printed.contains("081234567890"));
        assert!(printed.contains("Otorisator:"));
    }

    // 4. Lock clears last_receipt and active_ppob_intent.
    let (st_lock, _, body_lock) = client.post(&cookie, "/api/v1/vault/lock", "").await?;
    assert_eq!(st_lock, 200);
    assert!(body_lock.contains("\"last_receipt\":null"));
    assert!(body_lock.contains("\"active_ppob_intent\":null"));

    server.shutdown().await;
    engine.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
