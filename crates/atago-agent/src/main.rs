//! AtaGO local desktop/POS daemon binary entrypoint (`ADR-0139`).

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

use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atago_agent::agent_state::{
    decode_hex_fixed, load_agent_enrollment_state, load_mldsa_seed_blob, vault_db_path,
    AgentEnrollmentState, PIN_STATE_V2_FILE, VAULT_KEYRING_V2_FILE,
};
use atago_agent::{
    AgentConfig, HostOsPinPrompter, LocalBindMode, LoopbackAgentServer, PosPeripheralHal,
    PosPrinterTarget, PERIPHERAL_IO_TIMEOUT_MS,
};
use atago_client_engine::{
    ClientEngineHandle, EngineRuntimeConfig, OsMonotonicClock, SystemTimeSource,
    VaultV2SpawnOptions,
};
use atago_core::ids::DeviceId;
use atago_core::signer::SoftwareEd25519DeviceSigner;
use atago_vault_platform::{provision_secret, FileDeviceSecret, OsEntropy};
use zeroize::Zeroizing;

fn default_state_dir() -> PathBuf {
    if let Ok(explicit) = env::var("ATAGO_AGENT_STATE_DIR") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(xdg) = env::var("XDG_STATE_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("atago");
        }
    }
    if let Ok(home) = env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join(".local/state/atago");
        }
    }
    PathBuf::from("./.atago-agent-state")
}

fn load_or_provision_device_secret(state_dir: &Path) -> Result<FileDeviceSecret, String> {
    let secret_path = state_dir.join("device.secret");
    if !secret_path.exists() {
        let mut entropy = OsEntropy::new();
        provision_secret(secret_path.clone(), &mut entropy)
            .map_err(|err| format!("Gagal menginisialisasi kunci perangkat lokal: {err}"))?;
    }
    FileDeviceSecret::open(secret_path)
        .map_err(|err| format!("Gagal membuka kunci perangkat lokal: {err}"))
}

fn load_or_provision_fixed_id<const N: usize>(path: &Path) -> Result<[u8; N], String> {
    if path.exists() {
        let raw = std::fs::read(path)
            .map_err(|err| format!("Gagal membaca berkas identitas perangkat: {err}"))?;
        if raw.len() == N {
            let mut out = [0u8; N];
            out.copy_from_slice(&raw);
            return Ok(out);
        }
    }
    let mut generated = [0u8; N];
    let mut entropy = OsEntropy::new();
    atago_core::ports::EntropyPort::fill(&mut entropy, &mut generated)
        .map_err(|err| format!("Gagal menghasilkan identitas perangkat baru: {err}"))?;
    std::fs::write(path, generated)
        .map_err(|err| format!("Gagal menyimpan identitas perangkat: {err}"))?;
    Ok(generated)
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    if let Err(msg) = run_daemon().await {
        eprintln!("atago-agent error: {msg}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn run_daemon() -> Result<(), String> {
    let state_dir = default_state_dir();
    std::fs::create_dir_all(&state_dir)
        .map_err(|err| format!("Gagal membuat direktori state agen: {err}"))?;

    let static_ui_dir = env::var("ATAGO_AGENT_UI_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| state_dir.join("ui"));

    let ui_release_pubkey_ed25519 = match env::var("ATAGO_AGENT_UI_PUBKEY_HEX") {
        Ok(hex) => decode_hex_fixed::<32>(&hex)
            .ok_or_else(|| "ATAGO_AGENT_UI_PUBKEY_HEX harus tepat 64 karakter hex.".to_owned())?,
        Err(_) => [0u8; 32],
    };

    let port = env::var("ATAGO_AGENT_PORT")
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
        .unwrap_or(0);

    let (store_name, device_id_bytes, tenant_id_bytes, presealed_mldsa_blob) =
        match load_agent_enrollment_state(&state_dir) {
            AgentEnrollmentState::Enrolled(meta) => {
                let blob = load_mldsa_seed_blob(&state_dir)
                    .map_err(|err| format!("Gagal memuat blob ML-DSA perangkat: {err}"))?;
                (meta.store_name, meta.device_id, meta.tenant_id, Some(blob))
            }
            AgentEnrollmentState::Unenrolled => {
                let fallback_name = env::var("ATAGO_STORE_NAME")
                    .ok()
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or_else(|| "Toko AtaGO Lokal".to_owned());
                let dev_id = load_or_provision_fixed_id::<16>(&state_dir.join("device.id"))?;
                (fallback_name, dev_id, [0u8; 16], None)
            }
            AgentEnrollmentState::CorruptOrIncomplete => {
                return Err(
                    "Data pengaturan perangkat ini belum lengkap atau tidak terbaca.".to_owned(),
                );
            }
        };

    let signer_seed = Zeroizing::new(load_or_provision_fixed_id::<32>(
        &state_dir.join("device_ed25519.seed"),
    )?);

    let device_id = DeviceId::from_bytes(device_id_bytes);
    let secret_port = load_or_provision_device_secret(&state_dir)?;
    let device_signer = SoftwareEd25519DeviceSigner::new(device_id, signer_seed);

    let engine_cfg = EngineRuntimeConfig::new(
        store_name,
        device_id,
        tenant_id_bytes,
        state_dir.join(PIN_STATE_V2_FILE),
        state_dir.join(VAULT_KEYRING_V2_FILE),
        vault_db_path(&state_dir),
    );

    #[cfg(target_os = "linux")]
    let security_port = atago_vault_platform::LinuxSecurityAdapter::probe_system();

    #[cfg(not(target_os = "linux"))]
    let security_port = atago_vault_platform::StaticSecurityAdapter::new(
        atago_core::vault_policy::VaultPlatform::Unknown,
        atago_core::vault_policy::ProtectionLevel::Software,
        atago_core::vault_policy::DevicePasscodeStatus::Unknown,
        None,
    );

    let v2_options = VaultV2SpawnOptions {
        monotonic_clock: Some(std::sync::Arc::new(OsMonotonicClock)),
        expected_kdf: None,
        policy: None,
        presealed_mldsa_blob,
    };

    let engine = ClientEngineHandle::spawn_with_v2_options(
        engine_cfg,
        secret_port,
        security_port,
        device_signer,
        OsEntropy::new(),
        SystemTimeSource::new(),
        v2_options,
    )
    .map_err(|err| format!("Gagal memulai mesin kasir lokal: {err}"))?;

    let agent_cfg = AgentConfig {
        bind_mode: LocalBindMode::LoopbackOnly { port },
        allowed_origins: Vec::new(),
        static_ui_dir,
        ui_release_pubkey_ed25519,
        state_dir,
        peripheral_timeout_ms: PERIPHERAL_IO_TIMEOUT_MS,
    };

    let server = LoopbackAgentServer::start(
        agent_cfg,
        engine,
        HostOsPinPrompter::new(),
        PosPeripheralHal::new(PosPrinterTarget::Disabled, PERIPHERAL_IO_TIMEOUT_MS),
    )
    .await
    .map_err(|err| format!("Gagal memulai server TLS 1.3 lokal: {err}"))?;

    println!("ATAGO_AGENT_LISTEN=https://{}", server.local_addr());
    println!("ATAGO_AGENT_PAIRING_TOKEN={}", server.pairing_token());

    wait_for_shutdown_signal().await?;

    server.shutdown().await;
    Ok(())
}

async fn wait_for_shutdown_signal() -> Result<(), String> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate())
            .map_err(|err| format!("Gagal mendaftarkan handler SIGTERM: {err}"))?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                res.map_err(|err| format!("Gagal menunggu sinyal SIGINT: {err}"))?;
            }
            _ = sigterm.recv() => {}
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c()
            .await
            .map_err(|err| format!("Gagal menunggu sinyal terminasi OS: {err}"))
    }
}
