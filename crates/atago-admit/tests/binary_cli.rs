//! Subprocess CLI tests for the `atago-admit` binary (Step 6G-4, ADR-0100, ADR-0101).

use std::path::PathBuf;
use std::process::Command;

fn resolve_bin_path() -> Result<PathBuf, String> {
    if let Some(val) = std::env::var_os("CARGO_BIN_EXE_atago-admit") {
        return Ok(PathBuf::from(val));
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .ok_or_else(|| "cannot resolve workspace root".to_owned())?;
    let candidate = workspace_root.join("target/debug/atago-admit");
    if candidate.is_file() {
        return Ok(candidate);
    }
    Err("CARGO_BIN_EXE_atago-admit not set and target/debug/atago-admit not found".to_owned())
}

#[cfg(not(feature = "insecure-test-seal-key"))]
fn valid_worker_conf() -> String {
    [
        "worker_id = worker-cli-test",
        "seal_key_id = seal-cli-1",
        "pending_alarm_max_count = 10",
        "pending_alarm_max_age_secs = 60",
        "max_pending_per_tenant = 1000",
        "stuck_alarm_max_age_secs = 300",
        "tenant = 01010101010101010101010101010101 02020202020202020202020202020202",
        "event_type = sale schemas=1 step_up=no",
    ]
    .join("\n")
}

#[cfg(not(feature = "insecure-test-seal-key"))]
fn valid_owner_keys_conf() -> String {
    "01010101010101010101010101010101 d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a\n"
        .to_owned()
}

#[test]
fn help_prints_indonesian_usage_and_exits_zero() {
    let bin = resolve_bin_path().expect("binary path");
    let output = Command::new(&bin)
        .arg("--help")
        .output()
        .expect("spawn binary");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("--config"));
    assert!(stdout.contains("--owner-keys"));
    assert!(stdout.contains("--once"));
}

#[test]
fn missing_flags_exits_with_usage_code_two() {
    let bin = resolve_bin_path().expect("binary path");
    let output = Command::new(&bin).output().expect("spawn binary");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Proses belum dimulai"));
}

#[cfg(not(feature = "insecure-test-seal-key"))]
#[test]
fn production_binary_refuses_to_start_because_kms_signer_is_unavailable() {
    let bin = resolve_bin_path().expect("binary path");
    let dir = std::env::temp_dir().join(format!("atago-bin-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let cfg_path = dir.join("worker.conf");
    let keys_path = dir.join("owner_keys.conf");
    std::fs::write(&cfg_path, valid_worker_conf()).expect("write worker.conf");
    std::fs::write(&keys_path, valid_owner_keys_conf()).expect("write owner_keys.conf");

    let output = Command::new(&bin)
        .args([
            "--config",
            cfg_path.to_str().expect("utf8 path"),
            "--owner-keys",
            keys_path.to_str().expect("utf8 path"),
            "--db-host",
            "127.0.0.1",
            "--db-name",
            "atago",
            "--db-user",
            "atago_admit",
            "--once",
        ])
        .output()
        .expect("spawn binary");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("KMS") || stderr.contains("produksi"));
    assert!(stderr.contains("belum"));

    let _ = std::fs::remove_dir_all(&dir);
}
