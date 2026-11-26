//! Pure tests for how `OpenBaoSealSigner::from_paths` selects and validates the transport
//! (Step 6G-5b-2, ADR-0103 item 4). No network and no real certificate is needed here.

use std::path::{Path, PathBuf};

use atago_admit::openbao_seal_signer::{OpenBaoInitError, OpenBaoSealSigner};
use atago_admit::tls_config::TlsConfigError;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn scratch_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("atago-bao-tls-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn write_token(dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let path = dir.join("token.txt");
    std::fs::write(&path, "hvs.test-token\n")?;
    Ok(path)
}

#[test]
fn https_without_ca_is_refused_before_any_connection() -> TestResult {
    let dir = scratch_dir("noca")?;
    let token = write_token(&dir)?;
    let result = OpenBaoSealSigner::from_paths(
        "https://vault.example.com:8200",
        None,
        "seal-v1",
        &token,
        None,
    );
    assert_eq!(
        result.err(),
        Some(OpenBaoInitError::Tls(
            TlsConfigError::MissingOpenBaoCaCertForHttps
        ))
    );
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn http_with_ca_is_refused() -> TestResult {
    let dir = scratch_dir("httpca")?;
    let token = write_token(&dir)?;
    let ca = dir.join("ca.pem");
    std::fs::write(&ca, "irrelevant")?;
    let result = OpenBaoSealSigner::from_paths(
        "http://127.0.0.1:8200",
        None,
        "seal-v1",
        &token,
        Some(ca.as_path()),
    );
    assert_eq!(
        result.err(),
        Some(OpenBaoInitError::Tls(
            TlsConfigError::UnexpectedOpenBaoCaCertForHttp
        ))
    );
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn https_with_missing_ca_file_fails_at_startup() -> TestResult {
    let dir = scratch_dir("missing")?;
    let token = write_token(&dir)?;
    let missing = dir.join("does-not-exist.pem");
    let result = OpenBaoSealSigner::from_paths(
        "https://vault.example.com:8200",
        None,
        "seal-v1",
        &token,
        Some(missing.as_path()),
    );
    assert!(matches!(
        result.err(),
        Some(OpenBaoInitError::Tls(
            TlsConfigError::CaCertLoadFailed { .. }
        ))
    ));
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn https_with_unparsable_ca_file_fails_at_startup() -> TestResult {
    let dir = scratch_dir("garbage")?;
    let token = write_token(&dir)?;
    let garbage = dir.join("ca.pem");
    std::fs::write(&garbage, "this is not a certificate\n")?;
    let result = OpenBaoSealSigner::from_paths(
        "https://vault.example.com:8200",
        None,
        "seal-v1",
        &token,
        Some(garbage.as_path()),
    );
    assert!(matches!(
        result.err(),
        Some(OpenBaoInitError::Tls(
            TlsConfigError::CaCertLoadFailed { .. }
        ))
    ));
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn http_loopback_without_ca_still_builds_a_signer() -> TestResult {
    let dir = scratch_dir("plain")?;
    let token = write_token(&dir)?;
    let result =
        OpenBaoSealSigner::from_paths("http://127.0.0.1:8200", None, "seal-v1", &token, None);
    assert!(result.is_ok());
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
