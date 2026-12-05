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

//! CLI tests for the `--roster-kms-*` options (Fase 12A B3-Server, ADR-0143).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use atago_server::cli::{
    build_app_state_from_args, parse_server_args, run_server_main, ServerCliArgs, ServerCliOutcome,
    ServerCliParseError, EXIT_OK,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const URL_HTTP: &str = "http://127.0.0.1:8200";
const URL_HTTPS: &str = "https://127.0.0.1:8200";
const TOKEN_LINE: &str = "s.test-roster-token\n";
const FLAG_URL: &str = "--roster-kms-url";
const FLAG_TOKEN: &str = "--roster-kms-token-file";
const FLAG_MOUNT: &str = "--roster-kms-mount";
const FLAG_KEY: &str = "--roster-kms-key";
const FLAG_CLIENT_CERT: &str = "--roster-kms-client-cert";
const FLAG_CLIENT_KEY: &str = "--roster-kms-client-key";

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct Fixture {
    dir: PathBuf,
    token: String,
    cert: String,
    key: String,
}

impl Fixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let id = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("atago_cli_roster_{}_{id}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let token = dir.join("roster.token");
        std::fs::write(&token, TOKEN_LINE)?;
        let text = |p: PathBuf| -> Result<String, Box<dyn std::error::Error>> {
            Ok(p.to_str().ok_or("utf8")?.to_owned())
        };
        Ok(Self {
            token: text(token)?,
            cert: text(dir.join("srv.crt"))?,
            key: text(dir.join("srv.key"))?,
            dir,
        })
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn args(fx: &Fixture, extra: &[&str]) -> Vec<String> {
    let mut v: Vec<&str> = vec![
        "--db-host",
        "127.0.0.1",
        "--db-name",
        "atago",
        "--db-user",
        "atago_api_user",
        "--tls-cert",
        fx.cert.as_str(),
        "--tls-key",
        fx.key.as_str(),
    ];
    v.extend_from_slice(extra);
    v.into_iter().map(str::to_owned).collect()
}

fn parse_run(v: Vec<String>) -> Result<Box<ServerCliArgs>, Box<dyn std::error::Error>> {
    match parse_server_args(v)? {
        ServerCliOutcome::Run(a) => Ok(a),
        ServerCliOutcome::Help => Err("expected Run".into()),
    }
}

fn parse_err(v: Vec<String>) -> Result<ServerCliParseError, Box<dyn std::error::Error>> {
    parse_server_args(v)
        .err()
        .ok_or_else(|| "parser seharusnya menolak argumen ini".into())
}

fn is_roster_invalid(err: &ServerCliParseError) -> bool {
    matches!(err, ServerCliParseError::RosterKmsConfigInvalid { .. })
}

#[test]
fn without_roster_flags_roster_kms_stays_empty() -> TestResult {
    let fx = Fixture::new()?;
    let parsed = parse_run(args(&fx, &[]))?;
    assert!(parsed.roster_kms.is_none());
    Ok(())
}

#[test]
fn full_roster_flags_produce_config_independent_of_vt() -> TestResult {
    let fx = Fixture::new()?;
    let parsed = parse_run(args(
        &fx,
        &[
            FLAG_URL,
            URL_HTTP,
            FLAG_TOKEN,
            fx.token.as_str(),
            FLAG_MOUNT,
            "transit-roster",
            FLAG_KEY,
            "my-roster-key",
        ],
    ))?;
    assert!(parsed.vt_kms.is_none());
    let cfg = parsed.roster_kms.ok_or("roster_kms kosong")?;
    assert_eq!(cfg.url, URL_HTTP);
    assert_eq!(cfg.token_file, PathBuf::from(&fx.token));
    assert_eq!(cfg.mount.as_deref(), Some("transit-roster"));
    assert_eq!(cfg.key_name.as_deref(), Some("my-roster-key"));
    Ok(())
}

#[test]
fn url_without_token_and_token_without_url_are_rejected() -> TestResult {
    let fx = Fixture::new()?;
    assert_eq!(
        parse_err(args(&fx, &[FLAG_URL, URL_HTTP]))?,
        ServerCliParseError::MissingRequiredFlag { flag: FLAG_TOKEN }
    );
    assert_eq!(
        parse_err(args(&fx, &[FLAG_TOKEN, fx.token.as_str()]))?,
        ServerCliParseError::MissingRequiredFlag { flag: FLAG_URL }
    );
    Ok(())
}

#[test]
fn duplicate_and_unknown_roster_flags_are_rejected() -> TestResult {
    let fx = Fixture::new()?;
    assert_eq!(
        parse_err(args(&fx, &[FLAG_URL, URL_HTTP, FLAG_URL, URL_HTTP]))?,
        ServerCliParseError::DuplicateFlag { flag: FLAG_URL }
    );
    assert_eq!(
        parse_err(args(&fx, &["--roster-kms-bogus", "x"]))?,
        ServerCliParseError::UnknownFlag {
            flag: "--roster-kms-bogus".to_owned()
        }
    );
    Ok(())
}

#[test]
fn roster_flags_require_server_tls() -> TestResult {
    let fx = Fixture::new()?;
    let insecure: Vec<String> = [
        "--allow-insecure-loopback-http",
        "--db-host",
        "127.0.0.1",
        "--db-name",
        "atago",
        "--db-user",
        "atago_api_user",
        FLAG_URL,
        URL_HTTP,
        FLAG_TOKEN,
        fx.token.as_str(),
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert!(is_roster_invalid(&parse_err(insecure)?));
    Ok(())
}

#[test]
fn unsafe_kms_settings_are_rejected() -> TestResult {
    let fx = Fixture::new()?;
    let tok = fx.token.as_str();
    let https_without_ca = args(&fx, &[FLAG_URL, URL_HTTPS, FLAG_TOKEN, tok]);
    assert!(is_roster_invalid(&parse_err(https_without_ca)?));
    let bad_key = args(
        &fx,
        &[FLAG_URL, URL_HTTP, FLAG_TOKEN, tok, FLAG_KEY, "bad/name"],
    );
    assert!(is_roster_invalid(&parse_err(bad_key)?));
    let mtls_on_http = args(
        &fx,
        &[
            FLAG_URL,
            URL_HTTP,
            FLAG_TOKEN,
            tok,
            FLAG_CLIENT_CERT,
            "/tmp/c.pem",
            FLAG_CLIENT_KEY,
            "/tmp/k.pem",
        ],
    );
    assert!(is_roster_invalid(&parse_err(mtls_on_http)?));
    Ok(())
}

#[test]
fn help_text_lists_roster_options() {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_server_main(["--help".to_owned()], &mut out, &mut err);
    let text = String::from_utf8_lossy(&out);
    assert_eq!(code, EXIT_OK);
    assert!(text.contains(FLAG_URL) && text.contains(FLAG_KEY));
}

#[test]
fn app_state_gets_roster_signer_only_when_roster_flags_are_given() -> TestResult {
    let fx = Fixture::new()?;
    let without = parse_run(args(&fx, &[]))?;
    let state = build_app_state_from_args(&without).map_err(|e| e.to_string())?;
    assert!(state.roster_signer.is_none());

    let with = parse_run(args(
        &fx,
        &[FLAG_URL, URL_HTTP, FLAG_TOKEN, fx.token.as_str()],
    ))?;
    let state = build_app_state_from_args(&with).map_err(|e| e.to_string())?;
    assert!(state.roster_signer.is_some());
    Ok(())
}
