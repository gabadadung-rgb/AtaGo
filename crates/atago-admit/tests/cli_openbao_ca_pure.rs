//! Pure tests for the `--openbao-ca-cert` flag (Step 6G-5b-2, ADR-0103 item 4).

use std::path::Path;

use atago_admit::cli::{parse_cli_args, CliOutcome, CliParseError};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BASE: [&str; 11] = [
    "atago-admit",
    "--config",
    "/etc/atago/worker.conf",
    "--owner-keys",
    "/etc/atago/owner.keys",
    "--db-host",
    "127.0.0.1",
    "--db-name",
    "atago",
    "--db-user",
    "atago_admit",
];

fn parse(extra: &[&str]) -> Result<CliOutcome, CliParseError> {
    parse_cli_args(BASE.iter().chain(extra).map(|s| (*s).to_owned()))
}

fn ca_of(outcome: &CliOutcome) -> Result<Option<&Path>, &'static str> {
    match outcome {
        CliOutcome::Parsed(args) => Ok(args.openbao.as_ref().and_then(|b| b.ca_cert.as_deref())),
        _ => Err("keluaran bukan Parsed"),
    }
}

#[test]
fn ca_cert_flag_is_carried_into_openbao_params() -> TestResult {
    let outcome = parse(&[
        "--openbao-url",
        "https://vault.example.com:8200",
        "--openbao-token-file",
        "/run/secrets/bao.tok",
        "--openbao-ca-cert",
        "/etc/atago/openbao-ca.pem",
    ])?;
    assert_eq!(
        ca_of(&outcome)?,
        Some(Path::new("/etc/atago/openbao-ca.pem"))
    );
    Ok(())
}

#[test]
fn ca_cert_is_none_when_not_given() -> TestResult {
    let outcome = parse(&[
        "--openbao-url",
        "http://127.0.0.1:8200",
        "--openbao-token-file",
        "/run/secrets/bao.tok",
    ])?;
    assert_eq!(ca_of(&outcome)?, None);
    Ok(())
}

#[test]
fn ca_cert_without_openbao_url_is_refused() {
    let result = parse(&["--openbao-ca-cert", "/etc/atago/openbao-ca.pem"]);
    assert_eq!(
        result.err(),
        Some(CliParseError::MissingRequiredFlag {
            flag: "--openbao-url"
        })
    );
}

#[test]
fn ca_cert_together_with_test_seal_key_is_refused() {
    let result = parse(&[
        "--openbao-ca-cert",
        "/etc/atago/openbao-ca.pem",
        "--test-seal-key-file",
        "/tmp/seed.hex",
    ]);
    assert_eq!(result.err(), Some(CliParseError::ConflictingSealSigners));
}
