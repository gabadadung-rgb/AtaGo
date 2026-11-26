//! CLI parsing of the PostgreSQL TLS flags (Step 6G-5b-1, ADR-0103).

use atago_admit::cli::{
    format_usage_text, parse_cli_args, CliOutcome, CliParseError, WorkerCliArgs,
};
use atago_admit::tls_config::{DbSslMode, TlsConfigError};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn parse(host: &str, extra: &[&str]) -> Result<CliOutcome, CliParseError> {
    let mut args: Vec<String> = [
        "atago-admit",
        "--config",
        "/etc/atago/worker.conf",
        "--owner-keys",
        "/etc/atago/owner.keys",
        "--db-host",
        host,
        "--db-name",
        "atago",
        "--db-user",
        "atago_admit",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    args.extend(extra.iter().map(|s| (*s).to_owned()));
    parse_cli_args(args)
}

fn parsed(host: &str, extra: &[&str]) -> Result<WorkerCliArgs, Box<dyn std::error::Error>> {
    match parse(host, extra)? {
        CliOutcome::Parsed(args) => Ok(*args),
        CliOutcome::HelpPrinted => Err("bantuan tercetak, bukan hasil penguraian".into()),
    }
}

fn tls_error(host: &str, extra: &[&str]) -> Option<TlsConfigError> {
    match parse(host, extra) {
        Err(CliParseError::InvalidTls(err)) => Some(err),
        _ => None,
    }
}

#[test]
fn without_tls_flags_a_local_host_defaults_to_disable() -> TestResult {
    for host in ["127.0.0.1", "localhost", "/var/run/postgresql"] {
        let args = parsed(host, &[])?;
        assert_eq!(args.db.tls.mode, DbSslMode::Disable);
        assert_eq!(args.db.tls.root_cert, None);
    }
    Ok(())
}

#[test]
fn verify_full_with_a_root_cert_is_parsed_for_a_network_host() -> TestResult {
    let args = parsed(
        "db.example.com",
        &[
            "--db-ssl-mode",
            "verify-full",
            "--db-ssl-root-cert",
            "/etc/atago/ca.pem",
        ],
    )?;
    assert_eq!(args.db.tls.mode, DbSslMode::VerifyFull);
    assert_eq!(
        args.db.tls.root_cert.as_deref().and_then(|p| p.to_str()),
        Some("/etc/atago/ca.pem")
    );
    Ok(())
}

#[test]
fn an_explicit_disable_is_accepted_for_a_local_host() -> TestResult {
    let args = parsed("127.0.0.1", &["--db-ssl-mode", "disable"])?;
    assert_eq!(args.db.tls.mode, DbSslMode::Disable);
    Ok(())
}

#[test]
fn verify_full_without_a_root_cert_is_refused() {
    assert_eq!(
        tls_error("db.example.com", &["--db-ssl-mode", "verify-full"]),
        Some(TlsConfigError::MissingDbSslRootCert)
    );
}

#[test]
fn a_root_cert_without_verify_full_is_refused() {
    assert_eq!(
        tls_error("127.0.0.1", &["--db-ssl-root-cert", "/etc/atago/ca.pem"]),
        Some(TlsConfigError::UnexpectedDbSslRootCertWhenDisabled)
    );
    assert_eq!(
        tls_error(
            "127.0.0.1",
            &[
                "--db-ssl-mode",
                "disable",
                "--db-ssl-root-cert",
                "/etc/atago/ca.pem"
            ]
        ),
        Some(TlsConfigError::UnexpectedDbSslRootCertWhenDisabled)
    );
}

#[test]
fn half_way_modes_are_refused() {
    for mode in ["require", "prefer", "verify-ca"] {
        assert_eq!(
            tls_error("db.example.com", &["--db-ssl-mode", mode]),
            Some(TlsConfigError::UnsupportedDbSslMode {
                mode: mode.to_owned()
            })
        );
    }
}

#[test]
fn plaintext_to_a_network_host_is_refused() {
    assert_eq!(
        tls_error("db.example.com", &[]),
        Some(TlsConfigError::PlaintextToNonLocalHost {
            host: "db.example.com".to_owned()
        })
    );
}

#[test]
fn verify_full_on_a_unix_socket_is_refused() {
    assert_eq!(
        tls_error(
            "/var/run/postgresql",
            &[
                "--db-ssl-mode",
                "verify-full",
                "--db-ssl-root-cert",
                "/etc/atago/ca.pem"
            ]
        ),
        Some(TlsConfigError::VerifyFullOnUnixSocket)
    );
}

#[test]
fn duplicate_and_valueless_tls_flags_are_refused() {
    assert_eq!(
        parse(
            "127.0.0.1",
            &["--db-ssl-mode", "disable", "--db-ssl-mode", "disable"]
        )
        .err(),
        Some(CliParseError::DuplicateFlag {
            flag: "--db-ssl-mode"
        })
    );
    assert_eq!(
        parse(
            "db.example.com",
            &[
                "--db-ssl-root-cert",
                "/a.pem",
                "--db-ssl-root-cert",
                "/b.pem"
            ]
        )
        .err(),
        Some(CliParseError::DuplicateFlag {
            flag: "--db-ssl-root-cert"
        })
    );
    assert_eq!(
        parse("127.0.0.1", &["--db-ssl-mode"]).err(),
        Some(CliParseError::MissingValue {
            flag: "--db-ssl-mode"
        })
    );
}

#[test]
fn the_tls_error_message_is_shown_as_is_and_help_lists_the_flags() {
    let err = CliParseError::InvalidTls(TlsConfigError::MissingDbSslRootCert);
    assert_eq!(
        err.to_string(),
        TlsConfigError::MissingDbSslRootCert.to_string()
    );
    assert!(format_usage_text().contains("--db-ssl-mode"));
    assert!(format_usage_text().contains("--db-ssl-root-cert"));
}
