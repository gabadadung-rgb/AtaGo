//! Pure rules for PostgreSQL TLS mode, root certificate, and host policy (Step 6G-5b-1, ADR-0103).

use std::path::Path;

use atago_admit::tls_config::{
    check_db_host_for_mode, validate_db_tls_params, DbSslMode, TlsConfigError,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn only_disable_and_verify_full_are_accepted() -> TestResult {
    assert_eq!(DbSslMode::parse("disable")?, DbSslMode::Disable);
    assert_eq!(DbSslMode::parse("verify-full")?, DbSslMode::VerifyFull);
    for raw in [
        "require",
        "prefer",
        "verify-ca",
        "allow",
        "",
        "VERIFY-FULL",
        " disable",
    ] {
        assert_eq!(
            DbSslMode::parse(raw).err(),
            Some(TlsConfigError::UnsupportedDbSslMode {
                mode: raw.to_owned()
            }),
            "mode {raw:?} harus ditolak"
        );
    }
    Ok(())
}

#[test]
fn the_default_mode_is_disable_and_tokens_round_trip() -> TestResult {
    assert_eq!(DbSslMode::default(), DbSslMode::Disable);
    for mode in [DbSslMode::Disable, DbSslMode::VerifyFull] {
        assert_eq!(DbSslMode::parse(mode.as_str())?, mode);
    }
    Ok(())
}

#[test]
fn root_cert_must_match_the_mode() {
    let cert = Path::new("/etc/atago/ca.pem");
    assert_eq!(validate_db_tls_params(DbSslMode::Disable, None), Ok(()));
    assert_eq!(
        validate_db_tls_params(DbSslMode::Disable, Some(cert)),
        Err(TlsConfigError::UnexpectedDbSslRootCertWhenDisabled)
    );
    assert_eq!(
        validate_db_tls_params(DbSslMode::VerifyFull, None),
        Err(TlsConfigError::MissingDbSslRootCert)
    );
    assert_eq!(
        validate_db_tls_params(DbSslMode::VerifyFull, Some(Path::new(""))),
        Err(TlsConfigError::MissingDbSslRootCert)
    );
    assert_eq!(
        validate_db_tls_params(DbSslMode::VerifyFull, Some(cert)),
        Ok(())
    );
}

#[test]
fn disable_is_allowed_only_for_unix_sockets_and_loopback_names() {
    for host in [
        "/var/run/postgresql",
        "/tmp",
        "127.0.0.1",
        "::1",
        "localhost",
    ] {
        assert_eq!(
            check_db_host_for_mode(host, DbSslMode::Disable),
            Ok(()),
            "host {host:?} harus boleh tanpa TLS"
        );
    }
    for host in [
        "10.0.0.5",
        "db.example.com",
        "127.0.0.2",
        "localhost.evil.com",
        "0.0.0.0",
        "[::1]",
    ] {
        assert_eq!(
            check_db_host_for_mode(host, DbSslMode::Disable),
            Err(TlsConfigError::PlaintextToNonLocalHost {
                host: host.to_owned()
            }),
            "host {host:?} harus ditolak tanpa TLS"
        );
    }
}

#[test]
fn verify_full_is_refused_on_unix_sockets_but_allowed_on_network_hosts() {
    assert_eq!(
        check_db_host_for_mode("/var/run/postgresql", DbSslMode::VerifyFull),
        Err(TlsConfigError::VerifyFullOnUnixSocket)
    );
    for host in ["db.example.com", "10.0.0.5", "localhost", "127.0.0.1"] {
        assert_eq!(
            check_db_host_for_mode(host, DbSslMode::VerifyFull),
            Ok(()),
            "host {host:?} harus boleh dengan verify-full"
        );
    }
}

#[test]
fn every_tls_error_says_the_process_did_not_start() {
    let errors = [
        TlsConfigError::UnsupportedDbSslMode {
            mode: "require".to_owned(),
        },
        TlsConfigError::MissingDbSslRootCert,
        TlsConfigError::UnexpectedDbSslRootCertWhenDisabled,
        TlsConfigError::PlaintextToNonLocalHost {
            host: "db.example.com".to_owned(),
        },
        TlsConfigError::VerifyFullOnUnixSocket,
    ];
    for err in errors {
        let text = err.to_string();
        assert!(
            text.contains("Proses belum dimulai"),
            "pesan tidak netral atau tidak lengkap: {text}"
        );
    }
}
