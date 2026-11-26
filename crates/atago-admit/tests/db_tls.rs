//! PostgreSQL `verify-full` against a temporary TLS cluster (Step 6G-5b-1, ADR-0103).
//! Run through `scripts/test_postgres_tls.sh`; every case needs the temporary cluster.

use std::path::Path;

use atago_admit::tls_config::build_postgres_verify_full_connector;
use postgres::config::SslMode;
use postgres::{Client, Config};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn env_value(name: &str) -> Result<String, Box<dyn std::error::Error>> {
    Ok(std::env::var(name)?)
}

/// Connects the way the worker does: TLS required, chain and host name verified.
fn connect(
    host: &str,
    ca_env: &str,
) -> Result<Result<Client, postgres::Error>, Box<dyn std::error::Error>> {
    let port: u16 = env_value("ATAGO_TLS_TEST_PORT")?.parse()?;
    let user = env_value("ATAGO_TLS_TEST_USER")?;
    let ca_path = env_value(ca_env)?;
    let connector = build_postgres_verify_full_connector(Path::new(&ca_path))?;
    let mut cfg = Config::new();
    cfg.host(host);
    cfg.port(port);
    cfg.user(&user);
    cfg.dbname("postgres");
    cfg.ssl_mode(SslMode::Require);
    Ok(cfg.connect(connector))
}

#[test]
#[ignore = "requires temporary TLS PostgreSQL; run scripts/test_postgres_tls.sh"]
fn a_matching_host_and_the_right_ca_connect_and_answer() -> TestResult {
    let mut client = connect("localhost", "ATAGO_TLS_TEST_CA_GOOD")??;
    let row = client.query_one("SELECT 1", &[])?;
    let one: i32 = row.try_get(0)?;
    assert_eq!(one, 1);
    Ok(())
}

#[test]
#[ignore = "requires temporary TLS PostgreSQL; run scripts/test_postgres_tls.sh"]
fn a_wrong_ca_is_refused() -> TestResult {
    let outcome = connect("localhost", "ATAGO_TLS_TEST_CA_WRONG")?;
    let err = outcome
        .err()
        .ok_or("sambungan dengan CA salah seharusnya ditolak")?;
    assert!(
        err.to_string().contains("TLS"),
        "galat bukan galat TLS: {err}"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary TLS PostgreSQL; run scripts/test_postgres_tls.sh"]
fn a_host_name_not_in_the_certificate_is_refused() -> TestResult {
    let outcome = connect("127.0.0.1", "ATAGO_TLS_TEST_CA_GOOD")?;
    let err = outcome
        .err()
        .ok_or("sambungan ke nama host yang tidak ada di sertifikat seharusnya ditolak")?;
    assert!(
        err.to_string().contains("TLS"),
        "galat bukan galat TLS: {err}"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary TLS PostgreSQL; run scripts/test_postgres_tls.sh"]
fn an_expired_server_certificate_is_refused() -> TestResult {
    let outcome = connect("localhost", "ATAGO_TLS_TEST_CA_GOOD")?;
    let err = outcome
        .err()
        .ok_or("sambungan ke sertifikat server kedaluwarsa seharusnya ditolak")?;
    assert!(
        err.to_string().contains("TLS"),
        "galat bukan galat TLS: {err}"
    );
    let detail = format!("{err:?}");
    assert!(
        detail.contains("expired"),
        "galat tidak menyebut sertifikat kedaluwarsa: {detail}"
    );
    Ok(())
}
