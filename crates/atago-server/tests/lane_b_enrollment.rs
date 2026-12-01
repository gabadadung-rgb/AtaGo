//! Unit and live PostgreSQL integration tests for Jalur B enrollment, revocation,
//! ML-DSA-65 anti-degenerate defense, and capability cert issuance (ADR-0125).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Arc, Mutex};

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, ED25519_PUBKEY_LEN, ED25519_SIG_LEN,
    KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA, KEY_TENANT_ID,
    MLDSA65_PUBKEY_LEN, MLDSA65_RHO_LEN, MLDSA65_SIG_LEN, UUID_LEN,
};
use atago_core::error::DomainError;
use atago_core::ids::DeviceId;
use atago_core::ports::EntropyPort;
use atago_core::signer::SoftwareMldsa65DeviceSigner;
use atago_server::api_error::ServerError;
use atago_server::cli::{parse_server_args, ServerCliOutcome};
use atago_server::http_transport::{
    build_jalur_a_router, ApiDbConnector, ServerAppState, CONTENT_ENCODING_ZSTD, HEADER_DEVICE_ID,
    HEADER_TENANT_ID, MEDIA_TYPE_CBOR, ROUTE_LANE_B_ACTOR_ENROLL, ROUTE_LANE_B_ACTOR_REVOKE,
    ROUTE_LANE_B_CERT_ISSUE, ROUTE_LANE_B_CERT_REVOKE, ROUTE_LANE_B_DEVICE_ENROLL,
    ROUTE_LANE_B_DEVICE_REVOKE, ROUTE_SYNC_INGEST, ROUTE_SYNC_STATUS,
};
use atago_server::lane_b_session::{AuthDbConnector, LaneBSession, VerifiedLaneBTx};
use atago_server::lane_b_wire::MAX_LANE_B_BODY_BYTES;
use atago_server::owner_keys::{FileOwnerPubMap, OwnerKeyConfigError, OwnerPubResolver};
use atago_server::session::{ApiSession, VerifiedApiTx};
use atago_server::tls_server::{
    DbSslMode, PostgresApiConnector, PostgresAuthConnector, ServerDbConfig,
};
use atago_server::wire_cbor::WIRE_SCHEMA_V1;
use atago_server::zstd_codec::{compress_zstd, DEFAULT_ZSTD_LEVEL};
use axum::body::Body;
use axum::http::header::{
    AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, STRICT_TRANSPORT_SECURITY,
};
use axum::http::{Request, StatusCode};
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt;
use postgres::{Client, NoTls};
use tower::ServiceExt;
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn identity_ed25519_point() -> [u8; ED25519_PUBKEY_LEN] {
    let mut key = [0u8; ED25519_PUBKEY_LEN];
    key[0] = 1;
    key
}

fn genuine_mldsa65_pub(seed_byte: u8) -> Vec<u8> {
    let signer = SoftwareMldsa65DeviceSigner::new(
        DeviceId::from_bytes([seed_byte; UUID_LEN]),
        Zeroizing::new([seed_byte; 32]),
    )
    .expect("mldsa signer");
    signer.public_key_bytes().to_vec()
}

struct StubApi;

impl ApiDbConnector for StubApi {
    fn run_in_session<F, T>(&self, _session: &ApiSession, _op: F) -> Result<T, ServerError>
    where
        F: FnOnce(&mut VerifiedApiTx<'_>) -> Result<T, ServerError> + Send,
        T: Send,
    {
        Err(ServerError::SessionNotActive)
    }
}

struct RecordingAuth {
    calls: Mutex<usize>,
}

impl AuthDbConnector for RecordingAuth {
    fn run_in_lane_b_session_dyn(
        &self,
        _session: &LaneBSession,
        _op: &mut (dyn FnMut(&mut VerifiedLaneBTx<'_>) -> Result<(), ServerError> + Send),
    ) -> Result<(), ServerError> {
        *self.calls.lock().unwrap() += 1;
        Err(ServerError::SessionNotActive)
    }

    fn run_lane_b_auth_tx_dyn(
        &self,
        _op: &mut (dyn FnMut(&mut postgres::Transaction<'_>) -> Result<(), ServerError> + Send),
    ) -> Result<(), ServerError> {
        *self.calls.lock().unwrap() += 1;
        Err(ServerError::DatabaseUnavailable)
    }
}

#[test]
fn owner_keys_parser_rejects_weak_duplicates_and_malformed() {
    let tenant_a = [0x11u8; UUID_LEN];
    let owner_key = SigningKey::from_bytes(&[0x2Au8; 32])
        .verifying_key()
        .to_bytes();
    let valid_text = format!(
        "# comment\n\n{} {}\n",
        hex_bytes(&tenant_a),
        hex_bytes(&owner_key)
    );
    let parsed = FileOwnerPubMap::from_str_strict(&valid_text).expect("valid owner keys");
    assert_eq!(parsed.len(), 1);
    assert_eq!(
        parsed.owner_pub(&tenant_a).expect("lookup"),
        Some(owner_key)
    );

    let weak_text = format!(
        "{} {}\n",
        hex_bytes(&tenant_a),
        hex_bytes(&identity_ed25519_point())
    );
    assert_eq!(
        FileOwnerPubMap::from_str_strict(&weak_text),
        Err(OwnerKeyConfigError::WeakOrInvalidPublicKey { line: 1 })
    );

    let dup_text = format!(
        "{} {}\n{} {}\n",
        hex_bytes(&tenant_a),
        hex_bytes(&owner_key),
        hex_bytes(&tenant_a),
        hex_bytes(&owner_key)
    );
    assert_eq!(
        FileOwnerPubMap::from_str_strict(&dup_text),
        Err(OwnerKeyConfigError::DuplicateTenantKey { line: 2 })
    );

    assert_eq!(
        FileOwnerPubMap::from_str_strict("# only comment\n"),
        Err(OwnerKeyConfigError::EmptyFile)
    );
}

#[test]
fn cli_enforces_lane_b_tls_and_password_pairing() {
    // --auth-db-password-file without --auth-db-user -> rejected
    let err_pw = parse_server_args([
        "--bind-host".to_owned(),
        "127.0.0.1".to_owned(),
        "--tls-cert".to_owned(),
        "/tmp/cert.pem".to_owned(),
        "--tls-key".to_owned(),
        "/tmp/key.pem".to_owned(),
        "--db-host".to_owned(),
        "127.0.0.1".to_owned(),
        "--db-name".to_owned(),
        "atago".to_owned(),
        "--db-user".to_owned(),
        "atago_api_user".to_owned(),
        "--auth-db-password-file".to_owned(),
        "/tmp/auth.pw".to_owned(),
    ])
    .unwrap_err();
    assert!(err_pw.to_string().contains("--auth-db-user"));

    // --auth-db-user together with --allow-insecure-loopback-http -> rejected
    let err_http = parse_server_args([
        "--bind-host".to_owned(),
        "127.0.0.1".to_owned(),
        "--allow-insecure-loopback-http".to_owned(),
        "--db-host".to_owned(),
        "127.0.0.1".to_owned(),
        "--db-name".to_owned(),
        "atago".to_owned(),
        "--db-user".to_owned(),
        "atago_api_user".to_owned(),
        "--auth-db-user".to_owned(),
        "atago_auth_user".to_owned(),
    ])
    .unwrap_err();
    assert!(err_http.to_string().contains("TLS"));

    // Full TLS + Jalur B CLI options accepted
    let ok = parse_server_args([
        "--bind-host".to_owned(),
        "127.0.0.1".to_owned(),
        "--tls-cert".to_owned(),
        "/tmp/cert.pem".to_owned(),
        "--tls-key".to_owned(),
        "/tmp/key.pem".to_owned(),
        "--db-host".to_owned(),
        "127.0.0.1".to_owned(),
        "--db-name".to_owned(),
        "atago".to_owned(),
        "--db-user".to_owned(),
        "atago_api_user".to_owned(),
        "--auth-db-user".to_owned(),
        "atago_auth_user".to_owned(),
        "--owner-keys".to_owned(),
        "/tmp/owners.keys".to_owned(),
    ])
    .expect("valid Jalur B CLI");
    assert!(matches!(ok, ServerCliOutcome::Run(_)));
}

#[tokio::test]
async fn router_rejects_degenerate_mldsa_weak_ed25519_and_bad_headers_before_db() {
    let auth = Arc::new(RecordingAuth {
        calls: Mutex::new(0),
    });
    let state = ServerAppState::new(Arc::new(StubApi))
        .with_tls_enabled(true)
        .with_auth_connector(Arc::clone(&auth) as Arc<dyn AuthDbConnector>);
    let app = build_jalur_a_router(state);

    let dev_id = [0xDDu8; UUID_LEN];
    let valid_ed = SigningKey::from_bytes(&[0x33u8; 32])
        .verifying_key()
        .to_bytes();
    let mut degen_mldsa = vec![0u8; MLDSA65_PUBKEY_LEN];
    degen_mldsa[..MLDSA65_RHO_LEN].fill(0xAB);

    let degen_body = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("device_id", CborValue::Bytes(&dev_id)),
        ("ed25519_pub", CborValue::Bytes(&valid_ed)),
        ("mldsa65_pub", CborValue::Bytes(&degen_mldsa)),
        (
            "lease_expires_at_us",
            CborValue::Uint(2_000_000_000_000_000),
        ),
    ]))
    .expect("cbor");
    let resp_degen = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_DEVICE_ENROLL)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(AUTHORIZATION, "Bearer 11111111111111111111111111111111")
                .header(HEADER_TENANT_ID, "22222222222222222222222222222222")
                .header(HEADER_DEVICE_ID, "33333333333333333333333333333333")
                .body(Body::from(degen_body))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp_degen.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(resp_degen.headers().contains_key(STRICT_TRANSPORT_SECURITY));

    let weak_actor_body = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("actor_id", CborValue::Bytes(&[0xAA; UUID_LEN])),
        ("ed25519_pub", CborValue::Bytes(&identity_ed25519_point())),
    ]))
    .expect("cbor");
    let resp_weak = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_ACTOR_ENROLL)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(AUTHORIZATION, "Bearer 11111111111111111111111111111111")
                .header(HEADER_TENANT_ID, "22222222222222222222222222222222")
                .header(HEADER_DEVICE_ID, "33333333333333333333333333333333")
                .body(Body::from(weak_actor_body))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(resp_weak.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let zstd_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_DEVICE_REVOKE)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(CONTENT_ENCODING, CONTENT_ENCODING_ZSTD)
                .header(AUTHORIZATION, "Bearer 11111111111111111111111111111111")
                .header(HEADER_TENANT_ID, "22222222222222222222222222222222")
                .header(HEADER_DEVICE_ID, "33333333333333333333333333333333")
                .body(Body::from(vec![0u8; 8]))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(zstd_resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let huge_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_DEVICE_REVOKE)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(AUTHORIZATION, "Bearer 11111111111111111111111111111111")
                .header(HEADER_TENANT_ID, "22222222222222222222222222222222")
                .header(HEADER_DEVICE_ID, "33333333333333333333333333333333")
                .body(Body::from(vec![0u8; MAX_LANE_B_BODY_BYTES + 1]))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(huge_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(*auth.calls.lock().unwrap(), 0);
}

fn id(kind: u8, tag: u8, n: u8, k: u8) -> [u8; UUID_LEN] {
    let mut b = [tag; UUID_LEN];
    b[0] = kind;
    b[14] = n;
    b[15] = k;
    b
}

fn db_config_from_env(user: &str) -> Result<ServerDbConfig, Box<dyn std::error::Error>> {
    let url = std::env::var("ATAGO_TEST_DATABASE_URL")?;
    let mut host = String::new();
    let mut port = 5432u16;
    let mut dbname = String::new();
    for part in url.split_whitespace() {
        if let Some(v) = part.strip_prefix("host=") {
            host = v.to_owned();
        } else if let Some(v) = part.strip_prefix("port=") {
            port = v.parse()?;
        } else if let Some(v) = part.strip_prefix("dbname=") {
            dbname = v.to_owned();
        }
    }
    Ok(ServerDbConfig {
        host,
        port,
        dbname,
        user: user.to_owned(),
        password_file: None,
        ssl_mode: DbSslMode::Disable,
        ssl_root_cert: None,
    })
}

fn connect_superuser() -> Result<Client, Box<dyn std::error::Error>> {
    let url = std::env::var("ATAGO_TEST_DATABASE_URL")?;
    Ok(Client::connect(&url, NoTls)?)
}

fn decode_map_value_error_code(raw: &[u8]) -> Result<String, Box<dyn std::error::Error>> {
    let decoded = decode_deterministic(raw)?;
    match decoded {
        CborValue::Map(entries) => {
            for (k, v) in entries {
                if k == "error_code" {
                    if let CborValue::Text(s) = v {
                        return Ok(s.to_owned());
                    }
                }
            }
            Err("missing error_code".into())
        }
        other => Err(format!("expected CBOR map, got {other:?}").into()),
    }
}

struct FixedOwnerMap([u8; UUID_LEN], [u8; ED25519_PUBKEY_LEN]);

impl OwnerPubResolver for FixedOwnerMap {
    fn owner_pub(
        &self,
        tenant_id: &[u8; UUID_LEN],
    ) -> Result<Option<[u8; ED25519_PUBKEY_LEN]>, ServerError> {
        if *tenant_id == self.0 {
            Ok(Some(self.1))
        } else {
            Ok(None)
        }
    }
}

#[allow(dead_code)]
struct DummyEntropy;

impl EntropyPort for DummyEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        out.fill(0x33);
        Ok(())
    }
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_lane_b.sh"]
fn live_postgres_jalur_b_enrollment_revocation_certs_and_frozen_session() -> TestResult {
    let mut admin = connect_superuser()?;
    let tag = 0xC1u8;
    let tid = [tag; UUID_LEN];
    let owner_key = SigningKey::from_bytes(&[0x15u8; 32]);
    let owner_pub = owner_key.verifying_key().to_bytes();
    let owner_actor_id = id(0xAA, tag, 0, 1);
    let owner_dev_id = id(0xDD, tag, 0, 1);
    let sid_owner = id(0x5E, tag, 1, 1);
    let sid_frozen = id(0x5E, tag, 1, 2);
    let sid_api_frozen = id(0x5E, tag, 1, 3);
    let owner_mldsa = genuine_mldsa65_pub(0x21);
    let owner_dev_ed = SigningKey::from_bytes(&[0x22u8; 32])
        .verifying_key()
        .to_bytes();
    let owner_actor_ed = SigningKey::from_bytes(&[0x23u8; 32])
        .verifying_key()
        .to_bytes();

    let tb: &[u8] = &tid;
    let ab: &[u8] = &owner_actor_id;
    let db: &[u8] = &owner_dev_id;
    let owner_dev_ed_s: &[u8] = &owner_dev_ed;
    let owner_mldsa_s: &[u8] = &owner_mldsa;
    let owner_actor_ed_s: &[u8] = &owner_actor_ed;

    admin.execute(
        "INSERT INTO atago.tenants (tenant_id, name) VALUES (encode($1::bytea, 'hex')::uuid, 'lane-b-http') ON CONFLICT (tenant_id) DO NOTHING",
        &[&tb],
    )?;
    admin.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, status, lease_expires_at)
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, 'ACTIVE', now() + interval '1 day')
         ON CONFLICT (tenant_id, device_id) DO NOTHING",
        &[&tb, &db, &owner_dev_ed_s, &owner_mldsa_s],
    )?;
    admin.execute(
        "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status, role_name)
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', 'OWNER')
         ON CONFLICT (tenant_id, actor_id) DO NOTHING",
        &[&tb, &ab, &owner_actor_ed_s],
    )?;
    for (sid, role, frozen) in [
        (sid_owner, "OWNER", false),
        (sid_frozen, "OWNER", true),
        (sid_api_frozen, "API", true),
    ] {
        let sb: &[u8] = &sid;
        admin.execute(
            "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at, lane_b_frozen_at)
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, $5, now() + interval '1 hour', CASE WHEN $6 THEN now() ELSE NULL END)
             ON CONFLICT (session_id) DO NOTHING",
            &[&sb, &tb, &db, &ab, &role, &frozen],
        )?;
    }

    let api_conn = Arc::new(PostgresApiConnector::from_config(db_config_from_env(
        "atago_api_user",
    )?)?);
    let auth_conn: Arc<dyn AuthDbConnector> = Arc::new(PostgresAuthConnector::from_config(
        db_config_from_env("atago_auth_user")?,
    )?);
    let app = build_jalur_a_router(
        ServerAppState::new(api_conn)
            .with_tls_enabled(true)
            .with_auth_connector(auth_conn)
            .with_owner_keys(Arc::new(FixedOwnerMap(tid, owner_pub))),
    );
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let auth_hdr = format!("Bearer {}", hex_bytes(&sid_owner));
    let tid_hdr = hex_bytes(&tid);
    let did_hdr = hex_bytes(&owner_dev_id);

    // 1. Frozen Jalur B OWNER session rejected (401), while frozen-flagged API session still accesses Jalur A (200)
    let target_dev = id(0xDD, tag, 0, 2);
    let target_dev_ed = SigningKey::from_bytes(&[0x41u8; 32])
        .verifying_key()
        .to_bytes();
    let target_dev_mldsa = genuine_mldsa65_pub(0x42);
    let enroll_dev_cbor = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("device_id", CborValue::Bytes(&target_dev)),
        ("ed25519_pub", CborValue::Bytes(&target_dev_ed)),
        ("mldsa65_pub", CborValue::Bytes(&target_dev_mldsa)),
        (
            "lease_expires_at_us",
            CborValue::Uint(2_100_000_000_000_000),
        ),
    ]))?;
    let frozen_resp = rt.block_on(
        app.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_DEVICE_ENROLL)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(AUTHORIZATION, format!("Bearer {}", hex_bytes(&sid_frozen)))
                .header(HEADER_TENANT_ID, &tid_hdr)
                .header(HEADER_DEVICE_ID, &did_hdr)
                .body(Body::from(enroll_dev_cbor.clone()))?,
        ),
    )?;
    assert_eq!(frozen_resp.status(), StatusCode::UNAUTHORIZED);

    let status_req = compress_zstd(
        &encode(&CborValue::Map(vec![
            ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
            ("event_ids", CborValue::Bytes(&[])),
        ]))?,
        DEFAULT_ZSTD_LEVEL,
    )?;
    let api_ok = rt.block_on(
        app.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_SYNC_STATUS)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(CONTENT_ENCODING, CONTENT_ENCODING_ZSTD)
                .header(
                    AUTHORIZATION,
                    format!("Bearer {}", hex_bytes(&sid_api_frozen)),
                )
                .header(HEADER_TENANT_ID, &tid_hdr)
                .header(HEADER_DEVICE_ID, &did_hdr)
                .body(Body::from(status_req))?,
        ),
    )?;
    assert_eq!(api_ok.status(), StatusCode::OK);

    // 2. Enroll target device -> 200 OK; duplicate -> 409 CONFLICT
    let enroll_ok = rt.block_on(
        app.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_DEVICE_ENROLL)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(AUTHORIZATION, &auth_hdr)
                .header(HEADER_TENANT_ID, &tid_hdr)
                .header(HEADER_DEVICE_ID, &did_hdr)
                .body(Body::from(enroll_dev_cbor.clone()))?,
        ),
    )?;
    assert_eq!(enroll_ok.status(), StatusCode::OK);
    let enroll_ok_bytes = rt.block_on(enroll_ok.into_body().collect())?.to_bytes();
    assert!(matches!(
        decode_deterministic(&enroll_ok_bytes)?,
        CborValue::Map(entries) if entries.iter().any(|(k, _)| *k == "server_now_micros")
    ));

    let enroll_dup = rt.block_on(
        app.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_DEVICE_ENROLL)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(AUTHORIZATION, &auth_hdr)
                .header(HEADER_TENANT_ID, &tid_hdr)
                .header(HEADER_DEVICE_ID, &did_hdr)
                .body(Body::from(enroll_dev_cbor))?,
        ),
    )?;
    assert_eq!(enroll_dup.status(), StatusCode::CONFLICT);

    // 3. Enroll target actor -> 200 OK
    let cashier_id = id(0xAA, tag, 0, 2);
    let cashier_ed = SigningKey::from_bytes(&[0x51u8; 32])
        .verifying_key()
        .to_bytes();
    let enroll_actor_cbor = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("actor_id", CborValue::Bytes(&cashier_id)),
        ("ed25519_pub", CborValue::Bytes(&cashier_ed)),
    ]))?;
    let actor_ok = rt.block_on(
        app.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_ACTOR_ENROLL)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(AUTHORIZATION, &auth_hdr)
                .header(HEADER_TENANT_ID, &tid_hdr)
                .header(HEADER_DEVICE_ID, &did_hdr)
                .body(Body::from(enroll_actor_cbor))?,
        ),
    )?;
    assert_eq!(actor_ok.status(), StatusCode::OK);

    // 4. Issue capability cert with actions=[] and future not_before -> 200 OK; bad sig -> 422
    let cert_id = id(0xCC, tag, 0, 1);
    let cert_cbor = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&tid)),
        (KEY_ACTOR_ID, CborValue::Bytes(&cashier_id)),
        (KEY_ACTIONS, CborValue::TextList(vec![])),
        (KEY_NOT_BEFORE, CborValue::Uint(2_000_000_000_000_000)),
        (KEY_NOT_AFTER, CborValue::Uint(2_100_000_000_000_000)),
    ]))?;
    let cert_msg = [CAP_CERT_SIGNATURE_PREFIX, cert_cbor.as_slice()].concat();
    let cert_sig = owner_key.sign(&cert_msg).to_bytes();
    let issue_cbor = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("cert_id", CborValue::Bytes(&cert_id)),
        ("subject_actor_id", CborValue::Bytes(&cashier_id)),
        ("cert_cbor", CborValue::Bytes(&cert_cbor)),
        ("owner_sig_ed25519", CborValue::Bytes(&cert_sig)),
    ]))?;
    let issue_ok = rt.block_on(
        app.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_CERT_ISSUE)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(AUTHORIZATION, &auth_hdr)
                .header(HEADER_TENANT_ID, &tid_hdr)
                .header(HEADER_DEVICE_ID, &did_hdr)
                .body(Body::from(issue_cbor))?,
        ),
    )?;
    assert_eq!(issue_ok.status(), StatusCode::OK);

    let mut bad_sig = cert_sig;
    bad_sig[0] ^= 0xFF;
    let bad_issue_cbor = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("cert_id", CborValue::Bytes(&id(0xCC, tag, 0, 2))),
        ("subject_actor_id", CborValue::Bytes(&cashier_id)),
        ("cert_cbor", CborValue::Bytes(&cert_cbor)),
        ("owner_sig_ed25519", CborValue::Bytes(&bad_sig)),
    ]))?;
    let issue_bad = rt.block_on(
        app.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_CERT_ISSUE)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(AUTHORIZATION, &auth_hdr)
                .header(HEADER_TENANT_ID, &tid_hdr)
                .header(HEADER_DEVICE_ID, &did_hdr)
                .body(Body::from(bad_issue_cbor))?,
        ),
    )?;
    assert_eq!(issue_bad.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 5. Revoke cert -> 200 OK; double revoke -> 409 CONFLICT
    let revoke_cert_cbor = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("cert_id", CborValue::Bytes(&cert_id)),
    ]))?;
    let rev_cert_ok = rt.block_on(
        app.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_CERT_REVOKE)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(AUTHORIZATION, &auth_hdr)
                .header(HEADER_TENANT_ID, &tid_hdr)
                .header(HEADER_DEVICE_ID, &did_hdr)
                .body(Body::from(revoke_cert_cbor.clone()))?,
        ),
    )?;
    assert_eq!(rev_cert_ok.status(), StatusCode::OK);

    let rev_cert_dup = rt.block_on(
        app.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_CERT_REVOKE)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(AUTHORIZATION, &auth_hdr)
                .header(HEADER_TENANT_ID, &tid_hdr)
                .header(HEADER_DEVICE_ID, &did_hdr)
                .body(Body::from(revoke_cert_cbor))?,
        ),
    )?;
    assert_eq!(rev_cert_dup.status(), StatusCode::CONFLICT);
    let dup_raw = rt.block_on(rev_cert_dup.into_body().collect())?.to_bytes();
    assert_eq!(decode_map_value_error_code(&dup_raw)?, "CONFLICT");

    // 6. Self-revoking caller's own active actor rejected (422); revoking cashier actor succeeds (200)
    let self_rev_cbor = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("actor_id", CborValue::Bytes(&owner_actor_id)),
    ]))?;
    let self_rev_resp = rt.block_on(
        app.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_ACTOR_REVOKE)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(AUTHORIZATION, &auth_hdr)
                .header(HEADER_TENANT_ID, &tid_hdr)
                .header(HEADER_DEVICE_ID, &did_hdr)
                .body(Body::from(self_rev_cbor))?,
        ),
    )?;
    assert_eq!(self_rev_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let cashier_rev_cbor = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("actor_id", CborValue::Bytes(&cashier_id)),
    ]))?;
    let cashier_rev_resp = rt.block_on(
        app.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_ACTOR_REVOKE)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(AUTHORIZATION, &auth_hdr)
                .header(HEADER_TENANT_ID, &tid_hdr)
                .header(HEADER_DEVICE_ID, &did_hdr)
                .body(Body::from(cashier_rev_cbor))?,
        ),
    )?;
    assert_eq!(cashier_rev_resp.status(), StatusCode::OK);

    // 7. Create Jalur A session on target_dev, verify ingest/status works, then revoke target_dev -> Jalur A immediately 401
    let sid_target_api = id(0x5E, tag, 2, 1);
    let sb_t: &[u8] = &sid_target_api;
    let db_t: &[u8] = &target_dev;
    admin.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at)
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'API', now() + interval '1 hour')",
        &[&sb_t, &tb, &db_t, &ab],
    )?;

    let revoke_dev_cbor = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("device_id", CborValue::Bytes(&target_dev)),
    ]))?;
    let rev_dev_ok = rt.block_on(
        app.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_DEVICE_REVOKE)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(AUTHORIZATION, &auth_hdr)
                .header(HEADER_TENANT_ID, &tid_hdr)
                .header(HEADER_DEVICE_ID, &did_hdr)
                .body(Body::from(revoke_dev_cbor))?,
        ),
    )?;
    assert_eq!(rev_dev_ok.status(), StatusCode::OK);

    let fake_ingest = compress_zstd(
        &encode(&CborValue::Map(vec![
            ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
            (
                "events",
                CborValue::MapList(vec![vec![
                    ("event_id", CborValue::Bytes(&id(0xEA, tag, 0, 1))),
                    ("device_id", CborValue::Bytes(&target_dev)),
                    ("device_prev_hash", CborValue::Bytes(&[0u8; 32])),
                    ("occurred_at_us", CborValue::Uint(1_760_000_000_000_000)),
                    ("payload", CborValue::Bytes(&[0xA1, 0x01, 0x01])),
                    ("sig_ed25519", CborValue::Bytes(&[0x11; ED25519_SIG_LEN])),
                    (
                        "sig_mldsa65",
                        CborValue::Bytes(&vec![0x22; MLDSA65_SIG_LEN]),
                    ),
                    (
                        "sig_actor_ed25519",
                        CborValue::Bytes(&[0x33; ED25519_SIG_LEN]),
                    ),
                ]]),
            ),
        ]))?,
        DEFAULT_ZSTD_LEVEL,
    )?;
    let api_after_revoke = rt.block_on(
        app.oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_SYNC_INGEST)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(CONTENT_ENCODING, CONTENT_ENCODING_ZSTD)
                .header(
                    AUTHORIZATION,
                    format!("Bearer {}", hex_bytes(&sid_target_api)),
                )
                .header(HEADER_TENANT_ID, &tid_hdr)
                .header(HEADER_DEVICE_ID, &hex_bytes(&target_dev))
                .body(Body::from(fake_ingest))?,
        ),
    )?;
    assert_eq!(api_after_revoke.status(), StatusCode::UNAUTHORIZED);

    Ok(())
}

#[test]
fn owner_keys_parser_supports_active_plus_grace_and_enforces_single_active() {
    let tenant_a = [0x44u8; 16];
    let active_sk = ed25519_dalek::SigningKey::from_bytes(&[0x51u8; 32]);
    let grace_sk = ed25519_dalek::SigningKey::from_bytes(&[0x52u8; 32]);
    let active_pub = active_sk.verifying_key().to_bytes();
    let grace_pub = grace_sk.verifying_key().to_bytes();
    let t_hex = format!("{:02x}", tenant_a[0]).repeat(16);
    let to_hex = |b: &[u8; 32]| b.iter().map(|v| format!("{v:02x}")).collect::<String>();

    let text = format!(
        "{t_hex} {} active\n{t_hex} {} grace\n",
        to_hex(&active_pub),
        to_hex(&grace_pub),
    );
    let parsed = FileOwnerPubMap::from_str_strict(&text).expect("active + grace");
    assert_eq!(parsed.owner_pub(&tenant_a), Ok(Some(active_pub)));
    assert_eq!(
        parsed.trusted_owner_pubs(&tenant_a),
        Ok(vec![active_pub, grace_pub])
    );

    let two_active = format!(
        "{t_hex} {} active\n{t_hex} {} active\n",
        to_hex(&active_pub),
        to_hex(&grace_pub),
    );
    assert_eq!(
        FileOwnerPubMap::from_str_strict(&two_active),
        Err(OwnerKeyConfigError::DuplicateTenantKey { line: 2 })
    );
}
