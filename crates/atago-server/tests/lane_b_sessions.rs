//! Unit and live PostgreSQL E2E tests for Jalur B challenge/login/lockout/freeze/revoke (ADR-0126).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Arc, Mutex};

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN, UUID_LEN};
use atago_core::ids::DeviceId;
use atago_core::ports::EntropyPort;
use atago_core::signer::SoftwareMldsa65DeviceSigner;
use atago_server::api_error::ServerError;
use atago_server::http_transport::{
    build_jalur_a_router, ApiDbConnector, ServerAppState, CONTENT_ENCODING_ZSTD, HEADER_DEVICE_ID,
    HEADER_TENANT_ID, MEDIA_TYPE_CBOR, ROUTE_LANE_B_DEVICE_ENROLL, ROUTE_LANE_B_SESSION_CHALLENGE,
    ROUTE_LANE_B_SESSION_LOGIN, ROUTE_LANE_B_SESSION_REVOKE, ROUTE_SYNC_STATUS,
};
use atago_server::lane_b_protocol::{
    build_lane_b_login_preimage, generate_challenge_bytes, generate_csprng_uuid_v4,
    verify_lane_b_login_signatures, LaneBChallengeReply, LaneBLoginReply, LaneBLoginRequest,
    LaneBRevokeSessionReply, LANE_B_CHALLENGE_LEN, LANE_B_LOGIN_PREIMAGE_LEN,
};
use atago_server::lane_b_session::{AuthDbConnector, LaneBSession, VerifiedLaneBTx};
use atago_server::lane_b_wire::{
    decode_lane_b_challenge_request, decode_lane_b_login_request,
    decode_lane_b_revoke_session_request, encode_lane_b_challenge_reply, encode_lane_b_login_reply,
    encode_lane_b_revoke_session_reply, MAX_LANE_B_BODY_BYTES,
};
use atago_server::owner_keys::OwnerPubResolver;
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
use postgres::{Client, NoTls, Transaction};
use tower::ServiceExt;
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn std::error::Error>>;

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

struct StubAuth {
    calls: Mutex<usize>,
}

impl AuthDbConnector for StubAuth {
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
        _op: &mut (dyn FnMut(&mut Transaction<'_>) -> Result<(), ServerError> + Send),
    ) -> Result<(), ServerError> {
        *self.calls.lock().unwrap() += 1;
        Err(ServerError::DatabaseUnavailable)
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

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn id(kind: u8, tag: u8, n: u8, k: u8) -> [u8; UUID_LEN] {
    let mut b = [tag; UUID_LEN];
    b[0] = kind;
    b[14] = n;
    b[15] = k;
    b
}

fn genuine_mldsa65_pub(seed_byte: u8) -> Vec<u8> {
    let signer = SoftwareMldsa65DeviceSigner::new(
        DeviceId::from_bytes([seed_byte; UUID_LEN]),
        Zeroizing::new([seed_byte; 32]),
    )
    .expect("mldsa signer");
    signer.public_key_bytes().to_vec()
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

fn decode_map<'a>(val: &'a CborValue<'a>) -> &'a [(&'a str, CborValue<'a>)] {
    match val {
        CborValue::Map(items) => items.as_slice(),
        other => panic!("expected CBOR map, got {other:?}"),
    }
}

fn map_bytes(entries: &[(&str, CborValue<'_>)], key: &str) -> Vec<u8> {
    match entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v) {
        Some(CborValue::Bytes(b)) => b.to_vec(),
        other => panic!("missing bytes for {key}: {other:?}"),
    }
}

fn map_u64(entries: &[(&str, CborValue<'_>)], key: &str) -> u64 {
    match entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v) {
        Some(CborValue::Uint(v)) => *v,
        other => panic!("missing uint for {key}: {other:?}"),
    }
}

fn map_text(entries: &[(&str, CborValue<'_>)], key: &str) -> String {
    match entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v) {
        Some(CborValue::Text(s)) => (*s).to_owned(),
        other => panic!("missing text for {key}: {other:?}"),
    }
}

fn sign_login_pair(
    dev_sk: &SigningKey,
    act_sk: &SigningKey,
    tid: &[u8; UUID_LEN],
    did: &[u8; UUID_LEN],
    aid: &[u8; UUID_LEN],
    cid: &[u8; UUID_LEN],
    challenge: &[u8; LANE_B_CHALLENGE_LEN],
) -> ([u8; ED25519_SIG_LEN], [u8; ED25519_SIG_LEN]) {
    let preimage = build_lane_b_login_preimage(tid, did, aid, cid, challenge);
    assert_eq!(preimage.len(), LANE_B_LOGIN_PREIMAGE_LEN);
    (
        dev_sk.sign(&preimage).to_bytes(),
        act_sk.sign(&preimage).to_bytes(),
    )
}

#[test]
fn csprng_preimage_dual_sig_and_wire_roundtrips() -> TestResult {
    let u1 = generate_csprng_uuid_v4()?;
    let u2 = generate_csprng_uuid_v4()?;
    assert_ne!(u1, u2);
    assert_eq!(u1[6] >> 4, 4);
    assert_eq!(u1[8] >> 6, 2);

    let ch1 = generate_challenge_bytes()?;
    let ch2 = generate_challenge_bytes()?;
    assert_ne!(ch1, ch2);

    let tid = id(0x10, 0x01, 0, 1);
    let did = id(0x20, 0x01, 0, 2);
    let aid = id(0x30, 0x01, 0, 3);
    let cid = u1;

    let dev_sk = SigningKey::from_bytes(&[0x41u8; 32]);
    let act_sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let dev_pub = dev_sk.verifying_key().to_bytes();
    let act_pub = act_sk.verifying_key().to_bytes();
    let (sig_dev, sig_act) = sign_login_pair(&dev_sk, &act_sk, &tid, &did, &aid, &cid, &ch1);

    let req = LaneBLoginRequest {
        tenant_id: tid,
        device_id: did,
        actor_id: aid,
        challenge_id: cid,
        sig_device_ed25519: sig_dev,
        sig_actor_ed25519: sig_act,
    };
    verify_lane_b_login_signatures(&dev_pub, &act_pub, &req, &ch1)?;

    // Reject single-key compromise (only device valid OR only actor valid)
    let mut bad_dev = req;
    bad_dev.sig_device_ed25519[0] ^= 0xFF;
    assert_eq!(
        verify_lane_b_login_signatures(&dev_pub, &act_pub, &bad_dev, &ch1),
        Err(ServerError::LaneBAuthFailed)
    );
    let mut bad_act = req;
    bad_act.sig_actor_ed25519[0] ^= 0xFF;
    assert_eq!(
        verify_lane_b_login_signatures(&dev_pub, &act_pub, &bad_act, &ch1),
        Err(ServerError::LaneBAuthFailed)
    );

    // Wire codecs
    let ch_req_cbor = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("tenant_id", CborValue::Bytes(&tid)),
        ("device_id", CborValue::Bytes(&did)),
        ("actor_id", CborValue::Bytes(&aid)),
    ]))?;
    let decoded_ch = decode_lane_b_challenge_request(&ch_req_cbor)?;
    assert_eq!(decoded_ch.tenant_id, tid);

    let ch_reply_bytes = encode_lane_b_challenge_reply(&LaneBChallengeReply {
        tenant_id: tid,
        device_id: did,
        actor_id: aid,
        challenge_id: cid,
        challenge: ch1,
        expires_at_us: 1_760_000_060_000_000,
        server_now_micros: 1_760_000_000_000_000,
    })?;
    let ch_reply_decoded = decode_deterministic(&ch_reply_bytes)?;
    assert_eq!(
        map_bytes(decode_map(&ch_reply_decoded), "challenge"),
        ch1.as_slice()
    );

    let login_cbor = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("tenant_id", CborValue::Bytes(&tid)),
        ("device_id", CborValue::Bytes(&did)),
        ("actor_id", CborValue::Bytes(&aid)),
        ("challenge_id", CborValue::Bytes(&cid)),
        ("sig_device_ed25519", CborValue::Bytes(&sig_dev)),
        ("sig_actor_ed25519", CborValue::Bytes(&sig_act)),
    ]))?;
    let decoded_login = decode_lane_b_login_request(&login_cbor)?;
    assert_eq!(decoded_login, req);

    let login_reply = encode_lane_b_login_reply(&LaneBLoginReply {
        session_id: u2,
        tenant_id: tid,
        device_id: did,
        actor_id: aid,
        expires_at_us: 1_760_000_900_000_000,
        server_now_micros: 1_760_000_000_000_000,
    })?;
    let login_reply_decoded = decode_deterministic(&login_reply)?;
    assert_eq!(
        map_bytes(decode_map(&login_reply_decoded), "session_id"),
        u2.as_slice()
    );

    let rev_req_cbor = encode(&CborValue::Map(vec![(
        "schema",
        CborValue::Uint(WIRE_SCHEMA_V1),
    )]))?;
    decode_lane_b_revoke_session_request(&rev_req_cbor)?;
    let rev_reply = encode_lane_b_revoke_session_reply(&LaneBRevokeSessionReply {
        session_id: u2,
        tenant_id: tid,
        device_id: did,
        actor_id: aid,
        revoked_at_us: 1_760_000_010_000_000,
        server_now_micros: 1_760_000_010_000_000,
    })?;
    let rev_reply_decoded = decode_deterministic(&rev_reply)?;
    assert_eq!(
        map_u64(decode_map(&rev_reply_decoded), "revoked_at_us"),
        1_760_000_010_000_000
    );
    Ok(())
}

#[tokio::test]
async fn router_enforces_tls_headers_bounds_and_missing_auth_connector() {
    let auth = Arc::new(StubAuth {
        calls: Mutex::new(0),
    });

    // 1. Plaintext HTTP (tls_enabled = false) rejects all session routes before touching DB
    let insecure_app = build_jalur_a_router(
        ServerAppState::new(Arc::new(StubApi))
            .with_auth_connector(Arc::clone(&auth) as Arc<dyn AuthDbConnector>),
    );
    for uri in [
        ROUTE_LANE_B_SESSION_CHALLENGE,
        ROUTE_LANE_B_SESSION_LOGIN,
        ROUTE_LANE_B_SESSION_REVOKE,
    ] {
        let resp = insecure_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                    .body(Body::from(vec![0xa1, 0x01, 0x01]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let raw = resp.into_body().collect().await.unwrap().to_bytes();
        let val = decode_deterministic(&raw).unwrap();
        assert_eq!(
            map_text(decode_map(&val), "error_code"),
            "TLS_REQUIRED_FOR_LANE_B"
        );
    }

    // 2. TLS enabled without auth_connector returns 503 LANE_B_UNAVAILABLE
    let no_auth_app =
        build_jalur_a_router(ServerAppState::new(Arc::new(StubApi)).with_tls_enabled(true));
    let ch_resp = no_auth_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_SESSION_CHALLENGE)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .body(Body::from(vec![0xa1, 0x01, 0x01]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ch_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    // 3. TLS enabled + auth_connector enforces no zstd, max body, and field lengths before DB
    let tls_app = build_jalur_a_router(
        ServerAppState::new(Arc::new(StubApi))
            .with_tls_enabled(true)
            .with_auth_connector(Arc::clone(&auth) as Arc<dyn AuthDbConnector>),
    );
    let zstd_resp = tls_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_SESSION_LOGIN)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(CONTENT_ENCODING, CONTENT_ENCODING_ZSTD)
                .body(Body::from(vec![0u8; 4]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(zstd_resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let big_resp = tls_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_SESSION_CHALLENGE)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .body(Body::from(vec![0u8; MAX_LANE_B_BODY_BYTES + 1]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(big_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let bad_len = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("tenant_id", CborValue::Bytes(&[0x11; 15])),
        ("device_id", CborValue::Bytes(&[0x22; 16])),
        ("actor_id", CborValue::Bytes(&[0x33; 16])),
    ]))
    .unwrap();
    let len_resp = tls_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_SESSION_CHALLENGE)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .body(Body::from(bad_len))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(len_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(*auth.calls.lock().unwrap(), 0);
}

#[allow(dead_code)]
struct DummyEntropy;

impl EntropyPort for DummyEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), atago_core::error::DomainError> {
        out.fill(0x55);
        Ok(())
    }
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_lane_b.sh"]
fn live_postgres_jalur_b_session_challenge_login_lockout_and_revoke() -> TestResult {
    let mut admin = connect_superuser()?;
    let tag = 0xC2u8;
    let tid = [tag; UUID_LEN];
    let tb: &[u8] = &tid;

    let owner_key = SigningKey::from_bytes(&[0x71u8; 32]);
    let owner_pub = owner_key.verifying_key().to_bytes();

    let owner_dev_id = id(0xDD, tag, 0, 1);
    let owner_dev_sk = SigningKey::from_bytes(&[0x72u8; 32]);
    let owner_dev_ed = owner_dev_sk.verifying_key().to_bytes();
    let owner_dev_mldsa = genuine_mldsa65_pub(0x72);

    let expired_dev_id = id(0xDD, tag, 0, 2);
    let expired_dev_sk = SigningKey::from_bytes(&[0x73u8; 32]);
    let expired_dev_ed = expired_dev_sk.verifying_key().to_bytes();
    let expired_dev_mldsa = genuine_mldsa65_pub(0x73);

    let revoked_dev_id = id(0xDD, tag, 0, 3);
    let revoked_dev_sk = SigningKey::from_bytes(&[0x74u8; 32]);
    let revoked_dev_ed = revoked_dev_sk.verifying_key().to_bytes();
    let revoked_dev_mldsa = genuine_mldsa65_pub(0x74);

    let owner_actor_id = id(0xAA, tag, 0, 1);
    let owner_actor_sk = SigningKey::from_bytes(&[0x75u8; 32]);
    let owner_actor_ed = owner_actor_sk.verifying_key().to_bytes();

    let cashier_actor_id = id(0xAA, tag, 0, 2);
    let cashier_actor_sk = SigningKey::from_bytes(&[0x76u8; 32]);
    let cashier_actor_ed = cashier_actor_sk.verifying_key().to_bytes();

    let suspended_owner_id = id(0xAA, tag, 0, 3);
    let suspended_owner_sk = SigningKey::from_bytes(&[0x77u8; 32]);
    let suspended_owner_ed = suspended_owner_sk.verifying_key().to_bytes();

    admin.execute(
        "INSERT INTO atago.tenants (tenant_id, name) VALUES (encode($1::bytea, 'hex')::uuid, 'lane-b-sess') ON CONFLICT (tenant_id) DO NOTHING",
        &[&tb],
    )?;
    for (did, ed, mldsa, status, offset) in [
        (
            owner_dev_id,
            &owner_dev_ed,
            &owner_dev_mldsa,
            "ACTIVE",
            "1 day",
        ),
        (
            expired_dev_id,
            &expired_dev_ed,
            &expired_dev_mldsa,
            "ACTIVE",
            "-1 minute",
        ),
        (
            revoked_dev_id,
            &revoked_dev_ed,
            &revoked_dev_mldsa,
            "REVOKED",
            "1 day",
        ),
    ] {
        let db: &[u8] = &did;
        let eb: &[u8] = ed;
        let mb: &[u8] = mldsa.as_slice();
        let sql = format!(
            "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, status, lease_expires_at)
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, $5, now() + interval '{offset}')
             ON CONFLICT (tenant_id, device_id) DO NOTHING"
        );
        admin.execute(&sql, &[&tb, &db, &eb, &mb, &status])?;
    }
    for (aid, ed, status, role) in [
        (owner_actor_id, &owner_actor_ed, "ACTIVE", "OWNER"),
        (cashier_actor_id, &cashier_actor_ed, "ACTIVE", "CASHIER"),
        (
            suspended_owner_id,
            &suspended_owner_ed,
            "SUSPENDED",
            "OWNER",
        ),
    ] {
        let ab: &[u8] = &aid;
        let eb: &[u8] = ed;
        admin.execute(
            "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status, role_name)
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, $5)
             ON CONFLICT (tenant_id, actor_id) DO NOTHING",
            &[&tb, &ab, &eb, &status, &role],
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

    let post_challenge = |t: [u8; UUID_LEN],
                          d: [u8; UUID_LEN],
                          a: [u8; UUID_LEN]|
     -> Result<(StatusCode, Vec<u8>), Box<dyn std::error::Error>> {
        let body = encode(&CborValue::Map(vec![
            ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
            ("tenant_id", CborValue::Bytes(&t)),
            ("device_id", CborValue::Bytes(&d)),
            ("actor_id", CborValue::Bytes(&a)),
        ]))?;
        let resp = rt.block_on(
            app.clone().oneshot(
                Request::builder()
                    .method("POST")
                    .uri(ROUTE_LANE_B_SESSION_CHALLENGE)
                    .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                    .body(Body::from(body))?,
            ),
        )?;
        assert!(resp.headers().contains_key(STRICT_TRANSPORT_SECURITY));
        let status = resp.status();
        let bytes = rt.block_on(resp.into_body().collect())?.to_bytes().to_vec();
        Ok((status, bytes))
    };

    let post_login = |t: [u8; UUID_LEN],
                      d: [u8; UUID_LEN],
                      a: [u8; UUID_LEN],
                      cid: [u8; UUID_LEN],
                      s_dev: [u8; ED25519_SIG_LEN],
                      s_act: [u8; ED25519_SIG_LEN]|
     -> Result<(StatusCode, Vec<u8>), Box<dyn std::error::Error>> {
        let body = encode(&CborValue::Map(vec![
            ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
            ("tenant_id", CborValue::Bytes(&t)),
            ("device_id", CborValue::Bytes(&d)),
            ("actor_id", CborValue::Bytes(&a)),
            ("challenge_id", CborValue::Bytes(&cid)),
            ("sig_device_ed25519", CborValue::Bytes(&s_dev)),
            ("sig_actor_ed25519", CborValue::Bytes(&s_act)),
        ]))?;
        let resp = rt.block_on(
            app.clone().oneshot(
                Request::builder()
                    .method("POST")
                    .uri(ROUTE_LANE_B_SESSION_LOGIN)
                    .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                    .body(Body::from(body))?,
            ),
        )?;
        assert!(resp.headers().contains_key(STRICT_TRANSPORT_SECURITY));
        let status = resp.status();
        let bytes = rt.block_on(resp.into_body().collect())?.to_bytes().to_vec();
        Ok((status, bytes))
    };

    // 1. Happy path: challenge -> dual-sign -> login -> enroll device -> replay rejected -> revoke -> post-revoke 401
    let (st, ch_raw) = post_challenge(tid, owner_dev_id, owner_actor_id)?;
    assert_eq!(st, StatusCode::OK);
    let ch_val = decode_deterministic(&ch_raw)?;
    let ch_entries = decode_map(&ch_val);
    let cid: [u8; UUID_LEN] = map_bytes(ch_entries, "challenge_id").try_into().unwrap();
    let ch_bytes: [u8; LANE_B_CHALLENGE_LEN] =
        map_bytes(ch_entries, "challenge").try_into().unwrap();
    assert!(map_u64(ch_entries, "expires_at_us") > map_u64(ch_entries, "server_now_micros"));

    let (s_dev, s_act) = sign_login_pair(
        &owner_dev_sk,
        &owner_actor_sk,
        &tid,
        &owner_dev_id,
        &owner_actor_id,
        &cid,
        &ch_bytes,
    );
    let (st_log, log_raw) = post_login(tid, owner_dev_id, owner_actor_id, cid, s_dev, s_act)?;
    assert_eq!(st_log, StatusCode::OK);
    let log_val = decode_deterministic(&log_raw)?;
    let log_entries = decode_map(&log_val);
    let sid1: [u8; UUID_LEN] = map_bytes(log_entries, "session_id").try_into().unwrap();
    assert_eq!(sid1[6] >> 4, 4);
    assert_eq!(sid1[8] >> 6, 2);

    // Replay same challenge -> 401 LANE_B_AUTH_FAILED without incrementing lockouts
    let (st_rep, rep_raw) = post_login(tid, owner_dev_id, owner_actor_id, cid, s_dev, s_act)?;
    assert_eq!(st_rep, StatusCode::UNAUTHORIZED);
    let rep_val = decode_deterministic(&rep_raw)?;
    assert_eq!(
        map_text(decode_map(&rep_val), "error_code"),
        "LANE_B_AUTH_FAILED"
    );
    let lock_cnt: i64 = admin.query_one(
        "SELECT count(*) FROM atago.lane_b_actor_lockouts WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
        &[&tb],
    )?.get(0);
    assert_eq!(lock_cnt, 0);

    // Use sid1 to enroll a device -> 200 OK
    let tid_hdr = hex_bytes(&tid);
    let did_hdr = hex_bytes(&owner_dev_id);
    let auth_hdr1 = format!("Bearer {}", hex_bytes(&sid1));
    let new_dev = id(0xDD, tag, 0, 9);
    let enroll_body = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("device_id", CborValue::Bytes(&new_dev)),
        (
            "ed25519_pub",
            CborValue::Bytes(
                &SigningKey::from_bytes(&[0x79u8; 32])
                    .verifying_key()
                    .to_bytes(),
            ),
        ),
        ("mldsa65_pub", CborValue::Bytes(&genuine_mldsa65_pub(0x79))),
        (
            "lease_expires_at_us",
            CborValue::Uint(2_100_000_000_000_000),
        ),
    ]))?;
    let enroll_resp = rt.block_on(
        app.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_DEVICE_ENROLL)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(AUTHORIZATION, &auth_hdr1)
                .header(HEADER_TENANT_ID, &tid_hdr)
                .header(HEADER_DEVICE_ID, &did_hdr)
                .body(Body::from(enroll_body))?,
        ),
    )?;
    assert_eq!(enroll_resp.status(), StatusCode::OK);

    // Revoke sid1 -> 200 OK; subsequent use -> 401 SESSION_NOT_ACTIVE
    let rev_req = encode(&CborValue::Map(vec![(
        "schema",
        CborValue::Uint(WIRE_SCHEMA_V1),
    )]))?;
    let rev_resp = rt.block_on(
        app.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_SESSION_REVOKE)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(AUTHORIZATION, &auth_hdr1)
                .header(HEADER_TENANT_ID, &tid_hdr)
                .header(HEADER_DEVICE_ID, &did_hdr)
                .body(Body::from(rev_req.clone()))?,
        ),
    )?;
    assert_eq!(rev_resp.status(), StatusCode::OK);
    let rev_raw = rt.block_on(rev_resp.into_body().collect())?.to_bytes();
    let rev_val = decode_deterministic(&rev_raw)?;
    assert_eq!(
        map_bytes(decode_map(&rev_val), "session_id"),
        sid1.as_slice()
    );

    let rev_again = rt.block_on(
        app.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_SESSION_REVOKE)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(AUTHORIZATION, &auth_hdr1)
                .header(HEADER_TENANT_ID, &tid_hdr)
                .header(HEADER_DEVICE_ID, &did_hdr)
                .body(Body::from(rev_req))?,
        ),
    )?;
    assert_eq!(rev_again.status(), StatusCode::UNAUTHORIZED);

    // 2. Anti-enumeration on unknown/cashier/suspended/expired/revoked tuples
    let unknown_tid = [0xFE; UUID_LEN];
    for (t, d, a) in [
        (unknown_tid, owner_dev_id, owner_actor_id),
        (tid, owner_dev_id, cashier_actor_id),
        (tid, owner_dev_id, suspended_owner_id),
        (tid, expired_dev_id, owner_actor_id),
        (tid, revoked_dev_id, owner_actor_id),
    ] {
        let (sc, _) = post_challenge(t, d, a)?;
        assert_eq!(sc, StatusCode::OK);
    }
    let stored_ineligible: i64 = admin
        .query_one(
            "SELECT count(*) FROM atago.lane_b_challenges
         WHERE tenant_id <> encode($1::bytea, 'hex')::uuid
            OR actor_id <> encode($2::bytea, 'hex')::uuid
            OR device_id <> encode($3::bytea, 'hex')::uuid",
            &[&tb, &owner_actor_id.as_slice(), &owner_dev_id.as_slice()],
        )?
        .get(0);
    assert_eq!(stored_ineligible, 0);

    // 3. Expired valid challenge -> 401 LANE_B_AUTH_FAILED without lockout
    let (_, exp_ch_raw) = post_challenge(tid, owner_dev_id, owner_actor_id)?;
    let exp_ch_val = decode_deterministic(&exp_ch_raw)?;
    let exp_entries = decode_map(&exp_ch_val);
    let exp_cid: [u8; UUID_LEN] = map_bytes(exp_entries, "challenge_id").try_into().unwrap();
    let exp_ch: [u8; LANE_B_CHALLENGE_LEN] =
        map_bytes(exp_entries, "challenge").try_into().unwrap();
    admin.execute(
        "UPDATE atago.lane_b_challenges SET expires_at = now() - interval '1 second' WHERE challenge_id = encode($1::bytea, 'hex')::uuid",
        &[&exp_cid.as_slice()],
    )?;
    let (esd, esa) = sign_login_pair(
        &owner_dev_sk,
        &owner_actor_sk,
        &tid,
        &owner_dev_id,
        &owner_actor_id,
        &exp_cid,
        &exp_ch,
    );
    let (st_exp, _) = post_login(tid, owner_dev_id, owner_actor_id, exp_cid, esd, esa)?;
    assert_eq!(st_exp, StatusCode::UNAUTHORIZED);

    // 4. 5 bad Ed25519 attempts trigger lockout; pre-issued valid challenge is rejected while locked; expiry resets counter
    for idx in 0..5u8 {
        let (_, bad_raw) = post_challenge(tid, owner_dev_id, owner_actor_id)?;
        let bad_val = decode_deterministic(&bad_raw)?;
        let be = decode_map(&bad_val);
        let bcid: [u8; UUID_LEN] = map_bytes(be, "challenge_id").try_into().unwrap();
        let bch: [u8; LANE_B_CHALLENGE_LEN] = map_bytes(be, "challenge").try_into().unwrap();
        let (mut sd, mut sa) = sign_login_pair(
            &owner_dev_sk,
            &owner_actor_sk,
            &tid,
            &owner_dev_id,
            &owner_actor_id,
            &bcid,
            &bch,
        );
        if idx % 2 == 0 {
            sd[0] ^= 0xFF;
        } else {
            sa[0] ^= 0xFF;
        }
        let (fail_st, _) = post_login(tid, owner_dev_id, owner_actor_id, bcid, sd, sa)?;
        assert_eq!(fail_st, StatusCode::UNAUTHORIZED);
    }
    let failed_after_5: i32 = admin.query_one(
        "SELECT failed_attempts FROM atago.lane_b_actor_lockouts WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND actor_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &owner_actor_id.as_slice()],
    )?.get(0);
    assert_eq!(failed_after_5, 5);

    // While locked, /challenge returns 200 anti-oracle without storing; /login returns 401
    let (_, locked_raw) = post_challenge(tid, owner_dev_id, owner_actor_id)?;
    let lval = decode_deterministic(&locked_raw)?;
    let le = decode_map(&lval);
    let lcid: [u8; UUID_LEN] = map_bytes(le, "challenge_id").try_into().unwrap();
    let lch: [u8; LANE_B_CHALLENGE_LEN] = map_bytes(le, "challenge").try_into().unwrap();
    let (lsd, lsa) = sign_login_pair(
        &owner_dev_sk,
        &owner_actor_sk,
        &tid,
        &owner_dev_id,
        &owner_actor_id,
        &lcid,
        &lch,
    );
    let (st_locked, _) = post_login(tid, owner_dev_id, owner_actor_id, lcid, lsd, lsa)?;
    assert_eq!(st_locked, StatusCode::UNAUTHORIZED);

    // Expire lockout -> fail once -> counter resets to 1; then valid login clears lockout row
    admin.execute(
        "UPDATE atago.lane_b_actor_lockouts SET locked_until = now() - interval '1 second' WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND actor_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &owner_actor_id.as_slice()],
    )?;
    let (_, r_raw) = post_challenge(tid, owner_dev_id, owner_actor_id)?;
    let r_val = decode_deterministic(&r_raw)?;
    let re = decode_map(&r_val);
    let rcid: [u8; UUID_LEN] = map_bytes(re, "challenge_id").try_into().unwrap();
    let rch: [u8; LANE_B_CHALLENGE_LEN] = map_bytes(re, "challenge").try_into().unwrap();
    let (mut rsd, rsa) = sign_login_pair(
        &owner_dev_sk,
        &owner_actor_sk,
        &tid,
        &owner_dev_id,
        &owner_actor_id,
        &rcid,
        &rch,
    );
    rsd[0] ^= 0xFF;
    assert_eq!(
        post_login(tid, owner_dev_id, owner_actor_id, rcid, rsd, rsa)?.0,
        StatusCode::UNAUTHORIZED
    );
    let reset_count: i32 = admin.query_one(
        "SELECT failed_attempts FROM atago.lane_b_actor_lockouts WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND actor_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &owner_actor_id.as_slice()],
    )?.get(0);
    assert_eq!(reset_count, 1);

    // 5. Flood cap (16 active challenges) -> 17th returns 200 OK without storing; successful login clears lockout
    admin.execute(
        "DELETE FROM atago.lane_b_challenges WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
        &[&tb],
    )?;
    let mut first_cid = [0u8; UUID_LEN];
    let mut first_ch = [0u8; LANE_B_CHALLENGE_LEN];
    for n in 0..18u8 {
        let (fst, fraw) = post_challenge(tid, owner_dev_id, owner_actor_id)?;
        assert_eq!(fst, StatusCode::OK);
        if n == 0 {
            let fv = decode_deterministic(&fraw)?;
            let fe = decode_map(&fv);
            first_cid = map_bytes(fe, "challenge_id").try_into().unwrap();
            first_ch = map_bytes(fe, "challenge").try_into().unwrap();
        }
    }
    let active_ch_cnt: i64 = admin.query_one(
        "SELECT count(*) FROM atago.lane_b_challenges WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND consumed_at IS NULL AND expires_at > now()",
        &[&tb],
    )?.get(0);
    assert_eq!(active_ch_cnt, 16);

    // 6. Login succeeds with first challenge, then tenant freeze kills both existing Jalur B session & new login while Jalur A API keeps working
    let (vsd, vsa) = sign_login_pair(
        &owner_dev_sk,
        &owner_actor_sk,
        &tid,
        &owner_dev_id,
        &owner_actor_id,
        &first_cid,
        &first_ch,
    );
    let (vst, vraw) = post_login(tid, owner_dev_id, owner_actor_id, first_cid, vsd, vsa)?;
    assert_eq!(vst, StatusCode::OK);
    let v_val = decode_deterministic(&vraw)?;
    let sid_live: [u8; UUID_LEN] = map_bytes(decode_map(&v_val), "session_id")
        .try_into()
        .unwrap();

    let lock_row = admin.query_one(
        "SELECT failed_attempts, locked_until IS NOT NULL FROM atago.lane_b_actor_lockouts WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND actor_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &owner_actor_id.as_slice()],
    )?;
    assert_eq!(lock_row.get::<_, i32>(0), 0);
    assert!(!lock_row.get::<_, bool>(1));

    // Seed an API session for the same tenant & device before freezing tenant Jalur B
    let sid_api = id(0x5E, tag, 9, 1);
    admin.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at)
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'API', now() + interval '1 hour')",
        &[&sid_api.as_slice(), &tb, &owner_dev_id.as_slice(), &owner_actor_id.as_slice()],
    )?;
    admin.execute(
        "UPDATE atago.tenants SET lane_b_frozen_at = now() WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
        &[&tb],
    )?;

    // Existing Jalur B session rejected (401 SESSION_NOT_ACTIVE)
    let (_, ch_f_raw) = post_challenge(tid, owner_dev_id, owner_actor_id)?;
    let ch_f_val = decode_deterministic(&ch_f_raw)?;
    let ch_fe = decode_map(&ch_f_val);
    let fcid: [u8; UUID_LEN] = map_bytes(ch_fe, "challenge_id").try_into().unwrap();
    let fch: [u8; LANE_B_CHALLENGE_LEN] = map_bytes(ch_fe, "challenge").try_into().unwrap();
    let (fsd, fsa) = sign_login_pair(
        &owner_dev_sk,
        &owner_actor_sk,
        &tid,
        &owner_dev_id,
        &owner_actor_id,
        &fcid,
        &fch,
    );
    assert_eq!(
        post_login(tid, owner_dev_id, owner_actor_id, fcid, fsd, fsa)?.0,
        StatusCode::UNAUTHORIZED
    );

    let frozen_rev = rt.block_on(
        app.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_SESSION_REVOKE)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(AUTHORIZATION, format!("Bearer {}", hex_bytes(&sid_live)))
                .header(HEADER_TENANT_ID, &tid_hdr)
                .header(HEADER_DEVICE_ID, &did_hdr)
                .body(Body::from(encode(&CborValue::Map(vec![(
                    "schema",
                    CborValue::Uint(WIRE_SCHEMA_V1),
                )]))?))?,
        ),
    )?;
    assert_eq!(frozen_rev.status(), StatusCode::UNAUTHORIZED);

    // Jalur A API session keeps working while Jalur B is frozen
    let status_req = compress_zstd(
        &encode(&CborValue::Map(vec![
            ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
            ("event_ids", CborValue::Bytes(&[])),
        ]))?,
        DEFAULT_ZSTD_LEVEL,
    )?;
    let api_ok = rt.block_on(
        app.oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_SYNC_STATUS)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(CONTENT_ENCODING, CONTENT_ENCODING_ZSTD)
                .header(AUTHORIZATION, format!("Bearer {}", hex_bytes(&sid_api)))
                .header(HEADER_TENANT_ID, &tid_hdr)
                .header(HEADER_DEVICE_ID, &did_hdr)
                .body(Body::from(status_req))?,
        ),
    )?;
    assert_eq!(api_ok.status(), StatusCode::OK);
    Ok(())
}
