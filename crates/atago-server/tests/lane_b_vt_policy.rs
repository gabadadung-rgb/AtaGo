//! Unit, HTTP router, and live PostgreSQL E2E tests for Phase 9B-1 VT policy & WebAuthn (ADR-0128).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Arc, Mutex};

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{ED25519_PUBKEY_LEN, UUID_LEN};
use atago_core::ids::DeviceId;
use atago_core::signer::SoftwareMldsa65DeviceSigner;
use atago_server::api_error::ServerError;
use atago_server::http_transport::{
    build_jalur_a_router, ApiDbConnector, ServerAppState, CONTENT_ENCODING_ZSTD, HEADER_DEVICE_ID,
    HEADER_TENANT_ID, MEDIA_TYPE_CBOR, ROUTE_LANE_B_VT_CHALLENGE, ROUTE_LANE_B_VT_DEVICE_ENROLL,
    ROUTE_LANE_B_VT_POLICY, ROUTE_LANE_B_WEBAUTHN_REGISTER, ROUTE_LANE_B_WEBAUTHN_REVOKE,
};
use atago_server::lane_b_protocol::LANE_B_CHALLENGE_LEN;
use atago_server::lane_b_session::{AuthDbConnector, LaneBSession, VerifiedLaneBTx};
use atago_server::lane_b_vt_policy::{
    decode_enroll_vt_device_request, decode_register_webauthn_request,
    decode_revoke_webauthn_request, decode_set_vt_policy_request, decode_vt_challenge_request,
    encode_enroll_vt_device_reply, encode_register_webauthn_reply, encode_revoke_webauthn_reply,
    encode_set_vt_policy_reply, encode_vt_challenge_reply, EnrollVirtualTerminalReply,
    RegisterWebAuthnReply, RevokeWebAuthnReply, SetTenantVtPolicyReply, VtChallengeReply,
};
use atago_server::lane_b_wire::MAX_LANE_B_BODY_BYTES;
use atago_server::owner_keys::OwnerPubResolver;
use atago_server::session::{ApiSession, VerifiedApiTx};
use atago_server::tls_server::{
    DbSslMode, PostgresApiConnector, PostgresAuthConnector, ServerDbConfig,
};
use atago_server::webauthn::CoseAlg;
use atago_server::wire_cbor::WIRE_SCHEMA_V1;
use axum::body::Body;
use axum::http::header::{
    AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, STRICT_TRANSPORT_SECURITY,
};
use axum::http::{Request, StatusCode};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use openssl::bn::BigNumContext;
use openssl::ec::{EcGroup, EcKey, PointConversionForm};
use openssl::nid::Nid;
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

fn generate_cose_es256_pubkey() -> Vec<u8> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ec = EcKey::generate(&group).unwrap();
    let mut ctx = BigNumContext::new().unwrap();
    let uncompressed = ec
        .public_key()
        .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)
        .unwrap();
    let mut out = Vec::with_capacity(77);
    out.push(0xa5);
    out.extend_from_slice(&[0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
    out.extend_from_slice(&uncompressed[1..33]);
    out.extend_from_slice(&[0x22, 0x58, 0x20]);
    out.extend_from_slice(&uncompressed[33..65]);
    out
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

#[test]
fn vt_policy_and_webauthn_cbor_codecs_validate_bounds() -> TestResult {
    // Policy request/reply
    let pol_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("enabled", CborValue::Uint(1)),
    ]))?;
    assert!(decode_set_vt_policy_request(&pol_req)?.enabled);
    let bad_pol = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("enabled", CborValue::Uint(2)),
    ]))?;
    assert_eq!(
        decode_set_vt_policy_request(&bad_pol),
        Err(ServerError::MalformedWirePayload)
    );

    let tid = id(0x10, 0x05, 0, 1);
    let did = id(0x20, 0x05, 0, 2);
    let aid = id(0x30, 0x05, 0, 3);
    let cid = id(0x40, 0x05, 0, 4);

    let pol_reply = encode_set_vt_policy_reply(&SetTenantVtPolicyReply {
        tenant_id: tid,
        vault_tier_policy: "STANDARD".to_owned(),
        web_virtual_terminal_enabled: true,
        server_now_micros: 1_760_000_000_000_000,
    })?;
    let pol_dec = decode_deterministic(&pol_reply)?;
    let pol_entries = decode_map(&pol_dec);
    assert_eq!(map_text(pol_entries, "vault_tier_policy"), "STANDARD");
    assert_eq!(map_u64(pol_entries, "web_virtual_terminal_enabled"), 1);

    // VT device enroll request/reply + degenerate ML-DSA rejection
    let vt_sk = SigningKey::from_bytes(&[0x21; 32]);
    let vt_ed = vt_sk.verifying_key().to_bytes();
    let vt_mldsa = genuine_mldsa65_pub(0x21);
    let enroll_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("device_id", CborValue::Bytes(&did)),
        ("ed25519_pub", CborValue::Bytes(&vt_ed)),
        ("mldsa65_pub", CborValue::Bytes(&vt_mldsa)),
        (
            "lease_expires_at_us",
            CborValue::Uint(1_800_000_000_000_000),
        ),
    ]))?;
    let dec_enroll = decode_enroll_vt_device_request(&enroll_req)?;
    assert_eq!(dec_enroll.device_id, did);
    assert_eq!(dec_enroll.ed25519_pub, vt_ed);

    let mut bad_mldsa = vt_ed.to_vec();
    bad_mldsa.extend_from_slice(&[0u8; 1920]);
    let bad_enroll = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("device_id", CborValue::Bytes(&did)),
        ("ed25519_pub", CborValue::Bytes(&vt_ed)),
        ("mldsa65_pub", CborValue::Bytes(&bad_mldsa)),
        (
            "lease_expires_at_us",
            CborValue::Uint(1_800_000_000_000_000),
        ),
    ]))?;
    assert_eq!(
        decode_enroll_vt_device_request(&bad_enroll),
        Err(ServerError::InvalidEnrollmentPublicKey)
    );

    let enroll_rep = encode_enroll_vt_device_reply(&EnrollVirtualTerminalReply {
        tenant_id: tid,
        device_id: did,
        device_kind: "WEB_VIRTUAL_TERMINAL".to_owned(),
        status: "ACTIVE".to_owned(),
        lease_expires_at_us: 1_800_000_000_000_000,
        server_now_micros: 1_760_000_000_000_000,
    })?;
    let enroll_dec = decode_deterministic(&enroll_rep)?;
    assert_eq!(
        map_text(decode_map(&enroll_dec), "device_kind"),
        "WEB_VIRTUAL_TERMINAL"
    );

    // WebAuthn register/revoke
    let cose = generate_cose_es256_pubkey();
    let cred_id = vec![0x51; 24];
    let reg_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("actor_id", CborValue::Bytes(&aid)),
        ("credential_id", CborValue::Bytes(&cred_id)),
        ("rp_id", CborValue::Text("pos.atago.example")),
        ("cose_pubkey", CborValue::Bytes(&cose)),
    ]))?;
    let dec_reg = decode_register_webauthn_request(&reg_req)?;
    assert_eq!(dec_reg.alg, CoseAlg::Es256);

    let reg_rep = encode_register_webauthn_reply(&RegisterWebAuthnReply {
        tenant_id: tid,
        actor_id: aid,
        credential_id: cred_id.clone(),
        rp_id: "pos.atago.example".to_owned(),
        alg: CoseAlg::Es256,
        created_at_us: 1_760_000_000_000_000,
        server_now_micros: 1_760_000_000_000_000,
    })?;
    let reg_dec = decode_deterministic(&reg_rep)?;
    assert_eq!(map_u64(decode_map(&reg_dec), "cose_alg"), 7);

    let rev_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("credential_id", CborValue::Bytes(&cred_id)),
    ]))?;
    assert_eq!(
        decode_revoke_webauthn_request(&rev_req)?.credential_id,
        cred_id
    );
    let rev_rep = encode_revoke_webauthn_reply(&RevokeWebAuthnReply {
        tenant_id: tid,
        credential_id: cred_id,
        revoked_at_us: 1_760_000_001_000_000,
        server_now_micros: 1_760_000_001_000_000,
    })?;
    let rev_dec = decode_deterministic(&rev_rep)?;
    assert_eq!(
        map_u64(decode_map(&rev_dec), "revoked_at_us"),
        1_760_000_001_000_000
    );

    // VT FIDO2 challenge
    let ch_req = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("tenant_id", CborValue::Bytes(&tid)),
        ("device_id", CborValue::Bytes(&did)),
        ("actor_id", CborValue::Bytes(&aid)),
    ]))?;
    let dec_ch = decode_vt_challenge_request(&ch_req)?;
    assert_eq!(dec_ch.device_id, did);

    let ch_bytes = [0x9A; LANE_B_CHALLENGE_LEN];
    let ch_rep = encode_vt_challenge_reply(&VtChallengeReply {
        tenant_id: tid,
        device_id: did,
        actor_id: aid,
        challenge_id: cid,
        challenge: ch_bytes,
        expires_at_us: 1_760_000_060_000_000,
        server_now_micros: 1_760_000_000_000_000,
    })?;
    let ch_dec = decode_deterministic(&ch_rep)?;
    assert_eq!(
        map_bytes(decode_map(&ch_dec), "challenge"),
        ch_bytes.as_slice()
    );
    Ok(())
}

#[tokio::test]
async fn router_enforces_tls_headers_bounds_and_cose_on_vt_routes() {
    let auth = Arc::new(StubAuth {
        calls: Mutex::new(0),
    });

    // 1. Plaintext HTTP fails closed on all 5 Phase 9B-1 routes
    let insecure_app = build_jalur_a_router(
        ServerAppState::new(Arc::new(StubApi))
            .with_auth_connector(Arc::clone(&auth) as Arc<dyn AuthDbConnector>),
    );
    for uri in [
        ROUTE_LANE_B_VT_POLICY,
        ROUTE_LANE_B_VT_DEVICE_ENROLL,
        ROUTE_LANE_B_WEBAUTHN_REGISTER,
        ROUTE_LANE_B_WEBAUTHN_REVOKE,
        ROUTE_LANE_B_VT_CHALLENGE,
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

    // 2. TLS without auth_connector returns 503
    let no_auth_app =
        build_jalur_a_router(ServerAppState::new(Arc::new(StubApi)).with_tls_enabled(true));
    let no_auth_resp = no_auth_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_VT_CHALLENGE)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .body(Body::from(vec![0xa1, 0x01, 0x01]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_auth_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    // 3. TLS + auth_connector enforces no zstd, max body, auth headers, and COSE validity before DB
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
                .uri(ROUTE_LANE_B_VT_CHALLENGE)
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
                .uri(ROUTE_LANE_B_VT_CHALLENGE)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .body(Body::from(vec![0u8; MAX_LANE_B_BODY_BYTES + 1]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(big_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let tid = id(0x10, 0x06, 0, 1);
    let did = id(0x20, 0x06, 0, 2);
    let sid = id(0x50, 0x06, 0, 9);
    let aid = id(0x30, 0x06, 0, 3);

    // Missing auth headers on authenticated VT policy route
    let no_hdr_resp = tls_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_VT_POLICY)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .body(Body::from(vec![0xa1, 0x01, 0x01]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_hdr_resp.status(), StatusCode::BAD_REQUEST);

    // Invalid COSE pubkey fails at 422 before hitting DB
    let bad_cose_body = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("actor_id", CborValue::Bytes(&aid)),
        ("credential_id", CborValue::Bytes(&[0x33; 24])),
        ("rp_id", CborValue::Text("pos.atago.example")),
        ("cose_pubkey", CborValue::Bytes(&[0x00; 24])),
    ]))
    .unwrap();
    let bad_cose_resp = tls_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_LANE_B_WEBAUTHN_REGISTER)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(AUTHORIZATION, format!("Bearer {}", hex_bytes(&sid)))
                .header(HEADER_TENANT_ID, hex_bytes(&tid))
                .header(HEADER_DEVICE_ID, hex_bytes(&did))
                .body(Body::from(bad_cose_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_cose_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(*auth.calls.lock().unwrap(), 0);
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_lane_b.sh"]
fn live_postgres_vt_policy_enrollment_webauthn_and_challenge() -> TestResult {
    let mut admin = connect_superuser()?;

    let std_tid = id(0x10, 0xC4, 0, 1);
    let std_dev_id = id(0x20, 0xC4, 0, 1);
    let vt_dev_id = id(0x20, 0xC4, 0, 2);
    let std_act_id = id(0x30, 0xC4, 0, 1);
    let std_sess_id = id(0x50, 0xC4, 0, 1);

    let hv_tid = id(0x10, 0xC5, 0, 1);
    let hv_dev_id = id(0x20, 0xC5, 0, 1);
    let hv_vt_dev_id = id(0x20, 0xC5, 0, 2);
    let hv_act_id = id(0x30, 0xC5, 0, 1);
    let hv_sess_id = id(0x50, 0xC5, 0, 1);

    let owner_sk = SigningKey::from_bytes(&[0x61; 32]);
    let owner_pub = owner_sk.verifying_key().to_bytes();

    for (tid, tier, dev_id, act_id, sess_id, seed) in [
        (
            std_tid,
            "STANDARD",
            std_dev_id,
            std_act_id,
            std_sess_id,
            0x62_u8,
        ),
        (
            hv_tid,
            "HIGH_VALUE",
            hv_dev_id,
            hv_act_id,
            hv_sess_id,
            0x63_u8,
        ),
    ] {
        let tb: &[u8] = &tid;
        let db: &[u8] = &dev_id;
        let ab: &[u8] = &act_id;
        let sb: &[u8] = &sess_id;
        let dev_ed = SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes();
        let dev_mldsa = genuine_mldsa65_pub(seed);
        let act_ed = SigningKey::from_bytes(&[seed + 10; 32])
            .verifying_key()
            .to_bytes();
        let eb: &[u8] = &dev_ed;
        let mb: &[u8] = &dev_mldsa;
        let aeb: &[u8] = &act_ed;

        admin.execute(
            "INSERT INTO atago.tenants (tenant_id, name, vault_tier_policy)
             VALUES (encode($1::bytea, 'hex')::uuid, $2, $3)
             ON CONFLICT (tenant_id) DO NOTHING",
            &[&tb, &format!("vt-test-{tier}"), &tier],
        )?;
        admin.execute(
            "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, status, lease_expires_at)
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, 'ACTIVE', now() + interval '30 days')
             ON CONFLICT (tenant_id, device_id) DO NOTHING",
            &[&tb, &db, &eb, &mb],
        )?;
        admin.execute(
            "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status, role_name)
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', 'OWNER')
             ON CONFLICT (tenant_id, actor_id) DO NOTHING",
            &[&tb, &ab, &aeb],
        )?;
        admin.execute(
            "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at)
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'OWNER', now() + interval '15 minutes')
             ON CONFLICT (session_id) DO NOTHING",
            &[&sb, &tb, &db, &ab],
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
            .with_owner_keys(Arc::new(FixedOwnerMap(std_tid, owner_pub))),
    );
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let post_owner = |uri: &str,
                      tid: [u8; UUID_LEN],
                      did: [u8; UUID_LEN],
                      sid: [u8; UUID_LEN],
                      body: Vec<u8>|
     -> Result<(StatusCode, Vec<u8>), Box<dyn std::error::Error>> {
        let resp = rt.block_on(
            app.clone().oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                    .header(AUTHORIZATION, format!("Bearer {}", hex_bytes(&sid)))
                    .header(HEADER_TENANT_ID, hex_bytes(&tid))
                    .header(HEADER_DEVICE_ID, hex_bytes(&did))
                    .body(Body::from(body))?,
            ),
        )?;
        assert!(resp.headers().contains_key(STRICT_TRANSPORT_SECURITY));
        let status = resp.status();
        let bytes = rt.block_on(resp.into_body().collect())?.to_bytes().to_vec();
        Ok((status, bytes))
    };

    let post_challenge = |tid: [u8; UUID_LEN],
                          did: [u8; UUID_LEN],
                          aid: [u8; UUID_LEN]|
     -> Result<(StatusCode, Vec<u8>), Box<dyn std::error::Error>> {
        let body = encode(&CborValue::Map(vec![
            ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
            ("tenant_id", CborValue::Bytes(&tid)),
            ("device_id", CborValue::Bytes(&did)),
            ("actor_id", CborValue::Bytes(&aid)),
        ]))?;
        let resp = rt.block_on(
            app.clone().oneshot(
                Request::builder()
                    .method("POST")
                    .uri(ROUTE_LANE_B_VT_CHALLENGE)
                    .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                    .body(Body::from(body))?,
            ),
        )?;
        assert!(resp.headers().contains_key(STRICT_TRANSPORT_SECURITY));
        let status = resp.status();
        let bytes = rt.block_on(resp.into_body().collect())?.to_bytes().to_vec();
        Ok((status, bytes))
    };

    // 1. HIGH_VALUE tenant cannot enable VT or enroll VT device
    let enable_body = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("enabled", CborValue::Uint(1)),
    ]))?;
    let (st, raw) = post_owner(
        ROUTE_LANE_B_VT_POLICY,
        hv_tid,
        hv_dev_id,
        hv_sess_id,
        enable_body.clone(),
    )?;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(
        map_text(decode_map(&decode_deterministic(&raw)?), "error_code"),
        "WEB_VIRTUAL_TERMINAL_DISABLED"
    );

    let vt_ed = SigningKey::from_bytes(&[0x77; 32])
        .verifying_key()
        .to_bytes();
    let vt_mldsa = genuine_mldsa65_pub(0x77);
    let vt_enroll_body = |did: &[u8; UUID_LEN]| {
        encode(&CborValue::Map(vec![
            ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
            ("device_id", CborValue::Bytes(did)),
            ("ed25519_pub", CborValue::Bytes(&vt_ed)),
            ("mldsa65_pub", CborValue::Bytes(&vt_mldsa)),
            (
                "lease_expires_at_us",
                CborValue::Uint(2_000_000_000_000_000),
            ),
        ]))
    };

    let (st, _) = post_owner(
        ROUTE_LANE_B_VT_DEVICE_ENROLL,
        hv_tid,
        hv_dev_id,
        hv_sess_id,
        vt_enroll_body(&hv_vt_dev_id)?,
    )?;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 2. STANDARD tenant cannot enroll VT before enabling the policy flag
    let (st, _) = post_owner(
        ROUTE_LANE_B_VT_DEVICE_ENROLL,
        std_tid,
        std_dev_id,
        std_sess_id,
        vt_enroll_body(&vt_dev_id)?,
    )?;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. STANDARD tenant enables VT, enrolls WEB_VIRTUAL_TERMINAL, registers ES256 WebAuthn passkey
    let (st, raw) = post_owner(
        ROUTE_LANE_B_VT_POLICY,
        std_tid,
        std_dev_id,
        std_sess_id,
        enable_body,
    )?;
    assert_eq!(st, StatusCode::OK);
    let pol_val = decode_deterministic(&raw)?;
    assert_eq!(
        map_u64(decode_map(&pol_val), "web_virtual_terminal_enabled"),
        1
    );

    let (st, raw) = post_owner(
        ROUTE_LANE_B_VT_DEVICE_ENROLL,
        std_tid,
        std_dev_id,
        std_sess_id,
        vt_enroll_body(&vt_dev_id)?,
    )?;
    assert_eq!(st, StatusCode::OK);
    let enr_val = decode_deterministic(&raw)?;
    assert_eq!(
        map_text(decode_map(&enr_val), "device_kind"),
        "WEB_VIRTUAL_TERMINAL"
    );

    let cred_id = vec![0x88; 32];
    let cose_pk = generate_cose_es256_pubkey();
    let reg_body = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("actor_id", CborValue::Bytes(&std_act_id)),
        ("credential_id", CborValue::Bytes(&cred_id)),
        ("rp_id", CborValue::Text("pos.atago.example")),
        ("cose_pubkey", CborValue::Bytes(&cose_pk)),
    ]))?;
    let (st, raw) = post_owner(
        ROUTE_LANE_B_WEBAUTHN_REGISTER,
        std_tid,
        std_dev_id,
        std_sess_id,
        reg_body,
    )?;
    assert_eq!(st, StatusCode::OK);
    let reg_val = decode_deterministic(&raw)?;
    assert_eq!(map_u64(decode_map(&reg_val), "cose_alg"), 7);

    // 4. Eligible VT challenge stores a DB row; OFFLINE_VAULT device gets synthetic reply without DB insert
    let (st, raw) = post_challenge(std_tid, vt_dev_id, std_act_id)?;
    assert_eq!(st, StatusCode::OK);
    let ch_val = decode_deterministic(&raw)?;
    let ch_id = map_bytes(decode_map(&ch_val), "challenge_id");
    let ch_id_slice: &[u8] = &ch_id;
    let stored_vt: i64 = admin.query_one(
        "SELECT count(*) FROM atago.lane_b_challenges WHERE challenge_id = encode($1::bytea, 'hex')::uuid",
        &[&ch_id_slice],
    )?.get(0);
    assert_eq!(stored_vt, 1);

    let (st, raw) = post_challenge(std_tid, std_dev_id, std_act_id)?;
    assert_eq!(st, StatusCode::OK);
    let ch_off_val = decode_deterministic(&raw)?;
    let ch_off_id = map_bytes(decode_map(&ch_off_val), "challenge_id");
    let ch_off_slice: &[u8] = &ch_off_id;
    let stored_off: i64 = admin.query_one(
        "SELECT count(*) FROM atago.lane_b_challenges WHERE challenge_id = encode($1::bytea, 'hex')::uuid",
        &[&ch_off_slice],
    )?.get(0);
    assert_eq!(stored_off, 0);

    // 5. Revoking WebAuthn credential stops subsequent VT challenge persistence; disabling policy works cleanly
    let rev_body = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("credential_id", CborValue::Bytes(&cred_id)),
    ]))?;
    let (st, _) = post_owner(
        ROUTE_LANE_B_WEBAUTHN_REVOKE,
        std_tid,
        std_dev_id,
        std_sess_id,
        rev_body,
    )?;
    assert_eq!(st, StatusCode::OK);

    let (st, raw) = post_challenge(std_tid, vt_dev_id, std_act_id)?;
    assert_eq!(st, StatusCode::OK);
    let ch_after_rev = map_bytes(decode_map(&decode_deterministic(&raw)?), "challenge_id");
    let ch_after_slice: &[u8] = &ch_after_rev;
    let stored_after_rev: i64 = admin.query_one(
        "SELECT count(*) FROM atago.lane_b_challenges WHERE challenge_id = encode($1::bytea, 'hex')::uuid",
        &[&ch_after_slice],
    )?.get(0);
    assert_eq!(stored_after_rev, 0);

    let disable_body = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("enabled", CborValue::Uint(0)),
    ]))?;
    let (st, raw) = post_owner(
        ROUTE_LANE_B_VT_POLICY,
        std_tid,
        std_dev_id,
        std_sess_id,
        disable_body,
    )?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        map_u64(
            decode_map(&decode_deterministic(&raw)?),
            "web_virtual_terminal_enabled"
        ),
        0
    );
    Ok(())
}
