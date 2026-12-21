//! Real PG18 E2E tests for `H5-zeta` (`POST /v1/pii/sync`, `POST /v1/b/pii/erase`, migration `0056`).
//!
//! Requires `ATAGO_TEST_DATABASE_URL` pointing to a PG18 database where `db/bootstrap_roles.sql`
//! and `db/migrations/0001..0056*.sql` have been applied.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::float_arithmetic
)]

use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, ED25519_PUBKEY_LEN, ED25519_SIG_LEN,
    KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA, KEY_TENANT_ID,
    PII_ERASE_ACTION, PII_UPSERT_ACTION, UUID_LEN,
};
use atago_core::pii_envelope::{
    encode_envelope, envelope_preimage, frame_envelope, verify_tombstone, PiiActor, PiiBody,
    PiiCert, PiiChannel, PiiDevice, PiiEnvelope, PiiServerKey, PiiTrust, ServerKeyState,
    PII_BUCKET_SIZES,
};
use atago_server::api_error::ServerError;
use atago_server::http_transport::{
    build_jalur_a_router, ApiDbConnector, ServerAppState, ROUTE_LANE_B_PII_ERASE, ROUTE_PII_SYNC,
};
use atago_server::lane_b_session::{
    begin_lane_b_tx, AuthDbConnector, LaneBSession, VerifiedLaneBTx,
};
use atago_server::owner_keys::OwnerPubResolver;
use atago_server::pii_tombstone_signer::PiiTombstoneSigner;
use atago_server::session::{begin_api_tx, ApiSession, VerifiedApiTx};
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt;
use postgres::{Client, NoTls};
use tower::ServiceExt;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PII_NAME: &str = "Warung Contoh";
const PII_PHONE: &str = "0800-0000-0000";
const DAY_US: i64 = 24 * 60 * 60 * 1_000_000;

fn db_url() -> Result<String, Box<dyn std::error::Error>> {
    Ok(std::env::var("ATAGO_TEST_DATABASE_URL")?)
}

fn connect_role(role: &str) -> Result<Client, Box<dyn std::error::Error>> {
    let mut client = Client::connect(&db_url()?, NoTls)?;
    if !role.is_empty() {
        client.batch_execute(&format!("SET ROLE {role}"))?;
    }
    Ok(client)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn uuid_str(b: [u8; UUID_LEN]) -> String {
    let h = hex_lower(&b);
    let mut out = String::with_capacity(36);
    for (i, ch) in h.chars().enumerate() {
        if i == 8 || i == 12 || i == 16 || i == 20 {
            out.push('-');
        }
        out.push(ch);
    }
    out
}

fn id(tag: u8, n: u8) -> [u8; UUID_LEN] {
    let mut b = [tag; UUID_LEN];
    b[15] = n;
    b
}

fn now_us() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(0))
}

struct TestApiConnector {
    url: String,
}

impl ApiDbConnector for TestApiConnector {
    fn run_in_session<F, T>(&self, session: &ApiSession, op: F) -> Result<T, ServerError>
    where
        F: FnOnce(&mut VerifiedApiTx<'_>) -> Result<T, ServerError> + Send,
        T: Send,
    {
        let url = self.url.clone();
        let session = *session;
        std::thread::scope(|s| {
            s.spawn(move || {
                let mut client =
                    Client::connect(&url, NoTls).map_err(|_| ServerError::DatabaseUnavailable)?;
                client
                    .batch_execute("SET ROLE atago_api_user")
                    .map_err(|_| ServerError::DatabasePermissionDenied)?;
                let mut vtx = begin_api_tx(&mut client, &session)?;
                let out = op(&mut vtx)?;
                vtx.commit()?;
                Ok(out)
            })
            .join()
            .map_err(|_| ServerError::InternalServerError)?
        })
    }
}

struct TestAuthConnector {
    url: String,
}

impl AuthDbConnector for TestAuthConnector {
    fn run_in_lane_b_session_dyn(
        &self,
        session: &LaneBSession,
        op: &mut (dyn for<'a, 'b> FnMut(&'a mut VerifiedLaneBTx<'b>) -> Result<(), ServerError>
                  + Send),
    ) -> Result<(), ServerError> {
        let url = self.url.clone();
        let session = *session;
        std::thread::scope(|s| {
            s.spawn(move || {
                let mut client =
                    Client::connect(&url, NoTls).map_err(|_| ServerError::DatabaseUnavailable)?;
                client
                    .batch_execute("SET ROLE atago_auth_user")
                    .map_err(|_| ServerError::DatabasePermissionDenied)?;
                let mut vtx = begin_lane_b_tx(&mut client, &session)?;
                op(&mut vtx)?;
                vtx.commit()?;
                Ok(())
            })
            .join()
            .map_err(|_| ServerError::InternalServerError)?
        })
    }

    fn run_lane_b_auth_tx_dyn(
        &self,
        _op: &mut (dyn for<'a, 'b> FnMut(&'a mut postgres::Transaction<'b>) -> Result<(), ServerError>
                  + Send),
    ) -> Result<(), ServerError> {
        Err(ServerError::InternalServerError)
    }
}

struct StaticOwnerKeys {
    tenant_id: [u8; UUID_LEN],
    owner_pub: [u8; ED25519_PUBKEY_LEN],
}

impl OwnerPubResolver for StaticOwnerKeys {
    fn owner_pub(
        &self,
        tenant_id: &[u8; UUID_LEN],
    ) -> Result<Option<[u8; ED25519_PUBKEY_LEN]>, ServerError> {
        Ok((tenant_id == &self.tenant_id).then_some(self.owner_pub))
    }
}

struct TestTombstoneSigner {
    active_key_id: [u8; UUID_LEN],
    active_key: SigningKey,
    keys: Vec<PiiServerKey>,
}

impl TestTombstoneSigner {
    fn new(seed1: u8, seed2: u8) -> Self {
        let k1 = SigningKey::from_bytes(&[seed1; 32]);
        let k2 = SigningKey::from_bytes(&[seed2; 32]);
        let id1 = id(0x51, 1);
        let id2 = id(0x51, 2);
        Self {
            active_key_id: id1,
            active_key: k1.clone(),
            keys: vec![
                PiiServerKey {
                    key_id: id1,
                    ed25519_pub: k1.verifying_key().to_bytes(),
                    state: ServerKeyState::Active,
                },
                PiiServerKey {
                    key_id: id2,
                    ed25519_pub: k2.verifying_key().to_bytes(),
                    state: ServerKeyState::VerifyOnly,
                },
            ],
        }
    }

    fn rotated(&self) -> Vec<PiiServerKey> {
        self.keys
            .iter()
            .map(|k| PiiServerKey {
                state: ServerKeyState::VerifyOnly,
                ..*k
            })
            .collect()
    }
}

impl PiiTombstoneSigner for TestTombstoneSigner {
    fn active_key_id(&self) -> [u8; UUID_LEN] {
        self.active_key_id
    }

    fn public_keys(&self) -> &[PiiServerKey] {
        &self.keys
    }

    fn sign_tombstone(
        &self,
        preimage: &[u8],
    ) -> Result<([u8; UUID_LEN], [u8; ED25519_SIG_LEN]), ServerError> {
        let sig = self.active_key.sign(preimage).to_bytes();
        Ok((self.active_key_id, sig))
    }
}

struct Fixture {
    tenant_id: [u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
    owner_actor_id: [u8; UUID_LEN],
    cashier_actor_id: [u8; UUID_LEN],
    api_session_id: [u8; UUID_LEN],
    owner_session_id: [u8; UUID_LEN],
    cashier_session_id: [u8; UUID_LEN],
    dev_sk: SigningKey,
    owner_sk: SigningKey,
    cashier_sk: SigningKey,
    cert_cbor: Vec<u8>,
    cert_sig: [u8; ED25519_SIG_LEN],
}

fn sign_cert(
    tenant_id: [u8; UUID_LEN],
    actor_id: [u8; UUID_LEN],
    owner_sk: &SigningKey,
    actions: Vec<&str>,
    now: i64,
) -> Result<(Vec<u8>, [u8; ED25519_SIG_LEN]), Box<dyn std::error::Error>> {
    let nb = u64::try_from(now - DAY_US)?;
    let na = u64::try_from(now + 30 * DAY_US)?;
    let cbor = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&tenant_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(&actor_id)),
        (KEY_ACTIONS, CborValue::TextList(actions)),
        (KEY_NOT_BEFORE, CborValue::Uint(nb)),
        (KEY_NOT_AFTER, CborValue::Uint(na)),
    ]))?;
    let mut preimage = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cbor.len());
    preimage.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    preimage.extend_from_slice(&cbor);
    Ok((cbor, owner_sk.sign(&preimage).to_bytes()))
}

fn seed_fixture(tag: u8) -> Result<Fixture, Box<dyn std::error::Error>> {
    let tenant_id = id(tag, 1);
    let device_id = id(tag, 2);
    let owner_actor_id = id(tag, 3);
    let cashier_actor_id = id(tag, 4);
    let api_session_id = id(tag, 5);
    let owner_session_id = id(tag, 6);
    let cashier_session_id = id(tag, 7);
    let cert_owner_id = id(tag, 8);
    let cert_cashier_id = id(tag, 9);
    let dev_sk = SigningKey::from_bytes(&[tag.wrapping_add(1); 32]);
    let owner_sk = SigningKey::from_bytes(&[tag.wrapping_add(2); 32]);
    let cashier_sk = SigningKey::from_bytes(&[tag.wrapping_add(3); 32]);
    let now = now_us();
    let (cert_cbor, cert_sig) = sign_cert(
        tenant_id,
        owner_actor_id,
        &owner_sk,
        vec![PII_UPSERT_ACTION, PII_ERASE_ACTION],
        now,
    )?;
    let (c_cert, c_sig) = sign_cert(
        tenant_id,
        cashier_actor_id,
        &owner_sk,
        vec![PII_UPSERT_ACTION],
        now,
    )?;
    let mut c = connect_role("")?;
    c.execute(
        "INSERT INTO atago.tenants (tenant_id, name) VALUES ($1::text::uuid, 'Tenant Test') ON CONFLICT DO NOTHING",
        &[&uuid_str(tenant_id)],
    )?;
    c.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, status, last_seen_at, lease_expires_at) \
         VALUES ($1::text::uuid, $2::text::uuid, $3, 'ACTIVE', now(), now() + interval '7 days') ON CONFLICT DO NOTHING",
        &[&uuid_str(tenant_id), &uuid_str(device_id), &dev_sk.verifying_key().to_bytes().as_slice()],
    )?;
    c.execute(
        "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, role_name, status) \
         VALUES ($1::text::uuid, $2::text::uuid, $3, 'OWNER', 'ACTIVE') ON CONFLICT DO NOTHING",
        &[
            &uuid_str(tenant_id),
            &uuid_str(owner_actor_id),
            &owner_sk.verifying_key().to_bytes().as_slice(),
        ],
    )?;
    c.execute(
        "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, role_name, status) \
         VALUES ($1::text::uuid, $2::text::uuid, $3, 'CASHIER', 'ACTIVE') ON CONFLICT DO NOTHING",
        &[
            &uuid_str(tenant_id),
            &uuid_str(cashier_actor_id),
            &cashier_sk.verifying_key().to_bytes().as_slice(),
        ],
    )?;
    c.execute(
        "INSERT INTO atago.capability_certs (tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5) ON CONFLICT DO NOTHING",
        &[&uuid_str(tenant_id), &uuid_str(cert_owner_id), &uuid_str(owner_actor_id), &cert_cbor.as_slice(), &cert_sig.as_slice()],
    )?;
    c.execute(
        "INSERT INTO atago.capability_certs (tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5) ON CONFLICT DO NOTHING",
        &[&uuid_str(tenant_id), &uuid_str(cert_cashier_id), &uuid_str(cashier_actor_id), &c_cert.as_slice(), &c_sig.as_slice()],
    )?;
    for (sid, aid, role) in [
        (api_session_id, owner_actor_id, "API"),
        (owner_session_id, owner_actor_id, "OWNER"),
        (cashier_session_id, cashier_actor_id, "CASHIER"),
    ] {
        c.execute(
            "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) \
             VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, now() + interval '1 day') ON CONFLICT DO NOTHING",
            &[&uuid_str(sid), &uuid_str(tenant_id), &uuid_str(device_id), &uuid_str(aid), &role],
        )?;
    }
    Ok(Fixture {
        tenant_id,
        device_id,
        owner_actor_id,
        cashier_actor_id,
        api_session_id,
        owner_session_id,
        cashier_session_id,
        dev_sk,
        owner_sk,
        cashier_sk,
        cert_cbor,
        cert_sig,
    })
}

fn build_frame(
    f: &Fixture,
    party_ref: [u8; UUID_LEN],
    actor_id: [u8; UUID_LEN],
    actor_sk: &SigningKey,
    nonce: u8,
    occurred_at: i64,
    body: PiiBody,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut env = PiiEnvelope {
        tenant_id: f.tenant_id,
        device_id: f.device_id,
        actor_id,
        party_ref,
        nonce_128: [nonce; 16],
        occurred_at,
        body,
        sig_device: [0u8; ED25519_SIG_LEN],
        sig_actor: [0u8; ED25519_SIG_LEN],
    };
    let preimage = envelope_preimage(&env).map_err(|c| c.as_str())?;
    env.sig_device = f.dev_sk.sign(&preimage).to_bytes();
    env.sig_actor = actor_sk.sign(&preimage).to_bytes();
    let encoded = encode_envelope(&env).map_err(|c| c.as_str())?;
    Ok(frame_envelope(&encoded).map_err(|c| c.as_str())?)
}

fn make_router(url: String, f: &Fixture, signer: Arc<TestTombstoneSigner>) -> axum::Router {
    let api = Arc::new(TestApiConnector { url: url.clone() });
    let auth: Arc<dyn AuthDbConnector> = Arc::new(TestAuthConnector { url });
    let owner_keys: Arc<dyn OwnerPubResolver> = Arc::new(StaticOwnerKeys {
        tenant_id: f.tenant_id,
        owner_pub: f.owner_sk.verifying_key().to_bytes(),
    });
    let state = ServerAppState::new(api)
        .with_auth_connector(auth)
        .with_owner_keys(owner_keys)
        .with_pii_tombstone_signer(signer)
        .with_tls_enabled(true);
    build_jalur_a_router(state)
}

async fn post_cbor(
    router: axum::Router,
    route: &str,
    session_id: [u8; UUID_LEN],
    tenant_id: [u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
    encoding: Option<&str>,
    body: Vec<u8>,
) -> Result<(StatusCode, Option<String>, Option<String>, Vec<u8>), Box<dyn std::error::Error>> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(route)
        .header(CONTENT_TYPE, "application/cbor")
        .header(AUTHORIZATION, format!("Bearer {}", hex_lower(&session_id)))
        .header("x-tenant-id", hex_lower(&tenant_id))
        .header("x-device-id", hex_lower(&device_id));
    if let Some(enc) = encoding {
        builder = builder.header(CONTENT_ENCODING, enc);
    }
    let req = builder.body(Body::from(body))?;
    let resp = router.oneshot(req).await?;
    let status = resp.status();
    let cc = resp
        .headers()
        .get(CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let ce = resp
        .headers()
        .get(CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes = resp.into_body().collect().await?.to_bytes().to_vec();
    Ok((status, cc, ce, bytes))
}

fn cbor_sync_body(
    frames: &[Vec<u8>],
    after_seq: u64,
    limit: u64,
    upload_only: bool,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let list: Vec<Vec<(&str, CborValue<'_>)>> = frames
        .iter()
        .map(|f| vec![("frame", CborValue::Bytes(f))])
        .collect();
    Ok(encode(&CborValue::Map(vec![
        ("upload_frames", CborValue::MapList(list)),
        ("after_seq", CborValue::Uint(after_seq)),
        ("limit", CborValue::Uint(limit)),
        ("upload_only", CborValue::Uint(u64::from(upload_only))),
    ]))?)
}

fn cbor_erase_body(
    frame: &[u8],
    confirm_offline: bool,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(encode(&CborValue::Map(vec![
        ("erase_envelope_frame", CborValue::Bytes(frame)),
        (
            "confirm_offline_devices",
            CborValue::Uint(u64::from(confirm_offline)),
        ),
    ]))?)
}

fn find<'a, 'b>(entries: &'b [(&str, CborValue<'a>)], key: &str) -> Option<&'b CborValue<'a>> {
    entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
}

#[test]
#[ignore = "requires temporary PostgreSQL 18 via ATAGO_TEST_DATABASE_URL"]
fn migration_0056_negative_privileges() -> TestResult {
    let mut api = connect_role("atago_api_user")?;
    let err = api.query(
        "SELECT * FROM atago.pii_lane_b_list_unsettled_payloads('00000000-0000-0000-0000-000000000001'::uuid)",
        &[],
    );
    assert!(
        err.is_err(),
        "atago_api_user must not execute lane B unsettled RPC"
    );

    let mut cashier = connect_role("atago_cashier_reader")?;
    for fn_name in [
        "pii_api_load_devices",
        "pii_api_load_actors",
        "pii_api_load_certs",
        "pii_lane_b_list_unsettled_payloads",
    ] {
        let res = cashier.query(
            &format!("SELECT * FROM atago.{fn_name}('00000000-0000-0000-0000-000000000001'::uuid)"),
            &[],
        );
        assert!(
            res.is_err(),
            "atago_cashier_reader must not execute {fn_name}"
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL 18 via ATAGO_TEST_DATABASE_URL"]
fn pii_sync_and_erase_full_e2e() -> TestResult {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let url = db_url()?;
    let f = seed_fixture(0x71)?;
    let signer = Arc::new(TestTombstoneSigner::new(91, 92));
    let router = make_router(url.clone(), &f, Arc::clone(&signer));
    let now = now_us();
    let party_a = id(0xA1, 1);
    let party_b = id(0xA2, 2);

    // 1. Reject compressed Content-Encoding with Cache-Control: no-store.
    let (st, cc, ce, _) = rt.block_on(post_cbor(
        router.clone(),
        ROUTE_PII_SYNC,
        f.api_session_id,
        f.tenant_id,
        f.device_id,
        Some("zstd"),
        cbor_sync_body(&[], 0, 10, false)?,
    ))?;
    assert_eq!(st, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(cc.as_deref(), Some("no-store"));
    assert!(ce.is_none());

    // 2. Upload batch: valid, replay, stale, erase-rejected, invalid-padding.
    let valid_v2 = build_frame(
        &f,
        party_a,
        f.cashier_actor_id,
        &f.cashier_sk,
        1,
        now - 1_000,
        PiiBody::Upsert {
            display_name: PII_NAME.to_owned(),
            contact_phone: Some(PII_PHONE.to_owned()),
        },
    )?;
    let stale_v1 = build_frame(
        &f,
        party_a,
        f.cashier_actor_id,
        &f.cashier_sk,
        2,
        now - 5_000,
        PiiBody::Upsert {
            display_name: PII_NAME.to_owned(),
            contact_phone: None,
        },
    )?;
    let erase_frame = build_frame(
        &f,
        party_a,
        f.owner_actor_id,
        &f.owner_sk,
        3,
        now,
        PiiBody::Erase,
    )?;
    let mut bad_pad = valid_v2.clone();
    if let Some(last) = bad_pad.last_mut() {
        *last ^= 0xFF;
    }
    let body = cbor_sync_body(
        &[
            valid_v2.clone(),
            valid_v2,
            stale_v1,
            erase_frame.clone(),
            bad_pad,
        ],
        0,
        64,
        false,
    )?;
    let (st, cc, ce, resp_bytes) = rt.block_on(post_cbor(
        router.clone(),
        ROUTE_PII_SYNC,
        f.api_session_id,
        f.tenant_id,
        f.device_id,
        None,
        body,
    ))?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cc.as_deref(), Some("no-store"));
    assert!(ce.is_none());
    let root = decode_deterministic(&resp_bytes)?;
    let CborValue::Map(entries) = root else {
        return Err("expected map".into());
    };
    let Some(CborValue::MapList(uploads)) = find(&entries, "uploads") else {
        return Err("missing uploads".into());
    };
    assert_eq!(uploads.len(), 5);
    assert_eq!(
        uploads.first().and_then(|u| find(u, "outcome")),
        Some(&CborValue::Text("APPLIED"))
    );
    assert_eq!(
        uploads.get(1).and_then(|u| find(u, "outcome")),
        Some(&CborValue::Text("NOOP"))
    );
    assert_eq!(
        uploads.get(2).and_then(|u| find(u, "reject_code")),
        Some(&CborValue::Text("STALE_VERSION"))
    );
    assert_eq!(
        uploads.get(3).and_then(|u| find(u, "reject_code")),
        Some(&CborValue::Text("ERASE_MUST_BE_ONLINE"))
    );
    assert_eq!(
        uploads.get(4).and_then(|u| find(u, "reject_code")),
        Some(&CborValue::Text("INVALID_PADDING"))
    );
    let Some(CborValue::MapList(keys)) = find(&entries, "server_verify_keys") else {
        return Err("missing keys".into());
    };
    assert!(keys.len() >= 2);
    let Some(CborValue::MapList(items)) = find(&entries, "items") else {
        return Err("missing items".into());
    };
    assert_eq!(items.len(), 1);
    if let Some(CborValue::Bytes(frame)) = items.first().and_then(|i| find(i, "envelope_frame")) {
        assert!(PII_BUCKET_SIZES.contains(&frame.len()));
    } else {
        return Err("expected envelope_frame".into());
    }

    // 3. upload_only: true must return 0 active envelopes and advance next_seq.
    let (st, _, _, uo_bytes) = rt.block_on(post_cbor(
        router.clone(),
        ROUTE_PII_SYNC,
        f.api_session_id,
        f.tenant_id,
        f.device_id,
        None,
        cbor_sync_body(&[], 0, 64, true)?,
    ))?;
    assert_eq!(st, StatusCode::OK);
    let CborValue::Map(uo_entries) = decode_deterministic(&uo_bytes)? else {
        return Err("expected map".into());
    };
    assert!(
        matches!(find(&uo_entries, "items"), Some(CborValue::MapList(v)) if v.is_empty())
            || matches!(find(&uo_entries, "items"), Some(CborValue::TextList(v)) if v.is_empty())
    );
    assert_eq!(find(&uo_entries, "next_seq"), Some(&CborValue::Uint(1)));

    // 4. Reject Cashier session on /v1/b/pii/erase.
    let (st, cc, _, err_body) = rt.block_on(post_cbor(
        router.clone(),
        ROUTE_LANE_B_PII_ERASE,
        f.cashier_session_id,
        f.tenant_id,
        f.device_id,
        None,
        cbor_erase_body(&erase_frame, false)?,
    ))?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(cc.as_deref(), Some("no-store"));
    assert!(!String::from_utf8_lossy(&err_body).contains(PII_NAME));

    // 5. Targeted SyncNotSettled (U-08): quarantine for party B must NOT block party A!
    let mut admin = connect_role("")?;
    admin.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub) VALUES ('test-seal-h5z', $1) ON CONFLICT DO NOTHING",
        &[&[0x11u8; 32].as_slice()],
    )?;
    let q_b_payload = encode(&CborValue::Map(vec![(
        "body",
        CborValue::Map(vec![("customer_id", CborValue::Bytes(&party_b))]),
    )]))?;
    admin.execute(
        "INSERT INTO atago.quarantined_deltas (tenant_id, event_id, device_id, quarantine_reason, occurred_at_us, payload, seal_key_id, seal_sig) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, 'REVOKED_OR_STALE_DEVICE', $4, $5, 'test-seal-h5z', $6)",
        &[&uuid_str(f.tenant_id), &uuid_str(id(0xB1, 1)), &uuid_str(f.device_id), &now, &q_b_payload.as_slice(), &[0x22u8; 64].as_slice()],
    )?;
    // Add an offline device so confirm_offline_devices: false triggers warning first.
    let offline_dev = id(0xD9, 9);
    admin.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, status, last_seen_at, lease_expires_at) \
         VALUES ($1::text::uuid, $2::text::uuid, $3, 'ACTIVE', now() - interval '3 days', now() + interval '7 days')",
        &[&uuid_str(f.tenant_id), &uuid_str(offline_dev), &[0x33u8; 32].as_slice()],
    )?;
    let (st, _, _, warn_bytes) = rt.block_on(post_cbor(
        router.clone(),
        ROUTE_LANE_B_PII_ERASE,
        f.owner_session_id,
        f.tenant_id,
        f.device_id,
        None,
        cbor_erase_body(&erase_frame, false)?,
    ))?;
    assert_eq!(st, StatusCode::CONFLICT);
    let CborValue::Map(warn_map) = decode_deterministic(&warn_bytes)? else {
        return Err("expected warn map".into());
    };
    assert_eq!(
        find(&warn_map, "code"),
        Some(&CborValue::Text("OFFLINE_DEVICES_CONFIRM_REQUIRED"))
    );

    // Quarantine referencing party A MUST block with SYNC_NOT_SETTLED.
    let q_a_payload = encode(&CborValue::Map(vec![(
        "body",
        CborValue::Map(vec![("customer_id", CborValue::Bytes(&party_a))]),
    )]))?;
    admin.execute(
        "INSERT INTO atago.quarantined_deltas (tenant_id, event_id, device_id, quarantine_reason, occurred_at_us, payload, seal_key_id, seal_sig) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, 'REVOKED_OR_STALE_DEVICE', $4, $5, 'test-seal-h5z', $6)",
        &[&uuid_str(f.tenant_id), &uuid_str(id(0xB1, 2)), &uuid_str(f.device_id), &now, &q_a_payload.as_slice(), &[0x22u8; 64].as_slice()],
    )?;
    let (st, _, _, blk_bytes) = rt.block_on(post_cbor(
        router.clone(),
        ROUTE_LANE_B_PII_ERASE,
        f.owner_session_id,
        f.tenant_id,
        f.device_id,
        None,
        cbor_erase_body(&erase_frame, true)?,
    ))?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(String::from_utf8_lossy(&blk_bytes).contains("SYNC_NOT_SETTLED"));
    assert!(!String::from_utf8_lossy(&blk_bytes).contains(PII_NAME));
    assert!(!String::from_utf8_lossy(&blk_bytes).contains(PII_PHONE));

    // Resolve party A's quarantine (leave party B quarantined!) -> must succeed!
    admin.execute(
        "INSERT INTO atago.quarantine_resolutions (tenant_id, event_id, resolution, release_id, actor_id, issued_at_us, owner_sig_ed25519) \
         VALUES ($1::text::uuid, $2::text::uuid, 'RELEASED', $3::text::uuid, $4::text::uuid, $5, $6)",
        &[&uuid_str(f.tenant_id), &uuid_str(id(0xB1, 2)), &uuid_str(id(0xB2, 1)), &uuid_str(f.owner_actor_id), &now, &[0x44u8; 64].as_slice()],
    )?;

    // 6. Concurrent double-erase returns bit-for-bit identical tombstone.
    let r1 = make_router(url.clone(), &f, Arc::clone(&signer));
    let r2 = make_router(url, &f, Arc::clone(&signer));
    let e1 = erase_frame.clone();
    let e2 = erase_frame;
    let h1 = thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()?;
        rt.block_on(post_cbor(
            r1,
            ROUTE_LANE_B_PII_ERASE,
            f.owner_session_id,
            f.tenant_id,
            f.device_id,
            None,
            cbor_erase_body(&e1, true).ok()?,
        ))
        .ok()
    });
    thread::sleep(Duration::from_millis(5));
    let (st2, cc2, _, b2) = rt.block_on(post_cbor(
        r2,
        ROUTE_LANE_B_PII_ERASE,
        f.owner_session_id,
        f.tenant_id,
        f.device_id,
        None,
        cbor_erase_body(&e2, true)?,
    ))?;
    let (st1, cc1, _, b1) = h1.join().ok().flatten().ok_or("thread failed")?;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(cc1.as_deref(), Some("no-store"));
    assert_eq!(cc2.as_deref(), Some("no-store"));
    let CborValue::Map(m1) = decode_deterministic(&b1)? else {
        return Err("expected map 1".into());
    };
    let CborValue::Map(m2) = decode_deterministic(&b2)? else {
        return Err("expected map 2".into());
    };
    let Some(CborValue::Bytes(t1)) = find(&m1, "tombstone") else {
        return Err("missing t1".into());
    };
    let Some(CborValue::Bytes(t2)) = find(&m2, "tombstone") else {
        return Err("missing t2".into());
    };
    assert_eq!(
        t1, t2,
        "concurrent erase must return identical authoritative tombstone"
    );

    // 7. Tombstone verifies even after rotating Active -> VerifyOnly!
    let rotated = signer.rotated();
    let trust = PiiTrust {
        tenant_id: f.tenant_id,
        channel: PiiChannel::Lan,
        devices: &[PiiDevice {
            device_id: f.device_id,
            ed25519_pub: f.dev_sk.verifying_key().to_bytes(),
            active: false,
        }],
        actors: &[PiiActor {
            actor_id: f.owner_actor_id,
            ed25519_pub: f.owner_sk.verifying_key().to_bytes(),
            active: false,
            is_owner: true,
        }],
        certs: &[PiiCert {
            subject_actor_id: f.owner_actor_id,
            cert_cbor: &f.cert_cbor,
            owner_sig: &f.cert_sig,
            revoked: true,
        }],
        owner_pubs: &[f.owner_sk.verifying_key().to_bytes()],
        server_keys: &rotated,
    };
    let vt = verify_tombstone(t1, &trust).map_err(|c| c.as_str())?;
    assert_eq!(vt.party_ref, party_a);

    // 8. Pull with upload_only: true STILL returns the tombstone!
    let (st, _, _, pull_bytes) = rt.block_on(post_cbor(
        router.clone(),
        ROUTE_PII_SYNC,
        f.api_session_id,
        f.tenant_id,
        f.device_id,
        None,
        cbor_sync_body(&[], 0, 64, true)?,
    ))?;
    assert_eq!(st, StatusCode::OK);
    let CborValue::Map(pm) = decode_deterministic(&pull_bytes)? else {
        return Err("expected map".into());
    };
    let Some(CborValue::MapList(pitems)) = find(&pm, "items") else {
        return Err("missing items".into());
    };
    assert_eq!(pitems.len(), 1);
    assert_eq!(
        pitems.first().and_then(|i| find(i, "kind")),
        Some(&CborValue::Text("TOMBSTONE"))
    );

    // 9. Subsequent PII_UPSERT for erased party returns PARTY_REF_ERASED.
    let late_upsert = build_frame(
        &f,
        party_a,
        f.cashier_actor_id,
        &f.cashier_sk,
        99,
        now + 5_000,
        PiiBody::Upsert {
            display_name: PII_NAME.to_owned(),
            contact_phone: None,
        },
    )?;
    let (st, _, _, late_bytes) = rt.block_on(post_cbor(
        router,
        ROUTE_PII_SYNC,
        f.api_session_id,
        f.tenant_id,
        f.device_id,
        None,
        cbor_sync_body(&[late_upsert], 0, 64, true)?,
    ))?;
    assert_eq!(st, StatusCode::OK);
    let CborValue::Map(lm) = decode_deterministic(&late_bytes)? else {
        return Err("expected map".into());
    };
    let Some(CborValue::MapList(lu)) = find(&lm, "uploads") else {
        return Err("missing uploads".into());
    };
    assert_eq!(
        lu.first().and_then(|u| find(u, "reject_code")),
        Some(&CborValue::Text("PARTY_REF_ERASED"))
    );
    Ok(())
}
