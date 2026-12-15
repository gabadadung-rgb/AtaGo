//! Live PostgreSQL 18 E2E integration tests for Fase 12B-4 gamma 3
//! (migration `0051`, digital payment profile/settler/intent/webhook routes,
//! `GATEWAY_SETTLER` bridge, and real `atago_admit::process_batch` ledger admission).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use atago_admit::batch_ports::{RejectLog, ServerClock};
use atago_admit::constants::{DEFAULT_MAX_PENDING_PER_TENANT, DEFAULT_STUCK_ALARM_MAX_AGE_SECS};
use atago_admit::error::WorkerError;
use atago_admit::owner_keys::TrustedOwnerKeys;
use atago_admit::process_batch::{process_batch, BatchDeps};
use atago_admit::session::WorkerSession;
use atago_admit::signer::SealSigner;
use atago_admit::worker_config::StuckAlarmThresholds;
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::clock_drift_check::OfflinePolicy;
use atago_core::constants::{ED25519_PUBKEY_LEN, MLDSA65_SEED_LEN, UUID_LEN};
use atago_core::decision::RejectCode;
use atago_core::digital_payment_common::{ClearingChannel, SettlementBankAccount};
use atago_core::error::DomainError;
use atago_core::ids::DeviceId;
use atago_core::ports::EntropyPort;
use atago_core::signer::{DeviceMldsaSignerPort, SoftwareMldsa65DeviceSigner};
use atago_core::type_registry::TypeRegistry;
use atago_core::type_registry_12b4::register_12b4_types;
use atago_server::api_error::ServerError;
use atago_server::digital_payment_db::EXTERNAL_REF_PREFIX;
use atago_server::http_transport::{
    build_jalur_a_router, ServerAppState, HEADER_DEVICE_ID, HEADER_TENANT_ID, HSTS_HEADER_VALUE,
    MEDIA_TYPE_CBOR, ROUTE_DP_INTENTS_CANCEL, ROUTE_DP_INTENTS_CREATE, ROUTE_DP_INTENTS_STATUS,
    ROUTE_LANE_B_DP_PROFILE_UPSERT, ROUTE_LANE_B_DP_SETTLER_CONFIGURE,
};
use atago_server::payment_gateway_mock::{MockSimPaymentGateway, MockSimWebhookInput};
use atago_server::payment_gateway_port::GatewayAdapterRegistry;
use atago_server::payment_gateway_types::{
    GatewaySettlementDetail, PaymentIntentChannel, PaymentIntentStatus, ServerRuntimeProfile,
    MAX_WEBHOOK_PAYLOAD_BYTES, MOCK_SIM_PROVIDER_CODE, MOCK_SIM_SIGNATURE_HEADER,
    MOCK_SIM_TIMESTAMP_HEADER,
};
use atago_server::tls_server::{
    DbSslMode, PostgresApiConnector, PostgresAuthConnector, ServerDbConfig,
};
use atago_server::vt_signer::{VirtualTerminalSigner, VtSignedSignatures, VtSigningRequest};
use atago_server::wire_cbor::WIRE_SCHEMA_V1;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, STRICT_TRANSPORT_SECURITY};
use axum::http::{Request, StatusCode};
use axum::Router;
use ed25519_dalek::{Signer as _, SigningKey};
use http_body_util::BodyExt;
use postgres::{Client, NoTls};
use tower::ServiceExt;
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type CborResp = Result<(StatusCode, Option<String>, Vec<u8>), Box<dyn std::error::Error>>;

const CAP_CERT_PREFIX: &[u8] = b"ATAGO_CAP_CERT_V1:";
const WEBHOOK_SECRET: [u8; 32] = [0x5A; 32];
const SEAL_KEY_ID: &str = "test-seal-12b4g3";
const SEAL_SEED: [u8; 32] = [0x97; 32];
const HOUR_US: i64 = 3_600 * 1_000_000;
const DAY_US: i64 = 24 * HOUR_US;

struct WorkerOwnerMap(BTreeMap<[u8; 16], [u8; 32]>);

impl TrustedOwnerKeys for WorkerOwnerMap {
    fn owner_pub(&self, tenant_id: &[u8; 16]) -> Result<Option<[u8; 32]>, WorkerError> {
        Ok(self.0.get(tenant_id).copied())
    }
}

struct TestClock(i64);

impl ServerClock for TestClock {
    fn now_micros(&self) -> Result<i64, WorkerError> {
        Ok(self.0)
    }
}

struct DiscardRejectLog;

impl RejectLog for DiscardRejectLog {
    fn record_reject(
        &self,
        _tenant_id: &[u8; 16],
        _event_id: &[u8; 16],
        _code: RejectCode,
    ) -> Result<(), WorkerError> {
        Ok(())
    }
}

struct TestSealSigner(SigningKey);

impl TestSealSigner {
    fn new() -> Self {
        Self(SigningKey::from_bytes(&SEAL_SEED))
    }
}

impl SealSigner for TestSealSigner {
    fn key_id(&self) -> &str {
        SEAL_KEY_ID
    }

    fn sign_seal(&self, preimage: &[u8]) -> Result<[u8; 64], WorkerError> {
        Ok(self.0.sign(preimage).to_bytes())
    }
}

struct SeqEntropy(u8);

impl EntropyPort for SeqEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        for slot in out.iter_mut() {
            self.0 = self.0.wrapping_add(1);
            *slot = self.0;
        }
        Ok(())
    }
}

struct InMemorySettlerSigner {
    dev_ed: SigningKey,
    dev_mldsa: SoftwareMldsa65DeviceSigner,
    actor_ed: SigningKey,
    entropy: Mutex<SeqEntropy>,
}

impl InMemorySettlerSigner {
    fn new(device_id: [u8; UUID_LEN], seed_base: u8) -> Result<Self, Box<dyn std::error::Error>> {
        let dev_ed = SigningKey::from_bytes(&[seed_base; 32]);
        let dev_mldsa = SoftwareMldsa65DeviceSigner::new(
            DeviceId::from_bytes(device_id),
            Zeroizing::new([seed_base.wrapping_add(1); MLDSA65_SEED_LEN]),
        )?;
        let actor_ed = SigningKey::from_bytes(&[seed_base.wrapping_add(2); 32]);
        Ok(Self {
            dev_ed,
            dev_mldsa,
            actor_ed,
            entropy: Mutex::new(SeqEntropy(seed_base.wrapping_add(7))),
        })
    }

    fn dev_ed_pub(&self) -> [u8; ED25519_PUBKEY_LEN] {
        self.dev_ed.verifying_key().to_bytes()
    }

    fn dev_mldsa_pub(&self) -> Vec<u8> {
        self.dev_mldsa.public_key_bytes().to_vec()
    }

    fn actor_ed_pub(&self) -> [u8; ED25519_PUBKEY_LEN] {
        self.actor_ed.verifying_key().to_bytes()
    }
}

impl VirtualTerminalSigner for InMemorySettlerSigner {
    fn sign_vt_envelope(
        &self,
        req: &VtSigningRequest<'_>,
    ) -> Result<VtSignedSignatures, ServerError> {
        let sig_ed25519 = self.dev_ed.sign(req.device_preimage).to_bytes();
        let mut ent = self
            .entropy
            .lock()
            .map_err(|_| ServerError::GatewaySettlerSignerUnavailable)?;
        let sig_mldsa65 = self
            .dev_mldsa
            .sign_device_preimage_mldsa65(req.device_preimage, &mut *ent)
            .map_err(|_| ServerError::GatewaySettlerSignerUnavailable)?
            .to_vec();
        let sig_actor_ed25519 = self.actor_ed.sign(req.device_preimage).to_bytes();
        Ok(VtSignedSignatures {
            sig_ed25519,
            sig_mldsa65,
            sig_actor_ed25519,
            sig_approver_ed25519: None,
        })
    }
}

fn id(kind: u8, tag: u8, n: u8, k: u8) -> [u8; UUID_LEN] {
    let mut b = [tag; UUID_LEN];
    b[0] = kind;
    b[14] = n;
    b[15] = k;
    b
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn admin_client() -> Result<Client, Box<dyn std::error::Error>> {
    Ok(Client::connect(
        &std::env::var("ATAGO_TEST_DATABASE_URL")?,
        NoTls,
    )?)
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

fn sign_cap_cert(
    owner_sk: &SigningKey,
    tid: &[u8; UUID_LEN],
    subject_actor_id: &[u8; UUID_LEN],
    actions: &[&str],
    not_before_us: i64,
    not_after_us: i64,
) -> Result<(Vec<u8>, [u8; 64]), Box<dyn std::error::Error>> {
    let cert_cbor = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("tenant_id", CborValue::Bytes(tid)),
        ("actor_id", CborValue::Bytes(subject_actor_id)),
        ("actions", CborValue::TextList(actions.to_vec())),
        ("not_before", CborValue::Uint(u64::try_from(not_before_us)?)),
        ("not_after", CborValue::Uint(u64::try_from(not_after_us)?)),
    ]))?;
    let mut preimage = Vec::with_capacity(CAP_CERT_PREFIX.len() + cert_cbor.len());
    preimage.extend_from_slice(CAP_CERT_PREFIX);
    preimage.extend_from_slice(&cert_cbor);
    let sig = owner_sk.sign(&preimage).to_bytes();
    Ok((cert_cbor, sig))
}

struct TenantFixture {
    tid: [u8; UUID_LEN],
    loc_id: [u8; UUID_LEN],
    pos_dev_id: [u8; UUID_LEN],
    settler_dev_id: [u8; UUID_LEN],
    vt_dev_id: [u8; UUID_LEN],
    cashier_actor_id: [u8; UUID_LEN],
    settler_actor_id: [u8; UUID_LEN],
    uncert_actor_id: [u8; UUID_LEN],
    owner_sess_id: [u8; UUID_LEN],
    cashier_sess_id: [u8; UUID_LEN],
    pos_sess_id: [u8; UUID_LEN],
    worker_sess_id: [u8; UUID_LEN],
    owner_pub: [u8; ED25519_PUBKEY_LEN],
    settler_signer: Arc<InMemorySettlerSigner>,
}

fn seed_tenant_fixture(
    admin: &mut Client,
    tag: u8,
) -> Result<TenantFixture, Box<dyn std::error::Error>> {
    let tid = id(0x10, tag, 0, 1);
    let loc_id = id(0x20, tag, 0, 1);
    let pos_dev_id = id(0x30, tag, 0, 1);
    let settler_dev_id = id(0x31, tag, 0, 2);
    let vt_dev_id = id(0x32, tag, 0, 3);
    let owner_actor_id = id(0x40, tag, 0, 1);
    let cashier_actor_id = id(0x41, tag, 0, 2);
    let settler_actor_id = id(0x42, tag, 0, 3);
    let uncert_actor_id = id(0x43, tag, 0, 4);
    let owner_sess_id = id(0x50, tag, 0, 1);
    let cashier_sess_id = id(0x51, tag, 0, 2);
    let pos_sess_id = id(0x52, tag, 0, 3);
    let worker_sess_id = id(0x53, tag, 0, 4);

    let owner_sk = SigningKey::from_bytes(&[tag.wrapping_add(0x40); 32]);
    let owner_pub = owner_sk.verifying_key().to_bytes();
    let settler_signer = Arc::new(InMemorySettlerSigner::new(
        settler_dev_id,
        tag.wrapping_add(0x60),
    )?);

    admin.execute(
        "INSERT INTO atago.tenants (tenant_id, name) VALUES ($1::text::uuid, $2) ON CONFLICT DO NOTHING",
        &[&hex_bytes(&tid), &format!("dp-e2e-{tag}")],
    )?;
    let seal_pub = SigningKey::from_bytes(&SEAL_SEED)
        .verifying_key()
        .to_bytes();
    admin.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub, is_active) VALUES ($1, $2, true) ON CONFLICT (key_id) DO NOTHING",
        &[&SEAL_KEY_ID, &seal_pub.as_slice()],
    )?;

    let dummy_mldsa = vec![tag; 1952];
    admin.execute(
        "INSERT INTO atago.tenant_devices \
         (tenant_id, device_id, ed25519_pub, mldsa65_pub, status, lease_expires_at) \
         VALUES ($1::text::uuid, $2::text::uuid, $3, $4, 'ACTIVE', now() + interval '30 days') \
         ON CONFLICT DO NOTHING",
        &[
            &hex_bytes(&tid),
            &hex_bytes(&pos_dev_id),
            &vec![tag; 32],
            &dummy_mldsa,
        ],
    )?;
    admin.execute(
        "INSERT INTO atago.tenant_devices \
         (tenant_id, device_id, ed25519_pub, mldsa65_pub, device_kind, status, lease_expires_at) \
         VALUES ($1::text::uuid, $2::text::uuid, $3, $4, 'OFFLINE_VAULT', 'ACTIVE', now() + interval '30 days') \
         ON CONFLICT DO NOTHING",
        &[
            &hex_bytes(&tid),
            &hex_bytes(&settler_dev_id),
            &settler_signer.dev_ed_pub().as_slice(),
            &settler_signer.dev_mldsa_pub().as_slice(),
        ],
    )?;
    admin.execute(
        "INSERT INTO atago.tenant_devices          (tenant_id, device_id, ed25519_pub, mldsa65_pub, device_kind, status, lease_expires_at)          VALUES ($1::text::uuid, $2::text::uuid, $3, $4, 'WEB_VIRTUAL_TERMINAL', 'ACTIVE', now() + interval '30 days')          ON CONFLICT DO NOTHING",
        &[&hex_bytes(&tid), &hex_bytes(&vt_dev_id), &vec![tag.wrapping_add(9); 32], &dummy_mldsa],
    )?;

    for (aid, pubk, role) in [
        (owner_actor_id, owner_pub.to_vec(), "OWNER"),
        (cashier_actor_id, vec![tag.wrapping_add(5); 32], "CASHIER"),
        (
            settler_actor_id,
            settler_signer.actor_ed_pub().to_vec(),
            "CASHIER",
        ),
        (uncert_actor_id, vec![tag.wrapping_add(6); 32], "CASHIER"),
    ] {
        admin.execute(
            "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status, role_name) \
             VALUES ($1::text::uuid, $2::text::uuid, $3, 'ACTIVE', $4) ON CONFLICT DO NOTHING",
            &[&hex_bytes(&tid), &hex_bytes(&aid), &pubk, &role],
        )?;
    }

    let now_us: i64 = admin
        .query_one(
            "SELECT (extract(epoch FROM clock_timestamp()) * 1000000)::bigint",
            &[],
        )?
        .get(0);
    let cert_id = id(0x60, tag, 0, 1);
    let (cert_cbor, owner_sig) = sign_cap_cert(
        &owner_sk,
        &tid,
        &settler_actor_id,
        &["digital_payment_settled"],
        now_us - HOUR_US,
        now_us + DAY_US,
    )?;
    admin.execute(
        "INSERT INTO atago.capability_certs \
         (tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5) ON CONFLICT DO NOTHING",
        &[
            &hex_bytes(&tid),
            &hex_bytes(&cert_id),
            &hex_bytes(&settler_actor_id),
            &cert_cbor.as_slice(),
            &owner_sig.as_slice(),
        ],
    )?;

    for (sid, dev, act, role) in [
        (owner_sess_id, pos_dev_id, owner_actor_id, "OWNER"),
        (cashier_sess_id, pos_dev_id, cashier_actor_id, "CASHIER"),
        (pos_sess_id, pos_dev_id, cashier_actor_id, "API"),
        (worker_sess_id, pos_dev_id, owner_actor_id, "WORKER"),
    ] {
        admin.execute(
            "INSERT INTO atago.sessions \
             (session_id, tenant_id, device_id, actor_id, role_name, expires_at, revoked_at) \
             VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, now() + interval '1 hour', NULL) \
             ON CONFLICT DO NOTHING",
            &[
                &hex_bytes(&sid),
                &hex_bytes(&tid),
                &hex_bytes(&dev),
                &hex_bytes(&act),
                &role,
            ],
        )?;
    }

    Ok(TenantFixture {
        tid,
        loc_id,
        pos_dev_id,
        settler_dev_id,
        vt_dev_id,
        cashier_actor_id,
        settler_actor_id,
        uncert_actor_id,
        owner_sess_id,
        cashier_sess_id,
        pos_sess_id,
        worker_sess_id,
        owner_pub,
        settler_signer,
    })
}

fn build_e2e_router(
    settler_signer: Arc<InMemorySettlerSigner>,
) -> Result<(Router, Arc<MockSimPaymentGateway>), Box<dyn std::error::Error>> {
    let api = Arc::new(PostgresApiConnector::from_config(db_config_from_env(
        "atago_api_user",
    )?)?);
    let auth = Arc::new(PostgresAuthConnector::from_config(db_config_from_env(
        "atago_auth_user",
    )?)?);
    let mock = Arc::new(MockSimPaymentGateway::new(
        ServerRuntimeProfile::TestSimulation,
        WEBHOOK_SECRET,
    )?);
    let mut reg = GatewayAdapterRegistry::new(ServerRuntimeProfile::TestSimulation);
    reg.register(mock.clone())?;
    let state = ServerAppState::new(api)
        .with_tls_enabled(true)
        .with_auth_connector(auth)
        .with_gateway_registry(Arc::new(reg))
        .with_settler_signer(settler_signer);
    Ok((build_jalur_a_router(state), mock))
}

fn make_http_rt() -> Result<tokio::runtime::Runtime, Box<dyn std::error::Error>> {
    Ok(tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?)
}

fn post_cbor_sync(
    rt: &tokio::runtime::Runtime,
    app: &Router,
    uri: &str,
    tid: &[u8; UUID_LEN],
    dev: &[u8; UUID_LEN],
    sess: &[u8; UUID_LEN],
    body: Vec<u8>,
) -> CborResp {
    rt.block_on(post_cbor(app, uri, tid, dev, sess, body))
}

fn post_webhook_sync(
    rt: &tokio::runtime::Runtime,
    app: &Router,
    provider: &str,
    headers: &[atago_server::payment_gateway_types::GatewayWebhookHeader],
    body: Vec<u8>,
) -> Result<(StatusCode, Vec<u8>), Box<dyn std::error::Error>> {
    rt.block_on(post_webhook(app, provider, headers, body))
}

async fn post_cbor(
    app: &Router,
    uri: &str,
    tid: &[u8; UUID_LEN],
    dev: &[u8; UUID_LEN],
    sess: &[u8; UUID_LEN],
    body: Vec<u8>,
) -> CborResp {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header(AUTHORIZATION, format!("Bearer {}", hex_bytes(sess)))
        .header(HEADER_TENANT_ID, hex_bytes(tid))
        .header(HEADER_DEVICE_ID, hex_bytes(dev))
        .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
        .body(Body::from(body))?;
    let resp = app.clone().oneshot(req).await?;
    let status = resp.status();
    let hsts = resp
        .headers()
        .get(STRICT_TRANSPORT_SECURITY)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes = resp.into_body().collect().await?.to_bytes().to_vec();
    Ok((status, hsts, bytes))
}

async fn post_webhook(
    app: &Router,
    provider: &str,
    headers: &[atago_server::payment_gateway_types::GatewayWebhookHeader],
    body: Vec<u8>,
) -> Result<(StatusCode, Vec<u8>), Box<dyn std::error::Error>> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(format!("/v1/webhooks/payment/{provider}"))
        .header(CONTENT_TYPE, "application/json");
    for h in headers {
        builder = builder.header(h.name.as_str(), h.value.as_str());
    }
    let resp = app.clone().oneshot(builder.body(Body::from(body))?).await?;
    let status = resp.status();
    let bytes = resp.into_body().collect().await?.to_bytes().to_vec();
    Ok((status, bytes))
}

fn cbor_text_field<'a>(
    entries: &'a [(&'a str, CborValue<'a>)],
    key: &str,
) -> Result<&'a str, Box<dyn std::error::Error>> {
    match entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v) {
        Some(CborValue::Text(s)) => Ok(s),
        other => Err(format!("missing text field {key}: {other:?}").into()),
    }
}

fn cbor_uint_field(
    entries: &[(&str, CborValue<'_>)],
    key: &str,
) -> Result<u64, Box<dyn std::error::Error>> {
    match entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v) {
        Some(CborValue::Uint(v)) => Ok(*v),
        other => Err(format!("missing uint field {key}: {other:?}").into()),
    }
}

fn cbor_opt_text_field<'a>(entries: &'a [(&'a str, CborValue<'a>)], key: &str) -> Option<&'a str> {
    match entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v) {
        Some(CborValue::Text(s)) => Some(*s),
        _ => None,
    }
}

fn cbor_opt_bytes_field<'a>(
    entries: &'a [(&'a str, CborValue<'a>)],
    key: &str,
) -> Option<&'a [u8]> {
    match entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v) {
        Some(CborValue::Bytes(b)) => Some(*b),
        _ => None,
    }
}

fn decode_cbor_map(raw: &[u8]) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    let val = decode_deterministic(raw)?;
    let entries = match val {
        CborValue::Map(m) => m,
        _ => return Err("expected cbor map".into()),
    };
    let mut out = Vec::new();
    for (k, v) in entries {
        let s = match v {
            CborValue::Text(t) => t.to_owned(),
            CborValue::Uint(u) => u.to_string(),
            CborValue::Bytes(b) => hex_bytes(b),
            _ => String::from("<complex>"),
        };
        out.push((k.to_owned(), s));
    }
    Ok(out)
}

fn run_real_admit_batch(
    admin: &mut Client,
    fx: &TenantFixture,
) -> Result<usize, Box<dyn std::error::Error>> {
    let mut reg = TypeRegistry::new();
    register_12b4_types(&mut reg)?;
    let seal_signer = TestSealSigner::new();
    let worker_now_us: i64 = admin
        .query_one(
            "SELECT (extract(epoch FROM clock_timestamp()) * 1000000)::bigint + 1000000",
            &[],
        )?
        .get(0);
    let mut worker_client = Client::connect(&std::env::var("ATAGO_TEST_DATABASE_URL")?, NoTls)?;
    worker_client.execute("SET ROLE atago_admit", &[])?;
    let worker_session = WorkerSession {
        session_id: fx.worker_sess_id,
        tenant_id: fx.tid,
    };
    let mut keys_map = BTreeMap::new();
    keys_map.insert(fx.tid, fx.owner_pub);
    let worker_owner_keys = WorkerOwnerMap(keys_map);
    let worker_clock = TestClock(worker_now_us);
    let deps = BatchDeps {
        owner_keys: &worker_owner_keys,
        signer: &seal_signer,
        registry: &reg,
        clock: &worker_clock,
        log: &DiscardRejectLog,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: StuckAlarmThresholds {
            max_age_secs: DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };
    let batch = process_batch(&mut worker_client, &worker_session, "dp-e2e-worker", &deps)?;
    Ok(batch.claimed)
}

fn seed_sale_payment_leg(
    admin: &mut Client,
    fx: &TenantFixture,
    sale_event_id: &[u8; UUID_LEN],
    external_ref: &str,
    amount_minor: i64,
) -> TestResult {
    let now_us: i64 = admin
        .query_one(
            "SELECT (extract(epoch FROM clock_timestamp()) * 1000000)::bigint",
            &[],
        )?
        .get(0);
    admin.execute(
        "INSERT INTO atago.sale_payment_legs \
         (tenant_id, sale_event_id, leg_no, location_id, actor_id, method_code, \
          account_code, amount_minor, external_ref, occurred_at_us, status, needs_review) \
         VALUES ($1::text::uuid, $2::text::uuid, 0, $3::text::uuid, $4::text::uuid, \
                 'DIGITAL_CLEARING', 'CLEARING_DIGITAL_PAYMENT', $5, $6, $7, 'ACTIVE', true)",
        &[
            &hex_bytes(&fx.tid),
            &hex_bytes(sale_event_id),
            &hex_bytes(&fx.loc_id),
            &hex_bytes(&fx.cashier_actor_id),
            &amount_minor,
            &external_ref,
            &now_us,
        ],
    )?;
    Ok(())
}

fn setup_active_profile_and_settler(
    rt: &tokio::runtime::Runtime,
    app: &Router,
    fx: &TenantFixture,
    profile_id: &[u8; UUID_LEN],
    sub_account: &str,
    settlement_bank: &str,
) -> TestResult {
    let profile_cbor = encode(&CborValue::Map(vec![
        ("masked_payout_account", CborValue::Text("BCA ****1234")),
        ("lifecycle_status", CborValue::Text("ACTIVE")),
        ("profile_id", CborValue::Bytes(profile_id)),
        ("provider_code", CborValue::Text(MOCK_SIM_PROVIDER_CODE)),
        ("provider_sub_account_id", CborValue::Text(sub_account)),
        ("routing_mode", CborValue::Text("PLATFORM_SUB_ACCOUNT")),
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("settlement_bank_account", CborValue::Text(settlement_bank)),
    ]))?;
    let (st, hsts, _) = post_cbor_sync(
        rt,
        app,
        ROUTE_LANE_B_DP_PROFILE_UPSERT,
        &fx.tid,
        &fx.pos_dev_id,
        &fx.owner_sess_id,
        profile_cbor,
    )?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hsts.as_deref(), Some(HSTS_HEADER_VALUE));

    let settler_cbor = encode(&CborValue::Map(vec![
        ("actor_id", CborValue::Bytes(&fx.settler_actor_id)),
        ("device_id", CborValue::Bytes(&fx.settler_dev_id)),
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("status", CborValue::Text("ACTIVE")),
    ]))?;
    let (st, _, _) = post_cbor_sync(
        rt,
        app,
        ROUTE_LANE_B_DP_SETTLER_CONFIGURE,
        &fx.tid,
        &fx.pos_dev_id,
        &fx.owner_sess_id,
        settler_cbor,
    )?;
    assert_eq!(st, StatusCode::OK);
    Ok(())
}

fn create_qris_intent(
    rt: &tokio::runtime::Runtime,
    app: &Router,
    fx: &TenantFixture,
    intent_id: &[u8; UUID_LEN],
    profile_id: &[u8; UUID_LEN],
    gross_minor: u64,
    ttl_us: u64,
) -> Result<(StatusCode, Vec<u8>), Box<dyn std::error::Error>> {
    let cbor = encode(&CborValue::Map(vec![
        (
            "channel",
            CborValue::Text(PaymentIntentChannel::DynamicQris.as_code()),
        ),
        ("gross_minor", CborValue::Uint(gross_minor)),
        ("intent_id", CborValue::Bytes(intent_id)),
        ("location_id", CborValue::Bytes(&fx.loc_id)),
        ("profile_id", CborValue::Bytes(profile_id)),
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("ttl_us", CborValue::Uint(ttl_us)),
    ]))?;
    let (st, _, raw) = post_cbor_sync(
        rt,
        app,
        ROUTE_DP_INTENTS_CREATE,
        &fx.tid,
        &fx.pos_dev_id,
        &fx.pos_sess_id,
        cbor,
    )?;
    Ok((st, raw))
}

#[test]
#[ignore = "requires live PostgreSQL 18 via scripts/test_db_worker.sh"]
fn e2e_profile_upsert_rbac_draining_and_settler_configure() -> TestResult {
    let rt = make_http_rt()?;
    let mut admin = admin_client()?;
    let fx = seed_tenant_fixture(&mut admin, 0xA1)?;
    let (app, _) = build_e2e_router(fx.settler_signer.clone())?;
    let profile_id = id(0x70, 0xA1, 0, 1);

    // 1) Cashier LaneB session forbidden from Owner profile upsert (E-250).
    let upsert_body = encode(&CborValue::Map(vec![
        ("masked_payout_account", CborValue::Text("BCA ****1234")),
        ("lifecycle_status", CborValue::Text("ACTIVE")),
        ("profile_id", CborValue::Bytes(&profile_id)),
        ("provider_code", CborValue::Text(MOCK_SIM_PROVIDER_CODE)),
        ("provider_sub_account_id", CborValue::Text("sub-acct-a1")),
        ("routing_mode", CborValue::Text("PLATFORM_SUB_ACCOUNT")),
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("settlement_bank_account", CborValue::Text("BANK_QRIS")),
    ]))?;
    let (st, _, _) = post_cbor_sync(
        &rt,
        &app,
        ROUTE_LANE_B_DP_PROFILE_UPSERT,
        &fx.tid,
        &fx.pos_dev_id,
        &fx.cashier_sess_id,
        upsert_body.clone(),
    )?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 2) TENANT_OWNED_CREDENTIALS strictly rejected (E-257).
    let toc_body = encode(&CborValue::Map(vec![
        ("masked_payout_account", CborValue::Text("BCA ****1234")),
        ("lifecycle_status", CborValue::Text("ACTIVE")),
        ("profile_id", CborValue::Bytes(&profile_id)),
        ("provider_code", CborValue::Text(MOCK_SIM_PROVIDER_CODE)),
        ("provider_sub_account_id", CborValue::Text("sub-acct-a1")),
        ("routing_mode", CborValue::Text("TENANT_OWNED_CREDENTIALS")),
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("settlement_bank_account", CborValue::Text("BANK_QRIS")),
    ]))?;
    let (st, _, _) = post_cbor_sync(
        &rt,
        &app,
        ROUTE_LANE_B_DP_PROFILE_UPSERT,
        &fx.tid,
        &fx.pos_dev_id,
        &fx.owner_sess_id,
        toc_body,
    )?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    // 3) Settler configure rejects non-OFFLINE_VAULT device and uncertified actor (D1).
    let bad_dev_body = encode(&CborValue::Map(vec![
        ("actor_id", CborValue::Bytes(&fx.settler_actor_id)),
        ("device_id", CborValue::Bytes(&fx.vt_dev_id)),
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("status", CborValue::Text("ACTIVE")),
    ]))?;
    let (st, _, _) = post_cbor_sync(
        &rt,
        &app,
        ROUTE_LANE_B_DP_SETTLER_CONFIGURE,
        &fx.tid,
        &fx.pos_dev_id,
        &fx.owner_sess_id,
        bad_dev_body,
    )?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    let bad_actor_body = encode(&CborValue::Map(vec![
        ("actor_id", CborValue::Bytes(&fx.uncert_actor_id)),
        ("device_id", CborValue::Bytes(&fx.settler_dev_id)),
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("status", CborValue::Text("ACTIVE")),
    ]))?;
    let (st, _, _) = post_cbor_sync(
        &rt,
        &app,
        ROUTE_LANE_B_DP_SETTLER_CONFIGURE,
        &fx.tid,
        &fx.pos_dev_id,
        &fx.owner_sess_id,
        bad_actor_body,
    )?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    // 4) Owner succeeds for profile upsert + settler configure.
    setup_active_profile_and_settler(&rt, &app, &fx, &profile_id, "sub-acct-a1", "BANK_QRIS")?;

    // 5) Transition profile to DRAINING_ONLY blocks new intents/create while keeping profile valid.
    let draining_body = encode(&CborValue::Map(vec![
        ("masked_payout_account", CborValue::Text("BCA ****1234")),
        ("lifecycle_status", CborValue::Text("DRAINING_ONLY")),
        ("profile_id", CborValue::Bytes(&profile_id)),
        ("provider_code", CborValue::Text(MOCK_SIM_PROVIDER_CODE)),
        ("provider_sub_account_id", CborValue::Text("sub-acct-a1")),
        ("routing_mode", CborValue::Text("PLATFORM_SUB_ACCOUNT")),
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("settlement_bank_account", CborValue::Text("BANK_QRIS")),
    ]))?;
    let (st, _, raw) = post_cbor_sync(
        &rt,
        &app,
        ROUTE_LANE_B_DP_PROFILE_UPSERT,
        &fx.tid,
        &fx.pos_dev_id,
        &fx.owner_sess_id,
        draining_body,
    )?;
    assert_eq!(st, StatusCode::OK);
    let fields = decode_cbor_map(&raw)?;
    assert!(fields
        .iter()
        .any(|(k, v)| k == "lifecycle_status" && v == "DRAINING_ONLY"));

    let (st, _) = create_qris_intent(
        &rt,
        &app,
        &fx,
        &id(0x80, 0xA1, 0, 1),
        &profile_id,
        20_000,
        u64::try_from(HOUR_US / 4)?,
    )?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    Ok(())
}

#[test]
#[ignore = "requires live PostgreSQL 18 via scripts/test_db_worker.sh"]
fn e2e_intent_create_cancel_paid_non_cancellable_and_webhook_guards() -> TestResult {
    let rt = make_http_rt()?;
    let mut admin = admin_client()?;
    let fx = seed_tenant_fixture(&mut admin, 0xA2)?;
    let (app, mock) = build_e2e_router(fx.settler_signer.clone())?;
    let profile_id = id(0x70, 0xA2, 0, 1);
    setup_active_profile_and_settler(&rt, &app, &fx, &profile_id, "sub-acct-a2", "BANK_QRIS")?;

    let now_us: i64 = admin
        .query_one(
            "SELECT (extract(epoch FROM clock_timestamp()) * 1000000)::bigint",
            &[],
        )?
        .get(0);
    let exp = u64::try_from(HOUR_US / 4)?;
    let intent_1 = id(0x80, 0xA2, 0, 1);
    let intent_2 = id(0x80, 0xA2, 0, 2);

    // 1) Create intent_1 + idempotent retry returns identical external_ref (D4).
    let (st, raw1) = create_qris_intent(&rt, &app, &fx, &intent_1, &profile_id, 15_000, exp)?;
    assert_eq!(st, StatusCode::OK);
    let (st_retry, raw1_retry) =
        create_qris_intent(&rt, &app, &fx, &intent_1, &profile_id, 15_000, exp)?;
    assert_eq!(st_retry, StatusCode::OK);

    let ext_ref_1 = match decode_deterministic(&raw1)? {
        CborValue::Map(m) => cbor_text_field(&m, "external_ref")?.to_owned(),
        _ => return Err("expected map".into()),
    };
    let ext_ref_1_retry = match decode_deterministic(&raw1_retry)? {
        CborValue::Map(m) => cbor_text_field(&m, "external_ref")?.to_owned(),
        _ => return Err("expected map".into()),
    };
    assert!(ext_ref_1.starts_with(EXTERNAL_REF_PREFIX));
    assert_eq!(ext_ref_1.len(), 36);
    assert_eq!(ext_ref_1, ext_ref_1_retry);

    // 2) Create intent_2 -> unique external_ref, cancel succeeds (PENDING -> CANCELLED).
    let (st, raw2) = create_qris_intent(&rt, &app, &fx, &intent_2, &profile_id, 18_000, exp)?;
    assert_eq!(st, StatusCode::OK);
    let ext_ref_2 = match decode_deterministic(&raw2)? {
        CborValue::Map(m) => cbor_text_field(&m, "external_ref")?.to_owned(),
        _ => return Err("expected map".into()),
    };
    assert_ne!(ext_ref_1, ext_ref_2);

    let cancel_2 = encode(&CborValue::Map(vec![
        ("intent_id", CborValue::Bytes(&intent_2)),
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
    ]))?;
    let (st, _, raw_c2) = post_cbor_sync(
        &rt,
        &app,
        ROUTE_DP_INTENTS_CANCEL,
        &fx.tid,
        &fx.pos_dev_id,
        &fx.pos_sess_id,
        cancel_2,
    )?;
    assert_eq!(st, StatusCode::OK);
    let c2_fields = decode_cbor_map(&raw_c2)?;
    assert!(c2_fields
        .iter()
        .any(|(k, v)| k == "status" && v == "CANCELLED"));

    // 3) Missing signature header (400), invalid HMAC (401), and >64 KiB (413) write ZERO rows.
    let (miss_st, _) = post_webhook_sync(&rt, &app, MOCK_SIM_PROVIDER_CODE, &[], b"{}".to_vec())?;
    assert_eq!(miss_st, StatusCode::BAD_REQUEST);
    let bad_hdrs = vec![
        atago_server::payment_gateway_types::GatewayWebhookHeader {
            name: MOCK_SIM_SIGNATURE_HEADER.to_owned(),
            value: "00".repeat(32),
        },
        atago_server::payment_gateway_types::GatewayWebhookHeader {
            name: MOCK_SIM_TIMESTAMP_HEADER.to_owned(),
            value: now_us.to_string(),
        },
    ];
    let (bad_st, _) =
        post_webhook_sync(&rt, &app, MOCK_SIM_PROVIDER_CODE, &bad_hdrs, b"{}".to_vec())?;
    assert_eq!(bad_st, StatusCode::UNAUTHORIZED);
    let (big_st, _) = post_webhook_sync(
        &rt,
        &app,
        MOCK_SIM_PROVIDER_CODE,
        &[],
        vec![b'x'; MAX_WEBHOOK_PAYLOAD_BYTES + 1],
    )?;
    assert_eq!(big_st, StatusCode::PAYLOAD_TOO_LARGE);
    let deliv_count: i64 = admin
        .query_one(
            "SELECT count(*) FROM atago.payment_webhook_deliveries WHERE tenant_id = $1::text::uuid",
            &[&hex_bytes(&fx.tid)],
        )?
        .get(0);
    assert_eq!(deliv_count, 0);

    // 4) Signed PAID webhook updates intent to PAID, writes ZERO sync_inbox rows (E-253).
    let paid_wh = MockSimWebhookInput {
        provider_sub_account_id: "sub-acct-a2".to_owned(),
        external_ref: ext_ref_1.clone(),
        delivery_key: "wh-paid-a2-1".to_owned(),
        status: PaymentIntentStatus::Paid,
        paid_at_us: Some(now_us),
        settlement: None,
    };
    let (hdrs, body) = mock.build_signed_webhook(&paid_wh, now_us)?;
    let (st, raw_wh) = post_webhook_sync(&rt, &app, MOCK_SIM_PROVIDER_CODE, &hdrs, body)?;
    assert_eq!(st, StatusCode::OK);
    let wh_fields = decode_cbor_map(&raw_wh)?;
    assert!(wh_fields
        .iter()
        .any(|(k, v)| k == "intent_status" && v == "PAID"));

    let inbox_count: i64 = admin
        .query_one(
            "SELECT count(*) FROM atago.sync_inbox WHERE tenant_id = $1::text::uuid",
            &[&hex_bytes(&fx.tid)],
        )?
        .get(0);
    assert_eq!(inbox_count, 0);

    // 5) Replaying same delivery_key with different payload returns 409 Conflict.
    let mut tampered = paid_wh;
    tampered.paid_at_us = Some(now_us + 99);
    let (hdrs2, body2) = mock.build_signed_webhook(&tampered, now_us + 1)?;
    let (st_conflict, _) = post_webhook_sync(&rt, &app, MOCK_SIM_PROVIDER_CODE, &hdrs2, body2)?;
    assert_eq!(st_conflict, StatusCode::CONFLICT);

    // 6) Cancelling a PAID intent is rejected with 409 Conflict (E-252).
    let cancel_1 = encode(&CborValue::Map(vec![
        ("intent_id", CborValue::Bytes(&intent_1)),
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
    ]))?;
    let (st, _, _) = post_cbor_sync(
        &rt,
        &app,
        ROUTE_DP_INTENTS_CANCEL,
        &fx.tid,
        &fx.pos_dev_id,
        &fx.pos_sess_id,
        cancel_1,
    )?;
    assert_eq!(st, StatusCode::CONFLICT);
    Ok(())
}

#[test]
#[ignore = "requires live PostgreSQL 18 via scripts/test_db_worker.sh"]
fn e2e_clearing_settlement_concurrent_webhook_pull_and_real_admit() -> TestResult {
    let rt = make_http_rt()?;
    let mut admin = admin_client()?;
    let fx = seed_tenant_fixture(&mut admin, 0xA3)?;
    let (app, mock) = build_e2e_router(fx.settler_signer.clone())?;
    let profile_id = id(0x70, 0xA3, 0, 1);
    setup_active_profile_and_settler(&rt, &app, &fx, &profile_id, "sub-acct-a3", "BANK_QRIS")?;

    let now_us: i64 = admin
        .query_one(
            "SELECT (extract(epoch FROM clock_timestamp()) * 1000000)::bigint",
            &[],
        )?
        .get(0);
    let intent_id = id(0x80, 0xA3, 0, 1);
    let (st, raw) = create_qris_intent(
        &rt,
        &app,
        &fx,
        &intent_id,
        &profile_id,
        50_000,
        u64::try_from(HOUR_US / 4)?,
    )?;
    assert_eq!(st, StatusCode::OK);
    let ext_ref = match decode_deterministic(&raw)? {
        CborValue::Map(m) => cbor_text_field(&m, "external_ref")?.to_owned(),
        _ => return Err("expected map".into()),
    };

    // Seed matching ACTIVE DIGITAL_CLEARING sale_payment_leg (exact gross 50_000).
    seed_sale_payment_leg(&mut admin, &fx, &id(0x90, 0xA3, 0, 1), &ext_ref, 50_000)?;

    let detail = GatewaySettlementDetail {
        clearing_channel: ClearingChannel::QrisDynamic,
        settlement_bank_account: SettlementBankAccount::BankQris,
        gross_minor: 50_000,
        mdr_fee_minor: 350,
        net_settled_minor: 49_650,
        settlement_ref: "stl-ref-a3".to_owned(),
        settled_at_us: now_us,
    };
    mock.simulate_mark_settled("sub-acct-a3", &ext_ref, detail.clone())?;
    let (wh_hdrs, wh_body) = mock.build_signed_webhook(
        &MockSimWebhookInput {
            provider_sub_account_id: "sub-acct-a3".to_owned(),
            external_ref: ext_ref.clone(),
            delivery_key: "wh-settled-a3-race".to_owned(),
            status: PaymentIntentStatus::Settled,
            paid_at_us: Some(now_us),
            settlement: Some(detail),
        },
        now_us,
    )?;

    let status_req = encode(&CborValue::Map(vec![
        ("intent_id", CborValue::Bytes(&intent_id)),
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
    ]))?;

    // Race signed webhook vs Active Pull intents/status concurrently (E-252).
    let (wh_res, pull_res) = rt.block_on(async {
        tokio::join!(
            post_webhook(&app, MOCK_SIM_PROVIDER_CODE, &wh_hdrs, wh_body),
            post_cbor(
                &app,
                ROUTE_DP_INTENTS_STATUS,
                &fx.tid,
                &fx.pos_dev_id,
                &fx.pos_sess_id,
                status_req,
            )
        )
    });
    let (wh_st, _) = wh_res?;
    let (pull_st, _, pull_raw) = pull_res?;
    assert_eq!(wh_st, StatusCode::OK);
    assert_eq!(pull_st, StatusCode::OK);

    // Exactly ONE digital_payment_settled event enqueued in sync_inbox!
    let inbox_count: i64 = admin
        .query_one(
            "SELECT count(*) FROM atago.sync_inbox WHERE tenant_id = $1::text::uuid",
            &[&hex_bytes(&fx.tid)],
        )?
        .get(0);
    assert_eq!(inbox_count, 1);

    let settled_event_id_bytes = match decode_deterministic(&pull_raw)? {
        CborValue::Map(m) => {
            assert_eq!(cbor_text_field(&m, "status")?, "SETTLED");
            assert_eq!(cbor_uint_field(&m, "needs_review")?, 0);
            cbor_opt_bytes_field(&m, "settled_event_id")
                .ok_or("missing settled_event_id")?
                .to_vec()
        }
        _ => return Err("expected map".into()),
    };

    // Run real atago_admit::process_batch and verify Accepted + balanced ledger_entries!
    assert_eq!(run_real_admit_batch(&mut admin, &fx)?, 1);
    let admitted_count: i64 = admin.query_one(
        "SELECT count(*) FROM atago.append_only_ledger WHERE tenant_id = $1::text::uuid AND event_id = $2::text::uuid",
        &[&hex_bytes(&fx.tid), &hex_bytes(&settled_event_id_bytes)],
    )?.get(0);
    assert_eq!(admitted_count, 1);

    let entries: Vec<(String, String, i64)> = admin
        .query(
            "SELECT account_code, side, amount_minor \
             FROM atago.ledger_entries \
             WHERE tenant_id = $1::text::uuid AND event_id = $2::text::uuid \
             ORDER BY account_code, side",
            &[&hex_bytes(&fx.tid), &hex_bytes(&settled_event_id_bytes)],
        )?
        .into_iter()
        .map(|r| (r.get(0), r.get(1), r.get(2)))
        .collect();
    assert_eq!(
        entries,
        vec![
            ("BANK_QRIS".to_owned(), "DEBIT".to_owned(), 49_650),
            (
                "CLEARING_DIGITAL_PAYMENT".to_owned(),
                "CREDIT".to_owned(),
                50_000
            ),
            ("PAYMENT_GATEWAY_FEE".to_owned(), "DEBIT".to_owned(), 350),
        ]
    );

    // Cancelling a SETTLED intent is rejected with 409 Conflict (E-252).
    let cancel_settled = encode(&CborValue::Map(vec![
        ("intent_id", CborValue::Bytes(&intent_id)),
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
    ]))?;
    let (st, _, _) = post_cbor_sync(
        &rt,
        &app,
        ROUTE_DP_INTENTS_CANCEL,
        &fx.tid,
        &fx.pos_dev_id,
        &fx.pos_sess_id,
        cancel_settled,
    )?;
    assert_eq!(st, StatusCode::CONFLICT);
    Ok(())
}

#[test]
#[ignore = "requires live PostgreSQL 18 via scripts/test_db_worker.sh"]
fn e2e_held_amount_mismatch_pending_sale_and_orphan_overpayment_admit() -> TestResult {
    let rt = make_http_rt()?;
    let mut admin = admin_client()?;
    let fx = seed_tenant_fixture(&mut admin, 0xA4)?;
    let (app, mock) = build_e2e_router(fx.settler_signer.clone())?;
    let profile_id = id(0x70, 0xA4, 0, 1);
    setup_active_profile_and_settler(&rt, &app, &fx, &profile_id, "sub-acct-a4", "BANK_QRIS")?;

    let now_us: i64 = admin
        .query_one(
            "SELECT (extract(epoch FROM clock_timestamp()) * 1000000)::bigint",
            &[],
        )?
        .get(0);
    let exp = u64::try_from(HOUR_US / 4)?;

    // --- Subcase A: HELD_AMOUNT_MISMATCH (D3, E-253) ---
    let intent_a = id(0x80, 0xA4, 0, 1);
    let (st, raw_a) = create_qris_intent(&rt, &app, &fx, &intent_a, &profile_id, 40_000, exp)?;
    assert_eq!(st, StatusCode::OK);
    let ext_a = match decode_deterministic(&raw_a)? {
        CborValue::Map(m) => cbor_text_field(&m, "external_ref")?.to_owned(),
        _ => return Err("expected map".into()),
    };
    seed_sale_payment_leg(&mut admin, &fx, &id(0x90, 0xA4, 0, 1), &ext_a, 39_000)?;
    let detail_a = GatewaySettlementDetail {
        settlement_ref: "stl-ref-a4-a".to_owned(),
        clearing_channel: ClearingChannel::QrisDynamic,
        settlement_bank_account: SettlementBankAccount::BankQris,
        gross_minor: 40_000,
        mdr_fee_minor: 280,
        net_settled_minor: 39_720,
        settled_at_us: now_us,
    };
    let (hdrs_a, body_a) = mock.build_signed_webhook(
        &MockSimWebhookInput {
            provider_sub_account_id: "sub-acct-a4".to_owned(),
            external_ref: ext_a,
            delivery_key: "wh-mismatch-a4".to_owned(),
            status: PaymentIntentStatus::Settled,
            paid_at_us: Some(now_us),
            settlement: Some(detail_a),
        },
        now_us,
    )?;
    let (st, raw_wh_a) = post_webhook_sync(&rt, &app, MOCK_SIM_PROVIDER_CODE, &hdrs_a, body_a)?;
    assert_eq!(st, StatusCode::OK);
    match decode_deterministic(&raw_wh_a)? {
        CborValue::Map(m) => {
            assert_eq!(cbor_text_field(&m, "delivery_status")?, "HELD");
            assert_eq!(cbor_uint_field(&m, "needs_review")?, 1);
            assert_eq!(
                cbor_opt_text_field(&m, "hold_reason"),
                Some("AMOUNT_MISMATCH")
            );
        }
        _ => return Err("expected map".into()),
    }

    // --- Subcase B: HELD_PENDING_SALE -> Active Pull recovery + real admit (D3, E-254) ---
    let intent_b = id(0x80, 0xA4, 0, 2);
    let (st, raw_b) = create_qris_intent(&rt, &app, &fx, &intent_b, &profile_id, 30_000, exp)?;
    assert_eq!(st, StatusCode::OK);
    let ext_b = match decode_deterministic(&raw_b)? {
        CborValue::Map(m) => cbor_text_field(&m, "external_ref")?.to_owned(),
        _ => return Err("expected map".into()),
    };
    let detail_b = GatewaySettlementDetail {
        settlement_ref: "stl-ref-a4-b".to_owned(),
        clearing_channel: ClearingChannel::QrisDynamic,
        settlement_bank_account: SettlementBankAccount::BankQris,
        gross_minor: 30_000,
        mdr_fee_minor: 200,
        net_settled_minor: 29_800,
        settled_at_us: now_us,
    };
    mock.simulate_mark_settled("sub-acct-a4", &ext_b, detail_b.clone())?;
    let (hdrs_b, body_b) = mock.build_signed_webhook(
        &MockSimWebhookInput {
            provider_sub_account_id: "sub-acct-a4".to_owned(),
            external_ref: ext_b.clone(),
            delivery_key: "wh-pending-sale-a4".to_owned(),
            status: PaymentIntentStatus::Settled,
            paid_at_us: Some(now_us),
            settlement: Some(detail_b),
        },
        now_us,
    )?;
    let (st, raw_wh_b) = post_webhook_sync(&rt, &app, MOCK_SIM_PROVIDER_CODE, &hdrs_b, body_b)?;
    assert_eq!(st, StatusCode::OK);
    match decode_deterministic(&raw_wh_b)? {
        CborValue::Map(m) => {
            assert_eq!(cbor_text_field(&m, "delivery_status")?, "HELD");
            assert_eq!(cbor_opt_text_field(&m, "hold_reason"), Some("PENDING_SALE"));
        }
        _ => return Err("expected map".into()),
    }

    let inbox_before: i64 = admin
        .query_one(
            "SELECT count(*) FROM atago.sync_inbox WHERE tenant_id = $1::text::uuid",
            &[&hex_bytes(&fx.tid)],
        )?
        .get(0);
    assert_eq!(inbox_before, 0);

    // Sale arrives -> Active Pull recovers HELD_PENDING_SALE into CLEARING_SETTLEMENT!
    seed_sale_payment_leg(&mut admin, &fx, &id(0x90, 0xA4, 0, 2), &ext_b, 30_000)?;
    let status_b = encode(&CborValue::Map(vec![
        ("intent_id", CborValue::Bytes(&intent_b)),
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
    ]))?;
    let (st, _, raw_pull_b) = post_cbor_sync(
        &rt,
        &app,
        ROUTE_DP_INTENTS_STATUS,
        &fx.tid,
        &fx.pos_dev_id,
        &fx.pos_sess_id,
        status_b,
    )?;
    assert_eq!(st, StatusCode::OK);
    match decode_deterministic(&raw_pull_b)? {
        CborValue::Map(m) => {
            assert_eq!(cbor_text_field(&m, "status")?, "SETTLED");
            assert_eq!(cbor_uint_field(&m, "needs_review")?, 0);
            assert_eq!(cbor_opt_text_field(&m, "hold_reason"), None);
        }
        _ => return Err("expected map".into()),
    }
    assert_eq!(run_real_admit_batch(&mut admin, &fx)?, 1);
    let admitted_b: i64 = admin
        .query_one(
            "SELECT count(*) FROM atago.append_only_ledger WHERE tenant_id = $1::text::uuid",
            &[&hex_bytes(&fx.tid)],
        )?
        .get(0);
    assert_eq!(admitted_b, 1);

    // --- Subcase C: HELD_PROJECTOR_LAG -> ORPHAN_OVERPAYMENT recovery + real admit (D3, E-255) ---
    let intent_c = id(0x80, 0xA4, 0, 3);
    let (st, raw_c) = create_qris_intent(&rt, &app, &fx, &intent_c, &profile_id, 25_000, exp)?;
    assert_eq!(st, StatusCode::OK);
    let ext_c = match decode_deterministic(&raw_c)? {
        CborValue::Map(m) => cbor_text_field(&m, "external_ref")?.to_owned(),
        _ => return Err("expected map".into()),
    };
    let cancel_c = encode(&CborValue::Map(vec![
        ("intent_id", CborValue::Bytes(&intent_c)),
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
    ]))?;
    let (st, _, _) = post_cbor_sync(
        &rt,
        &app,
        ROUTE_DP_INTENTS_CANCEL,
        &fx.tid,
        &fx.pos_dev_id,
        &fx.pos_sess_id,
        cancel_c,
    )?;
    assert_eq!(st, StatusCode::OK);

    // Ledger now has seq >= 1 from Subcase B while projection_offsets('pos_m1_catalog') is 0 -> HELD_PROJECTOR_LAG!
    let detail_c = GatewaySettlementDetail {
        settlement_ref: "stl-ref-a4-c".to_owned(),
        clearing_channel: ClearingChannel::QrisDynamic,
        settlement_bank_account: SettlementBankAccount::BankQris,
        gross_minor: 25_000,
        mdr_fee_minor: 175,
        net_settled_minor: 24_825,
        settled_at_us: now_us,
    };
    let (hdrs_c, body_c) = mock.build_signed_webhook(
        &MockSimWebhookInput {
            provider_sub_account_id: "sub-acct-a4".to_owned(),
            external_ref: ext_c,
            delivery_key: "wh-orphan-a4".to_owned(),
            status: PaymentIntentStatus::Settled,
            paid_at_us: Some(now_us),
            settlement: Some(detail_c),
        },
        now_us,
    )?;
    let (st, raw_wh_c1) =
        post_webhook_sync(&rt, &app, MOCK_SIM_PROVIDER_CODE, &hdrs_c, body_c.clone())?;
    assert_eq!(st, StatusCode::OK);
    match decode_deterministic(&raw_wh_c1)? {
        CborValue::Map(m) => {
            assert_eq!(cbor_text_field(&m, "delivery_status")?, "HELD");
            assert_eq!(
                cbor_opt_text_field(&m, "hold_reason"),
                Some("PROJECTOR_LAG")
            );
        }
        _ => return Err("expected map".into()),
    }

    // Advance projector offset to max(seq) -> redelivery of identical webhook succeeds as ORPHAN_OVERPAID!
    let max_seq: i64 = admin
        .query_one(
            "SELECT COALESCE(max(seq), 0) FROM atago.append_only_ledger WHERE tenant_id = $1::text::uuid",
            &[&hex_bytes(&fx.tid)],
        )?
        .get(0);
    assert!(max_seq >= 1);
    admin.execute(
        "INSERT INTO atago.projection_offsets (tenant_id, projector_name, last_ledger_seq) \
         VALUES ($1::text::uuid, 'pos_m1_catalog', $2) \
         ON CONFLICT (tenant_id, projector_name) DO UPDATE SET last_ledger_seq = EXCLUDED.last_ledger_seq",
        &[&hex_bytes(&fx.tid), &max_seq],
    )?;

    let (st, raw_wh_c2) = post_webhook_sync(&rt, &app, MOCK_SIM_PROVIDER_CODE, &hdrs_c, body_c)?;
    assert_eq!(st, StatusCode::OK);
    let orphan_event_id = match decode_deterministic(&raw_wh_c2)? {
        CborValue::Map(m) => {
            assert_eq!(cbor_text_field(&m, "delivery_status")?, "APPLIED");
            assert_eq!(cbor_text_field(&m, "intent_status")?, "ORPHAN_OVERPAID");
            assert_eq!(cbor_uint_field(&m, "needs_review")?, 1);
            cbor_opt_bytes_field(&m, "settled_event_id")
                .ok_or("missing orphan settled_event_id")?
                .to_vec()
        }
        _ => return Err("expected map".into()),
    };

    assert_eq!(run_real_admit_batch(&mut admin, &fx)?, 1);
    let admitted_c: i64 = admin.query_one(
        "SELECT count(*) FROM atago.append_only_ledger WHERE tenant_id = $1::text::uuid AND event_id = $2::text::uuid",
        &[&hex_bytes(&fx.tid), &hex_bytes(&orphan_event_id)],
    )?.get(0);
    assert_eq!(admitted_c, 1);

    let orphan_entries: Vec<(String, String, i64)> = admin
        .query(
            "SELECT account_code, side, amount_minor \
             FROM atago.ledger_entries \
             WHERE tenant_id = $1::text::uuid AND event_id = $2::text::uuid \
             ORDER BY account_code, side",
            &[&hex_bytes(&fx.tid), &hex_bytes(&orphan_event_id)],
        )?
        .into_iter()
        .map(|r| (r.get(0), r.get(1), r.get(2)))
        .collect();
    assert_eq!(
        orphan_entries,
        vec![
            ("BANK_QRIS".to_owned(), "DEBIT".to_owned(), 24_825),
            (
                "CUSTOMER_OVERPAYMENT_LIABILITY".to_owned(),
                "CREDIT".to_owned(),
                25_000
            ),
            ("PAYMENT_GATEWAY_FEE".to_owned(), "DEBIT".to_owned(), 175),
        ]
    );
    Ok(())
}
