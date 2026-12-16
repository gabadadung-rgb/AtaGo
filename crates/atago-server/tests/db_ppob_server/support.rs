//! Shared PostgreSQL 18 test fixtures for `db_ppob_server`.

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
use atago_core::error::DomainError;
use atago_core::ids::DeviceId;
use atago_core::ports::EntropyPort;
use atago_core::signer::{DeviceMldsaSignerPort, SoftwareMldsa65DeviceSigner};
use atago_core::type_registry::TypeRegistry;
use atago_core::type_registry_12b4::register_12b4_types;
use atago_server::api_error::ServerError;
use atago_server::http_transport::{
    build_jalur_a_router, ServerAppState, HEADER_DEVICE_ID, HEADER_TENANT_ID, MEDIA_TYPE_CBOR,
};
use atago_server::lane_b_session::LaneBSession;
use atago_server::owner_report_session::{
    begin_owner_read_tx, OwnerReportConnector, VerifiedOwnerReadTx,
};
use atago_server::payment_gateway_types::ServerRuntimeProfile;
use atago_server::ppob_biller_mock::MockSimPpobBiller;
use atago_server::ppob_biller_port::{PpobBillerPort, PpobBillerRegistry};
use atago_server::ppob_biller_types::MOCK_PPOB_PROVIDER_CODE;
use atago_server::tls_server::{
    DbSslMode, PostgresApiConnector, PostgresAuthConnector, ServerDbConfig,
};
use atago_server::vt_signer::{VirtualTerminalSigner, VtSignedSignatures, VtSigningRequest};
use atago_server::wire_cbor::WIRE_SCHEMA_V1;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use axum::Router;
use ed25519_dalek::{Signer as _, SigningKey};
use http_body_util::BodyExt;
use postgres::{Client, NoTls};
use tower::ServiceExt;
use zeroize::Zeroizing;

pub type TestResult = Result<(), Box<dyn std::error::Error>>;
pub type CborResp = Result<(StatusCode, Vec<u8>), Box<dyn std::error::Error>>;

const CAP_CERT_PREFIX: &[u8] = b"ATAGO_CAP_CERT_V1:";
pub const WEBHOOK_SECRET: [u8; 32] = [0x6C; 32];
const SEAL_KEY_ID: &str = "test-seal-12b4d2";
const SEAL_SEED: [u8; 32] = [0x89; 32];
const DAY_US: i64 = 86_400 * 1_000_000;

struct WorkerOwnerMap(BTreeMap<[u8; 16], [u8; 32]>);
impl TrustedOwnerKeys for WorkerOwnerMap {
    fn owner_pub(&self, tid: &[u8; 16]) -> Result<Option<[u8; 32]>, WorkerError> {
        Ok(self.0.get(tid).copied())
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
    fn record_reject(&self, _: &[u8; 16], _: &[u8; 16], _: RejectCode) -> Result<(), WorkerError> {
        Ok(())
    }
}

struct TestSealSigner(SigningKey);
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
        for b in out.iter_mut() {
            self.0 = self.0.wrapping_add(1);
            *b = self.0;
        }
        Ok(())
    }
}

pub struct InMemorySettlerSigner {
    dev_ed: SigningKey,
    dev_mldsa: SoftwareMldsa65DeviceSigner,
    actor_ed: SigningKey,
    entropy: Mutex<SeqEntropy>,
}

impl InMemorySettlerSigner {
    pub fn new(device_id: [u8; UUID_LEN], seed: u8) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            dev_ed: SigningKey::from_bytes(&[seed; 32]),
            dev_mldsa: SoftwareMldsa65DeviceSigner::new(
                DeviceId::from_bytes(device_id),
                Zeroizing::new([seed.wrapping_add(1); MLDSA65_SEED_LEN]),
            )?,
            actor_ed: SigningKey::from_bytes(&[seed.wrapping_add(2); 32]),
            entropy: Mutex::new(SeqEntropy(seed.wrapping_add(5))),
        })
    }
}

impl VirtualTerminalSigner for InMemorySettlerSigner {
    fn sign_vt_envelope(
        &self,
        req: &VtSigningRequest<'_>,
    ) -> Result<VtSignedSignatures, ServerError> {
        let mut ent = self
            .entropy
            .lock()
            .map_err(|_| ServerError::InternalServerError)?;
        let sig_mldsa65 = self
            .dev_mldsa
            .sign_device_preimage_mldsa65(req.device_preimage, &mut *ent)
            .map_err(|_| ServerError::InternalServerError)?
            .to_vec();
        Ok(VtSignedSignatures {
            sig_ed25519: self.dev_ed.sign(req.device_preimage).to_bytes(),
            sig_mldsa65,
            sig_actor_ed25519: self.actor_ed.sign(req.device_preimage).to_bytes(),
            sig_approver_ed25519: None,
        })
    }
}

struct TestOwnerConnector(String);
impl OwnerReportConnector for TestOwnerConnector {
    fn run_owner_read(
        &self,
        session: &LaneBSession,
        op: &mut (dyn FnMut(&mut VerifiedOwnerReadTx<'_>) -> Result<(), ServerError> + Send),
    ) -> Result<(), ServerError> {
        let mut client =
            Client::connect(&self.0, NoTls).map_err(|_| ServerError::DatabaseUnavailable)?;
        client
            .execute("SET ROLE atago_owner_reader", &[])
            .map_err(|_| ServerError::DatabasePermissionDenied)?;
        let mut tx = begin_owner_read_tx(&mut client, session)?;
        op(&mut tx)?;
        tx.commit()
    }
}

pub fn id(kind: u8, tag: u8, n: u8, k: u8) -> [u8; UUID_LEN] {
    let mut b = [tag; UUID_LEN];
    b[0] = kind;
    b[14] = n;
    b[15] = k;
    b
}

pub fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn admin_client() -> Result<Client, Box<dyn std::error::Error>> {
    Ok(Client::connect(
        &std::env::var("ATAGO_TEST_DATABASE_URL")?,
        NoTls,
    )?)
}

fn db_config(user: &str) -> Result<ServerDbConfig, Box<dyn std::error::Error>> {
    let url = std::env::var("ATAGO_TEST_DATABASE_URL")?;
    let (mut host, mut port, mut dbname) = (String::new(), 5432u16, String::new());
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

pub fn make_cbor(
    mut entries: Vec<(&str, CborValue<'_>)>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    entries.sort_by(|(a, _), (b, _)| {
        a.len()
            .cmp(&b.len())
            .then_with(|| a.as_bytes().cmp(b.as_bytes()))
    });
    Ok(encode(&CborValue::Map(entries))?)
}

pub fn map_text(raw: &[u8], key: &str) -> Option<String> {
    let Ok(CborValue::Map(entries)) = decode_deterministic(raw) else {
        return None;
    };
    entries.into_iter().find_map(|(k, v)| match (k, v) {
        (k, CborValue::Text(s)) if k == key => Some(s.to_owned()),
        _ => None,
    })
}

pub fn map_uint(raw: &[u8], key: &str) -> Option<u64> {
    let Ok(CborValue::Map(entries)) = decode_deterministic(raw) else {
        return None;
    };
    entries.into_iter().find_map(|(k, v)| match (k, v) {
        (k, CborValue::Uint(u)) if k == key => Some(u),
        _ => None,
    })
}

pub fn make_rt() -> Result<tokio::runtime::Runtime, Box<dyn std::error::Error>> {
    Ok(tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?)
}

pub fn post_cbor(
    rt: &tokio::runtime::Runtime,
    app: &Router,
    route: &str,
    tid: [u8; 16],
    dev: [u8; 16],
    sess: [u8; 16],
    body: Vec<u8>,
) -> CborResp {
    rt.block_on(async {
        let req = Request::builder()
            .method("POST")
            .uri(route)
            .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
            .header(HEADER_TENANT_ID, hex_bytes(&tid))
            .header(HEADER_DEVICE_ID, hex_bytes(&dev))
            .header(AUTHORIZATION, format!("Bearer {}", hex_bytes(&sess)))
            .body(Body::from(body))?;
        let resp = app.clone().oneshot(req).await?;
        let status = resp.status();
        let bytes = resp.into_body().collect().await?.to_bytes().to_vec();
        Ok((status, bytes))
    })
}

pub fn post_wh(
    rt: &tokio::runtime::Runtime,
    app: &Router,
    headers: &[atago_server::payment_gateway_types::GatewayWebhookHeader],
    body: Vec<u8>,
) -> CborResp {
    rt.block_on(async {
        let mut rb = Request::builder()
            .method("POST")
            .uri("/v1/webhooks/ppob/mock_ppob");
        for h in headers {
            rb = rb.header(h.name.as_str(), h.value.as_str());
        }
        let resp = app.clone().oneshot(rb.body(Body::from(body))?).await?;
        let status = resp.status();
        let bytes = resp.into_body().collect().await?.to_bytes().to_vec();
        Ok((status, bytes))
    })
}

pub struct Fixture {
    pub tid: [u8; 16],
    pub loc_id: [u8; 16],
    pub pos_dev: [u8; 16],
    pub settler_dev: [u8; 16],
    pub settler_actor: [u8; 16],
    pub owner_sess: [u8; 16],
    pub pos_sess: [u8; 16],
    pub worker_sess: [u8; 16],
    pub owner_pub: [u8; ED25519_PUBKEY_LEN],
    pub settler_signer: Arc<InMemorySettlerSigner>,
}

pub fn seed_fixture(admin: &mut Client, tag: u8) -> Result<Fixture, Box<dyn std::error::Error>> {
    let (tid, loc_id) = (id(0x10, tag, 0, 1), id(0x20, tag, 0, 1));
    let (pos_dev, settler_dev) = (id(0x30, tag, 0, 1), id(0x31, tag, 0, 2));
    let (owner_actor, settler_actor) = (id(0x40, tag, 0, 1), id(0x42, tag, 0, 3));
    let (owner_sess, pos_sess, worker_sess) = (
        id(0x50, tag, 0, 1),
        id(0x52, tag, 0, 3),
        id(0x53, tag, 0, 4),
    );
    let owner_sk = SigningKey::from_bytes(&[tag.wrapping_add(0x40); 32]);
    let owner_pub = owner_sk.verifying_key().to_bytes();
    let settler_signer = Arc::new(InMemorySettlerSigner::new(
        settler_dev,
        tag.wrapping_add(0x60),
    )?);
    let seal_pub = SigningKey::from_bytes(&SEAL_SEED)
        .verifying_key()
        .to_bytes();
    admin.execute("INSERT INTO atago.tenants (tenant_id, name) VALUES ($1::text::uuid, $2) ON CONFLICT DO NOTHING", &[&hex_bytes(&tid), &format!("ppob-e2e-{tag}")])?;
    admin.execute("INSERT INTO atago.server_seal_keys (key_id, ed25519_pub, is_active) VALUES ($1, $2, true) ON CONFLICT (key_id) DO NOTHING", &[&SEAL_KEY_ID, &seal_pub.as_slice()])?;
    admin.execute("INSERT INTO atago.tenant_devices (tenant_id, device_id, device_kind, ed25519_pub, mldsa65_pub, lease_expires_at, status) VALUES ($1::text::uuid, $2::text::uuid, 'OFFLINE_VAULT', $3, $4, now() + interval '7 days', 'ACTIVE') ON CONFLICT DO NOTHING", &[&hex_bytes(&tid), &hex_bytes(&pos_dev), &[0x11u8; 32].as_slice(), &vec![0x22u8; 1952].as_slice()])?;
    admin.execute("INSERT INTO atago.tenant_devices (tenant_id, device_id, device_kind, ed25519_pub, mldsa65_pub, lease_expires_at, status) VALUES ($1::text::uuid, $2::text::uuid, 'OFFLINE_VAULT', $3, $4, now() + interval '7 days', 'ACTIVE') ON CONFLICT DO NOTHING", &[&hex_bytes(&tid), &hex_bytes(&settler_dev), &settler_signer.dev_ed.verifying_key().to_bytes().as_slice(), &settler_signer.dev_mldsa.public_key_bytes().to_vec().as_slice()])?;
    admin.execute("INSERT INTO atago.actors (tenant_id, actor_id, role_name, ed25519_pub, status) VALUES ($1::text::uuid, $2::text::uuid, 'OWNER', $3, 'ACTIVE') ON CONFLICT DO NOTHING", &[&hex_bytes(&tid), &hex_bytes(&owner_actor), &owner_pub.as_slice()])?;
    admin.execute("INSERT INTO atago.actors (tenant_id, actor_id, role_name, ed25519_pub, status) VALUES ($1::text::uuid, $2::text::uuid, 'OWNER', $3, 'ACTIVE') ON CONFLICT DO NOTHING", &[&hex_bytes(&tid), &hex_bytes(&settler_actor), &settler_signer.actor_ed.verifying_key().to_bytes().as_slice()])?;
    let now_us: i64 = admin
        .query_one(
            "SELECT floor(extract(epoch FROM now()) * 1000000)::bigint",
            &[],
        )?
        .get(0);
    let cert_cbor = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("tenant_id", CborValue::Bytes(&tid)),
        ("actor_id", CborValue::Bytes(&settler_actor)),
        ("actions", CborValue::TextList(vec!["ppob_settled"])),
        (
            "not_before",
            CborValue::Uint(u64::try_from(now_us - DAY_US)?),
        ),
        (
            "not_after",
            CborValue::Uint(u64::try_from(now_us + 7 * DAY_US)?),
        ),
    ]))?;
    let mut pre = Vec::from(CAP_CERT_PREFIX);
    pre.extend_from_slice(&cert_cbor);
    let sig = owner_sk.sign(&pre).to_bytes();
    admin.execute("INSERT INTO atago.capability_certs (tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519) VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5) ON CONFLICT DO NOTHING", &[&hex_bytes(&tid), &hex_bytes(&id(0x60, tag, 0, 1)), &hex_bytes(&settler_actor), &cert_cbor.as_slice(), &sig.as_slice()])?;
    admin.execute("INSERT INTO atago.sessions (session_id, tenant_id, actor_id, device_id, role_name, expires_at) VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, 'OWNER', now() + interval '1 day') ON CONFLICT DO NOTHING", &[&hex_bytes(&owner_sess), &hex_bytes(&tid), &hex_bytes(&owner_actor), &hex_bytes(&pos_dev)])?;
    admin.execute("INSERT INTO atago.sessions (session_id, tenant_id, actor_id, device_id, role_name, expires_at) VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, 'API', now() + interval '1 day') ON CONFLICT DO NOTHING", &[&hex_bytes(&pos_sess), &hex_bytes(&tid), &hex_bytes(&owner_actor), &hex_bytes(&pos_dev)])?;
    admin.execute("INSERT INTO atago.sessions (session_id, tenant_id, actor_id, device_id, role_name, expires_at) VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, 'WORKER', now() + interval '1 day') ON CONFLICT DO NOTHING", &[&hex_bytes(&worker_sess), &hex_bytes(&tid), &hex_bytes(&settler_actor), &hex_bytes(&settler_dev)])?;
    Ok(Fixture {
        tid,
        loc_id,
        pos_dev,
        settler_dev,
        settler_actor,
        owner_sess,
        pos_sess,
        worker_sess,
        owner_pub,
        settler_signer,
    })
}

pub fn build_app(
    fix: &Fixture,
    mock: Arc<MockSimPpobBiller>,
) -> Result<Router, Box<dyn std::error::Error>> {
    let mut reg = PpobBillerRegistry::new(ServerRuntimeProfile::TestSimulation);
    reg.register(mock as Arc<dyn PpobBillerPort>)?;
    let url = std::env::var("ATAGO_TEST_DATABASE_URL")?;
    let state = ServerAppState::new(Arc::new(PostgresApiConnector::from_config(db_config(
        "atago_api_user",
    )?)?))
    .with_tls_enabled(true)
    .with_auth_connector(Arc::new(PostgresAuthConnector::from_config(db_config(
        "atago_auth_user",
    )?)?))
    .with_owner_report_connector(Arc::new(TestOwnerConnector(url)))
    .with_ppob_registry(Arc::new(reg))
    .with_settler_signer(Arc::clone(&fix.settler_signer) as Arc<dyn VirtualTerminalSigner>);
    Ok(build_jalur_a_router(state))
}

pub fn run_real_admit_batch(
    fix: &Fixture,
    now_us: i64,
) -> Result<usize, Box<dyn std::error::Error>> {
    let mut worker_client = Client::connect(&std::env::var("ATAGO_TEST_DATABASE_URL")?, NoTls)?;
    worker_client.execute("SET ROLE atago_admit", &[])?;
    let mut reg = TypeRegistry::new();
    register_12b4_types(&mut reg)?;
    let mut owners = BTreeMap::new();
    owners.insert(fix.tid, fix.owner_pub);
    let clock = TestClock(now_us);
    let signer = TestSealSigner(SigningKey::from_bytes(&SEAL_SEED));
    let owner_map = WorkerOwnerMap(owners);
    let reject_log = DiscardRejectLog;
    let deps = BatchDeps {
        registry: &reg,
        owner_keys: &owner_map,
        clock: &clock,
        offline_policy: OfflinePolicy::default(),
        signer: &signer,
        log: &reject_log,
        max_pending_per_tenant: DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: StuckAlarmThresholds {
            max_age_secs: DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };
    let report = process_batch(
        &mut worker_client,
        &WorkerSession {
            session_id: fix.worker_sess,
            tenant_id: fix.tid,
        },
        "ppob-e2e-worker",
        &deps,
    )?;
    Ok(report.claimed)
}

pub fn cbor_profile(
    profile_id: &[u8; 16],
    loc_id: &[u8; 16],
    routing: &str,
    sub_agent: &str,
    lifecycle: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    make_cbor(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("profile_id", CborValue::Bytes(profile_id)),
        ("location_id", CborValue::Bytes(loc_id)),
        ("routing_mode", CborValue::Text(routing)),
        (
            "biller_provider_code",
            CborValue::Text(MOCK_PPOB_PROVIDER_CODE),
        ),
        ("provider_sub_agent_id", CborValue::Text(sub_agent)),
        ("topup_va_display", CborValue::Text("8800112233")),
        ("lifecycle_status", CborValue::Text(lifecycle)),
    ])
}

pub fn cbor_sku(
    code: &str,
    kind: &str,
    vendor_sku: &str,
    cost: u64,
    sell: Option<u64>,
    admin: u64,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut m = vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("product_code", CborValue::Text(code)),
        ("product_kind", CborValue::Text(kind)),
        (
            "biller_provider_code",
            CborValue::Text(MOCK_PPOB_PROVIDER_CODE),
        ),
        ("vendor_sku_code", CborValue::Text(vendor_sku)),
        ("latest_biller_cost_minor", CborValue::Uint(cost)),
        ("customer_admin_minor", CborValue::Uint(admin)),
        ("is_active", CborValue::Uint(1)),
    ];
    if let Some(s) = sell {
        m.push(("sell_price_minor", CborValue::Uint(s)));
    }
    make_cbor(m)
}

pub fn cbor_prepaid_exec(
    intent_id: &[u8; 16],
    profile_id: &[u8; 16],
    loc_id: &[u8; 16],
    code: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    make_cbor(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("intent_id", CborValue::Bytes(intent_id)),
        ("product_kind", CborValue::Text("PREPAID")),
        ("profile_id", CborValue::Bytes(profile_id)),
        ("location_id", CborValue::Bytes(loc_id)),
        ("product_code", CborValue::Text(code)),
        ("raw_customer_target", CborValue::Text("081234567890")),
    ])
}
