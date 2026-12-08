//! Unit, HTTP router, and live PostgreSQL E2E tests for Phase 9B-2 VT events (ADR-0129).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use atago_admit::batch_ports::{RejectLog, ServerClock};
use atago_admit::constants::{DEFAULT_MAX_PENDING_PER_TENANT, DEFAULT_STUCK_ALARM_MAX_AGE_SECS};
use atago_admit::error::WorkerError;
use atago_admit::owner_keys::TrustedOwnerKeys;
use atago_admit::process_batch::{process_batch, BatchDeps};
use atago_admit::process_event::{Completion, EventResult};
use atago_admit::session::WorkerSession;
use atago_admit::signer::SealSigner;
use atago_admit::worker_config::StuckAlarmThresholds;
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::clock_drift_check::OfflinePolicy;
use atago_core::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, ED25519_PUBKEY_LEN, HASH_LEN, KEY_ACCOUNT_CODE,
    KEY_ACTOR_ID, KEY_AMOUNT_MINOR, KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_REVERSAL_OF,
    MIN_SCHEMA_VERSION, MLDSA65_SEED_LEN, UUID_LEN,
};
use atago_core::decision::RejectCode;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId};
use atago_core::payload::encode_validated_payload;
use atago_core::ports::EntropyPort;
use atago_core::signer::{DeviceMldsaSignerPort, SoftwareMldsa65DeviceSigner};
use atago_core::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};
use atago_server::api_error::ServerError;
use atago_server::http_transport::{
    build_jalur_a_router, ApiDbConnector, ServerAppState, CONTENT_ENCODING_ZSTD, HEADER_DEVICE_ID,
    HEADER_TENANT_ID, MEDIA_TYPE_CBOR, ROUTE_LANE_B_VT_CHALLENGE, ROUTE_LANE_B_VT_DEVICE_ENROLL,
    ROUTE_LANE_B_VT_EVENTS, ROUTE_LANE_B_VT_POLICY, ROUTE_LANE_B_WEBAUTHN_REGISTER,
};
use atago_server::lane_b_session::{AuthDbConnector, LaneBSession, VerifiedLaneBTx};
use atago_server::lane_b_vt_events::{
    decode_vt_event_request, encode_vt_event_reply, VtEventReply, MAX_VT_EVENT_BODY_BYTES,
    MAX_VT_EVENT_PAYLOAD_BYTES,
};
use atago_server::owner_keys::OwnerPubResolver;
use atago_server::session::{ApiSession, VerifiedApiTx};
use atago_server::tls_server::{
    DbSslMode, PostgresApiConnector, PostgresAuthConnector, ServerDbConfig,
};
use atago_server::vt_signer::{
    encode_base64_standard, format_vt_key_id, parse_vt_openbao_url, OpenBaoVirtualTerminalSigner,
    OpenBaoVtConfig, VtOpenBaoEndpoint, VtTransitTransport, VtTransitTransportError,
    DEFAULT_ACTOR_ED25519_PREFIX, DEFAULT_DEVICE_ED25519_PREFIX, DEFAULT_DEVICE_MLDSA65_PREFIX,
    DEFAULT_VT_TRANSIT_MOUNT,
};
use atago_server::webauthn::base64url_encode_nopad;
use atago_server::wire_cbor::WIRE_SCHEMA_V1;
use axum::body::Body;
use axum::http::header::{
    AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, STRICT_TRANSPORT_SECURITY,
};
use axum::http::{Request, StatusCode};
use ed25519_dalek::{Signer as _, SigningKey};
use http_body_util::BodyExt;
use openssl::bn::BigNumContext;
use openssl::ec::{EcGroup, EcKey, PointConversionForm};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::sha::sha256;
use openssl::sign::Signer;
use postgres::{Client, NoTls, Transaction};
use tower::ServiceExt;
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const CAP_CERT_PREFIX: &[u8] = b"ATAGO_CAP_CERT_V1:";
const ORIGIN: &str = "https://pos.atago.example";
const RP_ID: &str = "pos.atago.example";
const HOUR_US: i64 = 3_600 * 1_000_000;
const SEAL_KEY_ID: &str = "test-seal-9b2";
const SEAL_SEED: [u8; 32] = [0x94; 32];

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
        if let Ok(mut guard) = self.calls.lock() {
            *guard += 1;
        }
        Err(ServerError::SessionNotActive)
    }

    fn run_lane_b_auth_tx_dyn(
        &self,
        _op: &mut (dyn FnMut(&mut Transaction<'_>) -> Result<(), ServerError> + Send),
    ) -> Result<(), ServerError> {
        if let Ok(mut guard) = self.calls.lock() {
            *guard += 1;
        }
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

struct MockVtTransport {
    dev_ed: SigningKey,
    dev_mldsa: SoftwareMldsa65DeviceSigner,
    actor_keys: BTreeMap<String, SigningKey>,
    expected_dev_ed_key: String,
    expected_dev_mldsa_key: String,
    force_fail: AtomicBool,
    entropy: Mutex<SeqEntropy>,
}

impl MockVtTransport {
    fn decode_input_b64(&self, body_json: &str) -> Result<Vec<u8>, VtTransitTransportError> {
        let needle = "\"input\":\"";
        let start = body_json
            .find(needle)
            .ok_or(VtTransitTransportError::MalformedHttpResponse)?
            + needle.len();
        let rest = body_json
            .get(start..)
            .ok_or(VtTransitTransportError::MalformedHttpResponse)?;
        let end = rest
            .find('"')
            .ok_or(VtTransitTransportError::MalformedHttpResponse)?;
        let b64 = rest
            .get(..end)
            .ok_or(VtTransitTransportError::MalformedHttpResponse)?;
        decode_standard_b64_test(b64).ok_or(VtTransitTransportError::MalformedHttpResponse)
    }
}

impl VtTransitTransport for MockVtTransport {
    fn post_sign(
        &self,
        _endpoint: &VtOpenBaoEndpoint,
        request_path: &str,
        _token: &str,
        body_json: &str,
    ) -> Result<String, VtTransitTransportError> {
        if self.force_fail.load(Ordering::Relaxed) {
            return Err(VtTransitTransportError::HttpStatus { status: 503 });
        }
        let preimage = self.decode_input_b64(body_json)?;
        let sig_bytes: Vec<u8> = if request_path.ends_with(&self.expected_dev_ed_key) {
            self.dev_ed.sign(&preimage).to_bytes().to_vec()
        } else if request_path.ends_with(&self.expected_dev_mldsa_key) {
            let mut ent = self
                .entropy
                .lock()
                .map_err(|_| VtTransitTransportError::NetworkOrTimeout)?;
            self.dev_mldsa
                .sign_device_preimage_mldsa65(&preimage, &mut *ent)
                .map_err(|_| VtTransitTransportError::NetworkOrTimeout)?
                .to_vec()
        } else {
            let matched = self
                .actor_keys
                .iter()
                .find(|(k, _)| request_path.ends_with(k.as_str()));
            match matched {
                Some((_, sk)) => sk.sign(&preimage).to_bytes().to_vec(),
                None => return Err(VtTransitTransportError::HttpStatus { status: 404 }),
            }
        };
        let b64 = encode_base64_standard(&sig_bytes);
        Ok(format!(r#"{{"data":{{"signature":"vault:v1:{b64}"}}}}"#))
    }
}

struct ArcVtTransport(Arc<MockVtTransport>);

impl VtTransitTransport for ArcVtTransport {
    fn post_sign(
        &self,
        endpoint: &VtOpenBaoEndpoint,
        request_path: &str,
        token: &str,
        body_json: &str,
    ) -> Result<String, VtTransitTransportError> {
        self.0.post_sign(endpoint, request_path, token, body_json)
    }
}

fn decode_standard_b64_test(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = (idx + 1) * 4 == bytes.len();
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        if chunk[2] == b'=' && chunk[3] == b'=' && is_last {
            out.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' && is_last {
            let c = val(chunk[2])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = val(chunk[2])?;
            let d = val(chunk[3])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Some(out)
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

fn decode_map<'a>(
    val: &'a CborValue<'a>,
) -> Result<&'a [(&'a str, CborValue<'a>)], Box<dyn std::error::Error>> {
    match val {
        CborValue::Map(items) => Ok(items.as_slice()),
        other => Err(format!("expected CBOR map, got {other:?}").into()),
    }
}

fn map_bytes(
    entries: &[(&str, CborValue<'_>)],
    key: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    match entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v) {
        Some(CborValue::Bytes(b)) => Ok(b.to_vec()),
        other => Err(format!("missing bytes for {key}: {other:?}").into()),
    }
}

fn map_u64(
    entries: &[(&str, CborValue<'_>)],
    key: &str,
) -> Result<u64, Box<dyn std::error::Error>> {
    match entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v) {
        Some(CborValue::Uint(v)) => Ok(*v),
        other => Err(format!("missing uint for {key}: {other:?}").into()),
    }
}

struct P256Pair {
    pkey: PKey<Private>,
    cose_pubkey: Vec<u8>,
}

fn generate_p256_cose_pair() -> Result<P256Pair, Box<dyn std::error::Error>> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let ec = EcKey::generate(&group)?;
    let mut ctx = BigNumContext::new()?;
    let uncompressed =
        ec.public_key()
            .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)?;
    let x = uncompressed.get(1..33).ok_or("bad x")?;
    let y = uncompressed.get(33..65).ok_or("bad y")?;
    let mut cose = Vec::with_capacity(77);
    cose.push(0xa5);
    cose.extend_from_slice(&[0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
    cose.extend_from_slice(x);
    cose.extend_from_slice(&[0x22, 0x58, 0x20]);
    cose.extend_from_slice(y);
    Ok(P256Pair {
        pkey: PKey::from_ec_key(ec)?,
        cose_pubkey: cose,
    })
}

fn cose_eddsa_bytes(pub_key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(42);
    out.push(0xa4);
    out.extend_from_slice(&[0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20]);
    out.extend_from_slice(pub_key);
    out
}

fn build_auth_data(rp_id: &str, flags: u8, sign_count: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(37);
    out.extend_from_slice(&sha256(rp_id.as_bytes()));
    out.push(flags);
    out.extend_from_slice(&sign_count.to_be_bytes());
    out
}

fn build_client_data(challenge: &[u8], origin: &str) -> Vec<u8> {
    let ch = base64url_encode_nopad(challenge);
    format!(
        "{{\"type\":\"webauthn.get\",\"challenge\":\"{ch}\",\"origin\":\"{origin}\",\"crossOrigin\":false}}"
    )
    .into_bytes()
}

type Es256SigTuple = (Vec<u8>, Vec<u8>, Vec<u8>);

fn sign_es256_assertion(
    pkey: &PKey<Private>,
    rp_id: &str,
    origin: &str,
    challenge: &[u8],
    flags: u8,
    sign_count: u32,
) -> Result<Es256SigTuple, Box<dyn std::error::Error>> {
    let auth_data = build_auth_data(rp_id, flags, sign_count);
    let client_data = build_client_data(challenge, origin);
    let client_hash = sha256(&client_data);
    let mut signed = Vec::with_capacity(auth_data.len() + client_hash.len());
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(&client_hash);
    let mut signer = Signer::new(MessageDigest::sha256(), pkey)?;
    signer.update(&signed)?;
    let sig = signer.sign_to_vec()?;
    Ok((auth_data, client_data, sig))
}

fn sign_eddsa_assertion(
    sk: &SigningKey,
    rp_id: &str,
    origin: &str,
    challenge: &[u8],
    flags: u8,
    sign_count: u32,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let auth_data = build_auth_data(rp_id, flags, sign_count);
    let client_data = build_client_data(challenge, origin);
    let client_hash = sha256(&client_data);
    let mut signed = Vec::with_capacity(auth_data.len() + client_hash.len());
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(&client_hash);
    let sig = sk.sign(&signed).to_bytes().to_vec();
    (auth_data, client_data, sig)
}

struct AssertionWire<'a> {
    actor_id: &'a [u8; UUID_LEN],
    challenge_id: &'a [u8],
    credential_id: &'a [u8],
    auth_data: &'a [u8],
    client_data: &'a [u8],
    signature: &'a [u8],
}

fn encode_vt_event_cbor(
    tenant_id: &[u8; UUID_LEN],
    device_id: &[u8; UUID_LEN],
    event_id: &[u8; UUID_LEN],
    payload: &[u8],
    actor: &AssertionWire<'_>,
    approver: Option<&AssertionWire<'_>>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut pairs = vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("tenant_id", CborValue::Bytes(tenant_id)),
        ("device_id", CborValue::Bytes(device_id)),
        ("event_id", CborValue::Bytes(event_id)),
        ("actor_id", CborValue::Bytes(actor.actor_id)),
        ("payload", CborValue::Bytes(payload)),
        ("actor_challenge_id", CborValue::Bytes(actor.challenge_id)),
        ("actor_credential_id", CborValue::Bytes(actor.credential_id)),
        (
            "actor_authenticator_data",
            CborValue::Bytes(actor.auth_data),
        ),
        (
            "actor_client_data_json",
            CborValue::Bytes(actor.client_data),
        ),
        ("actor_signature", CborValue::Bytes(actor.signature)),
    ];
    if let Some(app) = approver {
        pairs.push(("approver_actor_id", CborValue::Bytes(app.actor_id)));
        pairs.push(("approver_challenge_id", CborValue::Bytes(app.challenge_id)));
        pairs.push((
            "approver_credential_id",
            CborValue::Bytes(app.credential_id),
        ));
        pairs.push((
            "approver_authenticator_data",
            CborValue::Bytes(app.auth_data),
        ));
        pairs.push((
            "approver_client_data_json",
            CborValue::Bytes(app.client_data),
        ));
        pairs.push(("approver_signature", CborValue::Bytes(app.signature)));
    }
    Ok(encode(&CborValue::Map(pairs))?)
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

fn build_journal_payload(
    event_type: &str,
    actor_id: &[u8; UUID_LEN],
    entry_seed: u8,
    reversal_of: Option<&[u8; UUID_LEN]>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let e_deb = id(0x1E, entry_seed, 0, 1);
    let e_cre = id(0x1E, entry_seed, 0, 2);
    let mut body_items = vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id)),
        (
            KEY_ENTRIES,
            CborValue::MapList(vec![
                vec![
                    (KEY_ENTRY_ID, CborValue::Bytes(&e_deb)),
                    (KEY_ACCOUNT_CODE, CborValue::Text("CASH")),
                    (KEY_DIRECTION, CborValue::Text(DIRECTION_DEBIT)),
                    (KEY_AMOUNT_MINOR, CborValue::Uint(2_500)),
                ],
                vec![
                    (KEY_ENTRY_ID, CborValue::Bytes(&e_cre)),
                    (KEY_ACCOUNT_CODE, CborValue::Text("SALES")),
                    (KEY_DIRECTION, CborValue::Text(DIRECTION_CREDIT)),
                    (KEY_AMOUNT_MINOR, CborValue::Uint(2_500)),
                ],
            ]),
        ),
    ];
    if let Some(parent) = reversal_of {
        body_items.push((KEY_REVERSAL_OF, CborValue::Bytes(parent)));
    }
    let body_cbor = encode(&CborValue::Map(body_items))?;
    Ok(encode_validated_payload(
        MIN_SCHEMA_VERSION,
        event_type,
        &body_cbor,
        &ActorId::from_bytes(*actor_id),
    )?)
}

type TestSignerPair = (
    Arc<OpenBaoVirtualTerminalSigner<ArcVtTransport>>,
    Arc<MockVtTransport>,
);

fn make_test_signer(
    tenant_id: [u8; UUID_LEN],
    vt_device_id: [u8; UUID_LEN],
    vt_dev_ed: SigningKey,
    vt_dev_mldsa: SoftwareMldsa65DeviceSigner,
    actor_keys: BTreeMap<String, SigningKey>,
) -> Result<TestSignerPair, Box<dyn std::error::Error>> {
    let transport = Arc::new(MockVtTransport {
        dev_ed: vt_dev_ed,
        dev_mldsa: vt_dev_mldsa,
        actor_keys,
        expected_dev_ed_key: format_vt_key_id(
            DEFAULT_DEVICE_ED25519_PREFIX,
            &tenant_id,
            &vt_device_id,
        ),
        expected_dev_mldsa_key: format_vt_key_id(
            DEFAULT_DEVICE_MLDSA65_PREFIX,
            &tenant_id,
            &vt_device_id,
        ),
        force_fail: AtomicBool::new(false),
        entropy: Mutex::new(SeqEntropy(17)),
    });
    let cfg = OpenBaoVtConfig {
        endpoint: parse_vt_openbao_url("http://127.0.0.1:8200")?,
        mount: DEFAULT_VT_TRANSIT_MOUNT.to_owned(),
        device_ed25519_prefix: DEFAULT_DEVICE_ED25519_PREFIX.to_owned(),
        device_mldsa65_prefix: DEFAULT_DEVICE_MLDSA65_PREFIX.to_owned(),
        actor_ed25519_prefix: DEFAULT_ACTOR_ED25519_PREFIX.to_owned(),
        token: Zeroizing::new("vt-test-token".to_owned()),
    };
    let signer = Arc::new(OpenBaoVirtualTerminalSigner::with_transport(
        cfg,
        ArcVtTransport(Arc::clone(&transport)),
    ));
    Ok((signer, transport))
}

#[test]
fn vt_event_cbor_codec_and_validation_bounds() -> TestResult {
    let tid = id(0x10, 0x09, 0, 1);
    let did = id(0x20, 0x09, 0, 1);
    let eid = id(0x30, 0x09, 0, 1);
    let act_id = id(0x40, 0x09, 0, 1);
    let app_id = id(0x40, 0x09, 0, 2);
    let act_ch = id(0x50, 0x09, 0, 1);
    let app_ch = id(0x50, 0x09, 0, 2);

    let act_wire = AssertionWire {
        actor_id: &act_id,
        challenge_id: &act_ch,
        credential_id: &[0x11; 24],
        auth_data: &[0x22; 37],
        client_data: b"{\"type\":\"webauthn.get\"}",
        signature: &[0x33; 64],
    };
    let app_wire = AssertionWire {
        actor_id: &app_id,
        challenge_id: &app_ch,
        credential_id: &[0x44; 24],
        auth_data: &[0x55; 37],
        client_data: b"{\"type\":\"webauthn.get\"}",
        signature: &[0x66; 64],
    };

    let raw_single = encode_vt_event_cbor(&tid, &did, &eid, b"payload", &act_wire, None)?;
    let dec_single = decode_vt_event_request(&raw_single)?;
    assert_eq!(dec_single.tenant_id, tid);
    assert_eq!(dec_single.actor.actor_id, act_id);
    assert!(dec_single.approver.is_none());

    let raw_dual = encode_vt_event_cbor(&tid, &did, &eid, b"payload", &act_wire, Some(&app_wire))?;
    let dec_dual = decode_vt_event_request(&raw_dual)?;
    assert_eq!(dec_dual.approver.as_ref().map(|a| a.actor_id), Some(app_id));

    // Same actor & approver fails domain rule
    let same_actor_wire = AssertionWire {
        actor_id: &act_id,
        ..app_wire
    };
    let raw_same_actor = encode_vt_event_cbor(
        &tid,
        &did,
        &eid,
        b"payload",
        &act_wire,
        Some(&same_actor_wire),
    )?;
    assert_eq!(
        decode_vt_event_request(&raw_same_actor),
        Err(ServerError::DomainRuleRejected)
    );

    // Same challenge fails domain rule
    let same_ch_wire = AssertionWire {
        challenge_id: &act_ch,
        ..app_wire
    };
    let raw_same_ch =
        encode_vt_event_cbor(&tid, &did, &eid, b"payload", &act_wire, Some(&same_ch_wire))?;
    assert_eq!(
        decode_vt_event_request(&raw_same_ch),
        Err(ServerError::DomainRuleRejected)
    );

    // Unpaired approver field fails
    let unpaired = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("tenant_id", CborValue::Bytes(&tid)),
        ("device_id", CborValue::Bytes(&did)),
        ("event_id", CborValue::Bytes(&eid)),
        ("actor_id", CborValue::Bytes(&act_id)),
        ("payload", CborValue::Bytes(b"p")),
        ("actor_challenge_id", CborValue::Bytes(&act_ch)),
        ("actor_credential_id", CborValue::Bytes(&[0x11; 24])),
        ("actor_authenticator_data", CborValue::Bytes(&[0x22; 37])),
        ("actor_client_data_json", CborValue::Bytes(b"{}")),
        ("actor_signature", CborValue::Bytes(&[0x33; 64])),
        ("approver_actor_id", CborValue::Bytes(&app_id)),
    ]))?;
    assert_eq!(
        decode_vt_event_request(&unpaired),
        Err(ServerError::UnpairedApproverFields)
    );

    // Empty and oversized payload rejected
    let empty_payload = encode_vt_event_cbor(&tid, &did, &eid, b"", &act_wire, None)?;
    assert_eq!(
        decode_vt_event_request(&empty_payload),
        Err(ServerError::InvalidFieldLength { field: "payload" })
    );
    let big_payload = vec![0xAAu8; MAX_VT_EVENT_PAYLOAD_BYTES + 1];
    let big_cbor = encode_vt_event_cbor(&tid, &did, &eid, &big_payload, &act_wire, None)?;
    assert_eq!(
        decode_vt_event_request(&big_cbor),
        Err(ServerError::InvalidFieldLength { field: "payload" })
    );

    // Reply encoding roundtrip
    let reply = VtEventReply {
        tenant_id: tid,
        device_id: did,
        event_id: eid,
        device_prev_hash: [0x01; HASH_LEN],
        device_head_hash: [0x02; HASH_LEN],
        occurred_at_us: 1_760_000_000_000_000,
        actor_witness_id: id(0x60, 0x09, 0, 1),
        approver_witness_id: Some(id(0x60, 0x09, 0, 2)),
        server_now_micros: 1_760_000_000_000_123,
    };
    let encoded_reply = encode_vt_event_reply(&reply)?;
    let dec = decode_deterministic(&encoded_reply)?;
    let entries = decode_map(&dec)?;
    assert_eq!(
        map_bytes(entries, "device_head_hash")?,
        vec![0x02; HASH_LEN]
    );
    assert_eq!(
        map_bytes(entries, "approver_witness_id")?,
        id(0x60, 0x09, 0, 2).to_vec()
    );
    assert_eq!(map_u64(entries, "occurred_at_us")?, 1_760_000_000_000_000);
    Ok(())
}

#[test]
fn vt_events_router_fails_closed_without_tls_signer_or_valid_headers() -> TestResult {
    let tid = id(0x10, 0x0A, 0, 1);
    let did = id(0x20, 0x0A, 0, 1);
    let vt_dev_ed = SigningKey::from_bytes(&[0x41; 32]);
    let vt_dev_mldsa = SoftwareMldsa65DeviceSigner::new(
        DeviceId::from_bytes(did),
        Zeroizing::new([0x42; MLDSA65_SEED_LEN]),
    )?;
    let (signer, _) = make_test_signer(tid, did, vt_dev_ed, vt_dev_mldsa, BTreeMap::new())?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    let send = |state: ServerAppState<StubApi>,
                content_type: &str,
                encoding: Option<&str>,
                body: Vec<u8>|
     -> Result<StatusCode, Box<dyn std::error::Error>> {
        let app = build_jalur_a_router(state);
        let mut req = Request::builder()
            .method("POST")
            .uri(ROUTE_LANE_B_VT_EVENTS)
            .header(CONTENT_TYPE, content_type);
        if let Some(enc) = encoding {
            req = req.header(CONTENT_ENCODING, enc);
        }
        let resp = rt.block_on(app.oneshot(req.body(Body::from(body))?))?;
        Ok(resp.status())
    };

    // 1. TLS disabled -> 403
    let st_no_tls = ServerAppState::new(Arc::new(StubApi));
    assert_eq!(
        send(st_no_tls, MEDIA_TYPE_CBOR, None, vec![0xa0])?,
        StatusCode::FORBIDDEN
    );

    // 2. TLS enabled, missing auth connector -> 503
    let st_no_auth = ServerAppState::new(Arc::new(StubApi)).with_tls_enabled(true);
    assert_eq!(
        send(st_no_auth, MEDIA_TYPE_CBOR, None, vec![0xa0])?,
        StatusCode::SERVICE_UNAVAILABLE
    );

    // 3. Auth present, missing vt_signer -> 503
    let auth: Arc<dyn AuthDbConnector> = Arc::new(StubAuth {
        calls: Mutex::new(0),
    });
    let st_no_signer = ServerAppState::new(Arc::new(StubApi))
        .with_tls_enabled(true)
        .with_auth_connector(Arc::clone(&auth));
    assert_eq!(
        send(st_no_signer, MEDIA_TYPE_CBOR, None, vec![0xa0])?,
        StatusCode::SERVICE_UNAVAILABLE
    );

    // 4. With signer + origin: rejects bad headers & oversized body before touching DB
    let st_ready = ServerAppState::new(Arc::new(StubApi))
        .with_tls_enabled(true)
        .with_auth_connector(auth)
        .with_vt_signer(signer, ORIGIN);
    assert_eq!(
        send(st_ready.clone(), "application/json", None, vec![0xa0])?,
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    assert_eq!(
        send(
            st_ready.clone(),
            MEDIA_TYPE_CBOR,
            Some(CONTENT_ENCODING_ZSTD),
            vec![0xa0]
        )?,
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    assert_eq!(
        send(
            st_ready,
            MEDIA_TYPE_CBOR,
            None,
            vec![0x55; MAX_VT_EVENT_BODY_BYTES + 1]
        )?,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_lane_b.sh"]
fn live_postgres_vt_events_fido2_kms_and_admit_e2e() -> TestResult {
    let mut admin = connect_superuser()?;
    let tag = 0xD2u8;
    let tid = id(0x10, tag, 0, 1);
    let owner_dev_id = id(0x20, tag, 0, 1);
    let vt_dev_id = id(0x20, tag, 0, 2);
    let owner_actor_id = id(0x30, tag, 0, 1);
    let cashier_actor_id = id(0x30, tag, 0, 2);
    let manager_actor_id = id(0x30, tag, 0, 3);
    let owner_sess_id = id(0x50, tag, 0, 1);
    let worker_sess_id = id(0x50, tag, 0, 2);

    let owner_sk = SigningKey::from_bytes(&[0x71; 32]);
    let owner_pub = owner_sk.verifying_key().to_bytes();

    let owner_dev_ed = SigningKey::from_bytes(&[0x72; 32])
        .verifying_key()
        .to_bytes();
    let owner_dev_mldsa = SoftwareMldsa65DeviceSigner::new(
        DeviceId::from_bytes(owner_dev_id),
        Zeroizing::new([0x72; MLDSA65_SEED_LEN]),
    )?
    .public_key_bytes()
    .to_vec();

    let vt_dev_ed_sk = SigningKey::from_bytes(&[0x73; 32]);
    let vt_dev_ed_pub = vt_dev_ed_sk.verifying_key().to_bytes();
    let vt_dev_mldsa = SoftwareMldsa65DeviceSigner::new(
        DeviceId::from_bytes(vt_dev_id),
        Zeroizing::new([0x73; MLDSA65_SEED_LEN]),
    )?;
    let vt_dev_mldsa_pub = vt_dev_mldsa.public_key_bytes().to_vec();

    let owner_act_ed = SigningKey::from_bytes(&[0x74; 32])
        .verifying_key()
        .to_bytes();
    let cashier_ed_sk = SigningKey::from_bytes(&[0x75; 32]);
    let cashier_act_ed = cashier_ed_sk.verifying_key().to_bytes();
    let manager_ed_sk = SigningKey::from_bytes(&[0x76; 32]);
    let manager_act_ed = manager_ed_sk.verifying_key().to_bytes();

    let seal_signer = TestSealSigner::new();
    let seal_pub = SigningKey::from_bytes(&SEAL_SEED)
        .verifying_key()
        .to_bytes();
    let spb: &[u8] = &seal_pub;
    admin.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub) VALUES ($1, $2) ON CONFLICT (key_id) DO NOTHING",
        &[&SEAL_KEY_ID, &spb],
    )?;

    let tb: &[u8] = &tid;
    admin.execute(
        "INSERT INTO atago.tenants (tenant_id, name, vault_tier_policy)
         VALUES (encode($1::bytea, 'hex')::uuid, 'vt-events-e2e', 'STANDARD')
         ON CONFLICT (tenant_id) DO NOTHING",
        &[&tb],
    )?;
    let (odb, oeb, omb): (&[u8], &[u8], &[u8]) = (&owner_dev_id, &owner_dev_ed, &owner_dev_mldsa);
    admin.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, status, lease_expires_at)
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, 'ACTIVE', now() + interval '30 days')
         ON CONFLICT (tenant_id, device_id) DO NOTHING",
        &[&tb, &odb, &oeb, &omb],
    )?;

    for (aid, pk, role) in [
        (owner_actor_id, &owner_act_ed, "OWNER"),
        (cashier_actor_id, &cashier_act_ed, "CASHIER"),
        (manager_actor_id, &manager_act_ed, "OWNER"),
    ] {
        let (ab, pb): (&[u8], &[u8]) = (&aid, pk);
        admin.execute(
            "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status, role_name)
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', $4)
             ON CONFLICT (tenant_id, actor_id) DO NOTHING",
            &[&tb, &ab, &pb, &role],
        )?;
    }

    let db_now_us: i64 = admin
        .query_one(
            "SELECT (extract(epoch FROM clock_timestamp()) * 1000000)::bigint",
            &[],
        )?
        .get(0);

    for (idx, aid, actions) in [
        (1u8, cashier_actor_id, vec!["sale", "sale_reversal"]),
        (
            2u8,
            manager_actor_id,
            vec!["sale", "sale_reversal", "approve"],
        ),
    ] {
        let cert_id = id(0xCC, tag, 0, idx);
        let (cert_cbor, cert_sig) = sign_cap_cert(
            &owner_sk,
            &tid,
            &aid,
            &actions,
            db_now_us - 100 * HOUR_US,
            db_now_us + 100 * HOUR_US,
        )?;
        let (cb, ab, ccb, csb): (&[u8], &[u8], &[u8], &[u8]) =
            (&cert_id, &aid, &cert_cbor, &cert_sig);
        admin.execute(
            "INSERT INTO atago.capability_certs (tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519, issued_at)
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, $4, $5, now())
             ON CONFLICT (tenant_id, cert_id) DO NOTHING",
            &[&tb, &cb, &ab, &ccb, &csb],
        )?;
    }

    for (sid, aid, role) in [
        (owner_sess_id, owner_actor_id, "OWNER"),
        (worker_sess_id, owner_actor_id, "WORKER"),
    ] {
        let (sb, ab): (&[u8], &[u8]) = (&sid, &aid);
        admin.execute(
            "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at)
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, $5, now() + interval '1 hour')
             ON CONFLICT (session_id) DO NOTHING",
            &[&sb, &tb, &odb, &ab, &role],
        )?;
    }

    let mut actor_kms_keys = BTreeMap::new();
    actor_kms_keys.insert(
        format_vt_key_id(DEFAULT_ACTOR_ED25519_PREFIX, &tid, &cashier_actor_id),
        cashier_ed_sk,
    );
    actor_kms_keys.insert(
        format_vt_key_id(DEFAULT_ACTOR_ED25519_PREFIX, &tid, &manager_actor_id),
        manager_ed_sk,
    );
    let (vt_signer, mock_transport) =
        make_test_signer(tid, vt_dev_id, vt_dev_ed_sk, vt_dev_mldsa, actor_kms_keys)?;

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
            .with_owner_keys(Arc::new(FixedOwnerMap(tid, owner_pub)))
            .with_vt_signer(vt_signer, ORIGIN),
    );
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let post_owner =
        |uri: &str, body: Vec<u8>| -> Result<(StatusCode, Vec<u8>), Box<dyn std::error::Error>> {
            let resp = rt.block_on(
                app.clone().oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(uri)
                        .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                        .header(
                            AUTHORIZATION,
                            format!("Bearer {}", hex_bytes(&owner_sess_id)),
                        )
                        .header(HEADER_TENANT_ID, hex_bytes(&tid))
                        .header(HEADER_DEVICE_ID, hex_bytes(&owner_dev_id))
                        .body(Body::from(body))?,
                ),
            )?;
            assert!(resp.headers().contains_key(STRICT_TRANSPORT_SECURITY));
            let status = resp.status();
            let bytes = rt.block_on(resp.into_body().collect())?.to_bytes().to_vec();
            Ok((status, bytes))
        };

    let post_vt =
        |uri: &str, body: Vec<u8>| -> Result<(StatusCode, Vec<u8>), Box<dyn std::error::Error>> {
            let resp = rt.block_on(
                app.clone().oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(uri)
                        .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                        .body(Body::from(body))?,
                ),
            )?;
            assert!(resp.headers().contains_key(STRICT_TRANSPORT_SECURITY));
            let status = resp.status();
            let bytes = rt.block_on(resp.into_body().collect())?.to_bytes().to_vec();
            Ok((status, bytes))
        };

    // 1. Enable VT, enroll WEB_VIRTUAL_TERMINAL, register ES256 (cashier) and EdDSA (manager) passkeys
    let enable_body = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("enabled", CborValue::Uint(1)),
    ]))?;
    assert_eq!(
        post_owner(ROUTE_LANE_B_VT_POLICY, enable_body)?.0,
        StatusCode::OK
    );

    let enroll_body = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("device_id", CborValue::Bytes(&vt_dev_id)),
        ("ed25519_pub", CborValue::Bytes(&vt_dev_ed_pub)),
        ("mldsa65_pub", CborValue::Bytes(&vt_dev_mldsa_pub)),
        (
            "lease_expires_at_us",
            CborValue::Uint(u64::try_from(db_now_us + 24 * HOUR_US)?),
        ),
    ]))?;
    assert_eq!(
        post_owner(ROUTE_LANE_B_VT_DEVICE_ENROLL, enroll_body)?.0,
        StatusCode::OK
    );

    let cashier_passkey = generate_p256_cose_pair()?;
    let cashier_cred_id = vec![0xA1; 32];
    let manager_fido_sk = SigningKey::from_bytes(&[0x79; 32]);
    let manager_cose = cose_eddsa_bytes(&manager_fido_sk.verifying_key().to_bytes());
    let manager_cred_id = vec![0xB2; 32];

    for (aid, cred_id, cose_pk) in [
        (
            cashier_actor_id,
            cashier_cred_id.as_slice(),
            cashier_passkey.cose_pubkey.as_slice(),
        ),
        (
            manager_actor_id,
            manager_cred_id.as_slice(),
            manager_cose.as_slice(),
        ),
    ] {
        let reg_body = encode(&CborValue::Map(vec![
            ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
            ("actor_id", CborValue::Bytes(&aid)),
            ("credential_id", CborValue::Bytes(cred_id)),
            ("rp_id", CborValue::Text(RP_ID)),
            ("cose_pubkey", CborValue::Bytes(cose_pk)),
        ]))?;
        assert_eq!(
            post_owner(ROUTE_LANE_B_WEBAUTHN_REGISTER, reg_body)?.0,
            StatusCode::OK
        );
    }

    let issue_challenge =
        |aid: [u8; UUID_LEN]| -> Result<([u8; UUID_LEN], Vec<u8>), Box<dyn std::error::Error>> {
            let ch_req = encode(&CborValue::Map(vec![
                ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
                ("tenant_id", CborValue::Bytes(&tid)),
                ("device_id", CborValue::Bytes(&vt_dev_id)),
                ("actor_id", CborValue::Bytes(&aid)),
            ]))?;
            let (st, raw) = post_vt(ROUTE_LANE_B_VT_CHALLENGE, ch_req)?;
            assert_eq!(st, StatusCode::OK);
            let dec = decode_deterministic(&raw)?;
            let entries = decode_map(&dec)?;
            let ch_id = <[u8; UUID_LEN]>::try_from(map_bytes(entries, "challenge_id")?)
                .map_err(|_| "bad challenge_id len")?;
            let ch_bytes = map_bytes(entries, "challenge")?;
            Ok((ch_id, ch_bytes))
        };

    // 2. Execute single-actor VT "sale" event (ES256, UV=required, flags=0x05, sign_count=1)
    let ev_sale = id(0xE1, tag, 0, 1);
    let (ch1_id, ch1_bytes) = issue_challenge(cashier_actor_id)?;
    let (ad1, cd1, sig1) =
        sign_es256_assertion(&cashier_passkey.pkey, RP_ID, ORIGIN, &ch1_bytes, 0x05, 1)?;
    let sale_payload = build_journal_payload("sale", &cashier_actor_id, 1, None)?;
    let sale_req = encode_vt_event_cbor(
        &tid,
        &vt_dev_id,
        &ev_sale,
        &sale_payload,
        &AssertionWire {
            actor_id: &cashier_actor_id,
            challenge_id: &ch1_id,
            credential_id: &cashier_cred_id,
            auth_data: &ad1,
            client_data: &cd1,
            signature: &sig1,
        },
        None,
    )?;
    let (st_sale, raw_sale) = post_vt(ROUTE_LANE_B_VT_EVENTS, sale_req.clone())?;
    assert_eq!(st_sale, StatusCode::OK);
    let sale_reply_dec = decode_deterministic(&raw_sale)?;
    let sale_reply_map = decode_map(&sale_reply_dec)?;
    assert_eq!(
        map_bytes(sale_reply_map, "device_prev_hash")?,
        vec![0u8; 32]
    );
    let sale_head = map_bytes(sale_reply_map, "device_head_hash")?;

    // Replay of already-consumed FIDO2 challenge must fail with 401
    let ev_replay = id(0xE1, tag, 0, 9);
    let replay_req = encode_vt_event_cbor(
        &tid,
        &vt_dev_id,
        &ev_replay,
        &sale_payload,
        &AssertionWire {
            actor_id: &cashier_actor_id,
            challenge_id: &ch1_id,
            credential_id: &cashier_cred_id,
            auth_data: &ad1,
            client_data: &cd1,
            signature: &sig1,
        },
        None,
    )?;
    assert_eq!(
        post_vt(ROUTE_LANE_B_VT_EVENTS, replay_req)?.0,
        StatusCode::UNAUTHORIZED
    );

    // 3. Execute step-up VT "sale_reversal" event (cashier ES256 sc=2 + manager EdDSA sc=1)
    let ev_rev = id(0xE1, tag, 0, 2);
    let (ch2_act_id, ch2_act_bytes) = issue_challenge(cashier_actor_id)?;
    let (ch2_app_id, ch2_app_bytes) = issue_challenge(manager_actor_id)?;
    let (ad2_act, cd2_act, sig2_act) = sign_es256_assertion(
        &cashier_passkey.pkey,
        RP_ID,
        ORIGIN,
        &ch2_act_bytes,
        0x05,
        2,
    )?;
    let (ad2_app, cd2_app, sig2_app) =
        sign_eddsa_assertion(&manager_fido_sk, RP_ID, ORIGIN, &ch2_app_bytes, 0x05, 1);
    let rev_payload = build_journal_payload("sale_reversal", &cashier_actor_id, 2, Some(&ev_sale))?;
    let rev_req = encode_vt_event_cbor(
        &tid,
        &vt_dev_id,
        &ev_rev,
        &rev_payload,
        &AssertionWire {
            actor_id: &cashier_actor_id,
            challenge_id: &ch2_act_id,
            credential_id: &cashier_cred_id,
            auth_data: &ad2_act,
            client_data: &cd2_act,
            signature: &sig2_act,
        },
        Some(&AssertionWire {
            actor_id: &manager_actor_id,
            challenge_id: &ch2_app_id,
            credential_id: &manager_cred_id,
            auth_data: &ad2_app,
            client_data: &cd2_app,
            signature: &sig2_app,
        }),
    )?;
    let (st_rev, raw_rev) = post_vt(ROUTE_LANE_B_VT_EVENTS, rev_req)?;
    assert_eq!(st_rev, StatusCode::OK);
    let rev_reply_dec = decode_deterministic(&raw_rev)?;
    let rev_reply_map = decode_map(&rev_reply_dec)?;
    assert_eq!(map_bytes(rev_reply_map, "device_prev_hash")?, sale_head);
    let rev_head = map_bytes(rev_reply_map, "device_head_hash")?;
    assert!(map_bytes(rev_reply_map, "approver_witness_id").is_ok());

    // Verify 3 witness rows and monotonic sign_counts in PostgreSQL
    let witness_cnt: i64 = admin
        .query_one(
            "SELECT count(*) FROM atago.webauthn_assertion_witnesses WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND user_verified = true",
            &[&tb],
        )?
        .get(0);
    assert_eq!(witness_cnt, 3);
    let cashier_sc: i64 = admin
        .query_one(
            "SELECT sign_count FROM atago.actor_webauthn_credentials WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND credential_id = $2",
            &[&tb, &cashier_cred_id],
        )?
        .get(0);
    assert_eq!(cashier_sc, 2);

    // 4. Drain sync_inbox through real atago_admit::process_batch -> append_only_ledger & ledger_entries
    let mut reg = TypeRegistry::new();
    reg.register_with_all_policies(
        "sale",
        &[1],
        StepUpPolicy::NotRequired,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )?;
    reg.register_with_all_policies(
        "sale_reversal",
        &[1],
        StepUpPolicy::Required,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )?;

    let worker_now_us: i64 = admin
        .query_one(
            "SELECT (extract(epoch FROM clock_timestamp()) * 1000000)::bigint + 1000000",
            &[],
        )?
        .get(0);
    let worker_url = std::env::var("ATAGO_TEST_DATABASE_URL")?;
    let mut worker_client = Client::connect(&worker_url, NoTls)?;
    worker_client.execute("SET ROLE atago_admit", &[])?;
    let worker_session = WorkerSession {
        session_id: worker_sess_id,
        tenant_id: tid,
    };
    let mut keys_map = BTreeMap::new();
    keys_map.insert(tid, owner_pub);
    let worker_owner_keys = WorkerOwnerMap(keys_map);
    let worker_clock = TestClock(worker_now_us);
    let worker_deps = BatchDeps {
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
    let batch = process_batch(
        &mut worker_client,
        &worker_session,
        "w-vt-9b2",
        &worker_deps,
    )?;
    assert_eq!(batch.claimed, 2);
    for ev in &batch.events {
        assert!(matches!(
            ev.result,
            EventResult::Done {
                completion: Completion::Applied,
                ..
            }
        ));
    }

    let ledger_cnt: i64 = admin
        .query_one(
            "SELECT count(*) FROM atago.append_only_ledger WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tb],
        )?
        .get(0);
    assert_eq!(ledger_cnt, 2);
    let entry_cnt: i64 = admin
        .query_one(
            "SELECT count(*) FROM atago.ledger_entries WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tb],
        )?
        .get(0);
    assert_eq!(entry_cnt, 4);
    let vt_db: &[u8] = &vt_dev_id;
    let committed_head: Vec<u8> = admin
        .query_one(
            "SELECT device_head_hash FROM atago.tenant_devices WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND device_id = encode($2::bytea, 'hex')::uuid",
            &[&tb, &vt_db],
        )?
        .get(0);
    assert_eq!(committed_head, rev_head);

    // 5. KMS failure fails closed (503) and leaves zero orphan rows in sync_inbox or witnesses
    let ev_kms_fail = id(0xE1, tag, 0, 3);
    let ev_kms_fail_b: &[u8] = &ev_kms_fail;
    let (ch3_id, ch3_bytes) = issue_challenge(cashier_actor_id)?;
    let (ad3, cd3, sig3) =
        sign_es256_assertion(&cashier_passkey.pkey, RP_ID, ORIGIN, &ch3_bytes, 0x05, 3)?;
    let kms_fail_req = encode_vt_event_cbor(
        &tid,
        &vt_dev_id,
        &ev_kms_fail,
        &sale_payload,
        &AssertionWire {
            actor_id: &cashier_actor_id,
            challenge_id: &ch3_id,
            credential_id: &cashier_cred_id,
            auth_data: &ad3,
            client_data: &cd3,
            signature: &sig3,
        },
        None,
    )?;
    mock_transport.force_fail.store(true, Ordering::Relaxed);
    assert_eq!(
        post_vt(ROUTE_LANE_B_VT_EVENTS, kms_fail_req)?.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    mock_transport.force_fail.store(false, Ordering::Relaxed);
    let orphan_cnt: i64 = admin
        .query_one(
            "SELECT (SELECT count(*) FROM atago.sync_inbox WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid)
                  + (SELECT count(*) FROM atago.webauthn_assertion_witnesses WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid)",
            &[&tb, &ev_kms_fail_b],
        )?
        .get(0);
    assert_eq!(orphan_cnt, 0);

    // 6. Missing UV (flags=0x01) increments lockout counter; 5 failures lock the actor out
    for idx in 10u8..15u8 {
        let ev_bad = id(0xE1, tag, 0, idx);
        let (ch_bad_id, ch_bad_bytes) = issue_challenge(cashier_actor_id)?;
        let (ad_b, cd_b, sig_b) =
            sign_es256_assertion(&cashier_passkey.pkey, RP_ID, ORIGIN, &ch_bad_bytes, 0x01, 4)?;
        let bad_req = encode_vt_event_cbor(
            &tid,
            &vt_dev_id,
            &ev_bad,
            &sale_payload,
            &AssertionWire {
                actor_id: &cashier_actor_id,
                challenge_id: &ch_bad_id,
                credential_id: &cashier_cred_id,
                auth_data: &ad_b,
                client_data: &cd_b,
                signature: &sig_b,
            },
            None,
        )?;
        assert_eq!(
            post_vt(ROUTE_LANE_B_VT_EVENTS, bad_req)?.0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
    let ev_locked = id(0xE1, tag, 0, 16);
    let (ch_l_id, ch_l_bytes) = issue_challenge(cashier_actor_id)?;
    let (ad_l, cd_l, sig_l) =
        sign_es256_assertion(&cashier_passkey.pkey, RP_ID, ORIGIN, &ch_l_bytes, 0x05, 5)?;
    let locked_req = encode_vt_event_cbor(
        &tid,
        &vt_dev_id,
        &ev_locked,
        &sale_payload,
        &AssertionWire {
            actor_id: &cashier_actor_id,
            challenge_id: &ch_l_id,
            credential_id: &cashier_cred_id,
            auth_data: &ad_l,
            client_data: &cd_l,
            signature: &sig_l,
        },
        None,
    )?;
    assert_eq!(
        post_vt(ROUTE_LANE_B_VT_EVENTS, locked_req)?.0,
        StatusCode::UNAUTHORIZED
    );

    // 7. Disabling VT policy blocks further VT events with 403 WEB_VIRTUAL_TERMINAL_DISABLED
    let ev_dis = id(0xE1, tag, 0, 17);
    let (ch_m_id, ch_m_bytes) = issue_challenge(manager_actor_id)?;
    let disable_body = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("enabled", CborValue::Uint(0)),
    ]))?;
    assert_eq!(
        post_owner(ROUTE_LANE_B_VT_POLICY, disable_body)?.0,
        StatusCode::OK
    );
    let (ad_m, cd_m, sig_m) =
        sign_eddsa_assertion(&manager_fido_sk, RP_ID, ORIGIN, &ch_m_bytes, 0x05, 2);
    let dis_req = encode_vt_event_cbor(
        &tid,
        &vt_dev_id,
        &ev_dis,
        &sale_payload,
        &AssertionWire {
            actor_id: &manager_actor_id,
            challenge_id: &ch_m_id,
            credential_id: &manager_cred_id,
            auth_data: &ad_m,
            client_data: &cd_m,
            signature: &sig_m,
        },
        None,
    )?;
    assert_eq!(
        post_vt(ROUTE_LANE_B_VT_EVENTS, dis_req)?.0,
        StatusCode::FORBIDDEN
    );
    Ok(())
}

#[test]
fn daily_close_lane_b_enforces_domain_and_approver_match() -> TestResult {
    use atago_core::daily_close::{encode_daily_close, DailyCloseSpec};
    use atago_core::ext_step_up::{StepUpEvidence, StepUpReasonCode};
    use atago_core::ids::LocationId;
    use atago_server::lane_b_vt_events::execute_vt_event;

    let tid = [0x91u8; UUID_LEN];
    let did = [0x92u8; UUID_LEN];
    let eid = [0x93u8; UUID_LEN];
    let act_id = [0x94u8; UUID_LEN];
    let other_act_id = [0x95u8; UUID_LEN];
    let app_id = [0x96u8; UUID_LEN];
    let ch1 = [0x97u8; UUID_LEN];
    let ch2 = [0x98u8; UUID_LEN];

    let valid_daily_close = encode_daily_close(&DailyCloseSpec {
        actor_id: ActorId::from_bytes(act_id),
        location_id: LocationId::from_bytes([0x99u8; UUID_LEN]),
        business_date_utc: "2026-12-08".into(),
        closed_shift_ids: vec![[0x9Au8; UUID_LEN]],
        total_net_sales_minor: 750_000,
        step_up: StepUpEvidence {
            reason_code: StepUpReasonCode::DailyClose,
            threshold_value: 0,
            observed_value: 0,
        },
    })?;

    let act_wire = AssertionWire {
        actor_id: &act_id,
        challenge_id: &ch1,
        credential_id: &[0xAAu8; 32],
        auth_data: &[0x05u8; 37],
        client_data: br#"{"type":"webauthn.get"}"#,
        signature: &[0xBBu8; 64],
    };
    let app_wire = AssertionWire {
        actor_id: &app_id,
        challenge_id: &ch2,
        credential_id: &[0xCCu8; 32],
        auth_data: &[0x05u8; 37],
        client_data: br#"{"type":"webauthn.get"}"#,
        signature: &[0xDDu8; 64],
    };

    let (signer, _mock_transport) = make_test_signer(
        tid,
        did,
        SigningKey::from_bytes(&[0x11u8; 32]),
        SoftwareMldsa65DeviceSigner::new(
            DeviceId::from_bytes(did),
            Zeroizing::new([0x22u8; MLDSA65_SEED_LEN]),
        )?,
        BTreeMap::new(),
    )?;

    // 1. Missing approver on daily_close fails closed before touching DB or KMS
    let auth_no_app = StubAuth {
        calls: Mutex::new(0),
    };
    let raw_no_app = encode_vt_event_cbor(&tid, &did, &eid, &valid_daily_close, &act_wire, None)?;
    let req_no_app = decode_vt_event_request(&raw_no_app)?;
    assert_eq!(
        execute_vt_event(&auth_no_app, signer.as_ref(), ORIGIN, &req_no_app),
        Err(ServerError::DomainRuleRejected)
    );
    assert_eq!(*auth_no_app.calls.lock().map_err(|_| "lock")?, 0);

    // 2. Actor mismatch between FIDO2 assertion and daily_close body fails closed
    let auth_mismatch = StubAuth {
        calls: Mutex::new(0),
    };
    let wrong_act_wire = AssertionWire {
        actor_id: &other_act_id,
        ..act_wire
    };
    let raw_mismatch = encode_vt_event_cbor(
        &tid,
        &did,
        &eid,
        &valid_daily_close,
        &wrong_act_wire,
        Some(&app_wire),
    )?;
    let req_mismatch = decode_vt_event_request(&raw_mismatch)?;
    assert_eq!(
        execute_vt_event(&auth_mismatch, signer.as_ref(), ORIGIN, &req_mismatch),
        Err(ServerError::DomainRuleRejected)
    );
    assert_eq!(*auth_mismatch.calls.lock().map_err(|_| "lock")?, 0);

    // 3. Valid daily_close with matching actor + approver passes domain gate and reaches DB tx
    let auth_ok = StubAuth {
        calls: Mutex::new(0),
    };
    let raw_ok = encode_vt_event_cbor(
        &tid,
        &did,
        &eid,
        &valid_daily_close,
        &act_wire,
        Some(&app_wire),
    )?;
    let req_ok = decode_vt_event_request(&raw_ok)?;
    assert_eq!(
        execute_vt_event(&auth_ok, signer.as_ref(), ORIGIN, &req_ok),
        Err(ServerError::DatabaseUnavailable)
    );
    assert_eq!(*auth_ok.calls.lock().map_err(|_| "lock")?, 1);
    Ok(())
}
