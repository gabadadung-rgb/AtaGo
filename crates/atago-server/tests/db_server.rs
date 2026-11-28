//! Database integration tests for `atago-server` Jalur A ingest and post-`REJECT`
//! recovery status queries (SAD 7.1, ADR-0112). Run via `scripts/test_db_worker.sh`.

#![allow(clippy::expect_used)]

use std::cell::Cell;
use std::collections::BTreeSet;

use atago_admit::batch_ports::{RejectLog, ServerClock};
use atago_admit::error::WorkerError;
use atago_admit::owner_keys::TrustedOwnerKeys;
use atago_admit::process_batch::{process_batch, BatchDeps};
use atago_admit::process_event::{Completion, EventResult};
use atago_admit::session::WorkerSession;
use atago_admit::signer::SealSigner;
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::OfflinePolicy;
use atago_core::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, KEY_ACCOUNT_CODE, KEY_ACTOR_ID, KEY_AMOUNT_MINOR,
    KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, MIN_SCHEMA_VERSION, MLDSA65_PUBKEY_LEN,
    MLDSA65_RND_LEN, MLDSA65_SIG_LEN, UUID_LEN,
};
use atago_core::decision::RejectCode;
use atago_core::device_head::next_device_head;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::payload::encode_validated_payload;
use atago_core::ports::EntropyPort;
use atago_core::preimage::device_preimage;
use atago_core::signer::{DeviceMldsaSignerPort, SoftwareMldsa65DeviceSigner};
use atago_core::type_registry::{StepUpPolicy, TypeRegistry};
use atago_server::api_error::ServerError;
use atago_server::protocol::{InboxEventSubmission, ServerEventStatus, MAX_SYNC_BATCH_LEN};
use atago_server::session::{begin_api_tx, ApiSession};
use atago_server::sync_ingest::ingest_sync_batch;
use atago_server::sync_status::{query_device_event_statuses, query_sync_recovery_reply};
use ed25519_dalek::{Signer, SigningKey};
use postgres::{Client, NoTls};
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const T0_US: i64 = 1_760_000_000_000_000;
const SEC_US: i64 = 1_000_000;
const HOUR_US: i64 = 3_600 * SEC_US;
const CAP_CERT_PREFIX: &[u8] = b"ATAGO_CAP_CERT_V1:";
const EVENT_SALE: &str = "sale";
const SEAL_KEY_ID: &str = "test-seal-b3";
const SEAL_SEED: [u8; 32] = [0x6B; 32];

fn id(kind: u8, tag: u8, n: u8, k: u8) -> [u8; UUID_LEN] {
    let mut bytes = [tag; UUID_LEN];
    bytes[0] = kind;
    bytes[14] = n;
    bytes[15] = k;
    bytes
}

fn connect_superuser() -> Result<Client, Box<dyn std::error::Error>> {
    let url = std::env::var("ATAGO_TEST_DATABASE_URL")?;
    Ok(Client::connect(&url, NoTls)?)
}

fn connect_role(role: &str) -> Result<Client, Box<dyn std::error::Error>> {
    let mut client = connect_superuser()?;
    client.batch_execute(&format!("SET ROLE {role}"))?;
    Ok(client)
}

struct FixedClock(Cell<i64>);

impl ServerClock for FixedClock {
    fn now_micros(&self) -> Result<i64, WorkerError> {
        Ok(self.0.get())
    }
}

struct FixedOwnerKeys([u8; 32]);

impl TrustedOwnerKeys for FixedOwnerKeys {
    fn owner_pub(&self, _tenant_id: &[u8; 16]) -> Result<Option<[u8; 32]>, WorkerError> {
        Ok(Some(self.0))
    }
}

struct DiscardLog;

impl RejectLog for DiscardLog {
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

impl SealSigner for TestSealSigner {
    fn key_id(&self) -> &str {
        SEAL_KEY_ID
    }

    fn sign_seal(&self, preimage: &[u8]) -> Result<[u8; 64], WorkerError> {
        Ok(self.0.sign(preimage).to_bytes())
    }
}

struct FixedEntropy([u8; MLDSA65_RND_LEN]);

impl EntropyPort for FixedEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        if out.len() != self.0.len() {
            return Err(DomainError::EntropyUnavailable);
        }
        out.copy_from_slice(&self.0);
        Ok(())
    }
}

struct DeviceKeys {
    id: [u8; UUID_LEN],
    ed_key: SigningKey,
    mldsa: SoftwareMldsa65DeviceSigner,
}

impl DeviceKeys {
    fn new(tag: u8, num: u8) -> Result<Self, Box<dyn std::error::Error>> {
        let did = id(0xDD, tag, 0, num);
        let ed_key = SigningKey::from_bytes(&[0x40_u8.wrapping_add(num); 32]);
        let mldsa = SoftwareMldsa65DeviceSigner::new(
            DeviceId::from_bytes(did),
            Zeroizing::new([0x50_u8.wrapping_add(num); 32]),
        )?;
        Ok(Self {
            id: did,
            ed_key,
            mldsa,
        })
    }
}

struct ServerFixture {
    tenant_id: [u8; UUID_LEN],
    actor_id: [u8; UUID_LEN],
    actor_key: SigningKey,
    owner_pub: [u8; 32],
    dev1: DeviceKeys,
    dev2: DeviceKeys,
    api_session_1: ApiSession,
    api_session_2: ApiSession,
    worker_session: WorkerSession,
}

fn setup_fixture(admin: &mut Client, tag: u8) -> Result<ServerFixture, Box<dyn std::error::Error>> {
    let tid = [tag; UUID_LEN];
    let owner_key = SigningKey::from_bytes(&[0x10_u8.wrapping_add(tag); 32]);
    let owner_pub = owner_key.verifying_key().to_bytes();
    let actor_key = SigningKey::from_bytes(&[0x20_u8.wrapping_add(tag); 32]);
    let actor_id = id(0xAA, tag, 0, 1);
    let cert_id = id(0xCC, tag, 0, 1);
    let dev1 = DeviceKeys::new(tag, 1)?;
    let dev2 = DeviceKeys::new(tag, 2)?;
    let sid_api_1 = id(0x5E, tag, 1, 1);
    let sid_api_2 = id(0x5E, tag, 1, 2);
    let sid_worker = id(0x5E, tag, 2, 1);

    let seal_pub = SigningKey::from_bytes(&SEAL_SEED)
        .verifying_key()
        .to_bytes();
    let spb: &[u8] = &seal_pub;
    admin.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub) VALUES ($1, $2)          ON CONFLICT (key_id) DO NOTHING",
        &[&SEAL_KEY_ID, &spb],
    )?;

    let tb: &[u8] = &tid;
    let ab: &[u8] = &actor_id;
    let cb: &[u8] = &cert_id;
    let ap_vk = actor_key.verifying_key();
    let ap: &[u8] = ap_vk.as_bytes();
    let name = format!("b3-tenant-{tag}");
    admin.execute(
        "INSERT INTO atago.tenants (tenant_id, name) VALUES (encode($1::bytea, 'hex')::uuid, $2)          ON CONFLICT (tenant_id) DO NOTHING",
        &[&tb, &name],
    )?;
    admin.execute(
        "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status)          VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE')          ON CONFLICT (tenant_id, actor_id) DO UPDATE SET ed25519_pub = EXCLUDED.ed25519_pub",
        &[&tb, &ab, &ap],
    )?;

    let cert = CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("tenant_id", CborValue::Bytes(&tid)),
        ("actor_id", CborValue::Bytes(&actor_id)),
        ("actions", CborValue::TextList(vec![EVENT_SALE])),
        (
            "not_before",
            CborValue::Uint(u64::try_from(T0_US - 100 * HOUR_US)?),
        ),
        (
            "not_after",
            CborValue::Uint(u64::try_from(T0_US + 500 * HOUR_US)?),
        ),
    ]);
    let cert_cbor = encode(&cert)?;
    let mut cap_in = Vec::with_capacity(CAP_CERT_PREFIX.len() + cert_cbor.len());
    cap_in.extend_from_slice(CAP_CERT_PREFIX);
    cap_in.extend_from_slice(&cert_cbor);
    let cert_sig = owner_key.sign(&cap_in).to_bytes();
    let ccb: &[u8] = &cert_cbor;
    let csb: &[u8] = &cert_sig;
    admin.execute(
        "INSERT INTO atago.capability_certs (tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519, issued_at)          VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, $4, $5, now())          ON CONFLICT (tenant_id, cert_id) DO NOTHING",
        &[&tb, &cb, &ab, &ccb, &csb],
    )?;

    for dev in [&dev1, &dev2] {
        let db: &[u8] = &dev.id;
        let vk = dev.ed_key.verifying_key();
        let dp: &[u8] = vk.as_bytes();
        let mldsa_pk = dev.mldsa.public_key_bytes();
        let mb: &[u8] = &mldsa_pk;
        assert_eq!(mb.len(), MLDSA65_PUBKEY_LEN);
        admin.execute(
            "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, status, lease_expires_at)              VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, 'ACTIVE', now() + interval '1 day')              ON CONFLICT (tenant_id, device_id) DO UPDATE SET ed25519_pub = EXCLUDED.ed25519_pub, mldsa65_pub = EXCLUDED.mldsa65_pub",
            &[&tb, &db, &dp, &mb],
        )?;
    }

    for (sid, did, role) in [
        (sid_api_1, dev1.id, "API"),
        (sid_api_2, dev2.id, "API"),
        (sid_worker, dev1.id, "WORKER"),
    ] {
        let sb: &[u8] = &sid;
        let db: &[u8] = &did;
        admin.execute(
            "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at)              VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, $5, now() + interval '1 hour')              ON CONFLICT (session_id) DO NOTHING",
            &[&sb, &tb, &db, &ab, &role],
        )?;
    }

    let item_id = id(0x49, tag, 0, 1);
    let ib: &[u8] = &item_id;
    admin.execute(
        "INSERT INTO atago.item_cost_projections (tenant_id, item_id, cost_price_minor, margin_minor, payout_minor)          VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, 500, 500, 0)          ON CONFLICT DO NOTHING",
        &[&tb, &ib],
    )?;

    let dev1_id = dev1.id;
    let dev2_id = dev2.id;
    Ok(ServerFixture {
        tenant_id: tid,
        actor_id,
        actor_key,
        owner_pub,
        dev1,
        dev2,
        api_session_1: ApiSession {
            session_id: sid_api_1,
            tenant_id: tid,
            device_id: dev1_id,
        },
        api_session_2: ApiSession {
            session_id: sid_api_2,
            tenant_id: tid,
            device_id: dev2_id,
        },
        worker_session: WorkerSession {
            session_id: sid_worker,
            tenant_id: tid,
        },
    })
}

fn signed_sale_submission(
    fx: &ServerFixture,
    dev: &DeviceKeys,
    event_n: u8,
    prev_hash: [u8; 32],
    occurred_at_us: i64,
    debit_minor: u64,
    credit_minor: u64,
) -> Result<(InboxEventSubmission, Hash32), Box<dyn std::error::Error>> {
    let tag = fx.tenant_id[0];
    let eid = id(0xEA, tag, 0, event_n);
    let e_deb = id(0xEE, tag, event_n, 1);
    let e_cre = id(0xEE, tag, event_n, 2);
    let entries = CborValue::MapList(vec![
        vec![
            (KEY_ENTRY_ID, CborValue::Bytes(&e_deb)),
            (KEY_ACCOUNT_CODE, CborValue::Text("1101")),
            (KEY_DIRECTION, CborValue::Text(DIRECTION_DEBIT)),
            (KEY_AMOUNT_MINOR, CborValue::Uint(debit_minor)),
        ],
        vec![
            (KEY_ENTRY_ID, CborValue::Bytes(&e_cre)),
            (KEY_ACCOUNT_CODE, CborValue::Text("4101")),
            (KEY_DIRECTION, CborValue::Text(DIRECTION_CREDIT)),
            (KEY_AMOUNT_MINOR, CborValue::Uint(credit_minor)),
        ],
    ]);
    let body_cbor = encode(&CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(&fx.actor_id)),
        (KEY_ENTRIES, entries),
    ]))?;
    let payload = encode_validated_payload(
        MIN_SCHEMA_VERSION,
        EVENT_SALE,
        &body_cbor,
        &ActorId::from_bytes(fx.actor_id),
    )?;
    let preimage = device_preimage(
        &DeviceId::from_bytes(dev.id),
        &EventId::from_bytes(eid),
        &Hash32::from_bytes(prev_hash),
        occurred_at_us,
        &payload,
    );
    let mut entropy = FixedEntropy([0x77; MLDSA65_RND_LEN]);
    let sig_mldsa65 = dev
        .mldsa
        .sign_device_preimage_mldsa65(&preimage, &mut entropy)?
        .to_vec();
    let sub = InboxEventSubmission {
        event_id: eid,
        device_id: dev.id,
        device_prev_hash: prev_hash,
        occurred_at_us,
        payload,
        sig_ed25519: dev.ed_key.sign(&preimage).to_bytes(),
        sig_mldsa65,
        sig_actor_ed25519: fx.actor_key.sign(&preimage).to_bytes(),
        approver_actor_id: None,
        sig_approver_ed25519: None,
    };
    let head = next_device_head(&preimage)?;
    Ok((sub, head))
}

fn dummy_submission(tenant_tag: u8, dev_id: [u8; UUID_LEN], event_n: u8) -> InboxEventSubmission {
    InboxEventSubmission {
        event_id: id(0xE0, tenant_tag, 0, event_n),
        device_id: dev_id,
        device_prev_hash: [event_n; 32],
        occurred_at_us: T0_US + i64::from(event_n),
        payload: vec![0xA1, 0x01, event_n],
        sig_ed25519: [0x11; 64],
        sig_mldsa65: vec![0x22; MLDSA65_SIG_LEN],
        sig_actor_ed25519: [0x33; 64],
        approver_actor_id: None,
        sig_approver_ed25519: None,
    }
}

fn assert_api_sql_denied(api: &mut Client, session: &ApiSession, sql: &str) -> TestResult {
    let mut tx = api.transaction()?;
    let sid_bytes: &[u8] = &session.session_id;
    let _: String = tx
        .query_one(
            "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
            &[&sid_bytes],
        )?
        .try_get(0)?;
    let err = tx
        .batch_execute(sql)
        .expect_err("protected operation must be denied for atago_api_user");
    let code = err
        .as_db_error()
        .map(|db_err| db_err.code().code().to_owned());
    assert_eq!(code.as_deref(), Some("42501"), "unexpected SQLSTATE: {err}");
    tx.rollback()?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn api_user_cannot_select_protected_tables_or_mutate_rejections() -> TestResult {
    let mut admin = connect_superuser()?;
    let fx = setup_fixture(&mut admin, 0xB1)?;
    let mut api = connect_role("atago_api_user")?;

    for sql in [
        "SELECT count(*) FROM atago.append_only_ledger",
        "SELECT count(*) FROM atago.tenant_devices",
        "SELECT count(*) FROM atago.inbox_rejections",
        "SELECT count(*) FROM atago.item_cost_projections",
        "SELECT count(*) FROM atago.sessions",
        "SELECT count(*) FROM atago.pending_causal_events",
        "SELECT count(*) FROM atago.quarantined_deltas",
        "DELETE FROM atago.inbox_rejections",
        "UPDATE atago.inbox_rejections SET reject_code = 'MALFORMED'",
        "INSERT INTO atago.inbox_rejections (tenant_id, event_id, device_id, reject_code) VALUES (atago.current_tenant(), '019a1101-0000-7000-8000-000000000001'::uuid, '019a1101-0000-7000-8000-000000000002'::uuid, 'MALFORMED')",
    ] {
        assert_api_sql_denied(&mut api, &fx.api_session_1, sql)?;
    }
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn begin_api_tx_rejects_invalid_or_mismatched_sessions() -> TestResult {
    let mut admin = connect_superuser()?;
    let fx = setup_fixture(&mut admin, 0xB2)?;

    let sid_expired = id(0x5E, 0xB2, 9, 1);
    let sid_revoked = id(0x5E, 0xB2, 9, 2);
    let sid_owner = id(0x5E, 0xB2, 9, 3);
    let sid_cashier = id(0x5E, 0xB2, 9, 4);
    let tb: &[u8] = &fx.tenant_id;
    let db: &[u8] = &fx.dev1.id;
    let ab: &[u8] = &fx.actor_id;

    let sb_exp: &[u8] = &sid_expired;
    admin.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at)          VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'API', now() - interval '1 minute')",
        &[&sb_exp, &tb, &db, &ab],
    )?;
    let sb_rev: &[u8] = &sid_revoked;
    admin.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at, revoked_at)          VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'API', now() + interval '1 hour', now())",
        &[&sb_rev, &tb, &db, &ab],
    )?;
    for (sid, role) in [(sid_owner, "OWNER"), (sid_cashier, "CASHIER")] {
        let sb: &[u8] = &sid;
        admin.execute(
            "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at)              VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, $5, now() + interval '1 hour')",
            &[&sb, &tb, &db, &ab, &role],
        )?;
    }

    let mut api = connect_role("atago_api_user")?;

    for bad_sid in [
        id(0x5E, 0xB2, 9, 99),
        sid_expired,
        sid_revoked,
        fx.worker_session.session_id,
        sid_owner,
        sid_cashier,
    ] {
        let s = ApiSession {
            session_id: bad_sid,
            tenant_id: fx.tenant_id,
            device_id: fx.dev1.id,
        };
        assert_eq!(
            begin_api_tx(&mut api, &s).err(),
            Some(ServerError::SessionNotActive)
        );
    }

    let wrong_tenant = ApiSession {
        session_id: fx.api_session_1.session_id,
        tenant_id: [0xFF; UUID_LEN],
        device_id: fx.dev1.id,
    };
    assert_eq!(
        begin_api_tx(&mut api, &wrong_tenant).err(),
        Some(ServerError::SessionTenantMismatch)
    );

    let wrong_device = ApiSession {
        session_id: fx.api_session_1.session_id,
        tenant_id: fx.tenant_id,
        device_id: fx.dev2.id,
    };
    assert_eq!(
        begin_api_tx(&mut api, &wrong_device).err(),
        Some(ServerError::DeviceSessionMismatch)
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn ingest_sync_batch_validates_bounds_device_and_is_idempotent() -> TestResult {
    let mut admin = connect_superuser()?;
    let fx = setup_fixture(&mut admin, 0xB3)?;
    let mut api = connect_role("atago_api_user")?;

    {
        let mut tx = begin_api_tx(&mut api, &fx.api_session_1)?;
        assert_eq!(
            ingest_sync_batch(&mut tx, &[]).err(),
            Some(ServerError::EmptyBatch)
        );
        let too_many: Vec<_> = (0..=MAX_SYNC_BATCH_LEN)
            .map(|i| dummy_submission(0xB3, fx.dev1.id, u8::try_from(i % 250).unwrap_or(0)))
            .collect();
        assert_eq!(
            ingest_sync_batch(&mut tx, &too_many).err(),
            Some(ServerError::BatchTooLarge {
                count: MAX_SYNC_BATCH_LEN + 1,
                max: MAX_SYNC_BATCH_LEN,
            })
        );
        let wrong_dev = dummy_submission(0xB3, fx.dev2.id, 1);
        assert_eq!(
            ingest_sync_batch(&mut tx, &[wrong_dev]).err(),
            Some(ServerError::DeviceSessionMismatch)
        );
        tx.rollback()?;
    }

    let e1 = dummy_submission(0xB3, fx.dev1.id, 1);
    let e2 = dummy_submission(0xB3, fx.dev1.id, 2);
    {
        let mut tx = begin_api_tx(&mut api, &fx.api_session_1)?;
        let out = ingest_sync_batch(&mut tx, &[e1.clone(), e2.clone()])?;
        assert_eq!(out.newly_inserted_count, 2);
        assert_eq!(out.accepted_ids, vec![e1.event_id, e2.event_id]);
        tx.commit()?;
    }

    let mut e1_modified = e1.clone();
    e1_modified.occurred_at_us += 999;
    {
        let mut tx = begin_api_tx(&mut api, &fx.api_session_1)?;
        let out = ingest_sync_batch(&mut tx, &[e1_modified, e2.clone()])?;
        assert_eq!(out.newly_inserted_count, 0);
        assert_eq!(out.accepted_ids, vec![e1.event_id, e2.event_id]);
        tx.commit()?;
    }

    let tb: &[u8] = &fx.tenant_id;
    let eb: &[u8] = &e1.event_id;
    let stored_ts: i64 = admin
        .query_one(
            "SELECT occurred_at_us FROM atago.sync_inbox              WHERE tenant_id = encode($1::bytea, 'hex')::uuid                AND event_id = encode($2::bytea, 'hex')::uuid",
            &[&tb, &eb],
        )?
        .try_get(0)?;
    assert_eq!(
        stored_ts, e1.occurred_at_us,
        "idempotent retry must not overwrite first payload"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn end_to_end_ingest_admit_reject_chain_and_recovery_reply() -> TestResult {
    let mut admin = connect_superuser()?;
    let fx = setup_fixture(&mut admin, 0xB4)?;

    let (e1, h1) = signed_sale_submission(&fx, &fx.dev1, 1, [0u8; 32], T0_US + 10, 500, 500)?;
    let (e2, h2) = signed_sale_submission(&fx, &fx.dev1, 2, *h1.as_bytes(), T0_US + 20, 500, 400)?;
    let (e3, _h3) = signed_sale_submission(&fx, &fx.dev1, 3, *h2.as_bytes(), T0_US + 30, 300, 300)?;
    let e_unknown = id(0xEA, 0xB4, 0, 99);

    let mut api = connect_role("atago_api_user")?;
    {
        let mut tx = begin_api_tx(&mut api, &fx.api_session_1)?;
        let out = ingest_sync_batch(&mut tx, &[e1.clone(), e2.clone(), e3.clone()])?;
        assert_eq!(out.newly_inserted_count, 3);
        let pre_reply = query_sync_recovery_reply(
            &mut tx,
            &[e1.event_id, e2.event_id, e3.event_id, e_unknown],
        )?;
        assert_eq!(pre_reply.horizon.device_head_hash, [0u8; 32]);
        assert_eq!(pre_reply.horizon.last_accepted_occurred_at, None);
        assert_eq!(
            pre_reply.pending_ids().into_iter().collect::<BTreeSet<_>>(),
            BTreeSet::from([e1.event_id, e2.event_id, e3.event_id])
        );
        assert_eq!(pre_reply.missing_ids(), vec![e_unknown]);
        tx.commit()?;
    }

    let mut registry = TypeRegistry::new();
    registry.register_with_policy(EVENT_SALE, &[1], StepUpPolicy::NotRequired)?;
    let clock = FixedClock(Cell::new(T0_US + 60));
    let keys = FixedOwnerKeys(fx.owner_pub);
    let seal = TestSealSigner(SigningKey::from_bytes(&SEAL_SEED));
    let log = DiscardLog;
    let deps = BatchDeps {
        owner_keys: &keys,
        signer: &seal,
        registry: &registry,
        clock: &clock,
        log: &log,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
            max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };
    let mut worker = connect_role("atago_admit")?;
    let report = process_batch(&mut worker, &fx.worker_session, "worker-b3", &deps)?;
    assert_eq!(report.claimed, 3);
    assert!(matches!(
        report.events.first().map(|ev| &ev.result),
        Some(EventResult::Done {
            completion: Completion::Applied,
            ..
        })
    ));
    assert!(matches!(
        report.events.get(1).map(|ev| &ev.result),
        Some(EventResult::Done {
            completion: Completion::Rejected(RejectCode::Unbalanced),
            ..
        })
    ));
    assert!(matches!(
        report.events.get(2).map(|ev| &ev.result),
        Some(EventResult::Done {
            completion: Completion::Rejected(RejectCode::DeviceChainGap),
            ..
        })
    ));

    {
        let mut tx = begin_api_tx(&mut api, &fx.api_session_1)?;
        let reply = query_sync_recovery_reply(
            &mut tx,
            &[e1.event_id, e2.event_id, e3.event_id, e_unknown],
        )?;
        assert_eq!(reply.horizon.device_head_hash, *h1.as_bytes());
        assert_eq!(reply.horizon.last_accepted_occurred_at, Some(T0_US + 10));
        assert_eq!(reply.acked_ids(), vec![e1.event_id]);
        let mut rejected = reply.rejected_entries();
        rejected.sort_by_key(|(id, _)| *id);
        assert_eq!(
            rejected,
            vec![
                (e2.event_id, RejectCode::Unbalanced),
                (e3.event_id, RejectCode::DeviceChainGap),
            ]
        );
        assert!(reply.pending_ids().is_empty());
        assert_eq!(reply.missing_ids(), vec![e_unknown]);

        let empty_statuses = query_device_event_statuses(&mut tx, &[])?;
        assert!(empty_statuses.is_empty());

        let too_many: Vec<_> = (0..=MAX_SYNC_BATCH_LEN)
            .map(|i| id(0xEA, 0xB4, 1, u8::try_from(i % 250).unwrap_or(0)))
            .collect();
        assert_eq!(
            query_device_event_statuses(&mut tx, &too_many).err(),
            Some(ServerError::BatchTooLarge {
                count: MAX_SYNC_BATCH_LEN + 1,
                max: MAX_SYNC_BATCH_LEN,
            })
        );
        tx.commit()?;
    }

    {
        let mut tx_d2 = begin_api_tx(&mut api, &fx.api_session_2)?;
        let d2_reply =
            query_sync_recovery_reply(&mut tx_d2, &[e1.event_id, e2.event_id, e3.event_id])?;
        assert_eq!(d2_reply.horizon.device_head_hash, [0u8; 32]);
        assert_eq!(d2_reply.horizon.last_accepted_occurred_at, None);
        assert_eq!(
            d2_reply.missing_ids().into_iter().collect::<BTreeSet<_>>(),
            BTreeSet::from([e1.event_id, e2.event_id, e3.event_id])
        );
        assert_eq!(
            d2_reply
                .statuses
                .iter()
                .map(|s| s.status)
                .collect::<Vec<_>>(),
            vec![
                ServerEventStatus::Missing,
                ServerEventStatus::Missing,
                ServerEventStatus::Missing,
            ]
        );
        tx_d2.commit()?;
    }

    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn http_zstd_cbor_roundtrip_against_live_postgres() -> TestResult {
    use std::sync::Arc;

    use atago_core::cbor::decode_deterministic;
    use atago_server::http_transport::{
        build_jalur_a_router, ServerAppState, CONTENT_ENCODING_ZSTD, HEADER_DEVICE_ID,
        HEADER_TENANT_ID, MEDIA_TYPE_CBOR, ROUTE_SYNC_INGEST, ROUTE_SYNC_STATUS,
    };
    use atago_server::tls_server::{DbSslMode, PostgresApiConnector, ServerDbConfig};
    use atago_server::wire_cbor::WIRE_SCHEMA_V1;
    use atago_server::zstd_codec::{compress_zstd, DEFAULT_ZSTD_LEVEL};
    use axum::body::Body;
    use axum::http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE};
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn hex16(bytes: &[u8; UUID_LEN]) -> String {
        let mut out = String::with_capacity(UUID_LEN * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    let mut admin = connect_superuser()?;
    let fx = setup_fixture(&mut admin, 0xB5)?;
    let (e1, h1) = signed_sale_submission(&fx, &fx.dev1, 1, [0u8; 32], T0_US + 10, 750, 750)?;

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

    let connector = PostgresApiConnector::from_config(ServerDbConfig {
        host,
        port,
        dbname,
        user: "atago_api_user".to_owned(),
        password_file: None,
        ssl_mode: DbSslMode::Disable,
        ssl_root_cert: None,
    })?;
    // The blocking `postgres` client must stay outside a runtime, so the runtime is built by hand
    // and only the async HTTP calls run inside `block_on`.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let app = build_jalur_a_router(ServerAppState::new(Arc::new(connector)));

    let ingest_cbor = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        (
            "events",
            CborValue::MapList(vec![vec![
                ("event_id", CborValue::Bytes(&e1.event_id)),
                ("device_id", CborValue::Bytes(&e1.device_id)),
                ("device_prev_hash", CborValue::Bytes(&e1.device_prev_hash)),
                (
                    "occurred_at_us",
                    CborValue::Uint(u64::try_from(e1.occurred_at_us)?),
                ),
                ("payload", CborValue::Bytes(&e1.payload)),
                ("sig_ed25519", CborValue::Bytes(&e1.sig_ed25519)),
                ("sig_mldsa65", CborValue::Bytes(&e1.sig_mldsa65)),
                ("sig_actor_ed25519", CborValue::Bytes(&e1.sig_actor_ed25519)),
            ]]),
        ),
    ]))?;
    let ingest_zstd = compress_zstd(&ingest_cbor, DEFAULT_ZSTD_LEVEL)?;

    let ingest_resp = rt.block_on(
        app.clone().oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_SYNC_INGEST)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(CONTENT_ENCODING, CONTENT_ENCODING_ZSTD)
                .header(
                    AUTHORIZATION,
                    format!("Bearer {}", hex16(&fx.api_session_1.session_id)),
                )
                .header(HEADER_TENANT_ID, hex16(&fx.tenant_id))
                .header(HEADER_DEVICE_ID, hex16(&fx.dev1.id))
                .body(Body::from(ingest_zstd))?,
        ),
    )?;
    assert_eq!(ingest_resp.status(), StatusCode::OK);
    // The reply body is plain CBOR: only requests are zstd-compressed (ADR-0113).
    let ingest_resp_raw = rt.block_on(ingest_resp.into_body().collect())?.to_bytes();
    let decoded_ingest = decode_deterministic(&ingest_resp_raw)?;
    match decoded_ingest {
        CborValue::Map(entries) => {
            assert!(entries
                .iter()
                .any(|(k, v)| *k == "newly_inserted_count" && matches!(v, CborValue::Uint(1))));
        }
        other => panic!("unexpected ingest response CBOR: {other:?}"),
    }

    // Worker processes the ingested event into append_only_ledger
    let mut registry = TypeRegistry::new();
    registry.register_with_policy(EVENT_SALE, &[1], StepUpPolicy::NotRequired)?;
    let clock = FixedClock(Cell::new(T0_US + 60));
    let keys = FixedOwnerKeys(fx.owner_pub);
    let seal = TestSealSigner(SigningKey::from_bytes(&SEAL_SEED));
    let log = DiscardLog;
    let deps = BatchDeps {
        owner_keys: &keys,
        signer: &seal,
        registry: &registry,
        clock: &clock,
        log: &log,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
            max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };
    let mut worker = connect_role("atago_admit")?;
    let report = process_batch(&mut worker, &fx.worker_session, "worker-b5", &deps)?;
    assert_eq!(report.claimed, 1);

    // Client queries POST /v1/sync/status over HTTP + zstd + CBOR and observes ACKED + device_head_hash
    let status_cbor = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("event_ids", CborValue::Bytes(&e1.event_id)),
    ]))?;
    let status_zstd = compress_zstd(&status_cbor, DEFAULT_ZSTD_LEVEL)?;
    let status_resp = rt.block_on(
        app.oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_SYNC_STATUS)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(CONTENT_ENCODING, CONTENT_ENCODING_ZSTD)
                .header(
                    AUTHORIZATION,
                    format!("Bearer {}", hex16(&fx.api_session_1.session_id)),
                )
                .header(HEADER_TENANT_ID, hex16(&fx.tenant_id))
                .header(HEADER_DEVICE_ID, hex16(&fx.dev1.id))
                .body(Body::from(status_zstd))?,
        ),
    )?;
    assert_eq!(status_resp.status(), StatusCode::OK);
    let status_resp_raw = rt.block_on(status_resp.into_body().collect())?.to_bytes();
    let decoded_status = decode_deterministic(&status_resp_raw)?;
    match decoded_status {
        CborValue::Map(entries) => {
            assert!(entries.iter().any(|(k, v)| {
                *k == "device_head_hash" && matches!(v, CborValue::Bytes(b) if *b == *h1.as_bytes())
            }));
        }
        other => panic!("unexpected status response CBOR: {other:?}"),
    }

    Ok(())
}
