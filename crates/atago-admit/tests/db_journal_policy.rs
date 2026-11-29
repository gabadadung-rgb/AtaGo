#![allow(clippy::expect_used)]

mod common;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

use atago_admit::apply::ledger_event_hash;
use atago_admit::batch_ports::{RejectLog, ServerClock};
use atago_admit::error::WorkerError;
use atago_admit::inbox::{InboxRow, MarkOutcome};
use atago_admit::owner_keys::TrustedOwnerKeys;
use atago_admit::process_batch::{process_batch, BatchDeps, BatchReport};
use atago_admit::process_event::{Completion, EventResult, PendingResult};
use atago_admit::quarantine_release::{
    process_quarantine_release, EventReleaseOutcome, SignedQuarantineRelease,
};
use atago_admit::session::WorkerSession;
use atago_admit::signer::SealSigner;
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::OfflinePolicy;
use atago_core::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, KEY_ACCOUNT_CODE, KEY_ACTOR_ID, KEY_AMOUNT_MINOR,
    KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_REVERSAL_OF, MIN_SCHEMA_VERSION,
    MLDSA65_PUBKEY_LEN, MLDSA65_RND_LEN, RELEASE_QUARANTINE_ACTION,
};
use atago_core::decision::{Decision, RejectCode};
use atago_core::device_head::next_device_head;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::payload::encode_validated_payload;
use atago_core::ports::EntropyPort;
use atago_core::preimage::device_preimage;
use atago_core::quarantine_release::{quarantine_release_preimage, QuarantineReleaseCommand};
use atago_core::seal::seal_preimage;
use atago_core::signer::{DeviceMldsaSignerPort, SoftwareMldsa65DeviceSigner};
use atago_core::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};
use common::{
    connect_superuser, connect_worker, count_rows, id, TestResult, TestSigner, SEAL_KEY_ID,
    SEAL_SEED,
};
use ed25519_dalek::{Signer, SigningKey};
use postgres::Client;
use zeroize::Zeroizing;

const T0_US: i64 = 1_760_000_000_000_000;
const HOUR_US: i64 = 3_600 * 1_000_000;
const CAP_CERT_PREFIX: &[u8] = b"ATAGO_CAP_CERT_V1:";
const EVENT_REQUIRED: &str = "fx_required";
const EVENT_FORBIDDEN: &str = "fx_forbidden";

struct FixedClock(Cell<i64>);
impl ServerClock for FixedClock {
    fn now_micros(&self) -> Result<i64, WorkerError> {
        Ok(self.0.get())
    }
}

struct MapOwnerKeys(BTreeMap<[u8; 16], [u8; 32]>);
impl TrustedOwnerKeys for MapOwnerKeys {
    fn owner_pub(&self, tenant_id: &[u8; 16]) -> Result<Option<[u8; 32]>, WorkerError> {
        Ok(self.0.get(tenant_id).copied())
    }
}

struct DiscardLog;
impl RejectLog for DiscardLog {
    fn record_reject(&self, _: &[u8; 16], _: &[u8; 16], _: RejectCode) -> Result<(), WorkerError> {
        Ok(())
    }
}

struct CountingSigner {
    inner: TestSigner,
    signed_preimages: RefCell<Vec<Vec<u8>>>,
}
impl CountingSigner {
    fn new() -> Self {
        Self {
            inner: TestSigner::new(),
            signed_preimages: RefCell::new(Vec::new()),
        }
    }
    fn calls(&self) -> usize {
        self.signed_preimages.borrow().len()
    }
    fn last_preimage(&self) -> Option<Vec<u8>> {
        self.signed_preimages.borrow().last().cloned()
    }
}
impl SealSigner for CountingSigner {
    fn key_id(&self) -> &str {
        self.inner.key_id()
    }
    fn sign_seal(&self, preimage: &[u8]) -> Result<[u8; 64], WorkerError> {
        self.signed_preimages.borrow_mut().push(preimage.to_vec());
        self.inner.sign_seal(preimage)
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
    id: [u8; 16],
    ed_key: SigningKey,
    mldsa: SoftwareMldsa65DeviceSigner,
}
impl DeviceKeys {
    fn new(tag: u8, num: u8) -> Result<Self, Box<dyn std::error::Error>> {
        let did = id(0xDD, tag, 0, num);
        let ed_key = SigningKey::from_bytes(&[0x40 + num; 32]);
        let mldsa = SoftwareMldsa65DeviceSigner::new(
            DeviceId::from_bytes(did),
            Zeroizing::new([0x50 + num; 32]),
        )?;
        Ok(Self {
            id: did,
            ed_key,
            mldsa,
        })
    }
}

struct TenantFixture {
    tenant_id: [u8; 16],
    session: WorkerSession,
    owner_pub: [u8; 32],
    actor_id: [u8; 16],
    actor_key: SigningKey,
}

fn setup_tenant(admin: &mut Client, tag: u8) -> Result<TenantFixture, Box<dyn std::error::Error>> {
    let tid = [tag; 16];
    let owner_key = SigningKey::from_bytes(&[0x10_u8.wrapping_add(tag); 32]);
    let owner_pub = owner_key.verifying_key().to_bytes();
    let actor_key = SigningKey::from_bytes(&[0x20_u8.wrapping_add(tag); 32]);
    let actor_id = id(0xAA, tag, 0, 1);
    let cert_id = id(0xCC, tag, 0, 1);
    let sid = id(0x5E, tag, 0, 1);
    let seed_dev = id(0xDD, tag, 0, 0);
    let seal_pub = SigningKey::from_bytes(&SEAL_SEED)
        .verifying_key()
        .to_bytes();
    let spb: &[u8] = &seal_pub;
    admin.execute("INSERT INTO atago.server_seal_keys (key_id, ed25519_pub) VALUES ($1, $2) ON CONFLICT (key_id) DO NOTHING", &[&SEAL_KEY_ID, &spb])?;
    let (tb, ab, cb, sb, sdb) = (
        tid.as_slice(),
        actor_id.as_slice(),
        cert_id.as_slice(),
        sid.as_slice(),
        seed_dev.as_slice(),
    );
    let actor_vk = actor_key.verifying_key();
    let ap: &[u8] = actor_vk.as_bytes();
    let dummy_mldsa = vec![0x11_u8; MLDSA65_PUBKEY_LEN];
    let name = format!("adr0120-tenant-{tag}");
    admin.execute("INSERT INTO atago.tenants (tenant_id, name) VALUES (encode($1::bytea, 'hex')::uuid, $2) ON CONFLICT DO NOTHING", &[&tb, &name])?;
    admin.execute("INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE') ON CONFLICT (tenant_id, actor_id) DO UPDATE SET ed25519_pub = EXCLUDED.ed25519_pub", &[&tb, &ab, &ap])?;
    let cert = CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("tenant_id", CborValue::Bytes(&tid)),
        ("actor_id", CborValue::Bytes(&actor_id)),
        (
            "actions",
            CborValue::TextList(vec![
                EVENT_REQUIRED,
                EVENT_FORBIDDEN,
                RELEASE_QUARANTINE_ACTION,
            ]),
        ),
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
    let (ccb, csb): (&[u8], &[u8]) = (&cert_cbor, &cert_sig);
    admin.execute("INSERT INTO atago.capability_certs (tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519, issued_at) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, $4, $5, now()) ON CONFLICT (tenant_id, cert_id) DO NOTHING", &[&tb, &cb, &ab, &ccb, &csb])?;
    admin.execute("INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, status, lease_expires_at) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, 'ACTIVE', now() + interval '1 day') ON CONFLICT (tenant_id, device_id) DO NOTHING", &[&tb, &sdb, &ap, &dummy_mldsa.as_slice()])?;
    admin.execute("INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'WORKER', now() + interval '1 hour') ON CONFLICT (session_id) DO NOTHING", &[&sb, &tb, &sdb, &ab])?;
    Ok(TenantFixture {
        tenant_id: tid,
        session: WorkerSession {
            session_id: sid,
            tenant_id: tid,
        },
        owner_pub,
        actor_id,
        actor_key,
    })
}

fn register_device(
    admin: &mut Client,
    tenant_id: &[u8; 16],
    dev: &DeviceKeys,
    status: &str,
) -> TestResult {
    let (tb, db): (&[u8], &[u8]) = (tenant_id, &dev.id);
    let dev_vk = dev.ed_key.verifying_key();
    let dp: &[u8] = dev_vk.as_bytes();
    let dev_mb = dev.mldsa.public_key_bytes();
    let mb: &[u8] = &dev_mb;
    admin.execute("INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, status, lease_expires_at) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, $5, now() + interval '1 day') ON CONFLICT (tenant_id, device_id) DO UPDATE SET status = $5, device_head_hash = atago.zero_hash32(), last_accepted_occurred_at = NULL", &[&tb, &db, &dp, &mb, &status])?;
    Ok(())
}

struct SaleSpec {
    event_id: [u8; 16],
    prev_hash: [u8; 32],
    occurred_at_us: i64,
    reversal_of: Option<[u8; 16]>,
    entries: Option<([u8; 16], [u8; 16])>,
}

fn signed_event(
    f: &TenantFixture,
    dev: &DeviceKeys,
    spec: &SaleSpec,
    event_type: &str,
) -> Result<(InboxRow, Hash32), Box<dyn std::error::Error>> {
    let entries_val = spec.entries.as_ref().map(|(e_deb, e_cre)| {
        CborValue::MapList(vec![
            vec![
                (KEY_ENTRY_ID, CborValue::Bytes(e_deb.as_slice())),
                (KEY_ACCOUNT_CODE, CborValue::Text("ACC_A")),
                (KEY_DIRECTION, CborValue::Text(DIRECTION_DEBIT)),
                (KEY_AMOUNT_MINOR, CborValue::Uint(500)),
            ],
            vec![
                (KEY_ENTRY_ID, CborValue::Bytes(e_cre.as_slice())),
                (KEY_ACCOUNT_CODE, CborValue::Text("ACC_B")),
                (KEY_DIRECTION, CborValue::Text(DIRECTION_CREDIT)),
                (KEY_AMOUNT_MINOR, CborValue::Uint(500)),
            ],
        ])
    });
    let mut map_items = vec![(KEY_ACTOR_ID, CborValue::Bytes(&f.actor_id))];
    if let Some(entries) = entries_val {
        map_items.push((KEY_ENTRIES, entries));
    }
    if let Some(ref parent) = spec.reversal_of {
        map_items.push((KEY_REVERSAL_OF, CborValue::Bytes(parent)));
    }
    let body_cbor = encode(&CborValue::Map(map_items))?;
    let payload = encode_validated_payload(
        MIN_SCHEMA_VERSION,
        event_type,
        &body_cbor,
        &ActorId::from_bytes(f.actor_id),
    )?;
    let preimage = device_preimage(
        &DeviceId::from_bytes(dev.id),
        &EventId::from_bytes(spec.event_id),
        &Hash32::from_bytes(spec.prev_hash),
        spec.occurred_at_us,
        &payload,
    );
    let mut entropy = FixedEntropy([0x77; MLDSA65_RND_LEN]);
    let sig_mldsa = dev
        .mldsa
        .sign_device_preimage_mldsa65(&preimage, &mut entropy)?;
    let inbox = InboxRow {
        tenant_id: f.tenant_id,
        event_id: spec.event_id,
        device_id: dev.id,
        prev_hash: spec.prev_hash,
        occurred_at_us: spec.occurred_at_us,
        payload,
        sig_ed25519: dev.ed_key.sign(&preimage).to_bytes(),
        sig_mldsa65: sig_mldsa.to_vec(),
        sig_actor_ed25519: f.actor_key.sign(&preimage).to_bytes(),
        approver_actor_id: None,
        sig_approver_ed25519: None,
    };
    Ok((inbox, next_device_head(&preimage)?))
}

fn insert_inbox(admin: &mut Client, inbox: &InboxRow, received_us: i64) -> TestResult {
    let (t, e, d, p, pl, sd, sm, sa) = (
        &inbox.tenant_id,
        &inbox.event_id,
        &inbox.device_id,
        &inbox.prev_hash,
        &inbox.payload,
        &inbox.sig_ed25519,
        &inbox.sig_mldsa65,
        &inbox.sig_actor_ed25519,
    );
    admin.execute("INSERT INTO atago.sync_inbox (tenant_id, event_id, device_id, device_prev_hash, occurred_at_us, payload, sig_ed25519, sig_mldsa65, sig_actor_ed25519, received_at) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7, $8, $9, timestamptz 'epoch' + $10::bigint * interval '1 microsecond')", &[&t.as_slice(), &e.as_slice(), &d.as_slice(), &p.as_slice(), &inbox.occurred_at_us, pl, &sd.as_slice(), sm, &sa.as_slice(), &received_us])?;
    Ok(())
}

fn quarantine_reason_for(
    admin: &mut Client,
    tenant_id: &[u8; 16],
    event_id: &[u8; 16],
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let (t, e): (&[u8], &[u8]) = (tenant_id, event_id);
    let rows = admin.query("SELECT quarantine_reason FROM atago.quarantined_deltas WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid", &[&t, &e])?;
    Ok(rows.first().map(|r| r.get(0)))
}

fn device_head_and_watermark(
    admin: &mut Client,
    tenant_id: &[u8; 16],
    device_id: &[u8; 16],
) -> Result<(Vec<u8>, Option<i64>), Box<dyn std::error::Error>> {
    let (t, d): (&[u8], &[u8]) = (tenant_id, device_id);
    let row = admin.query_one("SELECT device_head_hash, last_accepted_occurred_at FROM atago.tenant_devices WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND device_id = encode($2::bytea, 'hex')::uuid", &[&t, &d])?;
    Ok((row.get(0), row.get(1)))
}

fn registry() -> Result<TypeRegistry, Box<dyn std::error::Error>> {
    let mut reg = TypeRegistry::new();
    reg.register_with_all_policies(
        EVENT_REQUIRED,
        &[1],
        StepUpPolicy::NotRequired,
        TimePolicy::OfflinePos,
        JournalPolicy::Required,
    )?;
    reg.register_with_all_policies(
        EVENT_FORBIDDEN,
        &[1],
        StepUpPolicy::NotRequired,
        TimePolicy::OfflinePos,
        JournalPolicy::Forbidden,
    )?;
    Ok(reg)
}

type Fail = Box<dyn std::error::Error>;

fn make_deps<'a>(
    keys: &'a MapOwnerKeys,
    reg: &'a TypeRegistry,
    clock: &'a FixedClock,
    signer: &'a CountingSigner,
) -> BatchDeps<'a> {
    BatchDeps {
        owner_keys: keys,
        signer,
        registry: reg,
        clock,
        log: &DiscardLog,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
            max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    }
}

struct Env {
    admin: Client,
    worker: Client,
    f: TenantFixture,
    keys: MapOwnerKeys,
    reg: TypeRegistry,
    clock: FixedClock,
    signer: CountingSigner,
}

impl Env {
    fn new(tag: u8, clock_us: i64) -> Result<Self, Fail> {
        let mut admin = connect_superuser()?;
        let f = setup_tenant(&mut admin, tag)?;
        let mut keys_map = BTreeMap::new();
        keys_map.insert(f.tenant_id, f.owner_pub);
        Ok(Self {
            admin,
            worker: connect_worker()?,
            f,
            keys: MapOwnerKeys(keys_map),
            reg: registry()?,
            clock: FixedClock(Cell::new(clock_us)),
            signer: CountingSigner::new(),
        })
    }

    fn add_device(&mut self, tag: u8, num: u8, status: &str) -> Result<DeviceKeys, Fail> {
        let dev = DeviceKeys::new(tag, num)?;
        register_device(&mut self.admin, &self.f.tenant_id, &dev, status)?;
        Ok(dev)
    }

    fn submit(
        &mut self,
        dev: &DeviceKeys,
        event_type: &str,
        spec: &SaleSpec,
    ) -> Result<(InboxRow, Hash32), Fail> {
        let (row, head) = signed_event(&self.f, dev, spec, event_type)?;
        insert_inbox(&mut self.admin, &row, spec.occurred_at_us + 1)?;
        Ok((row, head))
    }

    fn run(&mut self, worker_name: &str) -> Result<BatchReport, Fail> {
        let deps = make_deps(&self.keys, &self.reg, &self.clock, &self.signer);
        Ok(process_batch(
            &mut self.worker,
            &self.f.session,
            worker_name,
            &deps,
        )?)
    }

    fn release(
        &mut self,
        tag: u8,
        event_id: [u8; 16],
    ) -> Result<Option<EventReleaseOutcome>, Fail> {
        let release_id = id(0x99, tag, 0, 1);
        let eids = [EventId::from_bytes(event_id)];
        let aid = ActorId::from_bytes(self.f.actor_id);
        let issued_at_micros = T0_US + 30;
        let cmd = QuarantineReleaseCommand {
            tenant_id: &self.f.tenant_id,
            release_id: &release_id,
            actor_id: &aid,
            issued_at_micros,
            event_ids: &eids,
        };
        let req = SignedQuarantineRelease {
            release_id,
            actor_id: self.f.actor_id,
            issued_at_micros,
            event_ids: vec![event_id],
            owner_sig_ed25519: self
                .f
                .actor_key
                .sign(&quarantine_release_preimage(&cmd)?)
                .to_bytes(),
        };
        let deps = make_deps(&self.keys, &self.reg, &self.clock, &self.signer);
        let rep = process_quarantine_release(&mut self.worker, &self.f.session, &deps, &req)?
            .map_err(|e| format!("auth err: {e:?}"))?;
        Ok(rep.results.first().map(|r| r.outcome.clone()))
    }
}

fn spec(
    event_id: [u8; 16],
    prev: &Hash32,
    offset_us: i64,
    reversal_of: Option<[u8; 16]>,
    entries: Option<([u8; 16], [u8; 16])>,
) -> SaleSpec {
    SaleSpec {
        event_id,
        prev_hash: *prev.as_bytes(),
        occurred_at_us: T0_US + offset_us,
        reversal_of,
        entries,
    }
}

fn first_completion(report: &BatchReport) -> Option<Completion> {
    match report.events.first().map(|e| &e.result) {
        Some(EventResult::Done {
            completion,
            mark: MarkOutcome::Marked,
            ..
        }) => Some(*completion),
        _ => None,
    }
}

fn ledger_state(
    admin: &mut Client,
    tenant_id: &[u8; 16],
    event_id: &[u8; 16],
) -> Result<Option<(String, i64)>, Fail> {
    let (t, e): (&[u8], &[u8]) = (tenant_id, event_id);
    let rows = admin.query(
        "SELECT l.journal_policy, (SELECT COUNT(*) FROM atago.ledger_entries x \
         WHERE x.tenant_id = l.tenant_id AND x.event_id = l.event_id) \
         FROM atago.append_only_ledger l \
         WHERE l.tenant_id = encode($1::bytea, 'hex')::uuid \
           AND l.event_id = encode($2::bytea, 'hex')::uuid",
        &[&t, &e],
    )?;
    Ok(rows.first().map(|r| (r.get(0), r.get(1))))
}

fn chain_head_of(admin: &mut Client, tenant_id: &[u8; 16]) -> Result<Option<Vec<u8>>, Fail> {
    let t: &[u8] = tenant_id;
    let rows = admin.query(
        "SELECT head_event_hash FROM atago.tenant_chain_heads \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
        &[&t],
    )?;
    Ok(rows.first().map(|r| r.get(0)))
}

fn expected_seal(
    f: &TenantFixture,
    decision: Decision,
    dev: &DeviceKeys,
    event_id: &[u8; 16],
    prev: &Hash32,
    hash: &Hash32,
) -> Result<Vec<u8>, Fail> {
    seal_preimage(
        decision,
        &f.tenant_id,
        &DeviceId::from_bytes(dev.id),
        &EventId::from_bytes(*event_id),
        prev,
        hash,
    )
    .ok_or_else(|| "seal preimage unavailable".into())
}

fn entries_pair(tag: u8, n: u8) -> Option<([u8; 16], [u8; 16])> {
    Some((id(0xEE, tag, n, 1), id(0xEE, tag, n, 2)))
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn forbidden_without_rows_applies_and_moves_chain() -> TestResult {
    let tag = 0x81;
    let mut env = Env::new(tag, T0_US + 40)?;
    let dev = env.add_device(tag, 1, "ACTIVE")?;
    let (ev1, ev2) = (id(0xEA, tag, 0, 1), id(0xEA, tag, 0, 2));
    let (row1, dh1) = env.submit(
        &dev,
        EVENT_FORBIDDEN,
        &spec(ev1, &Hash32::ZERO, 10, None, None),
    )?;
    let report1 = env.run("w-adr0120-1")?;
    assert_eq!(first_completion(&report1), Some(Completion::Applied));
    let chain1 = ledger_event_hash(&Hash32::ZERO, &row1);
    let state1 = ledger_state(&mut env.admin, &env.f.tenant_id, &ev1)?;
    assert_eq!(state1, Some(("FORBIDDEN".to_string(), 0)));
    let head1 = chain_head_of(&mut env.admin, &env.f.tenant_id)?;
    assert_eq!(head1, Some(chain1.as_bytes().to_vec()));
    assert_eq!(env.signer.calls(), 1);
    let seal1 = expected_seal(
        &env.f,
        Decision::AdmitLedger,
        &dev,
        &ev1,
        &Hash32::ZERO,
        &chain1,
    )?;
    assert_eq!(env.signer.last_preimage(), Some(seal1));
    let (row2, dh2) = env.submit(&dev, EVENT_FORBIDDEN, &spec(ev2, &dh1, 20, None, None))?;
    let report2 = env.run("w-adr0120-1")?;
    assert_eq!(first_completion(&report2), Some(Completion::Applied));
    let chain2 = ledger_event_hash(&chain1, &row2);
    let state2 = ledger_state(&mut env.admin, &env.f.tenant_id, &ev2)?;
    assert_eq!(state2, Some(("FORBIDDEN".to_string(), 0)));
    let head2 = chain_head_of(&mut env.admin, &env.f.tenant_id)?;
    assert_eq!(head2, Some(chain2.as_bytes().to_vec()));
    assert_eq!(env.signer.calls(), 2);
    let seal2 = expected_seal(&env.f, Decision::AdmitLedger, &dev, &ev2, &chain1, &chain2)?;
    assert_eq!(env.signer.last_preimage(), Some(seal2));
    let (dev_head, wm) = device_head_and_watermark(&mut env.admin, &env.f.tenant_id, &dev.id)?;
    assert_eq!(dev_head, dh2.as_bytes());
    assert_eq!(wm, Some(T0_US + 20));
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn forbidden_with_rows_quarantines_unexpected_journal_rows() -> TestResult {
    let tag = 0x82;
    let mut env = Env::new(tag, T0_US + 20)?;
    let dev = env.add_device(tag, 1, "ACTIVE")?;
    let ev1 = id(0xEA, tag, 0, 1);
    let (_row, dh1) = env.submit(
        &dev,
        EVENT_FORBIDDEN,
        &spec(ev1, &Hash32::ZERO, 10, None, entries_pair(tag, 1)),
    )?;
    let report = env.run("w-adr0120-2")?;
    assert_eq!(first_completion(&report), Some(Completion::Quarantined));
    let reason = quarantine_reason_for(&mut env.admin, &env.f.tenant_id, &ev1)?;
    assert_eq!(reason.as_deref(), Some("UNEXPECTED_JOURNAL_ROWS"));
    assert_eq!(ledger_state(&mut env.admin, &env.f.tenant_id, &ev1)?, None);
    assert_eq!(env.signer.calls(), 1);
    let seal = expected_seal(
        &env.f,
        Decision::Quarantine,
        &dev,
        &ev1,
        &Hash32::ZERO,
        &Hash32::ZERO,
    )?;
    assert_eq!(env.signer.last_preimage(), Some(seal));
    let (dev_head, wm) = device_head_and_watermark(&mut env.admin, &env.f.tenant_id, &dev.id)?;
    assert_eq!(dev_head, dh1.as_bytes());
    assert_eq!(wm, Some(T0_US + 10));
    let outcome = env.release(tag, ev1)?;
    assert_eq!(outcome, Some(EventReleaseOutcome::NonReleasableReason));
    assert_eq!(ledger_state(&mut env.admin, &env.f.tenant_id, &ev1)?, None);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn policy_is_per_type_not_global() -> TestResult {
    let tag = 0x83;
    let mut env = Env::new(tag, T0_US + 40)?;
    let dev = env.add_device(tag, 1, "ACTIVE")?;
    let (ev1, ev2, ev3) = (
        id(0xEA, tag, 0, 1),
        id(0xEA, tag, 0, 2),
        id(0xEA, tag, 0, 3),
    );
    let (_r1, dh1) = env.submit(
        &dev,
        EVENT_REQUIRED,
        &spec(ev1, &Hash32::ZERO, 10, None, None),
    )?;
    let rep1 = env.run("w-adr0120-3")?;
    assert_eq!(first_completion(&rep1), Some(Completion::Quarantined));
    let reason = quarantine_reason_for(&mut env.admin, &env.f.tenant_id, &ev1)?;
    assert_eq!(reason.as_deref(), Some("NO_JOURNAL_ROWS"));
    let (_r2, dh2) = env.submit(&dev, EVENT_FORBIDDEN, &spec(ev2, &dh1, 20, None, None))?;
    let rep2 = env.run("w-adr0120-3")?;
    assert_eq!(first_completion(&rep2), Some(Completion::Applied));
    let state2 = ledger_state(&mut env.admin, &env.f.tenant_id, &ev2)?;
    assert_eq!(state2, Some(("FORBIDDEN".to_string(), 0)));
    let (_r3, _dh3) = env.submit(
        &dev,
        EVENT_REQUIRED,
        &spec(ev3, &dh2, 30, None, entries_pair(tag, 3)),
    )?;
    let rep3 = env.run("w-adr0120-3")?;
    assert_eq!(first_completion(&rep3), Some(Completion::Applied));
    let state3 = ledger_state(&mut env.admin, &env.f.tenant_id, &ev3)?;
    assert_eq!(state3, Some(("REQUIRED".to_string(), 2)));
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn reprocess_keeps_required_policy_for_reversal_orphan() -> TestResult {
    let tag = 0x84;
    let mut env = Env::new(tag, T0_US + 15)?;
    let orphan_dev = env.add_device(tag, 1, "ACTIVE")?;
    let parent_dev = env.add_device(tag, 2, "ACTIVE")?;
    let (parent_id, orphan_id) = (id(0xEA, tag, 0, 1), id(0xEA, tag, 0, 2));
    let (_ro, head_o) = env.submit(
        &orphan_dev,
        EVENT_REQUIRED,
        &spec(
            orphan_id,
            &Hash32::ZERO,
            10,
            Some(parent_id),
            entries_pair(tag, 2),
        ),
    )?;
    env.run("w-adr0120-4")?;
    let pending = count_rows(&mut env.admin, "pending_causal_events", env.f.tenant_id[0])?;
    assert_eq!(pending, 1);
    let tenant_bytes: &[u8] = &env.f.tenant_id;
    let parked_at_us = T0_US + 15;
    env.admin.execute(
        "UPDATE atago.pending_causal_events \
         SET parked_at = timestamptz 'epoch' + $2::bigint * interval '1 microsecond' \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
        &[&tenant_bytes, &parked_at_us],
    )?;
    env.submit(
        &parent_dev,
        EVENT_REQUIRED,
        &spec(parent_id, &Hash32::ZERO, 5, None, entries_pair(tag, 1)),
    )?;
    env.clock.0.set(T0_US + 21);
    let report = env.run("w-adr0120-4")?;
    match report.events.first().map(|e| e.result.clone()) {
        Some(EventResult::Done {
            completion: Completion::Applied,
            replayed_pending,
            reprocess_error: None,
            ..
        }) => {
            assert_eq!(replayed_pending.len(), 1);
            assert!(replayed_pending
                .iter()
                .all(|p| p.result == PendingResult::Applied && p.mark_error.is_none()));
        }
        other => return Err(format!("unexpected parent result: {other:?}").into()),
    }
    let pending_after = count_rows(&mut env.admin, "pending_causal_events", env.f.tenant_id[0])?;
    assert_eq!(pending_after, 0);
    let orphan_state = ledger_state(&mut env.admin, &env.f.tenant_id, &orphan_id)?;
    assert_eq!(orphan_state, Some(("REQUIRED".to_string(), 2)));
    let parent_state = ledger_state(&mut env.admin, &env.f.tenant_id, &parent_id)?;
    assert_eq!(parent_state, Some(("REQUIRED".to_string(), 2)));
    let (dev_head, wm) =
        device_head_and_watermark(&mut env.admin, &env.f.tenant_id, &orphan_dev.id)?;
    assert_eq!(dev_head, head_o.as_bytes());
    assert_eq!(wm, Some(T0_US + 10));
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn revoked_device_quarantine_wins_over_journal_policy() -> TestResult {
    let tag = 0x85;
    let mut env = Env::new(tag, T0_US + 40)?;
    let dev = env.add_device(tag, 1, "REVOKED")?;
    let (ev1, ev2) = (id(0xEA, tag, 0, 1), id(0xEA, tag, 0, 2));
    let (_r1, dh1) = env.submit(
        &dev,
        EVENT_FORBIDDEN,
        &spec(ev1, &Hash32::ZERO, 10, None, entries_pair(tag, 1)),
    )?;
    let rep1 = env.run("w-adr0120-5")?;
    assert_eq!(first_completion(&rep1), Some(Completion::Quarantined));
    let reason1 = quarantine_reason_for(&mut env.admin, &env.f.tenant_id, &ev1)?;
    assert_eq!(reason1.as_deref(), Some("REVOKED_OR_STALE_DEVICE"));
    env.submit(&dev, EVENT_REQUIRED, &spec(ev2, &dh1, 20, None, None))?;
    let rep2 = env.run("w-adr0120-5")?;
    assert_eq!(first_completion(&rep2), Some(Completion::Quarantined));
    let reason2 = quarantine_reason_for(&mut env.admin, &env.f.tenant_id, &ev2)?;
    assert_eq!(reason2.as_deref(), Some("REVOKED_OR_STALE_DEVICE"));
    Ok(())
}
