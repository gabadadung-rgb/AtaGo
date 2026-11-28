#![allow(clippy::expect_used)]

mod common;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

use atago_admit::batch_ports::{RejectLog, ServerClock};
use atago_admit::error::WorkerError;
use atago_admit::inbox::{InboxRow, MarkOutcome};
use atago_admit::owner_keys::TrustedOwnerKeys;
use atago_admit::process_batch::{process_batch, BatchDeps};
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
use atago_core::type_registry::{StepUpPolicy, TypeRegistry};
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
const EVENT_SALE: &str = "sale";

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
    let name = format!("adr0114-tenant-{tag}");
    admin.execute("INSERT INTO atago.tenants (tenant_id, name) VALUES (encode($1::bytea, 'hex')::uuid, $2) ON CONFLICT DO NOTHING", &[&tb, &name])?;
    admin.execute("INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE') ON CONFLICT (tenant_id, actor_id) DO UPDATE SET ed25519_pub = EXCLUDED.ed25519_pub", &[&tb, &ab, &ap])?;
    let cert = CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("tenant_id", CborValue::Bytes(&tid)),
        ("actor_id", CborValue::Bytes(&actor_id)),
        (
            "actions",
            CborValue::TextList(vec![EVENT_SALE, RELEASE_QUARANTINE_ACTION]),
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

fn signed_sale(
    f: &TenantFixture,
    dev: &DeviceKeys,
    spec: &SaleSpec,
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
        EVENT_SALE,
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
    reg.register_with_policy(EVENT_SALE, &[1], StepUpPolicy::NotRequired)?;
    Ok(reg)
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn no_journal_rows_quarantines_once_without_wasting_seal_and_advances_device_head() -> TestResult {
    let mut admin = connect_superuser()?;
    let tag = 0x71;
    let f = setup_tenant(&mut admin, tag)?;
    let dev = DeviceKeys::new(tag, 1)?;
    register_device(&mut admin, &f.tenant_id, &dev, "ACTIVE")?;
    let ev_empty = id(0xEA, tag, 0, 1);
    let (row1, head1) = signed_sale(
        &f,
        &dev,
        &SaleSpec {
            event_id: ev_empty,
            prev_hash: [0u8; 32],
            occurred_at_us: T0_US + 10,
            reversal_of: None,
            entries: None,
        },
    )?;
    insert_inbox(&mut admin, &row1, T0_US + 11)?;
    let mut keys_map = BTreeMap::new();
    keys_map.insert(f.tenant_id, f.owner_pub);
    let (keys, reg, clock, signer) = (
        MapOwnerKeys(keys_map),
        registry()?,
        FixedClock(Cell::new(T0_US + 12)),
        CountingSigner::new(),
    );
    let deps = BatchDeps {
        owner_keys: &keys,
        signer: &signer,
        registry: &reg,
        clock: &clock,
        log: &DiscardLog,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
            max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };
    let mut worker = connect_worker()?;
    let report1 = process_batch(&mut worker, &f.session, "w-adr0114-1", &deps)?;
    assert!(matches!(
        report1.events.first().map(|e| e.result.clone()),
        Some(EventResult::Done {
            completion: Completion::Quarantined,
            mark: MarkOutcome::Marked,
            ..
        })
    ));
    assert_eq!(signer.calls(), 1);
    let expected_seal = seal_preimage(
        Decision::Quarantine,
        &f.tenant_id,
        &DeviceId::from_bytes(dev.id),
        &EventId::from_bytes(ev_empty),
        &Hash32::ZERO,
        &Hash32::ZERO,
    )
    .expect("seal");
    assert_eq!(signer.last_preimage(), Some(expected_seal));
    assert_eq!(
        quarantine_reason_for(&mut admin, &f.tenant_id, &ev_empty)?.as_deref(),
        Some("NO_JOURNAL_ROWS")
    );
    let (head_after_1, wm_after_1) = device_head_and_watermark(&mut admin, &f.tenant_id, &dev.id)?;
    assert_eq!(head_after_1, head1.as_bytes());
    assert_eq!(wm_after_1, Some(T0_US + 10));
    let (row2, head2) = signed_sale(
        &f,
        &dev,
        &SaleSpec {
            event_id: id(0xEA, tag, 0, 2),
            prev_hash: *head1.as_bytes(),
            occurred_at_us: T0_US + 20,
            reversal_of: None,
            entries: Some((id(0xEE, tag, 2, 1), id(0xEE, tag, 2, 2))),
        },
    )?;
    insert_inbox(&mut admin, &row2, T0_US + 21)?;
    let report2 = process_batch(&mut worker, &f.session, "w-adr0114-1", &deps)?;
    assert!(matches!(
        report2.events.first().map(|e| e.result.clone()),
        Some(EventResult::Done {
            completion: Completion::Applied,
            mark: MarkOutcome::Marked,
            ..
        })
    ));
    let (head_after_2, _) = device_head_and_watermark(&mut admin, &f.tenant_id, &dev.id)?;
    assert_eq!(head_after_2, head2.as_bytes());
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn entry_id_collision_quarantines_without_chain_retry_and_advances_device_head() -> TestResult {
    let mut admin = connect_superuser()?;
    let tag = 0x72;
    let f = setup_tenant(&mut admin, tag)?;
    let dev = DeviceKeys::new(tag, 1)?;
    register_device(&mut admin, &f.tenant_id, &dev, "ACTIVE")?;
    let shared_entry = id(0xEE, tag, 1, 1);
    let (row1, head1) = signed_sale(
        &f,
        &dev,
        &SaleSpec {
            event_id: id(0xEA, tag, 0, 1),
            prev_hash: [0u8; 32],
            occurred_at_us: T0_US + 10,
            reversal_of: None,
            entries: Some((shared_entry, id(0xEE, tag, 1, 2))),
        },
    )?;
    let ev2 = id(0xEA, tag, 0, 2);
    let (row2, head2) = signed_sale(
        &f,
        &dev,
        &SaleSpec {
            event_id: ev2,
            prev_hash: *head1.as_bytes(),
            occurred_at_us: T0_US + 20,
            reversal_of: None,
            entries: Some((shared_entry, id(0xEE, tag, 2, 2))),
        },
    )?;
    let (row3, head3) = signed_sale(
        &f,
        &dev,
        &SaleSpec {
            event_id: id(0xEA, tag, 0, 3),
            prev_hash: *head2.as_bytes(),
            occurred_at_us: T0_US + 30,
            reversal_of: None,
            entries: Some((id(0xEE, tag, 3, 1), id(0xEE, tag, 3, 2))),
        },
    )?;
    insert_inbox(&mut admin, &row1, T0_US + 11)?;
    insert_inbox(&mut admin, &row2, T0_US + 21)?;
    insert_inbox(&mut admin, &row3, T0_US + 31)?;
    let mut keys_map = BTreeMap::new();
    keys_map.insert(f.tenant_id, f.owner_pub);
    let (keys, reg, clock, signer) = (
        MapOwnerKeys(keys_map),
        registry()?,
        FixedClock(Cell::new(T0_US + 40)),
        CountingSigner::new(),
    );
    let deps = BatchDeps {
        owner_keys: &keys,
        signer: &signer,
        registry: &reg,
        clock: &clock,
        log: &DiscardLog,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
            max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };
    let mut worker = connect_worker()?;
    let report = process_batch(&mut worker, &f.session, "w-adr0114-2", &deps)?;
    assert!(matches!(
        report.events.first().map(|e| e.result.clone()),
        Some(EventResult::Done {
            completion: Completion::Applied,
            ..
        })
    ));
    assert!(matches!(
        report.events.get(1).map(|e| e.result.clone()),
        Some(EventResult::Done {
            completion: Completion::Quarantined,
            mark: MarkOutcome::Marked,
            ..
        })
    ));
    assert!(matches!(
        report.events.get(2).map(|e| e.result.clone()),
        Some(EventResult::Done {
            completion: Completion::Applied,
            mark: MarkOutcome::Marked,
            ..
        })
    ));
    assert_eq!(signer.calls(), 4);
    assert_eq!(
        quarantine_reason_for(&mut admin, &f.tenant_id, &ev2)?.as_deref(),
        Some("ENTRY_ID_COLLISION")
    );
    let (head_after_3, _) = device_head_and_watermark(&mut admin, &f.tenant_id, &dev.id)?;
    assert_eq!(head_after_3, head3.as_bytes());
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn pending_reprocess_quarantines_empty_and_colliding_orphans_with_null_device_head() -> TestResult {
    let mut admin = connect_superuser()?;
    let tag = 0x73;
    let f = setup_tenant(&mut admin, tag)?;
    let (dev_orphan, dev_parent) = (DeviceKeys::new(tag, 1)?, DeviceKeys::new(tag, 2)?);
    register_device(&mut admin, &f.tenant_id, &dev_orphan, "ACTIVE")?;
    register_device(&mut admin, &f.tenant_id, &dev_parent, "ACTIVE")?;
    let (parent_id, colliding_entry, orphan_empty, orphan_collide) = (
        id(0xEA, tag, 0, 1),
        id(0xEE, tag, 1, 1),
        id(0xEA, tag, 0, 2),
        id(0xEA, tag, 0, 3),
    );
    let (row_o1, head_o1) = signed_sale(
        &f,
        &dev_orphan,
        &SaleSpec {
            event_id: orphan_empty,
            prev_hash: [0u8; 32],
            occurred_at_us: T0_US + 10,
            reversal_of: Some(parent_id),
            entries: None,
        },
    )?;
    let (row_o2, head_o2) = signed_sale(
        &f,
        &dev_orphan,
        &SaleSpec {
            event_id: orphan_collide,
            prev_hash: *head_o1.as_bytes(),
            occurred_at_us: T0_US + 11,
            reversal_of: Some(parent_id),
            entries: Some((colliding_entry, id(0xEE, tag, 3, 2))),
        },
    )?;
    insert_inbox(&mut admin, &row_o1, T0_US + 12)?;
    insert_inbox(&mut admin, &row_o2, T0_US + 13)?;
    let mut keys_map = BTreeMap::new();
    keys_map.insert(f.tenant_id, f.owner_pub);
    let (keys, reg, clock, signer) = (
        MapOwnerKeys(keys_map),
        registry()?,
        FixedClock(Cell::new(T0_US + 15)),
        TestSigner::new(),
    );
    let deps = BatchDeps {
        owner_keys: &keys,
        signer: &signer,
        registry: &reg,
        clock: &clock,
        log: &DiscardLog,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
            max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };
    let mut worker = connect_worker()?;
    process_batch(&mut worker, &f.session, "w-adr0114-3", &deps)?;
    assert_eq!(
        count_rows(&mut admin, "pending_causal_events", f.tenant_id[0])?,
        2
    );
    let tenant_bytes: &[u8] = &f.tenant_id;
    let parked_at_us = T0_US + 15;
    admin.execute(
        "UPDATE atago.pending_causal_events \
         SET parked_at = timestamptz 'epoch' + $2::bigint * interval '1 microsecond' \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
        &[&tenant_bytes, &parked_at_us],
    )?;
    let (row_parent, _) = signed_sale(
        &f,
        &dev_parent,
        &SaleSpec {
            event_id: parent_id,
            prev_hash: [0u8; 32],
            occurred_at_us: T0_US + 5,
            reversal_of: None,
            entries: Some((colliding_entry, id(0xEE, tag, 1, 2))),
        },
    )?;
    insert_inbox(&mut admin, &row_parent, T0_US + 20)?;
    clock.0.set(T0_US + 21);
    let parent_report = process_batch(&mut worker, &f.session, "w-adr0114-3", &deps)?;
    match parent_report.events.first().map(|e| e.result.clone()) {
        Some(EventResult::Done {
            completion: Completion::Applied,
            replayed_pending,
            reprocess_error: None,
            ..
        }) => {
            assert_eq!(replayed_pending.len(), 2);
            assert!(replayed_pending
                .iter()
                .all(|p| p.result == PendingResult::Quarantined && p.mark_error.is_none()));
        }
        other => return Err(format!("unexpected parent result: {other:?}").into()),
    }
    assert_eq!(
        count_rows(&mut admin, "pending_causal_events", f.tenant_id[0])?,
        0
    );
    assert_eq!(
        quarantine_reason_for(&mut admin, &f.tenant_id, &orphan_empty)?.as_deref(),
        Some("NO_JOURNAL_ROWS")
    );
    assert_eq!(
        quarantine_reason_for(&mut admin, &f.tenant_id, &orphan_collide)?.as_deref(),
        Some("ENTRY_ID_COLLISION")
    );
    let (head_orphan_after, wm_orphan_after) =
        device_head_and_watermark(&mut admin, &f.tenant_id, &dev_orphan.id)?;
    assert_eq!(head_orphan_after, head_o2.as_bytes());
    assert_eq!(wm_orphan_after, Some(T0_US + 11));
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn owner_release_refuses_no_journal_rows_and_precedence_holds() -> TestResult {
    let mut admin = connect_superuser()?;
    let tag = 0x74;
    let f = setup_tenant(&mut admin, tag)?;
    let (dev_active, dev_revoked) = (DeviceKeys::new(tag, 1)?, DeviceKeys::new(tag, 2)?);
    register_device(&mut admin, &f.tenant_id, &dev_active, "ACTIVE")?;
    register_device(&mut admin, &f.tenant_id, &dev_revoked, "REVOKED")?;
    let (ev_revoked, ev_bad_sig, ev_empty) = (
        id(0xEA, tag, 0, 1),
        id(0xEA, tag, 0, 2),
        id(0xEA, tag, 0, 3),
    );
    let (row_revoked, _) = signed_sale(
        &f,
        &dev_revoked,
        &SaleSpec {
            event_id: ev_revoked,
            prev_hash: [0u8; 32],
            occurred_at_us: T0_US + 10,
            reversal_of: None,
            entries: None,
        },
    )?;
    let (mut row_bad_sig, _) = signed_sale(
        &f,
        &dev_active,
        &SaleSpec {
            event_id: ev_bad_sig,
            prev_hash: [0u8; 32],
            occurred_at_us: T0_US + 11,
            reversal_of: None,
            entries: None,
        },
    )?;
    row_bad_sig.sig_ed25519[0] ^= 0xFF;
    let (row_empty, _) = signed_sale(
        &f,
        &dev_active,
        &SaleSpec {
            event_id: ev_empty,
            prev_hash: [0u8; 32],
            occurred_at_us: T0_US + 12,
            reversal_of: None,
            entries: None,
        },
    )?;
    insert_inbox(&mut admin, &row_revoked, T0_US + 13)?;
    insert_inbox(&mut admin, &row_bad_sig, T0_US + 14)?;
    insert_inbox(&mut admin, &row_empty, T0_US + 15)?;
    let mut keys_map = BTreeMap::new();
    keys_map.insert(f.tenant_id, f.owner_pub);
    let (keys, reg, clock, signer) = (
        MapOwnerKeys(keys_map),
        registry()?,
        FixedClock(Cell::new(T0_US + 20)),
        TestSigner::new(),
    );
    let deps = BatchDeps {
        owner_keys: &keys,
        signer: &signer,
        registry: &reg,
        clock: &clock,
        log: &DiscardLog,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
            max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };
    let mut worker = connect_worker()?;
    process_batch(&mut worker, &f.session, "w-adr0114-4", &deps)?;
    assert_eq!(
        quarantine_reason_for(&mut admin, &f.tenant_id, &ev_revoked)?.as_deref(),
        Some("REVOKED_OR_STALE_DEVICE")
    );
    assert_eq!(
        quarantine_reason_for(&mut admin, &f.tenant_id, &ev_bad_sig)?,
        None
    );
    assert_eq!(
        quarantine_reason_for(&mut admin, &f.tenant_id, &ev_empty)?.as_deref(),
        Some("NO_JOURNAL_ROWS")
    );
    let release_id = id(0x99, tag, 0, 1);
    let eids = [EventId::from_bytes(ev_empty)];
    let aid = ActorId::from_bytes(f.actor_id);
    let issued_at_micros = T0_US + 30;
    let cmd = QuarantineReleaseCommand {
        tenant_id: &f.tenant_id,
        release_id: &release_id,
        actor_id: &aid,
        issued_at_micros,
        event_ids: &eids,
    };
    let req = SignedQuarantineRelease {
        release_id,
        actor_id: f.actor_id,
        issued_at_micros,
        event_ids: vec![ev_empty],
        owner_sig_ed25519: f
            .actor_key
            .sign(&quarantine_release_preimage(&cmd)?)
            .to_bytes(),
    };
    let rel_rep = process_quarantine_release(&mut worker, &f.session, &deps, &req)?
        .map_err(|e| format!("auth err: {e:?}"))?;
    assert_eq!(
        rel_rep.results.first().map(|r| r.outcome.clone()),
        Some(EventReleaseOutcome::NonReleasableReason)
    );
    Ok(())
}
