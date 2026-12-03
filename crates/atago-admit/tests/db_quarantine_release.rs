//! Integration tests for ADR-0111 (Irisan A3): offline window quarantine, rollback suspicion,
//! parked_at-based PENDING_CAUSAL reprocessing, bounded owner release, cascade, and idempotency.
//! Run through `scripts/test_db_worker.sh`.

#![allow(clippy::expect_used)]

mod common;

use std::cell::Cell;
use std::collections::BTreeMap;

use atago_admit::batch_ports::{RejectLog, ServerClock};
use atago_admit::error::WorkerError;
use atago_admit::inbox::InboxRow;
use atago_admit::owner_keys::TrustedOwnerKeys;
use atago_admit::process_batch::{process_batch, BatchDeps};
use atago_admit::process_event::{Completion, EventResult, PendingResult};
use atago_admit::quarantine_release::{
    process_batch_with_releases, process_quarantine_dismiss, process_quarantine_release,
    DismissAuthError, EventDismissOutcome, EventReleaseOutcome, ReleaseAuthError,
    SignedQuarantineDismiss, SignedQuarantineRelease,
};
use atago_admit::quarantine_ttl::{
    expire_pending_causal_beyond_ttl, expire_quarantined_beyond_ttl,
};
use atago_admit::session::WorkerSession;
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::OfflinePolicy;
use atago_core::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, DISMISS_QUARANTINE_ACTION, KEY_ACCOUNT_CODE, KEY_ACTOR_ID,
    KEY_AMOUNT_MINOR, KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_REVERSAL_OF,
    MIN_SCHEMA_VERSION, MLDSA65_PUBKEY_LEN, MLDSA65_RND_LEN, QUARANTINE_TTL_MICROS,
    RELEASE_QUARANTINE_ACTION,
};
use atago_core::decision::RejectCode;
use atago_core::device_head::next_device_head;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::payload::encode_validated_payload;
use atago_core::ports::EntropyPort;
use atago_core::preimage::device_preimage;
use atago_core::quarantine_release::{
    quarantine_dismiss_preimage, quarantine_release_preimage, QuarantineDismissCommand,
    QuarantineReleaseCommand,
};
use atago_core::signer::{DeviceMldsaSignerPort, SoftwareMldsa65DeviceSigner};
use atago_core::type_registry::{StepUpPolicy, TypeRegistry};
use common::{
    connect_superuser, connect_worker, count_rows, id, TestResult, TestSigner, SEAL_KEY_ID,
    SEAL_SEED,
};
use ed25519_dalek::{Signer, SigningKey};
use postgres::Client;
use zeroize::Zeroizing;

const T0_US: i64 = 1_750_000_000_000_000;
const SEC_US: i64 = 1_000_000;
const HOUR_US: i64 = 3_600 * SEC_US;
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
    fn record_reject(
        &self,
        _tenant_id: &[u8; 16],
        _event_id: &[u8; 16],
        _code: RejectCode,
    ) -> Result<(), WorkerError> {
        Ok(())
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
    admin.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub) VALUES ($1, $2) ON CONFLICT (key_id) DO NOTHING",
        &[&SEAL_KEY_ID, &spb],
    )?;

    let tb: &[u8] = &tid;
    let ab: &[u8] = &actor_id;
    let cb: &[u8] = &cert_id;
    let sb: &[u8] = &sid;
    let sdb: &[u8] = &seed_dev;
    let actor_vk = actor_key.verifying_key();
    let ap: &[u8] = actor_vk.as_bytes();
    let dummy_mldsa = vec![0x11_u8; MLDSA65_PUBKEY_LEN];
    let name = format!("a3-tenant-{tag}");
    admin.execute(
        "INSERT INTO atago.tenants (tenant_id, name) VALUES (encode($1::bytea, 'hex')::uuid, $2) ON CONFLICT DO NOTHING",
        &[&tb, &name],
    )?;
    admin.execute(
        "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE') \
         ON CONFLICT (tenant_id, actor_id) DO UPDATE SET ed25519_pub = EXCLUDED.ed25519_pub",
        &[&tb, &ab, &ap],
    )?;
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
    let ccb: &[u8] = &cert_cbor;
    let csb: &[u8] = &cert_sig;
    admin.execute(
        "INSERT INTO atago.capability_certs (tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519, issued_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, $4, $5, now()) \
         ON CONFLICT (tenant_id, cert_id) DO NOTHING",
        &[&tb, &cb, &ab, &ccb, &csb],
    )?;
    admin.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, status, lease_expires_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, 'ACTIVE', now() + interval '1 day') \
         ON CONFLICT (tenant_id, device_id) DO NOTHING",
        &[&tb, &sdb, &ap, &dummy_mldsa.as_slice()],
    )?;
    admin.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'WORKER', now() + interval '1 hour') \
         ON CONFLICT (session_id) DO NOTHING",
        &[&sb, &tb, &sdb, &ab],
    )?;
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

fn register_device(admin: &mut Client, tenant_id: &[u8; 16], dev: &DeviceKeys) -> TestResult {
    let tb: &[u8] = tenant_id;
    let db: &[u8] = &dev.id;
    let dev_vk = dev.ed_key.verifying_key();
    let dp: &[u8] = dev_vk.as_bytes();
    let dev_mb = dev.mldsa.public_key_bytes();
    let mb: &[u8] = &dev_mb;
    admin.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, status, lease_expires_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, 'ACTIVE', now() + interval '1 day') \
         ON CONFLICT (tenant_id, device_id) DO UPDATE SET status = 'ACTIVE', device_head_hash = atago.zero_hash32(), last_accepted_occurred_at = NULL",
        &[&tb, &db, &dp, &mb],
    )?;
    Ok(())
}

fn signed_sale(
    f: &TenantFixture,
    dev: &DeviceKeys,
    event_n: u8,
    prev_hash: [u8; 32],
    occurred_at_us: i64,
    reversal_of: Option<[u8; 16]>,
) -> Result<(InboxRow, Hash32), Box<dyn std::error::Error>> {
    let tag = f.tenant_id[0];
    let eid = id(0xEA, tag, 0, event_n);
    let e_deb = id(0xEE, tag, event_n, 1);
    let e_cre = id(0xEE, tag, event_n, 2);
    let entries = CborValue::MapList(vec![
        vec![
            (KEY_ENTRY_ID, CborValue::Bytes(&e_deb)),
            (KEY_ACCOUNT_CODE, CborValue::Text("ACC_A")),
            (KEY_DIRECTION, CborValue::Text(DIRECTION_DEBIT)),
            (KEY_AMOUNT_MINOR, CborValue::Uint(500)),
        ],
        vec![
            (KEY_ENTRY_ID, CborValue::Bytes(&e_cre)),
            (KEY_ACCOUNT_CODE, CborValue::Text("ACC_B")),
            (KEY_DIRECTION, CborValue::Text(DIRECTION_CREDIT)),
            (KEY_AMOUNT_MINOR, CborValue::Uint(500)),
        ],
    ]);
    let mut map_items = vec![
        (KEY_ACTOR_ID, CborValue::Bytes(&f.actor_id)),
        (KEY_ENTRIES, entries),
    ];
    if let Some(ref parent) = reversal_of {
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
        &EventId::from_bytes(eid),
        &Hash32::from_bytes(prev_hash),
        occurred_at_us,
        &payload,
    );
    let mut entropy = FixedEntropy([0x77; MLDSA65_RND_LEN]);
    let sig_mldsa = dev
        .mldsa
        .sign_device_preimage_mldsa65(&preimage, &mut entropy)?;
    let inbox = InboxRow {
        tenant_id: f.tenant_id,
        event_id: eid,
        device_id: dev.id,
        prev_hash,
        occurred_at_us,
        payload,
        sig_ed25519: dev.ed_key.sign(&preimage).to_bytes(),
        sig_mldsa65: sig_mldsa.to_vec(),
        sig_actor_ed25519: f.actor_key.sign(&preimage).to_bytes(),
        approver_actor_id: None,
        sig_approver_ed25519: None,
    };
    let head = next_device_head(&preimage)?;
    Ok((inbox, head))
}

fn insert_inbox(admin: &mut Client, inbox: &InboxRow, received_us: i64) -> TestResult {
    let t: &[u8] = &inbox.tenant_id;
    let e: &[u8] = &inbox.event_id;
    let d: &[u8] = &inbox.device_id;
    let p: &[u8] = &inbox.prev_hash;
    let pl: &[u8] = &inbox.payload;
    let sd: &[u8] = &inbox.sig_ed25519;
    let sm: &[u8] = &inbox.sig_mldsa65;
    let sa: &[u8] = &inbox.sig_actor_ed25519;
    admin.execute(
        "INSERT INTO atago.sync_inbox (tenant_id, event_id, device_id, device_prev_hash, \
         occurred_at_us, payload, sig_ed25519, sig_mldsa65, sig_actor_ed25519, received_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                 encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7, $8, $9, \
                 timestamptz 'epoch' + $10::bigint * interval '1 microsecond')",
        &[
            &t,
            &e,
            &d,
            &p,
            &inbox.occurred_at_us,
            &pl,
            &sd,
            &sm,
            &sa,
            &received_us,
        ],
    )?;
    Ok(())
}

fn sign_release(
    f: &TenantFixture,
    release_n: u8,
    issued_at_micros: i64,
    event_ids: Vec<[u8; 16]>,
) -> Result<SignedQuarantineRelease, Box<dyn std::error::Error>> {
    let release_id = id(0x99, f.tenant_id[0], 0, release_n);
    let eids: Vec<EventId> = event_ids.iter().copied().map(EventId::from_bytes).collect();
    let aid = ActorId::from_bytes(f.actor_id);
    let cmd = QuarantineReleaseCommand {
        tenant_id: &f.tenant_id,
        release_id: &release_id,
        actor_id: &aid,
        issued_at_micros,
        event_ids: &eids,
    };
    let pre = quarantine_release_preimage(&cmd)?;
    Ok(SignedQuarantineRelease {
        release_id,
        actor_id: f.actor_id,
        issued_at_micros,
        event_ids,
        owner_sig_ed25519: f.actor_key.sign(&pre).to_bytes(),
    })
}

fn sale_registry() -> Result<TypeRegistry, Box<dyn std::error::Error>> {
    let mut reg = TypeRegistry::new();
    reg.register_with_policy(EVENT_SALE, &[1], StepUpPolicy::NotRequired)?;
    Ok(reg)
}

fn device_state(
    admin: &mut Client,
    tid: &[u8; 16],
    did: &[u8; 16],
) -> Result<(Vec<u8>, Option<i64>), Box<dyn std::error::Error>> {
    let tb: &[u8] = tid;
    let db: &[u8] = did;
    let row = admin.query_one(
        "SELECT device_head_hash, last_accepted_occurred_at FROM atago.tenant_devices \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND device_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &db],
    )?;
    Ok((row.try_get(0)?, row.try_get(1)?))
}

fn q_reason(
    admin: &mut Client,
    tid: &[u8; 16],
    eid: &[u8; 16],
) -> Result<String, Box<dyn std::error::Error>> {
    let tb: &[u8] = tid;
    let eb: &[u8] = eid;
    Ok(admin.query_one(
        "SELECT quarantine_reason FROM atago.quarantined_deltas \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &eb],
    )?.try_get(0)?)
}

fn owner_keys_for(f: &TenantFixture) -> MapOwnerKeys {
    let mut m = BTreeMap::new();
    m.insert(f.tenant_id, f.owner_pub);
    MapOwnerKeys(m)
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn offline_window_and_rollback_quarantine_preserve_monotonic_hwm() -> TestResult {
    let mut admin = connect_superuser()?;
    let f = setup_tenant(&mut admin, 0xE1)?;
    let dev1 = DeviceKeys::new(0xE1, 1)?;
    let dev2 = DeviceKeys::new(0xE1, 2)?;
    register_device(&mut admin, &f.tenant_id, &dev1)?;
    register_device(&mut admin, &f.tenant_id, &dev2)?;
    let keys = owner_keys_for(&f);
    let reg = sale_registry()?;
    let signer = TestSigner::new();
    let clock = FixedClock(Cell::new(T0_US));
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

    let (e1, h1) = signed_sale(&f, &dev1, 1, [0; 32], T0_US, None)?;
    let (e2, h2) = signed_sale(&f, &dev1, 2, *h1.as_bytes(), T0_US - 40 * SEC_US, None)?;
    let (e3, h3) = signed_sale(&f, &dev1, 3, *h2.as_bytes(), T0_US - 120 * SEC_US, None)?;
    let (e4, h4) = signed_sale(&f, &dev2, 4, [0; 32], T0_US - 30 * HOUR_US, None)?;
    for (i, row) in [&e1, &e2, &e3, &e4].iter().enumerate() {
        insert_inbox(&mut admin, row, T0_US + i64::try_from(i)?)?;
    }

    let report = process_batch(&mut worker, &f.session, "w-a3-1", &deps)?;
    assert_eq!(report.claimed, 4);
    assert!(matches!(
        report.events[0].result,
        EventResult::Done {
            completion: Completion::Applied,
            ..
        }
    ));
    assert!(matches!(
        report.events[1].result,
        EventResult::Done {
            completion: Completion::Applied,
            ..
        }
    ));
    assert!(matches!(
        report.events[2].result,
        EventResult::Done {
            completion: Completion::Quarantined,
            ..
        }
    ));
    assert!(matches!(
        report.events[3].result,
        EventResult::Done {
            completion: Completion::Quarantined,
            ..
        }
    ));

    assert_eq!(
        q_reason(&mut admin, &f.tenant_id, &e3.event_id)?,
        "CLOCK_ROLLBACK_SUSPECTED"
    );
    assert_eq!(
        q_reason(&mut admin, &f.tenant_id, &e4.event_id)?,
        "OFFLINE_WINDOW_EXCEEDED"
    );
    let (d1_head, d1_hwm) = device_state(&mut admin, &f.tenant_id, &dev1.id)?;
    assert_eq!(d1_head, h3.as_bytes().to_vec());
    assert_eq!(d1_hwm, Some(T0_US));
    let (d2_head, d2_hwm) = device_state(&mut admin, &f.tenant_id, &dev2.id)?;
    assert_eq!(d2_head, h4.as_bytes().to_vec());
    assert_eq!(d2_hwm, Some(T0_US - 30 * HOUR_US));
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn pending_causal_reprocess_uses_parked_at_days_later() -> TestResult {
    let mut admin = connect_superuser()?;
    let f = setup_tenant(&mut admin, 0xE2)?;
    let dev1 = DeviceKeys::new(0xE2, 1)?;
    let dev2 = DeviceKeys::new(0xE2, 2)?;
    register_device(&mut admin, &f.tenant_id, &dev1)?;
    register_device(&mut admin, &f.tenant_id, &dev2)?;
    let keys = owner_keys_for(&f);
    let reg = sale_registry()?;
    let signer = TestSigner::new();
    let clock = FixedClock(Cell::new(T0_US + HOUR_US));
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

    let parent_id = id(0xEA, 0xE2, 0, 10);
    let (child, _) = signed_sale(&f, &dev1, 11, [0; 32], T0_US, Some(parent_id))?;
    insert_inbox(&mut admin, &child, T0_US + HOUR_US)?;
    let park_rep = process_batch(&mut worker, &f.session, "w-a3-2", &deps)?;
    assert!(matches!(
        park_rep.events[0].result,
        EventResult::Done {
            completion: Completion::PendingRecorded,
            ..
        }
    ));

    let parked_us = T0_US + HOUR_US;
    let tb: &[u8] = &f.tenant_id;
    let ceb: &[u8] = &child.event_id;
    admin.execute(
        "UPDATE atago.pending_causal_events SET parked_at = timestamptz 'epoch' + $3::bigint * interval '1 microsecond' \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &ceb, &parked_us],
    )?;

    let (parent_row, _) = signed_sale(&f, &dev2, 10, [0; 32], T0_US + 72 * HOUR_US, None)?;
    insert_inbox(&mut admin, &parent_row, T0_US + 72 * HOUR_US)?;
    clock.0.set(T0_US + 72 * HOUR_US);
    let arr_rep = process_batch(&mut worker, &f.session, "w-a3-2", &deps)?;
    assert!(matches!(
        &arr_rep.events[0].result,
        EventResult::Done { completion: Completion::Applied, replayed_pending, .. }
        if replayed_pending.len() == 1 && replayed_pending[0].result == PendingResult::Applied
    ));
    assert_eq!(
        count_rows(&mut admin, "append_only_ledger", f.tenant_id[0])?,
        2
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn pending_causal_reprocess_rejects_epoch_zero_parked_at() -> TestResult {
    let mut admin = connect_superuser()?;
    let f = setup_tenant(&mut admin, 0xE7)?;
    let dev1 = DeviceKeys::new(0xE7, 1)?;
    let dev2 = DeviceKeys::new(0xE7, 2)?;
    register_device(&mut admin, &f.tenant_id, &dev1)?;
    register_device(&mut admin, &f.tenant_id, &dev2)?;
    let keys = owner_keys_for(&f);
    let reg = sale_registry()?;
    let signer = TestSigner::new();
    let clock = FixedClock(Cell::new(T0_US + HOUR_US));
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

    let parent_id = id(0xEA, 0xE7, 0, 10);
    let (child, _) = signed_sale(&f, &dev1, 11, [0; 32], T0_US, Some(parent_id))?;
    insert_inbox(&mut admin, &child, T0_US + HOUR_US)?;
    let park_rep = process_batch(&mut worker, &f.session, "w-a3-2c", &deps)?;
    assert!(matches!(
        park_rep.events[0].result,
        EventResult::Done {
            completion: Completion::PendingRecorded,
            ..
        }
    ));

    let parked_us = T0_US + HOUR_US;
    let tb: &[u8] = &f.tenant_id;
    let ceb: &[u8] = &child.event_id;
    admin.execute(
        "UPDATE atago.pending_causal_events SET parked_at = timestamptz 'epoch' + $3::bigint * interval '1 microsecond' \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &ceb, &parked_us],
    )?;

    let (parent_row, _) = signed_sale(&f, &dev2, 10, [0; 32], T0_US + 2 * HOUR_US, None)?;
    insert_inbox(&mut admin, &parent_row, T0_US + 2 * HOUR_US)?;
    clock.0.set(T0_US + 2 * HOUR_US);
    let arr_rep = process_batch(&mut worker, &f.session, "w-a3-2c", &deps)?;
    assert!(matches!(
        &arr_rep.events[0].result,
        EventResult::Done { completion: Completion::Applied, replayed_pending, .. }
        if replayed_pending.len() == 1 && replayed_pending[0].result == PendingResult::Applied
    ));
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn pending_causal_reprocess_quarantines_when_parked_at_exceeds_offline_window() -> TestResult {
    let mut admin = connect_superuser()?;
    let f = setup_tenant(&mut admin, 0xE6)?;
    let dev1 = DeviceKeys::new(0xE6, 1)?;
    let dev2 = DeviceKeys::new(0xE6, 2)?;
    register_device(&mut admin, &f.tenant_id, &dev1)?;
    register_device(&mut admin, &f.tenant_id, &dev2)?;
    let keys = owner_keys_for(&f);
    let reg = sale_registry()?;
    let signer = TestSigner::new();
    let clock = FixedClock(Cell::new(T0_US + HOUR_US));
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

    let parent_id = id(0xEA, 0xE6, 0, 10);
    let (child, _) = signed_sale(&f, &dev1, 11, [0; 32], T0_US, Some(parent_id))?;
    insert_inbox(&mut admin, &child, T0_US + HOUR_US)?;
    let park_rep = process_batch(&mut worker, &f.session, "w-a3-2b", &deps)?;
    assert!(matches!(
        park_rep.events[0].result,
        EventResult::Done {
            completion: Completion::PendingRecorded,
            ..
        }
    ));

    let expired_parked_us = T0_US + 30 * HOUR_US;
    let tb: &[u8] = &f.tenant_id;
    let ceb: &[u8] = &child.event_id;
    admin.execute(
        "UPDATE atago.pending_causal_events SET parked_at = timestamptz 'epoch' + $3::bigint * interval '1 microsecond' \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &ceb, &expired_parked_us],
    )?;

    let (parent_row, _) = signed_sale(&f, &dev2, 10, [0; 32], T0_US + 30 * HOUR_US, None)?;
    insert_inbox(&mut admin, &parent_row, T0_US + 30 * HOUR_US)?;
    clock.0.set(T0_US + 30 * HOUR_US);
    let arr_rep = process_batch(&mut worker, &f.session, "w-a3-2b", &deps)?;
    assert!(matches!(
        &arr_rep.events[0].result,
        EventResult::Done { completion: Completion::Applied, replayed_pending, .. }
        if replayed_pending.len() == 1 && replayed_pending[0].result == PendingResult::Quarantined
    ));
    assert_eq!(
        count_rows(&mut admin, "append_only_ledger", f.tenant_id[0])?,
        1
    );
    assert_eq!(
        count_rows(&mut admin, "quarantined_deltas", f.tenant_id[0])?,
        1
    );
    let reason: String = admin
        .query_one(
            "SELECT quarantine_reason FROM atago.quarantined_deltas \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
            &[&tb, &ceb],
        )?
        .get(0);
    assert_eq!(reason, "OFFLINE_WINDOW_EXCEEDED");
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn owner_release_admits_to_ledger_keeps_head_cascades_pending_and_is_idempotent() -> TestResult {
    let mut admin = connect_superuser()?;
    let f = setup_tenant(&mut admin, 0xE3)?;
    let dev1 = DeviceKeys::new(0xE3, 1)?;
    let dev2 = DeviceKeys::new(0xE3, 2)?;
    register_device(&mut admin, &f.tenant_id, &dev1)?;
    register_device(&mut admin, &f.tenant_id, &dev2)?;
    let keys = owner_keys_for(&f);
    let reg = sale_registry()?;
    let signer = TestSigner::new();
    let clock = FixedClock(Cell::new(T0_US));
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

    let (e_off, h_off) = signed_sale(&f, &dev1, 1, [0; 32], T0_US - 48 * HOUR_US, None)?;
    let (e_child, _) = signed_sale(&f, &dev2, 2, [0; 32], T0_US, Some(e_off.event_id))?;
    insert_inbox(&mut admin, &e_off, T0_US)?;
    insert_inbox(&mut admin, &e_child, T0_US + 1)?;
    let prep = process_batch(&mut worker, &f.session, "w-a3-3", &deps)?;
    assert_eq!(prep.claimed, 2);
    assert_eq!(
        q_reason(&mut admin, &f.tenant_id, &e_off.event_id)?,
        "OFFLINE_WINDOW_EXCEEDED"
    );

    let tb: &[u8] = &f.tenant_id;
    let ceb: &[u8] = &e_child.event_id;
    admin.execute(
        "UPDATE atago.pending_causal_events SET parked_at = timestamptz 'epoch' + $3::bigint * interval '1 microsecond' \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &ceb, &T0_US],
    )?;

    let req = sign_release(&f, 1, T0_US, vec![e_off.event_id])?;
    let res = process_quarantine_release(&mut worker, &f.session, &deps, &req)?
        .map_err(|e| format!("unexpected auth err: {e:?}"))?;
    assert!(matches!(
        &res.results[0].outcome,
        EventReleaseOutcome::Released { replayed_pending, reprocess_error: None }
        if replayed_pending.len() == 1 && replayed_pending[0].result == PendingResult::Applied
    ));
    assert_eq!(
        count_rows(&mut admin, "append_only_ledger", f.tenant_id[0])?,
        2
    );
    assert_eq!(
        count_rows(&mut admin, "pending_causal_events", f.tenant_id[0])?,
        0
    );
    assert_eq!(
        count_rows(&mut admin, "quarantine_resolutions", f.tenant_id[0])?,
        1
    );
    let (d1_head, _) = device_state(&mut admin, &f.tenant_id, &dev1.id)?;
    assert_eq!(
        d1_head,
        h_off.as_bytes().to_vec(),
        "release must never move device head"
    );

    // Replay idempoten tetap AlreadyApplied meskipun dev1 kemudian REVOKED.
    let d1b: &[u8] = &dev1.id;
    admin.execute(
        "UPDATE atago.tenant_devices SET status = 'REVOKED' \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND device_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &d1b],
    )?;
    let replay = process_quarantine_release(&mut worker, &f.session, &deps, &req)?
        .map_err(|e| format!("unexpected auth err: {e:?}"))?;
    assert_eq!(
        replay.results[0].outcome,
        EventReleaseOutcome::AlreadyApplied
    );
    assert_eq!(
        count_rows(&mut admin, "append_only_ledger", f.tenant_id[0])?,
        2
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn release_rejects_revoked_quarantine_revoked_device_and_duplicate_reversal() -> TestResult {
    let mut admin = connect_superuser()?;
    let f = setup_tenant(&mut admin, 0xE4)?;
    let dev_rev = DeviceKeys::new(0xE4, 1)?;
    let dev_later_rev = DeviceKeys::new(0xE4, 2)?;
    let dev_dup = DeviceKeys::new(0xE4, 3)?;
    let dev_ok = DeviceKeys::new(0xE4, 4)?;
    for d in [&dev_rev, &dev_later_rev, &dev_dup, &dev_ok] {
        register_device(&mut admin, &f.tenant_id, d)?;
    }
    let tb: &[u8] = &f.tenant_id;
    let d_rev_b: &[u8] = &dev_rev.id;
    admin.execute(
        "UPDATE atago.tenant_devices SET status = 'REVOKED' \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND device_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &d_rev_b],
    )?;
    let keys = owner_keys_for(&f);
    let reg = sale_registry()?;
    let signer = TestSigner::new();
    let clock = FixedClock(Cell::new(T0_US));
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

    let (parent_e, _) = signed_sale(&f, &dev_ok, 1, [0; 32], T0_US, None)?;
    let (e_rev, _) = signed_sale(&f, &dev_rev, 2, [0; 32], T0_US, None)?;
    let (e_off, _) = signed_sale(&f, &dev_later_rev, 3, [0; 32], T0_US - 48 * HOUR_US, None)?;
    let (e_dup_rev, _) = signed_sale(
        &f,
        &dev_dup,
        4,
        [0; 32],
        T0_US - 48 * HOUR_US,
        Some(parent_e.event_id),
    )?;
    let (e_first_rev, _) = signed_sale(
        &f,
        &dev_ok,
        5,
        *next_device_head(&device_preimage(
            &DeviceId::from_bytes(dev_ok.id),
            &EventId::from_bytes(parent_e.event_id),
            &Hash32::ZERO,
            parent_e.occurred_at_us,
            &parent_e.payload,
        ))?
        .as_bytes(),
        T0_US + 1,
        Some(parent_e.event_id),
    )?;
    for (i, row) in [&parent_e, &e_first_rev, &e_rev, &e_off, &e_dup_rev]
        .iter()
        .enumerate()
    {
        insert_inbox(&mut admin, row, T0_US + i64::try_from(i)?)?;
    }
    process_batch(&mut worker, &f.session, "w-a3-4", &deps)?;

    // Revoke dev_later_rev after quarantine (e_first_rev already committed to ledger)
    let d_later_b: &[u8] = &dev_later_rev.id;
    admin.execute(
        "UPDATE atago.tenant_devices SET status = 'REVOKED' \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND device_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &d_later_b],
    )?;

    let req = sign_release(
        &f,
        1,
        T0_US + 10,
        vec![e_rev.event_id, e_off.event_id, e_dup_rev.event_id],
    )?;
    let rep = process_quarantine_release(&mut worker, &f.session, &deps, &req)?
        .map_err(|e| format!("unexpected auth err: {e:?}"))?;
    assert_eq!(rep.results[0].outcome, EventReleaseOutcome::DeviceNotActive);
    assert_eq!(rep.results[1].outcome, EventReleaseOutcome::DeviceNotActive);
    assert_eq!(
        rep.results[2].outcome,
        EventReleaseOutcome::DuplicateReversalConflict
    );

    // Fase 10A Option A: restoring dev_rev to ACTIVE allows releasing the quarantined event.
    admin.execute(
        "UPDATE atago.tenant_devices SET status = 'ACTIVE' \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND device_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &d_rev_b],
    )?;
    let req_recover = sign_release(&f, 2, T0_US + 20, vec![e_rev.event_id])?;
    let rep_recover = process_quarantine_release(&mut worker, &f.session, &deps, &req_recover)?
        .map_err(|e| format!("unexpected auth err: {e:?}"))?;
    assert!(matches!(
        rep_recover.results.first().map(|r| &r.outcome),
        Some(EventReleaseOutcome::Released { .. })
    ));
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn round_release_budget_caps_at_sixteen_without_counting_already_applied() -> TestResult {
    let mut admin = connect_superuser()?;
    let f = setup_tenant(&mut admin, 0xE5)?;
    let dev = DeviceKeys::new(0xE5, 1)?;
    register_device(&mut admin, &f.tenant_id, &dev)?;
    let keys = owner_keys_for(&f);
    let reg = sale_registry()?;
    let signer = TestSigner::new();
    let clock = FixedClock(Cell::new(T0_US));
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

    let mut prev = [0u8; 32];
    let mut ids = Vec::new();
    for i in 0_u8..18 {
        let (row, head) = signed_sale(
            &f,
            &dev,
            i + 1,
            prev,
            T0_US - 48 * HOUR_US + i64::from(i),
            None,
        )?;
        insert_inbox(&mut admin, &row, T0_US + i64::from(i))?;
        ids.push(row.event_id);
        prev = *head.as_bytes();
    }
    let batch = process_batch(&mut worker, &f.session, "w-a3-5", &deps)?;
    assert_eq!(batch.claimed, 18);

    // Pre-release ids[0] so it will be AlreadyApplied and must not consume round budget.
    let pre_req = sign_release(&f, 1, T0_US + 100, vec![ids[0]])?;
    let pre_rep = process_quarantine_release(&mut worker, &f.session, &deps, &pre_req)?
        .map_err(|e| format!("auth err: {e:?}"))?;
    assert!(matches!(
        pre_rep.results[0].outcome,
        EventReleaseOutcome::Released { .. }
    ));

    let req1 = sign_release(&f, 2, T0_US + 200, ids[0..11].to_vec())?;
    let req2 = sign_release(&f, 3, T0_US + 201, ids[11..18].to_vec())?;
    let round1 = process_batch_with_releases(
        &mut worker,
        &f.session,
        "w-a3-5",
        &deps,
        &[req1, req2.clone()],
    )?;
    let r1 = round1.releases[0]
        .as_ref()
        .map_err(|e| format!("r1: {e:?}"))?;
    let r2 = round1.releases[1]
        .as_ref()
        .map_err(|e| format!("r2: {e:?}"))?;

    assert_eq!(r1.results[0].outcome, EventReleaseOutcome::AlreadyApplied);
    assert!(r1.results[1..11]
        .iter()
        .all(|r| matches!(r.outcome, EventReleaseOutcome::Released { .. })));
    assert!(r2.results[0..6]
        .iter()
        .all(|r| matches!(r.outcome, EventReleaseOutcome::Released { .. })));
    assert_eq!(
        r2.results[6].outcome,
        EventReleaseOutcome::DeferredLimitExceeded
    );

    let round2 = process_batch_with_releases(&mut worker, &f.session, "w-a3-5", &deps, &[req2])?;
    let r2_next = round2.releases[0]
        .as_ref()
        .map_err(|e| format!("r2_next: {e:?}"))?;
    assert!(matches!(
        r2_next.results[6].outcome,
        EventReleaseOutcome::Released { .. }
    ));
    assert_eq!(
        count_rows(&mut admin, "append_only_ledger", f.tenant_id[0])?,
        18
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn adr0117_suspended_actor_and_revoked_cert_reject_inbox_events() -> TestResult {
    let mut admin = connect_superuser()?;

    let f1 = setup_tenant(&mut admin, 0xEA)?;
    let dev1 = DeviceKeys::new(0xEA, 1)?;
    register_device(&mut admin, &f1.tenant_id, &dev1)?;
    let (row1, _) = signed_sale(&f1, &dev1, 1, [0u8; 32], T0_US, None)?;
    insert_inbox(&mut admin, &row1, T0_US)?;
    let tb1: &[u8] = &f1.tenant_id;
    let ab1: &[u8] = &f1.actor_id;
    admin.execute(
        "UPDATE atago.actors SET status = 'SUSPENDED'          WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND actor_id = encode($2::bytea, 'hex')::uuid",
        &[&tb1, &ab1],
    )?;

    let keys1 = owner_keys_for(&f1);
    let reg = sale_registry()?;
    let signer = TestSigner::new();
    let clock = FixedClock(Cell::new(T0_US));
    let deps1 = BatchDeps {
        owner_keys: &keys1,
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
    let b1 = process_batch(&mut worker, &f1.session, "w-0117-a", &deps1)?;
    assert_eq!(b1.claimed, 1);
    assert!(matches!(
        b1.events[0].result,
        EventResult::Done {
            completion: Completion::Rejected(RejectCode::ForbiddenCapability),
            ..
        }
    ));
    assert_eq!(count_rows(&mut admin, "append_only_ledger", 0xEA)?, 0);

    let f2 = setup_tenant(&mut admin, 0xEB)?;
    let dev2 = DeviceKeys::new(0xEB, 1)?;
    register_device(&mut admin, &f2.tenant_id, &dev2)?;
    let (row2, _) = signed_sale(&f2, &dev2, 1, [0u8; 32], T0_US, None)?;
    insert_inbox(&mut admin, &row2, T0_US)?;
    let tb2: &[u8] = &f2.tenant_id;
    let cb2: &[u8] = &id(0xCC, 0xEB, 0, 1);
    let ab2: &[u8] = &f2.actor_id;
    admin.execute(
        "INSERT INTO atago.capability_cert_revocations (tenant_id, cert_id, revoked_by_actor_id)          VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid)",
        &[&tb2, &cb2, &ab2],
    )?;
    let keys2 = owner_keys_for(&f2);
    let deps2 = BatchDeps {
        owner_keys: &keys2,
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
    let b2 = process_batch(&mut worker, &f2.session, "w-0117-b", &deps2)?;
    assert_eq!(b2.claimed, 1);
    assert!(matches!(
        b2.events[0].result,
        EventResult::Done {
            completion: Completion::Rejected(RejectCode::ForbiddenCapability),
            ..
        }
    ));
    assert_eq!(count_rows(&mut admin, "append_only_ledger", 0xEB)?, 0);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn adr0117_revoked_cert_blocks_release_command_and_suspended_cashier_fails_revalidation(
) -> TestResult {
    let mut admin = connect_superuser()?;

    let f1 = setup_tenant(&mut admin, 0xEC)?;
    let dev1 = DeviceKeys::new(0xEC, 1)?;
    register_device(&mut admin, &f1.tenant_id, &dev1)?;
    let (row1, _) = signed_sale(&f1, &dev1, 1, [0u8; 32], T0_US - 48 * HOUR_US, None)?;
    insert_inbox(&mut admin, &row1, T0_US)?;
    let keys1 = owner_keys_for(&f1);
    let reg = sale_registry()?;
    let signer = TestSigner::new();
    let clock = FixedClock(Cell::new(T0_US));
    let deps1 = BatchDeps {
        owner_keys: &keys1,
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
    let _ = process_batch(&mut worker, &f1.session, "w-0117-c", &deps1)?;
    let tb1: &[u8] = &f1.tenant_id;
    let cb1: &[u8] = &id(0xCC, 0xEC, 0, 1);
    admin.execute(
        "INSERT INTO atago.capability_cert_revocations (tenant_id, cert_id, revoked_by_actor_id)          VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, NULL)",
        &[&tb1, &cb1],
    )?;
    let req1 = sign_release(&f1, 1, T0_US + 100, vec![row1.event_id])?;
    let auth_res = process_quarantine_release(&mut worker, &f1.session, &deps1, &req1)?;
    assert_eq!(auth_res, Err(ReleaseAuthError::ForbiddenOrBadSignature));
    assert_eq!(count_rows(&mut admin, "append_only_ledger", 0xEC)?, 0);

    let f2 = setup_tenant(&mut admin, 0xED)?;
    let dev2 = DeviceKeys::new(0xED, 1)?;
    register_device(&mut admin, &f2.tenant_id, &dev2)?;
    let (row2, _) = signed_sale(&f2, &dev2, 1, [0u8; 32], T0_US - 48 * HOUR_US, None)?;
    insert_inbox(&mut admin, &row2, T0_US)?;
    let keys2 = owner_keys_for(&f2);
    let deps2 = BatchDeps {
        owner_keys: &keys2,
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
    let _ = process_batch(&mut worker, &f2.session, "w-0117-d", &deps2)?;
    assert_eq!(count_rows(&mut admin, "quarantined_deltas", 0xED)?, 1);

    let rel_key = SigningKey::from_bytes(&[0x71; 32]);
    let rel_id = id(0xAA, 0xED, 0, 2);
    let rel_cert_id = id(0xCC, 0xED, 0, 2);
    let owner_key2 = SigningKey::from_bytes(&[0x10_u8.wrapping_add(0xED); 32]);
    let tb2: &[u8] = &f2.tenant_id;
    let ab_cashier: &[u8] = &f2.actor_id;
    let ab_rel: &[u8] = &rel_id;
    let cb_rel: &[u8] = &rel_cert_id;
    let rel_vk = rel_key.verifying_key();
    let rp: &[u8] = rel_vk.as_bytes();
    admin.execute(
        "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status)          VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE')",
        &[&tb2, &ab_rel, &rp],
    )?;
    let rel_cert = CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("tenant_id", CborValue::Bytes(&f2.tenant_id)),
        ("actor_id", CborValue::Bytes(&rel_id)),
        (
            "actions",
            CborValue::TextList(vec![RELEASE_QUARANTINE_ACTION]),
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
    let rel_cbor = encode(&rel_cert)?;
    let mut cap_in = Vec::with_capacity(CAP_CERT_PREFIX.len() + rel_cbor.len());
    cap_in.extend_from_slice(CAP_CERT_PREFIX);
    cap_in.extend_from_slice(&rel_cbor);
    let rel_sig = owner_key2.sign(&cap_in).to_bytes();
    let (rcb, rsb): (&[u8], &[u8]) = (&rel_cbor, &rel_sig);
    admin.execute(
        "INSERT INTO atago.capability_certs (tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519, issued_at)          VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, $4, $5, now())",
        &[&tb2, &cb_rel, &ab_rel, &rcb, &rsb],
    )?;
    admin.execute(
        "UPDATE atago.actors SET status = 'SUSPENDED'          WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND actor_id = encode($2::bytea, 'hex')::uuid",
        &[&tb2, &ab_cashier],
    )?;

    let cmd = QuarantineReleaseCommand {
        tenant_id: &f2.tenant_id,
        release_id: &id(0xEE, 0xED, 0, 9),
        actor_id: &ActorId::from_bytes(rel_id),
        issued_at_micros: T0_US + 100,
        event_ids: &[EventId::from_bytes(row2.event_id)],
    };
    let preimage = quarantine_release_preimage(&cmd)?;
    let req2 = SignedQuarantineRelease {
        release_id: *cmd.release_id,
        actor_id: rel_id,
        issued_at_micros: cmd.issued_at_micros,
        event_ids: vec![row2.event_id],
        owner_sig_ed25519: rel_key.sign(&preimage).to_bytes(),
    };
    let rep2 = process_quarantine_release(&mut worker, &f2.session, &deps2, &req2)?
        .map_err(|e| format!("unexpected auth err: {e:?}"))?;
    assert_eq!(
        rep2.results[0].outcome,
        EventReleaseOutcome::RevalidationRejected(RejectCode::ForbiddenCapability)
    );
    assert_eq!(count_rows(&mut admin, "append_only_ledger", 0xED)?, 0);
    Ok(())
}

mod adr0127_queue_and_forbidden_tests {
    use super::*;
    use atago_admit::quarantine_release::{
        process_quarantine_dismiss_queue, process_quarantine_release_queue,
        QueueDismissOutcomeReport, QueueReleaseOutcomeReport, QueueRequestStatus,
    };
    use atago_core::type_registry::{JournalPolicy, TimePolicy};

    const EVENT_FORBIDDEN_QR: &str = "catalog_item_qr";

    fn hex_str(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    fn qr_registry() -> Result<TypeRegistry, Box<dyn std::error::Error>> {
        let mut reg = TypeRegistry::new();
        reg.register_with_all_policies(
            EVENT_SALE,
            &[1],
            StepUpPolicy::NotRequired,
            TimePolicy::OfflinePos,
            JournalPolicy::Required,
        )?;
        reg.register_with_all_policies(
            EVENT_FORBIDDEN_QR,
            &[1],
            StepUpPolicy::NotRequired,
            TimePolicy::OfflinePos,
            JournalPolicy::Forbidden,
        )?;
        Ok(reg)
    }

    fn deps_for<'a>(
        keys: &'a dyn TrustedOwnerKeys,
        reg: &'a TypeRegistry,
        clock: &'a FixedClock,
        signer: &'a TestSigner,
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

    fn insert_forbidden_quarantine(
        admin: &mut Client,
        f: &TenantFixture,
        dev: &DeviceKeys,
        ev_id: [u8; 16],
        prev: &Hash32,
        occurred_at_us: i64,
    ) -> Result<Hash32, Box<dyn std::error::Error>> {
        let body = encode(&CborValue::Map(vec![(
            KEY_ACTOR_ID,
            CborValue::Bytes(&f.actor_id),
        )]))?;
        let payload = encode_validated_payload(
            MIN_SCHEMA_VERSION,
            EVENT_FORBIDDEN_QR,
            &body,
            &ActorId::from_bytes(f.actor_id),
        )?;
        let pre = device_preimage(
            &DeviceId::from_bytes(dev.id),
            &EventId::from_bytes(ev_id),
            prev,
            occurred_at_us,
            &payload,
        );
        let mut ent = FixedEntropy([0x33; MLDSA65_RND_LEN]);
        let sig_mldsa = dev.mldsa.sign_device_preimage_mldsa65(&pre, &mut ent)?;
        let inbox = InboxRow {
            tenant_id: f.tenant_id,
            event_id: ev_id,
            device_id: dev.id,
            prev_hash: *prev.as_bytes(),
            occurred_at_us,
            payload,
            sig_ed25519: dev.ed_key.sign(&pre).to_bytes(),
            sig_mldsa65: sig_mldsa.to_vec(),
            sig_actor_ed25519: f.actor_key.sign(&pre).to_bytes(),
            approver_actor_id: None,
            sig_approver_ed25519: None,
        };
        insert_inbox(admin, &inbox, T0_US + 1)?;
        Ok(next_device_head(&pre)?)
    }

    fn enqueue_db_release(
        admin: &mut Client,
        f: &TenantFixture,
        release_id: [u8; 16],
        issued_at_us: i64,
        event_ids: &[[u8; 16]],
    ) -> TestResult {
        let eids: Vec<EventId> = event_ids.iter().copied().map(EventId::from_bytes).collect();
        let aid = ActorId::from_bytes(f.actor_id);
        let cmd = QuarantineReleaseCommand {
            tenant_id: &f.tenant_id,
            release_id: &release_id,
            actor_id: &aid,
            issued_at_micros: issued_at_us,
            event_ids: &eids,
        };
        let sig = f
            .actor_key
            .sign(&quarantine_release_preimage(&cmd)?)
            .to_bytes();
        let (tb, rb, ab, sb): (&[u8], &[u8], &[u8], &[u8]) =
            (&f.tenant_id, &release_id, &f.actor_id, &sig);
        let hex_ids: Vec<String> = event_ids.iter().map(|e| hex_str(e)).collect();
        admin.execute(
            "INSERT INTO atago.lane_b_quarantine_release_requests (
                tenant_id, release_id, actor_id, issued_at_us, event_ids, owner_sig_ed25519, status
             ) VALUES (
                encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
                encode($3::bytea, 'hex')::uuid, $4, $5::text[]::uuid[], $6, 'PENDING')",
            &[&tb, &rb, &ab, &issued_at_us, &hex_ids, &sb],
        )?;
        admin.execute(
            "INSERT INTO atago.lane_b_quarantine_release_items (
                tenant_id, release_id, ord, event_id, status
             )
             SELECT encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
                    (u.pos - 1)::integer, u.ev, 'PENDING'
             FROM unnest($3::text[]::uuid[]) WITH ORDINALITY AS u(ev, pos)",
            &[&tb, &rb, &hex_ids],
        )?;
        Ok(())
    }

    #[test]
    #[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
    fn quarantine_release_allows_forbidden_journal_policy_with_zero_rows() -> TestResult {
        let mut admin = connect_superuser()?;
        let f = setup_tenant(&mut admin, 0xF1)?;
        let cap_cert = CborValue::Map(vec![
            ("schema", CborValue::Uint(1)),
            ("tenant_id", CborValue::Bytes(&f.tenant_id)),
            ("actor_id", CborValue::Bytes(&f.actor_id)),
            (
                "actions",
                CborValue::TextList(vec![EVENT_FORBIDDEN_QR, RELEASE_QUARANTINE_ACTION]),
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
        let cert_cbor = encode(&cap_cert)?;
        let owner_sk = SigningKey::from_bytes(&[0x10_u8.wrapping_add(0xF1); 32]);
        let mut pre = Vec::with_capacity(CAP_CERT_PREFIX.len() + cert_cbor.len());
        pre.extend_from_slice(CAP_CERT_PREFIX);
        pre.extend_from_slice(&cert_cbor);
        let cert_sig = owner_sk.sign(&pre).to_bytes();
        let cert2 = id(0xCC, 0xF1, 0, 2);
        let tb: &[u8] = &f.tenant_id;
        let cb: &[u8] = &cert2;
        let ab: &[u8] = &f.actor_id;
        let ccb: &[u8] = &cert_cbor;
        let csb: &[u8] = &cert_sig;
        admin.execute(
            "INSERT INTO atago.capability_certs (tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519, issued_at)
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, $4, $5, now())",
            &[&tb, &cb, &ab, &ccb, &csb],
        )?;

        let dev = DeviceKeys::new(0xF1, 1)?;
        register_device(&mut admin, &f.tenant_id, &dev)?;
        let ev_forb = id(0xEF, 0xF1, 0, 1);
        let _ = insert_forbidden_quarantine(
            &mut admin,
            &f,
            &dev,
            ev_forb,
            &Hash32::ZERO,
            T0_US - 48 * HOUR_US,
        )?;

        let reg = qr_registry()?;
        let keys = owner_keys_for(&f);
        let clock = FixedClock(Cell::new(T0_US));
        let signer = TestSigner::new();
        let deps = deps_for(&keys, &reg, &clock, &signer);
        let mut worker = connect_worker()?;

        let b = process_batch(&mut worker, &f.session, "w-forb", &deps)?;
        assert_eq!(b.claimed, 1);
        assert!(matches!(
            b.events.first().map(|e| &e.result),
            Some(EventResult::Done {
                completion: Completion::Quarantined,
                ..
            })
        ));

        let req = sign_release(&f, 1, T0_US + 1, vec![ev_forb])?;
        let rep = process_quarantine_release(&mut worker, &f.session, &deps, &req)?
            .map_err(|e| format!("unexpected auth err: {e:?}"))?;
        assert!(matches!(
            rep.results.first().map(|r| &r.outcome),
            Some(EventReleaseOutcome::Released { .. })
        ));

        let jp: String = admin
            .query_one(
                "SELECT journal_policy FROM atago.append_only_ledger WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
                &[&tb, &ev_forb.as_slice()],
            )?
            .get(0);
        assert_eq!(jp, "FORBIDDEN");
        assert_eq!(count_rows(&mut admin, "ledger_entries", 0xF1)?, 0);
        Ok(())
    }

    #[test]
    #[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
    fn queue_worker_splits_20_item_release_across_two_rounds_16_plus_4() -> TestResult {
        let mut admin = connect_superuser()?;
        let f = setup_tenant(&mut admin, 0xF2)?;
        let dev = DeviceKeys::new(0xF2, 1)?;
        register_device(&mut admin, &f.tenant_id, &dev)?;

        let mut prev = [0u8; 32];
        let mut ev_ids = Vec::with_capacity(20);
        for i in 1u8..=20 {
            let (row, head) =
                signed_sale(&f, &dev, i, prev, T0_US - 48 * HOUR_US + i64::from(i), None)?;
            insert_inbox(&mut admin, &row, T0_US + i64::from(i))?;
            prev = *head.as_bytes();
            ev_ids.push(row.event_id);
        }

        let reg = qr_registry()?;
        let keys = owner_keys_for(&f);
        let clock = FixedClock(Cell::new(T0_US));
        let signer = TestSigner::new();
        let deps = deps_for(&keys, &reg, &clock, &signer);
        let mut worker = connect_worker()?;

        let b = process_batch(&mut worker, &f.session, "w-q20", &deps)?;
        assert_eq!(b.claimed, 20);
        assert_eq!(count_rows(&mut admin, "quarantined_deltas", 0xF2)?, 20);

        let rel_id = id(0x99, 0xF2, 0, 1);
        enqueue_db_release(&mut admin, &f, rel_id, T0_US + 100, &ev_ids)?;

        // Round 1: releases 16, defers 4 -> request stays PENDING
        let r1 = process_quarantine_release_queue(&mut worker, &f.session, "w-q20", &deps)?;
        assert_eq!(r1.claimed, 1);
        match r1.outcomes.first() {
            Some(QueueReleaseOutcomeReport::Processed {
                final_status: QueueRequestStatus::Pending,
                results,
                ..
            }) => {
                assert_eq!(results.len(), 20);
                let released_cnt = results
                    .iter()
                    .filter(|r| matches!(r.outcome, EventReleaseOutcome::Released { .. }))
                    .count();
                let deferred_cnt = results
                    .iter()
                    .filter(|r| matches!(r.outcome, EventReleaseOutcome::DeferredLimitExceeded))
                    .count();
                assert_eq!(released_cnt, 16);
                assert_eq!(deferred_cnt, 4);
            }
            other => return Err(format!("unexpected r1 outcome: {other:?}").into()),
        }
        assert_eq!(count_rows(&mut admin, "append_only_ledger", 0xF2)?, 16);

        // Round 2: processes remaining 4 pending items -> request becomes COMPLETED
        let r2 = process_quarantine_release_queue(&mut worker, &f.session, "w-q20", &deps)?;
        assert_eq!(r2.claimed, 1);
        match r2.outcomes.first() {
            Some(QueueReleaseOutcomeReport::Processed {
                final_status: QueueRequestStatus::Completed,
                results,
                ..
            }) => {
                assert_eq!(results.len(), 4);
                assert!(results
                    .iter()
                    .all(|r| matches!(r.outcome, EventReleaseOutcome::Released { .. })));
            }
            other => return Err(format!("unexpected r2 outcome: {other:?}").into()),
        }
        assert_eq!(count_rows(&mut admin, "append_only_ledger", 0xF2)?, 20);
        Ok(())
    }

    #[test]
    #[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
    fn queue_worker_skips_frozen_tenant_and_releases_claim_on_missing_owner_key() -> TestResult {
        let mut admin = connect_superuser()?;
        let f = setup_tenant(&mut admin, 0xF3)?;
        let dev = DeviceKeys::new(0xF3, 1)?;
        register_device(&mut admin, &f.tenant_id, &dev)?;

        let (row, _) = signed_sale(&f, &dev, 1, [0; 32], T0_US - 48 * HOUR_US, None)?;
        insert_inbox(&mut admin, &row, T0_US + 1)?;

        let reg = qr_registry()?;
        let keys = owner_keys_for(&f);
        let clock = FixedClock(Cell::new(T0_US));
        let signer = TestSigner::new();
        let deps = deps_for(&keys, &reg, &clock, &signer);
        let mut worker = connect_worker()?;

        let b = process_batch(&mut worker, &f.session, "w-qf", &deps)?;
        assert_eq!(b.claimed, 1);
        assert!(matches!(
            b.events.first().map(|e| &e.result),
            Some(EventResult::Done {
                completion: Completion::Quarantined,
                ..
            })
        ));

        let rel_id = id(0x99, 0xF3, 0, 1);
        enqueue_db_release(&mut admin, &f, rel_id, T0_US + 100, &[row.event_id])?;

        // 1. Frozen tenant -> 0 claimed
        let tb: &[u8] = &f.tenant_id;
        admin.execute(
            "UPDATE atago.tenants SET lane_b_frozen_at = now() WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tb],
        )?;
        let r_frz = process_quarantine_release_queue(&mut worker, &f.session, "w-qf", &deps)?;
        assert_eq!(r_frz.claimed, 0);

        // 2. Unfreeze, but OwnerKeyUnavailable -> claim released back to PENDING
        admin.execute(
            "UPDATE atago.tenants SET lane_b_frozen_at = NULL WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tb],
        )?;
        let empty_keys = MapOwnerKeys(BTreeMap::new());
        let deps_nokey = deps_for(&empty_keys, &reg, &clock, &signer);
        let r_nokey =
            process_quarantine_release_queue(&mut worker, &f.session, "w-qf", &deps_nokey)?;
        assert_eq!(r_nokey.claimed, 1);
        assert!(matches!(
            r_nokey.outcomes.first(),
            Some(QueueReleaseOutcomeReport::ClaimReleasedTransient { .. })
        ));

        // 3. Real owner key available -> claim succeeds and completes!
        let r_ok = process_quarantine_release_queue(&mut worker, &f.session, "w-qf", &deps)?;
        assert_eq!(r_ok.claimed, 1);
        assert!(matches!(
            r_ok.outcomes.first(),
            Some(QueueReleaseOutcomeReport::Processed {
                final_status: QueueRequestStatus::Completed,
                ..
            })
        ));
        Ok(())
    }

    fn sign_dismiss(
        f: &TenantFixture,
        dismiss_n: u8,
        issued_at_micros: i64,
        reason: &str,
        event_ids: Vec<[u8; 16]>,
    ) -> Result<SignedQuarantineDismiss, Box<dyn std::error::Error>> {
        let dismiss_id = id(0x9A, f.tenant_id[0], 0, dismiss_n);
        let eids: Vec<EventId> = event_ids.iter().copied().map(EventId::from_bytes).collect();
        let aid = ActorId::from_bytes(f.actor_id);
        let cmd = QuarantineDismissCommand {
            tenant_id: &f.tenant_id,
            dismiss_id: &dismiss_id,
            actor_id: &aid,
            issued_at_micros,
            reason,
            event_ids: &eids,
        };
        let pre = quarantine_dismiss_preimage(&cmd)?;
        Ok(SignedQuarantineDismiss {
            dismiss_id,
            actor_id: f.actor_id,
            issued_at_micros,
            reason: reason.to_owned(),
            event_ids,
            owner_sig_ed25519: f.actor_key.sign(&pre).to_bytes(),
        })
    }

    fn enqueue_db_dismiss(
        admin: &mut Client,
        f: &TenantFixture,
        dismiss_n: u8,
        issued_at_us: i64,
        reason: &str,
        event_ids: &[[u8; 16]],
    ) -> Result<[u8; 16], Box<dyn std::error::Error>> {
        let req = sign_dismiss(f, dismiss_n, issued_at_us, reason, event_ids.to_vec())?;
        let (tb, db, ab, sb): (&[u8], &[u8], &[u8], &[u8]) = (
            &f.tenant_id,
            &req.dismiss_id,
            &f.actor_id,
            &req.owner_sig_ed25519,
        );
        let hex_ids: Vec<String> = event_ids.iter().map(|e| hex_str(e)).collect();
        admin.execute(
            "INSERT INTO atago.lane_b_quarantine_dismiss_requests (
                tenant_id, dismiss_id, actor_id, issued_at_us, reason, event_ids, owner_sig_ed25519, status
             ) VALUES (
                encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
                encode($3::bytea, 'hex')::uuid, $4, $5, $6::text[]::uuid[], $7, 'PENDING')",
            &[&tb, &db, &ab, &issued_at_us, &reason, &hex_ids, &sb],
        )?;
        admin.execute(
            "INSERT INTO atago.lane_b_quarantine_dismiss_items (
                tenant_id, dismiss_id, ord, event_id, status
             )
             SELECT encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
                    (u.pos - 1)::integer, u.ev, 'PENDING'
             FROM unnest($3::text[]::uuid[]) WITH ORDINALITY AS u(ev, pos)",
            &[&tb, &db, &hex_ids],
        )?;
        Ok(req.dismiss_id)
    }

    #[test]
    #[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
    fn adr0135_quarantine_dismiss_and_queue_lifecycle() -> TestResult {
        let mut admin = connect_superuser()?;
        let tag = 0xF4;
        let f = setup_tenant(&mut admin, tag)?;
        let dev_ok = DeviceKeys::new(tag, 1)?;
        let dev_dup1 = DeviceKeys::new(tag, 2)?;
        let dev_dup2 = DeviceKeys::new(tag, 3)?;
        let dev_dup3 = DeviceKeys::new(tag, 4)?;
        let dev_off = DeviceKeys::new(tag, 5)?;
        for d in [&dev_ok, &dev_dup1, &dev_dup2, &dev_dup3, &dev_off] {
            register_device(&mut admin, &f.tenant_id, d)?;
        }

        let reg = qr_registry()?;
        let keys = owner_keys_for(&f);
        let clock = FixedClock(Cell::new(T0_US + 1_000 * SEC_US));
        let signer = TestSigner::new();
        let deps = deps_for(&keys, &reg, &clock, &signer);
        let mut worker = connect_worker()?;

        let (parent_e, parent_head) = signed_sale(&f, &dev_ok, 1, [0u8; 32], T0_US, None)?;
        let (first_rev, _) = signed_sale(
            &f,
            &dev_ok,
            2,
            *parent_head.as_bytes(),
            T0_US + 1,
            Some(parent_e.event_id),
        )?;
        let (dup1, _) = signed_sale(
            &f,
            &dev_dup1,
            3,
            [0u8; 32],
            T0_US + 2,
            Some(parent_e.event_id),
        )?;
        let (dup2, _) = signed_sale(
            &f,
            &dev_dup2,
            4,
            [0u8; 32],
            T0_US + 3,
            Some(parent_e.event_id),
        )?;
        let (dup3, _) = signed_sale(
            &f,
            &dev_dup3,
            5,
            [0u8; 32],
            T0_US + 1_000 * SEC_US,
            Some(parent_e.event_id),
        )?;
        let (off_e, _) = signed_sale(&f, &dev_off, 6, [0u8; 32], T0_US - 48 * HOUR_US, None)?;
        for (i, row) in [&parent_e, &first_rev, &dup1, &dup2, &dup3, &off_e]
            .iter()
            .enumerate()
        {
            insert_inbox(&mut admin, row, T0_US + i64::try_from(i)?)?;
        }
        let batch = process_batch(&mut worker, &f.session, "w-dismiss-1", &deps)?;
        assert_eq!(batch.claimed, 6);
        assert_eq!(count_rows(&mut admin, "append_only_ledger", tag)?, 2);
        assert_eq!(
            q_reason(&mut admin, &f.tenant_id, &dup1.event_id)?,
            "DUPLICATE_REVERSAL"
        );

        // Without DISMISS_QUARANTINE_ACTION cert, dismiss fails closed.
        let unauth_req = sign_dismiss(
            &f,
            1,
            clock.0.get(),
            "DUPLICATE_REVERSAL",
            vec![dup1.event_id],
        )?;
        assert_eq!(
            process_quarantine_dismiss(&mut worker, &f.session, &deps, &unauth_req)?,
            Err(DismissAuthError::ForbiddenOrBadSignature)
        );

        // Issue extended cert with DISMISS_QUARANTINE_ACTION.
        let owner_sk = SigningKey::from_bytes(&[0x10_u8.wrapping_add(tag); 32]);
        let dismiss_cert = CborValue::Map(vec![
            ("schema", CborValue::Uint(1)),
            ("tenant_id", CborValue::Bytes(&f.tenant_id)),
            ("actor_id", CborValue::Bytes(&f.actor_id)),
            (
                "actions",
                CborValue::TextList(vec![
                    EVENT_SALE,
                    RELEASE_QUARANTINE_ACTION,
                    DISMISS_QUARANTINE_ACTION,
                ]),
            ),
            (
                "not_before",
                CborValue::Uint(u64::try_from(T0_US - 100 * HOUR_US)?),
            ),
            (
                "not_after",
                CborValue::Uint(u64::try_from(T0_US + 3_000 * HOUR_US)?),
            ),
        ]);
        let cert_cbor = encode(&dismiss_cert)?;
        let mut cap_pre = Vec::with_capacity(CAP_CERT_PREFIX.len() + cert_cbor.len());
        cap_pre.extend_from_slice(CAP_CERT_PREFIX);
        cap_pre.extend_from_slice(&cert_cbor);
        let cert_sig = owner_sk.sign(&cap_pre).to_bytes();
        let tb: &[u8] = &f.tenant_id;
        let cert_id_b = id(0xCC, tag, 0, 2);
        let cb: &[u8] = &cert_id_b;
        let ab: &[u8] = &f.actor_id;
        let ccb: &[u8] = &cert_cbor;
        let csb: &[u8] = &cert_sig;
        admin.execute(
            "INSERT INTO atago.capability_certs (tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519, issued_at)
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, $4, $5, now())",
            &[&tb, &cb, &ab, &ccb, &csb],
        )?;

        let bad_reason = sign_dismiss(
            &f,
            2,
            clock.0.get(),
            "OFFLINE_WINDOW_EXCEEDED",
            vec![off_e.event_id],
        )?;
        assert_eq!(
            process_quarantine_dismiss(&mut worker, &f.session, &deps, &bad_reason)?,
            Err(DismissAuthError::NonDismissibleReason)
        );

        let missing_ev = id(0x99, tag, 9, 9);
        let req_direct = sign_dismiss(
            &f,
            3,
            clock.0.get(),
            "DUPLICATE_REVERSAL",
            vec![dup1.event_id, off_e.event_id, missing_ev],
        )?;
        let rep1 = process_quarantine_dismiss(&mut worker, &f.session, &deps, &req_direct)?
            .map_err(|e| format!("unexpected dismiss auth err: {e:?}"))?;
        assert_eq!(
            rep1.results.first().map(|r| &r.outcome),
            Some(&EventDismissOutcome::Dismissed)
        );
        assert_eq!(
            rep1.results.get(1).map(|r| &r.outcome),
            Some(&EventDismissOutcome::NonDismissibleReason)
        );
        assert_eq!(
            rep1.results.get(2).map(|r| &r.outcome),
            Some(&EventDismissOutcome::NotFound)
        );

        // Idempotent replay of direct dismiss.
        let rep2 = process_quarantine_dismiss(&mut worker, &f.session, &deps, &req_direct)?
            .map_err(|e| format!("unexpected dismiss replay auth err: {e:?}"))?;
        assert_eq!(
            rep2.results.first().map(|r| &r.outcome),
            Some(&EventDismissOutcome::AlreadyDismissed)
        );

        // Dismissed duplicate reversal can never be released into ledger.
        let rel_dup = sign_release(&f, 4, clock.0.get(), vec![dup1.event_id])?;
        let rel_dup_rep = process_quarantine_release(&mut worker, &f.session, &deps, &rel_dup)?
            .map_err(|e| format!("unexpected rel err: {e:?}"))?;
        assert_eq!(
            rel_dup_rep.results.first().map(|r| &r.outcome),
            Some(&EventReleaseOutcome::NonReleasableReason)
        );
        assert_eq!(count_rows(&mut admin, "append_only_ledger", tag)?, 2);

        // Queue flow: enqueue [dup2, dup3] before dup2 reaches 90d TTL, then expire dup2.
        let q_issued_at = T0_US + 3 + QUARANTINE_TTL_MICROS;
        let q_id = enqueue_db_dismiss(
            &mut admin,
            &f,
            5,
            q_issued_at,
            "DUPLICATE_REVERSAL",
            &[dup2.event_id, dup3.event_id],
        )?;
        clock.0.set(q_issued_at);
        assert_eq!(
            expire_quarantined_beyond_ttl(&mut worker, &f.session, q_issued_at)?,
            2
        );

        let q_rep =
            process_quarantine_dismiss_queue(&mut worker, &f.session, "w-dismiss-q", &deps)?;
        assert_eq!(q_rep.claimed, 1);
        match q_rep.outcomes.first() {
            Some(QueueDismissOutcomeReport::Processed {
                dismiss_id,
                final_status: QueueRequestStatus::Completed,
                results,
                ..
            }) => {
                assert_eq!(*dismiss_id, q_id);
                assert_eq!(
                    results.first().map(|r| &r.outcome),
                    Some(&EventDismissOutcome::ExpiredBeyondTtl)
                );
                assert_eq!(
                    results.get(1).map(|r| &r.outcome),
                    Some(&EventDismissOutcome::Dismissed)
                );
            }
            other => return Err(format!("unexpected queue dismiss outcome: {other:?}").into()),
        }
        assert_eq!(count_rows(&mut admin, "quarantine_resolutions", tag)?, 2);
        assert_eq!(count_rows(&mut admin, "append_only_ledger", tag)?, 2);
        Ok(())
    }
}

fn insert_extended_release_cert(
    admin: &mut Client,
    tag: u8,
    f: &TenantFixture,
    not_after_us: i64,
) -> TestResult {
    let owner_key = SigningKey::from_bytes(&[0x10_u8.wrapping_add(tag); 32]);
    let cert_id = id(0xCC, tag, 0, 2);
    let cert = CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("tenant_id", CborValue::Bytes(&f.tenant_id)),
        ("actor_id", CborValue::Bytes(&f.actor_id)),
        (
            "actions",
            CborValue::TextList(vec![EVENT_SALE, RELEASE_QUARANTINE_ACTION]),
        ),
        (
            "not_before",
            CborValue::Uint(u64::try_from(T0_US - 100 * HOUR_US)?),
        ),
        ("not_after", CborValue::Uint(u64::try_from(not_after_us)?)),
    ]);
    let cert_cbor = encode(&cert)?;
    let mut cap_in = Vec::with_capacity(CAP_CERT_PREFIX.len() + cert_cbor.len());
    cap_in.extend_from_slice(CAP_CERT_PREFIX);
    cap_in.extend_from_slice(&cert_cbor);
    let cert_sig = owner_key.sign(&cap_in).to_bytes();
    let tb: &[u8] = &f.tenant_id;
    let cb: &[u8] = &cert_id;
    let ab: &[u8] = &f.actor_id;
    let ccb: &[u8] = &cert_cbor;
    let csb: &[u8] = &cert_sig;
    admin.execute(
        "INSERT INTO atago.capability_certs (tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519, issued_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, $4, $5, now()) \
         ON CONFLICT (tenant_id, cert_id) DO NOTHING",
        &[&tb, &cb, &ab, &ccb, &csb],
    )?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn adr0134_9d2_quarantine_ttl_boundary_and_release_blocking() -> TestResult {
    let mut admin = connect_superuser()?;
    let f = setup_tenant(&mut admin, 0xEE)?;
    insert_extended_release_cert(&mut admin, 0xEE, &f, T0_US + 3_000 * HOUR_US)?;
    let dev = DeviceKeys::new(0xEE, 1)?;
    register_device(&mut admin, &f.tenant_id, &dev)?;

    let keys = owner_keys_for(&f);
    let reg = sale_registry()?;
    let signer = TestSigner::new();
    let clock = FixedClock(Cell::new(T0_US));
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

    let occurred_at = T0_US - 48 * HOUR_US;
    let (row, _) = signed_sale(&f, &dev, 1, [0u8; 32], occurred_at, None)?;
    insert_inbox(&mut admin, &row, T0_US)?;

    let batch = process_batch(&mut worker, &f.session, "w-9d2-ttl", &deps)?;
    assert_eq!(batch.claimed, 1);
    assert_eq!(
        q_reason(&mut admin, &f.tenant_id, &row.event_id)?,
        "OFFLINE_WINDOW_EXCEEDED"
    );

    // 1 microsecond before 90d TTL (from occurred_at_us, regardless of recent quarantined_at)
    let before_ttl = occurred_at + QUARANTINE_TTL_MICROS - 1;
    assert_eq!(
        expire_quarantined_beyond_ttl(&mut worker, &f.session, before_ttl)?,
        0
    );
    assert_eq!(count_rows(&mut admin, "quarantine_expirations", 0xEE)?, 0);

    // Exact 90d TTL boundary marks QUARANTINE_EXPIRED idempotently
    let at_ttl = occurred_at + QUARANTINE_TTL_MICROS;
    assert_eq!(
        expire_quarantined_beyond_ttl(&mut worker, &f.session, at_ttl)?,
        1
    );
    assert_eq!(
        expire_quarantined_beyond_ttl(&mut worker, &f.session, at_ttl + 5_000)?,
        0
    );
    assert_eq!(count_rows(&mut admin, "quarantine_expirations", 0xEE)?, 1);

    // Owner release command at/after TTL must return ExpiredBeyondTtl and leave ledger untouched
    clock.0.set(at_ttl);
    let req = sign_release(&f, 1, at_ttl, vec![row.event_id])?;
    let rep = process_quarantine_release(&mut worker, &f.session, &deps, &req)?
        .map_err(|e| format!("unexpected auth err: {e:?}"))?;
    assert_eq!(
        rep.results[0].outcome,
        EventReleaseOutcome::ExpiredBeyondTtl
    );
    assert_eq!(count_rows(&mut admin, "quarantine_resolutions", 0xEE)?, 0);
    assert_eq!(count_rows(&mut admin, "append_only_ledger", 0xEE)?, 0);

    // Direct SQL trigger hard-blocks on quarantine_resolutions & lane_b_quarantine_release_items (P0001)
    let tb: &[u8] = &f.tenant_id;
    let eb: &[u8] = &row.event_id;
    let rb: &[u8] = &req.release_id;
    let ab: &[u8] = &req.actor_id;
    let sig_b: &[u8] = &req.owner_sig_ed25519;
    let res_err = admin
        .execute(
            "INSERT INTO atago.quarantine_resolutions \
             (tenant_id, event_id, resolution, release_id, actor_id, issued_at_us, owner_sig_ed25519) \
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, 'RELEASED', \
                     encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, $5, $6)",
            &[&tb, &eb, &rb, &ab, &req.issued_at_micros, &sig_b],
        )
        .err()
        .ok_or("expected trigger P0001 on quarantine_resolutions")?;
    assert_eq!(
        res_err.as_db_error().map(|d| d.code().code()),
        Some("P0001")
    );

    admin.execute(
        "INSERT INTO atago.lane_b_quarantine_release_requests \
         (tenant_id, release_id, actor_id, issued_at_us, event_ids, owner_sig_ed25519, status) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                 encode($3::bytea, 'hex')::uuid, $4, ARRAY[encode($5::bytea, 'hex')::uuid], $6, 'PENDING')",
        &[&tb, &rb, &ab, &req.issued_at_micros, &eb, &sig_b],
    )?;
    let lb_err = admin
        .execute(
            "INSERT INTO atago.lane_b_quarantine_release_items \
             (tenant_id, release_id, ord, event_id, status) \
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, 0, \
                     encode($3::bytea, 'hex')::uuid, 'PENDING')",
            &[&tb, &rb, &eb],
        )
        .err()
        .ok_or("expected trigger P0001 on lane_b_quarantine_release_items")?;
    assert_eq!(lb_err.as_db_error().map(|d| d.code().code()), Some("P0001"));

    // NO_RAW_LEDGER_DELETE invariant
    assert_eq!(count_rows(&mut admin, "quarantined_deltas", 0xEE)?, 1);
    assert_eq!(count_rows(&mut admin, "sync_inbox", 0xEE)?, 1);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn adr0134_9d2_pending_causal_stale_horizon_and_api_status() -> TestResult {
    let mut admin = connect_superuser()?;
    let f = setup_tenant(&mut admin, 0xEF)?;
    let dev = DeviceKeys::new(0xEF, 1)?;
    register_device(&mut admin, &f.tenant_id, &dev)?;

    let keys = owner_keys_for(&f);
    let reg = sale_registry()?;
    let signer = TestSigner::new();
    let clock = FixedClock(Cell::new(T0_US));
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

    let missing_parent = id(0xEA, 0xEF, 0, 99);
    let (rev_row, _) = signed_sale(&f, &dev, 1, [0u8; 32], T0_US, Some(missing_parent))?;
    insert_inbox(&mut admin, &rev_row, T0_US)?;

    let batch = process_batch(&mut worker, &f.session, "w-9d2-pend", &deps)?;
    assert_eq!(batch.claimed, 1);
    assert!(matches!(batch.events[0].result, EventResult::Done { .. }));
    assert_eq!(count_rows(&mut admin, "append_only_ledger", 0xEF)?, 0);
    assert_eq!(count_rows(&mut admin, "pending_causal_events", 0xEF)?, 1);

    assert_eq!(
        expire_pending_causal_beyond_ttl(
            &mut worker,
            &f.session,
            T0_US + QUARANTINE_TTL_MICROS - 1
        )?,
        0
    );
    assert_eq!(count_rows(&mut admin, "pending_causal_events", 0xEF)?, 1);
    assert_eq!(
        expire_pending_causal_beyond_ttl(&mut worker, &f.session, T0_US + QUARANTINE_TTL_MICROS)?,
        1
    );
    assert_eq!(count_rows(&mut admin, "pending_causal_events", 0xEF)?, 0);
    assert_eq!(
        count_rows(&mut admin, "pending_causal_expirations", 0xEF)?,
        1
    );
    assert_eq!(count_rows(&mut admin, "sync_inbox", 0xEF)?, 1);

    let api_sid = id(0x5E, 0xEF, 0, 99);
    let api_sb: &[u8] = &api_sid;
    let tb: &[u8] = &f.tenant_id;
    let db: &[u8] = &dev.id;
    let ab: &[u8] = &f.actor_id;
    let eb: &[u8] = &rev_row.event_id;
    admin.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                 encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'API', now() + interval '1 hour')",
        &[&api_sb, &tb, &db, &ab],
    )?;

    let mut tx = admin.transaction()?;
    tx.batch_execute("SET LOCAL ROLE atago_api_user")?;
    let _: String = tx
        .query_one(
            "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
            &[&api_sb],
        )?
        .try_get(0)?;
    let status_row = tx.query_one(
        "SELECT status, reject_code FROM atago.read_device_event_statuses(\
             encode($1::bytea, 'hex')::uuid, \
             encode($2::bytea, 'hex')::uuid, \
             ARRAY[encode($3::bytea, 'hex')::uuid])",
        &[&tb, &db, &eb],
    )?;
    let status: String = status_row.try_get(0)?;
    let reject_code: Option<String> = status_row.try_get(1)?;
    tx.commit()?;
    assert_eq!(status, "REJECTED");
    assert_eq!(reject_code.as_deref(), Some("REJECTED_STALE_HORIZON"));
    Ok(())
}
