//! Live PostgreSQL E2E tests for Phase 9C-3 (ADR-0133):
//! - `atago.tenant_owner_keys` rotation (`ACTIVE -> GRACE -> REVOKED`), anti-replay, and tenant RLS
//! - DB authority over static `TrustedOwnerKeys` without worker restart (including fail-closed when all keys revoked)
//! - Deterministic multi-cert selection across `GRACE` and `ACTIVE` owner keys
//! - `BatchReport::unknown_actor_rejects` telemetry alongside valid events
//!
//! Run via `scripts/test_db_phase9c.sh` (or `ATAGO_DB_TESTS=db_phase9c_rotation_and_multicert scripts/test_db_worker.sh`).

#![allow(clippy::expect_used)]

mod common;

use std::cell::Cell;
use std::collections::BTreeMap;

use atago_admit::admit_material::gather_material;
use atago_admit::batch_ports::{RejectLog, ServerClock};
use atago_admit::constants::{DEFAULT_MAX_PENDING_PER_TENANT, DEFAULT_STUCK_ALARM_MAX_AGE_SECS};
use atago_admit::error::WorkerError;
use atago_admit::inbox::InboxRow;
use atago_admit::owner_keys::TrustedOwnerKeys;
use atago_admit::process_batch::{process_batch, BatchDeps};
use atago_admit::process_event::{Completion, EventResult};
use atago_admit::quarantine_release::{
    process_quarantine_release, EventReleaseOutcome, ReleaseAuthError, SignedQuarantineRelease,
};
use atago_admit::session::{begin_worker_tx, WorkerSession};
use atago_admit::worker_config::StuckAlarmThresholds;
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::OfflinePolicy;
use atago_core::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, KEY_ACCOUNT_CODE, KEY_ACTIONS, KEY_ACTOR_ID,
    KEY_AMOUNT_MINOR, KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE,
    KEY_SCHEMA, KEY_TENANT_ID, MIN_SCHEMA_VERSION, MLDSA65_PUBKEY_LEN, MLDSA65_RND_LEN,
    RELEASE_QUARANTINE_ACTION,
};
use atago_core::decision::RejectCode;
use atago_core::device_head::next_device_head;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::payload::encode_validated_payload;
use atago_core::ports::EntropyPort;
use atago_core::preimage::device_preimage;
use atago_core::quarantine_release::{quarantine_release_preimage, QuarantineReleaseCommand};
use atago_core::signer::{DeviceMldsaSignerPort, SoftwareMldsa65DeviceSigner};
use atago_core::type_registry::{StepUpPolicy, TypeRegistry};
use common::{
    connect_superuser, connect_worker, id, TestResult, TestSigner, SEAL_KEY_ID, SEAL_SEED,
};
use ed25519_dalek::{Signer, SigningKey};
use postgres::Client;
use zeroize::Zeroizing;

const T0_US: i64 = 1_750_000_000_000_000;
const HOUR_US: i64 = 3_600 * 1_000_000;
const CAP_CERT_PREFIX: &[u8] = b"ATAGO_CAP_CERT_V1:";
const ROTATE_PREFIX: &[u8] = b"ATAGO_OWNER_KEY_ROTATE_V1:";
const REVOKE_PREFIX: &[u8] = b"ATAGO_OWNER_KEY_REVOKE_V1:";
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

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn connect_auth_user() -> Result<Client, Box<dyn std::error::Error>> {
    let mut client = connect_superuser()?;
    client.batch_execute("SET ROLE atago_auth_user")?;
    Ok(client)
}

fn rotate_preimage(
    tenant_id: &[u8; 16],
    cur_key_id: &[u8; 16],
    next_version: i64,
    new_key_id: &[u8; 16],
    new_pub: &[u8; 32],
    old_to_grace: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(ROTATE_PREFIX.len() + 16 + 16 + 8 + 16 + 32 + 1);
    out.extend_from_slice(ROTATE_PREFIX);
    out.extend_from_slice(tenant_id);
    out.extend_from_slice(cur_key_id);
    out.extend_from_slice(&next_version.to_be_bytes());
    out.extend_from_slice(new_key_id);
    out.extend_from_slice(new_pub);
    out.push(u8::from(old_to_grace));
    out
}

fn revoke_preimage(
    tenant_id: &[u8; 16],
    active_key_id: &[u8; 16],
    target_key_id: &[u8; 16],
    target_version: i64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(REVOKE_PREFIX.len() + 16 + 16 + 16 + 8);
    out.extend_from_slice(REVOKE_PREFIX);
    out.extend_from_slice(tenant_id);
    out.extend_from_slice(active_key_id);
    out.extend_from_slice(target_key_id);
    out.extend_from_slice(&target_version.to_be_bytes());
    out
}

struct SeededTenant {
    worker_session: WorkerSession,
    owner_session_id: [u8; 16],
    actor_id: [u8; 16],
    actor_key: SigningKey,
}

fn seed_base_tenant(
    admin: &mut Client,
    tag: u8,
) -> Result<SeededTenant, Box<dyn std::error::Error>> {
    let tid = [tag; 16];
    let tb: &[u8] = &tid;
    let seal_pub = SigningKey::from_bytes(&SEAL_SEED)
        .verifying_key()
        .to_bytes();
    let spb: &[u8] = &seal_pub;
    admin.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub) VALUES ($1, $2) \
         ON CONFLICT (key_id) DO NOTHING",
        &[&SEAL_KEY_ID, &spb],
    )?;

    let name = format!("phase9c-tenant-{tag}");
    admin.execute(
        "INSERT INTO atago.tenants (tenant_id, name) VALUES (encode($1::bytea, 'hex')::uuid, $2) \
         ON CONFLICT DO NOTHING",
        &[&tb, &name],
    )?;

    let actor_id = id(0xAA, tag, 0, 1);
    let actor_key = SigningKey::from_bytes(&[0x21_u8.wrapping_add(tag); 32]);
    let actor_vk = actor_key.verifying_key();
    let ap: &[u8] = actor_vk.as_bytes();
    let ab: &[u8] = &actor_id;
    admin.execute(
        "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status, role_name) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', 'OWNER') \
         ON CONFLICT (tenant_id, actor_id) DO UPDATE SET ed25519_pub = EXCLUDED.ed25519_pub",
        &[&tb, &ab, &ap],
    )?;

    let seed_dev = id(0xDD, tag, 0, 0);
    let sdb: &[u8] = &seed_dev;
    let dummy_mldsa = vec![0x11_u8; MLDSA65_PUBKEY_LEN];
    admin.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, status, lease_expires_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, 'ACTIVE', now() + interval '1 day') \
         ON CONFLICT (tenant_id, device_id) DO NOTHING",
        &[&tb, &sdb, &ap, &dummy_mldsa.as_slice()],
    )?;

    let worker_sid = id(0x5E, tag, 0, 1);
    let wsb: &[u8] = &worker_sid;
    admin.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, \
                 encode($4::bytea, 'hex')::uuid, 'WORKER', now() + interval '1 hour') \
         ON CONFLICT (session_id) DO NOTHING",
        &[&wsb, &tb, &sdb, &ab],
    )?;

    let owner_sid = id(0x5F, tag, 0, 1);
    let osb: &[u8] = &owner_sid;
    admin.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, \
                 encode($4::bytea, 'hex')::uuid, 'OWNER', now() + interval '1 hour') \
         ON CONFLICT (session_id) DO NOTHING",
        &[&osb, &tb, &sdb, &ab],
    )?;

    Ok(SeededTenant {
        worker_session: WorkerSession {
            session_id: worker_sid,
            tenant_id: tid,
        },
        owner_session_id: owner_sid,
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
         ON CONFLICT (tenant_id, device_id) DO UPDATE \
         SET status = 'ACTIVE', device_head_hash = atago.zero_hash32(), last_accepted_occurred_at = NULL",
        &[&tb, &db, &dp, &mb],
    )?;
    Ok(())
}

fn insert_capability_cert(
    admin: &mut Client,
    tenant_id: &[u8; 16],
    cert_id: &[u8; 16],
    actor_id: &[u8; 16],
    owner_key: &SigningKey,
    actions: &[&str],
    age_minutes: i32,
) -> Result<[u8; 64], Box<dyn std::error::Error>> {
    let cert = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(1)),
        (KEY_TENANT_ID, CborValue::Bytes(tenant_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id)),
        (KEY_ACTIONS, CborValue::TextList(actions.to_vec())),
        (
            KEY_NOT_BEFORE,
            CborValue::Uint(u64::try_from(T0_US - 100 * HOUR_US)?),
        ),
        (
            KEY_NOT_AFTER,
            CborValue::Uint(u64::try_from(T0_US + 500 * HOUR_US)?),
        ),
    ]);
    let cert_cbor = encode(&cert)?;
    let mut cap_in = Vec::with_capacity(CAP_CERT_PREFIX.len() + cert_cbor.len());
    cap_in.extend_from_slice(CAP_CERT_PREFIX);
    cap_in.extend_from_slice(&cert_cbor);
    let cert_sig = owner_key.sign(&cap_in).to_bytes();

    let tb: &[u8] = tenant_id;
    let cb: &[u8] = cert_id;
    let ab: &[u8] = actor_id;
    let ccb: &[u8] = &cert_cbor;
    let csb: &[u8] = &cert_sig;
    admin.execute(
        "INSERT INTO atago.capability_certs (tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519, issued_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                 encode($3::bytea, 'hex')::uuid, $4, $5, now() - ($6::int * interval '1 minute')) \
         ON CONFLICT (tenant_id, cert_id) DO NOTHING",
        &[&tb, &cb, &ab, &ccb, &csb, &age_minutes],
    )?;
    Ok(cert_sig)
}

fn signed_sale(
    tenant_id: &[u8; 16],
    actor_id: &[u8; 16],
    actor_key: &SigningKey,
    dev: &DeviceKeys,
    event_n: u8,
    prev_hash: [u8; 32],
    occurred_at_us: i64,
) -> Result<(InboxRow, Hash32), Box<dyn std::error::Error>> {
    let tag = tenant_id[0];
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
    let body_cbor = encode(&CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id)),
        (KEY_ENTRIES, entries),
    ]))?;
    let payload = encode_validated_payload(
        MIN_SCHEMA_VERSION,
        EVENT_SALE,
        &body_cbor,
        &ActorId::from_bytes(*actor_id),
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
        tenant_id: *tenant_id,
        event_id: eid,
        device_id: dev.id,
        prev_hash,
        occurred_at_us,
        payload,
        sig_ed25519: dev.ed_key.sign(&preimage).to_bytes(),
        sig_mldsa65: sig_mldsa.to_vec(),
        sig_actor_ed25519: actor_key.sign(&preimage).to_bytes(),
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
    tenant_id: &[u8; 16],
    actor_id: &[u8; 16],
    actor_key: &SigningKey,
    release_n: u8,
    issued_at_micros: i64,
    event_ids: Vec<[u8; 16]>,
) -> Result<SignedQuarantineRelease, Box<dyn std::error::Error>> {
    let release_id = id(0x99, tenant_id[0], 0, release_n);
    let eids: Vec<EventId> = event_ids.iter().copied().map(EventId::from_bytes).collect();
    let aid = ActorId::from_bytes(*actor_id);
    let cmd = QuarantineReleaseCommand {
        tenant_id,
        release_id: &release_id,
        actor_id: &aid,
        issued_at_micros,
        event_ids: &eids,
    };
    let pre = quarantine_release_preimage(&cmd)?;
    Ok(SignedQuarantineRelease {
        release_id,
        actor_id: *actor_id,
        issued_at_micros,
        event_ids,
        owner_sig_ed25519: actor_key.sign(&pre).to_bytes(),
    })
}

fn sale_registry() -> Result<TypeRegistry, Box<dyn std::error::Error>> {
    let mut reg = TypeRegistry::new();
    reg.register_with_policy(EVENT_SALE, &[1], StepUpPolicy::NotRequired)?;
    Ok(reg)
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_phase9c.sh"]
fn live_owner_key_rotation_grace_multicert_and_revoke_authority() -> TestResult {
    let mut admin = connect_superuser()?;
    let seeded_a = seed_base_tenant(&mut admin, 0x91)?;
    let (worker_sess_a, owner_sid_a, actor_a, actor_key_a) = (
        seeded_a.worker_session,
        seeded_a.owner_session_id,
        seeded_a.actor_id,
        seeded_a.actor_key,
    );
    let _tenant_b = seed_base_tenant(&mut admin, 0x92)?;
    let tenant_a = worker_sess_a.tenant_id;
    let tenant_b_id = [0x92_u8; 16];

    let k1 = SigningKey::from_bytes(&[0x31; 32]);
    let k1_pub = k1.verifying_key().to_bytes();
    let k1_id = id(0x11, 0x91, 0, 1);

    let k2 = SigningKey::from_bytes(&[0x32; 32]);
    let k2_pub = k2.verifying_key().to_bytes();
    let k2_id = id(0x11, 0x91, 0, 2);

    let k3 = SigningKey::from_bytes(&[0x33; 32]);
    let k3_pub = k3.verifying_key().to_bytes();
    let k3_id = id(0x11, 0x91, 0, 3);

    // 1. Bootstrap K1 (v1 ACTIVE) as atago_migrator.
    {
        let mut tx = admin.transaction()?;
        tx.batch_execute("SET LOCAL ROLE atago_migrator")?;
        let tb: &[u8] = &tenant_a;
        let kb: &[u8] = &k1_id;
        let pb: &[u8] = &k1_pub;
        let ver: i64 = tx
            .query_one(
                "SELECT atago.admin_register_initial_owner_key(\
                 encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3)",
                &[&tb, &kb, &pb],
            )?
            .try_get(0)?;
        assert_eq!(ver, 1);
        tx.commit()?;
    }

    // 2. Rotate K1 -> K2 (old_to_grace = true) via atago_auth_user with active Jalur B session.
    let mut auth = connect_auth_user()?;
    let sid_hex = hex_lower(&owner_sid_a);
    let rot_sig = k1
        .sign(&rotate_preimage(
            &tenant_a, &k1_id, 2, &k2_id, &k2_pub, true,
        ))
        .to_bytes();
    {
        let mut tx = auth.transaction()?;
        tx.query_one(
            "SELECT set_config('app.current_session_id', $1, true)",
            &[&sid_hex],
        )?;
        let tb: &[u8] = &tenant_a;
        let nkb: &[u8] = &k2_id;
        let npb: &[u8] = &k2_pub;
        let sb: &[u8] = &rot_sig;
        let row = tx.query_one(
            "SELECT new_key_version, previous_status FROM atago.lane_b_rotate_owner_key(\
             encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, true, $4)",
            &[&tb, &nkb, &npb, &sb],
        )?;
        let new_ver: i64 = row.try_get(0)?;
        let prev_status: String = row.try_get(1)?;
        assert_eq!(new_ver, 2);
        assert_eq!(prev_status, "GRACE");

        let rows = tx.query(
            "SELECT key_version, status FROM atago.lane_b_list_owner_keys(encode($1::bytea, 'hex')::uuid)",
            &[&tb],
        )?;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].try_get::<_, i64>(0)?, 2);
        assert_eq!(rows[0].try_get::<_, String>(1)?, "ACTIVE");
        assert_eq!(rows[1].try_get::<_, i64>(0)?, 1);
        assert_eq!(rows[1].try_get::<_, String>(1)?, "GRACE");
        tx.commit()?;
    }

    // Replay rotation signature or querying another tenant's owner keys must fail closed.
    {
        let mut tx = auth.transaction()?;
        tx.query_one(
            "SELECT set_config('app.current_session_id', $1, true)",
            &[&sid_hex],
        )?;
        let tb: &[u8] = &tenant_a;
        let nkb: &[u8] = &k3_id;
        let npb: &[u8] = &k3_pub;
        let sb: &[u8] = &rot_sig;
        let replay_err = tx.query_one(
            "SELECT new_key_version FROM atago.lane_b_rotate_owner_key(\
             encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, true, $4)",
            &[&tb, &nkb, &npb, &sb],
        );
        assert!(
            replay_err.is_err(),
            "replayed rotation sig must be rejected"
        );
        tx.rollback()?;
    }
    {
        let mut tx = auth.transaction()?;
        tx.query_one(
            "SELECT set_config('app.current_session_id', $1, true)",
            &[&sid_hex],
        )?;
        let tb2: &[u8] = &tenant_b_id;
        let cross_err = tx.query(
            "SELECT key_version FROM atago.lane_b_list_owner_keys(encode($1::bytea, 'hex')::uuid)",
            &[&tb2],
        );
        assert!(
            cross_err.is_err(),
            "cross-tenant lane_b_list_owner_keys must be denied"
        );
        tx.rollback()?;
    }

    // 3. Two certs for actor_a: older cert signed by GRACE K1 (has sale+release_quarantine),
    // newer cert signed by ACTIVE K2 (only "refund").
    let cert_grace_id = id(0xCC, 0x91, 0, 1);
    let cert_newer_id = id(0xCC, 0x91, 0, 2);
    let cert_grace_sig = insert_capability_cert(
        &mut admin,
        &tenant_a,
        &cert_grace_id,
        &actor_a,
        &k1,
        &[EVENT_SALE, RELEASE_QUARANTINE_ACTION],
        10,
    )?;
    insert_capability_cert(
        &mut admin,
        &tenant_a,
        &cert_newer_id,
        &actor_a,
        &k2,
        &["refund"],
        0,
    )?;

    let dev1 = DeviceKeys::new(0x91, 1)?;
    let dev2 = DeviceKeys::new(0x91, 2)?;
    let dev3 = DeviceKeys::new(0x91, 3)?;
    register_device(&mut admin, &tenant_a, &dev1)?;
    register_device(&mut admin, &tenant_a, &dev2)?;
    register_device(&mut admin, &tenant_a, &dev3)?;

    let (e1, _h1) = signed_sale(&tenant_a, &actor_a, &actor_key_a, &dev1, 1, [0; 32], T0_US)?;
    insert_inbox(&mut admin, &e1, T0_US)?;

    // Deliberately point static TrustedOwnerKeys to an unrelated pub key to prove DB authority wins.
    let unrelated_pub = SigningKey::from_bytes(&[0x55; 32])
        .verifying_key()
        .to_bytes();
    let mut map_unrelated = BTreeMap::new();
    map_unrelated.insert(tenant_a, unrelated_pub);
    let unrelated_keys = MapOwnerKeys(map_unrelated);

    let mut worker = connect_worker()?;
    {
        let mut tx = begin_worker_tx(&mut worker, &worker_sess_a)?;
        let mat = gather_material(&mut tx, &e1, &unrelated_keys)?;
        assert_eq!(mat.owner_pub, k1_pub);
        assert_eq!(
            mat.actor_cert.as_ref().map(|c| c.owner_sig),
            Some(cert_grace_sig)
        );
        tx.rollback()?;
    }

    let reg = sale_registry()?;
    let signer = TestSigner::new();
    let clock = FixedClock(Cell::new(T0_US));
    let deps_unrelated = BatchDeps {
        owner_keys: &unrelated_keys,
        signer: &signer,
        registry: &reg,
        clock: &clock,
        log: &DiscardLog,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: StuckAlarmThresholds {
            max_age_secs: DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };

    let rep1 = process_batch(&mut worker, &worker_sess_a, "w-9c-1", &deps_unrelated)?;
    assert_eq!(rep1.events.len(), 1);
    assert!(matches!(
        rep1.events[0].result,
        EventResult::Done {
            completion: Completion::Applied,
            ..
        }
    ));

    // 4. Offline-window quarantined event e2 released while K1 is GRACE.
    let (e2, _h2) = signed_sale(
        &tenant_a,
        &actor_a,
        &actor_key_a,
        &dev2,
        2,
        [0; 32],
        T0_US - 30 * HOUR_US,
    )?;
    insert_inbox(&mut admin, &e2, T0_US)?;
    let rep2 = process_batch(&mut worker, &worker_sess_a, "w-9c-2", &deps_unrelated)?;
    assert!(matches!(
        rep2.events[0].result,
        EventResult::Done {
            completion: Completion::Quarantined,
            ..
        }
    ));

    let rel_ok = sign_release(
        &tenant_a,
        &actor_a,
        &actor_key_a,
        1,
        T0_US,
        vec![e2.event_id],
    )?;
    let rel_res =
        process_quarantine_release(&mut worker, &worker_sess_a, &deps_unrelated, &rel_ok)?
            .map_err(|err| format!("expected GRACE key release to succeed, got {err:?}"))?;
    assert!(matches!(
        rel_res.results[0].outcome,
        EventReleaseOutcome::Released { .. }
    ));

    // 5. Quarantine e3, then revoke K1 in DB; static file STILL lists K1, yet worker must reject!
    let (e3, _h3) = signed_sale(
        &tenant_a,
        &actor_a,
        &actor_key_a,
        &dev3,
        3,
        [0; 32],
        T0_US - 30 * HOUR_US,
    )?;
    insert_inbox(&mut admin, &e3, T0_US)?;
    let rep3 = process_batch(&mut worker, &worker_sess_a, "w-9c-3", &deps_unrelated)?;
    assert!(matches!(
        rep3.events[0].result,
        EventResult::Done {
            completion: Completion::Quarantined,
            ..
        }
    ));

    let rev_k1_sig = k2
        .sign(&revoke_preimage(&tenant_a, &k2_id, &k1_id, 1))
        .to_bytes();
    {
        let mut tx = auth.transaction()?;
        tx.query_one(
            "SELECT set_config('app.current_session_id', $1, true)",
            &[&sid_hex],
        )?;
        let tb: &[u8] = &tenant_a;
        let tkb: &[u8] = &k1_id;
        let sb: &[u8] = &rev_k1_sig;
        let row = tx.query_one(
            "SELECT new_status FROM atago.lane_b_revoke_owner_key(\
             encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3)",
            &[&tb, &tkb, &sb],
        )?;
        assert_eq!(row.try_get::<_, String>(0)?, "REVOKED");
        tx.commit()?;
    }

    let mut stale_k1_map = BTreeMap::new();
    stale_k1_map.insert(tenant_a, k1_pub);
    let stale_k1_keys = MapOwnerKeys(stale_k1_map);
    let deps_stale_k1 = BatchDeps {
        owner_keys: &stale_k1_keys,
        ..deps_unrelated
    };

    let rel_after_revoke = sign_release(
        &tenant_a,
        &actor_a,
        &actor_key_a,
        2,
        T0_US,
        vec![e3.event_id],
    )?;
    let rel_denied = process_quarantine_release(
        &mut worker,
        &worker_sess_a,
        &deps_stale_k1,
        &rel_after_revoke,
    )?;
    assert_eq!(
        rel_denied,
        Err(ReleaseAuthError::ForbiddenOrBadSignature),
        "DB revocation of K1 must override stale static TrustedOwnerKeys without restart"
    );

    // 6. Revoke remaining ACTIVE key K2 -> worker must fail-closed with OwnerKeyUnavailable
    // instead of falling back to static file.
    let rev_k2_sig = k2
        .sign(&revoke_preimage(&tenant_a, &k2_id, &k2_id, 2))
        .to_bytes();
    {
        let mut tx = auth.transaction()?;
        tx.query_one(
            "SELECT set_config('app.current_session_id', $1, true)",
            &[&sid_hex],
        )?;
        let tb: &[u8] = &tenant_a;
        let tkb: &[u8] = &k2_id;
        let sb: &[u8] = &rev_k2_sig;
        let row = tx.query_one(
            "SELECT new_status FROM atago.lane_b_revoke_owner_key(\
             encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3)",
            &[&tb, &tkb, &sb],
        )?;
        assert_eq!(row.try_get::<_, String>(0)?, "REVOKED");
        tx.commit()?;
    }

    {
        let mut tx = begin_worker_tx(&mut worker, &worker_sess_a)?;
        let err = gather_material(&mut tx, &e1, &stale_k1_keys)
            .expect_err("tenant with all DB owner keys REVOKED must fail-closed");
        assert_eq!(err, WorkerError::OwnerKeyUnavailable);
        tx.rollback()?;
    }

    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_phase9c.sh"]
fn live_process_batch_counts_unknown_actor_rejects_with_registered_event() -> TestResult {
    let mut admin = connect_superuser()?;
    // Tenant C is NotProvisioned in atago.tenant_owner_keys -> exercises fallback to TrustedOwnerKeys.
    let seeded_c = seed_base_tenant(&mut admin, 0x93)?;
    let (worker_sess_c, actor_ok, actor_ok_key) = (
        seeded_c.worker_session,
        seeded_c.actor_id,
        seeded_c.actor_key,
    );
    let tenant_c = worker_sess_c.tenant_id;

    let owner_key = SigningKey::from_bytes(&[0x39; 32]);
    let owner_pub = owner_key.verifying_key().to_bytes();
    let cert_id = id(0xCC, 0x93, 0, 1);
    insert_capability_cert(
        &mut admin,
        &tenant_c,
        &cert_id,
        &actor_ok,
        &owner_key,
        &[EVENT_SALE],
        5,
    )?;

    let dev1 = DeviceKeys::new(0x93, 1)?;
    let dev2 = DeviceKeys::new(0x93, 2)?;
    register_device(&mut admin, &tenant_c, &dev1)?;
    register_device(&mut admin, &tenant_c, &dev2)?;

    let unknown_actor = id(0xAA, 0x93, 0xFE, 0xFE);
    let unknown_key = SigningKey::from_bytes(&[0x71; 32]);
    let (e_unknown, _) = signed_sale(
        &tenant_c,
        &unknown_actor,
        &unknown_key,
        &dev1,
        1,
        [0; 32],
        T0_US,
    )?;
    let (e_valid, _) = signed_sale(
        &tenant_c,
        &actor_ok,
        &actor_ok_key,
        &dev2,
        2,
        [0; 32],
        T0_US + 1_000,
    )?;
    insert_inbox(&mut admin, &e_unknown, T0_US)?;
    insert_inbox(&mut admin, &e_valid, T0_US + 1_000)?;

    let mut owner_map = BTreeMap::new();
    owner_map.insert(tenant_c, owner_pub);
    let keys = MapOwnerKeys(owner_map);
    let reg = sale_registry()?;
    let signer = TestSigner::new();
    let clock = FixedClock(Cell::new(T0_US + 2_000));
    let deps = BatchDeps {
        owner_keys: &keys,
        signer: &signer,
        registry: &reg,
        clock: &clock,
        log: &DiscardLog,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: StuckAlarmThresholds {
            max_age_secs: DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };

    let mut worker = connect_worker()?;
    let report = process_batch(&mut worker, &worker_sess_c, "w-9c-unknown", &deps)?;
    assert_eq!(report.claimed, 2);
    assert_eq!(report.unknown_actor_rejects, 1);

    let r_unknown = report
        .events
        .iter()
        .find(|e| e.event_id == e_unknown.event_id)
        .ok_or("missing unknown actor event")?;
    assert!(matches!(
        r_unknown.result,
        EventResult::Done {
            completion: Completion::Rejected(RejectCode::BadActorSig),
            ..
        }
    ));

    let r_valid = report
        .events
        .iter()
        .find(|e| e.event_id == e_valid.event_id)
        .ok_or("missing valid event")?;
    assert!(matches!(
        r_valid.result,
        EventResult::Done {
            completion: Completion::Applied,
            ..
        }
    ));

    Ok(())
}
