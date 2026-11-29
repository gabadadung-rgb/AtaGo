//! Shared fixtures and helpers for atago-admit integration tests.
//!
//! Rust compiles each `tests/*.rs` as its own binary, so `tests/common/mod.rs`
//! is compiled once per test binary that includes it. `dead_code` is allowed
//! at module level: not every test binary uses every helper.
//!
//! The seal key below is a TEST key from a fixed seed. It is not a secret and
//! must never be used outside tests (SAD 4.4, CLAUDE.md 5.5).

#![allow(dead_code)]

use atago_admit::apply::AdmittedEvent;
use atago_admit::error::WorkerError;
use atago_admit::inbox::InboxRow;
use atago_admit::session::WorkerSession;
use atago_admit::signer::SealSigner;
use atago_core::decision::Decision;
use atago_core::ids::Hash32;
use atago_core::journal_rows::{JournalRow, JournalSide};
use ed25519_dalek::{Signer, SigningKey};
use postgres::{Client, NoTls};
use std::cell::Cell;

pub type TestResult = Result<(), Box<dyn std::error::Error>>;
pub type HashPair = (Vec<u8>, Vec<u8>);

pub const SEAL_KEY_ID: &str = "test-seal-6c2";
pub const SEAL_SEED: [u8; 32] = [7u8; 32];
pub const KIND_EVENT: u8 = 0xEA;
pub const KIND_DEVICE: u8 = 0xDD;
pub const KIND_SESSION: u8 = 0x5E;
pub const KIND_ENTRY: u8 = 0xEE;
pub const BASE_OCCURRED_AT_US: i64 = 1_700_000_000_000_000;
pub const SQLSTATE_RAISE: &str = "P0001";

// ---------- ids and fixtures ----------

/// Deterministic 16-byte id. `kind` keeps event, device, session and entry ids apart.
pub fn id(kind: u8, tenant: u8, n: u8, k: u8) -> [u8; 16] {
    let mut bytes = [tenant; 16];
    bytes[0] = kind;
    bytes[14] = n;
    bytes[15] = k;
    bytes
}

pub fn tenant_id(t: u8) -> [u8; 16] {
    [t; 16]
}

pub fn inbox_row(t: u8, n: u8) -> InboxRow {
    InboxRow {
        tenant_id: tenant_id(t),
        event_id: id(KIND_EVENT, t, 0, n),
        device_id: id(KIND_DEVICE, t, 0, 0),
        prev_hash: [n; 32],
        occurred_at_us: BASE_OCCURRED_AT_US + i64::from(n),
        payload: vec![0xA1, 0x01, n],
        sig_ed25519: [0; 64],
        sig_mldsa65: vec![0; 3309],
        sig_actor_ed25519: [0; 64],
        approver_actor_id: None,
        sig_approver_ed25519: None,
    }
}

/// Two balanced rows. `entry_n` picks the entry ids, so a test can reuse another event's ids.
pub fn journal(t: u8, entry_n: u8) -> Vec<JournalRow> {
    vec![
        JournalRow {
            entry_id: id(KIND_ENTRY, t, entry_n, 1),
            account_code: "CASH".to_owned(),
            side: JournalSide::Debit,
            amount_minor: 100,
        },
        JournalRow {
            entry_id: id(KIND_ENTRY, t, entry_n, 2),
            account_code: "SALES".to_owned(),
            side: JournalSide::Credit,
            amount_minor: 100,
        },
    ]
}

/// Any 32 bytes work as a device head: the worker only forwards it. Non-zero and unique per event.
pub fn new_head(inbox: &InboxRow) -> Hash32 {
    Hash32::from_bytes([inbox.event_id[15]; 32])
}

pub fn ledger_event<'a>(inbox: &'a InboxRow, rows: &'a [JournalRow]) -> AdmittedEvent<'a> {
    AdmittedEvent {
        journal_policy: atago_core::type_registry::JournalPolicy::Required,
        decision: Decision::AdmitLedger,
        inbox,
        new_device_head: Some(new_head(inbox)),
        reversal_of: None,
        quarantine_reason: None,
        rows,
    }
}

// ---------- test signers ----------

pub struct TestSigner {
    key: SigningKey,
    calls: Cell<u32>,
    corrupt: bool,
}

impl TestSigner {
    pub fn new() -> Self {
        Self {
            key: SigningKey::from_bytes(&SEAL_SEED),
            calls: Cell::new(0),
            corrupt: false,
        }
    }

    /// Signs bytes that differ from the seal preimage by one bit.
    pub fn corrupting() -> Self {
        Self {
            corrupt: true,
            ..Self::new()
        }
    }

    pub fn calls(&self) -> u32 {
        self.calls.get()
    }
}

impl SealSigner for TestSigner {
    fn key_id(&self) -> &str {
        SEAL_KEY_ID
    }

    fn sign_seal(&self, preimage: &[u8]) -> Result<[u8; 64], WorkerError> {
        self.calls.set(self.calls.get().saturating_add(1));
        let mut message = preimage.to_vec();
        if self.corrupt {
            if let Some(last) = message.last_mut() {
                *last ^= 1;
            }
        }
        Ok(self.key.sign(&message).to_bytes())
    }
}

pub fn connect_superuser() -> Result<Client, Box<dyn std::error::Error>> {
    let url = std::env::var("ATAGO_TEST_DATABASE_URL")?;
    Ok(Client::connect(&url, NoTls)?)
}

pub fn connect_worker() -> Result<Client, Box<dyn std::error::Error>> {
    let mut client = connect_superuser()?;
    client.batch_execute("SET ROLE atago_admit")?;
    Ok(client)
}

/// Tenant, seal key, device, and an active WORKER session. Idempotent for the shared seal key.
pub fn seed_fixture(
    admin: &mut Client,
    t: u8,
) -> Result<WorkerSession, Box<dyn std::error::Error>> {
    let tenant = tenant_id(t);
    let device = id(KIND_DEVICE, t, 0, 0);
    let session_id = id(KIND_SESSION, t, 0, 0);
    let tenant_bytes: &[u8] = &tenant;
    let device_bytes: &[u8] = &device;
    let session_bytes: &[u8] = &session_id;
    let seal_pub = SigningKey::from_bytes(&SEAL_SEED)
        .verifying_key()
        .to_bytes();
    let seal_pub_bytes: &[u8] = &seal_pub;
    let device_pub = [0x01_u8; 32];
    let device_pub_bytes: &[u8] = &device_pub;

    admin.execute(
        "INSERT INTO atago.tenants (tenant_id, name) \
         VALUES (encode($1::bytea, 'hex')::uuid, 'Apply test tenant')",
        &[&tenant_bytes],
    )?;
    admin.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub) VALUES ($1, $2) \
         ON CONFLICT (key_id) DO NOTHING",
        &[&SEAL_KEY_ID, &seal_pub_bytes],
    )?;
    admin.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, lease_expires_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, \
                 now() + interval '1 day')",
        &[&tenant_bytes, &device_bytes, &device_pub_bytes],
    )?;
    admin.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, \
                                     expires_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                 encode($3::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, 'WORKER', \
                 now() + interval '1 hour')",
        &[&session_bytes, &tenant_bytes, &device_bytes],
    )?;

    Ok(WorkerSession {
        session_id,
        tenant_id: tenant,
    })
}

// ---------- observations through the superuser connection ----------

pub fn count_rows(
    admin: &mut Client,
    table: &str,
    t: u8,
) -> Result<i64, Box<dyn std::error::Error>> {
    let tenant = tenant_id(t);
    let tenant_bytes: &[u8] = &tenant;
    // `table` is a literal from this file, never external input.
    let sql = format!(
        "SELECT count(*) FROM atago.{table} WHERE tenant_id = encode($1::bytea, 'hex')::uuid"
    );
    Ok(admin
        .query_one(sql.as_str(), &[&tenant_bytes])?
        .try_get(0)?)
}

pub fn chain_head(
    admin: &mut Client,
    t: u8,
) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error>> {
    let tenant = tenant_id(t);
    let tenant_bytes: &[u8] = &tenant;
    let row = admin.query_opt(
        "SELECT head_event_hash FROM atago.tenant_chain_heads \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
        &[&tenant_bytes],
    )?;
    Ok(row.map(|r| r.try_get(0)).transpose()?)
}

/// `(prev_event_hash, event_hash)` of a stored ledger event.
pub fn ledger_hashes(
    admin: &mut Client,
    inbox: &InboxRow,
) -> Result<Option<HashPair>, Box<dyn std::error::Error>> {
    let tenant: &[u8] = &inbox.tenant_id;
    let event: &[u8] = &inbox.event_id;
    let row = admin.query_opt(
        "SELECT prev_event_hash, event_hash FROM atago.append_only_ledger \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
           AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&tenant, &event],
    )?;
    match row {
        Some(r) => Ok(Some((r.try_get(0)?, r.try_get(1)?))),
        None => Ok(None),
    }
}

pub fn device_head(admin: &mut Client, t: u8) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let tenant = tenant_id(t);
    let device = id(KIND_DEVICE, t, 0, 0);
    let tenant_bytes: &[u8] = &tenant;
    let device_bytes: &[u8] = &device;
    Ok(admin
        .query_one(
            "SELECT device_head_hash FROM atago.tenant_devices \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND device_id = encode($2::bytea, 'hex')::uuid",
            &[&tenant_bytes, &device_bytes],
        )?
        .try_get(0)?)
}
