//! Integration tests for migration `0055_h5_party_pii_sidechannel.sql` against real PG18.
//!
//! Requires `ATAGO_TEST_DATABASE_URL` pointing to a PG18 database where `db/bootstrap_roles.sql`
//! and `db/migrations/0001..0055*.sql` have been applied. Fails hard if PG18 is unreachable.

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

use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use postgres::{Client, NoTls};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const T0_US: i64 = 1_795_000_000_000_000;
const DAY_US: i64 = 24 * 60 * 60 * 1_000_000;
const NIL_UUID: &str = "00000000-0000-0000-0000-000000000000";
const PII_NAME_SENTINEL: &[u8] = b"Warung Contoh";
const PII_PHONE_SENTINEL: &[u8] = b"0800-0000-0000";

const NEW_TABLES: [&str; 4] = [
    "tenant_party_pii",
    "pii_audit_log",
    "pii_sync_heads",
    "party_hold_guard",
];

fn db_url() -> Result<String, Box<dyn std::error::Error>> {
    Ok(std::env::var("ATAGO_TEST_DATABASE_URL")?)
}

fn connect_superuser() -> Result<Client, Box<dyn std::error::Error>> {
    Ok(Client::connect(&db_url()?, NoTls)?)
}

fn connect_role(role: &str) -> Result<Client, Box<dyn std::error::Error>> {
    let mut client = connect_superuser()?;
    client.batch_execute(&format!("SET ROLE {role}"))?;
    Ok(client)
}

fn make_uuid(tag: u8, kind: u8, n: u8) -> String {
    let mut b = [tag; 16];
    b[0] = kind;
    b[15] = n;
    uuid_str(b)
}

fn uuid_str(b: [u8; 16]) -> String {
    let h = bytes_to_hex(&b);
    let mut out = String::with_capacity(36);
    for (i, ch) in h.chars().enumerate() {
        if i == 8 || i == 12 || i == 16 || i == 20 {
            out.push('-');
        }
        out.push(ch);
    }
    out
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn hash32(fill: u8) -> Vec<u8> {
    vec![fill; 32]
}

fn make_envelope(marker: &[u8]) -> Vec<u8> {
    let mut out = vec![0xA1u8; 256];
    for (dst, src) in out.iter_mut().zip(marker.iter()) {
        *dst = *src;
    }
    out
}

struct SeededTenant {
    tenant_id: String,
    device_id: String,
    actor_id: String,
    cashier_actor_id: String,
    session_id: String,
    cashier_session_id: String,
    location_id: String,
    item_id: String,
}

fn seed_tenant(client: &mut Client, tag: u8) -> Result<SeededTenant, Box<dyn std::error::Error>> {
    let tenant_id = make_uuid(tag, 0x01, 1);
    let device_id = make_uuid(tag, 0x02, 1);
    let actor_id = make_uuid(tag, 0x03, 1);
    let cashier_actor_id = make_uuid(tag, 0x03, 2);
    let session_id = make_uuid(tag, 0x06, 1);
    let cashier_session_id = make_uuid(tag, 0x06, 2);
    let location_id = make_uuid(tag, 0x07, 1);
    let item_id = make_uuid(tag, 0x08, 1);
    let key_id = format!("h5-seal-{tag:02x}");

    let dev_pub = SigningKey::from_bytes(&[tag.wrapping_add(1); 32])
        .verifying_key()
        .to_bytes();
    let act_pub = SigningKey::from_bytes(&[tag.wrapping_add(2); 32])
        .verifying_key()
        .to_bytes();
    let seal_pub = SigningKey::from_bytes(&[tag.wrapping_add(3); 32])
        .verifying_key()
        .to_bytes();
    let cash_pub = SigningKey::from_bytes(&[tag.wrapping_add(4); 32])
        .verifying_key()
        .to_bytes();
    let mldsa_pub: Vec<u8> = (0u32..1952)
        .map(|i| {
            let v = i
                .wrapping_mul(37)
                .wrapping_add(u32::from(tag).wrapping_mul(13))
                .wrapping_add(5)
                % 251;
            u8::try_from(v).unwrap_or(1).saturating_add(1)
        })
        .collect();

    client.execute(
        "INSERT INTO atago.tenants (tenant_id, name, vault_tier_policy) \
         VALUES ($1::text::uuid, $2, 'STANDARD')",
        &[&tenant_id, &format!("H5 Tenant {tag}")],
    )?;
    client.execute(
        "INSERT INTO atago.tenant_devices \
         (tenant_id, device_id, device_kind, ed25519_pub, mldsa65_pub, status, lease_expires_at) \
         VALUES ($1::text::uuid, $2::text::uuid, 'OFFLINE_VAULT', $3, $4, 'ACTIVE', now() + interval '30 days')",
        &[&tenant_id, &device_id, &&dev_pub[..], &mldsa_pub],
    )?;
    client.execute(
        "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, role_name, status) \
         VALUES ($1::text::uuid, $2::text::uuid, $3, 'OWNER', 'ACTIVE')",
        &[&tenant_id, &actor_id, &&act_pub[..]],
    )?;
    client.execute(
        "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, role_name, status) \
         VALUES ($1::text::uuid, $2::text::uuid, $3, 'CASHIER', 'ACTIVE')",
        &[&tenant_id, &cashier_actor_id, &&cash_pub[..]],
    )?;
    client.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, 'OWNER', now() + interval '1 day')",
        &[&session_id, &tenant_id, &device_id, &actor_id],
    )?;
    client.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, 'CASHIER', now() + interval '1 day')",
        &[&cashier_session_id, &tenant_id, &device_id, &cashier_actor_id],
    )?;
    client.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub, is_active) \
         VALUES ($1, $2, true) ON CONFLICT (key_id) DO NOTHING",
        &[&key_id, &&seal_pub[..]],
    )?;

    Ok(SeededTenant {
        tenant_id,
        device_id,
        actor_id,
        cashier_actor_id,
        session_id,
        cashier_session_id,
        location_id,
        item_id,
    })
}

fn set_session(client: &mut Client, session_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    client.execute(
        "SELECT set_config('app.current_session_id', $1, false)",
        &[&session_id],
    )?;
    Ok(())
}

fn pg_err_code_and_text(err: &postgres::Error) -> (String, String, String, String) {
    if let Some(db) = err.as_db_error() {
        (
            db.code().code().to_owned(),
            db.message().to_owned(),
            db.detail().unwrap_or("").to_owned(),
            db.hint().unwrap_or("").to_owned(),
        )
    } else {
        (String::new(), err.to_string(), String::new(), String::new())
    }
}

fn wait_for_lock_waiter(
    observer: &mut Client,
    needle: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let row = observer.query_one(
            "SELECT count(*)::bigint FROM pg_stat_activity \
             WHERE wait_event_type = 'Lock' AND query LIKE $1",
            &[&format!("%{needle}%")],
        )?;
        let count: i64 = row.get(0);
        if count > 0 {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(20));
    }
    Err(format!("timed out waiting for lock waiter matching {needle}").into())
}

#[test]
#[ignore = "requires temporary PostgreSQL 18 via ATAGO_TEST_DATABASE_URL"]
fn rls_force_rls_and_negative_privileges() -> TestResult {
    let mut su = connect_superuser()?;
    for table in NEW_TABLES {
        let row = su.query_one(
            "SELECT c.relrowsecurity, c.relforcerowsecurity \
             FROM pg_class c \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = 'atago' AND c.relname = $1",
            &[&table],
        )?;
        let rls: bool = row.get(0);
        let force_rls: bool = row.get(1);
        assert!(rls, "{table} must have ENABLE ROW LEVEL SECURITY");
        assert!(force_rls, "{table} must have FORCE ROW LEVEL SECURITY");
    }

    // No index on envelope or tombstone columns.
    let pii_indexes: i64 = su
        .query_one(
            "SELECT count(*)::bigint FROM pg_indexes \
             WHERE schemaname = 'atago' \
               AND tablename = 'tenant_party_pii' \
               AND (indexdef ILIKE '%envelope%' OR indexdef ILIKE '%tombstone%')",
            &[],
        )?
        .get(0);
    assert_eq!(pii_indexes, 0);

    // PUBLIC and atago_cashier_reader have zero table & function privileges.
    for table in NEW_TABLES {
        let fq = format!("atago.{table}");
        for role in [
            "atago_cashier_reader",
            "atago_api_user",
            "atago_auth_user",
            "atago_projector",
        ] {
            for priv_name in ["SELECT", "INSERT", "UPDATE", "DELETE"] {
                let allowed: bool = su
                    .query_one(
                        "SELECT has_table_privilege($1, $2, $3)",
                        &[&role, &fq, &priv_name],
                    )?
                    .get(0);
                assert!(!allowed, "{role} must not have {priv_name} on {fq}");
            }
        }
    }

    let public_table_grants: i64 = su
        .query_one(
            "SELECT count(*)::bigint FROM information_schema.role_table_grants \
             WHERE table_schema = 'atago' \
               AND grantee = 'PUBLIC' \
               AND table_name = ANY($1)",
            &[&NEW_TABLES.as_slice()],
        )?
        .get(0);
    assert_eq!(public_table_grants, 0);

    // Function execute privilege matrix.
    let fn_upsert = "atago.pii_api_upsert(uuid,uuid,smallint,uuid,uuid,bigint,bytea,bytea)";
    let fn_pull = "atago.pii_api_pull(uuid,bigint,integer)";
    let fn_erase = "atago.pii_api_erase(uuid,uuid,uuid,uuid,bigint,bytea,bigint,bytea)";

    let checks = [
        ("atago_cashier_reader", fn_upsert, false),
        ("atago_cashier_reader", fn_pull, false),
        ("atago_cashier_reader", fn_erase, false),
        ("atago_api_user", fn_upsert, true),
        ("atago_api_user", fn_pull, true),
        ("atago_api_user", fn_erase, false),
        ("atago_auth_user", fn_upsert, false),
        ("atago_auth_user", fn_pull, false),
        ("atago_auth_user", fn_erase, true),
    ];
    for (role, func, expected) in checks {
        let got: bool = su
            .query_one(
                "SELECT has_function_privilege($1, $2, 'EXECUTE')",
                &[&role, &func],
            )?
            .get(0);
        assert_eq!(got, expected, "EXECUTE {func} for {role}");
    }

    // Cross-tenant isolation check via pii_api_pull and pii_api_upsert.
    let ta = seed_tenant(&mut su, 0xA1)?;
    let tb = seed_tenant(&mut su, 0xA2)?;
    let party_a = make_uuid(0xA1, 0x10, 1);

    let mut api = connect_role("atago_api_user")?;
    set_session(&mut api, &ta.cashier_session_id)?;
    let env_a = make_envelope(PII_NAME_SENTINEL);
    let h_a = hash32(0x11);
    let row = api.query_one(
        "SELECT outcome, sync_seq FROM atago.pii_api_upsert($1::text::uuid, $2::text::uuid, 1::smallint, $3::text::uuid, $4::text::uuid, $5, $6, $7)",
        &[&ta.tenant_id, &party_a, &ta.actor_id, &ta.device_id, &T0_US, &h_a, &env_a],
    )?;
    assert_eq!(row.get::<_, String>(0), "APPLIED");
    assert_eq!(row.get::<_, i64>(1), 1);

    set_session(&mut api, &tb.cashier_session_id)?;
    let rows_b = api.query(
        "SELECT party_ref FROM atago.pii_api_pull($1::text::uuid, 0, 10)",
        &[&tb.tenant_id],
    )?;
    assert!(rows_b.is_empty(), "tenant B must see 0 rows from tenant A");

    let cross_err = api
        .query_one(
            "SELECT party_ref FROM atago.pii_api_pull($1::text::uuid, 0, 10)",
            &[&ta.tenant_id],
        )
        .err()
        .ok_or("cross-tenant pull must fail")?;
    let (code, msg, _, _) = pg_err_code_and_text(&cross_err);
    assert_eq!(code, "42501");
    assert_eq!(msg, "PII_TENANT_MISMATCH");

    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL 18 via ATAGO_TEST_DATABASE_URL"]
fn audit_log_immutable_and_free_of_raw_pii() -> TestResult {
    let mut su = connect_superuser()?;
    let t = seed_tenant(&mut su, 0xB1)?;
    let party = make_uuid(0xB1, 0x10, 1);

    let mut api = connect_role("atago_api_user")?;
    set_session(&mut api, &t.cashier_session_id)?;
    let mut env = make_envelope(PII_NAME_SENTINEL);
    env.splice(
        32..32 + PII_PHONE_SENTINEL.len(),
        PII_PHONE_SENTINEL.iter().copied(),
    );
    let h = hash32(0x21);
    api.query_one(
        "SELECT outcome FROM atago.pii_api_upsert($1::text::uuid, $2::text::uuid, 1::smallint, $3::text::uuid, $4::text::uuid, $5, $6, $7)",
        &[&t.tenant_id, &party, &t.actor_id, &t.device_id, &T0_US, &h, &env],
    )?;

    // Audit log must be immutable (UPDATE / DELETE rejected by trigger).
    let upd_err = su
        .execute(
            "UPDATE atago.pii_audit_log SET op_kind = 'ERASE' WHERE tenant_id = $1::text::uuid",
            &[&t.tenant_id],
        )
        .err()
        .ok_or("UPDATE on pii_audit_log must fail")?;
    assert!(!pg_err_code_and_text(&upd_err).0.is_empty());

    let del_err = su
        .execute(
            "DELETE FROM atago.pii_audit_log WHERE tenant_id = $1::text::uuid",
            &[&t.tenant_id],
        )
        .err()
        .ok_or("DELETE on pii_audit_log must fail")?;
    assert!(!pg_err_code_and_text(&del_err).0.is_empty());

    // Zero raw PII tokens in pii_audit_log.
    let audit_dump: String = su
        .query_one(
            "SELECT COALESCE(string_agg(row_to_json(a)::text, ' '), '') \
             FROM atago.pii_audit_log a WHERE a.tenant_id = $1::text::uuid",
            &[&t.tenant_id],
        )?
        .get(0);
    let name_str = std::str::from_utf8(PII_NAME_SENTINEL)?;
    let phone_str = std::str::from_utf8(PII_PHONE_SENTINEL)?;
    assert!(!audit_dump.contains(name_str));
    assert!(!audit_dump.contains(phone_str));

    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL 18 via ATAGO_TEST_DATABASE_URL"]
fn upsert_merge_matrix_and_validation() -> TestResult {
    let mut su = connect_superuser()?;
    let t = seed_tenant(&mut su, 0xC1)?;
    let party = make_uuid(0xC1, 0x10, 1);
    let mut api = connect_role("atago_api_user")?;
    set_session(&mut api, &t.cashier_session_id)?;

    let env1 = make_envelope(b"v1");
    let h1 = hash32(0x10);
    let r = api.query_one(
        "SELECT outcome, sync_seq FROM atago.pii_api_upsert($1::text::uuid, $2::text::uuid, 1::smallint, $3::text::uuid, $4::text::uuid, $5, $6, $7)",
        &[&t.tenant_id, &party, &t.actor_id, &t.device_id, &T0_US, &h1, &env1],
    )?;
    assert_eq!(r.get::<_, String>(0), "APPLIED");
    assert_eq!(r.get::<_, i64>(1), 1);

    // Equal -> NOOP (seq unchanged).
    let r = api.query_one(
        "SELECT outcome, sync_seq FROM atago.pii_api_upsert($1::text::uuid, $2::text::uuid, 1::smallint, $3::text::uuid, $4::text::uuid, $5, $6, $7)",
        &[&t.tenant_id, &party, &t.actor_id, &t.device_id, &T0_US, &h1, &env1],
    )?;
    assert_eq!(r.get::<_, String>(0), "NOOP");
    assert_eq!(r.get::<_, i64>(1), 1);

    // Older -> STALE_VERSION.
    let older_ts = T0_US - 10;
    let r = api.query_one(
        "SELECT outcome, sync_seq FROM atago.pii_api_upsert($1::text::uuid, $2::text::uuid, 1::smallint, $3::text::uuid, $4::text::uuid, $5, $6, $7)",
        &[&t.tenant_id, &party, &t.actor_id, &t.device_id, &older_ts, &hash32(0xFF), &env1],
    )?;
    assert_eq!(r.get::<_, String>(0), "STALE_VERSION");
    assert_eq!(r.get::<_, i64>(1), 1);

    // Same ts, smaller hash -> STALE_VERSION.
    let r = api.query_one(
        "SELECT outcome, sync_seq FROM atago.pii_api_upsert($1::text::uuid, $2::text::uuid, 1::smallint, $3::text::uuid, $4::text::uuid, $5, $6, $7)",
        &[&t.tenant_id, &party, &t.actor_id, &t.device_id, &T0_US, &hash32(0x05), &env1],
    )?;
    assert_eq!(r.get::<_, String>(0), "STALE_VERSION");
    assert_eq!(r.get::<_, i64>(1), 1);

    // Same ts, larger hash -> APPLIED.
    let r = api.query_one(
        "SELECT outcome, sync_seq FROM atago.pii_api_upsert($1::text::uuid, $2::text::uuid, 1::smallint, $3::text::uuid, $4::text::uuid, $5, $6, $7)",
        &[&t.tenant_id, &party, &t.actor_id, &t.device_id, &T0_US, &hash32(0x20), &env1],
    )?;
    assert_eq!(r.get::<_, String>(0), "APPLIED");
    assert_eq!(r.get::<_, i64>(1), 2);

    // Newer ts -> APPLIED.
    let r = api.query_one(
        "SELECT outcome, sync_seq FROM atago.pii_api_upsert($1::text::uuid, $2::text::uuid, 1::smallint, $3::text::uuid, $4::text::uuid, $5, $6, $7)",
        &[&t.tenant_id, &party, &t.actor_id, &t.device_id, &(T0_US + DAY_US), &hash32(0x01), &env1],
    )?;
    assert_eq!(r.get::<_, String>(0), "APPLIED");
    assert_eq!(r.get::<_, i64>(1), 3);

    // Validation: nil UUID & oversized envelope rejected without leaking sentinel bytes.
    let sentinel = b"SECRET_SENTINEL_MARKER_H5_EPSILON";
    let mut big_env = vec![0x5Au8; 4097];
    for (dst, src) in big_env.iter_mut().zip(sentinel.iter()) {
        *dst = *src;
    }
    let sentinel_hex = bytes_to_hex(sentinel);
    let err_big = api
        .query_one(
            "SELECT outcome FROM atago.pii_api_upsert($1::text::uuid, $2::text::uuid, 1::smallint, $3::text::uuid, $4::text::uuid, $5, $6, $7)",
            &[&t.tenant_id, &party, &t.actor_id, &t.device_id, &T0_US, &hash32(0x99), &big_env],
        )
        .err()
        .ok_or("oversized envelope must fail")?;
    let (_, msg, detail, hint) = pg_err_code_and_text(&err_big);
    assert_eq!(msg, "PII_INVALID_ENVELOPE_SIZE");
    assert!(!detail.contains(&sentinel_hex));
    assert!(!hint.contains(&sentinel_hex));
    assert!(!msg.contains(&sentinel_hex));

    let err_nil = api
        .query_one(
            "SELECT outcome FROM atago.pii_api_upsert($1::text::uuid, $2::text::uuid, 1::smallint, $3::text::uuid, $4::text::uuid, $5, $6, $7)",
            &[&t.tenant_id, &NIL_UUID, &t.actor_id, &t.device_id, &T0_US, &hash32(0x98), &env1],
        )
        .err()
        .ok_or("nil party_ref must fail")?;
    assert_eq!(pg_err_code_and_text(&err_nil).1, "PII_INVALID_ID");

    // Erase party, then upsert even at i64::MAX must return PARTY_REF_ERASED.
    let mut auth = connect_role("atago_auth_user")?;
    set_session(&mut auth, &t.session_id)?;
    let tomb = vec![0xEEu8; 256];
    let er = auth.query_one(
        "SELECT outcome, sync_seq FROM atago.pii_api_erase($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, $6, $7, $8)",
        &[&t.tenant_id, &party, &t.actor_id, &t.device_id, &T0_US, &hash32(0xE1), &T0_US, &tomb],
    )?;
    assert_eq!(er.get::<_, String>(0), "APPLIED");
    assert_eq!(er.get::<_, i64>(1), 4);

    let r = api.query_one(
        "SELECT outcome, sync_seq FROM atago.pii_api_upsert($1::text::uuid, $2::text::uuid, 1::smallint, $3::text::uuid, $4::text::uuid, $5, $6, $7)",
        &[&t.tenant_id, &party, &t.actor_id, &t.device_id, &i64::MAX, &hash32(0xFF), &env1],
    )?;
    assert_eq!(r.get::<_, String>(0), "PARTY_REF_ERASED");
    assert_eq!(r.get::<_, i64>(1), 4);

    // Oversized tombstone rejected cleanly.
    let big_tomb = vec![0xCCu8; 8193];
    let err_tomb = auth
        .query_one(
            "SELECT outcome FROM atago.pii_api_erase($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, $6, $7, $8)",
            &[&t.tenant_id, &make_uuid(0xC1, 0x10, 9), &t.actor_id, &t.device_id, &T0_US, &hash32(0xE9), &T0_US, &big_tomb],
        )
        .err()
        .ok_or("oversized tombstone must fail")?;
    assert_eq!(
        pg_err_code_and_text(&err_tomb).1,
        "PII_INVALID_TOMBSTONE_SIZE"
    );

    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL 18 via ATAGO_TEST_DATABASE_URL"]
fn erase_legal_holds_sync_not_settled_and_absent_tombstone() -> TestResult {
    let mut su = connect_superuser()?;
    let t = seed_tenant(&mut su, 0xD1)?;
    let mut auth = connect_role("atago_auth_user")?;
    set_session(&mut auth, &t.session_id)?;
    let tomb = vec![0xDDu8; 128];

    // 1. AR open invoice hold.
    let p_ar = make_uuid(0xD1, 0x10, 1);
    let sale_id = make_uuid(0xD1, 0x20, 1);
    su.execute(
        "INSERT INTO atago.ar_open_invoices \
         (tenant_id, sale_event_id, customer_id, location_id, occurred_at_us, original_minor, remaining_minor, status, last_event_id) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, 1000, 500, 'PARTIAL', $2::text::uuid)",
        &[&t.tenant_id, &sale_id, &p_ar, &t.location_id, &T0_US],
    )?;
    let e = auth
        .query_one(
            "SELECT outcome FROM atago.pii_api_erase($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, $6, $7, $8)",
            &[&t.tenant_id, &p_ar, &t.actor_id, &t.device_id, &T0_US, &hash32(0x01), &T0_US, &tomb],
        )
        .err()
        .ok_or("active AR must block erase")?;
    assert_eq!(pg_err_code_and_text(&e).1, "PII_ERASE_BLOCKED_ACTIVE_AR");
    su.execute(
        "UPDATE atago.ar_open_invoices SET remaining_minor = 0, status = 'PAID' \
         WHERE tenant_id = $1::text::uuid AND sale_event_id = $2::text::uuid",
        &[&t.tenant_id, &sale_id],
    )?;
    let r = auth.query_one(
        "SELECT outcome FROM atago.pii_api_erase($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, $6, $7, $8)",
        &[&t.tenant_id, &p_ar, &t.actor_id, &t.device_id, &T0_US, &hash32(0x01), &T0_US, &tomb],
    )?;
    assert_eq!(r.get::<_, String>(0), "APPLIED");

    // 2. Customer advance balance hold.
    let p_adv = make_uuid(0xD1, 0x10, 2);
    su.execute(
        "INSERT INTO atago.customer_advance_balances \
         (tenant_id, customer_id, balance_minor, last_event_id) \
         VALUES ($1::text::uuid, $2::text::uuid, 2500, $3::text::uuid)",
        &[&t.tenant_id, &p_adv, &make_uuid(0xD1, 0x21, 1)],
    )?;
    let e = auth
        .query_one(
            "SELECT outcome FROM atago.pii_api_erase($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, $6, $7, $8)",
            &[&t.tenant_id, &p_adv, &t.actor_id, &t.device_id, &T0_US, &hash32(0x02), &T0_US, &tomb],
        )
        .err()
        .ok_or("advance balance must block erase")?;
    assert_eq!(
        pg_err_code_and_text(&e).1,
        "PII_ERASE_BLOCKED_ADVANCE_BALANCE"
    );
    su.execute(
        "UPDATE atago.customer_advance_balances SET balance_minor = 0 \
         WHERE tenant_id = $1::text::uuid AND customer_id = $2::text::uuid",
        &[&t.tenant_id, &p_adv],
    )?;
    assert_eq!(
        auth.query_one(
            "SELECT outcome FROM atago.pii_api_erase($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, $6, $7, $8)",
            &[&t.tenant_id, &p_adv, &t.actor_id, &t.device_id, &T0_US, &hash32(0x02), &T0_US, &tomb],
        )?
        .get::<_, String>(0),
        "APPLIED"
    );

    // 3. Container balance hold (loaned_qty, deposit_qty, deposit_minor).
    let p_cnt = make_uuid(0xD1, 0x10, 3);
    su.execute(
        "INSERT INTO atago.customer_container_balances \
         (tenant_id, customer_id, container_item_id, loaned_qty, deposit_qty, deposit_minor, last_event_id) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, 1, 0, 0, $4::text::uuid)",
        &[&t.tenant_id, &p_cnt, &t.item_id, &make_uuid(0xD1, 0x22, 1)],
    )?;
    for (loan, dep_q, dep_m) in [(1i32, 0i32, 0i64), (0, 1, 0), (0, 0, 500)] {
        su.execute(
            "UPDATE atago.customer_container_balances \
             SET loaned_qty = $3::int4::numeric, deposit_qty = $4::int4::numeric, deposit_minor = $5 \
             WHERE tenant_id = $1::text::uuid AND customer_id = $2::text::uuid",
            &[&t.tenant_id, &p_cnt, &loan, &dep_q, &dep_m],
        )?;
        let e = auth
            .query_one(
                "SELECT outcome FROM atago.pii_api_erase($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, $6, $7, $8)",
                &[&t.tenant_id, &p_cnt, &t.actor_id, &t.device_id, &T0_US, &hash32(0x03), &T0_US, &tomb],
            )
            .err()
            .ok_or("container balance must block erase")?;
        assert_eq!(
            pg_err_code_and_text(&e).1,
            "PII_ERASE_BLOCKED_ACTIVE_CONTAINER"
        );
    }
    su.execute(
        "UPDATE atago.customer_container_balances \
         SET loaned_qty = 0, deposit_qty = 0, deposit_minor = 0 \
         WHERE tenant_id = $1::text::uuid AND customer_id = $2::text::uuid",
        &[&t.tenant_id, &p_cnt],
    )?;
    assert_eq!(
        auth.query_one(
            "SELECT outcome FROM atago.pii_api_erase($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, $6, $7, $8)",
            &[&t.tenant_id, &p_cnt, &t.actor_id, &t.device_id, &T0_US, &hash32(0x03), &T0_US, &tomb],
        )?
        .get::<_, String>(0),
        "APPLIED"
    );

    // 4. price_books.customer_id is NOT a legal hold (N-02).
    let p_pb = make_uuid(0xD1, 0x10, 4);
    let pb_actor = vec![0x10u8; 16];
    let pb_event = vec![0x11u8; 16];
    su.execute(
        "INSERT INTO atago.price_books \
         (tenant_id, price_book_id, price_book_code, location_id, customer_id, is_active, win_occurred_at_us, win_actor_id, win_event_id) \
         VALUES ($1::text::uuid, $2::text::uuid, 'CONTRACT', $3::text::uuid, $4::text::uuid, true, $5, $6, $7)",
        &[&t.tenant_id, &make_uuid(0xD1, 0x23, 1), &t.location_id, &p_pb, &T0_US, &pb_actor, &pb_event],
    )?;
    assert_eq!(
        auth.query_one(
            "SELECT outcome FROM atago.pii_api_erase($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, $6, $7, $8)",
            &[&t.tenant_id, &p_pb, &t.actor_id, &t.device_id, &T0_US, &hash32(0x04), &T0_US, &tomb],
        )?
        .get::<_, String>(0),
        "APPLIED"
    );

    // 5. Absent erase plants tombstone; replay is idempotent NOOP.
    let p_abs = make_uuid(0xD1, 0x10, 5);
    let r1 = auth.query_one(
        "SELECT outcome, sync_seq FROM atago.pii_api_erase($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, $6, $7, $8)",
        &[&t.tenant_id, &p_abs, &t.actor_id, &t.device_id, &T0_US, &hash32(0x05), &T0_US, &tomb],
    )?;
    assert_eq!(r1.get::<_, String>(0), "APPLIED");
    let seq1: i64 = r1.get(1);
    let r2 = auth.query_one(
        "SELECT outcome, sync_seq FROM atago.pii_api_erase($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, $6, $7, $8)",
        &[&t.tenant_id, &p_abs, &t.actor_id, &t.device_id, &T0_US, &hash32(0x06), &(T0_US + 10), &vec![0xAAu8; 64]],
    )?;
    assert_eq!(r2.get::<_, String>(0), "NOOP");
    assert_eq!(r2.get::<_, i64>(1), seq1);

    // 6. SyncNotSettled: unprocessed sync_inbox.
    let inbox_ev = make_uuid(0xD1, 0x30, 1);
    su.execute(
        "INSERT INTO atago.sync_inbox \
         (tenant_id, event_id, device_id, device_prev_hash, occurred_at_us, payload, sig_ed25519, sig_mldsa65, sig_actor_ed25519) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5, $6, $7, $8, $7)",
        &[&t.tenant_id, &inbox_ev, &t.device_id, &hash32(0x00), &T0_US, &vec![0x01u8; 8], &vec![0x02u8; 64], &vec![0x03u8; 3309]],
    )?;
    let e = auth
        .query_one(
            "SELECT outcome FROM atago.pii_api_erase($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, $6, $7, $8)",
            &[&t.tenant_id, &make_uuid(0xD1, 0x10, 6), &t.actor_id, &t.device_id, &T0_US, &hash32(0x07), &T0_US, &tomb],
        )
        .err()
        .ok_or("unprocessed sync_inbox must block erase")?;
    assert_eq!(pg_err_code_and_text(&e).1, "SYNC_NOT_SETTLED");
    su.execute(
        "UPDATE atago.sync_inbox SET processed_at = now() WHERE tenant_id = $1::text::uuid AND event_id = $2::text::uuid",
        &[&t.tenant_id, &inbox_ev],
    )?;

    // 7. SyncNotSettled: lagging projection_offsets behind append_only_ledger.seq.
    let led_ev = make_uuid(0xD1, 0x31, 1);
    let entry_debit = make_uuid(0xD1, 0x32, 1);
    let entry_credit = make_uuid(0xD1, 0x32, 2);
    let mut tx_led = su.transaction()?;
    tx_led.execute(
        "INSERT INTO atago.append_only_ledger \
         (tenant_id, event_id, device_id, prev_event_hash, event_hash, occurred_at_us, payload, seal_key_id, seal_sig) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5, $6, $7, $8, $9)",
        &[
            &t.tenant_id,
            &led_ev,
            &t.device_id,
            &hash32(0x00),
            &hash32(0x02),
            &T0_US,
            &vec![0x01u8; 8],
            &format!("h5-seal-{:02x}", 0xD1u8),
            &vec![0x04u8; 64],
        ],
    )?;
    tx_led.execute(
        "INSERT INTO atago.ledger_entries \
         (tenant_id, event_id, entry_id, line_no, account_code, side, amount_minor) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, 0, 'CASH', 'DEBIT', 100)",
        &[&t.tenant_id, &led_ev, &entry_debit],
    )?;
    tx_led.execute(
        "INSERT INTO atago.ledger_entries \
         (tenant_id, event_id, entry_id, line_no, account_code, side, amount_minor) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, 1, 'REVENUE', 'CREDIT', 100)",
        &[&t.tenant_id, &led_ev, &entry_credit],
    )?;
    tx_led.commit()?;
    let e = auth
        .query_one(
            "SELECT outcome FROM atago.pii_api_erase($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, $6, $7, $8)",
            &[&t.tenant_id, &make_uuid(0xD1, 0x10, 6), &t.actor_id, &t.device_id, &T0_US, &hash32(0x07), &T0_US, &tomb],
        )
        .err()
        .ok_or("lagging projection_offsets must block erase")?;
    assert_eq!(pg_err_code_and_text(&e).1, "SYNC_NOT_SETTLED");

    let max_seq: i64 = su
        .query_one(
            "SELECT max(seq) FROM atago.append_only_ledger WHERE tenant_id = $1::text::uuid",
            &[&t.tenant_id],
        )?
        .get(0);
    su.execute(
        "INSERT INTO atago.projection_offsets (tenant_id, projector_name, last_ledger_seq) \
         VALUES ($1::text::uuid, 'pos_m1_catalog', $2)",
        &[&t.tenant_id, &max_seq],
    )?;
    assert_eq!(
        auth.query_one(
            "SELECT outcome FROM atago.pii_api_erase($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, $6, $7, $8)",
            &[&t.tenant_id, &make_uuid(0xD1, 0x10, 6), &t.actor_id, &t.device_id, &T0_US, &hash32(0x07), &T0_US, &tomb],
        )?
        .get::<_, String>(0),
        "APPLIED"
    );

    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL 18 via ATAGO_TEST_DATABASE_URL"]
fn concurrency_anti_write_skew_settlement_and_gapless_watermark() -> TestResult {
    let mut su = connect_superuser()?;
    let t = seed_tenant(&mut su, 0xE1)?;
    let tomb = vec![0xEEu8; 128];

    // (a) Erase locks party_hold_guard first -> AR insert waits -> after commit sets late_obligation_at_us.
    let p_a = make_uuid(0xE1, 0x10, 1);
    let sale_a = make_uuid(0xE1, 0x20, 1);
    let mut auth_a = connect_role("atago_auth_user")?;
    set_session(&mut auth_a, &t.session_id)?;
    let mut tx_erase = auth_a.transaction()?;
    tx_erase.query_one(
        "SELECT outcome FROM atago.pii_api_erase($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, $6, $7, $8)",
        &[&t.tenant_id, &p_a, &t.actor_id, &t.device_id, &T0_US, &hash32(0xA1), &T0_US, &tomb],
    )?;

    let (done_tx, done_rx) = mpsc::channel();
    let tid = t.tenant_id.clone();
    let lid = t.location_id.clone();
    let p_a_clone = p_a.clone();
    let handle_a = thread::spawn(move || -> Result<(), String> {
        let mut c = connect_superuser().map_err(|e| e.to_string())?;
        c.execute(
            "INSERT INTO atago.ar_open_invoices /* h5_ar_wait_a */ \
             (tenant_id, sale_event_id, customer_id, location_id, occurred_at_us, original_minor, remaining_minor, status, last_event_id) \
             VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, 1000, 1000, 'OPEN', $2::text::uuid)",
            &[&tid, &sale_a, &p_a_clone, &lid, &(T0_US + 50)],
        )
        .map_err(|e| e.to_string())?;
        let _ = done_tx.send(());
        Ok(())
    });

    wait_for_lock_waiter(&mut su, "h5_ar_wait_a", Duration::from_secs(5))?;
    assert!(
        done_rx.try_recv().is_err(),
        "AR insert must block until erase commits"
    );
    tx_erase.commit()?;
    handle_a.join().map_err(|_| "thread A panicked")??;

    let late_ts: Option<i64> = su
        .query_one(
            "SELECT late_obligation_at_us FROM atago.party_hold_guard WHERE tenant_id = $1::text::uuid AND party_ref = $2::text::uuid",
            &[&t.tenant_id, &p_a],
        )?
        .get(0);
    assert_eq!(late_ts, Some(T0_US + 50));

    // (b) AR insert locks party_hold_guard first -> erase waits -> after commit fails with PII_ERASE_BLOCKED_ACTIVE_AR.
    let p_b = make_uuid(0xE1, 0x10, 2);
    let sale_b = make_uuid(0xE1, 0x20, 2);
    let mut tx_ar = su.transaction()?;
    tx_ar.execute(
        "INSERT INTO atago.ar_open_invoices \
         (tenant_id, sale_event_id, customer_id, location_id, occurred_at_us, original_minor, remaining_minor, status, last_event_id) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, 2000, 2000, 'OPEN', $2::text::uuid)",
        &[&t.tenant_id, &sale_b, &p_b, &t.location_id, &T0_US],
    )?;

    let tid_b = t.tenant_id.clone();
    let sid_b = t.session_id.clone();
    let aid_b = t.actor_id.clone();
    let did_b = t.device_id.clone();
    let p_b_clone = p_b.clone();
    let tomb_b = tomb.clone();
    let handle_b = thread::spawn(move || -> Result<String, String> {
        let mut c = connect_role("atago_auth_user").map_err(|e| e.to_string())?;
        set_session(&mut c, &sid_b).map_err(|e| e.to_string())?;
        let res = c.query_one(
            "SELECT outcome FROM atago.pii_api_erase /* h5_erase_wait_b */ ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, $6, $7, $8)",
            &[&tid_b, &p_b_clone, &aid_b, &did_b, &T0_US, &hash32(0xB2), &T0_US, &tomb_b],
        );
        match res {
            Ok(_) => Err("erase should have been blocked".to_owned()),
            Err(e) => Ok(pg_err_code_and_text(&e).1),
        }
    });

    let mut obs = connect_superuser()?;
    wait_for_lock_waiter(&mut obs, "h5_erase_wait_b", Duration::from_secs(5))?;
    tx_ar.commit()?;
    let erase_msg = handle_b.join().map_err(|_| "thread B panicked")??;
    assert_eq!(erase_msg, "PII_ERASE_BLOCKED_ACTIVE_AR");

    // (c) Post-erase settlement (>0 -> 0) must NOT set late_obligation_at_us.
    let p_c = make_uuid(0xE1, 0x10, 3);
    let sale_c = make_uuid(0xE1, 0x20, 3);
    obs.execute(
        "INSERT INTO atago.ar_open_invoices \
         (tenant_id, sale_event_id, customer_id, location_id, occurred_at_us, original_minor, remaining_minor, status, last_event_id) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, 500, 500, 'OPEN', $2::text::uuid)",
        &[&t.tenant_id, &sale_c, &p_c, &t.location_id, &T0_US],
    )?;
    // Force erased state directly to simulate historical erase, then settle >0 -> 0.
    obs.execute(
        "INSERT INTO atago.tenant_party_pii (tenant_id, party_ref, party_kind, erased_at_us, tombstone, sync_seq) \
         VALUES ($1::text::uuid, $2::text::uuid, 1, $3, $4, 999)",
        &[&t.tenant_id, &p_c, &T0_US, &tomb],
    )?;
    obs.execute(
        "UPDATE atago.party_hold_guard SET late_obligation_at_us = NULL WHERE tenant_id = $1::text::uuid AND party_ref = $2::text::uuid",
        &[&t.tenant_id, &p_c],
    )?;
    obs.execute(
        "UPDATE atago.ar_open_invoices SET remaining_minor = 0, status = 'PAID' \
         WHERE tenant_id = $1::text::uuid AND sale_event_id = $2::text::uuid",
        &[&t.tenant_id, &sale_c],
    )?;
    let late_c: Option<i64> = obs
        .query_one(
            "SELECT late_obligation_at_us FROM atago.party_hold_guard WHERE tenant_id = $1::text::uuid AND party_ref = $2::text::uuid",
            &[&t.tenant_id, &p_c],
        )?
        .get(0);
    assert_eq!(late_c, None);

    // (d) Gapless watermark under concurrent upserts.
    let mut api1 = connect_role("atago_api_user")?;
    set_session(&mut api1, &t.cashier_session_id)?;
    let mut tx_u1 = api1.transaction()?;
    let env_u = make_envelope(b"gapless");
    let p_w1 = make_uuid(0xE1, 0x10, 4);
    let p_w2 = make_uuid(0xE1, 0x10, 5);
    let seq_u1: i64 = tx_u1
        .query_one(
            "SELECT sync_seq FROM atago.pii_api_upsert($1::text::uuid, $2::text::uuid, 1::smallint, $3::text::uuid, $4::text::uuid, $5, $6, $7)",
            &[&t.tenant_id, &p_w1, &t.actor_id, &t.device_id, &T0_US, &hash32(0xC1), &env_u],
        )?
        .get(0);

    let tid_w = t.tenant_id.clone();
    let sid_w = t.cashier_session_id.clone();
    let aid_w = t.actor_id.clone();
    let did_w = t.device_id.clone();
    let env_w = env_u.clone();
    let handle_w = thread::spawn(move || -> Result<i64, String> {
        let mut c = connect_role("atago_api_user").map_err(|e| e.to_string())?;
        set_session(&mut c, &sid_w).map_err(|e| e.to_string())?;
        let seq: i64 = c
            .query_one(
                "SELECT sync_seq FROM atago.pii_api_upsert /* h5_wm_wait */ ($1::text::uuid, $2::text::uuid, 1::smallint, $3::text::uuid, $4::text::uuid, $5, $6, $7)",
                &[&tid_w, &p_w2, &aid_w, &did_w, &T0_US, &hash32(0xC2), &env_w],
            )
            .map_err(|e| e.to_string())?
            .get(0);
        Ok(seq)
    });

    wait_for_lock_waiter(&mut obs, "h5_wm_wait", Duration::from_secs(5))?;
    tx_u1.commit()?;
    let seq_u2 = handle_w.join().map_err(|_| "thread W panicked")??;
    assert_eq!(seq_u2, seq_u1 + 1);

    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL 18 via ATAGO_TEST_DATABASE_URL"]
fn erase_session_guards_pull_bounds_and_other_late_triggers() -> TestResult {
    let mut su = connect_superuser()?;
    let ta = seed_tenant(&mut su, 0xF1)?;
    let tb = seed_tenant(&mut su, 0xF2)?;
    let tomb = vec![0xEEu8; 128];
    let party = make_uuid(0xF1, 0x10, 1);

    // 1. CASHIER session must be rejected by pii_api_erase (requires Lane B OWNER session).
    let mut auth = connect_role("atago_auth_user")?;
    set_session(&mut auth, &ta.cashier_session_id)?;
    let err_cashier = auth
        .query_one(
            "SELECT outcome FROM atago.pii_api_erase($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, $6, $7, $8)",
            &[&ta.tenant_id, &party, &ta.cashier_actor_id, &ta.device_id, &T0_US, &hash32(0x11), &T0_US, &tomb],
        )
        .err()
        .ok_or("CASHIER session must be rejected by pii_api_erase")?;
    let (code, msg, _, _) = pg_err_code_and_text(&err_cashier);
    assert_eq!(code, "42501");
    assert_eq!(msg, "PII_OWNER_SESSION_REQUIRED");

    // 2. Cross-tenant OWNER session must be rejected with PII_TENANT_MISMATCH.
    set_session(&mut auth, &tb.session_id)?;
    let err_cross = auth
        .query_one(
            "SELECT outcome FROM atago.pii_api_erase($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, $6, $7, $8)",
            &[&ta.tenant_id, &party, &ta.actor_id, &ta.device_id, &T0_US, &hash32(0x12), &T0_US, &tomb],
        )
        .err()
        .ok_or("cross-tenant OWNER erase must be rejected")?;
    let (code, msg, _, _) = pg_err_code_and_text(&err_cross);
    assert_eq!(code, "42501");
    assert_eq!(msg, "PII_TENANT_MISMATCH");

    // 3. Mismatched actor_id under valid OWNER session must be rejected.
    set_session(&mut auth, &ta.session_id)?;
    let err_actor = auth
        .query_one(
            "SELECT outcome FROM atago.pii_api_erase($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, $6, $7, $8)",
            &[&ta.tenant_id, &party, &ta.cashier_actor_id, &ta.device_id, &T0_US, &hash32(0x13), &T0_US, &tomb],
        )
        .err()
        .ok_or("mismatched actor_id erase must be rejected")?;
    let (code, msg, _, _) = pg_err_code_and_text(&err_actor);
    assert_eq!(code, "42501");
    assert_eq!(msg, "PII_OWNER_SESSION_REQUIRED");

    // 4. Cross-tenant pii_api_upsert & pii_api_pull parameter bounds.
    let mut api = connect_role("atago_api_user")?;
    set_session(&mut api, &tb.cashier_session_id)?;
    let err_up_cross = api
        .query_one(
            "SELECT outcome FROM atago.pii_api_upsert($1::text::uuid, $2::text::uuid, 1::smallint, $3::text::uuid, $4::text::uuid, $5, $6, $7)",
            &[&ta.tenant_id, &party, &ta.cashier_actor_id, &ta.device_id, &T0_US, &hash32(0x14), &make_envelope(b"x")],
        )
        .err()
        .ok_or("cross-tenant upsert must be rejected")?;
    assert_eq!(pg_err_code_and_text(&err_up_cross).1, "PII_TENANT_MISMATCH");

    set_session(&mut api, &ta.cashier_session_id)?;
    for (after_seq, lim, want_msg) in [
        (-1i64, 10i32, "PII_INVALID_AFTER_SEQ"),
        (0, 0, "PII_INVALID_LIMIT"),
        (0, 65, "PII_INVALID_LIMIT"),
    ] {
        let e = api
            .query(
                "SELECT party_ref FROM atago.pii_api_pull($1::text::uuid, $2, $3)",
                &[&ta.tenant_id, &after_seq, &lim],
            )
            .err()
            .ok_or("invalid pull bounds must fail")?;
        let (code, msg, _, _) = pg_err_code_and_text(&e);
        assert_eq!(code, "22023");
        assert_eq!(msg, want_msg);
    }

    // 5. Late advance balance & container loan triggers set late_obligation_at_us after erase.
    let p_adv_late = make_uuid(0xF1, 0x10, 2);
    let p_cnt_late = make_uuid(0xF1, 0x10, 3);
    for (p, h) in [(&p_adv_late, 0x21u8), (&p_cnt_late, 0x22u8)] {
        assert_eq!(
            auth.query_one(
                "SELECT outcome FROM atago.pii_api_erase($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, $6, $7, $8)",
                &[&ta.tenant_id, p, &ta.actor_id, &ta.device_id, &T0_US, &hash32(h), &T0_US, &tomb],
            )?
            .get::<_, String>(0),
            "APPLIED"
        );
    }
    su.execute(
        "INSERT INTO atago.customer_advance_balances          (tenant_id, customer_id, balance_minor, last_event_id)          VALUES ($1::text::uuid, $2::text::uuid, 500, $3::text::uuid)",
        &[&ta.tenant_id, &p_adv_late, &make_uuid(0xF1, 0x21, 1)],
    )?;
    su.execute(
        "INSERT INTO atago.customer_container_balances          (tenant_id, customer_id, container_item_id, loaned_qty, deposit_qty, deposit_minor, last_event_id)          VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, 2, 0, 0, $4::text::uuid)",
        &[&ta.tenant_id, &p_cnt_late, &ta.item_id, &make_uuid(0xF1, 0x22, 1)],
    )?;
    for p in [&p_adv_late, &p_cnt_late] {
        let late_ts: Option<i64> = su
            .query_one(
                "SELECT late_obligation_at_us FROM atago.party_hold_guard                  WHERE tenant_id = $1::text::uuid AND party_ref = $2::text::uuid",
                &[&ta.tenant_id, p],
            )?
            .get(0);
        assert!(late_ts.is_some(), "expected late_obligation_at_us for {p}");
    }

    Ok(())
}
