//! Integration tests for migration `0057_tenant_genesis_and_enrollment.sql` against real PG18.
//!
//! Requires `ATAGO_TEST_DATABASE_URL` pointing to a PG18 database where `db/bootstrap_roles.sql`
//! and `db/migrations/0001..0057*.sql` have been applied.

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

use atago_core::constants::{MLDSA65_PUBKEY_LEN, MLDSA65_RHO_LEN, UUID_LEN};
use atago_core::ids::DeviceId;
use atago_core::signer::SoftwareMldsa65DeviceSigner;
use postgres::{Client, NoTls};
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PRE_TENANT_TABLES: [&str; 6] = [
    "genesis_consumed_challenges",
    "genesis_idempotency",
    "genesis_rate_limits",
    "tenant_genesis_claims",
    "enrollment_code_routes",
    "enrollment_request_routes",
];

const TENANT_TABLES: [&str; 4] = [
    "tenant_billing_contacts",
    "tenant_profiles",
    "enrollment_join_codes",
    "enrollment_cert_requests",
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

fn uuid_str(b: [u8; 16]) -> String {
    let mut hex = String::with_capacity(32);
    for byte in b {
        hex.push_str(&format!("{byte:02x}"));
    }
    let mut out = String::with_capacity(36);
    for (i, ch) in hex.chars().enumerate() {
        if i == 8 || i == 12 || i == 16 || i == 20 {
            out.push('-');
        }
        out.push(ch);
    }
    out
}

fn make_uuid(tag: u8, kind: u8, n: u8) -> String {
    let mut b = [tag; 16];
    b[0] = kind;
    b[15] = n;
    uuid_str(b)
}

fn genuine_mldsa(seed_byte: u8) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let signer = SoftwareMldsa65DeviceSigner::new(
        DeviceId::from_bytes([seed_byte; UUID_LEN]),
        Zeroizing::new([seed_byte; 32]),
    )?;
    Ok(signer.public_key_bytes().to_vec())
}

fn degenerate_mldsa() -> Vec<u8> {
    let mut pubkey = vec![0u8; MLDSA65_PUBKEY_LEN];
    if let Some(rho) = pubkey.get_mut(..MLDSA65_RHO_LEN) {
        rho.fill(0xAA);
    }
    pubkey
}

fn assert_sqlstate<T>(res: Result<T, postgres::Error>, expected: &str) {
    let code = match res {
        Ok(_) => None,
        Err(err) => err.as_db_error().map(|e| e.code().code().to_owned()),
    };
    assert_eq!(code.as_deref(), Some(expected));
}

struct DirectCommitArgs<'a> {
    reg_id: &'a str,
    digest: &'a [u8],
    ch_id: &'a str,
    ip_hash: &'a [u8],
    tenant_id: &'a str,
    owner_key_id: &'a str,
    owner_actor_id: &'a str,
    device_id: &'a str,
    cert_id: &'a str,
    mldsa_pub: &'a [u8],
}

fn call_commit_direct(
    auth: &mut Client,
    args: &DirectCommitArgs<'_>,
) -> Result<(bool, String, Vec<u8>), postgres::Error> {
    let row = auth.query_one(
        "SELECT replayed, tenant_id::text, response_cbor FROM atago.genesis_commit_direct(\
         $1::text::uuid, $2, $3::text::uuid, now() + interval '5 minutes', $4, \
         $5::text::uuid, 'Warung Test', 'SEMBAKO_GROSIR', '+6281234567890', 'owner@test.id', \
         $6::text::uuid, $7, $8::text::uuid, $9::text::uuid, $10, $11, \
         $12::text::uuid, $13, $14, $15)",
        &[
            &args.reg_id,
            &args.digest,
            &args.ch_id,
            &args.ip_hash,
            &args.tenant_id,
            &args.owner_key_id,
            &vec![0x11u8; 32],
            &args.owner_actor_id,
            &args.device_id,
            &vec![0x22u8; 32],
            &args.mldsa_pub,
            &args.cert_id,
            &vec![0xA1u8; 16],
            &vec![0x33u8; 64],
            &vec![0xB1u8; 8],
        ],
    )?;
    Ok((row.get(0), row.get(1), row.get(2)))
}

#[test]
#[ignore = "requires live PostgreSQL 18 via temporary cluster (pending scripts/test_db_worker.sh allowlist)"]
fn force_rls_and_zero_grants_enforced() -> TestResult {
    let mut su = connect_superuser()?;
    for table in TENANT_TABLES {
        let row = su.query_one(
            "SELECT c.relrowsecurity, c.relforcerowsecurity \
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = 'atago' AND c.relname = $1",
            &[&table],
        )?;
        let rls: bool = row.get(0);
        let force: bool = row.get(1);
        assert!(rls && force, "table {table} must have ENABLE + FORCE RLS");
    }

    for role in ["atago_cashier_reader", "atago_api_user", "atago_auth_user"] {
        let mut client = connect_role(role)?;
        for table in PRE_TENANT_TABLES {
            let res = client.query(&format!("SELECT 1 FROM atago.{table} LIMIT 1"), &[]);
            assert_sqlstate(res, "42501");
        }
        for table in TENANT_TABLES {
            let res = client.query(&format!("SELECT 1 FROM atago.{table} LIMIT 1"), &[]);
            assert_sqlstate(res, "42501");
        }
    }

    // Internal helpers must not be executable by atago_auth_user.
    let mut auth = connect_role("atago_auth_user")?;
    let res = auth.query("SELECT atago.genesis_internal_cleanup(1)", &[]);
    assert_sqlstate(res, "42501");
    let res2 = auth.query(
        "SELECT atago.genesis_internal_check_rate_limit('genesis', $1, 5, 3600)",
        &[&vec![0x11u8; 32]],
    );
    assert_sqlstate(res2, "42501");
    Ok(())
}

#[test]
#[ignore = "requires live PostgreSQL 18 via temporary cluster (pending scripts/test_db_worker.sh allowlist)"]
fn genesis_direct_idempotency_replay_rate_limit_and_degenerate_mldsa() -> TestResult {
    let mut auth = connect_role("atago_auth_user")?;
    let mut su = connect_superuser()?;
    let mldsa = genuine_mldsa(0x21)?;
    let ip = vec![0x91u8; 32];
    let digest = vec![0xD1u8; 32];
    let reg = make_uuid(0x21, 1, 1);
    let ch = make_uuid(0x21, 2, 1);
    let tenant = make_uuid(0x21, 3, 1);

    let (replayed, tid, _) = call_commit_direct(
        &mut auth,
        &DirectCommitArgs {
            reg_id: &reg,
            digest: &digest,
            ch_id: &ch,
            ip_hash: &ip,
            tenant_id: &tenant,
            owner_key_id: &make_uuid(0x21, 4, 1),
            owner_actor_id: &make_uuid(0x21, 5, 1),
            device_id: &make_uuid(0x21, 6, 1),
            cert_id: &make_uuid(0x21, 7, 1),
            mldsa_pub: &mldsa,
        },
    )?;
    assert!(!replayed);
    assert_eq!(tid, tenant);

    // Verify billing contact has verified_at IS NULL and owner key is v1 ACTIVE.
    let verified: Option<String> = su
        .query_one(
            "SELECT verified_at::text FROM atago.tenant_billing_contacts WHERE tenant_id = $1::text::uuid",
            &[&tenant],
        )?
        .get(0);
    assert!(verified.is_none());
    let key_ver: i64 = su
        .query_one(
            "SELECT key_version FROM atago.tenant_owner_keys WHERE tenant_id = $1::text::uuid AND status = 'ACTIVE'",
            &[&tenant],
        )?
        .get(0);
    assert_eq!(key_ver, 1);

    // Idempotent replay with same digest returns replayed = true.
    let (replayed2, tid2, _) = call_commit_direct(
        &mut auth,
        &DirectCommitArgs {
            reg_id: &reg,
            digest: &digest,
            ch_id: &make_uuid(0x21, 2, 99),
            ip_hash: &ip,
            tenant_id: &tenant,
            owner_key_id: &make_uuid(0x21, 4, 99),
            owner_actor_id: &make_uuid(0x21, 5, 99),
            device_id: &make_uuid(0x21, 6, 99),
            cert_id: &make_uuid(0x21, 7, 99),
            mldsa_pub: &mldsa,
        },
    )?;
    assert!(replayed2);
    assert_eq!(tid2, tenant);

    // Replay with different digest -> 23505.
    let conflict = call_commit_direct(
        &mut auth,
        &DirectCommitArgs {
            reg_id: &reg,
            digest: &[0xD2u8; 32],
            ch_id: &make_uuid(0x21, 2, 98),
            ip_hash: &ip,
            tenant_id: &make_uuid(0x21, 3, 98),
            owner_key_id: &make_uuid(0x21, 4, 98),
            owner_actor_id: &make_uuid(0x21, 5, 98),
            device_id: &make_uuid(0x21, 6, 98),
            cert_id: &make_uuid(0x21, 7, 98),
            mldsa_pub: &mldsa,
        },
    );
    assert_sqlstate(conflict, "23505");

    // Reused challenge_id rejected.
    let reused_ch = call_commit_direct(
        &mut auth,
        &DirectCommitArgs {
            reg_id: &make_uuid(0x21, 1, 2),
            digest: &[0xD3u8; 32],
            ch_id: &ch,
            ip_hash: &ip,
            tenant_id: &make_uuid(0x21, 3, 2),
            owner_key_id: &make_uuid(0x21, 4, 2),
            owner_actor_id: &make_uuid(0x21, 5, 2),
            device_id: &make_uuid(0x21, 6, 2),
            cert_id: &make_uuid(0x21, 7, 2),
            mldsa_pub: &mldsa,
        },
    );
    assert!(reused_ch.is_err());

    // Degenerate ML-DSA-65 rejected with 23514.
    let degen = call_commit_direct(
        &mut auth,
        &DirectCommitArgs {
            reg_id: &make_uuid(0x21, 1, 3),
            digest: &[0xD4u8; 32],
            ch_id: &make_uuid(0x21, 2, 3),
            ip_hash: &ip,
            tenant_id: &make_uuid(0x21, 3, 3),
            owner_key_id: &make_uuid(0x21, 4, 3),
            owner_actor_id: &make_uuid(0x21, 5, 3),
            device_id: &make_uuid(0x21, 6, 3),
            cert_id: &make_uuid(0x21, 7, 3),
            mldsa_pub: &degenerate_mldsa(),
        },
    );
    assert_sqlstate(degen, "23514");

    // NULL ML-DSA-65 rejected with 23514.
    let null_mldsa: Option<Vec<u8>> = None;
    let null_res = auth.query_one(
        "SELECT replayed FROM atago.genesis_commit_direct(\
         $1::text::uuid, $2, $3::text::uuid, now() + interval '5 minutes', $4, \
         $5::text::uuid, 'Warung Null', 'SEMBAKO_GROSIR', '+6281234567890', NULL, \
         $6::text::uuid, $7, $8::text::uuid, $9::text::uuid, $10, $11::bytea, \
         $12::text::uuid, $13, $14, $15)",
        &[
            &make_uuid(0x21, 1, 4),
            &vec![0xD5u8; 32],
            &make_uuid(0x21, 2, 4),
            &ip,
            &make_uuid(0x21, 3, 4),
            &make_uuid(0x21, 4, 4),
            &vec![0x11u8; 32],
            &make_uuid(0x21, 5, 4),
            &make_uuid(0x21, 6, 4),
            &vec![0x22u8; 32],
            &null_mldsa,
            &make_uuid(0x21, 7, 4),
            &vec![0xA1u8; 16],
            &vec![0x33u8; 64],
            &vec![0xB1u8; 8],
        ],
    );
    assert_sqlstate(null_res, "23514");

    // Rate limit 5/hour on same IP bucket.
    for n in 10u8..14u8 {
        let _ = call_commit_direct(
            &mut auth,
            &DirectCommitArgs {
                reg_id: &make_uuid(0x21, 1, n),
                digest: &[0xE0u8; 32],
                ch_id: &make_uuid(0x21, 2, n),
                ip_hash: &ip,
                tenant_id: &make_uuid(0x21, 3, n),
                owner_key_id: &make_uuid(0x21, 4, n),
                owner_actor_id: &make_uuid(0x21, 5, n),
                device_id: &make_uuid(0x21, 6, n),
                cert_id: &make_uuid(0x21, 7, n),
                mldsa_pub: &mldsa,
            },
        )?;
    }
    let sixth = call_commit_direct(
        &mut auth,
        &DirectCommitArgs {
            reg_id: &make_uuid(0x21, 1, 15),
            digest: &[0xE0u8; 32],
            ch_id: &make_uuid(0x21, 2, 15),
            ip_hash: &ip,
            tenant_id: &make_uuid(0x21, 3, 15),
            owner_key_id: &make_uuid(0x21, 4, 15),
            owner_actor_id: &make_uuid(0x21, 5, 15),
            device_id: &make_uuid(0x21, 6, 15),
            cert_id: &make_uuid(0x21, 7, 15),
            mldsa_pub: &mldsa,
        },
    );
    assert_sqlstate(sixth, "P0001");
    Ok(())
}

#[test]
#[ignore = "requires live PostgreSQL 18 via temporary cluster (pending scripts/test_db_worker.sh allowlist)"]
fn pending_claim_exhaustion_and_commit() -> TestResult {
    let mut auth = connect_role("atago_auth_user")?;
    let mldsa = genuine_mldsa(0x31)?;
    let ip = vec![0x92u8; 32];
    let secret = vec![0x51u8; 32];
    let claim_fail = make_uuid(0x31, 1, 1);

    let _ = auth.query_one(
        "SELECT replayed FROM atago.genesis_create_pending(\
         $1::text::uuid, $2, $3::text::uuid, now() + interval '5 minutes', $4, \
         $5::text::uuid, '2345', $6, $7::text::uuid, 'Warung Pending', 'SEMBAKO_GROSIR', \
         '+6281234567891', NULL, $8)",
        &[
            &make_uuid(0x31, 2, 1),
            &vec![0x41u8; 32],
            &make_uuid(0x31, 3, 1),
            &ip,
            &claim_fail,
            &secret,
            &make_uuid(0x31, 4, 1),
            &vec![0xF1u8; 4],
        ],
    )?;

    for expected in 1i16..=5i16 {
        let row = auth.query_one(
            "SELECT failed_attempts, status FROM atago.genesis_record_claim_failure($1::text::uuid)",
            &[&claim_fail],
        )?;
        let attempts: i16 = row.get(0);
        let status: String = row.get(1);
        assert_eq!(attempts, expected);
        if expected == 5 {
            assert_eq!(status, "EXPIRED");
        } else {
            assert_eq!(status, "PENDING");
        }
    }

    // Create fresh claim and commit it.
    let claim_ok = make_uuid(0x31, 1, 2);
    let tenant_ok = make_uuid(0x31, 4, 2);
    let _ = auth.query_one(
        "SELECT replayed FROM atago.genesis_create_pending(\
         $1::text::uuid, $2, $3::text::uuid, now() + interval '5 minutes', $4, \
         $5::text::uuid, '6789', $6, $7::text::uuid, 'Warung Klaim', 'SEMBAKO_GROSIR', \
         '+6281234567892', NULL, $8)",
        &[
            &make_uuid(0x31, 2, 2),
            &vec![0x42u8; 32],
            &make_uuid(0x31, 3, 2),
            &ip,
            &claim_ok,
            &secret,
            &tenant_ok,
            &vec![0xF2u8; 4],
        ],
    )?;

    let found = auth.query_one(
        "SELECT claim_id::text FROM atago.genesis_lookup_claim('6789', $1)",
        &[&ip],
    )?;
    assert_eq!(found.get::<_, String>(0), claim_ok);

    let committed = auth.query_one(
        "SELECT tenant_id::text FROM atago.genesis_commit_claim(\
         $1::text::uuid, $2, $3, $4::text::uuid, $5, $6::text::uuid, $7::text::uuid, \
         $8, $9, $10::text::uuid, $11, $12)",
        &[
            &claim_ok,
            &secret,
            &ip,
            &make_uuid(0x31, 5, 2),
            &vec![0x12u8; 32],
            &make_uuid(0x31, 6, 2),
            &make_uuid(0x31, 7, 2),
            &vec![0x22u8; 32],
            &mldsa,
            &make_uuid(0x31, 8, 2),
            &vec![0xA2u8; 16],
            &vec![0x34u8; 64],
        ],
    )?;
    assert_eq!(committed.get::<_, String>(0), tenant_ok);
    Ok(())
}

#[test]
#[ignore = "requires live PostgreSQL 18 via temporary cluster (pending scripts/test_db_worker.sh allowlist)"]
fn quota_triggers_routes_cleanup_and_renewal_bypass_quota() -> TestResult {
    let mut su = connect_superuser()?;
    let mut auth = connect_role("atago_auth_user")?;
    let mldsa = genuine_mldsa(0x41)?;
    let ip = vec![0x93u8; 32];
    let tenant = make_uuid(0x41, 3, 1);
    let owner_actor = make_uuid(0x41, 5, 1);
    let owner_device = make_uuid(0x41, 6, 1);
    let owner_session = make_uuid(0x41, 9, 1);

    let _ = call_commit_direct(
        &mut auth,
        &DirectCommitArgs {
            reg_id: &make_uuid(0x41, 1, 1),
            digest: &[0x61u8; 32],
            ch_id: &make_uuid(0x41, 2, 1),
            ip_hash: &ip,
            tenant_id: &tenant,
            owner_key_id: &make_uuid(0x41, 4, 1),
            owner_actor_id: &owner_actor,
            device_id: &owner_device,
            cert_id: &make_uuid(0x41, 7, 1),
            mldsa_pub: &mldsa,
        },
    )?;

    su.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) \
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, 'OWNER', now() + interval '1 hour')",
        &[&owner_session, &tenant, &owner_device, &owner_actor],
    )?;

    auth.execute(
        "SELECT set_config('app.current_session_id', $1, false)",
        &[&owner_session],
    )?;

    // Join code revoke deletes enrollment_code_routes.
    let jc_rev = make_uuid(0x41, 10, 1);
    let _ = auth.query_one(
        "SELECT join_code_id FROM atago.enrollment_lane_b_create_join_code($1::text::uuid, $2::text::uuid, 'ABCD', $3)",
        &[&tenant, &jc_rev, &vec![0x71u8; 32]],
    )?;
    let _ = auth.query_one(
        "SELECT status FROM atago.enrollment_lane_b_revoke_join_code($1::text::uuid, $2::text::uuid)",
        &[&tenant, &jc_rev],
    )?;
    let cnt: i64 = su
        .query_one(
            "SELECT count(*) FROM atago.enrollment_code_routes WHERE lookup_code = 'ABCD'",
            &[],
        )?
        .get(0);
    assert_eq!(cnt, 0);

    // Claim lookup returns active owner_ed25519_pub; claim always stores role_name = 'CASHIER'.
    let jc_use = make_uuid(0x41, 10, 2);
    let req_init = make_uuid(0x41, 11, 1);
    let new_dev = make_uuid(0x41, 6, 2);
    let new_act = make_uuid(0x41, 5, 2);
    let _ = auth.query_one(
        "SELECT join_code_id FROM atago.enrollment_lane_b_create_join_code($1::text::uuid, $2::text::uuid, 'EFGH', $3)",
        &[&tenant, &jc_use, &vec![0x72u8; 32]],
    )?;
    let lookup_row = auth.query_one(
        "SELECT join_code_id::text, owner_ed25519_pub FROM atago.enrollment_lookup_join_code('EFGH', $1)",
        &[&ip],
    )?;
    assert_eq!(lookup_row.get::<_, String>(0), jc_use);
    assert_eq!(lookup_row.get::<_, Vec<u8>>(1), vec![0x11u8; 32]);

    let _ = auth.query_one(
        "SELECT request_id FROM atago.enrollment_commit_initial_claim(\
         $1::text::uuid, $2, $3::text::uuid, $4::text::uuid, $5, $6, $7::text::uuid, $8, 'Kasir 2')",
        &[
            &jc_use,
            &vec![0x72u8; 32],
            &req_init,
            &new_dev,
            &vec![0x23u8; 32],
            &mldsa,
            &new_act,
            &vec![0x24u8; 32],
        ],
    )?;
    let stored_role: String = su
        .query_one(
            "SELECT role_name FROM atago.enrollment_cert_requests WHERE request_id = $1::text::uuid",
            &[&req_init],
        )?
        .get(0);
    assert_eq!(stored_role, "CASHIER");
    let code_cnt: i64 = su
        .query_one(
            "SELECT count(*) FROM atago.enrollment_code_routes WHERE lookup_code = 'EFGH'",
            &[],
        )?
        .get(0);
    assert_eq!(code_cnt, 0);
    let req_cnt: i64 = su
        .query_one("SELECT count(*) FROM atago.enrollment_request_routes WHERE request_id = $1::text::uuid", &[&req_init])?
        .get(0);
    assert_eq!(req_cnt, 1);

    // Fill remaining device quota (1 owner + 1 approved + 3 via legacy 0021 route = 5 total).
    let _ = auth.query_one(
        "SELECT issued_cert_id FROM atago.enrollment_lane_b_approve_request($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5, 'CASHIER')",
        &[&tenant, &req_init, &make_uuid(0x41, 7, 2), &vec![0xA3u8; 16], &vec![0x35u8; 64]],
    )?;

    // RENEWAL approve rejects WEB_VIRTUAL_TERMINAL device with P0002 (tested while quota has room;
    // revoked afterwards so the remaining quota fill stays exact at 5/5).
    let web_dev = make_uuid(0x41, 6, 88);
    su.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, status, device_kind, lease_expires_at) \
         VALUES ($1::text::uuid, $2::text::uuid, $3, NULL, 'ACTIVE', 'WEB_VIRTUAL_TERMINAL', now() + interval '30 days')",
        &[&tenant, &web_dev, &vec![0x28u8; 32]],
    )?;
    let web_req = make_uuid(0x41, 11, 22);
    su.execute(
        "INSERT INTO atago.enrollment_cert_requests (\
         request_id, tenant_id, kind, device_id, device_ed25519_pub, device_mldsa65_pub, \
         actor_id, actor_ed25519_pub, display_name, role_name, status, expires_at) \
         VALUES ($1::text::uuid, $2::text::uuid, 'RENEWAL', $3::text::uuid, $4, $5, \
         $6::text::uuid, $7, 'Web', 'CASHIER', 'PENDING_OWNER_APPROVAL', now() + interval '7 days')",
        &[
            &web_req,
            &tenant,
            &web_dev,
            &vec![0x28u8; 32],
            &mldsa,
            &new_act,
            &vec![0x24u8; 32],
        ],
    )?;
    let web_err = auth.query_one(
        "SELECT status FROM atago.enrollment_lane_b_approve_request($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5, 'CASHIER')",
        &[&tenant, &web_req, &make_uuid(0x41, 7, 31), &vec![0xA4u8; 16], &vec![0x36u8; 64]],
    );
    assert_sqlstate(web_err, "P0002");
    su.execute(
        "UPDATE atago.tenant_devices SET status = 'REVOKED' WHERE tenant_id = $1::text::uuid AND device_id = $2::text::uuid",
        &[&tenant, &web_dev],
    )?;

    for n in 3u8..=5u8 {
        let _ = auth.query_one(
            "SELECT device_id FROM atago.lane_b_enroll_device($1::text::uuid, $2::text::uuid, $3, $4, now() + interval '30 days')",
            &[&tenant, &make_uuid(0x41, 6, n), &vec![0x25u8; 32], &mldsa],
        )?;
    }
    // 6th device via legacy 0021 route must be blocked by BEFORE INSERT trigger.
    let over_dev = auth.query_one(
        "SELECT device_id FROM atago.lane_b_enroll_device($1::text::uuid, $2::text::uuid, $3, $4, now() + interval '30 days')",
        &[&tenant, &make_uuid(0x41, 6, 6), &vec![0x26u8; 32], &mldsa],
    );
    assert_sqlstate(over_dev, "P0001");

    // RENEWAL rejects mismatched pubkey with P0002.
    let renew_bad_pub = auth.query_one(
        "SELECT request_id FROM atago.enrollment_create_renew_request(\
         $1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5, $6::text::uuid, $7, 'Kasir 2', 'CASHIER')",
        &[
            &make_uuid(0x41, 11, 20),
            &tenant,
            &new_dev,
            &vec![0x99u8; 32],
            &mldsa,
            &new_act,
            &vec![0x24u8; 32],
        ],
    );
    assert_sqlstate(renew_bad_pub, "P0002");

    // Past-TTL PENDING_OWNER_APPROVAL row is expired automatically so new RENEWAL does not hit 23505.
    let stale_req = make_uuid(0x41, 11, 21);
    su.execute(
        "INSERT INTO atago.enrollment_cert_requests (\
         request_id, tenant_id, kind, device_id, device_ed25519_pub, device_mldsa65_pub, \
         actor_id, actor_ed25519_pub, display_name, role_name, status, expires_at) \
         VALUES ($1::text::uuid, $2::text::uuid, 'RENEWAL', $3::text::uuid, $4, $5, \
         $6::text::uuid, $7, 'Kasir 2', 'CASHIER', 'PENDING_OWNER_APPROVAL', now() - interval '1 minute')",
        &[
            &stale_req,
            &tenant,
            &new_dev,
            &vec![0x23u8; 32],
            &mldsa,
            &new_act,
            &vec![0x24u8; 32],
        ],
    )?;

    // RENEWAL succeeds even while device quota is full (5/5).
    let req_renew = make_uuid(0x41, 11, 2);
    let _ = auth.query_one(
        "SELECT request_id FROM atago.enrollment_create_renew_request(\
         $1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5, $6::text::uuid, $7, 'Kasir 2', 'CASHIER')",
        &[
            &req_renew,
            &tenant,
            &new_dev,
            &vec![0x23u8; 32],
            &mldsa,
            &new_act,
            &vec![0x24u8; 32],
        ],
    )?;
    let stale_status: String = su
        .query_one(
            "SELECT status FROM atago.enrollment_cert_requests WHERE request_id = $1::text::uuid",
            &[&stale_req],
        )?
        .get(0);
    assert_eq!(stale_status, "EXPIRED");

    // RENEWAL approve rejects mismatched role_name with P0001.
    let role_mismatch = auth.query_one(
        "SELECT status FROM atago.enrollment_lane_b_approve_request($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5, 'OWNER')",
        &[&tenant, &req_renew, &make_uuid(0x41, 7, 30), &vec![0xA4u8; 16], &vec![0x36u8; 64]],
    );
    assert_sqlstate(role_mismatch, "P0001");

    let approved = auth.query_one(
        "SELECT status FROM atago.enrollment_lane_b_approve_request($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5, 'CASHIER')",
        &[&tenant, &req_renew, &make_uuid(0x41, 7, 3), &vec![0xA4u8; 16], &vec![0x36u8; 64]],
    )?;
    assert_eq!(approved.get::<_, String>(0), "APPROVED");

    // Duplicate INITIAL device_id rejected with 23505.
    let dup_req = make_uuid(0x41, 11, 3);
    su.execute(
        "INSERT INTO atago.enrollment_cert_requests (\
         request_id, tenant_id, kind, device_id, device_ed25519_pub, device_mldsa65_pub, \
         actor_id, actor_ed25519_pub, display_name, role_name, status, expires_at) \
         VALUES ($1::text::uuid, $2::text::uuid, 'INITIAL', $3::text::uuid, $4, $5, \
         $6::text::uuid, $7, 'Dup', 'CASHIER', 'PENDING_OWNER_APPROVAL', now() + interval '7 days')",
        &[
            &dup_req,
            &tenant,
            &new_dev,
            &vec![0x23u8; 32],
            &mldsa,
            &make_uuid(0x41, 5, 99),
            &vec![0x29u8; 32],
        ],
    )?;
    let dup_err = auth.query_one(
        "SELECT status FROM atago.enrollment_lane_b_approve_request($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5, 'CASHIER')",
        &[&tenant, &dup_req, &make_uuid(0x41, 7, 9), &vec![0xA5u8; 16], &vec![0x37u8; 64]],
    );
    assert_sqlstate(dup_err, "23505");

    // list_requests caps at 50 rows and orders PENDING_OWNER_APPROVAL first.
    for i in 0u8..55u8 {
        let mut req_b = [0xDDu8; 16];
        req_b[15] = i;
        su.execute(
            "INSERT INTO atago.enrollment_cert_requests (\
             request_id, tenant_id, kind, device_id, device_ed25519_pub, device_mldsa65_pub, \
             actor_id, actor_ed25519_pub, display_name, role_name, status, expires_at, created_at) \
             VALUES ($1::text::uuid, $2::text::uuid, 'INITIAL', $3::text::uuid, $4, $5, \
             $6::text::uuid, $7, 'Old', 'CASHIER', 'EXPIRED', now() - interval '1 day', now() + interval '1 hour')",
            &[
                &uuid_str(req_b),
                &tenant,
                &make_uuid(0x41, 6, 100u8.saturating_add(i)),
                &vec![0x23u8; 32],
                &mldsa,
                &make_uuid(0x41, 5, 100u8.saturating_add(i)),
                &vec![0x29u8; 32],
            ],
        )?;
    }
    let listed = auth.query(
        "SELECT status FROM atago.enrollment_lane_b_list_requests($1::text::uuid)",
        &[&tenant],
    )?;
    assert_eq!(listed.len(), 50);
    let first_status: String = listed.first().ok_or("missing first row")?.get(0);
    assert_eq!(first_status, "PENDING_OWNER_APPROVAL");

    // Bounded cleanup removes at most 256 expired rows per call.
    for i in 0u32..260u32 {
        let b = i.to_be_bytes();
        let mut u = [0xEEu8; 16];
        u[12..16].copy_from_slice(&b);
        su.execute(
            "INSERT INTO atago.genesis_consumed_challenges (challenge_id, expires_at) \
             VALUES ($1::text::uuid, now() - interval '1 minute')",
            &[&uuid_str(u)],
        )?;
    }
    let mut resolver = connect_role("atago_rls_resolver")?;
    resolver.execute("SELECT atago.genesis_internal_cleanup(256)", &[])?;
    let remaining: i64 = su
        .query_one(
            "SELECT count(*) FROM atago.genesis_consumed_challenges WHERE expires_at <= now()",
            &[],
        )?
        .get(0);
    assert_eq!(remaining, 4);
    Ok(())
}
