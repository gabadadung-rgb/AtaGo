#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::float_arithmetic,
    clippy::fallible_impl_from
)]

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, ED25519_SIG_LEN, KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER,
    KEY_NOT_BEFORE, KEY_SCHEMA, KEY_TENANT_ID, MLDSA65_PUBKEY_LEN, UUID_LEN,
};
use atago_core::signature::verify_ed25519;
use atago_server::api_error::ServerError;
use atago_server::http_transport::{
    build_jalur_a_router, ApiDbConnector, ServerAppState, CONTENT_ENCODING_ZSTD, HEADER_DEVICE_ID,
    HEADER_TENANT_ID, MEDIA_TYPE_CBOR, ROUTE_SYNC_ROSTER,
};
use atago_server::roster_signer::StoreRosterSigner;
use atago_server::session::{begin_api_tx, ApiSession, VerifiedApiTx};
use atago_server::store_roster::{issue_and_sign_store_roster, STORE_ROSTER_SIG_PREFIX};
use ed25519_dalek::{Signer, SigningKey};
use postgres::{Client, NoTls};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const T0_US: i64 = 1_790_000_000_000_000;
const DAY_US: i64 = 24 * 60 * 60 * 1_000_000;

struct TestRosterSigner(SigningKey);

impl StoreRosterSigner for TestRosterSigner {
    fn sign_roster(&self, preimage: &[u8]) -> Result<[u8; ED25519_SIG_LEN], ServerError> {
        Ok(self.0.sign(preimage).to_bytes())
    }
}

struct EnvPgApiConnector {
    db_url: String,
}

impl ApiDbConnector for EnvPgApiConnector {
    fn run_in_session<F, T>(&self, session: &ApiSession, op: F) -> Result<T, ServerError>
    where
        F: FnOnce(&mut VerifiedApiTx<'_>) -> Result<T, ServerError> + Send,
        T: Send,
    {
        let mut raw =
            Client::connect(&self.db_url, NoTls).map_err(|_| ServerError::DatabaseUnavailable)?;
        raw.batch_execute("SET ROLE atago_api_user")
            .map_err(|_| ServerError::DatabasePermissionDenied)?;
        let mut tx = begin_api_tx(&mut raw, session)?;
        let res = op(&mut tx)?;
        tx.commit()?;
        Ok(res)
    }
}

fn id(tag: u8, kind: u8, n: u8) -> [u8; UUID_LEN] {
    let mut b = [tag; UUID_LEN];
    b[0] = kind;
    b[15] = n;
    b
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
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

/// Session plus the tenant, device and actor ids seeded for one roster test.
type SeededSession = (ApiSession, [u8; UUID_LEN], [u8; UUID_LEN], [u8; UUID_LEN]);

fn seed_tenant_fixture(
    client: &mut Client,
    tag: u8,
    tier: &str,
) -> Result<SeededSession, Box<dyn std::error::Error>> {
    let tenant_id = id(tag, 0x01, 1);
    let dev_vault = id(tag, 0x02, 1);
    let dev_vt = id(tag, 0x02, 2);
    let actor_active = id(tag, 0x03, 1);
    let owner_key_id = id(tag, 0x04, 1);
    let cert_active = id(tag, 0x05, 1);
    let cert_revoked = id(tag, 0x05, 2);
    let sess_id = id(tag, 0x06, 1);

    let dev1_pub = SigningKey::from_bytes(&[tag.wrapping_add(10); 32])
        .verifying_key()
        .to_bytes();
    let dev2_pub = SigningKey::from_bytes(&[tag.wrapping_add(11); 32])
        .verifying_key()
        .to_bytes();
    let mldsa_pub1 = vec![0x53u8; MLDSA65_PUBKEY_LEN];
    let mldsa_pub2 = vec![0x54u8; MLDSA65_PUBKEY_LEN];
    let actor_pub = SigningKey::from_bytes(&[tag.wrapping_add(12); 32])
        .verifying_key()
        .to_bytes();
    let owner_sk = SigningKey::from_bytes(&[tag.wrapping_add(13); 32]);
    let owner_pub = owner_sk.verifying_key().to_bytes();

    let cert_cbor = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&tenant_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(&actor_active)),
        (KEY_ACTIONS, CborValue::TextList(vec!["sale"])),
        (KEY_NOT_BEFORE, CborValue::Uint(u64::try_from(T0_US)?)),
        (
            KEY_NOT_AFTER,
            CborValue::Uint(u64::try_from(T0_US + 30 * DAY_US)?),
        ),
    ]))?;
    let mut cert_msg = Vec::from(b"ATAGO_CAP_CERT_V1:".as_slice());
    cert_msg.extend_from_slice(&cert_cbor);
    let owner_sig = owner_sk.sign(&cert_msg).to_bytes();

    let head1 = [0xA1u8; 32];
    client.execute(
        "INSERT INTO atago.tenants (tenant_id, name, vault_tier_policy) VALUES (encode($1::bytea,'hex')::uuid, $2, $3)",
        &[&tenant_id.as_slice(), &format!("Warung-{tag}"), &tier],
    )?;
    client.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, status, device_head_hash, device_kind, lease_expires_at)          VALUES (encode($1::bytea,'hex')::uuid, encode($2::bytea,'hex')::uuid, $3, $4, 'ACTIVE', $5, 'OFFLINE_VAULT', now() + interval '30 days')",
        &[&tenant_id.as_slice(), &dev_vault.as_slice(), &dev1_pub.as_slice(), &mldsa_pub1.as_slice(), &head1.as_slice()],
    )?;
    client.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, status, device_kind, lease_expires_at)          VALUES (encode($1::bytea,'hex')::uuid, encode($2::bytea,'hex')::uuid, $3, $4, 'STALE', 'WEB_VIRTUAL_TERMINAL', now() + interval '30 days')",
        &[&tenant_id.as_slice(), &dev_vt.as_slice(), &dev2_pub.as_slice(), &mldsa_pub2.as_slice()],
    )?;
    client.execute(
        "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) VALUES (encode($1::bytea,'hex')::uuid, encode($2::bytea,'hex')::uuid, $3, 'ACTIVE')",
        &[&tenant_id.as_slice(), &actor_active.as_slice(), &actor_pub.as_slice()],
    )?;
    client.execute(
        "SELECT atago.admin_register_initial_owner_key(encode($1::bytea,'hex')::uuid, encode($2::bytea,'hex')::uuid, $3)",
        &[&tenant_id.as_slice(), &owner_key_id.as_slice(), &owner_pub.as_slice()],
    )?;
    client.execute(
        "INSERT INTO atago.capability_certs (tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519)          VALUES (encode($1::bytea,'hex')::uuid, encode($2::bytea,'hex')::uuid, encode($3::bytea,'hex')::uuid, $4, $5)",
        &[&tenant_id.as_slice(), &cert_active.as_slice(), &actor_active.as_slice(), &cert_cbor.as_slice(), &owner_sig.as_slice()],
    )?;
    client.execute(
        "INSERT INTO atago.capability_certs (tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519)          VALUES (encode($1::bytea,'hex')::uuid, encode($2::bytea,'hex')::uuid, encode($3::bytea,'hex')::uuid, $4, $5)",
        &[&tenant_id.as_slice(), &cert_revoked.as_slice(), &actor_active.as_slice(), &cert_cbor.as_slice(), &owner_sig.as_slice()],
    )?;
    client.execute(
        "INSERT INTO atago.capability_cert_revocations (tenant_id, cert_id, revoked_by_actor_id)          VALUES (encode($1::bytea,'hex')::uuid, encode($2::bytea,'hex')::uuid, encode($3::bytea,'hex')::uuid)",
        &[&tenant_id.as_slice(), &cert_revoked.as_slice(), &actor_active.as_slice()],
    )?;
    client.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at)          VALUES (encode($1::bytea,'hex')::uuid, encode($2::bytea,'hex')::uuid, encode($3::bytea,'hex')::uuid, encode($4::bytea,'hex')::uuid, 'API', now() + interval '1 day')",
        &[&sess_id.as_slice(), &tenant_id.as_slice(), &dev_vault.as_slice(), &actor_active.as_slice()],
    )?;
    Ok((
        ApiSession {
            session_id: sess_id,
            tenant_id,
            device_id: dev_vault,
        },
        dev_vt,
        cert_active,
        cert_revoked,
    ))
}

fn find_field<'a>(entries: &'a [(&'a str, CborValue<'a>)], key: &str) -> Option<&'a CborValue<'a>> {
    entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
}

#[test]
#[ignore = "Memerlukan klaster PostgreSQL 18+ sementara lewat scripts/test_db_worker.sh"]
fn db_issue_store_roster_monotonic_complete_and_concurrent() -> TestResult {
    let mut su = connect_superuser()?;
    let (session_a, _, _, cert_revoked) = seed_tenant_fixture(&mut su, 0xD1, "HIGH_VALUE")?;
    let signer = TestRosterSigner(SigningKey::from_bytes(&[0x7Eu8; 32]));
    let roster_pub = signer.0.verifying_key().to_bytes();

    let mut api = connect_role("atago_api_user")?;
    for expected_seq in 1u64..=3 {
        let mut tx = begin_api_tx(&mut api, &session_a)?;
        let cbor_bytes = issue_and_sign_store_roster(&mut tx, &signer)?;
        tx.commit()?;

        let CborValue::Map(entries) = decode_deterministic(&cbor_bytes)? else {
            return Err("root bukan Map".into());
        };
        assert_eq!(
            find_field(&entries, "roster_seq"),
            Some(&CborValue::Uint(expected_seq))
        );
        assert_eq!(
            find_field(&entries, "store_tier"),
            Some(&CborValue::Text("HIGH_VALUE"))
        );
        let Some(CborValue::MapList(devs)) = find_field(&entries, "devices") else {
            return Err("devices bukan MapList".into());
        };
        assert_eq!(devs.len(), 2);
        assert_eq!(
            find_field(&entries, "revoked_cert_ids"),
            Some(&CborValue::Bytes(&cert_revoked))
        );
        let Some(CborValue::Bytes(sig)) = find_field(&entries, "server_roster_sig") else {
            return Err("sig tidak ditemukan".into());
        };
        let unsigned: Vec<_> = entries
            .iter()
            .filter(|(k, _)| *k != "server_roster_sig")
            .cloned()
            .collect();
        let mut pre = Vec::from(STORE_ROSTER_SIG_PREFIX);
        pre.extend_from_slice(&encode(&CborValue::Map(unsigned))?);
        verify_ed25519(&roster_pub, &pre, &<[u8; 64]>::try_from(*sig)?)?;
    }

    // Concurrent calls across 4 threads must produce distinct strictly monotonic sequences 4,5,6,7
    let mut handles = Vec::with_capacity(4);
    for _ in 0..4 {
        let sess = session_a;
        handles.push(std::thread::spawn(move || -> Result<u64, String> {
            let mut client = connect_role("atago_api_user").map_err(|e| e.to_string())?;
            let local_signer = TestRosterSigner(SigningKey::from_bytes(&[0x7Eu8; 32]));
            let mut tx = begin_api_tx(&mut client, &sess).map_err(|e| e.to_string())?;
            let bytes =
                issue_and_sign_store_roster(&mut tx, &local_signer).map_err(|e| e.to_string())?;
            tx.commit().map_err(|e| e.to_string())?;
            let CborValue::Map(entries) =
                decode_deterministic(&bytes).map_err(|e| e.to_string())?
            else {
                return Err("not map".to_owned());
            };
            match find_field(&entries, "roster_seq") {
                Some(CborValue::Uint(v)) => Ok(*v),
                _ => Err("missing seq".to_owned()),
            }
        }));
    }
    let mut seqs = BTreeSet::new();
    for h in handles {
        let seq = h.join().map_err(|_| "thread join gagal")??;
        seqs.insert(seq);
    }
    assert_eq!(seqs, BTreeSet::from([4, 5, 6, 7]));
    Ok(())
}

#[test]
#[ignore = "Memerlukan klaster PostgreSQL 18+ sementara lewat scripts/test_db_worker.sh"]
fn db_issue_store_roster_rls_role_and_null_mldsa_fail_closed() -> TestResult {
    let mut su = connect_superuser()?;
    let (sess_a, _, _, _) = seed_tenant_fixture(&mut su, 0xD2, "STANDARD")?;
    let (sess_b, _, _, _) = seed_tenant_fixture(&mut su, 0xD3, "STANDARD")?;

    let mut api = connect_role("atago_api_user")?;
    // Direct table SELECTs must be denied
    assert!(api
        .query("SELECT * FROM atago.tenant_roster_sequences", &[])
        .is_err());
    assert!(api
        .query("SELECT * FROM atago.tenant_owner_keys", &[])
        .is_err());
    assert!(api
        .query("SELECT * FROM atago.tenant_devices", &[])
        .is_err());

    // Calling RPC for Tenant B using Tenant A session must fail closed
    {
        let mut raw_tx = api.transaction()?;
        raw_tx.execute(
            "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
            &[&sess_a.session_id.as_slice()],
        )?;
        let probe = raw_tx.query(
            "SELECT atago.issue_store_roster_snapshot(encode($1::bytea,'hex')::uuid, encode($2::bytea,'hex')::uuid)",
            &[&sess_b.tenant_id.as_slice(), &sess_a.device_id.as_slice()],
        );
        let probe_err = probe
            .err()
            .ok_or("akses lintas-tenant seharusnya ditolak")?;
        assert_eq!(
            probe_err.code(),
            Some(&postgres::error::SqlState::RAISE_EXCEPTION)
        );
    }

    // Tenant A roster must only contain Tenant A devices/certs
    let signer = TestRosterSigner(SigningKey::from_bytes(&[0x7Fu8; 32]));
    let bytes = {
        let mut tx = begin_api_tx(&mut api, &sess_a)?;
        let out = issue_and_sign_store_roster(&mut tx, &signer)?;
        tx.commit()?;
        out
    };
    let CborValue::Map(entries) = decode_deterministic(&bytes)? else {
        return Err("root bukan Map".into());
    };
    assert_eq!(
        find_field(&entries, "tenant_id"),
        Some(&CborValue::Bytes(&sess_a.tenant_id))
    );
    let Some(CborValue::MapList(devs)) = find_field(&entries, "devices") else {
        return Err("devices hilang".into());
    };
    assert_eq!(devs.len(), 2);

    // NULL mldsa65_pub on any tenant device must fail closed
    let dev_null = id(0xD2, 0x02, 9);
    su.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, status, lease_expires_at)          VALUES (encode($1::bytea,'hex')::uuid, encode($2::bytea,'hex')::uuid, $3, NULL, 'ACTIVE', now() + interval '30 days')",
        &[&sess_a.tenant_id.as_slice(), &dev_null.as_slice(), &[0x66u8; 32].as_slice()],
    )?;
    let mut tx_null = begin_api_tx(&mut api, &sess_a)?;
    assert!(issue_and_sign_store_roster(&mut tx_null, &signer).is_err());
    Ok(())
}

#[tokio::test]
#[ignore = "Memerlukan klaster PostgreSQL 18+ sementara lewat scripts/test_db_worker.sh"]
async fn db_http_sync_roster_endpoint_returns_signed_cbor() -> TestResult {
    let seeded = tokio::task::spawn_blocking(|| -> Result<ApiSession, String> {
        let mut su = connect_superuser().map_err(|e| e.to_string())?;
        let (session, _, _, _) =
            seed_tenant_fixture(&mut su, 0xD4, "STANDARD").map_err(|e| e.to_string())?;
        Ok(session)
    })
    .await?;
    let session = seeded?;
    let db_url = std::env::var("ATAGO_TEST_DATABASE_URL")?;
    let signer = Arc::new(TestRosterSigner(SigningKey::from_bytes(&[0x81u8; 32])));
    let pub_key = signer.0.verifying_key().to_bytes();

    let state =
        ServerAppState::new(Arc::new(EnvPgApiConnector { db_url })).with_roster_signer(signer);
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let addr = listener.local_addr()?;
    let app = build_jalur_a_router(state);
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let req_cbor = encode(&CborValue::Map(vec![("schema", CborValue::Uint(1))]))?;
    let body = zstd::bulk::compress(&req_cbor, 3)?;
    let lines = [
        format!("POST {ROUTE_SYNC_ROSTER} HTTP/1.1"),
        format!("Host: {addr}"),
        format!("Authorization: Bearer {}", hex_lower(&session.session_id)),
        format!("{HEADER_TENANT_ID}: {}", hex_lower(&session.tenant_id)),
        format!("{HEADER_DEVICE_ID}: {}", hex_lower(&session.device_id)),
        format!("Content-Type: {MEDIA_TYPE_CBOR}"),
        format!("Content-Encoding: {CONTENT_ENCODING_ZSTD}"),
        format!("Content-Length: {}", body.len()),
        "Connection: close".to_owned(),
    ];
    let head = format!("{}\r\n\r\n", lines.join("\r\n"));
    let mut stream = TcpStream::connect(addr).await?;
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    srv.abort();

    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("header akhir tidak ada")?;
    let head_bytes = raw.get(..sep).ok_or("head slice")?;
    assert!(String::from_utf8_lossy(head_bytes).starts_with("HTTP/1.1 200"));
    let body_cbor = raw.get(sep + 4..).ok_or("body slice")?;

    let CborValue::Map(entries) = decode_deterministic(body_cbor)? else {
        return Err("body bukan map".into());
    };
    assert_eq!(
        find_field(&entries, "roster_seq"),
        Some(&CborValue::Uint(1))
    );
    let Some(CborValue::Bytes(sig)) = find_field(&entries, "server_roster_sig") else {
        return Err("sig hilang".into());
    };
    let unsigned: Vec<_> = entries
        .iter()
        .filter(|(k, _)| *k != "server_roster_sig")
        .cloned()
        .collect();
    let mut pre = Vec::from(STORE_ROSTER_SIG_PREFIX);
    pre.extend_from_slice(&encode(&CborValue::Map(unsigned))?);
    verify_ed25519(&pub_key, &pre, &<[u8; 64]>::try_from(*sig)?)?;
    Ok(())
}
