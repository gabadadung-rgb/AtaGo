//! End-to-end PostgreSQL 18+ integration tests for `atago-auditor`
//! (SAD v0.4.7 7.5, 8.3; ADR-0128, ADR-0129, ADR-0130).
//! Executed via `scripts/test_db_auditor.sh` against an isolated temporary PostgreSQL cluster.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::fallible_impl_from
)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use atago_auditor::db::{load_tenant_audit_snapshot, load_tenant_audit_snapshot_with_v2};
use atago_auditor::error::AuditorError;
use atago_auditor::session::AuditorSession;
use atago_auditor::verifier::{
    verify_audit_snapshot, verify_audit_snapshot_v2, verify_worm_anchors_against_report,
    AuditOptions,
};
use atago_auditor::webauthn_verify::base64url_encode_nopad;
use atago_auditor::worm_s3::{
    decode_worm_anchor_payload, encode_worm_anchor_payload, format_worm_object_key, ObjectLockMode,
    S3EndpointConfig, S3SigV4WormAnchorStore, S3UrlStyle, WormSecurityProfile,
    DEFAULT_WORM_RETAIN_DAYS, WORM_ANCHOR_PAYLOAD_LEN,
};
use atago_core::catalog_lww::{
    encode_catalog_item_upsert_payload, encode_catalog_price_update_payload, CatalogItemUpsertSpec,
    CatalogPriceUpdateSpec,
};
use atago_core::cbor::{encode, CborValue};
use atago_core::chain_hash::compute_event_hash;
use atago_core::constants::QUARANTINE_TTL_MICROS;
use atago_core::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, ED25519_SIG_LEN, GENESIS_DEVICE_HEAD, HASH_LEN,
    KEY_ACCOUNT_CODE, KEY_ACTOR_ID, KEY_AMOUNT_MINOR, KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID,
    KEY_REVERSAL_OF, MIN_SCHEMA_VERSION, MLDSA65_RND_LEN, MLDSA65_SEED_LEN, UUID_LEN,
};
use atago_core::decision::Decision;
use atago_core::device_head::next_device_head;
use atago_core::epoch_checkpoint::{
    compute_checkpoint_snapshot_hash, compute_checkpoint_snapshot_hash_v2,
    EpochCheckpointCatalogEntry, EpochCheckpointCostEntry, EpochCheckpointItem,
    EpochCheckpointJournalEvent, EpochCheckpointJournalRow, EpochCheckpointSale,
    EpochCheckpointSaleState, EpochSnapshotHeader,
};
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32, ItemId};
use atago_core::journal_rows::JournalSide;
use atago_core::payload::encode_validated_payload;
use atago_core::ports::EntropyPort;
use atago_core::pos_m1::{
    encode_sale_payload, encode_sale_reversal_payload, parse_sale_payload,
    parse_sale_reversal_payload, SaleItemLine, SaleJournalIds, SaleReversalSpec, SaleSpec,
    ACCOUNT_CASH, ACCOUNT_SALES,
};
use atago_core::preimage::{approve_preimage, chain_preimage, device_preimage};
use atago_core::seal::seal_preimage;
use atago_core::signer::{DeviceMldsaSignerPort, SoftwareMldsa65DeviceSigner};
use ed25519_dalek::{Signer, SigningKey};
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::sha::sha256;
use openssl::sign::Signer as OpenSslSigner;
use postgres::{Client, Config, NoTls};
use zeroize::Zeroizing;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const T1: [u8; UUID_LEN] = [
    0x01, 0x9a, 0x30, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];
const T2: [u8; UUID_LEN] = [
    0x01, 0x9a, 0x30, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
];

struct FixedEntropy([u8; MLDSA65_RND_LEN]);

impl EntropyPort for FixedEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        for (idx, dst) in out.iter_mut().enumerate() {
            let src_idx = idx % self.0.len();
            *dst = self.0.get(src_idx).copied().unwrap_or(0x4b);
        }
        Ok(())
    }
}

fn id_n(tag: u8, n: u8) -> [u8; UUID_LEN] {
    [
        0x01, 0x9a, 0x30, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, tag, n,
    ]
}

fn hex_bytes(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for byte in b {
        use std::fmt::Write as _;
        let _ = write!(s, "{byte:02x}");
    }
    s
}

fn uuid_dashed(b: &[u8; UUID_LEN]) -> String {
    let h = hex_bytes(b);
    format!(
        "{}-{}-{}-{}-{}",
        h.get(0..8).unwrap_or(""),
        h.get(8..12).unwrap_or(""),
        h.get(12..16).unwrap_or(""),
        h.get(16..20).unwrap_or(""),
        h.get(20..32).unwrap_or(""),
    )
}

fn db_url() -> TestResult<String> {
    std::env::var("ATAGO_TEST_DATABASE_URL").map_err(|_| {
        "ATAGO_TEST_DATABASE_URL tidak disetel; jalankan scripts/test_db_auditor.sh".into()
    })
}

fn parse_pg_conn_parts(url: &str) -> TestResult<(String, String, String)> {
    let mut host = None;
    let mut port = None;
    let mut dbname = None;
    for tok in url.split_whitespace() {
        if let Some(v) = tok.strip_prefix("host=") {
            host = Some(v.to_owned());
        } else if let Some(v) = tok.strip_prefix("port=") {
            port = Some(v.to_owned());
        } else if let Some(v) = tok.strip_prefix("dbname=") {
            dbname = Some(v.to_owned());
        }
    }
    Ok((
        host.ok_or("missing host= in ATAGO_TEST_DATABASE_URL")?,
        port.ok_or("missing port= in ATAGO_TEST_DATABASE_URL")?,
        dbname.ok_or("missing dbname= in ATAGO_TEST_DATABASE_URL")?,
    ))
}

fn connect_superuser() -> TestResult<Client> {
    Ok(db_url()?.parse::<Config>()?.connect(NoTls)?)
}

fn connect_as(role: &str) -> TestResult<Client> {
    let mut client = connect_superuser()?;
    client.batch_execute(&format!("SET ROLE {role};"))?;
    Ok(client)
}

fn build_es256_keypair(seed_byte: u8) -> TestResult<(PKey<Private>, Vec<u8>)> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let mut ctx = BigNumContext::new()?;
    let priv_bn = BigNum::from_slice(&[seed_byte; 32])?;
    let mut pub_point = EcPoint::new(&group)?;
    pub_point.mul_generator2(&group, &priv_bn, &mut ctx)?;
    let mut x_bn = BigNum::new()?;
    let mut y_bn = BigNum::new()?;
    pub_point.affine_coordinates(&group, &mut x_bn, &mut y_bn, &mut ctx)?;
    let x = x_bn.to_vec_padded(32)?;
    let y = y_bn.to_vec_padded(32)?;
    let ec_key = EcKey::from_private_components(&group, &priv_bn, &pub_point)?;
    let pkey = PKey::from_ec_key(ec_key)?;

    let mut cose = Vec::with_capacity(80);
    cose.push(0xa5);
    cose.extend_from_slice(&[0x01, 0x02]);
    cose.extend_from_slice(&[0x03, 0x26]);
    cose.extend_from_slice(&[0x20, 0x01]);
    cose.extend_from_slice(&[0x21, 0x58, 0x20]);
    cose.extend_from_slice(&x);
    cose.extend_from_slice(&[0x22, 0x58, 0x20]);
    cose.extend_from_slice(&y);
    Ok((pkey, cose))
}

fn build_eddsa_cose(pub_key: &[u8; 32]) -> Vec<u8> {
    let mut cose = Vec::with_capacity(42);
    cose.push(0xa4);
    cose.extend_from_slice(&[0x01, 0x01]);
    cose.extend_from_slice(&[0x03, 0x27]);
    cose.extend_from_slice(&[0x20, 0x06]);
    cose.extend_from_slice(&[0x21, 0x58, 0x20]);
    cose.extend_from_slice(pub_key);
    cose
}

enum WitnessSigner<'a> {
    Es256(&'a PKey<Private>),
    EdDsa(&'a SigningKey),
}

struct WitnessInsertSpec<'a> {
    tenant_id: [u8; UUID_LEN],
    witness_id: [u8; UUID_LEN],
    event_id: [u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
    actor_id: [u8; UUID_LEN],
    role: &'a str,
    credential_id: &'a [u8],
    rp_id: &'a str,
    origin: &'a str,
    challenge_id: [u8; UUID_LEN],
    challenge_bytes: [u8; HASH_LEN],
    sign_count: u32,
    signer: WitnessSigner<'a>,
}

fn insert_fido2_witness(su: &mut Client, spec: &WitnessInsertSpec<'_>) -> TestResult {
    let rp_hash = sha256(spec.rp_id.as_bytes());
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&rp_hash);
    auth_data.push(0x05); // UP + UV
    auth_data.extend_from_slice(&spec.sign_count.to_be_bytes());

    let ch_b64 = base64url_encode_nopad(&spec.challenge_bytes);
    let client_json = format!(
        r#"{{"type":"webauthn.get","challenge":"{ch_b64}","origin":"{}","crossOrigin":false}}"#,
        spec.origin
    )
    .into_bytes();

    let client_hash = sha256(&client_json);
    let mut signed = Vec::with_capacity(auth_data.len() + client_hash.len());
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(&client_hash);

    let signature = match spec.signer {
        WitnessSigner::Es256(pkey) => {
            let mut s = OpenSslSigner::new(MessageDigest::sha256(), pkey)?;
            s.sign_oneshot_to_vec(&signed)?
        }
        WitnessSigner::EdDsa(sk) => sk.sign(&signed).to_bytes().to_vec(),
    };

    let (tb, wb, eb, db, ab, cb) = (
        spec.tenant_id.as_slice(),
        spec.witness_id.as_slice(),
        spec.event_id.as_slice(),
        spec.device_id.as_slice(),
        spec.actor_id.as_slice(),
        spec.challenge_id.as_slice(),
    );
    let ch_bytes = spec.challenge_bytes.as_slice();
    let ad = auth_data.as_slice();
    let cd = client_json.as_slice();
    let sig = signature.as_slice();
    let sc_i64 = i64::from(spec.sign_count);

    su.execute(
        "INSERT INTO atago.webauthn_assertion_witnesses (
            tenant_id, witness_id, event_id, device_id, actor_id, witness_role,
            credential_id, rp_id, challenge_id, challenge_bytes, authenticator_data,
            client_data_json, signature, sign_count_after, user_verified
        ) VALUES (
            encode($1::bytea, 'hex')::uuid,
            encode($2::bytea, 'hex')::uuid,
            encode($3::bytea, 'hex')::uuid,
            encode($4::bytea, 'hex')::uuid,
            encode($5::bytea, 'hex')::uuid,
            $6, $7, $8,
            encode($9::bytea, 'hex')::uuid,
            $10, $11, $12, $13, $14, true
        )",
        &[
            &tb,
            &wb,
            &eb,
            &db,
            &ab,
            &spec.role,
            &spec.credential_id,
            &spec.rp_id,
            &cb,
            &ch_bytes,
            &ad,
            &cd,
            &sig,
            &sc_i64,
        ],
    )?;
    Ok(())
}

struct InboxAndApplySpec<'a> {
    tenant_id: [u8; UUID_LEN],
    admit_session_id: [u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
    device_ed: &'a SigningKey,
    device_mldsa: &'a SoftwareMldsa65DeviceSigner,
    device_prev_hash: [u8; HASH_LEN],
    actor_id: [u8; UUID_LEN],
    actor_ed: &'a SigningKey,
    approver: Option<([u8; UUID_LEN], &'a SigningKey)>,
    event_id: [u8; UUID_LEN],
    occurred_at_us: i64,
    event_type: &'a str,
    reversal_of: Option<[u8; UUID_LEN]>,
    entries: &'a [([u8; UUID_LEN], &'a str, &'a str, u64)],
    decision: Decision,
    prev_ledger_hash: [u8; HASH_LEN],
    seal_key_id: &'a str,
    seal_key: &'a SigningKey,
    journal_policy: &'a str,
}

fn entries_to_json_text(entries: &[([u8; UUID_LEN], &str, &str, u64)]) -> String {
    let mut parts = Vec::with_capacity(entries.len());
    for (eid, acct, side, amt) in entries {
        parts.push(format!(
            r#"{{"entry_id":"{}","account_code":"{acct}","side":"{side}","amount_minor":{amt}}}"#,
            uuid_dashed(eid)
        ));
    }
    format!("[{}]", parts.join(","))
}

fn insert_and_apply(
    su: &mut Client,
    spec: &InboxAndApplySpec<'_>,
) -> TestResult<([u8; HASH_LEN], [u8; HASH_LEN])> {
    let mut map_items = vec![(KEY_ACTOR_ID, CborValue::Bytes(&spec.actor_id))];
    if !spec.entries.is_empty() {
        let mut cbor_list = Vec::with_capacity(spec.entries.len());
        for (eid, acct, side, amt) in spec.entries {
            cbor_list.push(vec![
                (KEY_ENTRY_ID, CborValue::Bytes(eid.as_slice())),
                (KEY_ACCOUNT_CODE, CborValue::Text(acct)),
                (KEY_DIRECTION, CborValue::Text(side)),
                (KEY_AMOUNT_MINOR, CborValue::Uint(*amt)),
            ]);
        }
        map_items.push((KEY_ENTRIES, CborValue::MapList(cbor_list)));
    }
    if let Some(ref parent) = spec.reversal_of {
        map_items.push((KEY_REVERSAL_OF, CborValue::Bytes(parent.as_slice())));
    }

    let body_cbor = encode(&CborValue::Map(map_items))?;
    let payload = encode_validated_payload(
        MIN_SCHEMA_VERSION,
        spec.event_type,
        &body_cbor,
        &ActorId::from_bytes(spec.actor_id),
    )?;
    let dev_pre = device_preimage(
        &DeviceId::from_bytes(spec.device_id),
        &EventId::from_bytes(spec.event_id),
        &Hash32::from_bytes(spec.device_prev_hash),
        spec.occurred_at_us,
        &payload,
    );
    let mut entropy = FixedEntropy([0x51; MLDSA65_RND_LEN]);
    let sig_mldsa = spec
        .device_mldsa
        .sign_device_preimage_mldsa65(&dev_pre, &mut entropy)?;
    let sig_ed25519 = spec.device_ed.sign(&dev_pre).to_bytes();
    let sig_actor = spec.actor_ed.sign(&dev_pre).to_bytes();
    let (appr_id_opt, appr_sig_opt) = match spec.approver {
        Some((aid, akey)) => {
            let ap = approve_preimage(&dev_pre);
            (Some(aid), Some(akey.sign(&ap).to_bytes()))
        }
        None => (None, None),
    };
    let next_dev_head = *next_device_head(&dev_pre)?.as_bytes();

    // Insert into sync_inbox as superuser/API writer
    let (tb, eb, db, dpb) = (
        spec.tenant_id.as_slice(),
        spec.event_id.as_slice(),
        spec.device_id.as_slice(),
        spec.device_prev_hash.as_slice(),
    );
    let pl = payload.as_slice();
    let s_ed = sig_ed25519.as_slice();
    let s_ml = sig_mldsa.as_slice();
    let s_act = sig_actor.as_slice();
    let appr_id_slice = appr_id_opt.as_ref().map(|v| v.as_slice());
    let appr_sig_slice = appr_sig_opt.as_ref().map(|v| v.as_slice());

    su.execute(
        "INSERT INTO atago.sync_inbox (
            tenant_id, event_id, device_id, device_prev_hash, occurred_at_us,
            payload, sig_ed25519, sig_mldsa65, sig_actor_ed25519,
            approver_actor_id, sig_approver_ed25519, received_at
        ) VALUES (
            encode($1::bytea, 'hex')::uuid,
            encode($2::bytea, 'hex')::uuid,
            encode($3::bytea, 'hex')::uuid,
            $4, $5, $6, $7, $8, $9,
            encode($10::bytea, 'hex')::uuid, $11,
            timestamptz 'epoch' + $5::bigint * interval '1 microsecond'
        )",
        &[
            &tb,
            &eb,
            &db,
            &dpb,
            &spec.occurred_at_us,
            &pl,
            &s_ed,
            &s_ml,
            &s_act,
            &appr_id_slice,
            &appr_sig_slice,
        ],
    )?;

    let (dec_str, p_prev_ev, p_ev_hash) = match spec.decision {
        Decision::AdmitLedger => {
            let pre = chain_preimage(
                &Hash32::from_bytes(spec.prev_ledger_hash),
                &Hash32::from_bytes(spec.device_prev_hash),
                &EventId::from_bytes(spec.event_id),
                &payload,
                spec.occurred_at_us,
            );
            let ev_hash = *compute_event_hash(&pre).as_bytes();
            ("ADMIT_LEDGER", spec.prev_ledger_hash, ev_hash)
        }
        Decision::PendingCausal => ("PENDING_CAUSAL", [0u8; HASH_LEN], [0u8; HASH_LEN]),
        Decision::Quarantine | Decision::Reject(_) => {
            return Err("unsupported test decision".into());
        }
    };

    let seal_bytes = seal_preimage(
        spec.decision,
        &spec.tenant_id,
        &DeviceId::from_bytes(spec.device_id),
        &EventId::from_bytes(spec.event_id),
        &Hash32::from_bytes(p_prev_ev),
        &Hash32::from_bytes(p_ev_hash),
    )
    .ok_or("seal_preimage failed")?;
    let seal_sig: [u8; ED25519_SIG_LEN] = spec.seal_key.sign(&seal_bytes).to_bytes();
    let entries_json = entries_to_json_text(spec.entries);

    // Call real apply_admitted() under atago_admit role with active session RLS
    let mut tx = su.transaction()?;
    tx.batch_execute("SET LOCAL ROLE atago_admit")?;
    let sid_slice = spec.admit_session_id.as_slice();
    let _: String = tx
        .query_one(
            "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
            &[&sid_slice],
        )?
        .try_get(0)?;

    let rev_slice = spec.reversal_of.as_ref().map(|r| r.as_slice());
    let peh_slice = p_prev_ev.as_slice();
    let eh_slice = p_ev_hash.as_slice();
    let ndh_slice = next_dev_head.as_slice();
    let ssig_slice = seal_sig.as_slice();
    let qr_none: Option<&str> = None;

    let outcome: String = tx
        .query_one(
            "SELECT atago.apply_admitted(
                encode($1::bytea, 'hex')::uuid,
                encode($2::bytea, 'hex')::uuid,
                encode($3::bytea, 'hex')::uuid,
                $4, $5, $6, $7, $8, $9,
                encode($10::bytea, 'hex')::uuid,
                $11, $12::text::jsonb, $13, $14, $15
            )",
            &[
                &tb,
                &db,
                &eb,
                &dec_str,
                &peh_slice,
                &eh_slice,
                &ndh_slice,
                &spec.occurred_at_us,
                &pl,
                &rev_slice,
                &qr_none,
                &entries_json,
                &spec.seal_key_id,
                &ssig_slice,
                &spec.journal_policy,
            ],
        )?
        .try_get(0)?;
    let expected_outcome = match spec.decision {
        Decision::AdmitLedger => "APPLIED",
        Decision::PendingCausal => "PENDING_RECORDED",
        Decision::Quarantine | Decision::Reject(_) => "QUARANTINED",
    };
    if outcome != expected_outcome {
        return Err(format!("expected {expected_outcome}, got {outcome}").into());
    }
    tx.commit()?;
    Ok((p_ev_hash, next_dev_head))
}

struct MockS3Handle {
    url: String,
    objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    last_headers: Arc<Mutex<Option<BTreeMap<String, String>>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for MockS3Handle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(self.url.trim_start_matches("http://"));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn spawn_mock_s3() -> TestResult<MockS3Handle> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let url = format!("http://127.0.0.1:{port}");
    let objects = Arc::new(Mutex::new(BTreeMap::new()));
    let last_headers = Arc::new(Mutex::new(None));
    let stop = Arc::new(AtomicBool::new(false));

    let objects_c = Arc::clone(&objects);
    let headers_c = Arc::clone(&last_headers);
    let stop_c = Arc::clone(&stop);

    let handle = thread::spawn(move || {
        while !stop_c.load(Ordering::SeqCst) {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if stop_c.load(Ordering::SeqCst) {
                break;
            }
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let mut header_end = None;
            while let Ok(n) = stream.read(&mut buf) {
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(buf.get(..n).unwrap_or(&[]));
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = Some(pos + 4);
                    break;
                }
            }
            let Some(hend) = header_end else {
                continue;
            };
            let header_text =
                String::from_utf8_lossy(raw.get(..hend.saturating_sub(4)).unwrap_or(&[]))
                    .into_owned();
            let mut lines = header_text.split("\r\n");
            let Some(req_line) = lines.next() else {
                continue;
            };
            let mut parts = req_line.split_whitespace();
            let method = parts.next().unwrap_or("").to_owned();
            let target = parts.next().unwrap_or("").to_owned();
            let mut hdrs = BTreeMap::new();
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                }
            }
            let clen: usize = hdrs
                .get("content-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            while raw.len() < hend + clen {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => raw.extend_from_slice(buf.get(..n).unwrap_or(&[])),
                }
            }
            let body = raw.get(hend..hend + clen).unwrap_or(&[]).to_vec();
            let (path, query) = target.split_once('?').unwrap_or((target.as_str(), ""));
            let key = path
                .trim_start_matches('/')
                .split_once('/')
                .map(|(_, k)| k)
                .unwrap_or("")
                .to_owned();

            let resp = match method.as_str() {
                "PUT" => {
                    if let Ok(mut hg) = headers_c.lock() {
                        *hg = Some(hdrs);
                    }
                    if let Ok(mut og) = objects_c.lock() {
                        og.insert(key, body);
                    }
                    b"HTTP/1.1 200 OK\r\nETag: \"e2e-etag\"\r\nx-amz-version-id: v1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                }
                "GET" if query.contains("list-type=2") => {
                    let prefix_val = query
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("prefix="))
                        .unwrap_or("")
                        .replace("%2F", "/");
                    let mut xml = String::from("<ListBucketResult><IsTruncated>false</IsTruncated>");
                    if let Ok(og) = objects_c.lock() {
                        for k in og.keys().filter(|k| k.starts_with(&prefix_val)) {
                            xml.push_str(&format!("<Contents><Key>{k}</Key></Contents>"));
                        }
                    }
                    xml.push_str("</ListBucketResult>");
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                        xml.len()
                    )
                    .into_bytes()
                }
                "GET" => {
                    let found = objects_c.lock().ok().and_then(|og| og.get(&key).cloned());
                    if let Some(bytes) = found {
                        let mut out = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            bytes.len()
                        )
                        .into_bytes();
                        out.extend_from_slice(&bytes);
                        out
                    } else {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec()
                    }
                }
                _ => b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
            };
            let _ = stream.write_all(&resp);
            let _ = stream.flush();
        }
    });

    Ok(MockS3Handle {
        url,
        objects,
        last_headers,
        stop,
        handle: Some(handle),
    })
}

#[test]
#[ignore]
fn e2e_auditor_db_verifies_mixed_ledger_rls_readonly_and_cli_worm() -> TestResult {
    let mut su = connect_superuser()?;

    let seal_k1 = SigningKey::from_bytes(&[0x11u8; 32]);
    let seal_k2 = SigningKey::from_bytes(&[0x12u8; 32]);
    let d_ov_id = id_n(0x0d, 0x01);
    let d_ov_ed = SigningKey::from_bytes(&[0x21u8; 32]);
    let d_ov_mldsa = SoftwareMldsa65DeviceSigner::new(
        DeviceId::from_bytes(d_ov_id),
        Zeroizing::new([0x31u8; MLDSA65_SEED_LEN]),
    )?;
    let d_vt_id = id_n(0x0d, 0x02);
    let d_vt_ed = SigningKey::from_bytes(&[0x22u8; 32]);
    let d_vt_mldsa = SoftwareMldsa65DeviceSigner::new(
        DeviceId::from_bytes(d_vt_id),
        Zeroizing::new([0x32u8; MLDSA65_SEED_LEN]),
    )?;
    let d_t2_id = id_n(0x0d, 0x09);
    let d_t2_mldsa = SoftwareMldsa65DeviceSigner::new(
        DeviceId::from_bytes(d_t2_id),
        Zeroizing::new([0x39u8; MLDSA65_SEED_LEN]),
    )?;

    let a_cashier = id_n(0x0a, 0x01);
    let a_cashier_ed = SigningKey::from_bytes(&[0x41u8; 32]);
    let a_owner = id_n(0x0a, 0x02);
    let a_owner_ed = SigningKey::from_bytes(&[0x42u8; 32]);
    let a_t2 = id_n(0x0a, 0x09);

    let s_admit_t1 = id_n(0x05, 0x01);
    let s_aud_t1 = id_n(0x05, 0x02);
    let s_aud_t2 = id_n(0x05, 0x03);
    let s_aud_exp = id_n(0x05, 0x04);

    // Seed tenants, seal key v1, devices, actors, credentials, and sessions
    su.execute(
        "INSERT INTO atago.tenants (tenant_id, name, vault_tier_policy, web_virtual_terminal_enabled) VALUES
         (encode($1::bytea, 'hex')::uuid, 'Warung Audit 1', 'STANDARD', true),
         (encode($2::bytea, 'hex')::uuid, 'Warung Audit 2', 'STANDARD', false)",
        &[&T1.as_slice(), &T2.as_slice()],
    )?;
    let s1_pub = seal_k1.verifying_key().to_bytes();
    su.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub, is_active) VALUES ($1, $2, true)",
        &[&"seal_v1", &s1_pub.as_slice()],
    )?;

    for (tid, did, ed_pub, ml_pub, kind) in [
        (
            T1,
            d_ov_id,
            d_ov_ed.verifying_key().to_bytes(),
            d_ov_mldsa.public_key_bytes(),
            "OFFLINE_VAULT",
        ),
        (
            T1,
            d_vt_id,
            d_vt_ed.verifying_key().to_bytes(),
            d_vt_mldsa.public_key_bytes(),
            "WEB_VIRTUAL_TERMINAL",
        ),
        (
            T2,
            d_t2_id,
            [0x29u8; 32],
            d_t2_mldsa.public_key_bytes(),
            "OFFLINE_VAULT",
        ),
    ] {
        su.execute(
            "INSERT INTO atago.tenant_devices (
                tenant_id, device_id, ed25519_pub, mldsa65_pub, status, lease_expires_at, device_kind
            ) VALUES (
                encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
                $3, $4, 'ACTIVE', now() + interval '7 days', $5
            )",
            &[
                &tid.as_slice(),
                &did.as_slice(),
                &ed_pub.as_slice(),
                &ml_pub.as_slice(),
                &kind,
            ],
        )?;
    }

    for (tid, aid, ed_pub, role) in [
        (
            T1,
            a_cashier,
            a_cashier_ed.verifying_key().to_bytes(),
            "CASHIER",
        ),
        (T1, a_owner, a_owner_ed.verifying_key().to_bytes(), "OWNER"),
        (T2, a_t2, [0x49u8; 32], "OWNER"),
    ] {
        su.execute(
            "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status, role_name)
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', $4)",
            &[&tid.as_slice(), &aid.as_slice(), &ed_pub.as_slice(), &role],
        )?;
    }

    let rp_id = "vt.atago.example";
    let origin = "https://vt.atago.example";
    let (es256_pkey, es256_cose) = build_es256_keypair(0x55)?;
    let eddsa_sk = SigningKey::from_bytes(&[0x66u8; 32]);
    let eddsa_cose = build_eddsa_cose(&eddsa_sk.verifying_key().to_bytes());
    let cred_cashier = b"e2e-cred-cashier-p256";
    let cred_owner = b"e2e-cred-owner-ed25519";

    su.execute(
        "INSERT INTO atago.actor_webauthn_credentials (
            tenant_id, credential_id, actor_id, rp_id, cose_pubkey, cose_alg, sign_count
        ) VALUES
         (encode($1::bytea, 'hex')::uuid, $2, encode($3::bytea, 'hex')::uuid, $4, $5, -7, 2),
         (encode($1::bytea, 'hex')::uuid, $6, encode($7::bytea, 'hex')::uuid, $4, $8, -8, 0)",
        &[
            &T1.as_slice(),
            &cred_cashier.as_slice(),
            &a_cashier.as_slice(),
            &rp_id,
            &es256_cose.as_slice(),
            &cred_owner.as_slice(),
            &a_owner.as_slice(),
            &eddsa_cose.as_slice(),
        ],
    )?;

    for (sid, tid, did, aid, role, exp_sql) in [
        (
            s_admit_t1,
            T1,
            d_ov_id,
            a_owner,
            "WORKER",
            "now() + interval '1 hour'",
        ),
        (
            s_aud_t1,
            T1,
            d_ov_id,
            a_owner,
            "AUDITOR",
            "now() + interval '1 hour'",
        ),
        (
            s_aud_t2,
            T2,
            d_t2_id,
            a_t2,
            "AUDITOR",
            "now() + interval '1 hour'",
        ),
        (
            s_aud_exp,
            T1,
            d_ov_id,
            a_owner,
            "AUDITOR",
            "now() - interval '1 minute'",
        ),
    ] {
        su.execute(
            &format!(
                "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at)
                 VALUES (
                    encode($1::bytea, 'hex')::uuid,
                    encode($2::bytea, 'hex')::uuid,
                    encode($3::bytea, 'hex')::uuid,
                    encode($4::bytea, 'hex')::uuid,
                    $5, {exp_sql}
                 )"
            ),
            &[&sid.as_slice(), &tid.as_slice(), &did.as_slice(), &aid.as_slice(), &role],
        )?;
    }

    // Event 1: OFFLINE_VAULT sale sealed with seal_v1
    let ev1 = id_n(0x0e, 0x01);
    let (h1, ov_h1) = insert_and_apply(
        &mut su,
        &InboxAndApplySpec {
            tenant_id: T1,
            admit_session_id: s_admit_t1,
            device_id: d_ov_id,
            device_ed: &d_ov_ed,
            device_mldsa: &d_ov_mldsa,
            device_prev_hash: GENESIS_DEVICE_HEAD,
            actor_id: a_cashier,
            actor_ed: &a_cashier_ed,
            approver: None,
            event_id: ev1,
            occurred_at_us: 1_700_000_001_000_000,
            event_type: "sale",
            reversal_of: None,
            entries: &[
                (id_n(0x0f, 0x01), "CASH", DIRECTION_DEBIT, 12_000),
                (id_n(0x0f, 0x02), "REV_SALES", DIRECTION_CREDIT, 12_000),
            ],
            decision: Decision::AdmitLedger,
            prev_ledger_hash: [0u8; HASH_LEN],
            seal_key_id: "seal_v1",
            seal_key: &seal_k1,
            journal_policy: "REQUIRED",
        },
    )?;

    // Rotate seal_v1 -> inactive, seal_v2 -> active
    let s2_pub = seal_k2.verifying_key().to_bytes();
    su.execute(
        "UPDATE atago.server_seal_keys SET is_active = false WHERE key_id = 'seal_v1'",
        &[],
    )?;
    su.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub, is_active) VALUES ($1, $2, true)",
        &[&"seal_v2", &s2_pub.as_slice()],
    )?;

    // Event 2: OFFLINE_VAULT shift_close (FORBIDDEN journal policy)
    let ev2 = id_n(0x0e, 0x02);
    let (h2, ov_h2) = insert_and_apply(
        &mut su,
        &InboxAndApplySpec {
            tenant_id: T1,
            admit_session_id: s_admit_t1,
            device_id: d_ov_id,
            device_ed: &d_ov_ed,
            device_mldsa: &d_ov_mldsa,
            device_prev_hash: ov_h1,
            actor_id: a_cashier,
            actor_ed: &a_cashier_ed,
            approver: None,
            event_id: ev2,
            occurred_at_us: 1_700_000_002_000_000,
            event_type: "shift_close",
            reversal_of: None,
            entries: &[],
            decision: Decision::AdmitLedger,
            prev_ledger_hash: h1,
            seal_key_id: "seal_v2",
            seal_key: &seal_k2,
            journal_policy: "FORBIDDEN",
        },
    )?;

    // Event 3: OFFLINE_VAULT parked PENDING_CAUSAL (moves device head ov_h2 -> ov_h3 without ledger row)
    let ev3 = id_n(0x0e, 0x03);
    let (_, ov_h3) = insert_and_apply(
        &mut su,
        &InboxAndApplySpec {
            tenant_id: T1,
            admit_session_id: s_admit_t1,
            device_id: d_ov_id,
            device_ed: &d_ov_ed,
            device_mldsa: &d_ov_mldsa,
            device_prev_hash: ov_h2,
            actor_id: a_cashier,
            actor_ed: &a_cashier_ed,
            approver: Some((a_owner, &a_owner_ed)),
            event_id: ev3,
            occurred_at_us: 1_700_000_003_000_000,
            event_type: "sale_reversal",
            reversal_of: Some(id_n(0x0e, 0xff)),
            entries: &[
                (id_n(0x0f, 0x03), "REV_SALES", DIRECTION_DEBIT, 1_000),
                (id_n(0x0f, 0x04), "CASH", DIRECTION_CREDIT, 1_000),
            ],
            decision: Decision::PendingCausal,
            prev_ledger_hash: [0u8; HASH_LEN],
            seal_key_id: "seal_v2",
            seal_key: &seal_k2,
            journal_policy: "REQUIRED",
        },
    )?;

    // Event 4: OFFLINE_VAULT follow-up admitted AFTER parked Event 3
    let ev4 = id_n(0x0e, 0x04);
    let (h4, _) = insert_and_apply(
        &mut su,
        &InboxAndApplySpec {
            tenant_id: T1,
            admit_session_id: s_admit_t1,
            device_id: d_ov_id,
            device_ed: &d_ov_ed,
            device_mldsa: &d_ov_mldsa,
            device_prev_hash: ov_h3,
            actor_id: a_cashier,
            actor_ed: &a_cashier_ed,
            approver: None,
            event_id: ev4,
            occurred_at_us: 1_700_000_004_000_000,
            event_type: "sale",
            reversal_of: None,
            entries: &[
                (id_n(0x0f, 0x05), "CASH", DIRECTION_DEBIT, 4_500),
                (id_n(0x0f, 0x06), "REV_SALES", DIRECTION_CREDIT, 4_500),
            ],
            decision: Decision::AdmitLedger,
            prev_ledger_hash: h2,
            seal_key_id: "seal_v2",
            seal_key: &seal_k2,
            journal_policy: "REQUIRED",
        },
    )?;

    // Event 5: WEB_VIRTUAL_TERMINAL sale + ES256 FIDO2 witness
    let ev5 = id_n(0x0e, 0x05);
    let (h5, vt_h1) = insert_and_apply(
        &mut su,
        &InboxAndApplySpec {
            tenant_id: T1,
            admit_session_id: s_admit_t1,
            device_id: d_vt_id,
            device_ed: &d_vt_ed,
            device_mldsa: &d_vt_mldsa,
            device_prev_hash: GENESIS_DEVICE_HEAD,
            actor_id: a_cashier,
            actor_ed: &a_cashier_ed,
            approver: None,
            event_id: ev5,
            occurred_at_us: 1_700_000_005_000_000,
            event_type: "sale",
            reversal_of: None,
            entries: &[
                (id_n(0x0f, 0x07), "CASH", DIRECTION_DEBIT, 9_000),
                (id_n(0x0f, 0x08), "REV_SALES", DIRECTION_CREDIT, 9_000),
            ],
            decision: Decision::AdmitLedger,
            prev_ledger_hash: h4,
            seal_key_id: "seal_v2",
            seal_key: &seal_k2,
            journal_policy: "REQUIRED",
        },
    )?;
    insert_fido2_witness(
        &mut su,
        &WitnessInsertSpec {
            tenant_id: T1,
            witness_id: id_n(0x0b, 0x01),
            event_id: ev5,
            device_id: d_vt_id,
            actor_id: a_cashier,
            role: "ACTOR",
            credential_id: cred_cashier,
            rp_id,
            origin,
            challenge_id: id_n(0x0c, 0x01),
            challenge_bytes: [0xc1u8; HASH_LEN],
            sign_count: 1,
            signer: WitnessSigner::Es256(&es256_pkey),
        },
    )?;

    // Event 6: WEB_VIRTUAL_TERMINAL step-up sale_reversal (ACTOR ES256 sign_count=2 + APPROVER EdDSA)
    let ev6 = id_n(0x0e, 0x06);
    let (h6, _) = insert_and_apply(
        &mut su,
        &InboxAndApplySpec {
            tenant_id: T1,
            admit_session_id: s_admit_t1,
            device_id: d_vt_id,
            device_ed: &d_vt_ed,
            device_mldsa: &d_vt_mldsa,
            device_prev_hash: vt_h1,
            actor_id: a_cashier,
            actor_ed: &a_cashier_ed,
            approver: Some((a_owner, &a_owner_ed)),
            event_id: ev6,
            occurred_at_us: 1_700_000_006_000_000,
            event_type: "sale_reversal",
            reversal_of: Some(ev5),
            entries: &[
                (id_n(0x0f, 0x09), "REV_SALES", DIRECTION_DEBIT, 9_000),
                (id_n(0x0f, 0x0a), "CASH", DIRECTION_CREDIT, 9_000),
            ],
            decision: Decision::AdmitLedger,
            prev_ledger_hash: h5,
            seal_key_id: "seal_v2",
            seal_key: &seal_k2,
            journal_policy: "REQUIRED",
        },
    )?;
    insert_fido2_witness(
        &mut su,
        &WitnessInsertSpec {
            tenant_id: T1,
            witness_id: id_n(0x0b, 0x02),
            event_id: ev6,
            device_id: d_vt_id,
            actor_id: a_cashier,
            role: "ACTOR",
            credential_id: cred_cashier,
            rp_id,
            origin,
            challenge_id: id_n(0x0c, 0x02),
            challenge_bytes: [0xc2u8; HASH_LEN],
            sign_count: 2,
            signer: WitnessSigner::Es256(&es256_pkey),
        },
    )?;
    insert_fido2_witness(
        &mut su,
        &WitnessInsertSpec {
            tenant_id: T1,
            witness_id: id_n(0x0b, 0x03),
            event_id: ev6,
            device_id: d_vt_id,
            actor_id: a_owner,
            role: "APPROVER",
            credential_id: cred_owner,
            rp_id,
            origin,
            challenge_id: id_n(0x0c, 0x03),
            challenge_bytes: [0xc3u8; HASH_LEN],
            sign_count: 0,
            signer: WitnessSigner::EdDsa(&eddsa_sk),
        },
    )?;

    // 1. Load & verify snapshot as atago_auditor
    let mut auditor = connect_as("atago_auditor")?;
    let snapshot = load_tenant_audit_snapshot(
        &mut auditor,
        &AuditorSession {
            session_id: s_aud_t1,
            tenant_id: T1,
        },
    )?;
    let mut step_up_types = BTreeSet::new();
    step_up_types.insert("sale_reversal".to_owned());
    let opts = AuditOptions {
        expected_webauthn_origin: Some(origin.to_owned()),
        step_up_types,
    };
    let report = verify_audit_snapshot(&snapshot, &opts)?;
    assert_eq!(report.total_ledger_events, 5);
    assert_eq!(report.offline_vault_events, 3);
    assert_eq!(report.web_virtual_terminal_events, 2);
    assert_eq!(report.parked_device_events, 1);
    assert_eq!(report.last_seq, 5);
    assert_eq!(report.head_event_hash, h6);

    // 2. RLS Tenant 2 isolation + session boundary checks
    let snap_t2 = load_tenant_audit_snapshot(
        &mut auditor,
        &AuditorSession {
            session_id: s_aud_t2,
            tenant_id: T2,
        },
    )?;
    assert_eq!(snap_t2.ledger.len(), 0);
    assert_eq!(snap_t2.witnesses.len(), 0);
    assert_eq!(snap_t2.devices.len(), 1);
    assert_eq!(
        verify_audit_snapshot(&snap_t2, &opts)?.total_ledger_events,
        0
    );

    let err_exp = load_tenant_audit_snapshot(
        &mut auditor,
        &AuditorSession {
            session_id: s_aud_exp,
            tenant_id: T1,
        },
    )
    .err()
    .ok_or("expected SessionNotActive")?;
    assert!(matches!(err_exp, AuditorError::SessionNotActive));

    let err_mis = load_tenant_audit_snapshot(
        &mut auditor,
        &AuditorSession {
            session_id: s_aud_t1,
            tenant_id: T2,
        },
    )
    .err()
    .ok_or("expected SessionTenantMismatch")?;
    assert!(matches!(err_mis, AuditorError::SessionTenantMismatch));

    // 3. Enforce atago_auditor cannot write to any table
    for bad_sql in [
        "DELETE FROM atago.append_only_ledger",
        "UPDATE atago.tenant_chain_heads SET updated_at = now()",
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub, is_active) VALUES ('bad', decode('00', 'hex'), false)",
    ] {
        assert!(auditor.batch_execute(bad_sql).is_err());
    }

    // 4. Loopback S3 WORM anchor + CLI end-to-end (audit-once, anchor-once, verify-worm)
    let mock_s3 = spawn_mock_s3()?;
    let (pg_host, pg_port, pg_db) = parse_pg_conn_parts(&db_url()?)?;
    let bin = env!("CARGO_BIN_EXE_atago-auditor");
    let tid_hex = hex_bytes(&T1);
    let sid_hex = hex_bytes(&s_aud_t1);

    let out_audit = Command::new(bin)
        .args([
            "audit-once",
            "--db-host",
            &pg_host,
            "--db-port",
            &pg_port,
            "--db-name",
            &pg_db,
            "--db-user",
            "atago_auditor",
            "--db-ssl-mode",
            "disable",
            "--tenant-id",
            &tid_hex,
            "--session-id",
            &sid_hex,
            "--expected-webauthn-origin",
            origin,
        ])
        .output()?;
    assert!(
        out_audit.status.success(),
        "audit-once failed: {}",
        String::from_utf8_lossy(&out_audit.stderr)
    );
    let audit_stdout = String::from_utf8_lossy(&out_audit.stdout);
    assert!(audit_stdout.contains("total=5 offline_vault=3 web_vt=2 parked=1 last_seq=5"));

    let out_anchor = Command::new(bin)
        .env("E2E_WORM_AK", "AKIA_DB_E2E")
        .env("E2E_WORM_SK", "secret-key-db-e2e")
        .args([
            "anchor-once",
            "--db-host",
            &pg_host,
            "--db-port",
            &pg_port,
            "--db-name",
            &pg_db,
            "--db-user",
            "atago_auditor",
            "--db-ssl-mode",
            "disable",
            "--tenant-id",
            &tid_hex,
            "--session-id",
            &sid_hex,
            "--expected-webauthn-origin",
            origin,
            "--worm-s3-endpoint",
            &mock_s3.url,
            "--worm-s3-region",
            "ap-southeast-3",
            "--worm-s3-bucket",
            "atago-worm-e2e",
            "--worm-s3-prefix",
            "worm",
            "--worm-s3-access-key-env",
            "E2E_WORM_AK",
            "--worm-s3-secret-key-env",
            "E2E_WORM_SK",
            "--worm-s3-lock-mode",
            "COMPLIANCE",
        ])
        .output()?;
    assert!(
        out_anchor.status.success(),
        "anchor-once failed: {}",
        String::from_utf8_lossy(&out_anchor.stderr)
    );

    let out_verify = Command::new(bin)
        .env("E2E_WORM_AK", "AKIA_DB_E2E")
        .env("E2E_WORM_SK", "secret-key-db-e2e")
        .args([
            "verify-worm",
            "--db-host",
            &pg_host,
            "--db-port",
            &pg_port,
            "--db-name",
            &pg_db,
            "--db-user",
            "atago_auditor",
            "--db-ssl-mode",
            "disable",
            "--tenant-id",
            &tid_hex,
            "--session-id",
            &sid_hex,
            "--expected-webauthn-origin",
            origin,
            "--worm-s3-endpoint",
            &mock_s3.url,
            "--worm-s3-region",
            "ap-southeast-3",
            "--worm-s3-bucket",
            "atago-worm-e2e",
            "--worm-s3-prefix",
            "worm",
            "--worm-s3-access-key-env",
            "E2E_WORM_AK",
            "--worm-s3-secret-key-env",
            "E2E_WORM_SK",
        ])
        .output()?;
    assert!(
        out_verify.status.success(),
        "verify-worm failed: {}",
        String::from_utf8_lossy(&out_verify.stderr)
    );
    let verify_stdout = String::from_utf8_lossy(&out_verify.stdout);
    assert!(verify_stdout.contains("worm_verified=1"));

    // Check exact 48-byte WORM anchor + SSE-KMS & COMPLIANCE Object Lock headers
    let store = S3SigV4WormAnchorStore::new(S3EndpointConfig {
        endpoint_url: mock_s3.url.clone(),
        region: "ap-southeast-3".to_owned(),
        bucket: "atago-worm-e2e".to_owned(),
        key_prefix: "worm".to_owned(),
        access_key_id: "AKIA_DB_E2E".to_owned(),
        secret_access_key: Zeroizing::new("secret-key-db-e2e".to_owned()),
        session_token: None,
        ca_cert_path: None,
        url_style: S3UrlStyle::PathStyle,
        security_profile: WormSecurityProfile::StrictAwsKmsObjectLock {
            kms_key_id: None,
            lock_mode: ObjectLockMode::Compliance,
            retain_days: DEFAULT_WORM_RETAIN_DAYS,
        },
    })?;
    assert_eq!(
        verify_worm_anchors_against_report(&store, "worm", &report)?,
        1
    );

    let obj_guard = mock_s3.objects.lock().map_err(|_| "mutex poisoned")?;
    assert_eq!(obj_guard.len(), 1);
    let stored = obj_guard
        .values()
        .next()
        .ok_or("missing stored WORM object")?;
    assert_eq!(stored.len(), WORM_ANCHOR_PAYLOAD_LEN);
    assert_eq!(decode_worm_anchor_payload(stored, &T1)?, h6);
    drop(obj_guard);

    let hdr_guard = mock_s3.last_headers.lock().map_err(|_| "mutex poisoned")?;
    let hdrs = hdr_guard.as_ref().ok_or("missing captured PUT headers")?;
    assert_eq!(
        hdrs.get("x-amz-server-side-encryption").map(String::as_str),
        Some("aws:kms")
    );
    assert_eq!(
        hdrs.get("x-amz-object-lock-mode").map(String::as_str),
        Some("COMPLIANCE")
    );
    drop(hdr_guard);

    // 5. Negative live-DB WORM anti-rewrite test via bogus historical anchor in mock S3
    let bogus_key = format_worm_object_key("worm", &T1, 9, 999999, &[0xef; HASH_LEN])?;
    {
        let mut og = mock_s3.objects.lock().map_err(|_| "mutex poisoned")?;
        og.insert(
            bogus_key,
            encode_worm_anchor_payload(&T1, &[0xef; HASH_LEN]).to_vec(),
        );
    }
    let out_bad_worm = Command::new(bin)
        .env("E2E_WORM_AK", "AKIA_DB_E2E")
        .env("E2E_WORM_SK", "secret-key-db-e2e")
        .args([
            "verify-worm",
            "--db-host",
            &pg_host,
            "--db-port",
            &pg_port,
            "--db-name",
            &pg_db,
            "--db-user",
            "atago_auditor",
            "--db-ssl-mode",
            "disable",
            "--tenant-id",
            &tid_hex,
            "--session-id",
            &sid_hex,
            "--expected-webauthn-origin",
            origin,
            "--worm-s3-endpoint",
            &mock_s3.url,
            "--worm-s3-region",
            "ap-southeast-3",
            "--worm-s3-bucket",
            "atago-worm-e2e",
            "--worm-s3-prefix",
            "worm",
            "--worm-s3-access-key-env",
            "E2E_WORM_AK",
            "--worm-s3-secret-key-env",
            "E2E_WORM_SK",
        ])
        .output()?;
    assert!(!out_bad_worm.status.success());

    // 6. Negative live-DB audit: WEB_VIRTUAL_TERMINAL event admitted WITHOUT FIDO2 witness fails closed
    let ev7 = id_n(0x0e, 0x07);
    let _ = insert_and_apply(
        &mut su,
        &InboxAndApplySpec {
            tenant_id: T1,
            admit_session_id: s_admit_t1,
            device_id: d_vt_id,
            device_ed: &d_vt_ed,
            device_mldsa: &d_vt_mldsa,
            device_prev_hash: *next_device_head(&device_preimage(
                &DeviceId::from_bytes(d_vt_id),
                &EventId::from_bytes(ev6),
                &Hash32::from_bytes(vt_h1),
                1_700_000_006_000_000,
                &snapshot
                    .inbox_rows
                    .iter()
                    .find(|r| r.event_id == ev6)
                    .ok_or("ev6 inbox missing")?
                    .payload,
            ))?
            .as_bytes(),
            actor_id: a_cashier,
            actor_ed: &a_cashier_ed,
            approver: None,
            event_id: ev7,
            occurred_at_us: 1_700_000_007_000_000,
            event_type: "sale",
            reversal_of: None,
            entries: &[
                (id_n(0x0f, 0x0b), "CASH", DIRECTION_DEBIT, 3_000),
                (id_n(0x0f, 0x0c), "REV_SALES", DIRECTION_CREDIT, 3_000),
            ],
            decision: Decision::AdmitLedger,
            prev_ledger_hash: h6,
            seal_key_id: "seal_v2",
            seal_key: &seal_k2,
            journal_policy: "REQUIRED",
        },
    )?;

    let tampered_snap = load_tenant_audit_snapshot(
        &mut auditor,
        &AuditorSession {
            session_id: s_aud_t1,
            tenant_id: T1,
        },
    )?;
    let err_vt = verify_audit_snapshot(&tampered_snap, &opts)
        .err()
        .ok_or("expected WebAuthnEvidenceViolation for missing VT witness")?;
    assert!(matches!(
        err_vt,
        AuditorError::WebAuthnEvidenceViolation { .. }
    ));

    let out_bad_cli = Command::new(bin)
        .args([
            "audit-once",
            "--db-host",
            &pg_host,
            "--db-port",
            &pg_port,
            "--db-name",
            &pg_db,
            "--db-user",
            "atago_auditor",
            "--db-ssl-mode",
            "disable",
            "--tenant-id",
            &tid_hex,
            "--session-id",
            &sid_hex,
        ])
        .output()?;
    assert!(!out_bad_cli.status.success());

    verify_adr0134_9d2_epoch_checkpoints_and_expirations(&mut su)?;
    verify_adr0135_10a_v2_checkpoints_lww_and_revoked_quarantine(&mut su)?;

    Ok(())
}

struct RawInboxAndApplySpec<'a> {
    tenant_id: [u8; UUID_LEN],
    admit_session_id: [u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
    device_ed: &'a SigningKey,
    device_mldsa: &'a SoftwareMldsa65DeviceSigner,
    device_prev_hash: [u8; HASH_LEN],
    actor_ed: &'a SigningKey,
    approver: Option<([u8; UUID_LEN], &'a SigningKey)>,
    event_id: [u8; UUID_LEN],
    occurred_at_us: i64,
    payload: &'a [u8],
    reversal_of: Option<[u8; UUID_LEN]>,
    quarantine_reason: Option<&'a str>,
    entries: &'a [([u8; UUID_LEN], &'a str, &'a str, u64)],
    decision: Decision,
    prev_ledger_hash: [u8; HASH_LEN],
    seal_key_id: &'a str,
    seal_key: &'a SigningKey,
    journal_policy: &'a str,
}

fn insert_raw_and_apply(
    su: &mut Client,
    spec: &RawInboxAndApplySpec<'_>,
) -> TestResult<([u8; HASH_LEN], [u8; HASH_LEN])> {
    let dev_pre = device_preimage(
        &DeviceId::from_bytes(spec.device_id),
        &EventId::from_bytes(spec.event_id),
        &Hash32::from_bytes(spec.device_prev_hash),
        spec.occurred_at_us,
        spec.payload,
    );
    let mut entropy = FixedEntropy([0x53; MLDSA65_RND_LEN]);
    let sig_mldsa = spec
        .device_mldsa
        .sign_device_preimage_mldsa65(&dev_pre, &mut entropy)?;
    let sig_ed25519 = spec.device_ed.sign(&dev_pre).to_bytes();
    let sig_actor = spec.actor_ed.sign(&dev_pre).to_bytes();
    let (appr_id_opt, appr_sig_opt) = match spec.approver {
        Some((aid, akey)) => {
            let ap = approve_preimage(&dev_pre);
            (Some(aid), Some(akey.sign(&ap).to_bytes()))
        }
        None => (None, None),
    };
    let next_dev_head = *next_device_head(&dev_pre)?.as_bytes();

    let (tb, eb, db, dpb) = (
        spec.tenant_id.as_slice(),
        spec.event_id.as_slice(),
        spec.device_id.as_slice(),
        spec.device_prev_hash.as_slice(),
    );
    let s_ed = sig_ed25519.as_slice();
    let s_ml = sig_mldsa.as_slice();
    let s_act = sig_actor.as_slice();
    let appr_id_slice = appr_id_opt.as_ref().map(|v| v.as_slice());
    let appr_sig_slice = appr_sig_opt.as_ref().map(|v| v.as_slice());

    su.execute(
        "INSERT INTO atago.sync_inbox (
            tenant_id, event_id, device_id, device_prev_hash, occurred_at_us,
            payload, sig_ed25519, sig_mldsa65, sig_actor_ed25519,
            approver_actor_id, sig_approver_ed25519, received_at
        ) VALUES (
            encode($1::bytea, 'hex')::uuid,
            encode($2::bytea, 'hex')::uuid,
            encode($3::bytea, 'hex')::uuid,
            $4, $5, $6, $7, $8, $9,
            encode($10::bytea, 'hex')::uuid, $11,
            timestamptz 'epoch' + $5::bigint * interval '1 microsecond'
        )",
        &[
            &tb,
            &eb,
            &db,
            &dpb,
            &spec.occurred_at_us,
            &spec.payload,
            &s_ed,
            &s_ml,
            &s_act,
            &appr_id_slice,
            &appr_sig_slice,
        ],
    )?;

    let (dec_str, p_prev_ev, p_ev_hash) = match spec.decision {
        Decision::AdmitLedger => {
            let pre = chain_preimage(
                &Hash32::from_bytes(spec.prev_ledger_hash),
                &Hash32::from_bytes(spec.device_prev_hash),
                &EventId::from_bytes(spec.event_id),
                spec.payload,
                spec.occurred_at_us,
            );
            let ev_hash = *compute_event_hash(&pre).as_bytes();
            ("ADMIT_LEDGER", spec.prev_ledger_hash, ev_hash)
        }
        Decision::PendingCausal => ("PENDING_CAUSAL", [0u8; HASH_LEN], [0u8; HASH_LEN]),
        Decision::Quarantine => ("QUARANTINE", [0u8; HASH_LEN], [0u8; HASH_LEN]),
        Decision::Reject(_) => return Err("unsupported test decision".into()),
    };

    let seal_bytes = seal_preimage(
        spec.decision,
        &spec.tenant_id,
        &DeviceId::from_bytes(spec.device_id),
        &EventId::from_bytes(spec.event_id),
        &Hash32::from_bytes(p_prev_ev),
        &Hash32::from_bytes(p_ev_hash),
    )
    .ok_or("seal_preimage failed")?;
    let seal_sig: [u8; ED25519_SIG_LEN] = spec.seal_key.sign(&seal_bytes).to_bytes();
    let entries_json = entries_to_json_text(spec.entries);

    let mut tx = su.transaction()?;
    tx.batch_execute("SET LOCAL ROLE atago_admit")?;
    let sid_slice = spec.admit_session_id.as_slice();
    let _: String = tx
        .query_one(
            "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
            &[&sid_slice],
        )?
        .try_get(0)?;

    let rev_slice = spec.reversal_of.as_ref().map(|r| r.as_slice());
    let peh_slice = p_prev_ev.as_slice();
    let eh_slice = p_ev_hash.as_slice();
    let ndh_slice = next_dev_head.as_slice();
    let ssig_slice = seal_sig.as_slice();

    let outcome: String = tx
        .query_one(
            "SELECT atago.apply_admitted(
                encode($1::bytea, 'hex')::uuid,
                encode($2::bytea, 'hex')::uuid,
                encode($3::bytea, 'hex')::uuid,
                $4, $5, $6, $7, $8, $9,
                encode($10::bytea, 'hex')::uuid,
                $11, $12::text::jsonb, $13, $14, $15
            )",
            &[
                &tb,
                &db,
                &eb,
                &dec_str,
                &peh_slice,
                &eh_slice,
                &ndh_slice,
                &spec.occurred_at_us,
                &spec.payload,
                &rev_slice,
                &spec.quarantine_reason,
                &entries_json,
                &spec.seal_key_id,
                &ssig_slice,
                &spec.journal_policy,
            ],
        )?
        .try_get(0)?;
    let expected_outcome = match spec.decision {
        Decision::AdmitLedger => "APPLIED",
        Decision::PendingCausal => "PENDING_RECORDED",
        Decision::Quarantine | Decision::Reject(_) => "QUARANTINED",
    };
    if outcome != expected_outcome {
        return Err(format!("expected {expected_outcome}, got {outcome}").into());
    }
    tx.commit()?;
    Ok((p_ev_hash, next_dev_head))
}

fn verify_adr0134_9d2_epoch_checkpoints_and_expirations(su: &mut Client) -> TestResult {
    let t3 = id_n(0x00, 0x03);
    let t3b: &[u8] = &t3;
    let seal_k1 = SigningKey::from_bytes(&[0x15u8; 32]);
    let s1_pub = seal_k1.verifying_key().to_bytes();

    su.execute(
        "INSERT INTO atago.tenants (tenant_id, name, vault_tier_policy, web_virtual_terminal_enabled) \
         VALUES (encode($1::bytea, 'hex')::uuid, 'Warung Audit 9D2', 'STANDARD', false) ON CONFLICT DO NOTHING",
        &[&t3b],
    )?;
    su.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub, is_active) VALUES ('seal_9d2_v1', $1, true) ON CONFLICT (key_id) DO NOTHING",
        &[&s1_pub.as_slice()],
    )?;

    let d3_main = id_n(0x3d, 0x01);
    let d3_main_ed = SigningKey::from_bytes(&[0x61u8; 32]);
    let d3_main_ml = SoftwareMldsa65DeviceSigner::new(
        DeviceId::from_bytes(d3_main),
        Zeroizing::new([0x71u8; MLDSA65_SEED_LEN]),
    )?;
    let d3_quar = id_n(0x3d, 0x02);
    let d3_quar_ed = SigningKey::from_bytes(&[0x62u8; 32]);
    let d3_quar_ml = SoftwareMldsa65DeviceSigner::new(
        DeviceId::from_bytes(d3_quar),
        Zeroizing::new([0x72u8; MLDSA65_SEED_LEN]),
    )?;

    for (did, ed_pub, ml_pub) in [
        (
            d3_main,
            d3_main_ed.verifying_key().to_bytes(),
            d3_main_ml.public_key_bytes(),
        ),
        (
            d3_quar,
            d3_quar_ed.verifying_key().to_bytes(),
            d3_quar_ml.public_key_bytes(),
        ),
    ] {
        su.execute(
            "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, status, lease_expires_at, device_kind) \
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, 'ACTIVE', now() + interval '7 days', 'OFFLINE_VAULT')",
            &[&t3b, &did.as_slice(), &ed_pub.as_slice(), &ml_pub.as_slice()],
        )?;
    }

    let a3_cashier = id_n(0x3a, 0x01);
    let a3_cashier_ed = SigningKey::from_bytes(&[0x81u8; 32]);
    let a3_owner = id_n(0x3a, 0x02);
    let a3_owner_ed = SigningKey::from_bytes(&[0x82u8; 32]);
    for (aid, ed_pub, role) in [
        (
            a3_cashier,
            a3_cashier_ed.verifying_key().to_bytes(),
            "CASHIER",
        ),
        (a3_owner, a3_owner_ed.verifying_key().to_bytes(), "OWNER"),
    ] {
        su.execute(
            "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status, role_name) \
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', $4)",
            &[&t3b, &aid.as_slice(), &ed_pub.as_slice(), &role],
        )?;
    }

    let s_admit_t3 = id_n(0x35, 0x01);
    let s_aud_t3 = id_n(0x35, 0x02);
    for (sid, role) in [(s_admit_t3, "WORKER"), (s_aud_t3, "AUDITOR")] {
        su.execute(
            "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at) \
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                     encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, $5, now() + interval '1 hour')",
            &[&sid.as_slice(), &t3b, &d3_main.as_slice(), &a3_owner.as_slice(), &role],
        )?;
    }

    let t_old: i64 = 1_700_000_000_000_000;
    let item_kopi = ItemId::from_bytes(id_n(0x3c, 0x01));
    let actor_cashier_id = ActorId::from_bytes(a3_cashier);

    // 1. Sale 1 -> Sale 2 -> Sale Reversal (of Sale 1)
    let ev1 = id_n(0x3e, 0x01);
    let p1 = encode_sale_payload(&SaleSpec {
        actor_id: actor_cashier_id,
        items: vec![SaleItemLine::from_qty_and_price(item_kopi, 10_000, 15_000)?],
        journal_ids: SaleJournalIds {
            debit_cash_entry_id: id_n(0x3f, 0x01),
            credit_sales_entry_id: id_n(0x3f, 0x02),
        },
    })?;
    let e1_rows: Vec<([u8; UUID_LEN], &str, &str, u64)> = parse_sale_payload(&p1)?
        .entries
        .iter()
        .map(|r| {
            let side = match r.side {
                JournalSide::Debit => DIRECTION_DEBIT,
                JournalSide::Credit => DIRECTION_CREDIT,
            };
            (
                r.entry_id,
                if r.account_code == ACCOUNT_CASH {
                    ACCOUNT_CASH
                } else {
                    ACCOUNT_SALES
                },
                side,
                u64::try_from(r.amount_minor).unwrap_or(0),
            )
        })
        .collect();
    let (lh1, dh1) = insert_raw_and_apply(
        su,
        &RawInboxAndApplySpec {
            tenant_id: t3,
            admit_session_id: s_admit_t3,
            device_id: d3_main,
            device_ed: &d3_main_ed,
            device_mldsa: &d3_main_ml,
            device_prev_hash: GENESIS_DEVICE_HEAD,
            actor_ed: &a3_cashier_ed,
            approver: None,
            event_id: ev1,
            occurred_at_us: t_old + 1_000_000,
            payload: &p1,
            reversal_of: None,
            quarantine_reason: None,
            entries: &e1_rows,
            decision: Decision::AdmitLedger,
            prev_ledger_hash: [0u8; HASH_LEN],
            seal_key_id: "seal_9d2_v1",
            seal_key: &seal_k1,
            journal_policy: "REQUIRED",
        },
    )?;

    let ev2 = id_n(0x3e, 0x02);
    let p2 = encode_sale_payload(&SaleSpec {
        actor_id: actor_cashier_id,
        items: vec![SaleItemLine::from_qty_and_price(item_kopi, 20_000, 15_000)?],
        journal_ids: SaleJournalIds {
            debit_cash_entry_id: id_n(0x3f, 0x03),
            credit_sales_entry_id: id_n(0x3f, 0x04),
        },
    })?;
    let e2_rows: Vec<([u8; UUID_LEN], &str, &str, u64)> = parse_sale_payload(&p2)?
        .entries
        .iter()
        .map(|r| {
            let side = match r.side {
                JournalSide::Debit => DIRECTION_DEBIT,
                JournalSide::Credit => DIRECTION_CREDIT,
            };
            (
                r.entry_id,
                if r.account_code == ACCOUNT_CASH {
                    ACCOUNT_CASH
                } else {
                    ACCOUNT_SALES
                },
                side,
                u64::try_from(r.amount_minor).unwrap_or(0),
            )
        })
        .collect();
    let (lh2, dh2) = insert_raw_and_apply(
        su,
        &RawInboxAndApplySpec {
            tenant_id: t3,
            admit_session_id: s_admit_t3,
            device_id: d3_main,
            device_ed: &d3_main_ed,
            device_mldsa: &d3_main_ml,
            device_prev_hash: dh1,
            actor_ed: &a3_cashier_ed,
            approver: None,
            event_id: ev2,
            occurred_at_us: t_old + 2_000_000,
            payload: &p2,
            reversal_of: None,
            quarantine_reason: None,
            entries: &e2_rows,
            decision: Decision::AdmitLedger,
            prev_ledger_hash: lh1,
            seal_key_id: "seal_9d2_v1",
            seal_key: &seal_k1,
            journal_policy: "REQUIRED",
        },
    )?;

    let ev3 = id_n(0x3e, 0x03);
    let p3 = encode_sale_reversal_payload(&SaleReversalSpec {
        actor_id: actor_cashier_id,
        parent_event_id: EventId::from_bytes(ev1),
        parent_sale_payload: &p1,
        replacement_entry_ids: vec![id_n(0x3f, 0x05), id_n(0x3f, 0x06)],
    })?;
    let e3_rows: Vec<([u8; UUID_LEN], &str, &str, u64)> = parse_sale_reversal_payload(&p3)?
        .entries
        .iter()
        .map(|r| {
            let side = match r.side {
                JournalSide::Debit => DIRECTION_DEBIT,
                JournalSide::Credit => DIRECTION_CREDIT,
            };
            (
                r.entry_id,
                if r.account_code == ACCOUNT_CASH {
                    ACCOUNT_CASH
                } else {
                    ACCOUNT_SALES
                },
                side,
                u64::try_from(r.amount_minor).unwrap_or(0),
            )
        })
        .collect();
    let (_lh3, dh3) = insert_raw_and_apply(
        su,
        &RawInboxAndApplySpec {
            tenant_id: t3,
            admit_session_id: s_admit_t3,
            device_id: d3_main,
            device_ed: &d3_main_ed,
            device_mldsa: &d3_main_ml,
            device_prev_hash: dh2,
            actor_ed: &a3_cashier_ed,
            approver: Some((a3_owner, &a3_owner_ed)),
            event_id: ev3,
            occurred_at_us: t_old + 3_000_000,
            payload: &p3,
            reversal_of: Some(ev1),
            quarantine_reason: None,
            entries: &e3_rows,
            decision: Decision::AdmitLedger,
            prev_ledger_hash: lh2,
            seal_key_id: "seal_9d2_v1",
            seal_key: &seal_k1,
            journal_policy: "REQUIRED",
        },
    )?;

    // 2. PendingCausal event extending d3_main's device chain, plus Quarantined event on d3_quar
    let ev_p = id_n(0x3e, 0x04);
    let missing_parent = id_n(0x3e, 0x99);
    let p_pend = encode_sale_reversal_payload(&SaleReversalSpec {
        actor_id: actor_cashier_id,
        parent_event_id: EventId::from_bytes(missing_parent),
        parent_sale_payload: &p2,
        replacement_entry_ids: vec![id_n(0x3f, 0x07), id_n(0x3f, 0x08)],
    })?;
    let ep_rows: Vec<([u8; UUID_LEN], &str, &str, u64)> = parse_sale_reversal_payload(&p_pend)?
        .entries
        .iter()
        .map(|r| {
            let side = match r.side {
                JournalSide::Debit => DIRECTION_DEBIT,
                JournalSide::Credit => DIRECTION_CREDIT,
            };
            (
                r.entry_id,
                if r.account_code == ACCOUNT_CASH {
                    ACCOUNT_CASH
                } else {
                    ACCOUNT_SALES
                },
                side,
                u64::try_from(r.amount_minor).unwrap_or(0),
            )
        })
        .collect();
    let _ = insert_raw_and_apply(
        su,
        &RawInboxAndApplySpec {
            tenant_id: t3,
            admit_session_id: s_admit_t3,
            device_id: d3_main,
            device_ed: &d3_main_ed,
            device_mldsa: &d3_main_ml,
            device_prev_hash: dh3,
            actor_ed: &a3_cashier_ed,
            approver: Some((a3_owner, &a3_owner_ed)),
            event_id: ev_p,
            occurred_at_us: t_old + 4_000_000,
            payload: &p_pend,
            reversal_of: Some(missing_parent),
            quarantine_reason: None,
            entries: &ep_rows,
            decision: Decision::PendingCausal,
            prev_ledger_hash: [0u8; HASH_LEN],
            seal_key_id: "seal_9d2_v1",
            seal_key: &seal_k1,
            journal_policy: "REQUIRED",
        },
    )?;

    let ev_q = id_n(0x3e, 0x05);
    let p_quar = encode_sale_payload(&SaleSpec {
        actor_id: actor_cashier_id,
        items: vec![SaleItemLine::from_qty_and_price(item_kopi, 10_000, 15_000)?],
        journal_ids: SaleJournalIds {
            debit_cash_entry_id: id_n(0x3f, 0x09),
            credit_sales_entry_id: id_n(0x3f, 0x0a),
        },
    })?;
    let eq_rows: Vec<([u8; UUID_LEN], &str, &str, u64)> = parse_sale_payload(&p_quar)?
        .entries
        .iter()
        .map(|r| {
            let side = match r.side {
                JournalSide::Debit => DIRECTION_DEBIT,
                JournalSide::Credit => DIRECTION_CREDIT,
            };
            (
                r.entry_id,
                if r.account_code == ACCOUNT_CASH {
                    ACCOUNT_CASH
                } else {
                    ACCOUNT_SALES
                },
                side,
                u64::try_from(r.amount_minor).unwrap_or(0),
            )
        })
        .collect();
    let _ = insert_raw_and_apply(
        su,
        &RawInboxAndApplySpec {
            tenant_id: t3,
            admit_session_id: s_admit_t3,
            device_id: d3_quar,
            device_ed: &d3_quar_ed,
            device_mldsa: &d3_quar_ml,
            device_prev_hash: GENESIS_DEVICE_HEAD,
            actor_ed: &a3_cashier_ed,
            approver: None,
            event_id: ev_q,
            occurred_at_us: t_old + 4_000_000,
            payload: &p_quar,
            reversal_of: None,
            quarantine_reason: Some("OFFLINE_WINDOW_EXCEEDED"),
            entries: &eq_rows,
            decision: Decision::Quarantine,
            prev_ledger_hash: [0u8; HASH_LEN],
            seal_key_id: "seal_9d2_v1",
            seal_key: &seal_k1,
            journal_policy: "REQUIRED",
        },
    )?;

    // 3. Expire both ev_p and ev_q beyond 90d TTL
    let now_exp = t_old + 4_000_000 + QUARANTINE_TTL_MICROS;
    let mut admit_tx = su.transaction()?;
    admit_tx.batch_execute("SET LOCAL ROLE atago_admit")?;
    let _: String = admit_tx
        .query_one(
            "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
            &[&s_admit_t3.as_slice()],
        )?
        .try_get(0)?;
    let q_cnt: i32 = admit_tx
        .query_one(
            "SELECT atago.expire_quarantined_deltas_beyond_ttl(encode($1::bytea, 'hex')::uuid, $2)",
            &[&t3b, &now_exp],
        )?
        .try_get(0)?;
    let p_cnt: i32 = admit_tx
        .query_one(
            "SELECT atago.expire_pending_causal_beyond_ttl(encode($1::bytea, 'hex')::uuid, $2)",
            &[&t3b, &now_exp],
        )?
        .try_get(0)?;
    admit_tx.commit()?;
    assert_eq!(q_cnt, 1);
    assert_eq!(p_cnt, 1);

    // 4. Seal valid epoch 1 checkpoint matching T3 ledger prefix (seq3)
    let seq3: i64 = su
        .query_one(
            "SELECT seq FROM atago.append_only_ledger WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
            &[&t3b, &ev3.as_slice()],
        )?
        .get(0);
    let frontier1 = t_old + 4_000_000;
    let offline_win: i64 = 86_400_000_000;
    let cp_items = vec![EpochCheckpointItem {
        item_id: item_kopi,
        positive_scaled: 10_000,
        negative_scaled: 30_000,
        net_stock_scaled: -20_000,
        oversell_flag: true,
    }];
    let cp_sales = vec![
        EpochCheckpointSale {
            sale_event_id: EventId::from_bytes(ev2),
            state: EpochCheckpointSaleState::Active,
            sale_payload: Some(p2.clone()),
        },
        EpochCheckpointSale {
            sale_event_id: EventId::from_bytes(ev1),
            state: EpochCheckpointSaleState::Reversed,
            sale_payload: None,
        },
    ];
    let cp_hash = compute_checkpoint_snapshot_hash(
        &EpochSnapshotHeader {
            tenant_id: &t3,
            projector_name: "pos_m1_catalog",
            epoch_seq: 1,
            frontier_us: frontier1,
            offline_window_us: offline_win,
            last_server_seq: u64::try_from(seq3)?,
        },
        &cp_items,
        &cp_sales,
    )?;

    let mut cp_tx = su.transaction()?;
    cp_tx.batch_execute("SET LOCAL ROLE atago_projector")?;
    let _: String = cp_tx
        .query_one(
            "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
            &[&s_admit_t3.as_slice()],
        )?
        .try_get(0)?;
    cp_tx.execute(
        "INSERT INTO atago.projection_epoch_checkpoints \
         (tenant_id, projector_name, epoch_seq, frontier_us, offline_window_us, last_server_seq, snapshot_hash, sealed_at_us) \
         VALUES (encode($1::bytea, 'hex')::uuid, 'pos_m1_catalog', 1, $2, $3, $4, $5, $6)",
        &[&t3b, &frontier1, &offline_win, &seq3, &cp_hash.as_bytes().as_slice(), &now_exp],
    )?;
    cp_tx.execute(
        "INSERT INTO atago.projection_epoch_checkpoint_items \
         (tenant_id, projector_name, epoch_seq, item_id, positive_scaled, negative_scaled, net_stock_scaled, oversell_flag) \
         VALUES (encode($1::bytea, 'hex')::uuid, 'pos_m1_catalog', 1, encode($2::bytea, 'hex')::uuid, 10000, 30000, -20000, true)",
        &[&t3b, &item_kopi.as_bytes().as_slice()],
    )?;
    cp_tx.execute(
        "INSERT INTO atago.projection_epoch_checkpoint_sales \
         (tenant_id, projector_name, epoch_seq, sale_event_id, sale_state, sale_payload) VALUES \
         (encode($1::bytea, 'hex')::uuid, 'pos_m1_catalog', 1, encode($2::bytea, 'hex')::uuid, 'ACTIVE', $3), \
         (encode($1::bytea, 'hex')::uuid, 'pos_m1_catalog', 1, encode($4::bytea, 'hex')::uuid, 'REVERSED', NULL)",
        &[&t3b, &ev2.as_slice(), &p2.as_slice(), &ev1.as_slice()],
    )?;
    cp_tx.commit()?;

    let mut auditor = connect_as("atago_auditor")?;
    let snap = load_tenant_audit_snapshot(
        &mut auditor,
        &AuditorSession {
            session_id: s_aud_t3,
            tenant_id: t3,
        },
    )?;
    assert_eq!(snap.quarantine_expirations.len(), 1);
    assert_eq!(snap.pending_expirations.len(), 1);
    assert_eq!(snap.epoch_checkpoints.len(), 1);
    assert!(snap.active_pending_timestamps.is_empty());
    assert!(snap.active_releasable_quarantine_timestamps.is_empty());

    let opts = AuditOptions::default();
    let report = verify_audit_snapshot(&snap, &opts)?;
    assert_eq!(report.total_ledger_events, 3);

    // 5. Negative test: tampered snapshot_hash on epoch 2 fails closed with EpochCheckpointViolation
    let tampered_hash = [0xAA_u8; HASH_LEN];
    let mut bad_cp_tx = su.transaction()?;
    bad_cp_tx.batch_execute("SET LOCAL ROLE atago_projector")?;
    let _: String = bad_cp_tx
        .query_one(
            "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
            &[&s_admit_t3.as_slice()],
        )?
        .try_get(0)?;
    bad_cp_tx.execute(
        "INSERT INTO atago.projection_epoch_checkpoints \
         (tenant_id, projector_name, epoch_seq, frontier_us, offline_window_us, last_server_seq, snapshot_hash, sealed_at_us) \
         VALUES (encode($1::bytea, 'hex')::uuid, 'pos_m1_catalog', 2, $2, $3, $4, $5, $6)",
        &[
            &t3b,
            &(frontier1 + 1_000_000),
            &offline_win,
            &seq3,
            &tampered_hash.as_slice(),
            &(now_exp + 10_000_000_000),
        ],
    )?;
    bad_cp_tx.commit()?;
    let bad_snap = load_tenant_audit_snapshot(
        &mut auditor,
        &AuditorSession {
            session_id: s_aud_t3,
            tenant_id: t3,
        },
    )?;
    let err = verify_audit_snapshot(&bad_snap, &opts)
        .err()
        .ok_or("expected EpochCheckpointViolation on tampered checkpoint")?;
    assert!(matches!(err, AuditorError::EpochCheckpointViolation { .. }));
    Ok(())
}

fn encode_test_journal_payload(
    actor_id: [u8; UUID_LEN],
    event_type: &str,
    reversal_of: Option<[u8; UUID_LEN]>,
    entries: &[([u8; UUID_LEN], &str, &str, u64)],
) -> TestResult<Vec<u8>> {
    let mut cbor_list = Vec::with_capacity(entries.len());
    for (eid, acct, side, amt) in entries {
        cbor_list.push(vec![
            (KEY_ENTRY_ID, CborValue::Bytes(eid.as_slice())),
            (KEY_ACCOUNT_CODE, CborValue::Text(acct)),
            (KEY_DIRECTION, CborValue::Text(side)),
            (KEY_AMOUNT_MINOR, CborValue::Uint(*amt)),
        ]);
    }
    let mut map = vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_slice())),
        (KEY_ENTRIES, CborValue::MapList(cbor_list)),
    ];
    if let Some(ref parent) = reversal_of {
        map.push((KEY_REVERSAL_OF, CborValue::Bytes(parent.as_slice())));
    }
    let body = encode(&CborValue::Map(map))?;
    Ok(encode_validated_payload(
        MIN_SCHEMA_VERSION,
        event_type,
        &body,
        &ActorId::from_bytes(actor_id),
    )?)
}

fn verify_adr0135_10a_v2_checkpoints_lww_and_revoked_quarantine(su: &mut Client) -> TestResult {
    let t4 = id_n(0x00, 0x04);
    let t4b: &[u8] = &t4;
    let seal_k1 = SigningKey::from_bytes(&[0x16u8; 32]);
    let s1_pub = seal_k1.verifying_key().to_bytes();

    su.execute(
        "INSERT INTO atago.tenants (tenant_id, name, vault_tier_policy, web_virtual_terminal_enabled)          VALUES (encode($1::bytea, 'hex')::uuid, 'Warung Audit 10A', 'STANDARD', false) ON CONFLICT DO NOTHING",
        &[&t4b],
    )?;
    su.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub, is_active) VALUES ('seal_10a_v1', $1, true) ON CONFLICT (key_id) DO NOTHING",
        &[&s1_pub.as_slice()],
    )?;

    let d4_main = id_n(0x4d, 0x01);
    let d4_main_ed = SigningKey::from_bytes(&[0x63u8; 32]);
    let d4_main_ml = SoftwareMldsa65DeviceSigner::new(
        DeviceId::from_bytes(d4_main),
        Zeroizing::new([0x73u8; MLDSA65_SEED_LEN]),
    )?;
    let d4_rev = id_n(0x4d, 0x02);
    let d4_rev_ed = SigningKey::from_bytes(&[0x64u8; 32]);
    let d4_rev_ml = SoftwareMldsa65DeviceSigner::new(
        DeviceId::from_bytes(d4_rev),
        Zeroizing::new([0x74u8; MLDSA65_SEED_LEN]),
    )?;

    for (did, ed_pub, ml_pub, status) in [
        (
            d4_main,
            d4_main_ed.verifying_key().to_bytes(),
            d4_main_ml.public_key_bytes(),
            "ACTIVE",
        ),
        (
            d4_rev,
            d4_rev_ed.verifying_key().to_bytes(),
            d4_rev_ml.public_key_bytes(),
            "REVOKED",
        ),
    ] {
        su.execute(
            "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, status, lease_expires_at, device_kind)              VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, $5, now() + interval '7 days', 'OFFLINE_VAULT')",
            &[&t4b, &did.as_slice(), &ed_pub.as_slice(), &ml_pub.as_slice(), &status],
        )?;
    }

    let a4_cashier = id_n(0x4a, 0x01);
    let a4_cashier_ed = SigningKey::from_bytes(&[0x83u8; 32]);
    let a4_owner = id_n(0x4a, 0x02);
    let a4_owner_ed = SigningKey::from_bytes(&[0x84u8; 32]);
    for (aid, ed_pub, role) in [
        (
            a4_cashier,
            a4_cashier_ed.verifying_key().to_bytes(),
            "CASHIER",
        ),
        (a4_owner, a4_owner_ed.verifying_key().to_bytes(), "OWNER"),
    ] {
        su.execute(
            "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status, role_name)              VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE', $4)",
            &[&t4b, &aid.as_slice(), &ed_pub.as_slice(), &role],
        )?;
    }

    let s_admit_t4 = id_n(0x45, 0x01);
    let s_aud_t4 = id_n(0x45, 0x02);
    for (sid, role) in [(s_admit_t4, "WORKER"), (s_aud_t4, "AUDITOR")] {
        su.execute(
            "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at)              VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,                      encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, $5, now() + interval '1 hour')",
            &[&sid.as_slice(), &t4b, &d4_main.as_slice(), &a4_owner.as_slice(), &role],
        )?;
    }

    let t_base: i64 = 1_710_000_000_000_000;
    let item_id = ItemId::from_bytes(id_n(0x4c, 0x01));
    let actor_cashier = ActorId::from_bytes(a4_cashier);

    let ev1 = id_n(0x4e, 0x01);
    let p1 = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: actor_cashier,
        item_id,
        sku: Some("BERAS-5KG".to_owned()),
        item_name: Some("Beras 5Kg".to_owned()),
        selling_price_minor: Some(68_000),
        cost_price_minor: Some(62_000),
        payout_minor: None,
        is_active: Some(true),
    })?;
    let (lh1, dh1) = insert_raw_and_apply(
        su,
        &RawInboxAndApplySpec {
            tenant_id: t4,
            admit_session_id: s_admit_t4,
            device_id: d4_main,
            device_ed: &d4_main_ed,
            device_mldsa: &d4_main_ml,
            device_prev_hash: GENESIS_DEVICE_HEAD,
            actor_ed: &a4_cashier_ed,
            approver: None,
            event_id: ev1,
            occurred_at_us: t_base + 1_000_000,
            payload: &p1,
            reversal_of: None,
            quarantine_reason: None,
            entries: &[],
            decision: Decision::AdmitLedger,
            prev_ledger_hash: [0u8; HASH_LEN],
            seal_key_id: "seal_10a_v1",
            seal_key: &seal_k1,
            journal_policy: "FORBIDDEN",
        },
    )?;

    let ev2 = id_n(0x4e, 0x02);
    let p2 = encode_catalog_price_update_payload(&CatalogPriceUpdateSpec {
        actor_id: actor_cashier,
        item_id,
        selling_price_minor: Some(70_000),
        cost_price_minor: None,
        payout_minor: None,
        is_active: None,
    })?;
    let (lh2, dh2) = insert_raw_and_apply(
        su,
        &RawInboxAndApplySpec {
            tenant_id: t4,
            admit_session_id: s_admit_t4,
            device_id: d4_main,
            device_ed: &d4_main_ed,
            device_mldsa: &d4_main_ml,
            device_prev_hash: dh1,
            actor_ed: &a4_cashier_ed,
            approver: Some((a4_owner, &a4_owner_ed)),
            event_id: ev2,
            occurred_at_us: t_base + 2_000_000,
            payload: &p2,
            reversal_of: None,
            quarantine_reason: None,
            entries: &[],
            decision: Decision::AdmitLedger,
            prev_ledger_hash: lh1,
            seal_key_id: "seal_10a_v1",
            seal_key: &seal_k1,
            journal_policy: "FORBIDDEN",
        },
    )?;

    let ev3 = id_n(0x4e, 0x03);
    let e3_lines = [
        (id_n(0x4f, 0x01), "LISTRIK", DIRECTION_DEBIT, 40_000_u64),
        (id_n(0x4f, 0x02), "CASH", DIRECTION_CREDIT, 40_000_u64),
    ];
    let p3 = encode_test_journal_payload(a4_cashier, "expense", None, &e3_lines)?;
    let (lh3, dh3) = insert_raw_and_apply(
        su,
        &RawInboxAndApplySpec {
            tenant_id: t4,
            admit_session_id: s_admit_t4,
            device_id: d4_main,
            device_ed: &d4_main_ed,
            device_mldsa: &d4_main_ml,
            device_prev_hash: dh2,
            actor_ed: &a4_cashier_ed,
            approver: None,
            event_id: ev3,
            occurred_at_us: t_base + 3_000_000,
            payload: &p3,
            reversal_of: None,
            quarantine_reason: None,
            entries: &e3_lines,
            decision: Decision::AdmitLedger,
            prev_ledger_hash: lh2,
            seal_key_id: "seal_10a_v1",
            seal_key: &seal_k1,
            journal_policy: "REQUIRED",
        },
    )?;

    let ev4 = id_n(0x4e, 0x04);
    let e4_lines = [
        (id_n(0x4f, 0x03), "CASH", DIRECTION_DEBIT, 40_000_u64),
        (id_n(0x4f, 0x04), "LISTRIK", DIRECTION_CREDIT, 40_000_u64),
    ];
    let p4 = encode_test_journal_payload(a4_cashier, "expense_reversal", Some(ev3), &e4_lines)?;
    let (lh4, dh4) = insert_raw_and_apply(
        su,
        &RawInboxAndApplySpec {
            tenant_id: t4,
            admit_session_id: s_admit_t4,
            device_id: d4_main,
            device_ed: &d4_main_ed,
            device_mldsa: &d4_main_ml,
            device_prev_hash: dh3,
            actor_ed: &a4_cashier_ed,
            approver: Some((a4_owner, &a4_owner_ed)),
            event_id: ev4,
            occurred_at_us: t_base + 4_000_000,
            payload: &p4,
            reversal_of: Some(ev3),
            quarantine_reason: None,
            entries: &e4_lines,
            decision: Decision::AdmitLedger,
            prev_ledger_hash: lh3,
            seal_key_id: "seal_10a_v1",
            seal_key: &seal_k1,
            journal_policy: "REQUIRED",
        },
    )?;

    // Park a REVOKED_OR_STALE_DEVICE quarantined event at t_base + 5_000_000
    let ev_q = id_n(0x4e, 0x05);
    let p_q = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: actor_cashier,
        item_id,
        sku: None,
        item_name: Some("Beras Abaikan".to_owned()),
        selling_price_minor: None,
        cost_price_minor: None,
        payout_minor: None,
        is_active: None,
    })?;
    let _ = insert_raw_and_apply(
        su,
        &RawInboxAndApplySpec {
            tenant_id: t4,
            admit_session_id: s_admit_t4,
            device_id: d4_rev,
            device_ed: &d4_rev_ed,
            device_mldsa: &d4_rev_ml,
            device_prev_hash: GENESIS_DEVICE_HEAD,
            actor_ed: &a4_cashier_ed,
            approver: None,
            event_id: ev_q,
            occurred_at_us: t_base + 5_000_000,
            payload: &p_q,
            reversal_of: None,
            quarantine_reason: Some("REVOKED_OR_STALE_DEVICE"),
            entries: &[],
            decision: Decision::Quarantine,
            prev_ledger_hash: [0u8; HASH_LEN],
            seal_key_id: "seal_10a_v1",
            seal_key: &seal_k1,
            journal_policy: "FORBIDDEN",
        },
    )?;

    let seq4: i64 = su
        .query_one(
            "SELECT seq FROM atago.append_only_ledger WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
            &[&t4b, &ev4.as_slice()],
        )?
        .get(0);
    let frontier1 = t_base + 5_000_000;
    let offline_win: i64 = 86_400_000_000;
    let sealed_at_1 = frontier1 + QUARANTINE_TTL_MICROS;
    let cat_rows = vec![EpochCheckpointCatalogEntry {
        item_id,
        sku: Some("BERAS-5KG".to_owned()),
        sku_hlc_us: t_base + 1_000_000,
        sku_event_id: EventId::from_bytes(ev1),
        item_name: Some("Beras 5Kg".to_owned()),
        item_name_hlc_us: t_base + 1_000_000,
        item_name_event_id: EventId::from_bytes(ev1),
        selling_price_minor: Some(70_000),
        price_hlc_us: t_base + 2_000_000,
        price_event_id: EventId::from_bytes(ev2),
        is_active: true,
        is_active_hlc_us: t_base + 1_000_000,
        is_active_event_id: EventId::from_bytes(ev1),
    }];
    let cost_rows = vec![EpochCheckpointCostEntry {
        item_id,
        cost_price_minor: Some(62_000),
        selling_price_minor: Some(70_000),
        margin_minor: Some(8_000),
        payout_minor: 0,
        cost_hlc_us: t_base + 1_000_000,
        cost_event_id: EventId::from_bytes(ev1),
        price_hlc_us: t_base + 2_000_000,
        price_event_id: EventId::from_bytes(ev2),
        payout_hlc_us: 0,
        payout_event_id: EventId::from_bytes([0u8; UUID_LEN]),
    }];
    let j_rows = vec![
        EpochCheckpointJournalEvent {
            event_id: EventId::from_bytes(ev3),
            state: EpochCheckpointSaleState::Reversed,
            entries: vec![],
        },
        EpochCheckpointJournalEvent {
            event_id: EventId::from_bytes(ev4),
            state: EpochCheckpointSaleState::Active,
            entries: vec![
                EpochCheckpointJournalRow {
                    account_code: "CASH".to_owned(),
                    direction: DIRECTION_DEBIT.to_owned(),
                    amount_minor: 40_000,
                },
                EpochCheckpointJournalRow {
                    account_code: "LISTRIK".to_owned(),
                    direction: DIRECTION_CREDIT.to_owned(),
                    amount_minor: 40_000,
                },
            ],
        },
    ];
    let hdr1 = EpochSnapshotHeader {
        tenant_id: &t4,
        projector_name: "pos_m1_catalog",
        epoch_seq: 1,
        frontier_us: frontier1,
        offline_window_us: offline_win,
        last_server_seq: u64::try_from(seq4)?,
    };
    let h_v1 = compute_checkpoint_snapshot_hash(&hdr1, &[], &[])?;
    let h_v2 =
        compute_checkpoint_snapshot_hash_v2(&hdr1, &[], &[], &cat_rows, &cost_rows, &j_rows)?;

    let mut cp_tx = su.transaction()?;
    cp_tx.batch_execute("SET LOCAL ROLE atago_projector")?;
    let _: String = cp_tx
        .query_one(
            "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
            &[&s_admit_t4.as_slice()],
        )?
        .try_get(0)?;
    cp_tx.execute(
        "INSERT INTO atago.projection_epoch_checkpoints          (tenant_id, projector_name, epoch_seq, frontier_us, offline_window_us, last_server_seq, snapshot_hash, sealed_at_us, snapshot_hash_v2)          VALUES (encode($1::bytea, 'hex')::uuid, 'pos_m1_catalog', 1, $2, $3, $4, $5, $6, $7)",
        &[
            &t4b,
            &frontier1,
            &offline_win,
            &seq4,
            &h_v1.as_bytes().as_slice(),
            &sealed_at_1,
            &h_v2.as_bytes().as_slice(),
        ],
    )?;
    cp_tx.execute(
        "INSERT INTO atago.projection_epoch_checkpoint_catalog          (tenant_id, projector_name, epoch_seq, item_id, sku, sku_hlc_us, sku_event_id,           item_name, item_name_hlc_us, item_name_event_id, selling_price_minor, price_hlc_us, price_event_id,           is_active, is_active_hlc_us, is_active_event_id)          VALUES (encode($1::bytea, 'hex')::uuid, 'pos_m1_catalog', 1, encode($2::bytea, 'hex')::uuid,                  'BERAS-5KG', $3, $4, 'Beras 5Kg', $3, $4, 70000, $5, $6, true, $3, $4)",
        &[
            &t4b,
            &item_id.as_bytes().as_slice(),
            &(t_base + 1_000_000),
            &ev1.as_slice(),
            &(t_base + 2_000_000),
            &ev2.as_slice(),
        ],
    )?;
    cp_tx.execute(
        "INSERT INTO atago.projection_epoch_checkpoint_costs          (tenant_id, projector_name, epoch_seq, item_id, cost_price_minor, selling_price_minor, margin_minor, payout_minor,           cost_hlc_us, cost_event_id, price_hlc_us, price_event_id, payout_hlc_us, payout_event_id)          VALUES (encode($1::bytea, 'hex')::uuid, 'pos_m1_catalog', 1, encode($2::bytea, 'hex')::uuid,                  62000, 70000, 8000, 0, $3, $4, $5, $6, 0, $7)",
        &[
            &t4b,
            &item_id.as_bytes().as_slice(),
            &(t_base + 1_000_000),
            &ev1.as_slice(),
            &(t_base + 2_000_000),
            &ev2.as_slice(),
            &[0u8; UUID_LEN].as_slice(),
        ],
    )?;
    cp_tx.execute(
        "INSERT INTO atago.projection_epoch_checkpoint_journals          (tenant_id, projector_name, epoch_seq, event_id, journal_state, entries) VALUES          (encode($1::bytea, 'hex')::uuid, 'pos_m1_catalog', 1, encode($2::bytea, 'hex')::uuid, 'REVERSED', '[]'::jsonb),          (encode($1::bytea, 'hex')::uuid, 'pos_m1_catalog', 1, encode($3::bytea, 'hex')::uuid, 'ACTIVE',           '[{\"account_code\":\"CASH\",\"direction\":\"DEBIT\",\"amount_minor\":40000},{\"account_code\":\"LISTRIK\",\"direction\":\"CREDIT\",\"amount_minor\":40000}]'::jsonb)",
        &[&t4b, &ev3.as_slice(), &ev4.as_slice()],
    )?;
    cp_tx.commit()?;

    let mut auditor = connect_as("atago_auditor")?;
    let (snap4, cp_v2_4) = load_tenant_audit_snapshot_with_v2(
        &mut auditor,
        &AuditorSession {
            session_id: s_aud_t4,
            tenant_id: t4,
        },
    )?;
    assert_eq!(cp_v2_4.len(), 1);
    assert!(
        snap4
            .active_releasable_quarantine_timestamps
            .iter()
            .any(|q| q.event_id == ev_q),
        "REVOKED_OR_STALE_DEVICE event must appear in active_releasable_quarantine_timestamps"
    );
    let rep4 = verify_audit_snapshot_v2(&snap4, &cp_v2_4, &AuditOptions::default())?;
    assert_eq!(rep4.total_ledger_events, 4);

    // Negative DB trigger test: frontier past REVOKED_OR_STALE_DEVICE event is rejected
    {
        let mut neg_tx = su.transaction()?;
        neg_tx.batch_execute("SET LOCAL ROLE atago_projector")?;
        let _: String = neg_tx
            .query_one(
                "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
                &[&s_admit_t4.as_slice()],
            )?
            .try_get(0)?;
        let res = neg_tx.execute(
            "INSERT INTO atago.projection_epoch_checkpoints              (tenant_id, projector_name, epoch_seq, frontier_us, offline_window_us, last_server_seq, snapshot_hash, sealed_at_us, snapshot_hash_v2)              VALUES (encode($1::bytea, 'hex')::uuid, 'pos_m1_catalog', 2, $2, $3, $4, $5, $6, $5)",
            &[
                &t4b,
                &(frontier1 + 1_000_000),
                &offline_win,
                &seq4,
                &[0xBBu8; HASH_LEN].as_slice(),
                &(sealed_at_1 + 2_000_000),
            ],
        );
        assert!(
            res.is_err(),
            "frontier past REVOKED_OR_STALE_DEVICE must fail in DB trigger"
        );
    }

    // Negative verifier & CLI test: valid epoch 2 coordinate advance with tampered snapshot_hash_v2
    let ev5 = id_n(0x4e, 0x06);
    let p5 = encode_catalog_price_update_payload(&CatalogPriceUpdateSpec {
        actor_id: actor_cashier,
        item_id,
        selling_price_minor: Some(71_000),
        cost_price_minor: None,
        payout_minor: None,
        is_active: None,
    })?;
    let _ = insert_raw_and_apply(
        su,
        &RawInboxAndApplySpec {
            tenant_id: t4,
            admit_session_id: s_admit_t4,
            device_id: d4_main,
            device_ed: &d4_main_ed,
            device_mldsa: &d4_main_ml,
            device_prev_hash: dh4,
            actor_ed: &a4_cashier_ed,
            approver: Some((a4_owner, &a4_owner_ed)),
            event_id: ev5,
            occurred_at_us: t_base + 6_000_000,
            payload: &p5,
            reversal_of: None,
            quarantine_reason: None,
            entries: &[],
            decision: Decision::AdmitLedger,
            prev_ledger_hash: lh4,
            seal_key_id: "seal_10a_v1",
            seal_key: &seal_k1,
            journal_policy: "FORBIDDEN",
        },
    )?;
    let seq5: i64 = su
        .query_one(
            "SELECT seq FROM atago.append_only_ledger WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid",
            &[&t4b, &ev5.as_slice()],
        )?
        .get(0);
    let hdr2 = EpochSnapshotHeader {
        tenant_id: &t4,
        projector_name: "pos_m1_catalog",
        epoch_seq: 2,
        frontier_us: frontier1,
        offline_window_us: offline_win,
        last_server_seq: u64::try_from(seq5)?,
    };
    let h2_v1 = compute_checkpoint_snapshot_hash(&hdr2, &[], &[])?;
    let tampered_v2 = [0xCCu8; HASH_LEN];

    let mut bad_tx = su.transaction()?;
    bad_tx.batch_execute("SET LOCAL ROLE atago_projector")?;
    let _: String = bad_tx
        .query_one(
            "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
            &[&s_admit_t4.as_slice()],
        )?
        .try_get(0)?;
    bad_tx.execute(
        "INSERT INTO atago.projection_epoch_checkpoints          (tenant_id, projector_name, epoch_seq, frontier_us, offline_window_us, last_server_seq, snapshot_hash, sealed_at_us, snapshot_hash_v2)          VALUES (encode($1::bytea, 'hex')::uuid, 'pos_m1_catalog', 2, $2, $3, $4, $5, $6, $7)",
        &[
            &t4b,
            &frontier1,
            &offline_win,
            &seq5,
            &h2_v1.as_bytes().as_slice(),
            &(sealed_at_1 + 1_000_000),
            &tampered_v2.as_slice(),
        ],
    )?;
    bad_tx.commit()?;

    let (bad_snap, bad_cp_v2) = load_tenant_audit_snapshot_with_v2(
        &mut auditor,
        &AuditorSession {
            session_id: s_aud_t4,
            tenant_id: t4,
        },
    )?;
    let err_v2 = verify_audit_snapshot_v2(&bad_snap, &bad_cp_v2, &AuditOptions::default())
        .err()
        .ok_or("expected EpochCheckpointViolation on tampered V2 hash")?;
    assert!(matches!(
        err_v2,
        AuditorError::EpochCheckpointViolation { .. }
    ));

    let (pg_host, pg_port, pg_db) = parse_pg_conn_parts(&db_url()?)?;
    let bin = env!("CARGO_BIN_EXE_atago-auditor");
    let out_bad_v2 = Command::new(bin)
        .args([
            "audit-once",
            "--db-host",
            &pg_host,
            "--db-port",
            &pg_port,
            "--db-name",
            &pg_db,
            "--db-user",
            "atago_auditor",
            "--db-ssl-mode",
            "disable",
            "--tenant-id",
            &hex_bytes(&t4),
            "--session-id",
            &hex_bytes(&s_aud_t4),
        ])
        .output()?;
    assert!(!out_bad_v2.status.success());
    Ok(())
}
