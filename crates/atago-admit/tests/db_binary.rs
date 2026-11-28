//! End-to-end PostgreSQL integration test for the `atago-admit` binary in `--once` mode
//! (Step 6G-4, ADR-0100, ADR-0101).
//!
//! Run through `scripts/test_db_worker.sh` with `--features insecure-test-seal-key`.

#[cfg(feature = "insecure-test-seal-key")]
mod db_binary_tests {
    use std::process::Command;

    use atago_core::cbor::{encode, CborValue};
    use atago_core::constants::{
        DIRECTION_CREDIT, DIRECTION_DEBIT, KEY_ACCOUNT_CODE, KEY_ACTOR_ID, KEY_AMOUNT_MINOR,
        KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, MIN_SCHEMA_VERSION, MLDSA65_RND_LEN,
    };
    use atago_core::error::DomainError;
    use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
    use atago_core::payload::encode_validated_payload;
    use atago_core::ports::EntropyPort;
    use atago_core::preimage::device_preimage;
    use atago_core::signer::{DeviceMldsaSignerPort, SoftwareMldsa65DeviceSigner};
    use ed25519_dalek::{Signer, SigningKey};
    use postgres::{Client, NoTls};
    use zeroize::Zeroizing;

    const BIN: &str = env!("CARGO_BIN_EXE_atago-admit");
    const SEAL_KEY_ID: &str = "test-seal-6g4";
    // NOT-SECRET: fixed test seed for TestFileSealSigner in the 6G-4 worker E2E test.
    // Used only in this test; the hex form appears below as SEAL_SEED_HEX.
    const SEAL_SEED: [u8; 32] = [0x64; 32];
    const SEAL_SEED_HEX: &str = "6464646464646464646464646464646464646464646464646464646464646464";
    const OWNER_SEED: [u8; 32] = [0xB0; 32];
    const DEVICE_ED_SEED: [u8; 32] = [0xB1; 32];
    const DEVICE_MLDSA_SEED: [u8; 32] = [0xB2; 32];
    const DEVICE_MLDSA_RND: [u8; MLDSA65_RND_LEN] = [0xB3; MLDSA65_RND_LEN];
    const ACTOR_ED_SEED: [u8; 32] = [0xB4; 32];
    const CERT_VALIDITY_US: i64 = 3_600_000_000;
    const SALE_AMOUNT_MINOR: u64 = 5_000;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct FixedEntropy([u8; MLDSA65_RND_LEN]);

    impl EntropyPort for FixedEntropy {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
            out.copy_from_slice(&self.0);
            Ok(())
        }
    }

    fn hex_lower(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn micros_now() -> Result<i64, Box<dyn std::error::Error>> {
        let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
        Ok(i64::try_from(d.as_micros())?)
    }

    #[test]
    #[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
    fn binary_once_processes_valid_event_and_evicts_inactive_second_tenant() -> TestResult {
        let host = std::env::var("PGHOST")?;
        let port = std::env::var("PGPORT")?;
        let dbname = std::env::var("PGDATABASE")?;
        let url = std::env::var("ATAGO_TEST_DATABASE_URL")?;

        let mut admin = Client::connect(&url, NoTls)?;
        admin.batch_execute(
            "TRUNCATE atago.append_only_ledger, atago.ledger_entries, \
             atago.pending_causal_events, atago.quarantined_deltas, \
             atago.tenant_chain_heads, atago.sync_inbox, atago.capability_certs, \
             atago.sessions, atago.actors, atago.tenant_devices, \
             atago.tenants, atago.server_seal_keys CASCADE",
        )?;

        let tenant_ok = [0x61u8; 16];
        let tenant_bad = [0x62u8; 16];
        let device_id = [0x63u8; 16];
        let actor_id = [0x64u8; 16];
        let cert_id = [0x65u8; 16];
        let session_ok = [0x66u8; 16];
        let session_bad = [0x67u8; 16];
        let event_id = [0x68u8; 16];
        let entry_dr = [0x69u8; 16];
        let entry_cr = [0x6au8; 16];

        let owner_key = SigningKey::from_bytes(&OWNER_SEED);
        let owner_pub = owner_key.verifying_key().to_bytes();
        let dev_ed_pub = SigningKey::from_bytes(&DEVICE_ED_SEED)
            .verifying_key()
            .to_bytes();
        let actor_ed_pub = SigningKey::from_bytes(&ACTOR_ED_SEED)
            .verifying_key()
            .to_bytes();
        let mldsa_signer = SoftwareMldsa65DeviceSigner::new(
            DeviceId::from_bytes(device_id),
            Zeroizing::new(DEVICE_MLDSA_SEED),
        )?;
        let dev_mldsa_pub = mldsa_signer.public_key_bytes();
        let seal_pub = SigningKey::from_bytes(&SEAL_SEED)
            .verifying_key()
            .to_bytes();

        let now_us = micros_now()?;
        let cert_cbor = encode(&CborValue::Map(vec![
            ("schema", CborValue::Uint(1)),
            ("tenant_id", CborValue::Bytes(&tenant_ok)),
            ("actor_id", CborValue::Bytes(&actor_id)),
            ("actions", CborValue::TextList(vec!["sale"])),
            (
                "not_before",
                CborValue::Uint(u64::try_from(now_us - CERT_VALIDITY_US)?),
            ),
            (
                "not_after",
                CborValue::Uint(u64::try_from(now_us + CERT_VALIDITY_US)?),
            ),
        ]))?;
        let mut cap_msg = b"ATAGO_CAP_CERT_V1:".to_vec();
        cap_msg.extend_from_slice(&cert_cbor);
        let cert_sig = owner_key.sign(&cap_msg).to_bytes();

        let entries = CborValue::MapList(vec![
            vec![
                (KEY_ENTRY_ID, CborValue::Bytes(&entry_dr)),
                (KEY_ACCOUNT_CODE, CborValue::Text("CASH")),
                (KEY_DIRECTION, CborValue::Text(DIRECTION_DEBIT)),
                (KEY_AMOUNT_MINOR, CborValue::Uint(SALE_AMOUNT_MINOR)),
            ],
            vec![
                (KEY_ENTRY_ID, CborValue::Bytes(&entry_cr)),
                (KEY_ACCOUNT_CODE, CborValue::Text("SALES")),
                (KEY_DIRECTION, CborValue::Text(DIRECTION_CREDIT)),
                (KEY_AMOUNT_MINOR, CborValue::Uint(SALE_AMOUNT_MINOR)),
            ],
        ]);
        let body_cbor = encode(&CborValue::Map(vec![
            (KEY_ACTOR_ID, CborValue::Bytes(&actor_id)),
            (KEY_ENTRIES, entries),
        ]))?;
        let payload = encode_validated_payload(
            MIN_SCHEMA_VERSION,
            "sale",
            &body_cbor,
            &ActorId::from_bytes(actor_id),
        )?;
        let preimage = device_preimage(
            &DeviceId::from_bytes(device_id),
            &EventId::from_bytes(event_id),
            &Hash32::ZERO,
            now_us,
            &payload,
        );
        let sig_dev = SigningKey::from_bytes(&DEVICE_ED_SEED)
            .sign(&preimage)
            .to_bytes();
        let sig_actor = SigningKey::from_bytes(&ACTOR_ED_SEED)
            .sign(&preimage)
            .to_bytes();
        let mut entropy = FixedEntropy(DEVICE_MLDSA_RND);
        let sig_mldsa = mldsa_signer.sign_device_preimage_mldsa65(&preimage, &mut entropy)?;

        let (t_ok, t_bad, d_b, a_b, c_b, s_ok) = (
            tenant_ok.as_slice(),
            tenant_bad.as_slice(),
            device_id.as_slice(),
            actor_id.as_slice(),
            cert_id.as_slice(),
            session_ok.as_slice(),
        );
        admin.execute(
            "INSERT INTO atago.tenants (tenant_id, name) VALUES \
             (encode($1::bytea, 'hex')::uuid, '6G4 OK'), \
             (encode($2::bytea, 'hex')::uuid, '6G4 Evict') ON CONFLICT DO NOTHING",
            &[&t_ok, &t_bad],
        )?;
        let sp_b = seal_pub.as_slice();
        admin.execute(
            "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub) VALUES ($1, $2) \
             ON CONFLICT (key_id) DO NOTHING",
            &[&SEAL_KEY_ID, &sp_b],
        )?;
        let (dp_b, mp_b, ap_b) = (
            dev_ed_pub.as_slice(),
            dev_mldsa_pub.as_slice(),
            actor_ed_pub.as_slice(),
        );
        admin.execute(
            "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, \
             status, lease_expires_at) VALUES \
             (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, \
              'ACTIVE', now() + interval '1 day')",
            &[&t_ok, &d_b, &dp_b, &mp_b],
        )?;
        admin.execute(
            "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) VALUES \
             (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE')",
            &[&t_ok, &a_b, &ap_b],
        )?;
        let (cc_b, cs_b) = (cert_cbor.as_slice(), cert_sig.as_slice());
        admin.execute(
            "INSERT INTO atago.capability_certs (tenant_id, cert_id, subject_actor_id, \
             cert_cbor, owner_sig_ed25519, issued_at) VALUES \
             (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
              encode($3::bytea, 'hex')::uuid, $4, $5, now())",
            &[&t_ok, &c_b, &a_b, &cc_b, &cs_b],
        )?;
        admin.execute(
            "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, \
             role_name, expires_at) VALUES \
             (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
              encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'WORKER', \
              now() + interval '1 hour')",
            &[&s_ok, &t_ok, &d_b, &a_b],
        )?;

        let (e_b, z_b, pl_b, sd_b, sm_b, sa_b) = (
            event_id.as_slice(),
            [0u8; 32].as_slice(),
            payload.as_slice(),
            sig_dev.as_slice(),
            sig_mldsa.as_slice(),
            sig_actor.as_slice(),
        );
        admin.execute(
            "INSERT INTO atago.sync_inbox (tenant_id, event_id, device_id, device_prev_hash, \
             occurred_at_us, payload, sig_ed25519, sig_mldsa65, sig_actor_ed25519, received_at) \
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                     encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7, $8, $9, now())",
            &[&t_ok, &e_b, &d_b, &z_b, &now_us, &pl_b, &sd_b, &sm_b, &sa_b],
        )?;

        let tmp = std::env::temp_dir().join(format!("atago-db-bin-{}", std::process::id()));
        std::fs::create_dir_all(&tmp)?;
        let cfg_path = tmp.join("worker.conf");
        let keys_path = tmp.join("owner_keys.conf");
        let seed_path = tmp.join("seal_seed.hex");

        let cfg_text = format!(
            "worker_id = bin-worker-6g4\n\
             seal_key_id = {SEAL_KEY_ID}\n\
             pending_alarm_max_count = 10\n\
             pending_alarm_max_age_secs = 60\n\
max_pending_per_tenant = 1000\n\
stuck_alarm_max_age_secs = 300\n\
             tenant = {} {}\n\
             event_type = sale schemas=1 step_up=no\n",
            hex_lower(&tenant_ok),
            hex_lower(&session_ok),
        );
        let keys_text = format!(
            "{} {}\n{} {}\n",
            hex_lower(&tenant_ok),
            hex_lower(&owner_pub),
            hex_lower(&tenant_bad),
            hex_lower(&owner_pub),
        );
        std::fs::write(&cfg_path, &cfg_text)?;
        std::fs::write(&keys_path, &keys_text)?;
        std::fs::write(&seed_path, format!("{SEAL_SEED_HEX}\n"))?;

        // Run 1: healthy single tenant -> exit 0, ledger row written.
        let out_ok = Command::new(BIN)
            .args([
                "--config",
                cfg_path.to_str().ok_or("utf8")?,
                "--owner-keys",
                keys_path.to_str().ok_or("utf8")?,
                "--test-seal-key-file",
                seed_path.to_str().ok_or("utf8")?,
                "--db-host",
                &host,
                "--db-port",
                &port,
                "--db-name",
                &dbname,
                "--db-user",
                "atago_admit",
                "--once",
            ])
            .output()?;
        assert!(
            out_ok.status.success(),
            "expected exit 0, stderr={}",
            String::from_utf8_lossy(&out_ok.stderr)
        );
        let ledger_count: i64 = admin
            .query_one(
                "SELECT count(*) FROM atago.append_only_ledger \
                 WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
                &[&t_ok],
            )?
            .try_get(0)?;
        assert_eq!(ledger_count, 1);

        // Run 2: add second tenant with unknown session -> exit 1 (evicted in --once mode).
        let cfg_two = format!(
            "{cfg_text}tenant = {} {}\n",
            hex_lower(&tenant_bad),
            hex_lower(&session_bad),
        );
        std::fs::write(&cfg_path, &cfg_two)?;
        let out_evict = Command::new(BIN)
            .args([
                "--config",
                cfg_path.to_str().ok_or("utf8")?,
                "--owner-keys",
                keys_path.to_str().ok_or("utf8")?,
                "--test-seal-key-file",
                seed_path.to_str().ok_or("utf8")?,
                "--db-host",
                &host,
                "--db-port",
                &port,
                "--db-name",
                &dbname,
                "--db-user",
                "atago_admit",
                "--once",
            ])
            .output()?;
        assert_eq!(out_evict.status.code(), Some(1));

        let _ = std::fs::remove_dir_all(&tmp);
        Ok(())
    }
}
