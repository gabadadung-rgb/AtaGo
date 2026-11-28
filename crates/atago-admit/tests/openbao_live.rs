//! Live integration tests against a temporary OpenBao Transit instance without
//! `insecure-test-seal-key` (Step 6G-5a, ADR-0098, ADR-0102).

use std::path::PathBuf;

use atago_admit::cli::{run_main, EXIT_RUNTIME_ERROR};
use atago_admit::openbao_seal_signer::OpenBaoSealSigner;
use atago_admit::signer::SealSigner;
use atago_core::decision::Decision;
use atago_core::ids::{DeviceId, EventId, Hash32};
use atago_core::seal::seal_preimage;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn decode_b64_32(encoded: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let bytes = encoded.trim().as_bytes();
    if bytes.len() != 44 || !bytes.ends_with(b"=") {
        return Err("panjang kunci publik base64 tidak 44 karakter".into());
    }
    let mut out = Vec::with_capacity(33);
    let (quads, _) = bytes.as_chunks::<4>();
    for &[c0, c1, c2, c3] in quads {
        let v0 = sextet(c0)?;
        let v1 = sextet(c1)?;
        out.push((v0 << 2) | (v1 >> 4));
        if c2 != b'=' {
            let v2 = sextet(c2)?;
            out.push((v1 << 4) | (v2 >> 2));
            if c3 != b'=' {
                let v3 = sextet(c3)?;
                out.push((v2 << 6) | v3);
            }
        }
    }
    let arr: [u8; 32] = out
        .as_slice()
        .try_into()
        .map_err(|_| "kunci publik harus tepat 32 byte")?;
    Ok(arr)
}

fn sextet(ch: u8) -> Result<u8, Box<dyn std::error::Error>> {
    B64_TABLE
        .iter()
        .position(|&b| b == ch)
        .and_then(|idx| u8::try_from(idx).ok())
        .ok_or_else(|| "karakter base64 tidak valid".into())
}

#[test]
#[ignore = "requires temporary OpenBao; run scripts/test_openbao_seal.sh"]
fn live_openbao_signs_all_canonical_seal_preimages_and_verifies_ed25519() -> TestResult {
    let url = std::env::var("ATAGO_TEST_OPENBAO_URL")?;
    let token_file = PathBuf::from(std::env::var("ATAGO_TEST_OPENBAO_TOKEN_FILE")?);
    let key_id = std::env::var("ATAGO_TEST_OPENBAO_KEY_ID")?;
    let pubkey_b64 = std::env::var("ATAGO_TEST_OPENBAO_PUBKEY_B64")?;

    let pubkey_bytes = decode_b64_32(&pubkey_b64)?;
    let verifying_key = VerifyingKey::from_bytes(&pubkey_bytes)?;

    let signer = OpenBaoSealSigner::from_paths(&url, None, &key_id, &token_file, None)?;
    assert_eq!(signer.key_id(), key_id);

    let tenant_id = [0x11u8; 16];
    let device_id = DeviceId::from_bytes([0x22u8; 16]);
    let event_id = EventId::from_bytes([0x33u8; 16]);
    let prev_hash = Hash32::from_bytes([0x44u8; 32]);
    let event_hash = Hash32::from_bytes([0x55u8; 32]);

    let cases = [
        (
            Decision::AdmitLedger,
            seal_preimage(
                Decision::AdmitLedger,
                &tenant_id,
                &device_id,
                &event_id,
                &prev_hash,
                &event_hash,
            ),
        ),
        (
            Decision::Quarantine,
            seal_preimage(
                Decision::Quarantine,
                &tenant_id,
                &device_id,
                &event_id,
                &Hash32::ZERO,
                &Hash32::ZERO,
            ),
        ),
        (
            Decision::PendingCausal,
            seal_preimage(
                Decision::PendingCausal,
                &tenant_id,
                &device_id,
                &event_id,
                &Hash32::ZERO,
                &Hash32::ZERO,
            ),
        ),
    ];

    for (decision, maybe_preimage) in cases {
        let preimage = maybe_preimage.ok_or("preimage segel tidak boleh None")?;
        let sig_bytes = signer.sign_seal(&preimage)?;
        let signature = Signature::from_bytes(&sig_bytes);
        verifying_key
            .verify(&preimage, &signature)
            .map_err(|_| format!("verifikasi Ed25519 gagal untuk {decision:?}"))?;
    }

    Ok(())
}

#[test]
#[ignore = "requires temporary OpenBao; run scripts/test_openbao_seal.sh"]
fn live_production_cli_initializes_openbao_signer_before_db_connect() -> TestResult {
    let url = std::env::var("ATAGO_TEST_OPENBAO_URL")?;
    let token_file = std::env::var("ATAGO_TEST_OPENBAO_TOKEN_FILE")?;
    let key_id = std::env::var("ATAGO_TEST_OPENBAO_KEY_ID")?;

    let tmp = std::env::temp_dir().join(format!("atago-bao-cli-live-{}", std::process::id()));
    std::fs::create_dir_all(&tmp)?;

    let cfg_path = tmp.join("worker.conf");
    let owner_path = tmp.join("owner_keys.conf");

    std::fs::write(
        &cfg_path,
        format!(
            "worker_id = worker-live-1\n\
             seal_key_id = {key_id}\n\
             pending_alarm_max_count = 10\n\
             pending_alarm_max_age_secs = 60\n\
max_pending_per_tenant = 1000\n\
stuck_alarm_max_age_secs = 300\n\
             tenant = 01010101010101010101010101010101 02020202020202020202020202020202\n\
             event_type = sale schemas=1 step_up=no\n"
        ),
    )?;
    std::fs::write(
        &owner_path,
        "01010101010101010101010101010101 d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a\n",
    )?;

    let args = vec![
        "atago-admit".to_owned(),
        "--config".to_owned(),
        cfg_path.display().to_string(),
        "--owner-keys".to_owned(),
        owner_path.display().to_string(),
        "--openbao-url".to_owned(),
        url,
        "--openbao-token-file".to_owned(),
        token_file,
        "--db-host".to_owned(),
        "127.0.0.1".to_owned(),
        "--db-port".to_owned(),
        "1".to_owned(),
        "--db-name".to_owned(),
        "atago_unused".to_owned(),
        "--db-user".to_owned(),
        "atago_admit".to_owned(),
        "--once".to_owned(),
    ];

    let mut out = Vec::new();
    let mut err_out = Vec::new();
    let code = run_main(args, &mut out, &mut err_out);

    let _ = std::fs::remove_dir_all(&tmp);

    // Exit code 1 (DatabaseConnectFailed) proves CLI parsing, config, owner keys,
    // and OpenBaoSealSigner initialization all succeeded without `insecure-test-seal-key`.
    assert_eq!(code, EXIT_RUNTIME_ERROR);
    let stderr_text = String::from_utf8(err_out)?;
    assert!(stderr_text.contains("PostgreSQL"));
    Ok(())
}
