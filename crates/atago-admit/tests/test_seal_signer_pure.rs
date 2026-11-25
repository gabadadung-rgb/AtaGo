//! Unit tests for the test-only seal signer and fail-closed production refusal (Step 6G-4,
//! ADR-0100 item 6, ADR-0101).

use std::path::Path;

use atago_admit::test_seal_signer::{open_configured_seal_signer, SealSignerError};

#[cfg(not(feature = "insecure-test-seal-key"))]
#[test]
fn without_test_feature_refuses_to_start() {
    let err = match open_configured_seal_signer("seal-prod-1", None) {
        Ok(_) => panic!("expected fail-closed refusal without insecure-test-seal-key"),
        Err(err) => err,
    };
    assert_eq!(err, SealSignerError::ProductionSignerUnavailable);
    let msg = err.to_string();
    assert!(msg.contains("KMS") || msg.contains("produksi"));
    assert!(msg.contains("belum"));
}

#[cfg(not(feature = "insecure-test-seal-key"))]
#[test]
fn without_test_feature_rejects_seed_path_flag() {
    let err = match open_configured_seal_signer("seal-prod-1", Some(Path::new("/tmp/seed.hex"))) {
        Ok(_) => panic!("expected refusal when seed path is supplied without test feature"),
        Err(err) => err,
    };
    assert_eq!(err, SealSignerError::TestSealKeyFlagForbiddenWithoutFeature);
}

#[cfg(feature = "insecure-test-seal-key")]
mod with_test_feature {
    use super::*;
    use atago_admit::test_seal_signer::{load_test_seal_signer, parse_test_seal_seed};
    use atago_core::decision::Decision;
    use atago_core::ids::{DeviceId, EventId, Hash32};
    use atago_core::seal::seal_preimage;
    use ed25519_dalek::{Signature, SigningKey, VerifyingKey};

    // NOT-SECRET: fixed test seeds for the file-backed test seal signer.
    // VALID_SEED_HEX is a non-zero dummy; ZERO_SEED_HEX is an all-zero dummy
    // that exercises rejection. Neither is used outside tests.
    const VALID_SEED_HEX: &str = "0707070707070707070707070707070707070707070707070707070707070707";
    const ZERO_SEED_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    #[test]
    fn parses_valid_seed_with_comments_and_signs_seal_preimage() {
        let text = format!("# kunci segel uji NOT-SECRET\n\n  {VALID_SEED_HEX}  \n");
        let seed = parse_test_seal_seed(&text).expect("valid seed should parse");
        assert_eq!(*seed, [7u8; 32]);

        let dir = std::env::temp_dir().join(format!(
            "atago-seal-test-{}-{}",
            std::process::id(),
            "valid"
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("seal_seed.hex");
        std::fs::write(&path, &text).expect("write seed file");

        let signer =
            open_configured_seal_signer("test-seal-1", Some(&path)).expect("open test seal signer");
        assert_eq!(signer.key_id(), "test-seal-1");

        let tenant_id = [1u8; 16];
        let preimage_opt = seal_preimage(
            Decision::AdmitLedger,
            &tenant_id,
            &DeviceId::from_bytes([2u8; 16]),
            &EventId::from_bytes([3u8; 16]),
            &Hash32::ZERO,
            &Hash32::from_bytes([4u8; 32]),
        );
        let preimage = match preimage_opt {
            Some(bytes) => bytes,
            None => panic!("expected seal_preimage to return Some"),
        };
        let sig_bytes = signer.sign_seal(&preimage).expect("sign seal");
        let verifying_key: VerifyingKey = SigningKey::from_bytes(&[7u8; 32]).verifying_key();
        let signature = Signature::from_bytes(&sig_bytes);
        verifying_key
            .verify_strict(&preimage, &signature)
            .expect("signature must verify strictly");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_empty_multiline_short_non_hex_and_all_zero_seeds() {
        assert_eq!(
            parse_test_seal_seed("# hanya komentar\n   \n").unwrap_err(),
            SealSignerError::EmptySeedFile
        );
        assert_eq!(
            parse_test_seal_seed(&format!("{VALID_SEED_HEX}\n{VALID_SEED_HEX}\n")).unwrap_err(),
            SealSignerError::MultipleSeedLines
        );
        assert_eq!(
            parse_test_seal_seed("0707").unwrap_err(),
            SealSignerError::InvalidHexLength { actual_chars: 4 }
        );
        assert_eq!(
            parse_test_seal_seed(
                "zzzz070707070707070707070707070707070707070707070707070707070707"
            )
            .unwrap_err(),
            SealSignerError::InvalidHexCharacter
        );
        assert_eq!(
            parse_test_seal_seed(ZERO_SEED_HEX).unwrap_err(),
            SealSignerError::AllZeroSeed
        );
        assert_eq!(
            open_configured_seal_signer("test-seal-1", None).err(),
            Some(SealSignerError::MissingTestSealKeyPath)
        );
        assert_eq!(
            load_test_seal_signer("", Path::new("/nonexistent")).unwrap_err(),
            SealSignerError::EmptyKeyId
        );
    }

    #[test]
    fn debug_output_does_not_leak_seed_bytes() {
        let dir = std::env::temp_dir().join(format!(
            "atago-seal-test-{}-{}",
            std::process::id(),
            "debug"
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("seal_seed.hex");
        std::fs::write(&path, VALID_SEED_HEX).expect("write seed file");

        let signer = load_test_seal_signer("test-seal-dbg", &path).expect("load test seal signer");
        let debug_text = format!("{signer:?}");
        assert!(debug_text.contains("test-seal-dbg"));
        assert!(!debug_text.contains("07070707"));
        assert!(!debug_text.contains("[7, 7, 7"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
