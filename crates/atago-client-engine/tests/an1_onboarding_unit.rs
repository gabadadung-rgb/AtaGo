//! Unit & parity tests for `atago-client-engine::onboarding` (`ADR-0182`, `AN-1`).

use std::fs;

use atago_client_engine::onboarding::{
    build_claim_commit_crypto, build_enrollment_claim_crypto, clear_pending_join_file,
    commit_enrolled_staging, compute_enroll_mldsa_ctx, compute_join_secret_hash,
    decode_claim_prepare_reply, decode_claim_status_reply, encode_claim_commit_request,
    encode_claim_prepare_request, encode_claim_status_request, encode_enrollment_claim_request,
    is_enrolled_on_disk, load_pending_join_sealed, map_onboarding_server_error,
    normalize_manual_onboarding_code, parse_onboarding_qr_uri, save_pending_join_sealed,
    sign_claim_status_pop, ClaimCommitInput, EnrolledStagingBundle, EnrollmentClaimInput,
    OnboardingEnrollmentState, OnboardingQrKind, PendingJoinEnvelope,
};
use atago_core::constants::{ED25519_SEED_LEN, MLDSA65_SEED_LEN, MLDSA_BLOB_LEN};
use atago_core::mldsa_blob::MldsaSeedBlob;
use atago_core::ports::EntropyPort;
use atago_server::genesis_crypto::{
    blake3_32, verify_actor_pop, verify_claim_status_sig, verify_device_mldsa65_pop,
    verify_device_pop, verify_initial_owner_cert, verify_owner_pop,
};
use atago_server::genesis_wire::{
    decode_claim_commit_request, decode_claim_prepare_request, decode_claim_status_request,
    decode_enrollment_claim_request, encode_claim_prepare_reply, encode_claim_status_reply,
    ClaimPrepareReply, ClaimStatusReply,
};
use zeroize::Zeroizing;

struct DeterministicEntropy(u8);

impl EntropyPort for DeterministicEntropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), atago_core::error::DomainError> {
        for b in buf.iter_mut() {
            self.0 = self.0.wrapping_add(17).wrapping_mul(31);
            *b = self.0;
        }
        Ok(())
    }
}

#[test]
fn qr_uri_and_manual_code_validation_is_strict() {
    let valid_claim = parse_onboarding_qr_uri("atago://claim?v=1&c=23456789ABCD").expect("claim");
    assert_eq!(valid_claim.kind, OnboardingQrKind::Claim);
    assert_eq!(valid_claim.code_12.as_str(), "23456789ABCD");
    let dbg = format!("{valid_claim:?}");
    assert!(!dbg.contains("23456789ABCD"), "code_12 must be redacted");

    let valid_join = parse_onboarding_qr_uri("atago://join?v=1&c=EFGHJKMNPQRS").expect("join");
    assert_eq!(valid_join.kind, OnboardingQrKind::Join);

    // Reject wrong scheme, host, version, duplicate, unknown params, invalid chars.
    assert!(parse_onboarding_qr_uri("https://claim?v=1&c=23456789ABCD").is_err());
    assert!(parse_onboarding_qr_uri("atago://admin?v=1&c=23456789ABCD").is_err());
    assert!(parse_onboarding_qr_uri("atago://claim?v=2&c=23456789ABCD").is_err());
    assert!(parse_onboarding_qr_uri("atago://claim?v=1&v=1&c=23456789ABCD").is_err());
    assert!(parse_onboarding_qr_uri("atago://claim?v=1&c=23456789ABCD&x=1").is_err());
    assert!(parse_onboarding_qr_uri("atago://claim?v=1&c=0O1ILU234567").is_err());
    assert!(parse_onboarding_qr_uri("atago://claim?v=1&c=SHORT").is_err());

    let manual = normalize_manual_onboarding_code(" 2345-6789-abcd ").expect("manual");
    assert_eq!(manual.as_str(), "23456789ABCD");
    assert!(normalize_manual_onboarding_code("0000-1111-OOOO").is_err());
    assert!(normalize_manual_onboarding_code("2345-6789-AB").is_err());
}

#[test]
fn onboarding_wire_and_pop_signatures_match_atago_server_verifiers() {
    let mut entropy = DeterministicEntropy(7);
    let tenant_id = [0x11u8; 16];
    let now_us = 1_760_000_000_000_000i64;
    let claim_code = Zeroizing::new("23456789ABCD".to_owned());

    // 1. claim/prepare roundtrip
    let prep_req = encode_claim_prepare_request(&claim_code).expect("encode prep");
    let decoded_prep = decode_claim_prepare_request(&prep_req).expect("server decode prep");
    assert_eq!(decoded_prep.claim_code, "23456789ABCD");

    let prep_reply = encode_claim_prepare_reply(&ClaimPrepareReply {
        claim_id: [0x22u8; 16],
        tenant_id,
        store_name: "Toko Maju".to_owned(),
        industry_preset_id: "SEMBAKO_GROSIR".to_owned(),
        expires_at_us: now_us + 3_600_000_000,
    })
    .expect("encode prep reply");
    let preview = decode_claim_prepare_reply(&prep_reply).expect("client decode prep reply");
    assert_eq!(preview.store_name, "Toko Maju");
    assert_eq!(preview.tenant_id, tenant_id);

    // 2. claim/commit 3-key PoP + initial Owner cert parity
    let claim_crypto =
        build_claim_commit_crypto(tenant_id, now_us, &mut entropy).expect("claim crypto");
    let commit_req = encode_claim_commit_request(&ClaimCommitInput {
        claim_code: claim_code.clone(),
        owner_key_id: claim_crypto.owner_key_id,
        owner_ed25519_pub: claim_crypto.owner_ed25519_pub,
        owner_actor_id: claim_crypto.owner_actor_id,
        device_id: claim_crypto.device_id,
        device_ed25519_pub: claim_crypto.device_ed25519_pub,
        device_mldsa65_pub: claim_crypto.device_mldsa65_pub.to_vec(),
        cert_id: claim_crypto.cert_id,
        cert_cbor: claim_crypto.cert_cbor.clone(),
        owner_sig_ed25519: claim_crypto.owner_sig_ed25519,
        sig_owner_pop: claim_crypto.sig_owner_pop,
        sig_device_pop: claim_crypto.sig_device_pop,
        sig_device_mldsa65_pop: claim_crypto.sig_device_mldsa65_pop.to_vec(),
    })
    .expect("encode commit");
    let srv_commit = decode_claim_commit_request(&commit_req).expect("server decode commit");
    let cert_hash = blake3_32(&srv_commit.cert_cbor);
    verify_initial_owner_cert(
        &srv_commit.cert_cbor,
        &srv_commit.owner_sig_ed25519,
        &srv_commit.owner_ed25519_pub,
        &tenant_id,
        &srv_commit.owner_actor_id,
        now_us,
    )
    .expect("cert valid");
    verify_owner_pop(
        &srv_commit.owner_ed25519_pub,
        &tenant_id,
        &srv_commit.owner_actor_id,
        &srv_commit.device_id,
        &cert_hash,
        &srv_commit.sig_owner_pop,
    )
    .expect("owner pop valid");
    verify_device_pop(
        &srv_commit.device_ed25519_pub,
        &tenant_id,
        &srv_commit.device_id,
        &srv_commit.owner_ed25519_pub,
        &cert_hash,
        &srv_commit.sig_device_pop,
    )
    .expect("device pop valid");
    verify_device_mldsa65_pop(
        &claim_crypto.device_mldsa65_pub,
        &tenant_id,
        &srv_commit.device_id,
        &srv_commit.device_ed25519_pub,
        &cert_hash,
        &claim_crypto.sig_device_mldsa65_pop,
    )
    .expect("device mldsa65 pop valid");

    // 3. enrollment/claim 3-key PoP parity
    let join_code = Zeroizing::new("EFGHJKMNPQRS".to_owned());
    let enroll_crypto = build_enrollment_claim_crypto(
        &join_code,
        tenant_id,
        &claim_crypto.owner_ed25519_pub,
        now_us,
        &mut entropy,
    )
    .expect("enroll crypto");
    let enroll_req = encode_enrollment_claim_request(&EnrollmentClaimInput {
        join_code: join_code.clone(),
        request_id: enroll_crypto.request_id,
        device_id: enroll_crypto.device_id,
        device_ed25519_pub: enroll_crypto.device_ed25519_pub,
        device_mldsa65_pub: enroll_crypto.device_mldsa65_pub.to_vec(),
        actor_id: enroll_crypto.actor_id,
        actor_ed25519_pub: enroll_crypto.actor_ed25519_pub,
        display_name: "Kasir Satu".to_owned(),
        sig_device_pop: enroll_crypto.sig_device_pop,
        sig_device_mldsa65_pop: enroll_crypto.sig_device_mldsa65_pop.to_vec(),
        sig_actor_pop: enroll_crypto.sig_actor_pop,
    })
    .expect("encode enroll");
    let srv_enroll = decode_enrollment_claim_request(&enroll_req).expect("server decode enroll");
    let join_hash = compute_join_secret_hash(&srv_enroll.join_code);
    let ctx_hash = compute_enroll_mldsa_ctx(
        &join_hash,
        &srv_enroll.actor_id,
        &srv_enroll.actor_ed25519_pub,
    );
    verify_device_pop(
        &srv_enroll.device_ed25519_pub,
        &tenant_id,
        &srv_enroll.device_id,
        &claim_crypto.owner_ed25519_pub,
        &ctx_hash,
        &srv_enroll.sig_device_pop,
    )
    .expect("enroll device pop valid");
    verify_device_mldsa65_pop(
        &enroll_crypto.device_mldsa65_pub,
        &tenant_id,
        &srv_enroll.device_id,
        &srv_enroll.device_ed25519_pub,
        &ctx_hash,
        &enroll_crypto.sig_device_mldsa65_pop,
    )
    .expect("enroll mldsa pop valid");
    verify_actor_pop(
        &srv_enroll.actor_ed25519_pub,
        &join_hash,
        &srv_enroll.device_id,
        &srv_enroll.actor_id,
        &srv_enroll.sig_actor_pop,
    )
    .expect("enroll actor pop valid");

    // 4. enrollment/claim-status PoP parity
    let status_sig = sign_claim_status_pop(
        &enroll_crypto.device_ed25519_seed,
        &enroll_crypto.request_id,
        now_us,
    )
    .expect("status sig");
    let status_req = encode_claim_status_request(&enroll_crypto.request_id, now_us, &status_sig)
        .expect("encode status req");
    let srv_status = decode_claim_status_request(&status_req).expect("server decode status");
    verify_claim_status_sig(
        &enroll_crypto.device_ed25519_pub,
        &srv_status.request_id,
        srv_status.ts_micros,
        now_us,
        &srv_status.sig_status_pop,
    )
    .expect("status pop valid");

    let status_reply = encode_claim_status_reply(&ClaimStatusReply {
        request_id: enroll_crypto.request_id,
        status: "PENDING_OWNER_APPROVAL".to_owned(),
        issued_cert_id: None,
        cert_cbor: None,
        owner_sig_ed25519: None,
        reject_code: None,
    })
    .expect("encode status reply");
    let decoded_status = decode_claim_status_reply(&status_reply).expect("client decode status");
    assert_eq!(decoded_status.request_id, enroll_crypto.request_id);
    assert!(map_onboarding_server_error("JOIN_CODE_ATTEMPTS_EXCEEDED").contains("Kode undangan"));

    // Enrollment prepare (zero-hex join): client encode -> server decode -> server encode -> client decode.
    let join_prep_req =
        atago_client_engine::onboarding::encode_enrollment_prepare_request("23456789ABCD")
            .expect("encode join prepare req");
    let srv_join_prep = atago_server::genesis_wire::decode_join_prepare_request(&join_prep_req)
        .expect("server decode join prepare req");
    assert_eq!(srv_join_prep.join_code, "23456789ABCD");
    let join_prep_reply = atago_server::genesis_wire::encode_join_prepare_reply(
        &atago_server::genesis_wire::JoinPrepareReply {
            tenant_id,
            owner_ed25519_pub: [0x21u8; 32],
            expires_at_us: 1_900_000_000_000_000,
        },
    )
    .expect("server encode join prepare reply");
    let cli_join_prep =
        atago_client_engine::onboarding::decode_enrollment_prepare_reply(&join_prep_reply)
            .expect("client decode join prepare reply");
    assert_eq!(cli_join_prep.tenant_id, tenant_id);
    assert_eq!(cli_join_prep.owner_ed25519_pub, [0x21u8; 32]);
    assert_eq!(cli_join_prep.expires_at_us, 1_900_000_000_000_000);
}

#[test]
fn pending_join_is_aead_sealed_and_staging_commits_atomically() {
    let dir = std::env::temp_dir().join(format!("atago_an1_stage_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    assert_eq!(
        is_enrolled_on_disk(&dir),
        OnboardingEnrollmentState::Unenrolled
    );

    let secret = [0xA5u8; 32];
    let env = PendingJoinEnvelope {
        request_id: [1u8; 16],
        tenant_id: [2u8; 16],
        device_id: [3u8; 16],
        actor_id: [4u8; 16],
        owner_ed25519_pub: [0x6Bu8; 32],
        display_name: "Kasir Dua".to_owned(),
        expires_at_us: 1_900_000_000_000_000,
        device_ed25519_seed: Zeroizing::new([0x5Au8; ED25519_SEED_LEN]),
        device_mldsa65_seed: Zeroizing::new([0x7Cu8; MLDSA65_SEED_LEN]),
        actor_ed25519_seed: Zeroizing::new([0x9Eu8; ED25519_SEED_LEN]),
    };
    save_pending_join_sealed(&dir, &secret, &env).expect("save sealed");
    assert_eq!(
        is_enrolled_on_disk(&dir),
        OnboardingEnrollmentState::PendingJoin
    );

    // Ensure no plaintext seed appears on disk.
    let disk_bytes = fs::read(dir.join("pending_join.bin")).expect("read sealed");
    assert!(!disk_bytes.windows(8).any(|w| w == [0x5Au8; 8]));
    assert!(!disk_bytes.windows(8).any(|w| w == [0x7Cu8; 8]));
    assert!(!disk_bytes.windows(8).any(|w| w == [0x9Eu8; 8]));

    // Wrong secret must fail closed.
    assert!(load_pending_join_sealed(&dir, &[0xBBu8; 32]).is_err());

    // Reload with right secret succeeds across restart.
    let reloaded = load_pending_join_sealed(&dir, &secret)
        .expect("load sealed")
        .expect("some env");
    assert_eq!(reloaded, env);

    // Atomic enrolled commit.
    let mldsa_blob = MldsaSeedBlob::from_bytes(&[0x12u8; MLDSA_BLOB_LEN]).expect("blob");
    commit_enrolled_staging(
        &dir,
        &EnrolledStagingBundle {
            vault_meta_bytes: vec![1, 2, 3],
            vault_keyring_v2_bytes: vec![4, 5, 6],
            pin_state_v2_bytes: vec![7, 8, 9],
            mldsa_seed_blob: mldsa_blob,
            device_ed25519_blob_bytes: Some(vec![12, 13, 14]),
            recovery_bin_bytes: None,
            device_cert_cbor: vec![10, 11],
            device_cert_sig: [0x33u8; 64],
        },
    )
    .expect("commit staging");
    clear_pending_join_file(&dir).expect("clear pending");
    assert_eq!(
        is_enrolled_on_disk(&dir),
        OnboardingEnrollmentState::Enrolled
    );

    // Corrupting a committed artifact must fail closed to CorruptOrIncomplete.
    fs::remove_file(dir.join("mldsa_seed.blob")).expect("remove blob");
    assert_eq!(
        is_enrolled_on_disk(&dir),
        OnboardingEnrollmentState::CorruptOrIncomplete
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn direct_genesis_pow_and_wire_match_atago_server_verifiers() {
    use atago_client_engine::onboarding::{
        decode_direct_genesis_reply, decode_genesis_challenge_reply, encode_direct_genesis_request,
        encode_genesis_challenge_request, solve_pow_challenge, DirectGenesisInput,
    };
    use atago_server::genesis_gate::{
        issue_stateless_challenge, verify_stateless_challenge, PowMacKeyRing, PowProof,
    };
    use atago_server::genesis_wire::{
        decode_direct_genesis_request, decode_genesis_challenge_request,
        encode_direct_genesis_reply, encode_genesis_challenge_reply, DirectGenesisReply,
        GenesisChallengeReply,
    };

    let mut entropy = DeterministicEntropy(13);
    let now_us = 1_760_000_000_000_000i64;
    let ip_bucket = [0x42u8; 32];
    let key_ring = PowMacKeyRing::from_keys([0x7Au8; 32], None, now_us / 1_000_000);

    // 1. Challenge request/reply parity
    let chall_req = encode_genesis_challenge_request().expect("encode challenge req");
    let _ = decode_genesis_challenge_request(&chall_req).expect("server decode challenge req");

    let srv_challenge = issue_stateless_challenge(
        &key_ring,
        [0x10u8; 16],
        [0x20u8; 16],
        12,
        &ip_bucket,
        now_us,
    )
    .expect("issue challenge");
    let chall_reply_bytes = encode_genesis_challenge_reply(&GenesisChallengeReply {
        challenge_id: srv_challenge.challenge_id,
        nonce: srv_challenge.nonce,
        target_bits: srv_challenge.target_bits,
        reserved_tenant_id: srv_challenge.reserved_tenant_id,
        expires_at_us: srv_challenge.expires_at_us,
        challenge_token: srv_challenge.challenge_token,
    })
    .expect("encode challenge reply");
    let cli_challenge =
        decode_genesis_challenge_reply(&chall_reply_bytes).expect("client decode challenge reply");
    assert_eq!(cli_challenge.challenge_id, srv_challenge.challenge_id);
    assert_eq!(cli_challenge.target_bits, 12);

    // 2. PoW solver matches server verifier 1:1
    let solved = solve_pow_challenge(&cli_challenge, 1 << 20).expect("solve pow");
    verify_stateless_challenge(
        &key_ring,
        12,
        &PowProof {
            challenge_id: solved.challenge_id,
            nonce: solved.nonce,
            target_bits: solved.target_bits,
            reserved_tenant_id: solved.reserved_tenant_id,
            expires_at_us: solved.expires_at_us,
            challenge_token: solved.challenge_token,
            solution_nonce: solved.solution_nonce,
        },
        &ip_bucket,
        now_us,
    )
    .expect("server verifies client pow solution");

    // 3. DirectGenesisRequest wire + cert + 3-key PoP parity (with email & without email)
    let crypto = build_claim_commit_crypto(cli_challenge.reserved_tenant_id, now_us, &mut entropy)
        .expect("direct crypto");
    for email_opt in [Some("owner@warung.test".to_owned()), None] {
        let req_bytes = encode_direct_genesis_request(&DirectGenesisInput {
            registration_id: [0x33u8; 16],
            pow: solved.clone(),
            store_name: "Warung Berkah".to_owned(),
            industry_preset_id: "SEMBAKO_GROSIR".to_owned(),
            whatsapp_e164: "+6281234567890".to_owned(),
            email: email_opt.clone(),
            owner_key_id: crypto.owner_key_id,
            owner_ed25519_pub: crypto.owner_ed25519_pub,
            owner_actor_id: crypto.owner_actor_id,
            device_id: crypto.device_id,
            device_ed25519_pub: crypto.device_ed25519_pub,
            device_mldsa65_pub: crypto.device_mldsa65_pub.to_vec(),
            cert_id: crypto.cert_id,
            cert_cbor: crypto.cert_cbor.clone(),
            owner_sig_ed25519: crypto.owner_sig_ed25519,
            sig_owner_pop: crypto.sig_owner_pop,
            sig_device_pop: crypto.sig_device_pop,
            sig_device_mldsa65_pop: crypto.sig_device_mldsa65_pop.to_vec(),
        })
        .expect("encode direct req");
        let srv_req = decode_direct_genesis_request(&req_bytes).expect("server decode direct req");
        assert_eq!(srv_req.store_name, "Warung Berkah");
        assert_eq!(srv_req.industry_preset_id, "SEMBAKO_GROSIR");
        assert_eq!(srv_req.whatsapp_e164, "+6281234567890");
        assert_eq!(srv_req.email, email_opt);
        assert_eq!(srv_req.pow.solution_nonce, solved.solution_nonce);

        let cert_hash = blake3_32(&srv_req.cert_cbor);
        verify_initial_owner_cert(
            &srv_req.cert_cbor,
            &srv_req.owner_sig_ed25519,
            &srv_req.owner_ed25519_pub,
            &srv_req.pow.reserved_tenant_id,
            &srv_req.owner_actor_id,
            now_us,
        )
        .expect("direct cert valid");
        verify_owner_pop(
            &srv_req.owner_ed25519_pub,
            &srv_req.pow.reserved_tenant_id,
            &srv_req.owner_actor_id,
            &srv_req.device_id,
            &cert_hash,
            &srv_req.sig_owner_pop,
        )
        .expect("direct owner pop valid");
        verify_device_pop(
            &srv_req.device_ed25519_pub,
            &srv_req.pow.reserved_tenant_id,
            &srv_req.device_id,
            &srv_req.owner_ed25519_pub,
            &cert_hash,
            &srv_req.sig_device_pop,
        )
        .expect("direct device pop valid");
        verify_device_mldsa65_pop(
            &crypto.device_mldsa65_pub,
            &srv_req.pow.reserved_tenant_id,
            &srv_req.device_id,
            &srv_req.device_ed25519_pub,
            &cert_hash,
            &crypto.sig_device_mldsa65_pop,
        )
        .expect("direct mldsa pop valid");
    }

    // 4. DirectGenesisReply roundtrip
    for replayed in [false, true] {
        let reply_bytes = encode_direct_genesis_reply(&DirectGenesisReply {
            tenant_id: cli_challenge.reserved_tenant_id,
            replayed,
        })
        .expect("encode direct reply");
        let decoded =
            decode_direct_genesis_reply(&reply_bytes).expect("client decode direct reply");
        assert_eq!(decoded.tenant_id, cli_challenge.reserved_tenant_id);
        assert_eq!(decoded.replayed, replayed);
    }
}

#[test]
fn tls13_opportunistic_group_fallback_and_pem_validation() {
    use atago_client_engine::constants::FALLBACK_TLS13_GROUPS;
    use atago_client_engine::spki_tls::{
        build_strict_tls13_connector, configure_opportunistic_tls13_groups, validate_ca_pem_bundle,
    };
    use openssl::ssl::{SslConnector, SslMethod};

    let mut builder = SslConnector::builder(SslMethod::tls_client()).expect("ssl builder");
    let chosen = configure_opportunistic_tls13_groups(
        &mut builder,
        "NONEXISTENT_PQ_GROUP:ALSO_INVALID",
        FALLBACK_TLS13_GROUPS,
    )
    .expect("fallback to X25519 must succeed");
    assert_eq!(chosen, "fallback");

    // Both preferred and fallback invalid must fail closed.
    let mut bad_builder = SslConnector::builder(SslMethod::tls_client()).expect("ssl builder");
    assert!(configure_opportunistic_tls13_groups(
        &mut bad_builder,
        "NONEXISTENT_PQ_GROUP",
        "ALSO_INVALID",
    )
    .is_err());

    // Strict connector builds cleanly with no custom CA.
    assert!(build_strict_tls13_connector(None, None).is_ok());

    // PEM validation separates empty / invalid bundles.
    assert!(validate_ca_pem_bundle(b"").is_err());
    assert!(validate_ca_pem_bundle(b"not-a-valid-pem").is_err());
}
