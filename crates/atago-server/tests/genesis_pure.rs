//! Pure unit tests for Irisan 2a (`ADR-0182`): `genesis_constants`, `genesis_error`,
//! `genesis_gate`, `genesis_crypto`, and `genesis_wire`.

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

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use atago_core::cbor::encode;
use atago_core::cbor::CborValue;
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER,
    KEY_NOT_BEFORE, KEY_SCHEMA, KEY_TENANT_ID, MLDSA65_PUBKEY_LEN, MLDSA65_RHO_LEN,
    MLDSA65_SIG_LEN, UUID_LEN,
};
use atago_core::error::DomainError;
use atago_core::ids::DeviceId;
use atago_core::ports::EntropyPort;
use atago_core::signer::{sign_mldsa65_with_seed_hedged, SoftwareMldsa65DeviceSigner};
use atago_server::api_error::ServerError;
use atago_server::genesis_constants::*;
use atago_server::genesis_crypto::*;
use atago_server::genesis_error::{GenesisError, REPLAY_PENDING_NOTICE};
use atago_server::genesis_gate::*;
use atago_server::genesis_wire::*;
use atago_server::wire_cbor::WIRE_SCHEMA_V1;
use ed25519_dalek::{Signer, SigningKey};
use http::StatusCode;
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const T0_US: i64 = 1_795_000_000_000_000;
const DAY_US: i64 = 86_400 * 1_000_000;

struct FixedEntropy(u8);

impl EntropyPort for FixedEntropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), DomainError> {
        buf.fill(self.0);
        self.0 = self.0.wrapping_add(1);
        Ok(())
    }
}

fn solve_pow(ch: &PowChallenge) -> u64 {
    let mut nonce = 0u64;
    loop {
        if verify_pow_solution(
            &ch.challenge_id,
            &ch.nonce,
            ch.target_bits,
            &ch.reserved_tenant_id,
            nonce,
        ) {
            return nonce;
        }
        nonce = nonce.wrapping_add(1);
    }
}

fn make_cert(
    tenant: &[u8; UUID_LEN],
    actor: &[u8; UUID_LEN],
    actions: &[&str],
    not_before: i64,
    not_after: i64,
    owner: &SigningKey,
) -> Result<(Vec<u8>, [u8; 64]), Box<dyn std::error::Error>> {
    let cert_cbor = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(tenant)),
        (KEY_ACTOR_ID, CborValue::Bytes(actor)),
        (KEY_ACTIONS, CborValue::TextList(actions.to_vec())),
        (KEY_NOT_BEFORE, CborValue::Uint(u64::try_from(not_before)?)),
        (KEY_NOT_AFTER, CborValue::Uint(u64::try_from(not_after)?)),
    ]))?;
    let mut msg = Vec::from(CAP_CERT_SIGNATURE_PREFIX);
    msg.extend_from_slice(&cert_cbor);
    let sig = owner.sign(&msg).to_bytes();
    Ok((cert_cbor, sig))
}

#[test]
fn pow_stateless_challenge_rotation_and_failures() -> TestResult {
    let mut keys = PowMacKeyRing::from_keys([0x11u8; 32], None, 1_000);
    let ip_hash = hash_ip_bucket(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)));
    let ch_id = generate_uuid_v7(1_795_000_000_000)?;
    let tenant_id = generate_uuid_v7(1_795_000_000_001)?;
    let ch = issue_stateless_challenge(
        &keys,
        ch_id,
        tenant_id,
        POW_TARGET_BITS_MIN,
        &ip_hash,
        T0_US,
    )?;
    let sol = solve_pow(&ch);
    let proof = PowProof {
        challenge_id: ch.challenge_id,
        nonce: ch.nonce,
        target_bits: ch.target_bits,
        reserved_tenant_id: ch.reserved_tenant_id,
        expires_at_us: ch.expires_at_us,
        challenge_token: ch.challenge_token,
        solution_nonce: sol,
    };

    verify_stateless_challenge(&keys, POW_TARGET_BITS_MIN, &proof, &ip_hash, T0_US + 1_000)?;

    // Insufficient bits rejected.
    assert_eq!(
        verify_stateless_challenge(
            &keys,
            POW_TARGET_BITS_MIN + 1,
            &proof,
            &ip_hash,
            T0_US + 1_000
        ),
        Err(GenesisError::PowInvalidOrExpired)
    );
    // Expired rejected.
    assert_eq!(
        verify_stateless_challenge(
            &keys,
            POW_TARGET_BITS_MIN,
            &proof,
            &ip_hash,
            ch.expires_at_us
        ),
        Err(GenesisError::PowInvalidOrExpired)
    );
    // Wrong reserved_tenant_id rejected.
    let mut bad_tenant = proof.clone();
    bad_tenant.reserved_tenant_id = [0x99u8; 16];
    assert_eq!(
        verify_stateless_challenge(
            &keys,
            POW_TARGET_BITS_MIN,
            &bad_tenant,
            &ip_hash,
            T0_US + 1_000
        ),
        Err(GenesisError::PowInvalidOrExpired)
    );
    // Wrong IP bucket rejected.
    let other_ip = hash_ip_bucket(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11)));
    assert_eq!(
        verify_stateless_challenge(&keys, POW_TARGET_BITS_MIN, &proof, &other_ip, T0_US + 1_000),
        Err(GenesisError::PowInvalidOrExpired)
    );
    // Key rotation keeps prev_key valid during overlap, then rejects after second rotation.
    assert!(keys.maybe_rotate(1_000 + POW_MAC_KEY_ROTATION_SECS)?);
    verify_stateless_challenge(&keys, POW_TARGET_BITS_MIN, &proof, &ip_hash, T0_US + 1_000)?;
    assert!(keys.maybe_rotate(1_000 + POW_MAC_KEY_ROTATION_SECS * 2)?);
    assert_eq!(
        verify_stateless_challenge(&keys, POW_TARGET_BITS_MIN, &proof, &ip_hash, T0_US + 1_000),
        Err(GenesisError::PowInvalidOrExpired)
    );
    Ok(())
}

#[test]
fn ip_bucket_and_trusted_proxies_rules() -> TestResult {
    let v6_a = IpAddr::V6("2001:db8:abcd:0012::1".parse::<Ipv6Addr>()?);
    let v6_b = IpAddr::V6("2001:db8:abcd:0012:ffff::99".parse::<Ipv6Addr>()?);
    let v6_c = IpAddr::V6("2001:db8:abcd:0013::1".parse::<Ipv6Addr>()?);
    assert_eq!(hash_ip_bucket(v6_a), hash_ip_bucket(v6_b));
    assert_ne!(hash_ip_bucket(v6_a), hash_ip_bucket(v6_c));

    let untrusted_peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    let trusted_peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    let empty = TrustedProxies::empty();
    assert_eq!(
        empty.resolve_client_ip(untrusted_peer, Some("1.2.3.4")),
        untrusted_peer
    );
    assert_eq!(
        empty.resolve_client_ip(trusted_peer, Some("1.2.3.4")),
        trusted_peer
    );

    let proxies = TrustedProxies::parse_csv("10.0.0.0/8, 172.16.0.1")?;
    assert_eq!(
        proxies.resolve_client_ip(untrusted_peer, Some("1.2.3.4")),
        untrusted_peer
    );
    // Right-to-left: skips trusted 172.16.0.1, stops at untrusted 203.0.113.42.
    assert_eq!(
        proxies.resolve_client_ip(trusted_peer, Some("9.9.9.9, 203.0.113.42, 172.16.0.1")),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))
    );
    // Dual-stack IPv4-mapped IPv6 address matches IPv4 trusted proxy entry.
    let loopback_v4 = TrustedProxies::parse_csv("127.0.0.1")?;
    let mapped_loopback: IpAddr = "::ffff:127.0.0.1".parse()?;
    assert!(loopback_v4.is_trusted(mapped_loopback));
    assert_eq!(
        loopback_v4.resolve_client_ip(mapped_loopback, Some("203.0.113.77")),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn pow_mac_key_file_rejects_symlink_and_wrong_size() -> TestResult {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("atago_pow_key_test_{nanos}"));
    std::fs::create_dir_all(&dir)?;

    let good_path = dir.join("good.key");
    std::fs::write(&good_path, [0x42u8; POW_MAC_KEY_LEN])?;
    std::fs::set_permissions(&good_path, std::fs::Permissions::from_mode(0o600))?;
    assert!(PowMacKeyRing::from_key_file(&good_path, 1_000).is_ok());

    let link_path = dir.join("link.key");
    symlink(&good_path, &link_path)?;
    assert_eq!(
        PowMacKeyRing::from_key_file(&link_path, 1_000).err(),
        Some(GenesisError::InvalidInputField)
    );

    let short_path = dir.join("short.key");
    std::fs::write(&short_path, [0x42u8; POW_MAC_KEY_LEN - 1])?;
    std::fs::set_permissions(&short_path, std::fs::Permissions::from_mode(0o600))?;
    assert_eq!(
        PowMacKeyRing::from_key_file(&short_path, 1_000).err(),
        Some(GenesisError::InvalidInputField)
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn human_code_alphabet_normalization_dummy_hash_and_qr() -> TestResult {
    let forbidden = ['0', 'O', '1', 'I', 'L', 'U'];
    for _ in 0..32 {
        let (lookup, secret) = generate_human_code()?;
        assert_eq!(lookup.len(), CODE_LOOKUP_LEN);
        assert_eq!(secret.len(), CODE_SECRET_LEN);
        let disp = format_display_code(&lookup, &secret)?;
        assert_eq!(disp.len(), CODE_TOTAL_LEN + 2);
        let (nl, ns) = normalize_human_code(&format!("  {}  ", disp.to_lowercase()))?;
        assert_eq!(nl, lookup);
        assert_eq!(ns, secret);
        assert!(!format!("{lookup}{secret}")
            .chars()
            .any(|c| forbidden.contains(&c)));
        let claim_qr = format_claim_qr(&lookup, &secret)?;
        assert!(claim_qr.starts_with(QR_CLAIM_PREFIX));
        let join_qr = format_join_qr(&lookup, &secret)?;
        assert!(join_qr.starts_with(QR_JOIN_PREFIX));
    }

    for bad in ['0', 'O', '1', 'I', 'L', 'U', '$'] {
        let code = format!("{bad}234-5678-9ABC");
        assert_eq!(
            normalize_human_code(&code),
            Err(GenesisError::InvalidInputField)
        );
    }

    let h1 = compute_claim_secret_hash("2345", "6789ABCD");
    let h2 = compute_claim_secret_hash("2345", "6789ABCE");
    let hj = compute_join_secret_hash("2345", "6789ABCD");
    assert!(verify_secret_hash_ct(&h1, &h1));
    assert!(!verify_secret_hash_ct(&h1, &h2));
    assert!(!verify_secret_hash_ct(&h1, &hj));
    assert!(!verify_dummy_claim_hash(&h1));
    assert!(!verify_dummy_join_hash(&hj));
    Ok(())
}

#[test]
fn text_validation_and_preset_parity() -> TestResult {
    assert_eq!(validate_store_name("  Warung Maju  ")?, "Warung Maju");
    assert_eq!(
        validate_store_name("A\u{202E}B"),
        Err(GenesisError::InvalidInputField)
    );
    assert_eq!(
        validate_store_name("A\u{2066}B"),
        Err(GenesisError::InvalidInputField)
    );
    assert_eq!(
        validate_store_name("A\nB"),
        Err(GenesisError::InvalidInputField)
    );
    assert_eq!(
        validate_store_name("A\x7fB"),
        Err(GenesisError::InvalidInputField)
    );
    assert!(is_forbidden_text_char('\u{0085}'));
    assert_eq!(
        validate_store_name("A\u{0085}B"),
        Err(GenesisError::InvalidInputField)
    );
    assert_eq!(
        validate_reject_code("DUPLICATE_DEVICE")?,
        "DUPLICATE_DEVICE"
    );
    assert_eq!(
        validate_reject_code("duplicate_device"),
        Err(GenesisError::InvalidInputField)
    );
    assert_eq!(
        validate_reject_code("BAD CODE"),
        Err(GenesisError::InvalidInputField)
    );
    assert_eq!(
        validate_reject_code(""),
        Err(GenesisError::InvalidInputField)
    );
    assert_eq!(
        validate_reject_code(&"A".repeat(65)),
        Err(GenesisError::InvalidInputField)
    );
    assert_eq!(
        validate_store_name(&"a".repeat(81)),
        Err(GenesisError::InvalidInputField)
    );
    assert_eq!(validate_display_name("Kasir Satu")?, "Kasir Satu");
    assert_eq!(
        validate_display_name(&"é".repeat(33)),
        Err(GenesisError::InvalidInputField)
    );
    assert_eq!(validate_whatsapp_e164("+6281234567890")?, "+6281234567890");
    assert_eq!(
        validate_whatsapp_e164("081234567890"),
        Err(GenesisError::InvalidInputField)
    );
    assert_eq!(
        validate_whatsapp_e164("+1234567"),
        Err(GenesisError::InvalidInputField)
    );
    assert_eq!(
        validate_whatsapp_e164("+1234567890123456"),
        Err(GenesisError::InvalidInputField)
    );
    assert_eq!(validate_billing_email(None)?, None);
    assert_eq!(
        validate_billing_email(Some("owner@warung.id"))?,
        Some("owner@warung.id".to_owned())
    );
    assert_eq!(
        validate_billing_email(Some("bad-email")),
        Err(GenesisError::InvalidInputField)
    );
    assert_eq!(
        validate_billing_email(Some("a\u{202E}@b.id")),
        Err(GenesisError::InvalidInputField)
    );
    assert_eq!(
        validate_industry_preset_id("SEMBAKO_GROSIR")?,
        PRESET_ID_SEMBAKO_GROSIR
    );
    assert_eq!(
        validate_industry_preset_id("OTHER"),
        Err(GenesisError::InvalidInputField)
    );
    Ok(())
}

#[test]
fn pop_three_keys_status_renew_and_initial_cert() -> TestResult {
    let owner = SigningKey::from_bytes(&[0x11u8; 32]);
    let device = SigningKey::from_bytes(&[0x22u8; 32]);
    let actor = SigningKey::from_bytes(&[0x33u8; 32]);
    let owner_pub = owner.verifying_key().to_bytes();
    let device_pub = device.verifying_key().to_bytes();
    let actor_pub = actor.verifying_key().to_bytes();
    let tenant = [0xA1u8; UUID_LEN];
    let owner_actor_id = [0xB1u8; UUID_LEN];
    let actor_id = [0xB2u8; UUID_LEN];
    let device_id = [0xC1u8; UUID_LEN];
    let req_id = [0xD1u8; UUID_LEN];
    let pq_seed = [0x44u8; 32];
    let pq_pub =
        SoftwareMldsa65DeviceSigner::new(DeviceId::from_bytes(device_id), Zeroizing::new(pq_seed))?
            .public_key_bytes();

    let (cert_cbor, cert_sig) = make_cert(
        &tenant,
        &owner_actor_id,
        &[ACTION_APPROVE],
        T0_US - DAY_US,
        T0_US + 29 * DAY_US,
        &owner,
    )?;
    verify_initial_owner_cert(
        &cert_cbor,
        &cert_sig,
        &owner_pub,
        &tenant,
        &owner_actor_id,
        T0_US,
    )?;

    // Cert without "approve" rejected.
    let (no_approve, no_approve_sig) = make_cert(
        &tenant,
        &owner_actor_id,
        &["sale"],
        T0_US - DAY_US,
        T0_US + 29 * DAY_US,
        &owner,
    )?;
    assert_eq!(
        verify_initial_owner_cert(
            &no_approve,
            &no_approve_sig,
            &owner_pub,
            &tenant,
            &owner_actor_id,
            T0_US
        ),
        Err(GenesisError::DeviceKeyInvalidOrPopFailed)
    );
    // Cert duration > 90 days rejected.
    let (too_long, too_long_sig) = make_cert(
        &tenant,
        &owner_actor_id,
        &[ACTION_APPROVE],
        T0_US - DAY_US,
        T0_US + 95 * DAY_US,
        &owner,
    )?;
    assert_eq!(
        verify_initial_owner_cert(
            &too_long,
            &too_long_sig,
            &owner_pub,
            &tenant,
            &owner_actor_id,
            T0_US
        ),
        Err(GenesisError::DeviceKeyInvalidOrPopFailed)
    );

    let cert_hash = blake3_32(&cert_cbor);
    let mut owner_msg = Vec::from(DOMAIN_GENESIS_OWNER_POP);
    owner_msg.extend_from_slice(&tenant);
    owner_msg.extend_from_slice(&owner_actor_id);
    owner_msg.extend_from_slice(&device_id);
    owner_msg.extend_from_slice(&cert_hash);
    let sig_owner = owner.sign(&owner_msg).to_bytes();
    verify_owner_pop(
        &owner_pub,
        &tenant,
        &owner_actor_id,
        &device_id,
        &cert_hash,
        &sig_owner,
    )?;

    let mut dev_msg = Vec::from(DOMAIN_GENESIS_DEVICE_POP);
    dev_msg.extend_from_slice(&tenant);
    dev_msg.extend_from_slice(&device_id);
    dev_msg.extend_from_slice(&owner_pub);
    dev_msg.extend_from_slice(&cert_hash);
    let sig_dev = device.sign(&dev_msg).to_bytes();
    verify_device_pop(
        &device_pub,
        &tenant,
        &device_id,
        &owner_pub,
        &cert_hash,
        &sig_dev,
    )?;

    let mut pq_msg = Vec::from(DOMAIN_GENESIS_DEVICE_MLDSA_POP);
    pq_msg.extend_from_slice(&tenant);
    pq_msg.extend_from_slice(&device_id);
    pq_msg.extend_from_slice(&device_pub);
    pq_msg.extend_from_slice(&cert_hash);
    let mut rng = FixedEntropy(0x5A);
    let sig_pq = sign_mldsa65_with_seed_hedged(&pq_seed, &pq_msg, &mut rng)?;
    verify_device_mldsa65_pop(
        &pq_pub,
        &tenant,
        &device_id,
        &device_pub,
        &cert_hash,
        &sig_pq,
    )?;

    // Reject 1-bit flip, zero t1, and zero signature.
    let mut flipped = sig_pq;
    flipped[10] ^= 0x01;
    assert_eq!(
        verify_device_mldsa65_pop(
            &pq_pub,
            &tenant,
            &device_id,
            &device_pub,
            &cert_hash,
            &flipped
        ),
        Err(GenesisError::DeviceKeyInvalidOrPopFailed)
    );
    let mut zero_t1 = [0u8; MLDSA65_PUBKEY_LEN];
    zero_t1[..MLDSA65_RHO_LEN].fill(0xAA);
    assert_eq!(
        verify_device_mldsa65_pop(
            &zero_t1,
            &tenant,
            &device_id,
            &device_pub,
            &cert_hash,
            &sig_pq
        ),
        Err(GenesisError::DeviceKeyInvalidOrPopFailed)
    );
    let zero_sig = [0u8; MLDSA65_SIG_LEN];
    assert_eq!(
        verify_device_mldsa65_pop(
            &pq_pub,
            &tenant,
            &device_id,
            &device_pub,
            &cert_hash,
            &zero_sig
        ),
        Err(GenesisError::DeviceKeyInvalidOrPopFailed)
    );

    // Actor PoP.
    let join_hash = compute_join_secret_hash("2345", "6789ABCD");
    let mut act_msg = Vec::from(DOMAIN_ENROLL_ACTOR_POP);
    act_msg.extend_from_slice(&join_hash);
    act_msg.extend_from_slice(&device_id);
    act_msg.extend_from_slice(&actor_id);
    let sig_act = actor.sign(&act_msg).to_bytes();
    verify_actor_pop(&actor_pub, &join_hash, &device_id, &actor_id, &sig_act)?;

    // Claim status (±300s).
    let mut st_msg = Vec::from(DOMAIN_ENROLL_STATUS);
    st_msg.extend_from_slice(&req_id);
    st_msg.extend_from_slice(&T0_US.to_be_bytes());
    let sig_st = device.sign(&st_msg).to_bytes();
    verify_claim_status_sig(
        &device_pub,
        &req_id,
        T0_US,
        T0_US + 300 * MICROS_PER_SEC,
        &sig_st,
    )?;
    assert_eq!(
        verify_claim_status_sig(
            &device_pub,
            &req_id,
            T0_US,
            T0_US + 301 * MICROS_PER_SEC,
            &sig_st
        ),
        Err(GenesisError::DeviceKeyInvalidOrPopFailed)
    );

    // Renew request (3 keys, ±300s).
    let mut rn_msg = Vec::from(DOMAIN_ENROLL_RENEW_REQUEST);
    rn_msg.extend_from_slice(&tenant);
    rn_msg.extend_from_slice(&device_id);
    rn_msg.extend_from_slice(&actor_id);
    rn_msg.extend_from_slice(&req_id);
    rn_msg.extend_from_slice(&T0_US.to_be_bytes());
    let rn_dev = device.sign(&rn_msg).to_bytes();
    let rn_act = actor.sign(&rn_msg).to_bytes();
    let rn_pq = sign_mldsa65_with_seed_hedged(&pq_seed, &rn_msg, &mut rng)?;
    let rn_input = RenewRequestSigInput {
        device_ed25519_pub: &device_pub,
        device_mldsa65_pub: &pq_pub,
        actor_ed25519_pub: &actor_pub,
        tenant_id: &tenant,
        device_id: &device_id,
        actor_id: &actor_id,
        request_id: &req_id,
        ts_micros: T0_US,
        now_micros: T0_US + 60 * MICROS_PER_SEC,
        sig_device_ed25519: &rn_dev,
        sig_device_mldsa65: &rn_pq,
        sig_actor_ed25519: &rn_act,
    };
    verify_renew_request_sigs(&rn_input)?;
    let bad_skew = RenewRequestSigInput {
        now_micros: T0_US + 301 * MICROS_PER_SEC,
        ..rn_input
    };
    assert_eq!(
        verify_renew_request_sigs(&bad_skew),
        Err(GenesisError::DeviceKeyInvalidOrPopFailed)
    );
    Ok(())
}

#[test]
fn cbor_codec_and_request_digest_separation() -> TestResult {
    let ch_req = encode(&CborValue::Map(vec![(
        "schema",
        CborValue::Uint(WIRE_SCHEMA_V1),
    )]))?;
    decode_genesis_challenge_request(&ch_req)?;

    // Reject unknown key.
    let bad_req = encode(&CborValue::Map(vec![
        ("extra", CborValue::Uint(1)),
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
    ]))?;
    assert_eq!(
        decode_genesis_challenge_request(&bad_req),
        Err(GenesisError::InvalidInputField)
    );

    // Reject body > GENESIS_MAX_BODY_BYTES.
    let oversize = vec![0xA0u8; GENESIS_MAX_BODY_BYTES + 1];
    assert_eq!(
        decode_claim_prepare_request(&oversize),
        Err(GenesisError::InvalidInputField)
    );

    let owner_key_id = [0x10u8; UUID_LEN];
    let owner_pub = [0x11u8; 32];
    let other_owner_pub = [0x12u8; 32];
    let owner_actor_id = [0x13u8; UUID_LEN];
    let device_id = [0x20u8; UUID_LEN];
    let other_device_id = [0x21u8; UUID_LEN];
    let device_pub = [0x22u8; 32];
    let mldsa_pub = [0x33u8; MLDSA65_PUBKEY_LEN];
    let cert_id = [0x40u8; UUID_LEN];
    let cert_cbor = [0x50u8; 16];
    let base_input = DirectGenesisDigestInput {
        store_name: "Warung A",
        industry_preset_id: PRESET_ID_SEMBAKO_GROSIR,
        whatsapp_e164: "+6281234567890",
        email: None,
        owner_key_id: &owner_key_id,
        owner_ed25519_pub: &owner_pub,
        owner_actor_id: &owner_actor_id,
        device_id: &device_id,
        device_ed25519_pub: &device_pub,
        device_mldsa65_pub: &mldsa_pub,
        cert_id: &cert_id,
        cert_cbor: &cert_cbor,
    };
    let d_direct = compute_direct_request_digest(&base_input)?;
    let d_pending = compute_pending_request_digest(
        "Warung A",
        PRESET_ID_SEMBAKO_GROSIR,
        "+6281234567890",
        None,
    )?;
    assert_ne!(d_direct, d_pending);

    let d_diff_owner = compute_direct_request_digest(&DirectGenesisDigestInput {
        owner_ed25519_pub: &other_owner_pub,
        ..base_input
    })?;
    assert_ne!(d_direct, d_diff_owner);

    let d_diff_device = compute_direct_request_digest(&DirectGenesisDigestInput {
        device_id: &other_device_id,
        ..base_input
    })?;
    assert_ne!(d_direct, d_diff_device);

    // EnrollmentClaimRequest must reject foreign key `role_name`.
    let claim_with_role = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("join_code", CborValue::Text("23456789ABCD")),
        ("request_id", CborValue::Bytes(&[1u8; UUID_LEN])),
        ("device_id", CborValue::Bytes(&device_id)),
        ("device_ed25519_pub", CborValue::Bytes(&device_pub)),
        ("device_mldsa65_pub", CborValue::Bytes(&mldsa_pub)),
        ("actor_id", CborValue::Bytes(&owner_actor_id)),
        ("actor_ed25519_pub", CborValue::Bytes(&owner_pub)),
        ("display_name", CborValue::Text("Kasir")),
        ("role_name", CborValue::Text(ROLE_OWNER)),
        ("sig_device_pop", CborValue::Bytes(&[2u8; 64])),
        (
            "sig_device_mldsa65_pop",
            CborValue::Bytes(&[3u8; MLDSA65_SIG_LEN]),
        ),
        ("sig_actor_pop", CborValue::Bytes(&[4u8; 64])),
    ]))?;
    assert_eq!(
        decode_enrollment_claim_request(&claim_with_role),
        Err(GenesisError::InvalidInputField)
    );

    // ApproveEnrollmentRequest must carry `role_name` and valid `cert_cbor` length (1..=4096).
    let approve_missing_role = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("request_id", CborValue::Bytes(&[1u8; UUID_LEN])),
        ("cert_id", CborValue::Bytes(&cert_id)),
        ("cert_cbor", CborValue::Bytes(&cert_cbor)),
        ("owner_sig_ed25519", CborValue::Bytes(&[5u8; 64])),
    ]))?;
    assert_eq!(
        decode_approve_request(&approve_missing_role),
        Err(GenesisError::InvalidInputField)
    );

    let approve_empty_cert = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("request_id", CborValue::Bytes(&[1u8; UUID_LEN])),
        ("cert_id", CborValue::Bytes(&cert_id)),
        ("cert_cbor", CborValue::Bytes(&[])),
        ("owner_sig_ed25519", CborValue::Bytes(&[5u8; 64])),
        ("role_name", CborValue::Text(ROLE_CASHIER)),
    ]))?;
    assert_eq!(
        decode_approve_request(&approve_empty_cert),
        Err(GenesisError::InvalidInputField)
    );

    let oversize_cert = [0xAAu8; 4_097];
    let approve_oversize_cert = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("request_id", CborValue::Bytes(&[1u8; UUID_LEN])),
        ("cert_id", CborValue::Bytes(&cert_id)),
        ("cert_cbor", CborValue::Bytes(&oversize_cert)),
        ("owner_sig_ed25519", CborValue::Bytes(&[5u8; 64])),
        ("role_name", CborValue::Text(ROLE_CASHIER)),
    ]))?;
    assert_eq!(
        decode_approve_request(&approve_oversize_cert),
        Err(GenesisError::InvalidInputField)
    );

    let approve_ok = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("request_id", CborValue::Bytes(&[1u8; UUID_LEN])),
        ("cert_id", CborValue::Bytes(&cert_id)),
        ("cert_cbor", CborValue::Bytes(&cert_cbor)),
        ("owner_sig_ed25519", CborValue::Bytes(&[5u8; 64])),
        ("role_name", CborValue::Text(ROLE_CASHIER)),
    ]))?;
    let decoded_approve = decode_approve_request(&approve_ok)?;
    assert_eq!(decoded_approve.role_name, ROLE_CASHIER);

    let reply = encode_pending_genesis_reply(&PendingGenesisReply {
        claim_id: [1u8; 16],
        tenant_id: [2u8; 16],
        claim_code: None,
        qr_payload: None,
        expires_at_us: T0_US,
        code_already_issued: true,
        notice: Some(REPLAY_PENDING_NOTICE.to_owned()),
    })?;
    assert!(!reply.is_empty());
    Ok(())
}

#[test]
fn all_twenty_rfc_error_codes_and_messages_exact() {
    let expected: [(GenesisError, &str, StatusCode, &str); 20] = [
        (GenesisError::PowInvalidOrExpired, "POW_INVALID_OR_EXPIRED", StatusCode::BAD_REQUEST, "Verifikasi pendaftaran barusan sudah habis waktunya. Coba ulangi sebentar lagi."),
        (GenesisError::GenesisRateLimited, "GENESIS_RATE_LIMITED", StatusCode::TOO_MANY_REQUESTS, "Pendaftaran dari jaringan ini lagi agak ramai. Tunggu sebentar, lalu coba lagi."),
        (GenesisError::GenesisIdempotencyConflict, "GENESIS_IDEMPOTENCY_CONFLICT", StatusCode::CONFLICT, "Pendaftaran ini sudah tercatat untuk data toko yang lain. Mulai pendaftaran baru kalau mau buat toko berbeda."),
        (GenesisError::InvalidInputField, "INVALID_INPUT_FIELD", StatusCode::BAD_REQUEST, "Ada isian yang formatnya belum pas. Cek kembali nama, nomor WhatsApp, atau email yang dimasukkan."),
        (GenesisError::DeviceKeyInvalidOrPopFailed, "DEVICE_KEY_INVALID_OR_POP_FAILED", StatusCode::BAD_REQUEST, "Kunci perangkat belum terbaca dengan benar. Coba ulangi proses pendaftarannya."),
        (GenesisError::DeviceOrActorAlreadyExists, "DEVICE_OR_ACTOR_ALREADY_EXISTS", StatusCode::CONFLICT, "Perangkat atau akun ini sudah dipakai di toko. Pakai perangkat atau akun baru untuk mendaftar."),
        (GenesisError::ClaimCodeInvalidOrExpired, "CLAIM_CODE_INVALID_OR_EXPIRED", StatusCode::BAD_REQUEST, "Kode aktivasi belum cocok atau sudah habis waktunya. Coba buat pendaftaran baru dari awal."),
        (GenesisError::ClaimCodeAttemptsExceeded, "CLAIM_CODE_ATTEMPTS_EXCEEDED", StatusCode::TOO_MANY_REQUESTS, "Kode aktivasi ini sudah terlalu sering dicoba, jadi ditutup dulu. Silakan ulangi pendaftaran dari awal."),
        (GenesisError::JoinCodeInvalidOrExpired, "JOIN_CODE_INVALID_OR_EXPIRED", StatusCode::BAD_REQUEST, "Kode undangan belum cocok atau sudah habis waktunya. Cek lagi atau minta kode baru dari pemilik toko."),
        (GenesisError::JoinCodeAttemptsExceeded, "JOIN_CODE_ATTEMPTS_EXCEEDED", StatusCode::TOO_MANY_REQUESTS, "Kode undangan ini sudah terlalu sering dicoba, jadi ditutup dulu. Minta kode baru dari pemilik toko."),
        (GenesisError::QuotaDevicesExceeded, "QUOTA_DEVICES_EXCEEDED", StatusCode::CONFLICT, "Jumlah perangkat di paket sekarang sudah penuh (maksimal 5). Lepas perangkat yang tidak dipakai kalau mau tambah yang baru."),
        (GenesisError::QuotaActorsExceeded, "QUOTA_ACTORS_EXCEEDED", StatusCode::CONFLICT, "Jumlah akun staf di paket sekarang sudah penuh (maksimal 10). Nonaktifkan akun yang sudah tidak dipakai untuk menambah baru."),
        (GenesisError::CertExpiredOffline, "CERT_EXPIRED_OFFLINE", StatusCode::FORBIDDEN, "Akses perangkat ini perlu diperpanjang dulu. Sambungkan ke internet sebentar supaya pemilik toko bisa menyetujuinya."),
        (GenesisError::OwnerKeyRosterSyncRequired, "OWNER_KEY_ROSTER_SYNC_REQUIRED", StatusCode::CONFLICT, "Data kunci pemilik toko baru diperbarui. Sambungkan ke internet dan tarik pembaruan data toko dulu, ya."),
        (GenesisError::AgentAlreadyEnrolled, "AGENT_ALREADY_ENROLLED", StatusCode::CONFLICT, "Perangkat ini sudah terhubung ke sebuah toko."),
        (GenesisError::AgentUnenrolled, "AGENT_UNENROLLED", StatusCode::CONFLICT, "Perangkat ini belum terhubung ke toko mana pun. Masukkan kode undangan dari pemilik toko dulu."),
        (GenesisError::AgentStateCorruptOrIncomplete, "AGENT_STATE_CORRUPT_OR_INCOMPLETE", StatusCode::SERVICE_UNAVAILABLE, "Data pengaturan perangkat ini belum lengkap atau tidak terbaca. Biarkan dulu data yang ada dan minta pemilik toko mengeceknya."),
        (GenesisError::ApproverSameAsActor, "APPROVER_SAME_AS_ACTOR", StatusCode::FORBIDDEN, "Persetujuan ini perlu pakai akun supervisor lain, bukan akun yang sedang aktif."),
        (GenesisError::SupervisorSlotNotEnrolled, "SUPERVISOR_SLOT_NOT_ENROLLED", StatusCode::FORBIDDEN, "Akun supervisor ini belum terdaftar di perangkat ini. Minta pemilik toko menambahkannya dulu."),
        (GenesisError::SoftwareFallbackDisallowedHighValue, "SOFTWARE_FALLBACK_DISALLOWED_HIGH_VALUE", StatusCode::FORBIDDEN, "Toko ini wajib memakai perangkat dengan chip keamanan bawaan (TPM/Keystore). Gunakan perangkat yang mendukung untuk lanjut."),
    ];

    assert_eq!(GenesisError::all().len(), expected.len());
    for (err, code, status, msg) in expected {
        assert_eq!(err.error_code(), code);
        assert_eq!(err.status_code(), status);
        assert_eq!(err.user_message(), msg);
        assert_eq!(err.to_string(), msg);
        let wrapped = ServerError::Genesis(err);
        assert_eq!(wrapped.error_code(), code);
        assert_eq!(wrapped.status_code(), status);
        assert_eq!(wrapped.to_string(), msg);
    }
    assert_eq!(
        REPLAY_PENDING_NOTICE,
        "Pendaftaran toko sudah tercatat. Kalau kode sebelumnya belum sempat tersimpan, ulangi pendaftaran setelah jeda sebentar."
    );
}

#[test]
fn join_prepare_wire_roundtrip_is_zero_pii_and_rejects_extra_keys() -> TestResult {
    let req_cbor = atago_core::cbor::encode(&atago_core::cbor::CborValue::Map(vec![
        ("schema", atago_core::cbor::CborValue::Uint(1)),
        (
            "join_code",
            atago_core::cbor::CborValue::Text("23456789ABCD"),
        ),
    ]))?;
    let decoded = atago_server::genesis_wire::decode_join_prepare_request(&req_cbor)?;
    assert_eq!(decoded.join_code, "23456789ABCD");

    let bad_cbor = atago_core::cbor::encode(&atago_core::cbor::CborValue::Map(vec![
        ("schema", atago_core::cbor::CborValue::Uint(1)),
        (
            "join_code",
            atago_core::cbor::CborValue::Text("23456789ABCD"),
        ),
        ("extra", atago_core::cbor::CborValue::Uint(9)),
    ]))?;
    assert!(atago_server::genesis_wire::decode_join_prepare_request(&bad_cbor).is_err());

    let reply_cbor = atago_server::genesis_wire::encode_join_prepare_reply(
        &atago_server::genesis_wire::JoinPrepareReply {
            tenant_id: [0x11u8; 16],
            owner_ed25519_pub: [0x22u8; 32],
            expires_at_us: 1_900_000_000_000_000,
        },
    )?;
    assert!(!reply_cbor.is_empty());
    Ok(())
}
