//! Pure cryptographic and policy tests for `atago_server::webauthn` (Phase 9B-1, ADR-0128).

use atago_core::constants::HASH_LEN;
use atago_server::api_error::ServerError;
use atago_server::webauthn::{
    base64url_encode_nopad, parse_cose_pubkey, verify_fido2_assertion, CoseAlg, ParsedCoseKey,
    WebAuthnCredential,
};
use ed25519_dalek::{Signer as _, SigningKey};
use openssl::bn::BigNumContext;
use openssl::ec::{EcGroup, EcKey, PointConversionForm};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::sha::sha256;
use openssl::sign::Signer;

const RP_ID: &str = "pos.atago.example";
const ORIGIN: &str = "https://pos.atago.example";

fn cose_es256_bytes(x: &[u8], y: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(77);
    out.push(0xa5);
    out.extend_from_slice(&[0x01, 0x02]);
    out.extend_from_slice(&[0x03, 0x26]);
    out.extend_from_slice(&[0x20, 0x01]);
    out.extend_from_slice(&[0x21, 0x58, 0x20]);
    out.extend_from_slice(x);
    out.extend_from_slice(&[0x22, 0x58, 0x20]);
    out.extend_from_slice(y);
    out
}

fn cose_eddsa_bytes(pub_key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(42);
    out.push(0xa4);
    out.extend_from_slice(&[0x01, 0x01]);
    out.extend_from_slice(&[0x03, 0x27]);
    out.extend_from_slice(&[0x20, 0x06]);
    out.extend_from_slice(&[0x21, 0x58, 0x20]);
    out.extend_from_slice(pub_key);
    out
}

struct P256Pair {
    pkey: PKey<Private>,
    x: [u8; 32],
    y: [u8; 32],
}

fn generate_p256_pair() -> Result<P256Pair, Box<dyn std::error::Error>> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let ec = EcKey::generate(&group)?;
    let mut ctx = BigNumContext::new()?;
    let uncompressed =
        ec.public_key()
            .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)?;
    let x = <[u8; 32]>::try_from(&uncompressed[1..33])?;
    let y = <[u8; 32]>::try_from(&uncompressed[33..65])?;
    let pkey = PKey::from_ec_key(ec)?;
    Ok(P256Pair { pkey, x, y })
}

fn build_auth_data(rp_id: &str, flags: u8, sign_count: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(37);
    out.extend_from_slice(&sha256(rp_id.as_bytes()));
    out.push(flags);
    out.extend_from_slice(&sign_count.to_be_bytes());
    out
}

fn build_client_data(
    typ: &str,
    challenge: &[u8; HASH_LEN],
    origin: &str,
    cross: Option<bool>,
) -> Vec<u8> {
    let ch = base64url_encode_nopad(challenge);
    let json = match cross {
        Some(v) => format!(
            "{{\"type\":\"{typ}\",\"challenge\":\"{ch}\",\"origin\":\"{origin}\",\"crossOrigin\":{v}}}"
        ),
        None => format!("{{\"type\":\"{typ}\",\"challenge\":\"{ch}\",\"origin\":\"{origin}\"}}"),
    };
    json.into_bytes()
}

fn sign_es256(
    pkey: &PKey<Private>,
    auth_data: &[u8],
    client_data_json: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let client_hash = sha256(client_data_json);
    let mut signed = Vec::with_capacity(auth_data.len() + client_hash.len());
    signed.extend_from_slice(auth_data);
    signed.extend_from_slice(&client_hash);
    let mut signer = Signer::new(MessageDigest::sha256(), pkey)?;
    signer.update(&signed)?;
    Ok(signer.sign_to_vec()?)
}

fn sign_eddsa(sk: &SigningKey, auth_data: &[u8], client_data_json: &[u8]) -> Vec<u8> {
    let client_hash = sha256(client_data_json);
    let mut signed = Vec::with_capacity(auth_data.len() + client_hash.len());
    signed.extend_from_slice(auth_data);
    signed.extend_from_slice(&client_hash);
    sk.sign(&signed).to_bytes().to_vec()
}

#[test]
fn valid_es256_cose_and_fido2_assertion_succeeds() -> Result<(), Box<dyn std::error::Error>> {
    let P256Pair { pkey, x, y } = generate_p256_pair()?;
    let cose = cose_es256_bytes(&x, &y);
    assert_eq!(parse_cose_pubkey(&cose)?, ParsedCoseKey::Es256 { x, y });

    let cred = WebAuthnCredential {
        credential_id: vec![0x42; 32],
        cose_pubkey: cose,
        alg: CoseAlg::Es256,
        sign_count: 0,
    };
    let challenge = [0x99; HASH_LEN];

    let auth0 = build_auth_data(RP_ID, 0x05, 0);
    let client = build_client_data("webauthn.get", &challenge, ORIGIN, Some(false));
    let sig0 = sign_es256(&pkey, &auth0, &client)?;
    let verified0 =
        verify_fido2_assertion(&cred, RP_ID, ORIGIN, &challenge, &auth0, &client, &sig0)?;
    assert_eq!(verified0.sign_count, 0);
    assert!(verified0.user_verified);

    let auth1 = build_auth_data(RP_ID, 0x05, 1);
    let sig1 = sign_es256(&pkey, &auth1, &client)?;
    let verified1 =
        verify_fido2_assertion(&cred, RP_ID, ORIGIN, &challenge, &auth1, &client, &sig1)?;
    assert_eq!(verified1.sign_count, 1);
    Ok(())
}

#[test]
fn valid_eddsa_cose_and_fido2_assertion_succeeds() -> Result<(), Box<dyn std::error::Error>> {
    let sk = SigningKey::from_bytes(&[0x71; 32]);
    let pk = sk.verifying_key().to_bytes();
    let cose = cose_eddsa_bytes(&pk);
    assert_eq!(
        parse_cose_pubkey(&cose)?,
        ParsedCoseKey::EdDsa { pub_key: pk }
    );

    let cred = WebAuthnCredential {
        credential_id: vec![0x55; 24],
        cose_pubkey: cose,
        alg: CoseAlg::EdDsa,
        sign_count: 10,
    };
    let challenge = [0x33; HASH_LEN];
    let auth = build_auth_data(RP_ID, 0x05, 11);
    let client = build_client_data("webauthn.get", &challenge, ORIGIN, None);
    let sig = sign_eddsa(&sk, &auth, &client);

    let verified = verify_fido2_assertion(&cred, RP_ID, ORIGIN, &challenge, &auth, &client, &sig)?;
    assert_eq!(verified.sign_count, 11);
    assert!(verified.user_verified);
    Ok(())
}

#[test]
fn parse_cose_rejects_invalid_points_weak_keys_and_malformed_cbor(
) -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        parse_cose_pubkey(&cose_es256_bytes(&[0u8; 32], &[0u8; 32])),
        Err(ServerError::InvalidWebAuthnCredential)
    );
    assert_eq!(
        parse_cose_pubkey(&cose_eddsa_bytes(&[0u8; 32])),
        Err(ServerError::InvalidWebAuthnCredential)
    );
    let P256Pair { x, y, .. } = generate_p256_pair()?;
    let mut with_trailing = cose_es256_bytes(&x, &y);
    with_trailing.push(0x00);
    assert_eq!(
        parse_cose_pubkey(&with_trailing),
        Err(ServerError::InvalidWebAuthnCredential)
    );
    let mut full_bad = vec![
        0xa4, 0x01, 0x01, 0x03, 0x39, 0x01, 0x00, 0x20, 0x06, 0x21, 0x58, 0x20,
    ];
    full_bad.extend_from_slice(&[0x12; 32]);
    assert_eq!(
        parse_cose_pubkey(&full_bad),
        Err(ServerError::InvalidWebAuthnCredential)
    );
    Ok(())
}

#[test]
fn verify_assertion_enforces_uv_up_sign_count_origin_challenge_and_sig(
) -> Result<(), Box<dyn std::error::Error>> {
    let sk = SigningKey::from_bytes(&[0x88; 32]);
    let pk = sk.verifying_key().to_bytes();
    let cred = WebAuthnCredential {
        credential_id: vec![0x66; 32],
        cose_pubkey: cose_eddsa_bytes(&pk),
        alg: CoseAlg::EdDsa,
        sign_count: 5,
    };
    let challenge = [0xAA; HASH_LEN];

    let auth_no_uv = build_auth_data(RP_ID, 0x01, 6);
    let client_ok = build_client_data("webauthn.get", &challenge, ORIGIN, None);
    let sig_no_uv = sign_eddsa(&sk, &auth_no_uv, &client_ok);
    assert_eq!(
        verify_fido2_assertion(
            &cred,
            RP_ID,
            ORIGIN,
            &challenge,
            &auth_no_uv,
            &client_ok,
            &sig_no_uv
        ),
        Err(ServerError::InvalidFido2Assertion)
    );

    let auth_no_up = build_auth_data(RP_ID, 0x04, 6);
    let sig_no_up = sign_eddsa(&sk, &auth_no_up, &client_ok);
    assert_eq!(
        verify_fido2_assertion(
            &cred,
            RP_ID,
            ORIGIN,
            &challenge,
            &auth_no_up,
            &client_ok,
            &sig_no_up
        ),
        Err(ServerError::InvalidFido2Assertion)
    );

    for bad_count in [0_u32, 4_u32, 5_u32] {
        let auth_replay = build_auth_data(RP_ID, 0x05, bad_count);
        let sig_replay = sign_eddsa(&sk, &auth_replay, &client_ok);
        assert_eq!(
            verify_fido2_assertion(
                &cred,
                RP_ID,
                ORIGIN,
                &challenge,
                &auth_replay,
                &client_ok,
                &sig_replay
            ),
            Err(ServerError::InvalidFido2Assertion)
        );
    }

    let auth_bad_rp = build_auth_data("evil.example", 0x05, 6);
    let sig_bad_rp = sign_eddsa(&sk, &auth_bad_rp, &client_ok);
    assert_eq!(
        verify_fido2_assertion(
            &cred,
            RP_ID,
            ORIGIN,
            &challenge,
            &auth_bad_rp,
            &client_ok,
            &sig_bad_rp
        ),
        Err(ServerError::InvalidFido2Assertion)
    );

    let auth_ok = build_auth_data(RP_ID, 0x05, 6);
    for bad_client in [
        build_client_data("webauthn.create", &challenge, ORIGIN, None),
        build_client_data("webauthn.get", &[0xBB; HASH_LEN], ORIGIN, None),
        build_client_data("webauthn.get", &challenge, "https://evil.example", None),
        build_client_data("webauthn.get", &challenge, ORIGIN, Some(true)),
    ] {
        let sig = sign_eddsa(&sk, &auth_ok, &bad_client);
        assert_eq!(
            verify_fido2_assertion(
                &cred,
                RP_ID,
                ORIGIN,
                &challenge,
                &auth_ok,
                &bad_client,
                &sig
            ),
            Err(ServerError::InvalidFido2Assertion)
        );
    }

    let mut tampered_sig = sign_eddsa(&sk, &auth_ok, &client_ok);
    tampered_sig[0] ^= 0xff;
    assert_eq!(
        verify_fido2_assertion(
            &cred,
            RP_ID,
            ORIGIN,
            &challenge,
            &auth_ok,
            &client_ok,
            &tampered_sig
        ),
        Err(ServerError::InvalidFido2Assertion)
    );
    Ok(())
}
