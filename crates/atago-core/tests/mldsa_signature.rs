//! `verify_mldsa65` (ADR-0035). Valid data comes from the 5a spike (dilithium-py, independent).
//! Every rejection is paired with the accepted control, so an always-reject stub fails.

#[allow(dead_code)]
mod mldsa_spike_data;

use atago_core::constants::{MLDSA65_PUBKEY_LEN, MLDSA65_RHO_LEN, MLDSA65_SIG_LEN};
use atago_core::error::DomainError;
use atago_core::mldsa_signature::verify_mldsa65;
use mldsa_spike_data::{MESSAGE_HEX, PUBLIC_KEY_HEX, SIG_EMPTY_CTX_HEX, SIG_OTHER_CTX_HEX};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Size of the `t1` part of the key: 1952 - 32.
const T1_LEN: usize = 1920;

struct Case {
    key: [u8; MLDSA65_PUBKEY_LEN],
    message: Vec<u8>,
    sig: [u8; MLDSA65_SIG_LEN],
    sig_other_ctx: [u8; MLDSA65_SIG_LEN],
}

fn case() -> Result<Case, Box<dyn std::error::Error>> {
    Ok(Case {
        key: <[u8; MLDSA65_PUBKEY_LEN]>::try_from(hex::decode(PUBLIC_KEY_HEX)?.as_slice())?,
        message: hex::decode(MESSAGE_HEX)?,
        sig: <[u8; MLDSA65_SIG_LEN]>::try_from(hex::decode(SIG_EMPTY_CTX_HEX)?.as_slice())?,
        sig_other_ctx: <[u8; MLDSA65_SIG_LEN]>::try_from(
            hex::decode(SIG_OTHER_CTX_HEX)?.as_slice(),
        )?,
    })
}

#[test]
fn key_layout_constants_add_up() {
    assert_eq!(MLDSA65_RHO_LEN + T1_LEN, MLDSA65_PUBKEY_LEN);
}

#[test]
fn independent_signature_is_accepted() -> TestResult {
    let c = case()?;
    assert_eq!(verify_mldsa65(&c.key, &c.message, &c.sig), Ok(()));
    Ok(())
}

#[test]
fn signature_with_a_non_empty_context_is_rejected() -> TestResult {
    let c = case()?;
    assert_eq!(verify_mldsa65(&c.key, &c.message, &c.sig), Ok(()));
    assert_eq!(
        verify_mldsa65(&c.key, &c.message, &c.sig_other_ctx),
        Err(DomainError::BadSignature)
    );
    Ok(())
}

#[test]
fn all_zero_signature_is_a_bad_signature() -> TestResult {
    let c = case()?;
    assert_eq!(verify_mldsa65(&c.key, &c.message, &c.sig), Ok(()));
    let zero = [0u8; MLDSA65_SIG_LEN];
    assert_eq!(
        verify_mldsa65(&c.key, &c.message, &zero),
        Err(DomainError::BadSignature)
    );
    Ok(())
}

#[test]
fn all_zero_key_is_an_invalid_key() -> TestResult {
    let c = case()?;
    let zero = [0u8; MLDSA65_PUBKEY_LEN];
    assert_eq!(
        verify_mldsa65(&zero, &c.message, &c.sig),
        Err(DomainError::InvalidPublicKey)
    );
    Ok(())
}

#[test]
fn zero_t1_with_a_real_rho_is_an_invalid_key() -> TestResult {
    let c = case()?;
    let mut degenerate = [0u8; MLDSA65_PUBKEY_LEN];
    degenerate[..MLDSA65_RHO_LEN].copy_from_slice(&c.key[..MLDSA65_RHO_LEN]);
    assert_eq!(
        verify_mldsa65(&degenerate, &c.message, &c.sig),
        Err(DomainError::InvalidPublicKey)
    );
    Ok(())
}

#[test]
fn one_nonzero_t1_byte_is_not_caught_by_the_guard() -> TestResult {
    // The guard is only for the all-zero case (ADR-0035 item 7): a key that is almost
    // degenerate reaches the verifier, which rejects this signature as a mismatch.
    let c = case()?;
    let mut almost = [0u8; MLDSA65_PUBKEY_LEN];
    almost[MLDSA65_PUBKEY_LEN - 1] = 1;
    assert_eq!(
        verify_mldsa65(&almost, &c.message, &c.sig),
        Err(DomainError::BadSignature)
    );
    Ok(())
}

#[test]
fn one_flipped_bit_anywhere_is_rejected() -> TestResult {
    let c = case()?;
    assert_eq!(verify_mldsa65(&c.key, &c.message, &c.sig), Ok(()));
    let mut message = c.message.clone();
    message[0] ^= 1;
    assert!(verify_mldsa65(&c.key, &message, &c.sig).is_err());
    for index in [0, MLDSA65_SIG_LEN / 2, MLDSA65_SIG_LEN - 1] {
        let mut sig = c.sig;
        sig[index] ^= 1;
        assert!(
            verify_mldsa65(&c.key, &c.message, &sig).is_err(),
            "sig {index}"
        );
    }
    for index in [
        MLDSA65_RHO_LEN,
        MLDSA65_PUBKEY_LEN / 2,
        MLDSA65_PUBKEY_LEN - 1,
    ] {
        let mut key = c.key;
        key[index] ^= 1;
        assert!(
            verify_mldsa65(&key, &c.message, &c.sig).is_err(),
            "key {index}"
        );
    }
    Ok(())
}
