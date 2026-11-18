//! ADR-0035 items 7 and 8: a key whose `t1` is all zero. The forged signatures come from
//! `hitung_vektor_mldsa_5b.py` and were accepted by an independent implementation (dilithium-py).
//! `raw_probe_records_what_ml_dsa_does` prints what `ml-dsa` itself does without our guard.
//! Run with `-- --nocapture` to see it.

#[allow(dead_code)]
mod mldsa_forgery_data;
#[allow(dead_code)]
mod mldsa_spike_data;

use atago_core::constants::{MLDSA65_PUBKEY_LEN, MLDSA65_RHO_LEN, MLDSA65_SIG_LEN};
use atago_core::error::DomainError;
use atago_core::mldsa_signature::verify_mldsa65;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, Verifier, VerifyingKey};
use mldsa_forgery_data::{FORGED_SIG_REAL_RHO_HEX, FORGED_SIG_ZERO_KEY_HEX};
use mldsa_spike_data::{MESSAGE_HEX, PUBLIC_KEY_HEX, SIG_EMPTY_CTX_HEX};

type Boxed = Box<dyn std::error::Error>;

struct Data {
    honest_key: [u8; MLDSA65_PUBKEY_LEN],
    real_rho_t1_zero: [u8; MLDSA65_PUBKEY_LEN],
    zero_key: [u8; MLDSA65_PUBKEY_LEN],
    message: Vec<u8>,
    forged_real_rho: [u8; MLDSA65_SIG_LEN],
    forged_zero_key: [u8; MLDSA65_SIG_LEN],
}

fn data() -> Result<Data, Boxed> {
    let honest_key = <[u8; MLDSA65_PUBKEY_LEN]>::try_from(hex::decode(PUBLIC_KEY_HEX)?.as_slice())?;
    let mut real_rho_t1_zero = [0u8; MLDSA65_PUBKEY_LEN];
    real_rho_t1_zero[..MLDSA65_RHO_LEN].copy_from_slice(&honest_key[..MLDSA65_RHO_LEN]);
    Ok(Data {
        honest_key,
        real_rho_t1_zero,
        zero_key: [0u8; MLDSA65_PUBKEY_LEN],
        message: hex::decode(MESSAGE_HEX)?,
        forged_real_rho: <[u8; MLDSA65_SIG_LEN]>::try_from(
            hex::decode(FORGED_SIG_REAL_RHO_HEX)?.as_slice(),
        )?,
        forged_zero_key: <[u8; MLDSA65_SIG_LEN]>::try_from(
            hex::decode(FORGED_SIG_ZERO_KEY_HEX)?.as_slice(),
        )?,
    })
}

/// What the library alone says, with no guard in front (same calls as the 5a spike).
fn raw_accepts(key: &[u8; MLDSA65_PUBKEY_LEN], msg: &[u8], sig: &[u8; MLDSA65_SIG_LEN]) -> bool {
    let Ok(encoded_key) = EncodedVerifyingKey::<MlDsa65>::try_from(key.as_slice()) else {
        return false;
    };
    let verifying_key = VerifyingKey::<MlDsa65>::decode(&encoded_key);
    let Ok(encoded_sig) = EncodedSignature::<MlDsa65>::try_from(sig.as_slice()) else {
        return false;
    };
    let Some(parsed) = Signature::<MlDsa65>::decode(&encoded_sig) else {
        return false;
    };
    verifying_key.verify(msg, &parsed).is_ok()
}

#[test]
fn raw_probe_records_what_ml_dsa_does() -> Result<(), Boxed> {
    let d = data()?;
    let honest = raw_accepts(&d.honest_key, &d.message, &hex_sig(SIG_EMPTY_CTX_HEX)?);
    assert!(honest, "control: the honest signature must be accepted");
    let real = raw_accepts(&d.real_rho_t1_zero, &d.message, &d.forged_real_rho);
    let zero = raw_accepts(&d.zero_key, &d.message, &d.forged_zero_key);
    let on_honest = raw_accepts(&d.honest_key, &d.message, &d.forged_real_rho);
    eprintln!("ADR-0035 item 8: ml-dsa raw accepts forgery, real rho and t1 = 0: {real}");
    eprintln!("ADR-0035 item 8: ml-dsa raw accepts forgery, all-zero key: {zero}");
    eprintln!(
        "ADR-0035 item 8: ml-dsa raw accepts the same forgery on the honest key: {on_honest}"
    );
    assert!(!on_honest, "control: an honest key must reject the forgery");
    Ok(())
}

fn hex_sig(text: &str) -> Result<[u8; MLDSA65_SIG_LEN], Boxed> {
    Ok(<[u8; MLDSA65_SIG_LEN]>::try_from(
        hex::decode(text)?.as_slice(),
    )?)
}

#[test]
fn guard_rejects_the_forgery_for_a_zero_t1_key() -> Result<(), Boxed> {
    let d = data()?;
    let honest = verify_mldsa65(&d.honest_key, &d.message, &hex_sig(SIG_EMPTY_CTX_HEX)?);
    assert_eq!(honest, Ok(()));
    assert_eq!(
        verify_mldsa65(&d.real_rho_t1_zero, &d.message, &d.forged_real_rho),
        Err(DomainError::InvalidPublicKey)
    );
    Ok(())
}

#[test]
fn guard_rejects_the_forgery_for_the_all_zero_key() -> Result<(), Boxed> {
    let d = data()?;
    let honest = verify_mldsa65(&d.honest_key, &d.message, &hex_sig(SIG_EMPTY_CTX_HEX)?);
    assert_eq!(honest, Ok(()));
    assert_eq!(
        verify_mldsa65(&d.zero_key, &d.message, &d.forged_zero_key),
        Err(DomainError::InvalidPublicKey)
    );
    Ok(())
}

#[test]
fn forgery_is_rejected_by_an_honest_key() -> Result<(), Boxed> {
    let d = data()?;
    assert_eq!(
        verify_mldsa65(&d.honest_key, &d.message, &d.forged_real_rho),
        Err(DomainError::BadSignature)
    );
    Ok(())
}
