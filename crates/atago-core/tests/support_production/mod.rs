//! Production-profile helpers for the 5c-2 tests (ADR-0037).
//!
//! The ML-DSA-65 signature is bound to the signed preimage, so a scenario gets its signature by
//! looking the preimage up in `mldsa_5c2_data::SIGNED`. A missing signature is an error, never a
//! silent fallback to another signature.
//!
//! The tests declare `mldsa_5c_data`, `mldsa_5c2_data` and `support` at their root.

#![allow(dead_code)]

use atago_core::admit_profile::AdmitProfile;
use atago_core::constants::{MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN};

use crate::support::{device_preimage_hex, set_mldsa, set_mldsa_pub, set_profile, Scenario};

type Boxed = Box<dyn std::error::Error>;

/// The device ML-DSA-65 public key of the fixtures (derived from a public test seed).
pub fn device_key() -> Result<[u8; MLDSA65_PUBKEY_LEN], Boxed> {
    let bytes = hex::decode(crate::mldsa_5c_data::PUBLIC_KEY_HEX)?;
    Ok(<[u8; MLDSA65_PUBKEY_LEN]>::try_from(bytes.as_slice())?)
}

/// The signature (hex) recorded for a device preimage, if any.
pub fn signature_for(preimage_hex: &str) -> Option<&'static str> {
    crate::mldsa_5c2_data::SIGNED
        .iter()
        .find(|entry| entry.0 == preimage_hex)
        .map(|entry| entry.1)
}

/// Production profile, valid key, and the recorded signature of this scenario's preimage.
pub fn production_required(mut scenario: Scenario) -> Result<Scenario, Boxed> {
    let preimage = device_preimage_hex(&scenario)?;
    let signature = signature_for(&preimage).ok_or(
        "no ML-DSA-65 signature recorded for this preimage (run hitung_vektor_mldsa_5c2.py)",
    )?;
    set_profile(&mut scenario, AdmitProfile::Production);
    set_mldsa_pub(&mut scenario, device_key()?);
    set_mldsa(&mut scenario, hex::decode(signature)?);
    Ok(scenario)
}

/// Production profile, valid key, and an all-zero signature of the right length.
pub fn production_zero_signature(mut scenario: Scenario) -> Result<Scenario, Boxed> {
    set_profile(&mut scenario, AdmitProfile::Production);
    set_mldsa_pub(&mut scenario, device_key()?);
    set_mldsa(&mut scenario, vec![0u8; MLDSA65_SIG_LEN]);
    Ok(scenario)
}
