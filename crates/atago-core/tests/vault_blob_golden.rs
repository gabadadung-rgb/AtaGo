//! Golden Vector 005 (ADR-0063): wrapped-DEK blob. Bytes come from `hitung_vektor_005.py`
//! (cryptography + PyNaCl), never from this crate. Do not edit the vector to fit the code.

mod vault_blob_data;

use atago_core::argon2id::KdfParams;
use atago_core::constants::VAULT_BLOB_LEN;
use atago_core::error::DomainError;
use atago_core::ports::{DeviceSecretPort, EntropyPort};
use atago_core::vault_blob::{open_vault, seal_vault, OpenOutcome, VaultContext};
use vault_blob_data::{HARDWARE_BLOB_HEX, SOFTWARE_BLOB_HEX};
use zeroize::Zeroizing;

const DEVICE: [u8; 16] = [
    0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xd1,
];
const TENANT: [u8; 16] = [
    0x01, 0x9a, 0x11, 0x01, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb1,
];
const PASSWORD: &[u8] = b"1234";

fn secret_bytes() -> [u8; 32] {
    std::array::from_fn(|i| 0x20 + i as u8)
}

fn dek_bytes() -> [u8; 32] {
    std::array::from_fn(|i| 0x80 + i as u8)
}

struct FixedSecret([u8; 32]);
impl DeviceSecretPort for FixedSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; 32]>, DomainError> {
        Ok(Zeroizing::new(self.0))
    }
}

struct FailingSecret;
impl DeviceSecretPort for FailingSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; 32]>, DomainError> {
        Err(DomainError::DeviceSecretUnavailable)
    }
}

/// Hands out the salt (00..0f) then the nonce (40..57), the same bytes the Python script used.
struct Scripted(Vec<Vec<u8>>);
impl EntropyPort for Scripted {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        if self.0.is_empty() {
            return Err(DomainError::EntropyUnavailable);
        }
        out.copy_from_slice(&self.0.remove(0));
        Ok(())
    }
}

fn golden_entropy() -> Scripted {
    Scripted(vec![(0..16).collect(), (0x40..0x58).collect()])
}

fn ctx() -> VaultContext<'static> {
    VaultContext {
        device_id: &DEVICE,
        tenant_id: &TENANT,
    }
}

fn is_dek(outcome: Result<OpenOutcome, DomainError>) -> bool {
    matches!(outcome, Ok(OpenOutcome::Opened(d)) if *d == dek_bytes())
}

fn is_wrong(outcome: Result<OpenOutcome, DomainError>) -> bool {
    matches!(outcome, Ok(OpenOutcome::WrongCredentials))
}

fn blob(hex_str: &str) -> Vec<u8> {
    hex::decode(hex_str).unwrap()
}

fn open(bytes: &[u8]) -> Result<OpenOutcome, DomainError> {
    open_vault(bytes, PASSWORD, &ctx(), &FixedSecret(secret_bytes()))
}

#[test]
fn seal_matches_python_vector_hardware_tier() {
    let sealed = seal_vault(
        &dek_bytes(),
        PASSWORD,
        &ctx(),
        KdfParams::hardware_tier(),
        &FixedSecret(secret_bytes()),
        &mut golden_entropy(),
    )
    .unwrap();
    assert_eq!(sealed.as_bytes().len(), VAULT_BLOB_LEN);
    assert_eq!(hex::encode(sealed.as_bytes()), HARDWARE_BLOB_HEX);
}

#[test]
fn seal_matches_python_vector_software_tier() {
    let sealed = seal_vault(
        &dek_bytes(),
        PASSWORD,
        &ctx(),
        KdfParams::software_tier(),
        &FixedSecret(secret_bytes()),
        &mut golden_entropy(),
    )
    .unwrap();
    assert_eq!(hex::encode(sealed.as_bytes()), SOFTWARE_BLOB_HEX);
}

#[test]
fn both_python_blobs_open_to_the_dek() {
    assert!(is_dek(open(&blob(HARDWARE_BLOB_HEX))));
    assert!(is_dek(open(&blob(SOFTWARE_BLOB_HEX))));
}

#[test]
fn wrong_password_secret_device_or_tenant_is_wrong_credentials() {
    let bytes = blob(HARDWARE_BLOB_HEX);
    let mut other_secret = secret_bytes();
    other_secret[31] ^= 1;
    let mut other_dev = DEVICE;
    other_dev[15] ^= 1;
    let mut other_ten = TENANT;
    other_ten[15] ^= 1;
    let s = FixedSecret(secret_bytes());
    assert!(is_wrong(open_vault(&bytes, b"1235", &ctx(), &s)));
    assert!(is_wrong(open_vault(
        &bytes,
        PASSWORD,
        &ctx(),
        &FixedSecret(other_secret)
    )));
    let c1 = VaultContext {
        device_id: &other_dev,
        tenant_id: &TENANT,
    };
    let c2 = VaultContext {
        device_id: &DEVICE,
        tenant_id: &other_ten,
    };
    assert!(is_wrong(open_vault(&bytes, PASSWORD, &c1, &s)));
    assert!(is_wrong(open_vault(&bytes, PASSWORD, &c2, &s)));
}

#[test]
fn one_flipped_bit_per_region_fails_to_open() {
    let good = blob(HARDWARE_BLOB_HEX);
    // salt, nonce, ciphertext, tag edges, plus low bits of m and t that stay inside the D1 bounds.
    for index in [5usize, 9, 14, 29, 30, 53, 54, 85, 86, 101] {
        let mut bad = good.clone();
        bad[index] ^= 1;
        assert!(is_wrong(open(&bad)), "byte {index}");
    }
}

#[test]
fn wrong_length_version_or_algorithm_is_invalid_blob() {
    let good = blob(HARDWARE_BLOB_HEX);
    for length in [0usize, 101] {
        assert_eq!(
            open(&good[..length]).unwrap_err(),
            DomainError::InvalidVaultBlob
        );
    }
    let mut longer = good.clone();
    longer.push(0);
    assert_eq!(open(&longer).unwrap_err(), DomainError::InvalidVaultBlob);
    for (index, value) in [(0usize, 0u8), (0, 2), (1, 0), (1, 2)] {
        let mut bad = good.clone();
        bad[index] = value;
        assert_eq!(open(&bad).unwrap_err(), DomainError::InvalidVaultBlob);
    }
}

#[test]
fn kdf_params_outside_bounds_are_rejected_before_any_port_call() {
    let good = blob(HARDWARE_BLOB_HEX);
    let cases: [(usize, [u8; 4]); 6] = [
        (2, 19455u32.to_be_bytes()),
        (2, 262_145u32.to_be_bytes()),
        (6, 1u32.to_be_bytes()),
        (6, 11u32.to_be_bytes()),
        (10, 0u32.to_be_bytes()),
        (10, 9u32.to_be_bytes()),
    ];
    for (offset, value) in cases {
        let mut bad = good.clone();
        bad[offset..offset + 4].copy_from_slice(&value);
        // FailingSecret proves the port was never reached: the bounds error wins.
        let got = open_vault(&bad, PASSWORD, &ctx(), &FailingSecret);
        assert_eq!(
            got.unwrap_err(),
            DomainError::InvalidKdfParams,
            "offset {offset}"
        );
    }
}

#[test]
fn port_failures_are_errors_not_wrong_credentials() {
    let good = blob(HARDWARE_BLOB_HEX);
    let got = open_vault(&good, PASSWORD, &ctx(), &FailingSecret);
    assert_eq!(got.unwrap_err(), DomainError::DeviceSecretUnavailable);
    let sealed = seal_vault(
        &dek_bytes(),
        PASSWORD,
        &ctx(),
        KdfParams::hardware_tier(),
        &FixedSecret(secret_bytes()),
        &mut Scripted(vec![]),
    );
    assert_eq!(sealed.unwrap_err(), DomainError::EntropyUnavailable);
    let sealed = seal_vault(
        &dek_bytes(),
        PASSWORD,
        &ctx(),
        KdfParams::hardware_tier(),
        &FailingSecret,
        &mut golden_entropy(),
    );
    assert_eq!(sealed.unwrap_err(), DomainError::DeviceSecretUnavailable);
}

#[test]
fn opened_outcome_never_prints_the_dek() {
    let shown = format!("{:?}", open(&blob(HARDWARE_BLOB_HEX)).unwrap());
    assert_eq!(shown, "Opened(<redacted>)");
}
