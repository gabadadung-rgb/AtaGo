//! Smoke test for the `argon2` dependency (ADR-0061).
//!
//! Verifies that the pinned `argon2 =0.6.0` with `features = ["alloc", "zeroize"]`
//! produces the P1-B byte-identical tag recorded in ADR-0060 #4(a). This proves
//! the dependency is functional before the Argon2id KDF code is written.

use argon2::{Algorithm, Argon2, Params, Version};

const SALT: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];
const SECRET: [u8; 32] = [
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
    0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
    0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
];
const PASSWORD: &[u8] = b"1234";
const EXPECTED_TAG_HEX: &str =
    "eadee8192fdf9ac38d25d3378dd7c2d45df7690e9709ce58db960e6e590416bc";

#[test]
fn argon2id_with_secret_matches_p1b_expected_tag() {
    let params = Params::new(65536, 3, 4, Some(32)).expect("valid Argon2 params");
    let argon2 =
        Argon2::new_with_secret(&SECRET, Algorithm::Argon2id, Version::V0x13, params)
            .expect("new_with_secret accepted");
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(PASSWORD, &SALT, &mut out)
        .expect("hash_password_into succeeds");

    let actual = out.iter().map(|b| format!("{:02x}", b)).collect::<String>();
    assert_eq!(actual, EXPECTED_TAG_HEX);
}
