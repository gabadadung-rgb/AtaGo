//! Integration tests for the Argon2id KDF primitive (ADR-0060 P1-B, ADR-0062).

use atago_core::argon2id::{derive_kek, KdfParams};

const SALT_16: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];
const SECRET_32: [u8; 32] = [
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
];
const P1B_TAG: [u8; 32] = [
    0xea, 0xde, 0xe8, 0x19, 0x2f, 0xdf, 0x9a, 0xc3, 0x8d, 0x25, 0xd3, 0x37, 0x8d, 0xd7, 0xc2, 0xd4,
    0x5d, 0xf7, 0x69, 0x0e, 0x97, 0x09, 0xce, 0x58, 0xdb, 0x96, 0x0e, 0x6e, 0x59, 0x04, 0x16, 0xbc,
];

// D1 bounds (ADR-0062). Duplicated here as contract numbers on purpose, so that a change
// in constants.rs without a matching test change is caught by the test run.
const MIN_M: u32 = 19456;
const MAX_M: u32 = 262144;
const MIN_T: u32 = 2;
const MAX_T: u32 = 10;
const MIN_P: u32 = 1;
const MAX_P: u32 = 8;
const HW_M: u32 = 19456;
const HW_T: u32 = 2;
const HW_P: u32 = 1;
const SW_M: u32 = 65536;
const SW_T: u32 = 3;
const SW_P: u32 = 4;

#[test]
fn p1b_known_answer_is_byte_identical() {
    let params = KdfParams::new(65536, 3, 4).expect("P1-B params must be within bounds");
    let tag = derive_kek(b"1234", &SECRET_32, &SALT_16, params)
        .expect("derive_kek on the P1-B vector must succeed");
    assert_eq!(&*tag, &P1B_TAG);
}

#[test]
fn hardware_tier_uses_k2_values() {
    let p = KdfParams::hardware_tier();
    assert_eq!(p.m_cost_kib(), HW_M);
    assert_eq!(p.t_cost(), HW_T);
    assert_eq!(p.p_cost(), HW_P);
}

#[test]
fn software_tier_uses_k2_values() {
    let p = KdfParams::software_tier();
    assert_eq!(p.m_cost_kib(), SW_M);
    assert_eq!(p.t_cost(), SW_T);
    assert_eq!(p.p_cost(), SW_P);
}

#[test]
fn lower_bound_is_accepted_and_lower_minus_one_is_rejected() {
    assert!(KdfParams::new(MIN_M, MIN_T, MIN_P).is_ok());
    assert!(KdfParams::new(MIN_M - 1, MIN_T, MIN_P).is_err());
    assert!(KdfParams::new(MIN_M, MIN_T - 1, MIN_P).is_err());
    assert!(KdfParams::new(MIN_M, MIN_T, MIN_P - 1).is_err());
}

#[test]
fn upper_bound_is_accepted_and_upper_plus_one_is_rejected() {
    assert!(KdfParams::new(MAX_M, MAX_T, MAX_P).is_ok());
    assert!(KdfParams::new(MAX_M + 1, MAX_T, MAX_P).is_err());
    assert!(KdfParams::new(MAX_M, MAX_T + 1, MAX_P).is_err());
    assert!(KdfParams::new(MAX_M, MAX_T, MAX_P + 1).is_err());
}

#[test]
fn derives_deterministically() {
    let params = KdfParams::hardware_tier();
    let a = derive_kek(b"1234", &SECRET_32, &SALT_16, params).expect("first derive");
    let b = derive_kek(b"1234", &SECRET_32, &SALT_16, params).expect("second derive");
    assert_eq!(&*a, &*b);
}

#[test]
fn password_change_changes_output() {
    let params = KdfParams::hardware_tier();
    let a = derive_kek(b"1234", &SECRET_32, &SALT_16, params).expect("derive 1234");
    let b = derive_kek(b"1235", &SECRET_32, &SALT_16, params).expect("derive 1235");
    assert_ne!(&*a, &*b);
}

#[test]
fn secret_change_changes_output() {
    let params = KdfParams::hardware_tier();
    let mut other = SECRET_32;
    other[0] ^= 0xFF;
    let a = derive_kek(b"1234", &SECRET_32, &SALT_16, params).expect("derive original");
    let b = derive_kek(b"1234", &other, &SALT_16, params).expect("derive mutated");
    assert_ne!(&*a, &*b);
}

#[test]
fn salt_change_changes_output() {
    let params = KdfParams::hardware_tier();
    let mut other = SALT_16;
    other[0] ^= 0xFF;
    let a = derive_kek(b"1234", &SECRET_32, &SALT_16, params).expect("derive original");
    let b = derive_kek(b"1234", &SECRET_32, &other, params).expect("derive mutated");
    assert_ne!(&*a, &*b);
}

#[test]
fn parameter_change_changes_output() {
    let a = derive_kek(b"1234", &SECRET_32, &SALT_16, KdfParams::hardware_tier())
        .expect("hardware tier");
    let alt = KdfParams::new(HW_M, HW_T + 1, HW_P).expect("still within bounds");
    let b = derive_kek(b"1234", &SECRET_32, &SALT_16, alt).expect("t+1");
    assert_ne!(&*a, &*b);
}

#[test]
fn empty_password_is_accepted() {
    // Library-level behaviour; PIN-length policy is TODO(spec) in SAD §14 (see ADR-0062).
    let params = KdfParams::hardware_tier();
    let tag = derive_kek(b"", &SECRET_32, &SALT_16, params).expect("empty password accepted");
    assert_eq!(tag.len(), 32);
}
