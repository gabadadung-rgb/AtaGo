//! ML-DSA-65 against the official Wycheproof vectors (ADR-0034 item 3a, ADR-0035 item 10a).
//! Data: `tests/wycheproof/mldsa_65_verify_test.json`, unmodified (see `SOURCE.md`).
//!
//! Two things are checked. (1) `ml-dsa` itself, with no guard, agrees with Wycheproof on every
//! case that uses a context of at most 255 bytes. (2) Our `verify_mldsa65` never accepts an
//! invalid case and accepts every valid case except four deliberate deviations (ADR-0035):
//! two keys whose `t1` is all zero (item 7) and two signatures made under a non-empty
//! context (item 2). Any other difference fails the test.

use atago_core::constants::{MLDSA65_PUBKEY_LEN, MLDSA65_RHO_LEN, MLDSA65_SIG_LEN};
use atago_core::mldsa_signature::verify_mldsa65;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, Verifier, VerifyingKey};
use serde_json::Value;

type Boxed = Box<dyn std::error::Error>;

const WYCHEPROOF_JSON: &str = include_str!("wycheproof/mldsa_65_verify_test.json");
const EXPECTED_TESTS: usize = 210;
const EXPECTED_VALID: usize = 79;
const EXPECTED_INVALID: usize = 131;
/// Valid cases that we reject because the signature was made under a non-empty context
/// (ADR-0035 item 2). Pinned by tcId, not by count, so a different case cannot slip in.
const DELIBERATE_NON_EMPTY_CONTEXT_TCIDS: [u64; 2] = [3, 4];
/// Valid cases that we reject because the key has an all-zero `t1` (ADR-0035 item 7).
const DELIBERATE_ZERO_T1_TCIDS: [u64; 2] = [73, 161];
/// FIPS 204 allows a context of at most 255 bytes (Wycheproof flag `InvalidContext`).
const MAX_CONTEXT_LEN: usize = 255;

struct Case {
    tc_id: u64,
    valid: bool,
    key: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
    ctx: Vec<u8>,
}

fn hex_of(value: &Value, name: &str) -> Result<Vec<u8>, Boxed> {
    let text = value.get(name).and_then(Value::as_str).ok_or(name)?;
    Ok(hex::decode(text)?)
}

fn load() -> Result<Vec<Case>, Boxed> {
    let root: Value = serde_json::from_str(WYCHEPROOF_JSON)?;
    let groups = root
        .get("testGroups")
        .and_then(Value::as_array)
        .ok_or("testGroups")?;
    let mut cases = Vec::new();
    for group in groups {
        let key = hex_of(group, "publicKey")?;
        let tests = group
            .get("tests")
            .and_then(Value::as_array)
            .ok_or("tests")?;
        for test in tests {
            let result = test.get("result").and_then(Value::as_str).ok_or("result")?;
            let valid = match result {
                "valid" => true,
                "invalid" => false,
                other => return Err(format!("unexpected result {other}").into()),
            };
            let ctx = match test.get("ctx") {
                Some(_) => hex_of(test, "ctx")?,
                None => Vec::new(),
            };
            cases.push(Case {
                tc_id: test.get("tcId").and_then(Value::as_u64).ok_or("tcId")?,
                valid,
                key: key.clone(),
                msg: hex_of(test, "msg")?,
                sig: hex_of(test, "sig")?,
                ctx,
            });
        }
    }
    Ok(cases)
}

/// Our function. The context is not passed: we only support the empty context (ADR-0035 item 2).
fn ours_accepts(case: &Case) -> bool {
    let Ok(key) = <[u8; MLDSA65_PUBKEY_LEN]>::try_from(case.key.as_slice()) else {
        return false;
    };
    let Ok(sig) = <[u8; MLDSA65_SIG_LEN]>::try_from(case.sig.as_slice()) else {
        return false;
    };
    verify_mldsa65(&key, &case.msg, &sig).is_ok()
}

/// The library alone, with the case's own context. `None`: not checked (context too long).
fn raw_accepts(case: &Case) -> Option<bool> {
    if case.ctx.len() > MAX_CONTEXT_LEN {
        return None;
    }
    let Ok(encoded_key) = EncodedVerifyingKey::<MlDsa65>::try_from(case.key.as_slice()) else {
        return Some(false);
    };
    let Ok(encoded_sig) = EncodedSignature::<MlDsa65>::try_from(case.sig.as_slice()) else {
        return Some(false);
    };
    let Some(sig) = Signature::<MlDsa65>::decode(&encoded_sig) else {
        return Some(false);
    };
    let key = VerifyingKey::<MlDsa65>::decode(&encoded_key);
    Some(if case.ctx.is_empty() {
        key.verify(&case.msg, &sig).is_ok()
    } else {
        key.verify_with_context(&case.msg, &case.ctx, &sig)
    })
}

fn has_zero_t1(key: &[u8]) -> bool {
    key.len() == MLDSA65_PUBKEY_LEN
        && key
            .get(MLDSA65_RHO_LEN..)
            .is_some_and(|t1| t1.iter().all(|&byte| byte == 0))
}

#[test]
fn data_file_has_the_documented_shape() -> Result<(), Boxed> {
    let cases = load()?;
    assert_eq!(cases.len(), EXPECTED_TESTS);
    assert_eq!(cases.iter().filter(|c| c.valid).count(), EXPECTED_VALID);
    assert_eq!(cases.iter().filter(|c| !c.valid).count(), EXPECTED_INVALID);
    Ok(())
}

#[test]
fn raw_ml_dsa_agrees_with_wycheproof_on_every_checked_case() -> Result<(), Boxed> {
    let cases = load()?;
    let mut checked = 0usize;
    let mut mismatches = Vec::new();
    for case in &cases {
        let Some(accepted) = raw_accepts(case) else {
            continue;
        };
        checked += 1;
        if accepted != case.valid {
            mismatches.push((case.tc_id, case.valid, accepted));
        }
    }
    eprintln!(
        "ADR-0035 item 10a: ml-dsa raw checked {checked} of {} cases",
        cases.len()
    );
    eprintln!(
        "ADR-0035 item 10a: ml-dsa raw mismatches (tcId, wycheproof, ml-dsa): {mismatches:?}"
    );
    assert!(
        mismatches.is_empty(),
        "ml-dsa disagrees with Wycheproof: {mismatches:?}"
    );
    Ok(())
}

#[test]
fn ours_has_exactly_the_deliberate_deviations_and_nothing_else() -> Result<(), Boxed> {
    let cases = load()?;
    let mut accepted_valid = 0usize;
    let (mut zero_t1, mut context, mut unexplained) = (Vec::new(), Vec::new(), Vec::new());
    for case in &cases {
        let accepted = ours_accepts(case);
        if !case.valid {
            assert!(!accepted, "tcId {} is invalid but was accepted", case.tc_id);
            continue;
        }
        if accepted {
            accepted_valid += 1;
        } else if has_zero_t1(&case.key) {
            zero_t1.push(case.tc_id);
        } else if !case.ctx.is_empty() {
            context.push(case.tc_id);
        } else {
            unexplained.push(case.tc_id);
        }
    }
    eprintln!("ADR-0035 item 10a: deliberate deviation, zero t1, tcIds: {zero_t1:?}");
    eprintln!("ADR-0035 item 10a: deliberate deviation, non-empty context, tcIds: {context:?}");
    eprintln!("ADR-0035 item 10a: valid cases accepted by us: {accepted_valid}");
    assert!(
        unexplained.is_empty(),
        "valid cases rejected without a reason: {unexplained:?}"
    );
    assert_eq!(zero_t1, DELIBERATE_ZERO_T1_TCIDS);
    assert_eq!(context, DELIBERATE_NON_EMPTY_CONTEXT_TCIDS);
    assert_eq!(
        accepted_valid,
        EXPECTED_VALID - zero_t1.len() - context.len()
    );
    Ok(())
}
