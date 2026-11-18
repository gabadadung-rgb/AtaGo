//! admit() assembly, shape stage: checks #1, #2, #3 in SAD order (SAD section 5; ADR-0026).
//! One valid event is the base. Each case changes exactly one thing from it. Every rejection
//! class has an accepted control, so an always-reject or always-accept stub fails.

use atago_core::admit_stages::{check_shape, ShapeInput};
use atago_core::cbor::decode_deterministic;
use atago_core::constants::{ED25519_SIG_LEN, HASH_LEN, MLDSA65_SIG_LEN, UUID_LEN};
use atago_core::decision::RejectCode;
use atago_core::envelope::RawEnvelope;
use atago_core::payload_shape::check_required_keys;
use atago_core::type_registry::TypeRegistry;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Any value passes the shape stage: negative time is check #9, not a shape matter.
const OCCURRED_AT_MICROS: i64 = 1_793_491_200_000_000;
const MALFORMED: RejectCode = RejectCode::Malformed;
const UNKNOWN_TYPE: RejectCode = RejectCode::UnknownType;

/// Vektor Emas 001 payload, 51 bytes: schema 1, type "sale".
const GOLDEN_001_HEX: &str = "a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101";
/// Same payload with the type renamed "salf": well formed, type not registered.
const UNKNOWN_TYPE_HEX: &str = "a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6666736368656d6101";
/// Schema value written in the non-shortest form `18 01`.
const NON_SHORTEST_HEX: &str = "a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d611801";

fn hex(text: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    (0..text.len())
        .step_by(2)
        .map(|start| -> Result<u8, Box<dyn std::error::Error>> {
            let pair = text.get(start..start + 2).ok_or("odd hex length")?;
            Ok(u8::from_str_radix(pair, 16)?)
        })
        .collect()
}

/// Owned envelope fields, so a test can break exactly one of them.
#[derive(Clone)]
struct Parts {
    event_id: Vec<u8>,
    device_id: Vec<u8>,
    device_prev_hash: Vec<u8>,
    sig_ed25519: Vec<u8>,
    sig_mldsa65: Vec<u8>,
    sig_actor_ed25519: Vec<u8>,
    sig_approver_ed25519: Option<Vec<u8>>,
    approver_actor_id: Option<Vec<u8>>,
}

impl Parts {
    fn valid() -> Self {
        Self {
            event_id: vec![1; UUID_LEN],
            device_id: vec![2; UUID_LEN],
            device_prev_hash: vec![3; HASH_LEN],
            sig_ed25519: vec![4; ED25519_SIG_LEN],
            sig_mldsa65: vec![5; MLDSA65_SIG_LEN],
            sig_actor_ed25519: vec![6; ED25519_SIG_LEN],
            sig_approver_ed25519: None,
            approver_actor_id: None,
        }
    }

    fn envelope(&self) -> RawEnvelope<'_> {
        RawEnvelope {
            event_id: &self.event_id,
            device_id: &self.device_id,
            device_prev_hash: &self.device_prev_hash,
            sig_ed25519: &self.sig_ed25519,
            sig_mldsa65: &self.sig_mldsa65,
            sig_actor_ed25519: &self.sig_actor_ed25519,
            sig_approver_ed25519: self.sig_approver_ed25519.as_deref(),
            approver_actor_id: self.approver_actor_id.as_deref(),
        }
    }
}

fn registry() -> Result<TypeRegistry, Box<dyn std::error::Error>> {
    let mut registry = TypeRegistry::new();
    registry.register("sale", &[1])?;
    Ok(registry)
}

fn run(parts: &Parts, payload: &[u8], registry: &TypeRegistry) -> Result<(), RejectCode> {
    let input = ShapeInput {
        envelope: parts.envelope(),
        payload,
        occurred_at_micros: OCCURRED_AT_MICROS,
        registry,
    };
    check_shape(&input).map(|_| ())
}

#[test]
fn the_base_event_passes_and_carries_the_decoded_tree() -> TestResult {
    let bytes = hex(GOLDEN_001_HEX)?;
    let registry = registry()?;
    let parts = Parts::valid();
    let input = ShapeInput {
        envelope: parts.envelope(),
        payload: &bytes,
        occurred_at_micros: OCCURRED_AT_MICROS,
        registry: &registry,
    };
    let shaped = check_shape(&input).map_err(|code| code.name())?;
    let expected_root = decode_deterministic(&bytes)?;
    assert_eq!(shaped.root(), &expected_root);
    let expected_view = check_required_keys(&expected_root).map_err(|code| code.name())?;
    assert_eq!(shaped.view(), &expected_view);
    assert_eq!(shaped.occurred_at_micros(), OCCURRED_AT_MICROS);
    Ok(())
}

#[test]
fn any_occurred_at_passes_the_shape_stage_and_is_carried_unchanged() -> TestResult {
    let bytes = hex(GOLDEN_001_HEX)?;
    let registry = registry()?;
    let parts = Parts::valid();
    for value in [i64::MIN, -1, 0, OCCURRED_AT_MICROS, i64::MAX] {
        let input = ShapeInput {
            envelope: parts.envelope(),
            payload: &bytes,
            occurred_at_micros: value,
            registry: &registry,
        };
        let shaped = check_shape(&input).map_err(|code| code.name())?;
        assert_eq!(shaped.occurred_at_micros(), value);
    }
    Ok(())
}

#[test]
fn a_valid_approver_pair_still_passes_here() -> TestResult {
    let bytes = hex(GOLDEN_001_HEX)?;
    let mut parts = Parts::valid();
    parts.sig_approver_ed25519 = Some(vec![7; ED25519_SIG_LEN]);
    parts.approver_actor_id = Some(vec![8; UUID_LEN]);
    assert_eq!(run(&parts, &bytes, &registry()?), Ok(()));
    Ok(())
}

fn broken_envelopes() -> Vec<(&'static str, Parts)> {
    let base = Parts::valid();
    let mut cases = Vec::new();
    let mut add = |name: &'static str, change: &dyn Fn(&mut Parts)| {
        let mut parts = base.clone();
        change(&mut parts);
        cases.push((name, parts));
    };
    add("event_id too short", &|p| p.event_id.truncate(UUID_LEN - 1));
    add("device_id too long", &|p| p.device_id.push(0));
    add("device_prev_hash too short", &|p| {
        p.device_prev_hash.truncate(HASH_LEN - 1);
    });
    add("sig_ed25519 too long", &|p| p.sig_ed25519.push(0));
    add("sig_mldsa65 too short", &|p| {
        p.sig_mldsa65.truncate(MLDSA65_SIG_LEN - 1);
    });
    add("sig_actor_ed25519 too short", &|p| {
        p.sig_actor_ed25519.truncate(ED25519_SIG_LEN - 1);
    });
    add("approver signature of wrong length", &|p| {
        p.sig_approver_ed25519 = Some(vec![7; ED25519_SIG_LEN - 1]);
    });
    add("approver actor id of wrong length", &|p| {
        p.approver_actor_id = Some(vec![8; UUID_LEN + 1]);
    });
    cases
}

#[test]
fn every_broken_envelope_field_is_malformed() -> TestResult {
    let bytes = hex(GOLDEN_001_HEX)?;
    let registry = registry()?;
    for (name, parts) in broken_envelopes() {
        assert_eq!(
            run(&parts, &bytes, &registry),
            Err(MALFORMED),
            "case: {name}"
        );
    }
    Ok(())
}

#[test]
fn check_1_runs_before_check_3() -> TestResult {
    let unknown = hex(UNKNOWN_TYPE_HEX)?;
    let registry = registry()?;
    // Control: with a good envelope this payload is UNKNOWN_TYPE, so only the order can
    // turn the next result into MALFORMED.
    assert_eq!(run(&Parts::valid(), &unknown, &registry), Err(UNKNOWN_TYPE));
    for (name, parts) in broken_envelopes() {
        assert_eq!(
            run(&parts, &unknown, &registry),
            Err(MALFORMED),
            "case: {name}"
        );
    }
    Ok(())
}

#[test]
fn a_malformed_payload_is_malformed() -> TestResult {
    let good = hex(GOLDEN_001_HEX)?;
    let truncated = good.get(..good.len() - 1).ok_or("empty golden payload")?;
    let mut trailing = good.clone();
    trailing.push(0);
    let non_shortest = hex(NON_SHORTEST_HEX)?;
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty payload", Vec::new()),
        ("truncated payload", truncated.to_vec()),
        ("trailing byte", trailing),
        ("non-shortest schema", non_shortest),
        ("root is an integer", vec![0x01]),
    ];
    let registry = registry()?;
    for (name, payload) in cases {
        assert_eq!(
            run(&Parts::valid(), &payload, &registry),
            Err(MALFORMED),
            "case: {name}"
        );
    }
    Ok(())
}

#[test]
fn an_unregistered_type_is_unknown_type() -> TestResult {
    let unknown = hex(UNKNOWN_TYPE_HEX)?;
    assert_eq!(
        run(&Parts::valid(), &unknown, &registry()?),
        Err(UNKNOWN_TYPE)
    );
    assert_eq!(
        run(&Parts::valid(), &unknown, &TypeRegistry::new()),
        Err(UNKNOWN_TYPE)
    );
    Ok(())
}

#[test]
fn an_unsupported_schema_is_unknown_type_not_malformed() -> TestResult {
    let bytes = hex(GOLDEN_001_HEX)?;
    let mut only_schema_two = TypeRegistry::new();
    only_schema_two.register("sale", &[2])?;
    assert_eq!(
        run(&Parts::valid(), &bytes, &only_schema_two),
        Err(UNKNOWN_TYPE)
    );
    Ok(())
}

#[test]
fn the_fixtures_have_the_lengths_they_claim() -> TestResult {
    assert_eq!(hex(GOLDEN_001_HEX)?.len(), 51);
    assert_eq!(hex(UNKNOWN_TYPE_HEX)?.len(), 51);
    assert_eq!(hex(NON_SHORTEST_HEX)?.len(), 52);
    assert_eq!(broken_envelopes().len(), 8);
    Ok(())
}
