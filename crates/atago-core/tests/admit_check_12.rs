//! admit() check #12, step-up approver (SAD 4.8, 5.2, section 5 row 12; ADR-0007, ADR-0023).
//! One valid step-up event is the base (Vektor Emas 004). Each rejected case changes exactly one
//! thing from it. Every rejection class has an accepted control, so an always-reject or
//! always-accept stub fails. Written red first: the API below does not exist yet.

mod vector_004;

use atago_core::capability_check::CertificateInput;
use atago_core::decision::RejectCode;
use atago_core::ids::{DeviceId, EventId, Hash32};
use atago_core::payload_shape::check_payload_bytes;
use atago_core::step_up_check::{check_step_up, ApproverInput, StepUpContext};
use atago_core::type_registry::{StepUpPolicy, TypeRegistry};
use vector_004::{
    ACTOR_ID_HEX, ACTOR_PUB_HEX, APPROVER_CERT_HEX, APPROVER_CERT_SIG_HEX, APPROVER_CERT_VARIANTS,
    APPROVER_ID_HEX, APPROVER_PUB_HEX, DEVICE_ID_HEX, DEVICE_PREV_HASH_HEX, EVENT_ID_HEX,
    OCCURRED_AT_US, OWNER_PUB_HEX, PAYLOAD_HEX, SAME_ACTOR_APPROVER_SIG_HEX, SAME_ACTOR_CERT_HEX,
    SAME_ACTOR_CERT_SIG_HEX, SAME_KEY_APPROVER_SIG_HEX, SIG_APPROVER_HEX, TENANT_ID_HEX,
    WRONG_APPROVER_SIGNATURES,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const OK: Result<(), RejectCode> = Ok(());
const REQUIRED: Result<(), RejectCode> = Err(RejectCode::StepUpRequired);

fn array_from_hex<const N: usize>(text: &str) -> Result<[u8; N], Box<dyn std::error::Error>> {
    let bytes = hex::decode(text)?;
    let array: [u8; N] = bytes.as_slice().try_into()?;
    Ok(array)
}

struct Fx {
    payload: Vec<u8>,
    owner: [u8; 32],
    tenant: [u8; 16],
    device_id: DeviceId,
    event_id: EventId,
    prev: Hash32,
    approver_id: [u8; 16],
    approver_pub: [u8; 32],
    cert: Vec<u8>,
    cert_sig: [u8; 64],
    sig: [u8; 64],
    registry: TypeRegistry,
}

fn fx() -> Result<Fx, Box<dyn std::error::Error>> {
    Ok(Fx {
        payload: hex::decode(PAYLOAD_HEX)?,
        owner: array_from_hex(OWNER_PUB_HEX)?,
        tenant: array_from_hex(TENANT_ID_HEX)?,
        device_id: DeviceId::from_bytes(array_from_hex(DEVICE_ID_HEX)?),
        event_id: EventId::from_bytes(array_from_hex(EVENT_ID_HEX)?),
        prev: Hash32::from_bytes(array_from_hex(DEVICE_PREV_HASH_HEX)?),
        approver_id: array_from_hex(APPROVER_ID_HEX)?,
        approver_pub: array_from_hex(APPROVER_PUB_HEX)?,
        cert: hex::decode(APPROVER_CERT_HEX)?,
        cert_sig: array_from_hex(APPROVER_CERT_SIG_HEX)?,
        sig: array_from_hex(SIG_APPROVER_HEX)?,
        registry: registry()?,
    })
}

/// `void` needs step-up, `sale` does not. Names are fixtures (SAD 14).
fn registry() -> Result<TypeRegistry, Box<dyn std::error::Error>> {
    let mut registry = TypeRegistry::new();
    registry.register_with_policy("void", &[1], StepUpPolicy::Required)?;
    registry.register("sale", &[1])?;
    Ok(registry)
}

struct Parts<'a> {
    approver_id: &'a [u8; 16],
    public_key: &'a [u8; 32],
    cert: &'a [u8],
    cert_sig: &'a [u8; 64],
    sig: &'a [u8; 64],
}

fn base_parts(fx: &Fx) -> Parts<'_> {
    Parts {
        approver_id: &fx.approver_id,
        public_key: &fx.approver_pub,
        cert: &fx.cert,
        cert_sig: &fx.cert_sig,
        sig: &fx.sig,
    }
}

fn run(
    fx: &Fx,
    registry: &TypeRegistry,
    payload: &[u8],
    occurred_at: i64,
    parts: Option<Parts<'_>>,
) -> Result<(), RejectCode> {
    let view = check_payload_bytes(payload)?;
    let context = StepUpContext {
        owner_pub: &fx.owner,
        tenant_id: &fx.tenant,
        device_id: &fx.device_id,
        event_id: &fx.event_id,
        device_prev_hash: &fx.prev,
        occurred_at_micros: occurred_at,
        payload,
    };
    let input = parts.map(|p| ApproverInput {
        approver_actor_id: p.approver_id,
        public_key: p.public_key,
        cert: CertificateInput {
            bytes: p.cert,
            owner_sig: p.cert_sig,
            revoked: false,
        },
        signature: p.sig,
    });
    check_step_up(registry, &view, &context, input.as_ref())
}

fn run_base(fx: &Fx, parts: Parts<'_>) -> Result<(), RejectCode> {
    run(fx, &fx.registry, &fx.payload, OCCURRED_AT_US, Some(parts))
}

#[test]
fn the_base_step_up_event_is_accepted() -> TestResult {
    let f = fx()?;
    assert_eq!(run_base(&f, base_parts(&f)), OK);
    Ok(())
}

#[test]
fn missing_approver_on_a_risky_type_is_required() -> TestResult {
    let f = fx()?;
    assert_eq!(
        run(&f, &registry()?, &f.payload, OCCURRED_AT_US, None),
        REQUIRED
    );
    Ok(())
}

#[test]
fn a_type_without_step_up_passes_with_or_without_approver() -> TestResult {
    // TODO(spec): ignoring an approver on a non-risky type is a provisional decision (ADR-0023).
    let f = fx()?;
    let sale = hex::decode(PAYLOAD_HEX.replace("64766f6964", "6473616c65"))?;
    let reg = registry()?;
    assert_eq!(run(&f, &reg, &sale, OCCURRED_AT_US, None), OK);
    let garbage_sig = [0u8; 64];
    let parts = Parts {
        sig: &garbage_sig,
        ..base_parts(&f)
    };
    assert_eq!(run(&f, &reg, &sale, OCCURRED_AT_US, Some(parts)), OK);
    Ok(())
}

#[test]
fn an_unregistered_type_does_not_require_step_up_here() -> TestResult {
    // Unknown types are already rejected by check #3. #12 must not invent a second answer.
    let f = fx()?;
    let empty = TypeRegistry::new();
    assert_eq!(run(&f, &empty, &f.payload, OCCURRED_AT_US, None), OK);
    Ok(())
}

#[test]
fn approver_equal_to_actor_is_required() -> TestResult {
    let f = fx()?;
    let actor_id: [u8; 16] = array_from_hex(ACTOR_ID_HEX)?;
    let cert = hex::decode(SAME_ACTOR_CERT_HEX)?;
    let cert_sig: [u8; 64] = array_from_hex(SAME_ACTOR_CERT_SIG_HEX)?;
    let sig: [u8; 64] = array_from_hex(SAME_ACTOR_APPROVER_SIG_HEX)?;
    let actor_pub: [u8; 32] = array_from_hex(ACTOR_PUB_HEX)?;
    let parts = Parts {
        approver_id: &actor_id,
        public_key: &actor_pub,
        cert: &cert,
        cert_sig: &cert_sig,
        sig: &sig,
    };
    assert_eq!(run_base(&f, parts), REQUIRED);
    Ok(())
}

#[test]
fn every_listed_wrong_signature_is_required() -> TestResult {
    let f = fx()?;
    assert_eq!(WRONG_APPROVER_SIGNATURES.len(), 10);
    for (cause, sig_hex) in WRONG_APPROVER_SIGNATURES {
        let sig: [u8; 64] = array_from_hex(sig_hex)?;
        let parts = Parts {
            sig: &sig,
            ..base_parts(&f)
        };
        assert_eq!(run_base(&f, parts), REQUIRED, "{cause}");
    }
    Ok(())
}

#[test]
fn every_flipped_bit_of_the_signature_is_required() -> TestResult {
    let f = fx()?;
    for bit in 0..f.sig.len() * 8 {
        let mut sig = f.sig;
        if let Some(byte) = sig.get_mut(bit / 8) {
            *byte ^= 1u8 << (bit % 8);
        }
        let parts = Parts {
            sig: &sig,
            ..base_parts(&f)
        };
        assert_eq!(run_base(&f, parts), REQUIRED, "bit {bit}");
    }
    Ok(())
}

#[test]
fn a_changed_event_breaks_the_approval() -> TestResult {
    let f = fx()?;
    let reg = registry()?;
    let later = run(
        &f,
        &reg,
        &f.payload,
        OCCURRED_AT_US + 1,
        Some(base_parts(&f)),
    );
    assert_eq!(later, REQUIRED);
    let mut other_event = fx()?;
    other_event.event_id = EventId::from_bytes([0u8; 16]);
    assert_eq!(run_base(&other_event, base_parts(&other_event)), REQUIRED);
    Ok(())
}

#[test]
fn every_certificate_variant_gets_the_expected_result() -> TestResult {
    let f = fx()?;
    let mut accepted = 0usize;
    assert_eq!(APPROVER_CERT_VARIANTS.len(), 17);
    // Tuple layout: (name, accepted, cert hex, owner signature hex).
    for (name, is_accepted, cert_hex, sig_hex) in APPROVER_CERT_VARIANTS {
        let cert = hex::decode(cert_hex)?;
        let cert_sig: [u8; 64] = array_from_hex(sig_hex)?;
        let parts = Parts {
            cert: &cert,
            cert_sig: &cert_sig,
            ..base_parts(&f)
        };
        let expected = if *is_accepted { OK } else { REQUIRED };
        assert_eq!(run_base(&f, parts), expected, "{name}");
        accepted += usize::from(*is_accepted);
    }
    assert_eq!(accepted, 4);
    Ok(())
}

#[test]
fn the_certificate_must_name_the_approver_from_the_envelope() -> TestResult {
    // Envelope id differs from the certificate actor (a2): rejected, never read from `body`.
    let f = fx()?;
    let other: [u8; 16] = array_from_hex(ACTOR_ID_HEX)?;
    let parts = Parts {
        approver_id: &other,
        ..base_parts(&f)
    };
    assert_eq!(run_base(&f, parts), REQUIRED);
    Ok(())
}

#[test]
fn same_public_key_for_actor_and_approver_is_currently_accepted() -> TestResult {
    // TODO(spec): SAD does not forbid it (Vektor Emas 004 A6). This test only records behavior.
    let f = fx()?;
    let actor_pub: [u8; 32] = array_from_hex(ACTOR_PUB_HEX)?;
    let sig: [u8; 64] = array_from_hex(SAME_KEY_APPROVER_SIG_HEX)?;
    let parts = Parts {
        public_key: &actor_pub,
        sig: &sig,
        ..base_parts(&f)
    };
    assert_eq!(run_base(&f, parts), OK);
    Ok(())
}

#[test]
fn oversized_approver_cert_is_rejected_before_sig_as_step_up_required() -> TestResult {
    let f = fx()?;
    let oversized = vec![0u8; atago_core::constants::MAX_CAPABILITY_CERT_BYTES + 1];
    let bogus_sig = [0u8; 64];
    let parts = Parts {
        cert: &oversized,
        cert_sig: &bogus_sig,
        ..base_parts(&f)
    };
    assert_eq!(run_base(&f, parts), REQUIRED);
    Ok(())
}
