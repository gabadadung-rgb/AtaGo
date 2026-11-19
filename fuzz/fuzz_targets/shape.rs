#![no_main]
//! Target B: check_shape (#1 to #3) with structured input (ADR-0050).
//! Input layout: 2 flag bytes (bit set = wrong length), 8 bytes occurred_at (i64 BE),
//! 1 fill byte, then the payload. Pass criteria: no panic, no OOM, same result twice.

use atago_core::admit_stages::{check_shape, ShapeInput};
use atago_core::constants::{ED25519_SIG_LEN, HASH_LEN, MLDSA65_SIG_LEN, UUID_LEN};
use atago_core::envelope::RawEnvelope;
use atago_core::type_registry::TypeRegistry;
use libfuzzer_sys::fuzz_target;

const HEADER_LEN: usize = 2 + 8 + 1;

fn field(fill: u8, len: usize, wrong: bool) -> Vec<u8> {
    let real = if wrong { len.saturating_add(1) } else { len };
    vec![fill; real]
}

fuzz_target!(|data: &[u8]| {
    if data.len() < HEADER_LEN {
        return;
    }
    let flags = u16::from_be_bytes([data[0], data[1]]);
    let mut at = [0u8; 8];
    at.copy_from_slice(&data[2..10]);
    let occurred_at_micros = i64::from_be_bytes(at);
    let fill = data[10];
    let payload = &data[HEADER_LEN..];
    let bit = |n: u16| flags & (1 << n) != 0;

    let event_id = field(fill, UUID_LEN, bit(0));
    let device_id = field(fill, UUID_LEN, bit(1));
    let prev = field(fill, HASH_LEN, bit(2));
    let sig_ed = field(fill, ED25519_SIG_LEN, bit(3));
    let sig_ml = field(fill, MLDSA65_SIG_LEN, bit(4));
    let sig_actor = field(fill, ED25519_SIG_LEN, bit(5));
    let sig_approver = field(fill, ED25519_SIG_LEN, bit(6));
    let approver_id = field(fill, UUID_LEN, bit(7));
    let with_approver = bit(8);

    let mut registry = TypeRegistry::new();
    if registry.register("sale", &[1]).is_err() {
        return;
    }

    let input = ShapeInput {
        envelope: RawEnvelope {
            event_id: &event_id,
            device_id: &device_id,
            device_prev_hash: &prev,
            sig_ed25519: &sig_ed,
            sig_mldsa65: &sig_ml,
            sig_actor_ed25519: &sig_actor,
            sig_approver_ed25519: if with_approver {
                Some(&sig_approver)
            } else {
                None
            },
            approver_actor_id: if with_approver {
                Some(&approver_id)
            } else {
                None
            },
        },
        payload,
        occurred_at_micros,
        registry: &registry,
    };

    let first = check_shape(&input).map(|s| format!("{s:?}"));
    let second = check_shape(&input).map(|s| format!("{s:?}"));
    let wrong_fixed = (0..=5).any(&bit) || (with_approver && (bit(6) || bit(7)));
    if wrong_fixed {
        assert!(
            first.is_err(),
            "check_shape accepted a wrong fixed length (#1)"
        );
    }
    if first.is_ok() {
        assert!(
            atago_core::payload_shape::decode_payload(payload).is_ok(),
            "check_shape Ok but payload fails #2"
        );
    }
    match (first, second) {
        (Ok(a), Ok(b)) => assert_eq!(a, b),
        (Err(a), Err(b)) => assert_eq!(format!("{a:?}"), format!("{b:?}")),
        _ => panic!("check_shape is not deterministic"),
    }
});
