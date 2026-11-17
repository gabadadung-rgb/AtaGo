//! admit() check #1: fixed field lengths (SAD section 5, SAD 4.5). Wrong length = MALFORMED.

use atago_core::constants::{ED25519_SIG_LEN, HASH_LEN, MLDSA65_SIG_LEN, UUID_LEN};
use atago_core::decision::RejectCode;
use atago_core::envelope::{check_fixed_lengths, RawEnvelope};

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

    fn with_approver() -> Self {
        let mut parts = Self::valid();
        parts.sig_approver_ed25519 = Some(vec![7; ED25519_SIG_LEN]);
        parts.approver_actor_id = Some(vec![8; UUID_LEN]);
        parts
    }

    fn check(&self) -> Result<(), RejectCode> {
        let envelope = RawEnvelope {
            event_id: &self.event_id,
            device_id: &self.device_id,
            device_prev_hash: &self.device_prev_hash,
            sig_ed25519: &self.sig_ed25519,
            sig_mldsa65: &self.sig_mldsa65,
            sig_actor_ed25519: &self.sig_actor_ed25519,
            sig_approver_ed25519: self.sig_approver_ed25519.as_deref(),
            approver_actor_id: self.approver_actor_id.as_deref(),
        };
        check_fixed_lengths(&envelope)
    }
}

type Setter = fn(&mut Parts, Vec<u8>);

#[test]
fn valid_envelope_without_approver_passes() {
    assert_eq!(Parts::valid().check(), Ok(()));
}

#[test]
fn valid_envelope_with_approver_passes() {
    assert_eq!(Parts::with_approver().check(), Ok(()));
}

#[test]
fn every_wrong_length_is_malformed() {
    let cases: [(&str, usize, Setter); 8] = [
        ("event_id", UUID_LEN, |p, v| p.event_id = v),
        ("device_id", UUID_LEN, |p, v| p.device_id = v),
        ("device_prev_hash", HASH_LEN, |p, v| p.device_prev_hash = v),
        ("sig_ed25519", ED25519_SIG_LEN, |p, v| p.sig_ed25519 = v),
        ("sig_mldsa65", MLDSA65_SIG_LEN, |p, v| p.sig_mldsa65 = v),
        ("sig_actor_ed25519", ED25519_SIG_LEN, |p, v| {
            p.sig_actor_ed25519 = v
        }),
        ("sig_approver_ed25519", ED25519_SIG_LEN, |p, v| {
            p.sig_approver_ed25519 = Some(v)
        }),
        ("approver_actor_id", UUID_LEN, |p, v| {
            p.approver_actor_id = Some(v)
        }),
    ];
    for (name, expected, set) in cases {
        for wrong in [0, expected - 1, expected + 1] {
            let mut parts = Parts::with_approver();
            set(&mut parts, vec![9; wrong]);
            assert_eq!(
                parts.check(),
                Err(RejectCode::Malformed),
                "field {name} with length {wrong}"
            );
        }
    }
}
