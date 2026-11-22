//! Seal signer and owner key ports (SAD 4.4, SAD 5.5 item 2, ADR-0075).

use atago_admit::error::WorkerError;
use atago_admit::owner_keys::TrustedOwnerKeys;
use atago_admit::signer::SealSigner;

const TENANT: [u8; 16] = [0x11; 16];

struct FixedSigner;
impl SealSigner for FixedSigner {
    fn key_id(&self) -> &str {
        "test-key"
    }
    fn sign_seal(&self, _preimage: &[u8]) -> Result<[u8; 64], WorkerError> {
        Ok([7u8; 64])
    }
}

struct DownSigner;
impl SealSigner for DownSigner {
    fn key_id(&self) -> &str {
        "down"
    }
    fn sign_seal(&self, _preimage: &[u8]) -> Result<[u8; 64], WorkerError> {
        Err(WorkerError::SealSignerUnavailable)
    }
}

struct Keys(Result<Option<[u8; 32]>, WorkerError>);
impl TrustedOwnerKeys for Keys {
    fn owner_pub(&self, _tenant: &[u8; 16]) -> Result<Option<[u8; 32]>, WorkerError> {
        self.0.clone()
    }
}

fn sign_through(signer: &dyn SealSigner) -> Result<[u8; 64], WorkerError> {
    signer.sign_seal(b"preimage")
}

#[test]
fn a_signer_is_usable_as_a_trait_object() {
    assert_eq!(sign_through(&FixedSigner), Ok([7u8; 64]));
    assert_eq!(FixedSigner.key_id(), "test-key");
}

#[test]
fn a_signer_failure_is_an_error_not_a_made_up_signature() {
    assert_eq!(
        sign_through(&DownSigner),
        Err(WorkerError::SealSignerUnavailable)
    );
}

#[test]
fn no_key_and_a_failed_lookup_are_different_answers() {
    let none = Keys(Ok(None));
    let failed = Keys(Err(WorkerError::OwnerKeyUnavailable));
    let found = Keys(Ok(Some([9u8; 32])));
    assert_eq!(none.owner_pub(&TENANT), Ok(None));
    assert_eq!(
        failed.owner_pub(&TENANT),
        Err(WorkerError::OwnerKeyUnavailable)
    );
    assert_eq!(found.owner_pub(&TENANT), Ok(Some([9u8; 32])));
}

#[test]
fn error_messages_are_filled_and_different() {
    let a = WorkerError::SealSignerUnavailable.to_string();
    let b = WorkerError::OwnerKeyUnavailable.to_string();
    assert!(!a.is_empty() && !b.is_empty());
    assert_ne!(a, b);
}
