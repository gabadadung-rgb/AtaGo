//! Port for the process seal signature (SAD 4.4, ADR-0073, ADR-0075).

use crate::error::WorkerError;

/// Signs the seal preimage. The private key never lives here: production signs in KMS or HSM,
/// and a test key stays in the memory of the test process (SAD 4.4, CLAUDE.md 5.5).
///
/// `preimage` is the whole message built by `atago_core::seal::seal_preimage`, not a digest:
/// `apply_admitted()` verifies the signature over those exact bytes.
pub trait SealSigner {
    /// Id of the key in `server_seal_keys`.
    fn key_id(&self) -> &str;
    /// Ed25519 signature, 64 bytes. A failure is an `Err`, never a made-up value.
    fn sign_seal(&self, preimage: &[u8]) -> Result<[u8; 64], WorkerError>;
}
