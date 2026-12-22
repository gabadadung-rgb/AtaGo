//! Compile-time Owner-only typestate guard for releasing `AwaitingPaymentCheck -> PendingPickup`
//! (`ADR-0174` P4, `RFC 12B-5` P4).
//!
//! Attempting to pass `&Session<Cashier>` fails to compile:
//!
//! ```compile_fail
//! use atago_client_engine::{
//!     authorize_fulfillment_release, Cashier, FulfillmentReleaseExpectation,
//!     FulfillmentReleaseProof, Session,
//! };
//! fn cashier_must_not_release(
//!     session: &Session<Cashier>,
//!     proof: &FulfillmentReleaseProof,
//!     expected: &FulfillmentReleaseExpectation<'_>,
//! ) {
//!     let _ = authorize_fulfillment_release(session, proof, expected);
//! }
//! ```

use atago_core::error::DomainError;
pub use atago_core::fulfillment::{
    build_fulfillment_release_preimage, compute_receipt_qr_commitment, evaluate_handover_progress,
    over_collected_review_key, verify_fulfillment_release, FulfillmentReleaseExpectation,
    FulfillmentReleaseProof, FulfillmentStatus, HandoverProgress, PrintCopyCounter,
    ReceiptQrCommitment, ReceiptQrCommitmentInput, FULFILLMENT_RELEASE_DOMAIN,
    FULFILLMENT_RELEASE_PREIMAGE_LEN, RECEIPT_QR_DOMAIN, RECEIPT_QR_HASH_LEN,
};

use crate::session::{Owner, Session};

/// Unforgeable witness produced only when a live `Session<Owner>` validates a strict Ed25519
/// `ATAGO_FULFILLMENT_RELEASE_V1:` proof bound to the Owner's own `ActorId`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedFulfillmentRelease {
    proof: FulfillmentReleaseProof,
}

impl VerifiedFulfillmentRelease {
    /// Returns the verified proof payload.
    pub fn proof(&self) -> &FulfillmentReleaseProof {
        &self.proof
    }
}

/// Authorizes `AwaitingPaymentCheck -> PendingPickup` exclusively for `Session<Owner>`.
///
/// Rejects actor-ID spoofing (`proof.owner_actor_id != owner.actor_id()`), context mismatch,
/// zero/malleable signatures, and non-Owner signing keys fail-closed.
pub fn authorize_fulfillment_release(
    owner: &Session<Owner>,
    proof: &FulfillmentReleaseProof,
    expected: &FulfillmentReleaseExpectation<'_>,
) -> Result<VerifiedFulfillmentRelease, DomainError> {
    if proof.owner_actor_id != *owner.actor_id().as_bytes() {
        return Err(DomainError::BadSignature);
    }
    verify_fulfillment_release(proof, expected)?;
    Ok(VerifiedFulfillmentRelease { proof: *proof })
}
