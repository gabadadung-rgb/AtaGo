//! Pure contract & crypto tests for Sub-Irisan 12B-5γ2 (`ADR-0174` P3/P4, `RFC 12B-5` P3/P4).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::fallible_impl_from
)]

use atago_core::constants::{ED25519_SIG_LEN, UUID_LEN};
use atago_core::error::DomainError;
use atago_core::fulfillment::{
    build_fulfillment_release_preimage, compute_receipt_qr_commitment, evaluate_handover_progress,
    verify_fulfillment_release, FulfillmentReleaseExpectation, FulfillmentReleaseProof,
    FulfillmentStatus, PrintCopyCounter, ReceiptQrCommitmentInput, FULFILLMENT_RELEASE_DOMAIN,
    FULFILLMENT_RELEASE_PREIMAGE_LEN, RECEIPT_QR_HASH_LEN,
};
use atago_core::pos_m1::QTY_SCALE;
use ed25519_dalek::{Signer, SigningKey};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TENANT_A: [u8; UUID_LEN] = [0x11; UUID_LEN];
const TENANT_B: [u8; UUID_LEN] = [0x22; UUID_LEN];
const TICKET_1: [u8; UUID_LEN] = [0x33; UUID_LEN];
const TICKET_2: [u8; UUID_LEN] = [0x44; UUID_LEN];
const SALE_1: [u8; UUID_LEN] = [0x55; UUID_LEN];
const SALE_2: [u8; UUID_LEN] = [0x66; UUID_LEN];
const OWNER_ACTOR: [u8; UUID_LEN] = [0x77; UUID_LEN];
const DEV_A: [u8; UUID_LEN] = [0xA1; UUID_LEN];
const DEV_B: [u8; UUID_LEN] = [0xB2; UUID_LEN];

fn sign_release_proof(
    signing_key: &SigningKey,
    tenant_id: [u8; UUID_LEN],
    ticket_id: [u8; UUID_LEN],
    sale_id: [u8; UUID_LEN],
    approved_at_us: i64,
    owner_actor_id: [u8; UUID_LEN],
) -> Result<FulfillmentReleaseProof, DomainError> {
    let mut proof = FulfillmentReleaseProof {
        tenant_id,
        ticket_id,
        sale_id,
        approved_at_us,
        owner_actor_id,
        sig_ed25519: [0u8; ED25519_SIG_LEN],
    };
    let preimage = build_fulfillment_release_preimage(&proof)?;
    proof.sig_ed25519 = signing_key.sign(&preimage).to_bytes();
    Ok(proof)
}

#[test]
fn receipt_qr_commitment_is_deterministic_and_input_sensitive() {
    let sig = [0x42; ED25519_SIG_LEN];
    let base = ReceiptQrCommitmentInput {
        tenant_id: &TENANT_A,
        sale_id: &SALE_1,
        total_minor: 125_000,
        sig_ed25519: &sig,
    };
    let c1 = compute_receipt_qr_commitment(&base);
    let c2 = compute_receipt_qr_commitment(&base);
    assert_eq!(c1, c2);
    assert_eq!(c1.hash_8byte.len(), RECEIPT_QR_HASH_LEN);
    assert_eq!(c1.sale_id, SALE_1);
    assert_eq!(c1.total_minor, 125_000);

    let mut flipped_sig = sig;
    if let Some(byte) = flipped_sig.get_mut(0) {
        *byte ^= 0x01;
    }
    let c_sig = compute_receipt_qr_commitment(&ReceiptQrCommitmentInput {
        sig_ed25519: &flipped_sig,
        ..base
    });
    assert_ne!(c1.hash_8byte, c_sig.hash_8byte);

    let c_tenant = compute_receipt_qr_commitment(&ReceiptQrCommitmentInput {
        tenant_id: &TENANT_B,
        ..base
    });
    assert_ne!(c1.hash_8byte, c_tenant.hash_8byte);

    let c_amount = compute_receipt_qr_commitment(&ReceiptQrCommitmentInput {
        total_minor: 125_001,
        ..base
    });
    assert_ne!(c1.hash_8byte, c_amount.hash_8byte);
}

#[test]
fn fulfillment_release_preimage_and_strict_verification() -> TestResult {
    let owner_sk = SigningKey::from_bytes(&[0x19; 32]);
    let owner_pk = owner_sk.verifying_key().to_bytes();
    let cashier_sk = SigningKey::from_bytes(&[0x28; 32]);
    let cashier_pk = cashier_sk.verifying_key().to_bytes();

    let proof = sign_release_proof(
        &owner_sk,
        TENANT_A,
        TICKET_1,
        SALE_1,
        1_700_000,
        OWNER_ACTOR,
    )?;
    let preimage = build_fulfillment_release_preimage(&proof)?;
    assert_eq!(preimage.len(), FULFILLMENT_RELEASE_PREIMAGE_LEN);
    assert!(preimage.starts_with(FULFILLMENT_RELEASE_DOMAIN));

    let expected = FulfillmentReleaseExpectation {
        tenant_id: &TENANT_A,
        ticket_id: &TICKET_1,
        sale_id: &SALE_1,
        owner_pubkey: &owner_pk,
    };
    verify_fulfillment_release(&proof, &expected)?;

    // 1-bit flip in signature must fail closed.
    let mut flipped = proof;
    if let Some(byte) = flipped.sig_ed25519.get_mut(17) {
        *byte ^= 0x01;
    }
    assert_eq!(
        verify_fulfillment_release(&flipped, &expected),
        Err(DomainError::BadSignature)
    );

    // Zero signature must fail closed.
    let mut zero_sig = proof;
    zero_sig.sig_ed25519 = [0u8; ED25519_SIG_LEN];
    assert_eq!(
        verify_fulfillment_release(&zero_sig, &expected),
        Err(DomainError::BadSignature)
    );

    // Non-owner key must fail closed.
    let wrong_key = FulfillmentReleaseExpectation {
        owner_pubkey: &cashier_pk,
        ..expected
    };
    assert_eq!(
        verify_fulfillment_release(&proof, &wrong_key),
        Err(DomainError::BadSignature)
    );

    // Wrong tenant / ticket / sale context must fail closed.
    assert_eq!(
        verify_fulfillment_release(
            &proof,
            &FulfillmentReleaseExpectation {
                tenant_id: &TENANT_B,
                ..expected
            }
        ),
        Err(DomainError::BadSignature)
    );
    assert_eq!(
        verify_fulfillment_release(
            &proof,
            &FulfillmentReleaseExpectation {
                ticket_id: &TICKET_2,
                ..expected
            }
        ),
        Err(DomainError::BadSignature)
    );
    assert_eq!(
        verify_fulfillment_release(
            &proof,
            &FulfillmentReleaseExpectation {
                sale_id: &SALE_2,
                ..expected
            }
        ),
        Err(DomainError::BadSignature)
    );
    Ok(())
}

#[test]
fn fulfillment_status_ordering_and_monotonic_transitions() {
    use FulfillmentStatus::{AwaitingPaymentCheck, HandedOver, PartiallyCollected, PendingPickup};
    assert!(AwaitingPaymentCheck < PendingPickup);
    assert!(PendingPickup < PartiallyCollected);
    assert!(PartiallyCollected < HandedOver);

    // Without Owner proof, AwaitingPaymentCheck cannot advance.
    assert!(!AwaitingPaymentCheck.can_transition_to(PendingPickup, false));
    assert!(!AwaitingPaymentCheck.can_transition_to(PartiallyCollected, false));
    assert!(!AwaitingPaymentCheck.can_transition_to(HandedOver, false));

    // With Owner proof, only the single step to PendingPickup is allowed.
    assert!(AwaitingPaymentCheck.can_transition_to(PendingPickup, true));
    assert!(!AwaitingPaymentCheck.can_transition_to(PartiallyCollected, true));
    assert!(!AwaitingPaymentCheck.can_transition_to(HandedOver, true));

    // Forward post-release transitions succeed; backwards transitions fail.
    assert!(PendingPickup.can_transition_to(PartiallyCollected, false));
    assert!(PendingPickup.can_transition_to(HandedOver, false));
    assert!(PartiallyCollected.can_transition_to(HandedOver, false));
    assert!(!PendingPickup.can_transition_to(AwaitingPaymentCheck, true));
    assert!(!PartiallyCollected.can_transition_to(PendingPickup, true));
    assert!(!HandedOver.can_transition_to(PartiallyCollected, true));
    assert!(!HandedOver.can_transition_to(AwaitingPaymentCheck, true));
}

#[test]
fn print_copy_g_counter_merges_across_two_devices_and_roundtrips() -> TestResult {
    let mut dev_a = PrintCopyCounter::new();
    let mut dev_b = PrintCopyCounter::new();

    // First print is original (no stamp).
    assert_eq!(dev_a.increment(DEV_A)?, 1);
    assert_eq!(dev_a.copy_stamp(), None);

    // Second print on same device becomes [SALINAN #2].
    assert_eq!(dev_a.increment(DEV_A)?, 2);
    assert_eq!(dev_a.copy_stamp().as_deref(), Some("[SALINAN #2]"));

    // Concurrent reprints on device B (3 copies).
    assert_eq!(dev_b.increment(DEV_B)?, 1);
    assert_eq!(dev_b.increment(DEV_B)?, 2);
    assert_eq!(dev_b.increment(DEV_B)?, 3);

    // Merge uses max per device and SUM across devices -> 2 + 3 = 5.
    let mut merged_ab = dev_a.clone();
    assert_eq!(merged_ab.merge_from(&dev_b)?, 5);
    assert_eq!(merged_ab.copy_stamp().as_deref(), Some("[SALINAN #5]"));

    // Commutative & idempotent merge.
    let mut merged_ba = dev_b.clone();
    assert_eq!(merged_ba.merge_from(&dev_a)?, 5);
    assert_eq!(merged_ab, merged_ba);
    assert_eq!(merged_ab.merge_from(&dev_b)?, 5);

    // Canonical binary roundtrip.
    let encoded = merged_ab.to_bytes();
    let decoded = PrintCopyCounter::from_bytes(&encoded)?;
    assert_eq!(decoded, merged_ab);

    // Trailing byte must be rejected.
    let mut corrupt = encoded;
    corrupt.push(0xFF);
    assert_eq!(
        PrintCopyCounter::from_bytes(&corrupt),
        Err(DomainError::DatabaseCorrupt)
    );
    Ok(())
}

#[test]
fn handover_progress_uses_integer_sum_and_flags_over_collection() -> TestResult {
    let q = i64::try_from(QTY_SCALE)?;
    let ordered_100 = 100 * q;
    let partial = evaluate_handover_progress(ordered_100, [40 * q, 40 * q])?;
    assert_eq!(partial.qty_collected_scaled, i128::from(80 * q));
    assert_eq!(partial.remaining_scaled, 20 * q);
    assert!(!partial.over_collected);
    assert_eq!(
        partial.derived_status,
        FulfillmentStatus::PartiallyCollected
    );

    let ordered_50 = 50 * q;
    let over = evaluate_handover_progress(ordered_50, [40 * q, 40 * q])?;
    assert_eq!(over.qty_collected_scaled, i128::from(80 * q));
    assert_eq!(over.remaining_scaled, 0);
    assert!(over.over_collected);
    assert_eq!(over.derived_status, FulfillmentStatus::HandedOver);

    // Anti-overflow check: two huge i64 deltas sum accurately in i128.
    let huge = evaluate_handover_progress(i64::MAX, [i64::MAX, i64::MAX])?;
    assert_eq!(
        huge.qty_collected_scaled,
        i128::from(i64::MAX) + i128::from(i64::MAX)
    );
    assert!(huge.over_collected);
    assert_eq!(huge.derived_status, FulfillmentStatus::HandedOver);

    // Reject zero/negative delta.
    assert_eq!(
        evaluate_handover_progress(ordered_50, [0]),
        Err(DomainError::InvalidPosPayload)
    );
    assert_eq!(
        evaluate_handover_progress(ordered_50, [-10]),
        Err(DomainError::InvalidPosPayload)
    );
    Ok(())
}
