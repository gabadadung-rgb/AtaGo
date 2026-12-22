//! Pure fulfillment contracts & cryptographic proofs (`ADR-0174` P3/P4, `RFC 12B-5` P3/P4).
//!
//! Zero SQL, zero network, zero hidden clock, zero float arithmetic, zero HPP/PII fields.
//! Uses `verify_strict` via [`crate::signature::verify_ed25519`].

use std::collections::BTreeMap;

use crate::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN, UUID_LEN};
use crate::error::DomainError;
use crate::signature::verify_ed25519;

/// Domain prefix for offline receipt QR commitments (Zero-HPP, `ADR-0174` P3).
pub const RECEIPT_QR_DOMAIN: &[u8] = b"ATAGO_RECEIPT_QR_V1:";

/// Domain prefix for Owner-signed `AwaitingPaymentCheck -> PendingPickup` release proofs (`P4`).
pub const FULFILLMENT_RELEASE_DOMAIN: &[u8] = b"ATAGO_FULFILLMENT_RELEASE_V1:";

/// Domain prefix for `over_collected` triggers written to `review_inbox_triggers` (`OVERSELL`).
pub const OVER_COLLECTED_REVIEW_KEY_DOMAIN: &[u8] = b"ATAGO_OVER_COLLECTED_KEY_V1:";

/// Fixed byte length of the receipt QR commitment digest (`hash_8byte`).
pub const RECEIPT_QR_HASH_LEN: usize = 8;

/// Fixed byte length of `ATAGO_FULFILLMENT_RELEASE_V1:` preimage:
/// `29 + 16 + 16 + 16 + 8 + 16 = 101` bytes.
pub const FULFILLMENT_RELEASE_PREIMAGE_LEN: usize =
    FULFILLMENT_RELEASE_DOMAIN.len() + UUID_LEN + UUID_LEN + UUID_LEN + 8 + UUID_LEN;

/// Encoded byte width of one `(device_id, count)` entry inside `print_copy_counts` BLOB.
pub const PRINT_COPY_ENTRY_BYTES: usize = UUID_LEN + 4;

/// Maximum distinct devices encoded in one `print_copy_counts` G-Counter.
pub const MAX_PRINT_COPY_DEVICES: usize = 256;

const NIL_ID: [u8; UUID_LEN] = [0u8; UUID_LEN];

/// Monotonic fulfillment ticket lifecycle (`RFC 12B-5 P3`):
/// `AwaitingPaymentCheck (0) < PendingPickup (1) < PartiallyCollected (2) < HandedOver (3)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum FulfillmentStatus {
    AwaitingPaymentCheck = 0,
    PendingPickup = 1,
    PartiallyCollected = 2,
    HandedOver = 3,
}

impl FulfillmentStatus {
    /// Canonical SQLite storage label.
    pub fn as_db_str(self) -> &'static str {
        match self {
            Self::AwaitingPaymentCheck => "AWAITING_PAYMENT_CHECK",
            Self::PendingPickup => "PENDING_PICKUP",
            Self::PartiallyCollected => "PARTIALLY_COLLECTED",
            Self::HandedOver => "HANDED_OVER",
        }
    }

    /// Parses a canonical SQLite storage label (fail-closed on unknown strings).
    pub fn from_db_str(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "AWAITING_PAYMENT_CHECK" => Ok(Self::AwaitingPaymentCheck),
            "PENDING_PICKUP" => Ok(Self::PendingPickup),
            "PARTIALLY_COLLECTED" => Ok(Self::PartiallyCollected),
            "HANDED_OVER" => Ok(Self::HandedOver),
            _ => Err(DomainError::DatabaseCorrupt),
        }
    }

    /// Monotonic transition guard: `AwaitingPaymentCheck -> PendingPickup` requires an Owner
    /// proof (`owner_release_verified == true`), and backwards transitions are always rejected.
    pub fn can_transition_to(self, next: Self, owner_release_verified: bool) -> bool {
        if next < self {
            return false;
        }
        if self == Self::AwaitingPaymentCheck && next != Self::AwaitingPaymentCheck {
            return owner_release_verified && next == Self::PendingPickup;
        }
        true
    }
}

/// Pure offline receipt QR commitment inputs (Zero-HPP, zero PII).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiptQrCommitmentInput<'a> {
    pub tenant_id: &'a [u8; UUID_LEN],
    pub sale_id: &'a [u8; UUID_LEN],
    pub total_minor: i64,
    pub sig_ed25519: &'a [u8; ED25519_SIG_LEN],
}

/// Compact offline receipt QR payload (`(sale_id, total_minor, hash_8byte)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiptQrCommitment {
    pub sale_id: [u8; UUID_LEN],
    pub total_minor: i64,
    pub hash_8byte: [u8; RECEIPT_QR_HASH_LEN],
}

/// Computes `BLAKE3("ATAGO_RECEIPT_QR_V1:" || tenant_id(16) || sale_id(16) || total_minor_i64_be(8) || sig_ed25519(64))[0..8]`.
pub fn compute_receipt_qr_commitment(input: &ReceiptQrCommitmentInput<'_>) -> ReceiptQrCommitment {
    let mut hasher = blake3::Hasher::new();
    hasher.update(RECEIPT_QR_DOMAIN);
    hasher.update(input.tenant_id);
    hasher.update(input.sale_id);
    hasher.update(&input.total_minor.to_be_bytes());
    hasher.update(input.sig_ed25519);
    let digest = hasher.finalize();
    let mut hash_8byte = [0u8; RECEIPT_QR_HASH_LEN];
    if let Some(prefix) = digest.as_bytes().get(..RECEIPT_QR_HASH_LEN) {
        hash_8byte.copy_from_slice(prefix);
    }
    ReceiptQrCommitment {
        sale_id: *input.sale_id,
        total_minor: input.total_minor,
        hash_8byte,
    }
}

/// Owner-signed release proof unlocking `AwaitingPaymentCheck -> PendingPickup` (`RFC 12B-5 P4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FulfillmentReleaseProof {
    pub tenant_id: [u8; UUID_LEN],
    pub ticket_id: [u8; UUID_LEN],
    pub sale_id: [u8; UUID_LEN],
    pub approved_at_us: i64,
    pub owner_actor_id: [u8; UUID_LEN],
    pub sig_ed25519: [u8; ED25519_SIG_LEN],
}

/// Builds the exact `ATAGO_FULFILLMENT_RELEASE_V1:` preimage bytes.
pub fn build_fulfillment_release_preimage(
    proof: &FulfillmentReleaseProof,
) -> Result<[u8; FULFILLMENT_RELEASE_PREIMAGE_LEN], DomainError> {
    if proof.tenant_id == NIL_ID
        || proof.ticket_id == NIL_ID
        || proof.sale_id == NIL_ID
        || proof.owner_actor_id == NIL_ID
        || proof.approved_at_us < 0
    {
        return Err(DomainError::InvalidPosPayload);
    }
    let mut out = [0u8; FULFILLMENT_RELEASE_PREIMAGE_LEN];
    let mut cursor = 0usize;
    for chunk in [
        FULFILLMENT_RELEASE_DOMAIN,
        proof.tenant_id.as_slice(),
        proof.ticket_id.as_slice(),
        proof.sale_id.as_slice(),
        &proof.approved_at_us.to_be_bytes(),
        proof.owner_actor_id.as_slice(),
    ] {
        let end = cursor
            .checked_add(chunk.len())
            .ok_or(DomainError::InvalidPosPayload)?;
        let slot = out
            .get_mut(cursor..end)
            .ok_or(DomainError::InvalidPosPayload)?;
        slot.copy_from_slice(chunk);
        cursor = end;
    }
    Ok(out)
}

/// Expected context binding checked before verifying `ATAGO_FULFILLMENT_RELEASE_V1:`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FulfillmentReleaseExpectation<'a> {
    pub tenant_id: &'a [u8; UUID_LEN],
    pub ticket_id: &'a [u8; UUID_LEN],
    pub sale_id: &'a [u8; UUID_LEN],
    pub owner_pubkey: &'a [u8; ED25519_PUBKEY_LEN],
}

/// Verifies context binding and strict Ed25519 signature (`verify_strict`) over a release proof.
///
/// Rejects zero/malleable signatures, non-Owner keys, wrong tenant/ticket/sale, and negative time.
pub fn verify_fulfillment_release(
    proof: &FulfillmentReleaseProof,
    expected: &FulfillmentReleaseExpectation<'_>,
) -> Result<(), DomainError> {
    if proof.tenant_id != *expected.tenant_id
        || proof.ticket_id != *expected.ticket_id
        || proof.sale_id != *expected.sale_id
    {
        return Err(DomainError::BadSignature);
    }
    if proof.sig_ed25519 == [0u8; ED25519_SIG_LEN] {
        return Err(DomainError::BadSignature);
    }
    let preimage = build_fulfillment_release_preimage(proof)?;
    verify_ed25519(expected.owner_pubkey, &preimage, &proof.sig_ed25519)
}

/// Outcome of summing append-only `qty_delta_scaled` handover events (`i128` anti-overflow).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandoverProgress {
    pub qty_ordered_scaled: i64,
    pub qty_collected_scaled: i128,
    pub remaining_scaled: i64,
    pub over_collected: bool,
    pub derived_status: FulfillmentStatus,
}

/// Computes deterministic handover totals and status from `SUM(qty_delta_scaled)` (never `max()`).
///
/// Returns `over_collected = true` instead of clamping when parallel handovers exceed ordered qty.
pub fn evaluate_handover_progress(
    qty_ordered_scaled: i64,
    deltas_scaled: impl IntoIterator<Item = i64>,
) -> Result<HandoverProgress, DomainError> {
    if qty_ordered_scaled <= 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    let mut sum: i128 = 0;
    for delta in deltas_scaled {
        if delta <= 0 {
            return Err(DomainError::InvalidPosPayload);
        }
        sum = sum
            .checked_add(i128::from(delta))
            .ok_or(DomainError::InvalidPosPayload)?;
    }
    let ordered = i128::from(qty_ordered_scaled);
    let over_collected = sum > ordered;
    let remaining_scaled = if over_collected {
        0
    } else {
        i64::try_from(ordered.saturating_sub(sum)).map_err(|_| DomainError::InvalidPosPayload)?
    };
    let derived_status = if sum == 0 {
        FulfillmentStatus::PendingPickup
    } else if sum < ordered {
        FulfillmentStatus::PartiallyCollected
    } else {
        FulfillmentStatus::HandedOver
    };
    Ok(HandoverProgress {
        qty_ordered_scaled,
        qty_collected_scaled: sum,
        remaining_scaled,
        over_collected,
        derived_status,
    })
}

/// Derives a fixed 32-byte domain-separated BLAKE3 key for `review_inbox_triggers` (`OVERSELL`).
pub fn over_collected_review_key(
    tenant_id: &[u8; UUID_LEN],
    ticket_id: &[u8; UUID_LEN],
    line_item_id: &[u8; UUID_LEN],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(OVER_COLLECTED_REVIEW_KEY_DOMAIN);
    hasher.update(tenant_id);
    hasher.update(ticket_id);
    hasher.update(line_item_id);
    *hasher.finalize().as_bytes()
}

/// Per-device G-Counter for deterministic `[SALINAN #N]` labeling across offline devices.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrintCopyCounter {
    counts: BTreeMap<[u8; UUID_LEN], u32>,
}

impl PrintCopyCounter {
    /// Returns an empty G-Counter (`total_copies() == 0`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Increments the local device counter by 1 (saturating on `u32::MAX`) and returns new total.
    pub fn increment(&mut self, device_id: [u8; UUID_LEN]) -> Result<u64, DomainError> {
        if device_id == NIL_ID {
            return Err(DomainError::InvalidPosPayload);
        }
        if !self.counts.contains_key(&device_id) && self.counts.len() >= MAX_PRINT_COPY_DEVICES {
            return Err(DomainError::InvalidPosPayload);
        }
        let entry = self.counts.entry(device_id).or_insert(0);
        *entry = entry.saturating_add(1);
        Ok(self.total_copies())
    }

    /// Merges a peer counter using component-wise `max(local[dev], peer[dev])`.
    pub fn merge_from(&mut self, peer: &Self) -> Result<u64, DomainError> {
        for (device_id, peer_count) in &peer.counts {
            if *device_id == NIL_ID {
                return Err(DomainError::InvalidPosPayload);
            }
            if !self.counts.contains_key(device_id) && self.counts.len() >= MAX_PRINT_COPY_DEVICES {
                return Err(DomainError::InvalidPosPayload);
            }
            let entry = self.counts.entry(*device_id).or_insert(0);
            if *peer_count > *entry {
                *entry = *peer_count;
            }
        }
        Ok(self.total_copies())
    }

    /// Returns `SUM(print_copy_counts.values())` using widening `u64` math.
    pub fn total_copies(&self) -> u64 {
        self.counts
            .values()
            .fold(0u64, |acc, v| acc.saturating_add(u64::from(*v)))
    }

    /// Returns `Some("[SALINAN #N]")` when `total_copies() >= 2`, or `None` for the original print.
    pub fn copy_stamp(&self) -> Option<String> {
        let total = self.total_copies();
        if total >= 2 {
            Some(format!("[SALINAN #{total}]"))
        } else {
            None
        }
    }

    /// Returns the raw per-device map for inspection or replication.
    pub fn as_map(&self) -> &BTreeMap<[u8; UUID_LEN], u32> {
        &self.counts
    }

    /// Canonical sorted binary encoding: repeated `[device_id(16) || count_u32_be(4)]`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.counts.len().saturating_mul(PRINT_COPY_ENTRY_BYTES));
        for (device_id, count) in &self.counts {
            out.extend_from_slice(device_id);
            out.extend_from_slice(&count.to_be_bytes());
        }
        out
    }

    /// Decodes canonical sorted binary encoding (rejects trailing bytes, duplicates, nil IDs).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DomainError> {
        if !bytes.len().is_multiple_of(PRINT_COPY_ENTRY_BYTES) {
            return Err(DomainError::DatabaseCorrupt);
        }
        let entries = bytes.len() / PRINT_COPY_ENTRY_BYTES;
        if entries > MAX_PRINT_COPY_DEVICES {
            return Err(DomainError::DatabaseCorrupt);
        }
        let mut counts = BTreeMap::new();
        for chunk in bytes.chunks_exact(PRINT_COPY_ENTRY_BYTES) {
            let id_slice = chunk.get(..UUID_LEN).ok_or(DomainError::DatabaseCorrupt)?;
            let cnt_slice = chunk.get(UUID_LEN..).ok_or(DomainError::DatabaseCorrupt)?;
            let device_id: [u8; UUID_LEN] = id_slice
                .try_into()
                .map_err(|_| DomainError::DatabaseCorrupt)?;
            let cnt_bytes: [u8; 4] = cnt_slice
                .try_into()
                .map_err(|_| DomainError::DatabaseCorrupt)?;
            if device_id == NIL_ID || counts.contains_key(&device_id) {
                return Err(DomainError::DatabaseCorrupt);
            }
            counts.insert(device_id, u32::from_be_bytes(cnt_bytes));
        }
        Ok(Self { counts })
    }
}
