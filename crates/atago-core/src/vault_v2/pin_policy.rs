//! Sealed PIN failure policy enforcing `ADR-0176` Rev. 3 (D3b).
//!
//! External crates cannot construct `PinFailurePolicy::WipeAfter(10)` directly;
//! the only public constructor is [`resolve_policy`].
//!
//! ```compile_fail
//! use atago_core::vault_v2::pin_policy::PinFailurePolicy;
//! let _bad = PinFailurePolicy::WipeAfter(10);
//! ```

use crate::vault_policy::VaultTierPolicy;
use crate::vault_v2::consts::{WIPE_THRESHOLD_HIGH_VALUE, WIPE_THRESHOLD_STANDARD_RECOVERY};
use crate::vault_v2::error::VaultV2Error;
use crate::vault_v2::ports::RecoveryRegistration;

/// Caller-supplied intent passed to [`resolve_policy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestedPinPolicy {
    BackoffOnly,
    WipeAfter(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PinFailurePolicyKind {
    BackoffOnly,
    WipeAfter(u8),
}

/// Validated, unforgeable PIN failure policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinFailurePolicy(PinFailurePolicyKind);

impl PinFailurePolicy {
    pub const fn is_backoff_only(self) -> bool {
        matches!(self.0, PinFailurePolicyKind::BackoffOnly)
    }

    pub const fn wipe_after(self) -> Option<u8> {
        match self.0 {
            PinFailurePolicyKind::BackoffOnly => None,
            PinFailurePolicyKind::WipeAfter(n) => Some(n),
        }
    }
}

/// Validates and constructs a [`PinFailurePolicy`] according to tier and recovery state.
pub fn resolve_policy(
    tier: VaultTierPolicy,
    owner_choice: RequestedPinPolicy,
    recovery: &dyn RecoveryRegistration,
) -> Result<PinFailurePolicy, VaultV2Error> {
    match tier {
        VaultTierPolicy::HighValue => match owner_choice {
            RequestedPinPolicy::WipeAfter(n) if n == WIPE_THRESHOLD_HIGH_VALUE => {
                Ok(PinFailurePolicy(PinFailurePolicyKind::WipeAfter(n)))
            }
            RequestedPinPolicy::WipeAfter(n)
                if n != WIPE_THRESHOLD_HIGH_VALUE && n != WIPE_THRESHOLD_STANDARD_RECOVERY =>
            {
                Err(VaultV2Error::InvalidWipeThreshold)
            }
            _ => Err(VaultV2Error::PolicyNotAllowedForTier),
        },
        _ => match owner_choice {
            RequestedPinPolicy::BackoffOnly => {
                Ok(PinFailurePolicy(PinFailurePolicyKind::BackoffOnly))
            }
            RequestedPinPolicy::WipeAfter(n) if n == WIPE_THRESHOLD_STANDARD_RECOVERY => {
                if !recovery.is_registered() {
                    return Err(VaultV2Error::RecoveryRequiredForWipeAfter10);
                }
                Ok(PinFailurePolicy(PinFailurePolicyKind::WipeAfter(n)))
            }
            RequestedPinPolicy::WipeAfter(n) if n == WIPE_THRESHOLD_HIGH_VALUE => {
                Err(VaultV2Error::PolicyNotAllowedForTier)
            }
            RequestedPinPolicy::WipeAfter(_) => Err(VaultV2Error::InvalidWipeThreshold),
        },
    }
}
