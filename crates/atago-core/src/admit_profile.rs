//! Admission profile (SAD section 0; ADR-0035 item 12, ADR-0036).
//!
//! `Production` always exists and always runs check #5 (ML-DSA-65). `Foundation` exists only
//! with the cargo feature `foundation-ed25519`; it skips #5 and is valid for tests only. There
//! is no `Default`: a profile must be chosen on purpose.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmitProfile {
    Production,
    #[cfg(feature = "foundation-ed25519")]
    Foundation,
}

impl AdmitProfile {
    /// True when check #5 must verify the ML-DSA-65 signature.
    pub const fn verifies_mldsa65(self) -> bool {
        match self {
            AdmitProfile::Production => true,
            #[cfg(feature = "foundation-ed25519")]
            AdmitProfile::Foundation => false,
        }
    }
}
