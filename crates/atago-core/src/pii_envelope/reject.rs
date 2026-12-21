//! `PiiRejectCode`: rejection reasons of the PII path, separate from the frozen ledger rejection enum.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PiiRejectCode {
    MalformedEnvelope,
    InvalidPadding,
    UnsupportedSchema,
    UnsupportedPartyKind,
    InvalidNonce,
    InvalidSignature,
    DeviceNotActive,
    MissingCapability,
    ClockDrift,
    EraseMustBeOnline,
    PiiEraseBlockedActiveAr,
    PiiEraseBlockedAdvanceBalance,
    PiiEraseBlockedActiveContainer,
    SyncNotSettled,
    PartyRefErased,
    StaleVersion,
    PayloadTooLarge,
}

impl PiiRejectCode {
    /// Stable code name for logs and wire errors.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MalformedEnvelope => "MALFORMED_ENVELOPE",
            Self::InvalidPadding => "INVALID_PADDING",
            Self::UnsupportedSchema => "UNSUPPORTED_SCHEMA",
            Self::UnsupportedPartyKind => "UNSUPPORTED_PARTY_KIND",
            Self::InvalidNonce => "INVALID_NONCE",
            Self::InvalidSignature => "INVALID_SIGNATURE",
            Self::DeviceNotActive => "DEVICE_NOT_ACTIVE",
            Self::MissingCapability => "MISSING_CAPABILITY",
            Self::ClockDrift => "CLOCK_DRIFT",
            Self::EraseMustBeOnline => "ERASE_MUST_BE_ONLINE",
            Self::PiiEraseBlockedActiveAr => "PII_ERASE_BLOCKED_ACTIVE_AR",
            Self::PiiEraseBlockedAdvanceBalance => "PII_ERASE_BLOCKED_ADVANCE_BALANCE",
            Self::PiiEraseBlockedActiveContainer => "PII_ERASE_BLOCKED_ACTIVE_CONTAINER",
            Self::SyncNotSettled => "SYNC_NOT_SETTLED",
            Self::PartyRefErased => "PARTY_REF_ERASED",
            Self::StaleVersion => "STALE_VERSION",
            Self::PayloadTooLarge => "PAYLOAD_TOO_LARGE",
        }
    }
}

impl fmt::Display for PiiRejectCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
