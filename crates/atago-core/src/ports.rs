//! Platform ports (ADR-0063 K1-A). The core never touches Keystore, Secure Enclave or TPM, and it
//! never reads entropy itself (no `getrandom`, SAD 4.1): the platform hands bytes in through these
//! two traits. Real adapters are TODO(spec) (ADR-0060 syarat penutup #1 to #3).

use crate::error::DomainError;
use crate::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, LinuxFallbackReason, ProtectionLevel, VaultPlatform,
    WindowsFallbackReason,
};
use zeroize::Zeroizing;

/// A 32-byte secret bound to this device (ADR-0060 K1-A). The core uses it only as the Argon2id
/// `secret` parameter (K4-A). The returned buffer is wiped on drop.
///
/// Contract: the same device returns the same bytes on every call. A platform failure is an `Err`
/// (`DeviceSecretUnavailable`), never a made-up value.
pub trait DeviceSecretPort {
    fn device_secret(&self) -> Result<Zeroizing<[u8; 32]>, DomainError>;
}

/// Fresh random bytes, used for the Argon2id salt and the XChaCha20 nonce when sealing.
///
/// Contract: every byte of `out` is overwritten with cryptographically secure random data and no
/// byte sequence is ever returned twice for the same key. A nonce that repeats under one key breaks
/// the AEAD; the core cannot detect that. Failure is an `Err` (`EntropyUnavailable`).
pub trait EntropyPort {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError>;
}

/// Reports the platform's hardware/software protection tier, passcode status, and RAM (ADR-0104).
pub trait DeviceSecurityPort {
    fn platform(&self) -> VaultPlatform;
    fn protection_level(&self) -> ProtectionLevel;
    fn passcode_status(&self) -> DevicePasscodeStatus;
    fn memory_stats(&self) -> Option<DeviceMemoryMib>;
    fn windows_fallback_reason(&self) -> Option<WindowsFallbackReason> {
        None
    }
    fn linux_fallback_reason(&self) -> Option<LinuxFallbackReason> {
        None
    }
}
