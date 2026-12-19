//! Platform adapters (ADR-0068, ADR-0136, ADR-0139).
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

pub mod device_secret_destroy;
pub mod file_secret;
pub mod host_clock;
pub mod linux_tpm;
pub mod memlock;
pub mod os_clock;
pub mod os_entropy;
pub mod provision;
pub mod secret_io;
pub mod security;
pub mod windows_cng;

pub use device_secret_destroy::UnsupportedDeviceSecretDestroyer;
pub use file_secret::FileDeviceSecret;
pub use host_clock::{HostClockFn, HostMonotonicClock};
pub use linux_tpm::{
    provision_linux_tpm_secret, DevTpmRm0Transport, LinuxTpmDeviceSecret, Tpm2Transport,
    DEFAULT_TPM_RM_PATH,
};
pub use memlock::{
    DynSecretMemoryLocker, LockedActorSigner, LockedKeyPage, LockedMldsa65DeviceSigner,
    MemlockDegradedReason, MemlockStatus, OsSecretMemoryLocker, SecretMemoryLocker,
    SharedLockedKeyPage, ACTIVE_KEY_PAGE_BYTES, MAX_KEY_PAGE_BYTES, MIN_KEY_PAGE_BYTES,
    UNLOCK_SCRATCH_LEN,
};
pub use os_clock::OsMonotonicClock;
pub use os_entropy::OsEntropy;
pub use provision::provision_secret;
pub use security::{parse_proc_meminfo_mib, LinuxSecurityAdapter, StaticSecurityAdapter};
pub use windows_cng::{
    provision_windows_cng_secret, HostWinCngBackend, WinCngBackend, WinCngBackendError,
    WinCngProviderTier, WindowsCngDeviceSecret, WindowsCngSecurityAdapter,
};
