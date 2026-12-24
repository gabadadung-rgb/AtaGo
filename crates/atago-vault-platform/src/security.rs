//! Platform device security adapters and OS memory/TPM probes (ADR-0068, ADR-0104, ADR-0136).

use atago_core::ports::DeviceSecurityPort;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, LinuxFallbackReason, ProtectionLevel, VaultPlatform,
    WindowsFallbackReason,
};

#[cfg(target_os = "linux")]
use crate::linux_tpm::DevTpmRm0Transport;
use crate::linux_tpm::{probe_tpm2_transport, Tpm2Transport};

/// Deterministic security reporter for simulation, tests, and FFI bridges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticSecurityAdapter {
    pub platform: VaultPlatform,
    pub level: ProtectionLevel,
    pub passcode: DevicePasscodeStatus,
    pub memory: Option<DeviceMemoryMib>,
    pub windows_fallback_reason: Option<WindowsFallbackReason>,
    pub linux_fallback_reason: Option<LinuxFallbackReason>,
}

impl StaticSecurityAdapter {
    /// Creates an adapter with explicit platform, protection level, passcode status, and memory.
    pub const fn new(
        platform: VaultPlatform,
        level: ProtectionLevel,
        passcode: DevicePasscodeStatus,
        memory: Option<DeviceMemoryMib>,
    ) -> Self {
        Self {
            platform,
            level,
            passcode,
            memory,
            windows_fallback_reason: None,
            linux_fallback_reason: None,
        }
    }

    /// Attaches an auditable Windows CNG/TPM fallback reason to this adapter (ADR-0116).
    pub const fn with_fallback_reason(mut self, reason: WindowsFallbackReason) -> Self {
        self.windows_fallback_reason = Some(reason);
        self
    }

    /// Attaches an auditable Linux TPM 2.0 fallback reason to this adapter (ADR-0136).
    pub const fn with_linux_fallback_reason(mut self, reason: LinuxFallbackReason) -> Self {
        self.linux_fallback_reason = Some(reason);
        self
    }
}

impl DeviceSecurityPort for StaticSecurityAdapter {
    fn platform(&self) -> VaultPlatform {
        self.platform
    }

    fn protection_level(&self) -> ProtectionLevel {
        self.level
    }

    fn passcode_status(&self) -> DevicePasscodeStatus {
        self.passcode
    }

    fn memory_stats(&self) -> Option<DeviceMemoryMib> {
        self.memory
    }

    fn windows_fallback_reason(&self) -> Option<WindowsFallbackReason> {
        self.windows_fallback_reason
    }

    fn linux_fallback_reason(&self) -> Option<LinuxFallbackReason> {
        self.linux_fallback_reason
    }
}

/// Linux device security adapter probing TPM 2.0 (`/dev/tpmrm0`) and `/proc/meminfo` (ADR-0136).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinuxSecurityAdapter {
    level: ProtectionLevel,
    passcode: DevicePasscodeStatus,
    memory: Option<DeviceMemoryMib>,
    linux_fallback_reason: Option<LinuxFallbackReason>,
}

impl LinuxSecurityAdapter {
    /// Probes the host `/dev/tpmrm0` device node and `/proc/meminfo`.
    #[cfg(target_os = "linux")]
    pub fn probe_system() -> Self {
        let probe = DevTpmRm0Transport::new().probe_availability();
        Self::from_probe_result(probe, read_linux_meminfo_mib())
    }

    /// Probes an explicit TPM transport and caller-supplied memory stats (deterministic in tests).
    pub fn probe_with_transport(
        transport: &impl Tpm2Transport,
        memory: Option<DeviceMemoryMib>,
    ) -> Self {
        let probe = probe_tpm2_transport(transport);
        Self::from_probe_result(probe, memory)
    }

    /// Builds a Linux security adapter directly from a TPM probe outcome and RAM statistics.
    pub const fn from_probe_result(
        probe: Result<(), LinuxFallbackReason>,
        memory: Option<DeviceMemoryMib>,
    ) -> Self {
        match probe {
            Ok(()) => Self {
                level: ProtectionLevel::Hardware,
                passcode: DevicePasscodeStatus::Enabled,
                memory,
                linux_fallback_reason: None,
            },
            Err(reason) => Self {
                level: ProtectionLevel::Software,
                passcode: DevicePasscodeStatus::Unknown,
                memory,
                linux_fallback_reason: Some(reason),
            },
        }
    }

    /// Overrides the reported OS lock/passcode status (for desktop session lock detection).
    pub const fn with_passcode_status(mut self, passcode: DevicePasscodeStatus) -> Self {
        self.passcode = passcode;
        self
    }
}

impl DeviceSecurityPort for LinuxSecurityAdapter {
    fn platform(&self) -> VaultPlatform {
        VaultPlatform::Linux
    }

    fn protection_level(&self) -> ProtectionLevel {
        self.level
    }

    fn passcode_status(&self) -> DevicePasscodeStatus {
        self.passcode
    }

    fn memory_stats(&self) -> Option<DeviceMemoryMib> {
        self.memory
    }

    fn linux_fallback_reason(&self) -> Option<LinuxFallbackReason> {
        self.linux_fallback_reason
    }
}

/// Parses `/proc/meminfo` text (`MemTotal:` and `MemAvailable:` in KiB) into MiB without floats.
pub fn parse_proc_meminfo_mib(contents: &str) -> Option<DeviceMemoryMib> {
    let mut total_kib: Option<u64> = None;
    let mut avail_kib: Option<u64> = None;
    for line in contents.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kib = parse_kib_field(rest);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kib = parse_kib_field(rest);
        }
    }
    let total_mib = total_kib? / 1024;
    let available_mib = avail_kib? / 1024;
    Some(DeviceMemoryMib {
        total_mib,
        available_mib,
    })
}

fn parse_kib_field(rest: &str) -> Option<u64> {
    rest.split_whitespace().next()?.parse::<u64>().ok()
}

/// Reads live physical and available RAM in MiB from `/proc/meminfo` on Linux/WSL.
#[cfg(target_os = "linux")]
pub fn read_linux_meminfo_mib() -> Option<DeviceMemoryMib> {
    let contents = std::fs::read_to_string("/proc/meminfo").ok()?;
    parse_proc_meminfo_mib(&contents)
}
