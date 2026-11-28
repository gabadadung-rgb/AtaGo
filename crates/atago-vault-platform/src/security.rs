//! Platform device security adapters and OS memory probes (ADR-0068, ADR-0104).

use atago_core::ports::DeviceSecurityPort;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform, WindowsFallbackReason,
};

/// Deterministic security reporter for simulation, tests, and FFI bridges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticSecurityAdapter {
    pub platform: VaultPlatform,
    pub level: ProtectionLevel,
    pub passcode: DevicePasscodeStatus,
    pub memory: Option<DeviceMemoryMib>,
    pub windows_fallback_reason: Option<WindowsFallbackReason>,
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
        }
    }

    /// Attaches an auditable Windows CNG/TPM fallback reason to this adapter (ADR-0116).
    pub const fn with_fallback_reason(mut self, reason: WindowsFallbackReason) -> Self {
        self.windows_fallback_reason = Some(reason);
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
