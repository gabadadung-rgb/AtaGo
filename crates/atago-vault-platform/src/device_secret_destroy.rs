//! Placeholder `DeviceSecretDestroyPort` adapter for platforms without physical keystore wipe.

use atago_core::vault_v2::error::DestroyError;
use atago_core::vault_v2::ports::DeviceSecretDestroyPort;
use atago_core::vault_v2::types::DestroyOutcome;

/// Always reports `DestroyOutcome::Unsupported` until hardware keystore destruction is wired.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnsupportedDeviceSecretDestroyer;

impl DeviceSecretDestroyPort for UnsupportedDeviceSecretDestroyer {
    fn destroy_device_secret(&mut self) -> Result<DestroyOutcome, DestroyError> {
        Ok(DestroyOutcome::Unsupported)
    }
}
