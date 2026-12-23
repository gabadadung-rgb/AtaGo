//! Host-injected Android/iOS hardware keystore secret bridge (`ADR-0065`, `ADR-0180`).
//!
//! All returned 32-byte secrets are immediately wrapped in `Zeroizing<[u8; 32]>` and never logged.

use std::sync::Arc;

use atago_core::constants::KDF_SECRET_LEN;
use atago_core::error::DomainError;
use atago_core::ports::DeviceSecretPort;
use atago_core::vault_v2::error::DestroyError;
use atago_core::vault_v2::ports::DeviceSecretDestroyPort;
use atago_core::vault_v2::types::DestroyOutcome;
use zeroize::{Zeroize, Zeroizing};

use crate::FfiClientError;

/// Foreign trait implemented by Kotlin/Swift host layers to access hardware-backed device secrets.
#[uniffi::export(with_foreign)]
pub trait FfiDeviceSecretBridge: Send + Sync {
    /// Loads an existing 32-byte device-bound secret or creates one inside StrongBox/TEE.
    fn load_or_create_secret(&self) -> Result<Vec<u8>, FfiClientError>;

    /// Loads an existing 32-byte secret WITHOUT creating a new one.
    /// Must return `FfiClientError::KeystoreReset` when the hardware key was wiped/invalidated.
    fn load_existing_secret(&self) -> Result<Vec<u8>, FfiClientError>;

    /// Destroys the hardware-backed secret. Called ONLY for `HighValue` `WipeAfter(5)`.
    fn destroy_secret(&self) -> Result<(), FfiClientError>;
}

/// Converts a raw host byte buffer into a fixed zeroizing 32-byte secret, wiping the input buffer.
pub fn take_zeroizing_secret(
    mut raw: Vec<u8>,
) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, FfiClientError> {
    if raw.len() != KDF_SECRET_LEN {
        raw.zeroize();
        return Err(FfiClientError::HardwareSecurityRequired {
            message: "Kunci perangkat keras tidak berukuran 32 byte yang valid.".to_owned(),
        });
    }
    let mut out = Zeroizing::new([0u8; KDF_SECRET_LEN]);
    out.copy_from_slice(&raw);
    raw.zeroize();
    Ok(out)
}

/// Adapter implementing `DeviceSecretPort` over [`FfiDeviceSecretBridge`].
pub struct BridgeDeviceSecretPort {
    bridge: Arc<dyn FfiDeviceSecretBridge>,
}

impl BridgeDeviceSecretPort {
    pub fn new(bridge: Arc<dyn FfiDeviceSecretBridge>) -> Self {
        Self { bridge }
    }

    /// Reads an existing secret explicitly distinguishing `KeystoreReset` from other errors.
    pub fn load_existing_zeroized(
        &self,
    ) -> Result<Option<Zeroizing<[u8; KDF_SECRET_LEN]>>, FfiClientError> {
        match self.bridge.load_existing_secret() {
            Ok(bytes) => Ok(Some(take_zeroizing_secret(bytes)?)),
            Err(FfiClientError::KeystoreReset { .. }) => Ok(None),
            Err(err) => Err(err),
        }
    }
}

impl DeviceSecretPort for BridgeDeviceSecretPort {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        let raw = self
            .bridge
            .load_or_create_secret()
            .map_err(|_| DomainError::DeviceSecretUnavailable)?;
        take_zeroizing_secret(raw).map_err(|_| DomainError::DeviceSecretUnavailable)
    }
}

/// Adapter implementing `DeviceSecretDestroyPort` over [`FfiDeviceSecretBridge`].
pub struct BridgeDeviceSecretDestroyPort {
    bridge: Arc<dyn FfiDeviceSecretBridge>,
}

impl BridgeDeviceSecretDestroyPort {
    pub fn new(bridge: Arc<dyn FfiDeviceSecretBridge>) -> Self {
        Self { bridge }
    }
}

impl DeviceSecretDestroyPort for BridgeDeviceSecretDestroyPort {
    fn destroy_device_secret(&mut self) -> Result<DestroyOutcome, DestroyError> {
        self.bridge
            .destroy_secret()
            .map(|()| DestroyOutcome::Destroyed)
            .map_err(|_| DestroyError::IoFailure)
    }
}
