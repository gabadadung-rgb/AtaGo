use std::fs;
use std::path::PathBuf;
use std::io::Write;

use atago_core::argon2id::KdfParams;
use atago_core::constants::VAULT_DEK_LEN;
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::pin_attempt_store::{PinAttemptStore, StoredPinState};
use atago_core::ports::{DeviceSecretPort, EntropyPort};
use atago_core::vault_blob::VaultContext;
use atago_core::vault_gate::SubmitPinOutcome;
use atago_vault_platform::{FileDeviceSecret, OsEntropy, provision_secret};
use atago_vault_store::{provision_vault, FilePinStateStore, ProvisionParams, DiskVault, constants::{PIN_STATE_FILE_NAME, DEK_BLOB_FILE_NAME}};
use zeroize::Zeroizing;

struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        let _ = fs::remove_file(self.0.with_file_name(PIN_STATE_FILE_NAME));
        let _ = fs::remove_file(self.0.with_file_name(DEK_BLOB_FILE_NAME));
    }
}

fn temp_path(tag: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    dir.push(format!("atago-vault-platform-{pid}-{nanos}-{tag}.secret"));
    dir
}

#[test]
fn open_on_missing_file_returns_unavailable_and_does_not_create() {
    let path = temp_path("missing");
    let _guard = Cleanup(path.clone());
    assert!(!path.exists());

    let result = FileDeviceSecret::open(path.clone());
    assert!(matches!(result, Err(DomainError::DeviceSecretUnavailable)));
    assert!(!path.exists(), "open() tidak boleh membuat file baru");
}

#[test]
fn secret_is_stable_across_calls_and_instances() {
    let path = temp_path("stable");
    let _guard = Cleanup(path.clone());
    let mut entropy = OsEntropy::new();
    provision_secret(path.clone(), &mut entropy).unwrap();

    let s1 = FileDeviceSecret::open(path.clone()).unwrap();
    let s2 = FileDeviceSecret::open(path.clone()).unwrap();

    let b1 = s1.device_secret().unwrap();
    let b2 = s1.device_secret().unwrap();
    let b3 = s2.device_secret().unwrap();

    assert_eq!(*b1, *b2, "byte harus sama antar panggilan");
    assert_eq!(*b1, *b3, "byte harus sama antar instance");
}

#[test]
fn debug_does_not_leak_secret_bytes() {
    let path = temp_path("debug");
    let _guard = Cleanup(path.clone());
    let mut entropy = OsEntropy::new();
    provision_secret(path.clone(), &mut entropy).unwrap();

    let secret = FileDeviceSecret::open(path).unwrap();
    let debug_str = format!("{:?}", secret);
    let debug_pretty = format!("{:#?}", secret);

    let bytes = secret.device_secret().unwrap();
    let hex_str = bytes.iter().map(|b| format!("{:02x}", b)).collect::<String>();
    
    assert!(!debug_str.contains(&hex_str), "Hex rahasia bocor di Debug");
    assert!(!debug_pretty.contains(&hex_str), "Hex rahasia bocor di Debug pretty");
}

#[cfg(unix)]
#[test]
fn open_rejects_file_with_group_or_other_bits() {
    use std::os::unix::fs::PermissionsExt;
    let path = temp_path("mode");
    let _guard = Cleanup(path.clone());
    let mut entropy = OsEntropy::new();
    provision_secret(path.clone(), &mut entropy).unwrap();

    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o640); // group read
    fs::set_permissions(&path, perms).unwrap();

    let result = FileDeviceSecret::open(path);
    assert!(matches!(result, Err(DomainError::DeviceSecretUnavailable)));
}

#[test]
fn provision_secret_refuses_existing_file() {
    let path = temp_path("provision");
    let _guard = Cleanup(path.clone());
    let mut entropy = OsEntropy::new();
    provision_secret(path.clone(), &mut entropy).unwrap();
    
    let first_bytes = fs::read(&path).unwrap();
    let err = provision_secret(path.clone(), &mut entropy);
    assert!(err.is_err(), "provision_secret kedua harus gagal");
    
    let second_bytes = fs::read(&path).unwrap();
    assert_eq!(first_bytes, second_bytes, "file pertama tidak boleh berubah");
}

struct FailingEntropy;
impl EntropyPort for FailingEntropy {
    fn fill(&mut self, _out: &mut [u8]) -> Result<(), DomainError> {
        Err(DomainError::EntropyUnavailable)
    }
}

#[test]
fn entropy_source_failure_maps_to_entropy_unavailable() {
    let path = temp_path("entropy-fail");
    let _guard = Cleanup(path.clone());
    let mut entropy = FailingEntropy;
    let result = provision_secret(path, &mut entropy);
    assert!(matches!(result, Err(DomainError::EntropyUnavailable)));
}

struct MissingSecretPort;
impl DeviceSecretPort for MissingSecretPort {
    fn device_secret(&self) -> Result<Zeroizing<[u8; 32]>, DomainError> {
        Err(DomainError::DeviceSecretUnavailable)
    }
}

#[test]
fn integration_unlock_does_not_spend_pin_attempt_on_device_secret_failure() {
    let path = temp_path("integration-pin");
    let _guard = Cleanup(path.clone());
    
    let pin_path = path.with_file_name(PIN_STATE_FILE_NAME);
    let dek_path = path.with_file_name(DEK_BLOB_FILE_NAME);
    
    let mut entropy = OsEntropy::new();
    provision_secret(path.clone(), &mut entropy).unwrap();

    let store = FilePinStateStore::open(pin_path.clone(), dek_path.clone(), atago_vault_store::io::StdIo);
    let device_id = [0u8; 16];
    let tenant_id = [0u8; 16];
    let ctx = VaultContext { device_id: &device_id, tenant_id: &tenant_id };
    let secret_port = FileDeviceSecret::open(path.clone()).unwrap();
    let dek = [1u8; VAULT_DEK_LEN];
    
    let params = ProvisionParams {
        dek: &dek,
        pin: b"123456",
        ctx: &ctx,
        kdf_params: KdfParams::software_tier(),
        secret_port: &secret_port,
        entropy: &mut entropy,
    };
    provision_vault(&mut store.clone(), params).unwrap();
    
    let mut disk_vault = DiskVault::open(store.clone(), 300).unwrap();
    let result = disk_vault.unlock_with_pin(b"123456", &ctx, &MissingSecretPort, MonotonicMicros(0));
    
    assert!(result.is_err());
    assert_eq!(store.load().unwrap(), StoredPinState::Provisioned { failures: 0 }, "PIN attempt tidak boleh berkurang");
}

#[test]
fn integration_unlock_succeeds_across_disk_vault_reopen() {
    let path = temp_path("integration-reopen");
    let _guard = Cleanup(path.clone());
    
    let pin_path = path.with_file_name(PIN_STATE_FILE_NAME);
    let dek_path = path.with_file_name(DEK_BLOB_FILE_NAME);
    
    let mut entropy = OsEntropy::new();
    provision_secret(path.clone(), &mut entropy).unwrap();

    let store = FilePinStateStore::open(pin_path, dek_path, atago_vault_store::io::StdIo);
    let device_id = [0u8; 16];
    let tenant_id = [0u8; 16];
    let ctx = VaultContext { device_id: &device_id, tenant_id: &tenant_id };
    let secret_port = FileDeviceSecret::open(path).unwrap();
    let dek = [2u8; VAULT_DEK_LEN];
    
    let params = ProvisionParams {
        dek: &dek,
        pin: b"123456",
        ctx: &ctx,
        kdf_params: KdfParams::software_tier(),
        secret_port: &secret_port,
        entropy: &mut entropy,
    };
    provision_vault(&mut store.clone(), params).unwrap();
    
    {
        let mut vault = DiskVault::open(store.clone(), 300).unwrap();
        let out = vault.unlock_with_pin(b"123456", &ctx, &secret_port, MonotonicMicros(0)).unwrap();
        assert_eq!(out, SubmitPinOutcome::Unlocked);
    }
    
    {
        let mut vault = DiskVault::open(store.clone(), 300).unwrap();
        let out = vault.unlock_with_pin(b"123456", &ctx, &secret_port, MonotonicMicros(1)).unwrap();
        assert_eq!(out, SubmitPinOutcome::Unlocked);
    }
}
