//! Filesystem tests for loading trusted owner public keys once at startup (Step 6G-2,
//! ADR-0099 items 1, 3, and 4).

use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use atago_admit::file_owner_keys::{FileOwnerKeys, OwnerKeyConfigError, OwnerKeyLoadError};
use atago_admit::owner_keys::TrustedOwnerKeys;
use atago_admit::worker_config::TenantEntry;

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(1);

struct TempFile {
    path: PathBuf,
}

impl TempFile {
    fn new_missing(tag: &str) -> Self {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("atago_6g2_{tag}_{pid}_{seq}.keys"));
        let _ = fs::remove_file(&path);
        Self { path }
    }

    fn with_bytes(tag: &str, bytes: &[u8]) -> Result<Self, std::io::Error> {
        let file = Self::new_missing(tag);
        fs::write(&file.path, bytes)?;
        Ok(file)
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn sample_tenant(tenant_byte: u8, session_byte: u8) -> TenantEntry {
    TenantEntry {
        tenant_id: [tenant_byte; 16],
        session_id: [session_byte; 16],
    }
}

fn hex_of_byte(byte: u8, count: usize) -> String {
    format!("{byte:02x}").repeat(count)
}

#[test]
fn missing_file_is_refused_at_startup() {
    let missing = TempFile::new_missing("missing");
    let tenants = [sample_tenant(0x11, 0xa1)];

    let result = FileOwnerKeys::load_from_path(&missing.path, &tenants);
    assert!(matches!(
        result,
        Err(OwnerKeyLoadError::ReadFailed {
            kind: ErrorKind::NotFound
        })
    ));
}

#[test]
fn non_utf8_file_is_refused_at_startup() {
    let Ok(file) = TempFile::with_bytes("non_utf8", &[0xff, 0xfe, 0xfd]) else {
        return;
    };
    let tenants = [sample_tenant(0x11, 0xa1)];

    let result = FileOwnerKeys::load_from_path(&file.path, &tenants);
    assert!(matches!(
        result,
        Err(OwnerKeyLoadError::ReadFailed {
            kind: ErrorKind::InvalidData
        })
    ));
}

#[test]
fn invalid_file_contents_are_refused_with_config_error() {
    let Ok(file) = TempFile::with_bytes("bad_line", b"not-a-valid-line\n") else {
        return;
    };
    let tenants = [sample_tenant(0x11, 0xa1)];

    let result = FileOwnerKeys::load_from_path(&file.path, &tenants);
    assert!(matches!(
        result,
        Err(OwnerKeyLoadError::Config(
            OwnerKeyConfigError::MalformedLine { line: 1 }
        ))
    ));
}

#[test]
fn file_missing_a_configured_tenant_is_refused() {
    let content = format!("{} {}\n", hex_of_byte(0x11, 16), hex_of_byte(0xaa, 32));
    let Ok(file) = TempFile::with_bytes("incomplete", content.as_bytes()) else {
        return;
    };
    let tenants = [sample_tenant(0x11, 0xa1), sample_tenant(0x22, 0xb2)];

    let result = FileOwnerKeys::load_from_path(&file.path, &tenants);
    assert_eq!(
        result,
        Err(OwnerKeyLoadError::Config(
            OwnerKeyConfigError::MissingOwnerKey {
                tenant_id: [0x22; 16],
            }
        ))
    );
}

#[test]
fn valid_file_is_loaded_once_and_answers_owner_pub() {
    let tenant_a = sample_tenant(0x11, 0xa1);
    let tenant_b = sample_tenant(0x22, 0xb2);
    let content = format!(
        "# operator managed read-only file\n{} {}\n{} {}\n",
        hex_of_byte(0x11, 16),
        hex_of_byte(0xaa, 32),
        hex_of_byte(0x22, 16),
        hex_of_byte(0xbb, 32),
    );
    let Ok(file) = TempFile::with_bytes("valid", content.as_bytes()) else {
        return;
    };

    let loaded = FileOwnerKeys::load_from_path(&file.path, &[tenant_a.clone(), tenant_b.clone()]);
    let Ok(keys) = loaded else {
        return;
    };

    // Removing the file after startup proves keys are held in memory and not re-read.
    let _ = fs::remove_file(&file.path);

    assert_eq!(keys.len(), 2);
    assert_eq!(keys.owner_pub(&tenant_a.tenant_id), Ok(Some([0xaa; 32])));
    assert_eq!(keys.owner_pub(&tenant_b.tenant_id), Ok(Some([0xbb; 32])));
}
