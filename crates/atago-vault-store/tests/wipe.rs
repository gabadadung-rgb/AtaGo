//! Disk tests for `reconcile_wipe` (ADR-0066).

use std::fs;
use std::path::PathBuf;

use atago_core::error::DomainError;
use atago_core::pin_attempt_store::{PinAttemptStore, StoredPinState};
use atago_vault_store::io::StdIo;
use atago_vault_store::{reconcile_wipe, FilePinStateStore};

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let mut p = std::env::temp_dir();
        p.push(format!("atago-wipe-{}-{nanos}-{tag}", std::process::id()));
        fs::create_dir_all(&p).expect("mkdir");
        Self(p)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn wipe_removes_the_blob() {
    let d = Dir::new("remove");
    let blob = d.0.join("vault_dek.blob");
    fs::write(&blob, [0xAAu8; 102]).expect("blob");
    reconcile_wipe(&mut StdIo, &blob).expect("wipe");
    assert!(!blob.exists());
}

#[test]
fn wipe_is_idempotent_when_blob_is_missing() {
    let d = Dir::new("idem");
    let blob = d.0.join("vault_dek.blob");
    assert_eq!(reconcile_wipe(&mut StdIo, &blob), Ok(()));
    assert_eq!(reconcile_wipe(&mut StdIo, &blob), Ok(()));
}

#[test]
fn wipe_keeps_pin_state_so_the_lock_survives() {
    let d = Dir::new("keep");
    let pin = d.0.join("pin_state.bin");
    let blob = d.0.join("vault_dek.blob");
    let mut store = FilePinStateStore::open(pin.clone(), blob.clone(), StdIo);
    store.persist(5).expect("persist");
    fs::write(&blob, [0xAAu8; 102]).expect("blob");
    reconcile_wipe(&mut StdIo, &blob).expect("wipe");
    assert!(pin.exists());
    assert!(matches!(
        store.load(),
        Ok(StoredPinState::Provisioned { failures: 5 })
    ));
}

#[test]
fn wipe_reports_failure_instead_of_pretending() {
    let d = Dir::new("fail");
    let blob = d.0.join("vault_dek.blob");
    fs::create_dir(&blob).expect("dir pada jalur blob"); // menulis ke folder pasti gagal
    assert_eq!(
        reconcile_wipe(&mut StdIo, &blob),
        Err(DomainError::VaultWipeFailed)
    );
}
