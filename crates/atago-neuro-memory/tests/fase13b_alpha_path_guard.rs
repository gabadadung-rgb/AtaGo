use std::fs;
use std::path::PathBuf;

use atago_neuro_memory::{
    ensure_distinct_role_paths, validate_db_path, verify_distinct_stores, AppNeuroPaths,
    CashierMemoryStore, NeuroMemoryError, OwnerMemoryStore,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let mut dir = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        dir.push(format!("atago_13ba_{tag}_{pid}_{nanos}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn canonical_app_dir_opens_two_distinct_role_stores() {
    let tmp = TempDirGuard::new("canonical");
    let paths = AppNeuroPaths::from_canonical_app_dir(&tmp.0).expect("valid app dir");
    let key = [0x42u8; 32];
    let tenant = [0x11u8; 16];

    let cashier = CashierMemoryStore::open_in_app_dir(&paths, &key, tenant).expect("open cashier");
    let owner = OwnerMemoryStore::open_in_app_dir(&paths, &key, tenant).expect("open owner");
    verify_distinct_stores(&cashier, &owner).expect("distinct physical files");
}

#[test]
fn rejects_parent_traversal_and_empty_paths() {
    assert_eq!(
        validate_db_path(std::path::Path::new("")),
        Err(NeuroMemoryError::InvalidPath)
    );
    assert_eq!(
        validate_db_path(std::path::Path::new("/tmp/a/../b.db")),
        Err(NeuroMemoryError::InvalidPath)
    );
}

#[cfg(unix)]
#[test]
fn rejects_symlinks_including_preplanted_wal_and_shm_and_hardlinks() {
    use std::os::unix::fs::symlink;

    let tmp = TempDirGuard::new("unix_symlinks");
    let real_file = tmp.0.join("real.db");
    fs::write(&real_file, b"placeholder").expect("write real");

    // 1. Direct DB symlink (pointing to real file)
    let db_link = tmp.0.join("linked.db");
    symlink(&real_file, &db_link).expect("symlink db");
    assert_eq!(
        validate_db_path(&db_link),
        Err(NeuroMemoryError::InvalidPath)
    );

    // 2. Dangling symlink on pre-planted -wal and -shm sidecars
    let wal_victim = tmp.0.join("victim_wal.db");
    let wal_sidecar = tmp.0.join("victim_wal.db-wal");
    symlink(tmp.0.join("nonexistent_target"), &wal_sidecar).expect("symlink wal");
    assert_eq!(
        validate_db_path(&wal_victim),
        Err(NeuroMemoryError::InvalidPath)
    );

    let shm_victim = tmp.0.join("victim_shm.db");
    let shm_sidecar = tmp.0.join("victim_shm.db-shm");
    symlink(tmp.0.join("nonexistent_shm"), &shm_sidecar).expect("symlink shm");
    assert_eq!(
        validate_db_path(&shm_victim),
        Err(NeuroMemoryError::InvalidPath)
    );

    // 3. Symlink parent directory segment
    let real_sub = tmp.0.join("real_sub");
    fs::create_dir_all(&real_sub).expect("mkdir");
    let link_sub = tmp.0.join("link_sub");
    symlink(&real_sub, &link_sub).expect("symlink dir");
    assert_eq!(
        AppNeuroPaths::from_canonical_app_dir(&link_sub),
        Err(NeuroMemoryError::InvalidPath)
    );
    assert_eq!(
        validate_db_path(&link_sub.join("neuro_cashier.db")),
        Err(NeuroMemoryError::InvalidPath)
    );

    // 4. Hardlink collision between cashier and owner caught via (dev, ino)
    let hard_a = tmp.0.join("hard_cashier.db");
    let hard_b = tmp.0.join("hard_owner.db");
    fs::write(&hard_a, b"x").expect("write hard_a");
    fs::hard_link(&hard_a, &hard_b).expect("hard_link");
    assert_eq!(
        ensure_distinct_role_paths(&hard_a, &hard_b),
        Err(NeuroMemoryError::SamePathForbidden)
    );
}
