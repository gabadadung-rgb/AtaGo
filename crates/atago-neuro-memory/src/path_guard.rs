//! Hardened canonical path and anti-symlink guards for role-separated SQLCipher stores (ADR-0173).
//!
//! Pure Safe Rust: rejects `..`, symlink segments, pre-planted `-wal`/`-shm`/`-journal`
//! sidecar symlinks, and verifies post-open `(dev, ino)` identity on Unix.

use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use crate::error::NeuroMemoryError;

/// Canonical SQLCipher filename for `Cashier` neuro memory.
pub const CASHIER_DB_FILENAME: &str = "neuro_cashier.db";

/// Canonical SQLCipher filename for `Owner` neuro memory.
pub const OWNER_DB_FILENAME: &str = "neuro_owner.db";

const SIDECAR_SUFFIXES: [&str; 3] = ["-wal", "-shm", "-journal"];

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileIdentity {
    dev: u64,
    ino: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OpenedFileIdentity {
    canonical_path: PathBuf,
    #[cfg(unix)]
    unix_id: FileIdentity,
}

impl OpenedFileIdentity {
    pub(crate) fn is_distinct_from(&self, other: &Self) -> bool {
        if self.canonical_path == other.canonical_path {
            return false;
        }
        #[cfg(unix)]
        {
            if self.unix_id == other.unix_id {
                return false;
            }
        }
        true
    }
}

/// Canonical app-scoped paths for physically isolated cashier and owner neuro SQLCipher files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppNeuroPaths {
    canonical_dir: PathBuf,
    cashier_db: PathBuf,
    owner_db: PathBuf,
}

impl AppNeuroPaths {
    /// Builds validated cashier and owner SQLCipher paths inside an existing canonical app dir.
    pub fn from_canonical_app_dir(app_dir: &Path) -> Result<Self, NeuroMemoryError> {
        reject_empty_or_parent_dir(app_dir)?;
        reject_symlink_segments(app_dir)?;
        let meta = fs::symlink_metadata(app_dir).map_err(|_| NeuroMemoryError::InvalidPath)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(NeuroMemoryError::InvalidPath);
        }
        let canonical_dir = fs::canonicalize(app_dir).map_err(|_| NeuroMemoryError::InvalidPath)?;
        reject_symlink_segments(&canonical_dir)?;
        let cashier_db = canonical_dir.join(CASHIER_DB_FILENAME);
        let owner_db = canonical_dir.join(OWNER_DB_FILENAME);
        ensure_distinct_role_paths(&cashier_db, &owner_db)?;
        Ok(Self {
            canonical_dir,
            cashier_db,
            owner_db,
        })
    }

    pub fn canonical_dir(&self) -> &Path {
        &self.canonical_dir
    }

    pub fn cashier_db(&self) -> &Path {
        &self.cashier_db
    }

    pub fn owner_db(&self) -> &Path {
        &self.owner_db
    }
}

pub(crate) fn sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(db_path.as_os_str());
    os.push(suffix);
    PathBuf::from(os)
}

fn reject_empty_or_parent_dir(path: &Path) -> Result<(), NeuroMemoryError> {
    if path.as_os_str().is_empty() {
        return Err(NeuroMemoryError::InvalidPath);
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(NeuroMemoryError::InvalidPath);
        }
    }
    Ok(())
}

fn reject_symlink_segments(path: &Path) -> Result<(), NeuroMemoryError> {
    let mut accum = PathBuf::new();
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(NeuroMemoryError::InvalidPath);
        }
        accum.push(comp.as_os_str());
        if !matches!(comp, Component::Normal(_)) {
            continue;
        }
        match fs::symlink_metadata(&accum) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(NeuroMemoryError::InvalidPath);
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => break,
            Err(_) => return Err(NeuroMemoryError::InvalidPath),
        }
    }
    Ok(())
}

fn reject_non_regular_if_present(path: &Path) -> Result<(), NeuroMemoryError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(NeuroMemoryError::InvalidPath);
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(_) => Err(NeuroMemoryError::InvalidPath),
    }
}

fn reject_sidecar_symlinks(db_path: &Path) -> Result<(), NeuroMemoryError> {
    for suffix in SIDECAR_SUFFIXES {
        let sidecar = sidecar_path(db_path, suffix);
        reject_non_regular_if_present(&sidecar)?;
    }
    Ok(())
}

/// Validates a SQLCipher database path against traversal, symlinks, and pre-planted sidecars.
pub fn validate_db_path(path: &Path) -> Result<(), NeuroMemoryError> {
    reject_empty_or_parent_dir(path)?;
    if path.file_name().is_none() {
        return Err(NeuroMemoryError::InvalidPath);
    }
    reject_symlink_segments(path)?;
    reject_non_regular_if_present(path)?;
    reject_sidecar_symlinks(path)?;
    Ok(())
}

fn resolved_parent_and_name(path: &Path) -> Option<(PathBuf, OsString)> {
    let name = path.file_name()?.to_os_string();
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let canonical_parent = fs::canonicalize(parent).ok()?;
    Some((canonical_parent, name))
}

#[cfg(unix)]
fn read_file_identity_if_present(path: &Path) -> Result<Option<FileIdentity>, NeuroMemoryError> {
    use std::os::unix::fs::MetadataExt;
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(NeuroMemoryError::InvalidPath);
            }
            Ok(Some(FileIdentity {
                dev: meta.dev(),
                ino: meta.ino(),
            }))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(NeuroMemoryError::InvalidPath),
    }
}

#[cfg(unix)]
fn check_unix_identity_collision(
    cashier_path: &Path,
    owner_path: &Path,
) -> Result<(), NeuroMemoryError> {
    let c_id = read_file_identity_if_present(cashier_path)?;
    let o_id = read_file_identity_if_present(owner_path)?;
    if c_id.is_some() && c_id == o_id {
        return Err(NeuroMemoryError::SamePathForbidden);
    }
    for suffix in SIDECAR_SUFFIXES {
        let c_side = read_file_identity_if_present(&sidecar_path(cashier_path, suffix))?;
        let o_side = read_file_identity_if_present(&sidecar_path(owner_path, suffix))?;
        if c_side.is_some() && c_side == o_side {
            return Err(NeuroMemoryError::SamePathForbidden);
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_unix_identity_collision(
    _cashier_path: &Path,
    _owner_path: &Path,
) -> Result<(), NeuroMemoryError> {
    Ok(())
}

/// Ensures cashier and owner SQLCipher files never resolve to the same physical file or sidecar.
pub fn ensure_distinct_role_paths(
    cashier_path: &Path,
    owner_path: &Path,
) -> Result<(), NeuroMemoryError> {
    validate_db_path(cashier_path)?;
    validate_db_path(owner_path)?;
    if cashier_path == owner_path {
        return Err(NeuroMemoryError::SamePathForbidden);
    }
    if let (Some(c_pair), Some(o_pair)) = (
        resolved_parent_and_name(cashier_path),
        resolved_parent_and_name(owner_path),
    ) {
        if c_pair == o_pair {
            return Err(NeuroMemoryError::SamePathForbidden);
        }
    }
    check_unix_identity_collision(cashier_path, owner_path)?;
    Ok(())
}

#[cfg(unix)]
pub(crate) fn enforce_private_file_mode(path: &Path) -> Result<(), NeuroMemoryError> {
    use std::os::unix::fs::PermissionsExt;
    let perms = fs::Permissions::from_mode(0o600);
    fs::set_permissions(path, perms).map_err(|_| NeuroMemoryError::DatabaseOpenFailed)
}

#[cfg(not(unix))]
pub(crate) fn enforce_private_file_mode(_path: &Path) -> Result<(), NeuroMemoryError> {
    Ok(())
}

fn enforce_private_sidecar_modes(db_path: &Path) -> Result<(), NeuroMemoryError> {
    for suffix in SIDECAR_SUFFIXES {
        let sidecar = sidecar_path(db_path, suffix);
        match fs::symlink_metadata(&sidecar) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(NeuroMemoryError::InvalidPath);
                }
                enforce_private_file_mode(&sidecar)?;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(NeuroMemoryError::InvalidPath),
        }
    }
    Ok(())
}

pub(crate) fn verify_post_open_identity(
    path: &Path,
) -> Result<OpenedFileIdentity, NeuroMemoryError> {
    reject_symlink_segments(path)?;
    let meta = fs::symlink_metadata(path).map_err(|_| NeuroMemoryError::DatabaseOpenFailed)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(NeuroMemoryError::InvalidPath);
    }
    enforce_private_file_mode(path)?;
    enforce_private_sidecar_modes(path)?;
    let canonical_path = fs::canonicalize(path).map_err(|_| NeuroMemoryError::InvalidPath)?;
    reject_symlink_segments(&canonical_path)?;
    #[cfg(unix)]
    let unix_id = {
        use std::os::unix::fs::MetadataExt;
        FileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        }
    };
    Ok(OpenedFileIdentity {
        canonical_path,
        #[cfg(unix)]
        unix_id,
    })
}

fn remove_regular_file_fail_soft(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.file_type().is_symlink() && meta.file_type().is_file() {
            let _ = fs::remove_file(path);
        }
    }
}

/// Physically removes cashier/owner SQLCipher files and `-wal`/`-shm`/`-journal` sidecars
/// on `PinWipe` without ever following symlinks (fail-soft when absent).
pub fn purge_neuro_store_files_safely(app_dir: &Path) {
    if reject_empty_or_parent_dir(app_dir).is_err() || reject_symlink_segments(app_dir).is_err() {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(app_dir) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return;
    }
    for db_name in [CASHIER_DB_FILENAME, OWNER_DB_FILENAME] {
        let db_path = app_dir.join(db_name);
        remove_regular_file_fail_soft(&db_path);
        for suffix in SIDECAR_SUFFIXES {
            remove_regular_file_fail_soft(&sidecar_path(&db_path, suffix));
        }
    }
}
