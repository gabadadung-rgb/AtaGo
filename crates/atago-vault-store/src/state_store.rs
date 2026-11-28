//! `FilePinStateStore`: durable `PinAttemptStore` over `pin_state.bin` (ADR-0066 F1-F3).
//!
//! Contract:
//! - `load` returns `NotProvisioned` only when `pin_state.bin` and `vault_dek.blob` are both
//!   absent. A present blob with a missing counter file is `Unreadable` (F3). A counter file
//!   with the wrong length, or with both slots corrupt, is `Unreadable` (F2).
//! - `persist` fails closed (`Err(PinStoreUnavailable)`) rather than overwrite evidence of
//!   damage: a wrong length or two corrupt slots do not start over at `seq = 1`.
//! - `persist` alternates slots and syncs file contents before syncing parent directory entries,
//!   so a crash after a successful `persist` leaves the newest value durably on disk (F1).

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use atago_core::error::DomainError;
use atago_core::pin_attempt_store::{PinAttemptStore, StoredPinState};
use atago_core::vault_blob::{VaultBlob, VaultContext};

use crate::constants::VAULT_META_V2_LEN;
use crate::constants::{PIN_STATE_FILE_LEN, SLOT_STRIDE, VAULT_META_FILE_NAME, VAULT_META_LEN};
use crate::dek_file;
use crate::io::StoreIo;
use crate::slot::Slot;
use crate::vault_meta::VaultProtectionMeta;
use crate::wipe;

const _: () = assert!(PIN_STATE_FILE_LEN == SLOT_STRIDE * 2);

/// A/B slot selector. Offsets come from `SLOT_STRIDE`, not from a bare number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotIndex {
    A,
    B,
}

impl SlotIndex {
    fn offset(self) -> u64 {
        match self {
            Self::A => 0,
            Self::B => SLOT_STRIDE as u64,
        }
    }
}

struct StoreInner<I: StoreIo> {
    pin_state_path: PathBuf,
    dek_blob_path: PathBuf,
    meta_path: PathBuf,
    io: RefCell<I>,
}

/// Durable PIN attempt counter over two A/B slots of `pin_state.bin`.
pub struct FilePinStateStore<I: StoreIo> {
    inner: Rc<StoreInner<I>>,
}

impl<I: StoreIo> Clone for FilePinStateStore<I> {
    fn clone(&self) -> Self {
        Self {
            inner: Rc::clone(&self.inner),
        }
    }
}

impl<I: StoreIo> std::fmt::Debug for FilePinStateStore<I> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilePinStateStore")
            .field("pin_state_path", &self.inner.pin_state_path)
            .field("dek_blob_path", &self.inner.dek_blob_path)
            .finish_non_exhaustive()
    }
}

fn default_meta_path(pin_state_path: &Path) -> PathBuf {
    match pin_state_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(VAULT_META_FILE_NAME),
        _ => PathBuf::from(VAULT_META_FILE_NAME),
    }
}

impl<I: StoreIo> FilePinStateStore<I> {
    /// Wraps the paths and derives `vault_meta.bin` beside `pin_state_path`.
    pub fn open(pin_state_path: PathBuf, dek_blob_path: PathBuf, io: I) -> Self {
        let meta_path = default_meta_path(&pin_state_path);
        Self::open_with_meta_path(pin_state_path, dek_blob_path, meta_path, io)
    }

    /// Wraps explicit paths for counter, DEK blob, and pre-login protection metadata.
    pub fn open_with_meta_path(
        pin_state_path: PathBuf,
        dek_blob_path: PathBuf,
        meta_path: PathBuf,
        io: I,
    ) -> Self {
        Self {
            inner: Rc::new(StoreInner {
                pin_state_path,
                dek_blob_path,
                meta_path,
                io: RefCell::new(io),
            }),
        }
    }

    pub fn pin_state_path(&self) -> &Path {
        &self.inner.pin_state_path
    }

    pub fn dek_blob_path(&self) -> &Path {
        &self.inner.dek_blob_path
    }

    pub fn meta_path(&self) -> &Path {
        &self.inner.meta_path
    }

    pub fn has_vault_meta(&self) -> bool {
        let mut io = self.inner.io.borrow_mut();
        io.exists(&self.inner.meta_path)
    }

    pub fn read_vault_meta(
        &self,
        ctx: &VaultContext<'_>,
    ) -> Result<VaultProtectionMeta, DomainError> {
        let mut io = self.inner.io.borrow_mut();
        if !io.exists(&self.inner.meta_path) {
            return Err(DomainError::InvalidVaultMeta);
        }
        let len = io
            .len(&self.inner.meta_path)
            .map_err(|_| DomainError::InvalidVaultMeta)?;
        let meta_len = match usize::try_from(len) {
            Ok(n) if n == VAULT_META_LEN || n == VAULT_META_V2_LEN => n,
            _ => return Err(DomainError::InvalidVaultMeta),
        };
        let mut buf = vec![0u8; meta_len];
        io.read_exact_at(&self.inner.meta_path, &mut buf, 0)
            .map_err(|_| DomainError::InvalidVaultMeta)?;
        VaultProtectionMeta::decode(&buf, ctx)
    }

    pub fn write_vault_meta(
        &self,
        meta: &VaultProtectionMeta,
        ctx: &VaultContext<'_>,
    ) -> Result<(), DomainError> {
        let encoded = meta.encode(ctx)?;
        let mut io = self.inner.io.borrow_mut();
        io.write_all_at(&self.inner.meta_path, &encoded, 0)
            .map_err(|_| DomainError::VaultSealFailed)?;
        io.sync_all(&self.inner.meta_path)
            .map_err(|_| DomainError::VaultSealFailed)?;
        io.sync_parent_dir(&self.inner.meta_path)
            .map_err(|_| DomainError::VaultSealFailed)
    }

    pub fn has_dek_blob(&self) -> bool {
        let mut io = self.inner.io.borrow_mut();
        dek_file::dek_blob_present(&mut *io, &self.inner.dek_blob_path)
    }

    pub fn read_dek_blob(&self) -> Result<VaultBlob, DomainError> {
        let mut io = self.inner.io.borrow_mut();
        dek_file::read_blob(&mut *io, &self.inner.dek_blob_path)
    }

    pub fn write_dek_blob(&self, blob: &VaultBlob) -> Result<(), DomainError> {
        let mut io = self.inner.io.borrow_mut();
        dek_file::write_blob_durable(&mut *io, &self.inner.dek_blob_path, blob)
            .map_err(|_| DomainError::VaultSealFailed)
    }

    pub fn reconcile_blob_wipe(&self) -> Result<(), DomainError> {
        let mut io = self.inner.io.borrow_mut();
        wipe::reconcile_wipe(&mut *io, &self.inner.dek_blob_path)
    }

    fn read_slot_in(io: &mut I, path: &Path, index: SlotIndex) -> Option<Slot> {
        let mut buf = [0u8; SLOT_STRIDE];
        io.read_exact_at(path, &mut buf, index.offset()).ok()?;
        Slot::decode(&buf)
    }

    fn write_slot_in(io: &mut I, path: &Path, index: SlotIndex, slot: Slot) -> std::io::Result<()> {
        let bytes = slot.encode();
        io.write_all_at(path, &bytes, index.offset())?;
        io.sync_all(path)
    }

    fn newest(a: Option<Slot>, b: Option<Slot>) -> Option<Slot> {
        match (a, b) {
            (Some(x), Some(y)) => Some(if x.seq >= y.seq { x } else { y }),
            (Some(x), None) => Some(x),
            (None, Some(y)) => Some(y),
            (None, None) => None,
        }
    }

    /// Slot to overwrite: the one that is not the newest. When one slot is corrupt (None),
    /// that is the one to replace; a valid slot never gets clobbered first.
    fn stale(a: Option<Slot>, b: Option<Slot>) -> SlotIndex {
        match (a, b) {
            (Some(x), Some(y)) if x.seq >= y.seq => SlotIndex::B,
            (Some(_), Some(_)) => SlotIndex::A,
            (Some(_), None) => SlotIndex::B,
            (None, Some(_)) => SlotIndex::A,
            (None, None) => SlotIndex::A,
        }
    }

    fn create_file(io: &mut I, path: &Path, failures: u8) -> std::io::Result<()> {
        // File contents are synced before the parent directory entry is synced.
        let mut buffer = Vec::with_capacity(PIN_STATE_FILE_LEN);
        buffer.extend_from_slice(&Slot::initial(failures).encode());
        buffer.extend_from_slice(&[0u8; SLOT_STRIDE]);
        io.write_all_at(path, &buffer, 0)?;
        io.sync_all(path)?;
        io.sync_parent_dir(path)
    }
}

impl<I: StoreIo> PinAttemptStore for FilePinStateStore<I> {
    fn load(&self) -> Result<StoredPinState, DomainError> {
        let mut io = self.inner.io.borrow_mut();
        if !io.exists(&self.inner.pin_state_path) {
            return Ok(
                if dek_file::dek_blob_present(&mut *io, &self.inner.dek_blob_path) {
                    StoredPinState::Unreadable
                } else {
                    StoredPinState::NotProvisioned
                },
            );
        }
        let len = io
            .len(&self.inner.pin_state_path)
            .map_err(|_| DomainError::PinStoreUnavailable)?;
        if len != PIN_STATE_FILE_LEN as u64 {
            return Ok(StoredPinState::Unreadable);
        }
        let a = Self::read_slot_in(&mut io, &self.inner.pin_state_path, SlotIndex::A);
        let b = Self::read_slot_in(&mut io, &self.inner.pin_state_path, SlotIndex::B);
        Ok(match Self::newest(a, b) {
            Some(slot) => StoredPinState::Provisioned {
                failures: slot.failures,
            },
            None => StoredPinState::Unreadable,
        })
    }

    fn persist(&mut self, failures: u8) -> Result<(), DomainError> {
        let mut io = self.inner.io.borrow_mut();
        if !io.exists(&self.inner.pin_state_path) {
            return Self::create_file(&mut io, &self.inner.pin_state_path, failures)
                .map_err(|_| DomainError::PinStoreUnavailable);
        }
        let len = io
            .len(&self.inner.pin_state_path)
            .map_err(|_| DomainError::PinStoreUnavailable)?;
        if len != PIN_STATE_FILE_LEN as u64 {
            return Err(DomainError::PinStoreUnavailable);
        }
        let a = Self::read_slot_in(&mut io, &self.inner.pin_state_path, SlotIndex::A);
        let b = Self::read_slot_in(&mut io, &self.inner.pin_state_path, SlotIndex::B);
        let newest = Self::newest(a, b).ok_or(DomainError::PinStoreUnavailable)?;
        let target = Self::stale(a, b);
        let next = Slot::next_after(newest, failures);
        Self::write_slot_in(&mut io, &self.inner.pin_state_path, target, next)
            .map_err(|_| DomainError::PinStoreUnavailable)
    }
}
