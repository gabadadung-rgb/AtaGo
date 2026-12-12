//! K3-gamma Fase 1 (ADR-0165, SAD 6.1 butir 4): ring blackbox bebas rahasia, segel
//! XChaCha20-Poly1305, dan dua slot A/B. Tanpa kait runtime engine.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use atago_client_engine::blackbox::{
    decode_snapshot, BlackboxCode, BlackboxError, BlackboxRing, BLACKBOX_CAPACITY_BYTES,
    BLACKBOX_CAPACITY_RECORDS, BLACKBOX_RECORD_BYTES, BLACKBOX_SNAPSHOT_BYTES,
};
use atago_client_engine::blackbox_seal::{
    derive_blackbox_key, open_blackbox, seal_with_nonce, BlackboxContext, BlackboxKey, NonceSource,
    BLACKBOX_NONCE_BYTES, BLACKBOX_SEALED_BYTES,
};
use atago_client_engine::blackbox_slots::{read_latest_slot, slot_path, write_slot};
use atago_core::error::DomainError;
use atago_core::ports::EntropyPort;
use atago_vault_store::io::{StdIo, StoreIo};

const DEVICE: [u8; 16] = [1; 16];
const TENANT: [u8; 16] = [2; 16];

fn ctx() -> BlackboxContext {
    BlackboxContext {
        device_id: DEVICE,
        tenant_id: TENANT,
    }
}

fn test_key() -> BlackboxKey {
    derive_blackbox_key(&[7u8; 32], &ctx())
}

fn filled_ring(count: usize) -> BlackboxRing {
    let mut ring = BlackboxRing::new();
    for i in 0..count {
        ring.record(i as u64, BlackboxCode::CommandFailed, i as u32);
    }
    ring
}

fn seal_ring(seq: u64, nonce_byte: u8, ring: &BlackboxRing) -> Result<Vec<u8>, String> {
    seal_with_nonce(
        &test_key(),
        &ctx(),
        seq,
        &[nonce_byte; BLACKBOX_NONCE_BYTES],
        &ring.snapshot_chronological(),
    )
    .map_err(|e| e.to_string())
}

struct CounterEntropy(u8);
impl EntropyPort for CounterEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        self.0 = self.0.wrapping_add(1);
        out.fill(self.0);
        Ok(())
    }
}

struct ConstEntropy;
impl EntropyPort for ConstEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        out.fill(0x5A);
        Ok(())
    }
}

struct FailingEntropy;
impl EntropyPort for FailingEntropy {
    fn fill(&mut self, _out: &mut [u8]) -> Result<(), DomainError> {
        Err(DomainError::EntropyUnavailable)
    }
}

#[derive(Default)]
struct MemIo {
    files: BTreeMap<PathBuf, Vec<u8>>,
    tear_next_write: bool,
    fail_writes: bool,
}

fn bad_range() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "rentang tidak sah")
}

impl StoreIo for MemIo {
    fn read_exact_at(&mut self, path: &Path, buf: &mut [u8], offset: u64) -> io::Result<()> {
        let data = self
            .files
            .get(path)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "tidak ada"))?;
        let start = usize::try_from(offset).map_err(|_| bad_range())?;
        let end = start.checked_add(buf.len()).ok_or_else(bad_range)?;
        let src = data
            .get(start..end)
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "pendek"))?;
        buf.copy_from_slice(src);
        Ok(())
    }

    fn write_all_at(&mut self, path: &Path, buf: &[u8], offset: u64) -> io::Result<()> {
        if self.fail_writes {
            return Err(io::Error::other("disk penuh"));
        }
        let tear = std::mem::take(&mut self.tear_next_write);
        let written = if tear { buf.len() / 2 } else { buf.len() };
        let start = usize::try_from(offset).map_err(|_| bad_range())?;
        let end = start.checked_add(written).ok_or_else(bad_range)?;
        let data = self.files.entry(path.to_path_buf()).or_default();
        if data.len() < end {
            data.resize(end, 0);
        }
        let part = buf.get(..written).ok_or_else(bad_range)?;
        data.get_mut(start..end)
            .ok_or_else(bad_range)?
            .copy_from_slice(part);
        if tear {
            Err(io::Error::other("tulis terpotong"))
        } else {
            Ok(())
        }
    }

    fn sync_all(&mut self, _path: &Path) -> io::Result<()> {
        Ok(())
    }

    fn sync_parent_dir(&mut self, _path: &Path) -> io::Result<()> {
        Ok(())
    }

    fn exists(&mut self, path: &Path) -> bool {
        self.files.contains_key(path)
    }

    fn remove_file(&mut self, path: &Path) -> io::Result<()> {
        self.files.remove(path);
        Ok(())
    }

    fn len(&mut self, path: &Path) -> io::Result<u64> {
        let data = self
            .files
            .get(path)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "tidak ada"))?;
        u64::try_from(data.len()).map_err(|_| bad_range())
    }
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(tag: &str) -> Result<TempDirGuard, String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_nanos();
    let path = std::env::temp_dir().join(format!("atago-k3g-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&path).map_err(|e| e.to_string())?;
    Ok(TempDirGuard(path))
}

fn base_path() -> PathBuf {
    PathBuf::from("/vault/dek.bin")
}

#[test]
fn constants_are_consistent_with_sad_range() -> Result<(), String> {
    assert_eq!(BLACKBOX_RECORD_BYTES, 16);
    assert_eq!(BLACKBOX_CAPACITY_BYTES, 1_048_576);
    assert_eq!(
        BLACKBOX_CAPACITY_RECORDS * BLACKBOX_RECORD_BYTES,
        BLACKBOX_CAPACITY_BYTES
    );
    assert_eq!(BLACKBOX_SNAPSHOT_BYTES, 4 + BLACKBOX_CAPACITY_BYTES);
    assert_eq!(BLACKBOX_NONCE_BYTES, 24);
    assert_eq!(BLACKBOX_SEALED_BYTES, 37 + BLACKBOX_SNAPSHOT_BYTES + 16);
    Ok(())
}

#[test]
fn ring_keeps_newest_records_in_order_after_wrap() -> Result<(), String> {
    let total = BLACKBOX_CAPACITY_RECORDS + 10;
    let ring = filled_ring(total);
    assert_eq!(ring.len(), BLACKBOX_CAPACITY_RECORDS);
    let records = decode_snapshot(&ring.snapshot_chronological()).map_err(|e| e.to_string())?;
    assert_eq!(records.len(), BLACKBOX_CAPACITY_RECORDS);
    let first = records.first().ok_or("kosong")?;
    let last = records.last().ok_or("kosong")?;
    assert_eq!(first.arg, 10);
    assert_eq!(last.arg as usize, total - 1);
    assert!(records.windows(2).all(|w| w[0].arg + 1 == w[1].arg));
    Ok(())
}

#[test]
fn ring_snapshot_has_fixed_length_when_empty_and_when_full() -> Result<(), String> {
    let empty = BlackboxRing::new();
    assert!(empty.is_empty());
    let snap_empty = empty.snapshot_chronological();
    assert_eq!(snap_empty.len(), BLACKBOX_SNAPSHOT_BYTES);
    assert!(decode_snapshot(&snap_empty)
        .map_err(|e| e.to_string())?
        .is_empty());
    let full = filled_ring(BLACKBOX_CAPACITY_RECORDS + 1);
    assert_eq!(full.snapshot_chronological().len(), BLACKBOX_SNAPSHOT_BYTES);
    Ok(())
}

#[test]
fn record_layout_is_sixteen_bytes_big_endian() -> Result<(), String> {
    let mut ring = BlackboxRing::new();
    ring.record(
        0x0102_0304_0506_0708,
        BlackboxCode::CommandFailed,
        0x0A0B_0C0D,
    );
    let snap = ring.snapshot_chronological();
    assert_eq!(snap.get(0..4).ok_or("pendek")?, [0u8, 0, 0, 1]);
    let mut expected = Vec::new();
    expected.extend_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
    expected.extend_from_slice(&BlackboxCode::CommandFailed.as_u16().to_be_bytes());
    expected.extend_from_slice(&0x0A0B_0C0Du32.to_be_bytes());
    expected.extend_from_slice(&[0u8, 0]);
    assert_eq!(expected.len(), BLACKBOX_RECORD_BYTES);
    assert_eq!(
        snap.get(4..4 + BLACKBOX_RECORD_BYTES).ok_or("pendek")?,
        expected.as_slice()
    );
    Ok(())
}

#[test]
fn decode_rejects_wrong_length_and_impossible_count() -> Result<(), String> {
    assert!(decode_snapshot(&[0u8; 8]).is_err());
    let mut snap = BlackboxRing::new().snapshot_chronological();
    let bogus = u32::try_from(BLACKBOX_CAPACITY_RECORDS + 1).map_err(|e| e.to_string())?;
    snap.get_mut(0..4)
        .ok_or("pendek")?
        .copy_from_slice(&bogus.to_be_bytes());
    assert!(decode_snapshot(&snap).is_err());
    Ok(())
}

#[test]
fn seal_then_open_roundtrips_snapshot_and_sequence() -> Result<(), String> {
    let ring = filled_ring(500);
    let sealed = seal_ring(42, 1, &ring)?;
    assert_eq!(sealed.len(), BLACKBOX_SEALED_BYTES);
    let opened = open_blackbox(&test_key(), &ctx(), &sealed).map_err(|e| e.to_string())?;
    assert_eq!(opened.flush_seq, 42);
    assert_eq!(opened.snapshot, ring.snapshot_chronological());
    Ok(())
}

#[test]
fn seal_rejects_snapshot_of_wrong_length() -> Result<(), String> {
    let result = seal_with_nonce(
        &test_key(),
        &ctx(),
        1,
        &[1u8; BLACKBOX_NONCE_BYTES],
        &[0u8; 10],
    );
    assert!(matches!(result, Err(BlackboxError::InvalidLength)));
    Ok(())
}

#[test]
fn open_rejects_any_flipped_byte_and_bad_lengths() -> Result<(), String> {
    let sealed = seal_ring(7, 3, &filled_ring(50))?;
    let positions = [0usize, 4, 6, 20, 40, BLACKBOX_SEALED_BYTES - 1];
    for pos in positions {
        let mut bad = sealed.clone();
        *bad.get_mut(pos).ok_or("di luar rentang")? ^= 0x01;
        assert!(
            open_blackbox(&test_key(), &ctx(), &bad).is_err(),
            "byte {pos} diubah tetapi open lolos"
        );
    }
    let short = sealed.get(..sealed.len() - 1).ok_or("pendek")?;
    assert!(open_blackbox(&test_key(), &ctx(), short).is_err());
    let mut long = sealed.clone();
    long.push(0);
    assert!(open_blackbox(&test_key(), &ctx(), &long).is_err());
    Ok(())
}

#[test]
fn open_rejects_other_device_tenant_or_key() -> Result<(), String> {
    let sealed = seal_ring(1, 9, &filled_ring(5))?;
    let other_device = BlackboxContext {
        device_id: [9; 16],
        tenant_id: TENANT,
    };
    let other_tenant = BlackboxContext {
        device_id: DEVICE,
        tenant_id: [9; 16],
    };
    assert!(open_blackbox(&test_key(), &other_device, &sealed).is_err());
    assert!(open_blackbox(&test_key(), &other_tenant, &sealed).is_err());
    let other_key = derive_blackbox_key(&[8u8; 32], &ctx());
    assert!(open_blackbox(&other_key, &ctx(), &sealed).is_err());
    Ok(())
}

#[test]
fn nonce_source_draws_fresh_nonce_and_refuses_repeat() -> Result<(), String> {
    let mut source = NonceSource::default();
    let mut counter = CounterEntropy(0);
    let first = source.draw(&mut counter).map_err(|e| e.to_string())?;
    let second = source.draw(&mut counter).map_err(|e| e.to_string())?;
    assert_ne!(first, second);
    let mut repeating = NonceSource::default();
    repeating
        .draw(&mut ConstEntropy)
        .map_err(|e| e.to_string())?;
    assert!(matches!(
        repeating.draw(&mut ConstEntropy),
        Err(BlackboxError::NonceRepeated)
    ));
    Ok(())
}

#[test]
fn failing_entropy_yields_error_and_no_nonce() -> Result<(), String> {
    let mut source = NonceSource::default();
    assert!(matches!(
        source.draw(&mut FailingEntropy),
        Err(BlackboxError::Entropy)
    ));
    Ok(())
}

#[test]
fn sealed_bytes_do_not_contain_plaintext_records() -> Result<(), String> {
    let ring = filled_ring(100);
    let snap = ring.snapshot_chronological();
    let pattern = snap
        .get(4..4 + BLACKBOX_RECORD_BYTES)
        .ok_or("pendek")?
        .to_vec();
    let sealed = seal_ring(1, 5, &ring)?;
    assert!(!sealed
        .windows(BLACKBOX_RECORD_BYTES)
        .any(|w| w == pattern.as_slice()));
    Ok(())
}

#[test]
fn debug_output_is_redacted_for_key_and_ring() -> Result<(), String> {
    let key_text = format!("{:?}", test_key());
    assert!(key_text.contains("redacted"));
    assert!(!key_text.contains('['));
    let mut ring = BlackboxRing::new();
    ring.record(1, BlackboxCode::EngineOpened, 0xDEAD_BEEF);
    let ring_text = format!("{ring:?}");
    assert!(ring_text.contains("records"));
    assert!(!ring_text.contains("3735928559"));
    Ok(())
}

#[test]
fn slot_paths_are_two_fixed_siblings_of_base() -> Result<(), String> {
    let base = base_path();
    let a = slot_path(&base, 0);
    let b = slot_path(&base, 1);
    assert_ne!(a, b);
    assert_eq!(a.parent(), base.parent());
    assert_eq!(b.parent(), base.parent());
    assert!(a.to_string_lossy().ends_with(".blackbox-a"));
    assert!(b.to_string_lossy().ends_with(".blackbox-b"));
    Ok(())
}

#[test]
fn slots_alternate_and_highest_sequence_wins() -> Result<(), String> {
    let mut io = MemIo::default();
    let base = base_path();
    let ring = filled_ring(10);
    write_slot(&mut io, &base, 1, &seal_ring(1, 1, &ring)?).map_err(|e| e.to_string())?;
    assert!(io.files.contains_key(&slot_path(&base, 1)));
    assert!(!io.files.contains_key(&slot_path(&base, 0)));
    write_slot(&mut io, &base, 2, &seal_ring(2, 2, &ring)?).map_err(|e| e.to_string())?;
    let latest = read_latest_slot(&mut io, &base, &test_key(), &ctx())
        .map_err(|e| e.to_string())?
        .ok_or("tidak ada slot sah")?;
    assert_eq!(latest.flush_seq, 2);
    write_slot(&mut io, &base, 3, &seal_ring(3, 3, &ring)?).map_err(|e| e.to_string())?;
    let latest = read_latest_slot(&mut io, &base, &test_key(), &ctx())
        .map_err(|e| e.to_string())?
        .ok_or("tidak ada slot sah")?;
    assert_eq!(latest.flush_seq, 3);
    Ok(())
}

#[test]
fn torn_write_keeps_previous_slot_readable() -> Result<(), String> {
    let mut io = MemIo::default();
    let base = base_path();
    let ring = filled_ring(10);
    write_slot(&mut io, &base, 1, &seal_ring(1, 1, &ring)?).map_err(|e| e.to_string())?;
    write_slot(&mut io, &base, 2, &seal_ring(2, 2, &ring)?).map_err(|e| e.to_string())?;
    io.tear_next_write = true;
    let torn = write_slot(&mut io, &base, 3, &seal_ring(3, 3, &ring)?);
    assert!(torn.is_err());
    let latest = read_latest_slot(&mut io, &base, &test_key(), &ctx())
        .map_err(|e| e.to_string())?
        .ok_or("tidak ada slot sah")?;
    assert_eq!(latest.flush_seq, 2);
    Ok(())
}

#[test]
fn disk_write_error_is_returned_and_previous_slot_survives() -> Result<(), String> {
    let mut io = MemIo::default();
    let base = base_path();
    let ring = filled_ring(10);
    write_slot(&mut io, &base, 1, &seal_ring(1, 1, &ring)?).map_err(|e| e.to_string())?;
    io.fail_writes = true;
    let failed = write_slot(&mut io, &base, 2, &seal_ring(2, 2, &ring)?);
    assert!(matches!(failed, Err(BlackboxError::Io(_))));
    io.fail_writes = false;
    let latest = read_latest_slot(&mut io, &base, &test_key(), &ctx())
        .map_err(|e| e.to_string())?
        .ok_or("tidak ada slot sah")?;
    assert_eq!(latest.flush_seq, 1);
    Ok(())
}

#[test]
fn write_slot_rejects_wrong_length_without_touching_io() -> Result<(), String> {
    let mut io = MemIo::default();
    let result = write_slot(&mut io, &base_path(), 1, &[0u8; 64]);
    assert!(matches!(result, Err(BlackboxError::InvalidLength)));
    assert!(io.files.is_empty());
    Ok(())
}

#[test]
fn read_latest_ignores_garbage_and_wrong_length_files() -> Result<(), String> {
    let mut io = MemIo::default();
    let base = base_path();
    io.files
        .insert(slot_path(&base, 0), vec![0xAB; BLACKBOX_SEALED_BYTES]);
    io.files.insert(slot_path(&base, 1), vec![0xCD; 100]);
    let result =
        read_latest_slot(&mut io, &base, &test_key(), &ctx()).map_err(|e| e.to_string())?;
    assert!(result.is_none());
    let mut empty = MemIo::default();
    assert!(read_latest_slot(&mut empty, &base, &test_key(), &ctx())
        .map_err(|e| e.to_string())?
        .is_none());
    Ok(())
}

#[test]
fn real_files_roundtrip_with_std_io_and_private_mode() -> Result<(), String> {
    let dir = temp_dir("slots")?;
    let base = dir.0.join("dek.bin");
    let mut io = StdIo;
    let ring = filled_ring(20);
    write_slot(&mut io, &base, 1, &seal_ring(1, 4, &ring)?).map_err(|e| e.to_string())?;
    let path = slot_path(&base, 1);
    let meta = std::fs::metadata(&path).map_err(|e| e.to_string())?;
    assert_eq!(meta.len(), BLACKBOX_SEALED_BYTES as u64);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(meta.permissions().mode() & 0o077, 0);
    }
    let opened = read_latest_slot(&mut io, &base, &test_key(), &ctx())
        .map_err(|e| e.to_string())?
        .ok_or("tidak ada slot sah")?;
    assert_eq!(opened.snapshot, ring.snapshot_chronological());
    Ok(())
}
