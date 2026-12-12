//! K3-gamma blackbox ring (ADR-0165, SAD 6.1 item 4): a fixed-size circular binary buffer of
//! secret-free runtime traces. No I/O, no clock, no secrets: a record is only a monotonic
//! timestamp, a closed event code and one small counter. Recording never allocates and never
//! takes a lock, so the cashier path is not slowed down.

use std::fmt;

use zeroize::Zeroize;

/// Bytes per record: `ts u64 | code u16 | arg u32 | 2 reserved zero bytes`, all big-endian.
pub const BLACKBOX_RECORD_BYTES: usize = 16;
/// Ring capacity in bytes (1 MiB, inside the 1-2 MB range of SAD 6.1 item 4).
pub const BLACKBOX_CAPACITY_BYTES: usize = 1_048_576;
/// Ring capacity in records.
pub const BLACKBOX_CAPACITY_RECORDS: usize = BLACKBOX_CAPACITY_BYTES / BLACKBOX_RECORD_BYTES;
/// Bytes of the leading record counter in a snapshot.
pub const BLACKBOX_COUNT_BYTES: usize = 4;
/// Fixed snapshot length: counter plus a full-capacity, zero-padded record area.
pub const BLACKBOX_SNAPSHOT_BYTES: usize = BLACKBOX_COUNT_BYTES + BLACKBOX_CAPACITY_BYTES;

const OFFSET_TS: usize = 0;
const OFFSET_CODE: usize = 8;
const OFFSET_ARG: usize = 10;

/// Closed list of internal event codes. Never carries identifiers or text.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlackboxCode {
    EngineOpened = 1,
    VaultUnlocked = 2,
    SessionLocked = 3,
    CommandFailed = 4,
    SyncCompleted = 5,
    SyncFailed = 6,
    QuarantineObserved = 7,
    FlushFailed = 8,
    MaintenanceFailed = 9,
    CriticalError = 10,
}

impl BlackboxCode {
    pub fn as_u16(self) -> u16 {
        self as u16
    }
}

/// One decoded record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlackboxRecord {
    pub at_micros: u64,
    pub code: u16,
    pub arg: u32,
}

/// Errors of the blackbox. Deliberately not `DomainError` / `ClientEngineError` (ADR-0165).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlackboxError {
    Entropy,
    NonceRepeated,
    InvalidLength,
    Seal,
    Open,
    Io(std::io::ErrorKind),
    InvalidSnapshot,
}

impl fmt::Display for BlackboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Entropy => write!(
                f,
                "Sumber acak perangkat belum tersedia; kotak hitam tidak ditulis."
            ),
            Self::NonceRepeated => write!(
                f,
                "Nilai acak penyegel kotak hitam berulang; penulisan dibatalkan."
            ),
            Self::InvalidLength => write!(f, "Ukuran data kotak hitam tidak sesuai."),
            Self::Seal => write!(f, "Kotak hitam belum berhasil disegel."),
            Self::Open => write!(f, "Berkas kotak hitam tidak dapat dibuka."),
            Self::Io(kind) => write!(f, "Berkas kotak hitam belum dapat diakses ({kind})."),
            Self::InvalidSnapshot => write!(f, "Isi rekaman kotak hitam tidak sah."),
        }
    }
}

impl std::error::Error for BlackboxError {}

/// Fixed-size circular buffer. The oldest record is overwritten once the ring is full.
pub struct BlackboxRing {
    buf: Box<[u8]>,
    head: usize,
    len: usize,
}

impl Default for BlackboxRing {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for BlackboxRing {
    /// Prints only the record count, never buffer bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BlackboxRing {{ records: {} }}", self.len)
    }
}

impl Drop for BlackboxRing {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

fn put(out: &mut [u8], offset: usize, bytes: &[u8]) {
    if let Some(dst) = out.get_mut(offset..offset + bytes.len()) {
        dst.copy_from_slice(bytes);
    }
}

fn encode_record(at_micros: u64, code: BlackboxCode, arg: u32) -> [u8; BLACKBOX_RECORD_BYTES] {
    let mut out = [0u8; BLACKBOX_RECORD_BYTES];
    put(&mut out, OFFSET_TS, &at_micros.to_be_bytes());
    put(&mut out, OFFSET_CODE, &code.as_u16().to_be_bytes());
    put(&mut out, OFFSET_ARG, &arg.to_be_bytes());
    out
}

/// Reads `N` bytes at `start`, or `None` when out of range.
pub(crate) fn be_array<const N: usize>(bytes: &[u8], start: usize) -> Option<[u8; N]> {
    let end = start.checked_add(N)?;
    bytes
        .get(start..end)
        .and_then(|s| <[u8; N]>::try_from(s).ok())
}

impl BlackboxRing {
    pub fn new() -> Self {
        Self {
            buf: vec![0u8; BLACKBOX_CAPACITY_BYTES].into_boxed_slice(),
            head: 0,
            len: 0,
        }
    }

    /// Appends one record in place (16 bytes, no allocation, no lock).
    pub fn record(&mut self, at_micros: u64, code: BlackboxCode, arg: u32) {
        let rec = encode_record(at_micros, code, arg);
        put(&mut self.buf, self.head * BLACKBOX_RECORD_BYTES, &rec);
        let next = self.head + 1;
        self.head = if next >= BLACKBOX_CAPACITY_RECORDS {
            0
        } else {
            next
        };
        self.len = (self.len + 1).min(BLACKBOX_CAPACITY_RECORDS);
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Fixed-length snapshot, oldest record first, zero padded (empty and full ring alike).
    pub fn snapshot_chronological(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(BLACKBOX_SNAPSHOT_BYTES);
        out.extend_from_slice(&u32::try_from(self.len).unwrap_or(u32::MAX).to_be_bytes());
        let used = self.len * BLACKBOX_RECORD_BYTES;
        let start_records =
            (self.head + BLACKBOX_CAPACITY_RECORDS - self.len) % BLACKBOX_CAPACITY_RECORDS;
        let start = start_records * BLACKBOX_RECORD_BYTES;
        let first_end = (start + used).min(BLACKBOX_CAPACITY_BYTES);
        if let Some(part) = self.buf.get(start..first_end) {
            out.extend_from_slice(part);
        }
        if let Some(part) = self.buf.get(..used - (first_end - start)) {
            out.extend_from_slice(part);
        }
        out.resize(BLACKBOX_SNAPSHOT_BYTES, 0);
        out
    }
}

fn decode_record(chunk: &[u8]) -> Result<BlackboxRecord, BlackboxError> {
    let bad = BlackboxError::InvalidSnapshot;
    Ok(BlackboxRecord {
        at_micros: u64::from_be_bytes(be_array(chunk, OFFSET_TS).ok_or(bad.clone())?),
        code: u16::from_be_bytes(be_array(chunk, OFFSET_CODE).ok_or(bad.clone())?),
        arg: u32::from_be_bytes(be_array(chunk, OFFSET_ARG).ok_or(bad)?),
    })
}

/// Decodes a snapshot into records (oldest first). Rejects wrong length or impossible count.
pub fn decode_snapshot(snapshot: &[u8]) -> Result<Vec<BlackboxRecord>, BlackboxError> {
    if snapshot.len() != BLACKBOX_SNAPSHOT_BYTES {
        return Err(BlackboxError::InvalidSnapshot);
    }
    let count_raw =
        u32::from_be_bytes(be_array(snapshot, 0).ok_or(BlackboxError::InvalidSnapshot)?);
    let count = usize::try_from(count_raw).map_err(|_| BlackboxError::InvalidSnapshot)?;
    if count > BLACKBOX_CAPACITY_RECORDS {
        return Err(BlackboxError::InvalidSnapshot);
    }
    let end = BLACKBOX_COUNT_BYTES + count * BLACKBOX_RECORD_BYTES;
    let body = snapshot
        .get(BLACKBOX_COUNT_BYTES..end)
        .ok_or(BlackboxError::InvalidSnapshot)?;
    body.chunks_exact(BLACKBOX_RECORD_BYTES)
        .map(decode_record)
        .collect()
}
