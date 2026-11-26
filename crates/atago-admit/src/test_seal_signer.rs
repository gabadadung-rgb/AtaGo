//! Test-only Ed25519 seal signer and fail-closed startup guard (Step 6G-4, ADR-0100 item 6,
//! ADR-0101).
//!
//! When compiled without `insecure-test-seal-key`, `open_configured_seal_signer` always
//! refuses to start because the production KMS/HSM signer (ADR-0098) is not yet available.

use std::fmt;
use std::io::ErrorKind;
use std::path::Path;

use crate::signer::SealSigner;

#[cfg(feature = "insecure-test-seal-key")]
use crate::error::WorkerError;
#[cfg(feature = "insecure-test-seal-key")]
use ed25519_dalek::{Signer, SigningKey};
#[cfg(feature = "insecure-test-seal-key")]
use zeroize::Zeroizing;

#[cfg(feature = "insecure-test-seal-key")]
const SEED_BYTE_LEN: usize = 32;
#[cfg(feature = "insecure-test-seal-key")]
const HEX_CHARS_PER_BYTE: usize = 2;
#[cfg(feature = "insecure-test-seal-key")]
const SEED_HEX_LEN: usize = SEED_BYTE_LEN * HEX_CHARS_PER_BYTE;
#[cfg(feature = "insecure-test-seal-key")]
const COMMENT_PREFIX: char = '#';
#[cfg(feature = "insecure-test-seal-key")]
const HEX_RADIX: u32 = 16;
#[cfg(feature = "insecure-test-seal-key")]
const NIBBLE_BITS: u32 = 4;

/// Errors when initializing the seal signer at worker startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealSignerError {
    /// Production KMS/HSM seal signer is not yet implemented (ADR-0098, ADR-0100 item 6).
    ProductionSignerUnavailable,
    /// `--test-seal-key-file` was passed to a binary built without `insecure-test-seal-key`.
    TestSealKeyFlagForbiddenWithoutFeature,
    /// `--test-seal-key-file` is required when `insecure-test-seal-key` is enabled.
    MissingTestSealKeyPath,
    /// `seal_key_id` is empty.
    EmptyKeyId,
    /// Reading the test seed file from disk failed.
    ReadFailed { io_kind: ErrorKind },
    /// The test seed file contains no seed line.
    EmptySeedFile,
    /// The test seed file contains more than one non-comment line.
    MultipleSeedLines,
    /// The seed line is not 64 hexadecimal characters (32 bytes).
    InvalidHexLength { actual_chars: usize },
    /// The seed line contains a non-hexadecimal character.
    InvalidHexCharacter,
    /// All 32 bytes of the test seed are zero.
    AllZeroSeed,
}

const MSG_PRODUCTION_UNAVAILABLE: &str =
    "Penanda tangan segel produksi (KMS/HSM, ADR-0098) belum tersedia. Proses belum dimulai.";
const MSG_FLAG_FORBIDDEN: &str = "Opsi --test-seal-key-file tidak diizinkan pada build produksi tanpa fitur uji. Proses belum dimulai.";
const MSG_MISSING_PATH: &str =
    "Opsi --test-seal-key-file wajib diisi saat fitur uji segel aktif. Proses belum dimulai.";
const MSG_EMPTY_KEY_ID: &str = "Pengaturan seal_key_id tidak boleh kosong. Proses belum dimulai.";
const MSG_EMPTY_SEED_FILE: &str = "Berkas benih segel uji kosong. Proses belum dimulai.";
const MSG_MULTIPLE_SEED_LINES: &str =
    "Berkas benih segel uji hanya boleh memuat satu baris benih. Proses belum dimulai.";
const MSG_INVALID_HEX_CHARACTER: &str =
    "Benih segel uji memuat karakter bukan heksadesimal. Proses belum dimulai.";
const MSG_ALL_ZERO_SEED: &str =
    "Benih segel uji bernilai nol seluruhnya dan ditolak. Proses belum dimulai.";

impl fmt::Display for SealSignerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProductionSignerUnavailable => f.write_str(MSG_PRODUCTION_UNAVAILABLE),
            Self::TestSealKeyFlagForbiddenWithoutFeature => f.write_str(MSG_FLAG_FORBIDDEN),
            Self::MissingTestSealKeyPath => f.write_str(MSG_MISSING_PATH),
            Self::EmptyKeyId => f.write_str(MSG_EMPTY_KEY_ID),
            Self::ReadFailed { io_kind } => write!(
                f,
                "Berkas benih segel uji gagal dibaca ({io_kind:?}). Proses belum dimulai."
            ),
            Self::EmptySeedFile => f.write_str(MSG_EMPTY_SEED_FILE),
            Self::MultipleSeedLines => f.write_str(MSG_MULTIPLE_SEED_LINES),
            Self::InvalidHexLength { actual_chars } => write!(
                f,
                "Benih segel uji harus 64 karakter heksadesimal (32 byte), ditemukan {actual_chars} karakter. Proses belum dimulai."
            ),
            Self::InvalidHexCharacter => f.write_str(MSG_INVALID_HEX_CHARACTER),
            Self::AllZeroSeed => f.write_str(MSG_ALL_ZERO_SEED),
        }
    }
}

impl std::error::Error for SealSignerError {}

/// Opens the configured seal signer. Fails closed in production builds until KMS/HSM
/// integration (ADR-0098) is added.
#[cfg(not(feature = "insecure-test-seal-key"))]
pub fn open_configured_seal_signer(
    _key_id: &str,
    test_seed_path: Option<&Path>,
) -> Result<Box<dyn SealSigner>, SealSignerError> {
    if test_seed_path.is_some() {
        return Err(SealSignerError::TestSealKeyFlagForbiddenWithoutFeature);
    }
    Err(SealSignerError::ProductionSignerUnavailable)
}

/// Opens the test-only file-backed seal signer when `insecure-test-seal-key` is enabled.
#[cfg(feature = "insecure-test-seal-key")]
pub fn open_configured_seal_signer(
    key_id: &str,
    test_seed_path: Option<&Path>,
) -> Result<Box<dyn SealSigner>, SealSignerError> {
    let path = test_seed_path.ok_or(SealSignerError::MissingTestSealKeyPath)?;
    let signer = load_test_seal_signer(key_id, path)?;
    Ok(Box::new(signer))
}

/// In-memory Ed25519 seal signer for test runs only (ADR-0101).
#[cfg(feature = "insecure-test-seal-key")]
pub struct TestFileSealSigner {
    key_id: String,
    signing_key: SigningKey,
}

#[cfg(feature = "insecure-test-seal-key")]
impl fmt::Debug for TestFileSealSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestFileSealSigner")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "insecure-test-seal-key")]
impl SealSigner for TestFileSealSigner {
    fn key_id(&self) -> &str {
        &self.key_id
    }

    fn sign_seal(&self, preimage: &[u8]) -> Result<[u8; 64], WorkerError> {
        Ok(self.signing_key.sign(preimage).to_bytes())
    }
}

/// Reads and validates a 32-byte test seal seed from `seed_path`.
#[cfg(feature = "insecure-test-seal-key")]
pub fn load_test_seal_signer(
    key_id: &str,
    seed_path: &Path,
) -> Result<TestFileSealSigner, SealSignerError> {
    if key_id.is_empty() {
        return Err(SealSignerError::EmptyKeyId);
    }
    let raw = std::fs::read_to_string(seed_path).map_err(|err| SealSignerError::ReadFailed {
        io_kind: err.kind(),
    })?;
    let wrapped = Zeroizing::new(raw);
    let seed = parse_test_seal_seed(&wrapped)?;
    let signing_key = SigningKey::from_bytes(&seed);
    Ok(TestFileSealSigner {
        key_id: key_id.to_owned(),
        signing_key,
    })
}

/// Parses a single 64-hex line into a zeroized 32-byte seed.
#[cfg(feature = "insecure-test-seal-key")]
pub fn parse_test_seal_seed(
    contents: &str,
) -> Result<Zeroizing<[u8; SEED_BYTE_LEN]>, SealSignerError> {
    let mut selected: Option<&str> = None;
    for raw in contents.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with(COMMENT_PREFIX) {
            continue;
        }
        if selected.is_some() {
            return Err(SealSignerError::MultipleSeedLines);
        }
        selected = Some(trimmed);
    }
    let hex_line = selected.ok_or(SealSignerError::EmptySeedFile)?;
    decode_seed_hex(hex_line)
}

#[cfg(feature = "insecure-test-seal-key")]
fn decode_seed_hex(hex_line: &str) -> Result<Zeroizing<[u8; SEED_BYTE_LEN]>, SealSignerError> {
    let actual_chars = hex_line.len();
    if actual_chars != SEED_HEX_LEN {
        return Err(SealSignerError::InvalidHexLength { actual_chars });
    }
    let mut seed = Zeroizing::new([0u8; SEED_BYTE_LEN]);
    let (pairs, rest) = hex_line.as_bytes().as_chunks::<HEX_CHARS_PER_BYTE>();
    if !rest.is_empty() {
        return Err(SealSignerError::InvalidHexLength { actual_chars });
    }
    for (slot, pair) in seed.iter_mut().zip(pairs) {
        *slot = parse_hex_pair(pair).ok_or(SealSignerError::InvalidHexCharacter)?;
    }
    if seed.iter().all(|&b| b == 0) {
        return Err(SealSignerError::AllZeroSeed);
    }
    Ok(seed)
}

#[cfg(feature = "insecure-test-seal-key")]
fn parse_hex_pair(pair: &[u8]) -> Option<u8> {
    let [high, low] = pair else {
        return None;
    };
    Some((parse_hex_digit(*high)? << NIBBLE_BITS) | parse_hex_digit(*low)?)
}

#[cfg(feature = "insecure-test-seal-key")]
fn parse_hex_digit(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(HEX_RADIX)
        .and_then(|digit| u8::try_from(digit).ok())
}
