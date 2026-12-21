//! Crockford Base32 recovery code encoder, formatter, normalizer, and decoder
//! (`docs/rfc/vault-recovery-v1.md` §4, D5).
//!
//! Payload: `recovery_secret[32] || blake3_derive_key("ATAGO_RECOVERY_CODE_CHK_V1", secret)[0..3]`
//! (35 bytes = 280 bits -> 56 Crockford Base32 characters, MSB-first, no padding).

use zeroize::Zeroizing;

use crate::vault_v2::vault_recovery::{RecoveryError, RECOVERY_SECRET_LEN};

pub const RECOVERY_CODE_CHK_CONTEXT: &str = "ATAGO_RECOVERY_CODE_CHK_V1";
pub const RECOVERY_CODE_CHK_LEN: usize = 3;
pub const RECOVERY_CODE_PAYLOAD_LEN: usize = 35;
pub const RECOVERY_CODE_LEN: usize = 56;
pub const RECOVERY_QR_PREFIX: &str = "ATAGO-RCV1:";

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

const _: () = assert!(RECOVERY_CODE_PAYLOAD_LEN == RECOVERY_SECRET_LEN + RECOVERY_CODE_CHK_LEN);
const _: () = assert!(RECOVERY_CODE_PAYLOAD_LEN * 8 == RECOVERY_CODE_LEN * 5);

/// Computes the 3-byte recovery code checksum via BLAKE3 `derive_key`.
pub fn compute_recovery_code_checksum(
    recovery_secret: &[u8; RECOVERY_SECRET_LEN],
) -> [u8; RECOVERY_CODE_CHK_LEN] {
    let full = Zeroizing::new(blake3::derive_key(
        RECOVERY_CODE_CHK_CONTEXT,
        recovery_secret,
    ));
    let mut chk = [0u8; RECOVERY_CODE_CHK_LEN];
    if let Some((head, _)) = full.split_first_chunk::<RECOVERY_CODE_CHK_LEN>() {
        chk.copy_from_slice(head);
    }
    chk
}

/// Encodes a 32-byte `recovery_secret` into a 56-character Crockford Base32 code.
pub fn encode_recovery_code(recovery_secret: &[u8; RECOVERY_SECRET_LEN]) -> Zeroizing<String> {
    let mut payload = Zeroizing::new([0u8; RECOVERY_CODE_PAYLOAD_LEN]);
    let (secret_p, chk_p) = payload.split_at_mut(RECOVERY_SECRET_LEN);
    secret_p.copy_from_slice(recovery_secret);
    chk_p.copy_from_slice(&compute_recovery_code_checksum(recovery_secret));

    let mut out = Zeroizing::new(String::with_capacity(RECOVERY_CODE_LEN));
    let mut acc: u16 = 0;
    let mut bits: u8 = 0;
    for &byte in payload.iter() {
        acc = (acc << 8) | u16::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = usize::from((acc >> bits) & 0x1F);
            if let Some(&ch) = CROCKFORD_ALPHABET.get(idx) {
                out.push(char::from(ch));
            }
        }
    }
    out
}

/// Groups a canonical 56-character recovery code into `14 × 4` characters joined with `'-'`.
pub fn format_recovery_code_grouped(code56: &str) -> Result<Zeroizing<String>, RecoveryError> {
    if code56.len() != RECOVERY_CODE_LEN || !code56.is_ascii() {
        return Err(RecoveryError::InvalidRecoveryCode);
    }
    let mut out = Zeroizing::new(String::with_capacity(RECOVERY_CODE_LEN + 13));
    for (idx, chunk) in code56.as_bytes().chunks(4).enumerate() {
        if idx > 0 {
            out.push('-');
        }
        let s = std::str::from_utf8(chunk).map_err(|_| RecoveryError::InvalidRecoveryCode)?;
        out.push_str(s);
    }
    Ok(out)
}

/// Encodes a 32-byte `recovery_secret` into QR format: `ATAGO-RCV1:<56-char>`.
pub fn format_recovery_code_qr(recovery_secret: &[u8; RECOVERY_SECRET_LEN]) -> Zeroizing<String> {
    let code56 = encode_recovery_code(recovery_secret);
    let mut out = Zeroizing::new(String::with_capacity(
        RECOVERY_QR_PREFIX.len() + RECOVERY_CODE_LEN,
    ));
    out.push_str(RECOVERY_QR_PREFIX);
    out.push_str(&code56);
    out
}

/// Normalizes, decodes, and verifies the 3-byte checksum in constant time.
/// Fails closed on any invalid length, non-ASCII byte, disallowed symbol (including `'U'`),
/// bad prefix, or checksum mismatch without distinguishing payload vs checksum error.
pub fn decode_recovery_code(
    input: &str,
) -> Result<Zeroizing<[u8; RECOVERY_SECRET_LEN]>, RecoveryError> {
    if !input.is_ascii() {
        return Err(RecoveryError::InvalidRecoveryCode);
    }
    let normalized = normalize_code(input)?;
    let payload = decode_crockford_56(&normalized)?;
    let (secret_bytes, chk_bytes) = payload
        .split_first_chunk::<RECOVERY_SECRET_LEN>()
        .ok_or(RecoveryError::InvalidRecoveryCode)?;
    let expected_chk: [u8; RECOVERY_CODE_CHK_LEN] = chk_bytes
        .try_into()
        .map_err(|_| RecoveryError::InvalidRecoveryCode)?;
    let actual_chk = compute_recovery_code_checksum(secret_bytes);
    if !ct_eq_3(&actual_chk, &expected_chk) {
        return Err(RecoveryError::InvalidRecoveryCode);
    }
    Ok(Zeroizing::new(*secret_bytes))
}

fn normalize_code(input: &str) -> Result<Zeroizing<[u8; RECOVERY_CODE_LEN]>, RecoveryError> {
    let upper = Zeroizing::new(input.trim_ascii().to_ascii_uppercase());
    let body = upper.strip_prefix(RECOVERY_QR_PREFIX).unwrap_or(&upper);

    let mut out = Zeroizing::new([0u8; RECOVERY_CODE_LEN]);
    let mut count = 0usize;
    for b in body.bytes() {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'-') {
            continue;
        }
        let mapped = match b {
            b'O' => b'0',
            b'I' | b'L' => b'1',
            other => other,
        };
        let slot = out
            .get_mut(count)
            .ok_or(RecoveryError::InvalidRecoveryCode)?;
        *slot = mapped;
        count += 1;
    }
    if count != RECOVERY_CODE_LEN {
        return Err(RecoveryError::InvalidRecoveryCode);
    }
    Ok(out)
}

fn decode_crockford_56(
    symbols: &[u8; RECOVERY_CODE_LEN],
) -> Result<Zeroizing<[u8; RECOVERY_CODE_PAYLOAD_LEN]>, RecoveryError> {
    let mut out = Zeroizing::new([0u8; RECOVERY_CODE_PAYLOAD_LEN]);
    let mut out_idx = 0usize;
    let mut acc: u16 = 0;
    let mut bits: u8 = 0;
    for &ch in symbols.iter() {
        let val = crockford_value(ch)?;
        acc = (acc << 5) | u16::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            let slot = out
                .get_mut(out_idx)
                .ok_or(RecoveryError::InvalidRecoveryCode)?;
            *slot = (acc >> bits) as u8;
            out_idx += 1;
        }
    }
    if out_idx != RECOVERY_CODE_PAYLOAD_LEN || bits != 0 {
        return Err(RecoveryError::InvalidRecoveryCode);
    }
    Ok(out)
}

fn crockford_value(ch: u8) -> Result<u8, RecoveryError> {
    match ch {
        b'0'..=b'9' => Ok(ch - b'0'),
        b'A'..=b'H' => Ok(ch - b'A' + 10),
        b'J' | b'K' => Ok(ch - b'J' + 18),
        b'M' | b'N' => Ok(ch - b'M' + 20),
        b'P'..=b'T' => Ok(ch - b'P' + 22),
        b'V'..=b'Z' => Ok(ch - b'V' + 27),
        _ => Err(RecoveryError::InvalidRecoveryCode),
    }
}

fn ct_eq_3(a: &[u8; 3], b: &[u8; 3]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
