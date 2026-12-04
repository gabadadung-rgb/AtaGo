//! Same-origin local Web UI static asset server with Ed25519 manifest signature verification (`SAD §6.2`, `ADR-0139`).

use std::fs;
use std::path::{Component, Path};

use ed25519_dalek::{Signature, VerifyingKey};
use openssl::memcmp;
use openssl::sha::sha256;

use crate::config::AgentError;

/// Strict Content-Security-Policy header attached to every served local Web UI asset.
pub const STRICT_WEB_UI_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' wss://127.0.0.1:* wss://localhost:*; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";

const MANIFEST_FILE_NAME: &str = "manifest.txt";
const MANIFEST_SIG_FILE_NAME: &str = "manifest.sig";
const MAX_STATIC_ASSET_BYTES: usize = 4 * 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 64 * 1024;
const ED25519_SIG_BYTES: usize = 64;
const SHA256_HEX_LEN: usize = 64;

/// Verified static Web UI asset ready to be served over loopback TLS 1.3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedStaticAsset {
    pub content_type: &'static str,
    pub bytes: Vec<u8>,
    pub csp_header: &'static str,
}

/// Loads a requested Web UI asset after verifying:
/// 1. Relative path stays strictly inside `static_ui_dir` (no `..`, NUL bytes, or symlink escape).
/// 2. `manifest.txt` passes strict Ed25519 signature verification (`verify_strict`) against `manifest.sig`.
/// 3. Asset SHA-256 matches the signed manifest entry in constant time.
pub fn load_verified_static_asset(
    static_ui_dir: &Path,
    request_path: &str,
    release_pubkey_ed25519: &[u8; 32],
) -> Result<VerifiedStaticAsset, AgentError> {
    let rel_path = normalize_relative_ui_path(request_path)?;
    if rel_path == MANIFEST_FILE_NAME || rel_path == MANIFEST_SIG_FILE_NAME {
        return Err(AgentError::StaticUiIntegrityFailed);
    }

    let manifest_bytes =
        read_bounded_file(&static_ui_dir.join(MANIFEST_FILE_NAME), MAX_MANIFEST_BYTES)?;
    let sig_raw = read_bounded_file(&static_ui_dir.join(MANIFEST_SIG_FILE_NAME), 256)?;
    verify_manifest_ed25519(&manifest_bytes, &sig_raw, release_pubkey_ed25519)?;

    let expected_sha_hex = lookup_manifest_sha256_hex(&manifest_bytes, &rel_path)?;

    let canonical_root =
        fs::canonicalize(static_ui_dir).map_err(|_| AgentError::StaticUiIntegrityFailed)?;
    let candidate_path = canonical_root.join(&rel_path);
    let canonical_asset =
        fs::canonicalize(&candidate_path).map_err(|_| AgentError::StaticUiIntegrityFailed)?;
    if !canonical_asset.starts_with(&canonical_root) || !canonical_asset.is_file() {
        return Err(AgentError::StaticUiIntegrityFailed);
    }

    let asset_bytes = read_bounded_file(&canonical_asset, MAX_STATIC_ASSET_BYTES)?;
    let actual_sha = sha256(&asset_bytes);
    let actual_sha_hex = encode_hex_lower(&actual_sha);

    if expected_sha_hex.len() != actual_sha_hex.len()
        || !memcmp::eq(expected_sha_hex.as_bytes(), actual_sha_hex.as_bytes())
    {
        return Err(AgentError::StaticUiIntegrityFailed);
    }

    Ok(VerifiedStaticAsset {
        content_type: content_type_for_path(&rel_path),
        bytes: asset_bytes,
        csp_header: STRICT_WEB_UI_CSP,
    })
}

fn normalize_relative_ui_path(request_path: &str) -> Result<String, AgentError> {
    if request_path.contains('\0') || request_path.contains('\\') {
        return Err(AgentError::StaticUiIntegrityFailed);
    }
    let without_query = request_path
        .split(['?', '#'])
        .next()
        .unwrap_or(request_path)
        .trim();
    let trimmed = without_query.trim_start_matches('/');
    let effective = if trimmed.is_empty() {
        "index.html"
    } else {
        trimmed
    };

    let mut clean_parts = Vec::new();
    for comp in Path::new(effective).components() {
        match comp {
            Component::Normal(os_str) => {
                let s = os_str.to_str().ok_or(AgentError::StaticUiIntegrityFailed)?;
                if s.is_empty() || s.starts_with('.') {
                    return Err(AgentError::StaticUiIntegrityFailed);
                }
                clean_parts.push(s);
            }
            _ => return Err(AgentError::StaticUiIntegrityFailed),
        }
    }
    if clean_parts.is_empty() {
        return Err(AgentError::StaticUiIntegrityFailed);
    }
    Ok(clean_parts.join("/"))
}

fn verify_manifest_ed25519(
    manifest_bytes: &[u8],
    sig_raw: &[u8],
    pubkey_bytes: &[u8; 32],
) -> Result<(), AgentError> {
    let verifying_key =
        VerifyingKey::from_bytes(pubkey_bytes).map_err(|_| AgentError::StaticUiIntegrityFailed)?;
    let sig_bytes = parse_ed25519_signature_bytes(sig_raw)?;
    let signature = Signature::from_bytes(&sig_bytes);
    verifying_key
        .verify_strict(manifest_bytes, &signature)
        .map_err(|_| AgentError::StaticUiIntegrityFailed)
}

fn parse_ed25519_signature_bytes(raw: &[u8]) -> Result<[u8; ED25519_SIG_BYTES], AgentError> {
    if raw.len() == ED25519_SIG_BYTES {
        let fixed: [u8; ED25519_SIG_BYTES] = raw
            .try_into()
            .map_err(|_| AgentError::StaticUiIntegrityFailed)?;
        return Ok(fixed);
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| AgentError::StaticUiIntegrityFailed)?
        .trim();
    if text.len() != ED25519_SIG_BYTES * 2 {
        return Err(AgentError::StaticUiIntegrityFailed);
    }
    let mut out = [0u8; ED25519_SIG_BYTES];
    let hex_bytes = text.as_bytes();
    for (idx, dst) in out.iter_mut().enumerate() {
        let hi_b = hex_bytes
            .get(idx * 2)
            .copied()
            .ok_or(AgentError::StaticUiIntegrityFailed)?;
        let lo_b = hex_bytes
            .get(idx * 2 + 1)
            .copied()
            .ok_or(AgentError::StaticUiIntegrityFailed)?;
        let hi = decode_hex_nibble(hi_b).ok_or(AgentError::StaticUiIntegrityFailed)?;
        let lo = decode_hex_nibble(lo_b).ok_or(AgentError::StaticUiIntegrityFailed)?;
        *dst = (hi << 4) | lo;
    }
    Ok(out)
}

const fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn lookup_manifest_sha256_hex<'a>(
    manifest_bytes: &'a [u8],
    rel_path: &str,
) -> Result<&'a str, AgentError> {
    let manifest_str =
        std::str::from_utf8(manifest_bytes).map_err(|_| AgentError::StaticUiIntegrityFailed)?;
    for line in manifest_str.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((hash_hex, file_path)) = trimmed.split_once("  ") else {
            return Err(AgentError::StaticUiIntegrityFailed);
        };
        if hash_hex.len() != SHA256_HEX_LEN || !hash_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(AgentError::StaticUiIntegrityFailed);
        }
        if file_path == rel_path {
            return Ok(hash_hex);
        }
    }
    Err(AgentError::StaticUiIntegrityFailed)
}

fn read_bounded_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, AgentError> {
    let meta = fs::metadata(path).map_err(|_| AgentError::StaticUiIntegrityFailed)?;
    let len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
    if !meta.is_file() || len > max_bytes {
        return Err(AgentError::StaticUiIntegrityFailed);
    }
    fs::read(path).map_err(|_| AgentError::StaticUiIntegrityFailed)
}

fn content_type_for_path(rel_path: &str) -> &'static str {
    if rel_path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if rel_path.ends_with(".js") {
        "application/javascript; charset=utf-8"
    } else if rel_path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if rel_path.ends_with(".svg") {
        "image/svg+xml"
    } else if rel_path.ends_with(".png") {
        "image/png"
    } else if rel_path.ends_with(".json") {
        "application/json; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: [u8; 16] = *b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        if let Some(hi) = HEX.get(usize::from(b >> 4)) {
            out.push(char::from(*hi));
        }
        if let Some(lo) = HEX.get(usize::from(b & 0x0f)) {
            out.push(char::from(*lo));
        }
    }
    out
}
