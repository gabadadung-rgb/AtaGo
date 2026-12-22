//! V2 enrollment state machine, crash-safe atomic staging, software-fallback policy,
//! and offline capability-certificate verification (`ADR-0182`, RFC §7.2–§7.5).
//!
//! Never trusts JSON fields for certificate validity windows. Strictly zero secrets in logs.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use atago_core::argon2id::KdfParams;
use atago_core::capability_check::{cert_window_from_cbor, validate_capability_cert_for_issuance};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN, MLDSA_BLOB_LEN, UUID_LEN};
use atago_core::mldsa_blob::MldsaSeedBlob;
use atago_core::vault_policy::{ProtectionLevel, VaultTierPolicy};

use crate::config::AgentError;

pub const VAULT_META_FILE: &str = "vault_meta.bin";
pub const VAULT_KEYRING_V2_FILE: &str = "vault_keyring_v2.bin";
pub const PIN_STATE_V2_FILE: &str = "pin_state.bin";
pub const VAULT_DB_FILE: &str = "vault.db";
pub const MLDSA_SEED_BLOB_FILE: &str = "mldsa_seed.blob";
pub const CASHIER_PROFILE_FILE: &str = "cashier_profile.json";
pub const DEVICE_CERT_CBOR_FILE: &str = "device_cert.cbor";
pub const DEVICE_CERT_SIG_FILE: &str = "device_cert.sig";
pub const ENROLLMENT_METADATA_FILE: &str = "agent_enrollment.json";
pub const ENROLLMENT_COMMIT_MARKER_FILE: &str = "enrollment_commit.marker";
pub const STAGING_DIR_NAME: &str = "staging";

pub const MAX_DISPLAY_NAME_CHARS: usize = 32;
pub const MAX_DISPLAY_NAME_BYTES: usize = 128;
pub const MIN_SOFTWARE_TOTAL_RAM_MIB: u64 = 1_536;
pub const MIN_SOFTWARE_AVAIL_RAM_MIB: u64 = 256;
pub const SOFTWARE_PROTECTION_LABEL: &str = "perlindungan kasual";

/// Non-secret metadata persisted in `agent_enrollment.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolledAgentMetadata {
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub store_name: String,
    pub default_actor_id: [u8; UUID_LEN],
    pub supervisor_actor_ids: Vec<[u8; UUID_LEN]>,
    pub tier_policy: VaultTierPolicy,
    pub owner_pub_hex: String,
    pub display_name: String,
    pub role_label: String,
}

/// Startup state machine derived strictly from `enrollment_commit.marker` and required artifacts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentEnrollmentState {
    Unenrolled,
    Enrolled(EnrolledAgentMetadata),
    CorruptOrIncomplete,
}

/// Raw staging artifacts written atomically during enrollment commit (RFC §7.4).
pub struct EnrollmentStagingBundle {
    pub vault_meta_bytes: Vec<u8>,
    pub vault_keyring_v2_bytes: Vec<u8>,
    pub pin_state_v2_bytes: Vec<u8>,
    pub mldsa_seed_blob: MldsaSeedBlob,
    pub device_cert_cbor: Vec<u8>,
    pub device_cert_sig: [u8; ED25519_SIG_LEN],
    pub metadata: EnrolledAgentMetadata,
}

/// Validates that `display_name` obeys length bounds and contains no control/bidi characters.
pub fn validate_display_name(name: &str) -> Result<(), AgentError> {
    if name.trim().is_empty()
        || name.chars().count() > MAX_DISPLAY_NAME_CHARS
        || name.len() > MAX_DISPLAY_NAME_BYTES
    {
        return Err(AgentError::AgentStateCorruptOrIncomplete);
    }
    if name.chars().any(is_forbidden_control_or_bidi) {
        return Err(AgentError::AgentStateCorruptOrIncomplete);
    }
    Ok(())
}

const fn is_forbidden_control_or_bidi(ch: char) -> bool {
    let code = ch as u32;
    code <= 0x1F
        || code == 0x7F
        || (code >= 0x202A && code <= 0x202E)
        || (code >= 0x2066 && code <= 0x2069)
}

/// Enforces `SAD §6.1` software-fallback constraints and rejects `HighValue`.
pub fn validate_software_fallback_policy(
    level: ProtectionLevel,
    tier_policy: VaultTierPolicy,
    total_ram_mib: u64,
    available_ram_mib: u64,
) -> Result<(KdfParams, Option<&'static str>), AgentError> {
    if level != ProtectionLevel::Software {
        return Ok((KdfParams::hardware_tier(), None));
    }
    if tier_policy == VaultTierPolicy::HighValue {
        return Err(AgentError::SoftwareFallbackDisallowedHighValue);
    }
    if total_ram_mib < MIN_SOFTWARE_TOTAL_RAM_MIB || available_ram_mib < MIN_SOFTWARE_AVAIL_RAM_MIB
    {
        return Err(AgentError::SoftwareFallbackDisallowedHighValue);
    }
    Ok((KdfParams::software_tier(), Some(SOFTWARE_PROTECTION_LABEL)))
}

/// Loads the enrollment state on startup, cleaning leftover staging if no marker exists.
pub fn load_agent_enrollment_state(state_dir: &Path) -> AgentEnrollmentState {
    let marker = state_dir.join(ENROLLMENT_COMMIT_MARKER_FILE);
    if !marker.exists() {
        let staging = state_dir.join(STAGING_DIR_NAME);
        if staging.exists() {
            let _ = fs::remove_dir_all(&staging);
        }
        return AgentEnrollmentState::Unenrolled;
    }
    match verify_committed_artifacts(state_dir) {
        Ok(meta) => AgentEnrollmentState::Enrolled(meta),
        Err(()) => AgentEnrollmentState::CorruptOrIncomplete,
    }
}

fn verify_committed_artifacts(state_dir: &Path) -> Result<EnrolledAgentMetadata, ()> {
    require_non_empty_file(&state_dir.join(VAULT_META_FILE))?;
    require_non_empty_file(&state_dir.join(VAULT_KEYRING_V2_FILE))?;
    require_non_empty_file(&state_dir.join(PIN_STATE_V2_FILE))?;
    require_exact_len(&state_dir.join(MLDSA_SEED_BLOB_FILE), MLDSA_BLOB_LEN)?;
    require_non_empty_file(&state_dir.join(DEVICE_CERT_CBOR_FILE))?;
    require_exact_len(&state_dir.join(DEVICE_CERT_SIG_FILE), ED25519_SIG_LEN)?;
    let profile_raw = fs::read_to_string(state_dir.join(CASHIER_PROFILE_FILE)).map_err(|_| ())?;
    if profile_raw.trim().is_empty() {
        return Err(());
    }
    let meta_raw = fs::read_to_string(state_dir.join(ENROLLMENT_METADATA_FILE)).map_err(|_| ())?;
    let meta = decode_enrollment_metadata(&meta_raw).map_err(|_| ())?;
    validate_display_name(&meta.display_name).map_err(|_| ())?;
    Ok(meta)
}

fn require_non_empty_file(path: &Path) -> Result<(), ()> {
    let len = fs::metadata(path).map_err(|_| ())?.len();
    if len == 0 {
        return Err(());
    }
    Ok(())
}

fn require_exact_len(path: &Path, expected: usize) -> Result<(), ()> {
    let len = fs::metadata(path).map_err(|_| ())?.len();
    if len != expected as u64 {
        return Err(());
    }
    Ok(())
}

/// Loads the pre-sealed 73-byte `MldsaSeedBlob` from `state_dir`.
pub fn load_mldsa_seed_blob(state_dir: &Path) -> Result<MldsaSeedBlob, AgentError> {
    let bytes = fs::read(state_dir.join(MLDSA_SEED_BLOB_FILE))
        .map_err(|_| AgentError::AgentStateCorruptOrIncomplete)?;
    MldsaSeedBlob::from_bytes(&bytes).map_err(|_| AgentError::AgentStateCorruptOrIncomplete)
}

/// Atomically stages and commits enrollment artifacts in RFC §7.4 order.
pub fn commit_enrollment_staging(
    state_dir: &Path,
    bundle: &EnrollmentStagingBundle,
) -> Result<(), AgentError> {
    match load_agent_enrollment_state(state_dir) {
        AgentEnrollmentState::Enrolled(_) => return Err(AgentError::AgentAlreadyEnrolled),
        AgentEnrollmentState::CorruptOrIncomplete => {
            return Err(AgentError::AgentStateCorruptOrIncomplete);
        }
        AgentEnrollmentState::Unenrolled => {}
    }
    validate_display_name(&bundle.metadata.display_name)?;
    let staging = state_dir.join(STAGING_DIR_NAME);
    fs::create_dir_all(&staging).map_err(|_| AgentError::AgentStateCorruptOrIncomplete)?;

    let meta_json = encode_enrollment_metadata(&bundle.metadata);
    let profile_json = encode_cashier_profile(&bundle.metadata);

    write_synced(&staging.join(VAULT_META_FILE), &bundle.vault_meta_bytes)?;
    write_synced(
        &staging.join(VAULT_KEYRING_V2_FILE),
        &bundle.vault_keyring_v2_bytes,
    )?;
    write_synced(&staging.join(PIN_STATE_V2_FILE), &bundle.pin_state_v2_bytes)?;
    write_synced(
        &staging.join(MLDSA_SEED_BLOB_FILE),
        bundle.mldsa_seed_blob.as_bytes(),
    )?;
    write_synced(
        &staging.join(ENROLLMENT_METADATA_FILE),
        meta_json.as_bytes(),
    )?;
    write_synced(&staging.join(CASHIER_PROFILE_FILE), profile_json.as_bytes())?;
    write_synced(
        &staging.join(DEVICE_CERT_CBOR_FILE),
        &bundle.device_cert_cbor,
    )?;
    write_synced(&staging.join(DEVICE_CERT_SIG_FILE), &bundle.device_cert_sig)?;
    write_synced(
        &staging.join(ENROLLMENT_COMMIT_MARKER_FILE),
        b"COMMITTED_V2",
    )?;

    // Strict commit ordering (RFC §7.4): meta -> keyring/pin/mldsa/enrollment -> profile/cert -> marker last.
    promote_staged_file(state_dir, &staging, VAULT_META_FILE)?;
    promote_staged_file(state_dir, &staging, VAULT_KEYRING_V2_FILE)?;
    promote_staged_file(state_dir, &staging, PIN_STATE_V2_FILE)?;
    promote_staged_file(state_dir, &staging, MLDSA_SEED_BLOB_FILE)?;
    promote_staged_file(state_dir, &staging, ENROLLMENT_METADATA_FILE)?;
    promote_staged_file(state_dir, &staging, CASHIER_PROFILE_FILE)?;
    promote_staged_file(state_dir, &staging, DEVICE_CERT_CBOR_FILE)?;
    promote_staged_file(state_dir, &staging, DEVICE_CERT_SIG_FILE)?;
    promote_staged_file(state_dir, &staging, ENROLLMENT_COMMIT_MARKER_FILE)?;
    let _ = fs::remove_dir_all(&staging);
    Ok(())
}

fn write_synced(path: &Path, bytes: &[u8]) -> Result<(), AgentError> {
    let mut file = File::create(path).map_err(|_| AgentError::AgentStateCorruptOrIncomplete)?;
    file.write_all(bytes)
        .map_err(|_| AgentError::AgentStateCorruptOrIncomplete)?;
    file.sync_all()
        .map_err(|_| AgentError::AgentStateCorruptOrIncomplete)
}

fn promote_staged_file(state_dir: &Path, staging: &Path, name: &str) -> Result<(), AgentError> {
    fs::rename(staging.join(name), state_dir.join(name))
        .map_err(|_| AgentError::AgentStateCorruptOrIncomplete)?;
    sync_dir(state_dir)
}

fn sync_dir(dir: &Path) -> Result<(), AgentError> {
    if let Ok(handle) = File::open(dir) {
        let _ = handle.sync_all();
    }
    Ok(())
}

/// Verifies raw `device_cert.cbor` + `device_cert.sig` against known trusted keys and
/// checks `CertValidityWindow` against `max(wall_clock_now_us, last_local_occurred_at)`.
pub fn verify_local_cert_for_unlock(
    state_dir: &Path,
    tenant_id: &[u8; UUID_LEN],
    actor_id: &[u8; UUID_LEN],
    trusted_owner_pubs: &[[u8; ED25519_PUBKEY_LEN]],
    wall_clock_now_us: i64,
    last_local_occurred_at: Option<i64>,
) -> Result<CertValidityWindow, AgentError> {
    let cert_cbor = fs::read(state_dir.join(DEVICE_CERT_CBOR_FILE))
        .map_err(|_| AgentError::AgentStateCorruptOrIncomplete)?;
    let cert_sig = fs::read(state_dir.join(DEVICE_CERT_SIG_FILE))
        .map_err(|_| AgentError::AgentStateCorruptOrIncomplete)?;
    if cert_sig.len() != ED25519_SIG_LEN {
        return Err(AgentError::AgentStateCorruptOrIncomplete);
    }
    let verified = trusted_owner_pubs.iter().any(|pub_key| {
        validate_capability_cert_for_issuance(&cert_cbor, &cert_sig, pub_key, tenant_id, actor_id)
            .is_ok()
    });
    if !verified {
        return Err(AgentError::OwnerKeyRosterSyncRequired);
    }
    let window =
        cert_window_from_cbor(&cert_cbor).map_err(|_| AgentError::AgentStateCorruptOrIncomplete)?;
    let effective_now_us = wall_clock_now_us.max(last_local_occurred_at.unwrap_or(0));
    if !window.contains(effective_now_us) {
        return Err(AgentError::CertExpiredOffline);
    }
    Ok(window)
}

/// Minimal deterministic encoder for `cashier_profile.json` (zero secrets, non-authoritative).
pub fn encode_cashier_profile(meta: &EnrolledAgentMetadata) -> String {
    format!(
        "{{\"display_name\":\"{}\",\"role_label\":\"{}\"}}",
        escape_json(&meta.display_name),
        escape_json(&meta.role_label)
    )
}

/// Encodes `agent_enrollment.json` (non-secret metadata only).
pub fn encode_enrollment_metadata(meta: &EnrolledAgentMetadata) -> String {
    let sup_hex: Vec<String> = meta
        .supervisor_actor_ids
        .iter()
        .map(|id| format!("\"{}\"", encode_hex(id)))
        .collect();
    let tier = tier_to_str(meta.tier_policy);
    format!(
        "{{\"tenant_id\":\"{}\",\"device_id\":\"{}\",\"store_name\":\"{}\",\"default_actor_id\":\"{}\",\"supervisor_actor_ids\":[{}],\"tier_policy\":\"{}\",\"owner_pub_hex\":\"{}\",\"display_name\":\"{}\",\"role_label\":\"{}\"}}",
        encode_hex(&meta.tenant_id),
        encode_hex(&meta.device_id),
        escape_json(&meta.store_name),
        encode_hex(&meta.default_actor_id),
        sup_hex.join(","),
        tier,
        escape_json(&meta.owner_pub_hex),
        escape_json(&meta.display_name),
        escape_json(&meta.role_label),
    )
}

/// Decodes `agent_enrollment.json` strictly (fail-closed on any missing/invalid field).
pub fn decode_enrollment_metadata(raw: &str) -> Result<EnrolledAgentMetadata, AgentError> {
    let tenant_id = decode_hex_16(&extract_json_string(raw, "tenant_id")?)?;
    let device_id = decode_hex_16(&extract_json_string(raw, "device_id")?)?;
    let store_name = extract_json_string(raw, "store_name")?;
    let default_actor_id = decode_hex_16(&extract_json_string(raw, "default_actor_id")?)?;
    let tier_str = extract_json_string(raw, "tier_policy")?;
    let tier_policy = str_to_tier(&tier_str)?;
    let owner_pub_hex = extract_json_string(raw, "owner_pub_hex")?;
    let display_name = extract_json_string(raw, "display_name")?;
    let role_label = extract_json_string(raw, "role_label")?;
    let supervisor_actor_ids = extract_hex16_array(raw, "supervisor_actor_ids")?;
    Ok(EnrolledAgentMetadata {
        tenant_id,
        device_id,
        store_name,
        default_actor_id,
        supervisor_actor_ids,
        tier_policy,
        owner_pub_hex,
        display_name,
        role_label,
    })
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0F);
        if let (Some(h), Some(l)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(*h as char);
            out.push(*l as char);
        }
    }
    out
}

pub fn decode_hex_fixed<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let trimmed = hex.trim();
    if trimmed.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    let bytes = trimmed.as_bytes();
    for (idx, dst) in out.iter_mut().enumerate() {
        let hi = bytes.get(idx * 2).and_then(|b| decode_nibble(*b))?;
        let lo = bytes.get(idx * 2 + 1).and_then(|b| decode_nibble(*b))?;
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

fn decode_hex_16(hex: &str) -> Result<[u8; UUID_LEN], AgentError> {
    decode_hex_fixed::<UUID_LEN>(hex).ok_or(AgentError::AgentStateCorruptOrIncomplete)
}

const fn decode_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

const fn tier_to_str(tier: VaultTierPolicy) -> &'static str {
    match tier {
        VaultTierPolicy::HighValue => "high_value",
        _ => "standard",
    }
}

fn str_to_tier(raw: &str) -> Result<VaultTierPolicy, AgentError> {
    match raw {
        "standard" => Ok(VaultTierPolicy::Standard),
        "high_value" => Ok(VaultTierPolicy::HighValue),
        _ => Err(AgentError::AgentStateCorruptOrIncomplete),
    }
}

fn escape_json(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn extract_json_string(raw: &str, key: &str) -> Result<String, AgentError> {
    let needle = format!("\"{key}\":\"");
    let pos = raw
        .find(&needle)
        .ok_or(AgentError::AgentStateCorruptOrIncomplete)?;
    let start = pos
        .checked_add(needle.len())
        .ok_or(AgentError::AgentStateCorruptOrIncomplete)?;
    let tail = raw
        .get(start..)
        .ok_or(AgentError::AgentStateCorruptOrIncomplete)?;
    let mut out = String::new();
    let mut chars = tail.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let escaped = chars
                .next()
                .ok_or(AgentError::AgentStateCorruptOrIncomplete)?;
            match escaped {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                _ => out.push(escaped),
            }
        } else if ch == '"' {
            return Ok(out);
        } else {
            out.push(ch);
        }
    }
    Err(AgentError::AgentStateCorruptOrIncomplete)
}

fn extract_hex16_array(raw: &str, key: &str) -> Result<Vec<[u8; UUID_LEN]>, AgentError> {
    let needle = format!("\"{key}\":[");
    let pos = raw
        .find(&needle)
        .ok_or(AgentError::AgentStateCorruptOrIncomplete)?;
    let start = pos
        .checked_add(needle.len())
        .ok_or(AgentError::AgentStateCorruptOrIncomplete)?;
    let tail = raw
        .get(start..)
        .ok_or(AgentError::AgentStateCorruptOrIncomplete)?;
    let end = tail
        .find(']')
        .ok_or(AgentError::AgentStateCorruptOrIncomplete)?;
    let inner = tail
        .get(..end)
        .ok_or(AgentError::AgentStateCorruptOrIncomplete)?
        .trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for item in inner.split(',') {
        let cleaned = item.trim().trim_matches('"');
        out.push(decode_hex_16(cleaned)?);
    }
    Ok(out)
}

/// Convenience helper returning the path to `vault.db` inside `state_dir`.
pub fn vault_db_path(state_dir: &Path) -> PathBuf {
    state_dir.join(VAULT_DB_FILE)
}
