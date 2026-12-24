//! Canonical CBOR wire codec and TLS 1.3 + SPKI-pinned pre-tenant HTTP client for
//! `ADR-0182` onboarding routes (`/v1/genesis/claim/*`, `/v1/enrollment/claim*`).

use std::fmt;

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{
    ED25519_PUBKEY_LEN, ED25519_SEED_LEN, ED25519_SIG_LEN, MAX_CAPABILITY_CERT_BYTES,
    MLDSA65_SEED_LEN, MLDSA65_SIG_LEN, UUID_LEN,
};
use atago_core::ports::EntropyPort;
use atago_core::signer::{sign_ed25519_with_seed, sign_mldsa65_with_seed_hedged};
use openssl::ssl::SslConnector;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_openssl::SslStream;
use zeroize::Zeroizing;

use super::{
    DOMAIN_ENROLL_ACTOR_POP, DOMAIN_ENROLL_STATUS, DOMAIN_GENESIS_DEVICE_MLDSA_POP,
    DOMAIN_GENESIS_DEVICE_POP, DOMAIN_GENESIS_OWNER_POP, DOMAIN_GENESIS_POW,
    DOMAIN_JOIN_CODE_SECRET, GENESIS_MAX_BODY_BYTES, HASH32_LEN, POW_NONCE_LEN,
    POW_TARGET_BITS_MAX, POW_TARGET_BITS_MIN, ROUTE_ENROLLMENT_CLAIM,
    ROUTE_ENROLLMENT_CLAIM_STATUS, ROUTE_ENROLLMENT_PREPARE, ROUTE_GENESIS_CHALLENGE,
    ROUTE_GENESIS_CLAIM_COMMIT, ROUTE_GENESIS_CLAIM_PREPARE, ROUTE_GENESIS_DIRECT, WIRE_SCHEMA_V1,
};
use crate::constants::MEDIA_TYPE_CBOR;
use crate::error::ClientEngineError;
use crate::spki_tls::{
    build_strict_tls13_connector, connect_pinned_tls13, validate_https_endpoint,
    ParsedHttpsEndpoint, SpkiPinSet,
};
use crate::wire_client::{parse_error_response, read_http_response, validate_header_component};

const HTTP_STATUS_OK: u16 = 200;

const KEY_SCHEMA: &str = "schema";
const KEY_REGISTRATION_ID: &str = "registration_id";
const KEY_CHALLENGE_ID: &str = "challenge_id";
const KEY_NONCE: &str = "nonce";
const KEY_TARGET_BITS: &str = "target_bits";
const KEY_RESERVED_TENANT_ID: &str = "reserved_tenant_id";
const KEY_CHALLENGE_TOKEN: &str = "challenge_token";
const KEY_SOLUTION_NONCE: &str = "solution_nonce";
const KEY_WHATSAPP_E164: &str = "whatsapp_e164";
const KEY_EMAIL: &str = "email";
const KEY_REPLAYED: &str = "replayed";
const KEY_CLAIM_ID: &str = "claim_id";
const KEY_CLAIM_CODE: &str = "claim_code";
const KEY_JOIN_CODE: &str = "join_code";
const KEY_TENANT_ID: &str = "tenant_id";
const KEY_STORE_NAME: &str = "store_name";
const KEY_INDUSTRY_PRESET_ID: &str = "industry_preset_id";
const KEY_EXPIRES_AT_US: &str = "expires_at_us";
const KEY_OWNER_KEY_ID: &str = "owner_key_id";
const KEY_OWNER_ED25519_PUB: &str = "owner_ed25519_pub";
const KEY_OWNER_ACTOR_ID: &str = "owner_actor_id";
const KEY_DEVICE_ID: &str = "device_id";
const KEY_DEVICE_ED25519_PUB: &str = "device_ed25519_pub";
const KEY_DEVICE_MLDSA65_PUB: &str = "device_mldsa65_pub";
const KEY_ACTOR_ID: &str = "actor_id";
const KEY_ACTOR_ED25519_PUB: &str = "actor_ed25519_pub";
const KEY_DISPLAY_NAME: &str = "display_name";
const KEY_CERT_ID: &str = "cert_id";
const KEY_CERT_CBOR: &str = "cert_cbor";
const KEY_OWNER_SIG_ED25519: &str = "owner_sig_ed25519";
const KEY_SIG_OWNER_POP: &str = "sig_owner_pop";
const KEY_SIG_DEVICE_POP: &str = "sig_device_pop";
const KEY_SIG_DEVICE_MLDSA65_POP: &str = "sig_device_mldsa65_pop";
const KEY_SIG_ACTOR_POP: &str = "sig_actor_pop";
const KEY_REQUEST_ID: &str = "request_id";
const KEY_TS_MICROS: &str = "ts_micros";
const KEY_SIG_STATUS_POP: &str = "sig_status_pop";
const KEY_STATUS: &str = "status";
const KEY_ISSUED_CERT_ID: &str = "issued_cert_id";
const KEY_REJECT_CODE: &str = "reject_code";

type MapEntries<'a> = &'a [(&'a str, CborValue<'a>)];

/// Stateless PoW challenge returned by `POST /v1/genesis/challenge`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisChallenge {
    pub challenge_id: [u8; UUID_LEN],
    pub nonce: [u8; POW_NONCE_LEN],
    pub target_bits: u8,
    pub reserved_tenant_id: [u8; UUID_LEN],
    pub expires_at_us: i64,
    pub challenge_token: [u8; HASH32_LEN],
}

/// Solved PoW proof submitted inside `POST /v1/genesis/direct`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PowProofInput {
    pub challenge_id: [u8; UUID_LEN],
    pub nonce: [u8; POW_NONCE_LEN],
    pub target_bits: u8,
    pub reserved_tenant_id: [u8; UUID_LEN],
    pub expires_at_us: i64,
    pub challenge_token: [u8; HASH32_LEN],
    pub solution_nonce: u64,
}

/// Request payload for `POST /v1/genesis/direct`.
pub struct DirectGenesisInput {
    pub registration_id: [u8; UUID_LEN],
    pub pow: PowProofInput,
    pub store_name: String,
    pub industry_preset_id: String,
    pub whatsapp_e164: String,
    pub email: Option<String>,
    pub owner_key_id: [u8; UUID_LEN],
    pub owner_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub owner_actor_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub device_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub device_mldsa65_pub: Vec<u8>,
    pub cert_id: [u8; UUID_LEN],
    pub cert_cbor: Vec<u8>,
    pub owner_sig_ed25519: [u8; ED25519_SIG_LEN],
    pub sig_owner_pop: [u8; ED25519_SIG_LEN],
    pub sig_device_pop: [u8; ED25519_SIG_LEN],
    pub sig_device_mldsa65_pop: Vec<u8>,
}

/// Outcome returned by `POST /v1/genesis/direct`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectGenesisOutcome {
    pub tenant_id: [u8; UUID_LEN],
    pub replayed: bool,
}

/// Non-PII preview returned by `POST /v1/genesis/claim/prepare`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimPreparePreview {
    pub claim_id: [u8; UUID_LEN],
    pub tenant_id: [u8; UUID_LEN],
    pub store_name: String,
    pub industry_preset_id: String,
    pub expires_at_us: i64,
}

/// Request payload for `POST /v1/genesis/claim/commit`.
pub struct ClaimCommitInput {
    pub claim_code: Zeroizing<String>,
    pub owner_key_id: [u8; UUID_LEN],
    pub owner_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub owner_actor_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub device_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub device_mldsa65_pub: Vec<u8>,
    pub cert_id: [u8; UUID_LEN],
    pub cert_cbor: Vec<u8>,
    pub owner_sig_ed25519: [u8; ED25519_SIG_LEN],
    pub sig_owner_pop: [u8; ED25519_SIG_LEN],
    pub sig_device_pop: [u8; ED25519_SIG_LEN],
    pub sig_device_mldsa65_pop: Vec<u8>,
}

/// Outcome returned by `POST /v1/genesis/claim/commit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimCommitOutcome {
    pub tenant_id: [u8; UUID_LEN],
    pub store_name: String,
    pub industry_preset_id: String,
}

/// Request payload for `POST /v1/enrollment/claim`.
pub struct EnrollmentClaimInput {
    pub join_code: Zeroizing<String>,
    pub request_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub device_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub device_mldsa65_pub: Vec<u8>,
    pub actor_id: [u8; UUID_LEN],
    pub actor_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub display_name: String,
    pub sig_device_pop: [u8; ED25519_SIG_LEN],
    pub sig_device_mldsa65_pop: Vec<u8>,
    pub sig_actor_pop: [u8; ED25519_SIG_LEN],
}

/// Outcome returned by `POST /v1/enrollment/claim`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentClaimOutcome {
    pub request_id: [u8; UUID_LEN],
    pub tenant_id: [u8; UUID_LEN],
    pub status: String,
    pub expires_at_us: i64,
}

/// Normalized enrollment request status returned by `POST /v1/enrollment/claim-status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimStatusKind {
    PendingOwnerApproval,
    Approved,
    Rejected,
    Expired,
}

/// Outcome returned by `POST /v1/enrollment/claim-status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimStatusOutcome {
    pub request_id: [u8; UUID_LEN],
    pub status: ClaimStatusKind,
    pub issued_cert_id: Option<[u8; UUID_LEN]>,
    pub cert_cbor: Option<Vec<u8>>,
    pub owner_sig_ed25519: Option<[u8; ED25519_SIG_LEN]>,
    pub reject_code: Option<String>,
}

/// Maps a server onboarding error code to its exact neutral Bahasa Indonesia message (`RFC §9`).
pub fn map_onboarding_server_error(code: &str) -> &'static str {
    match code {
        "POW_INVALID_OR_EXPIRED" => {
            "Verifikasi pendaftaran barusan sudah habis waktunya. Coba ulangi sebentar lagi."
        }
        "GENESIS_RATE_LIMITED" => {
            "Pendaftaran dari jaringan ini lagi agak ramai. Tunggu sebentar, lalu coba lagi."
        }
        "GENESIS_IDEMPOTENCY_CONFLICT" => {
            "Pendaftaran ini sudah tercatat untuk data toko yang lain. Mulai pendaftaran baru kalau mau buat toko berbeda."
        }
        "INVALID_INPUT_FIELD" => {
            "Ada isian yang formatnya belum pas. Cek kembali nama, nomor WhatsApp, atau email yang dimasukkan."
        }
        "DEVICE_KEY_INVALID_OR_POP_FAILED" => {
            "Kunci perangkat belum terbaca dengan benar. Coba ulangi proses pendaftarannya."
        }
        "DEVICE_OR_ACTOR_ALREADY_EXISTS" => {
            "Perangkat atau akun ini sudah dipakai di toko. Pakai perangkat atau akun baru untuk mendaftar."
        }
        "CLAIM_CODE_INVALID_OR_EXPIRED" => {
            "Kode aktivasi belum cocok atau sudah habis waktunya. Coba buat pendaftaran baru dari awal."
        }
        "CLAIM_CODE_ATTEMPTS_EXCEEDED" => {
            "Kode aktivasi ini sudah terlalu sering dicoba, jadi ditutup dulu. Silakan ulangi pendaftaran dari awal."
        }
        "JOIN_CODE_INVALID_OR_EXPIRED" => {
            "Kode undangan belum cocok atau sudah habis waktunya. Cek lagi atau minta kode baru dari pemilik toko."
        }
        "JOIN_CODE_ATTEMPTS_EXCEEDED" => {
            "Kode undangan ini sudah terlalu sering dicoba, jadi ditutup dulu. Minta kode baru dari pemilik toko."
        }
        "QUOTA_DEVICES_EXCEEDED" => {
            "Jumlah perangkat di paket sekarang sudah penuh (maksimal 5). Lepas perangkat yang tidak dipakai kalau mau tambah yang baru."
        }
        "QUOTA_ACTORS_EXCEEDED" => {
            "Jumlah akun staf di paket sekarang sudah penuh (maksimal 10). Nonaktifkan akun yang sudah tidak dipakai untuk menambah baru."
        }
        "CERT_EXPIRED_OFFLINE" => {
            "Akses perangkat ini perlu diperpanjang dulu. Sambungkan ke internet sebentar supaya pemilik toko bisa menyetujuinya."
        }
        "OWNER_KEY_ROSTER_SYNC_REQUIRED" => {
            "Data kunci pemilik toko baru diperbarui. Sambungkan ke internet dan tarik pembaruan data toko dulu, ya."
        }
        "AGENT_ALREADY_ENROLLED" => "Perangkat ini sudah terhubung ke sebuah toko.",
        "AGENT_UNENROLLED" => {
            "Perangkat ini belum terhubung ke toko mana pun. Masukkan kode undangan dari pemilik toko dulu."
        }
        "AGENT_STATE_CORRUPT_OR_INCOMPLETE" => {
            "Data pengaturan perangkat ini belum lengkap atau tidak terbaca. Biarkan dulu data yang ada dan minta pemilik toko mengeceknya."
        }
        "APPROVER_SAME_AS_ACTOR" => {
            "Persetujuan ini perlu pakai akun supervisor lain, bukan akun yang sedang aktif."
        }
        "SUPERVISOR_SLOT_NOT_ENROLLED" => {
            "Akun supervisor ini belum terdaftar di perangkat ini. Minta pemilik toko menambahkannya dulu."
        }
        "SOFTWARE_FALLBACK_DISALLOWED_HIGH_VALUE" => {
            "Toko ini wajib memakai perangkat dengan chip keamanan bawaan (TPM/Keystore). Gunakan perangkat yang mendukung untuk lanjut."
        }
        _ => "Permintaan pendaftaran belum dapat diproses saat ini. Coba ulangi sebentar lagi.",
    }
}

/// Computes `BLAKE3("ATAGO_JOIN_CODE_V1:" || join_code_12)`.
pub fn compute_join_secret_hash(join_code_12: &str) -> [u8; HASH32_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_JOIN_CODE_SECRET);
    hasher.update(join_code_12.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Computes `BLAKE3(join_secret_hash || actor_id || actor_ed25519_pub)` for `enrollment/claim`.
pub fn compute_enroll_mldsa_ctx(
    join_secret_hash: &[u8; HASH32_LEN],
    actor_id: &[u8; UUID_LEN],
    actor_ed25519_pub: &[u8; ED25519_PUBKEY_LEN],
) -> [u8; HASH32_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(join_secret_hash);
    hasher.update(actor_id);
    hasher.update(actor_ed25519_pub);
    *hasher.finalize().as_bytes()
}

/// Signs `ATAGO_GENESIS_OWNER_POP_V1:` with Owner Ed25519 seed.
pub fn sign_owner_pop(
    owner_seed: &[u8; ED25519_SEED_LEN],
    tenant_id: &[u8; UUID_LEN],
    owner_actor_id: &[u8; UUID_LEN],
    device_id: &[u8; UUID_LEN],
    initial_cert_blake3: &[u8; HASH32_LEN],
) -> Result<[u8; ED25519_SIG_LEN], ClientEngineError> {
    let mut msg = Vec::with_capacity(DOMAIN_GENESIS_OWNER_POP.len() + UUID_LEN * 3 + HASH32_LEN);
    msg.extend_from_slice(DOMAIN_GENESIS_OWNER_POP);
    msg.extend_from_slice(tenant_id);
    msg.extend_from_slice(owner_actor_id);
    msg.extend_from_slice(device_id);
    msg.extend_from_slice(initial_cert_blake3);
    Ok(sign_ed25519_with_seed(owner_seed, &msg))
}

/// Signs `ATAGO_GENESIS_DEVICE_POP_V1:` with Device Ed25519 seed.
pub fn sign_device_pop(
    device_seed: &[u8; ED25519_SEED_LEN],
    tenant_id: &[u8; UUID_LEN],
    device_id: &[u8; UUID_LEN],
    owner_pub: &[u8; ED25519_PUBKEY_LEN],
    cert_or_ctx_blake3: &[u8; HASH32_LEN],
) -> Result<[u8; ED25519_SIG_LEN], ClientEngineError> {
    let mut msg = Vec::with_capacity(
        DOMAIN_GENESIS_DEVICE_POP.len() + UUID_LEN * 2 + ED25519_PUBKEY_LEN + HASH32_LEN,
    );
    msg.extend_from_slice(DOMAIN_GENESIS_DEVICE_POP);
    msg.extend_from_slice(tenant_id);
    msg.extend_from_slice(device_id);
    msg.extend_from_slice(owner_pub);
    msg.extend_from_slice(cert_or_ctx_blake3);
    Ok(sign_ed25519_with_seed(device_seed, &msg))
}

/// Signs `ATAGO_GENESIS_DEVICE_MLDSA_POP_V1:` using hedged pure FIPS 204 ML-DSA-65.
pub fn sign_device_mldsa_pop(
    device_mldsa_seed: &[u8; MLDSA65_SEED_LEN],
    tenant_id: &[u8; UUID_LEN],
    device_id: &[u8; UUID_LEN],
    device_ed25519_pub: &[u8; ED25519_PUBKEY_LEN],
    cert_or_ctx_blake3: &[u8; HASH32_LEN],
    entropy: &mut dyn EntropyPort,
) -> Result<[u8; MLDSA65_SIG_LEN], ClientEngineError> {
    let mut msg = Vec::with_capacity(
        DOMAIN_GENESIS_DEVICE_MLDSA_POP.len() + UUID_LEN * 2 + ED25519_PUBKEY_LEN + HASH32_LEN,
    );
    msg.extend_from_slice(DOMAIN_GENESIS_DEVICE_MLDSA_POP);
    msg.extend_from_slice(tenant_id);
    msg.extend_from_slice(device_id);
    msg.extend_from_slice(device_ed25519_pub);
    msg.extend_from_slice(cert_or_ctx_blake3);
    sign_mldsa65_with_seed_hedged(device_mldsa_seed, &msg, entropy)
        .map_err(ClientEngineError::Domain)
}

/// Signs `ATAGO_ENROLL_ACTOR_POP_V1:` with Actor Ed25519 seed.
pub fn sign_actor_pop(
    actor_seed: &[u8; ED25519_SEED_LEN],
    join_secret_hash: &[u8; HASH32_LEN],
    device_id: &[u8; UUID_LEN],
    actor_id: &[u8; UUID_LEN],
) -> Result<[u8; ED25519_SIG_LEN], ClientEngineError> {
    let mut msg = Vec::with_capacity(DOMAIN_ENROLL_ACTOR_POP.len() + HASH32_LEN + UUID_LEN * 2);
    msg.extend_from_slice(DOMAIN_ENROLL_ACTOR_POP);
    msg.extend_from_slice(join_secret_hash);
    msg.extend_from_slice(device_id);
    msg.extend_from_slice(actor_id);
    Ok(sign_ed25519_with_seed(actor_seed, &msg))
}

/// Signs `ATAGO_ENROLL_STATUS_V1:` for `POST /v1/enrollment/claim-status`.
pub fn sign_claim_status_pop(
    device_seed: &[u8; ED25519_SEED_LEN],
    request_id: &[u8; UUID_LEN],
    ts_micros: i64,
) -> Result<[u8; ED25519_SIG_LEN], ClientEngineError> {
    let mut msg = Vec::with_capacity(DOMAIN_ENROLL_STATUS.len() + UUID_LEN + 8);
    msg.extend_from_slice(DOMAIN_ENROLL_STATUS);
    msg.extend_from_slice(request_id);
    msg.extend_from_slice(&ts_micros.to_be_bytes());
    Ok(sign_ed25519_with_seed(device_seed, &msg))
}

/// Computes `BLAKE3("ATAGO_GENESIS_POW_V1:" || challenge_id || nonce || target_bits || reserved_tenant_id || solution_nonce_u64_be)`.
/// Must match `atago_server::genesis_gate::compute_pow_hash` byte-for-byte.
pub fn compute_pow_hash(
    challenge_id: &[u8; UUID_LEN],
    nonce: &[u8; POW_NONCE_LEN],
    target_bits: u8,
    reserved_tenant_id: &[u8; UUID_LEN],
    solution_nonce: u64,
) -> [u8; HASH32_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_GENESIS_POW);
    hasher.update(challenge_id);
    hasher.update(nonce);
    hasher.update(&[target_bits]);
    hasher.update(reserved_tenant_id);
    hasher.update(&solution_nonce.to_be_bytes());
    *hasher.finalize().as_bytes()
}

/// Counts leading zero bits across a 32-byte digest.
pub fn leading_zero_bits(hash: &[u8; HASH32_LEN]) -> u32 {
    let mut total = 0u32;
    for &byte in hash {
        if byte == 0 {
            total = total.saturating_add(8);
        } else {
            return total.saturating_add(byte.leading_zeros());
        }
    }
    total
}

/// Pure-Rust PoW solver matching `atago_server::genesis_gate::verify_pow_solution`.
pub fn solve_pow_challenge(
    challenge: &GenesisChallenge,
    max_attempts: u64,
) -> Result<PowProofInput, ClientEngineError> {
    if !(POW_TARGET_BITS_MIN..=POW_TARGET_BITS_MAX).contains(&challenge.target_bits) {
        return Err(ClientEngineError::InvalidServerResponse);
    }
    let required = u32::from(challenge.target_bits);
    let mut base_hasher = blake3::Hasher::new();
    base_hasher.update(DOMAIN_GENESIS_POW);
    base_hasher.update(&challenge.challenge_id);
    base_hasher.update(&challenge.nonce);
    base_hasher.update(&[challenge.target_bits]);
    base_hasher.update(&challenge.reserved_tenant_id);

    for solution_nonce in 0..max_attempts {
        let mut hasher = base_hasher.clone();
        hasher.update(&solution_nonce.to_be_bytes());
        let digest = *hasher.finalize().as_bytes();
        if leading_zero_bits(&digest) >= required {
            return Ok(PowProofInput {
                challenge_id: challenge.challenge_id,
                nonce: challenge.nonce,
                target_bits: challenge.target_bits,
                reserved_tenant_id: challenge.reserved_tenant_id,
                expires_at_us: challenge.expires_at_us,
                challenge_token: challenge.challenge_token,
                solution_nonce,
            });
        }
    }
    Err(ClientEngineError::InvalidConfig(
        "Verifikasi pendaftaran membutuhkan waktu terlalu lama. Coba ulangi sebentar lagi."
            .to_owned(),
    ))
}

pub fn encode_genesis_challenge_request() -> Result<Vec<u8>, ClientEngineError> {
    encode_checked(&CborValue::Map(vec![(
        KEY_SCHEMA,
        CborValue::Uint(WIRE_SCHEMA_V1),
    )]))
}

pub fn decode_genesis_challenge_reply(bytes: &[u8]) -> Result<GenesisChallenge, ClientEngineError> {
    let root = decode_checked_map(bytes)?;
    let entries = expect_map(&root)?;
    let target_bits = req_u8(entries, KEY_TARGET_BITS)?;
    if !(POW_TARGET_BITS_MIN..=POW_TARGET_BITS_MAX).contains(&target_bits) {
        return Err(ClientEngineError::InvalidServerResponse);
    }
    Ok(GenesisChallenge {
        challenge_id: req_fixed::<UUID_LEN>(entries, KEY_CHALLENGE_ID)?,
        nonce: req_fixed::<POW_NONCE_LEN>(entries, KEY_NONCE)?,
        target_bits,
        reserved_tenant_id: req_fixed::<UUID_LEN>(entries, KEY_RESERVED_TENANT_ID)?,
        expires_at_us: req_i64(entries, KEY_EXPIRES_AT_US)?,
        challenge_token: req_fixed::<HASH32_LEN>(entries, KEY_CHALLENGE_TOKEN)?,
    })
}

pub fn encode_direct_genesis_request(
    input: &DirectGenesisInput,
) -> Result<Vec<u8>, ClientEngineError> {
    if input.cert_cbor.is_empty() || input.cert_cbor.len() > MAX_CAPABILITY_CERT_BYTES {
        return Err(ClientEngineError::PayloadTooLarge);
    }
    let mut entries = vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (
            KEY_REGISTRATION_ID,
            CborValue::Bytes(&input.registration_id),
        ),
        (KEY_CHALLENGE_ID, CborValue::Bytes(&input.pow.challenge_id)),
        (KEY_NONCE, CborValue::Bytes(&input.pow.nonce)),
        (
            KEY_TARGET_BITS,
            CborValue::Uint(u64::from(input.pow.target_bits)),
        ),
        (
            KEY_RESERVED_TENANT_ID,
            CborValue::Bytes(&input.pow.reserved_tenant_id),
        ),
        (
            KEY_EXPIRES_AT_US,
            CborValue::Uint(
                u64::try_from(input.pow.expires_at_us)
                    .map_err(|_| ClientEngineError::InvalidServerResponse)?,
            ),
        ),
        (
            KEY_CHALLENGE_TOKEN,
            CborValue::Bytes(&input.pow.challenge_token),
        ),
        (
            KEY_SOLUTION_NONCE,
            CborValue::Uint(input.pow.solution_nonce),
        ),
        (KEY_STORE_NAME, CborValue::Text(&input.store_name)),
        (
            KEY_INDUSTRY_PRESET_ID,
            CborValue::Text(&input.industry_preset_id),
        ),
        (KEY_WHATSAPP_E164, CborValue::Text(&input.whatsapp_e164)),
        (KEY_OWNER_KEY_ID, CborValue::Bytes(&input.owner_key_id)),
        (
            KEY_OWNER_ED25519_PUB,
            CborValue::Bytes(&input.owner_ed25519_pub),
        ),
        (KEY_OWNER_ACTOR_ID, CborValue::Bytes(&input.owner_actor_id)),
        (KEY_DEVICE_ID, CborValue::Bytes(&input.device_id)),
        (
            KEY_DEVICE_ED25519_PUB,
            CborValue::Bytes(&input.device_ed25519_pub),
        ),
        (
            KEY_DEVICE_MLDSA65_PUB,
            CborValue::Bytes(&input.device_mldsa65_pub),
        ),
        (KEY_CERT_ID, CborValue::Bytes(&input.cert_id)),
        (KEY_CERT_CBOR, CborValue::Bytes(&input.cert_cbor)),
        (
            KEY_OWNER_SIG_ED25519,
            CborValue::Bytes(&input.owner_sig_ed25519),
        ),
        (KEY_SIG_OWNER_POP, CborValue::Bytes(&input.sig_owner_pop)),
        (KEY_SIG_DEVICE_POP, CborValue::Bytes(&input.sig_device_pop)),
        (
            KEY_SIG_DEVICE_MLDSA65_POP,
            CborValue::Bytes(&input.sig_device_mldsa65_pop),
        ),
    ];
    if let Some(email) = input.email.as_deref() {
        let trimmed = email.trim();
        if !trimmed.is_empty() {
            entries.push((KEY_EMAIL, CborValue::Text(trimmed)));
        }
    }
    encode_checked(&CborValue::Map(entries))
}

pub fn decode_direct_genesis_reply(
    bytes: &[u8],
) -> Result<DirectGenesisOutcome, ClientEngineError> {
    let root = decode_checked_map(bytes)?;
    let entries = expect_map(&root)?;
    let replayed = match lookup(entries, KEY_REPLAYED) {
        Some(CborValue::Uint(0)) => false,
        Some(CborValue::Uint(1)) => true,
        _ => return Err(ClientEngineError::InvalidServerResponse),
    };
    Ok(DirectGenesisOutcome {
        tenant_id: req_fixed::<UUID_LEN>(entries, KEY_TENANT_ID)?,
        replayed,
    })
}

/// Zero-PII preview returned by `POST /v1/enrollment/prepare`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinPreparePreview {
    pub tenant_id: [u8; UUID_LEN],
    pub owner_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub expires_at_us: i64,
}

pub fn encode_enrollment_prepare_request(join_code: &str) -> Result<Vec<u8>, ClientEngineError> {
    encode_checked(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_JOIN_CODE, CborValue::Text(join_code)),
    ]))
}

pub fn decode_enrollment_prepare_reply(
    bytes: &[u8],
) -> Result<JoinPreparePreview, ClientEngineError> {
    let root = decode_checked_map(bytes)?;
    let entries = expect_map(&root)?;
    Ok(JoinPreparePreview {
        tenant_id: req_fixed::<UUID_LEN>(entries, KEY_TENANT_ID)?,
        owner_ed25519_pub: req_fixed::<ED25519_PUBKEY_LEN>(entries, KEY_OWNER_ED25519_PUB)?,
        expires_at_us: req_i64(entries, KEY_EXPIRES_AT_US)?,
    })
}

pub fn encode_claim_prepare_request(claim_code: &str) -> Result<Vec<u8>, ClientEngineError> {
    encode_checked(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_CLAIM_CODE, CborValue::Text(claim_code)),
    ]))
}

pub fn decode_claim_prepare_reply(bytes: &[u8]) -> Result<ClaimPreparePreview, ClientEngineError> {
    let root = decode_checked_map(bytes)?;
    let entries = expect_map(&root)?;
    Ok(ClaimPreparePreview {
        claim_id: req_fixed::<UUID_LEN>(entries, KEY_CLAIM_ID)?,
        tenant_id: req_fixed::<UUID_LEN>(entries, KEY_TENANT_ID)?,
        store_name: req_text(entries, KEY_STORE_NAME)?.to_owned(),
        industry_preset_id: req_text(entries, KEY_INDUSTRY_PRESET_ID)?.to_owned(),
        expires_at_us: req_i64(entries, KEY_EXPIRES_AT_US)?,
    })
}

pub fn encode_claim_commit_request(input: &ClaimCommitInput) -> Result<Vec<u8>, ClientEngineError> {
    if input.cert_cbor.is_empty() || input.cert_cbor.len() > MAX_CAPABILITY_CERT_BYTES {
        return Err(ClientEngineError::PayloadTooLarge);
    }
    encode_checked(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_CLAIM_CODE, CborValue::Text(input.claim_code.as_str())),
        (KEY_OWNER_KEY_ID, CborValue::Bytes(&input.owner_key_id)),
        (
            KEY_OWNER_ED25519_PUB,
            CborValue::Bytes(&input.owner_ed25519_pub),
        ),
        (KEY_OWNER_ACTOR_ID, CborValue::Bytes(&input.owner_actor_id)),
        (KEY_DEVICE_ID, CborValue::Bytes(&input.device_id)),
        (
            KEY_DEVICE_ED25519_PUB,
            CborValue::Bytes(&input.device_ed25519_pub),
        ),
        (
            KEY_DEVICE_MLDSA65_PUB,
            CborValue::Bytes(&input.device_mldsa65_pub),
        ),
        (KEY_CERT_ID, CborValue::Bytes(&input.cert_id)),
        (KEY_CERT_CBOR, CborValue::Bytes(&input.cert_cbor)),
        (
            KEY_OWNER_SIG_ED25519,
            CborValue::Bytes(&input.owner_sig_ed25519),
        ),
        (KEY_SIG_OWNER_POP, CborValue::Bytes(&input.sig_owner_pop)),
        (KEY_SIG_DEVICE_POP, CborValue::Bytes(&input.sig_device_pop)),
        (
            KEY_SIG_DEVICE_MLDSA65_POP,
            CborValue::Bytes(&input.sig_device_mldsa65_pop),
        ),
    ]))
}

pub fn decode_claim_commit_reply(bytes: &[u8]) -> Result<ClaimCommitOutcome, ClientEngineError> {
    let root = decode_checked_map(bytes)?;
    let entries = expect_map(&root)?;
    Ok(ClaimCommitOutcome {
        tenant_id: req_fixed::<UUID_LEN>(entries, KEY_TENANT_ID)?,
        store_name: req_text(entries, KEY_STORE_NAME)?.to_owned(),
        industry_preset_id: req_text(entries, KEY_INDUSTRY_PRESET_ID)?.to_owned(),
    })
}

pub fn encode_enrollment_claim_request(
    input: &EnrollmentClaimInput,
) -> Result<Vec<u8>, ClientEngineError> {
    encode_checked(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_JOIN_CODE, CborValue::Text(input.join_code.as_str())),
        (KEY_REQUEST_ID, CborValue::Bytes(&input.request_id)),
        (KEY_DEVICE_ID, CborValue::Bytes(&input.device_id)),
        (
            KEY_DEVICE_ED25519_PUB,
            CborValue::Bytes(&input.device_ed25519_pub),
        ),
        (
            KEY_DEVICE_MLDSA65_PUB,
            CborValue::Bytes(&input.device_mldsa65_pub),
        ),
        (KEY_ACTOR_ID, CborValue::Bytes(&input.actor_id)),
        (
            KEY_ACTOR_ED25519_PUB,
            CborValue::Bytes(&input.actor_ed25519_pub),
        ),
        (KEY_DISPLAY_NAME, CborValue::Text(&input.display_name)),
        (KEY_SIG_DEVICE_POP, CborValue::Bytes(&input.sig_device_pop)),
        (
            KEY_SIG_DEVICE_MLDSA65_POP,
            CborValue::Bytes(&input.sig_device_mldsa65_pop),
        ),
        (KEY_SIG_ACTOR_POP, CborValue::Bytes(&input.sig_actor_pop)),
    ]))
}

pub fn decode_enrollment_claim_reply(
    bytes: &[u8],
) -> Result<EnrollmentClaimOutcome, ClientEngineError> {
    let root = decode_checked_map(bytes)?;
    let entries = expect_map(&root)?;
    Ok(EnrollmentClaimOutcome {
        request_id: req_fixed::<UUID_LEN>(entries, KEY_REQUEST_ID)?,
        tenant_id: req_fixed::<UUID_LEN>(entries, KEY_TENANT_ID)?,
        status: req_text(entries, KEY_STATUS)?.to_owned(),
        expires_at_us: req_i64(entries, KEY_EXPIRES_AT_US)?,
    })
}

pub fn encode_claim_status_request(
    request_id: &[u8; UUID_LEN],
    ts_micros: i64,
    sig_status_pop: &[u8; ED25519_SIG_LEN],
) -> Result<Vec<u8>, ClientEngineError> {
    let ts_u64 = u64::try_from(ts_micros).map_err(|_| ClientEngineError::InvalidServerResponse)?;
    encode_checked(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_REQUEST_ID, CborValue::Bytes(request_id)),
        (KEY_TS_MICROS, CborValue::Uint(ts_u64)),
        (KEY_SIG_STATUS_POP, CborValue::Bytes(sig_status_pop)),
    ]))
}

pub fn decode_claim_status_reply(bytes: &[u8]) -> Result<ClaimStatusOutcome, ClientEngineError> {
    let root = decode_checked_map(bytes)?;
    let entries = expect_map(&root)?;
    let status = match req_text(entries, KEY_STATUS)? {
        "PENDING_OWNER_APPROVAL" => ClaimStatusKind::PendingOwnerApproval,
        "APPROVED" => ClaimStatusKind::Approved,
        "REJECTED" => ClaimStatusKind::Rejected,
        "EXPIRED" => ClaimStatusKind::Expired,
        _ => return Err(ClientEngineError::InvalidServerResponse),
    };
    Ok(ClaimStatusOutcome {
        request_id: req_fixed::<UUID_LEN>(entries, KEY_REQUEST_ID)?,
        status,
        issued_cert_id: opt_fixed::<UUID_LEN>(entries, KEY_ISSUED_CERT_ID)?,
        cert_cbor: opt_bytes(entries, KEY_CERT_CBOR)?,
        owner_sig_ed25519: opt_fixed::<ED25519_SIG_LEN>(entries, KEY_OWNER_SIG_ED25519)?,
        reject_code: opt_text(entries, KEY_REJECT_CODE)?,
    })
}

/// TLS 1.3 + SPKI-pinned pre-tenant HTTP client for onboarding routes (no Bearer header).
#[derive(Clone)]
pub struct OnboardingHttpClient {
    endpoint: ParsedHttpsEndpoint,
    spki_pins: SpkiPinSet,
    connector: SslConnector,
}

impl fmt::Debug for OnboardingHttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OnboardingHttpClient")
            .field("endpoint", &self.endpoint)
            .field("spki_pins", &self.spki_pins)
            .finish()
    }
}

impl OnboardingHttpClient {
    pub fn new(
        endpoint_url: &str,
        spki_pins: SpkiPinSet,
        ca_pem_bytes: Option<&[u8]>,
    ) -> Result<Self, ClientEngineError> {
        let endpoint = validate_https_endpoint(endpoint_url)?;
        let validated_pins = SpkiPinSet::new(spki_pins.pins().to_vec())?;
        let connector = build_strict_tls13_connector(None, ca_pem_bytes)?;
        Ok(Self {
            endpoint,
            spki_pins: validated_pins,
            connector,
        })
    }

    pub async fn post_genesis_challenge(&self) -> Result<GenesisChallenge, ClientEngineError> {
        let body = encode_genesis_challenge_request()?;
        let resp = self.post_plain_cbor(ROUTE_GENESIS_CHALLENGE, &body).await?;
        decode_genesis_challenge_reply(&resp)
    }

    pub async fn post_direct_genesis(
        &self,
        input: &DirectGenesisInput,
    ) -> Result<DirectGenesisOutcome, ClientEngineError> {
        let body = encode_direct_genesis_request(input)?;
        let resp = self.post_plain_cbor(ROUTE_GENESIS_DIRECT, &body).await?;
        decode_direct_genesis_reply(&resp)
    }

    pub async fn post_claim_prepare(
        &self,
        claim_code: &str,
    ) -> Result<ClaimPreparePreview, ClientEngineError> {
        let body = encode_claim_prepare_request(claim_code)?;
        let resp = self
            .post_plain_cbor(ROUTE_GENESIS_CLAIM_PREPARE, &body)
            .await?;
        decode_claim_prepare_reply(&resp)
    }

    pub async fn post_claim_commit(
        &self,
        input: &ClaimCommitInput,
    ) -> Result<ClaimCommitOutcome, ClientEngineError> {
        let body = encode_claim_commit_request(input)?;
        let resp = self
            .post_plain_cbor(ROUTE_GENESIS_CLAIM_COMMIT, &body)
            .await?;
        decode_claim_commit_reply(&resp)
    }

    pub async fn post_enrollment_prepare(
        &self,
        join_code: &str,
    ) -> Result<JoinPreparePreview, ClientEngineError> {
        let body = encode_enrollment_prepare_request(join_code)?;
        let resp = self
            .post_plain_cbor(ROUTE_ENROLLMENT_PREPARE, &body)
            .await?;
        decode_enrollment_prepare_reply(&resp)
    }

    pub async fn post_enrollment_claim(
        &self,
        input: &EnrollmentClaimInput,
    ) -> Result<EnrollmentClaimOutcome, ClientEngineError> {
        let body = encode_enrollment_claim_request(input)?;
        let resp = self.post_plain_cbor(ROUTE_ENROLLMENT_CLAIM, &body).await?;
        decode_enrollment_claim_reply(&resp)
    }

    pub async fn post_claim_status(
        &self,
        request_id: &[u8; UUID_LEN],
        ts_micros: i64,
        sig_status_pop: &[u8; ED25519_SIG_LEN],
    ) -> Result<ClaimStatusOutcome, ClientEngineError> {
        let body = encode_claim_status_request(request_id, ts_micros, sig_status_pop)?;
        let resp = self
            .post_plain_cbor(ROUTE_ENROLLMENT_CLAIM_STATUS, &body)
            .await?;
        decode_claim_status_reply(&resp)
    }

    pub fn post_genesis_challenge_blocking(&self) -> Result<GenesisChallenge, ClientEngineError> {
        run_onboarding_rt(self.post_genesis_challenge())
    }

    pub fn post_direct_genesis_blocking(
        &self,
        input: &DirectGenesisInput,
    ) -> Result<DirectGenesisOutcome, ClientEngineError> {
        run_onboarding_rt(self.post_direct_genesis(input))
    }

    pub fn post_claim_prepare_blocking(
        &self,
        claim_code: &str,
    ) -> Result<ClaimPreparePreview, ClientEngineError> {
        run_onboarding_rt(self.post_claim_prepare(claim_code))
    }

    pub fn post_claim_commit_blocking(
        &self,
        input: &ClaimCommitInput,
    ) -> Result<ClaimCommitOutcome, ClientEngineError> {
        run_onboarding_rt(self.post_claim_commit(input))
    }

    pub fn post_enrollment_prepare_blocking(
        &self,
        join_code: &str,
    ) -> Result<JoinPreparePreview, ClientEngineError> {
        run_onboarding_rt(self.post_enrollment_prepare(join_code))
    }

    pub fn post_enrollment_claim_blocking(
        &self,
        input: &EnrollmentClaimInput,
    ) -> Result<EnrollmentClaimOutcome, ClientEngineError> {
        run_onboarding_rt(self.post_enrollment_claim(input))
    }

    pub fn post_claim_status_blocking(
        &self,
        request_id: &[u8; UUID_LEN],
        ts_micros: i64,
        sig_status_pop: &[u8; ED25519_SIG_LEN],
    ) -> Result<ClaimStatusOutcome, ClientEngineError> {
        run_onboarding_rt(self.post_claim_status(request_id, ts_micros, sig_status_pop))
    }

    async fn post_plain_cbor(
        &self,
        route: &str,
        raw_cbor: &[u8],
    ) -> Result<Vec<u8>, ClientEngineError> {
        if raw_cbor.len() > GENESIS_MAX_BODY_BYTES {
            return Err(ClientEngineError::PayloadTooLarge);
        }
        let mut tls_stream =
            connect_pinned_tls13(&self.connector, &self.endpoint, &self.spki_pins).await?;
        let uri = self.endpoint.route_path(route);
        write_pretenant_post(&mut tls_stream, &self.endpoint.host_header, &uri, raw_cbor).await?;
        let (status, body_bytes) = read_http_response(&mut tls_stream).await?;
        let _ = tls_stream.shutdown().await;
        if status == HTTP_STATUS_OK {
            return Ok(body_bytes);
        }
        Err(parse_error_response(status, &body_bytes))
    }
}

fn run_onboarding_rt<F, T>(fut: F) -> Result<T, ClientEngineError>
where
    F: std::future::Future<Output = Result<T, ClientEngineError>>,
{
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| ClientEngineError::HttpTransportFailed)?;
    rt.block_on(fut)
}

async fn write_pretenant_post(
    stream: &mut SslStream<TcpStream>,
    host_header: &str,
    uri: &str,
    body: &[u8],
) -> Result<(), ClientEngineError> {
    validate_header_component(uri)?;
    validate_header_component(host_header)?;
    if !uri.starts_with('/') || uri.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(ClientEngineError::InvalidEndpointUrl);
    }
    let head = Zeroizing::new(format!(
        "POST {uri} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Content-Type: {MEDIA_TYPE_CBOR}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    ));
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|_| ClientEngineError::HttpTransportFailed)?;
    stream
        .write_all(body)
        .await
        .map_err(|_| ClientEngineError::HttpTransportFailed)?;
    stream
        .flush()
        .await
        .map_err(|_| ClientEngineError::HttpTransportFailed)
}

fn encode_checked(root: &CborValue<'_>) -> Result<Vec<u8>, ClientEngineError> {
    let out = encode(root)?;
    if out.len() > GENESIS_MAX_BODY_BYTES {
        return Err(ClientEngineError::PayloadTooLarge);
    }
    Ok(out)
}

fn decode_checked_map(bytes: &[u8]) -> Result<CborValue<'_>, ClientEngineError> {
    if bytes.is_empty() || bytes.len() > GENESIS_MAX_BODY_BYTES {
        return Err(ClientEngineError::InvalidServerResponse);
    }
    decode_deterministic(bytes).map_err(|_| ClientEngineError::InvalidServerResponse)
}

fn expect_map<'a>(root: &'a CborValue<'a>) -> Result<MapEntries<'a>, ClientEngineError> {
    let entries = match root {
        CborValue::Map(items) => items.as_slice(),
        _ => return Err(ClientEngineError::InvalidServerResponse),
    };
    match lookup(entries, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == WIRE_SCHEMA_V1 => Ok(entries),
        _ => Err(ClientEngineError::InvalidServerResponse),
    }
}

fn lookup<'a>(entries: MapEntries<'a>, key: &str) -> Option<&'a CborValue<'a>> {
    entries
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, val)| val)
}

fn req_bytes<'a>(entries: MapEntries<'a>, key: &str) -> Result<&'a [u8], ClientEngineError> {
    match lookup(entries, key) {
        Some(CborValue::Bytes(raw)) => Ok(raw),
        _ => Err(ClientEngineError::InvalidServerResponse),
    }
}

fn req_fixed<const N: usize>(
    entries: MapEntries<'_>,
    key: &str,
) -> Result<[u8; N], ClientEngineError> {
    <[u8; N]>::try_from(req_bytes(entries, key)?)
        .map_err(|_| ClientEngineError::InvalidServerResponse)
}

fn opt_fixed<const N: usize>(
    entries: MapEntries<'_>,
    key: &str,
) -> Result<Option<[u8; N]>, ClientEngineError> {
    match lookup(entries, key) {
        None => Ok(None),
        Some(CborValue::Bytes(raw)) => <[u8; N]>::try_from(*raw)
            .map(Some)
            .map_err(|_| ClientEngineError::InvalidServerResponse),
        _ => Err(ClientEngineError::InvalidServerResponse),
    }
}

fn opt_bytes(entries: MapEntries<'_>, key: &str) -> Result<Option<Vec<u8>>, ClientEngineError> {
    match lookup(entries, key) {
        None => Ok(None),
        Some(CborValue::Bytes(raw)) => Ok(Some((*raw).to_vec())),
        _ => Err(ClientEngineError::InvalidServerResponse),
    }
}

fn req_text<'a>(entries: MapEntries<'a>, key: &str) -> Result<&'a str, ClientEngineError> {
    match lookup(entries, key) {
        Some(CborValue::Text(s)) => Ok(s),
        _ => Err(ClientEngineError::InvalidServerResponse),
    }
}

fn opt_text(entries: MapEntries<'_>, key: &str) -> Result<Option<String>, ClientEngineError> {
    match lookup(entries, key) {
        None => Ok(None),
        Some(CborValue::Text(s)) => Ok(Some((*s).to_owned())),
        _ => Err(ClientEngineError::InvalidServerResponse),
    }
}

fn req_i64(entries: MapEntries<'_>, key: &str) -> Result<i64, ClientEngineError> {
    match lookup(entries, key) {
        Some(CborValue::Uint(v)) => {
            i64::try_from(*v).map_err(|_| ClientEngineError::InvalidServerResponse)
        }
        _ => Err(ClientEngineError::InvalidServerResponse),
    }
}

fn req_u8(entries: MapEntries<'_>, key: &str) -> Result<u8, ClientEngineError> {
    match lookup(entries, key) {
        Some(CborValue::Uint(v)) => {
            u8::try_from(*v).map_err(|_| ClientEngineError::InvalidServerResponse)
        }
        _ => Err(ClientEngineError::InvalidServerResponse),
    }
}
