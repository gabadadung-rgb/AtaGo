//! Anti-abuse registration gate (`PowOnly`), stateless MAC challenge tokens,
//! IP bucket normalization with trusted proxy parsing, and unbiased 30-symbol
//! human code generation/verification (`ADR-0182`, `RFC §2-§4`).

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use zeroize::Zeroizing;

use crate::api_error::ServerError;
use crate::genesis_constants::{
    CODE_LOOKUP_LEN, CODE_SECRET_LEN, CODE_TOTAL_LEN, DOMAIN_GENESIS_CLAIM_SECRET,
    DOMAIN_GENESIS_IP_BUCKET, DOMAIN_GENESIS_POW, DOMAIN_GENESIS_POW_TOKEN,
    DOMAIN_JOIN_CODE_SECRET, HASH32_LEN, MICROS_PER_SEC, POW_CHALLENGE_TTL_SECS, POW_MAC_KEY_LEN,
    POW_MAC_KEY_ROTATION_SECS, POW_NONCE_LEN, POW_TARGET_BITS_DEFAULT, POW_TARGET_BITS_MAX,
    POW_TARGET_BITS_MIN, QR_CLAIM_PREFIX, QR_JOIN_PREFIX, UNAMBIGUOUS_CODE_ALPHABET,
    UNAMBIGUOUS_REJECTION_BOUND,
};
use crate::genesis_error::GenesisError;
use crate::payment_gateway_port::constant_time_eq;

const IPV4_BYTES: usize = 4;
const IPV6_PREFIX_BYTES: usize = 8;
const UUID_BYTES: usize = 16;
const BITS_PER_BYTE: u32 = 8;
const FILE_MODE_MASK: u32 = 0o777;
const FILE_MODE_OWNER_ONLY: u32 = 0o600;
const DUMMY_LOOKUP: &str = "2222";
const DUMMY_SECRET: &str = "22222222";

/// Registration gate operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationGateMode {
    PowOnly,
}

/// Issued stateless PoW challenge returned by `POST /v1/genesis/challenge`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PowChallenge {
    pub challenge_id: [u8; UUID_BYTES],
    pub nonce: [u8; POW_NONCE_LEN],
    pub target_bits: u8,
    pub reserved_tenant_id: [u8; UUID_BYTES],
    pub expires_at_us: i64,
    pub challenge_token: [u8; HASH32_LEN],
}

/// Proof submitted by a client to satisfy a `PowOnly` challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PowProof {
    pub challenge_id: [u8; UUID_BYTES],
    pub nonce: [u8; POW_NONCE_LEN],
    pub target_bits: u8,
    pub reserved_tenant_id: [u8; UUID_BYTES],
    pub expires_at_us: i64,
    pub challenge_token: [u8; HASH32_LEN],
    pub solution_nonce: u64,
}

/// Hexagonal port abstracting anti-abuse verification for tenant genesis.
pub trait RegistrationGatePort: Send + Sync {
    fn mode(&self) -> RegistrationGateMode;
    fn target_bits(&self) -> u8;
    fn verify_proof(
        &self,
        proof: &PowProof,
        ip_bucket_hash: &[u8; HASH32_LEN],
        now_us: i64,
    ) -> Result<(), GenesisError>;
}

/// Parses and validates a configured PoW target bit count within `[12, 26]`.
pub fn parse_pow_target_bits(raw: Option<&str>) -> Result<u8, GenesisError> {
    let Some(text) = raw else {
        return Ok(POW_TARGET_BITS_DEFAULT);
    };
    let parsed = text
        .trim()
        .parse::<u8>()
        .map_err(|_| GenesisError::InvalidInputField)?;
    if !(POW_TARGET_BITS_MIN..=POW_TARGET_BITS_MAX).contains(&parsed) {
        return Err(GenesisError::InvalidInputField);
    }
    Ok(parsed)
}

/// In-memory rotating MAC key ring for stateless PoW challenge tokens.
/// Never reads keys from production environment variables, DB, or source code.
pub struct PowMacKeyRing {
    current_key: Zeroizing<[u8; POW_MAC_KEY_LEN]>,
    prev_key: Option<Zeroizing<[u8; POW_MAC_KEY_LEN]>>,
    rotated_at_secs: i64,
    pinned_external: bool,
}

impl PowMacKeyRing {
    /// Generates a fresh random key ring anchored at `now_secs`.
    pub fn generate(now_secs: i64) -> Result<Self, ServerError> {
        let mut key = Zeroizing::new([0u8; POW_MAC_KEY_LEN]);
        openssl::rand::rand_bytes(key.as_mut()).map_err(|_| ServerError::InternalServerError)?;
        Ok(Self {
            current_key: key,
            prev_key: None,
            rotated_at_secs: now_secs,
            pinned_external: false,
        })
    }

    /// Creates a ring from explicit key material (tests or multi-node key file loader).
    pub fn from_keys(
        current: [u8; POW_MAC_KEY_LEN],
        prev: Option<[u8; POW_MAC_KEY_LEN]>,
        now_secs: i64,
    ) -> Self {
        Self {
            current_key: Zeroizing::new(current),
            prev_key: prev.map(Zeroizing::new),
            rotated_at_secs: now_secs,
            pinned_external: false,
        }
    }

    /// Loads a 32-byte workload key from a `0600`-permissioned regular file for multi-node deployments.
    pub fn from_key_file(path: &Path, now_secs: i64) -> Result<Self, GenesisError> {
        let meta = fs::symlink_metadata(path).map_err(|_| GenesisError::InvalidInputField)?;
        if !meta.is_file() {
            return Err(GenesisError::InvalidInputField);
        }
        #[cfg(unix)]
        if (meta.permissions().mode() & FILE_MODE_MASK) != FILE_MODE_OWNER_ONLY {
            return Err(GenesisError::InvalidInputField);
        }
        let expected_len =
            u64::try_from(POW_MAC_KEY_LEN).map_err(|_| GenesisError::InvalidInputField)?;
        if meta.len() != expected_len {
            return Err(GenesisError::InvalidInputField);
        }
        let bytes = Zeroizing::new(fs::read(path).map_err(|_| GenesisError::InvalidInputField)?);
        let key: [u8; POW_MAC_KEY_LEN] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| GenesisError::InvalidInputField)?;
        Ok(Self {
            current_key: Zeroizing::new(key),
            prev_key: None,
            rotated_at_secs: now_secs,
            pinned_external: true,
        })
    }

    /// Rotates `current_key` to `prev_key` once `POW_MAC_KEY_ROTATION_SECS` has elapsed.
    pub fn maybe_rotate(&mut self, now_secs: i64) -> Result<bool, ServerError> {
        if self.pinned_external {
            return Ok(false);
        }
        if now_secs.saturating_sub(self.rotated_at_secs) < POW_MAC_KEY_ROTATION_SECS {
            return Ok(false);
        }
        let mut next = Zeroizing::new([0u8; POW_MAC_KEY_LEN]);
        openssl::rand::rand_bytes(next.as_mut()).map_err(|_| ServerError::InternalServerError)?;
        let old = std::mem::replace(&mut self.current_key, next);
        self.prev_key = Some(old);
        self.rotated_at_secs = now_secs;
        Ok(true)
    }

    /// Computes a token MAC using the active key.
    pub fn sign_token(
        &self,
        challenge_id: &[u8; UUID_BYTES],
        nonce: &[u8; POW_NONCE_LEN],
        target_bits: u8,
        reserved_tenant_id: &[u8; UUID_BYTES],
        expires_at_us: i64,
        ip_bucket_hash: &[u8; HASH32_LEN],
    ) -> [u8; HASH32_LEN] {
        compute_token_mac(
            &self.current_key,
            challenge_id,
            nonce,
            target_bits,
            reserved_tenant_id,
            expires_at_us,
            ip_bucket_hash,
        )
    }

    /// Verifies a token MAC against `current_key` and optional `prev_key` in constant time.
    pub fn verify_token(&self, proof: &PowProof, ip_bucket_hash: &[u8; HASH32_LEN]) -> bool {
        let cur = compute_token_mac(
            &self.current_key,
            &proof.challenge_id,
            &proof.nonce,
            proof.target_bits,
            &proof.reserved_tenant_id,
            proof.expires_at_us,
            ip_bucket_hash,
        );
        let match_cur = constant_time_eq(&cur, &proof.challenge_token);
        let match_prev = match &self.prev_key {
            Some(prev) => {
                let mac = compute_token_mac(
                    prev,
                    &proof.challenge_id,
                    &proof.nonce,
                    proof.target_bits,
                    &proof.reserved_tenant_id,
                    proof.expires_at_us,
                    ip_bucket_hash,
                );
                constant_time_eq(&mac, &proof.challenge_token)
            }
            None => false,
        };
        match_cur || match_prev
    }
}

fn compute_token_mac(
    key: &[u8; POW_MAC_KEY_LEN],
    challenge_id: &[u8; UUID_BYTES],
    nonce: &[u8; POW_NONCE_LEN],
    target_bits: u8,
    reserved_tenant_id: &[u8; UUID_BYTES],
    expires_at_us: i64,
    ip_bucket_hash: &[u8; HASH32_LEN],
) -> [u8; HASH32_LEN] {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(DOMAIN_GENESIS_POW_TOKEN);
    hasher.update(challenge_id);
    hasher.update(nonce);
    hasher.update(&[target_bits]);
    hasher.update(reserved_tenant_id);
    hasher.update(&expires_at_us.to_be_bytes());
    hasher.update(ip_bucket_hash);
    *hasher.finalize().as_bytes()
}

/// Computes `BLAKE3("ATAGO_GENESIS_POW_V1:" || challenge_id || nonce || target_bits || reserved_tenant_id || solution_nonce_u64_be)`.
pub fn compute_pow_hash(
    challenge_id: &[u8; UUID_BYTES],
    nonce: &[u8; POW_NONCE_LEN],
    target_bits: u8,
    reserved_tenant_id: &[u8; UUID_BYTES],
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
            total = total.saturating_add(BITS_PER_BYTE);
        } else {
            return total.saturating_add(byte.leading_zeros());
        }
    }
    total
}

/// Checks whether a PoW solution hash meets or exceeds `target_bits`.
pub fn verify_pow_solution(
    challenge_id: &[u8; UUID_BYTES],
    nonce: &[u8; POW_NONCE_LEN],
    target_bits: u8,
    reserved_tenant_id: &[u8; UUID_BYTES],
    solution_nonce: u64,
) -> bool {
    if !(POW_TARGET_BITS_MIN..=POW_TARGET_BITS_MAX).contains(&target_bits) {
        return false;
    }
    let digest = compute_pow_hash(
        challenge_id,
        nonce,
        target_bits,
        reserved_tenant_id,
        solution_nonce,
    );
    leading_zero_bits(&digest) >= u32::from(target_bits)
}

/// Issues a stateless PoW challenge without writing to the database.
pub fn issue_stateless_challenge(
    keys: &PowMacKeyRing,
    challenge_id: [u8; UUID_BYTES],
    reserved_tenant_id: [u8; UUID_BYTES],
    target_bits: u8,
    ip_bucket_hash: &[u8; HASH32_LEN],
    now_us: i64,
) -> Result<PowChallenge, ServerError> {
    if !(POW_TARGET_BITS_MIN..=POW_TARGET_BITS_MAX).contains(&target_bits) {
        return Err(ServerError::Genesis(GenesisError::InvalidInputField));
    }
    let mut nonce = [0u8; POW_NONCE_LEN];
    openssl::rand::rand_bytes(&mut nonce).map_err(|_| ServerError::InternalServerError)?;
    let ttl_us = POW_CHALLENGE_TTL_SECS
        .checked_mul(MICROS_PER_SEC)
        .ok_or(ServerError::Genesis(GenesisError::InvalidInputField))?;
    let expires_at_us = now_us
        .checked_add(ttl_us)
        .ok_or(ServerError::Genesis(GenesisError::InvalidInputField))?;
    let challenge_token = keys.sign_token(
        &challenge_id,
        &nonce,
        target_bits,
        &reserved_tenant_id,
        expires_at_us,
        ip_bucket_hash,
    );
    Ok(PowChallenge {
        challenge_id,
        nonce,
        target_bits,
        reserved_tenant_id,
        expires_at_us,
        challenge_token,
    })
}

/// Verifies a stateless PoW challenge token, expiry, IP bucket binding, difficulty, and hash.
pub fn verify_stateless_challenge(
    keys: &PowMacKeyRing,
    min_target_bits: u8,
    proof: &PowProof,
    ip_bucket_hash: &[u8; HASH32_LEN],
    now_us: i64,
) -> Result<(), GenesisError> {
    if proof.expires_at_us <= now_us {
        return Err(GenesisError::PowInvalidOrExpired);
    }
    if proof.target_bits < min_target_bits || proof.target_bits > POW_TARGET_BITS_MAX {
        return Err(GenesisError::PowInvalidOrExpired);
    }
    let mac_ok = keys.verify_token(proof, ip_bucket_hash);
    if !mac_ok {
        return Err(GenesisError::PowInvalidOrExpired);
    }
    if !verify_pow_solution(
        &proof.challenge_id,
        &proof.nonce,
        proof.target_bits,
        &proof.reserved_tenant_id,
        proof.solution_nonce,
    ) {
        return Err(GenesisError::PowInvalidOrExpired);
    }
    Ok(())
}

/// Normalized IP bucket (IPv4 `/32`, IPv6 `/64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpBucket {
    V4([u8; IPV4_BYTES]),
    V6Prefix([u8; IPV6_PREFIX_BYTES]),
}

/// Normalizes an IP address into `/32` for IPv4 or `/64` for IPv6.
pub fn normalize_ip_bucket(ip: IpAddr) -> IpBucket {
    match ip {
        IpAddr::V4(v4) => IpBucket::V4(v4.octets()),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return IpBucket::V4(mapped.octets());
            }
            let octets = v6.octets();
            let mut prefix = [0u8; IPV6_PREFIX_BYTES];
            if let Some(src) = octets.get(..IPV6_PREFIX_BYTES) {
                prefix.copy_from_slice(src);
            }
            IpBucket::V6Prefix(prefix)
        }
    }
}

/// Computes the domain-separated 32-byte rate-limit and PoW IP bucket hash.
pub fn hash_ip_bucket(ip: IpAddr) -> [u8; HASH32_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_GENESIS_IP_BUCKET);
    match normalize_ip_bucket(ip) {
        IpBucket::V4(bytes) => {
            hasher.update(&[4u8]);
            hasher.update(&bytes);
        }
        IpBucket::V6Prefix(prefix) => {
            hasher.update(&[6u8]);
            hasher.update(&prefix);
        }
    }
    *hasher.finalize().as_bytes()
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum IpCidr {
    V4 { addr: u32, prefix: u8 },
    V6 { addr: u128, prefix: u8 },
}

impl IpCidr {
    fn parse(raw: &str) -> Result<Self, GenesisError> {
        let trimmed = raw.trim();
        let (ip_str, prefix_opt) = match trimmed.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (trimmed, None),
        };
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| GenesisError::InvalidInputField)?;
        match ip {
            IpAddr::V4(v4) => Self::parse_v4(v4, prefix_opt),
            IpAddr::V6(v6) => Self::parse_v6(v6, prefix_opt),
        }
    }

    fn parse_v4(v4: Ipv4Addr, prefix_opt: Option<&str>) -> Result<Self, GenesisError> {
        let max_bits = 32u8;
        let prefix = match prefix_opt {
            Some(p) => p
                .parse::<u8>()
                .map_err(|_| GenesisError::InvalidInputField)?,
            None => max_bits,
        };
        if prefix > max_bits {
            return Err(GenesisError::InvalidInputField);
        }
        Ok(Self::V4 {
            addr: u32::from(v4),
            prefix,
        })
    }

    fn parse_v6(v6: Ipv6Addr, prefix_opt: Option<&str>) -> Result<Self, GenesisError> {
        let max_bits = 128u8;
        let prefix = match prefix_opt {
            Some(p) => p
                .parse::<u8>()
                .map_err(|_| GenesisError::InvalidInputField)?,
            None => max_bits,
        };
        if prefix > max_bits {
            return Err(GenesisError::InvalidInputField);
        }
        Ok(Self::V6 {
            addr: u128::from(v6),
            prefix,
        })
    }

    fn matches(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { addr, prefix }, IpAddr::V4(v4)) => Self::match_v4(*addr, *prefix, v4),
            (Self::V4 { addr, prefix }, IpAddr::V6(v6)) => v6
                .to_ipv4_mapped()
                .is_some_and(|v4| Self::match_v4(*addr, *prefix, v4)),
            (Self::V6 { addr, prefix }, IpAddr::V6(v6)) => {
                if *prefix == 0 {
                    return true;
                }
                let mask = u128::MAX
                    .checked_shl(u32::from(128u8.saturating_sub(*prefix)))
                    .unwrap_or(0);
                (u128::from(v6) & mask) == (*addr & mask)
            }
            _ => false,
        }
    }

    fn match_v4(addr: u32, prefix: u8, v4: Ipv4Addr) -> bool {
        if prefix == 0 {
            return true;
        }
        let mask = u32::MAX
            .checked_shl(u32::from(32u8.saturating_sub(prefix)))
            .unwrap_or(0);
        (u32::from(v4) & mask) == (addr & mask)
    }
}

/// Allowlist of reverse proxies permitted to supply `X-Forwarded-For`.
/// Defaults to empty (ignores `X-Forwarded-For` from untrusted peers).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedProxies {
    cidrs: Vec<IpCidr>,
}

impl TrustedProxies {
    /// Empty trust set: always uses the direct peer address.
    pub fn empty() -> Self {
        Self { cidrs: Vec::new() }
    }

    /// Parses comma-separated IP or CIDR entries (e.g. `"10.0.0.0/8,::1"`).
    pub fn parse_csv(raw: &str) -> Result<Self, GenesisError> {
        let mut cidrs = Vec::new();
        for part in raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            cidrs.push(IpCidr::parse(trimmed)?);
        }
        Ok(Self { cidrs })
    }

    /// Returns `true` when `ip` matches any configured trusted proxy CIDR.
    pub fn is_trusted(&self, ip: IpAddr) -> bool {
        self.cidrs.iter().any(|cidr| cidr.matches(ip))
    }

    /// Resolves the effective client IP from `direct_peer` and optional `X-Forwarded-For`.
    /// Evaluates `X-Forwarded-For` strictly right-to-left only when `direct_peer` is trusted.
    pub fn resolve_client_ip(&self, direct_peer: IpAddr, x_forwarded_for: Option<&str>) -> IpAddr {
        if !self.is_trusted(direct_peer) {
            return direct_peer;
        }
        let Some(xff) = x_forwarded_for else {
            return direct_peer;
        };
        let mut chosen = direct_peer;
        for part in xff.split(',').rev() {
            let Ok(hop) = part.trim().parse::<IpAddr>() else {
                break;
            };
            chosen = hop;
            if !self.is_trusted(hop) {
                return hop;
            }
        }
        chosen
    }
}

/// Generates an unambiguous 12-symbol human code (`<lookup_4><secret_8>`) using
/// unbiased CSPRNG rejection sampling over the 30-symbol alphabet.
pub fn generate_human_code() -> Result<(String, String), ServerError> {
    let mut out = Vec::with_capacity(CODE_TOTAL_LEN);
    let mut buf = Zeroizing::new([0u8; 32]);
    while out.len() < CODE_TOTAL_LEN {
        openssl::rand::rand_bytes(buf.as_mut()).map_err(|_| ServerError::InternalServerError)?;
        for &byte in buf.iter() {
            if byte >= UNAMBIGUOUS_REJECTION_BOUND {
                continue;
            }
            let idx = usize::from(byte % 30);
            if let Some(&ch) = UNAMBIGUOUS_CODE_ALPHABET.get(idx) {
                out.push(ch);
            }
            if out.len() == CODE_TOTAL_LEN {
                break;
            }
        }
    }
    let full = String::from_utf8(out)
        .map_err(|_| ServerError::Genesis(GenesisError::InvalidInputField))?;
    let (lookup, secret) = full
        .split_at_checked(CODE_LOOKUP_LEN)
        .ok_or(ServerError::Genesis(GenesisError::InvalidInputField))?;
    Ok((lookup.to_owned(), secret.to_owned()))
}

/// Formats a 12-symbol code as `XXXX-XXXX-XXXX` for human display.
pub fn format_display_code(lookup: &str, secret: &str) -> Result<String, GenesisError> {
    if lookup.len() != CODE_LOOKUP_LEN || secret.len() != CODE_SECRET_LEN {
        return Err(GenesisError::InvalidInputField);
    }
    let (s1, s2) = secret
        .split_at_checked(4)
        .ok_or(GenesisError::InvalidInputField)?;
    Ok(format!("{lookup}-{s1}-{s2}"))
}

/// Normalizes a user-supplied code (trim, strip `-`, uppercase) and splits `(lookup_4, secret_8)`.
/// Rejects any symbol outside `UNAMBIGUOUS_CODE_ALPHABET` without remapping.
pub fn normalize_human_code(raw: &str) -> Result<(String, String), GenesisError> {
    let mut cleaned = String::with_capacity(CODE_TOTAL_LEN);
    for ch in raw.trim().chars() {
        if ch == '-' {
            continue;
        }
        let upper = ch.to_ascii_uppercase();
        let is_valid = upper.is_ascii() && UNAMBIGUOUS_CODE_ALPHABET.contains(&(upper as u8));
        if !is_valid {
            return Err(GenesisError::InvalidInputField);
        }
        cleaned.push(upper);
    }
    if cleaned.len() != CODE_TOTAL_LEN {
        return Err(GenesisError::InvalidInputField);
    }
    let (lookup, secret) = cleaned
        .split_at_checked(CODE_LOOKUP_LEN)
        .ok_or(GenesisError::InvalidInputField)?;
    Ok((lookup.to_owned(), secret.to_owned()))
}

/// Computes `BLAKE3("ATAGO_GENESIS_CLAIM_V1:" || lookup_4 || secret_8)`.
pub fn compute_claim_secret_hash(lookup: &str, secret: &str) -> [u8; HASH32_LEN] {
    compute_secret_hash(DOMAIN_GENESIS_CLAIM_SECRET, lookup, secret)
}

/// Computes `BLAKE3("ATAGO_JOIN_CODE_V1:" || lookup_4 || secret_8)`.
pub fn compute_join_secret_hash(lookup: &str, secret: &str) -> [u8; HASH32_LEN] {
    compute_secret_hash(DOMAIN_JOIN_CODE_SECRET, lookup, secret)
}

fn compute_secret_hash(domain: &[u8], lookup: &str, secret: &str) -> [u8; HASH32_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(lookup.as_bytes());
    hasher.update(secret.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Verifies a code secret hash in constant time without short-circuiting.
pub fn verify_secret_hash_ct(
    expected_hash: &[u8; HASH32_LEN],
    candidate_hash: &[u8; HASH32_LEN],
) -> bool {
    constant_time_eq(expected_hash, candidate_hash)
}

/// Executes a dummy hash + constant-time comparison when a lookup row is missing.
pub fn verify_dummy_claim_hash(candidate_hash: &[u8; HASH32_LEN]) -> bool {
    let dummy = compute_claim_secret_hash(DUMMY_LOOKUP, DUMMY_SECRET);
    let _ = constant_time_eq(&dummy, candidate_hash);
    false
}

/// Executes a dummy hash + constant-time comparison when a join-code lookup row is missing.
pub fn verify_dummy_join_hash(candidate_hash: &[u8; HASH32_LEN]) -> bool {
    let dummy = compute_join_secret_hash(DUMMY_LOOKUP, DUMMY_SECRET);
    let _ = constant_time_eq(&dummy, candidate_hash);
    false
}

/// Formats a zero-hex claim QR URI (`atago://claim?v=1&c=<12>`).
pub fn format_claim_qr(lookup: &str, secret: &str) -> Result<String, GenesisError> {
    if lookup.len() != CODE_LOOKUP_LEN || secret.len() != CODE_SECRET_LEN {
        return Err(GenesisError::InvalidInputField);
    }
    Ok(format!("{QR_CLAIM_PREFIX}{lookup}{secret}"))
}

/// Formats a zero-hex join QR URI (`atago://join?v=1&c=<12>`).
pub fn format_join_qr(lookup: &str, secret: &str) -> Result<String, GenesisError> {
    if lookup.len() != CODE_LOOKUP_LEN || secret.len() != CODE_SECRET_LEN {
        return Err(GenesisError::InvalidInputField);
    }
    Ok(format!("{QR_JOIN_PREFIX}{lookup}{secret}"))
}
