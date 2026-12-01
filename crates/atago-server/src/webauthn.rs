//! Strict WebAuthn / FIDO2 assertion and COSE public key verifier (SAD 6.2, ADR-0128).
//!
//! Enforces `userVerification = required` (`UP` + `UV` flags), `rpIdHash`, exact origin,
//! single-use challenge matching, monotonic `signCount` anti-rollback, and strict
//! `ES256` (P-256) or `EdDSA` (Ed25519) signature verification without adding external crates.

use std::collections::BTreeSet;

use atago_core::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN, HASH_LEN};
use atago_core::signature::verify_ed25519;
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::ecdsa::EcdsaSig;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::sha::sha256;
use openssl::sign::Verifier;

use crate::api_error::ServerError;

pub const COSE_ALG_ES256: i32 = -7;
pub const COSE_ALG_EDDSA: i32 = -8;

pub const MIN_AUTH_DATA_LEN: usize = 37;
pub const MAX_AUTH_DATA_LEN: usize = 4_096;
pub const MAX_CLIENT_DATA_JSON_LEN: usize = 4_096;
pub const MAX_COSE_PUBKEY_LEN: usize = 512;
pub const MIN_COSE_PUBKEY_LEN: usize = 16;
pub const MAX_FIDO2_SIG_LEN: usize = 256;
pub const MIN_FIDO2_SIG_LEN: usize = 64;

const AUTH_FLAG_UP: u8 = 0x01;
const AUTH_FLAG_UV: u8 = 0x04;
const P256_COORD_LEN: usize = 32;
const P256_UNCOMPRESSED_PREFIX: u8 = 0x04;
const WEBAUTHN_GET_TYPE: &str = "webauthn.get";
const CHALLENGE_BYTES_LEN: usize = HASH_LEN;

const COSE_LABEL_KTY: i64 = 1;
const COSE_LABEL_ALG: i64 = 3;
const COSE_LABEL_CRV: i64 = -1;
const COSE_LABEL_X: i64 = -2;
const COSE_LABEL_Y: i64 = -3;

const COSE_KTY_OKP: i64 = 1;
const COSE_KTY_EC2: i64 = 2;
const COSE_CRV_P256: i64 = 1;
const COSE_CRV_ED25519: i64 = 6;

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoseAlg {
    Es256,
    EdDsa,
}

impl CoseAlg {
    pub const fn as_i32(self) -> i32 {
        match self {
            Self::Es256 => COSE_ALG_ES256,
            Self::EdDsa => COSE_ALG_EDDSA,
        }
    }

    pub fn from_i32(raw: i32) -> Result<Self, ServerError> {
        match raw {
            COSE_ALG_ES256 => Ok(Self::Es256),
            COSE_ALG_EDDSA => Ok(Self::EdDsa),
            _ => Err(ServerError::InvalidWebAuthnCredential),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedCoseKey {
    Es256 {
        x: [u8; P256_COORD_LEN],
        y: [u8; P256_COORD_LEN],
    },
    EdDsa {
        pub_key: [u8; ED25519_PUBKEY_LEN],
    },
}

impl ParsedCoseKey {
    pub const fn alg(&self) -> CoseAlg {
        match self {
            Self::Es256 { .. } => CoseAlg::Es256,
            Self::EdDsa { .. } => CoseAlg::EdDsa,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAuthnCredential {
    pub credential_id: Vec<u8>,
    pub cose_pubkey: Vec<u8>,
    pub alg: CoseAlg,
    pub sign_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAssertion {
    pub sign_count: u32,
    pub user_verified: bool,
    pub authenticator_data: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Validates and parses a COSE public key (`ES256` P-256 or `EdDSA` Ed25519).
pub fn parse_cose_pubkey(raw: &[u8]) -> Result<ParsedCoseKey, ServerError> {
    if !(MIN_COSE_PUBKEY_LEN..=MAX_COSE_PUBKEY_LEN).contains(&raw.len()) {
        return Err(ServerError::InvalidWebAuthnCredential);
    }
    let mut cursor = CborSlice::new(raw);
    let pairs = cursor.read_int_map()?;
    if !cursor.is_empty() {
        return Err(ServerError::InvalidWebAuthnCredential);
    }
    let kty = find_int_val(&pairs, COSE_LABEL_KTY)?;
    let alg = find_int_val(&pairs, COSE_LABEL_ALG)?;
    let crv = find_int_val(&pairs, COSE_LABEL_CRV)?;
    let x_bytes = find_bstr_val(&pairs, COSE_LABEL_X)?;

    match (kty, alg, crv) {
        (COSE_KTY_EC2, -7, COSE_CRV_P256) => {
            if pairs.len() != 5 {
                return Err(ServerError::InvalidWebAuthnCredential);
            }
            let y_bytes = find_bstr_val(&pairs, COSE_LABEL_Y)?;
            let x = <[u8; P256_COORD_LEN]>::try_from(x_bytes)
                .map_err(|_| ServerError::InvalidWebAuthnCredential)?;
            let y = <[u8; P256_COORD_LEN]>::try_from(y_bytes)
                .map_err(|_| ServerError::InvalidWebAuthnCredential)?;
            let _ = build_p256_pkey(&x, &y)?;
            Ok(ParsedCoseKey::Es256 { x, y })
        }
        (COSE_KTY_OKP, -8, COSE_CRV_ED25519) => {
            if pairs.len() != 4 {
                return Err(ServerError::InvalidWebAuthnCredential);
            }
            let pub_key = <[u8; ED25519_PUBKEY_LEN]>::try_from(x_bytes)
                .map_err(|_| ServerError::InvalidWebAuthnCredential)?;
            atago_core::signature::validate_ed25519_enrollment_key(&pub_key)
                .map_err(|_| ServerError::InvalidWebAuthnCredential)?;
            Ok(ParsedCoseKey::EdDsa { pub_key })
        }
        _ => Err(ServerError::InvalidWebAuthnCredential),
    }
}

/// Verifies a FIDO2 `webauthn.get` assertion strictly with `userVerification = required`.
pub fn verify_fido2_assertion(
    cred: &WebAuthnCredential,
    expected_rp_id: &str,
    expected_origin: &str,
    expected_challenge: &[u8; CHALLENGE_BYTES_LEN],
    authenticator_data: &[u8],
    client_data_json: &[u8],
    signature: &[u8],
) -> Result<VerifiedAssertion, ServerError> {
    let parsed_key = parse_cose_pubkey(&cred.cose_pubkey)?;
    if parsed_key.alg() != cred.alg {
        return Err(ServerError::InvalidWebAuthnCredential);
    }
    let sign_count = validate_auth_data(expected_rp_id, authenticator_data, cred.sign_count)?;
    validate_client_data_json(expected_origin, expected_challenge, client_data_json)?;
    verify_assertion_signature(&parsed_key, authenticator_data, client_data_json, signature)?;
    Ok(VerifiedAssertion {
        sign_count,
        user_verified: true,
        authenticator_data: authenticator_data.to_vec(),
        client_data_json: client_data_json.to_vec(),
        signature: signature.to_vec(),
    })
}

fn validate_auth_data(
    expected_rp_id: &str,
    auth_data: &[u8],
    stored_sign_count: u32,
) -> Result<u32, ServerError> {
    if expected_rp_id.trim().is_empty()
        || !(MIN_AUTH_DATA_LEN..=MAX_AUTH_DATA_LEN).contains(&auth_data.len())
    {
        return Err(ServerError::InvalidFido2Assertion);
    }
    let rp_hash = sha256(expected_rp_id.as_bytes());
    let actual_rp_hash = auth_data
        .get(..HASH_LEN)
        .ok_or(ServerError::InvalidFido2Assertion)?;
    if actual_rp_hash != rp_hash {
        return Err(ServerError::InvalidFido2Assertion);
    }
    let flags = *auth_data
        .get(HASH_LEN)
        .ok_or(ServerError::InvalidFido2Assertion)?;
    if (flags & AUTH_FLAG_UP) == 0 || (flags & AUTH_FLAG_UV) == 0 {
        return Err(ServerError::InvalidFido2Assertion);
    }
    let count_slice = auth_data
        .get(33..MIN_AUTH_DATA_LEN)
        .ok_or(ServerError::InvalidFido2Assertion)?;
    let count_arr =
        <[u8; 4]>::try_from(count_slice).map_err(|_| ServerError::InvalidFido2Assertion)?;
    let new_count = u32::from_be_bytes(count_arr);
    if (stored_sign_count > 0 || new_count > 0) && new_count <= stored_sign_count {
        return Err(ServerError::InvalidFido2Assertion);
    }
    Ok(new_count)
}

fn validate_client_data_json(
    expected_origin: &str,
    expected_challenge: &[u8; CHALLENGE_BYTES_LEN],
    client_data_json: &[u8],
) -> Result<(), ServerError> {
    if client_data_json.len() < 2 || client_data_json.len() > MAX_CLIENT_DATA_JSON_LEN {
        return Err(ServerError::InvalidFido2Assertion);
    }
    let text =
        std::str::from_utf8(client_data_json).map_err(|_| ServerError::InvalidFido2Assertion)?;
    let fields = parse_flat_json_object(text)?;
    let type_val = fields
        .iter()
        .find(|(k, _)| k == "type")
        .map(|(_, v)| v.as_str())
        .ok_or(ServerError::InvalidFido2Assertion)?;
    if type_val != JsonFieldVal::Str(WEBAUTHN_GET_TYPE) {
        return Err(ServerError::InvalidFido2Assertion);
    }
    let ch_val = fields
        .iter()
        .find(|(k, _)| k == "challenge")
        .map(|(_, v)| v.as_str())
        .ok_or(ServerError::InvalidFido2Assertion)?;
    let expected_ch = base64url_encode_nopad(expected_challenge);
    if ch_val != JsonFieldVal::Str(&expected_ch) {
        return Err(ServerError::InvalidFido2Assertion);
    }
    let origin_val = fields
        .iter()
        .find(|(k, _)| k == "origin")
        .map(|(_, v)| v.as_str())
        .ok_or(ServerError::InvalidFido2Assertion)?;
    if origin_val != JsonFieldVal::Str(expected_origin) {
        return Err(ServerError::InvalidFido2Assertion);
    }
    if let Some((_, cross)) = fields.iter().find(|(k, _)| k == "crossOrigin") {
        if cross.as_str() != JsonFieldVal::Bool(false) {
            return Err(ServerError::InvalidFido2Assertion);
        }
    }
    Ok(())
}

fn verify_assertion_signature(
    parsed_key: &ParsedCoseKey,
    authenticator_data: &[u8],
    client_data_json: &[u8],
    signature: &[u8],
) -> Result<(), ServerError> {
    if !(MIN_FIDO2_SIG_LEN..=MAX_FIDO2_SIG_LEN).contains(&signature.len()) {
        return Err(ServerError::InvalidFido2Assertion);
    }
    let client_hash = sha256(client_data_json);
    let mut signed = Vec::with_capacity(authenticator_data.len() + client_hash.len());
    signed.extend_from_slice(authenticator_data);
    signed.extend_from_slice(&client_hash);

    match parsed_key {
        ParsedCoseKey::Es256 { x, y } => {
            let _ =
                EcdsaSig::from_der(signature).map_err(|_| ServerError::InvalidFido2Assertion)?;
            let pkey = build_p256_pkey(x, y)?;
            let mut verifier = Verifier::new(MessageDigest::sha256(), &pkey)
                .map_err(|_| ServerError::InvalidFido2Assertion)?;
            verifier
                .update(&signed)
                .map_err(|_| ServerError::InvalidFido2Assertion)?;
            let ok = verifier
                .verify(signature)
                .map_err(|_| ServerError::InvalidFido2Assertion)?;
            if ok {
                Ok(())
            } else {
                Err(ServerError::InvalidFido2Assertion)
            }
        }
        ParsedCoseKey::EdDsa { pub_key } => {
            let sig_fixed = <[u8; ED25519_SIG_LEN]>::try_from(signature)
                .map_err(|_| ServerError::InvalidFido2Assertion)?;
            verify_ed25519(pub_key, &signed, &sig_fixed)
                .map_err(|_| ServerError::InvalidFido2Assertion)
        }
    }
}

fn build_p256_pkey(
    x: &[u8; P256_COORD_LEN],
    y: &[u8; P256_COORD_LEN],
) -> Result<PKey<openssl::pkey::Public>, ServerError> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)
        .map_err(|_| ServerError::InvalidWebAuthnCredential)?;
    let mut sec1 = [0u8; 1 + P256_COORD_LEN * 2];
    if let Some(first) = sec1.first_mut() {
        *first = P256_UNCOMPRESSED_PREFIX;
    }
    if let Some(dest) = sec1.get_mut(1..1 + P256_COORD_LEN) {
        dest.copy_from_slice(x);
    }
    if let Some(dest) = sec1.get_mut(1 + P256_COORD_LEN..) {
        dest.copy_from_slice(y);
    }
    let mut ctx = BigNumContext::new().map_err(|_| ServerError::InvalidWebAuthnCredential)?;
    let point = EcPoint::from_bytes(&group, &sec1, &mut ctx)
        .map_err(|_| ServerError::InvalidWebAuthnCredential)?;
    let mut bn_x = BigNum::from_slice(x).map_err(|_| ServerError::InvalidWebAuthnCredential)?;
    let mut bn_y = BigNum::from_slice(y).map_err(|_| ServerError::InvalidWebAuthnCredential)?;
    let ec_pub = EcKey::from_public_key_affine_coordinates(&group, &bn_x, &bn_y)
        .map_err(|_| ServerError::InvalidWebAuthnCredential)?;
    ec_pub
        .check_key()
        .map_err(|_| ServerError::InvalidWebAuthnCredential)?;
    let _ = (&point, &mut bn_x, &mut bn_y);
    PKey::from_ec_key(ec_pub).map_err(|_| ServerError::InvalidWebAuthnCredential)
}

pub fn base64url_encode_nopad(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut idx = 0usize;
    while idx < input.len() {
        let b0 = input.get(idx).copied().unwrap_or(0);
        let b1 = input.get(idx + 1).copied();
        let b2 = input.get(idx + 2).copied();
        let n =
            ((b0 as usize) << 16) | ((b1.unwrap_or(0) as usize) << 8) | (b2.unwrap_or(0) as usize);
        if let Some(ch) = B64URL_ALPHABET.get((n >> 18) & 0x3f) {
            out.push(*ch as char);
        }
        if let Some(ch) = B64URL_ALPHABET.get((n >> 12) & 0x3f) {
            out.push(*ch as char);
        }
        if b1.is_some() {
            if let Some(ch) = B64URL_ALPHABET.get((n >> 6) & 0x3f) {
                out.push(*ch as char);
            }
        }
        if b2.is_some() {
            if let Some(ch) = B64URL_ALPHABET.get(n & 0x3f) {
                out.push(*ch as char);
            }
        }
        idx += 3;
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CoseVal<'a> {
    Int(i64),
    Bytes(&'a [u8]),
}

fn find_int_val(pairs: &[(i64, CoseVal<'_>)], label: i64) -> Result<i64, ServerError> {
    match pairs.iter().find(|(k, _)| *k == label).map(|(_, v)| v) {
        Some(CoseVal::Int(v)) => Ok(*v),
        _ => Err(ServerError::InvalidWebAuthnCredential),
    }
}

fn find_bstr_val<'a>(pairs: &[(i64, CoseVal<'a>)], label: i64) -> Result<&'a [u8], ServerError> {
    match pairs.iter().find(|(k, _)| *k == label).map(|(_, v)| v) {
        Some(CoseVal::Bytes(b)) => Ok(b),
        _ => Err(ServerError::InvalidWebAuthnCredential),
    }
}

struct CborSlice<'a> {
    rest: &'a [u8],
}

impl<'a> CborSlice<'a> {
    const fn new(rest: &'a [u8]) -> Self {
        Self { rest }
    }

    const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    fn read_byte(&mut self) -> Result<u8, ServerError> {
        let (first, tail) = self
            .rest
            .split_first()
            .ok_or(ServerError::InvalidWebAuthnCredential)?;
        self.rest = tail;
        Ok(*first)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], ServerError> {
        let head = self
            .rest
            .get(..len)
            .ok_or(ServerError::InvalidWebAuthnCredential)?;
        let tail = self
            .rest
            .get(len..)
            .ok_or(ServerError::InvalidWebAuthnCredential)?;
        self.rest = tail;
        Ok(head)
    }

    fn read_arg(&mut self, ai: u8) -> Result<u64, ServerError> {
        match ai {
            0..=23 => Ok(u64::from(ai)),
            24 => {
                let v = u64::from(self.read_byte()?);
                if v < 24 {
                    return Err(ServerError::InvalidWebAuthnCredential);
                }
                Ok(v)
            }
            25 => {
                let raw = self.read_exact(2)?;
                let arr =
                    <[u8; 2]>::try_from(raw).map_err(|_| ServerError::InvalidWebAuthnCredential)?;
                let v = u64::from(u16::from_be_bytes(arr));
                if v <= u64::from(u8::MAX) {
                    return Err(ServerError::InvalidWebAuthnCredential);
                }
                Ok(v)
            }
            26 => {
                let raw = self.read_exact(4)?;
                let arr =
                    <[u8; 4]>::try_from(raw).map_err(|_| ServerError::InvalidWebAuthnCredential)?;
                let v = u64::from(u32::from_be_bytes(arr));
                if v <= u64::from(u16::MAX) {
                    return Err(ServerError::InvalidWebAuthnCredential);
                }
                Ok(v)
            }
            27 => {
                let raw = self.read_exact(8)?;
                let arr =
                    <[u8; 8]>::try_from(raw).map_err(|_| ServerError::InvalidWebAuthnCredential)?;
                let v = u64::from_be_bytes(arr);
                if v <= u64::from(u32::MAX) {
                    return Err(ServerError::InvalidWebAuthnCredential);
                }
                Ok(v)
            }
            _ => Err(ServerError::InvalidWebAuthnCredential),
        }
    }

    fn read_int(&mut self) -> Result<i64, ServerError> {
        let head = self.read_byte()?;
        let major = head >> 5;
        let ai = head & 0x1f;
        let mag = self.read_arg(ai)?;
        match major {
            0 => i64::try_from(mag).map_err(|_| ServerError::InvalidWebAuthnCredential),
            1 => {
                let m = i64::try_from(mag).map_err(|_| ServerError::InvalidWebAuthnCredential)?;
                (-1_i64)
                    .checked_sub(m)
                    .ok_or(ServerError::InvalidWebAuthnCredential)
            }
            _ => Err(ServerError::InvalidWebAuthnCredential),
        }
    }

    fn read_val(&mut self) -> Result<CoseVal<'a>, ServerError> {
        let head = *self
            .rest
            .first()
            .ok_or(ServerError::InvalidWebAuthnCredential)?;
        let major = head >> 5;
        match major {
            0 | 1 => self.read_int().map(CoseVal::Int),
            2 => {
                let _ = self.read_byte()?;
                let len_u64 = self.read_arg(head & 0x1f)?;
                let len =
                    usize::try_from(len_u64).map_err(|_| ServerError::InvalidWebAuthnCredential)?;
                if len > MAX_COSE_PUBKEY_LEN {
                    return Err(ServerError::InvalidWebAuthnCredential);
                }
                self.read_exact(len).map(CoseVal::Bytes)
            }
            _ => Err(ServerError::InvalidWebAuthnCredential),
        }
    }

    fn read_int_map(&mut self) -> Result<Vec<(i64, CoseVal<'a>)>, ServerError> {
        let head = self.read_byte()?;
        if (head >> 5) != 5 {
            return Err(ServerError::InvalidWebAuthnCredential);
        }
        let count_u64 = self.read_arg(head & 0x1f)?;
        let count =
            usize::try_from(count_u64).map_err(|_| ServerError::InvalidWebAuthnCredential)?;
        if !(4..=8).contains(&count) {
            return Err(ServerError::InvalidWebAuthnCredential);
        }
        let mut seen = BTreeSet::new();
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            let key = self.read_int()?;
            if !seen.insert(key) {
                return Err(ServerError::InvalidWebAuthnCredential);
            }
            let val = self.read_val()?;
            items.push((key, val));
        }
        Ok(items)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OwnedJsonVal {
    Str(String),
    Bool(bool),
    Other,
}

impl OwnedJsonVal {
    fn as_str(&self) -> JsonFieldVal<'_> {
        match self {
            Self::Str(s) => JsonFieldVal::Str(s.as_str()),
            Self::Bool(b) => JsonFieldVal::Bool(*b),
            Self::Other => JsonFieldVal::Other,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JsonFieldVal<'a> {
    Str(&'a str),
    Bool(bool),
    Other,
}

fn skip_ws(bytes: &[u8], mut idx: usize) -> usize {
    while let Some(b) = bytes.get(idx) {
        if matches!(*b, b' ' | b'\t' | b'\r' | b'\n') {
            idx += 1;
        } else {
            break;
        }
    }
    idx
}

fn parse_json_string(bytes: &[u8], start: usize) -> Result<(String, usize), ServerError> {
    if bytes.get(start).copied() != Some(b'"') {
        return Err(ServerError::InvalidFido2Assertion);
    }
    let mut idx = start + 1;
    let mut out = String::new();
    while let Some(&b) = bytes.get(idx) {
        if b == b'"' {
            return Ok((out, idx + 1));
        }
        if b == b'\\' {
            idx += 1;
            let esc = *bytes.get(idx).ok_or(ServerError::InvalidFido2Assertion)?;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                _ => return Err(ServerError::InvalidFido2Assertion),
            }
            idx += 1;
            continue;
        }
        if b < 0x20 {
            return Err(ServerError::InvalidFido2Assertion);
        }
        let rest_str =
            std::str::from_utf8(bytes.get(idx..).ok_or(ServerError::InvalidFido2Assertion)?)
                .map_err(|_| ServerError::InvalidFido2Assertion)?;
        let ch = rest_str
            .chars()
            .next()
            .ok_or(ServerError::InvalidFido2Assertion)?;
        out.push(ch);
        idx += ch.len_utf8();
    }
    Err(ServerError::InvalidFido2Assertion)
}

fn skip_json_value(bytes: &[u8], start: usize) -> Result<(OwnedJsonVal, usize), ServerError> {
    let idx = skip_ws(bytes, start);
    let b = *bytes.get(idx).ok_or(ServerError::InvalidFido2Assertion)?;
    if b == b'"' {
        let (s, next) = parse_json_string(bytes, idx)?;
        return Ok((OwnedJsonVal::Str(s), next));
    }
    if bytes.get(idx..idx + 4) == Some(b"true") {
        return Ok((OwnedJsonVal::Bool(true), idx + 4));
    }
    if bytes.get(idx..idx + 5) == Some(b"false") {
        return Ok((OwnedJsonVal::Bool(false), idx + 5));
    }
    if bytes.get(idx..idx + 4) == Some(b"null") {
        return Ok((OwnedJsonVal::Other, idx + 4));
    }
    if b == b'{' || b == b'[' {
        let mut depth = 0usize;
        let mut cur = idx;
        while let Some(&ch) = bytes.get(cur) {
            if ch == b'"' {
                let (_, after) = parse_json_string(bytes, cur)?;
                cur = after;
                continue;
            }
            if ch == b'{' || ch == b'[' {
                depth += 1;
            } else if ch == b'}' || ch == b']' {
                depth = depth.saturating_sub(1);
                cur += 1;
                if depth == 0 {
                    return Ok((OwnedJsonVal::Other, cur));
                }
                continue;
            }
            cur += 1;
        }
        return Err(ServerError::InvalidFido2Assertion);
    }
    let mut cur = idx;
    while let Some(&ch) = bytes.get(cur) {
        if matches!(ch, b',' | b'}' | b' ' | b'\t' | b'\r' | b'\n') {
            break;
        }
        cur += 1;
    }
    if cur == idx {
        return Err(ServerError::InvalidFido2Assertion);
    }
    Ok((OwnedJsonVal::Other, cur))
}

fn parse_flat_json_object(text: &str) -> Result<Vec<(String, OwnedJsonVal)>, ServerError> {
    let bytes = text.as_bytes();
    let mut idx = skip_ws(bytes, 0);
    if bytes.get(idx).copied() != Some(b'{') {
        return Err(ServerError::InvalidFido2Assertion);
    }
    idx = skip_ws(bytes, idx + 1);
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    if bytes.get(idx).copied() == Some(b'}') {
        idx = skip_ws(bytes, idx + 1);
        return if idx == bytes.len() {
            Ok(out)
        } else {
            Err(ServerError::InvalidFido2Assertion)
        };
    }
    loop {
        if out.len() >= 16 {
            return Err(ServerError::InvalidFido2Assertion);
        }
        let (key, after_key) = parse_json_string(bytes, idx)?;
        if !seen.insert(key.clone()) {
            return Err(ServerError::InvalidFido2Assertion);
        }
        idx = skip_ws(bytes, after_key);
        if bytes.get(idx).copied() != Some(b':') {
            return Err(ServerError::InvalidFido2Assertion);
        }
        let (val, after_val) = skip_json_value(bytes, idx + 1)?;
        out.push((key, val));
        idx = skip_ws(bytes, after_val);
        match bytes.get(idx).copied() {
            Some(b',') => idx = skip_ws(bytes, idx + 1),
            Some(b'}') => {
                idx = skip_ws(bytes, idx + 1);
                if idx != bytes.len() {
                    return Err(ServerError::InvalidFido2Assertion);
                }
                return Ok(out);
            }
            _ => return Err(ServerError::InvalidFido2Assertion),
        }
    }
}
