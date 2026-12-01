//! Cryptographic re-verification of stored FIDO2 / WebAuthn assertion witnesses
//! (`actor_webauthn_credentials` & `webauthn_assertion_witnesses`, SAD 6.2 & 8.3; ADR-0128, ADR-0130).

use std::collections::BTreeSet;

use atago_core::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN, HASH_LEN};
use atago_core::signature::{validate_ed25519_enrollment_key, verify_ed25519};
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::ecdsa::EcdsaSig;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::sha::sha256;
use openssl::sign::Verifier;

pub const COSE_ALG_ES256: i32 = -7;
pub const COSE_ALG_EDDSA: i32 = -8;
pub const MIN_AUTH_DATA_LEN: usize = 37;
pub const MAX_AUTH_DATA_LEN: usize = 4_096;
pub const MAX_CLIENT_DATA_JSON_LEN: usize = 4_096;
pub const MIN_COSE_PUBKEY_LEN: usize = 16;
pub const MAX_COSE_PUBKEY_LEN: usize = 512;
pub const MIN_FIDO2_SIG_LEN: usize = 64;
pub const MAX_FIDO2_SIG_LEN: usize = 256;

const AUTH_FLAG_UP: u8 = 0x01;
const AUTH_FLAG_UV: u8 = 0x04;
const P256_COORD_LEN: usize = 32;
const P256_UNCOMPRESSED_PREFIX: u8 = 0x04;
const WEBAUTHN_GET_TYPE: &str = "webauthn.get";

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
    pub fn from_i32(raw: i32) -> Result<Self, &'static str> {
        match raw {
            COSE_ALG_ES256 => Ok(Self::Es256),
            COSE_ALG_EDDSA => Ok(Self::EdDsa),
            _ => Err("algoritma COSE tidak didukung"),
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

/// Validates and parses a COSE public key (`ES256` P-256 or `EdDSA` Ed25519).
pub fn parse_cose_pubkey(raw: &[u8]) -> Result<ParsedCoseKey, &'static str> {
    if !(MIN_COSE_PUBKEY_LEN..=MAX_COSE_PUBKEY_LEN).contains(&raw.len()) {
        return Err("panjang COSE pubkey di luar batas");
    }
    let mut cursor = CborSlice::new(raw);
    let pairs = cursor.read_int_map()?;
    if !cursor.is_empty() {
        return Err("sisa byte pada COSE pubkey");
    }
    let kty = find_int_val(&pairs, COSE_LABEL_KTY)?;
    let alg = find_int_val(&pairs, COSE_LABEL_ALG)?;
    let crv = find_int_val(&pairs, COSE_LABEL_CRV)?;
    let x_bytes = find_bstr_val(&pairs, COSE_LABEL_X)?;

    match (kty, alg, crv) {
        (COSE_KTY_EC2, -7, COSE_CRV_P256) => {
            if pairs.len() != 5 {
                return Err("jumlah field COSE ES256 harus tepat 5");
            }
            let y_bytes = find_bstr_val(&pairs, COSE_LABEL_Y)?;
            let x = <[u8; P256_COORD_LEN]>::try_from(x_bytes)
                .map_err(|_| "panjang koordinat X P-256 invalid")?;
            let y = <[u8; P256_COORD_LEN]>::try_from(y_bytes)
                .map_err(|_| "panjang koordinat Y P-256 invalid")?;
            let _ = build_p256_pkey(&x, &y)?;
            Ok(ParsedCoseKey::Es256 { x, y })
        }
        (COSE_KTY_OKP, -8, COSE_CRV_ED25519) => {
            if pairs.len() != 4 {
                return Err("jumlah field COSE EdDSA harus tepat 4");
            }
            let pub_key = <[u8; ED25519_PUBKEY_LEN]>::try_from(x_bytes)
                .map_err(|_| "panjang kunci publik Ed25519 COSE invalid")?;
            validate_ed25519_enrollment_key(&pub_key)
                .map_err(|_| "kunci publik Ed25519 COSE lemah/invalid")?;
            Ok(ParsedCoseKey::EdDsa { pub_key })
        }
        _ => Err("kombinasi kty/alg/crv COSE tidak didukung"),
    }
}

/// Input arguments to cryptographically re-verify a stored FIDO2 assertion witness.
pub struct WitnessVerifyInput<'a> {
    pub cose_pubkey: &'a [u8],
    pub cose_alg: i32,
    pub rp_id: &'a str,
    pub expected_origin: Option<&'a str>,
    pub challenge_bytes: &'a [u8; HASH_LEN],
    pub authenticator_data: &'a [u8],
    pub client_data_json: &'a [u8],
    pub signature: &'a [u8],
}

/// Cryptographically re-verifies a stored FIDO2 assertion witness against the stored
/// credential public key. Returns the verified `signCount` extracted from `authenticator_data`.
pub fn verify_stored_fido2_witness(input: &WitnessVerifyInput<'_>) -> Result<u32, &'static str> {
    let expected_alg = CoseAlg::from_i32(input.cose_alg)?;
    let parsed_key = parse_cose_pubkey(input.cose_pubkey)?;
    if parsed_key.alg() != expected_alg {
        return Err("cose_alg kredensial tidak cocok dengan COSE pubkey");
    }
    let sign_count = validate_auth_data(input.rp_id, input.authenticator_data)?;
    validate_client_data_json(
        input.rp_id,
        input.expected_origin,
        input.challenge_bytes,
        input.client_data_json,
    )?;
    verify_assertion_signature(
        &parsed_key,
        input.authenticator_data,
        input.client_data_json,
        input.signature,
    )?;
    Ok(sign_count)
}

fn validate_auth_data(rp_id: &str, auth_data: &[u8]) -> Result<u32, &'static str> {
    if rp_id.trim().is_empty()
        || !(MIN_AUTH_DATA_LEN..=MAX_AUTH_DATA_LEN).contains(&auth_data.len())
    {
        return Err("panjang authenticatorData atau rp_id tidak valid");
    }
    let expected_rp_hash = sha256(rp_id.as_bytes());
    let actual_rp_hash = auth_data
        .get(..HASH_LEN)
        .ok_or("authenticatorData terlalu pendek untuk rpIdHash")?;
    if actual_rp_hash != expected_rp_hash {
        return Err("rpIdHash pada authenticatorData tidak cocok");
    }
    let flags = *auth_data
        .get(HASH_LEN)
        .ok_or("authenticatorData tidak memiliki byte flags")?;
    if (flags & AUTH_FLAG_UP) == 0 || (flags & AUTH_FLAG_UV) == 0 {
        return Err("flag UP atau UV WebAuthn tidak aktif");
    }
    let count_slice = auth_data
        .get(33..MIN_AUTH_DATA_LEN)
        .ok_or("authenticatorData tidak memiliki signCount")?;
    let count_arr = <[u8; 4]>::try_from(count_slice).map_err(|_| "signCount 4 byte invalid")?;
    Ok(u32::from_be_bytes(count_arr))
}

fn validate_client_data_json(
    rp_id: &str,
    expected_origin: Option<&str>,
    expected_challenge: &[u8; HASH_LEN],
    client_data_json: &[u8],
) -> Result<(), &'static str> {
    if client_data_json.len() < 2 || client_data_json.len() > MAX_CLIENT_DATA_JSON_LEN {
        return Err("panjang clientDataJSON di luar batas");
    }
    let text = std::str::from_utf8(client_data_json).map_err(|_| "clientDataJSON bukan UTF-8")?;
    let fields = parse_flat_json_object(text)?;
    let type_val = fields
        .iter()
        .find(|(k, _)| k == "type")
        .map(|(_, v)| v.as_str())
        .ok_or("clientDataJSON tanpa field type")?;
    if type_val != JsonFieldVal::Str(WEBAUTHN_GET_TYPE) {
        return Err("clientDataJSON.type bukan webauthn.get");
    }
    let ch_val = fields
        .iter()
        .find(|(k, _)| k == "challenge")
        .map(|(_, v)| v.as_str())
        .ok_or("clientDataJSON tanpa field challenge")?;
    let expected_ch = base64url_encode_nopad(expected_challenge);
    if ch_val != JsonFieldVal::Str(&expected_ch) {
        return Err("clientDataJSON.challenge tidak cocok dengan witness");
    }
    let origin_val = fields
        .iter()
        .find(|(k, _)| k == "origin")
        .map(|(_, v)| v.as_str())
        .ok_or("clientDataJSON tanpa field origin")?;
    let JsonFieldVal::Str(actual_origin) = origin_val else {
        return Err("clientDataJSON.origin bukan string");
    };
    if let Some(expected) = expected_origin {
        if actual_origin != expected {
            return Err("clientDataJSON.origin tidak cocok dengan origin yang diharapkan");
        }
    } else if !origin_matches_rp_id(actual_origin, rp_id) {
        return Err("clientDataJSON.origin tidak cocok dengan rp_id");
    }
    if let Some((_, cross)) = fields.iter().find(|(k, _)| k == "crossOrigin") {
        if cross.as_str() != JsonFieldVal::Bool(false) {
            return Err("clientDataJSON.crossOrigin harus false");
        }
    }
    Ok(())
}

fn origin_matches_rp_id(origin: &str, rp_id: &str) -> bool {
    let authority = if let Some(rest) = origin.strip_prefix("https://") {
        rest
    } else if let Some(rest) = origin.strip_prefix("http://") {
        if rp_id != "localhost" && rp_id != "127.0.0.1" {
            return false;
        }
        rest
    } else {
        return false;
    };
    if authority.contains('/') || authority.contains('?') || authority.contains('#') {
        return false;
    }
    let host = match authority.split_once(':') {
        Some((h, port)) => {
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            h
        }
        None => authority,
    };
    host == rp_id
        || (host.len() > rp_id.len()
            && host.ends_with(rp_id)
            && host
                .as_bytes()
                .get(host.len().saturating_sub(rp_id.len() + 1))
                == Some(&b'.'))
}

fn verify_assertion_signature(
    parsed_key: &ParsedCoseKey,
    authenticator_data: &[u8],
    client_data_json: &[u8],
    signature: &[u8],
) -> Result<(), &'static str> {
    if !(MIN_FIDO2_SIG_LEN..=MAX_FIDO2_SIG_LEN).contains(&signature.len()) {
        return Err("panjang signature FIDO2 di luar batas");
    }
    let client_hash = sha256(client_data_json);
    let mut signed = Vec::with_capacity(authenticator_data.len() + client_hash.len());
    signed.extend_from_slice(authenticator_data);
    signed.extend_from_slice(&client_hash);

    match parsed_key {
        ParsedCoseKey::Es256 { x, y } => {
            let _ = EcdsaSig::from_der(signature).map_err(|_| "signature DER ES256 invalid")?;
            let pkey = build_p256_pkey(x, y)?;
            let mut verifier = Verifier::new(MessageDigest::sha256(), &pkey)
                .map_err(|_| "gagal membuat verifier ES256")?;
            let ok = verifier
                .verify_oneshot(signature, &signed)
                .map_err(|_| "verifikasi ES256 gagal")?;
            if ok {
                Ok(())
            } else {
                Err("signature ES256 tidak cocok")
            }
        }
        ParsedCoseKey::EdDsa { pub_key } => {
            let fixed = <[u8; ED25519_SIG_LEN]>::try_from(signature)
                .map_err(|_| "panjang signature Ed25519 FIDO2 harus 64 byte")?;
            verify_ed25519(pub_key, &signed, &fixed)
                .map_err(|_| "signature Ed25519 FIDO2 tidak cocok")
        }
    }
}

fn build_p256_pkey(
    x: &[u8; P256_COORD_LEN],
    y: &[u8; P256_COORD_LEN],
) -> Result<PKey<openssl::pkey::Public>, &'static str> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)
        .map_err(|_| "kurva P-256 tidak tersedia")?;
    let mut ctx = BigNumContext::new().map_err(|_| "BigNumContext gagal")?;
    let mut uncompressed = Vec::with_capacity(1 + P256_COORD_LEN * 2);
    uncompressed.push(P256_UNCOMPRESSED_PREFIX);
    uncompressed.extend_from_slice(x);
    uncompressed.extend_from_slice(y);
    let point = EcPoint::from_bytes(&group, &uncompressed, &mut ctx)
        .map_err(|_| "titik EC P-256 tidak valid")?;
    let ec_key = EcKey::from_public_key(&group, &point).map_err(|_| "EcKey P-256 invalid")?;
    ec_key
        .check_key()
        .map_err(|_| "titik P-256 gagal check_key")?;
    let _bn_x = BigNum::from_slice(x).map_err(|_| "BigNum X gagal")?;
    let _bn_y = BigNum::from_slice(y).map_err(|_| "BigNum Y gagal")?;
    PKey::from_ec_key(ec_key).map_err(|_| "PKey::from_ec_key gagal")
}

pub fn base64url_encode_nopad(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let i0 = usize::from(b0 >> 2);
        let i1 = usize::from(((b0 & 0x03) << 4) | (b1 >> 4));
        let i2 = usize::from(((b1 & 0x0f) << 2) | (b2 >> 6));
        let i3 = usize::from(b2 & 0x3f);
        if let Some(&c) = B64URL_ALPHABET.get(i0) {
            out.push(char::from(c));
        }
        if let Some(&c) = B64URL_ALPHABET.get(i1) {
            out.push(char::from(c));
        }
        if chunk.len() >= 2 {
            if let Some(&c) = B64URL_ALPHABET.get(i2) {
                out.push(char::from(c));
            }
        }
        if chunk.len() == 3 {
            if let Some(&c) = B64URL_ALPHABET.get(i3) {
                out.push(char::from(c));
            }
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CoseVal<'a> {
    Int(i64),
    Bytes(&'a [u8]),
}

fn find_int_val(pairs: &[(i64, CoseVal<'_>)], key: i64) -> Result<i64, &'static str> {
    pairs
        .iter()
        .find(|(k, _)| *k == key)
        .and_then(|(_, v)| match v {
            CoseVal::Int(n) => Some(*n),
            _ => None,
        })
        .ok_or("integer label COSE tidak ditemukan")
}

fn find_bstr_val<'a>(pairs: &[(i64, CoseVal<'a>)], key: i64) -> Result<&'a [u8], &'static str> {
    pairs
        .iter()
        .find(|(k, _)| *k == key)
        .and_then(|(_, v)| match v {
            CoseVal::Bytes(b) => Some(*b),
            _ => None,
        })
        .ok_or("byte string label COSE tidak ditemukan")
}

struct CborSlice<'a> {
    raw: &'a [u8],
    pos: usize,
}

impl<'a> CborSlice<'a> {
    const fn new(raw: &'a [u8]) -> Self {
        Self { raw, pos: 0 }
    }

    const fn is_empty(&self) -> bool {
        self.pos == self.raw.len()
    }

    fn read_u8(&mut self) -> Result<u8, &'static str> {
        let b = *self.raw.get(self.pos).ok_or("CBOR habis tak terduga")?;
        self.pos = self.pos.saturating_add(1);
        Ok(b)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], &'static str> {
        let end = self.pos.checked_add(len).ok_or("overflow panjang CBOR")?;
        let slice = self.raw.get(self.pos..end).ok_or("CBOR terpotong")?;
        self.pos = end;
        Ok(slice)
    }

    fn read_arg(&mut self, ai: u8) -> Result<u64, &'static str> {
        match ai {
            0..=23 => Ok(u64::from(ai)),
            24 => Ok(u64::from(self.read_u8()?)),
            25 => {
                let arr = <[u8; 2]>::try_from(self.read_exact(2)?).map_err(|_| "u16 CBOR")?;
                Ok(u64::from(u16::from_be_bytes(arr)))
            }
            26 => {
                let arr = <[u8; 4]>::try_from(self.read_exact(4)?).map_err(|_| "u32 CBOR")?;
                Ok(u64::from(u32::from_be_bytes(arr)))
            }
            27 => {
                let arr = <[u8; 8]>::try_from(self.read_exact(8)?).map_err(|_| "u64 CBOR")?;
                Ok(u64::from_be_bytes(arr))
            }
            _ => Err("additional info CBOR tidak didukung"),
        }
    }

    fn read_int(&mut self) -> Result<i64, &'static str> {
        let head = self.read_u8()?;
        let major = head >> 5;
        let ai = head & 0x1f;
        let arg = self.read_arg(ai)?;
        match major {
            0 => i64::try_from(arg).map_err(|_| "uint CBOR melampaui i64"),
            1 => {
                let mag = i64::try_from(arg).map_err(|_| "nint CBOR melampaui i64")?;
                (-1i64).checked_sub(mag).ok_or("nint underflow")
            }
            _ => Err("nilai CBOR bukan integer"),
        }
    }

    fn read_val(&mut self) -> Result<CoseVal<'a>, &'static str> {
        let head = *self.raw.get(self.pos).ok_or("CBOR kosong")?;
        let major = head >> 5;
        match major {
            0 | 1 => Ok(CoseVal::Int(self.read_int()?)),
            2 => {
                let _ = self.read_u8()?;
                let len_u64 = self.read_arg(head & 0x1f)?;
                let len = usize::try_from(len_u64).map_err(|_| "bstr terlalu panjang")?;
                Ok(CoseVal::Bytes(self.read_exact(len)?))
            }
            _ => Err("tipe nilai COSE tidak didukung"),
        }
    }

    fn read_int_map(&mut self) -> Result<Vec<(i64, CoseVal<'a>)>, &'static str> {
        let head = self.read_u8()?;
        if (head >> 5) != 5 {
            return Err("COSE pubkey bukan CBOR map");
        }
        let len_u64 = self.read_arg(head & 0x1f)?;
        let len = usize::try_from(len_u64).map_err(|_| "map terlalu besar")?;
        if len > 16 {
            return Err("terlalu banyak field pada COSE pubkey");
        }
        let mut seen = BTreeSet::new();
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            let k = self.read_int()?;
            if !seen.insert(k) {
                return Err("duplikasi kunci pada COSE pubkey");
            }
            let v = self.read_val()?;
            out.push((k, v));
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonOwnedVal {
    Str(String),
    Bool(bool),
    Other,
}

impl JsonOwnedVal {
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

fn parse_flat_json_object(input: &str) -> Result<Vec<(String, JsonOwnedVal)>, &'static str> {
    let bytes = input.as_bytes();
    let mut idx = skip_ws(bytes, 0);
    if bytes.get(idx) != Some(&b'{') {
        return Err("clientDataJSON bukan objek JSON");
    }
    idx = skip_ws(bytes, idx.saturating_add(1));
    let mut fields = Vec::new();
    let mut seen = BTreeSet::new();
    if bytes.get(idx) == Some(&b'}') {
        idx = skip_ws(bytes, idx.saturating_add(1));
        return if idx == bytes.len() {
            Ok(fields)
        } else {
            Err("karakter ekstra setelah clientDataJSON")
        };
    }
    loop {
        if fields.len() >= 32 {
            return Err("terlalu banyak field pada clientDataJSON");
        }
        let (key, after_key) = read_json_string(bytes, idx)?;
        if !seen.insert(key.clone()) {
            return Err("duplikasi key di clientDataJSON");
        }
        idx = skip_ws(bytes, after_key);
        if bytes.get(idx) != Some(&b':') {
            return Err("clientDataJSON tidak punya ':'");
        }
        idx = skip_ws(bytes, idx.saturating_add(1));
        let (val, after_val) = read_json_value(bytes, idx)?;
        fields.push((key, val));
        idx = skip_ws(bytes, after_val);
        match bytes.get(idx) {
            Some(&b',') => idx = skip_ws(bytes, idx.saturating_add(1)),
            Some(&b'}') => {
                idx = skip_ws(bytes, idx.saturating_add(1));
                return if idx == bytes.len() {
                    Ok(fields)
                } else {
                    Err("sisa byte di belakang clientDataJSON")
                };
            }
            _ => return Err("sintaks clientDataJSON tidak sah"),
        }
    }
}

fn skip_ws(bytes: &[u8], mut idx: usize) -> usize {
    while let Some(&b) = bytes.get(idx) {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            idx = idx.saturating_add(1);
        } else {
            break;
        }
    }
    idx
}

fn read_json_string(bytes: &[u8], start: usize) -> Result<(String, usize), &'static str> {
    if bytes.get(start) != Some(&b'"') {
        return Err("string JSON harus diawali tanda kutip");
    }
    let mut idx = start.saturating_add(1);
    let mut out = String::new();
    while let Some(&b) = bytes.get(idx) {
        if b == b'"' {
            return Ok((out, idx.saturating_add(1)));
        }
        if b == b'\\' {
            idx = idx.saturating_add(1);
            let esc = *bytes.get(idx).ok_or("escape JSON terpotong")?;
            match esc {
                b'"' | b'\\' | b'/' => out.push(char::from(esc)),
                b'b' => out.push('\u{0008}'),
                b'f' => out.push('\u{000c}'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                _ => return Err("escape JSON tidak didukung"),
            }
            idx = idx.saturating_add(1);
            continue;
        }
        if b < 0x20 {
            return Err("karakter kontrol tidak diizinkan pada string JSON");
        }
        let rest = bytes.get(idx..).ok_or("indeks UTF-8 JSON invalid")?;
        let text = std::str::from_utf8(rest).map_err(|_| "UTF-8 invalid pada JSON")?;
        let ch = text.chars().next().ok_or("UTF-8 kosong")?;
        out.push(ch);
        idx = idx.saturating_add(ch.len_utf8());
    }
    Err("string JSON tidak ditutup")
}

fn read_json_value(bytes: &[u8], start: usize) -> Result<(JsonOwnedVal, usize), &'static str> {
    match bytes.get(start) {
        Some(&b'"') => {
            let (s, next) = read_json_string(bytes, start)?;
            Ok((JsonOwnedVal::Str(s), next))
        }
        Some(&b't') if bytes.get(start..start.saturating_add(4)) == Some(b"true") => {
            Ok((JsonOwnedVal::Bool(true), start.saturating_add(4)))
        }
        Some(&b'f') if bytes.get(start..start.saturating_add(5)) == Some(b"false") => {
            Ok((JsonOwnedVal::Bool(false), start.saturating_add(5)))
        }
        Some(&b'{') => {
            let mut idx = start.saturating_add(1);
            let mut depth: usize = 1;
            let mut in_str = false;
            let mut escaped = false;
            while let Some(&b) = bytes.get(idx) {
                if in_str {
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' {
                        escaped = true;
                    } else if b == b'"' {
                        in_str = false;
                    }
                } else if b == b'"' {
                    in_str = true;
                } else if b == b'{' {
                    depth = depth.saturating_add(1);
                    if depth > 8 {
                        return Err("kedalaman JSON terlalu besar");
                    }
                } else if b == b'}' {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Ok((JsonOwnedVal::Other, idx.saturating_add(1)));
                    }
                }
                idx = idx.saturating_add(1);
            }
            Err("objek JSON tidak ditutup")
        }
        _ => Err("nilai JSON tidak didukung"),
    }
}
