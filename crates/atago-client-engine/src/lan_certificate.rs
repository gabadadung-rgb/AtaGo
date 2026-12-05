//! Roster-bound LAN device certificate parsing, issuance, and verification (`ADR-0144`, B4.2/B4.3).
//!
//! The LAN device certificate is a self-signed X.509 Ed25519 leaf whose trust anchor is the
//! server-signed `StoreRosterSnapshot` cached locally. It carries a non-critical private-arc
//! identity extension (`ATAGO_LAN_IDENTITY_EXT_OID`) with deterministic CBOR fields that must
//! agree exactly with the subject/SAN identities and the ASN.1 validity window.

use std::cmp::Ordering;
use std::fmt;
use std::sync::atomic::{AtomicI64, Ordering as AtomicOrdering};
use std::sync::RwLock;

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{ED25519_PUBKEY_LEN, UUID_LEN};
use atago_core::ids::DeviceId;
use atago_core::signature::validate_ed25519_enrollment_key;
use atago_vault_sql::peer_roster::{StoreRiskTier, StoreRosterSnapshot, StoredStoreRoster};
use openssl::asn1::{Asn1Integer, Asn1Object, Asn1OctetString, Asn1Time};
use openssl::bn::{BigNum, MsbOption};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::sha::sha256;
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::{
    X509Builder, X509ExtendedKeyUsage, X509Extension, X509KeyUsage, X509Name, X509NameBuilder, X509,
};

use crate::constants::{
    ATAGO_LAN_IDENTITY_EXT_OID, LAN_CERT_CN_PREFIX, LAN_CERT_SAN_DEVICE_SEPARATOR,
    LAN_CERT_SAN_URI_PREFIX, LAN_CERT_SERIAL_BITS, LAN_IDENTITY_EXT_FIELD_COUNT,
    LAN_IDENTITY_EXT_SCHEMA,
};
use crate::peer_roster::evaluate_roster_freshness;

const MICROS_PER_SECOND: i64 = 1_000_000;
const STANDARD_MAX_VALIDITY_DAYS: i64 = 30;
const HIGH_VALUE_MAX_VALIDITY_DAYS: i64 = 14;
const SECONDS_PER_DAY: i64 = 24 * 60 * 60;
const SHA256_LEN: usize = 32;

const DER_SEQUENCE_TAG: u8 = 0x30;
const DER_BOOLEAN_TAG: u8 = 0x01;
const DER_OCTET_STRING_TAG: u8 = 0x04;
const DER_OID_TAG: u8 = 0x06;
const DER_EXTENSIONS_TAG: u8 = 0xA3; // [3] EXPLICIT constructed (tbsCertificate extensions)
const DER_LONG_FORM_FLAG: u8 = 0x80;
const DER_LONG_FORM_MASK: u8 = 0x7F;
const DER_MAX_LENGTH_BYTES: usize = 8;
const DER_LENGTH_RADIX: usize = 256;

const OID_KEY_USAGE: &str = "2.5.29.15";
const OID_EXTENDED_KEY_USAGE: &str = "2.5.29.37";
const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";
const OID_SUBJECT_ALT_NAME: &str = "2.5.29.17";

/// DER content bytes of `ATAGO_LAN_IDENTITY_EXT_OID` (`2.25.<128-bit>.1`).
///
/// The private arc derived from X.667 UUID e4b7a2c1-9f3d-4a6b-8c5e-1d2f3a4b5c6d is a
/// 128-bit integer that cannot be represented in `usize`, so the identity extension is
/// matched on raw OID bytes rather than a dotted string. Kept in sync with the OID
/// constant by the certificate tests.
const IDENTITY_EXTENSION_OID_DER: [u8; 21] = [
    0x69, 0x83, 0xc9, 0xb7, 0xd1, 0xb0, 0xb3, 0xf3, 0xea, 0xa9, 0xd7, 0x8c, 0xaf, 0x87, 0xa5, 0xf3,
    0xd2, 0xad, 0xb8, 0x6d, 0x01,
];

const ALLOWED_CRITICAL_EXTENSION_OIDS: [&str; 4] = [
    OID_KEY_USAGE,
    OID_EXTENDED_KEY_USAGE,
    OID_BASIC_CONSTRAINTS,
    OID_SUBJECT_ALT_NAME,
];

/// Parsed identity fields of a LAN device certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanCertificateIdentity {
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: DeviceId,
    pub ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub certificate_sha256: [u8; SHA256_LEN],
    pub roster_seq: u64,
    pub not_before_us: i64,
    pub not_after_us: i64,
}

/// Peer identity proven by the roster-bound handshake (`ADR-0144` §2.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanVerifiedSessionIdentity {
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: DeviceId,
    pub certificate_sha256: [u8; SHA256_LEN],
    pub roster_seq: u64,
}

/// Inputs for issuing a fresh self-signed LAN device certificate (`ADR-0144` §2.3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanCertificateIssueInput {
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: DeviceId,
    pub roster_seq: u64,
    pub store_tier: StoreRiskTier,
    pub not_before_us: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LanCertificateError {
    MalformedCertificate,
    SubjectShapeInvalid,
    SanShapeInvalid,
    IssuerMismatch,
    BasicConstraintsInvalid,
    KeyUsageInvalid,
    ExtendedKeyUsageInvalid,
    SerialBitLengthInvalid,
    UnknownCriticalExtension,
    IdentityExtensionMissing,
    IdentityExtensionDuplicate,
    IdentityExtensionCritical,
    IdentityExtensionMalformed,
    IdentityTimeMismatch,
    InvalidTimeBounds,
    TimeNotSecondAligned,
    RosterSequenceInvalid,
    TenantMismatch,
    DeviceMismatch,
    KeyMismatch,
    WeakEd25519Key,
    DeviceStale,
    DeviceRevoked,
    CertificateExpired,
    CertificateNotYetValid,
    CertificateValidityTooLong,
    RosterMismatch,
    RosterTooStale,
    BadSelfSignature,
}

impl fmt::Display for LanCertificateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedCertificate => write!(f, "Sertifikat LAN tidak sesuai kontrak."),
            Self::SubjectShapeInvalid => {
                write!(f, "Bentuk subject sertifikat LAN tidak sesuai kontrak.")
            }
            Self::SanShapeInvalid => {
                write!(f, "Bentuk SAN sertifikat LAN tidak sesuai kontrak.")
            }
            Self::IssuerMismatch => write!(f, "Sertifikat LAN tidak ditandatangani oleh dirinya."),
            Self::BasicConstraintsInvalid => {
                write!(f, "Batasan CA sertifikat LAN tidak sesuai kontrak.")
            }
            Self::KeyUsageInvalid => {
                write!(f, "Penggunaan kunci sertifikat LAN tidak sesuai kontrak.")
            }
            Self::ExtendedKeyUsageInvalid => {
                write!(
                    f,
                    "Penggunaan kunci lanjutan sertifikat LAN tidak sesuai kontrak."
                )
            }
            Self::SerialBitLengthInvalid => {
                write!(f, "Panjang nomor seri sertifikat LAN tidak sesuai kontrak.")
            }
            Self::UnknownCriticalExtension => {
                write!(
                    f,
                    "Sertifikat LAN memuat ekstensi critical yang tidak dikenal."
                )
            }
            Self::IdentityExtensionMissing => {
                write!(f, "Sertifikat LAN tidak memuat ekstensi identitas wajib.")
            }
            Self::IdentityExtensionDuplicate => {
                write!(f, "Sertifikat LAN memuat ekstensi identitas ganda.")
            }
            Self::IdentityExtensionCritical => {
                write!(f, "Ekstensi identitas sertifikat LAN tidak boleh critical.")
            }
            Self::IdentityExtensionMalformed => {
                write!(
                    f,
                    "Isi ekstensi identitas sertifikat LAN tidak sesuai kontrak."
                )
            }
            Self::IdentityTimeMismatch => {
                write!(f, "Masa berlaku sertifikat LAN tidak konsisten.")
            }
            Self::InvalidTimeBounds => {
                write!(f, "Rentang waktu sertifikat LAN tidak valid.")
            }
            Self::TimeNotSecondAligned => {
                write!(f, "Waktu sertifikat LAN wajib kelipatan satu detik.")
            }
            Self::RosterSequenceInvalid => {
                write!(f, "Nomor urut roster pada sertifikat LAN tidak valid.")
            }
            Self::TenantMismatch => write!(f, "Sertifikat LAN berasal dari tenant yang berbeda."),
            Self::DeviceMismatch => write!(f, "Sertifikat LAN tidak cocok dengan perangkat peer."),
            Self::KeyMismatch => write!(f, "Kunci sertifikat LAN tidak cocok dengan roster."),
            Self::WeakEd25519Key => write!(f, "Kunci Ed25519 sertifikat LAN tidak valid."),
            Self::DeviceStale => write!(f, "Perangkat LAN berstatus STALE."),
            Self::DeviceRevoked => write!(f, "Perangkat LAN dicabut."),
            Self::CertificateExpired => write!(f, "Sertifikat LAN sudah kedaluwarsa."),
            Self::CertificateNotYetValid => write!(f, "Sertifikat LAN belum berlaku."),
            Self::CertificateValidityTooLong => {
                write!(f, "Masa berlaku sertifikat LAN melampaui batas.")
            }
            Self::RosterMismatch => write!(f, "Sertifikat LAN tidak ditemukan pada roster."),
            Self::RosterTooStale => write!(f, "Daftar perangkat toko sudah kedaluwarsa."),
            Self::BadSelfSignature => write!(f, "Tanda tangan sertifikat LAN tidak sah."),
        }
    }
}

impl std::error::Error for LanCertificateError {}

/// Parses and validates the complete LAN device certificate profile.
pub fn parse_lan_certificate(
    pem_or_der: &[u8],
) -> Result<LanCertificateIdentity, LanCertificateError> {
    let cert = parse_x509(pem_or_der)?;
    validate_serial_bits(&cert)?;
    let extensions = certificate_extensions(&cert)?;
    validate_basic_constraints(&extensions)?;
    validate_key_usage(&cert, &extensions)?;
    validate_extended_key_usage(&cert)?;
    validate_issuer_equals_subject(&cert)?;
    validate_unknown_critical_extensions(&extensions)?;
    let identity_extension = find_identity_extension(&extensions)?;
    if identity_extension.critical {
        return Err(LanCertificateError::IdentityExtensionCritical);
    }
    let (tenant_id, device_id) = parse_subject_and_san(&cert)?;
    let public_key = cert
        .public_key()
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    let raw = public_key
        .raw_public_key()
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    let ed25519_pub =
        validate_ed25519_enrollment_key(&raw).map_err(|_| LanCertificateError::WeakEd25519Key)?;
    verify_self_signature(&cert, &public_key)?;
    let (not_before_us, not_after_us) = certificate_time_bounds(&cert)?;
    let roster_seq = decode_identity_extension_body(
        identity_extension.value.as_slice(),
        &tenant_id,
        &device_id,
        not_before_us,
        not_after_us,
    )?;
    let der = cert
        .to_der()
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    Ok(LanCertificateIdentity {
        tenant_id,
        device_id,
        ed25519_pub,
        certificate_sha256: sha256(&der),
        roster_seq,
        not_before_us,
        not_after_us,
    })
}

/// Verifies a parsed certificate identity against the local roster snapshot.
pub fn verify_lan_certificate(
    identity: &LanCertificateIdentity,
    snapshot: &StoreRosterSnapshot,
    now_unix_micros: i64,
) -> Result<LanCertificateIdentity, LanCertificateError> {
    if identity.tenant_id != snapshot.tenant_id {
        return Err(LanCertificateError::TenantMismatch);
    }
    let device = snapshot
        .devices
        .iter()
        .find(|entry| entry.device_id == identity.device_id)
        .ok_or(LanCertificateError::RosterMismatch)?;
    if device.ed25519_pub != identity.ed25519_pub {
        return Err(LanCertificateError::KeyMismatch);
    }
    match device.status {
        atago_core::device_record::DeviceStatus::Stale => {
            return Err(LanCertificateError::DeviceStale);
        }
        atago_core::device_record::DeviceStatus::Revoked => {
            return Err(LanCertificateError::DeviceRevoked);
        }
        atago_core::device_record::DeviceStatus::Active => {}
    }
    verify_certificate_time(identity, snapshot.store_tier, now_unix_micros)?;
    Ok(identity.clone())
}

/// Verifies a certificate identity against the stored roster including freshness policy.
pub fn verify_stored_lan_certificate(
    identity: &LanCertificateIdentity,
    stored: &StoredStoreRoster,
    now_unix_micros: i64,
) -> Result<LanCertificateIdentity, LanCertificateError> {
    let freshness = evaluate_roster_freshness(Some(stored), now_unix_micros);
    if !freshness.lan_peer_sync_allowed {
        return Err(LanCertificateError::RosterTooStale);
    }
    verify_lan_certificate(identity, &stored.snapshot, now_unix_micros)
}

/// Roster-backed peer verifier used by the LAN transport (`ADR-0144` §2.3.2).
pub trait LanRosterVerifier: Send + Sync {
    fn verify_peer(
        &self,
        identity: &LanCertificateIdentity,
    ) -> Result<LanVerifiedSessionIdentity, LanCertificateError>;

    fn still_valid(&self, identity: &LanCertificateIdentity) -> bool;
}

/// Deterministic verifier backed by a fixed stored roster and a mutable clock.
///
/// The clock is atomic so the verifier can be shared through `Arc` while tests (or a later
/// engine integration) advance it to exercise freshness and expiry.
pub struct StaticRosterVerifier {
    stored: StoredStoreRoster,
    now_unix_micros: AtomicI64,
}

impl StaticRosterVerifier {
    pub fn new(stored: StoredStoreRoster, now_unix_micros: i64) -> Self {
        Self {
            stored,
            now_unix_micros: AtomicI64::new(now_unix_micros),
        }
    }

    pub fn set_now(&self, now_unix_micros: i64) {
        self.now_unix_micros
            .store(now_unix_micros, AtomicOrdering::SeqCst);
    }

    pub fn stored(&self) -> &StoredStoreRoster {
        &self.stored
    }
}

/// Mutable roster verifier shared by every active LAN session.
pub struct DynamicRosterVerifier {
    stored: RwLock<StoredStoreRoster>,
    now_unix_micros: AtomicI64,
}

impl DynamicRosterVerifier {
    pub fn new(stored: StoredStoreRoster, now_unix_micros: i64) -> Self {
        Self {
            stored: RwLock::new(stored),
            now_unix_micros: AtomicI64::new(now_unix_micros),
        }
    }

    pub fn set_now(&self, now_unix_micros: i64) {
        self.now_unix_micros
            .store(now_unix_micros, AtomicOrdering::SeqCst);
    }

    pub fn replace_stored(&self, stored: StoredStoreRoster) -> bool {
        match self.stored.write() {
            Ok(mut current) => {
                *current = stored;
                true
            }
            Err(_) => false,
        }
    }

    pub fn stored(&self) -> Option<StoredStoreRoster> {
        self.stored.read().ok().map(|stored| stored.clone())
    }
}

impl LanRosterVerifier for StaticRosterVerifier {
    fn verify_peer(
        &self,
        identity: &LanCertificateIdentity,
    ) -> Result<LanVerifiedSessionIdentity, LanCertificateError> {
        let verified = verify_stored_lan_certificate(
            identity,
            &self.stored,
            self.now_unix_micros.load(AtomicOrdering::SeqCst),
        )?;
        Ok(verified_session_identity(&verified))
    }

    fn still_valid(&self, identity: &LanCertificateIdentity) -> bool {
        verify_stored_lan_certificate(
            identity,
            &self.stored,
            self.now_unix_micros.load(AtomicOrdering::SeqCst),
        )
        .is_ok()
    }
}

impl LanRosterVerifier for DynamicRosterVerifier {
    fn verify_peer(
        &self,
        identity: &LanCertificateIdentity,
    ) -> Result<LanVerifiedSessionIdentity, LanCertificateError> {
        let stored = self
            .stored
            .read()
            .map_err(|_| LanCertificateError::MalformedCertificate)?;
        let verified = verify_stored_lan_certificate(
            identity,
            &stored,
            self.now_unix_micros.load(AtomicOrdering::SeqCst),
        )?;
        Ok(verified_session_identity(&verified))
    }

    fn still_valid(&self, identity: &LanCertificateIdentity) -> bool {
        match self.stored.read() {
            Ok(stored) => verify_stored_lan_certificate(
                identity,
                &stored,
                self.now_unix_micros.load(AtomicOrdering::SeqCst),
            )
            .is_ok(),
            Err(_) => false,
        }
    }
}

/// Issues a fresh self-signed LAN device certificate from the device Ed25519 key.
pub fn issue_lan_device_certificate(
    device_key: &PKey<Private>,
    input: &LanCertificateIssueInput,
) -> Result<(Vec<u8>, LanCertificateIdentity), LanCertificateError> {
    validate_issue_input(input)?;
    let not_after_us = issue_not_after(input)?;
    let cert = build_lan_certificate(device_key, input, not_after_us)?;
    let pem = cert
        .to_pem()
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    let identity = parse_lan_certificate(&pem)?;
    Ok((pem, identity))
}

fn verified_session_identity(identity: &LanCertificateIdentity) -> LanVerifiedSessionIdentity {
    LanVerifiedSessionIdentity {
        tenant_id: identity.tenant_id,
        device_id: identity.device_id,
        certificate_sha256: identity.certificate_sha256,
        roster_seq: identity.roster_seq,
    }
}

fn validate_issue_input(input: &LanCertificateIssueInput) -> Result<(), LanCertificateError> {
    if input.roster_seq == 0 {
        return Err(LanCertificateError::RosterSequenceInvalid);
    }
    if input.not_before_us < 0 || !second_aligned(input.not_before_us) {
        return Err(LanCertificateError::InvalidTimeBounds);
    }
    Ok(())
}

fn issue_not_after(input: &LanCertificateIssueInput) -> Result<i64, LanCertificateError> {
    let max_days = match input.store_tier {
        StoreRiskTier::Standard => STANDARD_MAX_VALIDITY_DAYS,
        StoreRiskTier::HighValue => HIGH_VALUE_MAX_VALIDITY_DAYS,
    };
    let max_us = max_days
        .checked_mul(SECONDS_PER_DAY)
        .and_then(|seconds| seconds.checked_mul(MICROS_PER_SECOND))
        .ok_or(LanCertificateError::InvalidTimeBounds)?;
    input
        .not_before_us
        .checked_add(max_us)
        .ok_or(LanCertificateError::InvalidTimeBounds)
}

fn build_lan_certificate(
    device_key: &PKey<Private>,
    input: &LanCertificateIssueInput,
    not_after_us: i64,
) -> Result<X509, LanCertificateError> {
    let serial = random_serial()?;
    let name = build_certificate_name(input)?;
    let mut builder = X509Builder::new().map_err(|_| LanCertificateError::MalformedCertificate)?;
    builder
        .set_version(2)
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    builder
        .set_serial_number(&serial)
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    builder
        .set_subject_name(&name)
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    builder
        .set_issuer_name(&name)
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    builder
        .set_pubkey(device_key)
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    set_certificate_validity(&mut builder, input.not_before_us, not_after_us)?;
    append_profile_extensions(&mut builder, input)?;
    append_identity_extension(&mut builder, input, not_after_us)?;
    builder
        .sign(device_key, MessageDigest::null())
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    Ok(builder.build())
}

fn set_certificate_validity(
    builder: &mut X509Builder,
    not_before_us: i64,
    not_after_us: i64,
) -> Result<(), LanCertificateError> {
    let not_before = Asn1Time::from_unix(not_before_us / MICROS_PER_SECOND)
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    let not_after = Asn1Time::from_unix(not_after_us / MICROS_PER_SECOND)
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    builder
        .set_not_before(not_before.as_ref())
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    builder
        .set_not_after(not_after.as_ref())
        .map_err(|_| LanCertificateError::MalformedCertificate)
}

fn append_profile_extensions(
    builder: &mut X509Builder,
    input: &LanCertificateIssueInput,
) -> Result<(), LanCertificateError> {
    let basic = BasicConstraints::new()
        .critical()
        .build()
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    builder
        .append_extension(basic)
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    let key_usage = KeyUsage::new()
        .critical()
        .digital_signature()
        .build()
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    builder
        .append_extension(key_usage)
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    let extended_usage = ExtendedKeyUsage::new()
        .client_auth()
        .server_auth()
        .build()
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    builder
        .append_extension(extended_usage)
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    let san_uri = lan_san_uri(input);
    let san = SubjectAlternativeName::new()
        .uri(&san_uri)
        .build(&builder.x509v3_context(None, None))
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    builder
        .append_extension(san)
        .map_err(|_| LanCertificateError::MalformedCertificate)
}

fn append_identity_extension(
    builder: &mut X509Builder,
    input: &LanCertificateIssueInput,
    not_after_us: i64,
) -> Result<(), LanCertificateError> {
    let body = encode_identity_extension_cbor(input, not_after_us)?;
    let oid = Asn1Object::from_str(ATAGO_LAN_IDENTITY_EXT_OID)
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    let octets = Asn1OctetString::new_from_bytes(&body)
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    let extension = X509Extension::new_from_der(&oid, false, &octets)
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    builder
        .append_extension(extension)
        .map_err(|_| LanCertificateError::MalformedCertificate)
}

fn encode_identity_extension_cbor(
    input: &LanCertificateIssueInput,
    not_after_us: i64,
) -> Result<Vec<u8>, LanCertificateError> {
    let not_before =
        u64::try_from(input.not_before_us).map_err(|_| LanCertificateError::InvalidTimeBounds)?;
    let not_after =
        u64::try_from(not_after_us).map_err(|_| LanCertificateError::InvalidTimeBounds)?;
    let root = CborValue::Map(vec![
        ("schema", CborValue::Uint(LAN_IDENTITY_EXT_SCHEMA)),
        ("tenant_id", CborValue::Bytes(input.tenant_id.as_slice())),
        (
            "device_id",
            CborValue::Bytes(input.device_id.as_bytes().as_slice()),
        ),
        ("roster_seq", CborValue::Uint(input.roster_seq)),
        ("not_before_us", CborValue::Uint(not_before)),
        ("not_after_us", CborValue::Uint(not_after)),
    ]);
    encode(&root).map_err(|_| LanCertificateError::MalformedCertificate)
}

fn random_serial() -> Result<Asn1Integer, LanCertificateError> {
    let mut big = BigNum::new().map_err(|_| LanCertificateError::MalformedCertificate)?;
    big.rand(LAN_CERT_SERIAL_BITS, MsbOption::ONE, false)
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    big.to_asn1_integer()
        .map_err(|_| LanCertificateError::MalformedCertificate)
}

fn build_certificate_name(
    input: &LanCertificateIssueInput,
) -> Result<X509Name, LanCertificateError> {
    let cn = format!(
        "{}{}",
        LAN_CERT_CN_PREFIX,
        uuid_hex(input.device_id.as_bytes())
    );
    let mut builder =
        X509NameBuilder::new().map_err(|_| LanCertificateError::MalformedCertificate)?;
    builder
        .append_entry_by_text("CN", &cn)
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    Ok(builder.build())
}

fn lan_san_uri(input: &LanCertificateIssueInput) -> String {
    format!(
        "{}{}{}{}",
        LAN_CERT_SAN_URI_PREFIX,
        uuid_hex(&input.tenant_id),
        LAN_CERT_SAN_DEVICE_SEPARATOR,
        uuid_hex(input.device_id.as_bytes())
    )
}

fn uuid_hex(bytes: &[u8; UUID_LEN]) -> String {
    let mut out = String::with_capacity(UUID_LEN * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn parse_x509(pem_or_der: &[u8]) -> Result<X509, LanCertificateError> {
    if let Ok(cert) = X509::from_pem(pem_or_der) {
        return Ok(cert);
    }
    X509::from_der(pem_or_der).map_err(|_| LanCertificateError::MalformedCertificate)
}

fn validate_serial_bits(cert: &X509) -> Result<(), LanCertificateError> {
    let serial = cert
        .serial_number()
        .to_bn()
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    if serial.num_bits() != LAN_CERT_SERIAL_BITS {
        return Err(LanCertificateError::SerialBitLengthInvalid);
    }
    Ok(())
}

fn validate_basic_constraints(extensions: &[ParsedExtension]) -> Result<(), LanCertificateError> {
    let constraints = find_single_extension(extensions, OID_BASIC_CONSTRAINTS)
        .ok_or(LanCertificateError::BasicConstraintsInvalid)?;
    if !constraints.critical {
        return Err(LanCertificateError::BasicConstraintsInvalid);
    }
    // BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint OPTIONAL }
    // DER omits the default: CA:false may be encoded as an empty SEQUENCE (openssl output).
    let body = der_sequence_contents(&constraints.value)
        .map_err(|_| LanCertificateError::BasicConstraintsInvalid)?;
    if body.is_empty() {
        return Ok(());
    }
    let (tag, content, after) =
        der_tlv(body).map_err(|_| LanCertificateError::BasicConstraintsInvalid)?;
    if tag != DER_BOOLEAN_TAG
        || content.len() != 1
        || !after.is_empty()
        || content
            .first()
            .copied()
            .ok_or(LanCertificateError::BasicConstraintsInvalid)?
            != 0x00
    {
        return Err(LanCertificateError::BasicConstraintsInvalid);
    }
    Ok(())
}

fn validate_key_usage(
    cert: &X509,
    extensions: &[ParsedExtension],
) -> Result<(), LanCertificateError> {
    let usage = cert
        .key_usage()
        .ok_or(LanCertificateError::KeyUsageInvalid)?;
    if usage != X509KeyUsage::DIGITAL_SIGNATURE {
        return Err(LanCertificateError::KeyUsageInvalid);
    }
    let usage_extension = find_single_extension(extensions, OID_KEY_USAGE)
        .ok_or(LanCertificateError::KeyUsageInvalid)?;
    if !usage_extension.critical {
        return Err(LanCertificateError::KeyUsageInvalid);
    }
    Ok(())
}

fn validate_extended_key_usage(cert: &X509) -> Result<(), LanCertificateError> {
    let usage = cert
        .extended_key_usage()
        .ok_or(LanCertificateError::ExtendedKeyUsageInvalid)?;
    let expected = X509ExtendedKeyUsage::SSL_CLIENT | X509ExtendedKeyUsage::SSL_SERVER;
    if usage != expected {
        return Err(LanCertificateError::ExtendedKeyUsageInvalid);
    }
    Ok(())
}

fn validate_issuer_equals_subject(cert: &X509) -> Result<(), LanCertificateError> {
    match cert.issuer_name().try_cmp(cert.subject_name()) {
        Ok(Ordering::Equal) => Ok(()),
        _ => Err(LanCertificateError::IssuerMismatch),
    }
}

fn parse_subject_and_san(cert: &X509) -> Result<([u8; UUID_LEN], DeviceId), LanCertificateError> {
    let device_id = parse_subject_cn(cert)?;
    let tenant_id = parse_san_uri(cert, device_id.as_bytes())?;
    Ok((tenant_id, device_id))
}

fn parse_subject_cn(cert: &X509) -> Result<DeviceId, LanCertificateError> {
    let subject = cert.subject_name();
    let mut entries = subject.entries();
    let first = entries
        .next()
        .ok_or(LanCertificateError::SubjectShapeInvalid)?;
    if entries.next().is_some() {
        return Err(LanCertificateError::SubjectShapeInvalid);
    }
    if first.object().nid() != Nid::COMMONNAME {
        return Err(LanCertificateError::SubjectShapeInvalid);
    }
    let cn = first
        .data()
        .to_string()
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    let device_text = cn
        .strip_prefix(LAN_CERT_CN_PREFIX)
        .ok_or(LanCertificateError::SubjectShapeInvalid)?;
    let device_bytes = parse_uuid_text(device_text)?;
    Ok(DeviceId::from_bytes(device_bytes))
}

fn parse_san_uri(
    cert: &X509,
    device_bytes: &[u8; UUID_LEN],
) -> Result<[u8; UUID_LEN], LanCertificateError> {
    let san = cert
        .subject_alt_names()
        .ok_or(LanCertificateError::SanShapeInvalid)?;
    let mut entries = san.iter();
    let first = entries.next().ok_or(LanCertificateError::SanShapeInvalid)?;
    if entries.next().is_some() {
        return Err(LanCertificateError::SanShapeInvalid);
    }
    let uri = first.uri().ok_or(LanCertificateError::SanShapeInvalid)?;
    let body = uri
        .strip_prefix(LAN_CERT_SAN_URI_PREFIX)
        .ok_or(LanCertificateError::SanShapeInvalid)?;
    let (tenant_text, san_device_text) = body
        .split_once(LAN_CERT_SAN_DEVICE_SEPARATOR)
        .ok_or(LanCertificateError::SanShapeInvalid)?;
    let tenant_id = parse_uuid_text(tenant_text)?;
    let san_device_bytes = parse_uuid_text(san_device_text)?;
    if san_device_bytes.as_slice() != device_bytes.as_slice() {
        return Err(LanCertificateError::SanShapeInvalid);
    }
    Ok(tenant_id)
}

fn parse_uuid_text(text: &str) -> Result<[u8; UUID_LEN], LanCertificateError> {
    if text.len() != UUID_LEN * 2 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(LanCertificateError::MalformedCertificate);
    }
    let mut bytes = [0u8; UUID_LEN];
    for (index, pair) in text.as_bytes().chunks_exact(2).enumerate() {
        let high_byte = pair
            .first()
            .copied()
            .ok_or(LanCertificateError::MalformedCertificate)?;
        let low_byte = pair
            .get(1)
            .copied()
            .ok_or(LanCertificateError::MalformedCertificate)?;
        let high = hex_nibble(high_byte).ok_or(LanCertificateError::MalformedCertificate)?;
        let low = hex_nibble(low_byte).ok_or(LanCertificateError::MalformedCertificate)?;
        let target = bytes
            .get_mut(index)
            .ok_or(LanCertificateError::MalformedCertificate)?;
        *target = high << 4 | low;
    }
    Ok(bytes)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn verify_self_signature(
    cert: &X509,
    public_key: &openssl::pkey::PKey<openssl::pkey::Public>,
) -> Result<(), LanCertificateError> {
    cert.verify(public_key)
        .map_err(|_| LanCertificateError::BadSelfSignature)?
        .then_some(())
        .ok_or(LanCertificateError::BadSelfSignature)
}

fn certificate_time_bounds(cert: &X509) -> Result<(i64, i64), LanCertificateError> {
    let epoch = Asn1Time::from_unix(0).map_err(|_| LanCertificateError::MalformedCertificate)?;
    let not_before = epoch
        .diff(cert.not_before())
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    let not_after = epoch
        .diff(cert.not_after())
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    let before_secs = i64::from(not_before.days)
        .saturating_mul(SECONDS_PER_DAY)
        .saturating_add(i64::from(not_before.secs));
    let after_secs = i64::from(not_after.days)
        .saturating_mul(SECONDS_PER_DAY)
        .saturating_add(i64::from(not_after.secs));
    Ok((
        before_secs.saturating_mul(MICROS_PER_SECOND),
        after_secs.saturating_mul(MICROS_PER_SECOND),
    ))
}

fn verify_certificate_time(
    identity: &LanCertificateIdentity,
    tier: StoreRiskTier,
    now_unix_micros: i64,
) -> Result<(), LanCertificateError> {
    if now_unix_micros < identity.not_before_us {
        return Err(LanCertificateError::CertificateNotYetValid);
    }
    if now_unix_micros > identity.not_after_us {
        return Err(LanCertificateError::CertificateExpired);
    }
    let duration = identity
        .not_after_us
        .checked_sub(identity.not_before_us)
        .ok_or(LanCertificateError::CertificateValidityTooLong)?;
    let max_days = match tier {
        StoreRiskTier::Standard => STANDARD_MAX_VALIDITY_DAYS,
        StoreRiskTier::HighValue => HIGH_VALUE_MAX_VALIDITY_DAYS,
    };
    let max_us = max_days
        .checked_mul(SECONDS_PER_DAY)
        .and_then(|seconds| seconds.checked_mul(MICROS_PER_SECOND))
        .ok_or(LanCertificateError::CertificateValidityTooLong)?;
    if duration > max_us {
        return Err(LanCertificateError::CertificateValidityTooLong);
    }
    Ok(())
}

fn second_aligned(micros: i64) -> bool {
    micros.rem_euclid(MICROS_PER_SECOND) == 0
}

/// Decoded fields of a single X.509 `Extension` DER structure (RFC 5280 §4.2).
struct ParsedExtension {
    oid_bytes: Vec<u8>,
    oid_dotted: Option<String>,
    critical: bool,
    value: Vec<u8>,
}

fn certificate_extensions(cert: &X509) -> Result<Vec<ParsedExtension>, LanCertificateError> {
    let der = cert
        .to_der()
        .map_err(|_| LanCertificateError::MalformedCertificate)?;
    let certificate_body = der_sequence_contents(&der)?;
    let (tbs_tag, tbs_body, _) = der_tlv(certificate_body)?;
    if tbs_tag != DER_SEQUENCE_TAG {
        return Err(LanCertificateError::MalformedCertificate);
    }
    let mut extensions_tlv: Option<&[u8]> = None;
    let mut rest = tbs_body;
    while !rest.is_empty() {
        let (tag, content, after) = der_tlv(rest)?;
        if tag == DER_EXTENSIONS_TAG {
            if extensions_tlv.is_some() {
                return Err(LanCertificateError::MalformedCertificate);
            }
            extensions_tlv = Some(content);
        }
        rest = after;
    }
    let Some(extensions_tlv) = extensions_tlv else {
        return Ok(Vec::new());
    };
    let extensions_body = der_sequence_contents(extensions_tlv)?;
    let mut parsed = Vec::new();
    let mut rest = extensions_body;
    while !rest.is_empty() {
        let (tag, content, after) = der_tlv(rest)?;
        if tag != DER_SEQUENCE_TAG {
            return Err(LanCertificateError::MalformedCertificate);
        }
        parsed.push(parse_extension_body(content)?);
        rest = after;
    }
    Ok(parsed)
}

fn validate_unknown_critical_extensions(
    extensions: &[ParsedExtension],
) -> Result<(), LanCertificateError> {
    for extension in extensions {
        if !extension.critical || extension.oid_bytes == IDENTITY_EXTENSION_OID_DER {
            continue;
        }
        let Some(oid) = extension.oid_dotted.as_deref() else {
            return Err(LanCertificateError::UnknownCriticalExtension);
        };
        if !ALLOWED_CRITICAL_EXTENSION_OIDS.contains(&oid) {
            return Err(LanCertificateError::UnknownCriticalExtension);
        }
    }
    Ok(())
}

fn find_identity_extension(
    extensions: &[ParsedExtension],
) -> Result<&ParsedExtension, LanCertificateError> {
    let mut found = None;
    for extension in extensions {
        if extension.oid_bytes != IDENTITY_EXTENSION_OID_DER {
            continue;
        }
        if found.is_some() {
            return Err(LanCertificateError::IdentityExtensionDuplicate);
        }
        found = Some(extension);
    }
    found.ok_or(LanCertificateError::IdentityExtensionMissing)
}

fn find_single_extension<'a>(
    extensions: &'a [ParsedExtension],
    oid_dotted: &str,
) -> Option<&'a ParsedExtension> {
    let mut found = None;
    for extension in extensions {
        if extension.oid_dotted.as_deref() != Some(oid_dotted) {
            continue;
        }
        if found.is_some() {
            return None;
        }
        found = Some(extension);
    }
    found
}

fn decode_identity_extension_body(
    body: &[u8],
    tenant_id: &[u8; UUID_LEN],
    device_id: &DeviceId,
    asn1_before_us: i64,
    asn1_after_us: i64,
) -> Result<u64, LanCertificateError> {
    let decoded =
        decode_deterministic(body).map_err(|_| LanCertificateError::IdentityExtensionMalformed)?;
    let CborValue::Map(entries) = decoded else {
        return Err(LanCertificateError::IdentityExtensionMalformed);
    };
    if entries.len() != LAN_IDENTITY_EXT_FIELD_COUNT {
        return Err(LanCertificateError::IdentityExtensionMalformed);
    }
    let schema =
        cbor_u64(&entries, "schema").ok_or(LanCertificateError::IdentityExtensionMalformed)?;
    if schema != LAN_IDENTITY_EXT_SCHEMA {
        return Err(LanCertificateError::IdentityExtensionMalformed);
    }
    let body_tenant =
        cbor_bytes(&entries, "tenant_id").ok_or(LanCertificateError::IdentityExtensionMalformed)?;
    if body_tenant != tenant_id.as_slice() {
        return Err(LanCertificateError::IdentityExtensionMalformed);
    }
    let body_device =
        cbor_bytes(&entries, "device_id").ok_or(LanCertificateError::IdentityExtensionMalformed)?;
    if body_device != device_id.as_bytes().as_slice() {
        return Err(LanCertificateError::IdentityExtensionMalformed);
    }
    let roster_seq =
        cbor_u64(&entries, "roster_seq").ok_or(LanCertificateError::IdentityExtensionMalformed)?;
    if roster_seq == 0 {
        return Err(LanCertificateError::RosterSequenceInvalid);
    }
    let before_raw = cbor_u64(&entries, "not_before_us")
        .ok_or(LanCertificateError::IdentityExtensionMalformed)?;
    let after_raw = cbor_u64(&entries, "not_after_us")
        .ok_or(LanCertificateError::IdentityExtensionMalformed)?;
    let before_us =
        i64::try_from(before_raw).map_err(|_| LanCertificateError::IdentityExtensionMalformed)?;
    let after_us =
        i64::try_from(after_raw).map_err(|_| LanCertificateError::IdentityExtensionMalformed)?;
    if !second_aligned(before_us) || !second_aligned(after_us) {
        return Err(LanCertificateError::TimeNotSecondAligned);
    }
    if before_us != asn1_before_us || after_us != asn1_after_us {
        return Err(LanCertificateError::IdentityTimeMismatch);
    }
    Ok(roster_seq)
}

fn cbor_u64(entries: &[(&str, CborValue<'_>)], key: &str) -> Option<u64> {
    entries.iter().find_map(|(candidate, value)| {
        if *candidate == key {
            if let CborValue::Uint(raw) = value {
                return Some(*raw);
            }
        }
        None
    })
}

fn cbor_bytes<'a>(entries: &'a [(&str, CborValue<'a>)], key: &str) -> Option<&'a [u8]> {
    entries.iter().find_map(|(candidate, value)| {
        if *candidate == key {
            if let CborValue::Bytes(raw) = value {
                return Some(*raw);
            }
        }
        None
    })
}

/// Parses the body (contents) of a single X.509 `Extension` SEQUENCE (RFC 5280 §4.2).
fn parse_extension_body(body: &[u8]) -> Result<ParsedExtension, LanCertificateError> {
    let mut oid: Option<&[u8]> = None;
    let mut critical = false;
    let mut value: Option<&[u8]> = None;
    let mut rest = body;
    while !rest.is_empty() {
        let (tag, content, after) = der_tlv(rest)?;
        match tag {
            DER_OID_TAG => {
                if oid.is_some() {
                    return Err(LanCertificateError::MalformedCertificate);
                }
                oid = Some(content);
            }
            DER_BOOLEAN_TAG => {
                if content.len() != 1 {
                    return Err(LanCertificateError::MalformedCertificate);
                }
                critical = content
                    .first()
                    .copied()
                    .ok_or(LanCertificateError::MalformedCertificate)?
                    != 0x00;
            }
            DER_OCTET_STRING_TAG => {
                if value.is_some() {
                    return Err(LanCertificateError::MalformedCertificate);
                }
                value = Some(content);
            }
            _ => return Err(LanCertificateError::MalformedCertificate),
        }
        rest = after;
    }
    let oid_bytes = oid.ok_or(LanCertificateError::MalformedCertificate)?;
    let oid_dotted = oid_to_dotted(oid_bytes);
    let value = value
        .ok_or(LanCertificateError::MalformedCertificate)?
        .to_vec();
    Ok(ParsedExtension {
        oid_bytes: oid_bytes.to_vec(),
        oid_dotted,
        critical,
        value,
    })
}

fn der_sequence_contents(der: &[u8]) -> Result<&[u8], LanCertificateError> {
    let (tag, content, after) = der_tlv(der)?;
    if tag != DER_SEQUENCE_TAG || !after.is_empty() {
        return Err(LanCertificateError::MalformedCertificate);
    }
    Ok(content)
}

fn der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), LanCertificateError> {
    let tag = input
        .first()
        .copied()
        .ok_or(LanCertificateError::MalformedCertificate)?;
    let length_input = input
        .get(1..)
        .ok_or(LanCertificateError::MalformedCertificate)?;
    let (length, header_length) = der_length(length_input)?;
    let content_start = 1usize
        .checked_add(header_length)
        .ok_or(LanCertificateError::MalformedCertificate)?;
    let content_end = content_start
        .checked_add(length)
        .ok_or(LanCertificateError::MalformedCertificate)?;
    let content = input
        .get(content_start..content_end)
        .ok_or(LanCertificateError::MalformedCertificate)?;
    let after = input
        .get(content_end..)
        .ok_or(LanCertificateError::MalformedCertificate)?;
    Ok((tag, content, after))
}

fn der_length(input: &[u8]) -> Result<(usize, usize), LanCertificateError> {
    let first = input
        .first()
        .copied()
        .ok_or(LanCertificateError::MalformedCertificate)?;
    if first < DER_LONG_FORM_FLAG {
        return Ok((usize::from(first), 1));
    }
    let count = usize::from(first & DER_LONG_FORM_MASK);
    if count == 0 || count > DER_MAX_LENGTH_BYTES {
        return Err(LanCertificateError::MalformedCertificate);
    }
    let end = 1usize
        .checked_add(count)
        .ok_or(LanCertificateError::MalformedCertificate)?;
    let bytes = input
        .get(1..end)
        .ok_or(LanCertificateError::MalformedCertificate)?;
    let mut length: usize = 0;
    for byte in bytes {
        let doubled = length
            .checked_mul(DER_LENGTH_RADIX)
            .ok_or(LanCertificateError::MalformedCertificate)?;
        length = doubled
            .checked_add(usize::from(*byte))
            .ok_or(LanCertificateError::MalformedCertificate)?;
    }
    Ok((length, end))
}

fn oid_to_dotted(oid: &[u8]) -> Option<String> {
    let first = usize::from(*oid.first()?);
    let mut parts = Vec::new();
    match first {
        0..=39 => {
            parts.push(0usize);
            parts.push(first);
        }
        40..=79 => {
            parts.push(1usize);
            parts.push(first - 40);
        }
        _ => {
            parts.push(2usize);
            parts.push(first - 80);
        }
    }
    let mut accumulator: usize = 0;
    let mut in_arc = false;
    for byte in oid.get(1..)? {
        let widened = accumulator.checked_mul(128)?;
        accumulator = widened.checked_add(usize::from(byte & 0x7F))?;
        if byte & 0x80 == 0 {
            parts.push(accumulator);
            accumulator = 0;
            in_arc = false;
        } else {
            in_arc = true;
        }
    }
    if in_arc {
        return None;
    }
    let mut out = String::new();
    for (index, part) in parts.iter().enumerate() {
        if index > 0 {
            out.push('.');
        }
        out.push_str(&part.to_string());
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_oid_der_matches_dotted_constant() -> Result<(), String> {
        let object = Asn1Object::from_str(ATAGO_LAN_IDENTITY_EXT_OID).map_err(|e| e.to_string())?;
        assert_eq!(object.as_slice(), IDENTITY_EXTENSION_OID_DER);
        Ok(())
    }

    #[test]
    fn oid_to_dotted_handles_single_byte_and_multi_byte_arcs() {
        let key_usage = [0x06, 0x03, 0x55, 0x1D, 0x0F];
        assert_eq!(oid_to_dotted(&key_usage[2..]), Some("2.5.29.15".to_owned()));
        let large_arc = [
            0x69, 0x83, 0xC9, 0xB7, 0xD1, 0xB0, 0xB3, 0xF3, 0xEA, 0xA9, 0xD7, 0x8C, 0xAF, 0x87,
            0xA5, 0xF3, 0xD2, 0xAD, 0xB8, 0x6D, 0x01,
        ];
        assert_eq!(oid_to_dotted(&large_arc), None);
    }
}
