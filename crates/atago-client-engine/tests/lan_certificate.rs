//! B4.3 LAN device certificate profile, issuance, and roster verifier tests.

use std::collections::BTreeSet;

use atago_client_engine::constants::ATAGO_LAN_IDENTITY_EXT_OID;
use atago_client_engine::lan_certificate::{
    issue_lan_device_certificate, parse_lan_certificate, verify_lan_certificate,
    verify_stored_lan_certificate, LanCertificateError, LanCertificateIssueInput,
    LanRosterVerifier, StaticRosterVerifier,
};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{ED25519_PUBKEY_LEN, ED25519_SEED_LEN, MLDSA65_PUBKEY_LEN, UUID_LEN};
use atago_core::device_record::DeviceStatus;
use atago_core::ids::{DeviceId, Hash32};
use atago_vault_sql::peer_roster::{
    RosterDeviceEntry, StoreRiskTier, StoreRosterSnapshot, StoredStoreRoster,
    STORE_ROSTER_SCHEMA_V1,
};
use openssl::asn1::{Asn1Object, Asn1OctetString, Asn1Time};
use openssl::bn::{BigNum, MsbOption};
use openssl::hash::MessageDigest;
use openssl::pkey::{Id, PKey, Private};
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::{X509Builder, X509Extension, X509NameBuilder};
use zeroize::Zeroizing;

const MICROS_PER_SECOND: i64 = 1_000_000;
const SECONDS_PER_DAY: i64 = 24 * 60 * 60;
const STANDARD_DAYS: i64 = 30;
const HIGH_VALUE_DAYS: i64 = 14;
const TEST_ROSTER_SEQ: u64 = 7;
const TEST_NOT_BEFORE_US: i64 = 1_800_000_000 * MICROS_PER_SECOND;
const TEST_MINUTE_US: i64 = 60 * MICROS_PER_SECOND;
const CERT_WINDOW_US: i64 = 10 * SECONDS_PER_DAY * MICROS_PER_SECOND;
const SERIAL_BITS_DEFAULT: i32 = 128;
const SERIAL_BITS_SHORT: i32 = 64;

const TEST_TENANT: [u8; UUID_LEN] = [0x71u8; UUID_LEN];
const TEST_DEVICE: [u8; UUID_LEN] = [0xD1u8; UUID_LEN];

fn device_key(seed_byte: u8) -> Result<PKey<Private>, String> {
    let seed = Zeroizing::new([seed_byte; ED25519_SEED_LEN]);
    PKey::private_key_from_raw_bytes(seed.as_slice(), Id::ED25519).map_err(|e| e.to_string())
}

fn public_bytes(key: &PKey<Private>) -> Result<[u8; ED25519_PUBKEY_LEN], String> {
    key.raw_public_key()
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "unexpected Ed25519 public key length".to_owned())
}

fn issue_input(
    store_tier: StoreRiskTier,
    roster_seq: u64,
    not_before_us: i64,
) -> LanCertificateIssueInput {
    LanCertificateIssueInput {
        tenant_id: TEST_TENANT,
        device_id: DeviceId::from_bytes(TEST_DEVICE),
        roster_seq,
        store_tier,
        not_before_us,
    }
}

fn roster_device(
    device_id: DeviceId,
    ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    status: DeviceStatus,
) -> RosterDeviceEntry {
    RosterDeviceEntry {
        device_id,
        ed25519_pub,
        mldsa65_pub: [0u8; MLDSA65_PUBKEY_LEN],
        status,
        server_device_head_hash: Hash32::ZERO,
    }
}

fn snapshot_with(
    tenant_id: [u8; UUID_LEN],
    devices: Vec<RosterDeviceEntry>,
    store_tier: StoreRiskTier,
    issued_at_micros: i64,
) -> StoreRosterSnapshot {
    StoreRosterSnapshot {
        schema: STORE_ROSTER_SCHEMA_V1,
        tenant_id,
        roster_seq: TEST_ROSTER_SEQ,
        issued_at_micros,
        store_tier,
        owner_keys: Vec::new(),
        devices,
        actors: Vec::new(),
        certs: Vec::new(),
        revoked_cert_ids: BTreeSet::new(),
        server_roster_sig: None,
    }
}

fn stored_snapshot(
    tenant_id: [u8; UUID_LEN],
    devices: Vec<RosterDeviceEntry>,
    store_tier: StoreRiskTier,
    issued_at_micros: i64,
) -> StoredStoreRoster {
    StoredStoreRoster {
        snapshot: snapshot_with(tenant_id, devices, store_tier, issued_at_micros),
        received_at_micros: issued_at_micros,
    }
}

fn uuid_hex(bytes: &[u8; UUID_LEN]) -> String {
    let mut out = String::with_capacity(UUID_LEN * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Deviations from the ratified profile for negative parsing tests.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BasicConstraintsKnob {
    Valid,
    Missing,
    CaTrue,
    NonCritical,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IdentityKnob {
    Valid,
    Missing,
    Duplicate,
    Critical,
    RosterSeqZero,
    TimeMismatch,
    NotSecondAligned,
}

#[derive(Clone)]
struct CertKnobs {
    serial_bits: i32,
    separate_issuer: bool,
    basic_constraints: BasicConstraintsKnob,
    key_usage_critical: bool,
    key_usage_extra: bool,
    eku_extra: bool,
    subject_extra: bool,
    san_extra: bool,
    unknown_critical: bool,
    identity: IdentityKnob,
}

impl Default for CertKnobs {
    fn default() -> Self {
        Self {
            serial_bits: SERIAL_BITS_DEFAULT,
            separate_issuer: false,
            basic_constraints: BasicConstraintsKnob::Valid,
            key_usage_critical: true,
            key_usage_extra: false,
            eku_extra: false,
            subject_extra: false,
            san_extra: false,
            unknown_critical: false,
            identity: IdentityKnob::Valid,
        }
    }
}

fn append_der_extension(
    builder: &mut X509Builder,
    oid_text: &str,
    critical: bool,
    body: &[u8],
) -> Result<(), String> {
    let oid = Asn1Object::from_str(oid_text).map_err(|e| e.to_string())?;
    let octets = Asn1OctetString::new_from_bytes(body).map_err(|e| e.to_string())?;
    let extension =
        X509Extension::new_from_der(&oid, critical, &octets).map_err(|e| e.to_string())?;
    builder
        .append_extension(extension)
        .map_err(|e| e.to_string())
}

fn identity_body(device_id: DeviceId, knob: IdentityKnob) -> Result<Vec<u8>, String> {
    let roster_seq = if knob == IdentityKnob::RosterSeqZero {
        0
    } else {
        TEST_ROSTER_SEQ
    };
    let not_after_us = TEST_NOT_BEFORE_US + CERT_WINDOW_US;
    let (before_us, after_us) = match knob {
        IdentityKnob::TimeMismatch => (TEST_NOT_BEFORE_US, not_after_us + MICROS_PER_SECOND),
        IdentityKnob::NotSecondAligned => (TEST_NOT_BEFORE_US + 5, not_after_us),
        _ => (TEST_NOT_BEFORE_US, not_after_us),
    };
    let root = CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("tenant_id", CborValue::Bytes(TEST_TENANT.as_slice())),
        (
            "device_id",
            CborValue::Bytes(device_id.as_bytes().as_slice()),
        ),
        ("roster_seq", CborValue::Uint(roster_seq)),
        ("not_before_us", CborValue::Uint(before_us as u64)),
        ("not_after_us", CborValue::Uint(after_us as u64)),
    ]);
    encode(&root).map_err(|_| "cbor encode".to_owned())
}

fn build_custom_certificate(key: &PKey<Private>, knobs: &CertKnobs) -> Result<Vec<u8>, String> {
    let device_id = DeviceId::from_bytes(TEST_DEVICE);
    let device_hex = uuid_hex(&TEST_DEVICE);
    let cn = format!("atago-device:{device_hex}");

    let mut subject_builder = X509NameBuilder::new().map_err(|e| e.to_string())?;
    subject_builder
        .append_entry_by_text("CN", &cn)
        .map_err(|e| e.to_string())?;
    if knobs.subject_extra {
        subject_builder
            .append_entry_by_text("O", "atago-test")
            .map_err(|e| e.to_string())?;
    }
    let subject = subject_builder.build();

    let issuer_cn = if knobs.separate_issuer {
        "atago-device:other"
    } else {
        &cn
    };
    let mut issuer_builder = X509NameBuilder::new().map_err(|e| e.to_string())?;
    issuer_builder
        .append_entry_by_text("CN", issuer_cn)
        .map_err(|e| e.to_string())?;
    if knobs.subject_extra {
        issuer_builder
            .append_entry_by_text("O", "atago-test")
            .map_err(|e| e.to_string())?;
    }
    let issuer = issuer_builder.build();

    let mut serial = BigNum::new().map_err(|e| e.to_string())?;
    serial
        .rand(knobs.serial_bits, MsbOption::ONE, false)
        .map_err(|e| e.to_string())?;
    let serial = serial.to_asn1_integer().map_err(|e| e.to_string())?;

    let not_before =
        Asn1Time::from_unix(TEST_NOT_BEFORE_US / MICROS_PER_SECOND).map_err(|e| e.to_string())?;
    let not_after = Asn1Time::from_unix((TEST_NOT_BEFORE_US + CERT_WINDOW_US) / MICROS_PER_SECOND)
        .map_err(|e| e.to_string())?;

    let mut builder = X509Builder::new().map_err(|e| e.to_string())?;
    builder.set_version(2).map_err(|e| e.to_string())?;
    builder
        .set_serial_number(&serial)
        .map_err(|e| e.to_string())?;
    builder
        .set_subject_name(&subject)
        .map_err(|e| e.to_string())?;
    builder
        .set_issuer_name(&issuer)
        .map_err(|e| e.to_string())?;
    builder.set_pubkey(key).map_err(|e| e.to_string())?;
    builder
        .set_not_before(not_before.as_ref())
        .map_err(|e| e.to_string())?;
    builder
        .set_not_after(not_after.as_ref())
        .map_err(|e| e.to_string())?;

    match knobs.basic_constraints {
        BasicConstraintsKnob::Valid => {
            let extension = BasicConstraints::new()
                .critical()
                .build()
                .map_err(|e| e.to_string())?;
            builder
                .append_extension(extension)
                .map_err(|e| e.to_string())?;
        }
        BasicConstraintsKnob::Missing => {}
        BasicConstraintsKnob::CaTrue => {
            let extension = BasicConstraints::new()
                .critical()
                .ca()
                .build()
                .map_err(|e| e.to_string())?;
            builder
                .append_extension(extension)
                .map_err(|e| e.to_string())?;
        }
        BasicConstraintsKnob::NonCritical => {
            let extension = BasicConstraints::new().build().map_err(|e| e.to_string())?;
            builder
                .append_extension(extension)
                .map_err(|e| e.to_string())?;
        }
    }

    let mut key_usage = KeyUsage::new();
    key_usage.digital_signature();
    if knobs.key_usage_extra {
        key_usage.data_encipherment();
    }
    if knobs.key_usage_critical {
        key_usage.critical();
    }
    builder
        .append_extension(key_usage.build().map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;

    let mut extended_usage = ExtendedKeyUsage::new();
    extended_usage.client_auth().server_auth();
    if knobs.eku_extra {
        extended_usage.email_protection();
    }
    builder
        .append_extension(extended_usage.build().map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;

    let san_uri = format!(
        "urn:atago:tenant:{}:device:{device_hex}",
        uuid_hex(&TEST_TENANT)
    );
    let mut san = SubjectAlternativeName::new();
    san.uri(&san_uri);
    if knobs.san_extra {
        san.ip("127.0.0.1");
    }
    builder
        .append_extension(
            san.build(&builder.x509v3_context(None, None))
                .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;

    if knobs.unknown_critical {
        append_der_extension(&mut builder, "1.2.3.4.5.6.7", true, &[0x05, 0x00])?;
    }

    match knobs.identity {
        IdentityKnob::Missing => {}
        _ => {
            let body = identity_body(device_id, knobs.identity)?;
            let critical = knobs.identity == IdentityKnob::Critical;
            append_der_extension(&mut builder, ATAGO_LAN_IDENTITY_EXT_OID, critical, &body)?;
            if knobs.identity == IdentityKnob::Duplicate {
                append_der_extension(&mut builder, ATAGO_LAN_IDENTITY_EXT_OID, false, &body)?;
            }
        }
    }

    builder
        .sign(key, MessageDigest::null())
        .map_err(|e| e.to_string())?;
    builder.build().to_pem().map_err(|e| e.to_string())
}

fn assert_profile_rejection(
    key: &PKey<Private>,
    knobs: CertKnobs,
    expected: LanCertificateError,
) -> Result<(), String> {
    let pem = build_custom_certificate(key, &knobs)?;
    assert_eq!(parse_lan_certificate(&pem), Err(expected));
    Ok(())
}

#[test]
fn issued_certificate_round_trips_against_roster() -> Result<(), String> {
    let key = device_key(0x5A)?;
    let public = public_bytes(&key)?;
    let input = issue_input(StoreRiskTier::Standard, TEST_ROSTER_SEQ, TEST_NOT_BEFORE_US);
    let (pem, identity) = issue_lan_device_certificate(&key, &input).map_err(|e| e.to_string())?;

    assert_eq!(identity.tenant_id, TEST_TENANT);
    assert_eq!(identity.device_id, DeviceId::from_bytes(TEST_DEVICE));
    assert_eq!(identity.ed25519_pub, public);
    assert_eq!(identity.roster_seq, TEST_ROSTER_SEQ);
    assert_eq!(identity.not_before_us, TEST_NOT_BEFORE_US);
    assert_eq!(
        identity.not_after_us,
        TEST_NOT_BEFORE_US + STANDARD_DAYS * SECONDS_PER_DAY * MICROS_PER_SECOND
    );

    let parsed = parse_lan_certificate(&pem).map_err(|e| e.to_string())?;
    assert_eq!(parsed, identity);

    let snapshot = snapshot_with(
        TEST_TENANT,
        vec![roster_device(
            DeviceId::from_bytes(TEST_DEVICE),
            public,
            DeviceStatus::Active,
        )],
        StoreRiskTier::Standard,
        TEST_NOT_BEFORE_US,
    );
    let verified =
        verify_lan_certificate(&identity, &snapshot, TEST_NOT_BEFORE_US + TEST_MINUTE_US)
            .map_err(|e| e.to_string())?;
    assert_eq!(verified, identity);
    Ok(())
}

#[test]
fn high_value_issue_uses_14_day_window() -> Result<(), String> {
    let key = device_key(0x5B)?;
    let input = issue_input(
        StoreRiskTier::HighValue,
        TEST_ROSTER_SEQ,
        TEST_NOT_BEFORE_US,
    );
    let (_, identity) = issue_lan_device_certificate(&key, &input).map_err(|e| e.to_string())?;
    assert_eq!(
        identity.not_after_us,
        TEST_NOT_BEFORE_US + HIGH_VALUE_DAYS * SECONDS_PER_DAY * MICROS_PER_SECOND
    );
    Ok(())
}

#[test]
fn issuance_rejects_bad_inputs() -> Result<(), String> {
    let key = device_key(0x5C)?;
    let zero_seq = issue_input(StoreRiskTier::Standard, 0, TEST_NOT_BEFORE_US);
    assert_eq!(
        issue_lan_device_certificate(&key, &zero_seq),
        Err(LanCertificateError::RosterSequenceInvalid)
    );
    let unaligned = issue_input(
        StoreRiskTier::Standard,
        TEST_ROSTER_SEQ,
        TEST_NOT_BEFORE_US + 5,
    );
    assert_eq!(
        issue_lan_device_certificate(&key, &unaligned),
        Err(LanCertificateError::InvalidTimeBounds)
    );
    Ok(())
}

#[test]
fn profile_deviations_are_rejected_fail_closed() -> Result<(), String> {
    let key = device_key(0x5D)?;

    let short_serial = CertKnobs {
        serial_bits: SERIAL_BITS_SHORT,
        ..CertKnobs::default()
    };
    assert_profile_rejection(
        &key,
        short_serial,
        LanCertificateError::SerialBitLengthInvalid,
    )?;

    let separate_issuer = CertKnobs {
        separate_issuer: true,
        ..CertKnobs::default()
    };
    assert_profile_rejection(&key, separate_issuer, LanCertificateError::IssuerMismatch)?;

    let missing_bc = CertKnobs {
        basic_constraints: BasicConstraintsKnob::Missing,
        ..CertKnobs::default()
    };
    assert_profile_rejection(
        &key,
        missing_bc,
        LanCertificateError::BasicConstraintsInvalid,
    )?;

    let ca_true = CertKnobs {
        basic_constraints: BasicConstraintsKnob::CaTrue,
        ..CertKnobs::default()
    };
    assert_profile_rejection(&key, ca_true, LanCertificateError::BasicConstraintsInvalid)?;

    let noncritical_bc = CertKnobs {
        basic_constraints: BasicConstraintsKnob::NonCritical,
        ..CertKnobs::default()
    };
    assert_profile_rejection(
        &key,
        noncritical_bc,
        LanCertificateError::BasicConstraintsInvalid,
    )?;

    let noncritical_ku = CertKnobs {
        key_usage_critical: false,
        ..CertKnobs::default()
    };
    assert_profile_rejection(&key, noncritical_ku, LanCertificateError::KeyUsageInvalid)?;

    let extra_ku = CertKnobs {
        key_usage_extra: true,
        ..CertKnobs::default()
    };
    assert_profile_rejection(&key, extra_ku, LanCertificateError::KeyUsageInvalid)?;

    let extra_eku = CertKnobs {
        eku_extra: true,
        ..CertKnobs::default()
    };
    assert_profile_rejection(
        &key,
        extra_eku,
        LanCertificateError::ExtendedKeyUsageInvalid,
    )?;

    let extra_subject = CertKnobs {
        subject_extra: true,
        ..CertKnobs::default()
    };
    assert_profile_rejection(
        &key,
        extra_subject,
        LanCertificateError::SubjectShapeInvalid,
    )?;

    let extra_san = CertKnobs {
        san_extra: true,
        ..CertKnobs::default()
    };
    assert_profile_rejection(&key, extra_san, LanCertificateError::SanShapeInvalid)?;

    let unknown_critical = CertKnobs {
        unknown_critical: true,
        ..CertKnobs::default()
    };
    assert_profile_rejection(
        &key,
        unknown_critical,
        LanCertificateError::UnknownCriticalExtension,
    )?;

    let missing_identity = CertKnobs {
        identity: IdentityKnob::Missing,
        ..CertKnobs::default()
    };
    assert_profile_rejection(
        &key,
        missing_identity,
        LanCertificateError::IdentityExtensionMissing,
    )?;

    let duplicate_identity = CertKnobs {
        identity: IdentityKnob::Duplicate,
        ..CertKnobs::default()
    };
    assert_profile_rejection(
        &key,
        duplicate_identity,
        LanCertificateError::IdentityExtensionDuplicate,
    )?;

    let critical_identity = CertKnobs {
        identity: IdentityKnob::Critical,
        ..CertKnobs::default()
    };
    assert_profile_rejection(
        &key,
        critical_identity,
        LanCertificateError::IdentityExtensionCritical,
    )?;

    let zero_seq = CertKnobs {
        identity: IdentityKnob::RosterSeqZero,
        ..CertKnobs::default()
    };
    assert_profile_rejection(&key, zero_seq, LanCertificateError::RosterSequenceInvalid)?;

    let time_mismatch = CertKnobs {
        identity: IdentityKnob::TimeMismatch,
        ..CertKnobs::default()
    };
    assert_profile_rejection(
        &key,
        time_mismatch,
        LanCertificateError::IdentityTimeMismatch,
    )?;

    let unaligned = CertKnobs {
        identity: IdentityKnob::NotSecondAligned,
        ..CertKnobs::default()
    };
    assert_profile_rejection(&key, unaligned, LanCertificateError::TimeNotSecondAligned)?;

    Ok(())
}

#[test]
fn static_verifier_tracks_roster_status_and_clock() -> Result<(), String> {
    let key = device_key(0x5E)?;
    let public = public_bytes(&key)?;
    let input = issue_input(StoreRiskTier::Standard, TEST_ROSTER_SEQ, TEST_NOT_BEFORE_US);
    let (_, identity) = issue_lan_device_certificate(&key, &input).map_err(|e| e.to_string())?;
    let device_id = DeviceId::from_bytes(TEST_DEVICE);
    let now = TEST_NOT_BEFORE_US + TEST_MINUTE_US;

    let active = stored_snapshot(
        TEST_TENANT,
        vec![roster_device(device_id, public, DeviceStatus::Active)],
        StoreRiskTier::Standard,
        TEST_NOT_BEFORE_US,
    );
    let verifier = StaticRosterVerifier::new(active, now);
    let session = verifier.verify_peer(&identity).map_err(|e| e.to_string())?;
    assert_eq!(session.tenant_id, TEST_TENANT);
    assert_eq!(session.device_id, device_id);
    assert_eq!(session.certificate_sha256, identity.certificate_sha256);
    assert_eq!(session.roster_seq, TEST_ROSTER_SEQ);
    assert!(verifier.still_valid(&identity));

    let fresh_at_expiry = stored_snapshot(
        TEST_TENANT,
        vec![roster_device(device_id, public, DeviceStatus::Active)],
        StoreRiskTier::Standard,
        identity.not_after_us,
    );
    let verifier =
        StaticRosterVerifier::new(fresh_at_expiry, identity.not_after_us + MICROS_PER_SECOND);
    assert!(!verifier.still_valid(&identity));
    assert_eq!(
        verifier.verify_peer(&identity),
        Err(LanCertificateError::CertificateExpired)
    );

    let restored = stored_snapshot(
        TEST_TENANT,
        vec![roster_device(device_id, public, DeviceStatus::Active)],
        StoreRiskTier::Standard,
        TEST_NOT_BEFORE_US,
    );
    let verifier = StaticRosterVerifier::new(restored, now);
    assert!(verifier.still_valid(&identity));

    let revoked = stored_snapshot(
        TEST_TENANT,
        vec![roster_device(device_id, public, DeviceStatus::Revoked)],
        StoreRiskTier::Standard,
        TEST_NOT_BEFORE_US,
    );
    let verifier = StaticRosterVerifier::new(revoked, now);
    assert_eq!(
        verifier.verify_peer(&identity),
        Err(LanCertificateError::DeviceRevoked)
    );
    assert!(!verifier.still_valid(&identity));

    let stale = stored_snapshot(
        TEST_TENANT,
        vec![roster_device(device_id, public, DeviceStatus::Stale)],
        StoreRiskTier::Standard,
        TEST_NOT_BEFORE_US,
    );
    let verifier = StaticRosterVerifier::new(stale, now);
    assert_eq!(
        verifier.verify_peer(&identity),
        Err(LanCertificateError::DeviceStale)
    );

    let wrong_key = stored_snapshot(
        TEST_TENANT,
        vec![roster_device(
            device_id,
            [0x66u8; ED25519_PUBKEY_LEN],
            DeviceStatus::Active,
        )],
        StoreRiskTier::Standard,
        TEST_NOT_BEFORE_US,
    );
    let verifier = StaticRosterVerifier::new(wrong_key, now);
    assert_eq!(
        verifier.verify_peer(&identity),
        Err(LanCertificateError::KeyMismatch)
    );
    Ok(())
}

#[test]
fn time_and_tier_gates_reject_certificates() -> Result<(), String> {
    let key = device_key(0x5F)?;
    let public = public_bytes(&key)?;
    let input = issue_input(StoreRiskTier::Standard, TEST_ROSTER_SEQ, TEST_NOT_BEFORE_US);
    let (_, identity) = issue_lan_device_certificate(&key, &input).map_err(|e| e.to_string())?;
    let device_id = DeviceId::from_bytes(TEST_DEVICE);
    let snapshot = snapshot_with(
        TEST_TENANT,
        vec![roster_device(device_id, public, DeviceStatus::Active)],
        StoreRiskTier::Standard,
        TEST_NOT_BEFORE_US,
    );

    assert_eq!(
        verify_lan_certificate(&identity, &snapshot, TEST_NOT_BEFORE_US - MICROS_PER_SECOND),
        Err(LanCertificateError::CertificateNotYetValid)
    );
    assert_eq!(
        verify_lan_certificate(
            &identity,
            &snapshot,
            identity.not_after_us + MICROS_PER_SECOND
        ),
        Err(LanCertificateError::CertificateExpired)
    );

    let mut high_value = snapshot;
    high_value.store_tier = StoreRiskTier::HighValue;
    assert_eq!(
        verify_lan_certificate(&identity, &high_value, TEST_NOT_BEFORE_US + TEST_MINUTE_US),
        Err(LanCertificateError::CertificateValidityTooLong)
    );

    let other_tenant = snapshot_with(
        [0x72u8; UUID_LEN],
        vec![roster_device(device_id, public, DeviceStatus::Active)],
        StoreRiskTier::Standard,
        TEST_NOT_BEFORE_US,
    );
    assert_eq!(
        verify_lan_certificate(
            &identity,
            &other_tenant,
            TEST_NOT_BEFORE_US + TEST_MINUTE_US
        ),
        Err(LanCertificateError::TenantMismatch)
    );
    Ok(())
}

#[test]
fn stale_roster_blocks_stored_verification() -> Result<(), String> {
    let key = device_key(0x60)?;
    let public = public_bytes(&key)?;
    let input = issue_input(StoreRiskTier::Standard, TEST_ROSTER_SEQ, TEST_NOT_BEFORE_US);
    let (_, identity) = issue_lan_device_certificate(&key, &input).map_err(|e| e.to_string())?;
    let device_id = DeviceId::from_bytes(TEST_DEVICE);
    let stored = stored_snapshot(
        TEST_TENANT,
        vec![roster_device(device_id, public, DeviceStatus::Active)],
        StoreRiskTier::Standard,
        TEST_NOT_BEFORE_US,
    );
    let now = TEST_NOT_BEFORE_US + 31 * SECONDS_PER_DAY * MICROS_PER_SECOND;
    assert_eq!(
        verify_stored_lan_certificate(&identity, &stored, now),
        Err(LanCertificateError::RosterTooStale)
    );
    Ok(())
}
