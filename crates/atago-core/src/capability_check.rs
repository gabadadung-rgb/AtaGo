//! admit() check #11, capability certificate (SAD 4.7, section 5 row 11; ADR-0021).
//!
//! Pure check. The owner signature is verified over the raw certificate bytes first, then the
//! certificate is read, then bound to the tenant and actor, the validity window and the action.
//! Every failure is FORBIDDEN_CAPABILITY (ADR-0021 item 7). Nothing in `body` is read except the
//! actor id that check #2 already extracted: roles claimed in the payload are never trusted
//! (SAD section 5, CLAUDE.md 5.3).

use crate::cbor::{decode_deterministic, CborValue};
use crate::clock_drift_check::CertValidityWindow;
use crate::constants::{
    CAP_CERT_ROOT_KEY_COUNT, CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX,
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN, KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE,
    KEY_SCHEMA, KEY_TENANT_ID, MAX_ACTION_NAME_BYTES, MAX_CAPABILITY_ACTIONS,
    MAX_CAPABILITY_CERT_BYTES, UUID_LEN,
};
use crate::decision::RejectCode;
use crate::error::DomainError;
use crate::ids::ActorId;
use crate::payload_shape::{lookup, PayloadView};
use crate::signature::verify_ed25519;

const FORBIDDEN: RejectCode = RejectCode::ForbiddenCapability;

type Entries<'v, 'a> = &'v [(&'a str, CborValue<'a>)];

/// A raw capability certificate, the owner signature over it, and its revocation state
/// (SAD section 5; ADR-0117).
#[derive(Debug, Clone, Copy)]
pub struct CertificateInput<'a> {
    pub bytes: &'a [u8],
    pub owner_sig: &'a [u8; ED25519_SIG_LEN],
    pub revoked: bool,
}

/// A certificate that passed the shape rules (SAD 4.7, ADR-0021 item 4).
#[derive(Debug)]
struct Cert {
    tenant_id: [u8; UUID_LEN],
    actor_id: [u8; UUID_LEN],
    actions: Vec<String>,
    not_before: i64,
    not_after: i64,
}

/// Action an event type requires (ADR-0021 item 1): the type name itself. Kept as one function
/// so a different mapping later changes a single place.
pub fn required_action(event_type: &str) -> &str {
    event_type
}

/// Every domain error from certificate bytes or keys is FORBIDDEN_CAPABILITY (ADR-0021 item 7).
/// No wildcard arm: a new `DomainError` variant must break compilation here (ADR-0012 pattern).
fn map_cert_error(error: DomainError) -> RejectCode {
    match error {
        DomainError::MalformedCbor
        | DomainError::DuplicateMapKey
        | DomainError::CborLengthOverflow
        | DomainError::InvalidPublicKey
        | DomainError::BadSignature
        | DomainError::InvalidLength { .. }
        | DomainError::InvalidSchemaVersion
        | DomainError::DuplicateTypeRegistration
        | DomainError::EmptySchemaVersions
        | DomainError::EmptyEventType
        | DomainError::ReservedEventType
        // Vault errors (ADR-0054) never come from certificate checks; fail closed anyway.
        | DomainError::VaultLocked
        | DomainError::InvalidIdleTimeout
        | DomainError::PinWipeRequired
        // Store errors (ADR-0059) never come from certificate checks; fail closed anyway.
        | DomainError::PinStoreUnavailable
        // KDF errors (ADR-0062) never come from certificate checks either.
        | DomainError::InvalidKdfParams
        | DomainError::KdfFailed
        | DomainError::InvalidVaultBlob
        | DomainError::DeviceSecretUnavailable
        | DomainError::EntropyUnavailable
        | DomainError::VaultSealFailed
        | DomainError::VaultWipeFailed
        | DomainError::VaultAlreadyProvisioned => FORBIDDEN,
        // Local chain errors (Irisan 4E-2) never come from certificate checks; fail closed anyway.
        DomainError::DatabaseUnavailable
        | DomainError::DatabaseCorrupt
        | DomainError::DatabaseFailed
        | DomainError::LocalDeviceHeadMismatch
        | DomainError::EventIdMismatch
        | DomainError::LocalDeviceIdMismatch
        | DomainError::ActorKeyUnavailable
        | DomainError::SameActorAndApprover
        | DomainError::InvalidTimestamp
        | DomainError::DeviceMldsaKeyUnavailable
        | DomainError::MldsaSigningFailed
        | DomainError::PinTooShort { .. }
        | DomainError::HardwareKeystoreRequired
        | DomainError::InsufficientDeviceMemory { .. }
        | DomainError::DevicePasscodeRequired
        | DomainError::ProtectionDowngradeRejected
        | DomainError::InvalidVaultMeta
        | DomainError::InvalidOfflinePolicy
        | DomainError::EmptyReleaseEventList
        | DomainError::OutsideCertificateWindow
        | DomainError::LocalClockSkewTooLarge
        | DomainError::LocalChainRecoveryRequired
        | DomainError::LocalChainRecoveryMismatch
        | DomainError::RecoveryReversalTargetRejected
        | DomainError::RecoverySourceNotRecoverable
        | DomainError::WindowsFallbackReasonRequired
        | DomainError::LinuxFallbackReasonRequired
        | DomainError::InconsistentProtectionReport
        | DomainError::InvalidPosPayload => FORBIDDEN,
    }
}

fn verify_owner_signature_domain(
    cert_bytes: &[u8],
    cert_sig: &[u8; ED25519_SIG_LEN],
    owner_pub: &[u8; ED25519_PUBKEY_LEN],
) -> Result<(), DomainError> {
    let message = [CAP_CERT_SIGNATURE_PREFIX, cert_bytes].concat();
    verify_ed25519(owner_pub, &message, cert_sig)
}

/// Owner signature over UTF-8 prefix || raw certificate bytes, strict mode (SAD 4.7, 4.9).
fn verify_signature(
    cert_bytes: &[u8],
    cert_sig: &[u8; ED25519_SIG_LEN],
    owner_pub: &[u8; ED25519_PUBKEY_LEN],
) -> Result<(), RejectCode> {
    verify_owner_signature_domain(cert_bytes, cert_sig, owner_pub).map_err(map_cert_error)
}

fn check_schema(entries: Entries<'_, '_>) -> Result<(), RejectCode> {
    match lookup(entries, KEY_SCHEMA) {
        Some(CborValue::Uint(version)) if *version == CAP_CERT_SCHEMA_VERSION => Ok(()),
        _ => Err(FORBIDDEN),
    }
}

fn read_id(entries: Entries<'_, '_>, key: &str) -> Result<[u8; UUID_LEN], RejectCode> {
    match lookup(entries, key) {
        Some(CborValue::Bytes(raw)) => <[u8; UUID_LEN]>::try_from(*raw).map_err(|_| FORBIDDEN),
        _ => Err(FORBIDDEN),
    }
}

/// Times are unsigned in CBOR and must fit `i64` (ADR-0021 item 4).
fn read_time(entries: Entries<'_, '_>, key: &str) -> Result<i64, RejectCode> {
    match lookup(entries, key) {
        Some(CborValue::Uint(value)) => i64::try_from(*value).map_err(|_| FORBIDDEN),
        _ => Err(FORBIDDEN),
    }
}

/// An empty list is read as an empty text list (ADR-0020 item 3) and grants nothing.
fn read_actions(entries: Entries<'_, '_>) -> Result<Vec<String>, RejectCode> {
    match lookup(entries, KEY_ACTIONS) {
        Some(CborValue::TextList(items)) => {
            if items.len() > MAX_CAPABILITY_ACTIONS
                || items.iter().any(|item| item.len() > MAX_ACTION_NAME_BYTES)
            {
                return Err(FORBIDDEN);
            }
            Ok(items.iter().map(|item| String::from(*item)).collect())
        }
        _ => Err(FORBIDDEN),
    }
}

/// Root holds exactly six keys, all present (so no other key can exist), each of the right type.
fn parse_cert(bytes: &[u8]) -> Result<Cert, RejectCode> {
    if bytes.len() > MAX_CAPABILITY_CERT_BYTES {
        return Err(FORBIDDEN);
    }
    let root = decode_deterministic(bytes).map_err(map_cert_error)?;
    let entries = match &root {
        CborValue::Map(entries) => entries.as_slice(),
        _ => return Err(FORBIDDEN),
    };
    if entries.len() != CAP_CERT_ROOT_KEY_COUNT {
        return Err(FORBIDDEN);
    }
    check_schema(entries)?;
    let cert = Cert {
        tenant_id: read_id(entries, KEY_TENANT_ID)?,
        actor_id: read_id(entries, KEY_ACTOR_ID)?,
        actions: read_actions(entries)?,
        not_before: read_time(entries, KEY_NOT_BEFORE)?,
        not_after: read_time(entries, KEY_NOT_AFTER)?,
    };
    if cert.not_before > cert.not_after {
        return Err(FORBIDDEN);
    }
    Ok(cert)
}

fn check_binding(
    cert: &Cert,
    tenant_id: &[u8; UUID_LEN],
    actor_id: &[u8; UUID_LEN],
) -> Result<(), RejectCode> {
    if cert.tenant_id == *tenant_id && cert.actor_id == *actor_id {
        Ok(())
    } else {
        Err(FORBIDDEN)
    }
}

/// `not_before <= occurred_at <= not_after`, both ends inclusive, compared with the event's
/// `occurred_at` and not with `clock_now` (SAD 4.7).
fn check_validity(cert: &Cert, occurred_at: i64) -> Result<(), RejectCode> {
    if (cert.not_before..=cert.not_after).contains(&occurred_at) {
        Ok(())
    } else {
        Err(FORBIDDEN)
    }
}

/// Exact, case-sensitive match, no wildcard and no trimming (ADR-0021 item 1).
fn check_action(cert: &Cert, needed: &str) -> Result<(), RejectCode> {
    if cert.actions.iter().any(|action| action.as_str() == needed) {
        Ok(())
    } else {
        Err(FORBIDDEN)
    }
}

/// Shared certificate check (ADR-0023 item 2): the certificate is genuine, bound to this tenant
/// and actor, valid at `occurred_at`, and grants `action`. Used by #11 and #12.
pub fn check_certificate(
    cert_input: CertificateInput<'_>,
    owner_pub: &[u8; ED25519_PUBKEY_LEN],
    tenant_id: &[u8; UUID_LEN],
    actor_id: &[u8; UUID_LEN],
    action: &str,
    occurred_at: i64,
) -> Result<(), RejectCode> {
    if cert_input.revoked || cert_input.bytes.len() > MAX_CAPABILITY_CERT_BYTES {
        return Err(FORBIDDEN);
    }
    verify_signature(cert_input.bytes, cert_input.owner_sig, owner_pub)?;
    let cert = parse_cert(cert_input.bytes)?;
    check_binding(&cert, tenant_id, actor_id)?;
    check_validity(&cert, occurred_at)?;
    check_action(&cert, action)
}

/// admit() check #11. Call after checks #1 to #10 have passed. `tenant_id` comes from the
/// session, not from the payload (ADR-0021 item 2).
pub fn check_capability(
    cert_input: CertificateInput<'_>,
    owner_pub: &[u8; ED25519_PUBKEY_LEN],
    tenant_id: &[u8; UUID_LEN],
    view: &PayloadView<'_>,
    occurred_at: i64,
) -> Result<(), RejectCode> {
    check_certificate(
        cert_input,
        owner_pub,
        tenant_id,
        view.actor_id.as_bytes(),
        required_action(view.event_type),
        occurred_at,
    )
}

/// Extracts the validated `(not_before..=not_after)` window from a deterministic CBOR
/// capability certificate for client-side clock checks (ADR-0111 A5).
pub fn cert_window_from_cbor(cert_bytes: &[u8]) -> Result<CertValidityWindow, DomainError> {
    let cert = parse_cert(cert_bytes).map_err(|_| DomainError::MalformedCbor)?;
    CertValidityWindow::new(cert.not_before, cert.not_after)
}

/// Validates a signed capability certificate for Jalur B issuance (SAD 4.7, 7.1; ADR-0125).
/// Empty `actions` and future `not_before` windows remain allowed at issuance time.
pub fn validate_capability_cert_for_issuance(
    cert_bytes: &[u8],
    owner_sig: &[u8],
    owner_pub: &[u8; ED25519_PUBKEY_LEN],
    tenant_id: &[u8; UUID_LEN],
    subject_actor_id: &[u8; UUID_LEN],
) -> Result<ActorId, DomainError> {
    if cert_bytes.is_empty() || cert_bytes.len() > MAX_CAPABILITY_CERT_BYTES {
        return Err(DomainError::InvalidLength {
            field: "cert_cbor",
            expected: MAX_CAPABILITY_CERT_BYTES,
            actual: cert_bytes.len(),
        });
    }
    let sig_fixed: [u8; ED25519_SIG_LEN] =
        owner_sig
            .try_into()
            .map_err(|_| DomainError::InvalidLength {
                field: "owner_sig_ed25519",
                expected: ED25519_SIG_LEN,
                actual: owner_sig.len(),
            })?;
    verify_owner_signature_domain(cert_bytes, &sig_fixed, owner_pub)?;
    let cert = parse_cert(cert_bytes).map_err(|_| DomainError::MalformedCbor)?;
    if cert.tenant_id != *tenant_id || cert.actor_id != *subject_actor_id {
        return Err(DomainError::MalformedCbor);
    }
    Ok(ActorId::from_bytes(cert.actor_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::encode;
    use ed25519_dalek::{Signer, SigningKey};

    fn sign_cert(key: &SigningKey, cert_bytes: &[u8]) -> [u8; ED25519_SIG_LEN] {
        let msg = [CAP_CERT_SIGNATURE_PREFIX, cert_bytes].concat();
        key.sign(&msg).to_bytes()
    }

    fn cert_input<'a>(
        bytes: &'a [u8],
        owner_sig: &'a [u8; ED25519_SIG_LEN],
    ) -> CertificateInput<'a> {
        CertificateInput {
            bytes,
            owner_sig,
            revoked: false,
        }
    }

    fn encode_cert(
        tenant_id: &[u8; UUID_LEN],
        actor_id: &[u8; UUID_LEN],
        actions: &[&str],
    ) -> Result<Vec<u8>, DomainError> {
        encode(&CborValue::Map(vec![
            (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
            (KEY_TENANT_ID, CborValue::Bytes(tenant_id)),
            (KEY_ACTOR_ID, CborValue::Bytes(actor_id)),
            (KEY_ACTIONS, CborValue::TextList(actions.to_vec())),
            (KEY_NOT_BEFORE, CborValue::Uint(1)),
            (KEY_NOT_AFTER, CborValue::Uint(1_000)),
        ]))
    }

    fn build_cert_pair_around_limit(
        tenant: &[u8; UUID_LEN],
        actor: &[u8; UUID_LEN],
    ) -> Result<(Vec<u8>, Vec<u8>), DomainError> {
        let filler = "x".repeat(62);
        let mut actions = vec!["sale"];
        actions.resize(63, filler.as_str());
        let tail_probe = "y".repeat(30);
        actions.push(tail_probe.as_str());
        let probe_len = encode_cert(tenant, actor, &actions)?.len();
        let diff = probe_len.abs_diff(MAX_CAPABILITY_CERT_BYTES);
        let tail_len = if probe_len > MAX_CAPABILITY_CERT_BYTES {
            30 - diff
        } else {
            30 + diff
        };
        let tail = "y".repeat(tail_len);
        if let Some(last) = actions.last_mut() {
            *last = tail.as_str();
        }
        let exact = encode_cert(tenant, actor, &actions)?;
        let over_tail = "y".repeat(tail_len + 1);
        if let Some(last) = actions.last_mut() {
            *last = over_tail.as_str();
        }
        let over = encode_cert(tenant, actor, &actions)?;
        Ok((exact, over))
    }

    #[test]
    fn cert_bytes_boundary_4096_ok_4097_rejected_before_sig() -> Result<(), DomainError> {
        let owner_key = SigningKey::from_bytes(&[0x33u8; 32]);
        let owner_pub = owner_key.verifying_key().to_bytes();
        let tenant = [0x11u8; UUID_LEN];
        let actor = [0x22u8; UUID_LEN];

        let (exact, over) = build_cert_pair_around_limit(&tenant, &actor)?;
        assert_eq!(exact.len(), MAX_CAPABILITY_CERT_BYTES);
        let sig = sign_cert(&owner_key, &exact);
        assert_eq!(
            check_certificate(
                cert_input(&exact, &sig),
                &owner_pub,
                &tenant,
                &actor,
                "sale",
                500
            ),
            Ok(())
        );

        assert_eq!(over.len(), MAX_CAPABILITY_CERT_BYTES + 1);
        let bogus_sig = [0u8; ED25519_SIG_LEN];
        let bogus_pub = [0u8; ED25519_PUBKEY_LEN];
        assert_eq!(
            check_certificate(
                cert_input(&over, &bogus_sig),
                &bogus_pub,
                &tenant,
                &actor,
                "sale",
                500
            ),
            Err(FORBIDDEN)
        );
        assert_eq!(
            cert_window_from_cbor(&over),
            Err(DomainError::MalformedCbor)
        );
        Ok(())
    }

    #[test]
    fn cert_actions_count_64_ok_65_forbidden() -> Result<(), DomainError> {
        let owner_key = SigningKey::from_bytes(&[0x44u8; 32]);
        let owner_pub = owner_key.verifying_key().to_bytes();
        let tenant = [0x11u8; UUID_LEN];
        let actor = [0x22u8; UUID_LEN];

        let mut ok_64 = vec!["sale"];
        ok_64.resize(MAX_CAPABILITY_ACTIONS, "act");
        let bytes_64 = encode_cert(&tenant, &actor, &ok_64)?;
        let sig_64 = sign_cert(&owner_key, &bytes_64);
        assert_eq!(
            check_certificate(
                cert_input(&bytes_64, &sig_64),
                &owner_pub,
                &tenant,
                &actor,
                "sale",
                500
            ),
            Ok(())
        );

        let mut bad_65 = vec!["sale"];
        bad_65.resize(MAX_CAPABILITY_ACTIONS + 1, "act");
        let bytes_65 = encode_cert(&tenant, &actor, &bad_65)?;
        let sig_65 = sign_cert(&owner_key, &bytes_65);
        assert_eq!(
            check_certificate(
                cert_input(&bytes_65, &sig_65),
                &owner_pub,
                &tenant,
                &actor,
                "sale",
                500
            ),
            Err(FORBIDDEN)
        );
        Ok(())
    }

    #[test]
    fn cert_action_name_utf8_bytes_64_ok_66_forbidden() -> Result<(), DomainError> {
        let owner_key = SigningKey::from_bytes(&[0x44u8; 32]);
        let owner_pub = owner_key.verifying_key().to_bytes();
        let tenant = [0x11u8; UUID_LEN];
        let actor = [0x22u8; UUID_LEN];

        let utf8_64 = "\u{00e9}".repeat(MAX_ACTION_NAME_BYTES / 2);
        assert_eq!(utf8_64.len(), MAX_ACTION_NAME_BYTES);
        let bytes_u64 = encode_cert(&tenant, &actor, &[utf8_64.as_str()])?;
        let sig_u64 = sign_cert(&owner_key, &bytes_u64);
        assert_eq!(
            check_certificate(
                cert_input(&bytes_u64, &sig_u64),
                &owner_pub,
                &tenant,
                &actor,
                utf8_64.as_str(),
                500
            ),
            Ok(())
        );

        let utf8_66 = "\u{00e9}".repeat((MAX_ACTION_NAME_BYTES / 2) + 1);
        let bytes_u66 = encode_cert(&tenant, &actor, &[utf8_66.as_str()])?;
        let sig_u66 = sign_cert(&owner_key, &bytes_u66);
        assert_eq!(
            check_certificate(
                cert_input(&bytes_u66, &sig_u66),
                &owner_pub,
                &tenant,
                &actor,
                utf8_66.as_str(),
                500
            ),
            Err(FORBIDDEN)
        );
        Ok(())
    }

    #[test]
    fn issuance_validation_accepts_empty_actions_and_future_window() -> Result<(), DomainError> {
        let owner_key = SigningKey::from_bytes(&[0x55u8; 32]);
        let owner_pub = owner_key.verifying_key().to_bytes();
        let tenant = [0x11u8; UUID_LEN];
        let actor = [0x22u8; UUID_LEN];
        let cert_bytes = encode(&CborValue::Map(vec![
            (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
            (KEY_TENANT_ID, CborValue::Bytes(&tenant)),
            (KEY_ACTOR_ID, CborValue::Bytes(&actor)),
            (KEY_ACTIONS, CborValue::TextList(vec![])),
            (KEY_NOT_BEFORE, CborValue::Uint(9_000_000)),
            (KEY_NOT_AFTER, CborValue::Uint(9_999_999)),
        ]))?;
        let sig = sign_cert(&owner_key, &cert_bytes);

        let issued_for =
            validate_capability_cert_for_issuance(&cert_bytes, &sig, &owner_pub, &tenant, &actor)?;
        assert_eq!(issued_for, ActorId::from_bytes(actor));

        let other_actor = [0x99u8; UUID_LEN];
        assert_eq!(
            validate_capability_cert_for_issuance(
                &cert_bytes,
                &sig,
                &owner_pub,
                &tenant,
                &other_actor
            ),
            Err(DomainError::MalformedCbor)
        );
        assert_eq!(
            validate_capability_cert_for_issuance(&[], &sig, &owner_pub, &tenant, &actor),
            Err(DomainError::InvalidLength {
                field: "cert_cbor",
                expected: MAX_CAPABILITY_CERT_BYTES,
                actual: 0,
            })
        );
        assert_eq!(
            validate_capability_cert_for_issuance(
                &cert_bytes,
                &[0u8; 63],
                &owner_pub,
                &tenant,
                &actor
            ),
            Err(DomainError::InvalidLength {
                field: "owner_sig_ed25519",
                expected: ED25519_SIG_LEN,
                actual: 63,
            })
        );
        Ok(())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use crate::cbor::encode;

    #[kani::proof]
    fn kani_capability_cert_limits_and_validity_window() {
        let not_before: i64 = kani::any();
        let not_after: i64 = kani::any();
        let occurred_at: i64 = kani::any();
        let win = CertValidityWindow::new(not_before, not_after);
        if not_before > not_after {
            kani::assert(win.is_err(), "inverted window rejected");
        } else {
            kani::assert(win.is_ok(), "ordered window accepted");
            let cert = Cert {
                tenant_id: [0x11; UUID_LEN],
                actor_id: [0x22; UUID_LEN],
                actions: Vec::new(),
                not_before,
                not_after,
            };
            let valid = check_validity(&cert, occurred_at).is_ok();
            kani::assert(
                valid == (occurred_at >= not_before && occurred_at <= not_after),
                "inclusive occurred_at validity window",
            );
        }

        let oversize = [0u8; MAX_CAPABILITY_CERT_BYTES + 1];
        let sig = [1u8; ED25519_SIG_LEN];
        let owner_pub = [0x11u8; ED25519_PUBKEY_LEN];
        let input = CertificateInput {
            bytes: &oversize,
            owner_sig: &sig,
            revoked: false,
        };
        kani::assert(
            check_certificate(
                input,
                &owner_pub,
                &[0x11; UUID_LEN],
                &[0x22; UUID_LEN],
                "sale",
                100,
            ) == Err(FORBIDDEN),
            "cert > 4096 bytes rejected before signature",
        );

        if let Ok(long_action_bytes) = encode(&CborValue::Map(vec![
            (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
            (KEY_TENANT_ID, CborValue::Bytes(&[0x11; UUID_LEN])),
            (KEY_ACTOR_ID, CborValue::Bytes(&[0x22; UUID_LEN])),
            (
                KEY_ACTIONS,
                CborValue::TextList(vec![
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ] /* 65B > 64 */),
            ),
            (KEY_NOT_BEFORE, CborValue::Uint(1)),
            (KEY_NOT_AFTER, CborValue::Uint(1_000)),
        ])) {
            let input_long = CertificateInput {
                bytes: &long_action_bytes,
                owner_sig: &sig,
                revoked: false,
            };
            kani::assert(
                check_certificate(
                    input_long,
                    &owner_pub,
                    &[0x11; UUID_LEN],
                    &[0x22; UUID_LEN],
                    "sale",
                    100,
                ) == Err(FORBIDDEN),
                "action name > 64 bytes rejected",
            );
        }
    }
}
