//! Offline window, rollback detection, and time policy tests (ADR-0111, Irisan A1).

#![allow(dead_code)]

#[cfg(feature = "foundation-ed25519")]
mod common;
#[cfg(feature = "foundation-ed25519")]
mod support;
#[cfg(feature = "foundation-ed25519")]
mod vector_004;
#[cfg(feature = "foundation-ed25519")]
mod vector_tahap_c;
#[cfg(feature = "foundation-ed25519")]
mod vector_tahap_d;

use atago_core::capability_check::cert_window_from_cbor;
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::{
    check_time_policy, resolve_local_occurred_at, AdmissionMode, CertValidityWindow, OfflinePolicy,
};
use atago_core::constants::{
    KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA, KEY_TENANT_ID,
    MAX_CLOCK_DRIFT_MICROS,
};
use atago_core::decision::{QuarantineReason, RejectCode};
use atago_core::error::DomainError;
use atago_core::type_registry::{StepUpPolicy, TimePolicy, TypeRegistry};

const SECS_PER_MIN: i64 = 60;
const MICROS_PER_SEC: i64 = 1_000_000;
const MINUTE: i64 = SECS_PER_MIN * MICROS_PER_SEC;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;
/// 2026-11-01T00:00:00Z in Unix microseconds.
const BASE_NOW: i64 = 1_793_491_200_000_000;

#[test]
fn offline_policy_validates_bounds_and_has_warung_defaults() -> Result<(), DomainError> {
    let default = OfflinePolicy::default();
    assert_eq!(default.max_normal_age_micros(), 24 * HOUR);
    assert_eq!(default.rollback_tolerance_micros(), 60 * MICROS_PER_SEC);

    assert!(OfflinePolicy::new(15 * MINUTE, 0).is_ok());
    assert!(OfflinePolicy::new(7 * DAY, 15 * MINUTE).is_ok());

    assert_eq!(
        OfflinePolicy::new(15 * MINUTE - 1, 60 * MICROS_PER_SEC),
        Err(DomainError::InvalidOfflinePolicy)
    );
    assert_eq!(
        OfflinePolicy::new(7 * DAY + 1, 60 * MICROS_PER_SEC),
        Err(DomainError::InvalidOfflinePolicy)
    );
    assert_eq!(
        OfflinePolicy::new(24 * HOUR, -1),
        Err(DomainError::InvalidOfflinePolicy)
    );
    assert_eq!(
        OfflinePolicy::new(24 * HOUR, 15 * MINUTE + 1),
        Err(DomainError::InvalidOfflinePolicy)
    );
    Ok(())
}

#[test]
fn asymmetric_check9_rejects_negative_and_future_over_15m_only() -> Result<(), DomainError> {
    let policy = OfflinePolicy::default();
    let mode = AdmissionMode::Initial {
        prev_device_occurred_at: None,
    };

    assert_eq!(
        check_time_policy(-1, BASE_NOW, TimePolicy::OfflinePos, policy, mode),
        Err(RejectCode::ClockDrift)
    );
    assert_eq!(
        check_time_policy(
            BASE_NOW + 15 * MINUTE,
            BASE_NOW,
            TimePolicy::OfflinePos,
            policy,
            mode,
        ),
        Ok(None)
    );
    assert_eq!(
        check_time_policy(
            BASE_NOW + 15 * MINUTE + 1,
            BASE_NOW,
            TimePolicy::OfflinePos,
            policy,
            mode,
        ),
        Err(RejectCode::ClockDrift)
    );

    // Extreme 14-day blackout in the past must NEVER return RejectCode::ClockDrift.
    assert_eq!(
        check_time_policy(
            BASE_NOW - 14 * DAY,
            BASE_NOW,
            TimePolicy::OfflinePos,
            policy,
            mode,
        ),
        Ok(Some(QuarantineReason::OfflineWindowExceeded))
    );
    Ok(())
}

#[test]
fn strict_lww_keeps_15m_normal_limit_while_offline_pos_uses_tenant_policy(
) -> Result<(), DomainError> {
    let policy = OfflinePolicy::new(7 * DAY, 60 * MICROS_PER_SEC)?;
    let mode = AdmissionMode::Initial {
        prev_device_occurred_at: None,
    };
    let aged = BASE_NOW - (15 * MINUTE + 1);

    assert_eq!(
        check_time_policy(aged, BASE_NOW, TimePolicy::StrictLww, policy, mode),
        Ok(Some(QuarantineReason::OfflineWindowExceeded))
    );
    assert_eq!(
        check_time_policy(aged, BASE_NOW, TimePolicy::OfflinePos, policy, mode),
        Ok(None)
    );
    Ok(())
}

#[test]
fn rollback_wins_over_offline_window_and_pending_reprocess_uses_parked_time(
) -> Result<(), DomainError> {
    let policy = OfflinePolicy::default(); // 24h normal, 60s rollback tolerance
    let old_event = BASE_NOW - 3 * DAY;
    let initial = AdmissionMode::Initial {
        prev_device_occurred_at: Some(old_event + 61 * MICROS_PER_SEC),
    };
    assert_eq!(
        check_time_policy(old_event, BASE_NOW, TimePolicy::OfflinePos, policy, initial),
        Ok(Some(QuarantineReason::ClockRollbackSuspected))
    );

    // Within 60s tolerance: only age applies.
    let within_tol = AdmissionMode::Initial {
        prev_device_occurred_at: Some(old_event + 60 * MICROS_PER_SEC),
    };
    assert_eq!(
        check_time_policy(
            old_event,
            BASE_NOW,
            TimePolicy::OfflinePos,
            policy,
            within_tol,
        ),
        Ok(Some(QuarantineReason::OfflineWindowExceeded))
    );

    // Child event arrived within 1h of parked_at, reprocessed 10 days later after parent arrived.
    let reprocess = AdmissionMode::PendingReprocess {
        parked_at_micros: BASE_NOW - 9 * DAY,
    };
    let occurred_at = BASE_NOW - 9 * DAY - HOUR;
    assert_eq!(
        check_time_policy(
            occurred_at,
            BASE_NOW,
            TimePolicy::OfflinePos,
            policy,
            reprocess,
        ),
        Ok(None)
    );
    Ok(())
}

#[test]
fn type_registry_defaults_to_offline_pos_and_accepts_strict_lww() -> Result<(), DomainError> {
    let mut reg = TypeRegistry::new();
    reg.register("sale", &[1])?;
    reg.register_with_policies(
        "price_change",
        &[1],
        StepUpPolicy::NotRequired,
        TimePolicy::StrictLww,
    )?;
    assert_eq!(reg.time_policy("sale"), TimePolicy::OfflinePos);
    assert_eq!(reg.time_policy("price_change"), TimePolicy::StrictLww);
    Ok(())
}

#[cfg(feature = "foundation-ed25519")]
mod admit_flow {
    use super::*;
    use atago_core::admit::admit_with_outcome;
    use atago_core::admit_stages_authorize::AuthorizeInput;
    use atago_core::decision::Decision;

    use crate::support;

    // Wait-free compilation check for admit_with_outcome and QuarantineReason precedence.
    #[test]
    fn admit_with_outcome_prioritizes_reject_then_device_then_rollback_then_age_then_causal(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut old_sale = support::scenario_with(&[])?;
        support::with_clock_offset(&mut old_sale, 10 * DAY);
        let outcome = support::run_outcome(&old_sale);
        assert_eq!(outcome.decision, Decision::Quarantine);
        assert_eq!(
            outcome.quarantine_reason,
            Some(QuarantineReason::OfflineWindowExceeded)
        );

        let mut revoked_old = support::scenario_with(&[support::Defect::DeviceRevoked])?;
        support::with_clock_offset(&mut revoked_old, 10 * DAY);
        let outcome_revoked = support::run_outcome(&revoked_old);
        assert_eq!(outcome_revoked.decision, Decision::Quarantine);
        assert_eq!(
            outcome_revoked.quarantine_reason,
            Some(QuarantineReason::RevokedOrStaleDevice)
        );

        let mut unbalanced_old = support::scenario_with(&[support::Defect::Unbalanced])?;
        support::with_clock_offset(&mut unbalanced_old, 10 * DAY);
        let outcome_unbalanced = support::run_outcome(&unbalanced_old);
        assert_eq!(
            outcome_unbalanced.decision,
            Decision::Reject(RejectCode::Unbalanced)
        );
        assert_eq!(outcome_unbalanced.quarantine_reason, None);

        // PendingReprocess keeps a 10-day-delayed reversal from being falsely quarantined.
        let mut pending_old = support::scenario_with(&[support::Defect::ReversalNoParent])?;
        let parked_at = support::occurred_at(&pending_old) + HOUR;
        support::with_clock_offset(&mut pending_old, 10 * DAY);
        support::set_admission_mode(
            &mut pending_old,
            AdmissionMode::PendingReprocess {
                parked_at_micros: parked_at,
            },
        );
        let outcome_reprocess = support::run_outcome(&pending_old);
        assert_eq!(outcome_reprocess.decision, Decision::PendingCausal);
        assert_eq!(outcome_reprocess.quarantine_reason, None);

        let _ = (
            admit_with_outcome,
            core::mem::size_of::<AuthorizeInput<'_>>(),
        );
        Ok(())
    }
}

#[test]
fn client_clock_guard_enforces_bounds_hlc_and_cert_window() -> Result<(), DomainError> {
    assert_eq!(
        CertValidityWindow::new(-1, 100),
        Err(DomainError::InvalidTimestamp)
    );
    assert_eq!(
        CertValidityWindow::new(200, 100),
        Err(DomainError::InvalidTimestamp)
    );

    let win = CertValidityWindow::new(BASE_NOW - DAY, BASE_NOW + DAY)?;
    assert_eq!(
        resolve_local_occurred_at(-1, Some(BASE_NOW), win),
        Err(DomainError::InvalidTimestamp)
    );
    assert_eq!(
        resolve_local_occurred_at(BASE_NOW, Some(-1), win),
        Err(DomainError::DatabaseCorrupt)
    );
    assert_eq!(resolve_local_occurred_at(BASE_NOW, None, win)?, BASE_NOW);
    assert_eq!(
        resolve_local_occurred_at(BASE_NOW, Some(BASE_NOW), win)?,
        BASE_NOW + 1
    );

    let max_rb =
        i64::try_from(MAX_CLOCK_DRIFT_MICROS).map_err(|_| DomainError::InvalidTimestamp)?;
    assert_eq!(
        resolve_local_occurred_at(BASE_NOW - max_rb, Some(BASE_NOW), win)?,
        BASE_NOW + 1
    );
    assert_eq!(
        resolve_local_occurred_at(BASE_NOW - max_rb - 1, Some(BASE_NOW), win),
        Err(DomainError::LocalClockSkewTooLarge)
    );
    assert_eq!(
        resolve_local_occurred_at(BASE_NOW - DAY - 1, None, win),
        Err(DomainError::OutsideCertificateWindow)
    );
    assert_eq!(
        resolve_local_occurred_at(BASE_NOW + DAY, Some(BASE_NOW + DAY), win),
        Err(DomainError::OutsideCertificateWindow)
    );
    assert_eq!(
        resolve_local_occurred_at(
            i64::MAX - 1,
            Some(i64::MAX),
            CertValidityWindow::new(0, i64::MAX)?
        ),
        Err(DomainError::InvalidTimestamp)
    );
    assert!(DomainError::LocalClockSkewTooLarge
        .to_string()
        .contains("15 menit"));
    assert!(DomainError::OutsideCertificateWindow
        .to_string()
        .contains("sertifikat"));
    Ok(())
}

#[test]
fn cert_window_from_cbor_reads_valid_cert_and_rejects_malformed() -> Result<(), DomainError> {
    let tid = [0x11_u8; 16];
    let aid = [0x22_u8; 16];
    let nb = u64::try_from(BASE_NOW - HOUR).map_err(|_| DomainError::InvalidTimestamp)?;
    let na = u64::try_from(BASE_NOW + HOUR).map_err(|_| DomainError::InvalidTimestamp)?;
    let valid_cbor = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(1)),
        (KEY_ACTOR_ID, CborValue::Bytes(&aid)),
        (KEY_TENANT_ID, CborValue::Bytes(&tid)),
        (KEY_ACTIONS, CborValue::TextList(vec!["sale"])),
        (KEY_NOT_BEFORE, CborValue::Uint(nb)),
        (KEY_NOT_AFTER, CborValue::Uint(na)),
    ]))?;
    let w = cert_window_from_cbor(&valid_cbor)?;
    assert_eq!(w.not_before_micros(), BASE_NOW - HOUR);
    assert_eq!(w.not_after_micros(), BASE_NOW + HOUR);
    assert_eq!(
        cert_window_from_cbor(b"not-cbor"),
        Err(DomainError::MalformedCbor)
    );
    Ok(())
}
