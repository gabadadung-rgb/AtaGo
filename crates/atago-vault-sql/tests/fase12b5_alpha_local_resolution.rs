//! Fase 12B-5 alpha local tables: provisional resolution, onboarding steps, Owner review resolutions, and fail-closed locking (`RFC 12B-5 P2`).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::fallible_impl_from
)]

mod support_12b5a;

use atago_core::constants::{UUID_LEN, VAULT_DEK_LEN};
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_vault_sql::inspect_execute_sql;
use atago_vault_sql::onboarding_steps::{
    OnboardingMarkOutcome, OnboardingStepInput, OnboardingStepKind, OnboardingStepStatus,
};
use atago_vault_sql::owner_vault::{OwnerGuardedDb, OwnerVaultSessionPort};
use atago_vault_sql::provisional_sku::{
    ProvisionalResolution, ProvisionalSkuStatus, ResolveProvisionalInput, ResolveProvisionalOutcome,
};
use atago_vault_sql::review_resolutions::{
    NewReviewResolution, ReviewQueueKind, ReviewResolutionKind, MAX_REVIEW_ITEM_KEY_BYTES,
};
use support_12b5a::*;

struct TestOwnerSession {
    dek: [u8; VAULT_DEK_LEN],
    locked: bool,
}

impl TestOwnerSession {
    fn unlocked(dek_byte: u8) -> Self {
        Self {
            dek: [dek_byte; VAULT_DEK_LEN],
            locked: false,
        }
    }
}

impl OwnerVaultSessionPort for TestOwnerSession {
    fn with_owner_dek<R>(
        &mut self,
        _now: MonotonicMicros,
        f: impl FnOnce(&[u8; VAULT_DEK_LEN]) -> R,
    ) -> Result<R, DomainError> {
        if self.locked {
            return Err(DomainError::VaultLocked);
        }
        Ok(f(&self.dek))
    }

    fn state(&mut self, _now: MonotonicMicros) -> LockState {
        if self.locked {
            LockState::Locked
        } else {
            LockState::Unlocked
        }
    }

    fn require_unlocked(&mut self, _now: MonotonicMicros) -> Result<(), DomainError> {
        if self.locked {
            Err(DomainError::VaultLocked)
        } else {
            Ok(())
        }
    }

    fn touch(&mut self, now: MonotonicMicros) -> Result<(), DomainError> {
        self.require_unlocked(now)
    }

    fn lock_on_shift_change(&mut self) {
        self.locked = true;
    }

    fn take_key_wipe_request(&mut self) -> bool {
        false
    }
}

#[test]
fn provisional_resolution_is_forward_only_idempotent_and_rejects_bad_targets() -> TestResult {
    let dir = TempDirGuard::new("resolve")?;
    let path = dir.0.join("vault.db");
    let mut session = TestVaultSession::unlocked(DEK_BYTE);
    let mut guard = open_guard(&path, &mut session)?;
    let cashier = actor(0xA1);
    let at = 10 * DAY;
    let canonical = item(0x99);
    try_insert(&mut guard, &mut session, &TENANT_A, &cashier, 1, at)?;
    try_insert(&mut guard, &mut session, &TENANT_A, &cashier, 2, at)?;
    assert_eq!(guard.list_pending_provisional_skus(&TENANT_A)?.len(), 2);

    let mut resolve = |guard: &mut TestGuard, tag: u8, resolution: ProvisionalResolution| {
        guard.resolve_provisional_sku(
            &mut session,
            now(),
            &ResolveProvisionalInput {
                tenant_id: &TENANT_A,
                item_id: item(tag),
                resolution,
                resolved_at_micros: at + 5,
            },
        )
    };
    let merge = ProvisionalResolution::MergedInto;
    assert_eq!(
        resolve(&mut guard, 1, merge(canonical)),
        Ok(ResolveProvisionalOutcome::Resolved)
    );
    assert_eq!(
        resolve(&mut guard, 1, merge(canonical)),
        Ok(ResolveProvisionalOutcome::AlreadyResolved)
    );
    assert_eq!(
        resolve(&mut guard, 1, merge(item(0x98))),
        Err(DomainError::InvalidPosPayload)
    );
    assert_eq!(
        resolve(&mut guard, 1, ProvisionalResolution::Dismissed),
        Err(DomainError::InvalidPosPayload)
    );
    assert_eq!(
        resolve(&mut guard, 77, ProvisionalResolution::Dismissed),
        Ok(ResolveProvisionalOutcome::NotFound)
    );
    assert_eq!(
        resolve(&mut guard, 2, merge(item(2))),
        Err(DomainError::InvalidPosPayload)
    );
    assert_eq!(
        resolve(&mut guard, 2, merge([0u8; UUID_LEN])),
        Err(DomainError::InvalidPosPayload)
    );

    let pending = guard.list_pending_provisional_skus(&TENANT_A)?;
    assert_eq!(pending.len(), 1);
    let merged = guard
        .load_provisional_sku(&TENANT_A, &item(1))?
        .ok_or("merged row must exist")?;
    assert_eq!(merged.status, ProvisionalSkuStatus::Merged);
    assert_eq!(merged.merged_into_item_id, Some(canonical));
    // Resolving never gives quota back.
    assert_eq!(
        guard
            .provisional_usage_today(&TENANT_A, &cashier, at)?
            .used_today,
        2
    );
    drop(guard);

    let revert = "UPDATE provisional_skus SET status = 'PENDING_MERGE', merged_into_item_id = NULL
                  WHERE status = 'MERGED';";
    assert!(inspect_execute_sql(&path, &dek(), revert).is_err());
    assert!(inspect_execute_sql(&path, &dek(), "DELETE FROM provisional_skus;").is_err());
    Ok(())
}

#[test]
fn onboarding_steps_are_forward_only_and_idempotent() -> TestResult {
    let dir = TempDirGuard::new("onboarding")?;
    let path = dir.0.join("vault.db");
    let mut session = TestVaultSession::unlocked(DEK_BYTE);
    let mut guard = open_guard(&path, &mut session)?;
    let mut mark = |guard: &mut TestGuard,
                    step: OnboardingStepKind,
                    status: OnboardingStepStatus,
                    draft: Option<[u8; UUID_LEN]>| {
        guard.upsert_onboarding_step(
            &mut session,
            now(),
            &OnboardingStepInput {
                tenant_id: &TENANT_A,
                step,
                status,
                draft_id: draft,
                updated_at_micros: 100,
            },
        )
    };
    let manual = OnboardingStepKind::OpeningCash;
    let stock = OnboardingStepKind::InitialStock;
    let draft = Some([0xD1; UUID_LEN]);
    assert_eq!(
        mark(&mut guard, stock, OnboardingStepStatus::Pending, draft),
        Ok(OnboardingMarkOutcome::Applied)
    );
    assert_eq!(
        mark(&mut guard, manual, OnboardingStepStatus::Done, None),
        Ok(OnboardingMarkOutcome::Applied)
    );
    assert_eq!(
        mark(&mut guard, stock, OnboardingStepStatus::Done, draft),
        Ok(OnboardingMarkOutcome::Applied)
    );
    assert_eq!(
        mark(&mut guard, stock, OnboardingStepStatus::Pending, None),
        Ok(OnboardingMarkOutcome::AlreadyDone)
    );
    assert_eq!(
        mark(
            &mut guard,
            manual,
            OnboardingStepStatus::Done,
            Some([0; UUID_LEN])
        ),
        Err(DomainError::InvalidPosPayload)
    );

    let steps = guard.list_onboarding_steps(&TENANT_A)?;
    let order: Vec<_> = steps
        .iter()
        .map(|s| (s.step, s.status, s.draft_id))
        .collect();
    assert_eq!(
        order,
        vec![
            (manual, OnboardingStepStatus::Done, None),
            (stock, OnboardingStepStatus::Done, draft),
        ]
    );
    assert!(guard.list_onboarding_steps(&TENANT_B)?.is_empty());
    drop(guard);

    let back = "UPDATE onboarding_steps SET status = 'PENDING' WHERE step = 'OPENING_CASH';";
    assert!(inspect_execute_sql(&path, &dek(), back).is_err());
    assert!(inspect_execute_sql(&path, &dek(), "DELETE FROM onboarding_steps;").is_err());
    Ok(())
}

#[test]
fn owner_review_resolutions_are_append_only_tenant_scoped_and_bounded() -> TestResult {
    let dir = TempDirGuard::new("review")?;
    let path = dir.0.join("owner_vault.db");
    let device = [0x01u8; UUID_LEN];
    let mut session = TestOwnerSession::unlocked(DEK_BYTE);
    let mut guard = OwnerGuardedDb::open(&path, &mut session, TENANT_A, device, now())?;
    let owner = actor(0x0F);
    let mut append = |guard: &mut OwnerGuardedDb, tenant: &[u8; UUID_LEN], key: &[u8], at: i64| {
        guard.append_review_resolution(
            &mut session,
            now(),
            &NewReviewResolution {
                tenant_id: tenant,
                queue: ReviewQueueKind::SerialAnomaly,
                item_key: key,
                resolution: ReviewResolutionKind::Reviewed,
                resolved_by: &owner,
                resolved_at_micros: at,
            },
        )
    };
    append(&mut guard, &TENANT_A, b"SN-001", 5)?;
    append(&mut guard, &TENANT_A, b"SN-001", 5)?;
    append(&mut guard, &TENANT_A, b"SN-002", 6)?;
    append(&mut guard, &TENANT_B, b"SN-009", 7)?;

    let listed = guard.list_review_resolutions(&TENANT_A, ReviewQueueKind::SerialAnomaly)?;
    let keys: Vec<_> = listed.iter().map(|r| r.item_key.clone()).collect();
    assert_eq!(keys, vec![b"SN-001".to_vec(), b"SN-002".to_vec()]);
    assert!(guard
        .list_review_resolutions(&TENANT_A, ReviewQueueKind::Oversell)?
        .is_empty());
    assert_eq!(
        append(&mut guard, &TENANT_A, b"", 8),
        Err(DomainError::InvalidPosPayload)
    );
    let too_long = vec![0x41u8; MAX_REVIEW_ITEM_KEY_BYTES + 1];
    assert_eq!(
        append(&mut guard, &TENANT_A, &too_long, 8),
        Err(DomainError::InvalidPosPayload)
    );
    drop(guard);

    let conn = rusqlite::Connection::open(&path)?;
    let mut hex = String::with_capacity(64);
    for b in dek() {
        hex.push_str(&format!("{b:02x}"));
    }
    conn.execute_batch(&format!("PRAGMA key = \"x'{hex}'\";"))?;
    let edit = "UPDATE owner_review_resolutions SET resolution = 'DISMISSED';";
    assert!(conn.execute_batch(edit).is_err());
    assert!(conn
        .execute_batch("DELETE FROM owner_review_resolutions;")
        .is_err());
    Ok(())
}

#[test]
fn locked_session_blocks_every_write_fail_closed() -> TestResult {
    let dir = TempDirGuard::new("locked")?;
    let path = dir.0.join("vault.db");
    let mut session = TestVaultSession::unlocked(DEK_BYTE);
    let mut guard = open_guard(&path, &mut session)?;
    session.locked = true;
    let write = guard.save_tenant_preset_state(&mut session, now(), &TENANT_A, &sample_state(1));
    assert_eq!(write, Err(DomainError::VaultLocked));
    assert!(!guard.is_open());
    Ok(())
}

#[test]
fn review_resolution_point_lookup_works_beyond_2000_rows() -> TestResult {
    let dir = TempDirGuard::new("review_2050")?;
    let path = dir.0.join("owner_vault.db");
    let device = [0x01u8; UUID_LEN];
    let mut session = TestOwnerSession::unlocked(DEK_BYTE);
    let mut guard = OwnerGuardedDb::open(&path, &mut session, TENANT_A, device, now())?;
    let owner = actor(0x0F);
    for idx in 0u32..2_050 {
        let key = idx.to_be_bytes();
        guard.append_review_resolution(
            &mut session,
            now(),
            &NewReviewResolution {
                tenant_id: &TENANT_A,
                queue: ReviewQueueKind::Oversell,
                item_key: &key,
                resolution: ReviewResolutionKind::Reviewed,
                resolved_by: &owner,
                resolved_at_micros: i64::from(idx),
            },
        )?;
    }
    assert!(guard.has_review_resolution(
        &TENANT_A,
        ReviewQueueKind::Oversell,
        &0u32.to_be_bytes()
    )?);
    assert!(guard.has_review_resolution(
        &TENANT_A,
        ReviewQueueKind::Oversell,
        &2_049u32.to_be_bytes()
    )?);
    assert!(!guard.has_review_resolution(
        &TENANT_A,
        ReviewQueueKind::Oversell,
        &9_999u32.to_be_bytes()
    )?);
    Ok(())
}
