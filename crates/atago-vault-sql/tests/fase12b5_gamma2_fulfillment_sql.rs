//! SQLCipher integration tests for Sub-Irisan 12B-5γ2 (`fulfillment_tickets` &
//! append-only `fulfillment_handover_events`, atomic `over_collected` trigger, G-Counter,
//! legacy upgrade, Zero-HPP schema check).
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

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use atago_core::constants::{
    ED25519_SEED_LEN, ED25519_SIG_LEN, MICROS_PER_SEC, MLDSA65_SEED_LEN, UUID_LEN, VAULT_DEK_LEN,
};
use atago_core::error::DomainError;
use atago_core::fulfillment::{
    build_fulfillment_release_preimage, over_collected_review_key, FulfillmentReleaseProof,
    FulfillmentStatus, PrintCopyCounter,
};
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::ids::{ActorId, DeviceId};
use atago_core::pos_m1::QTY_SCALE;
use atago_core::signer::{SoftwareEd25519ActorSigner, SoftwareMldsa65DeviceSigner};
use atago_core::vault_unlock::VaultSessionPort;
use atago_vault_sql::fulfillment_store::{
    HandoverRecordOutcome, NewFulfillmentTicket, NewHandoverEvent,
};
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::review_resolutions::ReviewQueueKind;
use atago_vault_sql::{inspect_execute_sql, inspect_query_text};
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

type TestGuard = GuardedDb<SoftwareEd25519ActorSigner, SoftwareMldsa65DeviceSigner>;
type TestResult = Result<(), Box<dyn std::error::Error>>;

const TENANT_A: [u8; UUID_LEN] = [0x11; UUID_LEN];
const DEK_BYTE: u8 = 0x55;
static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "atago_12b5g2_sql_{tag}_{}_{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct TestVaultSession {
    dek: [u8; VAULT_DEK_LEN],
}
impl TestVaultSession {
    fn unlocked(dek_byte: u8) -> Self {
        Self {
            dek: [dek_byte; VAULT_DEK_LEN],
        }
    }
}
impl VaultSessionPort for TestVaultSession {
    fn with_dek<R>(
        &mut self,
        _now: MonotonicMicros,
        f: impl FnOnce(&[u8; VAULT_DEK_LEN]) -> R,
    ) -> Result<R, DomainError> {
        Ok(f(&self.dek))
    }
    fn state(&mut self, _now: MonotonicMicros) -> LockState {
        LockState::Unlocked
    }
    fn require_unlocked(&mut self, _now: MonotonicMicros) -> Result<(), DomainError> {
        Ok(())
    }
    fn touch(&mut self, _now: MonotonicMicros) -> Result<(), DomainError> {
        Ok(())
    }
    fn lock_on_shift_change(&mut self) {}
    fn take_key_wipe_request(&mut self) -> bool {
        false
    }
}

fn now() -> MonotonicMicros {
    MonotonicMicros(MICROS_PER_SEC)
}

fn open_guard(
    path: &Path,
    session: &mut TestVaultSession,
) -> Result<TestGuard, Box<dyn std::error::Error>> {
    let device_id = DeviceId::from_bytes([0x01; UUID_LEN]);
    let signer = SoftwareEd25519ActorSigner::new(
        ActorId::from_bytes([0xA1; UUID_LEN]),
        Zeroizing::new([0x31; ED25519_SEED_LEN]),
    );
    let mldsa =
        SoftwareMldsa65DeviceSigner::new(device_id, Zeroizing::new([0x41; MLDSA65_SEED_LEN]))?;
    Ok(GuardedDb::open(
        path,
        session,
        device_id,
        signer,
        mldsa,
        now(),
    )?)
}

const TICKET_1: [u8; UUID_LEN] = [0x31; UUID_LEN];
const TICKET_2: [u8; UUID_LEN] = [0x32; UUID_LEN];
const SALE_1: [u8; UUID_LEN] = [0x41; UUID_LEN];
const SALE_2: [u8; UUID_LEN] = [0x42; UUID_LEN];
const LINE_ITEM_1: [u8; UUID_LEN] = [0x51; UUID_LEN];
const OWNER_ACTOR: [u8; UUID_LEN] = [0x61; UUID_LEN];
const WAREHOUSE_ACTOR: [u8; UUID_LEN] = [0x62; UUID_LEN];
const HANDOVER_1: [u8; UUID_LEN] = [0x71; UUID_LEN];
const HANDOVER_2: [u8; UUID_LEN] = [0x72; UUID_LEN];
const DEV_A: [u8; UUID_LEN] = [0x81; UUID_LEN];
const DEV_B: [u8; UUID_LEN] = [0x82; UUID_LEN];

fn sign_release(
    owner_sk: &SigningKey,
    ticket_id: [u8; UUID_LEN],
    sale_id: [u8; UUID_LEN],
    approved_at_us: i64,
) -> Result<FulfillmentReleaseProof, DomainError> {
    let mut proof = FulfillmentReleaseProof {
        tenant_id: TENANT_A,
        ticket_id,
        sale_id,
        approved_at_us,
        owner_actor_id: OWNER_ACTOR,
        sig_ed25519: [0u8; ED25519_SIG_LEN],
    };
    let preimage = build_fulfillment_release_preimage(&proof)?;
    proof.sig_ed25519 = owner_sk.sign(&preimage).to_bytes();
    Ok(proof)
}

fn handover_event(
    ticket_id: [u8; UUID_LEN],
    handover_id: [u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
    qty_delta_scaled: i64,
    occurred_at_us: i64,
) -> NewHandoverEvent {
    NewHandoverEvent {
        tenant_id: TENANT_A,
        ticket_id,
        handover_id,
        line_item_id: LINE_ITEM_1,
        qty_delta_scaled,
        actor_id: WAREHOUSE_ACTOR,
        device_id,
        occurred_at_us,
        sig_ed25519: [0xAB; ED25519_SIG_LEN],
    }
}

#[test]
fn owner_release_gate_partial_handover_and_append_only_triggers() -> TestResult {
    let dir = TempDirGuard::new("handover_normal")?;
    let path = dir.0.join("vault.db");
    let mut session = TestVaultSession::unlocked(DEK_BYTE);
    let q = i64::try_from(QTY_SCALE)?;
    let owner_sk = SigningKey::from_bytes(&[0x33; 32]);
    let owner_pk = owner_sk.verifying_key().to_bytes();
    let cashier_sk = SigningKey::from_bytes(&[0x44; 32]);

    {
        let mut guard = open_guard(&path, &mut session)?;
        guard.create_fulfillment_ticket(
            &mut session,
            now(),
            &NewFulfillmentTicket {
                tenant_id: TENANT_A,
                ticket_id: TICKET_1,
                sale_id: Some(SALE_1),
                parked_cart_id: None,
                initial_status: FulfillmentStatus::AwaitingPaymentCheck,
                qty_ordered_scaled: 50 * q,
                created_at_us: 1_000,
            },
        )?;

        // Handover BEFORE Owner release must fail closed.
        let blocked = guard.record_handover_event_atomic(
            &mut session,
            now(),
            &handover_event(TICKET_1, HANDOVER_1, DEV_A, 20 * q, 1_100),
        );
        assert_eq!(blocked, Err(DomainError::InvalidPosPayload));

        // Release signed by non-Owner (Cashier) must fail closed.
        let fake_proof = sign_release(&cashier_sk, TICKET_1, SALE_1, 1_200)?;
        assert_eq!(
            guard.release_fulfillment_ticket(&mut session, now(), &fake_proof, &owner_pk),
            Err(DomainError::BadSignature)
        );

        // Valid Owner release transitions to PendingPickup.
        let valid_proof = sign_release(&owner_sk, TICKET_1, SALE_1, 1_300)?;
        let released =
            guard.release_fulfillment_ticket(&mut session, now(), &valid_proof, &owner_pk)?;
        assert_eq!(released.status, FulfillmentStatus::PendingPickup);
        assert_eq!(released.release_owner_actor_id, Some(OWNER_ACTOR));

        // Partial handover (Titip Sisa: 20 of 50).
        let h1 = guard.record_handover_event_atomic(
            &mut session,
            now(),
            &handover_event(TICKET_1, HANDOVER_1, DEV_A, 20 * q, 1_400),
        )?;
        match h1 {
            HandoverRecordOutcome::Recorded {
                progress,
                review_trigger_written,
            } => {
                assert_eq!(
                    progress.derived_status,
                    FulfillmentStatus::PartiallyCollected
                );
                assert_eq!(progress.remaining_scaled, 30 * q);
                assert!(!progress.over_collected);
                assert!(!review_trigger_written);
            }
            HandoverRecordOutcome::Duplicate { .. } => {
                return Err("expected Recorded on first handover".into());
            }
        }

        // Duplicate replay must not double-count.
        let dup = guard.record_handover_event_atomic(
            &mut session,
            now(),
            &handover_event(TICKET_1, HANDOVER_1, DEV_A, 20 * q, 1_400),
        )?;
        assert!(matches!(dup, HandoverRecordOutcome::Duplicate { .. }));

        // Remaining 30 completes ticket cleanly.
        let h2 = guard.record_handover_event_atomic(
            &mut session,
            now(),
            &handover_event(TICKET_1, HANDOVER_2, DEV_B, 30 * q, 1_500),
        )?;
        match h2 {
            HandoverRecordOutcome::Recorded {
                progress,
                review_trigger_written,
            } => {
                assert_eq!(progress.derived_status, FulfillmentStatus::HandedOver);
                assert_eq!(progress.remaining_scaled, 0);
                assert!(!progress.over_collected);
                assert!(!review_trigger_written);
            }
            HandoverRecordOutcome::Duplicate { .. } => {
                return Err("expected Recorded on second handover".into());
            }
        }
        assert!(guard
            .list_review_inbox_triggers(&TENANT_A, ReviewQueueKind::Oversell)?
            .is_empty());
        assert_eq!(guard.list_handover_events(&TENANT_A, &TICKET_1)?.len(), 2);
    }

    // Append-only triggers block raw UPDATE and DELETE on fulfillment_handover_events.
    assert!(inspect_execute_sql(
        &path,
        &[DEK_BYTE; 32],
        "UPDATE fulfillment_handover_events SET qty_delta_scaled = 1;",
    )
    .is_err());
    assert!(inspect_execute_sql(
        &path,
        &[DEK_BYTE; 32],
        "DELETE FROM fulfillment_handover_events;",
    )
    .is_err());
    Ok(())
}

#[test]
fn parallel_over_collection_sets_flag_and_writes_review_trigger_atomically() -> TestResult {
    let dir = TempDirGuard::new("over_collected")?;
    let path = dir.0.join("vault.db");
    let mut session = TestVaultSession::unlocked(DEK_BYTE);
    let q = i64::try_from(QTY_SCALE)?;
    let mut guard = open_guard(&path, &mut session)?;

    guard.create_fulfillment_ticket(
        &mut session,
        now(),
        &NewFulfillmentTicket {
            tenant_id: TENANT_A,
            ticket_id: TICKET_2,
            sale_id: Some(SALE_2),
            parked_cart_id: None,
            initial_status: FulfillmentStatus::PendingPickup,
            qty_ordered_scaled: 50 * q,
            created_at_us: 2_000,
        },
    )?;

    // Device A hands over 40; Device B concurrently hands over 40 -> SUM = 80 > 50!
    let _ = guard.record_handover_event_atomic(
        &mut session,
        now(),
        &handover_event(TICKET_2, HANDOVER_1, DEV_A, 40 * q, 2_100),
    )?;
    let second = guard.record_handover_event_atomic(
        &mut session,
        now(),
        &handover_event(TICKET_2, HANDOVER_2, DEV_B, 40 * q, 2_200),
    )?;
    match second {
        HandoverRecordOutcome::Recorded {
            progress,
            review_trigger_written,
        } => {
            assert_eq!(progress.qty_collected_scaled, i128::from(80 * q));
            assert!(progress.over_collected);
            assert!(review_trigger_written);
            assert_eq!(progress.derived_status, FulfillmentStatus::HandedOver);
        }
        HandoverRecordOutcome::Duplicate { .. } => {
            return Err("expected Recorded on parallel over-collection".into());
        }
    }

    let ticket = guard
        .load_fulfillment_ticket(&TENANT_A, &TICKET_2)?
        .ok_or("ticket missing")?;
    assert!(ticket.over_collected);
    assert_eq!(ticket.status, FulfillmentStatus::HandedOver);

    let triggers = guard.list_review_inbox_triggers(&TENANT_A, ReviewQueueKind::Oversell)?;
    assert_eq!(triggers.len(), 1);
    let first_trigger = triggers.first().ok_or("missing OVERSELL review trigger")?;
    let expected_key = over_collected_review_key(&TENANT_A, &TICKET_2, &LINE_ITEM_1);
    assert_eq!(first_trigger.item_key, expected_key);
    assert_eq!(first_trigger.source_event_id, HANDOVER_2);
    assert_eq!(first_trigger.trigger_at_micros, 2_200);
    Ok(())
}

#[test]
fn print_copy_g_counter_persists_and_merges_across_reopen() -> TestResult {
    let dir = TempDirGuard::new("print_copy")?;
    let path = dir.0.join("vault.db");
    let mut session = TestVaultSession::unlocked(DEK_BYTE);
    let q = i64::try_from(QTY_SCALE)?;
    {
        let mut guard = open_guard(&path, &mut session)?;
        guard.create_fulfillment_ticket(
            &mut session,
            now(),
            &NewFulfillmentTicket {
                tenant_id: TENANT_A,
                ticket_id: TICKET_1,
                sale_id: Some(SALE_1),
                parked_cart_id: None,
                initial_status: FulfillmentStatus::PendingPickup,
                qty_ordered_scaled: 10 * q,
                created_at_us: 3_000,
            },
        )?;
        assert_eq!(
            guard.increment_print_copy(&mut session, now(), &TENANT_A, &TICKET_1, DEV_A, 3_100)?,
            1
        );
        assert_eq!(
            guard.increment_print_copy(&mut session, now(), &TENANT_A, &TICKET_1, DEV_A, 3_200)?,
            2
        );
        let mut peer = PrintCopyCounter::new();
        let _ = peer.increment(DEV_B)?;
        let _ = peer.increment(DEV_B)?;
        let _ = peer.increment(DEV_B)?;
        assert_eq!(
            guard.merge_print_copy_counts(
                &mut session,
                now(),
                &TENANT_A,
                &TICKET_1,
                &peer,
                3_300
            )?,
            5
        );
    }
    let guard = open_guard(&path, &mut session)?;
    let loaded = guard
        .load_fulfillment_ticket(&TENANT_A, &TICKET_1)?
        .ok_or("ticket missing after reopen")?;
    assert_eq!(loaded.print_copy_counts.total_copies(), 5);
    assert_eq!(
        loaded.print_copy_counts.copy_stamp().as_deref(),
        Some("[SALINAN #5]")
    );
    Ok(())
}

#[test]
fn legacy_upgrade_is_idempotent_and_schema_is_zero_hpp_zero_pii() -> TestResult {
    let dir = TempDirGuard::new("schema_guard")?;
    let path = dir.0.join("vault.db");
    let mut session = TestVaultSession::unlocked(DEK_BYTE);
    {
        let _guard = open_guard(&path, &mut session)?;
    }
    // Drop the new tables to simulate an older vault.db before 12B-5γ2.
    inspect_execute_sql(
        &path,
        &[DEK_BYTE; 32],
        "DROP TABLE fulfillment_handover_events; DROP TABLE fulfillment_tickets;",
    )?;
    // Reopening upgrades idempotently.
    let _guard = open_guard(&path, &mut session)?;
    let _guard2 = open_guard(&path, &mut session)?;

    let forbidden = [
        "price", "cost", "hpp", "margin", "payout", "name", "phone", "address", "email",
    ];
    for table in ["fulfillment_tickets", "fulfillment_handover_events"] {
        let cols = inspect_query_text(
            &path,
            &[DEK_BYTE; 32],
            &format!("SELECT group_concat(name, ',') FROM pragma_table_info('{table}');"),
        )?
        .ok_or("missing table_info")?;
        let lower = cols.to_ascii_lowercase();
        for term in forbidden {
            assert!(
                !lower.contains(term),
                "table `{table}` contains forbidden column token `{term}` in `{cols}`"
            );
        }
    }
    Ok(())
}
