#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::float_arithmetic,
    clippy::fallible_impl_from
)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{KDF_SECRET_LEN, VAULT_DEK_LEN};
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::{ActorId, DeviceId, EventId, ItemId};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::pos_m1::{
    encode_sale_body, SaleItemLine, SaleJournalIds, SaleSpec, EVENT_TYPE_SALE,
    POS_M1_SCHEMA_VERSION, QTY_SCALE,
};
use atago_core::signer::{SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner};
use atago_core::vault_blob::VaultContext;
use atago_core::vault_gate::SubmitPinOutcome;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform, VaultPolicyOptions,
};
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::record::SignedRecordInput;
use atago_vault_sql::recovery::OutboxStatus;
use atago_vault_store::io::StdIo;
use atago_vault_store::provision::provision_vault_with_options;
use atago_vault_store::state_store::FilePinStateStore;
use atago_vault_store::DiskVault;
use zeroize::Zeroizing;

static SEQ: AtomicU64 = AtomicU64::new(1);

struct FixedSecret([u8; KDF_SECRET_LEN]);
impl DeviceSecretPort for FixedSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new(self.0))
    }
}

struct HwSecurity;
impl DeviceSecurityPort for HwSecurity {
    fn platform(&self) -> VaultPlatform {
        VaultPlatform::Linux
    }

    fn protection_level(&self) -> ProtectionLevel {
        ProtectionLevel::Hardware
    }

    fn passcode_status(&self) -> DevicePasscodeStatus {
        DevicePasscodeStatus::Enabled
    }

    fn memory_stats(&self) -> Option<DeviceMemoryMib> {
        Some(DeviceMemoryMib {
            total_mib: 4096,
            available_mib: 2048,
        })
    }
}

struct DetEntropy(u8);
impl EntropyPort for DetEntropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), DomainError> {
        for slot in buf.iter_mut() {
            self.0 = self.0.wrapping_add(13);
            *slot = self.0;
        }
        Ok(())
    }
}

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, DomainError> {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), id));
        std::fs::create_dir_all(&dir).map_err(|_| DomainError::DatabaseUnavailable)?;
        Ok(Self(dir))
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn outbox_read_helpers_and_hwm_advance() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("atago_sql_outbox_helpers")?;
    let device_id = DeviceId::from_bytes([0x11u8; 16]);
    let tenant_id = [0x22u8; 16];
    let actor_id = ActorId::from_bytes([0x33u8; 16]);
    let dek = Zeroizing::new([0x44u8; VAULT_DEK_LEN]);
    let pin = b"123456";
    let ctx = VaultContext {
        device_id: device_id.as_bytes(),
        tenant_id: &tenant_id,
    };
    let secret = FixedSecret([0x55u8; KDF_SECRET_LEN]);
    let security = HwSecurity;
    let mut entropy = DetEntropy(1);

    let mut store = FilePinStateStore::open(
        dir.0.join("pin_state.bin"),
        dir.0.join("vault_dek.blob"),
        StdIo,
    );
    provision_vault_with_options(
        &mut store,
        &dek,
        pin,
        &ctx,
        &secret,
        &security,
        VaultPolicyOptions::default(),
        &mut entropy,
    )?;

    let mut vault = DiskVault::open(store, 300)?;
    let now = MonotonicMicros(1_000_000);
    let (outcome, assessment) = vault.unlock_with_options(
        pin,
        &ctx,
        &secret,
        &security,
        VaultPolicyOptions::default(),
        now,
    )?;
    assert_eq!(outcome, SubmitPinOutcome::Unlocked);

    let actor = SoftwareEd25519ActorSigner::new(actor_id, Zeroizing::new([0x66u8; 32]));
    let device_signer = SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0x77u8; 32]));
    let mut guard = GuardedDb::open_with_dek_mldsa_policy(
        &dir.0.join("local.sqlite"),
        &mut vault,
        device_id,
        actor,
        &assessment,
        &mut entropy,
        now,
    )?;

    let event_id = EventId::from_bytes([0x88u8; 16]);
    let line =
        SaleItemLine::from_qty_and_price(ItemId::from_bytes([0x99u8; 16]), QTY_SCALE * 2, 5_000)?;
    let body_cbor = encode_sale_body(&SaleSpec {
        actor_id,
        items: vec![line],
        journal_ids: SaleJournalIds {
            debit_cash_entry_id: [0xa1u8; 16],
            credit_sales_entry_id: [0xa2u8; 16],
        },
    })?;
    let cert = CertValidityWindow::new(1_000_000, 9_000_000)?;
    let occurred = guard.record(
        &mut vault,
        &device_signer,
        &mut entropy,
        now,
        &SignedRecordInput {
            event_id,
            schema: POS_M1_SCHEMA_VERSION,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &body_cbor,
            occurred_at_micros: 2_000_000,
            cert_validity: cert,
            step_up: None,
        },
    )?;
    assert_eq!(occurred, 2_000_000);

    let pending = guard.list_pending_envelopes(10)?;
    assert_eq!(pending.len(), 1);
    let first = pending.first().ok_or("missing pending envelope")?;
    assert_eq!(first.event_id, event_id);
    assert_eq!(first.occurred_at_micros, 2_000_000);
    assert!(guard.read_local_event_cbor(&event_id)?.is_some());

    let updated = guard.mark_outbox_sent_and_advance_hwm(
        &mut vault,
        MonotonicMicros(2_000_000),
        &[event_id],
        5_000_000,
    )?;
    assert_eq!(updated, 1);
    assert_eq!(guard.last_local_occurred_at()?, Some(5_000_000));
    let entries = guard.list_outbox_entries()?;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries.first().map(|e| e.status), Some(OutboxStatus::Sent));
    assert!(guard.list_pending_envelopes(10)?.is_empty());
    assert_eq!(guard.read_outbox_envelopes(&[event_id])?.len(), 1);
    Ok(())
}
