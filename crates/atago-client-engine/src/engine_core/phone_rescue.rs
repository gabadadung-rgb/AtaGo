//! 90-Second Panic-Free Phone Rescue orchestration (`RFC 12B-5 P6`, `ADR-0171`).
//!
//! Validates a server-signed `StoreRosterSnapshot` (`verify_strict`, tenant match, anti-rollback
//! `roster_seq`) and a Zero-HPP `rkyv` `CatalogSnapshot` (`rkyv::access`, zero `unsafe`),
//! installs both into `vault.db` without touching `owner_vault.db`, and emits an honest status
//! report acknowledging that device-local unsynced `parked_carts` from a broken phone cannot be
//! recovered from the server or LAN peers.

use atago_core::constants::{ED25519_PUBKEY_LEN, UUID_LEN};
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::DeviceSignerPort;
use atago_vault_sql::peer_roster::{RosterSaveOutcome, StoreRosterSnapshot};

use super::ClientEngineCore;
use crate::error::ClientEngineError;
use crate::types::TimeSource;

/// Honest neutral-Indonesian notice stating local-only data from a damaged phone is not faked.
pub const PHONE_RESCUE_LOCAL_ONLY_NOTICE: &str =
    "Perangkat pengganti siap berjualan offline. Data yang hanya tersimpan di perangkat lama \
     (seperti parked_carts lokal yang belum tersinkron ke perangkat LAN lain) tidak dapat \
     dipulihkan dari server atau peer LAN dan tidak dibuat ulang secara otomatis.";

/// Input payload for executing a Zero-HPP 90-Second Phone Rescue on a replacement device.
#[derive(Debug, Clone)]
pub struct PhoneRescueRequest<'a> {
    pub catalog_snapshot_rkyv: &'a [u8],
    pub roster_snapshot: &'a StoreRosterSnapshot,
    pub trusted_server_roster_pub: &'a [u8; ED25519_PUBKEY_LEN],
    pub expected_tenant_id: [u8; UUID_LEN],
    pub has_unsynced_local_parked_carts_hint: bool,
}

/// Honest, structured result of a 90-Second Phone Rescue operation (`P6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhoneRescueReport {
    pub restored_catalog_items: usize,
    pub active_roster_seq: u64,
    pub offline_sales_ready_0ms: bool,
    pub owner_vault_untouched: bool,
    pub vault_recovery_bin_separate: bool,
    pub parked_carts_recovered: bool,
    pub has_unsynced_local_parked_carts_hint: bool,
    pub honest_notice: String,
}

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    /// Executes Zero-HPP 90-Second Phone Rescue on an unlocked replacement device.
    ///
    /// Fails closed on locked session, tenant mismatch, invalid/tampered roster signature,
    /// `roster_seq` rollback, or corrupt/oversized `rkyv` `CatalogSnapshot` bytes without
    /// modifying local catalog state on error. Never touches `owner_vault.db` or
    /// `vault_recovery.bin`.
    pub fn execute_phone_rescue(
        &mut self,
        req: PhoneRescueRequest<'_>,
    ) -> Result<PhoneRescueReport, ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let received_at = self.require_non_negative_unix_micros()?;
        if req.expected_tenant_id != self.config.tenant_id
            || req.roster_snapshot.tenant_id != self.config.tenant_id
        {
            return Err(ClientEngineError::PhoneRescueTenantMismatch);
        }
        // Strict Ed25519 verification (`verify_strict` via `atago_core::signature`).
        req.roster_snapshot
            .verify_server_signature(req.trusted_server_roster_pub)
            .map_err(|_| ClientEngineError::PhoneRescueRosterRejected)?;
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = super::vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        // Save roster first so rollback detection rejects before touching the catalog snapshot.
        let outcome = guard.save_store_roster(
            req.roster_snapshot,
            received_at,
            Some(req.trusted_server_roster_pub),
        )?;
        if outcome == RosterSaveOutcome::RollbackRejected {
            return Err(ClientEngineError::PhoneRescueRosterRejected);
        }
        let restored_catalog_items = guard
            .install_catalog_snapshot_raw(&mut session, now, req.catalog_snapshot_rkyv)
            .map_err(|_| ClientEngineError::PhoneRescueSnapshotCorrupt)?;
        self.touch_unlocked(now)?;
        Ok(PhoneRescueReport {
            restored_catalog_items,
            active_roster_seq: req.roster_snapshot.roster_seq,
            offline_sales_ready_0ms: true,
            owner_vault_untouched: true,
            vault_recovery_bin_separate: true,
            parked_carts_recovered: false,
            has_unsynced_local_parked_carts_hint: req.has_unsynced_local_parked_carts_hint,
            honest_notice: PHONE_RESCUE_LOCAL_ONLY_NOTICE.to_owned(),
        })
    }
}
