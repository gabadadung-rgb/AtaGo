//! Owner vault seeding, `vault.db` Zero-HPP checks, and signed `StoreRosterSnapshot`
//! helpers for Scenario 33 (`12B-5δ`).

use std::sync::Arc;

use atago_core::constants::{MICROS_PER_SEC, VAULT_DEK_LEN};
use atago_core::error::DomainError;
use atago_core::ids::ItemId;
use atago_core::vault_policy::VaultTierPolicy;
use atago_core::vault_v2::consts::OWNER_BUNDLE_PLAINTEXT_LEN;
use atago_core::vault_v2::pin_gate::PinGate;
use atago_core::vault_v2::pin_policy::{resolve_policy, RequestedPinPolicy};
use atago_core::vault_v2::ports::{
    AnchoredServerTimePort, DeviceSecretDestroyPort, NoRecoveryRegistered,
};
use atago_core::vault_v2::types::{ActorId as V2ActorId, DestroyOutcome};
use atago_sim::error::SimError;
use atago_vault_sql::inspect_query_text;
use atago_vault_sql::owner_vault::{
    OwnerGuardedDb, OwnerVaultSessionPort, OWNER_VAULT_DB_FILENAME,
};
use atago_vault_sql::peer_roster::{
    RosterOwnerKey, RosterOwnerKeyStatus, StoreRiskTier, StoreRosterSnapshot,
    STORE_ROSTER_SCHEMA_V1,
};
use atago_vault_sql::snapshot::{OwnerCostRecord, OwnerSnapshot};
use atago_vault_store::vault_v2_store::{FileKeyringV2Store, FilePinStateStoreV2};
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

use crate::harness::{fast_kdf, S33Harness, SimMonoMs, BASE_WALL_MICROS, OWNER_PIN};

struct TestOwnerSession([u8; VAULT_DEK_LEN]);

impl OwnerVaultSessionPort for TestOwnerSession {
    fn with_owner_dek<R>(
        &mut self,
        _now: atago_core::idle_lock::MonotonicMicros,
        f: impl FnOnce(&[u8; VAULT_DEK_LEN]) -> R,
    ) -> Result<R, DomainError> {
        Ok(f(&self.0))
    }

    fn state(
        &mut self,
        _now: atago_core::idle_lock::MonotonicMicros,
    ) -> atago_core::idle_lock::LockState {
        atago_core::idle_lock::LockState::Unlocked
    }

    fn require_unlocked(
        &mut self,
        _now: atago_core::idle_lock::MonotonicMicros,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    fn touch(&mut self, _now: atago_core::idle_lock::MonotonicMicros) -> Result<(), DomainError> {
        Ok(())
    }

    fn lock_on_shift_change(&mut self) {}

    fn take_key_wipe_request(&mut self) -> bool {
        false
    }
}

fn read_owner_deks(h: &S33Harness) -> Result<([u8; VAULT_DEK_LEN], [u8; VAULT_DEK_LEN]), SimError> {
    struct DummyDestroy;
    impl DeviceSecretDestroyPort for DummyDestroy {
        fn destroy_device_secret(
            &mut self,
        ) -> Result<DestroyOutcome, atago_core::vault_v2::error::DestroyError> {
            Ok(DestroyOutcome::Unsupported)
        }
    }
    struct NoAnchor;
    impl AnchoredServerTimePort for NoAnchor {
        fn anchored_server_now_micros(&self) -> Option<i64> {
            None
        }
    }
    let pol = resolve_policy(
        VaultTierPolicy::HighValue,
        RequestedPinPolicy::WipeAfter(5),
        &NoRecoveryRegistered,
    )
    .map_err(|e| SimError::Invariant(format!("resolve policy: {e:?}")))?;
    let gate = PinGate::new(VaultTierPolicy::HighValue, pol, fast_kdf());
    let mut kr = FileKeyringV2Store::new(h.dir.path());
    let mut ps = FilePinStateStoreV2::new(h.dir.path());
    let mut dst = [0u8; OWNER_BUNDLE_PLAINTEXT_LEN];
    let clock = SimMonoMs(Arc::clone(&h.mono_ms));
    let _ = gate
        .unlock_into(
            V2ActorId(*h.owner.actor_id.as_bytes()),
            OWNER_PIN,
            &mut dst,
            false,
            &h.secret,
            &clock,
            &NoAnchor,
            &mut kr,
            &mut ps,
            &mut DummyDestroy,
        )
        .map_err(|e| SimError::Invariant(format!("unlock_into: {e:?}")))?;
    let mut dek_main = [0u8; VAULT_DEK_LEN];
    dek_main.copy_from_slice(
        dst.get(..VAULT_DEK_LEN)
            .ok_or_else(|| SimError::Invariant("dst short dek_main".to_owned()))?,
    );
    let mut dek_owner = [0u8; VAULT_DEK_LEN];
    dek_owner.copy_from_slice(
        dst.get(VAULT_DEK_LEN + 32..OWNER_BUNDLE_PLAINTEXT_LEN)
            .ok_or_else(|| SimError::Invariant("dst short dek_owner".to_owned()))?,
    );
    Ok((dek_main, dek_owner))
}

pub fn read_dek_main(h: &S33Harness) -> Result<Zeroizing<[u8; VAULT_DEK_LEN]>, SimError> {
    let (dek_main, _) = read_owner_deks(h)?;
    Ok(Zeroizing::new(dek_main))
}

pub fn seed_owner_snapshot(
    h: &S33Harness,
    entries: &[(ItemId, i64, Option<i64>)],
) -> Result<(), SimError> {
    let (_, dek_owner) = read_owner_deks(h)?;
    let path = h.dir.path().join(OWNER_VAULT_DB_FILENAME);
    let items: Vec<OwnerCostRecord> = entries
        .iter()
        .map(|(item_id, cost, sell)| OwnerCostRecord {
            item_id: *item_id.as_bytes(),
            cost_price_minor: Some(*cost),
            selling_price_minor: *sell,
            margin_minor: sell.map(|s| s - *cost),
            payout_minor: 0,
            cost_hlc_us: BASE_WALL_MICROS,
        })
        .collect();
    let now = atago_core::idle_lock::MonotonicMicros(MICROS_PER_SEC);
    let mut sess = TestOwnerSession(dek_owner);
    let mut guard =
        OwnerGuardedDb::open(&path, &mut sess, h.tenant_id, *h.device_id.as_bytes(), now)
            .map_err(|e| SimError::Invariant(format!("owner db open: {e:?}")))?;
    guard
        .write_owner_snapshot(&mut sess, now, &OwnerSnapshot { items })
        .map_err(|e| SimError::Invariant(format!("save owner snapshot: {e:?}")))?;
    Ok(())
}

pub fn verify_vault_db_zero_owner_tables(h: &S33Harness) -> Result<(), SimError> {
    let dek_main = read_dek_main(h)?;
    let count = inspect_query_text(
        &h.dir.path().join("vault.db"),
        &dek_main,
        "SELECT CAST(COUNT(*) AS TEXT) FROM sqlite_master WHERE type = 'table' AND name LIKE 'owner_%';",
    )
    .map_err(|e| SimError::Invariant(format!("vault inspect: {e:?}")))?;
    if count.as_deref() != Some("0") {
        return Err(SimError::Invariant(format!(
            "vault.db leaked owner_% tables: {count:?}"
        )));
    }
    Ok(())
}

pub fn signed_roster_snapshot(
    h: &S33Harness,
    roster_seq: u64,
    issued_at_us: i64,
) -> Result<StoreRosterSnapshot, SimError> {
    let mut snap = StoreRosterSnapshot {
        schema: STORE_ROSTER_SCHEMA_V1,
        tenant_id: h.tenant_id,
        roster_seq,
        issued_at_micros: issued_at_us,
        store_tier: StoreRiskTier::Standard,
        owner_keys: vec![RosterOwnerKey {
            key_id: [0x01; 16],
            ed25519_pub: h.owner.pub_key(),
            status: RosterOwnerKeyStatus::Active,
        }],
        actors: Vec::new(),
        devices: Vec::new(),
        certs: Vec::new(),
        revoked_cert_ids: std::collections::BTreeSet::new(),
        server_roster_sig: None,
    };
    let preimage = snap
        .signature_preimage()
        .map_err(|e| SimError::Invariant(format!("roster preimage: {e:?}")))?;
    let sk = SigningKey::from_bytes(&h.server_roster_seed);
    snap.server_roster_sig = Some(sk.sign(&preimage).to_bytes());
    Ok(snap)
}
