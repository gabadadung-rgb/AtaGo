//! Compile-time Zero-HPP typestate sessions (`SAD §0.0 #2`, `§1 #7`, `ADR-0162`).
//!
//! `Session<Cashier>` exposes zero HPP, cost-price, or margin methods or fields and
//! cannot be upgraded without full owner cryptographic re-authentication.
//!
//! # Compile-Time Zero-HPP Guarantees
//!
//! ```compile_fail
//! use atago_client_engine::{Cashier, Session};
//!
//! fn cashier_cannot_read_hpp(session: &Session<Cashier>) {
//!     let _ = session.cost_items();
//! }
//! ```
//!
//! ```compile_fail
//! use atago_client_engine::{Cashier, Session};
//!
//! fn cashier_cannot_read_margin(session: &Session<Cashier>) {
//!     let _ = session.margin_summary();
//! }
//! ```
//!
//! ```compile_fail
//! use atago_client_engine::{Cashier, Session};
//! use atago_core::ids::ItemId;
//!
//! fn cashier_cannot_read_item_cost(session: &Session<Cashier>, id: &ItemId) {
//!     let _ = session.item_cost(id);
//! }
//! ```
//!
//! ```compile_fail
//! use atago_client_engine::{Cashier, Owner, Session};
//!
//! fn cashier_cannot_become_owner(session: Session<Cashier>) -> Session<Owner> {
//!     session
//! }
//! ```
//!
//! ```compile_fail
//! use atago_client_engine::OwnerVault;
//!
//! fn external_cannot_forge_owner_vault() -> OwnerVault {
//!     OwnerVault { _private: () }
//! }
//! ```
//!
//! ```compile_fail
//! use atago_client_engine::OwnerVault;
//!
//! fn external_cannot_call_new_verified() -> OwnerVault {
//!     OwnerVault::new_verified()
//! }
//! ```
//!
//! Downgrading an active `Session<Owner>` to `Session<Cashier>` drops and zeroizes
//! owner HPP buffers in RAM while keeping cashier session metadata:
//!
//! ```rust
//! use atago_client_engine::{Cashier, Owner, Session};
//!
//! fn owner_can_downgrade_to_cashier(session: Session<Owner>) -> Session<Cashier> {
//!     session.downgrade_to_cashier()
//! }
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;

use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::ids::{ActorId, ItemId};
use atago_core::vault_policy::ProtectionLevel;
use zeroize::Zeroize;

use crate::error::ClientEngineError;

mod private {
    pub trait Sealed {}
    impl Sealed for super::Cashier {}
    impl Sealed for super::Owner {}
}

/// Runtime role classification for inspection/status without weakening compile-time typestate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRoleKind {
    Cashier,
    Owner,
}

/// Zero-sized typestate marker for a standard cashier session (compile-time Zero-HPP).
pub struct Cashier;

/// Zero-sized typestate marker for a verified store owner or owner-delegated session.
pub struct Owner;

/// Sealed typestate role bound associating a session role with zeroizable private state.
pub trait SessionRole: private::Sealed + Send + Sync + 'static {
    type PrivateData: Zeroize + Send + Sync;
    const ROLE_KIND: SessionRoleKind;
}

/// Empty private payload carried by `Session<Cashier>` (strictly no HPP fields exist).
#[derive(Default)]
pub struct NoCostAccess;

impl Zeroize for NoCostAccess {
    fn zeroize(&mut self) {}
}

/// Owner-only cost, margin, and payout projection row (`i64` minor rupiah, zero floats).
#[derive(Clone, PartialEq, Eq)]
pub struct OwnerCostItemView {
    pub item_id: ItemId,
    pub cost_price_minor: Option<i64>,
    pub selling_price_minor: Option<i64>,
    pub margin_minor: Option<i64>,
    pub payout_minor: i64,
    pub cost_hlc_us: i64,
}

impl OwnerCostItemView {
    /// Computes checked integer unit margin (`selling - cost`) without floats.
    pub fn with_computed_margin(
        item_id: ItemId,
        cost_price_minor: Option<i64>,
        selling_price_minor: Option<i64>,
        payout_minor: i64,
        cost_hlc_us: i64,
    ) -> Result<Self, ClientEngineError> {
        let margin_minor = match (selling_price_minor, cost_price_minor) {
            (Some(sell), Some(cost)) => Some(
                sell.checked_sub(cost)
                    .ok_or(ClientEngineError::InvalidQuantity)?,
            ),
            _ => None,
        };
        Ok(Self {
            item_id,
            cost_price_minor,
            selling_price_minor,
            margin_minor,
            payout_minor,
            cost_hlc_us,
        })
    }

    fn resolved_margin_minor(&self) -> Result<Option<i64>, ClientEngineError> {
        if let Some(margin) = self.margin_minor {
            return Ok(Some(margin));
        }
        match (self.selling_price_minor, self.cost_price_minor) {
            (Some(sell), Some(cost)) => sell
                .checked_sub(cost)
                .map(Some)
                .ok_or(ClientEngineError::InvalidQuantity),
            _ => Ok(None),
        }
    }
}

impl fmt::Debug for OwnerCostItemView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnerCostItemView")
            .field("item_id", &self.item_id)
            .field("selling_price_minor", &self.selling_price_minor)
            .field("cost_price_minor", &"<redacted_owner_hpp>")
            .field("margin_minor", &"<redacted_owner_hpp>")
            .field("payout_minor", &"<redacted_owner_hpp>")
            .field("cost_hlc_us", &self.cost_hlc_us)
            .finish()
    }
}

impl Zeroize for OwnerCostItemView {
    fn zeroize(&mut self) {
        let mut zero_id = [0u8; 16];
        zero_id.zeroize();
        self.item_id = ItemId::from_bytes(zero_id);
        if let Some(ref mut v) = self.cost_price_minor {
            v.zeroize();
        }
        self.cost_price_minor = None;
        if let Some(ref mut v) = self.selling_price_minor {
            v.zeroize();
        }
        self.selling_price_minor = None;
        if let Some(ref mut v) = self.margin_minor {
            v.zeroize();
        }
        self.margin_minor = None;
        self.payout_minor.zeroize();
        self.cost_hlc_us.zeroize();
    }
}

/// Owner-only aggregate margin summary computed strictly with checked integer math.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerMarginSummary {
    pub total_items: usize,
    pub items_with_cost: usize,
    pub negative_margin_items: usize,
    pub unit_margin_sum_minor: i128,
}

/// Unforgeable crate-internal capability witnessing that `owner_vault.db` was opened
/// with `DEK_owner` for the active Owner session.
pub struct OwnerVault {
    _private: (),
}

impl OwnerVault {
    pub(crate) fn new_verified() -> Self {
        Self { _private: () }
    }
}

/// Zeroizable in-memory container holding HPP data exclusively for `Session<Owner>`.
pub struct OwnerCostState {
    _owner_vault: OwnerVault,
    items: BTreeMap<ItemId, OwnerCostItemView>,
}

impl OwnerCostState {
    pub(crate) fn new(owner_vault: OwnerVault) -> Self {
        Self {
            _owner_vault: owner_vault,
            items: BTreeMap::new(),
        }
    }
}

impl Zeroize for OwnerCostState {
    fn zeroize(&mut self) {
        for item in self.items.values_mut() {
            item.zeroize();
        }
        self.items.clear();
    }
}

impl SessionRole for Cashier {
    type PrivateData = NoCostAccess;
    const ROLE_KIND: SessionRoleKind = SessionRoleKind::Cashier;
}

impl SessionRole for Owner {
    type PrivateData = OwnerCostState;
    const ROLE_KIND: SessionRoleKind = SessionRoleKind::Owner;
}

/// Authenticated in-memory session parameterized by compile-time role `R`.
pub struct Session<R: SessionRole> {
    session_epoch: u64,
    actor_id: ActorId,
    cert_validity: CertValidityWindow,
    protection_level: ProtectionLevel,
    protection_label: Option<String>,
    last_seen_monotonic: u64,
    private: R::PrivateData,
    _role: PhantomData<fn() -> R>,
}

impl<R: SessionRole> Drop for Session<R> {
    fn drop(&mut self) {
        self.private.zeroize();
    }
}

impl<R: SessionRole> Session<R> {
    pub fn session_epoch(&self) -> u64 {
        self.session_epoch
    }

    pub fn actor_id(&self) -> ActorId {
        self.actor_id
    }

    pub fn cert_validity(&self) -> CertValidityWindow {
        self.cert_validity
    }

    pub fn protection_level(&self) -> ProtectionLevel {
        self.protection_level
    }

    pub fn protection_label(&self) -> Option<&str> {
        self.protection_label.as_deref()
    }

    pub fn last_seen_monotonic(&self) -> u64 {
        self.last_seen_monotonic
    }

    pub fn role_kind(&self) -> SessionRoleKind {
        R::ROLE_KIND
    }

    pub(crate) fn touch_monotonic(&mut self, now_u64: u64) {
        self.last_seen_monotonic = now_u64;
    }

    pub(crate) fn to_cashier_copy(&self) -> Session<Cashier> {
        Session {
            session_epoch: self.session_epoch,
            actor_id: self.actor_id,
            cert_validity: self.cert_validity,
            protection_level: self.protection_level,
            protection_label: self.protection_label.clone(),
            last_seen_monotonic: self.last_seen_monotonic,
            private: NoCostAccess,
            _role: PhantomData,
        }
    }
}

impl Session<Cashier> {
    pub(crate) fn new_cashier(
        session_epoch: u64,
        actor_id: ActorId,
        cert_validity: CertValidityWindow,
        protection_level: ProtectionLevel,
        protection_label: Option<String>,
        last_seen_monotonic: u64,
    ) -> Self {
        Self {
            session_epoch,
            actor_id,
            cert_validity,
            protection_level,
            protection_label,
            last_seen_monotonic,
            private: NoCostAccess,
            _role: PhantomData,
        }
    }
}

impl Session<Owner> {
    pub(crate) fn iter_cost_items(&self) -> impl Iterator<Item = &OwnerCostItemView> {
        self.private.items.values()
    }

    pub(crate) fn new_owner(
        session_epoch: u64,
        actor_id: ActorId,
        cert_validity: CertValidityWindow,
        protection_level: ProtectionLevel,
        protection_label: Option<String>,
        last_seen_monotonic: u64,
        owner_vault: OwnerVault,
    ) -> Self {
        Self {
            session_epoch,
            actor_id,
            cert_validity,
            protection_level,
            protection_label,
            last_seen_monotonic,
            private: OwnerCostState::new(owner_vault),
            _role: PhantomData,
        }
    }

    pub(crate) fn replace_cost_items(&mut self, items: Vec<OwnerCostItemView>) {
        self.private.zeroize();
        for item in items {
            self.private.items.insert(item.item_id, item);
        }
    }

    /// Returns a cloned snapshot of all owner-only cost/margin rows held in this session.
    pub fn cost_items(&self) -> Vec<OwnerCostItemView> {
        self.private.items.values().cloned().collect()
    }

    /// Returns the owner-only cost/margin row for `item_id`, if loaded.
    pub fn item_cost(&self, item_id: &ItemId) -> Option<&OwnerCostItemView> {
        self.private.items.get(item_id)
    }

    /// Computes aggregate owner margin statistics using checked integer arithmetic only.
    pub fn margin_summary(&self) -> Result<OwnerMarginSummary, ClientEngineError> {
        let mut items_with_cost = 0usize;
        let mut negative_margin_items = 0usize;
        let mut unit_margin_sum_minor = 0i128;
        for row in self.private.items.values() {
            if row.cost_price_minor.is_some() {
                items_with_cost = items_with_cost.saturating_add(1);
            }
            if let Some(margin) = row.resolved_margin_minor()? {
                if margin < 0 {
                    negative_margin_items = negative_margin_items.saturating_add(1);
                }
                unit_margin_sum_minor = unit_margin_sum_minor
                    .checked_add(i128::from(margin))
                    .ok_or(ClientEngineError::InvalidQuantity)?;
            }
        }
        Ok(OwnerMarginSummary {
            total_items: self.private.items.len(),
            items_with_cost,
            negative_margin_items,
            unit_margin_sum_minor,
        })
    }

    /// Downgrades this session to `Session<Cashier>`, dropping and zeroizing owner HPP data.
    pub fn downgrade_to_cashier(self) -> Session<Cashier> {
        self.to_cashier_copy()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_cost_item_zeroize_clears_sensitive_fields_and_margin_math(
    ) -> Result<(), ClientEngineError> {
        let id = ItemId::from_bytes([0xAB; 16]);
        let mut item = OwnerCostItemView::with_computed_margin(
            id,
            Some(9_500),
            Some(8_000),
            7_500,
            1_700_000_000_000_000,
        )?;
        assert_eq!(item.margin_minor, Some(-1_500));
        let dbg = format!("{item:?}");
        assert!(!dbg.contains("9500"));
        assert!(!dbg.contains("-1500"));
        assert!(!dbg.contains("7500"));

        item.zeroize();
        assert_eq!(item.item_id, ItemId::from_bytes([0u8; 16]));
        assert_eq!(item.cost_price_minor, None);
        assert_eq!(item.selling_price_minor, None);
        assert_eq!(item.margin_minor, None);
        assert_eq!(item.payout_minor, 0);
        assert_eq!(item.cost_hlc_us, 0);
        Ok(())
    }

    #[test]
    fn owner_session_computes_summary_and_downgrade_zeroizes(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let cert = CertValidityWindow::new(0, 10_000_000)?;
        let mut owner = Session::<Owner>::new_owner(
            1,
            ActorId::from_bytes([0x11; 16]),
            cert,
            ProtectionLevel::Hardware,
            None,
            100,
            OwnerVault::new_verified(),
        );
        let row_a = OwnerCostItemView::with_computed_margin(
            ItemId::from_bytes([0x01; 16]),
            Some(5_000),
            Some(7_500),
            0,
            1_000,
        )?;
        let row_b = OwnerCostItemView::with_computed_margin(
            ItemId::from_bytes([0x02; 16]),
            Some(9_000),
            Some(8_000),
            500,
            2_000,
        )?;
        owner.replace_cost_items(vec![row_a, row_b]);
        let summary = owner.margin_summary()?;
        assert_eq!(
            summary,
            OwnerMarginSummary {
                total_items: 2,
                items_with_cost: 2,
                negative_margin_items: 1,
                unit_margin_sum_minor: 1_500,
            }
        );
        let cashier = owner.downgrade_to_cashier();
        assert_eq!(cashier.role_kind(), SessionRoleKind::Cashier);
        assert_eq!(cashier.session_epoch(), 1);
        Ok(())
    }
}
