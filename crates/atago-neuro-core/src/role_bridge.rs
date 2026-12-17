//! Compile-time Zero-HPP role-scoped bridge and anti-TOCTOU session epoch guard (ADR-0172).
//!
//! ```compile_fail
//! use atago_neuro_core::{CashierScope, RoleScopedNeuroBridge};
//! fn cashier_cannot_list_hpp(bridge: &RoleScopedNeuroBridge<CashierScope>) {
//!     let _ = bridge.owner_cost_entries();
//! }
//! ```
//!
//! ```compile_fail
//! use atago_neuro_core::{CashierScope, RoleScopedNeuroBridge};
//! fn cashier_cannot_read_item_hpp(bridge: &RoleScopedNeuroBridge<CashierScope>, id: &[u8; 16]) {
//!     let _ = bridge.owner_cost_for(id);
//! }
//! ```
//!
//! ```compile_fail
//! use atago_neuro_core::CashierCatalogEntry;
//! fn cashier_catalog_has_no_cost(entry: &CashierCatalogEntry) {
//!     let _ = entry.cost_price_minor;
//! }
//! ```
//!
//! ```compile_fail
//! use atago_neuro_core::{CashierScope, OwnerScope, RoleScopedNeuroBridge};
//! fn cashier_cannot_become_owner(
//!     bridge: RoleScopedNeuroBridge<CashierScope>,
//! ) -> RoleScopedNeuroBridge<OwnerScope> {
//!     bridge
//! }
//! ```

use crate::constants::UUID_BYTES;
use crate::draft_ticket::DraftTicket;
use crate::error::NeuroError;
use crate::holes::FieldProof;
use crate::role_context::{
    CashierContextView, NeuroRoleKind, OwnerContextView, OwnerCostEntry, SessionEpochToken,
};

mod private {
    pub trait Sealed {}
    impl Sealed for super::CashierScope {}
    impl Sealed for super::OwnerScope {}
}

/// Typestate marker for cashier neuro scope (compile-time Zero-HPP).
pub struct CashierScope;

/// Typestate marker for owner neuro scope.
pub struct OwnerScope;

/// Sealed role contract mapping scope markers to context views.
pub trait NeuroRoleScope: private::Sealed {
    const ROLE: NeuroRoleKind;
    type Context;

    fn context_token(ctx: &Self::Context) -> &SessionEpochToken;
    fn cashier_view(ctx: &Self::Context) -> &CashierContextView;
}

impl NeuroRoleScope for CashierScope {
    const ROLE: NeuroRoleKind = NeuroRoleKind::Cashier;
    type Context = CashierContextView;

    fn context_token(ctx: &Self::Context) -> &SessionEpochToken {
        ctx.token()
    }

    fn cashier_view(ctx: &Self::Context) -> &CashierContextView {
        ctx
    }
}

impl NeuroRoleScope for OwnerScope {
    const ROLE: NeuroRoleKind = NeuroRoleKind::Owner;
    type Context = OwnerContextView;

    fn context_token(ctx: &Self::Context) -> &SessionEpochToken {
        ctx.cashier().token()
    }

    fn cashier_view(ctx: &Self::Context) -> &CashierContextView {
        ctx.cashier()
    }
}

/// Role-scoped bridge enforcing compile-time Zero-HPP and monotonic `epoch_session_gen`.
pub struct RoleScopedNeuroBridge<R: NeuroRoleScope> {
    active_gen: Option<u64>,
    last_retired_gen: u64,
    context: Option<R::Context>,
}

impl<R: NeuroRoleScope> RoleScopedNeuroBridge<R> {
    /// Opens a bridge with a strictly newer `epoch_session_gen` than `previous_gen`.
    pub fn open(context: R::Context, previous_gen: u64) -> Result<Self, NeuroError> {
        let token = R::context_token(&context);
        if token.role() != R::ROLE {
            return Err(NeuroError::OwnerRoleRequired);
        }
        let gen = token.epoch_session_gen();
        if gen <= previous_gen {
            return Err(NeuroError::StaleEpochSession);
        }
        Ok(Self {
            active_gen: Some(gen),
            last_retired_gen: previous_gen,
            context: Some(context),
        })
    }

    /// Replaces the active context on re-unlock with a strictly advancing generation.
    pub fn rotate_context(&mut self, context: R::Context) -> Result<(), NeuroError> {
        let token = R::context_token(&context);
        if token.role() != R::ROLE {
            return Err(NeuroError::OwnerRoleRequired);
        }
        let floor = self.active_gen.unwrap_or(self.last_retired_gen);
        let next_gen = token.epoch_session_gen();
        if next_gen <= floor {
            return Err(NeuroError::StaleEpochSession);
        }
        self.invalidate_on_lock();
        self.active_gen = Some(next_gen);
        self.context = Some(context);
        Ok(())
    }

    /// Drops and zeroizes active RAM context on `SessionLocked`, shift change, or PIN wipe.
    pub fn invalidate_on_lock(&mut self) {
        if let Some(active) = self.active_gen.take() {
            if active > self.last_retired_gen {
                self.last_retired_gen = active;
            }
        }
        drop(self.context.take());
    }

    pub const fn active_epoch_gen(&self) -> Option<u64> {
        self.active_gen
    }

    /// Verifies that a task/ticket generation matches the currently unlocked session.
    pub fn validate_epoch(&self, ticket_gen: u64) -> Result<(), NeuroError> {
        let active = self.active_gen.ok_or(NeuroError::SessionLocked)?;
        if ticket_gen != active {
            return Err(NeuroError::StaleEpochSession);
        }
        Ok(())
    }

    /// Returns the cashier-safe view while unlocked.
    pub fn cashier_context(&self) -> Result<&CashierContextView, NeuroError> {
        let ctx = self.context.as_ref().ok_or(NeuroError::SessionLocked)?;
        Ok(R::cashier_view(ctx))
    }

    /// Verifies proof generation and catalog snapshot hash against the active session.
    pub fn validate_ticket_proof(&self, proof: &FieldProof) -> Result<(), NeuroError> {
        self.validate_epoch(proof.epoch_session_gen())?;
        let token = self.cashier_context()?.token();
        if proof.catalog_snapshot_hash() != token.catalog_snapshot_hash() {
            return Err(NeuroError::StaleEpochSession);
        }
        Ok(())
    }

    /// Validates a draft ticket against active role, epoch, snapshot, and row bounds.
    pub fn accept_draft(&self, ticket: &DraftTicket) -> Result<(), NeuroError> {
        self.validate_ticket_proof(ticket.ticket_proof())?;
        if R::ROLE == NeuroRoleKind::Cashier && ticket.requires_owner_role() {
            return Err(NeuroError::OwnerRoleRequired);
        }
        ticket.validate()
    }
}

impl RoleScopedNeuroBridge<OwnerScope> {
    /// Exposes owner cost rows exclusively on `OwnerScope` (compile-time Zero-HPP).
    pub fn owner_cost_entries(&self) -> Result<&[OwnerCostEntry], NeuroError> {
        let ctx = self.context.as_ref().ok_or(NeuroError::SessionLocked)?;
        Ok(ctx.cost_entries())
    }

    /// Looks up one owner cost row exclusively on `OwnerScope`.
    pub fn owner_cost_for(
        &self,
        item_id: &[u8; UUID_BYTES],
    ) -> Result<Option<&OwnerCostEntry>, NeuroError> {
        let entries = self.owner_cost_entries()?;
        Ok(entries.iter().find(|entry| entry.item_id() == item_id))
    }

    /// Downgrades to `CashierScope`, zeroizing owner costs and advancing session epoch.
    pub fn downgrade_to_cashier(
        mut self,
        new_cashier_token: SessionEpochToken,
    ) -> Result<RoleScopedNeuroBridge<CashierScope>, NeuroError> {
        let owner = self.context.take().ok_or(NeuroError::SessionLocked)?;
        let old_gen = self.active_gen.take().ok_or(NeuroError::SessionLocked)?;
        if new_cashier_token.role() != NeuroRoleKind::Cashier {
            return Err(NeuroError::InvalidEpochSession);
        }
        if new_cashier_token.epoch_session_gen() <= old_gen {
            return Err(NeuroError::StaleEpochSession);
        }
        let (tenant_id, catalog, rounding_step_minor) = owner.zeroize_and_extract_cashier_data();
        if new_cashier_token.tenant_id() != &tenant_id {
            return Err(NeuroError::TenantMismatch);
        }
        let cashier_ctx = CashierContextView::new(new_cashier_token, catalog, rounding_step_minor)?;
        RoleScopedNeuroBridge::<CashierScope>::open(cashier_ctx, old_gen)
    }
}
