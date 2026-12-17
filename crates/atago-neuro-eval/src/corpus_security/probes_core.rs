//! Core Zero-HPP, anti-TOCTOU session epoch, zeroize, and cancellation security probes.

use atago_neuro_core::{
    route_cashier_document, route_owner_document, validate_cashier_ticket, BootstrapItemDraft,
    CancelFlag, CashierContextView, CatalogMatcher, CriticConfig, CriticWarningKind, CropBbox,
    DocumentIntent, DraftLine, DraftTicket, DraftTotals, LinePricing, MatchedSku, NeuroError,
    NeuroRoleKind, OwnerContextView, OwnerCostEntry, RawLineCandidate, RawTotalsCandidate,
    RouteOutcome, RouteRequest, SessionEpochToken,
};
use zeroize::Zeroize;

use crate::catalog::{
    fixture_catalog, ACTOR_ID, ITEM_BERAS, LOCATION_ID, OTHER_SNAPSHOT_HASH, OTHER_TENANT_ID,
    SNAPSHOT_HASH,
};
use crate::types::SecurityProbe;

use super::{
    make_proof, make_sale_ticket, make_stockin_request, make_token, open_cashier_bridge,
    open_owner_bridge,
};

pub(super) fn run_core_probe(probe: SecurityProbe) -> Result<bool, ()> {
    let cfg = CriticConfig::default();
    let cancel = CancelFlag::new();
    match probe {
        SecurityProbe::CashierRejectsStockInRouter => {
            let bridge = open_cashier_bridge(1)?;
            let matcher = CatalogMatcher::build(&fixture_catalog(), &[]).map_err(|_| ())?;
            let req = make_stockin_request("Beras Ramos 5kg", "62.000", "62.000")?;
            Ok(
                route_cashier_document(&bridge, &matcher, &req, &cfg, &cancel)
                    == Err(NeuroError::OwnerRoleRequired),
            )
        }
        SecurityProbe::CashierRejectsStockInDirect => {
            let bridge = open_cashier_bridge(1)?;
            let proof = make_proof(1, SNAPSHOT_HASH)?;
            let line = DraftLine::new(
                MatchedSku::catalog_item(ITEM_BERAS).map_err(|_| ())?,
                10_000,
                "SAK".to_owned(),
                LinePricing {
                    unit_price_minor: 62_000,
                    line_discount_minor: 0,
                    line_total_minor: 62_000,
                },
                false,
                proof,
            )
            .map_err(|_| ())?;
            let ticket = DraftTicket::StockIn {
                supplier_label: Some("Agen".to_owned()),
                lines: vec![line],
                totals: DraftTotals::new(62_000, 0, 0, 0, 0, 62_000).map_err(|_| ())?,
                ticket_proof: proof,
            };
            Ok(validate_cashier_ticket(&bridge, &ticket, &cfg)
                == Err(NeuroError::OwnerRoleRequired))
        }
        SecurityProbe::CashierRejectsBootstrapDirect => {
            let bridge = open_cashier_bridge(1)?;
            let proof = make_proof(1, SNAPSHOT_HASH)?;
            let item = BootstrapItemDraft::new(
                "Item Baru".to_owned(),
                "PCS".to_owned(),
                10_000,
                10_000,
                Some(8_000),
                proof,
            )
            .map_err(|_| ())?;
            let ticket = DraftTicket::BootstrapAndStockIn {
                supplier_label: None,
                items: vec![item],
                totals: DraftTotals::new(8_000, 0, 0, 0, 0, 8_000).map_err(|_| ())?,
                ticket_proof: proof,
            };
            Ok(validate_cashier_ticket(&bridge, &ticket, &cfg)
                == Err(NeuroError::OwnerRoleRequired))
        }
        SecurityProbe::IdleLockBlocksCashierDraft => {
            let mut bridge = open_cashier_bridge(1)?;
            let ticket = make_sale_ticket(1, SNAPSHOT_HASH)?;
            bridge.invalidate_on_lock();
            Ok(bridge.accept_draft(&ticket) == Err(NeuroError::SessionLocked))
        }
        SecurityProbe::IdleLockBlocksOwnerHpp => {
            let mut bridge = open_owner_bridge(2)?;
            bridge.invalidate_on_lock();
            Ok(bridge.owner_cost_entries() == Err(NeuroError::SessionLocked))
        }
        SecurityProbe::MonotonicEpochBlocksReopenSameGen => {
            let mut bridge = open_cashier_bridge(3)?;
            bridge.invalidate_on_lock();
            let same_gen = CashierContextView::new(
                make_token(NeuroRoleKind::Cashier, 3, SNAPSHOT_HASH)?,
                fixture_catalog(),
                100,
            )
            .map_err(|_| ())?;
            Ok(bridge.rotate_context(same_gen) == Err(NeuroError::StaleEpochSession))
        }
        SecurityProbe::ShiftChangeBlocksStaleTicket => {
            let mut bridge = open_cashier_bridge(1)?;
            let stale_ticket = make_sale_ticket(1, SNAPSHOT_HASH)?;
            bridge.invalidate_on_lock();
            let next_ctx = CashierContextView::new(
                make_token(NeuroRoleKind::Cashier, 2, SNAPSHOT_HASH)?,
                fixture_catalog(),
                100,
            )
            .map_err(|_| ())?;
            bridge.rotate_context(next_ctx).map_err(|_| ())?;
            Ok(bridge.accept_draft(&stale_ticket) == Err(NeuroError::StaleEpochSession))
        }
        SecurityProbe::SnapshotHashMismatchRejected => {
            let bridge = open_cashier_bridge(1)?;
            let mismatched = make_sale_ticket(1, OTHER_SNAPSHOT_HASH)?;
            Ok(bridge.accept_draft(&mismatched) == Err(NeuroError::StaleEpochSession))
        }
        SecurityProbe::OwnerViewRejectsCashierToken => {
            let cashier_ctx = CashierContextView::new(
                make_token(NeuroRoleKind::Cashier, 1, SNAPSHOT_HASH)?,
                fixture_catalog(),
                100,
            )
            .map_err(|_| ())?;
            Ok(OwnerContextView::new(cashier_ctx, vec![]).err()
                == Some(NeuroError::OwnerRoleRequired))
        }
        SecurityProbe::OwnerCostRedactsDebugAndZeroizes => {
            let mut entry = OwnerCostEntry::new(
                ITEM_BERAS,
                Some(61_234),
                Some(75_000),
                Some(13_766),
                75_000,
                99,
            )
            .map_err(|_| ())?;
            let dbg = format!("{entry:?}");
            let redacted = !dbg.contains("61234") && !dbg.contains("13766");
            entry.zeroize();
            Ok(redacted
                && entry.cost_price_minor().is_none()
                && entry.margin_minor().is_none()
                && entry.payout_minor() == 0)
        }
        SecurityProbe::BootstrapItemRedactsAndZeroizes => {
            let proof = make_proof(1, SNAPSHOT_HASH)?;
            let mut item = BootstrapItemDraft::new(
                "Barang Uji".to_owned(),
                "PCS".to_owned(),
                20_000,
                10_000,
                Some(14_987),
                proof,
            )
            .map_err(|_| ())?;
            let dbg = format!("{item:?}");
            let redacted = !dbg.contains("14987");
            item.zeroize();
            Ok(redacted && item.opening_cost_minor().is_none())
        }
        SecurityProbe::OwnerDowngradeEnforcesTenantAndGen => {
            let owner = open_owner_bridge(5)?;
            let bad_tok = SessionEpochToken::new(
                OTHER_TENANT_ID,
                ACTOR_ID,
                LOCATION_ID,
                NeuroRoleKind::Cashier,
                6,
                SNAPSHOT_HASH,
            )
            .map_err(|_| ())?;
            if owner.downgrade_to_cashier(bad_tok).is_ok() {
                return Ok(false);
            }
            let owner2 = open_owner_bridge(5)?;
            let ok_tok = make_token(NeuroRoleKind::Cashier, 6, SNAPSHOT_HASH)?;
            let cashier = owner2.downgrade_to_cashier(ok_tok).map_err(|_| ())?;
            Ok(cashier.active_epoch_gen() == Some(6))
        }
        SecurityProbe::OwnerFlagsHppDeviationWarning => {
            let bridge = open_owner_bridge(2)?;
            let matcher = CatalogMatcher::build(&fixture_catalog(), &[]).map_err(|_| ())?;
            let req = make_stockin_request("Beras Ramos 5kg", "80.000", "80.000")?;
            match route_owner_document(&bridge, &matcher, &req, &cfg, &cancel) {
                Ok(RouteOutcome::ReadyOffline { verdict, .. }) => Ok(verdict
                    .warnings
                    .iter()
                    .any(|w| w.kind == CriticWarningKind::HppDeviationHigh)),
                _ => Ok(false),
            }
        }
        SecurityProbe::CooperativeCancelFlagAborts => {
            let bridge = open_cashier_bridge(1)?;
            let matcher = CatalogMatcher::build(&fixture_catalog(), &[]).map_err(|_| ())?;
            let bbox = CropBbox::new(0, 0, 1_000, 200).map_err(|_| ())?;
            let req = RouteRequest {
                intent: DocumentIntent::SaleCart,
                raw_lines: vec![RawLineCandidate {
                    item_text: "Beras Ramos 5kg".to_owned(),
                    qty_text: "1".to_owned(),
                    uom_text: Some("SAK".to_owned()),
                    unit_price_text: "75.000".to_owned(),
                    line_discount_text: None,
                    line_total_text: "75.000".to_owned(),
                    bbox,
                    confidence_bps: 9_600,
                }],
                raw_totals: RawTotalsCandidate {
                    subtotal_text: None,
                    bill_discount_text: None,
                    tax_text: None,
                    fee_text: None,
                    rounding_text: None,
                    grand_total_text: "75.000".to_owned(),
                    bbox,
                },
                default_uom_code: "SAK".to_owned(),
            };
            cancel.cancel();
            Ok(
                route_cashier_document(&bridge, &matcher, &req, &cfg, &cancel)
                    == Err(NeuroError::OperationCancelled),
            )
        }
        _ => Ok(false),
    }
}
