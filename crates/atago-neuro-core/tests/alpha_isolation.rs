//! Isolation, Zero-HPP, anti-TOCTOU, and input-bound tests for `13A-alpha` (ADR-0172).

use atago_neuro_core::{
    BootstrapItemDraft, CancelFlag, CashierCatalogEntry, CashierContextView, CashierScope,
    CropBbox, DraftLine, DraftTicket, DraftTotals, FieldProof, HeavyBrainPort, HeavyBrainRequest,
    LinePricing, MatchedSku, NeuroError, NeuroRoleKind, NullHeavyBrain, OwnerContextView,
    OwnerCostEntry, OwnerScope, RoleScopedNeuroBridge, SessionEpochToken, SourceTier, TypedHole,
    TypedHoleKind,
};
use zeroize::Zeroize;

const TENANT: [u8; 16] = [0x11; 16];
const OTHER_TENANT: [u8; 16] = [0x22; 16];
const ACTOR: [u8; 16] = [0x33; 16];
const LOC: [u8; 16] = [0x44; 16];
const ITEM: [u8; 16] = [0x55; 16];
const SNAPSHOT: [u8; 32] = [0xAA; 32];
const OTHER_SNAPSHOT: [u8; 32] = [0xBB; 32];

fn sample_token(role: NeuroRoleKind, gen: u64) -> Result<SessionEpochToken, NeuroError> {
    SessionEpochToken::new(TENANT, ACTOR, LOC, role, gen, SNAPSHOT)
}

fn sample_catalog() -> Vec<CashierCatalogEntry> {
    vec![CashierCatalogEntry {
        item_id: ITEM,
        base_uom_code: "PCS".to_owned(),
        sku: Some("BRS-5KG".to_owned()),
        item_name: Some("Beras 5kg".to_owned()),
        selling_price_minor: Some(75_000),
        stock_qty_scaled: 20_000,
        oversell_flag: false,
        is_active: true,
    }]
}

fn sample_proof(gen: u64, snap: [u8; 32]) -> Result<FieldProof, NeuroError> {
    let bbox = CropBbox::new(100, 200, 3_000, 400)?;
    FieldProof::new(bbox, SourceTier::Tier0Exact, 9_500, gen, snap)
}

fn sample_sale_ticket(gen: u64, line_gen: u64, snap: [u8; 32]) -> Result<DraftTicket, NeuroError> {
    let line = DraftLine::new(
        MatchedSku::catalog_item(ITEM)?,
        10_000,
        "PCS".to_owned(),
        LinePricing {
            unit_price_minor: 75_000,
            line_discount_minor: 0,
            line_total_minor: 75_000,
        },
        false,
        sample_proof(line_gen, snap)?,
    )?;
    let totals = DraftTotals::new(75_000, 0, 8_250, 0, 0, 83_250)?;
    Ok(DraftTicket::SaleCart {
        lines: vec![line],
        totals,
        ticket_proof: sample_proof(gen, SNAPSHOT)?,
    })
}

#[test]
fn epoch_token_rejects_zero_generation_and_zero_ids() {
    assert_eq!(
        SessionEpochToken::new(TENANT, ACTOR, LOC, NeuroRoleKind::Cashier, 0, SNAPSHOT),
        Err(NeuroError::InvalidEpochSession)
    );
    assert_eq!(
        SessionEpochToken::new([0; 16], ACTOR, LOC, NeuroRoleKind::Cashier, 1, SNAPSHOT),
        Err(NeuroError::ZeroItemId)
    );
    assert_eq!(
        SessionEpochToken::new(TENANT, [0; 16], LOC, NeuroRoleKind::Cashier, 1, SNAPSHOT),
        Err(NeuroError::ZeroItemId)
    );
    assert_eq!(
        SessionEpochToken::new(TENANT, ACTOR, [0; 16], NeuroRoleKind::Cashier, 1, SNAPSHOT),
        Err(NeuroError::ZeroItemId)
    );
}

#[test]
fn cashier_lock_and_monotonic_reopen_block_stale_tickets() -> Result<(), NeuroError> {
    let ctx1 = CashierContextView::new(
        sample_token(NeuroRoleKind::Cashier, 1)?,
        sample_catalog(),
        100,
    )?;
    let mut bridge = RoleScopedNeuroBridge::<CashierScope>::open(ctx1, 0)?;

    let ok_ticket = sample_sale_ticket(1, 1, SNAPSHOT)?;
    bridge.accept_draft(&ok_ticket)?;
    assert_eq!(
        bridge.accept_draft(&sample_sale_ticket(1, 1, OTHER_SNAPSHOT)?),
        Err(NeuroError::StaleEpochSession)
    );

    bridge.invalidate_on_lock();
    assert_eq!(bridge.active_epoch_gen(), None);
    assert_eq!(bridge.validate_epoch(1), Err(NeuroError::SessionLocked));
    assert_eq!(
        bridge.accept_draft(&ok_ticket),
        Err(NeuroError::SessionLocked)
    );

    let stale_ctx = CashierContextView::new(
        sample_token(NeuroRoleKind::Cashier, 1)?,
        sample_catalog(),
        100,
    )?;
    assert_eq!(
        bridge.rotate_context(stale_ctx),
        Err(NeuroError::StaleEpochSession)
    );

    let next_ctx = CashierContextView::new(
        sample_token(NeuroRoleKind::Cashier, 2)?,
        sample_catalog(),
        100,
    )?;
    bridge.rotate_context(next_ctx)?;
    assert_eq!(
        bridge.accept_draft(&ok_ticket),
        Err(NeuroError::StaleEpochSession)
    );
    bridge.accept_draft(&sample_sale_ticket(2, 2, SNAPSHOT)?)
}

#[test]
fn owner_cost_entry_redacts_debug_and_zeroizes() -> Result<(), NeuroError> {
    let mut entry = OwnerCostEntry::new(
        ITEM,
        Some(77_123_456),
        Some(89_469_134),
        Some(12_345_678),
        89_469_134,
        1_700_000_000,
    )?;
    let debug_text = format!("{entry:?}");
    assert!(!debug_text.contains("77123456"));
    assert!(!debug_text.contains("12345678"));
    assert!(!debug_text.contains("89469134"));

    entry.zeroize();
    assert_eq!(entry.item_id(), &[0u8; 16]);
    assert_eq!(entry.cost_price_minor(), None);
    assert_eq!(entry.selling_price_minor(), None);
    assert_eq!(entry.margin_minor(), None);
    assert_eq!(entry.payout_minor(), 0);
    assert_eq!(entry.cost_hlc_us(), 0);
    Ok(())
}

#[test]
fn owner_downgrade_requires_new_epoch_and_same_tenant() -> Result<(), NeuroError> {
    let owner_ctx = OwnerContextView::new(
        CashierContextView::new(
            sample_token(NeuroRoleKind::Owner, 5)?,
            sample_catalog(),
            100,
        )?,
        vec![OwnerCostEntry::new(
            ITEM,
            Some(60_000),
            Some(75_000),
            Some(15_000),
            75_000,
            10,
        )?],
    )?;
    let owner_bridge = RoleScopedNeuroBridge::<OwnerScope>::open(owner_ctx, 4)?;
    assert!(owner_bridge.owner_cost_for(&ITEM)?.is_some());

    let wrong_tenant_token = SessionEpochToken::new(
        OTHER_TENANT,
        ACTOR,
        LOC,
        NeuroRoleKind::Cashier,
        6,
        SNAPSHOT,
    )?;
    assert!(owner_bridge
        .downgrade_to_cashier(wrong_tenant_token)
        .is_err());

    let owner_ctx2 = OwnerContextView::new(
        CashierContextView::new(
            sample_token(NeuroRoleKind::Owner, 5)?,
            sample_catalog(),
            100,
        )?,
        vec![OwnerCostEntry::new(
            ITEM,
            Some(60_000),
            Some(75_000),
            Some(15_000),
            75_000,
            10,
        )?],
    )?;
    let owner_bridge2 = RoleScopedNeuroBridge::<OwnerScope>::open(owner_ctx2, 4)?;
    let cashier_bridge =
        owner_bridge2.downgrade_to_cashier(sample_token(NeuroRoleKind::Cashier, 6)?)?;
    assert_eq!(cashier_bridge.active_epoch_gen(), Some(6));
    assert!(cashier_bridge.cashier_context()?.find_item(&ITEM).is_some());
    Ok(())
}

#[test]
fn cashier_rejects_owner_only_bootstrap_and_stock_in_tickets() -> Result<(), NeuroError> {
    let proof = sample_proof(3, SNAPSHOT)?;
    let bootstrap_item = BootstrapItemDraft::new(
        "Minyak Goreng 1L".to_owned(),
        "BTL".to_owned(),
        18_000,
        240_000,
        Some(15_500),
        proof,
    )?;
    let debug_item = format!("{bootstrap_item:?}");
    assert!(!debug_item.contains("15500"));

    let ticket = DraftTicket::BootstrapAndStockIn {
        supplier_label: Some("Agen Sembako Maju".to_owned()),
        items: vec![bootstrap_item],
        totals: DraftTotals::new(372_000, 0, 40_920, 0, 0, 412_920)?,
        ticket_proof: proof,
    };

    let cashier_bridge = RoleScopedNeuroBridge::<CashierScope>::open(
        CashierContextView::new(
            sample_token(NeuroRoleKind::Cashier, 3)?,
            sample_catalog(),
            100,
        )?,
        2,
    )?;
    assert_eq!(
        cashier_bridge.accept_draft(&ticket),
        Err(NeuroError::OwnerRoleRequired)
    );

    let owner_bridge = RoleScopedNeuroBridge::<OwnerScope>::open(
        OwnerContextView::new(
            CashierContextView::new(
                sample_token(NeuroRoleKind::Owner, 3)?,
                sample_catalog(),
                100,
            )?,
            vec![],
        )?,
        2,
    )?;
    owner_bridge.accept_draft(&ticket)
}

#[test]
fn validation_bounds_and_null_heavy_brain_fail_closed() -> Result<(), NeuroError> {
    assert_eq!(
        CropBbox::new(9_000, 0, 1_001, 100),
        Err(NeuroError::InvalidCoordinate)
    );
    let bbox = CropBbox::new(0, 0, 500, 200)?;
    assert_eq!(
        FieldProof::new(bbox, SourceTier::Tier0Exact, 10_001, 1, SNAPSHOT),
        Err(NeuroError::InvalidConfidence)
    );
    assert_eq!(
        MatchedSku::unmapped("Gula\u{0085}Pasir".to_owned()),
        Err(NeuroError::InvalidTextField)
    );
    assert_eq!(
        DraftTotals::new(100, 0, 0, 0, i64::MIN, 100),
        Err(NeuroError::InvalidAmount)
    );

    let hole = TypedHole::new(
        1,
        TypedHoleKind::AmbiguousTextLine,
        bbox,
        "brs 5kg ??".to_owned(),
        sample_proof(1, SNAPSHOT)?,
    )?;
    let req = HeavyBrainRequest::new(1, SNAPSHOT, NeuroRoleKind::Cashier, vec![hole], 500)?;
    let cancel = CancelFlag::new();
    assert_eq!(
        NullHeavyBrain.resolve_holes(&req, &cancel),
        Err(NeuroError::HeavyBrainUnavailable)
    );
    cancel.cancel();
    assert_eq!(
        NullHeavyBrain.resolve_holes(&req, &cancel),
        Err(NeuroError::OperationCancelled)
    );
    Ok(())
}
