//! 90 deterministic printed/semi-clean receipt cases spanning all 8 business clusters.

mod building;
mod containers_ppob_services;
mod fnb;
mod pharmacy_workshop;
mod sembako;

use atago_neuro_core::{
    CropBbox, DocumentIntent, RawLineCandidate, RawTotalsCandidate, RouteRequest,
};

use crate::types::{
    BusinessCluster, EvalCase, EvalCaseKind, EvalCategory, EvalExpected, EvalRoleTarget,
};

pub(super) struct PrintedSpec {
    pub cluster: BusinessCluster,
    pub label: &'static str,
    pub owner_stock_in: bool,
    pub item_id: [u8; 16],
    pub item_text: &'static str,
    pub qty_text: &'static str,
    pub qty_scaled: u64,
    pub uom: &'static str,
    pub price_text: &'static str,
    pub line_disc: Option<&'static str>,
    pub line_total: &'static str,
    pub bill_disc: Option<&'static str>,
    pub tax: Option<&'static str>,
    pub fee: Option<&'static str>,
    pub rounding: Option<&'static str>,
    pub grand_text: &'static str,
    pub grand_minor: i64,
}

fn default_bbox() -> CropBbox {
    match CropBbox::new(100, 100, 4_000, 250) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    }
}

fn build_printed_case(case_id: u16, spec: &PrintedSpec) -> EvalCase {
    let bbox = default_bbox();
    let intent = if spec.owner_stock_in {
        DocumentIntent::StockIn {
            supplier_label: Some("Distributor Resmi Nusantara".to_owned()),
        }
    } else {
        DocumentIntent::SaleCart
    };
    let role = if spec.owner_stock_in {
        EvalRoleTarget::Owner
    } else {
        EvalRoleTarget::Cashier
    };
    let request = RouteRequest {
        intent,
        raw_lines: vec![RawLineCandidate {
            item_text: spec.item_text.to_owned(),
            qty_text: spec.qty_text.to_owned(),
            uom_text: Some(spec.uom.to_owned()),
            unit_price_text: spec.price_text.to_owned(),
            line_discount_text: spec.line_disc.map(str::to_owned),
            line_total_text: spec.line_total.to_owned(),
            bbox,
            confidence_bps: 9_700,
        }],
        raw_totals: RawTotalsCandidate {
            subtotal_text: None,
            bill_discount_text: spec.bill_disc.map(str::to_owned),
            tax_text: spec.tax.map(str::to_owned),
            fee_text: spec.fee.map(str::to_owned),
            rounding_text: spec.rounding.map(str::to_owned),
            grand_total_text: spec.grand_text.to_owned(),
            bbox,
        },
        default_uom_code: "PCS".to_owned(),
    };
    EvalCase {
        case_id,
        category: EvalCategory::PrintedClean,
        cluster: spec.cluster,
        label: spec.label,
        kind: EvalCaseKind::Route {
            role,
            request: Box::new(request),
        },
        expected: EvalExpected::ReadyOffline {
            expected_item_id: spec.item_id,
            expected_grand_total_minor: spec.grand_minor,
            expected_qty_scaled: Some(spec.qty_scaled),
            expect_repaired: false,
        },
    }
}

/// Returns all 90 printed/semi-clean benchmark cases across 8 clusters (`case_id: 1..=90`).
pub fn printed_cases() -> Vec<EvalCase> {
    let slices: [&[PrintedSpec]; 5] = [
        sembako::SPECS,
        building::SPECS,
        fnb::SPECS,
        pharmacy_workshop::SPECS,
        containers_ppob_services::SPECS,
    ];
    let mut out = Vec::with_capacity(90);
    let mut next_id: u16 = 1;
    for slice in slices {
        for spec in slice {
            out.push(build_printed_case(next_id, spec));
            next_id = next_id.saturating_add(1);
        }
    }
    out
}
