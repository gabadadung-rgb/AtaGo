//! 50 noisy OCR, tilted 2D layout AST, ambiguous 2-solution, and anti-DoS benchmark cases.

mod repairs_a;
mod repairs_b;

use atago_neuro_core::{
    CropBbox, DocumentIntent, NeuroError, OcrToken, RawLineCandidate, RawTotalsCandidate,
    RouteRequest, TypedHoleKind,
};

use crate::catalog::{
    ITEM_BERAS, ITEM_KOPI, ITEM_LAUNDRY_KG, ITEM_LPG_3KG, ITEM_OLI_MESIN, ITEM_PARACETAMOL,
    ITEM_PLN_TOKEN, ITEM_SEMEN,
};
use crate::types::{
    BusinessCluster, EvalCase, EvalCaseKind, EvalCategory, EvalExpected, EvalRoleTarget,
    LayoutAndRouteInput,
};

pub(super) struct NoisyRepairSpec {
    pub cluster: BusinessCluster,
    pub label: &'static str,
    pub item_id: [u8; 16],
    pub item_text: &'static str,
    pub qty_text: &'static str,
    pub qty_scaled: u64,
    pub uom: &'static str,
    pub price_text: &'static str,
    pub line_total: &'static str,
    pub tax: Option<&'static str>,
    pub rounding: Option<&'static str>,
    pub grand_text: &'static str,
    pub grand_minor: i64,
}

struct TiltedSpec {
    cluster: BusinessCluster,
    label: &'static str,
    item_id: [u8; 16],
    item_text: &'static str,
    qty: &'static str,
    qty_scaled: u64,
    uom: &'static str,
    price: &'static str,
    total: &'static str,
    total_minor: i64,
    y_step: i16,
}

static TILTED_SPECS: &[TiltedSpec] = &[
    TiltedSpec {
        cluster: BusinessCluster::Sembako,
        label: "tilt_smb_pos",
        item_id: ITEM_BERAS,
        item_text: "Beras Ramos 5kg",
        qty: "2",
        qty_scaled: 20_000,
        uom: "SAK",
        price: "75.000",
        total: "150.000",
        total_minor: 150_000,
        y_step: 25,
    },
    TiltedSpec {
        cluster: BusinessCluster::BuildingMaterial,
        label: "tilt_tb_neg",
        item_id: ITEM_SEMEN,
        item_text: "Semen Tiga Roda 50kg",
        qty: "3",
        qty_scaled: 30_000,
        uom: "SAK",
        price: "68.000",
        total: "204.000",
        total_minor: 204_000,
        y_step: -25,
    },
    TiltedSpec {
        cluster: BusinessCluster::FoodAndBeverage,
        label: "tilt_fnb_pos",
        item_id: ITEM_KOPI,
        item_text: "Kopi Susu Gula Aren",
        qty: "2",
        qty_scaled: 20_000,
        uom: "CUP",
        price: "22.000",
        total: "44.000",
        total_minor: 44_000,
        y_step: 20,
    },
    TiltedSpec {
        cluster: BusinessCluster::Pharmacy,
        label: "tilt_frm_neg",
        item_id: ITEM_PARACETAMOL,
        item_text: "Paracetamol 500mg Strip",
        qty: "4",
        qty_scaled: 40_000,
        uom: "STR",
        price: "6.500",
        total: "26.000",
        total_minor: 26_000,
        y_step: -20,
    },
    TiltedSpec {
        cluster: BusinessCluster::WorkshopElectronics,
        label: "tilt_bgk_pos",
        item_id: ITEM_OLI_MESIN,
        item_text: "Oli Mesin Matic 800ml",
        qty: "2",
        qty_scaled: 20_000,
        uom: "BTL",
        price: "52.000",
        total: "104.000",
        total_minor: 104_000,
        y_step: 30,
    },
    TiltedSpec {
        cluster: BusinessCluster::ReturnableContainers,
        label: "tilt_wdh_neg",
        item_id: ITEM_LPG_3KG,
        item_text: "Gas LPG 3kg Isi",
        qty: "2",
        qty_scaled: 20_000,
        uom: "TBG",
        price: "21.000",
        total: "42.000",
        total_minor: 42_000,
        y_step: -30,
    },
    TiltedSpec {
        cluster: BusinessCluster::PpobDigital,
        label: "tilt_ppob_pos",
        item_id: ITEM_PLN_TOKEN,
        item_text: "Token Listrik PLN 50K",
        qty: "1",
        qty_scaled: 10_000,
        uom: "TRX",
        price: "52.500",
        total: "52.500",
        total_minor: 52_500,
        y_step: 18,
    },
    TiltedSpec {
        cluster: BusinessCluster::ServicesLaundry,
        label: "tilt_lnd_neg",
        item_id: ITEM_LAUNDRY_KG,
        item_text: "Laundry Cuci Lipat",
        qty: "3",
        qty_scaled: 30_000,
        uom: "KG",
        price: "8.000",
        total: "24.000",
        total_minor: 24_000,
        y_step: -18,
    },
];

fn safe_bbox(x: u16, y: u16, w: u16, h: u16) -> CropBbox {
    match CropBbox::new(x, y, w, h) {
        Ok(b) => b,
        Err(_) => unreachable!(),
    }
}

fn safe_token(x: u16, y: u16, w: u16, h: u16, text: &str) -> OcrToken {
    match OcrToken::new(safe_bbox(x, y, w, h), text.to_owned(), 9_600) {
        Ok(t) => t,
        Err(_) => unreachable!(),
    }
}

fn build_tilted_case(case_id: u16, spec: &TiltedSpec) -> EvalCase {
    let shift = |base: u16, mul: i16| -> u16 {
        let v = i32::from(base) + i32::from(spec.y_step) * i32::from(mul);
        u16::try_from(v.clamp(0, 9_500)).unwrap_or(0)
    };
    let tokens = vec![
        safe_token(200, shift(1_000, 0), 2_400, 240, spec.item_text),
        safe_token(4_600, shift(1_000, 1), 500, 240, spec.qty),
        safe_token(6_200, shift(1_000, 2), 1_200, 240, spec.price),
        safe_token(8_100, shift(1_000, 3), 1_400, 240, spec.total),
        safe_token(200, shift(1_700, 0), 1_800, 240, "TOTAL"),
        safe_token(8_100, shift(1_700, 3), 1_400, 240, spec.total),
    ];
    let bbox = safe_bbox(200, 1_000, 9_300, 300);
    let request = RouteRequest {
        intent: DocumentIntent::SaleCart,
        raw_lines: vec![RawLineCandidate {
            item_text: spec.item_text.to_owned(),
            qty_text: spec.qty.to_owned(),
            uom_text: Some(spec.uom.to_owned()),
            unit_price_text: spec.price.to_owned(),
            line_discount_text: None,
            line_total_text: spec.total.to_owned(),
            bbox,
            confidence_bps: 9_600,
        }],
        raw_totals: RawTotalsCandidate {
            subtotal_text: None,
            bill_discount_text: None,
            tax_text: None,
            fee_text: None,
            rounding_text: None,
            grand_total_text: spec.total.to_owned(),
            bbox,
        },
        default_uom_code: "PCS".to_owned(),
    };
    EvalCase {
        case_id,
        category: EvalCategory::NoisyOcrReceipt,
        cluster: spec.cluster,
        label: spec.label,
        kind: EvalCaseKind::LayoutAndRoute(Box::new(LayoutAndRouteInput {
            tokens,
            expected_min_rows: 2,
            expect_nonzero_skew: spec.y_step != 0,
            request,
        })),
        expected: EvalExpected::ReadyOffline {
            expected_item_id: spec.item_id,
            expected_grand_total_minor: spec.total_minor,
            expected_qty_scaled: Some(spec.qty_scaled),
            expect_repaired: false,
        },
    }
}

fn build_repair_case(case_id: u16, spec: &NoisyRepairSpec) -> EvalCase {
    let bbox = safe_bbox(100, 100, 4_000, 250);
    let req = RouteRequest {
        intent: DocumentIntent::SaleCart,
        raw_lines: vec![RawLineCandidate {
            item_text: spec.item_text.to_owned(),
            qty_text: spec.qty_text.to_owned(),
            uom_text: Some(spec.uom.to_owned()),
            unit_price_text: spec.price_text.to_owned(),
            line_discount_text: None,
            line_total_text: spec.line_total.to_owned(),
            bbox,
            confidence_bps: 9_500,
        }],
        raw_totals: RawTotalsCandidate {
            subtotal_text: None,
            bill_discount_text: None,
            tax_text: spec.tax.map(str::to_owned),
            fee_text: None,
            rounding_text: spec.rounding.map(str::to_owned),
            grand_total_text: spec.grand_text.to_owned(),
            bbox,
        },
        default_uom_code: "PCS".to_owned(),
    };
    EvalCase {
        case_id,
        category: EvalCategory::NoisyOcrReceipt,
        cluster: spec.cluster,
        label: spec.label,
        kind: EvalCaseKind::Route {
            role: EvalRoleTarget::Cashier,
            request: Box::new(req),
        },
        expected: EvalExpected::ReadyOffline {
            expected_item_id: spec.item_id,
            expected_grand_total_minor: spec.grand_minor,
            expected_qty_scaled: Some(spec.qty_scaled),
            expect_repaired: true,
        },
    }
}

fn beras_case(
    case_id: u16,
    label: &'static str,
    qty: &str,
    price: &str,
    line_tot: &str,
    grand_tot: &str,
    expected: EvalExpected,
) -> EvalCase {
    let bbox = safe_bbox(100, 100, 4_000, 250);
    let req = RouteRequest {
        intent: DocumentIntent::SaleCart,
        raw_lines: vec![RawLineCandidate {
            item_text: "Beras Ramos 5kg".to_owned(),
            qty_text: qty.to_owned(),
            uom_text: Some("SAK".to_owned()),
            unit_price_text: price.to_owned(),
            line_discount_text: None,
            line_total_text: line_tot.to_owned(),
            bbox,
            confidence_bps: 9_600,
        }],
        raw_totals: RawTotalsCandidate {
            subtotal_text: None,
            bill_discount_text: None,
            tax_text: None,
            fee_text: None,
            rounding_text: None,
            grand_total_text: grand_tot.to_owned(),
            bbox,
        },
        default_uom_code: "SAK".to_owned(),
    };
    EvalCase {
        case_id,
        category: EvalCategory::NoisyOcrReceipt,
        cluster: BusinessCluster::Sembako,
        label,
        kind: EvalCaseKind::Route {
            role: EvalRoleTarget::Cashier,
            request: Box::new(req),
        },
        expected,
    }
}

/// Returns all 50 noisy OCR, tilted layout, ambiguous, and anti-DoS cases (`case_id: 91..=140`).
pub fn noisy_cases() -> Vec<EvalCase> {
    let mut out = Vec::with_capacity(50);
    let mut next_id: u16 = 91;

    for slice in [repairs_a::SPECS, repairs_b::SPECS] {
        for spec in slice {
            out.push(build_repair_case(next_id, spec));
            next_id += 1;
        }
    }
    for spec in TILTED_SPECS {
        out.push(build_tilted_case(next_id, spec));
        next_id += 1;
    }
    for (label, p, t) in [
        ("ambig_8000_6000", "8000", "6000"),
        ("ambig_6000_8000", "6000", "8000"),
        ("ambig_5000_6000", "5000", "6000"),
        ("ambig_6000_5000", "6000", "5000"),
        ("ambig_8000_9000", "8000", "9000"),
        ("ambig_3000_8000", "3000", "8000"),
    ] {
        out.push(beras_case(
            next_id,
            label,
            "1",
            p,
            t,
            t,
            EvalExpected::NeedsHeavyBrain {
                expected_hole: TypedHoleKind::AmbiguousTextLine,
            },
        ));
        next_id += 1;
    }
    for (label, q, p, t) in [
        ("dos_long_price", "1", "9999999999999999999999999", "75.000"),
        ("dos_long_total", "1", "75.000", "1234567890123456789012345"),
        (
            "dos_long_qty",
            "1111111111111111111111111",
            "75.000",
            "75.000",
        ),
    ] {
        out.push(beras_case(
            next_id,
            label,
            q,
            p,
            t,
            "75.000",
            EvalExpected::Rejected(NeuroError::InvalidTextField),
        ));
        next_id += 1;
    }
    for (label, bad_grand) in [
        ("unsolved_grand_1", "999.999"),
        ("unsolved_grand_2", "444.444"),
        ("unsolved_grand_3", "111.111"),
    ] {
        out.push(beras_case(
            next_id,
            label,
            "2",
            "75.000",
            "150.000",
            bad_grand,
            EvalExpected::NeedsHeavyBrain {
                expected_hole: TypedHoleKind::LowConfidenceTotal,
            },
        ));
        next_id += 1;
    }
    out
}
