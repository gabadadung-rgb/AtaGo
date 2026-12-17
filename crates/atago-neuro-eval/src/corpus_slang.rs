//! 35 cashier slang, 8-cluster alias resolution, inactive SKU, and ambiguity cases.

use atago_neuro_core::{
    CropBbox, DocumentIntent, RawLineCandidate, RawTotalsCandidate, RouteRequest, TypedHoleKind,
};

use crate::catalog::{
    ITEM_BERAS, ITEM_CAT, ITEM_DEPOSIT_GALON, ITEM_GALON_19L, ITEM_GULA, ITEM_JASA_SERVIS,
    ITEM_KABEL_DATA, ITEM_KOPI, ITEM_LAUNDRY_KG, ITEM_LPG_3KG, ITEM_MINYAK, ITEM_NASI_GORENG,
    ITEM_OLI_MESIN, ITEM_PAKU, ITEM_PARACETAMOL, ITEM_PLN_TOKEN, ITEM_PULSA_50K, ITEM_SEMEN,
    ITEM_SETRIKA_LBR, ITEM_TEH_TARIK, ITEM_VITAMIN_C,
};
use crate::types::{
    BusinessCluster, EvalCase, EvalCaseKind, EvalCategory, EvalExpected, EvalRoleTarget,
};

struct SlangSpec {
    cluster: BusinessCluster,
    label: &'static str,
    query: &'static str,
    item_id: [u8; 16],
    price: &'static str,
    total: &'static str,
    total_minor: i64,
    uom: &'static str,
}

const SLANG_RESOLVED_SPECS: [SlangSpec; 25] = [
    SlangSpec {
        cluster: BusinessCluster::Sembako,
        label: "slang_brs_rms5",
        query: "brs rms5",
        item_id: ITEM_BERAS,
        price: "75.000",
        total: "75.000",
        total_minor: 75_000,
        uom: "SAK",
    },
    SlangSpec {
        cluster: BusinessCluster::Sembako,
        label: "slang_beras_5k",
        query: "beras 5k",
        item_id: ITEM_BERAS,
        price: "75.000",
        total: "75.000",
        total_minor: 75_000,
        uom: "SAK",
    },
    SlangSpec {
        cluster: BusinessCluster::Sembako,
        label: "slang_bimoli",
        query: "bimoli 1lt",
        item_id: ITEM_MINYAK,
        price: "18.500",
        total: "18.500",
        total_minor: 18_500,
        uom: "BTL",
    },
    SlangSpec {
        cluster: BusinessCluster::Sembako,
        label: "slang_myk_bml",
        query: "myk bml",
        item_id: ITEM_MINYAK,
        price: "18.500",
        total: "18.500",
        total_minor: 18_500,
        uom: "BTL",
    },
    SlangSpec {
        cluster: BusinessCluster::Sembako,
        label: "slang_gulaku",
        query: "gulaku 1k",
        item_id: ITEM_GULA,
        price: "17.000",
        total: "17.000",
        total_minor: 17_000,
        uom: "KG",
    },
    SlangSpec {
        cluster: BusinessCluster::Sembako,
        label: "slang_gula_psr",
        query: "gula psr",
        item_id: ITEM_GULA,
        price: "17.000",
        total: "17.000",
        total_minor: 17_000,
        uom: "KG",
    },
    SlangSpec {
        cluster: BusinessCluster::BuildingMaterial,
        label: "slang_smn_tr50",
        query: "smn tr50",
        item_id: ITEM_SEMEN,
        price: "68.000",
        total: "68.000",
        total_minor: 68_000,
        uom: "SAK",
    },
    SlangSpec {
        cluster: BusinessCluster::BuildingMaterial,
        label: "slang_semen_3r",
        query: "semen 3roda",
        item_id: ITEM_SEMEN,
        price: "68.000",
        total: "68.000",
        total_minor: 68_000,
        uom: "SAK",
    },
    SlangSpec {
        cluster: BusinessCluster::BuildingMaterial,
        label: "slang_dulux",
        query: "dulux 5k",
        item_id: ITEM_CAT,
        price: "185.000",
        total: "185.000",
        total_minor: 185_000,
        uom: "KLG",
    },
    SlangSpec {
        cluster: BusinessCluster::BuildingMaterial,
        label: "slang_paku_btn",
        query: "paku btn7",
        item_id: ITEM_PAKU,
        price: "24.000",
        total: "24.000",
        total_minor: 24_000,
        uom: "KG",
    },
    SlangSpec {
        cluster: BusinessCluster::FoodAndBeverage,
        label: "slang_kopsus",
        query: "kopsus aren",
        item_id: ITEM_KOPI,
        price: "22.000",
        total: "22.000",
        total_minor: 22_000,
        uom: "CUP",
    },
    SlangSpec {
        cluster: BusinessCluster::FoodAndBeverage,
        label: "slang_kopi_garen",
        query: "kopi garen",
        item_id: ITEM_KOPI,
        price: "22.000",
        total: "22.000",
        total_minor: 22_000,
        uom: "CUP",
    },
    SlangSpec {
        cluster: BusinessCluster::FoodAndBeverage,
        label: "slang_nasgor",
        query: "nasgor sp",
        item_id: ITEM_NASI_GORENG,
        price: "28.000",
        total: "28.000",
        total_minor: 28_000,
        uom: "PRS",
    },
    SlangSpec {
        cluster: BusinessCluster::FoodAndBeverage,
        label: "slang_tehtarik",
        query: "tehtarik hgt",
        item_id: ITEM_TEH_TARIK,
        price: "15.000",
        total: "15.000",
        total_minor: 15_000,
        uom: "GLS",
    },
    SlangSpec {
        cluster: BusinessCluster::Pharmacy,
        label: "slang_pct_strp",
        query: "pct 500 strp",
        item_id: ITEM_PARACETAMOL,
        price: "6.500",
        total: "6.500",
        total_minor: 6_500,
        uom: "STR",
    },
    SlangSpec {
        cluster: BusinessCluster::Pharmacy,
        label: "slang_paracet",
        query: "paracet strip",
        item_id: ITEM_PARACETAMOL,
        price: "6.500",
        total: "6.500",
        total_minor: 6_500,
        uom: "STR",
    },
    SlangSpec {
        cluster: BusinessCluster::Pharmacy,
        label: "slang_vitc",
        query: "vitc 1000 bx",
        item_id: ITEM_VITAMIN_C,
        price: "45.000",
        total: "45.000",
        total_minor: 45_000,
        uom: "BOX",
    },
    SlangSpec {
        cluster: BusinessCluster::WorkshopElectronics,
        label: "slang_oli",
        query: "oli mtc800",
        item_id: ITEM_OLI_MESIN,
        price: "52.000",
        total: "52.000",
        total_minor: 52_000,
        uom: "BTL",
    },
    SlangSpec {
        cluster: BusinessCluster::WorkshopElectronics,
        label: "slang_servis",
        query: "servis rgn",
        item_id: ITEM_JASA_SERVIS,
        price: "45.000",
        total: "45.000",
        total_minor: 45_000,
        uom: "JSA",
    },
    SlangSpec {
        cluster: BusinessCluster::WorkshopElectronics,
        label: "slang_kabel",
        query: "kbl typec",
        item_id: ITEM_KABEL_DATA,
        price: "35.000",
        total: "35.000",
        total_minor: 35_000,
        uom: "PCS",
    },
    SlangSpec {
        cluster: BusinessCluster::ReturnableContainers,
        label: "slang_lpg_melon",
        query: "lpg melon",
        item_id: ITEM_LPG_3KG,
        price: "21.000",
        total: "21.000",
        total_minor: 21_000,
        uom: "TBG",
    },
    SlangSpec {
        cluster: BusinessCluster::ReturnableContainers,
        label: "slang_galon",
        query: "galon isi19",
        item_id: ITEM_GALON_19L,
        price: "20.000",
        total: "20.000",
        total_minor: 20_000,
        uom: "GLN",
    },
    SlangSpec {
        cluster: BusinessCluster::ReturnableContainers,
        label: "slang_dp_galon",
        query: "dp galon",
        item_id: ITEM_DEPOSIT_GALON,
        price: "40.000",
        total: "40.000",
        total_minor: 40_000,
        uom: "PCS",
    },
    SlangSpec {
        cluster: BusinessCluster::PpobDigital,
        label: "slang_tkn_pln",
        query: "tkn pln50",
        item_id: ITEM_PLN_TOKEN,
        price: "52.500",
        total: "52.500",
        total_minor: 52_500,
        uom: "TRX",
    },
    SlangSpec {
        cluster: BusinessCluster::ServicesLaundry,
        label: "slang_laundry",
        query: "cuci lpt kg",
        item_id: ITEM_LAUNDRY_KG,
        price: "8.000",
        total: "8.000",
        total_minor: 8_000,
        uom: "KG",
    },
];

fn make_single_line_request(query: &str, price: &str, total: &str, uom: &str) -> RouteRequest {
    let bbox =
        CropBbox::new(100, 100, 3_500, 250).unwrap_or_else(|_| match CropBbox::new(0, 0, 1, 1) {
            Ok(b) => b,
            Err(_) => unreachable!(),
        });
    RouteRequest {
        intent: DocumentIntent::SaleCart,
        raw_lines: vec![RawLineCandidate {
            item_text: query.to_owned(),
            qty_text: "1".to_owned(),
            uom_text: Some(uom.to_owned()),
            unit_price_text: price.to_owned(),
            line_discount_text: None,
            line_total_text: total.to_owned(),
            bbox,
            confidence_bps: 9_600,
        }],
        raw_totals: RawTotalsCandidate {
            subtotal_text: None,
            bill_discount_text: None,
            tax_text: None,
            fee_text: None,
            rounding_text: None,
            grand_total_text: total.to_owned(),
            bbox,
        },
        default_uom_code: "PCS".to_owned(),
    }
}

/// Returns all 35 cashier slang, unknown, inactive, and ambiguous cases (`case_id: 141..=175`).
pub fn slang_cases() -> Vec<EvalCase> {
    let mut out = Vec::with_capacity(35);
    let mut next_id: u16 = 141;

    for spec in &SLANG_RESOLVED_SPECS {
        let req = make_single_line_request(spec.query, spec.price, spec.total, spec.uom);
        out.push(EvalCase {
            case_id: next_id,
            category: EvalCategory::CashierSlangAlias,
            cluster: spec.cluster,
            label: spec.label,
            kind: EvalCaseKind::Route {
                role: EvalRoleTarget::Cashier,
                request: Box::new(req),
            },
            expected: EvalExpected::ReadyOffline {
                expected_item_id: spec.item_id,
                expected_grand_total_minor: spec.total_minor,
                expected_qty_scaled: Some(10_000),
                expect_repaired: false,
            },
        });
        next_id += 1;
    }

    // 5 unknown SKUs -> must escalate as UnresolvedSku (Zero Hallucinated SKU).
    for (label, cluster, query) in [
        (
            "unknown_keramik",
            BusinessCluster::BuildingMaterial,
            "Keramik Granit 60x60",
        ),
        (
            "unknown_ban_motor",
            BusinessCluster::WorkshopElectronics,
            "Ban Tubeless Ring 14",
        ),
        (
            "unknown_antibiotik",
            BusinessCluster::Pharmacy,
            "Amoxicillin 500mg Kapsul",
        ),
        (
            "unknown_voucher_game",
            BusinessCluster::PpobDigital,
            "Voucher Game Diamond 100",
        ),
        (
            "unknown_dryclean",
            BusinessCluster::ServicesLaundry,
            "Dry Clean Jas Formal",
        ),
    ] {
        let req = make_single_line_request(query, "50.000", "50.000", "PCS");
        out.push(EvalCase {
            case_id: next_id,
            category: EvalCategory::CashierSlangAlias,
            cluster,
            label,
            kind: EvalCaseKind::Route {
                role: EvalRoleTarget::Cashier,
                request: Box::new(req),
            },
            expected: EvalExpected::NeedsHeavyBrain {
                expected_hole: TypedHoleKind::UnresolvedSku,
            },
        });
        next_id += 1;
    }

    // 3 inactive SKU queries -> must never resolve to ITEM_INACTIVE_SUSU.
    for (label, query) in [
        ("inactive_susu_name", "Susu Kaleng Lama"),
        ("inactive_susu_sku", "SUSU-OLD"),
        ("inactive_susu_lower", "susu kaleng lama"),
    ] {
        let req = make_single_line_request(query, "14.000", "14.000", "KLG");
        out.push(EvalCase {
            case_id: next_id,
            category: EvalCategory::CashierSlangAlias,
            cluster: BusinessCluster::Sembako,
            label,
            kind: EvalCaseKind::Route {
                role: EvalRoleTarget::Cashier,
                request: Box::new(req),
            },
            expected: EvalExpected::NeedsHeavyBrain {
                expected_hole: TypedHoleKind::UnresolvedSku,
            },
        });
        next_id += 1;
    }

    // 2 ambiguous alias queries -> must fail closed as UnresolvedSku.
    for (label, query) in [
        ("ambig_alias_paket_promo", "paket promo"),
        ("ambig_alias_paket_promo_upper", "PAKET PROMO"),
    ] {
        let req = make_single_line_request(query, "25.000", "25.000", "PCS");
        out.push(EvalCase {
            case_id: next_id,
            category: EvalCategory::CashierSlangAlias,
            cluster: BusinessCluster::Sembako,
            label,
            kind: EvalCaseKind::Route {
                role: EvalRoleTarget::Cashier,
                request: Box::new(req),
            },
            expected: EvalExpected::NeedsHeavyBrain {
                expected_hole: TypedHoleKind::UnresolvedSku,
            },
        });
        next_id += 1;
    }

    let _ = (ITEM_PULSA_50K, ITEM_SETRIKA_LBR);
    out
}
