//! Deterministic 8-cluster fixture catalog, owner HPP rows, and cashier aliases (ADR-0172).

use atago_neuro_core::{AliasHint, CashierCatalogEntry, OwnerCostEntry};

pub const TENANT_ID: [u8; 16] = [0x11; 16];
pub const OTHER_TENANT_ID: [u8; 16] = [0x22; 16];
pub const ACTOR_ID: [u8; 16] = [0x33; 16];
pub const LOCATION_ID: [u8; 16] = [0x44; 16];
pub const SNAPSHOT_HASH: [u8; 32] = [0xAA; 32];
pub const OTHER_SNAPSHOT_HASH: [u8; 32] = [0xBB; 32];

// Cluster 1: Sembako
pub const ITEM_BERAS: [u8; 16] = [0x01; 16];
pub const ITEM_MINYAK: [u8; 16] = [0x02; 16];
pub const ITEM_GULA: [u8; 16] = [0x03; 16];
// Cluster 2: Bahan Bangunan
pub const ITEM_SEMEN: [u8; 16] = [0x04; 16];
pub const ITEM_CAT: [u8; 16] = [0x05; 16];
pub const ITEM_PAKU: [u8; 16] = [0x06; 16];
// Cluster 3: F&B
pub const ITEM_KOPI: [u8; 16] = [0x07; 16];
pub const ITEM_NASI_GORENG: [u8; 16] = [0x08; 16];
pub const ITEM_TEH_TARIK: [u8; 16] = [0x09; 16];
// Cluster 4: Farmasi / Apotek
pub const ITEM_PARACETAMOL: [u8; 16] = [0x0A; 16];
pub const ITEM_VITAMIN_C: [u8; 16] = [0x0B; 16];
// Cluster 5: Bengkel / Elektronik
pub const ITEM_OLI_MESIN: [u8; 16] = [0x0C; 16];
pub const ITEM_JASA_SERVIS: [u8; 16] = [0x0D; 16];
pub const ITEM_KABEL_DATA: [u8; 16] = [0x0E; 16];
// Cluster 6: Wadah Tukar (LPG / Galon)
pub const ITEM_LPG_3KG: [u8; 16] = [0x0F; 16];
pub const ITEM_GALON_19L: [u8; 16] = [0x10; 16];
pub const ITEM_DEPOSIT_GALON: [u8; 16] = [0x12; 16];
// Cluster 7: PPOB Digital
pub const ITEM_PLN_TOKEN: [u8; 16] = [0x13; 16];
pub const ITEM_PULSA_50K: [u8; 16] = [0x14; 16];
// Cluster 8: Jasa / Laundry
pub const ITEM_LAUNDRY_KG: [u8; 16] = [0x15; 16];
pub const ITEM_SETRIKA_LBR: [u8; 16] = [0x16; 16];

// Negative / Zero Hallucinated SKU probes
pub const ITEM_INACTIVE_SUSU: [u8; 16] = [0xFE; 16];
pub const ITEM_FICTIONAL_GHOST: [u8; 16] = [0xFF; 16];

struct ItemSeed {
    id: [u8; 16],
    uom: &'static str,
    sku: &'static str,
    name: &'static str,
    price: i64,
    stock: i64,
    active: bool,
}

const CATALOG_SEEDS: [ItemSeed; 22] = [
    ItemSeed {
        id: ITEM_BERAS,
        uom: "SAK",
        sku: "BRS-5KG",
        name: "Beras Ramos 5kg",
        price: 75_000,
        stock: 500_000,
        active: true,
    },
    ItemSeed {
        id: ITEM_MINYAK,
        uom: "BTL",
        sku: "MYK-1L",
        name: "Minyak Goreng Bimoli 1L",
        price: 18_500,
        stock: 500_000,
        active: true,
    },
    ItemSeed {
        id: ITEM_GULA,
        uom: "KG",
        sku: "GLP-1KG",
        name: "Gula Pasir Gulaku 1kg",
        price: 17_000,
        stock: 500_000,
        active: true,
    },
    ItemSeed {
        id: ITEM_SEMEN,
        uom: "SAK",
        sku: "SMN-50KG",
        name: "Semen Tiga Roda 50kg",
        price: 68_000,
        stock: 500_000,
        active: true,
    },
    ItemSeed {
        id: ITEM_CAT,
        uom: "KLG",
        sku: "CAT-5KG",
        name: "Cat Tembok Dulux 5kg",
        price: 185_000,
        stock: 200_000,
        active: true,
    },
    ItemSeed {
        id: ITEM_PAKU,
        uom: "KG",
        sku: "PKU-7CM",
        name: "Paku Beton 7cm",
        price: 24_000,
        stock: 400_000,
        active: true,
    },
    ItemSeed {
        id: ITEM_KOPI,
        uom: "CUP",
        sku: "FNB-KOP",
        name: "Kopi Susu Gula Aren",
        price: 22_000,
        stock: 300_000,
        active: true,
    },
    ItemSeed {
        id: ITEM_NASI_GORENG,
        uom: "PRS",
        sku: "FNB-NSG",
        name: "Nasi Goreng Spesial",
        price: 28_000,
        stock: 300_000,
        active: true,
    },
    ItemSeed {
        id: ITEM_TEH_TARIK,
        uom: "GLS",
        sku: "FNB-THT",
        name: "Teh Tarik Hangat",
        price: 15_000,
        stock: 300_000,
        active: true,
    },
    ItemSeed {
        id: ITEM_PARACETAMOL,
        uom: "STR",
        sku: "FRM-PCT",
        name: "Paracetamol 500mg Strip",
        price: 6_500,
        stock: 600_000,
        active: true,
    },
    ItemSeed {
        id: ITEM_VITAMIN_C,
        uom: "BOX",
        sku: "FRM-VTC",
        name: "Vitamin C 1000mg Box",
        price: 45_000,
        stock: 250_000,
        active: true,
    },
    ItemSeed {
        id: ITEM_OLI_MESIN,
        uom: "BTL",
        sku: "BGK-OLI",
        name: "Oli Mesin Matic 800ml",
        price: 52_000,
        stock: 250_000,
        active: true,
    },
    ItemSeed {
        id: ITEM_JASA_SERVIS,
        uom: "JSA",
        sku: "BGK-SRV",
        name: "Jasa Servis Ringan",
        price: 45_000,
        stock: 900_000,
        active: true,
    },
    ItemSeed {
        id: ITEM_KABEL_DATA,
        uom: "PCS",
        sku: "ELK-KBL",
        name: "Kabel Data USBC",
        price: 35_000,
        stock: 300_000,
        active: true,
    },
    ItemSeed {
        id: ITEM_LPG_3KG,
        uom: "TBG",
        sku: "WDH-LPG3",
        name: "Gas LPG 3kg Isi",
        price: 21_000,
        stock: 400_000,
        active: true,
    },
    ItemSeed {
        id: ITEM_GALON_19L,
        uom: "GLN",
        sku: "WDH-GLN",
        name: "Air Galon 19L Isi",
        price: 20_000,
        stock: 400_000,
        active: true,
    },
    ItemSeed {
        id: ITEM_DEPOSIT_GALON,
        uom: "PCS",
        sku: "WDH-DEP",
        name: "Deposit Wadah Galon",
        price: 40_000,
        stock: 400_000,
        active: true,
    },
    ItemSeed {
        id: ITEM_PLN_TOKEN,
        uom: "TRX",
        sku: "PPB-PLN50",
        name: "Token Listrik PLN 50K",
        price: 52_500,
        stock: 900_000,
        active: true,
    },
    ItemSeed {
        id: ITEM_PULSA_50K,
        uom: "TRX",
        sku: "PPB-PLS50",
        name: "Pulsa Reguler 50K",
        price: 51_500,
        stock: 900_000,
        active: true,
    },
    ItemSeed {
        id: ITEM_LAUNDRY_KG,
        uom: "KG",
        sku: "LND-CUCI",
        name: "Laundry Cuci Lipat",
        price: 8_000,
        stock: 900_000,
        active: true,
    },
    ItemSeed {
        id: ITEM_SETRIKA_LBR,
        uom: "LBR",
        sku: "LND-STRK",
        name: "Setrika Uap Satuan",
        price: 3_500,
        stock: 900_000,
        active: true,
    },
    ItemSeed {
        id: ITEM_INACTIVE_SUSU,
        uom: "KLG",
        sku: "SUSU-OLD",
        name: "Susu Kaleng Lama",
        price: 14_000,
        stock: 10_000,
        active: false,
    },
];

/// Builds the 8-cluster cashier-safe fixture catalog (includes 1 inactive SKU for negative tests).
pub fn fixture_catalog() -> Vec<CashierCatalogEntry> {
    CATALOG_SEEDS
        .iter()
        .map(|s| CashierCatalogEntry {
            item_id: s.id,
            base_uom_code: s.uom.to_owned(),
            sku: Some(s.sku.to_owned()),
            item_name: Some(s.name.to_owned()),
            selling_price_minor: Some(s.price),
            stock_qty_scaled: s.stock,
            oversell_flag: false,
            is_active: s.active,
        })
        .collect()
}

/// Builds owner-only HPP cost records for the 8-cluster fixture catalog.
pub fn fixture_owner_costs() -> Vec<OwnerCostEntry> {
    let pairs: [([u8; 16], i64, i64); 10] = [
        (ITEM_BERAS, 62_000, 75_000),
        (ITEM_MINYAK, 15_500, 18_500),
        (ITEM_GULA, 14_000, 17_000),
        (ITEM_SEMEN, 58_000, 68_000),
        (ITEM_CAT, 150_000, 185_000),
        (ITEM_PARACETAMOL, 4_500, 6_500),
        (ITEM_VITAMIN_C, 34_000, 45_000),
        (ITEM_OLI_MESIN, 41_000, 52_000),
        (ITEM_LPG_3KG, 17_500, 21_000),
        (ITEM_GALON_19L, 16_000, 20_000),
    ];
    let mut out = Vec::with_capacity(pairs.len());
    for (id, cost, sell) in pairs {
        if let Ok(entry) =
            OwnerCostEntry::new(id, Some(cost), Some(sell), Some(sell - cost), sell, 100)
        {
            out.push(entry);
        }
    }
    out
}

/// Cashier slang alias hints across all 8 business clusters plus 2 intentional ambiguity pairs.
pub fn fixture_aliases() -> Vec<AliasHint> {
    let raw: [(&str, [u8; 16], u16); 29] = [
        ("brs rms5", ITEM_BERAS, 9_600),
        ("beras 5k", ITEM_BERAS, 9_500),
        ("bimoli 1lt", ITEM_MINYAK, 9_600),
        ("myk bml", ITEM_MINYAK, 9_500),
        ("gulaku 1k", ITEM_GULA, 9_500),
        ("gula psr", ITEM_GULA, 9_500),
        ("smn tr50", ITEM_SEMEN, 9_600),
        ("semen 3roda", ITEM_SEMEN, 9_500),
        ("dulux 5k", ITEM_CAT, 9_600),
        ("paku btn7", ITEM_PAKU, 9_500),
        ("kopsus aren", ITEM_KOPI, 9_600),
        ("kopi garen", ITEM_KOPI, 9_500),
        ("nasgor sp", ITEM_NASI_GORENG, 9_600),
        ("tehtarik hgt", ITEM_TEH_TARIK, 9_500),
        ("pct 500 strp", ITEM_PARACETAMOL, 9_600),
        ("paracet strip", ITEM_PARACETAMOL, 9_500),
        ("vitc 1000 bx", ITEM_VITAMIN_C, 9_600),
        ("oli mtc800", ITEM_OLI_MESIN, 9_600),
        ("servis rgn", ITEM_JASA_SERVIS, 9_600),
        ("kbl typec", ITEM_KABEL_DATA, 9_500),
        ("lpg melon", ITEM_LPG_3KG, 9_600),
        ("galon isi19", ITEM_GALON_19L, 9_600),
        ("dp galon", ITEM_DEPOSIT_GALON, 9_500),
        ("tkn pln50", ITEM_PLN_TOKEN, 9_600),
        ("pls reg50", ITEM_PULSA_50K, 9_600),
        ("cuci lpt kg", ITEM_LAUNDRY_KG, 9_600),
        ("strk uap", ITEM_SETRIKA_LBR, 9_600),
        // Intentional ambiguous alias mapped identically to two distinct items.
        ("paket promo", ITEM_BERAS, 9_000),
        ("paket promo", ITEM_MINYAK, 9_000),
    ];
    raw.iter()
        .map(|&(alias_text, item_id, weight_bps)| AliasHint {
            alias_text: alias_text.to_owned(),
            item_id,
            weight_bps,
        })
        .collect()
}
