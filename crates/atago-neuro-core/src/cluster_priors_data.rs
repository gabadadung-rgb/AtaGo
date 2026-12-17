//! Static read-only lexical and column tables for the 8 AtaGO business clusters (ADR-0173).

use crate::cluster_priors::{
    BusinessCluster, ClusterPriorPack, ColumnRoleHint, StaticColumnHint, StaticLexicalMapping,
};

const fn map(token: &'static str, canonical: &'static str) -> StaticLexicalMapping {
    StaticLexicalMapping { token, canonical }
}

const fn col(header_token: &'static str, role: ColumnRoleHint) -> StaticColumnHint {
    StaticColumnHint { header_token, role }
}

const COMMON_COLS: &[StaticColumnHint] = &[
    col("barang", ColumnRoleHint::ItemName),
    col("item", ColumnRoleHint::ItemName),
    col("nama", ColumnRoleHint::ItemName),
    col("qty", ColumnRoleHint::Quantity),
    col("jml", ColumnRoleHint::Quantity),
    col("sat", ColumnRoleHint::Unit),
    col("satuan", ColumnRoleHint::Unit),
    col("harga", ColumnRoleHint::UnitPrice),
    col("hrg", ColumnRoleHint::UnitPrice),
    col("disc", ColumnRoleHint::Discount),
    col("diskon", ColumnRoleHint::Discount),
    col("ppn", ColumnRoleHint::Tax),
    col("pajak", ColumnRoleHint::Tax),
    col("subtotal", ColumnRoleHint::LineTotal),
    col("jumlah", ColumnRoleHint::LineTotal),
    col("total", ColumnRoleHint::GrandTotal),
];

pub(crate) const SEMBAKO_PACK: ClusterPriorPack = ClusterPriorPack {
    cluster: BusinessCluster::Sembako,
    code: "sembako",
    uom_aliases: &[
        map("bks", "bungkus"),
        map("rtg", "renceng"),
        map("rcg", "renceng"),
        map("dus", "karton"),
        map("krt", "karton"),
        map("krg", "karung"),
        map("sak", "karung"),
        map("lsn", "lusin"),
        map("pck", "pak"),
        map("kg", "kg"),
        map("ltr", "liter"),
    ],
    slang_hints: &[
        map("migor", "minyak goreng"),
        map("indomi", "indomie"),
        map("gula", "gula pasir"),
        map("brs", "beras"),
        map("tlr", "telur ayam"),
        map("skm", "susu kental manis"),
        map("kcp", "kecap manis"),
        map("sbn", "sabun"),
    ],
    column_hints: COMMON_COLS,
};

pub(crate) const BUILDING_PACK: ClusterPriorPack = ClusterPriorPack {
    cluster: BusinessCluster::BuildingMaterials,
    code: "building_materials",
    uom_aliases: &[
        map("zak", "sak"),
        map("btg", "batang"),
        map("lbr", "lembar"),
        map("kpg", "keping"),
        map("kubik", "m3"),
        map("m3", "m3"),
        map("mtr", "meter"),
        map("rit", "rit"),
        map("truk", "rit"),
        map("klg", "kaleng"),
        map("dus", "dus"),
    ],
    slang_hints: &[
        map("smn", "semen"),
        map("psir", "pasir"),
        map("btko", "batako"),
        map("trplk", "triplek"),
        map("prln", "pipa paralon"),
        map("krmk", "keramik"),
        map("baja", "besi beton"),
    ],
    column_hints: &[
        col("material", ColumnRoleHint::ItemName),
        col("uraian", ColumnRoleHint::ItemName),
        col("vol", ColumnRoleHint::Quantity),
        col("qty", ColumnRoleHint::Quantity),
        col("sat", ColumnRoleHint::Unit),
        col("harga", ColumnRoleHint::UnitPrice),
        col("jumlah", ColumnRoleHint::LineTotal),
        col("ppn", ColumnRoleHint::Tax),
        col("total", ColumnRoleHint::GrandTotal),
    ],
};

pub(crate) const FNB_PACK: ClusterPriorPack = ClusterPriorPack {
    cluster: BusinessCluster::FoodAndBeverage,
    code: "food_and_beverage",
    uom_aliases: &[
        map("prs", "porsi"),
        map("gls", "gelas"),
        map("cup", "cup"),
        map("bks", "bungkus"),
        map("ktk", "kotak"),
        map("btl", "botol"),
        map("pkt", "paket"),
    ],
    slang_hints: &[
        map("nasgor", "nasi goreng"),
        map("miegor", "mie goreng"),
        map("aygor", "ayam goreng"),
        map("esteh", "es teh"),
        map("kopsu", "kopi susu"),
        map("tmbh", "tambah"),
    ],
    column_hints: &[
        col("menu", ColumnRoleHint::ItemName),
        col("pesanan", ColumnRoleHint::ItemName),
        col("qty", ColumnRoleHint::Quantity),
        col("porsi", ColumnRoleHint::Unit),
        col("harga", ColumnRoleHint::UnitPrice),
        col("diskon", ColumnRoleHint::Discount),
        col("pb1", ColumnRoleHint::Tax),
        col("subtotal", ColumnRoleHint::LineTotal),
        col("total", ColumnRoleHint::GrandTotal),
    ],
};

pub(crate) const PHARMACY_PACK: ClusterPriorPack = ClusterPriorPack {
    cluster: BusinessCluster::Pharmacy,
    code: "pharmacy",
    uom_aliases: &[
        map("strp", "strip"),
        map("stp", "strip"),
        map("tbl", "tablet"),
        map("tab", "tablet"),
        map("kps", "kapsul"),
        map("btl", "botol"),
        map("fls", "flakon"),
        map("box", "boks"),
        map("sct", "saset"),
        map("tube", "tube"),
    ],
    slang_hints: &[
        map("pct", "paracetamol"),
        map("amox", "amoxicillin"),
        map("obh", "obat batuk hitam"),
        map("vitc", "vitamin c"),
        map("antgn", "antangin"),
        map("alkhl", "alkohol"),
    ],
    column_hints: &[
        col("obat", ColumnRoleHint::ItemName),
        col("produk", ColumnRoleHint::ItemName),
        col("qty", ColumnRoleHint::Quantity),
        col("satuan", ColumnRoleHint::Unit),
        col("hna", ColumnRoleHint::UnitPrice),
        col("diskon", ColumnRoleHint::Discount),
        col("ppn", ColumnRoleHint::Tax),
        col("jumlah", ColumnRoleHint::LineTotal),
        col("total", ColumnRoleHint::GrandTotal),
    ],
};

pub(crate) const WORKSHOP_PACK: ClusterPriorPack = ClusterPriorPack {
    cluster: BusinessCluster::WorkshopElectronics,
    code: "workshop_electronics",
    uom_aliases: &[
        map("pcs", "pcs"),
        map("bh", "buah"),
        map("set", "set"),
        map("psg", "pasang"),
        map("mtr", "meter"),
        map("btl", "botol"),
        map("roll", "rol"),
        map("unit", "unit"),
    ],
    slang_hints: &[
        map("oli", "oli mesin"),
        map("busi", "busi motor"),
        map("kbl", "kabel"),
        map("chg", "charger"),
        map("btr", "baterai"),
        map("kmpas", "kampas rem"),
        map("srvs", "jasa servis"),
    ],
    column_hints: &[
        col("part", ColumnRoleHint::ItemName),
        col("jasa", ColumnRoleHint::ItemName),
        col("qty", ColumnRoleHint::Quantity),
        col("sat", ColumnRoleHint::Unit),
        col("harga", ColumnRoleHint::UnitPrice),
        col("disc", ColumnRoleHint::Discount),
        col("subtotal", ColumnRoleHint::LineTotal),
        col("total", ColumnRoleHint::GrandTotal),
    ],
};

pub(crate) const RETURNABLE_PACK: ClusterPriorPack = ClusterPriorPack {
    cluster: BusinessCluster::ReturnableContainer,
    code: "returnable_container",
    uom_aliases: &[
        map("gln", "galon"),
        map("tbg", "tabung"),
        map("krt", "krat"),
        map("btl", "botol"),
        map("pcs", "pcs"),
    ],
    slang_hints: &[
        map("lpg3", "gas lpg 3kg"),
        map("lpg12", "gas lpg 12kg"),
        map("bg5", "bright gas 5kg"),
        map("rfl", "isi ulang"),
        map("tkr", "tukar wadah"),
        map("dpst", "deposit wadah"),
        map("aqua", "aqua galon"),
    ],
    column_hints: &[
        col("wadah", ColumnRoleHint::ItemName),
        col("item", ColumnRoleHint::ItemName),
        col("qty", ColumnRoleHint::Quantity),
        col("sat", ColumnRoleHint::Unit),
        col("harga", ColumnRoleHint::UnitPrice),
        col("subtotal", ColumnRoleHint::LineTotal),
        col("total", ColumnRoleHint::GrandTotal),
    ],
};

pub(crate) const PPOB_PACK: ClusterPriorPack = ClusterPriorPack {
    cluster: BusinessCluster::Ppob,
    code: "ppob",
    uom_aliases: &[
        map("trx", "transaksi"),
        map("lbr", "lembar"),
        map("bln", "bulan"),
        map("pcs", "pcs"),
    ],
    slang_hints: &[
        map("tkn", "token pln"),
        map("pls", "pulsa"),
        map("pkd", "paket data"),
        map("pdam", "tagihan pdam"),
        map("bpjs", "tagihan bpjs"),
        map("ewlt", "topup ewallet"),
    ],
    column_hints: &[
        col("produk", ColumnRoleHint::ItemName),
        col("tagihan", ColumnRoleHint::ItemName),
        col("qty", ColumnRoleHint::Quantity),
        col("admin", ColumnRoleHint::UnitPrice),
        col("nominal", ColumnRoleHint::LineTotal),
        col("total", ColumnRoleHint::GrandTotal),
    ],
};

pub(crate) const LAUNDRY_PACK: ClusterPriorPack = ClusterPriorPack {
    cluster: BusinessCluster::LaundryServices,
    code: "laundry_services",
    uom_aliases: &[
        map("kg", "kg"),
        map("ptg", "potong"),
        map("psg", "pasang"),
        map("lbr", "lembar"),
        map("pkt", "paket"),
        map("pcs", "pcs"),
    ],
    slang_hints: &[
        map("ck", "cuci kering"),
        map("cks", "cuci kering setrika"),
        map("strk", "setrika saja"),
        map("exprs", "cuci kilat"),
        map("bdcvr", "bed cover"),
        map("ftkp", "fotokopi"),
    ],
    column_hints: &[
        col("layanan", ColumnRoleHint::ItemName),
        col("jasa", ColumnRoleHint::ItemName),
        col("berat", ColumnRoleHint::Quantity),
        col("qty", ColumnRoleHint::Quantity),
        col("sat", ColumnRoleHint::Unit),
        col("tarif", ColumnRoleHint::UnitPrice),
        col("subtotal", ColumnRoleHint::LineTotal),
        col("total", ColumnRoleHint::GrandTotal),
    ],
};
