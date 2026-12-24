use atago_neuro_core::{CashierCatalogEntry, CatalogMatcher};

fn catalog_entry(id_byte: u8, name: &str, sku: &str, is_active: bool) -> CashierCatalogEntry {
    CashierCatalogEntry {
        item_id: [id_byte; 16],
        base_uom_code: "PCS".to_owned(),
        sku: Some(sku.to_owned()),
        item_name: Some(name.to_owned()),
        selling_price_minor: Some(10_000),
        stock_qty_scaled: 100_000,
        oversell_flag: false,
        is_active,
    }
}

#[test]
fn search_ranked_matches_forward_voice_spacing_phonetics_and_prefix() {
    let entries = [
        catalog_entry(0x01, "Sanaflu", "OBT-001", true),
        catalog_entry(0x02, "Tolak Angin", "OBT-002", true),
        catalog_entry(0x03, "Minyak Goreng", "SMB-001", true),
        catalog_entry(0x04, "Sanaflu", "OBT-OLD", false),
    ];
    let matcher = CatalogMatcher::build(&entries, &[]).expect("build forward matcher");

    let sana_flu = matcher.search_ranked("sana flu", 5);
    assert_eq!(sana_flu.first().map(|c| c.item_id), Some([0x01; 16]));
    assert!(sana_flu.iter().all(|c| c.item_id != [0x04; 16]));

    let sana_plu = matcher.search_ranked("sana plu", 5);
    assert_eq!(sana_plu.first().map(|c| c.item_id), Some([0x01; 16]));

    let tolak = matcher.search_ranked("tolakangin", 5);
    assert_eq!(tolak.first().map(|c| c.item_id), Some([0x02; 16]));

    let min_gor = matcher.search_ranked("min gor", 5);
    assert_eq!(min_gor.first().map(|c| c.item_id), Some([0x03; 16]));
}

#[test]
fn search_ranked_matches_reverse_spacing_direction() {
    let entries = [
        catalog_entry(0x11, "Sana Flu", "OBT-011", true),
        catalog_entry(0x12, "TolakAngin", "OBT-012", true),
        catalog_entry(0x13, "Minyak Goreng 1L", "SMB-013", true),
    ];
    let matcher = CatalogMatcher::build(&entries, &[]).expect("build reverse matcher");

    let sanaflu = matcher.search_ranked("sanaflu", 5);
    assert_eq!(sanaflu.first().map(|c| c.item_id), Some([0x11; 16]));

    let tolak_angin = matcher.search_ranked("tolak angin", 5);
    assert_eq!(tolak_angin.first().map(|c| c.item_id), Some([0x12; 16]));
}
