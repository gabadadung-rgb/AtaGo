use std::collections::BTreeSet;

use atago_neuro_core::{
    cluster_prior_pack, BusinessCluster, ColumnRoleHint, ALL_BUSINESS_CLUSTERS,
    MAX_NORMALIZED_PHRASE_BYTES,
};

#[test]
fn all_eight_clusters_have_unique_codes_and_non_empty_priors() {
    assert_eq!(ALL_BUSINESS_CLUSTERS.len(), 8);
    let mut codes = BTreeSet::new();
    for cluster in ALL_BUSINESS_CLUSTERS {
        let pack = cluster_prior_pack(cluster);
        assert_eq!(pack.cluster, cluster);
        assert!(codes.insert(pack.code), "duplicate cluster code");
        assert!(!pack.uom_aliases.is_empty());
        assert!(!pack.slang_hints.is_empty());
        assert!(!pack.column_hints.is_empty());
    }
}

#[test]
fn lookup_and_bounded_phrase_normalization_work_across_clusters() {
    let sembako = cluster_prior_pack(BusinessCluster::Sembako);
    assert_eq!(sembako.lookup_uom("BKS"), Some("bungkus"));
    assert_eq!(sembako.lookup_slang("migor"), Some("minyak goreng"));
    assert_eq!(sembako.lookup_column_hint("PPN"), Some(ColumnRoleHint::Tax));
    assert_eq!(
        sembako.normalize_phrase_tokens("2 bks indomi + 1 dus migor"),
        "2 bungkus indomie + 1 karton minyak goreng"
    );

    let tb = cluster_prior_pack(BusinessCluster::BuildingMaterials);
    assert_eq!(tb.lookup_uom("zak"), Some("sak"));
    assert_eq!(tb.lookup_slang("smn"), Some("semen"));

    let huge = "migor ".repeat(200);
    let normalized = sembako.normalize_phrase_tokens(&huge);
    assert!(normalized.len() <= MAX_NORMALIZED_PHRASE_BYTES);
}
