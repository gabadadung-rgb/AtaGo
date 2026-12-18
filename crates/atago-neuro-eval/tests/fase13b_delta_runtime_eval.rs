use atago_neuro_eval::run_runtime_13b_eval;

#[test]
fn fase13b_runtime_eval_passes_all_five_domains_and_is_bit_identical() {
    let first = run_runtime_13b_eval().expect("first 13B eval run");
    let second = run_runtime_13b_eval().expect("second 13B eval run");

    assert_eq!(first.clusters_verified, 8);
    assert_eq!(first.luma_checks_passed, 3);
    assert_eq!(first.pii_checks_passed, 4);
    assert_eq!(first.sandbox_checks_passed, 5);
    assert_eq!(first.storage_checks_passed, 3);
    assert_eq!(
        first.eval_digest, second.eval_digest,
        "13B runtime evaluation digest must be bit-identical across runs"
    );
}
