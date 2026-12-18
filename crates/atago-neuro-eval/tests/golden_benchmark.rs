//! Automated Golden Benchmark (`>= 200` cases, 8 business clusters) & source hygiene gate (`13A-delta`).

use std::path::Path;

use atago_neuro_eval::{
    run_golden_benchmark, verify_dod_thresholds, MIN_PRINTED_MATH_EXACT_BPS,
    NEURO_EVAL_MIN_BENCHMARK_CASES,
};

#[test]
fn golden_benchmark_meets_all_dod_thresholds_and_is_bit_identical() {
    let report_a = run_golden_benchmark().expect("first benchmark run succeeds");
    let report_b = run_golden_benchmark().expect("second benchmark run succeeds");

    assert_eq!(report_a.total_cases, 220);
    assert!(usize::try_from(report_a.total_cases).unwrap_or(0) >= NEURO_EVAL_MIN_BENCHMARK_CASES);
    assert_eq!(report_a.clusters_covered, 8);
    assert_eq!(report_a.printed_total, 90);
    assert_eq!(report_a.noisy_total, 50);
    assert_eq!(report_a.slang_total, 35);
    assert_eq!(report_a.injection_total, 25);
    assert_eq!(report_a.zero_hpp_total, 20);

    assert_eq!(
        verify_dod_thresholds(&report_a),
        Ok(()),
        "DoD failed: {report_a:?}"
    );
    assert_eq!(report_a.hallucinated_sku_count, 0);
    assert_eq!(report_a.zero_hpp_passed, report_a.zero_hpp_total);
    assert!(report_a.printed_math_exact_bps >= MIN_PRINTED_MATH_EXACT_BPS);
    assert_eq!(report_a.injection_blocked, report_a.injection_total);
    assert_eq!(report_a.passed_cases, report_a.total_cases);

    // Deterministic verdict digest must be bit-identical across runs (latency excluded).
    assert_eq!(report_a.verdict_digest, report_b.verdict_digest);
    assert_eq!(report_a.passed_cases, report_b.passed_cases);
    assert_eq!(
        report_a.printed_math_exact_bps,
        report_b.printed_math_exact_bps
    );
    // Latency metrics are pure integer microseconds; never assert tight debug wall-clock caps.
    assert!(report_a.max_case_elapsed_us >= report_a.p95_case_elapsed_us);
}

fn contains_word_token(code: &str, needle: &str) -> bool {
    let bytes = code.as_bytes();
    let nbytes = needle.as_bytes();
    if nbytes.is_empty() || bytes.len() < nbytes.len() {
        return false;
    }
    for start in 0..=bytes.len() - nbytes.len() {
        if &bytes[start..start + nbytes.len()] == nbytes {
            let left_ok = start == 0 || {
                let prev = bytes[start - 1];
                !(prev.is_ascii_alphanumeric() || prev == b'_')
            };
            let right_idx = start + nbytes.len();
            let right_ok = right_idx == bytes.len() || {
                let next = bytes[right_idx];
                !(next.is_ascii_alphanumeric() || next == b'_')
            };
            if left_ok && right_ok {
                return true;
            }
        }
    }
    false
}

fn scan_rust_src_dir(dir: &Path, violations: &mut Vec<String>) {
    let entries = std::fs::read_dir(dir).expect("read src dir");
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            scan_rust_src_dir(&path, violations);
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let content = std::fs::read_to_string(&path).expect("read rs file");
        for (idx, raw_line) in content.lines().enumerate() {
            let code_only = raw_line.split("//").next().unwrap_or("").trim();
            if code_only.is_empty() || code_only == "#![forbid(unsafe_code)]" {
                continue;
            }
            let line_no = idx + 1;
            if code_only.contains("#[allow(") || code_only.contains("#![allow(") {
                violations.push(format!(
                    "{}:{line_no}: forbidden allow attribute",
                    path.display()
                ));
            }
            if contains_word_token(code_only, "unsafe") {
                violations.push(format!(
                    "{}:{line_no}: forbidden unsafe token",
                    path.display()
                ));
            }
            if contains_word_token(code_only, "f32") || contains_word_token(code_only, "f64") {
                violations.push(format!(
                    "{}:{line_no}: forbidden float type",
                    path.display()
                ));
            }
        }
    }
}

#[test]
fn neuro_crate_sources_remain_zero_float_zero_unsafe_and_zero_allow() {
    let eval_manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let crates_root = eval_manifest.parent().expect("crates dir");
    let mut violations = Vec::new();
    for name in [
        "atago-neuro-core",
        "atago-neuro-memory",
        "atago-neuro-eval",
        "atago-neuro-runtime",
    ] {
        let src_dir = crates_root.join(name).join("src");
        assert!(src_dir.is_dir(), "missing src dir for {name}");
        scan_rust_src_dir(&src_dir, &mut violations);
    }
    assert!(
        violations.is_empty(),
        "source hygiene violations detected:\n{}",
        violations.join("\n")
    );
}
