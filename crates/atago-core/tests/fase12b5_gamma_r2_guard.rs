//! `R2` Zero-HPP, Owner-isolation, and Rust safety guard for Fase 12B-5γ (`12B-5δ`,
//! `ADR-0174`, `ADR-0175`, `ADR-0171`).
//!
//! Verifies all 8 modules introduced in `12B-5γ` (`fulfillment`, `picking_slip`, `sandbox`,
//! `phone_rescue`, `worker_gamma5`, and `atago-ffi`/`atago-agent` Zero-HPP mirrors) without
//! altering the locked 38-token anti-drift set in `H3` / `12B-5α` / `12B-5β`.
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::Path;

const MAX_GAMMA_FILE_LINES: usize = 500;

const GAMMA_BOUNDARY_FILES: [&str; 4] = [
    "atago-ffi/src/fulfillment_sandbox_types.rs",
    "atago-ffi/src/fulfillment_sandbox_convert.rs",
    "atago-agent/src/fulfillment_sandbox_codec.rs",
    "atago-agent/src/fulfillment_sandbox_ipc.rs",
];

const GAMMA_ENGINE_FILES: [&str; 4] = [
    "atago-client-engine/src/picking_slip.rs",
    "atago-client-engine/src/sandbox.rs",
    "atago-client-engine/src/engine_core/phone_rescue.rs",
    "atago-client-engine/src/worker_gamma5.rs",
];

const FORBIDDEN_HPP_OWNER_TOKENS: [&str; 16] = [
    "mac_cost",
    "last_supplier_cost",
    "min_margin_bps",
    "cost_per_base_unit",
    "cost_price_minor",
    "unit_cost_minor",
    "margin_minor",
    "biller_cost_minor",
    "owner_vault",
    "OwnerVault",
    "OwnerGuardedDb",
    "DEK_owner",
    "owner_margin_policies",
    "owner_supplier_receipts",
    "owner_audit_queue",
    "OwnerReviewInbox",
];

const FORBIDDEN_CODE_HYGIENE_TOKENS: [&str; 5] =
    ["f32", "f64", "unsafe", "#[allow(", "verify_batch"];

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn scan_all_lines(label: &str, content: &str, tokens: &[&str]) -> Vec<String> {
    let mut hits = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        for token in tokens {
            if line.contains(token) {
                hits.push(format!(
                    "{label}:{} contains forbidden token `{token}`",
                    idx.saturating_add(1)
                ));
            }
        }
    }
    hits
}

fn scan_code_lines(label: &str, content: &str, tokens: &[&str]) -> Vec<String> {
    let mut hits = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        // Allow the explicit boolean invariant field `owner_vault_untouched` in `phone_rescue.rs`.
        let sanitized = line.replace("owner_vault_untouched", "");
        for token in tokens {
            if sanitized.contains(token) {
                hits.push(format!(
                    "{label}:{} contains forbidden code token `{token}`",
                    idx.saturating_add(1)
                ));
            }
        }
    }
    hits
}

#[test]
fn gamma_r2_boundary_mirrors_contain_zero_hpp_or_owner_tokens() -> TestResult {
    let crates_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("missing crates root directory")?;
    let mut violations = Vec::new();

    for rel in GAMMA_BOUNDARY_FILES {
        let path = crates_root.join(rel);
        let content = fs::read_to_string(&path)?;
        let line_count = content.lines().count();
        assert!(
            line_count < MAX_GAMMA_FILE_LINES,
            "{rel} has {line_count} lines (limit < {MAX_GAMMA_FILE_LINES})"
        );
        violations.extend(scan_all_lines(rel, &content, &FORBIDDEN_HPP_OWNER_TOKENS));
        violations.extend(scan_code_lines(
            rel,
            &content,
            &FORBIDDEN_CODE_HYGIENE_TOKENS,
        ));
    }

    assert!(
        violations.is_empty(),
        "12B-5 gamma R2 boundary violations:\n{}",
        violations.join("\n")
    );
    Ok(())
}

#[test]
fn gamma_r2_engine_modules_enforce_zero_hpp_code_and_hygiene() -> TestResult {
    let crates_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("missing crates root directory")?;
    let mut violations = Vec::new();

    for rel in GAMMA_ENGINE_FILES {
        let path = crates_root.join(rel);
        let content = fs::read_to_string(&path)?;
        let line_count = content.lines().count();
        assert!(
            line_count < MAX_GAMMA_FILE_LINES,
            "{rel} has {line_count} lines (limit < {MAX_GAMMA_FILE_LINES})"
        );
        violations.extend(scan_code_lines(rel, &content, &FORBIDDEN_HPP_OWNER_TOKENS));
        violations.extend(scan_code_lines(
            rel,
            &content,
            &FORBIDDEN_CODE_HYGIENE_TOKENS,
        ));
    }

    assert!(
        violations.is_empty(),
        "12B-5 gamma R2 engine violations:\n{}",
        violations.join("\n")
    );
    Ok(())
}

#[test]
fn gamma_r2_synthetic_negative_detects_forbidden_tokens() {
    let sample_code = "let _ = verify_batch(&sigs); let x: f64 = 1.0;";
    let hits = scan_code_lines("synthetic.rs", sample_code, &FORBIDDEN_CODE_HYGIENE_TOKENS);
    assert!(hits.iter().any(|h| h.contains("verify_batch")));
    assert!(hits.iter().any(|h| h.contains("f64")));

    let sample_comment = "/// leaked mac_cost in boundary mirror";
    let hpp_hits = scan_all_lines(
        "synthetic_ffi.rs",
        sample_comment,
        &FORBIDDEN_HPP_OWNER_TOKENS,
    );
    assert!(hpp_hits.iter().any(|h| h.contains("mac_cost")));
}
