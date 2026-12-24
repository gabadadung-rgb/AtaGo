//! `R2` Zero-HPP & Owner-vault isolation guard for `H3-zeta` (`docs/rfc/owner-vault-split-v1.md` §10.2).
//!
//! Ensures Cashier-facing boundary crates (`atago-ffi`, `atago-agent`, `atago-wasm`) never
//! reference the 8 H3 Owner-vault tokens (in code or comments), and verifies integer-only
//! and lint-clean rules inside `atago-vault-sql/src/owner_vault` and
//! `atago-client-engine/src/engine_core/owner_vault_flows.rs`.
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
use std::path::{Path, PathBuf};

const TARGET_CRATE_SRC_DIRS: [&str; 3] = ["atago-ffi/src", "atago-agent/src", "atago-wasm/src"];

const H3_OWNER_VAULT_R2_TOKENS: [&str; 8] = [
    "owner_vault",
    "OwnerVault",
    "OwnerGuardedDb",
    "OwnerVaultDb",
    "DEK_owner",
    "owner_snapshot_blob",
    "owner_meta",
    "owner_dek_page",
];

const FORBIDDEN_OWNER_CODE_TOKENS: [&str; 4] = ["f32", "f64", "unsafe", "#[allow("];

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), std::io::Error> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_rs_files(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn find_token_violations(label: &str, content: &str, tokens: &[&str]) -> Vec<String> {
    let mut violations = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        for token in tokens {
            if line.contains(token) {
                violations.push(format!(
                    "{label}:{} contains forbidden token `{token}`",
                    idx.saturating_add(1)
                ));
            }
        }
    }
    violations
}

fn scan_boundary_crates(crates_root: &Path) -> Result<(usize, Vec<String>), std::io::Error> {
    let mut scanned = 0usize;
    let mut violations = Vec::new();
    for rel in TARGET_CRATE_SRC_DIRS {
        let mut files = Vec::new();
        collect_rs_files(&crates_root.join(rel), &mut files)?;
        for file in files {
            scanned = scanned.saturating_add(1);
            let content = fs::read_to_string(&file)?;
            let label = file.display().to_string();
            violations.extend(find_token_violations(
                &label,
                &content,
                &H3_OWNER_VAULT_R2_TOKENS,
            ));
        }
    }
    Ok((scanned, violations))
}

fn find_non_comment_violations(label: &str, content: &str, tokens: &[&str]) -> Vec<String> {
    let mut violations = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        if line.trim().starts_with("//") {
            continue;
        }
        for token in tokens {
            if line.contains(token) {
                violations.push(format!(
                    "{label}:{} contains forbidden code token `{token}`",
                    idx.saturating_add(1)
                ));
            }
        }
    }
    violations
}

fn scan_owner_vault_code_hygiene(
    crates_root: &Path,
) -> Result<(usize, Vec<String>), std::io::Error> {
    let owner_dir = crates_root.join("atago-vault-sql/src/owner_vault");
    let owner_ffi_dir = crates_root.join("atago-owner-ffi/src");
    let flows_file = crates_root.join("atago-client-engine/src/engine_core/owner_vault_flows.rs");
    let mut files = Vec::new();
    collect_rs_files(&owner_dir, &mut files)?;
    collect_rs_files(&owner_ffi_dir, &mut files)?;
    let mut violations = Vec::new();
    if !owner_dir.join("mod.rs").exists() {
        violations.push(format!(
            "missing required module {}",
            owner_dir.join("mod.rs").display()
        ));
    }
    if !owner_ffi_dir.join("lib.rs").exists() {
        violations.push(format!(
            "missing required module {}",
            owner_ffi_dir.join("lib.rs").display()
        ));
    }
    if flows_file.exists() {
        files.push(flows_file);
    } else {
        violations.push(format!("missing required file {}", flows_file.display()));
    }
    for file in &files {
        let content = fs::read_to_string(file)?;
        let label = file.display().to_string();
        violations.extend(find_non_comment_violations(
            &label,
            &content,
            &FORBIDDEN_OWNER_CODE_TOKENS,
        ));
    }
    Ok((files.len(), violations))
}

#[test]
fn h3_r2_boundary_crates_contain_zero_owner_vault_tokens() -> TestResult {
    let crates_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("missing crates root directory")?;

    let (scanned, violations) = scan_boundary_crates(crates_root)?;
    assert!(scanned > 0, "H3 R2 guard must scan boundary crate files");
    assert!(
        violations.is_empty(),
        "H3 R2 Owner-vault boundary violations:\n{}",
        violations.join("\n")
    );
    Ok(())
}

#[test]
fn h3_r2_owner_vault_sources_enforce_code_hygiene() -> TestResult {
    let crates_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("missing crates root directory")?;

    let (scanned, violations) = scan_owner_vault_code_hygiene(crates_root)?;
    assert!(
        scanned > 0,
        "H3 code hygiene guard must scan owner_vault sources"
    );
    assert!(
        violations.is_empty(),
        "H3 owner_vault code hygiene violations:\n{}",
        violations.join("\n")
    );
    Ok(())
}

#[test]
fn h3_r2_synthetic_negative_detects_all_tokens_in_code_and_comments() {
    for token in H3_OWNER_VAULT_R2_TOKENS {
        let code_sample = format!("pub fn leak_{token}() {{}}");
        let code_hits =
            find_token_violations("synthetic.rs", &code_sample, &H3_OWNER_VAULT_R2_TOKENS);
        assert!(
            code_hits.iter().any(|h| h.contains(token)),
            "scanner must detect `{token}` in code"
        );

        let comment_sample = format!("/// doc mentioning `{token}`");
        let comment_hits =
            find_token_violations("synthetic.rs", &comment_sample, &H3_OWNER_VAULT_R2_TOKENS);
        assert!(
            comment_hits.iter().any(|h| h.contains(token)),
            "scanner must detect `{token}` in comments"
        );
    }
}
