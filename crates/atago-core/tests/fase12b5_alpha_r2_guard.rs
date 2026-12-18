//! Expanded `R2` Zero-HPP & Owner-isolation guard for Fase 12B-5 alpha (`ADR-0174`, `ADR-0175`).
//!
//! Ensures Cashier-facing boundary crates (`atago-ffi`, `atago-agent`, `atago-wasm`) never
//! reference Owner-only cost/margin fields or `OwnerReviewInbox` storage/DTO identifiers.

use std::fs;
use std::path::{Path, PathBuf};

const TARGET_CRATE_SRC_DIRS: [&str; 3] = ["atago-ffi/src", "atago-agent/src", "atago-wasm/src"];

const FORBIDDEN_TOKENS: [&str; 7] = [
    "mac_cost",
    "last_supplier_cost",
    "min_margin_bps",
    "cost_per_base_unit",
    "OwnerReviewInbox",
    "owner_review_inbox",
    "owner_review_resolutions",
];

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

#[test]
fn cashier_boundary_crates_contain_zero_hpp_or_owner_review_tokens(
) -> Result<(), Box<dyn std::error::Error>> {
    let crates_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("missing crates root directory")?;

    let mut total_scanned = 0usize;
    let mut violations = Vec::new();

    for rel in TARGET_CRATE_SRC_DIRS {
        let src_dir = crates_root.join(rel);
        let mut files = Vec::new();
        collect_rs_files(&src_dir, &mut files)?;
        if rel != "atago-wasm/src" {
            assert!(
                !files.is_empty(),
                "expected Rust source files in {}",
                src_dir.display()
            );
        }
        for file in files {
            total_scanned = total_scanned.saturating_add(1);
            let content = fs::read_to_string(&file)?;
            for (idx, line) in content.lines().enumerate() {
                for token in FORBIDDEN_TOKENS {
                    if line.contains(token) {
                        violations.push(format!(
                            "{}:{} contains forbidden token `{token}`",
                            file.display(),
                            idx + 1
                        ));
                    }
                }
            }
        }
    }

    assert!(total_scanned > 0, "R2 guard must scan at least one file");
    assert!(
        violations.is_empty(),
        "R2 Zero-HPP / Owner-isolation violations:\n{}",
        violations.join("\n")
    );
    Ok(())
}
