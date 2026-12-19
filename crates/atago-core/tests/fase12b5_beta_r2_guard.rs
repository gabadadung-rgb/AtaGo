//! `R2` Zero-HPP & Owner-isolation guard for Fase 12B-5 beta (`ADR-0174`, `ADR-0175`).
//!
//! Ensures Cashier-facing boundary crates (`atago-ffi`, `atago-agent`, `atago-wasm`) never
//! reference Owner-only Sembako Grosir margin, supplier-creep, or rolling-audit identifiers,
//! and enforces Rust safety/integer-only rules inside `atago-client-engine/src/grosir`.

use std::fs;
use std::path::{Path, PathBuf};

const TARGET_CRATE_SRC_DIRS: [&str; 3] = ["atago-ffi/src", "atago-agent/src", "atago-wasm/src"];

const FORBIDDEN_BOUNDARY_TOKENS: [&str; 23] = [
    "owner_margin_policies",
    "owner_supplier_receipts",
    "owner_supplier_price_history",
    "owner_supplier_bonus_guards",
    "receipt_blake3",
    "price_creep",
    "PriceCreep",
    "promo_dismissed",
    "owner_audit_queue",
    "cost_floor",
    "CostFloor",
    "batch_reprice",
    "BatchReprice",
    "supplier_creep",
    "SupplierCreep",
    "bonus_guard",
    "BonusGuard",
    "rolling_audit",
    "RollingAudit",
    "DualModeUnitGuidance",
    "AuditPriorityTier",
    "kulakan_darurat",
    "allow_loss_leader",
];

const FORBIDDEN_GROSIR_CODE_TOKENS: [&str; 4] = ["f32", "f64", "unsafe", "#[allow("];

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

fn scan_boundary_crates(crates_root: &Path) -> Result<(usize, Vec<String>), std::io::Error> {
    let mut scanned = 0usize;
    let mut violations = Vec::new();
    for rel in TARGET_CRATE_SRC_DIRS {
        let mut files = Vec::new();
        collect_rs_files(&crates_root.join(rel), &mut files)?;
        for file in files {
            scanned = scanned.saturating_add(1);
            let content = fs::read_to_string(&file)?;
            for (idx, line) in content.lines().enumerate() {
                for token in FORBIDDEN_BOUNDARY_TOKENS {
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
    Ok((scanned, violations))
}

fn scan_grosir_module(crates_root: &Path) -> Result<(usize, Vec<String>), std::io::Error> {
    let grosir_dir = crates_root.join("atago-client-engine/src/grosir");
    let mut files = Vec::new();
    collect_rs_files(&grosir_dir, &mut files)?;
    let mut violations = Vec::new();
    if !grosir_dir.join("mod.rs").exists() {
        violations.push(format!(
            "missing required Owner-only module {}",
            grosir_dir.join("mod.rs").display()
        ));
    }
    for file in &files {
        let content = fs::read_to_string(file)?;
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            for token in FORBIDDEN_GROSIR_CODE_TOKENS {
                if line.contains(token) {
                    violations.push(format!(
                        "{}:{} contains forbidden grosir token `{token}`",
                        file.display(),
                        idx + 1
                    ));
                }
            }
        }
    }
    Ok((files.len(), violations))
}

#[test]
fn beta_r2_isolates_owner_grosir_and_enforces_integer_only(
) -> Result<(), Box<dyn std::error::Error>> {
    let crates_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("missing crates root directory")?;

    let (boundary_scanned, mut violations) = scan_boundary_crates(crates_root)?;
    assert!(boundary_scanned > 0, "R2 guard must scan boundary files");

    let (_grosir_scanned, grosir_violations) = scan_grosir_module(crates_root)?;
    violations.extend(grosir_violations);

    assert!(
        violations.is_empty(),
        "12B-5 beta R2 violations:\n{}",
        violations.join("\n")
    );
    Ok(())
}
