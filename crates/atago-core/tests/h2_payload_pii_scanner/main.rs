#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::fallible_impl_from
)]

//! H2-gamma automated payload PII and unregistered-key scanner (`ADR-0176` Rev. 3 D5.5,
//! RFC `party-pii-sidechannel-v1` Ch. 13).

mod dump_probe;
mod negative_tests;
mod parser;
mod scanner;

/// Ratchet ceiling matching Annex A Table A.2 row count at baseline `e05c7c9`.
/// May only decrease as `H2-R2` and `H2-R3` remediate legacy entries.
pub(crate) const BASELINE_MAX_ENTRIES: usize = 19;

const ANNEX_A_REL_PATH: &str = "docs/rfc/party-pii-sidechannel-v1-annex-a-inventory.md";
const CORE_SRC_REL_PATH: &str = "crates/atago-core/src";

fn repo_root() -> Result<std::path::PathBuf, String> {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .map_err(|e| format!("failed to resolve repo root: {e}"))
}

#[test]
fn h2_gamma_repo_matches_annex_a_and_passes_denylist() -> Result<(), String> {
    let root = repo_root()?;
    let annex_md = std::fs::read_to_string(root.join(ANNEX_A_REL_PATH))
        .map_err(|e| format!("failed to read Annex A: {e}"))?;
    let inventory = parser::parse_annex_a(&annex_md)?;
    let sources = scanner::load_core_sources(&root.join(CORE_SRC_REL_PATH))?;
    let violations = scanner::audit_inventory(&inventory, &sources, BASELINE_MAX_ENTRIES);
    assert!(
        violations.is_empty(),
        "H2-gamma scanner violations:\n{}",
        violations.join("\n")
    );
    Ok(())
}
