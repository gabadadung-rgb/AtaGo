//! Anti-drift verification between `support/mod.rs` R2 token lists and the canonical
//! `atago-core/tests/{fase12b5_alpha_r2_guard,fase12b5_beta_r2_guard,h3_owner_vault_r2_guard}.rs` files.

use std::fs;
use std::path::Path;

fn extract_const_str_array(source: &str, const_name: &str) -> Result<Vec<String>, String> {
    let marker = format!("const {const_name}:");
    let start = source
        .find(&marker)
        .ok_or_else(|| format!("constant `{const_name}` not found"))?;
    let after_marker = source
        .get(start..)
        .ok_or_else(|| "invalid slice start".to_owned())?;
    let open = after_marker
        .find("= [")
        .ok_or_else(|| format!("array opening not found for `{const_name}`"))?;
    let body_start = open.saturating_add(3);
    let after_open = after_marker
        .get(body_start..)
        .ok_or_else(|| "invalid slice after opening bracket".to_owned())?;
    let close = after_open
        .find("];")
        .ok_or_else(|| format!("array closing not found for `{const_name}`"))?;
    let body = after_open
        .get(..close)
        .ok_or_else(|| "invalid array body slice".to_owned())?;
    parse_quoted_strings(body)
}

fn parse_quoted_strings(body: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        let Some(first) = trimmed.find('"') else {
            continue;
        };
        let rest = trimmed
            .get(first.saturating_add(1)..)
            .ok_or_else(|| "invalid quote slice".to_owned())?;
        let second = rest
            .find('"')
            .ok_or_else(|| format!("unterminated string literal in line: {trimmed}"))?;
        let token = rest
            .get(..second)
            .ok_or_else(|| "invalid token slice".to_owned())?;
        out.push(token.to_owned());
    }
    Ok(out)
}

fn compare_token_lists(label: &str, expected: &[String], actual: &[&str]) -> Result<(), String> {
    let actual_vec: Vec<String> = actual.iter().map(|s| (*s).to_owned()).collect();
    if expected != actual_vec {
        return Err(format!(
            "{label} R2 token drift detected:\n  core:    {expected:?}\n  support: {actual_vec:?}"
        ));
    }
    Ok(())
}

pub fn verify_r2_tokens_against_core_guards(
    alpha_tokens: &[&str],
    beta_tokens: &[&str],
    h3_tokens: &[&str],
) -> Result<(), String> {
    let crates_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or_else(|| "missing crates root directory".to_owned())?;
    let alpha_path = crates_root.join("atago-core/tests/fase12b5_alpha_r2_guard.rs");
    let beta_path = crates_root.join("atago-core/tests/fase12b5_beta_r2_guard.rs");
    let h3_path = crates_root.join("atago-core/tests/h3_owner_vault_r2_guard.rs");

    let alpha_src = fs::read_to_string(&alpha_path)
        .map_err(|e| format!("failed reading {}: {e}", alpha_path.display()))?;
    let beta_src = fs::read_to_string(&beta_path)
        .map_err(|e| format!("failed reading {}: {e}", beta_path.display()))?;
    let h3_src = fs::read_to_string(&h3_path)
        .map_err(|e| format!("failed reading {}: {e}", h3_path.display()))?;

    let alpha_ref = extract_const_str_array(&alpha_src, "FORBIDDEN_TOKENS")?;
    let beta_ref = extract_const_str_array(&beta_src, "FORBIDDEN_BOUNDARY_TOKENS")?;
    let h3_ref = extract_const_str_array(&h3_src, "H3_OWNER_VAULT_R2_TOKENS")?;

    compare_token_lists("alpha", &alpha_ref, alpha_tokens)?;
    compare_token_lists("beta", &beta_ref, beta_tokens)?;
    compare_token_lists("h3", &h3_ref, h3_tokens)?;
    Ok(())
}
