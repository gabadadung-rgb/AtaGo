//! Production source scanner, Annex A cross-checker, and PII denylist guard.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::parser::{AnnexInventory, FieldClass};

/// Hardcoded denylist of forbidden PII wire-key tokens (layer 2 defense-in-depth).
pub(crate) const PII_DENYLIST_TOKENS: [&str; 17] = [
    "phone",
    "telepon",
    "msisdn",
    "whatsapp",
    "alamat",
    "address",
    "nik",
    "npwp",
    "email",
    "customer_name",
    "supplier_name",
    "display_name",
    "rekening",
    "va_number",
    "ktp",
    "full_name",
    "birth_date",
];

/// Non-keyed `HASH32` wire keys flagged as PII-risky in Annex A Table A.2.
const RISKY_UNKEYED_HASH_KEYS: [&str; 2] = ["target_hash", "sn_hash"];

/// Two numeric-only inline literals in `tender_saga_takeover.rs` (`bill_snapshot_digest`)
/// documented in the Annex A inline-literal footnote (`tender_saga_takeover.rs:228-314`).
const ALLOWED_INLINE_NON_A1: [(&str, &str); 2] = [
    (
        "crates/atago-core/src/tender_saga_takeover.rs",
        "container_deposit_minor",
    ),
    (
        "crates/atago-core/src/tender_saga_takeover.rs",
        "container_sales_minor",
    ),
];

/// Directory of the only module allowed to use the closed `PII_SIDECHANNEL` key class (`U-10`).
pub(crate) const PII_SIDECHANNEL_DIR: &str = "crates/atago-core/src/pii_envelope/";

/// Closed allowlist of wire keys of the PII envelope and server tombstone (Addendum H5-beta
/// B.1, B.2). Applies to `const KEY_*` and to inline `("...", CborValue::...)` tuples alike.
pub(crate) const PII_SIDECHANNEL_ALLOWLIST: [&str; 19] = [
    "schema",
    "op",
    "tenant_id",
    "device_id",
    "actor_id",
    "party_ref",
    "nonce_128",
    "occurred_at",
    "body",
    "sig_device_ed25519",
    "sig_actor_ed25519",
    "party_kind",
    "display_name",
    "contact_phone",
    "erase_envelope_hash",
    "erased_at",
    "server_key_id",
    "erase_envelope_cbor",
    "sig_server_ed25519",
];

/// A single Rust source file loaded from `crates/atago-core/src`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SourceFile {
    pub(crate) rel_path: String,
    pub(crate) content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ConstKeyDef {
    file: String,
    constant: String,
    wire_key: String,
}

pub(crate) fn load_core_sources(core_src_dir: &Path) -> Result<Vec<SourceFile>, String> {
    let mut paths = Vec::new();
    collect_rs_files(core_src_dir, &mut paths)?;
    paths.sort();
    let mut files = Vec::new();
    for path in paths {
        let rel = path
            .strip_prefix(core_src_dir)
            .map_err(|_| format!("failed to strip prefix from {}", path.display()))?;
        let rel_path = format!(
            "crates/atago-core/src/{}",
            rel.to_string_lossy().replace('\\', "/")
        );
        let content = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        files.push(SourceFile { rel_path, content });
    }
    Ok(files)
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|e| format!("failed to read dir {}: {e}", dir.display()))?;
    for entry in entries {
        let path = entry
            .map_err(|e| format!("dir entry error in {}: {e}", dir.display()))?
            .path();
        if path.is_dir() {
            collect_rs_files(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// Removes `#[cfg(test)]` items using brace tracking so production code both before
/// and after a test module remains intact for scanning.
pub(crate) fn strip_cfg_test_blocks(source: &str) -> String {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = String::with_capacity(source.len());
    let mut i = 0usize;
    while let Some(line) = lines.get(i) {
        if is_cfg_test_attr(line) {
            i = skip_cfg_test_item(&lines, i.saturating_add(1));
        } else {
            out.push_str(line);
            out.push('\n');
            i = i.saturating_add(1);
        }
    }
    out
}

fn is_cfg_test_attr(line: &str) -> bool {
    let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
    compact.starts_with("#[cfg(test)]")
}

fn skip_cfg_test_item(lines: &[&str], start: usize) -> usize {
    let mut i = start;
    while let Some(line) = lines.get(i) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("#[") {
            i = i.saturating_add(1);
        } else {
            break;
        }
    }
    let mut depth = 0i32;
    let mut started = false;
    while let Some(line) = lines.get(i) {
        for ch in line.chars() {
            if ch == '{' {
                depth = depth.saturating_add(1);
                started = true;
            } else if ch == '}' {
                depth = depth.saturating_sub(1);
            }
        }
        i = i.saturating_add(1);
        if (started && depth == 0) || (!started && line.contains(';')) {
            break;
        }
    }
    i
}

pub(crate) fn audit_inventory(
    inventory: &AnnexInventory,
    sources: &[SourceFile],
    baseline_max_entries: usize,
) -> Vec<String> {
    let mut violations = Vec::new();
    let a1_defs = build_a1_def_set(inventory);
    let a1_wire_keys: BTreeSet<&str> = inventory
        .a1_entries
        .iter()
        .map(|e| e.wire_key.as_str())
        .collect();
    let mut found_defs = BTreeSet::new();
    for src in sources {
        let prod = strip_cfg_test_blocks(&src.content);
        if is_pii_sidechannel_module(&src.rel_path) {
            scan_pii_sidechannel(&src.rel_path, &prod, &mut violations);
            continue;
        }
        scan_const_defs(&src.rel_path, &prod, &mut found_defs, &mut violations);
        scan_inline_literals(&src.rel_path, &prod, &a1_wire_keys, &mut violations);
    }
    check_a1_bijection(&a1_defs, &found_defs, &mut violations);
    check_a1_denylist(inventory, &mut violations);
    check_a2_baseline(
        inventory,
        &a1_wire_keys,
        baseline_max_entries,
        &mut violations,
    );
    violations
}

pub(crate) fn is_pii_sidechannel_module(rel_path: &str) -> bool {
    rel_path.starts_with(PII_SIDECHANNEL_DIR)
}

/// `PII_SIDECHANNEL` class: inside `pii_envelope/**` every `const KEY_*` and inline CBOR tuple
/// key must be in the closed allowlist; anything else is a violation (no denylist exemption
/// beyond that list, no Annex A registration needed).
fn scan_pii_sidechannel(rel_path: &str, prod: &str, violations: &mut Vec<String>) {
    let const_keys = prod
        .lines()
        .filter_map(parse_const_key_line)
        .map(|(_, wire_key)| wire_key);
    for key in const_keys.chain(extract_inline_cbor_keys(prod)) {
        if !PII_SIDECHANNEL_ALLOWLIST.contains(&key.as_str()) {
            violations.push(format!(
                "PII_SIDECHANNEL key \"{key}\" not in closed allowlist in {rel_path}"
            ));
        }
    }
}

fn build_a1_def_set(inventory: &AnnexInventory) -> BTreeSet<ConstKeyDef> {
    inventory
        .a1_entries
        .iter()
        .map(|e| ConstKeyDef {
            file: e.file.clone(),
            constant: e.constant.clone(),
            wire_key: e.wire_key.clone(),
        })
        .collect()
}

fn scan_const_defs(
    rel_path: &str,
    prod: &str,
    found: &mut BTreeSet<ConstKeyDef>,
    violations: &mut Vec<String>,
) {
    for line in prod.lines() {
        if let Some((constant, wire_key)) = parse_const_key_line(line) {
            if let Some(hit) = denylist_match(&wire_key) {
                violations.push(format!(
                    "denylist hit `{hit}` in source {rel_path}: {constant} = \"{wire_key}\""
                ));
            }
            found.insert(ConstKeyDef {
                file: rel_path.to_string(),
                constant,
                wire_key,
            });
        }
    }
}

fn parse_const_key_line(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    let after_const = trimmed.split_once("const ")?.1;
    let prefix_ok = trimmed.starts_with("const ") || trimmed.starts_with("pub ");
    if !prefix_ok {
        return None;
    }
    let (name_raw, rest) = after_const.split_once(':')?;
    let name = name_raw.trim();
    if !(name.starts_with("KEY_") || name.starts_with("EXT_NS_")) {
        return None;
    }
    let (ty_raw, rhs) = rest.split_once('=')?;
    if ty_raw.trim() != "&str" {
        return None;
    }
    let value = rhs.trim().strip_prefix('"')?.split_once('"')?.0;
    Some((name.to_string(), value.to_string()))
}

fn scan_inline_literals(
    rel_path: &str,
    prod: &str,
    a1_wire_keys: &BTreeSet<&str>,
    violations: &mut Vec<String>,
) {
    let is_checkpoint = is_checkpoint_module(rel_path);
    for key in extract_inline_cbor_keys(prod) {
        if let Some(hit) = denylist_match(&key) {
            violations.push(format!(
                "denylist hit `{hit}` in inline literal {rel_path}: \"{key}\""
            ));
        }
        if is_checkpoint || a1_wire_keys.contains(key.as_str()) {
            continue;
        }
        if is_allowed_inline_non_a1(rel_path, &key) {
            continue;
        }
        violations.push(format!(
            "unregistered inline CBOR key \"{key}\" in {rel_path}"
        ));
    }
}

fn is_checkpoint_module(rel_path: &str) -> bool {
    let name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    name.starts_with("checkpoint_") || name == "epoch_checkpoint.rs"
}

fn is_allowed_inline_non_a1(rel_path: &str, key: &str) -> bool {
    ALLOWED_INLINE_NON_A1
        .iter()
        .any(|(file, k)| *file == rel_path && *k == key)
}

fn extract_inline_cbor_keys(prod: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut search = prod;
    while let Some(pos) = search.find("CborValue::") {
        let before = search.get(..pos).unwrap_or_default();
        if let Some(key) = extract_preceding_tuple_key(before) {
            keys.push(key);
        }
        let next = pos.saturating_add("CborValue::".len());
        search = search.get(next..).unwrap_or_default();
    }
    keys
}

fn extract_preceding_tuple_key(before: &str) -> Option<String> {
    let trimmed = before.trim_end();
    let before_comma = trimmed.strip_suffix(',')?.trim_end();
    let before_quote = before_comma.strip_suffix('"')?;
    let (prefix, key) = before_quote.rsplit_once('"')?;
    if !prefix.trim_end().ends_with('(') || key.is_empty() {
        return None;
    }
    if key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        Some(key.to_string())
    } else {
        None
    }
}

fn check_a1_bijection(
    a1_defs: &BTreeSet<ConstKeyDef>,
    found_defs: &BTreeSet<ConstKeyDef>,
    violations: &mut Vec<String>,
) {
    for def in found_defs.difference(a1_defs) {
        violations.push(format!(
            "unregistered wire key const in {}: {} = \"{}\"",
            def.file, def.constant, def.wire_key
        ));
    }
    for def in a1_defs.difference(found_defs) {
        violations.push(format!(
            "stale A.1 entry for {}: {} = \"{}\"",
            def.file, def.constant, def.wire_key
        ));
    }
}

fn check_a1_denylist(inventory: &AnnexInventory, violations: &mut Vec<String>) {
    for entry in &inventory.a1_entries {
        if let Some(hit) = denylist_match(&entry.wire_key) {
            violations.push(format!(
                "denylist hit `{hit}` in A.1 entry ({}, {}) = \"{}\"",
                entry.file, entry.constant, entry.wire_key
            ));
        }
    }
}

fn check_a2_baseline(
    inventory: &AnnexInventory,
    a1_wire_keys: &BTreeSet<&str>,
    baseline_max_entries: usize,
    violations: &mut Vec<String>,
) {
    if inventory.a2_entries.len() > baseline_max_entries {
        violations.push(format!(
            "A.2 baseline ratchet exceeded: {} entries > BASELINE_MAX_ENTRIES ({baseline_max_entries})",
            inventory.a2_entries.len()
        ));
    }
    let a2_keys: BTreeSet<&str> = inventory
        .a2_entries
        .iter()
        .flat_map(|e| e.keys.iter().map(String::as_str))
        .collect();
    for entry in &inventory.a1_entries {
        let must_have_baseline = entry.class.requires_baseline()
            || (entry.class == FieldClass::Hash32
                && RISKY_UNKEYED_HASH_KEYS.contains(&entry.wire_key.as_str()));
        if must_have_baseline && !a2_keys.contains(entry.wire_key.as_str()) {
            violations.push(format!(
                "missing A.2 baseline entry for {} key \"{}\" ({})",
                entry.file, entry.wire_key, entry.constant
            ));
        }
    }
    for key in &a2_keys {
        if !a1_wire_keys.contains(key) {
            violations.push(format!(
                "stale A.2 baseline entry for unknown key \"{key}\""
            ));
        }
    }
}

/// Matches forbidden PII tokens at underscore/boundary segments so legitimate
/// names like `account_code` do not trigger false positives.
pub(crate) fn denylist_match(wire_key: &str) -> Option<&'static str> {
    let lower = wire_key.to_ascii_lowercase();
    let padded = format!("_{lower}_");
    PII_DENYLIST_TOKENS.iter().copied().find(|token| {
        let needle = format!("_{token}_");
        padded.contains(&needle)
    })
}
