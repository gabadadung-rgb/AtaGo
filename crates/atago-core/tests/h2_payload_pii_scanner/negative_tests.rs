//! Synthetic negative test suite for H2-gamma payload PII scanner (Stage 2 TDD).

use crate::parser::{parse_a1_table, parse_a2_table, A1Entry, A2Entry, AnnexInventory, FieldClass};
use crate::scanner::{audit_inventory, strip_cfg_test_blocks, SourceFile};

fn base_entry(file: &str, constant: &str, wire_key: &str, class: FieldClass) -> A1Entry {
    A1Entry {
        file: file.to_string(),
        constant: constant.to_string(),
        wire_key: wire_key.to_string(),
        class,
        evidence: format!("{file}:1 (synthetic)"),
    }
}

fn base_a2_entry(key: &str, class: FieldClass) -> A2Entry {
    A2Entry {
        keys: vec![key.to_string()],
        event_type: "synthetic_event".to_string(),
        class,
        reason: "synthetic baseline".to_string(),
        date: "2026-12-19".to_string(),
        proposed_slice: "belum ditetapkan".to_string(),
    }
}

fn sample_inventory() -> AnnexInventory {
    AnnexInventory {
        a1_entries: vec![base_entry(
            "crates/atago-core/src/sample.rs",
            "KEY_ITEM_ID",
            "item_id",
            FieldClass::Id16,
        )],
        a2_entries: Vec::new(),
    }
}

#[test]
fn neg_01_unregistered_key_const_must_fail() {
    let inv = sample_inventory();
    let src = vec![SourceFile {
        rel_path: "crates/atago-core/src/sample.rs".to_string(),
        content: r#"
pub const KEY_ITEM_ID: &str = "item_id";
pub const KEY_SECRET_EXTRA: &str = "secret_extra";
"#
        .to_string(),
    }];
    let violations = audit_inventory(&inv, &src, 5);
    assert!(
        violations
            .iter()
            .any(|v| v.contains("KEY_SECRET_EXTRA") || v.contains("secret_extra")),
        "expected unregistered KEY_SECRET_EXTRA violation, got: {violations:?}"
    );
}

#[test]
fn neg_02_rename_bypass_must_fail() {
    let inv = sample_inventory();
    let src = vec![SourceFile {
        rel_path: "crates/atago-core/src/sample.rs".to_string(),
        content: r#"
pub const KEY_ITEM_ID: &str = "item_id";
pub const KEY_CATATAN_BEBAS: &str = "catatan_bebas";
"#
        .to_string(),
    }];
    let violations = audit_inventory(&inv, &src, 5);
    assert!(
        violations.iter().any(|v| v.contains("catatan_bebas")),
        "expected rename bypass violation, got: {violations:?}"
    );
}

#[test]
fn neg_03_inline_literal_map_key_must_fail() {
    let inv = sample_inventory();
    let src = vec![SourceFile {
        rel_path: "crates/atago-core/src/sample.rs".to_string(),
        content: r#"
pub const KEY_ITEM_ID: &str = "item_id";
fn build() {
    let mut fields = Vec::new();
    fields.push(("nama_pembeli", CborValue::Text("x")));
}
"#
        .to_string(),
    }];
    let violations = audit_inventory(&inv, &src, 5);
    assert!(
        violations.iter().any(|v| v.contains("nama_pembeli")),
        "expected inline literal violation, got: {violations:?}"
    );
}

#[test]
fn neg_04_unknown_or_invalid_a1_class_must_fail() {
    let md = "\
## A.1 Table
| Berkas | Konstanta | Kunci wire | Kelas | Bukti |
| --- | --- | --- | --- | --- |
| `crates/atago-core/src/sample.rs` | `KEY_FOO` | `foo` | UNKNOWN | sample.rs:1 |
## A.2 Next
";
    let err = parse_a1_table(md).err().unwrap_or_default();
    assert!(
        err.contains("UNKNOWN") || err.contains("invalid"),
        "expected UNKNOWN class error, got: `{err}`"
    );
}

#[test]
fn neg_05_text_free_or_text_account_without_a2_baseline_must_fail() {
    let inv = AnnexInventory {
        a1_entries: vec![
            base_entry(
                "crates/atago-core/src/sample.rs",
                "KEY_MEMO",
                "memo",
                FieldClass::TextFree,
            ),
            base_entry(
                "crates/atago-core/src/sample.rs",
                "KEY_BANK_ACCT",
                "bank_acct",
                FieldClass::TextAccount,
            ),
        ],
        a2_entries: Vec::new(),
    };
    let src = vec![SourceFile {
        rel_path: "crates/atago-core/src/sample.rs".to_string(),
        content: r#"
pub const KEY_MEMO: &str = "memo";
pub const KEY_BANK_ACCT: &str = "bank_acct";
"#
        .to_string(),
    }];
    let violations = audit_inventory(&inv, &src, 5);
    assert!(
        violations.iter().any(|v| v.contains("memo")),
        "expected missing A.2 baseline for memo, got: {violations:?}"
    );
    assert!(
        violations.iter().any(|v| v.contains("bank_acct")),
        "expected missing A.2 baseline for bank_acct, got: {violations:?}"
    );
}

#[test]
fn neg_06_baseline_exceeding_max_entries_must_fail() {
    let inv = AnnexInventory {
        a1_entries: vec![
            base_entry(
                "crates/atago-core/src/sample.rs",
                "KEY_NOTE",
                "note",
                FieldClass::TextFree,
            ),
            base_entry(
                "crates/atago-core/src/sample.rs",
                "KEY_REASON",
                "reason",
                FieldClass::TextFree,
            ),
        ],
        a2_entries: vec![
            base_a2_entry("note", FieldClass::TextFree),
            base_a2_entry("reason", FieldClass::TextFree),
        ],
    };
    let src = vec![SourceFile {
        rel_path: "crates/atago-core/src/sample.rs".to_string(),
        content: r#"
pub const KEY_NOTE: &str = "note";
pub const KEY_REASON: &str = "reason";
"#
        .to_string(),
    }];
    let violations = audit_inventory(&inv, &src, 1);
    assert!(
        violations
            .iter()
            .any(|v| v.contains("ratchet") || v.contains("BASELINE_MAX_ENTRIES")),
        "expected baseline ratchet violation, got: {violations:?}"
    );
}

#[test]
fn neg_07_stale_a2_entry_must_fail() {
    let inv = AnnexInventory {
        a1_entries: vec![base_entry(
            "crates/atago-core/src/sample.rs",
            "KEY_ITEM_ID",
            "item_id",
            FieldClass::Id16,
        )],
        a2_entries: vec![base_a2_entry("old_removed_note", FieldClass::TextFree)],
    };
    let src = vec![SourceFile {
        rel_path: "crates/atago-core/src/sample.rs".to_string(),
        content: r#"pub const KEY_ITEM_ID: &str = "item_id";"#.to_string(),
    }];
    let violations = audit_inventory(&inv, &src, 5);
    assert!(
        violations.iter().any(|v| v.contains("old_removed_note")),
        "expected stale A.2 entry violation, got: {violations:?}"
    );
}

#[test]
fn neg_08_stale_a1_entry_must_fail() {
    let inv = sample_inventory();
    let src = vec![SourceFile {
        rel_path: "crates/atago-core/src/sample.rs".to_string(),
        content: "// empty".to_string(),
    }];
    let violations = audit_inventory(&inv, &src, 5);
    assert!(
        violations.iter().any(|v| v.contains("KEY_ITEM_ID")),
        "expected stale A.1 entry violation, got: {violations:?}"
    );
}

const DENYLIST_SAMPLE: [&str; 17] = [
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

#[test]
fn neg_09_denylist_blocks_pii_even_if_registered_in_a1() {
    let mut a1_entries = Vec::new();
    let mut content = String::new();
    for (idx, key) in DENYLIST_SAMPLE.iter().enumerate() {
        let name = format!("KEY_BAD_{idx}");
        a1_entries.push(base_entry(
            "crates/atago-core/src/sample.rs",
            &name,
            key,
            FieldClass::TextRef,
        ));
        content.push_str(&format!("pub const {name}: &str = \"{key}\";\n"));
    }
    let inv = AnnexInventory {
        a1_entries,
        a2_entries: Vec::new(),
    };
    let src = vec![SourceFile {
        rel_path: "crates/atago-core/src/sample.rs".to_string(),
        content,
    }];
    let violations = audit_inventory(&inv, &src, 5);
    for key in DENYLIST_SAMPLE {
        assert!(
            violations
                .iter()
                .any(|v| v.contains("denylist") && v.contains(key)),
            "expected denylist violation for `{key}`, got: {violations:?}"
        );
    }
}

#[test]
fn neg_10_cfg_test_stripped_but_surrounding_prod_code_scanned() {
    let raw = r#"
pub const KEY_ITEM_ID: &str = "item_id";

#[cfg(test)]
mod tests {
    const CUSTOMER_NAME_PII: &str = "customer_name_pii";
    fn helper() {
        let _x = ("address_pii", CborValue::Text("hidden"));
        let _y = ("supplier_phone_pii", CborValue::Text("hidden"));
    }
}

pub const KEY_AFTER_TEST: &str = "after_test";
"#;
    let stripped = strip_cfg_test_blocks(raw);
    assert!(!stripped.contains("customer_name_pii"));
    assert!(!stripped.contains("address_pii"));
    assert!(stripped.contains("KEY_ITEM_ID"));
    assert!(stripped.contains("KEY_AFTER_TEST"));

    let inv = sample_inventory();
    let src = vec![SourceFile {
        rel_path: "crates/atago-core/src/sample.rs".to_string(),
        content: raw.to_string(),
    }];
    let violations = audit_inventory(&inv, &src, 5);
    assert!(
        !violations.iter().any(|v| v.contains("customer_name_pii")),
        "cfg(test) fixture must not trigger false positive: {violations:?}"
    );
    assert!(
        violations.iter().any(|v| v.contains("KEY_AFTER_TEST")),
        "production key after cfg(test) must be caught: {violations:?}"
    );
}

#[test]
fn neg_11_a2_parser_rejects_bad_date_and_backtick_pipes_work() -> Result<(), String> {
    let ok_md = "\
## A.2 Baseline
| Kunci | Tipe event | Kelas | Alasan | Tanggal | Irisan perbaikan usulan |
| --- | --- | --- | --- | --- | --- |
| `target_hash` | `ppob_sale` | HASH32 | `BLAKE3` over `prefix || tenant_id || raw` | 2026-12-19 | belum ditetapkan |
## A.3 Next
";
    let parsed = parse_a2_table(ok_md)?;
    assert_eq!(parsed.len(), 1);

    let bad_md = "\
## A.2 Baseline
| Kunci | Tipe event | Kelas | Alasan | Tanggal | Irisan perbaikan usulan |
| --- | --- | --- | --- | --- | --- |
| `target_hash` | `ppob_sale` | HASH32 | reason | 19-12-2026 | belum ditetapkan |
## A.3 Next
";
    assert!(parse_a2_table(bad_md).is_err());
    Ok(())
}

const PII_DIR_FILE: &str = "crates/atago-core/src/pii_envelope/consts.rs";

#[test]
fn neg_12_pii_sidechannel_allows_closed_allowlist_only_inside_pii_envelope() {
    let inv = AnnexInventory {
        a1_entries: Vec::new(),
        a2_entries: Vec::new(),
    };
    let ok = vec![SourceFile {
        rel_path: PII_DIR_FILE.to_string(),
        content: r#"
pub const KEY_DISPLAY_NAME: &str = "display_name";
pub const KEY_CONTACT_PHONE: &str = "contact_phone";
fn build() {
    let _a = ("display_name", CborValue::Text("x"));
    let _b = ("contact_phone", CborValue::Text("y"));
}
"#
        .to_string(),
    }];
    assert_eq!(audit_inventory(&inv, &ok, 5), Vec::<String>::new());

    let bad = vec![SourceFile {
        rel_path: PII_DIR_FILE.to_string(),
        content: r#"
pub const KEY_NOTE_X: &str = "alamat_rumah";
fn build() {
    let _a = ("email_pelanggan", CborValue::Text("x"));
}
"#
        .to_string(),
    }];
    let violations = audit_inventory(&inv, &bad, 5);
    assert!(
        violations.iter().any(|v| v.contains("alamat_rumah")),
        "unlisted const key inside pii_envelope must fail: {violations:?}"
    );
    assert!(
        violations.iter().any(|v| v.contains("email_pelanggan")),
        "unlisted inline key inside pii_envelope must fail: {violations:?}"
    );
}

#[test]
fn neg_13_pii_sidechannel_keys_outside_pii_envelope_still_rejected() {
    let inv = sample_inventory();
    let src = vec![SourceFile {
        rel_path: "crates/atago-core/src/sample.rs".to_string(),
        content: r#"
pub const KEY_ITEM_ID: &str = "item_id";
pub const KEY_DISPLAY_NAME: &str = "display_name";
pub const KEY_CONTACT_PHONE: &str = "contact_phone";
fn build() {
    let _a = ("sig_device_ed25519", CborValue::Bytes(&[]));
}
"#
        .to_string(),
    }];
    let violations = audit_inventory(&inv, &src, 5);
    for needle in ["display_name", "contact_phone", "sig_device_ed25519"] {
        assert!(
            violations.iter().any(|v| v.contains(needle)),
            "`{needle}` outside pii_envelope must fail: {violations:?}"
        );
    }
}

#[test]
fn neg_14_pii_sidechannel_allowlist_is_closed_and_has_no_overlap_with_other_files() {
    use crate::scanner::{is_pii_sidechannel_module, PII_SIDECHANNEL_ALLOWLIST};
    assert_eq!(PII_SIDECHANNEL_ALLOWLIST.len(), 19);
    assert!(is_pii_sidechannel_module(PII_DIR_FILE));
    assert!(!is_pii_sidechannel_module(
        "crates/atago-core/src/pii_envelope.rs"
    ));
    assert!(!is_pii_sidechannel_module(
        "crates/atago-core/src/sample.rs"
    ));
}
