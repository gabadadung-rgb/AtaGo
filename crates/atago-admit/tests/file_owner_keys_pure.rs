//! Pure tests for parsing and validating the trusted owner public key file (Step 6G-2,
//! ADR-0099, ADR-0100 item 3).

use atago_admit::file_owner_keys::{FileOwnerKeys, OwnerKeyConfigError};
use atago_admit::owner_keys::TrustedOwnerKeys;
use atago_admit::worker_config::TenantEntry;

fn sample_tenant(tenant_byte: u8, session_byte: u8) -> TenantEntry {
    TenantEntry {
        tenant_id: [tenant_byte; 16],
        session_id: [session_byte; 16],
    }
}

fn hex_of_byte(byte: u8, count: usize) -> String {
    format!("{byte:02x}").repeat(count)
}

#[test]
fn valid_owner_keys_are_parsed_and_served_via_trait() {
    let tenant_a = sample_tenant(0x11, 0xa1);
    let tenant_b = sample_tenant(0x22, 0xb2);
    let pub_a_hex = hex_of_byte(0xaa, 32);
    let pub_b_hex = hex_of_byte(0xbb, 32).to_uppercase();
    let text = format!(
        "# trusted owner public keys\n\n  {}   {}  \n{}\t{}\n",
        hex_of_byte(0x11, 16),
        pub_a_hex,
        hex_of_byte(0x22, 16),
        pub_b_hex,
    );

    let keys = FileOwnerKeys::from_str_for_tenants(&text, &[tenant_a.clone(), tenant_b.clone()]);
    assert_eq!(keys.as_ref().map(FileOwnerKeys::len), Ok(2));
    assert_eq!(keys.as_ref().map(FileOwnerKeys::is_empty), Ok(false));

    if let Ok(loaded) = keys {
        assert_eq!(loaded.owner_pub(&tenant_a.tenant_id), Ok(Some([0xaa; 32])));
        assert_eq!(loaded.owner_pub(&tenant_b.tenant_id), Ok(Some([0xbb; 32])));
        assert_eq!(loaded.owner_pub(&[0x99; 16]), Ok(None));
    }
}

#[test]
fn extra_tenant_keys_in_file_are_allowed() {
    let tenant_a = sample_tenant(0x11, 0xa1);
    let text = format!(
        "{} {}\n{} {}\n",
        hex_of_byte(0x11, 16),
        hex_of_byte(0xaa, 32),
        hex_of_byte(0x22, 16),
        hex_of_byte(0xbb, 32),
    );

    let loaded = FileOwnerKeys::from_str_for_tenants(&text, &[tenant_a]);
    assert_eq!(loaded.as_ref().map(FileOwnerKeys::len), Ok(2));
    if let Ok(keys) = loaded {
        assert_eq!(keys.owner_pub(&[0x22; 16]), Ok(Some([0xbb; 32])));
    }
}

#[test]
fn empty_or_comment_only_text_is_refused() {
    let tenants = [sample_tenant(0x11, 0xa1)];
    assert_eq!(
        FileOwnerKeys::from_str_for_tenants("", &tenants),
        Err(OwnerKeyConfigError::EmptyFile)
    );
    assert_eq!(
        FileOwnerKeys::from_str_for_tenants("# comment only\n   \n", &tenants),
        Err(OwnerKeyConfigError::EmptyFile)
    );
}

#[test]
fn malformed_lines_are_refused_with_line_number() {
    let tenants = [sample_tenant(0x11, 0xa1)];
    let t_hex = hex_of_byte(0x11, 16);
    let k_hex = hex_of_byte(0xaa, 32);

    assert_eq!(
        FileOwnerKeys::from_str_for_tenants(&format!("# header\n{t_hex}\n"), &tenants),
        Err(OwnerKeyConfigError::MalformedLine { line: 2 })
    );
    assert_eq!(
        FileOwnerKeys::from_str_for_tenants(&format!("{t_hex} = {k_hex}\n"), &tenants),
        Err(OwnerKeyConfigError::MalformedLine { line: 1 })
    );
    assert_eq!(
        FileOwnerKeys::from_str_for_tenants(&format!("{t_hex} {k_hex} extra\n"), &tenants),
        Err(OwnerKeyConfigError::MalformedLine { line: 1 })
    );
}

#[test]
fn invalid_tenant_id_is_refused() {
    let tenants = [sample_tenant(0x11, 0xa1)];
    let k_hex = hex_of_byte(0xaa, 32);

    assert_eq!(
        FileOwnerKeys::from_str_for_tenants(
            &format!("{} {k_hex}\n", hex_of_byte(0x11, 15)),
            &tenants
        ),
        Err(OwnerKeyConfigError::InvalidTenantId { line: 1 })
    );
    assert_eq!(
        FileOwnerKeys::from_str_for_tenants(
            &format!("{} {k_hex}\n", hex_of_byte(0x11, 17)),
            &tenants
        ),
        Err(OwnerKeyConfigError::InvalidTenantId { line: 1 })
    );
    assert_eq!(
        FileOwnerKeys::from_str_for_tenants(
            &format!("{}zz {k_hex}\n", hex_of_byte(0x11, 15)),
            &tenants
        ),
        Err(OwnerKeyConfigError::InvalidTenantId { line: 1 })
    );
}

#[test]
fn invalid_public_key_is_refused() {
    let tenants = [sample_tenant(0x11, 0xa1)];
    let t_hex = hex_of_byte(0x11, 16);

    assert_eq!(
        FileOwnerKeys::from_str_for_tenants(
            &format!("{t_hex} {}\n", hex_of_byte(0xaa, 31)),
            &tenants
        ),
        Err(OwnerKeyConfigError::InvalidPublicKey { line: 1 })
    );
    assert_eq!(
        FileOwnerKeys::from_str_for_tenants(
            &format!("{t_hex} {}\n", hex_of_byte(0xaa, 33)),
            &tenants
        ),
        Err(OwnerKeyConfigError::InvalidPublicKey { line: 1 })
    );
    assert_eq!(
        FileOwnerKeys::from_str_for_tenants(
            &format!("{t_hex} {}zz\n", hex_of_byte(0xaa, 31)),
            &tenants
        ),
        Err(OwnerKeyConfigError::InvalidPublicKey { line: 1 })
    );
}

#[test]
fn duplicate_tenant_id_is_refused_whether_same_or_different_key() {
    let tenants = [sample_tenant(0x11, 0xa1)];
    let t_hex = hex_of_byte(0x11, 16);
    let k1_hex = hex_of_byte(0xaa, 32);
    let k2_hex = hex_of_byte(0xbb, 32);

    assert_eq!(
        FileOwnerKeys::from_str_for_tenants(
            &format!("{t_hex} {k1_hex}\n{t_hex} {k1_hex}\n"),
            &tenants
        ),
        Err(OwnerKeyConfigError::DuplicateTenantKey { line: 2 })
    );
    assert_eq!(
        FileOwnerKeys::from_str_for_tenants(
            &format!("{t_hex} {k1_hex}\n# note\n{t_hex} {k2_hex}\n"),
            &tenants
        ),
        Err(OwnerKeyConfigError::DuplicateTenantKey { line: 3 })
    );
}

#[test]
fn missing_required_tenant_key_is_refused() {
    let tenant_a = sample_tenant(0x11, 0xa1);
    let tenant_b = sample_tenant(0x22, 0xb2);
    let text = format!("{} {}\n", hex_of_byte(0x11, 16), hex_of_byte(0xaa, 32));

    assert_eq!(
        FileOwnerKeys::from_str_for_tenants(&text, &[tenant_a, tenant_b]),
        Err(OwnerKeyConfigError::MissingOwnerKey {
            tenant_id: [0x22; 16],
        })
    );
}

#[test]
fn debug_and_display_do_not_leak_raw_public_key_hex() {
    let tenant_a = sample_tenant(0x11, 0xa1);
    let pub_a_hex = hex_of_byte(0xaa, 32);
    let text = format!("{} {pub_a_hex}\n", hex_of_byte(0x11, 16));
    let Ok(keys) = FileOwnerKeys::from_str_for_tenants(&text, &[tenant_a]) else {
        return;
    };

    let debug_text = format!("{keys:?}");
    assert!(!debug_text.contains(&pub_a_hex));
    assert!(!debug_text.contains("170"));
    assert!(debug_text.contains("tenant_count"));

    let err_msg = OwnerKeyConfigError::MissingOwnerKey {
        tenant_id: [0x22; 16],
    }
    .to_string();
    assert!(err_msg.contains("Proses belum dimulai"));
}
