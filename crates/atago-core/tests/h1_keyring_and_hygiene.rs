//! H1-alpha tests: VaultKeyringV2 codec hardening, slot AAD binding, in-place zeroize on failure,
//! secret hygiene, deterministic KAT (outside VE-001..007), and compile_fail doctest for policy.

mod h1_fakes;

use atago_core::argon2id::KdfParams;
use atago_core::vault_policy::VaultTierPolicy;
use atago_core::vault_v2::aad::build_slot_aad;
use atago_core::vault_v2::bundle::{CashierBundle, OwnerBundle};
use atago_core::vault_v2::consts::{KEYRING_FORMAT_VERSION, KEYRING_MAGIC, MAX_KEY_SLOTS};
use atago_core::vault_v2::error::VaultV2Error;
use atago_core::vault_v2::kek::{
    check_expected_kdf, check_kdf_for_tier, open_bundle_into, seal_bundle, OpenBundleRequest,
};
use atago_core::vault_v2::keyring_codec::{decode_keyring, encode_keyring};
use atago_core::vault_v2::types::{KeySlot, RoleClass, SlotStatus, VaultKeyringV2};
use h1_fakes::{
    actor_seed_bytes, dek_main_bytes, dek_owner_bytes, device_secret_bytes, CASHIER_A_ID,
    CASHIER_A_PIN, DEVICE, OWNER_ID, OWNER_PIN, TENANT,
};

fn build_sample_keyring() -> VaultKeyringV2 {
    let secret = device_secret_bytes();
    let owner_bundle =
        OwnerBundle::new(dek_main_bytes(), actor_seed_bytes(0xA0), dek_owner_bytes()).unwrap();
    let owner_salt = [0x11u8; 16];
    let owner_nonce = [0x22u8; 24];
    let owner_aad = build_slot_aad(TENANT, DEVICE, OWNER_ID, RoleClass::Owner);
    let owner_wrapped = seal_bundle(
        OWNER_PIN,
        &secret,
        &owner_salt,
        &owner_nonce,
        KdfParams::hardware_tier(),
        &owner_aad,
        owner_bundle.as_bytes(),
    )
    .unwrap();

    let cashier_bundle = CashierBundle::new(dek_main_bytes(), actor_seed_bytes(0xB0));
    let cashier_salt = [0x33u8; 16];
    let cashier_nonce = [0x44u8; 24];
    let cashier_aad = build_slot_aad(TENANT, DEVICE, CASHIER_A_ID, RoleClass::Cashier);
    let cashier_wrapped = seal_bundle(
        CASHIER_A_PIN,
        &secret,
        &cashier_salt,
        &cashier_nonce,
        KdfParams::hardware_tier(),
        &cashier_aad,
        cashier_bundle.as_bytes(),
    )
    .unwrap();

    VaultKeyringV2 {
        tenant_id: TENANT,
        device_id: DEVICE,
        generation: 1,
        slots: vec![
            KeySlot {
                actor_id: OWNER_ID,
                role: RoleClass::Owner,
                status: SlotStatus::Active,
                salt: owner_salt,
                kdf_params: KdfParams::hardware_tier(),
                nonce: owner_nonce,
                wrapped_bundle: owner_wrapped,
            },
            KeySlot {
                actor_id: CASHIER_A_ID,
                role: RoleClass::Cashier,
                status: SlotStatus::Active,
                salt: cashier_salt,
                kdf_params: KdfParams::hardware_tier(),
                nonce: cashier_nonce,
                wrapped_bundle: cashier_wrapped,
            },
        ],
    }
}

#[test]
fn h1_keyring_codec_hardening() {
    let secret = device_secret_bytes();
    let kr = build_sample_keyring();
    let encoded = encode_keyring(&kr, &secret).unwrap();

    let decoded = decode_keyring(&encoded, &secret).unwrap();
    assert_eq!(decoded.tenant_id, kr.tenant_id);
    assert_eq!(decoded.device_id, kr.device_id);
    assert_eq!(decoded.generation, 1);
    assert_eq!(decoded.slots.len(), 2);

    // 1-bit flip at every byte position must fail MAC.
    for i in 0..encoded.len() {
        let mut flipped = encoded.clone();
        flipped[i] ^= 1;
        assert!(decode_keyring(&flipped, &secret).is_err(), "byte {i}");
    }

    // Truncation and trailing bytes.
    assert!(decode_keyring(&encoded[..encoded.len() - 1], &secret).is_err());
    let mut longer = encoded.clone();
    longer.push(0);
    assert!(decode_keyring(&longer, &secret).is_err());

    // slot_count == 0 and > MAX_KEY_SLOTS rejected.
    let mut empty = kr.clone();
    empty.slots.clear();
    assert!(encode_keyring(&empty, &secret).is_err());

    let mut too_many = kr.clone();
    while too_many.slots.len() <= MAX_KEY_SLOTS {
        let mut id = [0u8; 16];
        id[15] = too_many.slots.len() as u8 + 10;
        too_many.slots.push(KeySlot {
            actor_id: atago_core::vault_v2::types::ActorId(id),
            role: RoleClass::Cashier,
            status: SlotStatus::Revoked,
            salt: [0u8; 16],
            kdf_params: KdfParams::hardware_tier(),
            nonce: [0u8; 24],
            wrapped_bundle: Vec::new(),
        });
    }
    assert!(encode_keyring(&too_many, &secret).is_err());

    // Duplicate actor_id rejected.
    let mut dup = kr.clone();
    dup.slots[1].actor_id = OWNER_ID;
    assert!(encode_keyring(&dup, &secret).is_err());

    // Active Owner > 1 rejected.
    let mut two_owners = kr.clone();
    two_owners.slots[1].role = RoleClass::Owner;
    assert!(encode_keyring(&two_owners, &secret).is_err());

    // Software KDF rejected for HighValue tier.
    assert_eq!(
        check_kdf_for_tier(KdfParams::software_tier(), VaultTierPolicy::HighValue),
        Err(VaultV2Error::SoftwareKdfDisallowedForHighValue)
    );
    // Expected KDF anti-downgrade check.
    assert_eq!(
        check_expected_kdf(KdfParams::hardware_tier(), KdfParams::software_tier()),
        Err(VaultV2Error::KdfDowngradeRejected)
    );
}

#[test]
fn h1_slot_aad_binding_and_zeroize_on_auth_fail() {
    let secret = device_secret_bytes();
    let owner_bundle =
        OwnerBundle::new(dek_main_bytes(), actor_seed_bytes(0xA0), dek_owner_bytes()).unwrap();
    assert_eq!(owner_bundle.as_bytes().len(), 96);

    // OwnerBundle rejects zero DEK_owner or DEK_owner == DEK_main.
    assert!(OwnerBundle::new(dek_main_bytes(), actor_seed_bytes(0xA0), [0u8; 32]).is_err());
    assert!(OwnerBundle::new(dek_main_bytes(), actor_seed_bytes(0xA0), dek_main_bytes()).is_err());

    let cashier_bundle = CashierBundle::new(dek_main_bytes(), actor_seed_bytes(0xB0));
    assert_eq!(cashier_bundle.as_bytes().len(), 64);

    let salt = [0x55u8; 16];
    let nonce = [0x66u8; 24];
    let aad_owner = build_slot_aad(TENANT, DEVICE, OWNER_ID, RoleClass::Owner);
    assert_eq!(aad_owner.len(), 68);
    assert_eq!(&aad_owner[..17], b"ATAGO_KEYSLOT_V2:");
    assert_eq!(&aad_owner[66..68], &KEYRING_FORMAT_VERSION.to_be_bytes());

    let wrapped = seal_bundle(
        OWNER_PIN,
        &secret,
        &salt,
        &nonce,
        KdfParams::hardware_tier(),
        &aad_owner,
        owner_bundle.as_bytes(),
    )
    .unwrap();
    assert_eq!(wrapped.len(), 112);

    // Wrong AAD (Cashier role) fails and MUST zeroize destination buffer.
    let aad_wrong = build_slot_aad(TENANT, DEVICE, OWNER_ID, RoleClass::Cashier);
    let mut dst = [0xEEu8; 96];
    let ok = open_bundle_into(
        &OpenBundleRequest {
            pin: OWNER_PIN,
            device_secret: &secret,
            salt: &salt,
            nonce: &nonce,
            params: KdfParams::hardware_tier(),
            aad: &aad_wrong,
            wrapped: &wrapped,
        },
        &mut dst,
    )
    .unwrap();
    assert!(!ok);
    assert!(
        dst.iter().all(|&b| b == 0),
        "dst must be zeroized on failure"
    );

    // Correct AAD succeeds in-place.
    let ok2 = open_bundle_into(
        &OpenBundleRequest {
            pin: OWNER_PIN,
            device_secret: &secret,
            salt: &salt,
            nonce: &nonce,
            params: KdfParams::hardware_tier(),
            aad: &aad_owner,
            wrapped: &wrapped,
        },
        &mut dst,
    )
    .unwrap();
    assert!(ok2);
    assert_eq!(&dst[..], owner_bundle.as_bytes());
}

#[test]
fn h1_secret_hygiene_redacted_debug_and_display() {
    let owner_bundle =
        OwnerBundle::new(dek_main_bytes(), actor_seed_bytes(0xA0), dek_owner_bytes()).unwrap();
    let cashier_bundle = CashierBundle::new(dek_main_bytes(), actor_seed_bytes(0xB0));

    let dbg_o = format!("{owner_bundle:?}");
    let dbg_c = format!("{cashier_bundle:?}");
    assert_eq!(dbg_o, "OwnerBundle(<redacted>)");
    assert_eq!(dbg_c, "CashierBundle(<redacted>)");

    let err = VaultV2Error::OwnerPinMustDifferFromCashier;
    let err_disp = format!("{err}");
    let err_dbg = format!("{err:?}");
    assert!(!err_disp.contains("654321"));
    assert!(!err_dbg.contains("654321"));
}

#[test]
fn h1_kat_keyring_v2_deterministic() {
    let secret = device_secret_bytes();
    let kr = build_sample_keyring();
    let bytes1 = encode_keyring(&kr, &secret).unwrap();
    let bytes2 = encode_keyring(&kr, &secret).unwrap();
    assert_eq!(bytes1, bytes2);
    assert_eq!(&bytes1[..4], &KEYRING_MAGIC);
    assert_eq!(&bytes1[4..6], &KEYRING_FORMAT_VERSION.to_be_bytes());
    assert_eq!(bytes1.len(), 47 + (72 + 112) + (72 + 80) + 32);
}
