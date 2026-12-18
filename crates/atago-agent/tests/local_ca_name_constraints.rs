//! Verifies that the per-device Local Root CA enforces critical X.509 `Name Constraints`
//! restricting issuance strictly to loopback (`localhost`, `127.0.0.1`, `::1`) (`SAD §2.1`).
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

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use atago_agent::load_or_provision_loopback_tls;
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::stack::Stack;
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::{X509Builder, X509NameBuilder, X509StoreContext, X509};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("atago_agent_nc_{}_{n}", std::process::id()));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sign_test_leaf(
    ca_cert: &X509,
    ca_key: &PKey<openssl::pkey::Private>,
    cn: &str,
    dns_san: Option<&str>,
    ip_san: Option<&str>,
) -> Result<X509, Box<dyn std::error::Error>> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let leaf_key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", cn)?;
    let subject = name.build();

    let mut builder = X509Builder::new()?;
    builder.set_version(2)?;
    let serial = BigNum::from_u32(42)?.to_asn1_integer()?;
    builder.set_serial_number(&serial)?;
    builder.set_subject_name(&subject)?;
    builder.set_issuer_name(ca_cert.subject_name())?;
    builder.set_pubkey(&leaf_key)?;
    let not_before = Asn1Time::days_from_now(0)?;
    let not_after = Asn1Time::days_from_now(30)?;
    builder.set_not_before(&not_before)?;
    builder.set_not_after(&not_after)?;
    builder.append_extension(BasicConstraints::new().critical().build()?)?;
    builder.append_extension(
        KeyUsage::new()
            .critical()
            .digital_signature()
            .key_encipherment()
            .build()?,
    )?;
    builder.append_extension(ExtendedKeyUsage::new().server_auth().build()?)?;
    let mut san = SubjectAlternativeName::new();
    if let Some(d) = dns_san {
        san.dns(d);
    }
    if let Some(ip) = ip_san {
        san.ip(ip);
    }
    builder.append_extension(san.build(&builder.x509v3_context(Some(ca_cert), None))?)?;
    builder.sign(ca_key, MessageDigest::sha256())?;
    Ok(builder.build())
}

fn verify_against_ca(ca_cert: &X509, leaf_cert: &X509) -> Result<bool, Box<dyn std::error::Error>> {
    let mut store_builder = X509StoreBuilder::new()?;
    store_builder.add_cert(ca_cert.clone())?;
    let store = store_builder.build();
    let chain = Stack::new()?;
    let mut ctx = X509StoreContext::new()?;
    let ok = ctx.init(&store, leaf_cert, &chain, |c| c.verify_cert())?;
    Ok(ok)
}

#[test]
fn local_root_ca_accepts_loopback_and_rejects_external_domains_and_ips(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new()?;
    let bundle = load_or_provision_loopback_tls(&dir.0)?;
    let ca_cert = X509::from_pem(bundle.root_ca_cert_pem.as_bytes())?;
    let leaf_cert = X509::from_pem(bundle.leaf_cert_pem.as_bytes())?;
    let ca_key_pem = fs::read(dir.0.join("atago-local-root-ca.key"))?;
    let ca_key = PKey::private_key_from_pem(&ca_key_pem)?;

    assert!(
        verify_against_ca(&ca_cert, &leaf_cert)?,
        "provisioned loopback leaf (127.0.0.1/localhost) must verify under Name Constraints"
    );

    let rogue_dns = sign_test_leaf(&ca_cert, &ca_key, "example.com", Some("example.com"), None)?;
    assert!(
        !verify_against_ca(&ca_cert, &rogue_dns)?,
        "Local Root CA must reject forged public DNS domain example.com"
    );

    let rogue_ip = sign_test_leaf(&ca_cert, &ca_key, "8.8.8.8", None, Some("8.8.8.8"))?;
    assert!(
        !verify_against_ca(&ca_cert, &rogue_ip)?,
        "Local Root CA must reject forged external IP 8.8.8.8"
    );
    Ok(())
}
