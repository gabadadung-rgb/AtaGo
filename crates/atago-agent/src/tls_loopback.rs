//! Loopback TLS 1.3 server, per-device Local Root CA provisioning, OS/NSS trust store installer,
//! `HttpOnly; Secure; SameSite=Strict` session cookie exchange, and anti-DNS-rebinding guards (`ADR-0139`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use atago_client_engine::STRICT_TLS13_CIPHERSUITES;
use atago_core::ports::EntropyPort;
use openssl::asn1::{Asn1Object, Asn1OctetString, Asn1Time};
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::memcmp;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{SslAcceptor, SslMethod, SslVersion};
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName, SubjectKeyIdentifier,
};
use openssl::x509::{X509Builder, X509Extension, X509NameBuilder, X509};
use zeroize::Zeroizing;

use crate::config::{AgentError, LOCAL_SESSION_COOKIE_NAME, PAIRING_TOKEN_BYTES};

const ROOT_CA_CERT_FILE: &str = "atago-local-root-ca.crt";
const ROOT_CA_KEY_FILE: &str = "atago-local-root-ca.key";
const LEAF_CERT_FILE: &str = "atago-loopback-leaf.crt";
const LEAF_KEY_FILE: &str = "atago-loopback-leaf.key";
const ROOT_CA_VALIDITY_DAYS: u32 = 3650;
const LEAF_VALIDITY_DAYS: u32 = 365;
const SERIAL_BITS: i32 = 128;

/// Per-device Local Root CA and loopback leaf (`127.0.0.1` / `localhost`) TLS 1.3 material.
pub struct LoopbackTlsBundle {
    pub root_ca_cert_path: PathBuf,
    pub root_ca_cert_pem: String,
    pub leaf_cert_pem: String,
    pub leaf_key_pem: Zeroizing<String>,
}

/// Loads existing per-device TLS material or provisions a fresh ECDSA P-256 Local Root CA + leaf cert.
pub fn load_or_provision_loopback_tls(state_dir: &Path) -> Result<LoopbackTlsBundle, AgentError> {
    fs::create_dir_all(state_dir).map_err(|_| AgentError::TlsProvisioningFailed)?;
    let root_ca_cert_path = state_dir.join(ROOT_CA_CERT_FILE);
    let root_ca_key_path = state_dir.join(ROOT_CA_KEY_FILE);
    let leaf_cert_path = state_dir.join(LEAF_CERT_FILE);
    let leaf_key_path = state_dir.join(LEAF_KEY_FILE);

    if root_ca_cert_path.is_file() && leaf_cert_path.is_file() && leaf_key_path.is_file() {
        let root_ca_cert_pem = fs::read_to_string(&root_ca_cert_path)
            .map_err(|_| AgentError::TlsProvisioningFailed)?;
        let leaf_cert_pem =
            fs::read_to_string(&leaf_cert_path).map_err(|_| AgentError::TlsProvisioningFailed)?;
        let leaf_key_pem = Zeroizing::new(
            fs::read_to_string(&leaf_key_path).map_err(|_| AgentError::TlsProvisioningFailed)?,
        );
        return Ok(LoopbackTlsBundle {
            root_ca_cert_path,
            root_ca_cert_pem,
            leaf_cert_pem,
            leaf_key_pem,
        });
    }

    let ca_key = generate_p256_pkey()?;
    let ca_cert = build_local_root_ca_cert(&ca_key)?;
    let leaf_key = generate_p256_pkey()?;
    let leaf_cert = build_loopback_leaf_cert(&leaf_key, &ca_cert, &ca_key)?;

    let root_ca_cert_pem = String::from_utf8(
        ca_cert
            .to_pem()
            .map_err(|_| AgentError::TlsProvisioningFailed)?,
    )
    .map_err(|_| AgentError::TlsProvisioningFailed)?;
    let root_ca_key_pem = Zeroizing::new(
        String::from_utf8(
            ca_key
                .private_key_to_pem_pkcs8()
                .map_err(|_| AgentError::TlsProvisioningFailed)?,
        )
        .map_err(|_| AgentError::TlsProvisioningFailed)?,
    );
    let leaf_cert_pem = String::from_utf8(
        leaf_cert
            .to_pem()
            .map_err(|_| AgentError::TlsProvisioningFailed)?,
    )
    .map_err(|_| AgentError::TlsProvisioningFailed)?;
    let leaf_key_pem = Zeroizing::new(
        String::from_utf8(
            leaf_key
                .private_key_to_pem_pkcs8()
                .map_err(|_| AgentError::TlsProvisioningFailed)?,
        )
        .map_err(|_| AgentError::TlsProvisioningFailed)?,
    );

    write_atomic_file(&root_ca_cert_path, root_ca_cert_pem.as_bytes(), false)?;
    write_atomic_file(&root_ca_key_path, root_ca_key_pem.as_bytes(), true)?;
    write_atomic_file(&leaf_cert_path, leaf_cert_pem.as_bytes(), false)?;
    write_atomic_file(&leaf_key_path, leaf_key_pem.as_bytes(), true)?;

    Ok(LoopbackTlsBundle {
        root_ca_cert_path,
        root_ca_cert_pem,
        leaf_cert_pem,
        leaf_key_pem,
    })
}

/// Builds a strict TLS 1.3-only `SslAcceptor` (`<= TLS 1.2` rejected before any HTTP bytes).
pub fn build_loopback_tls13_acceptor(
    bundle: &LoopbackTlsBundle,
) -> Result<SslAcceptor, AgentError> {
    let mut builder = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server())
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .set_ciphersuites(STRICT_TLS13_CIPHERSUITES)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;

    let leaf_cert = X509::from_pem(bundle.leaf_cert_pem.as_bytes())
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    let ca_cert = X509::from_pem(bundle.root_ca_cert_pem.as_bytes())
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    let pkey = PKey::private_key_from_pem(bundle.leaf_key_pem.as_bytes())
        .map_err(|_| AgentError::TlsProvisioningFailed)?;

    builder
        .set_certificate(&leaf_cert)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .add_extra_chain_cert(ca_cert)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .set_private_key(&pkey)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .check_private_key()
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    Ok(builder.build())
}

/// Generates a 256-bit CSPRNG token encoded as 64 lowercase hex characters.
pub fn generate_pairing_token_hex<E: EntropyPort>(
    entropy: &mut E,
) -> Result<Zeroizing<String>, AgentError> {
    let mut raw = Zeroizing::new([0u8; PAIRING_TOKEN_BYTES]);
    entropy
        .fill(raw.as_mut_slice())
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    Ok(Zeroizing::new(encode_hex_lower(raw.as_slice())))
}

/// Formats the `Set-Cookie` header value binding the session cookie to `__Host-` + `HttpOnly; Secure; SameSite=Strict`.
pub fn format_strict_session_cookie(session_token_hex: &str) -> String {
    format!(
        "{LOCAL_SESSION_COOKIE_NAME}={session_token_hex}; Path=/; HttpOnly; Secure; SameSite=Strict"
    )
}

/// Extracts `__Host-atago_local_sid` value from an HTTP `Cookie` header.
pub fn extract_session_cookie_value(cookie_header: Option<&str>) -> Option<&str> {
    let raw = cookie_header?;
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some((name, val)) = trimmed.split_once('=') {
            if name.trim() == LOCAL_SESSION_COOKIE_NAME {
                let v = val.trim();
                if !v.is_empty() {
                    return Some(v);
                }
            }
        }
    }
    None
}

/// Validates `Host`, `Origin` (anti-DNS-rebinding), and either `X-Atago-Pairing-Token` or `HttpOnly` session cookie.
pub fn validate_local_http_request(
    host_header: Option<&str>,
    origin_header: Option<&str>,
    pairing_token_header: Option<&str>,
    cookie_header: Option<&str>,
    expected_token_hex: &str,
    allowed_hosts: &[String],
    allowed_origins: &[String],
) -> Result<(), AgentError> {
    let host = host_header
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .ok_or(AgentError::UnauthorizedOriginOrPairingToken)?;
    if !allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(host)) {
        return Err(AgentError::UnauthorizedOriginOrPairingToken);
    }

    if let Some(origin) = origin_header {
        let trimmed_origin = origin.trim();
        if !allowed_origins
            .iter()
            .any(|o| o.eq_ignore_ascii_case(trimmed_origin))
        {
            return Err(AgentError::UnauthorizedOriginOrPairingToken);
        }
    }

    let candidate_token = pairing_token_header
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .or_else(|| extract_session_cookie_value(cookie_header))
        .ok_or(AgentError::UnauthorizedOriginOrPairingToken)?;

    if !constant_time_str_eq(candidate_token, expected_token_hex) {
        return Err(AgentError::UnauthorizedOriginOrPairingToken);
    }
    Ok(())
}

/// Validates `Origin` for Private Network Access (`OPTIONS` with `Access-Control-Request-Private-Network: true`).
pub fn validate_pna_preflight_origin(
    host_header: Option<&str>,
    origin_header: Option<&str>,
    allowed_hosts: &[String],
    allowed_origins: &[String],
) -> Result<(), AgentError> {
    let host = host_header
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .ok_or(AgentError::UnauthorizedOriginOrPairingToken)?;
    if !allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(host)) {
        return Err(AgentError::UnauthorizedOriginOrPairingToken);
    }
    let origin = origin_header
        .map(str::trim)
        .filter(|o| !o.is_empty())
        .ok_or(AgentError::UnauthorizedOriginOrPairingToken)?;
    if !allowed_origins
        .iter()
        .any(|o| o.eq_ignore_ascii_case(origin))
    {
        return Err(AgentError::UnauthorizedOriginOrPairingToken);
    }
    Ok(())
}

/// Summary of Local Root CA installation into OS and browser NSS trust stores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustStoreInstallReport {
    pub installed_targets: Vec<String>,
    pub manual_steps_hint: Option<String>,
}

/// Installs the per-device Local Root CA into OS trust store and Linux Firefox/Chrome NSS profiles (`certutil`).
pub fn install_local_root_ca_to_trust_stores(
    root_ca_cert_path: &Path,
) -> Result<TrustStoreInstallReport, AgentError> {
    if !root_ca_cert_path.is_file() {
        return Err(AgentError::TrustStoreInstallFailed(
            "Berkas sertifikat Root CA lokal tidak ditemukan.".to_owned(),
        ));
    }
    let mut installed = Vec::new();
    let mut hints = Vec::new();

    #[cfg(target_os = "linux")]
    {
        if let Ok(home) = std::env::var("HOME") {
            let home_path = PathBuf::from(home);
            let chrome_nss = home_path.join(".pki/nssdb");
            if chrome_nss.is_dir() && try_install_nss_cert(&chrome_nss, root_ca_cert_path).is_ok() {
                installed.push(format!("NSS ({})", chrome_nss.display()));
            }
            let mozilla_dir = home_path.join(".mozilla/firefox");
            if let Ok(entries) = fs::read_dir(&mozilla_dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir()
                        && p.join("cert9.db").is_file()
                        && try_install_nss_cert(&p, root_ca_cert_path).is_ok()
                    {
                        installed.push(format!("Firefox NSS ({})", p.display()));
                    }
                }
            }
        }
        let sys_dst = Path::new("/usr/local/share/ca-certificates/atago-local-root-ca.crt");
        if fs::copy(root_ca_cert_path, sys_dst).is_ok()
            && Command::new("update-ca-certificates")
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        {
            installed.push("Linux system CA store".to_owned());
        } else {
            hints.push(format!(
                "Untuk kepercayaan tingkat sistem Linux, jalankan: sudo cp {} /usr/local/share/ca-certificates/atago-local-root-ca.crt && sudo update-ca-certificates",
                root_ca_cert_path.display()
            ));
        }
    }

    #[cfg(target_os = "windows")]
    {
        let status = Command::new("certutil")
            .args(["-user", "-addstore", "-f", "Root"])
            .arg(root_ca_cert_path)
            .status();
        match status {
            Ok(s) if s.success() => {
                installed.push("Windows CurrentUser Root Store".to_owned());
            }
            _ => {
                hints.push(format!(
                    "Jalankan pada Command Prompt/PowerShell: certutil -user -addstore -f Root \"{}\"",
                    root_ca_cert_path.display()
                ));
            }
        }
    }

    let manual_steps_hint = if hints.is_empty() {
        None
    } else {
        Some(hints.join(" | "))
    };
    Ok(TrustStoreInstallReport {
        installed_targets: installed,
        manual_steps_hint,
    })
}

#[cfg(target_os = "linux")]
fn try_install_nss_cert(nss_dir: &Path, cert_path: &Path) -> Result<(), ()> {
    let db_arg = format!("sql:{}", nss_dir.display());
    let status = Command::new("certutil")
        .args([
            "-d",
            &db_arg,
            "-A",
            "-t",
            "C,,",
            "-n",
            "AtaGO Local Device Root CA",
            "-i",
        ])
        .arg(cert_path)
        .status()
        .map_err(|_| ())?;
    if status.success() {
        Ok(())
    } else {
        Err(())
    }
}

fn generate_p256_pkey() -> Result<PKey<Private>, AgentError> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    let ec_key = EcKey::generate(&group).map_err(|_| AgentError::TlsProvisioningFailed)?;
    PKey::from_ec_key(ec_key).map_err(|_| AgentError::TlsProvisioningFailed)
}

fn random_serial() -> Result<openssl::asn1::Asn1Integer, AgentError> {
    let mut bn = BigNum::new().map_err(|_| AgentError::TlsProvisioningFailed)?;
    bn.rand(SERIAL_BITS, MsbOption::MAYBE_ZERO, false)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    bn.to_asn1_integer()
        .map_err(|_| AgentError::TlsProvisioningFailed)
}

fn build_local_root_ca_cert(ca_key: &PKey<Private>) -> Result<X509, AgentError> {
    let mut name_builder = X509NameBuilder::new().map_err(|_| AgentError::TlsProvisioningFailed)?;
    name_builder
        .append_entry_by_text("O", "AtaGO Local Device CA")
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    name_builder
        .append_entry_by_text("CN", "AtaGO Local Loopback Root CA")
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    let name = name_builder.build();

    let mut builder = X509Builder::new().map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .set_version(2)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    let serial = random_serial()?;
    builder
        .set_serial_number(&serial)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .set_subject_name(&name)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .set_issuer_name(&name)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .set_pubkey(ca_key)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;

    let not_before = Asn1Time::days_from_now(0).map_err(|_| AgentError::TlsProvisioningFailed)?;
    let not_after = Asn1Time::days_from_now(ROOT_CA_VALIDITY_DAYS)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .set_not_before(&not_before)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .set_not_after(&not_after)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;

    let bc = BasicConstraints::new()
        .critical()
        .ca()
        .pathlen(0)
        .build()
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .append_extension(bc)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;

    let ku = KeyUsage::new()
        .critical()
        .key_cert_sign()
        .crl_sign()
        .build()
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .append_extension(ku)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;

    let ski = SubjectKeyIdentifier::new()
        .build(&builder.x509v3_context(None, None))
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .append_extension(ski)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    append_loopback_name_constraints(&mut builder)?;

    builder
        .sign(ca_key, MessageDigest::sha256())
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    Ok(builder.build())
}

/// Encodes RFC 5280 `NameConstraints` DER permitting only `DNS:localhost`, `IP:127.0.0.1/32`,
/// and `IP:::1/128` (`SAD §2.1`).
fn build_loopback_name_constraints_der() -> Vec<u8> {
    let mut permitted = Vec::with_capacity(61);
    // GeneralSubtree { base: dNSName "localhost" }
    permitted.extend_from_slice(&[0x30, 11, 0x82, 9]);
    permitted.extend_from_slice(b"localhost");
    // GeneralSubtree { base: iPAddress 127.0.0.1/255.255.255.255 }
    permitted.extend_from_slice(&[0x30, 10, 0x87, 8, 127, 0, 0, 1, 255, 255, 255, 255]);
    // GeneralSubtree { base: iPAddress ::1/128 }
    permitted.extend_from_slice(&[0x30, 34, 0x87, 32]);
    permitted.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    permitted.extend_from_slice(&[255; 16]);

    let mut out = Vec::with_capacity(permitted.len().saturating_add(4));
    let permitted_len = u8::try_from(permitted.len()).unwrap_or(0);
    let seq_len = permitted_len.saturating_add(2);
    out.extend_from_slice(&[0x30, seq_len, 0xA0, permitted_len]);
    out.extend_from_slice(&permitted);
    out
}

fn append_loopback_name_constraints(builder: &mut X509Builder) -> Result<(), AgentError> {
    let oid = Asn1Object::from_str("2.5.29.30").map_err(|_| AgentError::TlsProvisioningFailed)?;
    let der = build_loopback_name_constraints_der();
    let octets =
        Asn1OctetString::new_from_bytes(&der).map_err(|_| AgentError::TlsProvisioningFailed)?;
    let nc = X509Extension::new_from_der(&oid, true, &octets)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .append_extension(nc)
        .map_err(|_| AgentError::TlsProvisioningFailed)
}

fn build_loopback_leaf_cert(
    leaf_key: &PKey<Private>,
    ca_cert: &X509,
    ca_key: &PKey<Private>,
) -> Result<X509, AgentError> {
    let mut name_builder = X509NameBuilder::new().map_err(|_| AgentError::TlsProvisioningFailed)?;
    name_builder
        .append_entry_by_text("O", "AtaGO Local POS Agent")
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    name_builder
        .append_entry_by_text("CN", "127.0.0.1")
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    let subject = name_builder.build();

    let mut builder = X509Builder::new().map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .set_version(2)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    let serial = random_serial()?;
    builder
        .set_serial_number(&serial)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .set_subject_name(&subject)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .set_issuer_name(ca_cert.subject_name())
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .set_pubkey(leaf_key)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;

    let not_before = Asn1Time::days_from_now(0).map_err(|_| AgentError::TlsProvisioningFailed)?;
    let not_after = Asn1Time::days_from_now(LEAF_VALIDITY_DAYS)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .set_not_before(&not_before)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .set_not_after(&not_after)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;

    let bc = BasicConstraints::new()
        .critical()
        .build()
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .append_extension(bc)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;

    let ku = KeyUsage::new()
        .critical()
        .digital_signature()
        .key_encipherment()
        .build()
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .append_extension(ku)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;

    let eku = ExtendedKeyUsage::new()
        .server_auth()
        .build()
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .append_extension(eku)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;

    let san = SubjectAlternativeName::new()
        .ip("127.0.0.1")
        .dns("localhost")
        .build(&builder.x509v3_context(Some(ca_cert), None))
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    builder
        .append_extension(san)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;

    builder
        .sign(ca_key, MessageDigest::sha256())
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    Ok(builder.build())
}

fn write_atomic_file(path: &Path, bytes: &[u8], secret_mode: bool) -> Result<(), AgentError> {
    let tmp_path = path.with_extension("tmp");
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if secret_mode {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = secret_mode;

    let mut file = opts
        .open(&tmp_path)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    file.write_all(bytes)
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    file.sync_all()
        .map_err(|_| AgentError::TlsProvisioningFailed)?;
    drop(file);
    fs::rename(&tmp_path, path).map_err(|_| AgentError::TlsProvisioningFailed)?;
    Ok(())
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() || ab.is_empty() {
        return false;
    }
    memcmp::eq(ab, bb)
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: [u8; 16] = *b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        if let Some(hi) = HEX.get(usize::from(b >> 4)) {
            out.push(char::from(*hi));
        }
        if let Some(lo) = HEX.get(usize::from(b & 0x0f)) {
            out.push(char::from(*lo));
        }
    }
    out
}
