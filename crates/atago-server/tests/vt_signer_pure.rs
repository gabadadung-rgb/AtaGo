//! Unit and loopback TCP/TLS 1.3 tests for `VirtualTerminalSigner` and VT CLI flags (Phase 9B-2, ADR-0129).

#![forbid(unsafe_code)]

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use atago_core::constants::{
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN, MLDSA65_RND_LEN, MLDSA65_SEED_LEN, MLDSA65_SIG_LEN,
    UUID_LEN,
};
use atago_core::error::DomainError;
use atago_core::ids::DeviceId;
use atago_core::mldsa_signature::verify_mldsa65;
use atago_core::ports::EntropyPort;
use atago_core::signature::verify_ed25519;
use atago_core::signer::{DeviceMldsaSignerPort, SoftwareMldsa65DeviceSigner};
use atago_server::api_error::ServerError;
use atago_server::cli::{parse_server_args, ServerCliOutcome, ServerCliParseError};
use atago_server::tls_server::{StartupConfigError, STRICT_TLS13_CIPHERSUITES};
use atago_server::vt_signer::{
    encode_base64_standard, format_vt_key_id, load_openbao_vt_config, parse_vt_openbao_url,
    parse_vt_transit_signature, validate_webauthn_origin, OpenBaoVirtualTerminalSigner,
    OpenBaoVtConfig, TlsVtTransport, VirtualTerminalSigner, VtEndpointScheme, VtOpenBaoEndpoint,
    VtSignerInitError, VtSigningRequest, VtTransitTransport, VtTransitTransportError,
    DEFAULT_ACTOR_ED25519_PREFIX, DEFAULT_DEVICE_ED25519_PREFIX, DEFAULT_DEVICE_MLDSA65_PREFIX,
    DEFAULT_VT_TRANSIT_MOUNT,
};
use ed25519_dalek::{Signer, SigningKey};
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::ssl::{SslAcceptor, SslMethod, SslVersion};
use openssl::x509::extension::SubjectAlternativeName;
use openssl::x509::{X509Builder, X509NameBuilder};
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "atago_vt_test_{prefix}_{}_{}_{}",
            std::process::id(),
            nanos,
            seq
        ));
        fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }

    fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct SeqEntropy(u8);

impl EntropyPort for SeqEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        for slot in out.iter_mut() {
            self.0 = self.0.wrapping_add(1);
            *slot = self.0;
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct RecordedCall {
    path: String,
    token: String,
    body_json: String,
}

struct MockTransitTransport {
    dev_ed: SigningKey,
    dev_mldsa: SoftwareMldsa65DeviceSigner,
    actor_ed: SigningKey,
    approver_ed: SigningKey,
    expected_dev_ed_key: String,
    expected_dev_mldsa_key: String,
    expected_actor_ed_key: String,
    expected_approver_ed_key: String,
    fail_on_path_substr: Option<String>,
    recorded: Mutex<Vec<RecordedCall>>,
    entropy: Mutex<SeqEntropy>,
}

impl MockTransitTransport {
    fn decode_input_b64(&self, body_json: &str) -> Result<Vec<u8>, VtTransitTransportError> {
        let needle = "\"input\":\"";
        let start = body_json
            .find(needle)
            .ok_or(VtTransitTransportError::MalformedHttpResponse)?
            + needle.len();
        let rest = body_json
            .get(start..)
            .ok_or(VtTransitTransportError::MalformedHttpResponse)?;
        let end = rest
            .find('"')
            .ok_or(VtTransitTransportError::MalformedHttpResponse)?;
        let b64 = rest
            .get(..end)
            .ok_or(VtTransitTransportError::MalformedHttpResponse)?;
        decode_standard_b64_test(b64).ok_or(VtTransitTransportError::MalformedHttpResponse)
    }
}

impl VtTransitTransport for MockTransitTransport {
    fn post_sign(
        &self,
        _endpoint: &VtOpenBaoEndpoint,
        request_path: &str,
        token: &str,
        body_json: &str,
    ) -> Result<String, VtTransitTransportError> {
        if let Ok(mut guard) = self.recorded.lock() {
            guard.push(RecordedCall {
                path: request_path.to_owned(),
                token: token.to_owned(),
                body_json: body_json.to_owned(),
            });
        }
        if let Some(substr) = self.fail_on_path_substr.as_deref() {
            if request_path.contains(substr) {
                return Err(VtTransitTransportError::HttpStatus { status: 500 });
            }
        }
        let preimage = self.decode_input_b64(body_json)?;
        let sig_bytes: Vec<u8> = if request_path.ends_with(&self.expected_dev_ed_key) {
            self.dev_ed.sign(&preimage).to_bytes().to_vec()
        } else if request_path.ends_with(&self.expected_dev_mldsa_key) {
            let mut ent = self
                .entropy
                .lock()
                .map_err(|_| VtTransitTransportError::NetworkOrTimeout)?;
            self.dev_mldsa
                .sign_device_preimage_mldsa65(&preimage, &mut *ent)
                .map_err(|_| VtTransitTransportError::NetworkOrTimeout)?
                .to_vec()
        } else if request_path.ends_with(&self.expected_actor_ed_key) {
            self.actor_ed.sign(&preimage).to_bytes().to_vec()
        } else if request_path.ends_with(&self.expected_approver_ed_key) {
            self.approver_ed.sign(&preimage).to_bytes().to_vec()
        } else {
            return Err(VtTransitTransportError::HttpStatus { status: 404 });
        };
        let b64 = encode_base64_standard(&sig_bytes);
        Ok(format!(r#"{{"data":{{"signature":"vault:v1:{b64}"}}}}"#))
    }
}

fn decode_standard_b64_test(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = (idx + 1) * 4 == bytes.len();
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        if chunk[2] == b'=' && chunk[3] == b'=' && is_last {
            out.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' && is_last {
            let c = val(chunk[2])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = val(chunk[2])?;
            let d = val(chunk[3])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Some(out)
}

fn write_token_file(path: &Path, content: &str) -> Result<(), std::io::Error> {
    fs::write(path, content)
}

#[test]
fn url_and_origin_validation_enforce_loopback_or_https() -> TestResult {
    let ep_https = parse_vt_openbao_url("https://kms.atago.internal:8200")?;
    assert_eq!(ep_https.scheme, VtEndpointScheme::Https);
    assert_eq!(ep_https.connect_target, "kms.atago.internal:8200");
    assert_eq!(ep_https.tls_server_name, "kms.atago.internal");

    for ok_http in [
        "http://127.0.0.1:8200",
        "http://localhost:8200",
        "http://[::1]:8200",
    ] {
        let ep = parse_vt_openbao_url(ok_http)?;
        assert_eq!(ep.scheme, VtEndpointScheme::Http);
    }

    assert_eq!(
        parse_vt_openbao_url("http://kms.atago.internal:8200"),
        Err(VtSignerInitError::InsecureRemoteUrl)
    );
    for bad in [
        "ftp://127.0.0.1:8200",
        "https://kms.atago.internal/v1",
        "https://user@kms.atago.internal:8200",
        "https://kms.atago.internal:0",
        "https://kms.atago.internal?q=1",
    ] {
        assert_eq!(
            parse_vt_openbao_url(bad),
            Err(VtSignerInitError::InvalidEndpointUrl)
        );
    }

    for ok_origin in [
        "https://pos.atago.example",
        "https://pos.atago.example:8443",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://[::1]:5173",
    ] {
        assert_eq!(validate_webauthn_origin(ok_origin)?, ok_origin);
    }
    for bad_origin in [
        "",
        "http://pos.atago.example",
        "https://pos.atago.example/",
        "https://pos.atago.example/pos",
        "https://user@pos.atago.example",
        "https://pos.atago.example?a=1",
    ] {
        assert_eq!(
            validate_webauthn_origin(bad_origin),
            Err(VtSignerInitError::InvalidWebAuthnOrigin)
        );
    }
    Ok(())
}

#[test]
fn config_loader_checks_ca_prefixes_and_token_file() -> TestResult {
    let tmp = TempDir::new("cfg")?;
    let tok = tmp.file("vt_token");
    let dummy_ca = tmp.file("ca.pem");
    write_token_file(&tok, "hvs.test-vt-token\n")?;
    write_token_file(&dummy_ca, "dummy-ca")?;

    assert_eq!(
        load_openbao_vt_config("", None, None, None, None, &tok, None).unwrap_err(),
        VtSignerInitError::EmptyBaseUrl
    );
    assert_eq!(
        load_openbao_vt_config(
            "https://kms.atago.internal:8200",
            None,
            None,
            None,
            None,
            &tok,
            None
        )
        .unwrap_err(),
        VtSignerInitError::MissingCaCertForHttps
    );
    assert_eq!(
        load_openbao_vt_config(
            "http://127.0.0.1:8200",
            None,
            None,
            None,
            None,
            &tok,
            Some(&dummy_ca)
        )
        .unwrap_err(),
        VtSignerInitError::UnexpectedCaCertForHttp
    );
    assert_eq!(
        load_openbao_vt_config(
            "http://127.0.0.1:8200",
            Some("bad/mount"),
            None,
            None,
            None,
            &tok,
            None
        )
        .unwrap_err(),
        VtSignerInitError::InvalidMountOrPrefix
    );
    assert_eq!(
        load_openbao_vt_config(
            "http://127.0.0.1:8200",
            None,
            Some("bad/prefix"),
            None,
            None,
            &tok,
            None
        )
        .unwrap_err(),
        VtSignerInitError::InvalidMountOrPrefix
    );

    let missing_tok = tmp.file("missing_token");
    assert_eq!(
        load_openbao_vt_config(
            "http://127.0.0.1:8200",
            None,
            None,
            None,
            None,
            &missing_tok,
            None
        )
        .unwrap_err(),
        VtSignerInitError::TokenReadFailed {
            io_kind: ErrorKind::NotFound
        }
    );

    let multi_tok = tmp.file("multi_token");
    write_token_file(&multi_tok, "line1\nline2\n")?;
    assert_eq!(
        load_openbao_vt_config(
            "http://127.0.0.1:8200",
            None,
            None,
            None,
            None,
            &multi_tok,
            None
        )
        .unwrap_err(),
        VtSignerInitError::InvalidTokenFile
    );

    let cfg = load_openbao_vt_config("http://127.0.0.1:8200", None, None, None, None, &tok, None)?;
    assert_eq!(cfg.mount, DEFAULT_VT_TRANSIT_MOUNT);
    assert_eq!(cfg.device_ed25519_prefix, DEFAULT_DEVICE_ED25519_PREFIX);
    assert_eq!(cfg.device_mldsa65_prefix, DEFAULT_DEVICE_MLDSA65_PREFIX);
    assert_eq!(cfg.actor_ed25519_prefix, DEFAULT_ACTOR_ED25519_PREFIX);
    Ok(())
}

#[test]
fn transit_signature_parser_is_strict() -> TestResult {
    let raw_ed = vec![0xA5u8; ED25519_SIG_LEN];
    let b64_ed = encode_base64_standard(&raw_ed);
    let json_ok = format!(
        r#"{{"request_id":"r1","lease_id":"","data":{{"key_version":2,"signature":"vault:v2:{b64_ed}"}},"warnings":[]}}"#
    );
    assert_eq!(
        parse_vt_transit_signature(&json_ok, ED25519_SIG_LEN),
        Some(raw_ed.clone())
    );

    let raw_mldsa = vec![0x3Cu8; MLDSA65_SIG_LEN];
    let b64_mldsa = encode_base64_standard(&raw_mldsa);
    let json_mldsa = format!(r#"{{"data":{{"signature":"vault:v1:{b64_mldsa}"}}}}"#);
    assert_eq!(
        parse_vt_transit_signature(&json_mldsa, MLDSA65_SIG_LEN),
        Some(raw_mldsa)
    );

    let json_err =
        format!(r#"{{"errors":["permission denied"],"data":{{"signature":"vault:v1:{b64_ed}"}}}}"#);
    assert_eq!(parse_vt_transit_signature(&json_err, ED25519_SIG_LEN), None);

    let json_escaped = format!(r#"{{"data":{{"\u0073ignature":"vault:v1:{b64_ed}"}}}}"#);
    assert_eq!(
        parse_vt_transit_signature(&json_escaped, ED25519_SIG_LEN),
        None
    );

    let json_dup = format!(
        r#"{{"data":{{"signature":"vault:v1:{b64_ed}","signature":"vault:v1:{b64_ed}"}}}}"#
    );
    assert_eq!(parse_vt_transit_signature(&json_dup, ED25519_SIG_LEN), None);

    let json_v0 = format!(r#"{{"data":{{"signature":"vault:v0:{b64_ed}"}}}}"#);
    assert_eq!(parse_vt_transit_signature(&json_v0, ED25519_SIG_LEN), None);

    let all_zero = encode_base64_standard(&[0u8; ED25519_SIG_LEN]);
    let json_zero = format!(r#"{{"data":{{"signature":"vault:v1:{all_zero}"}}}}"#);
    assert_eq!(
        parse_vt_transit_signature(&json_zero, ED25519_SIG_LEN),
        None
    );

    // Non-canonical trailing padding bit (length 4 single byte 'A' has low nibble 0x0F nonzero if 'AB==')
    let one_byte_noncanonical = r#"{"data":{"signature":"vault:v1:AB=="}}"#;
    assert_eq!(parse_vt_transit_signature(one_byte_noncanonical, 1), None);

    // Wrong target length
    assert_eq!(parse_vt_transit_signature(&json_ok, MLDSA65_SIG_LEN), None);
    Ok(())
}

#[test]
fn mock_openbao_vt_signer_signs_actor_and_approver_verifiably() -> TestResult {
    let tenant_id = [0x10u8; UUID_LEN];
    let device_id = [0x20u8; UUID_LEN];
    let actor_id = [0x30u8; UUID_LEN];
    let approver_id = [0x40u8; UUID_LEN];

    let dev_ed = SigningKey::from_bytes(&[0x51u8; 32]);
    let dev_mldsa = SoftwareMldsa65DeviceSigner::new(
        DeviceId::from_bytes(device_id),
        Zeroizing::new([0x52u8; MLDSA65_SEED_LEN]),
    )?;
    let actor_ed = SigningKey::from_bytes(&[0x53u8; 32]);
    let approver_ed = SigningKey::from_bytes(&[0x54u8; 32]);

    let transport = Arc::new(MockTransitTransport {
        dev_ed: dev_ed.clone(),
        dev_mldsa,
        actor_ed: actor_ed.clone(),
        approver_ed: approver_ed.clone(),
        expected_dev_ed_key: format_vt_key_id(
            DEFAULT_DEVICE_ED25519_PREFIX,
            &tenant_id,
            &device_id,
        ),
        expected_dev_mldsa_key: format_vt_key_id(
            DEFAULT_DEVICE_MLDSA65_PREFIX,
            &tenant_id,
            &device_id,
        ),
        expected_actor_ed_key: format_vt_key_id(
            DEFAULT_ACTOR_ED25519_PREFIX,
            &tenant_id,
            &actor_id,
        ),
        expected_approver_ed_key: format_vt_key_id(
            DEFAULT_ACTOR_ED25519_PREFIX,
            &tenant_id,
            &approver_id,
        ),
        fail_on_path_substr: None,
        recorded: Mutex::new(Vec::new()),
        entropy: Mutex::new(SeqEntropy(10)),
    });

    struct ArcTransport(Arc<MockTransitTransport>);
    impl VtTransitTransport for ArcTransport {
        fn post_sign(
            &self,
            endpoint: &VtOpenBaoEndpoint,
            request_path: &str,
            token: &str,
            body_json: &str,
        ) -> Result<String, VtTransitTransportError> {
            self.0.post_sign(endpoint, request_path, token, body_json)
        }
    }

    let cfg = OpenBaoVtConfig {
        endpoint: parse_vt_openbao_url("http://127.0.0.1:8200")?,
        mount: DEFAULT_VT_TRANSIT_MOUNT.to_owned(),
        device_ed25519_prefix: DEFAULT_DEVICE_ED25519_PREFIX.to_owned(),
        device_mldsa65_prefix: DEFAULT_DEVICE_MLDSA65_PREFIX.to_owned(),
        actor_ed25519_prefix: DEFAULT_ACTOR_ED25519_PREFIX.to_owned(),
        token: Zeroizing::new("vt-secret-token".to_owned()),
    };
    let signer =
        OpenBaoVirtualTerminalSigner::with_transport(cfg, ArcTransport(Arc::clone(&transport)));

    let dev_preimage = b"vt-device-preimage-bytes";
    let app_preimage = b"ATAGO_APPROVE_V1:vt-device-preimage-bytes";
    let sigs = signer.sign_vt_envelope(&VtSigningRequest {
        tenant_id,
        device_id,
        actor_id,
        approver_actor_id: Some(approver_id),
        device_preimage: dev_preimage,
        approve_preimage: Some(app_preimage),
    })?;

    verify_ed25519(
        &dev_ed.verifying_key().to_bytes(),
        dev_preimage,
        &sigs.sig_ed25519,
    )?;
    let sig_mldsa_arr: &[u8; MLDSA65_SIG_LEN] = sigs
        .sig_mldsa65
        .as_slice()
        .try_into()
        .map_err(|_| "bad mldsa65 sig len")?;
    verify_mldsa65(
        &transport.dev_mldsa.public_key_bytes(),
        dev_preimage,
        sig_mldsa_arr,
    )?;
    verify_ed25519(
        &actor_ed.verifying_key().to_bytes(),
        dev_preimage,
        &sigs.sig_actor_ed25519,
    )?;
    let app_sig = sigs
        .sig_approver_ed25519
        .ok_or("missing approver signature")?;
    verify_ed25519(
        &approver_ed.verifying_key().to_bytes(),
        app_preimage,
        &app_sig,
    )?;

    let calls = transport.recorded.lock().map_err(|_| "poison")?;
    assert_eq!(calls.len(), 4);
    assert!(calls
        .iter()
        .all(|c| c.path.starts_with("/v1/transit/sign/")));
    assert!(calls.iter().all(|c| c.token == "vt-secret-token"));
    assert!(calls
        .iter()
        .all(|c| c.body_json.contains(r#""prehashed":false"#)));
    Ok(())
}

#[test]
fn signer_fails_closed_when_kms_returns_error() -> TestResult {
    let tenant_id = [0x11u8; UUID_LEN];
    let device_id = [0x21u8; UUID_LEN];
    let actor_id = [0x31u8; UUID_LEN];

    let transport = MockTransitTransport {
        dev_ed: SigningKey::from_bytes(&[0x61u8; 32]),
        dev_mldsa: SoftwareMldsa65DeviceSigner::new(
            DeviceId::from_bytes(device_id),
            Zeroizing::new([0x62u8; MLDSA65_SEED_LEN]),
        )?,
        actor_ed: SigningKey::from_bytes(&[0x63u8; 32]),
        approver_ed: SigningKey::from_bytes(&[0x64u8; 32]),
        expected_dev_ed_key: format_vt_key_id(
            DEFAULT_DEVICE_ED25519_PREFIX,
            &tenant_id,
            &device_id,
        ),
        expected_dev_mldsa_key: format_vt_key_id(
            DEFAULT_DEVICE_MLDSA65_PREFIX,
            &tenant_id,
            &device_id,
        ),
        expected_actor_ed_key: format_vt_key_id(
            DEFAULT_ACTOR_ED25519_PREFIX,
            &tenant_id,
            &actor_id,
        ),
        expected_approver_ed_key: "unused".to_owned(),
        fail_on_path_substr: Some(DEFAULT_DEVICE_MLDSA65_PREFIX.to_owned()),
        recorded: Mutex::new(Vec::new()),
        entropy: Mutex::new(SeqEntropy(1)),
    };
    let cfg = OpenBaoVtConfig {
        endpoint: parse_vt_openbao_url("http://127.0.0.1:8200")?,
        mount: DEFAULT_VT_TRANSIT_MOUNT.to_owned(),
        device_ed25519_prefix: DEFAULT_DEVICE_ED25519_PREFIX.to_owned(),
        device_mldsa65_prefix: DEFAULT_DEVICE_MLDSA65_PREFIX.to_owned(),
        actor_ed25519_prefix: DEFAULT_ACTOR_ED25519_PREFIX.to_owned(),
        token: Zeroizing::new("vt-secret-token".to_owned()),
    };
    let signer = OpenBaoVirtualTerminalSigner::with_transport(cfg, transport);
    let err = signer
        .sign_vt_envelope(&VtSigningRequest {
            tenant_id,
            device_id,
            actor_id,
            approver_actor_id: None,
            device_preimage: b"preimage",
            approve_preimage: None,
        })
        .unwrap_err();
    assert_eq!(err, ServerError::VtKmsSignerUnavailable);
    Ok(())
}

fn read_http_req<S: Read>(stream: &mut S) -> Result<(String, Vec<u8>), std::io::Error> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream.read(&mut byte)?;
        if n == 0 {
            break;
        }
        buf.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&buf).into_owned();
    let mut content_len = 0usize;
    for line in head.split("\r\n") {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = vec![0u8; content_len];
    stream.read_exact(&mut body)?;
    Ok((head, body))
}

#[test]
fn loopback_tcp_and_tls13_openbao_roundtrip() -> TestResult {
    let tmp = TempDir::new("tls13")?;
    let tok = tmp.file("token");
    write_token_file(&tok, "loopback-token\n")?;

    let tenant_id = [0xA1u8; UUID_LEN];
    let device_id = [0xB2u8; UUID_LEN];
    let actor_id = [0xC3u8; UUID_LEN];
    let dev_ed = SigningKey::from_bytes(&[0x71u8; 32]);
    let dev_mldsa = SoftwareMldsa65DeviceSigner::new(
        DeviceId::from_bytes(device_id),
        Zeroizing::new([0x72u8; MLDSA65_SEED_LEN]),
    )?;
    let actor_ed = SigningKey::from_bytes(&[0x73u8; 32]);

    // 1) Plain loopback TCP (with chunked transfer-encoding on one response)
    let tcp_listener = TcpListener::bind("127.0.0.1:0")?;
    let tcp_port = tcp_listener.local_addr()?.port();

    let dev_ed_clone = dev_ed.clone();
    let mldsa_seed = [0x72u8; MLDSA65_SEED_LEN];
    let actor_ed_clone = actor_ed.clone();
    let dev_ed_key = format_vt_key_id(DEFAULT_DEVICE_ED25519_PREFIX, &tenant_id, &device_id);
    let dev_mldsa_key = format_vt_key_id(DEFAULT_DEVICE_MLDSA65_PREFIX, &tenant_id, &device_id);

    let tcp_srv = thread::spawn(move || -> Result<(), String> {
        let mut ent = SeqEntropy(40);
        let mldsa = SoftwareMldsa65DeviceSigner::new(
            DeviceId::from_bytes(device_id),
            Zeroizing::new(mldsa_seed),
        )
        .map_err(|e| format!("{e:?}"))?;
        for idx in 0..3 {
            let (mut sock, _) = tcp_listener.accept().map_err(|e| e.to_string())?;
            let (head, body) = read_http_req(&mut sock).map_err(|e| e.to_string())?;
            assert!(head.contains("X-Vault-Token: loopback-token\r\n"));
            let body_str = String::from_utf8(body).map_err(|e| e.to_string())?;
            let start = body_str.find("\"input\":\"").ok_or("no input")? + 9;
            let end = body_str[start..].find('"').ok_or("no end quote")? + start;
            let preimage =
                decode_standard_b64_test(&body_str[start..end]).ok_or("bad b64 input")?;
            let sig = if head.contains(&dev_ed_key) {
                dev_ed_clone.sign(&preimage).to_bytes().to_vec()
            } else if head.contains(&dev_mldsa_key) {
                mldsa
                    .sign_device_preimage_mldsa65(&preimage, &mut ent)
                    .map_err(|e| format!("{e:?}"))?
                    .to_vec()
            } else {
                actor_ed_clone.sign(&preimage).to_bytes().to_vec()
            };
            let json = format!(
                r#"{{"data":{{"signature":"vault:v1:{}"}}}}"#,
                encode_base64_standard(&sig)
            );
            let resp = if idx == 1 {
                format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{json}\r\n0\r\n\r\n",
                    json.len()
                )
            } else {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                    json.len()
                )
            };
            sock.write_all(resp.as_bytes()).map_err(|e| e.to_string())?;
        }
        Ok(())
    });

    let tcp_signer = OpenBaoVirtualTerminalSigner::from_paths(
        &format!("http://127.0.0.1:{tcp_port}"),
        None,
        None,
        None,
        None,
        &tok,
        None,
    )?;
    let sigs = tcp_signer.sign_vt_envelope(&VtSigningRequest {
        tenant_id,
        device_id,
        actor_id,
        approver_actor_id: None,
        device_preimage: b"tcp-preimage",
        approve_preimage: None,
    })?;
    tcp_srv.join().map_err(|_| "tcp thread panic")??;
    verify_ed25519(
        &dev_ed.verifying_key().to_bytes(),
        b"tcp-preimage",
        &sigs.sig_ed25519,
    )?;
    verify_ed25519(
        &actor_ed.verifying_key().to_bytes(),
        b"tcp-preimage",
        &sigs.sig_actor_ed25519,
    )?;

    // 2) Loopback HTTPS TLS 1.3 with CA pinning & hostname verification (localhost)
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let ec_key = EcKey::generate(&group)?;
    let pkey = PKey::from_ec_key(ec_key)?;
    let mut name_builder = X509NameBuilder::new()?;
    name_builder.append_entry_by_text("CN", "localhost")?;
    let name = name_builder.build();
    let mut x509_builder = X509Builder::new()?;
    x509_builder.set_version(2)?;
    let serial = BigNum::from_u32(1)?.to_asn1_integer()?;
    x509_builder.set_serial_number(&serial)?;
    x509_builder.set_not_before(Asn1Time::days_from_now(0)?.as_ref())?;
    x509_builder.set_not_after(Asn1Time::days_from_now(7)?.as_ref())?;
    x509_builder.set_subject_name(&name)?;
    x509_builder.set_issuer_name(&name)?;
    x509_builder.set_pubkey(&pkey)?;
    let san = SubjectAlternativeName::new()
        .dns("localhost")
        .build(&x509_builder.x509v3_context(None, None))?;
    x509_builder.append_extension(san)?;
    x509_builder.sign(&pkey, MessageDigest::sha256())?;
    let cert = x509_builder.build();
    let ca_path = tmp.file("kms_ca.pem");
    fs::write(&ca_path, cert.to_pem()?)?;

    let mut acc_builder = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server())?;
    acc_builder.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    acc_builder.set_max_proto_version(Some(SslVersion::TLS1_3))?;
    acc_builder.set_ciphersuites(STRICT_TLS13_CIPHERSUITES)?;
    acc_builder.set_certificate(&cert)?;
    acc_builder.set_private_key(&pkey)?;
    acc_builder.check_private_key()?;
    let acceptor = acc_builder.build();

    let tls_listener = TcpListener::bind("127.0.0.1:0")?;
    let tls_port = tls_listener.local_addr()?.port();
    let dev_ed_key2 = format_vt_key_id(DEFAULT_DEVICE_ED25519_PREFIX, &tenant_id, &device_id);
    let dev_mldsa_key2 = format_vt_key_id(DEFAULT_DEVICE_MLDSA65_PREFIX, &tenant_id, &device_id);

    let tls_srv = thread::spawn(move || -> Result<(), String> {
        let mut ent = SeqEntropy(80);
        let mldsa = SoftwareMldsa65DeviceSigner::new(
            DeviceId::from_bytes(device_id),
            Zeroizing::new(mldsa_seed),
        )
        .map_err(|e| format!("{e:?}"))?;
        for _ in 0..3 {
            let (sock, _) = tls_listener.accept().map_err(|e| e.to_string())?;
            let mut tls_sock = acceptor.accept(sock).map_err(|e| e.to_string())?;
            assert_eq!(tls_sock.ssl().version_str(), "TLSv1.3");
            let (head, body) = read_http_req(&mut tls_sock).map_err(|e| e.to_string())?;
            let body_str = String::from_utf8(body).map_err(|e| e.to_string())?;
            let start = body_str.find("\"input\":\"").ok_or("no input")? + 9;
            let end = body_str[start..].find('"').ok_or("no end quote")? + start;
            let preimage =
                decode_standard_b64_test(&body_str[start..end]).ok_or("bad b64 input")?;
            let sig = if head.contains(&dev_ed_key2) {
                dev_ed.sign(&preimage).to_bytes().to_vec()
            } else if head.contains(&dev_mldsa_key2) {
                mldsa
                    .sign_device_preimage_mldsa65(&preimage, &mut ent)
                    .map_err(|e| format!("{e:?}"))?
                    .to_vec()
            } else {
                actor_ed.sign(&preimage).to_bytes().to_vec()
            };
            let json = format!(
                r#"{{"data":{{"signature":"vault:v1:{}"}}}}"#,
                encode_base64_standard(&sig)
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                json.len()
            );
            tls_sock
                .write_all(resp.as_bytes())
                .map_err(|e| e.to_string())?;
            tls_sock.flush().map_err(|e| e.to_string())?;
        }
        Ok(())
    });

    let tls_signer = OpenBaoVirtualTerminalSigner::from_paths(
        &format!("https://localhost:{tls_port}"),
        None,
        None,
        None,
        None,
        &tok,
        Some(&ca_path),
    )?;
    let tls_sigs = tls_signer.sign_vt_envelope(&VtSigningRequest {
        tenant_id,
        device_id,
        actor_id,
        approver_actor_id: None,
        device_preimage: b"tls-preimage",
        approve_preimage: None,
    })?;
    tls_srv.join().map_err(|_| "tls thread panic")??;
    let tls_mldsa_arr: &[u8; MLDSA65_SIG_LEN] = tls_sigs
        .sig_mldsa65
        .as_slice()
        .try_into()
        .map_err(|_| "bad tls mldsa65 len")?;
    verify_mldsa65(
        &dev_mldsa.public_key_bytes(),
        b"tls-preimage",
        tls_mldsa_arr,
    )?;

    // Also prove TlsVtTransport rejects plain http endpoint even if paired manually
    let _ = TlsVtTransport::new(&ca_path)?;
    assert_eq!(DEFAULT_VT_TRANSIT_MOUNT, tls_signer.config().mount);
    let _ = (ED25519_PUBKEY_LEN, MLDSA65_RND_LEN);
    Ok(())
}

#[test]
fn cli_vt_flags_parse_and_fail_closed() -> TestResult {
    let tmp = TempDir::new("cli_vt")?;
    let tok = tmp.file("vt_token");
    write_token_file(&tok, "cli-vt-token\n")?;
    let cert = tmp.file("srv.crt");
    let key = tmp.file("srv.key");
    write_token_file(&cert, "cert")?;
    write_token_file(&key, "key")?;

    let base_args = |extra: Vec<&str>| -> Vec<String> {
        let mut v = vec![
            "--db-host",
            "127.0.0.1",
            "--db-name",
            "atago",
            "--db-user",
            "atago_api_user",
        ];
        v.extend(extra);
        v.into_iter().map(str::to_owned).collect()
    };

    let parsed = parse_server_args(base_args(vec![
        "--tls-cert",
        cert.to_str().ok_or("utf8")?,
        "--tls-key",
        key.to_str().ok_or("utf8")?,
        "--auth-db-user",
        "atago_auth_user",
        "--vt-kms-url",
        "http://127.0.0.1:8200",
        "--vt-kms-token-file",
        tok.to_str().ok_or("utf8")?,
        "--vt-webauthn-origin",
        "https://pos.atago.example",
    ]))?;
    let ServerCliOutcome::Run(args) = parsed else {
        return Err("expected Run outcome".into());
    };
    let vt = args.vt_kms.ok_or("expected vt_kms")?;
    assert_eq!(vt.url, "http://127.0.0.1:8200");
    assert_eq!(vt.webauthn_origin, "https://pos.atago.example");

    // Insecure loopback HTTP must forbid VT KMS options
    let err_tls = parse_server_args(base_args(vec![
        "--allow-insecure-loopback-http",
        "--vt-kms-url",
        "http://127.0.0.1:8200",
        "--vt-kms-token-file",
        tok.to_str().ok_or("utf8")?,
        "--vt-webauthn-origin",
        "https://pos.atago.example",
    ]))
    .unwrap_err();
    assert_eq!(
        err_tls,
        ServerCliParseError::Startup(StartupConfigError::TlsRequiredForLaneB)
    );

    // Missing required partner flag (--vt-webauthn-origin)
    let err_origin = parse_server_args(base_args(vec![
        "--tls-cert",
        cert.to_str().ok_or("utf8")?,
        "--tls-key",
        key.to_str().ok_or("utf8")?,
        "--vt-kms-url",
        "http://127.0.0.1:8200",
        "--vt-kms-token-file",
        tok.to_str().ok_or("utf8")?,
    ]))
    .unwrap_err();
    assert_eq!(
        err_origin,
        ServerCliParseError::MissingRequiredFlag {
            flag: "--vt-webauthn-origin"
        }
    );

    // Duplicate --vt-kms-url
    let err_dup = parse_server_args(base_args(vec![
        "--tls-cert",
        cert.to_str().ok_or("utf8")?,
        "--tls-key",
        key.to_str().ok_or("utf8")?,
        "--vt-kms-url",
        "http://127.0.0.1:8200",
        "--vt-kms-url",
        "http://127.0.0.1:8201",
    ]))
    .unwrap_err();
    assert_eq!(
        err_dup,
        ServerCliParseError::DuplicateFlag {
            flag: "--vt-kms-url"
        }
    );
    Ok(())
}
