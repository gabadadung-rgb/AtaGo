use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use atago_auditor::error::AuditorError;
use atago_auditor::verifier::{verify_worm_anchors_against_report, AuditReport};
use atago_auditor::worm_s3::{
    decode_worm_anchor_payload, encode_worm_anchor_payload, format_worm_object_key, ObjectLockMode,
    S3EndpointConfig, S3SigV4WormAnchorStore, S3UrlStyle, WormAnchorStore, WormSecurityProfile,
    DEFAULT_WORM_RETAIN_DAYS, WORM_ANCHOR_PAYLOAD_LEN,
};
use atago_core::constants::{HASH_LEN, UUID_LEN};
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::ssl::{SslAcceptor, SslMethod, SslVersion};
use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
use openssl::x509::{X509NameBuilder, X509};
use zeroize::Zeroizing;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[derive(Clone)]
struct CapturedRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

struct MockS3State {
    requests: Vec<CapturedRequest>,
    objects: BTreeMap<String, Vec<u8>>,
}

fn read_one_http_request<S: Read>(stream: &mut S) -> TestResult<CapturedRequest> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            return Err("EOF before HTTP header complete".into());
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }
    let header_text = std::str::from_utf8(&raw[..header_end - 4])?;
    let mut lines = header_text.split("\r\n");
    let req_line = lines.next().ok_or("missing request line")?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or("missing method")?.to_owned();
    let target = parts.next().ok_or("missing target")?.to_owned();

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let content_len: usize = headers
        .get("content-length")
        .map(|s| s.parse())
        .transpose()?
        .unwrap_or(0);

    while raw.len() < header_end + content_len {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
    }
    let body = raw
        .get(header_end..header_end + content_len)
        .unwrap_or(&[])
        .to_vec();

    Ok(CapturedRequest {
        method,
        target,
        headers,
        body,
    })
}

fn handle_mock_s3<S: Read + Write>(mut stream: S, state: &Arc<Mutex<MockS3State>>) -> TestResult {
    let req = read_one_http_request(&mut stream)?;
    let (path, query) = req
        .target
        .split_once('?')
        .unwrap_or((req.target.as_str(), ""));
    let stripped = path.trim_start_matches('/');
    let key_part = stripped
        .split_once('/')
        .map(|(_, k)| k)
        .unwrap_or("")
        .to_owned();

    let response = {
        let mut guard = state.lock().map_err(|_| "mutex poisoned")?;
        guard.requests.push(req.clone());

        match req.method.as_str() {
            "PUT" => {
                guard.objects.insert(key_part, req.body.clone());
                b"HTTP/1.1 200 OK\r\nETag: \"mock-etag-1\"\r\nx-amz-version-id: ver-001\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
            }
            "GET" if query.contains("list-type=2") => {
                let prefix_val = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("prefix="))
                    .unwrap_or("")
                    .replace("%2F", "/");
                let mut matching: Vec<String> = guard
                    .objects
                    .keys()
                    .filter(|k| k.starts_with(&prefix_val))
                    .cloned()
                    .collect();
                matching.sort();

                let mut xml = String::from("<ListBucketResult>");
                if !query.contains("continuation-token=") && matching.len() > 1 {
                    let first = &matching[0];
                    xml.push_str("<IsTruncated>true</IsTruncated>");
                    xml.push_str("<NextContinuationToken>page-2</NextContinuationToken>");
                    xml.push_str(&format!("<Contents><Key>{first}</Key></Contents>"));
                } else if query.contains("continuation-token=page-2") && matching.len() > 1 {
                    xml.push_str("<IsTruncated>false</IsTruncated>");
                    for k in &matching[1..] {
                        xml.push_str(&format!("<Contents><Key>{k}</Key></Contents>"));
                    }
                } else {
                    xml.push_str("<IsTruncated>false</IsTruncated>");
                    for k in &matching {
                        xml.push_str(&format!("<Contents><Key>{k}</Key></Contents>"));
                    }
                }
                xml.push_str("</ListBucketResult>");
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                    xml.len()
                )
                .into_bytes()
            }
            "GET" => {
                if let Some(bytes) = guard.objects.get(&key_part) {
                    let mut out = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        bytes.len()
                    )
                    .into_bytes();
                    out.extend_from_slice(bytes);
                    out
                } else {
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_vec()
                }
            }
            _ => {
                b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_vec()
            }
        }
    };

    stream.write_all(&response)?;
    stream.flush()?;
    Ok(())
}

fn spawn_plain_mock_s3(
    max_requests: usize,
) -> TestResult<(String, Arc<Mutex<MockS3State>>, thread::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let state = Arc::new(Mutex::new(MockS3State {
        requests: Vec::new(),
        objects: BTreeMap::new(),
    }));
    let state_clone = Arc::clone(&state);
    let handle = thread::spawn(move || {
        for _ in 0..max_requests {
            if let Ok((stream, _)) = listener.accept() {
                let _ = handle_mock_s3(stream, &state_clone);
            }
        }
    });
    Ok((format!("http://127.0.0.1:{}", addr.port()), state, handle))
}

fn generate_ephemeral_tls_server() -> TestResult<(PathBuf, String, SslAcceptor)> {
    let rsa = Rsa::generate(2048)?;
    let pkey = PKey::from_rsa(rsa)?;

    let mut name_builder = X509NameBuilder::new()?;
    name_builder.append_entry_by_text("CN", "127.0.0.1")?;
    let name = name_builder.build();

    let mut x509_builder = X509::builder()?;
    x509_builder.set_version(2)?;
    let mut serial = BigNum::new()?;
    serial.rand(64, MsbOption::MAYBE_ZERO, false)?;
    let serial_asn1 = serial.to_asn1_integer()?;
    x509_builder.set_serial_number(&serial_asn1)?;
    x509_builder.set_subject_name(&name)?;
    x509_builder.set_issuer_name(&name)?;
    x509_builder.set_pubkey(&pkey)?;
    let not_before = Asn1Time::days_from_now(0)?;
    let not_after = Asn1Time::days_from_now(7)?;
    x509_builder.set_not_before(&not_before)?;
    x509_builder.set_not_after(&not_after)?;

    let bc = BasicConstraints::new().ca().build()?;
    x509_builder.append_extension(bc)?;
    let san = SubjectAlternativeName::new()
        .ip("127.0.0.1")
        .build(&x509_builder.x509v3_context(None, None))?;
    x509_builder.append_extension(san)?;
    x509_builder.sign(&pkey, MessageDigest::sha256())?;
    let cert = x509_builder.build();

    let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let ca_path = std::env::temp_dir().join(format!("atago_auditor_s3_ca_{unique}.pem"));
    std::fs::write(&ca_path, cert.to_pem()?)?;

    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
    acceptor.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    acceptor.set_private_key(&pkey)?;
    acceptor.set_certificate(&cert)?;
    acceptor.check_private_key()?;

    Ok((ca_path, "atago_tls_test".to_owned(), acceptor.build()))
}

#[test]
fn payload_48_byte_contract_and_endpoint_validation() -> TestResult {
    let tenant_id = [0x44u8; UUID_LEN];
    let head_hash = [0x77u8; HASH_LEN];
    let payload = encode_worm_anchor_payload(&tenant_id, &head_hash);
    assert_eq!(payload.len(), WORM_ANCHOR_PAYLOAD_LEN);
    assert_eq!(decode_worm_anchor_payload(&payload, &tenant_id)?, head_hash);

    let err_len = decode_worm_anchor_payload(&payload[..47], &tenant_id)
        .err()
        .ok_or("expected length violation")?;
    assert!(matches!(
        err_len,
        AuditorError::WormContinuityViolation { .. }
    ));

    let err_tenant = decode_worm_anchor_payload(&payload, &[0x45u8; UUID_LEN])
        .err()
        .ok_or("expected tenant mismatch")?;
    assert!(matches!(
        err_tenant,
        AuditorError::WormContinuityViolation { .. }
    ));

    // HTTP polos non-loopback wajib ditolak
    let bad_store = S3SigV4WormAnchorStore::new(S3EndpointConfig {
        endpoint_url: "http://s3.ap-southeast-1.amazonaws.com".to_owned(),
        region: "ap-southeast-1".to_owned(),
        bucket: "atago-worm".to_owned(),
        key_prefix: "prod".to_owned(),
        access_key_id: "AKIAEXAMPLE".to_owned(),
        secret_access_key: Zeroizing::new("secret-key".to_owned()),
        session_token: None,
        ca_cert_path: None,
        url_style: S3UrlStyle::PathStyle,
        security_profile: WormSecurityProfile::default(),
    });
    assert!(matches!(
        bad_store,
        Err(AuditorError::InvalidArgument { .. })
    ));
    Ok(())
}

#[test]
fn sigv4_strict_kms_object_lock_pagination_and_anti_rewrite() -> TestResult {
    // 2 PUT + 2 paginated ListObjectsV2 GET + 2 GetObject GET = 6 requests
    let (url, state, handle) = spawn_plain_mock_s3(6)?;
    let store = S3SigV4WormAnchorStore::new(S3EndpointConfig {
        endpoint_url: url,
        region: "ap-southeast-3".to_owned(),
        bucket: "atago-audit-worm".to_owned(),
        key_prefix: "warung".to_owned(),
        access_key_id: "AKIA_AUDIT_TEST".to_owned(),
        secret_access_key: Zeroizing::new("test-secret-access-key-01".to_owned()),
        session_token: None,
        ca_cert_path: None,
        url_style: S3UrlStyle::PathStyle,
        security_profile: WormSecurityProfile::StrictAwsKmsObjectLock {
            kms_key_id: Some("arn:aws:kms:ap-southeast-3:111122223333:key/abc".to_owned()),
            lock_mode: ObjectLockMode::Compliance,
            retain_days: DEFAULT_WORM_RETAIN_DAYS,
        },
    })?;

    let tenant_id = [0x19u8; UUID_LEN];
    let h1 = [0xa1u8; HASH_LEN];
    let h2 = [0xb2u8; HASH_LEN];
    let k1 = format_worm_object_key("warung", &tenant_id, 1, 100, &h1)?;
    let k2 = format_worm_object_key("warung", &tenant_id, 2, 200, &h2)?;

    let r1 = store.put_anchor(&k1, &encode_worm_anchor_payload(&tenant_id, &h1))?;
    assert_eq!(r1.etag.as_deref(), Some("\"mock-etag-1\""));
    assert_eq!(r1.version_id.as_deref(), Some("ver-001"));
    let _r2 = store.put_anchor(&k2, &encode_worm_anchor_payload(&tenant_id, &h2))?;

    let mut verified_map = BTreeMap::new();
    verified_map.insert(h1, 1i64);
    verified_map.insert(h2, 2i64);
    let report = AuditReport {
        tenant_id,
        total_ledger_events: 2,
        offline_vault_events: 2,
        web_virtual_terminal_events: 0,
        parked_device_events: 0,
        last_seq: 2,
        head_event_id: Some([0x22u8; UUID_LEN]),
        head_event_hash: h2,
        verified_event_seq_by_hash: verified_map.clone(),
    };
    let count = verify_worm_anchors_against_report(&store, "warung", &report)?;
    assert_eq!(count, 2);

    handle.join().map_err(|_| "mock server thread failed")?;
    let guard = state.lock().map_err(|_| "mutex poisoned")?;
    let put_req = &guard.requests[0];
    assert_eq!(put_req.method, "PUT");
    assert_eq!(put_req.body.len(), WORM_ANCHOR_PAYLOAD_LEN);
    assert_eq!(
        put_req
            .headers
            .get("x-amz-server-side-encryption")
            .map(String::as_str),
        Some("aws:kms")
    );
    assert_eq!(
        put_req
            .headers
            .get("x-amz-object-lock-mode")
            .map(String::as_str),
        Some("COMPLIANCE")
    );
    assert!(put_req.headers.contains_key("content-md5"));
    assert!(put_req
        .headers
        .contains_key("x-amz-object-lock-retain-until-date"));
    assert!(put_req
        .headers
        .get("authorization")
        .map(|s| s.starts_with("AWS4-HMAC-SHA256 Credential=AKIA_AUDIT_TEST/"))
        .unwrap_or(false));
    Ok(())
}

#[test]
fn tls13_loopback_s3_put_and_get_roundtrip() -> TestResult {
    let (ca_path, _, acceptor) = generate_ephemeral_tls_server()?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let state = Arc::new(Mutex::new(MockS3State {
        requests: Vec::new(),
        objects: BTreeMap::new(),
    }));
    let state_clone = Arc::clone(&state);

    let handle = thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((tcp, _)) = listener.accept() {
                let stream_res = acceptor.accept(tcp);
                if let Ok(tls_stream) = stream_res {
                    let _ = handle_mock_s3(tls_stream, &state_clone);
                }
            }
        }
    });

    let store = S3SigV4WormAnchorStore::new(S3EndpointConfig {
        endpoint_url: format!("https://127.0.0.1:{port}"),
        region: "us-east-1".to_owned(),
        bucket: "atago-tls-worm".to_owned(),
        key_prefix: "anchors".to_owned(),
        access_key_id: "AKIA_TLS".to_owned(),
        secret_access_key: Zeroizing::new("tls-secret-key".to_owned()),
        session_token: None,
        ca_cert_path: Some(ca_path.clone()),
        url_style: S3UrlStyle::PathStyle,
        security_profile: WormSecurityProfile::S3Compatible {
            sse_aes256: true,
            object_lock: None,
        },
    })?;

    let tenant_id = [0x88u8; UUID_LEN];
    let head = [0x99u8; HASH_LEN];
    let key = format_worm_object_key("anchors", &tenant_id, 1, 500, &head)?;
    let expected = encode_worm_anchor_payload(&tenant_id, &head);
    let _ = store.put_anchor(&key, &expected)?;
    let fetched = store.get_anchor(&key)?;
    assert_eq!(fetched, expected);

    let _ = handle.join();
    let _ = std::fs::remove_file(&ca_path);
    Ok(())
}
