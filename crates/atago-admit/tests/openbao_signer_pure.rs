//! Unit tests for `OpenBaoSealSigner` and CLI OpenBao wiring (Step 6G-5a, ADR-0102).

use std::sync::{Arc, Mutex};

use atago_admit::cli::{parse_cli_args, CliOutcome, CliParseError};
use atago_admit::error::WorkerError;
use atago_admit::openbao_seal_signer::{
    load_openbao_config, parse_openbao_url, parse_transit_signature_response, EndpointScheme,
    OpenBaoConfig, OpenBaoEndpoint, OpenBaoInitError, OpenBaoSealSigner, TransitHttpTransport,
    TransitTransportError,
};
use atago_admit::signer::SealSigner;
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct RecordedCall {
    connect_target: String,
    request_path: String,
    token: String,
    body: String,
}

struct MockTransport {
    response: Result<String, TransitTransportError>,
    last_call: Arc<Mutex<Option<RecordedCall>>>,
}

impl MockTransport {
    fn ok(body: &str) -> (Self, Arc<Mutex<Option<RecordedCall>>>) {
        let recorded = Arc::new(Mutex::new(None));
        (
            Self {
                response: Ok(body.to_owned()),
                last_call: Arc::clone(&recorded),
            },
            recorded,
        )
    }

    fn err(err: TransitTransportError) -> Self {
        Self {
            response: Err(err),
            last_call: Arc::new(Mutex::new(None)),
        }
    }
}

impl TransitHttpTransport for MockTransport {
    fn post_sign(
        &self,
        endpoint: &OpenBaoEndpoint,
        request_path: &str,
        token: &str,
        body_json: &str,
    ) -> Result<String, TransitTransportError> {
        if let Ok(mut guard) = self.last_call.lock() {
            *guard = Some(RecordedCall {
                connect_target: endpoint.connect_target.clone(),
                request_path: request_path.to_owned(),
                token: token.to_owned(),
                body: body_json.to_owned(),
            });
        }
        self.response.clone()
    }
}

#[test]
fn validates_loopback_urls_and_rejects_remote_http() -> TestResult {
    assert_eq!(
        parse_openbao_url("http://10.0.0.5:8200").err(),
        Some(OpenBaoInitError::InsecureRemoteOrHttpsNotYetEnabled)
    );
    assert_eq!(
        parse_openbao_url("http://127.0.0.1:8200/v1").err(),
        Some(OpenBaoInitError::InvalidEndpointUrl)
    );

    let ipv4 = parse_openbao_url("http://127.0.0.1:8200/")?;
    assert_eq!(ipv4.connect_target, "127.0.0.1:8200");

    let ipv6 = parse_openbao_url("http://[::1]:8200")?;
    assert_eq!(ipv6.connect_target, "[::1]:8200");

    let localhost = parse_openbao_url("http://localhost:8200")?;
    assert_eq!(localhost.host_header, "localhost:8200");
    Ok(())
}

#[test]
fn validates_token_file_and_redacts_secret_in_debug() -> TestResult {
    let tmp = std::env::temp_dir().join(format!("atago-bao-pure-{}", std::process::id()));
    std::fs::create_dir_all(&tmp)?;

    let empty_path = tmp.join("empty.txt");
    std::fs::write(&empty_path, "\n")?;
    assert_eq!(
        load_openbao_config(
            "http://127.0.0.1:8200",
            None,
            "seal-prod-v1",
            &empty_path,
            None
        )
        .err(),
        Some(OpenBaoInitError::InvalidTokenFile)
    );

    let multi_path = tmp.join("multi.txt");
    std::fs::write(&multi_path, "hvs.line1\nhvs.line2\n")?;
    assert_eq!(
        load_openbao_config(
            "http://127.0.0.1:8200",
            None,
            "seal-prod-v1",
            &multi_path,
            None
        )
        .err(),
        Some(OpenBaoInitError::InvalidTokenFile)
    );

    let valid_path = tmp.join("valid.txt");
    std::fs::write(&valid_path, "hvs.super-secret-token\n")?;
    let cfg = load_openbao_config(
        "http://127.0.0.1:8200",
        Some("custom_transit"),
        "seal-prod-v1",
        &valid_path,
        None,
    )?;
    assert_eq!(cfg.mount, "custom_transit");
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("hvs.super-secret-token"));

    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

#[test]
fn signs_147_byte_preimage_and_decodes_64_byte_signature() -> TestResult {
    let b64_64_bytes =
        "q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urqw==";
    let mock_json = format!(
        r#"{{"request_id":"req-1","data":{{"key_version":1,"signature":"vault:v1:{b64_64_bytes}"}}}}"#
    );

    let (transport, recorded) = MockTransport::ok(&mock_json);
    let cfg = OpenBaoConfig {
        endpoint: OpenBaoEndpoint {
            scheme: EndpointScheme::Http,
            connect_target: "127.0.0.1:8200".to_owned(),
            host_header: "127.0.0.1:8200".to_owned(),
            tls_server_name: "127.0.0.1".to_owned(),
        },
        mount: "transit".to_owned(),
        key_id: "seal-prod-v1".to_owned(),
        token: Zeroizing::new("hvs.secret-token".to_owned()),
    };
    let signer = OpenBaoSealSigner::with_transport(cfg, transport);
    assert_eq!(signer.key_id(), "seal-prod-v1");

    let max_preimage = [0x5Au8; 147];
    let sig = signer.sign_seal(&max_preimage)?;
    assert_eq!(sig, [0xABu8; 64]);

    let guard = recorded.lock().map_err(|_| "mutex poisoned")?;
    let call = guard.as_ref().ok_or("panggilan transport tidak tercatat")?;
    assert_eq!(call.connect_target, "127.0.0.1:8200");
    assert_eq!(call.request_path, "/v1/transit/sign/seal-prod-v1");
    assert_eq!(call.token, "hvs.secret-token");
    assert!(call.body.starts_with(r#"{"input":""#));
    assert!(call.body.ends_with(r#"","prehashed":false}"#));
    Ok(())
}

#[test]
fn rejects_malformed_or_wrong_length_transit_signatures() {
    let b64_63_bytes =
        "q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6ur";
    let short_json = format!(r#"{{"data":{{"signature":"vault:v1:{b64_63_bytes}"}}}}"#);
    assert_eq!(parse_transit_signature_response(&short_json), None);

    let no_prefix = r#"{"data":{"signature":"q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urqw=="}}"#;
    assert_eq!(parse_transit_signature_response(no_prefix), None);
}

#[test]
fn maps_transport_failure_to_seal_signer_unavailable() {
    let cfg = OpenBaoConfig {
        endpoint: OpenBaoEndpoint {
            scheme: EndpointScheme::Http,
            connect_target: "127.0.0.1:8200".to_owned(),
            host_header: "127.0.0.1:8200".to_owned(),
            tls_server_name: "127.0.0.1".to_owned(),
        },
        mount: "transit".to_owned(),
        key_id: "seal-prod-v1".to_owned(),
        token: Zeroizing::new("hvs.secret-token".to_owned()),
    };
    let signer = OpenBaoSealSigner::with_transport(
        cfg,
        MockTransport::err(TransitTransportError::HttpStatus { status: 403 }),
    );
    assert_eq!(
        signer.sign_seal(b"ATAGO_ADMIT_SEAL_V1:test"),
        Err(WorkerError::SealSignerUnavailable)
    );
}

#[test]
fn cli_validates_openbao_flags_and_rejects_mixing_with_test_key() -> TestResult {
    let base = [
        "atago-admit",
        "--config",
        "/etc/atago/worker.conf",
        "--owner-keys",
        "/etc/atago/owner.keys",
        "--db-host",
        "127.0.0.1",
        "--db-name",
        "atago",
        "--db-user",
        "atago_admit",
    ];

    let missing_token = parse_cli_args(
        base.iter()
            .chain(&["--openbao-url", "http://127.0.0.1:8200"])
            .map(|s| (*s).to_owned()),
    );
    assert_eq!(
        missing_token.err(),
        Some(CliParseError::MissingRequiredFlag {
            flag: "--openbao-token-file"
        })
    );

    let conflict = parse_cli_args(
        base.iter()
            .chain(&[
                "--openbao-url",
                "http://127.0.0.1:8200",
                "--openbao-token-file",
                "/run/secrets/bao.tok",
                "--test-seal-key-file",
                "/tmp/seed.hex",
            ])
            .map(|s| (*s).to_owned()),
    );
    assert_eq!(conflict.err(), Some(CliParseError::ConflictingSealSigners));

    let valid = parse_cli_args(
        base.iter()
            .chain(&[
                "--openbao-url",
                "http://127.0.0.1:8200",
                "--openbao-token-file",
                "/run/secrets/bao.tok",
            ])
            .map(|s| (*s).to_owned()),
    )?;
    assert!(matches!(valid, CliOutcome::Parsed(_)));
    Ok(())
}
