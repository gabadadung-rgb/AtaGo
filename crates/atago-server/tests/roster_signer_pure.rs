#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::float_arithmetic,
    clippy::fallible_impl_from
)]

//! Unit tests for the OpenBao Transit store roster signer (Fase 12A B3-Server, ADR-0143).

use std::sync::{Arc, Mutex};

use atago_server::api_error::ServerError;
use atago_server::roster_signer::{
    OpenBaoStoreRosterSigner, StoreRosterSigner, DEFAULT_ROSTER_TRANSIT_KEY,
};
use atago_server::vt_signer::{
    encode_base64_standard, parse_vt_openbao_url, OpenBaoVtConfig, VtOpenBaoEndpoint,
    VtSignerInitError, VtTransitTransport, VtTransitTransportError, DEFAULT_ACTOR_ED25519_PREFIX,
    DEFAULT_DEVICE_ED25519_PREFIX, DEFAULT_DEVICE_MLDSA65_PREFIX, DEFAULT_VT_TRANSIT_MOUNT,
};
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type CallLog = Arc<Mutex<Vec<(String, String, String)>>>;

const PREIMAGE: &[u8] = b"ATAGO_STORE_ROSTER_V1:unit-test-body";
const FIXED_MESSAGE: &[u8] = b"mock-transit-signed-message";
const TEST_TOKEN: &str = "s.test-token";
const TEST_ENDPOINT: &str = "http://127.0.0.1:8200";
const TEST_KEY_SEED: [u8; 32] = [0x3C; 32];
const SHORT_SIGNATURE: [u8; 32] = [0x5A; 32];

#[derive(Clone, Copy)]
enum Behavior {
    Sign,
    NetworkFailure,
    ShortSignature,
}

struct MockTransit {
    key: SigningKey,
    behavior: Behavior,
    calls: CallLog,
}

fn transit_reply(signature: &[u8]) -> String {
    format!(
        r#"{{"data":{{"signature":"vault:v1:{}"}}}}"#,
        encode_base64_standard(signature)
    )
}

impl VtTransitTransport for MockTransit {
    fn post_sign(
        &self,
        _endpoint: &VtOpenBaoEndpoint,
        request_path: &str,
        token: &str,
        body_json: &str,
    ) -> Result<String, VtTransitTransportError> {
        if let Ok(mut log) = self.calls.lock() {
            log.push((
                request_path.to_owned(),
                token.to_owned(),
                body_json.to_owned(),
            ));
        }
        match self.behavior {
            Behavior::NetworkFailure => Err(VtTransitTransportError::NetworkOrTimeout),
            Behavior::Sign => Ok(transit_reply(&self.key.sign(FIXED_MESSAGE).to_bytes())),
            Behavior::ShortSignature => Ok(transit_reply(&SHORT_SIGNATURE)),
        }
    }
}

fn test_config() -> Result<OpenBaoVtConfig, VtSignerInitError> {
    Ok(OpenBaoVtConfig {
        endpoint: parse_vt_openbao_url(TEST_ENDPOINT)?,
        mount: DEFAULT_VT_TRANSIT_MOUNT.to_owned(),
        device_ed25519_prefix: DEFAULT_DEVICE_ED25519_PREFIX.to_owned(),
        device_mldsa65_prefix: DEFAULT_DEVICE_MLDSA65_PREFIX.to_owned(),
        actor_ed25519_prefix: DEFAULT_ACTOR_ED25519_PREFIX.to_owned(),
        token: Zeroizing::new(TEST_TOKEN.to_owned()),
    })
}

fn mock(behavior: Behavior) -> (MockTransit, CallLog, [u8; 64]) {
    let key = SigningKey::from_bytes(&TEST_KEY_SEED);
    let expected = key.sign(FIXED_MESSAGE).to_bytes();
    let calls: CallLog = Arc::new(Mutex::new(Vec::new()));
    let transport = MockTransit {
        key,
        behavior,
        calls: Arc::clone(&calls),
    };
    (transport, calls, expected)
}

fn signer_for(
    behavior: Behavior,
) -> Result<(OpenBaoStoreRosterSigner<MockTransit>, CallLog, [u8; 64]), VtSignerInitError> {
    let (transport, calls, expected) = mock(behavior);
    let signer = OpenBaoStoreRosterSigner::with_transport(
        test_config()?,
        DEFAULT_ROSTER_TRANSIT_KEY.to_owned(),
        transport,
    )?;
    Ok((signer, calls, expected))
}

#[test]
fn signs_preimage_through_transit_with_expected_request() -> TestResult {
    let (signer, calls, expected) = signer_for(Behavior::Sign)?;
    assert_eq!(signer.sign_roster(PREIMAGE), Ok(expected));

    let log = calls.lock().map_err(|_| "mutex panggilan rusak")?;
    let expected_path = format!("/v1/{DEFAULT_VT_TRANSIT_MOUNT}/sign/{DEFAULT_ROSTER_TRANSIT_KEY}");
    let expected_body = format!(
        r#"{{"input":"{}","prehashed":false}}"#,
        encode_base64_standard(PREIMAGE)
    );
    assert_eq!(
        log.as_slice(),
        [(expected_path, TEST_TOKEN.to_owned(), expected_body)]
    );
    Ok(())
}

#[test]
fn network_failure_maps_to_roster_signer_unavailable() -> TestResult {
    let (signer, _, _) = signer_for(Behavior::NetworkFailure)?;
    assert_eq!(
        signer.sign_roster(PREIMAGE),
        Err(ServerError::RosterSignerUnavailable)
    );
    Ok(())
}

#[test]
fn wrong_signature_length_is_rejected() -> TestResult {
    let (signer, _, _) = signer_for(Behavior::ShortSignature)?;
    assert_eq!(
        signer.sign_roster(PREIMAGE),
        Err(ServerError::RosterSignerUnavailable)
    );
    Ok(())
}

#[test]
fn invalid_transit_key_names_are_rejected() -> TestResult {
    for name in ["", "bad/name", "has space"] {
        let (transport, _, _) = mock(Behavior::Sign);
        let built =
            OpenBaoStoreRosterSigner::with_transport(test_config()?, name.to_owned(), transport);
        assert!(matches!(
            built,
            Err(VtSignerInitError::InvalidMountOrPrefix)
        ));
    }
    Ok(())
}
