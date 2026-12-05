//! Store roster signing port and OpenBao Transit adapter (Fase 12A B3-Server, ADR-0143).
//!
//! The server never holds the roster private key: production signing is delegated to a KMS.
//! The HTTP/TLS client is the one already used by the virtual terminal signer (`vt_signer`).

use std::path::Path;

use atago_core::constants::ED25519_SIG_LEN;

use crate::api_error::ServerError;
use crate::vt_signer::{
    encode_base64_standard, load_openbao_vt_config, parse_vt_transit_signature,
    validate_vt_mtls_crl_params, OpenBaoVtConfig, SelectedVtTransport, TcpVtTransport,
    TlsVtTransport, VtSignerInitError, VtTlsPaths, VtTransitTransport,
};

/// Default OpenBao Transit key name holding the store roster Ed25519 signing key.
pub const DEFAULT_ROSTER_TRANSIT_KEY: &str = "atago-store-roster-ed25519";

/// Signs the store roster preimage (`ATAGO_STORE_ROSTER_V1:` followed by the unsigned body CBOR).
pub trait StoreRosterSigner: Send + Sync + 'static {
    /// Returns the 64-byte Ed25519 signature over `preimage`, or `RosterSignerUnavailable`.
    fn sign_roster(&self, preimage: &[u8]) -> Result<[u8; ED25519_SIG_LEN], ServerError>;
}

/// OpenBao Transit adapter for `StoreRosterSigner`.
pub struct OpenBaoStoreRosterSigner<T: VtTransitTransport = SelectedVtTransport> {
    config: OpenBaoVtConfig,
    key_name: String,
    transport: T,
}

impl OpenBaoStoreRosterSigner<SelectedVtTransport> {
    /// Builds the signer from CLI-style paths; `https://` requires a CA certificate.
    pub fn from_paths(
        base_url: &str,
        mount: Option<&str>,
        key_name: Option<&str>,
        token_path: &Path,
        tls: VtTlsPaths<'_>,
    ) -> Result<Self, VtSignerInitError> {
        let config =
            load_openbao_vt_config(base_url, mount, None, None, None, token_path, tls.ca_cert)?;
        validate_vt_mtls_crl_params(config.endpoint.scheme, tls.mtls_crl)?;
        let transport = match tls.ca_cert {
            Some(ca) => SelectedVtTransport::Tls(TlsVtTransport::new_with_mtls(ca, tls.mtls_crl)?),
            None => SelectedVtTransport::Tcp(TcpVtTransport),
        };
        let name = key_name.unwrap_or(DEFAULT_ROSTER_TRANSIT_KEY);
        Self::with_transport(config, name.to_owned(), transport)
    }
}

impl<T: VtTransitTransport> OpenBaoStoreRosterSigner<T> {
    /// Builds the signer over an explicit transport; rejects unsafe Transit key names.
    pub fn with_transport(
        config: OpenBaoVtConfig,
        key_name: String,
        transport: T,
    ) -> Result<Self, VtSignerInitError> {
        if !is_valid_transit_key_name(&key_name) {
            return Err(VtSignerInitError::InvalidMountOrPrefix);
        }
        Ok(Self {
            config,
            key_name,
            transport,
        })
    }
}

/// Whether `value` is a safe OpenBao Transit key name (ASCII alphanumerics, `-` and `_`).
pub fn is_valid_transit_key_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl<T: VtTransitTransport + 'static> StoreRosterSigner for OpenBaoStoreRosterSigner<T> {
    fn sign_roster(&self, preimage: &[u8]) -> Result<[u8; ED25519_SIG_LEN], ServerError> {
        let path = format!("/v1/{}/sign/{}", self.config.mount, self.key_name);
        let input = encode_base64_standard(preimage);
        let body = format!(r#"{{"input":"{input}","prehashed":false}}"#);
        let reply = self
            .transport
            .post_sign(&self.config.endpoint, &path, &self.config.token, &body)
            .map_err(|_| ServerError::RosterSignerUnavailable)?;
        let raw = parse_vt_transit_signature(&reply, ED25519_SIG_LEN)
            .ok_or(ServerError::RosterSignerUnavailable)?;
        <[u8; ED25519_SIG_LEN]>::try_from(raw.as_slice())
            .map_err(|_| ServerError::RosterSignerUnavailable)
    }
}
