//! `--roster-kms-*` CLI options for the store roster signer (Fase 12A B3-Server, ADR-0143).
//!
//! Kept apart from the virtual terminal KMS options: the roster key has its own OpenBao
//! Transit key and token, so one leaked token cannot sign both.

use std::fmt::Display;
use std::path::PathBuf;
use std::sync::Arc;

use crate::cli::{next_arg_value, set_unique_path, set_unique_string, ServerCliParseError};
use crate::http_transport::ServerAppState;
use crate::roster_signer::{
    is_valid_transit_key_name, OpenBaoStoreRosterSigner, StoreRosterSigner,
};
use crate::tls_server::{PostgresApiConnector, StartupConfigError};
use crate::vt_signer::{
    load_openbao_vt_config, parse_vt_mtls_crl_params, validate_vt_mtls_crl_params, VtMtlsCrlParams,
    VtTlsPaths,
};

/// Common prefix of every roster KMS flag.
pub const FLAG_ROSTER_KMS_PREFIX: &str = "--roster-kms-";
const FLAG_URL: &str = "--roster-kms-url";
const FLAG_TOKEN_FILE: &str = "--roster-kms-token-file";
const FLAG_CA_CERT: &str = "--roster-kms-ca-cert";
const FLAG_CRL: &str = "--roster-kms-crl";
const FLAG_CLIENT_CERT: &str = "--roster-kms-client-cert";
const FLAG_CLIENT_KEY: &str = "--roster-kms-client-key";
const FLAG_MOUNT: &str = "--roster-kms-mount";
const FLAG_KEY: &str = "--roster-kms-key";

const MSG_TLS_REQUIRED: &str =
    "opsi roster KMS memerlukan TLS pada server (bukan HTTP loopback polos)";
const MSG_BAD_KEY_NAME: &str = "nama kunci Transit hanya boleh huruf, angka, '-' dan '_'";
const MSG_STARTUP_PREFIX: &str = "roster:";

/// Validated `--roster-kms-*` configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterKmsCliConfig {
    pub url: String,
    pub token_file: PathBuf,
    pub ca_cert: Option<PathBuf>,
    pub mtls_crl: VtMtlsCrlParams,
    pub mount: Option<String>,
    pub key_name: Option<String>,
}

/// Raw flag values collected while parsing, before validation.
#[derive(Default)]
pub(crate) struct RosterKmsRaw {
    url: Option<String>,
    token_file: Option<PathBuf>,
    ca_cert: Option<PathBuf>,
    crl: Option<PathBuf>,
    client_cert: Option<PathBuf>,
    client_key: Option<PathBuf>,
    mount: Option<String>,
    key_name: Option<String>,
}

impl RosterKmsRaw {
    fn any_set(&self) -> bool {
        self.url.is_some()
            || self.token_file.is_some()
            || self.ca_cert.is_some()
            || self.crl.is_some()
            || self.client_cert.is_some()
            || self.client_key.is_some()
            || self.mount.is_some()
            || self.key_name.is_some()
    }
}

fn path_slot<'a>(
    raw: &'a mut RosterKmsRaw,
    flag: &str,
) -> Option<(&'static str, &'a mut Option<PathBuf>)> {
    match flag {
        FLAG_TOKEN_FILE => Some((FLAG_TOKEN_FILE, &mut raw.token_file)),
        FLAG_CA_CERT => Some((FLAG_CA_CERT, &mut raw.ca_cert)),
        FLAG_CRL => Some((FLAG_CRL, &mut raw.crl)),
        FLAG_CLIENT_CERT => Some((FLAG_CLIENT_CERT, &mut raw.client_cert)),
        FLAG_CLIENT_KEY => Some((FLAG_CLIENT_KEY, &mut raw.client_key)),
        _ => None,
    }
}

fn string_slot<'a>(
    raw: &'a mut RosterKmsRaw,
    flag: &str,
) -> Option<(&'static str, &'a mut Option<String>)> {
    match flag {
        FLAG_URL => Some((FLAG_URL, &mut raw.url)),
        FLAG_MOUNT => Some((FLAG_MOUNT, &mut raw.mount)),
        FLAG_KEY => Some((FLAG_KEY, &mut raw.key_name)),
        _ => None,
    }
}

/// Consumes one `--roster-kms-*` flag and its value from `iter`.
pub(crate) fn take_roster_flag<I>(
    raw: &mut RosterKmsRaw,
    flag: &str,
    iter: &mut I,
) -> Result<(), ServerCliParseError>
where
    I: Iterator<Item = String>,
{
    if let Some((name, slot)) = path_slot(raw, flag) {
        return set_unique_path(slot, name, next_arg_value(iter, name)?);
    }
    if let Some((name, slot)) = string_slot(raw, flag) {
        return set_unique_string(slot, name, next_arg_value(iter, name)?);
    }
    Err(ServerCliParseError::UnknownFlag {
        flag: flag.to_owned(),
    })
}

fn invalid<E: Display>(err: E) -> ServerCliParseError {
    ServerCliParseError::RosterKmsConfigInvalid {
        message: err.to_string(),
    }
}

/// Validates the collected roster flags; `None` when no roster flag was given.
pub(crate) fn finish_roster_kms(
    raw: RosterKmsRaw,
    insecure_http: bool,
) -> Result<Option<RosterKmsCliConfig>, ServerCliParseError> {
    if !raw.any_set() {
        return Ok(None);
    }
    if insecure_http {
        return Err(invalid(MSG_TLS_REQUIRED));
    }
    let url = raw
        .url
        .ok_or(ServerCliParseError::MissingRequiredFlag { flag: FLAG_URL })?;
    let token_file = raw
        .token_file
        .ok_or(ServerCliParseError::MissingRequiredFlag {
            flag: FLAG_TOKEN_FILE,
        })?;
    if raw
        .key_name
        .as_deref()
        .is_some_and(|name| !is_valid_transit_key_name(name))
    {
        return Err(invalid(MSG_BAD_KEY_NAME));
    }
    let loaded = load_openbao_vt_config(
        &url,
        raw.mount.as_deref(),
        None,
        None,
        None,
        &token_file,
        raw.ca_cert.as_deref(),
    )
    .map_err(invalid)?;
    let mtls_crl = parse_vt_mtls_crl_params(
        raw.crl.as_deref(),
        raw.client_cert.as_deref(),
        raw.client_key.as_deref(),
    )
    .map_err(invalid)?;
    validate_vt_mtls_crl_params(loaded.endpoint.scheme, &mtls_crl).map_err(invalid)?;
    Ok(Some(RosterKmsCliConfig {
        url,
        token_file,
        ca_cert: raw.ca_cert,
        mtls_crl,
        mount: raw.mount,
        key_name: raw.key_name,
    }))
}

/// Installs the KMS-backed roster signer on `state` when roster flags were given.
pub(crate) fn attach_roster_signer(
    state: ServerAppState<PostgresApiConnector>,
    cfg: Option<&RosterKmsCliConfig>,
) -> Result<ServerAppState<PostgresApiConnector>, StartupConfigError> {
    let Some(cfg) = cfg else {
        return Ok(state);
    };
    let signer = OpenBaoStoreRosterSigner::from_paths(
        &cfg.url,
        cfg.mount.as_deref(),
        cfg.key_name.as_deref(),
        &cfg.token_file,
        VtTlsPaths {
            ca_cert: cfg.ca_cert.as_deref(),
            mtls_crl: &cfg.mtls_crl,
        },
    )
    .map_err(|e| StartupConfigError::VtKmsConfigInvalid {
        message: format!("{MSG_STARTUP_PREFIX} {e}"),
    })?;
    let signer: Arc<dyn StoreRosterSigner> = Arc::new(signer);
    Ok(state.with_roster_signer(signer))
}
