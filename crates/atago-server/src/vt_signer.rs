//! KMS-backed `VirtualTerminalSigner` for `WEB_VIRTUAL_TERMINAL` events (Phase 9B-2, ADR-0129).
//!
//! Signs SAD 4.5 event envelopes via OpenBao Transit (`https://` TLS 1.3 + CA verification,
//! or loopback `http://` strictly for local development/testing) without ever exporting private
//! keys or persisting device/actor secrets on browser storage.

use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atago_core::constants::{ED25519_SIG_LEN, MLDSA65_SIG_LEN, UUID_LEN};
use openssl::ssl::{SslConnector, SslFiletype, SslMethod, SslVerifyMode, SslVersion};
use openssl::x509::store::X509Lookup;
use openssl::x509::verify::X509VerifyFlags;
use openssl::x509::X509Crl;
use zeroize::Zeroizing;

use crate::api_error::ServerError;
use crate::tls_server::STRICT_TLS13_CIPHERSUITES;

pub const DEFAULT_VT_TRANSIT_MOUNT: &str = "transit";
pub const DEFAULT_DEVICE_ED25519_PREFIX: &str = "atago-vt-dev-ed25519";
pub const DEFAULT_DEVICE_MLDSA65_PREFIX: &str = "atago-vt-dev-mldsa65";
pub const DEFAULT_ACTOR_ED25519_PREFIX: &str = "atago-vt-actor-ed25519";
pub const MAX_VT_TRANSIT_RESPONSE_BYTES: usize = 65_536;

const DEFAULT_HTTP_PORT: u16 = 80;
const DEFAULT_HTTPS_PORT: u16 = 443;
const LOOPBACK_HOSTS: [&str; 3] = ["127.0.0.1", "localhost", "::1"];
const MIN_TCP_PORT: u16 = 1;
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(10);
const READ_CHUNK_BYTES: usize = 4_096;
const HEAD_BODY_SEPARATOR: &str = "\r\n\r\n";
const LINE_END: &str = "\r\n";
const HTTP_OK: u16 = 200;
const HEX_RADIX: u32 = 16;
const ROOT_DEPTH: usize = 1;
const DATA_DEPTH: usize = 2;
const MAX_JSON_DEPTH: usize = 16;
const UNICODE_ESCAPE_HEX_DIGITS: usize = 4;
const TAIL_BITS_ONE_BYTE: u8 = 0x0F;
const TAIL_BITS_TWO_BYTES: u8 = 0x03;
const B64_PAD: u8 = b'=';
const SIGNATURE_PREFIX: &str = "vault:v";
const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VtEndpointScheme {
    Http,
    Https,
}

impl VtEndpointScheme {
    const fn default_port(self) -> u16 {
        match self {
            Self::Http => DEFAULT_HTTP_PORT,
            Self::Https => DEFAULT_HTTPS_PORT,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtOpenBaoEndpoint {
    pub scheme: VtEndpointScheme,
    pub connect_target: String,
    pub host_header: String,
    pub tls_server_name: String,
}

#[derive(Clone)]
pub struct OpenBaoVtConfig {
    pub endpoint: VtOpenBaoEndpoint,
    pub mount: String,
    pub device_ed25519_prefix: String,
    pub device_mldsa65_prefix: String,
    pub actor_ed25519_prefix: String,
    pub token: Zeroizing<String>,
}

impl fmt::Debug for OpenBaoVtConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenBaoVtConfig")
            .field("endpoint", &self.endpoint)
            .field("mount", &self.mount)
            .field("device_ed25519_prefix", &self.device_ed25519_prefix)
            .field("device_mldsa65_prefix", &self.device_mldsa65_prefix)
            .field("actor_ed25519_prefix", &self.actor_ed25519_prefix)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VtSignerInitError {
    EmptyBaseUrl,
    InsecureRemoteUrl,
    InvalidEndpointUrl,
    InvalidMountOrPrefix,
    MissingCaCertForHttps,
    UnexpectedCaCertForHttp,
    CaCertLoadFailed { path: String, io_kind: ErrorKind },
    SslConnectorInitFailed,
    TokenReadFailed { io_kind: ErrorKind },
    InvalidTokenFile,
    InvalidWebAuthnOrigin,
    UnpairedClientIdentity,
    UnexpectedMtlsOrCrlForHttp,
    CrlLoadFailed { path: String, io_kind: ErrorKind },
    ClientIdentityLoadFailed { path: String, io_kind: ErrorKind },
}

/// Client identity certificate and private key pair for OpenBao VT mTLS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtClientIdentityParams {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

/// Optional mTLS + CRL parameters for OpenBao VT HTTPS connections (ADR-0131).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VtMtlsCrlParams {
    pub crl_path: Option<PathBuf>,
    pub client_identity: Option<VtClientIdentityParams>,
}

/// Borrowed TLS CA + mTLS/CRL paths for OpenBao VT signer initialization.
#[derive(Debug, Clone, Copy)]
pub struct VtTlsPaths<'a> {
    pub ca_cert: Option<&'a Path>,
    pub mtls_crl: &'a VtMtlsCrlParams,
}

impl fmt::Display for VtSignerInitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyBaseUrl => write!(
                f,
                "Alamat --vt-kms-url tidak boleh kosong. Proses belum dimulai."
            ),
            Self::InsecureRemoteUrl => write!(
                f,
                "Alamat --vt-kms-url dengan http:// hanya diterima untuk loopback; host lain wajib https:// dan --vt-kms-ca-cert. Proses belum dimulai."
            ),
            Self::InvalidEndpointUrl => write!(
                f,
                "Format alamat --vt-kms-url tidak valid. Proses belum dimulai."
            ),
            Self::InvalidMountOrPrefix => write!(
                f,
                "Nama mount atau awalan kunci OpenBao VT hanya boleh berisi huruf/angka ASCII, '-' atau '_'. Proses belum dimulai."
            ),
            Self::MissingCaCertForHttps => write!(
                f,
                "Endpoint --vt-kms-url https:// memerlukan --vt-kms-ca-cert. Proses belum dimulai."
            ),
            Self::UnexpectedCaCertForHttp => write!(
                f,
                "Opsi --vt-kms-ca-cert tidak dapat dipakai dengan endpoint http://. Proses belum dimulai."
            ),
            Self::CaCertLoadFailed { path, io_kind } => write!(
                f,
                "Berkas sertifikat CA KMS VT '{path}' gagal dimuat ({io_kind:?}). Proses belum dimulai."
            ),
            Self::SslConnectorInitFailed => write!(
                f,
                "Konteks klien TLS OpenSSL untuk KMS VT gagal diinisialisasi. Proses belum dimulai."
            ),
            Self::TokenReadFailed { io_kind } => write!(
                f,
                "Berkas token KMS VT gagal dibaca ({io_kind:?}). Proses belum dimulai."
            ),
            Self::InvalidTokenFile => write!(
                f,
                "Berkas token KMS VT kosong atau memuat lebih dari satu baris. Proses belum dimulai."
            ),
            Self::InvalidWebAuthnOrigin => write!(
                f,
                "Nilai --vt-webauthn-origin tidak valid (wajib https:// atau http:// loopback tanpa path/query). Proses belum dimulai."
            ),
            Self::UnpairedClientIdentity => write!(
                f,
                "Opsi --vt-kms-client-cert dan --vt-kms-client-key harus diberikan berpasangan. Proses belum dimulai."
            ),
            Self::UnexpectedMtlsOrCrlForHttp => write!(
                f,
                "Opsi mTLS/CRL VT KMS tidak boleh dipakai pada URL http://. Proses belum dimulai."
            ),
            Self::CrlLoadFailed { path, io_kind } => write!(
                f,
                "Berkas CRL VT KMS '{path}' gagal dimuat ({io_kind:?}). Proses belum dimulai."
            ),
            Self::ClientIdentityLoadFailed { path, io_kind } => write!(
                f,
                "Berkas identitas klien mTLS VT KMS '{path}' gagal dimuat ({io_kind:?}). Proses belum dimulai."
            ),
        }
    }
}

impl std::error::Error for VtSignerInitError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VtTransitTransportError {
    NetworkOrTimeout,
    HttpStatus { status: u16 },
    ResponseTooLarge,
    MalformedHttpResponse,
    TlsHandshakeFailed,
}

pub trait VtTransitTransport: Send + Sync {
    fn post_sign(
        &self,
        endpoint: &VtOpenBaoEndpoint,
        request_path: &str,
        token: &str,
        body_json: &str,
    ) -> Result<String, VtTransitTransportError>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct TcpVtTransport;

impl VtTransitTransport for TcpVtTransport {
    fn post_sign(
        &self,
        endpoint: &VtOpenBaoEndpoint,
        request_path: &str,
        token: &str,
        body_json: &str,
    ) -> Result<String, VtTransitTransportError> {
        if endpoint.scheme != VtEndpointScheme::Http {
            return Err(VtTransitTransportError::NetworkOrTimeout);
        }
        let mut stream = connect_tcp(&endpoint.connect_target)?;
        exchange(&mut stream, endpoint, request_path, token, body_json)
    }
}

pub struct TlsVtTransport {
    connector: SslConnector,
}

impl TlsVtTransport {
    pub fn new(ca_cert: &Path) -> Result<Self, VtSignerInitError> {
        Self::new_with_mtls(ca_cert, &VtMtlsCrlParams::default())
    }

    pub fn new_with_mtls(
        ca_cert: &Path,
        mtls_crl: &VtMtlsCrlParams,
    ) -> Result<Self, VtSignerInitError> {
        let load_err = |io_kind: ErrorKind| VtSignerInitError::CaCertLoadFailed {
            path: ca_cert.display().to_string(),
            io_kind,
        };
        std::fs::metadata(ca_cert).map_err(|e| load_err(e.kind()))?;
        let mut builder = SslConnector::builder(SslMethod::tls_client())
            .map_err(|_| VtSignerInitError::SslConnectorInitFailed)?;
        builder
            .set_min_proto_version(Some(SslVersion::TLS1_3))
            .map_err(|_| VtSignerInitError::SslConnectorInitFailed)?;
        builder
            .set_max_proto_version(Some(SslVersion::TLS1_3))
            .map_err(|_| VtSignerInitError::SslConnectorInitFailed)?;
        builder
            .set_ciphersuites(STRICT_TLS13_CIPHERSUITES)
            .map_err(|_| VtSignerInitError::SslConnectorInitFailed)?;
        builder.set_verify(SslVerifyMode::PEER);
        builder
            .set_ca_file(ca_cert)
            .map_err(|_| load_err(ErrorKind::InvalidData))?;

        if let Some(crl_path) = mtls_crl.crl_path.as_deref() {
            let Some(path_str) = crl_path.to_str() else {
                return Err(VtSignerInitError::CrlLoadFailed {
                    path: crl_path.display().to_string(),
                    io_kind: ErrorKind::InvalidInput,
                });
            };
            if path_str.as_bytes().contains(&0) {
                return Err(VtSignerInitError::CrlLoadFailed {
                    path: crl_path.display().to_string(),
                    io_kind: ErrorKind::InvalidInput,
                });
            }
            let pem_bytes =
                std::fs::read(crl_path).map_err(|e| VtSignerInitError::CrlLoadFailed {
                    path: crl_path.display().to_string(),
                    io_kind: e.kind(),
                })?;
            let _parsed =
                X509Crl::from_pem(&pem_bytes).map_err(|_| VtSignerInitError::CrlLoadFailed {
                    path: crl_path.display().to_string(),
                    io_kind: ErrorKind::InvalidData,
                })?;
            let store = builder.cert_store_mut();
            let lookup = store
                .add_lookup(X509Lookup::file())
                .map_err(|_| VtSignerInitError::SslConnectorInitFailed)?;
            let loaded = lookup
                .load_crl_file(crl_path, SslFiletype::PEM)
                .map_err(|_| VtSignerInitError::CrlLoadFailed {
                    path: crl_path.display().to_string(),
                    io_kind: ErrorKind::InvalidData,
                })?;
            if loaded <= 0 {
                return Err(VtSignerInitError::CrlLoadFailed {
                    path: crl_path.display().to_string(),
                    io_kind: ErrorKind::InvalidData,
                });
            }
            store
                .set_flags(X509VerifyFlags::CRL_CHECK | X509VerifyFlags::CRL_CHECK_ALL)
                .map_err(|_| VtSignerInitError::SslConnectorInitFailed)?;
        }

        if let Some(identity) = mtls_crl.client_identity.as_ref() {
            std::fs::metadata(&identity.cert_path).map_err(|e| {
                VtSignerInitError::ClientIdentityLoadFailed {
                    path: identity.cert_path.display().to_string(),
                    io_kind: e.kind(),
                }
            })?;
            std::fs::metadata(&identity.key_path).map_err(|e| {
                VtSignerInitError::ClientIdentityLoadFailed {
                    path: identity.key_path.display().to_string(),
                    io_kind: e.kind(),
                }
            })?;
            builder
                .set_certificate_chain_file(&identity.cert_path)
                .map_err(|_| VtSignerInitError::ClientIdentityLoadFailed {
                    path: identity.cert_path.display().to_string(),
                    io_kind: ErrorKind::InvalidData,
                })?;
            builder
                .set_private_key_file(&identity.key_path, SslFiletype::PEM)
                .map_err(|_| VtSignerInitError::ClientIdentityLoadFailed {
                    path: identity.key_path.display().to_string(),
                    io_kind: ErrorKind::InvalidData,
                })?;
            builder.check_private_key().map_err(|_| {
                VtSignerInitError::ClientIdentityLoadFailed {
                    path: identity.key_path.display().to_string(),
                    io_kind: ErrorKind::InvalidData,
                }
            })?;
        }

        Ok(Self {
            connector: builder.build(),
        })
    }
}

impl VtTransitTransport for TlsVtTransport {
    fn post_sign(
        &self,
        endpoint: &VtOpenBaoEndpoint,
        request_path: &str,
        token: &str,
        body_json: &str,
    ) -> Result<String, VtTransitTransportError> {
        if endpoint.scheme != VtEndpointScheme::Https {
            return Err(VtTransitTransportError::NetworkOrTimeout);
        }
        let tcp = connect_tcp(&endpoint.connect_target)?;
        let mut stream = self
            .connector
            .connect(&endpoint.tls_server_name, tcp)
            .map_err(|_| VtTransitTransportError::TlsHandshakeFailed)?;
        exchange(&mut stream, endpoint, request_path, token, body_json)
    }
}

pub enum SelectedVtTransport {
    Tcp(TcpVtTransport),
    Tls(TlsVtTransport),
}

impl VtTransitTransport for SelectedVtTransport {
    fn post_sign(
        &self,
        endpoint: &VtOpenBaoEndpoint,
        request_path: &str,
        token: &str,
        body_json: &str,
    ) -> Result<String, VtTransitTransportError> {
        match self {
            Self::Tcp(t) => t.post_sign(endpoint, request_path, token, body_json),
            Self::Tls(t) => t.post_sign(endpoint, request_path, token, body_json),
        }
    }
}

pub struct VtSigningRequest<'a> {
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub approver_actor_id: Option<[u8; UUID_LEN]>,
    pub device_preimage: &'a [u8],
    pub approve_preimage: Option<&'a [u8]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtSignedSignatures {
    pub sig_ed25519: [u8; ED25519_SIG_LEN],
    pub sig_mldsa65: Vec<u8>,
    pub sig_actor_ed25519: [u8; ED25519_SIG_LEN],
    pub sig_approver_ed25519: Option<[u8; ED25519_SIG_LEN]>,
}

pub trait VirtualTerminalSigner: Send + Sync + 'static {
    fn sign_vt_envelope(
        &self,
        req: &VtSigningRequest<'_>,
    ) -> Result<VtSignedSignatures, ServerError>;
}

pub struct OpenBaoVirtualTerminalSigner<T: VtTransitTransport = SelectedVtTransport> {
    config: OpenBaoVtConfig,
    transport: T,
}

impl OpenBaoVirtualTerminalSigner<SelectedVtTransport> {
    pub fn from_paths(
        base_url: &str,
        mount: Option<&str>,
        device_ed25519_prefix: Option<&str>,
        device_mldsa65_prefix: Option<&str>,
        actor_ed25519_prefix: Option<&str>,
        token_path: &Path,
        ca_cert: Option<&Path>,
    ) -> Result<Self, VtSignerInitError> {
        let default_mtls = VtMtlsCrlParams::default();
        Self::from_paths_with_mtls(
            base_url,
            mount,
            device_ed25519_prefix,
            device_mldsa65_prefix,
            actor_ed25519_prefix,
            token_path,
            VtTlsPaths {
                ca_cert,
                mtls_crl: &default_mtls,
            },
        )
    }

    pub fn from_paths_with_mtls(
        base_url: &str,
        mount: Option<&str>,
        device_ed25519_prefix: Option<&str>,
        device_mldsa65_prefix: Option<&str>,
        actor_ed25519_prefix: Option<&str>,
        token_path: &Path,
        tls: VtTlsPaths<'_>,
    ) -> Result<Self, VtSignerInitError> {
        let cfg = load_openbao_vt_config(
            base_url,
            mount,
            device_ed25519_prefix,
            device_mldsa65_prefix,
            actor_ed25519_prefix,
            token_path,
            tls.ca_cert,
        )?;
        validate_vt_mtls_crl_params(cfg.endpoint.scheme, tls.mtls_crl)?;
        let transport = match tls.ca_cert {
            Some(ca) => SelectedVtTransport::Tls(TlsVtTransport::new_with_mtls(ca, tls.mtls_crl)?),
            None => SelectedVtTransport::Tcp(TcpVtTransport),
        };
        Ok(Self::with_transport(cfg, transport))
    }
}

/// Validates mTLS client cert/key pairing and HTTPS requirement for OpenBao VT signer.
pub fn parse_vt_mtls_crl_params(
    crl: Option<&Path>,
    client_cert: Option<&Path>,
    client_key: Option<&Path>,
) -> Result<VtMtlsCrlParams, VtSignerInitError> {
    let client_identity = match (client_cert, client_key) {
        (None, None) => None,
        (Some(c), Some(k)) => {
            if c.as_os_str().is_empty() || k.as_os_str().is_empty() {
                return Err(VtSignerInitError::UnpairedClientIdentity);
            }
            Some(VtClientIdentityParams {
                cert_path: c.to_path_buf(),
                key_path: k.to_path_buf(),
            })
        }
        (Some(_), None) | (None, Some(_)) => return Err(VtSignerInitError::UnpairedClientIdentity),
    };
    Ok(VtMtlsCrlParams {
        crl_path: crl.map(Path::to_path_buf),
        client_identity,
    })
}

pub fn validate_vt_mtls_crl_params(
    scheme: VtEndpointScheme,
    params: &VtMtlsCrlParams,
) -> Result<(), VtSignerInitError> {
    if scheme == VtEndpointScheme::Http
        && (params.crl_path.is_some() || params.client_identity.is_some())
    {
        return Err(VtSignerInitError::UnexpectedMtlsOrCrlForHttp);
    }
    Ok(())
}

impl<T: VtTransitTransport> OpenBaoVirtualTerminalSigner<T> {
    pub const fn with_transport(config: OpenBaoVtConfig, transport: T) -> Self {
        Self { config, transport }
    }

    pub fn config(&self) -> &OpenBaoVtConfig {
        &self.config
    }

    fn sign_transit_key(
        &self,
        key_id: &str,
        preimage: &[u8],
        expected_len: usize,
    ) -> Result<Vec<u8>, ServerError> {
        let path = format!("/v1/{}/sign/{}", self.config.mount, key_id);
        let b64_input = encode_base64_standard(preimage);
        let body = format!(r#"{{"input":"{b64_input}","prehashed":false}}"#);
        let resp = self
            .transport
            .post_sign(&self.config.endpoint, &path, &self.config.token, &body)
            .map_err(|_| ServerError::VtKmsSignerUnavailable)?;
        parse_vt_transit_signature(&resp, expected_len).ok_or(ServerError::VtKmsSignerUnavailable)
    }
}

impl<T: VtTransitTransport + 'static> VirtualTerminalSigner for OpenBaoVirtualTerminalSigner<T> {
    fn sign_vt_envelope(
        &self,
        req: &VtSigningRequest<'_>,
    ) -> Result<VtSignedSignatures, ServerError> {
        let approver_pair = match (req.approver_actor_id, req.approve_preimage) {
            (Some(id), Some(preimage)) => Some((id, preimage)),
            (None, None) => None,
            _ => return Err(ServerError::UnpairedApproverFields),
        };
        let dev_ed_key = format_vt_key_id(
            &self.config.device_ed25519_prefix,
            &req.tenant_id,
            &req.device_id,
        );
        let dev_mldsa_key = format_vt_key_id(
            &self.config.device_mldsa65_prefix,
            &req.tenant_id,
            &req.device_id,
        );
        let actor_ed_key = format_vt_key_id(
            &self.config.actor_ed25519_prefix,
            &req.tenant_id,
            &req.actor_id,
        );

        let dev_ed_vec =
            self.sign_transit_key(&dev_ed_key, req.device_preimage, ED25519_SIG_LEN)?;
        let sig_ed25519 = <[u8; ED25519_SIG_LEN]>::try_from(dev_ed_vec.as_slice())
            .map_err(|_| ServerError::VtKmsSignerUnavailable)?;
        let sig_mldsa65 =
            self.sign_transit_key(&dev_mldsa_key, req.device_preimage, MLDSA65_SIG_LEN)?;
        let actor_ed_vec =
            self.sign_transit_key(&actor_ed_key, req.device_preimage, ED25519_SIG_LEN)?;
        let sig_actor_ed25519 = <[u8; ED25519_SIG_LEN]>::try_from(actor_ed_vec.as_slice())
            .map_err(|_| ServerError::VtKmsSignerUnavailable)?;

        let sig_approver_ed25519 = match approver_pair {
            Some((approver_id, approve_bytes)) => {
                let app_key = format_vt_key_id(
                    &self.config.actor_ed25519_prefix,
                    &req.tenant_id,
                    &approver_id,
                );
                let app_vec = self.sign_transit_key(&app_key, approve_bytes, ED25519_SIG_LEN)?;
                Some(
                    <[u8; ED25519_SIG_LEN]>::try_from(app_vec.as_slice())
                        .map_err(|_| ServerError::VtKmsSignerUnavailable)?,
                )
            }
            None => None,
        };

        Ok(VtSignedSignatures {
            sig_ed25519,
            sig_mldsa65,
            sig_actor_ed25519,
            sig_approver_ed25519,
        })
    }
}

pub fn format_vt_key_id(prefix: &str, tenant_id: &[u8; UUID_LEN], id: &[u8; UUID_LEN]) -> String {
    let mut out = String::with_capacity(prefix.len() + 2 + UUID_LEN * 4);
    out.push_str(prefix);
    out.push('-');
    push_hex_uuid(&mut out, tenant_id);
    out.push('-');
    push_hex_uuid(&mut out, id);
    out
}

fn push_hex_uuid(out: &mut String, uuid: &[u8; UUID_LEN]) {
    for &b in uuid {
        if let Some(&hi) = HEX_LOWER.get(usize::from(b >> 4)) {
            out.push(char::from(hi));
        }
        if let Some(&lo) = HEX_LOWER.get(usize::from(b & 0x0F)) {
            out.push(char::from(lo));
        }
    }
}

pub fn load_openbao_vt_config(
    base_url: &str,
    mount: Option<&str>,
    device_ed25519_prefix: Option<&str>,
    device_mldsa65_prefix: Option<&str>,
    actor_ed25519_prefix: Option<&str>,
    token_path: &Path,
    ca_cert: Option<&Path>,
) -> Result<OpenBaoVtConfig, VtSignerInitError> {
    let url = base_url.trim();
    if url.is_empty() {
        return Err(VtSignerInitError::EmptyBaseUrl);
    }
    let endpoint = parse_vt_openbao_url(url)?;
    check_ca_cert_rule(endpoint.scheme, ca_cert)?;

    let mount_name = mount.unwrap_or(DEFAULT_VT_TRANSIT_MOUNT);
    let dev_ed_prefix = device_ed25519_prefix.unwrap_or(DEFAULT_DEVICE_ED25519_PREFIX);
    let dev_mldsa_prefix = device_mldsa65_prefix.unwrap_or(DEFAULT_DEVICE_MLDSA65_PREFIX);
    let actor_prefix = actor_ed25519_prefix.unwrap_or(DEFAULT_ACTOR_ED25519_PREFIX);

    for ident in [mount_name, dev_ed_prefix, dev_mldsa_prefix, actor_prefix] {
        if !is_valid_identifier(ident) {
            return Err(VtSignerInitError::InvalidMountOrPrefix);
        }
    }

    let token = read_token_line(token_path)?;
    Ok(OpenBaoVtConfig {
        endpoint,
        mount: mount_name.to_owned(),
        device_ed25519_prefix: dev_ed_prefix.to_owned(),
        device_mldsa65_prefix: dev_mldsa_prefix.to_owned(),
        actor_ed25519_prefix: actor_prefix.to_owned(),
        token,
    })
}

pub fn validate_webauthn_origin(raw: &str) -> Result<String, VtSignerInitError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(VtSignerInitError::InvalidWebAuthnOrigin);
    }
    let (scheme, rest) =
        split_scheme(trimmed).map_err(|_| VtSignerInitError::InvalidWebAuthnOrigin)?;
    if rest.contains('/') || rest.contains('@') || rest.contains('?') || rest.contains('#') {
        return Err(VtSignerInitError::InvalidWebAuthnOrigin);
    }
    let (host, _) = split_host_port(rest, scheme.default_port())
        .map_err(|_| VtSignerInitError::InvalidWebAuthnOrigin)?;
    if scheme == VtEndpointScheme::Http && !LOOPBACK_HOSTS.contains(&host) {
        return Err(VtSignerInitError::InvalidWebAuthnOrigin);
    }
    Ok(trimmed.to_owned())
}

pub fn parse_vt_openbao_url(url: &str) -> Result<VtOpenBaoEndpoint, VtSignerInitError> {
    let (scheme, rest) = split_scheme(url)?;
    let authority = authority_of(rest)?;
    let (host, port) = split_host_port(authority, scheme.default_port())?;
    if scheme == VtEndpointScheme::Http && !LOOPBACK_HOSTS.contains(&host) {
        return Err(VtSignerInitError::InsecureRemoteUrl);
    }
    let bracketed = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let addr = format!("{bracketed}:{port}");
    Ok(VtOpenBaoEndpoint {
        scheme,
        connect_target: addr.clone(),
        host_header: addr,
        tls_server_name: host.to_owned(),
    })
}

fn check_ca_cert_rule(
    scheme: VtEndpointScheme,
    ca_cert: Option<&Path>,
) -> Result<(), VtSignerInitError> {
    match (scheme, ca_cert) {
        (VtEndpointScheme::Https, None) => Err(VtSignerInitError::MissingCaCertForHttps),
        (VtEndpointScheme::Http, Some(_)) => Err(VtSignerInitError::UnexpectedCaCertForHttp),
        (VtEndpointScheme::Https, Some(_)) | (VtEndpointScheme::Http, None) => Ok(()),
    }
}

fn is_valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn read_token_line(token_path: &Path) -> Result<Zeroizing<String>, VtSignerInitError> {
    let raw_token =
        std::fs::read_to_string(token_path).map_err(|err| VtSignerInitError::TokenReadFailed {
            io_kind: err.kind(),
        })?;
    let wrapped = Zeroizing::new(raw_token);
    let mut lines = wrapped.lines();
    let first = lines.next().ok_or(VtSignerInitError::InvalidTokenFile)?;
    if first.trim().is_empty()
        || first.bytes().any(|b| b.is_ascii_control())
        || lines.next().is_some()
    {
        return Err(VtSignerInitError::InvalidTokenFile);
    }
    Ok(Zeroizing::new(first.to_owned()))
}

fn split_scheme(url: &str) -> Result<(VtEndpointScheme, &str), VtSignerInitError> {
    if let Some(rest) = url.strip_prefix("https://") {
        Ok((VtEndpointScheme::Https, rest))
    } else if let Some(rest) = url.strip_prefix("http://") {
        Ok((VtEndpointScheme::Http, rest))
    } else {
        Err(VtSignerInitError::InvalidEndpointUrl)
    }
}

fn authority_of(rest: &str) -> Result<&str, VtSignerInitError> {
    let authority = match rest.split_once('/') {
        Some((auth, "")) => auth,
        Some(_) => return Err(VtSignerInitError::InvalidEndpointUrl),
        None => rest,
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('?')
        || authority.contains('#')
    {
        return Err(VtSignerInitError::InvalidEndpointUrl);
    }
    Ok(authority)
}

fn split_host_port(authority: &str, default_port: u16) -> Result<(&str, u16), VtSignerInitError> {
    if let Some(after_ipv6) = authority.strip_prefix("[::1]") {
        return Ok(("::1", parse_optional_port(after_ipv6, default_port)?));
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, port_raw)) => (h, parse_explicit_port(port_raw)?),
        None => (authority, default_port),
    };
    let valid_host = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    if !valid_host {
        return Err(VtSignerInitError::InvalidEndpointUrl);
    }
    Ok((host, port))
}

fn parse_optional_port(suffix: &str, default_port: u16) -> Result<u16, VtSignerInitError> {
    if suffix.is_empty() {
        return Ok(default_port);
    }
    let port_raw = suffix
        .strip_prefix(':')
        .ok_or(VtSignerInitError::InvalidEndpointUrl)?;
    parse_explicit_port(port_raw)
}

fn parse_explicit_port(raw: &str) -> Result<u16, VtSignerInitError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(VtSignerInitError::InvalidEndpointUrl);
    }
    let port: u16 = raw
        .parse()
        .map_err(|_| VtSignerInitError::InvalidEndpointUrl)?;
    if port < MIN_TCP_PORT {
        return Err(VtSignerInitError::InvalidEndpointUrl);
    }
    Ok(port)
}

fn connect_tcp(target: &str) -> Result<TcpStream, VtTransitTransportError> {
    let addrs = target
        .to_socket_addrs()
        .map_err(|_| VtTransitTransportError::NetworkOrTimeout)?;
    for addr in addrs {
        if let Ok(stream) = TcpStream::connect_timeout(&addr, HTTP_CONNECT_TIMEOUT) {
            stream
                .set_read_timeout(Some(HTTP_IO_TIMEOUT))
                .map_err(|_| VtTransitTransportError::NetworkOrTimeout)?;
            stream
                .set_write_timeout(Some(HTTP_IO_TIMEOUT))
                .map_err(|_| VtTransitTransportError::NetworkOrTimeout)?;
            return Ok(stream);
        }
    }
    Err(VtTransitTransportError::NetworkOrTimeout)
}

fn exchange<S: Read + Write>(
    stream: &mut S,
    endpoint: &VtOpenBaoEndpoint,
    request_path: &str,
    token: &str,
    body_json: &str,
) -> Result<String, VtTransitTransportError> {
    let request = format!(
        "POST {request_path} HTTP/1.1\r\n\
         Host: {}\r\n\
         X-Vault-Token: {token}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {body_json}",
        endpoint.host_header,
        body_json.len(),
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|_| VtTransitTransportError::NetworkOrTimeout)?;
    stream
        .flush()
        .map_err(|_| VtTransitTransportError::NetworkOrTimeout)?;
    let raw = read_bounded_response(stream)?;
    parse_http_ok_body(&raw)
}

fn read_bounded_response<R: Read>(reader: &mut R) -> Result<Vec<u8>, VtTransitTransportError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; READ_CHUNK_BYTES];
    loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|_| VtTransitTransportError::NetworkOrTimeout)?;
        if n == 0 {
            return Ok(buf);
        }
        if buf.len().saturating_add(n) > MAX_VT_TRANSIT_RESPONSE_BYTES {
            return Err(VtTransitTransportError::ResponseTooLarge);
        }
        let slice = chunk
            .get(..n)
            .ok_or(VtTransitTransportError::MalformedHttpResponse)?;
        buf.extend_from_slice(slice);
    }
}

enum HttpFraming {
    Length(usize),
    Chunked,
}

fn parse_http_ok_body(raw: &[u8]) -> Result<String, VtTransitTransportError> {
    let text =
        std::str::from_utf8(raw).map_err(|_| VtTransitTransportError::MalformedHttpResponse)?;
    let (head, body) = text
        .split_once(HEAD_BODY_SEPARATOR)
        .ok_or(VtTransitTransportError::MalformedHttpResponse)?;
    let mut lines = head.split(LINE_END);
    check_status_line(
        lines
            .next()
            .ok_or(VtTransitTransportError::MalformedHttpResponse)?,
    )?;
    match parse_framing(lines)? {
        HttpFraming::Length(expected) if body.len() == expected => Ok(body.to_owned()),
        HttpFraming::Length(_) => Err(VtTransitTransportError::MalformedHttpResponse),
        HttpFraming::Chunked => decode_chunked_body(body),
    }
}

fn check_status_line(line: &str) -> Result<(), VtTransitTransportError> {
    let mut parts = line.split_whitespace();
    let version = parts
        .next()
        .ok_or(VtTransitTransportError::MalformedHttpResponse)?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(VtTransitTransportError::MalformedHttpResponse);
    }
    let status: u16 = parts
        .next()
        .ok_or(VtTransitTransportError::MalformedHttpResponse)?
        .parse()
        .map_err(|_| VtTransitTransportError::MalformedHttpResponse)?;
    if status != HTTP_OK {
        return Err(VtTransitTransportError::HttpStatus { status });
    }
    Ok(())
}

fn parse_framing<'a>(
    lines: impl Iterator<Item = &'a str>,
) -> Result<HttpFraming, VtTransitTransportError> {
    let mut length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or(VtTransitTransportError::MalformedHttpResponse)?;
        let (name, value) = (name.trim(), value.trim());
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(VtTransitTransportError::MalformedHttpResponse);
            }
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(VtTransitTransportError::MalformedHttpResponse);
            }
            let parsed = value
                .parse()
                .map_err(|_| VtTransitTransportError::MalformedHttpResponse)?;
            length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.eq_ignore_ascii_case("chunked") {
                return Err(VtTransitTransportError::MalformedHttpResponse);
            }
            chunked = true;
        }
    }
    match (length, chunked) {
        (Some(n), false) => Ok(HttpFraming::Length(n)),
        (None, true) => Ok(HttpFraming::Chunked),
        _ => Err(VtTransitTransportError::MalformedHttpResponse),
    }
}

fn decode_chunked_body(mut rest: &str) -> Result<String, VtTransitTransportError> {
    let mut out = String::new();
    loop {
        let (size_line, after_size) = rest
            .split_once(LINE_END)
            .ok_or(VtTransitTransportError::MalformedHttpResponse)?;
        let hex = size_line
            .split(';')
            .next()
            .ok_or(VtTransitTransportError::MalformedHttpResponse)?
            .trim();
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(VtTransitTransportError::MalformedHttpResponse);
        }
        let chunk_len = usize::from_str_radix(hex, HEX_RADIX)
            .map_err(|_| VtTransitTransportError::MalformedHttpResponse)?;
        if chunk_len == 0 {
            return if after_size == LINE_END {
                Ok(out)
            } else {
                Err(VtTransitTransportError::MalformedHttpResponse)
            };
        }
        out.push_str(
            after_size
                .get(..chunk_len)
                .ok_or(VtTransitTransportError::MalformedHttpResponse)?,
        );
        rest = after_size
            .get(chunk_len..)
            .and_then(|tail| tail.strip_prefix(LINE_END))
            .ok_or(VtTransitTransportError::MalformedHttpResponse)?;
    }
}

pub fn parse_vt_transit_signature(json_body: &str, expected_len: usize) -> Option<Vec<u8>> {
    let sig_str = JsonReader::new(json_body).read_response()?;
    let after_prefix = sig_str.strip_prefix(SIGNATURE_PREFIX)?;
    let (version, b64) = after_prefix.split_once(':')?;
    let ver_bytes = version.as_bytes();
    if !matches!(ver_bytes.first(), Some(b'1'..=b'9')) || !ver_bytes.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let decoded = decode_base64_canonical(b64)?;
    if decoded.len() != expected_len || decoded.iter().all(|&b| b == 0) {
        return None;
    }
    Some(decoded)
}

struct JsonString<'a> {
    raw: &'a str,
    escaped: bool,
}

struct JsonReader<'a> {
    text: &'a str,
    pos: usize,
}

impl<'a> JsonReader<'a> {
    const fn new(text: &'a str) -> Self {
        Self { text, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.pos).copied()
    }

    fn bump(&mut self) {
        self.pos = self.pos.saturating_add(1);
    }

    const fn at_end(&self) -> bool {
        self.pos >= self.text.len()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.bump();
        }
    }

    fn eat(&mut self, expected: u8) -> Option<()> {
        if self.peek() == Some(expected) {
            self.bump();
            Some(())
        } else {
            None
        }
    }

    fn eat_literal(&mut self, literal: &str) -> Option<()> {
        let rest = self.text.get(self.pos..)?;
        rest.strip_prefix(literal)?;
        self.pos = self.pos.saturating_add(literal.len());
        Some(())
    }

    fn read_response(&mut self) -> Option<&'a str> {
        self.skip_ws();
        let mut signature: Option<&'a str> = None;
        self.read_members(|reader, key| {
            if key.escaped {
                return None;
            }
            match key.raw {
                "data" => {
                    if signature.is_some() {
                        return None;
                    }
                    signature = Some(reader.read_data()?);
                    Some(())
                }
                "errors" => None,
                _ => reader.skip_value(ROOT_DEPTH),
            }
        })?;
        self.skip_ws();
        if !self.at_end() {
            return None;
        }
        signature
    }

    fn read_data(&mut self) -> Option<&'a str> {
        let mut signature: Option<&'a str> = None;
        self.read_members(|reader, key| {
            if key.escaped {
                return None;
            }
            if key.raw != "signature" {
                return reader.skip_value(DATA_DEPTH);
            }
            if signature.is_some() {
                return None;
            }
            let val = reader.parse_string()?;
            if val.escaped {
                return None;
            }
            signature = Some(val.raw);
            Some(())
        })?;
        signature
    }

    fn read_members<F>(&mut self, mut on_member: F) -> Option<()>
    where
        F: FnMut(&mut Self, JsonString<'a>) -> Option<()>,
    {
        self.eat(b'{')?;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.bump();
            return Some(());
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            self.eat(b':')?;
            self.skip_ws();
            on_member(self, key)?;
            self.skip_ws();
            match self.peek()? {
                b',' => self.bump(),
                b'}' => {
                    self.bump();
                    return Some(());
                }
                _ => return None,
            }
        }
    }

    fn skip_value(&mut self, parent_depth: usize) -> Option<()> {
        self.skip_ws();
        let child_depth = parent_depth.saturating_add(1);
        match self.peek()? {
            b'"' => self.parse_string().map(|_| ()),
            b'{' => {
                if child_depth > MAX_JSON_DEPTH {
                    return None;
                }
                self.read_members(|reader, _| reader.skip_value(child_depth))
            }
            b'[' => self.skip_array(child_depth),
            b't' => self.eat_literal("true"),
            b'f' => self.eat_literal("false"),
            b'n' => self.eat_literal("null"),
            b'-' | b'0'..=b'9' => self.skip_number(),
            _ => None,
        }
    }

    fn skip_array(&mut self, depth: usize) -> Option<()> {
        if depth > MAX_JSON_DEPTH {
            return None;
        }
        self.eat(b'[')?;
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.bump();
            return Some(());
        }
        loop {
            self.skip_value(depth)?;
            self.skip_ws();
            match self.peek()? {
                b',' => self.bump(),
                b']' => {
                    self.bump();
                    return Some(());
                }
                _ => return None,
            }
        }
    }

    fn parse_string(&mut self) -> Option<JsonString<'a>> {
        self.eat(b'"')?;
        let text = self.text;
        let start = self.pos;
        let mut escaped = false;
        loop {
            match self.peek()? {
                b'"' => {
                    let raw = text.get(start..self.pos)?;
                    self.bump();
                    return Some(JsonString { raw, escaped });
                }
                b'\\' => {
                    escaped = true;
                    self.bump();
                    self.skip_escape()?;
                }
                0x00..=0x1F => return None,
                _ => self.bump(),
            }
        }
    }

    fn skip_escape(&mut self) -> Option<()> {
        match self.peek()? {
            b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                self.bump();
                Some(())
            }
            b'u' => {
                self.bump();
                for _ in 0..UNICODE_ESCAPE_HEX_DIGITS {
                    if !self.peek()?.is_ascii_hexdigit() {
                        return None;
                    }
                    self.bump();
                }
                Some(())
            }
            _ => None,
        }
    }

    fn skip_number(&mut self) -> Option<()> {
        if self.peek() == Some(b'-') {
            self.bump();
        }
        match self.peek()? {
            b'0' => self.bump(),
            b'1'..=b'9' => {
                self.bump();
                self.skip_digits();
            }
            _ => return None,
        }
        if self.peek() == Some(b'.') {
            self.bump();
            self.require_digits()?;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.bump();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.bump();
            }
            self.require_digits()?;
        }
        Some(())
    }

    fn skip_digits(&mut self) {
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.bump();
        }
    }

    fn require_digits(&mut self) -> Option<()> {
        if !matches!(self.peek(), Some(b'0'..=b'9')) {
            return None;
        }
        self.skip_digits();
        Some(())
    }
}

pub fn encode_base64_standard(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, remainder) = input.as_chunks::<3>();
    for &[b0, b1, b2] in chunks {
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        push_b64_char(&mut out, ((n >> 18) & 0x3F) as usize);
        push_b64_char(&mut out, ((n >> 12) & 0x3F) as usize);
        push_b64_char(&mut out, ((n >> 6) & 0x3F) as usize);
        push_b64_char(&mut out, (n & 0x3F) as usize);
    }
    match *remainder {
        [b0] => {
            let n = u32::from(b0) << 16;
            push_b64_char(&mut out, ((n >> 18) & 0x3F) as usize);
            push_b64_char(&mut out, ((n >> 12) & 0x3F) as usize);
            out.push_str("==");
        }
        [b0, b1] => {
            let n = (u32::from(b0) << 16) | (u32::from(b1) << 8);
            push_b64_char(&mut out, ((n >> 18) & 0x3F) as usize);
            push_b64_char(&mut out, ((n >> 12) & 0x3F) as usize);
            push_b64_char(&mut out, ((n >> 6) & 0x3F) as usize);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn push_b64_char(out: &mut String, idx: usize) {
    if let Some(&ch) = B64_ALPHABET.get(idx) {
        out.push(char::from(ch));
    }
}

fn decode_base64_canonical(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let (quads, _) = bytes.as_chunks::<4>();
    let mut out = Vec::with_capacity(quads.len().saturating_mul(3));
    let last = quads.len().saturating_sub(1);
    for (idx, &quad) in quads.iter().enumerate() {
        decode_quad(quad, idx == last, &mut out)?;
    }
    Some(out)
}

fn decode_quad([c0, c1, c2, c3]: [u8; 4], is_last: bool, out: &mut Vec<u8>) -> Option<()> {
    let v0 = decode_sextet(c0)?;
    let v1 = decode_sextet(c1)?;
    match (c2, c3) {
        (B64_PAD, B64_PAD) if is_last => {
            if v1 & TAIL_BITS_ONE_BYTE != 0 {
                return None;
            }
            out.push((v0 << 2) | (v1 >> 4));
        }
        (_, B64_PAD) if is_last => {
            let v2 = decode_sextet(c2)?;
            if v2 & TAIL_BITS_TWO_BYTES != 0 {
                return None;
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        }
        _ => {
            let v2 = decode_sextet(c2)?;
            let v3 = decode_sextet(c3)?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
    }
    Some(())
}

fn decode_sextet(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}
