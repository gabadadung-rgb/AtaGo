//! AtaGO local desktop/POS daemon, TLS 1.3 loopback server, OS PIN gate, and HAL (`ADR-0139`).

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

pub mod config;
mod fulfillment_sandbox_codec;
mod fulfillment_sandbox_ipc;
pub mod ipc_router;
pub mod neuro_ipc;
pub mod peripheral_hal;
pub mod pii_ipc;
pub mod pin_dialog;
mod ppob_ipc;
pub mod static_ui;
pub mod tls_loopback;

pub use crate::config::{
    AgentConfig, AgentError, LanTransportCipherMode, LocalBindMode, DEFAULT_LOOPBACK_IPV4,
    ESC_POS_MAX_BYTES, LOCAL_SESSION_COOKIE_NAME, MAX_LOCAL_HTTP_HEAD_BYTES,
    MAX_LOCAL_IPC_BODY_BYTES, MAX_PIN_LENGTH_BYTES, MIN_PIN_LENGTH_BYTES, PAIRING_TOKEN_BYTES,
    PERIPHERAL_IO_TIMEOUT_MS, PIN_DIALOG_TIMEOUT_SECS,
};
pub use crate::ipc_router::{
    HttpRawResponse, LocalAgentRuntime, LoopbackAgentServer, ParsedHttpRequest,
};
pub use crate::peripheral_hal::{
    encode_receipt_escpos, normalize_barcode_scan, resolve_catalog_item_by_barcode,
    PosPeripheralHal, PosPrinterTarget, ESC_POS_DRAWER_KICK_PIN2, ESC_POS_FEED_AND_PARTIAL_CUT,
    ESC_POS_INIT,
};
pub use crate::pin_dialog::{
    ensure_gui_session_available, sanitize_and_validate_pin, ActorCredentialResolver,
    HostOsPinPrompter, MemoryActorCredentialStore, OsPinPromptPort, PinPromptFuture,
    PinPromptPurpose, VirtualPinPrompter,
};
pub use crate::static_ui::{load_verified_static_asset, VerifiedStaticAsset, STRICT_WEB_UI_CSP};
pub use crate::tls_loopback::{
    build_loopback_tls13_acceptor, extract_session_cookie_value, format_strict_session_cookie,
    generate_pairing_token_hex, install_local_root_ca_to_trust_stores,
    load_or_provision_loopback_tls, validate_local_http_request, validate_pna_preflight_origin,
    LoopbackTlsBundle, TrustStoreInstallReport,
};
