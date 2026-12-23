//! Jalur A HTTPS CBOR + `zstd` client (`POST /v1/sync/ingest`, `POST /v1/sync/status`).

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{
    HASH_LEN, KEY_APPROVER_ACTOR_ID, KEY_DEVICE_ID, KEY_DEVICE_PREV_HASH, KEY_EVENT_ID,
    KEY_OCCURRED_AT, KEY_PAYLOAD, KEY_SIG_ACTOR_ED25519, KEY_SIG_APPROVER_ED25519, KEY_SIG_ED25519,
    KEY_SIG_MLDSA65, UUID_LEN,
};
use atago_core::decision::RejectCode;
use atago_core::ids::{DeviceId, EventId, Hash32};
use atago_vault_sql::peer_roster::StoreRosterSnapshot;
use atago_vault_sql::recovery::{
    DeviceHorizon, StoredOutboxEnvelope, SyncEventStatus, SyncStatusEntry, SyncStatusReply,
};
use atago_zstd_frame::{
    compress_zstd_dict_or_plain, negotiate_dict_id, supported_dict_ids, DICT_ID_RESERVED,
};
use openssl::ssl::SslConnector;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_openssl::SslStream;
use zeroize::Zeroizing;

use crate::constants::{
    CONTENT_ENCODING_ZSTD, DEFAULT_ZSTD_LEVEL, HEADER_DEVICE_ID, HEADER_TENANT_ID,
    MAX_HTTP_RESPONSE_BYTES, MAX_PEER_DICT_IDS, MAX_SYNC_BATCH_EVENTS,
    MAX_SYNC_BATCH_UNCOMPRESSED_BYTES, MAX_ZSTD_COMPRESSED_BYTES, MEDIA_TYPE_CBOR,
    ROUTE_DP_INTENTS_CANCEL, ROUTE_DP_INTENTS_CREATE, ROUTE_DP_INTENTS_STATUS, ROUTE_PPOB_EXECUTE,
    ROUTE_PPOB_INQUIRY, ROUTE_PPOB_STATUS, ROUTE_SYNC_INGEST, ROUTE_SYNC_ROSTER, ROUTE_SYNC_STATUS,
    TARGET_SYNC_BATCH_COMPRESSED_BYTES,
};
use crate::digital_payment_wire::{
    decode_client_dp_intent_reply, encode_client_dp_create_request,
    encode_client_dp_lookup_request, ClientCreateDpIntentInput, ClientDpIntentSnapshot,
    MAX_DP_PLAIN_CBOR_BYTES,
};
use crate::error::ClientEngineError;
use crate::ppob_types::{ClientPpobIntentSnapshot, PpobExecuteInput, PpobInquiryInput};
use crate::ppob_wire::{
    decode_client_ppob_intent_reply, encode_client_ppob_execute_request,
    encode_client_ppob_inquiry_request, encode_client_ppob_status_request,
};
use crate::spki_tls::{
    build_strict_tls13_connector, connect_pinned_tls13, validate_https_endpoint,
    ParsedHttpsEndpoint, SpkiPinSet,
};
use crate::types::JalurASyncConfig;

const WIRE_SCHEMA_V1: u64 = 1;
const KEY_SCHEMA: &str = "schema";
const KEY_EVENTS: &str = "events";
const KEY_EVENT_IDS: &str = "event_ids";
const KEY_OCCURRED_AT_US: &str = "occurred_at_us";
const KEY_ACCEPTED_EVENT_IDS: &str = "accepted_event_ids";
const KEY_NEWLY_INSERTED_COUNT: &str = "newly_inserted_count";
const KEY_SERVER_NOW_MICROS: &str = "server_now_micros";
const KEY_DEVICE_HEAD_HASH: &str = "device_head_hash";
const KEY_LAST_ACCEPTED_OCCURRED_AT: &str = "last_accepted_occurred_at";
const KEY_STATUSES: &str = "statuses";
const KEY_STATUS: &str = "status";
const KEY_REJECT_CODE: &str = "reject_code";
const KEY_ERROR_CODE: &str = "error_code";
const KEY_MESSAGE: &str = "message";
const KEY_SUPPORTED_DICT_IDS: &str = "supported_dict_ids";
const DICT_ID_WIRE_BYTES: usize = core::mem::size_of::<u32>();
const SERVER_ERR_INVALID_COMPRESSION: &str = "INVALID_COMPRESSION";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HTTP_HEAD_BYTES: usize = 16 * 1024;
const HTTP_IO_BUF_BYTES: usize = 8 * 1024;
const HTTP_STATUS_OK: u16 = 200;
const HTTP_STATUS_BAD_REQUEST: u16 = 400;

/// Parsed reply from `POST /v1/sync/ingest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIngestOutcome {
    pub accepted_ids: Vec<EventId>,
    pub newly_inserted_count: usize,
    pub server_now_micros: i64,
}

/// Outcome of fetching the signed store roster from `POST /v1/sync/roster`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RosterFetchOutcome {
    Received(Box<StoreRosterSnapshot>),
    Unavailable,
}

/// Validated TLS 1.3 + SPKI-pinned Jalur A HTTPS sync client.
#[derive(Clone)]
pub struct JalurASyncClient {
    endpoint: ParsedHttpsEndpoint,
    spki_pins: SpkiPinSet,
    connector: SslConnector,
    bearer_session_id: Zeroizing<String>,
    tenant_hex: String,
    device_hex: String,
    negotiated_dict_id: Arc<AtomicU32>,
}

impl std::fmt::Debug for JalurASyncClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JalurASyncClient")
            .field("endpoint", &self.endpoint)
            .field("spki_pins", &self.spki_pins)
            .field("bearer_session_id", &"<redacted>")
            .field("negotiated_dict_id", &self.negotiated_dict_id())
            .finish()
    }
}

impl JalurASyncClient {
    pub fn from_config(
        cfg: &JalurASyncConfig,
        tenant_id: &[u8; UUID_LEN],
        device_id: &DeviceId,
    ) -> Result<Self, ClientEngineError> {
        let endpoint = validate_https_endpoint(&cfg.endpoint_url)?;
        let _ = SpkiPinSet::new(cfg.spki_pins.pins().to_vec())?;
        validate_hex_uuid(&cfg.bearer_session_id)?;
        let connector =
            build_strict_tls13_connector(cfg.ca_pem_path.as_deref(), cfg.ca_pem_bytes.as_deref())?;
        Ok(Self {
            endpoint,
            spki_pins: cfg.spki_pins.clone(),
            connector,
            bearer_session_id: cfg.bearer_session_id.clone(),
            tenant_hex: encode_hex_lower(tenant_id),
            device_hex: encode_hex_lower(device_id.as_bytes()),
            negotiated_dict_id: Arc::new(AtomicU32::new(DICT_ID_RESERVED)),
        })
    }

    /// Returns the currently negotiated zstd dictionary id, or `None` for plain zstd.
    pub fn negotiated_dict_id(&self) -> Option<u32> {
        let raw = self.negotiated_dict_id.load(Ordering::Acquire);
        (raw != DICT_ID_RESERVED).then_some(raw)
    }

    fn set_negotiated_dict_id(&self, dict_id: Option<u32>) {
        let val = dict_id.unwrap_or(DICT_ID_RESERVED);
        self.negotiated_dict_id.store(val, Ordering::Release);
    }

    /// Uploads a batch (`1..=250`) of stored local envelopes compressed with zstd to `/v1/sync/ingest`.
    pub async fn post_ingest(
        &self,
        envelopes: &[StoredOutboxEnvelope],
    ) -> Result<ClientIngestOutcome, ClientEngineError> {
        if envelopes.is_empty() || envelopes.len() > MAX_SYNC_BATCH_EVENTS {
            return Err(ClientEngineError::PayloadTooLarge);
        }
        let body_cbor = encode_ingest_request_from_stored(envelopes)?;
        let resp_bytes = self.post_zstd_cbor(ROUTE_SYNC_INGEST, &body_cbor).await?;
        decode_ingest_response(&resp_bytes)
    }

    /// Polls `/v1/sync/status` for authoritative server device horizon and per-event status.
    pub async fn post_status(
        &self,
        event_ids: &[EventId],
    ) -> Result<SyncStatusReply, ClientEngineError> {
        if event_ids.len() > MAX_SYNC_BATCH_EVENTS {
            return Err(ClientEngineError::PayloadTooLarge);
        }
        let mut packed = Vec::with_capacity(event_ids.len().saturating_mul(UUID_LEN));
        for id in event_ids {
            packed.extend_from_slice(id.as_bytes());
        }
        let body_cbor = encode(&CborValue::Map(vec![
            (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
            (KEY_EVENT_IDS, CborValue::Bytes(&packed)),
        ]))?;
        let resp_bytes = self.post_zstd_cbor(ROUTE_SYNC_STATUS, &body_cbor).await?;
        let (reply, peer_dicts) = decode_status_response_with_dicts(&resp_bytes)?;
        let negotiated = negotiate_dict_id(&supported_dict_ids(), &peer_dicts);
        self.set_negotiated_dict_id(negotiated);
        Ok(reply)
    }

    /// Fetches `/v1/sync/roster`, treating transport or HTTP rejections as soft unavailability.
    pub async fn post_roster(&self) -> Result<RosterFetchOutcome, ClientEngineError> {
        let body_cbor = encode(&CborValue::Map(vec![(
            KEY_SCHEMA,
            CborValue::Uint(WIRE_SCHEMA_V1),
        )]))?;
        match self.post_zstd_cbor(ROUTE_SYNC_ROSTER, &body_cbor).await {
            Ok(resp_bytes) => StoreRosterSnapshot::from_wire_cbor(&resp_bytes)
                .map(|snap| RosterFetchOutcome::Received(Box::new(snap)))
                .map_err(|_| ClientEngineError::InvalidServerResponse),
            Err(
                ClientEngineError::HttpTransportFailed
                | ClientEngineError::ServerRejectedHttp { .. },
            ) => Ok(RosterFetchOutcome::Unavailable),
            Err(err) => Err(err),
        }
    }

    /// Creates or idempotently retrieves a digital payment intent (`POST /v1/digital-payments/intents/create`).
    pub async fn post_dp_intent_create(
        &self,
        input: &ClientCreateDpIntentInput,
    ) -> Result<ClientDpIntentSnapshot, ClientEngineError> {
        let raw_cbor = encode_client_dp_create_request(input)?;
        let resp = self
            .post_plain_cbor(ROUTE_DP_INTENTS_CREATE, &raw_cbor)
            .await?;
        decode_client_dp_intent_reply(&resp)
    }

    /// Queries digital payment intent status + server Active Pull (`POST /v1/digital-payments/intents/status`).
    pub async fn post_dp_intent_status(
        &self,
        intent_id: &[u8; UUID_LEN],
    ) -> Result<ClientDpIntentSnapshot, ClientEngineError> {
        let raw_cbor = encode_client_dp_lookup_request(intent_id)?;
        let resp = self
            .post_plain_cbor(ROUTE_DP_INTENTS_STATUS, &raw_cbor)
            .await?;
        decode_client_dp_intent_reply(&resp)
    }

    /// Cancels a `PENDING` digital payment intent (`POST /v1/digital-payments/intents/cancel`, `E-252`).
    pub async fn post_dp_intent_cancel(
        &self,
        intent_id: &[u8; UUID_LEN],
    ) -> Result<ClientDpIntentSnapshot, ClientEngineError> {
        let raw_cbor = encode_client_dp_lookup_request(intent_id)?;
        let resp = self
            .post_plain_cbor(ROUTE_DP_INTENTS_CANCEL, &raw_cbor)
            .await?;
        decode_client_dp_intent_reply(&resp)
    }

    /// Queries a POSTPAID PPOB bill via `POST /v1/ppob/inquiry` (Zero-HPP, TLS 1.3 + SPKI).
    pub async fn post_ppob_inquiry(
        &self,
        input: &PpobInquiryInput,
    ) -> Result<ClientPpobIntentSnapshot, ClientEngineError> {
        let raw_cbor = encode_client_ppob_inquiry_request(input)?;
        let resp = self.post_plain_cbor(ROUTE_PPOB_INQUIRY, &raw_cbor).await?;
        decode_client_ppob_intent_reply(&resp)
    }

    /// Executes a PREPAID or POSTPAID PPOB order via `POST /v1/ppob/execute` (Zero-HPP).
    pub async fn post_ppob_execute(
        &self,
        input: &PpobExecuteInput,
    ) -> Result<ClientPpobIntentSnapshot, ClientEngineError> {
        let raw_cbor = encode_client_ppob_execute_request(input)?;
        let resp = self.post_plain_cbor(ROUTE_PPOB_EXECUTE, &raw_cbor).await?;
        decode_client_ppob_intent_reply(&resp)
    }

    /// Polls PPOB fulfillment status (Active Pull) via `POST /v1/ppob/status` (Zero-HPP).
    pub async fn post_ppob_status(
        &self,
        intent_id: &[u8; UUID_LEN],
    ) -> Result<ClientPpobIntentSnapshot, ClientEngineError> {
        let raw_cbor = encode_client_ppob_status_request(intent_id)?;
        let resp = self.post_plain_cbor(ROUTE_PPOB_STATUS, &raw_cbor).await?;
        decode_client_ppob_intent_reply(&resp)
    }

    async fn post_plain_cbor(
        &self,
        route: &str,
        raw_cbor: &[u8],
    ) -> Result<Vec<u8>, ClientEngineError> {
        if raw_cbor.len() > MAX_DP_PLAIN_CBOR_BYTES {
            return Err(ClientEngineError::PayloadTooLarge);
        }
        let mut tls_stream =
            connect_pinned_tls13(&self.connector, &self.endpoint, &self.spki_pins).await?;
        let uri = self.endpoint.route_path(route);
        self.write_http_post_with_encoding(&mut tls_stream, &uri, raw_cbor, None)
            .await?;
        let (status, body_bytes) = read_http_response(&mut tls_stream).await?;
        let _ = tls_stream.shutdown().await;
        if status == HTTP_STATUS_OK {
            return Ok(body_bytes);
        }
        Err(parse_error_response(status, &body_bytes))
    }

    async fn post_zstd_cbor(
        &self,
        route: &str,
        raw_cbor: &[u8],
    ) -> Result<Vec<u8>, ClientEngineError> {
        let initial_dict = self.negotiated_dict_id();
        let (status, body_bytes) = self
            .send_zstd_cbor_once(route, raw_cbor, initial_dict)
            .await?;
        if status == HTTP_STATUS_OK {
            return Ok(body_bytes);
        }
        let err = parse_error_response(status, &body_bytes);
        if initial_dict.is_some() && is_dict_compression_rejection(&err) {
            self.set_negotiated_dict_id(None);
            let (retry_status, retry_body) =
                self.send_zstd_cbor_once(route, raw_cbor, None).await?;
            if retry_status == HTTP_STATUS_OK {
                return Ok(retry_body);
            }
            return Err(parse_error_response(retry_status, &retry_body));
        }
        Err(err)
    }

    async fn send_zstd_cbor_once(
        &self,
        route: &str,
        raw_cbor: &[u8],
        dict_id: Option<u32>,
    ) -> Result<(u16, Vec<u8>), ClientEngineError> {
        let compressed = compress_zstd_dict_or_plain(raw_cbor, dict_id, DEFAULT_ZSTD_LEVEL)
            .map_err(|_| ClientEngineError::PayloadTooLarge)?;
        if compressed.len() > MAX_ZSTD_COMPRESSED_BYTES {
            return Err(ClientEngineError::PayloadTooLarge);
        }

        let mut tls_stream =
            connect_pinned_tls13(&self.connector, &self.endpoint, &self.spki_pins).await?;
        let uri = self.endpoint.route_path(route);
        self.write_http_post(&mut tls_stream, &uri, &compressed)
            .await?;
        let (status, body_bytes) = read_http_response(&mut tls_stream).await?;
        let _ = tls_stream.shutdown().await;
        Ok((status, body_bytes))
    }

    async fn write_http_post(
        &self,
        stream: &mut SslStream<TcpStream>,
        uri: &str,
        compressed_body: &[u8],
    ) -> Result<(), ClientEngineError> {
        self.write_http_post_with_encoding(
            stream,
            uri,
            compressed_body,
            Some(CONTENT_ENCODING_ZSTD),
        )
        .await
    }

    async fn write_http_post_with_encoding(
        &self,
        stream: &mut SslStream<TcpStream>,
        uri: &str,
        body: &[u8],
        content_encoding: Option<&str>,
    ) -> Result<(), ClientEngineError> {
        validate_header_component(uri)?;
        validate_header_component(&self.endpoint.host_header)?;
        validate_header_component(self.bearer_session_id.as_str())?;
        validate_header_component(&self.tenant_hex)?;
        validate_header_component(&self.device_hex)?;
        if !uri.starts_with('/') || uri.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(ClientEngineError::InvalidEndpointUrl);
        }

        let encoding_line = match content_encoding {
            Some(enc) => format!("Content-Encoding: {enc}\r\n"),
            None => String::new(),
        };
        let head = Zeroizing::new(format!(
            "POST {uri} HTTP/1.1\r\n\
             Host: {}\r\n\
             Authorization: Bearer {}\r\n\
             {HEADER_TENANT_ID}: {}\r\n\
             {HEADER_DEVICE_ID}: {}\r\n\
             Content-Type: {MEDIA_TYPE_CBOR}\r\n\
             {encoding_line}\
             Content-Length: {}\r\n\
             Connection: close\r\n\
             \r\n",
            self.endpoint.host_header,
            self.bearer_session_id.as_str(),
            self.tenant_hex,
            self.device_hex,
            body.len(),
        ));
        write_all_with_timeout(stream, head.as_bytes()).await?;
        write_all_with_timeout(stream, body).await?;
        tokio::time::timeout(REQUEST_TIMEOUT, stream.flush())
            .await
            .map_err(|_| ClientEngineError::HttpTransportFailed)?
            .map_err(|_| ClientEngineError::HttpTransportFailed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFraming {
    Chunked,
    ContentLength(usize),
    CloseDelimited,
}

async fn write_all_with_timeout(
    stream: &mut SslStream<TcpStream>,
    bytes: &[u8],
) -> Result<(), ClientEngineError> {
    tokio::time::timeout(REQUEST_TIMEOUT, stream.write_all(bytes))
        .await
        .map_err(|_| ClientEngineError::HttpTransportFailed)?
        .map_err(|_| ClientEngineError::HttpTransportFailed)
}

async fn read_chunk_with_timeout(
    stream: &mut SslStream<TcpStream>,
    buf: &mut [u8],
) -> Result<usize, ClientEngineError> {
    tokio::time::timeout(REQUEST_TIMEOUT, stream.read(buf))
        .await
        .map_err(|_| ClientEngineError::HttpTransportFailed)?
        .map_err(|_| ClientEngineError::HttpTransportFailed)
}

pub(crate) fn validate_header_component(val: &str) -> Result<(), ClientEngineError> {
    if val.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(ClientEngineError::InvalidEndpointUrl);
    }
    Ok(())
}

pub(crate) async fn read_http_response(
    stream: &mut SslStream<TcpStream>,
) -> Result<(u16, Vec<u8>), ClientEngineError> {
    let mut head_buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; HTTP_IO_BUF_BYTES];
    let head_end = loop {
        if let Some(pos) = head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if head_buf.len() >= MAX_HTTP_HEAD_BYTES {
            return Err(ClientEngineError::InvalidServerResponse);
        }
        let n = read_chunk_with_timeout(stream, &mut chunk).await?;
        if n == 0 {
            return Err(ClientEngineError::InvalidServerResponse);
        }
        let slice = chunk
            .get(..n)
            .ok_or(ClientEngineError::HttpTransportFailed)?;
        if head_buf.len().saturating_add(slice.len())
            > MAX_HTTP_HEAD_BYTES.saturating_add(HTTP_IO_BUF_BYTES)
        {
            return Err(ClientEngineError::InvalidServerResponse);
        }
        head_buf.extend_from_slice(slice);
    };

    let head_bytes = head_buf
        .get(..head_end)
        .ok_or(ClientEngineError::InvalidServerResponse)?;
    let (status, framing) = parse_response_head(head_bytes)?;
    let initial_body = head_buf.get(head_end.saturating_add(4)..).unwrap_or(&[]);

    let body = match framing {
        BodyFraming::Chunked => read_chunked_body(stream, initial_body).await?,
        BodyFraming::ContentLength(len) => read_exact_body(stream, initial_body, len).await?,
        BodyFraming::CloseDelimited => read_eof_body(stream, initial_body).await?,
    };
    Ok((status, body))
}

fn parse_response_head(head_bytes: &[u8]) -> Result<(u16, BodyFraming), ClientEngineError> {
    let head_str =
        std::str::from_utf8(head_bytes).map_err(|_| ClientEngineError::InvalidServerResponse)?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or(ClientEngineError::InvalidServerResponse)?;
    if !status_line.starts_with("HTTP/1.1 ") && !status_line.starts_with("HTTP/1.0 ") {
        return Err(ClientEngineError::InvalidServerResponse);
    }
    let (_, after_proto) = status_line
        .split_once(' ')
        .ok_or(ClientEngineError::InvalidServerResponse)?;
    let code_str = after_proto
        .split_whitespace()
        .next()
        .ok_or(ClientEngineError::InvalidServerResponse)?;
    let status: u16 = code_str
        .parse()
        .map_err(|_| ClientEngineError::InvalidServerResponse)?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or(ClientEngineError::InvalidServerResponse)?;
        let header_name = name.trim();
        let header_val = value.trim();
        if header_name.eq_ignore_ascii_case("content-length") {
            let parsed_len: usize = header_val
                .parse()
                .map_err(|_| ClientEngineError::InvalidServerResponse)?;
            if parsed_len > MAX_HTTP_RESPONSE_BYTES {
                return Err(ClientEngineError::PayloadTooLarge);
            }
            if let Some(prev) = content_length {
                if prev != parsed_len {
                    return Err(ClientEngineError::InvalidServerResponse);
                }
            }
            content_length = Some(parsed_len);
        } else if header_name.eq_ignore_ascii_case("transfer-encoding")
            && header_val.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
    }

    if is_chunked && content_length.is_some() {
        return Err(ClientEngineError::InvalidServerResponse);
    }
    let framing = if is_chunked {
        BodyFraming::Chunked
    } else if let Some(len) = content_length {
        BodyFraming::ContentLength(len)
    } else {
        BodyFraming::CloseDelimited
    };
    Ok((status, framing))
}

async fn read_exact_body(
    stream: &mut SslStream<TcpStream>,
    initial: &[u8],
    len: usize,
) -> Result<Vec<u8>, ClientEngineError> {
    if len > MAX_HTTP_RESPONSE_BYTES {
        return Err(ClientEngineError::PayloadTooLarge);
    }
    let mut out = Vec::with_capacity(len);
    let initial_take = initial.len().min(len);
    if let Some(prefix) = initial.get(..initial_take) {
        out.extend_from_slice(prefix);
    }
    let mut chunk = [0u8; HTTP_IO_BUF_BYTES];
    while out.len() < len {
        let n = read_chunk_with_timeout(stream, &mut chunk).await?;
        if n == 0 {
            return Err(ClientEngineError::HttpTransportFailed);
        }
        let remaining = len.saturating_sub(out.len());
        let take = n.min(remaining);
        let slice = chunk
            .get(..take)
            .ok_or(ClientEngineError::HttpTransportFailed)?;
        out.extend_from_slice(slice);
    }
    Ok(out)
}

async fn read_eof_body(
    stream: &mut SslStream<TcpStream>,
    initial: &[u8],
) -> Result<Vec<u8>, ClientEngineError> {
    if initial.len() > MAX_HTTP_RESPONSE_BYTES {
        return Err(ClientEngineError::PayloadTooLarge);
    }
    let mut out = initial.to_vec();
    let mut chunk = [0u8; HTTP_IO_BUF_BYTES];
    loop {
        let n = read_chunk_with_timeout(stream, &mut chunk).await?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > MAX_HTTP_RESPONSE_BYTES {
            return Err(ClientEngineError::PayloadTooLarge);
        }
        let slice = chunk
            .get(..n)
            .ok_or(ClientEngineError::HttpTransportFailed)?;
        out.extend_from_slice(slice);
    }
    Ok(out)
}

async fn read_chunked_body(
    stream: &mut SslStream<TcpStream>,
    initial: &[u8],
) -> Result<Vec<u8>, ClientEngineError> {
    let mut pending = initial.to_vec();
    let mut out = Vec::new();
    let mut io_buf = [0u8; HTTP_IO_BUF_BYTES];

    loop {
        let chunk_size = next_chunk_size(stream, &mut pending, &mut io_buf).await?;
        if chunk_size == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(chunk_size) > MAX_HTTP_RESPONSE_BYTES {
            return Err(ClientEngineError::PayloadTooLarge);
        }
        let needed = chunk_size.saturating_add(2);
        while pending.len() < needed {
            let n = read_chunk_with_timeout(stream, &mut io_buf).await?;
            if n == 0 {
                return Err(ClientEngineError::HttpTransportFailed);
            }
            let slice = io_buf
                .get(..n)
                .ok_or(ClientEngineError::HttpTransportFailed)?;
            if pending.len().saturating_add(slice.len())
                > MAX_HTTP_RESPONSE_BYTES.saturating_add(HTTP_IO_BUF_BYTES)
            {
                return Err(ClientEngineError::PayloadTooLarge);
            }
            pending.extend_from_slice(slice);
        }
        if pending.get(chunk_size..needed) != Some(b"\r\n") {
            return Err(ClientEngineError::InvalidServerResponse);
        }
        let data = pending
            .get(..chunk_size)
            .ok_or(ClientEngineError::InvalidServerResponse)?;
        out.extend_from_slice(data);
        pending.drain(..needed);
    }
}

async fn next_chunk_size(
    stream: &mut SslStream<TcpStream>,
    pending: &mut Vec<u8>,
    io_buf: &mut [u8; HTTP_IO_BUF_BYTES],
) -> Result<usize, ClientEngineError> {
    let line_end = loop {
        if let Some(pos) = pending.windows(2).position(|w| w == b"\r\n") {
            break pos;
        }
        if pending.len() > MAX_HTTP_RESPONSE_BYTES.saturating_add(HTTP_IO_BUF_BYTES) {
            return Err(ClientEngineError::PayloadTooLarge);
        }
        let n = read_chunk_with_timeout(stream, io_buf).await?;
        if n == 0 {
            return Err(ClientEngineError::InvalidServerResponse);
        }
        let slice = io_buf
            .get(..n)
            .ok_or(ClientEngineError::HttpTransportFailed)?;
        pending.extend_from_slice(slice);
    };
    let size_line_bytes = pending
        .get(..line_end)
        .ok_or(ClientEngineError::InvalidServerResponse)?;
    let size_line = std::str::from_utf8(size_line_bytes)
        .map_err(|_| ClientEngineError::InvalidServerResponse)?;
    let size_hex = size_line
        .split_once(';')
        .map_or(size_line, |(hex, _)| hex)
        .trim();
    let chunk_size = usize::from_str_radix(size_hex, 16)
        .map_err(|_| ClientEngineError::InvalidServerResponse)?;
    pending.drain(..line_end.saturating_add(2));
    Ok(chunk_size)
}
fn validate_hex_uuid(raw: &str) -> Result<(), ClientEngineError> {
    let trimmed = raw.trim();
    if trimmed.len() != UUID_LEN * 2 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ClientEngineError::InvalidConfig(
            "token sesi wajib berupa 32 karakter heksadesimal".to_owned(),
        ));
    }
    Ok(())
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

fn find_val<'a>(entries: &'a [(&'a str, CborValue<'a>)], key: &str) -> Option<&'a CborValue<'a>> {
    entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
}

fn req_bytes<'a>(
    entries: &'a [(&'a str, CborValue<'a>)],
    key: &str,
) -> Result<&'a [u8], ClientEngineError> {
    match find_val(entries, key) {
        Some(CborValue::Bytes(b)) => Ok(*b),
        _ => Err(ClientEngineError::InvalidServerResponse),
    }
}

fn req_u64(entries: &[(&str, CborValue<'_>)], key: &str) -> Result<u64, ClientEngineError> {
    match find_val(entries, key) {
        Some(CborValue::Uint(v)) => Ok(*v),
        _ => Err(ClientEngineError::InvalidServerResponse),
    }
}

fn req_text<'a>(
    entries: &'a [(&'a str, CborValue<'a>)],
    key: &str,
) -> Result<&'a str, ClientEngineError> {
    match find_val(entries, key) {
        Some(CborValue::Text(s)) => Ok(*s),
        _ => Err(ClientEngineError::InvalidServerResponse),
    }
}

struct WireEventOwned {
    event_id: Vec<u8>,
    device_id: Vec<u8>,
    device_prev_hash: Vec<u8>,
    occurred_at_us: u64,
    payload: Vec<u8>,
    sig_ed25519: Vec<u8>,
    sig_mldsa65: Vec<u8>,
    sig_actor_ed25519: Vec<u8>,
    approver_actor_id: Option<Vec<u8>>,
    sig_approver_ed25519: Option<Vec<u8>>,
}

fn uncompressed_budget_limit(envelopes: &[StoredOutboxEnvelope]) -> usize {
    let max_count = envelopes.len().min(MAX_SYNC_BATCH_EVENTS);
    let mut est_bytes: usize = 32;
    let mut count = 0usize;
    for env in envelopes.iter().take(max_count) {
        let item_bytes = env.envelope_cbor.len().saturating_add(16);
        if count > 0 && est_bytes.saturating_add(item_bytes) > MAX_SYNC_BATCH_UNCOMPRESSED_BYTES {
            break;
        }
        est_bytes = est_bytes.saturating_add(item_bytes);
        count = count.saturating_add(1);
    }
    count
}

fn prefix_fits_budget(
    envelopes: &[StoredOutboxEnvelope],
    count: usize,
    dict_id: Option<u32>,
    max_compressed: usize,
) -> Result<bool, ClientEngineError> {
    let slice = envelopes
        .get(..count)
        .ok_or(ClientEngineError::PayloadTooLarge)?;
    let raw = encode_ingest_request_from_stored(slice)?;
    if raw.len() > MAX_SYNC_BATCH_UNCOMPRESSED_BYTES && count > 1 {
        return Ok(false);
    }
    match compress_zstd_dict_or_plain(&raw, dict_id, DEFAULT_ZSTD_LEVEL) {
        Ok(compressed) => Ok(compressed.len() <= max_compressed),
        Err(_) => Ok(false),
    }
}

/// Selects the largest prefix of `envelopes` fitting `MAX_SYNC_BATCH_EVENTS` (250),
/// `MAX_SYNC_BATCH_UNCOMPRESSED_BYTES` (12 MiB), and `TARGET_SYNC_BATCH_COMPRESSED_BYTES`
/// (1.5 MiB, allowing a single valid envelope up to `MAX_ZSTD_COMPRESSED_BYTES` = 2 MiB).
pub fn select_ingest_batch_prefix(
    envelopes: &[StoredOutboxEnvelope],
    dict_id: Option<u32>,
) -> Result<&[StoredOutboxEnvelope], ClientEngineError> {
    if envelopes.is_empty() {
        return Ok(&[]);
    }
    let upper = uncompressed_budget_limit(envelopes);
    if prefix_fits_budget(
        envelopes,
        upper,
        dict_id,
        TARGET_SYNC_BATCH_COMPRESSED_BYTES,
    )? {
        return envelopes
            .get(..upper)
            .ok_or(ClientEngineError::PayloadTooLarge);
    }
    if !prefix_fits_budget(envelopes, 1, dict_id, MAX_ZSTD_COMPRESSED_BYTES)? {
        return Err(ClientEngineError::PayloadTooLarge);
    }
    let mut lo = 1usize;
    let mut hi = upper.saturating_sub(1);
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if prefix_fits_budget(envelopes, mid, dict_id, TARGET_SYNC_BATCH_COMPRESSED_BYTES)? {
            lo = mid;
        } else {
            hi = mid.saturating_sub(1);
        }
    }
    envelopes
        .get(..lo)
        .ok_or(ClientEngineError::PayloadTooLarge)
}

/// Converts SQLCipher stored envelopes (`occurred_at`) into Jalur A wire requests (`occurred_at_us`).
pub fn encode_ingest_request_from_stored(
    envelopes: &[StoredOutboxEnvelope],
) -> Result<Vec<u8>, ClientEngineError> {
    let mut owned = Vec::with_capacity(envelopes.len());
    for env in envelopes {
        owned.push(decode_wire_record(&env.envelope_cbor)?);
    }

    let mut maps = Vec::with_capacity(owned.len());
    for item in &owned {
        maps.push(wire_record_to_cbor(item));
    }

    let root = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_EVENTS, CborValue::MapList(maps)),
    ]);
    Ok(encode(&root)?)
}

fn decode_wire_record(raw: &[u8]) -> Result<WireEventOwned, ClientEngineError> {
    let root = decode_deterministic(raw)?;
    let CborValue::Map(entries) = root else {
        return Err(ClientEngineError::InvalidServerResponse);
    };
    let approver_actor_id = match find_val(&entries, KEY_APPROVER_ACTOR_ID) {
        Some(CborValue::Bytes(b)) => Some(b.to_vec()),
        None => None,
        Some(_) => return Err(ClientEngineError::InvalidServerResponse),
    };
    let sig_approver_ed25519 = match find_val(&entries, KEY_SIG_APPROVER_ED25519) {
        Some(CborValue::Bytes(b)) => Some(b.to_vec()),
        None => None,
        Some(_) => return Err(ClientEngineError::InvalidServerResponse),
    };
    Ok(WireEventOwned {
        event_id: req_bytes(&entries, KEY_EVENT_ID)?.to_vec(),
        device_id: req_bytes(&entries, KEY_DEVICE_ID)?.to_vec(),
        device_prev_hash: req_bytes(&entries, KEY_DEVICE_PREV_HASH)?.to_vec(),
        occurred_at_us: req_u64(&entries, KEY_OCCURRED_AT)?,
        payload: req_bytes(&entries, KEY_PAYLOAD)?.to_vec(),
        sig_ed25519: req_bytes(&entries, KEY_SIG_ED25519)?.to_vec(),
        sig_mldsa65: req_bytes(&entries, KEY_SIG_MLDSA65)?.to_vec(),
        sig_actor_ed25519: req_bytes(&entries, KEY_SIG_ACTOR_ED25519)?.to_vec(),
        approver_actor_id,
        sig_approver_ed25519,
    })
}

fn wire_record_to_cbor<'a>(item: &'a WireEventOwned) -> Vec<(&'a str, CborValue<'a>)> {
    let mut m = vec![
        (KEY_EVENT_ID, CborValue::Bytes(&item.event_id)),
        (KEY_DEVICE_ID, CborValue::Bytes(&item.device_id)),
        (
            KEY_DEVICE_PREV_HASH,
            CborValue::Bytes(&item.device_prev_hash),
        ),
        (KEY_OCCURRED_AT_US, CborValue::Uint(item.occurred_at_us)),
        (KEY_PAYLOAD, CborValue::Bytes(&item.payload)),
        (KEY_SIG_ED25519, CborValue::Bytes(&item.sig_ed25519)),
        (KEY_SIG_MLDSA65, CborValue::Bytes(&item.sig_mldsa65)),
        (
            KEY_SIG_ACTOR_ED25519,
            CborValue::Bytes(&item.sig_actor_ed25519),
        ),
    ];
    if let (Some(app_id), Some(app_sig)) = (
        item.approver_actor_id.as_deref(),
        item.sig_approver_ed25519.as_deref(),
    ) {
        m.push((KEY_APPROVER_ACTOR_ID, CborValue::Bytes(app_id)));
        m.push((KEY_SIG_APPROVER_ED25519, CborValue::Bytes(app_sig)));
    }
    m
}

fn decode_ingest_response(raw: &[u8]) -> Result<ClientIngestOutcome, ClientEngineError> {
    let root = decode_deterministic(raw).map_err(|_| ClientEngineError::InvalidServerResponse)?;
    let CborValue::Map(entries) = root else {
        return Err(ClientEngineError::InvalidServerResponse);
    };
    if req_u64(&entries, KEY_SCHEMA)? != WIRE_SCHEMA_V1 {
        return Err(ClientEngineError::InvalidServerResponse);
    }
    let packed = req_bytes(&entries, KEY_ACCEPTED_EVENT_IDS)?;
    let chunks = packed.chunks_exact(UUID_LEN);
    if !chunks.remainder().is_empty() {
        return Err(ClientEngineError::InvalidServerResponse);
    }
    let mut accepted_ids = Vec::with_capacity(packed.len() / UUID_LEN);
    for chunk in chunks {
        let fixed: [u8; UUID_LEN] = chunk
            .try_into()
            .map_err(|_| ClientEngineError::InvalidServerResponse)?;
        accepted_ids.push(EventId::from_bytes(fixed));
    }
    let newly_inserted_count = usize::try_from(req_u64(&entries, KEY_NEWLY_INSERTED_COUNT)?)
        .map_err(|_| ClientEngineError::InvalidServerResponse)?;
    let server_now_micros = i64::try_from(req_u64(&entries, KEY_SERVER_NOW_MICROS)?)
        .map_err(|_| ClientEngineError::InvalidServerResponse)?;
    Ok(ClientIngestOutcome {
        accepted_ids,
        newly_inserted_count,
        server_now_micros,
    })
}

fn is_dict_compression_rejection(err: &ClientEngineError) -> bool {
    matches!(
        err,
        ClientEngineError::ServerRejectedHttp { status, code, .. }
            if *status == HTTP_STATUS_BAD_REQUEST && code == SERVER_ERR_INVALID_COMPRESSION
    )
}

fn parse_supported_dict_ids(
    entries: &[(&str, CborValue<'_>)],
) -> Result<Vec<u32>, ClientEngineError> {
    let raw = match find_val(entries, KEY_SUPPORTED_DICT_IDS) {
        None => return Ok(Vec::new()),
        Some(CborValue::Bytes(bytes)) => *bytes,
        Some(_) => return Err(ClientEngineError::InvalidServerResponse),
    };
    let max_bytes = MAX_PEER_DICT_IDS.saturating_mul(DICT_ID_WIRE_BYTES);
    if raw.len() > max_bytes {
        return Err(ClientEngineError::InvalidServerResponse);
    }
    let (chunks, remainder) = raw.as_chunks::<DICT_ID_WIRE_BYTES>();
    if !remainder.is_empty() {
        return Err(ClientEngineError::InvalidServerResponse);
    }
    let mut ids = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let id = u32::from_le_bytes(*chunk);
        if id == DICT_ID_RESERVED {
            return Err(ClientEngineError::InvalidServerResponse);
        }
        ids.push(id);
    }
    Ok(ids)
}

fn decode_status_horizon(
    entries: &[(&str, CborValue<'_>)],
) -> Result<DeviceHorizon, ClientEngineError> {
    let head_raw: [u8; HASH_LEN] = req_bytes(entries, KEY_DEVICE_HEAD_HASH)?
        .try_into()
        .map_err(|_| ClientEngineError::InvalidServerResponse)?;
    let last_accepted_occurred_at = match find_val(entries, KEY_LAST_ACCEPTED_OCCURRED_AT) {
        Some(CborValue::Uint(v)) => {
            Some(i64::try_from(*v).map_err(|_| ClientEngineError::InvalidServerResponse)?)
        }
        None => None,
        Some(_) => return Err(ClientEngineError::InvalidServerResponse),
    };
    Ok(DeviceHorizon {
        device_head_hash: Hash32::from_bytes(head_raw),
        last_accepted_occurred_at,
    })
}

fn decode_status_response_with_dicts(
    raw: &[u8],
) -> Result<(SyncStatusReply, Vec<u32>), ClientEngineError> {
    let root = decode_deterministic(raw).map_err(|_| ClientEngineError::InvalidServerResponse)?;
    let CborValue::Map(entries) = root else {
        return Err(ClientEngineError::InvalidServerResponse);
    };
    if req_u64(&entries, KEY_SCHEMA)? != WIRE_SCHEMA_V1 {
        return Err(ClientEngineError::InvalidServerResponse);
    }
    let peer_dicts = parse_supported_dict_ids(&entries)?;
    let horizon = decode_status_horizon(&entries)?;
    let server_now_micros = i64::try_from(req_u64(&entries, KEY_SERVER_NOW_MICROS)?)
        .map_err(|_| ClientEngineError::InvalidServerResponse)?;

    let status_rows = match find_val(&entries, KEY_STATUSES) {
        Some(CborValue::MapList(rows)) => rows.as_slice(),
        Some(CborValue::TextList(items)) if items.is_empty() => &[],
        _ => return Err(ClientEngineError::InvalidServerResponse),
    };

    let mut statuses = Vec::with_capacity(status_rows.len());
    for row in status_rows {
        statuses.push(decode_status_row(row)?);
    }
    let reply = SyncStatusReply {
        horizon,
        statuses,
        server_now_micros,
    };
    Ok((reply, peer_dicts))
}

fn decode_status_row(row: &[(&str, CborValue<'_>)]) -> Result<SyncStatusEntry, ClientEngineError> {
    let id_raw: [u8; UUID_LEN] = req_bytes(row, KEY_EVENT_ID)?
        .try_into()
        .map_err(|_| ClientEngineError::InvalidServerResponse)?;
    let status = match req_text(row, KEY_STATUS)? {
        "ACKED" => SyncEventStatus::Acked,
        "PENDING" => SyncEventStatus::Pending,
        "MISSING" => SyncEventStatus::Missing,
        "REJECTED" => {
            let code_str = req_text(row, KEY_REJECT_CODE)?;
            let code =
                RejectCode::from_name(code_str).ok_or(ClientEngineError::InvalidServerResponse)?;
            SyncEventStatus::Rejected(code)
        }
        _ => return Err(ClientEngineError::InvalidServerResponse),
    };
    Ok(SyncStatusEntry {
        event_id: EventId::from_bytes(id_raw),
        status,
    })
}

pub(crate) fn parse_error_response(status: u16, raw: &[u8]) -> ClientEngineError {
    let Ok(CborValue::Map(entries)) = decode_deterministic(raw) else {
        return ClientEngineError::InvalidServerResponse;
    };
    let code = match find_val(&entries, KEY_ERROR_CODE) {
        Some(CborValue::Text(t)) => (*t).to_owned(),
        _ => "UNKNOWN".to_owned(),
    };
    let message = match find_val(&entries, KEY_MESSAGE) {
        Some(CborValue::Text(t)) => (*t).to_owned(),
        _ => "Permintaan ditolak oleh server.".to_owned(),
    };
    ClientEngineError::ServerRejectedHttp {
        status,
        code,
        message,
    }
}
