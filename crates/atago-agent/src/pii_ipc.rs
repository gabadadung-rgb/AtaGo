//! Loopback HTTP PII side-channel routes for `atago-agent` (`H5-eta2`, `K-3`, `E-06`).
//!
//! Enforces:
//! - `POST`-only structured JSON bodies (query strings rejected fail-closed).
//! - No compression (`Content-Encoding` other than empty/`identity` -> `415`).
//! - Strict body cap (`16 KiB` -> `413`).
//! - `Cache-Control: no-store` on every success and error response.
//! - Zero raw PII in error messages or logs; `Zeroizing<String>` for PII buffers.
//! - Owner erase route fails closed with `403` on cashier sessions (`H3-zeta`, `EVID-H5-30`).

use std::collections::BTreeMap;

use atago_client_engine::{
    ClientPiiError, ClientPiiLookup, ClientPiiTombstoneTrust, ClientPiiUpsertInput,
    ClientPiiUpsertOutcome, OwnedPiiCert, PiiSearchHit, MAX_PII_SEARCH_LIMIT,
};
use atago_core::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN, UUID_LEN};
use atago_core::pii_envelope::{PiiActor, PiiDevice};
use zeroize::Zeroizing;

use crate::ipc_router::{
    hex16, json_error_response, json_ok_response, json_quote, parse_json_object_bounded,
    HttpRawResponse, JsonVal, LocalAgentRuntime, ParsedHttpRequest,
};
use crate::pin_dialog::ActorCredentialResolver;

/// Strict maximum body size accepted on loopback PII routes (16 KiB).
pub const MAX_PII_HTTP_BODY_BYTES: usize = 16 * 1024;
const DEFAULT_PII_SEARCH_LIMIT: usize = 20;

fn pii_error_response(err: ClientPiiError) -> HttpRawResponse {
    match err {
        ClientPiiError::VaultLocked => json_error_response(423, "VAULT_LOCKED", "Vault terkunci."),
        ClientPiiError::OwnerSessionRequired => {
            json_error_response(403, "OWNER_SESSION_REQUIRED", "Akses khusus owner ditolak.")
        }
        ClientPiiError::ActorMismatch => json_error_response(
            403,
            "ACTOR_MISMATCH",
            "Aktor tidak cocok dengan sesi aktif.",
        ),
        ClientPiiError::PartyRefErased => json_error_response(
            409,
            "PARTY_REF_ERASED",
            "Referensi pelanggan telah dihapus.",
        ),
        ClientPiiError::VerifyKeyConflict => {
            json_error_response(409, "VERIFY_KEY_CONFLICT", "Konflik kunci verifikasi.")
        }
        ClientPiiError::CompressionForbidden => {
            json_error_response(415, "COMPRESSION_FORBIDDEN", "Kompresi payload dilarang.")
        }
        ClientPiiError::InvalidInput => {
            json_error_response(400, "INVALID_PII_INPUT", "Input permintaan tidak valid.")
        }
        ClientPiiError::Rejected(_) => {
            json_error_response(422, "PII_REJECTED", "Amplop pii ditolak.")
        }
        ClientPiiError::SigningFailed | ClientPiiError::StorageFailed => {
            json_error_response(422, "PII_OPERATION_FAILED", "Operasi pii gagal.")
        }
    }
}

fn validate_pii_request_hygiene(req: &ParsedHttpRequest) -> Option<HttpRawResponse> {
    if req.has_query || req.path.contains('?') {
        return Some(json_error_response(
            400,
            "QUERY_STRING_FORBIDDEN",
            "Parameter kueri URL dilarang pada endpoint pii.",
        ));
    }
    if let Some(enc) = req.header("content-encoding") {
        let trimmed = enc.trim();
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("identity") {
            return Some(json_error_response(
                415,
                "COMPRESSION_FORBIDDEN",
                "Kompresi Content-Encoding dilarang pada endpoint pii.",
            ));
        }
    }
    if req.body.len() > MAX_PII_HTTP_BODY_BYTES {
        return Some(json_error_response(
            413,
            "PAYLOAD_TOO_LARGE",
            "Ukuran body melebihi batas maksimum endpoint pii.",
        ));
    }
    if req.method != "POST" {
        return Some(json_error_response(
            405,
            "METHOD_NOT_ALLOWED",
            "Endpoint pii hanya menerima POST.",
        ));
    }
    None
}

fn decode_hex_bytes(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0usize;
    while let (Some(&hi_b), Some(&lo_b)) = (bytes.get(i), bytes.get(i.saturating_add(1))) {
        let hi = hex_digit(hi_b)?;
        let lo = hex_digit(lo_b)?;
        out.push((hi << 4) | lo);
        i = i.saturating_add(2);
    }
    Some(out)
}

const fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_fixed_hex<const N: usize>(raw: &str) -> Option<[u8; N]> {
    let bytes = decode_hex_bytes(raw)?;
    <[u8; N]>::try_from(bytes.as_slice()).ok()
}

fn get_str<'a>(map: &'a BTreeMap<String, JsonVal>, key: &str) -> Option<&'a str> {
    match map.get(key) {
        Some(JsonVal::Str(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn get_bool(map: &BTreeMap<String, JsonVal>, key: &str) -> Option<bool> {
    match map.get(key) {
        Some(JsonVal::Bool(b)) => Some(*b),
        _ => None,
    }
}

fn get_u64(map: &BTreeMap<String, JsonVal>, key: &str) -> Option<u64> {
    match map.get(key) {
        Some(JsonVal::Uint(v)) => Some(*v),
        _ => None,
    }
}

fn serialize_hit_json(hit: &PiiSearchHit) -> String {
    let phone = hit
        .contact_phone
        .as_ref()
        .map_or_else(|| "null".to_owned(), |p| json_quote(p.as_str()));
    format!(
        "{{\"party_ref\":{},\"display_name\":{},\"contact_phone\":{},\"version_occurred_at_us\":{}}}",
        json_quote(&hex16(&hit.party_ref)),
        json_quote(hit.display_name.as_str()),
        phone,
        hit.version_occurred_at_us,
    )
}

fn parse_body_map(body: &[u8]) -> Result<BTreeMap<String, JsonVal>, HttpRawResponse> {
    parse_json_object_bounded(body)
        .map_err(|_| json_error_response(400, "INVALID_JSON", "Payload JSON tidak valid."))
}

fn parse_upsert_input(body: &[u8]) -> Result<ClientPiiUpsertInput, HttpRawResponse> {
    let map = parse_body_map(body)?;
    let party_ref = get_str(&map, "party_ref")
        .and_then(decode_fixed_hex::<UUID_LEN>)
        .ok_or_else(|| pii_error_response(ClientPiiError::InvalidInput))?;
    let name = get_str(&map, "display_name")
        .ok_or_else(|| pii_error_response(ClientPiiError::InvalidInput))?;
    let occurred_at_us = get_u64(&map, "occurred_at_us")
        .and_then(|v| i64::try_from(v).ok())
        .ok_or_else(|| pii_error_response(ClientPiiError::InvalidInput))?;
    Ok(ClientPiiUpsertInput {
        party_ref,
        display_name: Zeroizing::new(name.to_owned()),
        contact_phone: get_str(&map, "contact_phone").map(|p| Zeroizing::new(p.to_owned())),
        occurred_at_us,
    })
}

fn bad_tombstone_req() -> HttpRawResponse {
    json_error_response(
        400,
        "INVALID_TOMBSTONE_REQUEST",
        "Input tombstone tidak valid.",
    )
}

fn req_hex<const N: usize>(
    map: &BTreeMap<String, JsonVal>,
    key: &str,
) -> Result<[u8; N], HttpRawResponse> {
    get_str(map, key)
        .and_then(decode_fixed_hex)
        .ok_or_else(bad_tombstone_req)
}

fn parse_tombstone_trust(
    map: &BTreeMap<String, JsonVal>,
) -> Result<(Vec<u8>, ClientPiiTombstoneTrust), HttpRawResponse> {
    let tombstone_cbor = get_str(map, "tombstone_hex")
        .and_then(decode_hex_bytes)
        .ok_or_else(bad_tombstone_req)?;
    let cert_cbor = get_str(map, "cert_cbor_hex")
        .and_then(decode_hex_bytes)
        .ok_or_else(bad_tombstone_req)?;
    let actor_id = req_hex::<UUID_LEN>(map, "actor_id")?;
    let trust = ClientPiiTombstoneTrust {
        owner_pubs: vec![req_hex::<ED25519_PUBKEY_LEN>(map, "owner_pub_hex")?],
        devices: vec![PiiDevice {
            device_id: req_hex::<UUID_LEN>(map, "device_id")?,
            ed25519_pub: req_hex::<ED25519_PUBKEY_LEN>(map, "device_pub_hex")?,
            active: get_bool(map, "device_active").unwrap_or(true),
        }],
        actors: vec![PiiActor {
            actor_id,
            ed25519_pub: req_hex::<ED25519_PUBKEY_LEN>(map, "actor_pub_hex")?,
            active: get_bool(map, "actor_active").unwrap_or(true),
            is_owner: get_bool(map, "actor_is_owner").unwrap_or(true),
        }],
        certs: vec![OwnedPiiCert {
            subject_actor_id: actor_id,
            cert_cbor,
            owner_sig: req_hex::<ED25519_SIG_LEN>(map, "cert_owner_sig_hex")?,
            revoked: get_bool(map, "cert_revoked").unwrap_or(false),
        }],
    };
    Ok((tombstone_cbor, trust))
}

impl<P, R> LocalAgentRuntime<P, R>
where
    R: ActorCredentialResolver + 'static,
{
    pub(crate) async fn handle_pii_route(&self, req: &ParsedHttpRequest) -> HttpRawResponse {
        if let Some(resp) = validate_pii_request_hygiene(req) {
            return resp;
        }
        match req.path.as_str() {
            "/api/v1/pii/search" => self.route_pii_search(&req.body).await,
            "/api/v1/pii/get" => self.route_pii_get(&req.body).await,
            "/api/v1/pii/upsert" => self.route_pii_upsert(&req.body).await,
            "/api/v1/pii/tombstone/apply" => self.route_pii_tombstone_apply(&req.body).await,
            "/api/v1/owner/pii/erase/prepare" => {
                json_error_response(403, "OWNER_SESSION_REQUIRED", "Akses khusus owner ditolak.")
            }
            _ => json_error_response(404, "ROUTE_NOT_FOUND", "Endpoint lokal tidak ditemukan."),
        }
    }

    async fn route_pii_search(&self, body: &[u8]) -> HttpRawResponse {
        let map = match parse_body_map(body) {
            Ok(m) => m,
            Err(resp) => return resp,
        };
        let query = Zeroizing::new(get_str(&map, "query").unwrap_or("").to_owned());
        let limit_u64 = get_u64(&map, "limit").unwrap_or(DEFAULT_PII_SEARCH_LIMIT as u64);
        let limit = match usize::try_from(limit_u64) {
            Ok(v) if v <= MAX_PII_SEARCH_LIMIT => v,
            _ => return pii_error_response(ClientPiiError::InvalidInput),
        };
        match self
            .engine
            .pii_search_customers(query.as_str().to_owned(), limit)
            .await
        {
            Ok(hits) => {
                let items: Vec<String> = hits.iter().map(serialize_hit_json).collect();
                json_ok_response(
                    format!("{{\"ok\":true,\"hits\":[{}]}}", items.join(",")),
                    None,
                )
            }
            Err(err) => pii_error_response(err),
        }
    }

    async fn route_pii_get(&self, body: &[u8]) -> HttpRawResponse {
        let map = match parse_body_map(body) {
            Ok(m) => m,
            Err(resp) => return resp,
        };
        let Some(party_ref) = get_str(&map, "party_ref").and_then(decode_fixed_hex::<UUID_LEN>)
        else {
            return pii_error_response(ClientPiiError::InvalidInput);
        };
        match self.engine.pii_get_customer(party_ref).await {
            Ok(ClientPiiLookup::Active(hit)) => json_ok_response(
                format!(
                    "{{\"ok\":true,\"status\":\"ACTIVE\",\"hit\":{}}}",
                    serialize_hit_json(&hit)
                ),
                None,
            ),
            Ok(ClientPiiLookup::Tombstoned) => {
                json_ok_response("{\"ok\":true,\"status\":\"TOMBSTONED\"}".to_owned(), None)
            }
            Ok(ClientPiiLookup::Absent) => {
                json_ok_response("{\"ok\":true,\"status\":\"ABSENT\"}".to_owned(), None)
            }
            Err(err) => pii_error_response(err),
        }
    }

    async fn route_pii_upsert(&self, body: &[u8]) -> HttpRawResponse {
        let input = match parse_upsert_input(body) {
            Ok(i) => i,
            Err(resp) => return resp,
        };
        let active_actor = self.engine.current_state().active_actor_id;
        let creds = match self
            .credential_resolver
            .resolve_cashier_credentials(active_actor)
        {
            Ok(c) => c,
            Err(_) => return pii_error_response(ClientPiiError::VaultLocked),
        };
        match self.engine.pii_upsert_customer(input, creds.signer).await {
            Ok(ClientPiiUpsertOutcome::Applied { occurred_at_us, .. }) => json_ok_response(
                format!(
                    "{{\"ok\":true,\"outcome\":\"APPLIED\",\"occurred_at_us\":{occurred_at_us}}}"
                ),
                None,
            ),
            Ok(ClientPiiUpsertOutcome::IgnoredOlder) => json_ok_response(
                "{\"ok\":true,\"outcome\":\"IGNORED_OLDER\"}".to_owned(),
                None,
            ),
            Err(err) => pii_error_response(err),
        }
    }

    async fn route_pii_tombstone_apply(&self, body: &[u8]) -> HttpRawResponse {
        let map = match parse_body_map(body) {
            Ok(m) => m,
            Err(resp) => return resp,
        };
        let (tombstone_cbor, trust) = match parse_tombstone_trust(&map) {
            Ok(pair) => pair,
            Err(resp) => return resp,
        };
        match self.engine.pii_apply_tombstone(tombstone_cbor, trust).await {
            Ok(inserted) => {
                json_ok_response(format!("{{\"ok\":true,\"inserted\":{inserted}}}"), None)
            }
            Err(err) => pii_error_response(err),
        }
    }
}
