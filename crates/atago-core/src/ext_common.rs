//! Shared readers and writer for `body.ext.inventory` payloads (RFC 12B-0 v5, chapters 8, 10).
//!
//! Pure helpers over deterministic CBOR. `admit()` is not touched: these functions only
//! serve the Fase 12B-1A master-data parsers. Every rule failure is `InvalidPosPayload`.

use crate::cbor::{encode, CborValue};
use crate::constants::{
    EXT_NS_INVENTORY, EXT_NS_STEP_UP, INVENTORY_SCHEMA_VERSION, KEY_ACTOR_ID, KEY_BODY,
    KEY_ENTRIES, KEY_EXT, KEY_SCHEMA, KEY_TYPE, MAX_AMOUNT_MINOR, REQUIRED_ROOT_KEYS, UUID_LEN,
};
use crate::error::DomainError;
use crate::ids::ActorId;
use crate::payload::encode_validated_payload;
use crate::payload_shape::{as_map, lookup};

/// Borrowed view of one decoded CBOR map.
pub type MapView<'v, 'a> = &'v [(&'a str, CborValue<'a>)];
/// Borrowed view of one decoded `MapList`.
pub type RowsView<'v, 'a> = &'v [Vec<(&'a str, CborValue<'a>)>];

/// Decoded envelope of an inventory-namespace payload.
#[derive(Debug)]
pub struct ExtView<'v, 'a> {
    pub actor_id: ActorId,
    /// The whole `body.ext` map (read by the step-up reader).
    pub ext: MapView<'v, 'a>,
    /// The `body.ext.inventory` map.
    pub inventory: MapView<'v, 'a>,
}

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

/// Rejects any key that is not in `allowed` (closed key sets, SAD 5.3 style).
pub fn require_closed_keys(map: MapView<'_, '_>, allowed: &[&str]) -> Result<(), DomainError> {
    if map.iter().all(|(key, _)| allowed.contains(key)) {
        Ok(())
    } else {
        Err(invalid())
    }
}

/// Required unsigned integer that fits `i64` (money, epoch milliseconds).
pub fn read_u63(map: MapView<'_, '_>, key: &str) -> Result<u64, DomainError> {
    match lookup(map, key) {
        Some(CborValue::Uint(v)) if *v <= MAX_AMOUNT_MINOR => Ok(*v),
        _ => Err(invalid()),
    }
}

/// Optional unsigned integer that fits `i64`; an absent key is `None`.
pub fn read_opt_u63(map: MapView<'_, '_>, key: &str) -> Result<Option<u64>, DomainError> {
    match lookup(map, key) {
        None => Ok(None),
        Some(CborValue::Uint(v)) if *v <= MAX_AMOUNT_MINOR => Ok(Some(*v)),
        Some(_) => Err(invalid()),
    }
}

/// Binary flag encoded as `u64` 0 or 1 (CBOR booleans are forbidden, SAD 4.1).
pub fn read_flag(map: MapView<'_, '_>, key: &str) -> Result<bool, DomainError> {
    match lookup(map, key) {
        Some(CborValue::Uint(0)) => Ok(false),
        Some(CborValue::Uint(1)) => Ok(true),
        _ => Err(invalid()),
    }
}

fn is_clean_text(text: &str, max_bytes: usize, allow_empty: bool) -> bool {
    text.len() <= max_bytes
        && !text.chars().any(char::is_control)
        && (allow_empty || !text.trim().is_empty())
}

fn read_text_with<'v, 'a>(
    map: MapView<'v, 'a>,
    key: &str,
    max_bytes: usize,
    allow_empty: bool,
) -> Result<&'a str, DomainError> {
    match lookup(map, key) {
        Some(CborValue::Text(text)) if is_clean_text(text, max_bytes, allow_empty) => Ok(*text),
        _ => Err(invalid()),
    }
}

/// Required non-blank text without control characters, at most `max_bytes` UTF-8 bytes.
pub fn read_text<'v, 'a>(
    map: MapView<'v, 'a>,
    key: &str,
    max_bytes: usize,
) -> Result<&'a str, DomainError> {
    read_text_with(map, key, max_bytes, false)
}

/// Like [`read_text`] but the empty string is allowed (for example a missing barcode).
pub fn read_text_or_empty<'v, 'a>(
    map: MapView<'v, 'a>,
    key: &str,
    max_bytes: usize,
) -> Result<&'a str, DomainError> {
    read_text_with(map, key, max_bytes, true)
}

/// Required text that must equal one of `allowed` (enum-like fields).
pub fn read_choice<'v, 'a>(
    map: MapView<'v, 'a>,
    key: &str,
    allowed: &[&str],
) -> Result<&'a str, DomainError> {
    match lookup(map, key) {
        Some(CborValue::Text(text)) if allowed.contains(text) => Ok(*text),
        _ => Err(invalid()),
    }
}

/// Optional list of clean texts; an absent key or an empty list means no items.
/// At most `max_items` items, each non-blank, without control characters, at most `max_bytes` bytes.
pub fn read_text_list<'v, 'a>(
    map: MapView<'v, 'a>,
    key: &str,
    max_items: usize,
    max_bytes: usize,
) -> Result<Vec<&'a str>, DomainError> {
    match lookup(map, key) {
        None => Ok(Vec::new()),
        Some(CborValue::TextList(items))
            if items.len() <= max_items
                && items.iter().all(|text| {
                    !text.trim().is_empty()
                        && text.len() <= max_bytes
                        && !text.chars().any(char::is_control)
                }) =>
        {
            Ok(items.clone())
        }
        _ => Err(invalid()),
    }
}

/// Required 16-byte identifier.
pub fn read_bytes16(map: MapView<'_, '_>, key: &str) -> Result<[u8; UUID_LEN], DomainError> {
    match lookup(map, key) {
        Some(CborValue::Bytes(raw)) => <[u8; UUID_LEN]>::try_from(*raw).map_err(|_| invalid()),
        _ => Err(invalid()),
    }
}

/// Optional 16-byte identifier; an absent key is `None`, a wrong length is an error.
pub fn read_opt_bytes16(
    map: MapView<'_, '_>,
    key: &str,
) -> Result<Option<[u8; UUID_LEN]>, DomainError> {
    match lookup(map, key) {
        None => Ok(None),
        Some(CborValue::Bytes(raw)) => <[u8; UUID_LEN]>::try_from(*raw)
            .map(Some)
            .map_err(|_| invalid()),
        Some(_) => Err(invalid()),
    }
}

/// `MapList` with `min..=max` rows. The decoder reads an empty array as an empty `TextList`,
/// so an empty list is accepted here only when `min == 0`.
pub fn read_rows<'v, 'a>(
    map: MapView<'v, 'a>,
    key: &str,
    min: usize,
    max: usize,
) -> Result<RowsView<'v, 'a>, DomainError> {
    match lookup(map, key) {
        Some(CborValue::MapList(rows)) if (min..=max).contains(&rows.len()) => Ok(rows.as_slice()),
        Some(CborValue::TextList(items)) if min == 0 && items.is_empty() => Ok(&[]),
        _ => Err(invalid()),
    }
}

/// Optional nested map; an absent key is `None`.
pub fn read_opt_map<'v, 'a>(
    map: MapView<'v, 'a>,
    key: &str,
) -> Result<Option<MapView<'v, 'a>>, DomainError> {
    match lookup(map, key) {
        None => Ok(None),
        Some(CborValue::Map(entries)) => Ok(Some(entries.as_slice())),
        Some(_) => Err(invalid()),
    }
}

fn check_header(root: MapView<'_, '_>, expected_type: &str) -> Result<(), DomainError> {
    if root.len() != REQUIRED_ROOT_KEYS.len() {
        return Err(DomainError::MalformedCbor);
    }
    match lookup(root, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == INVENTORY_SCHEMA_VERSION => {}
        _ => return Err(invalid()),
    }
    match lookup(root, KEY_TYPE) {
        Some(CborValue::Text(t)) if *t == expected_type => Ok(()),
        _ => Err(invalid()),
    }
}

fn nested_map<'v, 'a>(map: MapView<'v, 'a>, key: &str) -> Result<MapView<'v, 'a>, DomainError> {
    match lookup(map, key) {
        Some(CborValue::Map(entries)) => Ok(entries.as_slice()),
        _ => Err(invalid()),
    }
}

/// Opens `{schema, type, body{actor_id, ext{inventory[, step_up]}}}` and returns the maps.
/// `allow_step_up` says whether the type may carry `ext.step_up`; presence is checked later.
pub fn open_ext<'v, 'a>(
    root: &'v CborValue<'a>,
    expected_type: &str,
    allow_step_up: bool,
) -> Result<ExtView<'v, 'a>, DomainError> {
    open_ext_with_body_keys(root, expected_type, allow_step_up, &[])
}

/// Like [`open_ext`], but `body` may also carry the keys listed in `extra_body_keys` (for
/// example `entries` on journaled types). Every other body key is still rejected.
pub fn open_ext_with_body_keys<'v, 'a>(
    root: &'v CborValue<'a>,
    expected_type: &str,
    allow_step_up: bool,
    extra_body_keys: &[&str],
) -> Result<ExtView<'v, 'a>, DomainError> {
    let root_map = as_map(root).map_err(|_| DomainError::MalformedCbor)?;
    check_header(root_map, expected_type)?;
    let body = nested_map(root_map, KEY_BODY)?;
    let mut allowed_body: Vec<&str> = vec![KEY_ACTOR_ID, KEY_EXT];
    allowed_body.extend_from_slice(extra_body_keys);
    require_closed_keys(body, &allowed_body)?;
    let actor_id = ActorId::from_bytes(read_bytes16(body, KEY_ACTOR_ID)?);
    let ext = nested_map(body, KEY_EXT)?;
    let allowed: &[&str] = if allow_step_up {
        &[EXT_NS_INVENTORY, EXT_NS_STEP_UP]
    } else {
        &[EXT_NS_INVENTORY]
    };
    require_closed_keys(ext, allowed)?;
    let inventory = nested_map(ext, EXT_NS_INVENTORY)?;
    Ok(ExtView {
        actor_id,
        ext,
        inventory,
    })
}

/// Builds the full deterministic payload for an inventory-namespace event.
pub fn encode_inventory_payload(
    event_type: &str,
    actor_id: &ActorId,
    inventory: CborValue<'_>,
    step_up: Option<CborValue<'_>>,
) -> Result<Vec<u8>, DomainError> {
    let mut ext = vec![(EXT_NS_INVENTORY, inventory)];
    if let Some(value) = step_up {
        ext.push((EXT_NS_STEP_UP, value));
    }
    let body = CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes())),
        (KEY_EXT, CborValue::Map(ext)),
    ]);
    let body_cbor = encode(&body)?;
    encode_validated_payload(INVENTORY_SCHEMA_VERSION, event_type, &body_cbor, actor_id)
}

/// Like [`encode_inventory_payload`], with an optional `body.entries` journal list.
///
/// Body keys are written in alphabetical order (`actor_id`, `entries`, `ext`).
pub fn encode_inventory_payload_with_entries(
    event_type: &str,
    actor_id: &ActorId,
    inventory: CborValue<'_>,
    step_up: Option<CborValue<'_>>,
    entries: Option<CborValue<'_>>,
) -> Result<Vec<u8>, DomainError> {
    let mut ext = vec![(EXT_NS_INVENTORY, inventory)];
    if let Some(value) = step_up {
        ext.push((EXT_NS_STEP_UP, value));
    }
    let mut body = vec![(KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes()))];
    if let Some(rows) = entries {
        body.push((KEY_ENTRIES, rows));
    }
    body.push((KEY_EXT, CborValue::Map(ext)));
    let body_cbor = encode(&CborValue::Map(body))?;
    encode_validated_payload(INVENTORY_SCHEMA_VERSION, event_type, &body_cbor, actor_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::decode_deterministic;

    const ACTOR: [u8; UUID_LEN] = [0x11; UUID_LEN];
    const TYPE_NAME: &str = "location_upsert";

    fn sample_payload(with_step_up: bool) -> Result<Vec<u8>, DomainError> {
        let inventory = CborValue::Map(vec![("location_code", CborValue::Text("GDG-01"))]);
        let step_up = with_step_up
            .then(|| CborValue::Map(vec![("reason_code", CborValue::Text("LOCATION_POLICY"))]));
        encode_inventory_payload(TYPE_NAME, &ActorId::from_bytes(ACTOR), inventory, step_up)
    }

    #[test]
    fn open_ext_reads_actor_and_inventory() -> Result<(), DomainError> {
        let bytes = sample_payload(true)?;
        let root = decode_deterministic(&bytes)?;
        let view = open_ext(&root, TYPE_NAME, true)?;
        assert_eq!(view.actor_id, ActorId::from_bytes(ACTOR));
        assert_eq!(read_text(view.inventory, "location_code", 32)?, "GDG-01");
        Ok(())
    }

    #[test]
    fn open_ext_rejects_wrong_type_and_unexpected_step_up() -> Result<(), DomainError> {
        let bytes = sample_payload(true)?;
        let root = decode_deterministic(&bytes)?;
        assert!(open_ext(&root, "promo_upsert", true).is_err());
        assert!(open_ext(&root, TYPE_NAME, false).is_err());
        Ok(())
    }

    #[test]
    fn flag_accepts_only_zero_or_one() {
        let map = vec![
            ("a", CborValue::Uint(0)),
            ("b", CborValue::Uint(1)),
            ("c", CborValue::Uint(2)),
        ];
        assert_eq!(read_flag(&map, "a"), Ok(false));
        assert_eq!(read_flag(&map, "b"), Ok(true));
        assert_eq!(read_flag(&map, "c"), Err(DomainError::InvalidPosPayload));
        assert_eq!(read_flag(&map, "x"), Err(DomainError::InvalidPosPayload));
    }

    #[test]
    fn u63_rejects_values_above_i64_max() {
        let map = vec![
            ("ok", CborValue::Uint(MAX_AMOUNT_MINOR)),
            ("big", CborValue::Uint(u64::MAX)),
        ];
        assert_eq!(read_u63(&map, "ok"), Ok(MAX_AMOUNT_MINOR));
        assert_eq!(read_u63(&map, "big"), Err(DomainError::InvalidPosPayload));
        assert_eq!(read_opt_u63(&map, "none"), Ok(None));
    }

    #[test]
    fn text_rules_block_blank_control_and_oversize() {
        let map = vec![
            ("blank", CborValue::Text("  ")),
            ("empty", CborValue::Text("")),
            ("ctrl", CborValue::Text("a\nb")),
            ("long", CborValue::Text("abcdef")),
        ];
        assert!(read_text(&map, "blank", 8).is_err());
        assert!(read_text(&map, "ctrl", 8).is_err());
        assert!(read_text(&map, "long", 5).is_err());
        assert_eq!(read_text_or_empty(&map, "empty", 8), Ok(""));
    }

    #[test]
    fn bytes16_requires_exact_length() {
        let good = [7u8; UUID_LEN];
        let short = [7u8; 15];
        let map = vec![
            ("g", CborValue::Bytes(&good)),
            ("s", CborValue::Bytes(&short)),
        ];
        assert_eq!(read_bytes16(&map, "g"), Ok(good));
        assert!(read_bytes16(&map, "s").is_err());
        assert_eq!(read_opt_bytes16(&map, "none"), Ok(None));
    }

    #[test]
    fn empty_rows_are_accepted_only_when_min_is_zero() -> Result<(), DomainError> {
        let bytes = encode(&CborValue::Map(vec![("rows", CborValue::MapList(vec![]))]))?;
        let root = decode_deterministic(&bytes)?;
        let map = as_map(&root).map_err(|_| DomainError::MalformedCbor)?;
        assert_eq!(read_rows(map, "rows", 0, 4)?.len(), 0);
        assert!(read_rows(map, "rows", 1, 4).is_err());
        Ok(())
    }

    #[test]
    fn closed_keys_reject_unknown_key() {
        let map = vec![("a", CborValue::Uint(1)), ("zzz", CborValue::Uint(2))];
        assert!(require_closed_keys(&map, &["a", "zzz"]).is_ok());
        assert!(require_closed_keys(&map, &["a"]).is_err());
    }
}

#[cfg(test)]
mod journal_body_tests {
    use super::*;
    use crate::cbor::decode_deterministic;
    use crate::journal_rows::{extract_journal_rows, JournalSide};

    const ACTOR: [u8; UUID_LEN] = [0x11; UUID_LEN];
    const TYPE_NAME: &str = "stock_in";
    const ENTRIES_KEY: &str = "entries";
    const DEBIT_ENTRY_ID: [u8; UUID_LEN] = [0xe1; UUID_LEN];
    const CREDIT_ENTRY_ID: [u8; UUID_LEN] = [0xe2; UUID_LEN];
    const AMOUNT: u64 = 1_000;
    const AMOUNT_I64: i64 = 1_000;
    const EXPECTED_ROWS: usize = 2;

    fn inventory() -> CborValue<'static> {
        CborValue::Map(vec![("note", CborValue::Text("x"))])
    }

    fn journal_rows() -> CborValue<'static> {
        CborValue::MapList(vec![
            vec![
                ("entry_id", CborValue::Bytes(&DEBIT_ENTRY_ID)),
                ("account_code", CborValue::Text("INVENTORY")),
                ("direction", CborValue::Text("DEBIT")),
                ("amount_minor", CborValue::Uint(AMOUNT)),
            ],
            vec![
                ("entry_id", CborValue::Bytes(&CREDIT_ENTRY_ID)),
                ("account_code", CborValue::Text("CASH_VAULT")),
                ("direction", CborValue::Text("CREDIT")),
                ("amount_minor", CborValue::Uint(AMOUNT)),
            ],
        ])
    }

    fn payload_with_entries() -> Result<Vec<u8>, DomainError> {
        let actor = ActorId::from_bytes(ACTOR);
        encode_inventory_payload_with_entries(
            TYPE_NAME,
            &actor,
            inventory(),
            None,
            Some(journal_rows()),
        )
    }

    #[test]
    fn entries_roundtrip_through_body_keys() -> Result<(), DomainError> {
        let bytes = payload_with_entries()?;
        let root = decode_deterministic(&bytes)?;
        let view = open_ext_with_body_keys(&root, TYPE_NAME, false, &[ENTRIES_KEY])?;
        assert_eq!(view.actor_id, ActorId::from_bytes(ACTOR));
        let rows = extract_journal_rows(&root).map_err(|_| invalid())?;
        assert_eq!(rows.len(), EXPECTED_ROWS);
        assert_eq!(rows.first().map(|row| row.side), Some(JournalSide::Debit));
        assert_eq!(rows.first().map(|row| row.amount_minor), Some(AMOUNT_I64));
        Ok(())
    }

    #[test]
    fn legacy_open_ext_still_rejects_entries() -> Result<(), DomainError> {
        let bytes = payload_with_entries()?;
        let root = decode_deterministic(&bytes)?;
        assert!(open_ext(&root, TYPE_NAME, false).is_err());
        Ok(())
    }

    #[test]
    fn unlisted_body_keys_are_rejected() -> Result<(), DomainError> {
        let bytes = payload_with_entries()?;
        let root = decode_deterministic(&bytes)?;
        assert!(open_ext_with_body_keys(&root, TYPE_NAME, false, &[]).is_err());
        assert!(open_ext_with_body_keys(&root, TYPE_NAME, false, &["other"]).is_err());
        Ok(())
    }

    #[test]
    fn payload_without_entries_is_byte_identical() -> Result<(), DomainError> {
        let actor = ActorId::from_bytes(ACTOR);
        let legacy = encode_inventory_payload(TYPE_NAME, &actor, inventory(), None)?;
        let extended =
            encode_inventory_payload_with_entries(TYPE_NAME, &actor, inventory(), None, None)?;
        assert_eq!(legacy, extended);
        Ok(())
    }
}
