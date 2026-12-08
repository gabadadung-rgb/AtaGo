//! Shared readers, writers, and journal matchers for `body.ext.shift_cash`
//! (RFC 12B-0 v5, chapters 9, 10.5, and 11).

use crate::cbor::{encode, CborValue};
use crate::constants::{
    EXT_NS_SHIFT_CASH, EXT_NS_STEP_UP, INVENTORY_SCHEMA_VERSION, KEY_ACCOUNT_CODE, KEY_ACTOR_ID,
    KEY_AMOUNT_MINOR, KEY_BODY, KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_EXT, KEY_SCHEMA,
    KEY_TYPE, MAX_AMOUNT_MINOR, REQUIRED_ROOT_KEYS, UUID_LEN,
};
use crate::error::DomainError;
use crate::ext_common::{read_bytes16, require_closed_keys, MapView};
use crate::ids::ActorId;
use crate::journal_rows::{extract_journal_rows, JournalRow, JournalSide};
use crate::payload::encode_validated_payload;
use crate::payload_shape::{as_map, lookup};

pub const ACCOUNT_CASH_DRAWER: &str = "CASH_DRAWER";
pub const ACCOUNT_CASH_VAULT: &str = "CASH_VAULT";
pub const ACCOUNT_BANK_TRANSFER: &str = "BANK_TRANSFER";
pub const ACCOUNT_CASH_OVER_SHORT: &str = "CASH_OVER_SHORT";
pub const ACCOUNT_OPERATING_EXPENSE: &str = "OPERATING_EXPENSE";
pub const ACCOUNT_OWNER_EQUITY: &str = "OWNER_EQUITY";
pub const ACCOUNT_OWNER_DRAW: &str = "OWNER_DRAW";

pub const KEY_LOCATION_ID: &str = "location_id";
pub const KEY_SHIFT_ID: &str = "shift_id";
pub const KEY_AMOUNT: &str = "amount_minor";
pub const KEY_EXPENSE_CATEGORY: &str = "expense_category";
pub const KEY_EXTERNAL_REF: &str = "external_ref";
pub const KEY_NOTE: &str = "note";

pub const MAX_EXPENSE_CATEGORY_BYTES: usize = 64;
pub const MAX_EXTERNAL_REF_BYTES: usize = 64;
pub const MAX_NOTE_BYTES: usize = 256;
pub const MAX_DAILY_CLOSE_SHIFTS: usize = 64;

const NIL_UUID: [u8; UUID_LEN] = [0; UUID_LEN];

/// Treasury source/destination account allowed by `12B-0 v5` §10.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreasuryAccount {
    CashVault,
    BankTransfer,
}

impl TreasuryAccount {
    pub const ALLOWED: [&'static str; 2] = [ACCOUNT_CASH_VAULT, ACCOUNT_BANK_TRANSFER];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CashVault => ACCOUNT_CASH_VAULT,
            Self::BankTransfer => ACCOUNT_BANK_TRANSFER,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw {
            ACCOUNT_CASH_VAULT => Ok(Self::CashVault),
            ACCOUNT_BANK_TRANSFER => Ok(Self::BankTransfer),
            _ => Err(DomainError::InvalidPosPayload),
        }
    }
}

/// Decoded envelope of a `body.ext.shift_cash` payload.
#[derive(Debug)]
pub struct ShiftCashView<'v, 'a> {
    pub actor_id: ActorId,
    pub ext: MapView<'v, 'a>,
    pub shift_cash: MapView<'v, 'a>,
    pub entries: Vec<JournalRow>,
}

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

/// Rejects an all-zero UUID identifier.
pub fn validate_required_text(text: &str, max_bytes: usize) -> Result<(), DomainError> {
    if !text.trim().is_empty() && text.len() <= max_bytes && !text.chars().any(char::is_control) {
        Ok(())
    } else {
        Err(invalid())
    }
}

pub fn validate_non_nil_id(id: &[u8; UUID_LEN]) -> Result<(), DomainError> {
    if *id == NIL_UUID {
        Err(invalid())
    } else {
        Ok(())
    }
}

/// Checks that `amount_minor` is within `1..=MAX_AMOUNT_MINOR`.
pub fn validate_positive_minor(amount_minor: u64) -> Result<(), DomainError> {
    if (1..=MAX_AMOUNT_MINOR).contains(&amount_minor) {
        Ok(())
    } else {
        Err(invalid())
    }
}

fn check_root_header(root_map: MapView<'_, '_>, expected_type: &str) -> Result<(), DomainError> {
    if root_map.len() != REQUIRED_ROOT_KEYS.len() {
        return Err(DomainError::MalformedCbor);
    }
    match lookup(root_map, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == INVENTORY_SCHEMA_VERSION => {}
        _ => return Err(invalid()),
    }
    match lookup(root_map, KEY_TYPE) {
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

/// Opens `{schema, type, body{actor_id, [entries,] ext{shift_cash[, step_up]}}}`.
pub fn open_shift_cash_ext<'v, 'a>(
    root: &'v CborValue<'a>,
    expected_type: &str,
    allow_step_up: bool,
    has_entries: bool,
) -> Result<ShiftCashView<'v, 'a>, DomainError> {
    let root_map = as_map(root).map_err(|_| DomainError::MalformedCbor)?;
    check_root_header(root_map, expected_type)?;
    let body = nested_map(root_map, KEY_BODY)?;
    let allowed_body: &[&str] = if has_entries {
        &[KEY_ACTOR_ID, KEY_ENTRIES, KEY_EXT]
    } else {
        &[KEY_ACTOR_ID, KEY_EXT]
    };
    require_closed_keys(body, allowed_body)?;
    let actor_id = ActorId::from_bytes(read_bytes16(body, KEY_ACTOR_ID)?);
    let ext = nested_map(body, KEY_EXT)?;
    let allowed_ext: &[&str] = if allow_step_up {
        &[EXT_NS_SHIFT_CASH, EXT_NS_STEP_UP]
    } else {
        &[EXT_NS_SHIFT_CASH]
    };
    require_closed_keys(ext, allowed_ext)?;
    let shift_cash = nested_map(ext, EXT_NS_SHIFT_CASH)?;
    let entries = if has_entries {
        let rows = extract_journal_rows(root).map_err(|_| invalid())?;
        if rows.is_empty() {
            return Err(invalid());
        }
        rows
    } else {
        Vec::new()
    };
    Ok(ShiftCashView {
        actor_id,
        ext,
        shift_cash,
        entries,
    })
}

fn encode_journal_row(row: &JournalRow) -> Result<Vec<(&'static str, CborValue<'_>)>, DomainError> {
    let amount = u64::try_from(row.amount_minor).map_err(|_| invalid())?;
    Ok(vec![
        (KEY_ACCOUNT_CODE, CborValue::Text(&row.account_code)),
        (KEY_AMOUNT_MINOR, CborValue::Uint(amount)),
        (KEY_DIRECTION, CborValue::Text(row.side.label())),
        (KEY_ENTRY_ID, CborValue::Bytes(&row.entry_id)),
    ])
}

/// Encodes a deterministic CBOR payload for a `body.ext.shift_cash` event.
pub fn encode_shift_cash_payload(
    event_type: &str,
    actor_id: &ActorId,
    shift_cash: CborValue<'_>,
    step_up: Option<CborValue<'_>>,
    entries: Option<&[JournalRow]>,
) -> Result<Vec<u8>, DomainError> {
    let mut ext = vec![(EXT_NS_SHIFT_CASH, shift_cash)];
    if let Some(value) = step_up {
        ext.push((EXT_NS_STEP_UP, value));
    }
    let mut body = vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes())),
        (KEY_EXT, CborValue::Map(ext)),
    ];
    if let Some(rows) = entries {
        let encoded_rows = rows
            .iter()
            .map(encode_journal_row)
            .collect::<Result<Vec<_>, _>>()?;
        body.push((KEY_ENTRIES, CborValue::MapList(encoded_rows)));
    }
    let body_bytes = encode(&CborValue::Map(body))?;
    encode_validated_payload(INVENTORY_SCHEMA_VERSION, event_type, &body_bytes, actor_id)
}

/// Validates an exact 2-row journal: one DEBIT on `debit_account` and one CREDIT on
/// `credit_account`, each equal to `amount_minor`.
pub fn validate_two_account_journal(
    rows: &[JournalRow],
    debit_account: &str,
    credit_account: &str,
    amount_minor: u64,
) -> Result<(), DomainError> {
    let expected = i64::try_from(amount_minor).map_err(|_| invalid())?;
    if expected <= 0 || rows.len() != 2 {
        return Err(invalid());
    }
    let mut has_debit = false;
    let mut has_credit = false;
    for row in rows {
        if row.amount_minor != expected {
            return Err(invalid());
        }
        if row.side == JournalSide::Debit && row.account_code == debit_account {
            has_debit = true;
        } else if row.side == JournalSide::Credit && row.account_code == credit_account {
            has_credit = true;
        } else {
            return Err(invalid());
        }
    }
    if has_debit && has_credit {
        Ok(())
    } else {
        Err(invalid())
    }
}

/// Checks whether `rows` contains an exact pair `(debit_account, credit_account)` for `amount`.
pub fn has_journal_pair(
    rows: &[JournalRow],
    debit_account: &str,
    credit_account: &str,
    amount: i64,
) -> bool {
    let has_debit = rows.iter().any(|r| {
        r.side == JournalSide::Debit && r.account_code == debit_account && r.amount_minor == amount
    });
    let has_credit = rows.iter().any(|r| {
        r.side == JournalSide::Credit
            && r.account_code == credit_account
            && r.amount_minor == amount
    });
    has_debit && has_credit
}
