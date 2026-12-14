//! Shared constants, enums, and CBOR envelope helpers for `body.ext.digital_payment`
//! (RFC 12B-4 sections 2.1, 4.1, and 4.2; ADR-0170 D5).

use crate::cbor::{encode, CborValue};
use crate::constants::{
    INVENTORY_SCHEMA_VERSION, KEY_ACCOUNT_CODE, KEY_ACTOR_ID, KEY_AMOUNT_MINOR, KEY_BODY,
    KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_EXT, KEY_SCHEMA, KEY_TYPE, REQUIRED_ROOT_KEYS,
};
use crate::error::DomainError;
use crate::ext_common::{read_bytes16, require_closed_keys, MapView};
use crate::ids::ActorId;
use crate::journal_rows::{extract_journal_rows, JournalRow};
use crate::payload::encode_validated_payload;
use crate::payload_shape::{as_map, lookup};
pub use crate::sale_journal_match::{
    ACCOUNT_BANK_QRIS, ACCOUNT_BANK_TRANSFER, ACCOUNT_CLEARING_DIGITAL_PAYMENT,
    ACCOUNT_CLEARING_EDC_CREDIT, ACCOUNT_CLEARING_EDC_DEBIT,
};
use crate::shift_cash_common::validate_non_nil_id;
pub use crate::shift_cash_common::{MAX_EXTERNAL_REF_BYTES, MAX_NOTE_BYTES};

pub const EVENT_TYPE_DIGITAL_PAYMENT_SETTLED: &str = "digital_payment_settled";
pub const EXT_NS_DIGITAL_PAYMENT: &str = "digital_payment";
pub const DIGITAL_PAYMENT_SCHEMA_VERSION: u64 = INVENTORY_SCHEMA_VERSION;

pub const ACCOUNT_PAYMENT_GATEWAY_FEE: &str = "PAYMENT_GATEWAY_FEE";
pub const ACCOUNT_CUSTOMER_OVERPAYMENT_LIABILITY: &str = "CUSTOMER_OVERPAYMENT_LIABILITY";

pub const KEY_LOCATION_ID: &str = "location_id";
pub const KEY_CLEARING_CHANNEL: &str = "clearing_channel";
pub const KEY_SETTLEMENT_BANK_ACCOUNT: &str = "settlement_bank_account";
pub const KEY_SETTLEMENT_MODE: &str = "settlement_mode";
pub const KEY_EXTERNAL_REF: &str = "external_ref";
pub const KEY_GROSS_MINOR: &str = "gross_minor";
pub const KEY_MDR_FEE_MINOR: &str = "mdr_fee_minor";
pub const KEY_NET_SETTLED_MINOR: &str = "net_settled_minor";
pub const KEY_INTENT_ID: &str = "intent_id";
pub const KEY_NOTE: &str = "note";

pub const CHANNEL_QRIS_STATIC: &str = "QRIS_STATIC";
pub const CHANNEL_QRIS_DYNAMIC: &str = "QRIS_DYNAMIC";
pub const CHANNEL_VIRTUAL_ACCOUNT: &str = "VIRTUAL_ACCOUNT";
pub const CHANNEL_EDC_DEBIT: &str = "EDC_DEBIT";
pub const CHANNEL_EDC_CREDIT: &str = "EDC_CREDIT";

pub const MODE_CLEARING_SETTLEMENT: &str = "CLEARING_SETTLEMENT";
pub const MODE_STATIC_MDR_DEDUCTION: &str = "STATIC_MDR_DEDUCTION";
pub const MODE_ORPHAN_OVERPAYMENT: &str = "ORPHAN_OVERPAYMENT";

/// Digital or EDC payment channel being settled (RFC 12B-4 section 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClearingChannel {
    QrisStatic,
    QrisDynamic,
    VirtualAccount,
    EdcDebit,
    EdcCredit,
}

impl ClearingChannel {
    pub const ALLOWED: [&'static str; 5] = [
        CHANNEL_QRIS_STATIC,
        CHANNEL_QRIS_DYNAMIC,
        CHANNEL_VIRTUAL_ACCOUNT,
        CHANNEL_EDC_DEBIT,
        CHANNEL_EDC_CREDIT,
    ];

    pub const fn as_code(self) -> &'static str {
        match self {
            Self::QrisStatic => CHANNEL_QRIS_STATIC,
            Self::QrisDynamic => CHANNEL_QRIS_DYNAMIC,
            Self::VirtualAccount => CHANNEL_VIRTUAL_ACCOUNT,
            Self::EdcDebit => CHANNEL_EDC_DEBIT,
            Self::EdcCredit => CHANNEL_EDC_CREDIT,
        }
    }

    pub fn parse_code(raw: &str) -> Result<Self, DomainError> {
        match raw {
            CHANNEL_QRIS_STATIC => Ok(Self::QrisStatic),
            CHANNEL_QRIS_DYNAMIC => Ok(Self::QrisDynamic),
            CHANNEL_VIRTUAL_ACCOUNT => Ok(Self::VirtualAccount),
            CHANNEL_EDC_DEBIT => Ok(Self::EdcDebit),
            CHANNEL_EDC_CREDIT => Ok(Self::EdcCredit),
            _ => Err(DomainError::InvalidPosPayload),
        }
    }

    /// Clearing asset account credited on `CLEARING_SETTLEMENT`; `None` for `QRIS_STATIC`.
    pub const fn clearing_account_code(self) -> Option<&'static str> {
        match self {
            Self::QrisDynamic | Self::VirtualAccount => Some(ACCOUNT_CLEARING_DIGITAL_PAYMENT),
            Self::EdcDebit => Some(ACCOUNT_CLEARING_EDC_DEBIT),
            Self::EdcCredit => Some(ACCOUNT_CLEARING_EDC_CREDIT),
            Self::QrisStatic => None,
        }
    }
}

/// Destination bank/settlement account for digital settlements (RFC 12B-4 section 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettlementBankAccount {
    BankQris,
    BankTransfer,
}

impl SettlementBankAccount {
    pub const ALLOWED: [&'static str; 2] = [ACCOUNT_BANK_QRIS, ACCOUNT_BANK_TRANSFER];

    pub const fn as_code(self) -> &'static str {
        match self {
            Self::BankQris => ACCOUNT_BANK_QRIS,
            Self::BankTransfer => ACCOUNT_BANK_TRANSFER,
        }
    }

    pub const fn account_code(self) -> &'static str {
        self.as_code()
    }

    pub fn parse_code(raw: &str) -> Result<Self, DomainError> {
        match raw {
            ACCOUNT_BANK_QRIS => Ok(Self::BankQris),
            ACCOUNT_BANK_TRANSFER => Ok(Self::BankTransfer),
            _ => Err(DomainError::InvalidPosPayload),
        }
    }
}

/// Settlement accounting mode (RFC 12B-4 sections 4.1 and 4.2; errata E-229).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettlementMode {
    ClearingSettlement,
    StaticMdrDeduction,
    OrphanOverpayment,
}

impl SettlementMode {
    pub const ALLOWED: [&'static str; 3] = [
        MODE_CLEARING_SETTLEMENT,
        MODE_STATIC_MDR_DEDUCTION,
        MODE_ORPHAN_OVERPAYMENT,
    ];

    pub const fn as_code(self) -> &'static str {
        match self {
            Self::ClearingSettlement => MODE_CLEARING_SETTLEMENT,
            Self::StaticMdrDeduction => MODE_STATIC_MDR_DEDUCTION,
            Self::OrphanOverpayment => MODE_ORPHAN_OVERPAYMENT,
        }
    }

    pub fn parse_code(raw: &str) -> Result<Self, DomainError> {
        match raw {
            MODE_CLEARING_SETTLEMENT => Ok(Self::ClearingSettlement),
            MODE_STATIC_MDR_DEDUCTION => Ok(Self::StaticMdrDeduction),
            MODE_ORPHAN_OVERPAYMENT => Ok(Self::OrphanOverpayment),
            _ => Err(DomainError::InvalidPosPayload),
        }
    }
}

/// Decoded envelope of a `digital_payment_settled` payload.
#[derive(Debug)]
pub struct DigitalPaymentView<'v, 'a> {
    pub actor_id: ActorId,
    pub ext: MapView<'v, 'a>,
    pub digital_payment: MapView<'v, 'a>,
    pub entries: Vec<JournalRow>,
}

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

fn check_root_header(root_map: MapView<'_, '_>) -> Result<(), DomainError> {
    if root_map.len() != REQUIRED_ROOT_KEYS.len() {
        return Err(DomainError::MalformedCbor);
    }
    match lookup(root_map, KEY_SCHEMA) {
        Some(CborValue::Uint(v)) if *v == DIGITAL_PAYMENT_SCHEMA_VERSION => {}
        _ => return Err(invalid()),
    }
    match lookup(root_map, KEY_TYPE) {
        Some(CborValue::Text(t)) if *t == EVENT_TYPE_DIGITAL_PAYMENT_SETTLED => Ok(()),
        _ => Err(invalid()),
    }
}

fn nested_map<'v, 'a>(map: MapView<'v, 'a>, key: &str) -> Result<MapView<'v, 'a>, DomainError> {
    match lookup(map, key) {
        Some(CborValue::Map(entries)) => Ok(entries.as_slice()),
        _ => Err(invalid()),
    }
}

/// Opens `{schema: 1, type: "digital_payment_settled", body{actor_id, entries, ext{digital_payment}}}`.
///
/// Rejects `ext.step_up` and any foreign key in `body` or `body.ext` (RFC 12B-4 section 4.1).
pub fn open_digital_payment_ext<'v, 'a>(
    root: &'v CborValue<'a>,
) -> Result<DigitalPaymentView<'v, 'a>, DomainError> {
    let root_map = as_map(root).map_err(|_| DomainError::MalformedCbor)?;
    check_root_header(root_map)?;
    let body = nested_map(root_map, KEY_BODY)?;
    require_closed_keys(body, &[KEY_ACTOR_ID, KEY_ENTRIES, KEY_EXT])?;
    let actor_raw = read_bytes16(body, KEY_ACTOR_ID)?;
    validate_non_nil_id(&actor_raw)?;
    let ext = nested_map(body, KEY_EXT)?;
    require_closed_keys(ext, &[EXT_NS_DIGITAL_PAYMENT])?;
    let digital_payment = nested_map(ext, EXT_NS_DIGITAL_PAYMENT)?;
    let entries = extract_journal_rows(root).map_err(|_| invalid())?;
    if entries.is_empty() {
        return Err(invalid());
    }
    Ok(DigitalPaymentView {
        actor_id: ActorId::from_bytes(actor_raw),
        ext,
        digital_payment,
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

/// Encodes a deterministic CBOR payload for `digital_payment_settled`.
pub fn encode_digital_payment_payload(
    actor_id: &ActorId,
    digital_payment: CborValue<'_>,
    entries: &[JournalRow],
) -> Result<Vec<u8>, DomainError> {
    validate_non_nil_id(actor_id.as_bytes())?;
    if entries.is_empty() {
        return Err(invalid());
    }
    let encoded_rows = entries
        .iter()
        .map(encode_journal_row)
        .collect::<Result<Vec<_>, _>>()?;
    let ext = CborValue::Map(vec![(EXT_NS_DIGITAL_PAYMENT, digital_payment)]);
    let body = CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes())),
        (KEY_ENTRIES, CborValue::MapList(encoded_rows)),
        (KEY_EXT, ext),
    ]);
    let body_bytes = encode(&body)?;
    encode_validated_payload(
        DIGITAL_PAYMENT_SCHEMA_VERSION,
        EVENT_TYPE_DIGITAL_PAYMENT_SETTLED,
        &body_bytes,
        actor_id,
    )
}
