//! Closed-key wire parser and domain validator for `digital_payment_settled`
//! (RFC 12B-4 sections 4.1 and 4.2; ADR-0170 D5; errata E-229).

use crate::ar_credit_common::{read_opt_text_or_empty, validate_optional_note, validate_u63};
use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::UUID_LEN;
use crate::daily_rollup::{resolve_rollup_location, RollupLocationScope};
use crate::digital_payment_common::{
    open_digital_payment_ext, ClearingChannel, SettlementBankAccount, SettlementMode,
    KEY_CLEARING_CHANNEL, KEY_EXTERNAL_REF, KEY_GROSS_MINOR, KEY_INTENT_ID, KEY_LOCATION_ID,
    KEY_MDR_FEE_MINOR, KEY_NET_SETTLED_MINOR, KEY_NOTE, KEY_SETTLEMENT_BANK_ACCOUNT,
    KEY_SETTLEMENT_MODE, MAX_EXTERNAL_REF_BYTES, MAX_NOTE_BYTES,
};
use crate::error::DomainError;
use crate::ext_common::{
    read_bytes16, read_choice, read_opt_bytes16, read_text, read_u63, require_closed_keys,
};
use crate::journal_rows::JournalRow;
use crate::shift_cash_common::{
    validate_non_nil_id, validate_positive_minor, validate_required_text,
};

const ALLOWED_DIGITAL_PAYMENT_KEYS: [&str; 10] = [
    KEY_LOCATION_ID,
    KEY_CLEARING_CHANNEL,
    KEY_SETTLEMENT_BANK_ACCOUNT,
    KEY_SETTLEMENT_MODE,
    KEY_EXTERNAL_REF,
    KEY_GROSS_MINOR,
    KEY_MDR_FEE_MINOR,
    KEY_NET_SETTLED_MINOR,
    KEY_INTENT_ID,
    KEY_NOTE,
];

/// Domain payload of `digital_payment_settled` (`body.ext.digital_payment`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigitalPaymentSettled {
    pub location_id: [u8; UUID_LEN],
    pub clearing_channel: ClearingChannel,
    pub settlement_bank_account: SettlementBankAccount,
    pub settlement_mode: SettlementMode,
    pub external_ref: String,
    pub gross_minor: u64,
    pub mdr_fee_minor: u64,
    pub net_settled_minor: u64,
    pub intent_id: Option<[u8; UUID_LEN]>,
    pub note: String,
}

fn invalid() -> DomainError {
    DomainError::InvalidPosPayload
}

fn validate_mode_channel_bank(
    mode: SettlementMode,
    channel: ClearingChannel,
    bank: SettlementBankAccount,
) -> Result<(), DomainError> {
    let allowed = matches!(
        (mode, channel, bank),
        (
            SettlementMode::ClearingSettlement,
            ClearingChannel::QrisDynamic,
            SettlementBankAccount::BankQris | SettlementBankAccount::BankTransfer
        ) | (
            SettlementMode::ClearingSettlement,
            ClearingChannel::VirtualAccount
                | ClearingChannel::EdcDebit
                | ClearingChannel::EdcCredit,
            SettlementBankAccount::BankTransfer
        ) | (
            SettlementMode::StaticMdrDeduction,
            ClearingChannel::QrisStatic,
            SettlementBankAccount::BankQris
        ) | (
            SettlementMode::OrphanOverpayment,
            ClearingChannel::QrisDynamic,
            SettlementBankAccount::BankQris | SettlementBankAccount::BankTransfer
        ) | (
            SettlementMode::OrphanOverpayment,
            ClearingChannel::VirtualAccount,
            SettlementBankAccount::BankTransfer
        )
    );
    if allowed {
        Ok(())
    } else {
        Err(invalid())
    }
}

fn validate_amounts(spec: &DigitalPaymentSettled) -> Result<(), DomainError> {
    validate_positive_minor(spec.gross_minor)?;
    validate_positive_minor(spec.net_settled_minor)?;
    validate_u63(spec.mdr_fee_minor)?;
    if spec.settlement_mode == SettlementMode::StaticMdrDeduction && spec.mdr_fee_minor == 0 {
        return Err(invalid());
    }
    if spec.net_settled_minor.checked_add(spec.mdr_fee_minor) != Some(spec.gross_minor) {
        return Err(invalid());
    }
    if spec.gross_minor.checked_sub(spec.mdr_fee_minor) != Some(spec.net_settled_minor) {
        return Err(invalid());
    }
    Ok(())
}

fn validate_intent_id(
    mode: SettlementMode,
    intent_id: Option<[u8; UUID_LEN]>,
) -> Result<(), DomainError> {
    if let Some(ref id) = intent_id {
        validate_non_nil_id(id)?;
    }
    match (mode, intent_id) {
        (SettlementMode::OrphanOverpayment, None)
        | (SettlementMode::StaticMdrDeduction, Some(_)) => Err(invalid()),
        _ => Ok(()),
    }
}

/// Validates domain invariants for `digital_payment_settled` (RFC 12B-4 §4.1–§4.2, E-229).
pub fn validate_digital_payment_settled(spec: &DigitalPaymentSettled) -> Result<(), DomainError> {
    resolve_rollup_location(RollupLocationScope::StrictBranch(spec.location_id))?;
    validate_mode_channel_bank(
        spec.settlement_mode,
        spec.clearing_channel,
        spec.settlement_bank_account,
    )?;
    validate_required_text(&spec.external_ref, MAX_EXTERNAL_REF_BYTES)?;
    validate_optional_note(&spec.note)?;
    validate_amounts(spec)?;
    validate_intent_id(spec.settlement_mode, spec.intent_id)
}

pub(crate) fn to_digital_payment_ext_cbor(spec: &DigitalPaymentSettled) -> CborValue<'_> {
    let mut entries = vec![
        (KEY_LOCATION_ID, CborValue::Bytes(&spec.location_id)),
        (
            KEY_CLEARING_CHANNEL,
            CborValue::Text(spec.clearing_channel.as_code()),
        ),
        (
            KEY_SETTLEMENT_BANK_ACCOUNT,
            CborValue::Text(spec.settlement_bank_account.as_code()),
        ),
        (
            KEY_SETTLEMENT_MODE,
            CborValue::Text(spec.settlement_mode.as_code()),
        ),
        (KEY_EXTERNAL_REF, CborValue::Text(&spec.external_ref)),
        (KEY_GROSS_MINOR, CborValue::Uint(spec.gross_minor)),
        (KEY_MDR_FEE_MINOR, CborValue::Uint(spec.mdr_fee_minor)),
        (
            KEY_NET_SETTLED_MINOR,
            CborValue::Uint(spec.net_settled_minor),
        ),
        (KEY_NOTE, CborValue::Text(&spec.note)),
    ];
    if let Some(ref intent_id) = spec.intent_id {
        entries.push((KEY_INTENT_ID, CborValue::Bytes(intent_id)));
    }
    CborValue::Map(entries)
}

pub(crate) fn parse_digital_payment_settled_with_raw_entries(
    payload_bytes: &[u8],
) -> Result<(DigitalPaymentSettled, Vec<JournalRow>), DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_digital_payment_ext(&root)?;
    require_closed_keys(view.digital_payment, &ALLOWED_DIGITAL_PAYMENT_KEYS)?;
    let raw_channel = read_choice(
        view.digital_payment,
        KEY_CLEARING_CHANNEL,
        &ClearingChannel::ALLOWED,
    )?;
    let raw_bank = read_choice(
        view.digital_payment,
        KEY_SETTLEMENT_BANK_ACCOUNT,
        &SettlementBankAccount::ALLOWED,
    )?;
    let raw_mode = read_choice(
        view.digital_payment,
        KEY_SETTLEMENT_MODE,
        &SettlementMode::ALLOWED,
    )?;
    let spec = DigitalPaymentSettled {
        location_id: read_bytes16(view.digital_payment, KEY_LOCATION_ID)?,
        clearing_channel: ClearingChannel::parse_code(raw_channel)?,
        settlement_bank_account: SettlementBankAccount::parse_code(raw_bank)?,
        settlement_mode: SettlementMode::parse_code(raw_mode)?,
        external_ref: read_text(
            view.digital_payment,
            KEY_EXTERNAL_REF,
            MAX_EXTERNAL_REF_BYTES,
        )?
        .to_owned(),
        gross_minor: read_u63(view.digital_payment, KEY_GROSS_MINOR)?,
        mdr_fee_minor: read_u63(view.digital_payment, KEY_MDR_FEE_MINOR)?,
        net_settled_minor: read_u63(view.digital_payment, KEY_NET_SETTLED_MINOR)?,
        intent_id: read_opt_bytes16(view.digital_payment, KEY_INTENT_ID)?,
        note: read_opt_text_or_empty(view.digital_payment, KEY_NOTE, MAX_NOTE_BYTES)?.to_owned(),
    };
    validate_digital_payment_settled(&spec)?;
    Ok((spec, view.entries))
}

/// Decodes and validates a deterministic CBOR `digital_payment_settled` payload.
pub fn parse_digital_payment_settled(
    payload_bytes: &[u8],
) -> Result<DigitalPaymentSettled, DomainError> {
    parse_digital_payment_settled_with_raw_entries(payload_bytes).map(|(spec, _)| spec)
}
