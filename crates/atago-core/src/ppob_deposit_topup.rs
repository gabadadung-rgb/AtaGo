//! Closed-key wire contract and 1:1 journal matcher for `ppob_deposit_topup`
//! (RFC 12B-4 sections 5.3 item 1 and 6.1 #25; ADR-0170).

use crate::ar_credit_common::{
    parse_zero_threshold_step_up, read_opt_text_or_empty, to_zero_threshold_step_up_cbor,
    validate_optional_note,
};
use crate::cbor::{decode_deterministic, CborValue};
use crate::constants::UUID_LEN;
use crate::daily_rollup::{resolve_rollup_location, RollupLocationScope};
use crate::error::DomainError;
use crate::ext_common::{read_bytes16, read_choice, read_text, read_u63, require_closed_keys};
use crate::ext_step_up::StepUpReasonCode;
use crate::ids::ActorId;
use crate::journal_rows::JournalRow;
use crate::ppob_common::{
    build_ppob_two_row_journal, encode_ppob_payload, open_ppob_ext, validate_ppob_two_row_journal,
    ACCOUNT_PPOB_DEPOSIT_BALANCE, EVENT_TYPE_PPOB_DEPOSIT_TOPUP,
};
use crate::shift_cash_common::{
    validate_non_nil_id, validate_positive_minor, validate_required_text, TreasuryAccount,
    KEY_AMOUNT, KEY_EXTERNAL_REF, KEY_LOCATION_ID, KEY_NOTE, MAX_EXTERNAL_REF_BYTES,
    MAX_NOTE_BYTES,
};

pub const KEY_TOPUP_ID: &str = "topup_id";
pub const KEY_SOURCE_ACCOUNT: &str = "source_account";

const ALLOWED_KEYS: [&str; 6] = [
    KEY_AMOUNT,
    KEY_EXTERNAL_REF,
    KEY_LOCATION_ID,
    KEY_NOTE,
    KEY_SOURCE_ACCOUNT,
    KEY_TOPUP_ID,
];

/// Domain payload of `ppob_deposit_topup` (`body.ext.ppob`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpobDepositTopup {
    pub location_id: [u8; UUID_LEN],
    pub topup_id: [u8; UUID_LEN],
    pub source_account: TreasuryAccount,
    pub amount_minor: u64,
    pub external_ref: String,
    pub note: String,
}

/// Validates domain invariants for `ppob_deposit_topup`.
pub fn validate_ppob_deposit_topup(spec: &PpobDepositTopup) -> Result<(), DomainError> {
    resolve_rollup_location(RollupLocationScope::StrictBranch(spec.location_id))?;
    validate_non_nil_id(&spec.topup_id)?;
    validate_positive_minor(spec.amount_minor)?;
    validate_required_text(&spec.external_ref, MAX_EXTERNAL_REF_BYTES)?;
    validate_optional_note(&spec.note)
}

/// Encodes a deterministic CBOR `ppob_deposit_topup` payload with step-up and 2-row journal.
pub fn encode_ppob_deposit_topup(
    actor_id: [u8; UUID_LEN],
    spec: &PpobDepositTopup,
    debit_entry_id: [u8; UUID_LEN],
    credit_entry_id: [u8; UUID_LEN],
) -> Result<Vec<u8>, DomainError> {
    validate_ppob_deposit_topup(spec)?;
    let entries = build_ppob_two_row_journal(
        ACCOUNT_PPOB_DEPOSIT_BALANCE,
        spec.source_account.as_str(),
        spec.amount_minor,
        debit_entry_id,
        credit_entry_id,
    )?;
    let ppob = CborValue::Map(vec![
        (KEY_AMOUNT, CborValue::Uint(spec.amount_minor)),
        (KEY_EXTERNAL_REF, CborValue::Text(&spec.external_ref)),
        (KEY_LOCATION_ID, CborValue::Bytes(&spec.location_id)),
        (KEY_NOTE, CborValue::Text(&spec.note)),
        (
            KEY_SOURCE_ACCOUNT,
            CborValue::Text(spec.source_account.as_str()),
        ),
        (KEY_TOPUP_ID, CborValue::Bytes(&spec.topup_id)),
    ]);
    let step_up =
        to_zero_threshold_step_up_cbor(StepUpReasonCode::PpobDepositTopup, spec.amount_minor)?;
    encode_ppob_payload(
        EVENT_TYPE_PPOB_DEPOSIT_TOPUP,
        &ActorId::from_bytes(actor_id),
        ppob,
        Some(step_up),
        &entries,
    )
}

/// Decodes `ppob_deposit_topup` and verifies step-up evidence and its 2-row journal.
pub fn parse_and_validate_ppob_deposit_topup_with_journal(
    payload_bytes: &[u8],
) -> Result<(PpobDepositTopup, Vec<JournalRow>), DomainError> {
    let root = decode_deterministic(payload_bytes)?;
    let view = open_ppob_ext(&root, EVENT_TYPE_PPOB_DEPOSIT_TOPUP, true)?;
    require_closed_keys(view.ppob, &ALLOWED_KEYS)?;
    let raw_source = read_choice(view.ppob, KEY_SOURCE_ACCOUNT, &TreasuryAccount::ALLOWED)?;
    let spec = PpobDepositTopup {
        location_id: read_bytes16(view.ppob, KEY_LOCATION_ID)?,
        topup_id: read_bytes16(view.ppob, KEY_TOPUP_ID)?,
        source_account: TreasuryAccount::parse(raw_source)?,
        amount_minor: read_u63(view.ppob, KEY_AMOUNT)?,
        external_ref: read_text(view.ppob, KEY_EXTERNAL_REF, MAX_EXTERNAL_REF_BYTES)?.to_owned(),
        note: read_opt_text_or_empty(view.ppob, KEY_NOTE, MAX_NOTE_BYTES)?.to_owned(),
    };
    validate_ppob_deposit_topup(&spec)?;
    parse_zero_threshold_step_up(
        view.ext,
        StepUpReasonCode::PpobDepositTopup,
        spec.amount_minor,
    )?;
    validate_ppob_two_row_journal(
        &view.entries,
        ACCOUNT_PPOB_DEPOSIT_BALANCE,
        spec.source_account.as_str(),
        spec.amount_minor,
    )?;
    Ok((spec, view.entries))
}

/// Decodes and validates a `ppob_deposit_topup` payload (including step-up and journal).
pub fn parse_ppob_deposit_topup(payload_bytes: &[u8]) -> Result<PpobDepositTopup, DomainError> {
    parse_and_validate_ppob_deposit_topup_with_journal(payload_bytes).map(|(spec, _)| spec)
}
