//! Reader and writer for `body.ext.step_up` evidence (RFC 12B-0 v5, chapter 10.2).
//!
//! Validates the second-approver context attached to `StepUpPolicy::Required` events
//! without touching `admit()`.

use crate::cbor::CborValue;
use crate::constants::{
    EXT_NS_STEP_UP, KEY_OBSERVED_VALUE, KEY_REASON_CODE, KEY_THRESHOLD_VALUE, MAX_AMOUNT_MINOR,
};
use crate::error::DomainError;
use crate::ext_common::{read_choice, read_opt_map, read_u63, require_closed_keys, MapView};

const ALLOWED_STEP_UP_KEYS: [&str; 3] = [KEY_REASON_CODE, KEY_THRESHOLD_VALUE, KEY_OBSERVED_VALUE];

/// Complete list of 24 official step-up reason codes (RFC 12B-0 v5, chapter 10.2).
pub const ALL_STEP_UP_REASON_CODES: [&str; 24] = [
    "DISCOUNT_OVER_THRESHOLD",
    "OPEN_PRICE_BELOW_MIN",
    "ROUNDING_OVER_THRESHOLD",
    "CREDIT_LIMIT_EXCEEDED",
    "OVERDUE_OVERRIDE",
    "NEGATIVE_STOCK_OVERRIDE",
    "CONTAINER_LOAN_OVER_THRESHOLD",
    "STOCK_ADJUSTMENT",
    "INITIAL_STOCK",
    "STOCK_TRANSFER",
    "PURCHASE_RETURN",
    "SALES_RETURN",
    "AP_SETTLEMENT",
    "AR_AP_ADJUSTMENT",
    "TREASURY_EXPENSE",
    "TREASURY_TRANSFER",
    "EQUITY_MOVEMENT",
    "SHIFT_VARIANCE",
    "CASH_PAYOUT",
    "DEPOSIT_REFUND",
    "SALE_REVERSAL",
    "LOCATION_POLICY",
    "CUSTOMER_POLICY",
    "DAILY_CLOSE",
];

/// Official step-up reason codes including the 12B-4 additions #25-#27 (ADR-0170 D4).
/// The first 24 entries are identical to [`ALL_STEP_UP_REASON_CODES`].
pub const ALL_STEP_UP_REASON_CODES_12B4: [&str; 27] = [
    "DISCOUNT_OVER_THRESHOLD",
    "OPEN_PRICE_BELOW_MIN",
    "ROUNDING_OVER_THRESHOLD",
    "CREDIT_LIMIT_EXCEEDED",
    "OVERDUE_OVERRIDE",
    "NEGATIVE_STOCK_OVERRIDE",
    "CONTAINER_LOAN_OVER_THRESHOLD",
    "STOCK_ADJUSTMENT",
    "INITIAL_STOCK",
    "STOCK_TRANSFER",
    "PURCHASE_RETURN",
    "SALES_RETURN",
    "AP_SETTLEMENT",
    "AR_AP_ADJUSTMENT",
    "TREASURY_EXPENSE",
    "TREASURY_TRANSFER",
    "EQUITY_MOVEMENT",
    "SHIFT_VARIANCE",
    "CASH_PAYOUT",
    "DEPOSIT_REFUND",
    "SALE_REVERSAL",
    "LOCATION_POLICY",
    "CUSTOMER_POLICY",
    "DAILY_CLOSE",
    "PPOB_DEPOSIT_TOPUP",
    "PPOB_REFUND_FAILED_BILLER",
    "TENDER_SAGA_TAKEOVER",
];

/// Typed reason code recorded inside `body.ext.step_up.reason_code`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepUpReasonCode {
    DiscountOverThreshold,
    OpenPriceBelowMin,
    RoundingOverThreshold,
    CreditLimitExceeded,
    OverdueOverride,
    NegativeStockOverride,
    ContainerLoanOverThreshold,
    StockAdjustment,
    InitialStock,
    StockTransfer,
    PurchaseReturn,
    SalesReturn,
    ApSettlement,
    ArApAdjustment,
    TreasuryExpense,
    TreasuryTransfer,
    EquityMovement,
    ShiftVariance,
    CashPayout,
    DepositRefund,
    SaleReversal,
    LocationPolicy,
    CustomerPolicy,
    DailyClose,
    PpobDepositTopup,
    PpobRefundFailedBiller,
    TenderSagaTakeover,
}

impl StepUpReasonCode {
    /// Wire string representation of this reason code.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DiscountOverThreshold => "DISCOUNT_OVER_THRESHOLD",
            Self::OpenPriceBelowMin => "OPEN_PRICE_BELOW_MIN",
            Self::RoundingOverThreshold => "ROUNDING_OVER_THRESHOLD",
            Self::CreditLimitExceeded => "CREDIT_LIMIT_EXCEEDED",
            Self::OverdueOverride => "OVERDUE_OVERRIDE",
            Self::NegativeStockOverride => "NEGATIVE_STOCK_OVERRIDE",
            Self::ContainerLoanOverThreshold => "CONTAINER_LOAN_OVER_THRESHOLD",
            Self::StockAdjustment => "STOCK_ADJUSTMENT",
            Self::InitialStock => "INITIAL_STOCK",
            Self::StockTransfer => "STOCK_TRANSFER",
            Self::PurchaseReturn => "PURCHASE_RETURN",
            Self::SalesReturn => "SALES_RETURN",
            Self::ApSettlement => "AP_SETTLEMENT",
            Self::ArApAdjustment => "AR_AP_ADJUSTMENT",
            Self::TreasuryExpense => "TREASURY_EXPENSE",
            Self::TreasuryTransfer => "TREASURY_TRANSFER",
            Self::EquityMovement => "EQUITY_MOVEMENT",
            Self::ShiftVariance => "SHIFT_VARIANCE",
            Self::CashPayout => "CASH_PAYOUT",
            Self::DepositRefund => "DEPOSIT_REFUND",
            Self::SaleReversal => "SALE_REVERSAL",
            Self::LocationPolicy => "LOCATION_POLICY",
            Self::CustomerPolicy => "CUSTOMER_POLICY",
            Self::DailyClose => "DAILY_CLOSE",
            Self::PpobDepositTopup => "PPOB_DEPOSIT_TOPUP",
            Self::PpobRefundFailedBiller => "PPOB_REFUND_FAILED_BILLER",
            Self::TenderSagaTakeover => "TENDER_SAGA_TAKEOVER",
        }
    }

    /// Parses a wire reason string into [`StepUpReasonCode`].
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "DISCOUNT_OVER_THRESHOLD" => Ok(Self::DiscountOverThreshold),
            "OPEN_PRICE_BELOW_MIN" => Ok(Self::OpenPriceBelowMin),
            "ROUNDING_OVER_THRESHOLD" => Ok(Self::RoundingOverThreshold),
            "CREDIT_LIMIT_EXCEEDED" => Ok(Self::CreditLimitExceeded),
            "OVERDUE_OVERRIDE" => Ok(Self::OverdueOverride),
            "NEGATIVE_STOCK_OVERRIDE" => Ok(Self::NegativeStockOverride),
            "CONTAINER_LOAN_OVER_THRESHOLD" => Ok(Self::ContainerLoanOverThreshold),
            "STOCK_ADJUSTMENT" => Ok(Self::StockAdjustment),
            "INITIAL_STOCK" => Ok(Self::InitialStock),
            "STOCK_TRANSFER" => Ok(Self::StockTransfer),
            "PURCHASE_RETURN" => Ok(Self::PurchaseReturn),
            "SALES_RETURN" => Ok(Self::SalesReturn),
            "AP_SETTLEMENT" => Ok(Self::ApSettlement),
            "AR_AP_ADJUSTMENT" => Ok(Self::ArApAdjustment),
            "TREASURY_EXPENSE" => Ok(Self::TreasuryExpense),
            "TREASURY_TRANSFER" => Ok(Self::TreasuryTransfer),
            "EQUITY_MOVEMENT" => Ok(Self::EquityMovement),
            "SHIFT_VARIANCE" => Ok(Self::ShiftVariance),
            "CASH_PAYOUT" => Ok(Self::CashPayout),
            "DEPOSIT_REFUND" => Ok(Self::DepositRefund),
            "SALE_REVERSAL" => Ok(Self::SaleReversal),
            "LOCATION_POLICY" => Ok(Self::LocationPolicy),
            "CUSTOMER_POLICY" => Ok(Self::CustomerPolicy),
            "DAILY_CLOSE" => Ok(Self::DailyClose),
            "PPOB_DEPOSIT_TOPUP" => Ok(Self::PpobDepositTopup),
            "PPOB_REFUND_FAILED_BILLER" => Ok(Self::PpobRefundFailedBiller),
            "TENDER_SAGA_TAKEOVER" => Ok(Self::TenderSagaTakeover),
            _ => Err(DomainError::InvalidPosPayload),
        }
    }
}

/// Decoded `body.ext.step_up` payload block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepUpEvidence {
    pub reason_code: StepUpReasonCode,
    pub threshold_value: u64,
    pub observed_value: u64,
}

fn decode_step_up_map(step_up_map: MapView<'_, '_>) -> Result<StepUpEvidence, DomainError> {
    require_closed_keys(step_up_map, &ALLOWED_STEP_UP_KEYS)?;
    let raw_reason = read_choice(step_up_map, KEY_REASON_CODE, &ALL_STEP_UP_REASON_CODES_12B4)?;
    let reason_code = StepUpReasonCode::parse(raw_reason)?;
    let threshold_value = read_u63(step_up_map, KEY_THRESHOLD_VALUE)?;
    let observed_value = read_u63(step_up_map, KEY_OBSERVED_VALUE)?;
    Ok(StepUpEvidence {
        reason_code,
        threshold_value,
        observed_value,
    })
}

/// Reads mandatory `body.ext.step_up` from `body.ext`.
pub fn parse_required_step_up(ext: MapView<'_, '_>) -> Result<StepUpEvidence, DomainError> {
    let step_up_map = read_opt_map(ext, EXT_NS_STEP_UP)?.ok_or(DomainError::InvalidPosPayload)?;
    decode_step_up_map(step_up_map)
}

/// Reads mandatory `body.ext.step_up` and enforces that `reason_code` equals `expected`.
pub fn parse_required_step_up_with_reason(
    ext: MapView<'_, '_>,
    expected: StepUpReasonCode,
) -> Result<StepUpEvidence, DomainError> {
    let evidence = parse_required_step_up(ext)?;
    if evidence.reason_code != expected {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(evidence)
}

/// Reads optional `body.ext.step_up` from `body.ext`.
pub fn parse_optional_step_up(ext: MapView<'_, '_>) -> Result<Option<StepUpEvidence>, DomainError> {
    match read_opt_map(ext, EXT_NS_STEP_UP)? {
        None => Ok(None),
        Some(step_up_map) => decode_step_up_map(step_up_map).map(Some),
    }
}

/// Encodes [`StepUpEvidence`] into a `CborValue::Map` ready for `encode_inventory_payload`.
pub fn to_step_up_cbor(evidence: &StepUpEvidence) -> Result<CborValue<'static>, DomainError> {
    if evidence.threshold_value > MAX_AMOUNT_MINOR || evidence.observed_value > MAX_AMOUNT_MINOR {
        return Err(DomainError::InvalidPosPayload);
    }
    Ok(CborValue::Map(vec![
        (
            KEY_REASON_CODE,
            CborValue::Text(evidence.reason_code.as_str()),
        ),
        (
            KEY_THRESHOLD_VALUE,
            CborValue::Uint(evidence.threshold_value),
        ),
        (KEY_OBSERVED_VALUE, CborValue::Uint(evidence.observed_value)),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::decode_deterministic;
    use crate::constants::UUID_LEN;
    use crate::ext_common::{encode_inventory_payload, open_ext};
    use crate::ids::ActorId;

    const ACTOR: [u8; UUID_LEN] = [0x22; UUID_LEN];

    #[test]
    fn all_24_reason_codes_roundtrip() -> Result<(), DomainError> {
        for raw in ALL_STEP_UP_REASON_CODES {
            let parsed = StepUpReasonCode::parse(raw)?;
            assert_eq!(parsed.as_str(), raw);
            let evidence = StepUpEvidence {
                reason_code: parsed,
                threshold_value: 100,
                observed_value: 250,
            };
            let inv = CborValue::Map(vec![("ok", CborValue::Uint(1))]);
            let bytes = encode_inventory_payload(
                "location_upsert",
                &ActorId::from_bytes(ACTOR),
                inv,
                Some(to_step_up_cbor(&evidence)?),
            )?;
            let root = decode_deterministic(&bytes)?;
            let view = open_ext(&root, "location_upsert", true)?;
            assert_eq!(parse_required_step_up(view.ext)?, evidence);
            assert_eq!(
                parse_required_step_up_with_reason(view.ext, parsed)?,
                evidence
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_missing_wrong_reason_and_extra_keys() -> Result<(), DomainError> {
        let inv = CborValue::Map(vec![("ok", CborValue::Uint(1))]);
        let missing_bytes = encode_inventory_payload(
            "location_upsert",
            &ActorId::from_bytes(ACTOR),
            inv.clone(),
            None,
        )?;
        let missing_root = decode_deterministic(&missing_bytes)?;
        let missing_view = open_ext(&missing_root, "location_upsert", true)?;
        assert!(parse_required_step_up(missing_view.ext).is_err());
        assert_eq!(parse_optional_step_up(missing_view.ext)?, None);

        let wrong_reason = StepUpEvidence {
            reason_code: StepUpReasonCode::DailyClose,
            threshold_value: 0,
            observed_value: 1,
        };
        let wrong_bytes = encode_inventory_payload(
            "location_upsert",
            &ActorId::from_bytes(ACTOR),
            inv.clone(),
            Some(to_step_up_cbor(&wrong_reason)?),
        )?;
        let wrong_root = decode_deterministic(&wrong_bytes)?;
        let wrong_view = open_ext(&wrong_root, "location_upsert", true)?;
        assert!(parse_required_step_up_with_reason(
            wrong_view.ext,
            StepUpReasonCode::LocationPolicy
        )
        .is_err());

        let extra_step = CborValue::Map(vec![
            ("reason_code", CborValue::Text("LOCATION_POLICY")),
            ("threshold_value", CborValue::Uint(0)),
            ("observed_value", CborValue::Uint(1)),
            ("extra", CborValue::Uint(9)),
        ]);
        let extra_bytes = encode_inventory_payload(
            "location_upsert",
            &ActorId::from_bytes(ACTOR),
            inv,
            Some(extra_step),
        )?;
        let extra_root = decode_deterministic(&extra_bytes)?;
        let extra_view = open_ext(&extra_root, "location_upsert", true)?;
        assert!(parse_required_step_up(extra_view.ext).is_err());
        Ok(())
    }

    #[test]
    fn rejects_values_above_i64_max_and_unknown_reason() {
        let too_big = StepUpEvidence {
            reason_code: StepUpReasonCode::LocationPolicy,
            threshold_value: u64::MAX,
            observed_value: 1,
        };
        assert!(to_step_up_cbor(&too_big).is_err());
        assert!(StepUpReasonCode::parse("NOT_A_REAL_REASON").is_err());
    }
}
