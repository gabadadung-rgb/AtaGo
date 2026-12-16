//! Encrypted local SQLCipher persistence for `TenderSaga` (RFC 12B-4 §2.4; ADR-0170 D2).
//!
//! Uses `TransactionBehavior::Immediate` so every captured external tender leg and takeover
//! ownership transfer commits durably to SQLCipher without silent drop across idle lock or
//! shift change.

use atago_core::constants::{HASH_LEN, UUID_LEN};
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, EventId, ItemId};
use rusqlite::{params, OptionalExtension, TransactionBehavior};

use crate::tender_sagas_codec::{decode_saga_payload, encode_saga_payload};
use crate::{map_statement_error, LocalDb};

pub const SAGA_STATUS_DRAFT_CART: &str = "DRAFT_CART";
pub const SAGA_STATUS_COLLECTING_TENDERS: &str = "COLLECTING_TENDERS";
pub const SAGA_STATUS_READY_TO_SEAL: &str = "READY_TO_SEAL";
pub const SAGA_STATUS_SEALED: &str = "SEALED";
pub const SAGA_STATUS_COMPENSATING_REQUIRED: &str = "COMPENSATING_REQUIRED";
pub const SAGA_STATUS_ABORTED_COMPENSATED: &str = "ABORTED_COMPENSATED";

/// Persistent lifecycle state of a multi-payment `TenderSaga` (`RFC 12B-4 §2.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenderSagaStatus {
    DraftCart,
    CollectingTenders,
    ReadyToSeal,
    Sealed,
    CompensatingRequired,
    AbortedCompensated,
}

impl TenderSagaStatus {
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::DraftCart => SAGA_STATUS_DRAFT_CART,
            Self::CollectingTenders => SAGA_STATUS_COLLECTING_TENDERS,
            Self::ReadyToSeal => SAGA_STATUS_READY_TO_SEAL,
            Self::Sealed => SAGA_STATUS_SEALED,
            Self::CompensatingRequired => SAGA_STATUS_COMPENSATING_REQUIRED,
            Self::AbortedCompensated => SAGA_STATUS_ABORTED_COMPENSATED,
        }
    }

    pub fn parse_code(raw: &str) -> Result<Self, DomainError> {
        match raw {
            SAGA_STATUS_DRAFT_CART => Ok(Self::DraftCart),
            SAGA_STATUS_COLLECTING_TENDERS => Ok(Self::CollectingTenders),
            SAGA_STATUS_READY_TO_SEAL => Ok(Self::ReadyToSeal),
            SAGA_STATUS_SEALED => Ok(Self::Sealed),
            SAGA_STATUS_COMPENSATING_REQUIRED => Ok(Self::CompensatingRequired),
            SAGA_STATUS_ABORTED_COMPENSATED => Ok(Self::AbortedCompensated),
            _ => Err(DomainError::DatabaseCorrupt),
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Sealed | Self::AbortedCompensated)
    }
}

/// Lifecycle state of one payment leg inside a `TenderSaga`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenderLegStatus {
    PendingGatewayCreate,
    PendingGatewayPayment,
    EcrInquiryRequired,
    Captured,
    Cancelled,
    Compensated,
}

impl TenderLegStatus {
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::PendingGatewayCreate => "PENDING_GATEWAY_CREATE",
            Self::PendingGatewayPayment => "PENDING_GATEWAY_PAYMENT",
            Self::EcrInquiryRequired => "ECR_INQUIRY_REQUIRED",
            Self::Captured => "CAPTURED",
            Self::Cancelled => "CANCELLED",
            Self::Compensated => "COMPENSATED",
        }
    }

    pub fn parse_code(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "PENDING_GATEWAY_CREATE" => Ok(Self::PendingGatewayCreate),
            "PENDING_GATEWAY_PAYMENT" => Ok(Self::PendingGatewayPayment),
            "ECR_INQUIRY_REQUIRED" => Ok(Self::EcrInquiryRequired),
            "CAPTURED" => Ok(Self::Captured),
            "CANCELLED" => Ok(Self::Cancelled),
            "COMPENSATED" => Ok(Self::Compensated),
            _ => Err(DomainError::DatabaseCorrupt),
        }
    }
}

/// Recorded compensation action for a captured external leg during saga abort.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenderCompensationKind {
    EdcVoid,
    CustomerDepositConversion,
    ManualRefund,
}

impl TenderCompensationKind {
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::EdcVoid => "EDC_VOID",
            Self::CustomerDepositConversion => "CUSTOMER_DEPOSIT_CONVERSION",
            Self::ManualRefund => "MANUAL_REFUND",
        }
    }

    pub fn parse_code(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "EDC_VOID" => Ok(Self::EdcVoid),
            "CUSTOMER_DEPOSIT_CONVERSION" => Ok(Self::CustomerDepositConversion),
            "MANUAL_REFUND" => Ok(Self::ManualRefund),
            _ => Err(DomainError::DatabaseCorrupt),
        }
    }
}

/// Audit evidence of how one captured external leg was compensated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenderCompensationRecord {
    pub kind: TenderCompensationKind,
    pub reference: String,
    pub recorded_at_micros: i64,
}

/// One persisted payment leg inside a `TenderSaga`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredTenderSagaLeg {
    pub leg_id: [u8; UUID_LEN],
    pub method_code: String,
    pub amount_minor: u64,
    pub external_ref: String,
    pub status: TenderLegStatus,
    pub gateway_profile_id: Option<[u8; UUID_LEN]>,
    pub gateway_channel: Option<String>,
    pub payment_instruction: Option<String>,
    pub expires_at_us: Option<i64>,
    pub ecr_idempotency_key: Option<String>,
    pub va_invoice_authorized: bool,
    pub compensation: Option<TenderCompensationRecord>,
}

/// One frozen item line persisted inside a `TenderSaga` bill snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBillLine {
    pub item_id: ItemId,
    pub uom_code: String,
    pub qty_scaled: u64,
    pub base_qty_scaled: u64,
    pub unit_price_minor: u64,
    pub line_subtotal_minor: u64,
    pub line_discount_minor: u64,
    pub line_net_minor: u64,
    pub serial_numbers: Vec<String>,
}

/// One frozen returnable-container row persisted inside a `TenderSaga` bill snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBillContainer {
    pub container_item_id: ItemId,
    pub sold_full_qty_scaled: u64,
    pub empty_returned_qty_scaled: u64,
    pub bought_or_deposit_qty_scaled: u64,
    pub loan_qty_scaled: u64,
}

/// Frozen bill snapshot persisted inside SQLCipher (`Price Freeze`, RFC 12B-4 §2.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBillSnapshot {
    pub location_id: [u8; UUID_LEN],
    pub price_book_code: String,
    pub customer_id: Option<[u8; UUID_LEN]>,
    pub order_label: String,
    pub tax_mode: String,
    pub service_charge_bps: u64,
    pub service_charge_minor: u64,
    pub tax_bps: u64,
    pub tax_minor: u64,
    pub manual_discount_minor: u64,
    pub rounding_direction: String,
    pub rounding_minor: u64,
    pub container_sales_minor: u64,
    pub container_deposit_minor: u64,
    pub net_payable_minor: u64,
    pub lines: Vec<StoredBillLine>,
    pub containers: Vec<StoredBillContainer>,
}

/// Complete persisted `TenderSaga` record in SQLCipher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenderSagaRecord {
    pub tenant_id: [u8; UUID_LEN],
    pub saga_id: [u8; UUID_LEN],
    pub owner_actor_id: ActorId,
    pub status: TenderSagaStatus,
    pub bill_snapshot_digest: [u8; HASH_LEN],
    pub bill: StoredBillSnapshot,
    pub legs: Vec<StoredTenderSagaLeg>,
    pub sealed_sale_event_id: Option<EventId>,
    pub takeover_event_id: Option<EventId>,
    pub updated_at_micros: i64,
}

/// Returns true for clearing payment methods backed by an external gateway or EDC terminal.
pub fn is_external_clearing_method(method_code: &str) -> bool {
    matches!(method_code, "DIGITAL_CLEARING" | "EDC_DEBIT" | "EDC_CREDIT")
}

impl TenderSagaRecord {
    pub fn captured_external_legs_count(&self) -> usize {
        self.legs
            .iter()
            .filter(|l| {
                is_external_clearing_method(&l.method_code) && l.status == TenderLegStatus::Captured
            })
            .count()
    }

    pub fn pending_external_legs_count(&self) -> usize {
        self.legs
            .iter()
            .filter(|l| {
                matches!(
                    l.status,
                    TenderLegStatus::PendingGatewayCreate
                        | TenderLegStatus::PendingGatewayPayment
                        | TenderLegStatus::EcrInquiryRequired
                )
            })
            .count()
    }

    pub fn captured_total_minor(&self) -> u64 {
        self.legs
            .iter()
            .filter(|l| l.status == TenderLegStatus::Captured)
            .fold(0u64, |acc, l| acc.saturating_add(l.amount_minor))
    }

    pub fn captured_external_total_minor(&self) -> u64 {
        self.legs
            .iter()
            .filter(|l| {
                is_external_clearing_method(&l.method_code) && l.status == TenderLegStatus::Captured
            })
            .fold(0u64, |acc, l| acc.saturating_add(l.amount_minor))
    }
}

type RawSagaRow = (
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    String,
    Vec<u8>,
    i64,
    Vec<u8>,
    i64,
);

fn extract_raw_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawSagaRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
    ))
}

fn decode_row(raw: RawSagaRow) -> Result<TenderSagaRecord, DomainError> {
    let (
        tenant_vec,
        saga_vec,
        owner_vec,
        status_str,
        digest_vec,
        net_payable_i64,
        payload_cbor,
        updated_at_micros,
    ) = raw;
    let tenant_id = <[u8; UUID_LEN]>::try_from(tenant_vec.as_slice())
        .map_err(|_| DomainError::DatabaseCorrupt)?;
    let saga_id = <[u8; UUID_LEN]>::try_from(saga_vec.as_slice())
        .map_err(|_| DomainError::DatabaseCorrupt)?;
    let owner_arr = <[u8; UUID_LEN]>::try_from(owner_vec.as_slice())
        .map_err(|_| DomainError::DatabaseCorrupt)?;
    let digest = <[u8; HASH_LEN]>::try_from(digest_vec.as_slice())
        .map_err(|_| DomainError::DatabaseCorrupt)?;
    let status = TenderSagaStatus::parse_code(&status_str)?;
    let net_u64 = u64::try_from(net_payable_i64).map_err(|_| DomainError::DatabaseCorrupt)?;
    let decoded = decode_saga_payload(&payload_cbor)?;
    if decoded.bill.net_payable_minor != net_u64 {
        return Err(DomainError::DatabaseCorrupt);
    }
    Ok(TenderSagaRecord {
        tenant_id,
        saga_id,
        owner_actor_id: ActorId::from_bytes(owner_arr),
        status,
        bill_snapshot_digest: digest,
        bill: decoded.bill,
        legs: decoded.legs,
        sealed_sale_event_id: decoded.sealed_sale_event_id,
        takeover_event_id: decoded.takeover_event_id,
        updated_at_micros,
    })
}

/// Inserts or updates a `TenderSaga` record durably inside an `IMMEDIATE` SQLCipher transaction.
pub(crate) fn upsert_tender_saga(
    db: &mut LocalDb,
    record: &TenderSagaRecord,
) -> Result<(), DomainError> {
    if record.updated_at_micros < 0 || record.bill.net_payable_minor == 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    let net_i64 =
        i64::try_from(record.bill.net_payable_minor).map_err(|_| DomainError::InvalidPosPayload)?;
    let captured_ext = i64::try_from(record.captured_external_legs_count())
        .map_err(|_| DomainError::InvalidPosPayload)?;
    let pending_ext = i64::try_from(record.pending_external_legs_count())
        .map_err(|_| DomainError::InvalidPosPayload)?;
    let payload_cbor = encode_saga_payload(
        &record.bill,
        &record.legs,
        record.sealed_sale_event_id.as_ref(),
        record.takeover_event_id.as_ref(),
    )?;
    let tx = db
        .conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    tx.execute(
        "INSERT INTO tender_sagas (
             tenant_id, saga_id, owner_actor_id, status, bill_snapshot_digest,
             net_payable_minor, captured_external_legs, pending_external_legs,
             payload_cbor, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(tenant_id, saga_id) DO UPDATE SET
             owner_actor_id = excluded.owner_actor_id,
             status = excluded.status,
             bill_snapshot_digest = excluded.bill_snapshot_digest,
             net_payable_minor = excluded.net_payable_minor,
             captured_external_legs = excluded.captured_external_legs,
             pending_external_legs = excluded.pending_external_legs,
             payload_cbor = excluded.payload_cbor,
             updated_at = excluded.updated_at",
        params![
            record.tenant_id.as_slice(),
            record.saga_id.as_slice(),
            record.owner_actor_id.as_bytes().as_slice(),
            record.status.as_code(),
            record.bill_snapshot_digest.as_slice(),
            net_i64,
            captured_ext,
            pending_ext,
            payload_cbor.as_slice(),
            record.updated_at_micros,
        ],
    )
    .map_err(map_statement_error)?;
    tx.commit().map_err(map_statement_error)?;
    Ok(())
}

/// Loads the most recent non-terminal `TenderSaga` owned by `(tenant_id, owner_actor_id)`.
pub(crate) fn load_active_saga_for_actor(
    db: &LocalDb,
    tenant_id: &[u8; UUID_LEN],
    owner_actor_id: &ActorId,
) -> Result<Option<TenderSagaRecord>, DomainError> {
    let raw = db
        .conn
        .query_row(
            "SELECT tenant_id, saga_id, owner_actor_id, status, bill_snapshot_digest,
                    net_payable_minor, payload_cbor, updated_at
             FROM tender_sagas
             WHERE tenant_id = ?1
               AND owner_actor_id = ?2
               AND status NOT IN ('SEALED', 'ABORTED_COMPENSATED')
             ORDER BY updated_at DESC, saga_id ASC
             LIMIT 1",
            params![tenant_id.as_slice(), owner_actor_id.as_bytes().as_slice()],
            extract_raw_row,
        )
        .optional()
        .map_err(map_statement_error)?;
    raw.map(decode_row).transpose()
}

/// Loads one `TenderSaga` by `(tenant_id, saga_id)`.
pub(crate) fn load_saga_by_id(
    db: &LocalDb,
    tenant_id: &[u8; UUID_LEN],
    saga_id: &[u8; UUID_LEN],
) -> Result<Option<TenderSagaRecord>, DomainError> {
    let raw = db
        .conn
        .query_row(
            "SELECT tenant_id, saga_id, owner_actor_id, status, bill_snapshot_digest,
                    net_payable_minor, payload_cbor, updated_at
             FROM tender_sagas
             WHERE tenant_id = ?1 AND saga_id = ?2",
            params![tenant_id.as_slice(), saga_id.as_slice()],
            extract_raw_row,
        )
        .optional()
        .map_err(map_statement_error)?;
    raw.map(decode_row).transpose()
}

/// Lists non-terminal sagas belonging to other actors that have captured or pending external legs
/// and therefore require supervisor `TENDER_SAGA_TAKEOVER`.
pub(crate) fn list_claimable_sagas_for_other_actors(
    db: &LocalDb,
    tenant_id: &[u8; UUID_LEN],
    active_actor_id: &ActorId,
) -> Result<Vec<TenderSagaRecord>, DomainError> {
    let mut stmt = db
        .conn
        .prepare(
            "SELECT tenant_id, saga_id, owner_actor_id, status, bill_snapshot_digest,
                    net_payable_minor, payload_cbor, updated_at
             FROM tender_sagas
             WHERE tenant_id = ?1
               AND owner_actor_id <> ?2
               AND status NOT IN ('SEALED', 'ABORTED_COMPENSATED')
               AND (captured_external_legs > 0 OR pending_external_legs > 0)
             ORDER BY updated_at ASC, saga_id ASC",
        )
        .map_err(map_statement_error)?;
    let rows = stmt
        .query_map(
            params![tenant_id.as_slice(), active_actor_id.as_bytes().as_slice()],
            extract_raw_row,
        )
        .map_err(map_statement_error)?;
    let mut out = Vec::new();
    for raw in rows {
        out.push(decode_row(raw.map_err(map_statement_error)?)?);
    }
    Ok(out)
}

/// Deletes uncommitted local-only draft sagas of `owner_actor_id` (zero captured & zero pending
/// external legs) on shift change so drafts do not leak across shifts.
pub(crate) fn discard_uncommitted_draft_sagas_for_actor(
    db: &mut LocalDb,
    tenant_id: &[u8; UUID_LEN],
    owner_actor_id: &ActorId,
) -> Result<usize, DomainError> {
    let tx = db
        .conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    let deleted = tx
        .execute(
            "DELETE FROM tender_sagas
             WHERE tenant_id = ?1
               AND owner_actor_id = ?2
               AND status NOT IN ('SEALED', 'ABORTED_COMPENSATED')
               AND captured_external_legs = 0
               AND pending_external_legs = 0",
            params![tenant_id.as_slice(), owner_actor_id.as_bytes().as_slice()],
        )
        .map_err(map_statement_error)?;
    tx.commit().map_err(map_statement_error)?;
    Ok(deleted)
}

/// Deletes one specific draft saga only if it has zero captured and zero pending external legs.
pub(crate) fn delete_uncommitted_saga(
    db: &mut LocalDb,
    tenant_id: &[u8; UUID_LEN],
    owner_actor_id: &ActorId,
    saga_id: &[u8; UUID_LEN],
) -> Result<bool, DomainError> {
    let tx = db
        .conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    let deleted = tx
        .execute(
            "DELETE FROM tender_sagas
             WHERE tenant_id = ?1
               AND owner_actor_id = ?2
               AND saga_id = ?3
               AND captured_external_legs = 0
               AND pending_external_legs = 0",
            params![
                tenant_id.as_slice(),
                owner_actor_id.as_bytes().as_slice(),
                saga_id.as_slice(),
            ],
        )
        .map_err(map_statement_error)?;
    tx.commit().map_err(map_statement_error)?;
    Ok(deleted > 0)
}
