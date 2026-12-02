//! Fail-closed error types for `atago-auditor` (SAD 7.5, 8.3; ADR-0130).

use std::fmt;

use crate::tls_config::TlsConfigError;

/// Every audit, cryptographic, database, or WORM anchor failure is explicit and non-recoverable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditorError {
    InvalidArgument {
        detail: String,
    },
    TlsConfig(TlsConfigError),
    DatabaseError {
        detail: String,
    },
    SessionNotActive,
    SessionTenantMismatch,
    ChainHeadMismatch {
        detail: String,
    },
    NonMonotonicLedgerSeq {
        prev_seq: i64,
        seq: i64,
    },
    DuplicateLedgerEvent {
        event_id_hex: String,
    },
    BrokenGlobalChain {
        seq: i64,
        detail: String,
    },
    MissingSealKey {
        key_id: String,
    },
    InvalidSealSignature {
        seq: i64,
        key_id: String,
    },
    MissingInboxEvidence {
        seq: i64,
        event_id_hex: String,
    },
    InboxLedgerMismatch {
        seq: i64,
        field: &'static str,
    },
    UnknownDevice {
        device_id_hex: String,
    },
    InvalidDeviceSignature {
        event_id_hex: String,
        scheme: &'static str,
    },
    MalformedPayload {
        event_id_hex: String,
    },
    UnknownActor {
        actor_id_hex: String,
    },
    InvalidActorSignature {
        event_id_hex: String,
        role: &'static str,
    },
    StepUpApproverViolation {
        event_id_hex: String,
        detail: String,
    },
    ReversalIntegrityError {
        event_id_hex: String,
        detail: String,
    },
    LedgerEntriesMismatch {
        event_id_hex: String,
        detail: String,
    },
    DeviceChainBroken {
        device_id_hex: String,
        detail: String,
    },
    WebAuthnEvidenceViolation {
        event_id_hex: String,
        detail: String,
    },
    WormAnchorError {
        detail: String,
    },
    WormContinuityViolation {
        detail: String,
    },
    EpochCheckpointViolation {
        detail: String,
    },
}

impl fmt::Display for AuditorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument { detail } => write!(f, "Argumen tidak valid: {detail}"),
            Self::TlsConfig(err) => write!(f, "{err}"),
            Self::DatabaseError { detail } => write!(f, "Galat basis data audit: {detail}"),
            Self::SessionNotActive => write!(f, "Sesi auditor tidak aktif atau kedaluwarsa."),
            Self::SessionTenantMismatch => {
                write!(f, "Tenant sesi auditor tidak cocok dengan tenant target.")
            }
            Self::ChainHeadMismatch { detail } => {
                write!(f, "Ketidakcocokan tenant_chain_heads: {detail}")
            }
            Self::NonMonotonicLedgerSeq { prev_seq, seq } => write!(
                f,
                "Urutan seq ledger tidak monotonik: {prev_seq} diikuti {seq}"
            ),
            Self::DuplicateLedgerEvent { event_id_hex } => {
                write!(f, "Duplikasi event_id pada ledger: {event_id_hex}")
            }
            Self::BrokenGlobalChain { seq, detail } => {
                write!(f, "Rantai BLAKE3 ledger putus pada seq {seq}: {detail}")
            }
            Self::MissingSealKey { key_id } => {
                write!(f, "Kunci segel server '{key_id}' tidak ditemukan di DB.")
            }
            Self::InvalidSealSignature { seq, key_id } => write!(
                f,
                "Tanda tangan segel Ed25519 tidak sah pada seq {seq} (key_id='{key_id}')."
            ),
            Self::MissingInboxEvidence { seq, event_id_hex } => write!(
                f,
                "Bukti sync_inbox hilang untuk event ledger seq {seq} ({event_id_hex})."
            ),
            Self::InboxLedgerMismatch { seq, field } => write!(
                f,
                "Ketidakcocokan kolom '{field}' antara sync_inbox dan ledger pada seq {seq}."
            ),
            Self::UnknownDevice { device_id_hex } => {
                write!(
                    f,
                    "Perangkat tidak ditemukan pada tenant_devices: {device_id_hex}"
                )
            }
            Self::InvalidDeviceSignature {
                event_id_hex,
                scheme,
            } => write!(
                f,
                "Tanda tangan perangkat {scheme} tidak sah pada event {event_id_hex}."
            ),
            Self::MalformedPayload { event_id_hex } => {
                write!(f, "Payload CBOR tidak sah pada event {event_id_hex}.")
            }
            Self::UnknownActor { actor_id_hex } => {
                write!(f, "Aktor tidak ditemukan pada tabel actors: {actor_id_hex}")
            }
            Self::InvalidActorSignature { event_id_hex, role } => write!(
                f,
                "Tanda tangan Ed25519 {role} tidak sah pada event {event_id_hex}."
            ),
            Self::StepUpApproverViolation {
                event_id_hex,
                detail,
            } => write!(
                f,
                "Pelanggaran aturan approver step-up pada event {event_id_hex}: {detail}"
            ),
            Self::ReversalIntegrityError {
                event_id_hex,
                detail,
            } => write!(
                f,
                "Pelanggaran integritas reversal pada event {event_id_hex}: {detail}"
            ),
            Self::LedgerEntriesMismatch {
                event_id_hex,
                detail,
            } => write!(
                f,
                "Ketidakcocokan ledger_entries/kebijakan jurnal pada event {event_id_hex}: {detail}"
            ),
            Self::DeviceChainBroken {
                device_id_hex,
                detail,
            } => write!(f, "Rantai perangkat {device_id_hex} rusak: {detail}"),
            Self::WebAuthnEvidenceViolation {
                event_id_hex,
                detail,
            } => write!(
                f,
                "Pelanggaran bukti FIDO2/device_kind pada event {event_id_hex}: {detail}"
            ),
            Self::WormAnchorError { detail } => write!(f, "Galat jangkar WORM S3: {detail}"),
            Self::WormContinuityViolation { detail } => {
                write!(f, "Pelanggaran kontinuitas jangkar WORM: {detail}")
            }
            Self::EpochCheckpointViolation { detail } => {
                write!(
                    f,
                    "Pelanggaran integritas epoch checkpoint proyeksi: {detail}"
                )
            }
        }
    }
}

impl std::error::Error for AuditorError {}
