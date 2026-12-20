//! Pure cryptographic ledger, device-chain, journal, FIDO2 witness, and WORM anchor
//! verification engine (SAD v0.4.7 sections 4.2-4.8, 6.2, 7.5, 8.3; ADR-0128..0130).

use std::collections::{BTreeMap, BTreeSet};

use atago_core::catalog_lww::{
    compute_margin_minor, is_newer_lww, parse_catalog_item_upsert_payload,
    parse_catalog_price_update_payload, LwwWatermark, EVENT_TYPE_CATALOG_ITEM_UPSERT,
    EVENT_TYPE_CATALOG_PRICE_UPDATE,
};
use atago_core::cbor::CborValue;
use atago_core::chain_hash::compute_event_hash;
use atago_core::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, ED25519_PUBKEY_LEN, ED25519_SIG_LEN, GENESIS_DEVICE_HEAD,
    HASH_LEN, KEY_BODY, KEY_REVERSAL_OF, MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN, UUID_LEN,
};
use atago_core::decision::Decision;
use atago_core::device_head::next_device_head;
use atago_core::epoch_checkpoint::{
    compute_checkpoint_snapshot_hash, compute_checkpoint_snapshot_hash_v2,
    effective_compaction_window_us, is_beyond_quarantine_ttl, EpochCheckpointCatalogEntry,
    EpochCheckpointCostEntry, EpochCheckpointItem, EpochCheckpointJournalEvent,
    EpochCheckpointJournalRow, EpochCheckpointSale, EpochCheckpointSaleState, EpochSnapshotHeader,
};
use atago_core::ids::{DeviceId, EventId, Hash32, ItemId};
use atago_core::journal_rows::{extract_journal_rows, JournalRow, JournalSide};
use atago_core::mldsa_signature::verify_mldsa65;
use atago_core::payload_shape::decode_payload;
use atago_core::pos_m1::{
    parse_sale_payload, parse_sale_reversal_payload, verify_reversal_journal_entries,
    verify_reversal_matches_parent_sale, DecodedSale, EVENT_TYPE_SALE, EVENT_TYPE_SALE_REVERSAL,
};
use atago_core::preimage::{approve_preimage, chain_preimage, device_preimage};
use atago_core::quick_sku_create::{parse_quick_sku_create_payload, EVENT_TYPE_QUICK_SKU_CREATE};
use atago_core::reversal_check::verify_general_reversal_journal;
use atago_core::seal::seal_preimage;
use atago_core::signature::verify_ed25519;

use crate::error::AuditorError;
use crate::webauthn_verify::{verify_stored_fido2_witness, WitnessVerifyInput};
use crate::worm_s3::{
    decode_worm_anchor_payload, hex_lower, tenant_worm_key_prefix, WormAnchorStore,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKind {
    OfflineVault,
    WebVirtualTerminal,
}

impl DeviceKind {
    pub fn parse(raw: &str) -> Result<Self, AuditorError> {
        match raw {
            "OFFLINE_VAULT" => Ok(Self::OfflineVault),
            "WEB_VIRTUAL_TERMINAL" => Ok(Self::WebVirtualTerminal),
            _ => Err(AuditorError::InvalidArgument {
                detail: format!("device_kind tidak dikenal: {raw}"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalPolicyKind {
    Required,
    Forbidden,
}

impl JournalPolicyKind {
    pub fn parse(raw: &str) -> Result<Self, AuditorError> {
        match raw {
            "REQUIRED" => Ok(Self::Required),
            "FORBIDDEN" => Ok(Self::Forbidden),
            _ => Err(AuditorError::InvalidArgument {
                detail: format!("journal_policy tidak dikenal: {raw}"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Ord, Eq)]
pub enum WitnessRole {
    Actor,
    Approver,
}

impl WitnessRole {
    pub fn parse(raw: &str) -> Result<Self, AuditorError> {
        match raw {
            "ACTOR" => Ok(Self::Actor),
            "APPROVER" => Ok(Self::Approver),
            _ => Err(AuditorError::InvalidArgument {
                detail: format!("witness_role tidak dikenal: {raw}"),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditChainHead {
    pub head_event_id: [u8; UUID_LEN],
    pub head_event_hash: [u8; HASH_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditLedgerRow {
    pub seq: i64,
    pub event_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub prev_event_hash: [u8; HASH_LEN],
    pub event_hash: [u8; HASH_LEN],
    pub occurred_at_us: i64,
    pub payload: Vec<u8>,
    pub reversal_of: Option<[u8; UUID_LEN]>,
    pub seal_key_id: String,
    pub seal_sig: [u8; ED25519_SIG_LEN],
    pub journal_policy: JournalPolicyKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditInboxRow {
    pub event_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub device_prev_hash: [u8; HASH_LEN],
    pub occurred_at_us: i64,
    pub payload: Vec<u8>,
    pub sig_ed25519: [u8; ED25519_SIG_LEN],
    pub sig_mldsa65: Vec<u8>,
    pub sig_actor_ed25519: [u8; ED25519_SIG_LEN],
    pub approver_actor_id: Option<[u8; UUID_LEN]>,
    pub sig_approver_ed25519: Option<[u8; ED25519_SIG_LEN]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditJournalEntry {
    pub event_id: [u8; UUID_LEN],
    pub entry_id: [u8; UUID_LEN],
    pub line_no: i32,
    pub account_code: String,
    pub side: String,
    pub amount_minor: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditSealKey {
    pub key_id: String,
    pub ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub is_active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditDevice {
    pub device_id: [u8; UUID_LEN],
    pub ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub mldsa65_pub: Option<Vec<u8>>,
    pub device_head_hash: [u8; HASH_LEN],
    pub device_kind: DeviceKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditActor {
    pub actor_id: [u8; UUID_LEN],
    pub ed25519_pub: [u8; ED25519_PUBKEY_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditWebAuthnCred {
    pub credential_id: Vec<u8>,
    pub actor_id: [u8; UUID_LEN],
    pub rp_id: String,
    pub cose_pubkey: Vec<u8>,
    pub cose_alg: i32,
    pub sign_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditWitness {
    pub witness_id: [u8; UUID_LEN],
    pub event_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub witness_role: WitnessRole,
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub challenge_id: [u8; UUID_LEN],
    pub challenge_bytes: [u8; HASH_LEN],
    pub authenticator_data: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub signature: Vec<u8>,
    pub sign_count_after: u32,
    pub user_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditParkedEvent {
    pub event_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub occurred_at_us: i64,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEpochCheckpoint {
    pub projector_name: String,
    pub epoch_seq: u64,
    pub frontier_us: i64,
    pub offline_window_us: i64,
    pub last_server_seq: i64,
    pub snapshot_hash: [u8; HASH_LEN],
    pub sealed_at_us: i64,
    pub items: Vec<EpochCheckpointItem>,
    pub sales: Vec<EpochCheckpointSale>,
}

/// V2 sealed epoch checkpoint covering LWW catalog/cost projections and general non-POS journals (`ADR-0135`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEpochCheckpointV2 {
    pub projector_name: String,
    pub epoch_seq: u64,
    pub frontier_us: i64,
    pub offline_window_us: i64,
    pub last_server_seq: i64,
    pub snapshot_hash_v2: [u8; HASH_LEN],
    pub catalog_entries: Vec<EpochCheckpointCatalogEntry>,
    pub cost_entries: Vec<EpochCheckpointCostEntry>,
    pub journal_events: Vec<EpochCheckpointJournalEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditExpirationRecord {
    pub event_id: [u8; UUID_LEN],
    pub occurred_at_us: i64,
    pub expired_at_us: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditParkedTimestamp {
    pub event_id: [u8; UUID_LEN],
    pub occurred_at_us: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditInput {
    pub tenant_id: [u8; UUID_LEN],
    pub chain_head: Option<AuditChainHead>,
    pub ledger: Vec<AuditLedgerRow>,
    pub inbox_rows: Vec<AuditInboxRow>,
    pub journal_entries: Vec<AuditJournalEntry>,
    pub seal_keys: Vec<AuditSealKey>,
    pub devices: Vec<AuditDevice>,
    pub actors: Vec<AuditActor>,
    pub webauthn_creds: Vec<AuditWebAuthnCred>,
    pub witnesses: Vec<AuditWitness>,
    pub parked_events: Vec<AuditParkedEvent>,
    pub epoch_checkpoints: Vec<AuditEpochCheckpoint>,
    pub quarantine_expirations: Vec<AuditExpirationRecord>,
    pub pending_expirations: Vec<AuditExpirationRecord>,
    pub active_pending_timestamps: Vec<AuditParkedTimestamp>,
    pub active_releasable_quarantine_timestamps: Vec<AuditParkedTimestamp>,
}

#[derive(Debug, Clone)]
pub struct AuditOptions {
    pub expected_webauthn_origin: Option<String>,
    pub step_up_types: BTreeSet<String>,
}

impl Default for AuditOptions {
    fn default() -> Self {
        let mut step_up_types = BTreeSet::new();
        step_up_types.insert(EVENT_TYPE_SALE_REVERSAL.to_owned());
        step_up_types.insert(EVENT_TYPE_CATALOG_PRICE_UPDATE.to_owned());
        Self {
            expected_webauthn_origin: None,
            step_up_types,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditReport {
    pub tenant_id: [u8; UUID_LEN],
    pub total_ledger_events: usize,
    pub offline_vault_events: usize,
    pub web_virtual_terminal_events: usize,
    pub parked_device_events: usize,
    pub last_seq: i64,
    pub head_event_id: Option<[u8; UUID_LEN]>,
    pub head_event_hash: [u8; HASH_LEN],
    pub verified_event_seq_by_hash: BTreeMap<[u8; HASH_LEN], i64>,
}

struct EnvelopeVerifyContext<'a> {
    devices: &'a BTreeMap<[u8; UUID_LEN], &'a AuditDevice>,
    actors: &'a BTreeMap<[u8; UUID_LEN], &'a AuditActor>,
    step_up_types: &'a BTreeSet<String>,
}

struct VerifiedEnvelope<'a> {
    actor_id: [u8; UUID_LEN],
    event_type: &'a str,
    device_kind: DeviceKind,
    device_next_head: [u8; HASH_LEN],
    cbor_reversal_of: Option<[u8; UUID_LEN]>,
    cbor_root: CborValue<'a>,
}

/// Performs an independent, fail-closed cryptographic audit of an entire tenant snapshot.
pub fn verify_audit_snapshot(
    input: &AuditInput,
    options: &AuditOptions,
) -> Result<AuditReport, AuditorError> {
    let seal_keys = index_seal_keys(&input.seal_keys)?;
    let devices = index_devices(&input.devices)?;
    let actors = index_actors(&input.actors)?;
    let inbox = index_inbox(&input.inbox_rows)?;
    let creds = index_creds(&input.webauthn_creds)?;
    let entries_by_event = index_journal_entries(&input.journal_entries)?;
    let witnesses_by_event = index_witnesses(&input.witnesses)?;

    let env_ctx = EnvelopeVerifyContext {
        devices: &devices,
        actors: &actors,
        step_up_types: &options.step_up_types,
    };

    let mut prev_seq: Option<i64> = None;
    let mut expected_prev_hash = [0u8; HASH_LEN];
    let mut seen_ledger_events: BTreeSet<[u8; UUID_LEN]> = BTreeSet::new();
    let mut seen_reversal_parents: BTreeSet<[u8; UUID_LEN]> = BTreeSet::new();
    let mut reversal_events: BTreeSet<[u8; UUID_LEN]> = BTreeSet::new();
    let mut vt_state = VtWitnessState {
        creds: &creds,
        seen_challenges: BTreeSet::new(),
        seen_challenge_bytes: BTreeSet::new(),
        cred_last_sign_count: BTreeMap::new(),
    };
    type HashEdge = ([u8; HASH_LEN], [u8; HASH_LEN]);
    let mut device_edges: BTreeMap<[u8; UUID_LEN], Vec<HashEdge>> = BTreeMap::new();

    let mut offline_vault_events = 0usize;
    let mut web_virtual_terminal_events = 0usize;
    let mut verified_event_seq_by_hash: BTreeMap<[u8; HASH_LEN], i64> = BTreeMap::new();

    for row in &input.ledger {
        if row.seq <= 0 {
            return Err(AuditorError::NonMonotonicLedgerSeq {
                prev_seq: prev_seq.unwrap_or(0),
                seq: row.seq,
            });
        }
        if let Some(pseq) = prev_seq {
            if row.seq <= pseq {
                return Err(AuditorError::NonMonotonicLedgerSeq {
                    prev_seq: pseq,
                    seq: row.seq,
                });
            }
        }
        prev_seq = Some(row.seq);

        let event_id_hex = hex_lower(&row.event_id);
        if !seen_ledger_events.insert(row.event_id) {
            return Err(AuditorError::DuplicateLedgerEvent { event_id_hex });
        }
        if row.prev_event_hash != expected_prev_hash {
            return Err(AuditorError::BrokenGlobalChain {
                seq: row.seq,
                detail: "prev_event_hash tidak menyambung dengan event sebelumnya".to_owned(),
            });
        }
        if row.prev_event_hash == row.event_hash {
            return Err(AuditorError::BrokenGlobalChain {
                seq: row.seq,
                detail: "prev_event_hash sama dengan event_hash".to_owned(),
            });
        }

        let inbox_row = inbox.get(&row.event_id).copied().ok_or_else(|| {
            AuditorError::MissingInboxEvidence {
                seq: row.seq,
                event_id_hex: event_id_hex.clone(),
            }
        })?;
        verify_inbox_matches_ledger(row, inbox_row)?;

        let preimage = chain_preimage(
            &Hash32::from_bytes(row.prev_event_hash),
            &Hash32::from_bytes(inbox_row.device_prev_hash),
            &EventId::from_bytes(row.event_id),
            &row.payload,
            row.occurred_at_us,
        );
        let computed_hash = compute_event_hash(&preimage);
        if computed_hash.as_bytes() != &row.event_hash {
            return Err(AuditorError::BrokenGlobalChain {
                seq: row.seq,
                detail: "hash BLAKE3 recomputed tidak cocok dengan event_hash".to_owned(),
            });
        }

        let seal_key = seal_keys.get(&row.seal_key_id).copied().ok_or_else(|| {
            AuditorError::MissingSealKey {
                key_id: row.seal_key_id.clone(),
            }
        })?;
        let seal_bytes = seal_preimage(
            Decision::AdmitLedger,
            &input.tenant_id,
            &DeviceId::from_bytes(row.device_id),
            &EventId::from_bytes(row.event_id),
            &Hash32::from_bytes(row.prev_event_hash),
            &Hash32::from_bytes(row.event_hash),
        )
        .ok_or_else(|| AuditorError::InvalidSealSignature {
            seq: row.seq,
            key_id: row.seal_key_id.clone(),
        })?;
        if verify_ed25519(&seal_key.ed25519_pub, &seal_bytes, &row.seal_sig).is_err() {
            return Err(AuditorError::InvalidSealSignature {
                seq: row.seq,
                key_id: row.seal_key_id.clone(),
            });
        }

        let verified_env = verify_signed_envelope(&env_ctx, inbox_row)?;

        if verified_env.cbor_reversal_of != row.reversal_of {
            return Err(AuditorError::ReversalIntegrityError {
                event_id_hex: event_id_hex.clone(),
                detail: "kolom reversal_of ledger tidak cocok dengan payload CBOR".to_owned(),
            });
        }
        let entries = entries_by_event
            .get(&row.event_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        verify_journal_consistency(
            &event_id_hex,
            row.journal_policy,
            &verified_env.cbor_root,
            entries,
        )?;
        verify_ledger_reversal_link(
            ReversalEventRef {
                event_id: row.event_id,
                event_id_hex: &event_id_hex,
                reversal_of: row.reversal_of,
                entries,
            },
            &seen_ledger_events,
            &mut seen_reversal_parents,
            &mut reversal_events,
            &entries_by_event,
        )?;

        let event_witnesses = witnesses_by_event.get(&row.event_id);
        match verified_env.device_kind {
            DeviceKind::OfflineVault => {
                offline_vault_events = offline_vault_events.saturating_add(1);
                if event_witnesses.is_some() {
                    return Err(AuditorError::WebAuthnEvidenceViolation {
                        event_id_hex,
                        detail: "perangkat OFFLINE_VAULT tidak boleh memiliki witness FIDO2 VT"
                            .to_owned(),
                    });
                }
            }
            DeviceKind::WebVirtualTerminal => {
                web_virtual_terminal_events = web_virtual_terminal_events.saturating_add(1);
                let map =
                    event_witnesses.ok_or_else(|| AuditorError::WebAuthnEvidenceViolation {
                        event_id_hex: event_id_hex.clone(),
                        detail: format!(
                            "event WEB_VIRTUAL_TERMINAL '{}' tidak memiliki witness FIDO2",
                            verified_env.event_type
                        ),
                    })?;

                let actor_witness = map.get(&WitnessRole::Actor).copied().ok_or_else(|| {
                    AuditorError::WebAuthnEvidenceViolation {
                        event_id_hex: event_id_hex.clone(),
                        detail: "witness FIDO2 ACTOR tidak ditemukan".to_owned(),
                    }
                })?;
                verify_one_vt_witness(
                    &VtWitnessExpected {
                        event_id_hex: &event_id_hex,
                        device_id: row.device_id,
                        actor_id: verified_env.actor_id,
                        expected_origin: options.expected_webauthn_origin.as_deref(),
                    },
                    actor_witness,
                    &mut vt_state,
                )?;

                if let Some(approver_id) = inbox_row.approver_actor_id {
                    let approver_witness =
                        map.get(&WitnessRole::Approver).copied().ok_or_else(|| {
                            AuditorError::WebAuthnEvidenceViolation {
                                event_id_hex: event_id_hex.clone(),
                                detail: "event step-up WEB_VIRTUAL_TERMINAL tanpa witness APPROVER"
                                    .to_owned(),
                            }
                        })?;
                    if approver_witness.challenge_id == actor_witness.challenge_id {
                        return Err(AuditorError::WebAuthnEvidenceViolation {
                            event_id_hex: event_id_hex.clone(),
                            detail: "challenge_id APPROVER sama dengan ACTOR".to_owned(),
                        });
                    }
                    verify_one_vt_witness(
                        &VtWitnessExpected {
                            event_id_hex: &event_id_hex,
                            device_id: row.device_id,
                            actor_id: approver_id,
                            expected_origin: options.expected_webauthn_origin.as_deref(),
                        },
                        approver_witness,
                        &mut vt_state,
                    )?;
                } else if map.contains_key(&WitnessRole::Approver) {
                    return Err(AuditorError::WebAuthnEvidenceViolation {
                        event_id_hex,
                        detail: "witness APPROVER muncul pada event tanpa approver_actor_id"
                            .to_owned(),
                    });
                }
            }
        }

        device_edges
            .entry(row.device_id)
            .or_default()
            .push((inbox_row.device_prev_hash, verified_env.device_next_head));

        verified_event_seq_by_hash.insert(row.event_hash, row.seq);
        expected_prev_hash = row.event_hash;
    }

    match (input.ledger.last(), &input.chain_head) {
        (None, None) => {}
        (None, Some(_)) => {
            return Err(AuditorError::ChainHeadMismatch {
                detail: "ledger kosong tetapi tenant_chain_heads terisi".to_owned(),
            });
        }
        (Some(_), None) => {
            return Err(AuditorError::ChainHeadMismatch {
                detail: "ledger tidak kosong tetapi tenant_chain_heads kosong".to_owned(),
            });
        }
        (Some(last), Some(head)) => {
            if head.head_event_id != last.event_id || head.head_event_hash != last.event_hash {
                return Err(AuditorError::ChainHeadMismatch {
                    detail: "tenant_chain_heads tidak cocok dengan event terakhir di ledger"
                        .to_owned(),
                });
            }
        }
    }

    let mut parked_count = 0usize;
    let mut seen_parked = BTreeSet::new();
    for parked in &input.parked_events {
        let ev_hex = hex_lower(&parked.event_id);
        if seen_ledger_events.contains(&parked.event_id) || !seen_parked.insert(parked.event_id) {
            return Err(AuditorError::DeviceChainBroken {
                device_id_hex: hex_lower(&parked.device_id),
                detail: format!("event terparkir duplikat dengan ledger/parkir lain ({ev_hex})"),
            });
        }
        let inbox_row = inbox.get(&parked.event_id).copied().ok_or_else(|| {
            AuditorError::MissingInboxEvidence {
                seq: 0,
                event_id_hex: ev_hex.clone(),
            }
        })?;
        if inbox_row.device_id != parked.device_id
            || inbox_row.occurred_at_us != parked.occurred_at_us
            || inbox_row.payload != parked.payload
        {
            return Err(AuditorError::InboxLedgerMismatch {
                seq: 0,
                field: "parked_event",
            });
        }
        let verified_env = verify_signed_envelope(&env_ctx, inbox_row)?;
        device_edges
            .entry(parked.device_id)
            .or_default()
            .push((inbox_row.device_prev_hash, verified_env.device_next_head));
        parked_count = parked_count.saturating_add(1);
    }

    for dev in &input.devices {
        let edges = device_edges
            .get(&dev.device_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        verify_unbranched_device_chain(&dev.device_id, &dev.device_head_hash, edges)?;
    }

    verify_expirations_and_epoch_checkpoints(input, &seen_ledger_events, &entries_by_event)?;

    let (last_seq, head_event_id, head_event_hash) = match input.ledger.last() {
        Some(last) => (last.seq, Some(last.event_id), last.event_hash),
        None => (0, None, [0u8; HASH_LEN]),
    };

    Ok(AuditReport {
        tenant_id: input.tenant_id,
        total_ledger_events: input.ledger.len(),
        offline_vault_events,
        web_virtual_terminal_events,
        parked_device_events: parked_count,
        last_seq,
        head_event_id,
        head_event_hash,
        verified_event_seq_by_hash,
    })
}

/// Verifies the full tenant snapshot plus V2 sealed epoch checkpoints (`ADR-0135`).
pub fn verify_audit_snapshot_v2(
    input: &AuditInput,
    checkpoints_v2: &[AuditEpochCheckpointV2],
    options: &AuditOptions,
) -> Result<AuditReport, AuditorError> {
    let report = verify_audit_snapshot(input, options)?;
    if checkpoints_v2.is_empty() {
        return Ok(report);
    }
    let entries_by_event = index_journal_entries(&input.journal_entries)?;
    verify_v2_epoch_checkpoints(input, checkpoints_v2, &entries_by_event)?;
    Ok(report)
}

/// Fetches and verifies every existing WORM anchor object for the tenant against a verified
/// `AuditReport` (anti-rewrite & anti-truncation witness, SAD 8.3).
pub fn verify_worm_anchors_against_report<S: WormAnchorStore>(
    store: &S,
    key_prefix: &str,
    report: &AuditReport,
) -> Result<usize, AuditorError> {
    let prefix = tenant_worm_key_prefix(key_prefix, &report.tenant_id);
    let keys = store.list_anchor_keys(&prefix)?;
    let mut prev_seq: Option<i64> = None;

    for key in &keys {
        let raw = store.get_anchor(key)?;
        let anchored_hash = decode_worm_anchor_payload(&raw, &report.tenant_id)?;
        let seq = report
            .verified_event_seq_by_hash
            .get(&anchored_hash)
            .copied()
            .ok_or_else(|| AuditorError::WormContinuityViolation {
                detail: format!(
                    "hash jangkar WORM pada '{key}' tidak ada di append_only_ledger (indikasi tulis-ulang/pemangkasan rantai)"
                ),
            })?;
        if let Some(prev) = prev_seq {
            if seq < prev {
                return Err(AuditorError::WormContinuityViolation {
                    detail: format!(
                        "urutan jangkar WORM '{key}' mundur dari seq {prev} ke seq {seq}"
                    ),
                });
            }
        }
        prev_seq = Some(seq);
    }
    Ok(keys.len())
}

fn verify_inbox_matches_ledger(
    ledger: &AuditLedgerRow,
    inbox: &AuditInboxRow,
) -> Result<(), AuditorError> {
    if inbox.device_id != ledger.device_id {
        return Err(AuditorError::InboxLedgerMismatch {
            seq: ledger.seq,
            field: "device_id",
        });
    }
    if inbox.occurred_at_us != ledger.occurred_at_us {
        return Err(AuditorError::InboxLedgerMismatch {
            seq: ledger.seq,
            field: "occurred_at_us",
        });
    }
    if inbox.payload != ledger.payload {
        return Err(AuditorError::InboxLedgerMismatch {
            seq: ledger.seq,
            field: "payload",
        });
    }
    Ok(())
}

fn verify_signed_envelope<'a>(
    ctx: &EnvelopeVerifyContext<'a>,
    inbox: &'a AuditInboxRow,
) -> Result<VerifiedEnvelope<'a>, AuditorError> {
    let event_id_hex = hex_lower(&inbox.event_id);
    let dev =
        ctx.devices
            .get(&inbox.device_id)
            .copied()
            .ok_or_else(|| AuditorError::UnknownDevice {
                device_id_hex: hex_lower(&inbox.device_id),
            })?;

    let dev_pre = device_preimage(
        &DeviceId::from_bytes(inbox.device_id),
        &EventId::from_bytes(inbox.event_id),
        &Hash32::from_bytes(inbox.device_prev_hash),
        inbox.occurred_at_us,
        &inbox.payload,
    );
    if verify_ed25519(&dev.ed25519_pub, &dev_pre, &inbox.sig_ed25519).is_err() {
        return Err(AuditorError::InvalidDeviceSignature {
            event_id_hex,
            scheme: "Ed25519",
        });
    }

    let mldsa_pub_vec =
        dev.mldsa65_pub
            .as_ref()
            .ok_or_else(|| AuditorError::InvalidDeviceSignature {
                event_id_hex: event_id_hex.clone(),
                scheme: "ML-DSA-65 (kunci kosong)",
            })?;
    let mldsa_pub =
        <[u8; MLDSA65_PUBKEY_LEN]>::try_from(mldsa_pub_vec.as_slice()).map_err(|_| {
            AuditorError::InvalidDeviceSignature {
                event_id_hex: event_id_hex.clone(),
                scheme: "ML-DSA-65 (panjang kunci)",
            }
        })?;
    let mldsa_sig =
        <[u8; MLDSA65_SIG_LEN]>::try_from(inbox.sig_mldsa65.as_slice()).map_err(|_| {
            AuditorError::InvalidDeviceSignature {
                event_id_hex: event_id_hex.clone(),
                scheme: "ML-DSA-65 (panjang tanda tangan)",
            }
        })?;
    if verify_mldsa65(&mldsa_pub, &dev_pre, &mldsa_sig).is_err() {
        return Err(AuditorError::InvalidDeviceSignature {
            event_id_hex,
            scheme: "ML-DSA-65",
        });
    }

    let (cbor_root, view) =
        decode_payload(&inbox.payload).map_err(|_| AuditorError::MalformedPayload {
            event_id_hex: event_id_hex.clone(),
        })?;
    let actor_bytes = *view.actor_id.as_bytes();
    let actor =
        ctx.actors
            .get(&actor_bytes)
            .copied()
            .ok_or_else(|| AuditorError::UnknownActor {
                actor_id_hex: hex_lower(&actor_bytes),
            })?;
    if verify_ed25519(&actor.ed25519_pub, &dev_pre, &inbox.sig_actor_ed25519).is_err() {
        return Err(AuditorError::InvalidActorSignature {
            event_id_hex,
            role: "ACTOR",
        });
    }

    let requires_step_up = ctx.step_up_types.contains(view.event_type);
    match (inbox.approver_actor_id, inbox.sig_approver_ed25519) {
        (Some(app_id), Some(app_sig)) => {
            if app_id == actor_bytes {
                return Err(AuditorError::StepUpApproverViolation {
                    event_id_hex,
                    detail: "approver_actor_id sama dengan actor_id".to_owned(),
                });
            }
            let approver =
                ctx.actors
                    .get(&app_id)
                    .copied()
                    .ok_or_else(|| AuditorError::UnknownActor {
                        actor_id_hex: hex_lower(&app_id),
                    })?;
            let app_pre = approve_preimage(&dev_pre);
            if verify_ed25519(&approver.ed25519_pub, &app_pre, &app_sig).is_err() {
                return Err(AuditorError::InvalidActorSignature {
                    event_id_hex,
                    role: "APPROVER",
                });
            }
        }
        (None, None) => {
            if requires_step_up {
                return Err(AuditorError::StepUpApproverViolation {
                    event_id_hex,
                    detail: format!("event '{}' wajib memiliki approver", view.event_type),
                });
            }
        }
        _ => {
            return Err(AuditorError::StepUpApproverViolation {
                event_id_hex,
                detail: "approver_actor_id dan sig_approver_ed25519 harus berpasangan".to_owned(),
            });
        }
    }

    let cbor_reversal_of =
        read_optional_reversal_of(&cbor_root).ok_or_else(|| AuditorError::MalformedPayload {
            event_id_hex: event_id_hex.clone(),
        })?;
    let next_head = next_device_head(&dev_pre).map_err(|_| AuditorError::DeviceChainBroken {
        device_id_hex: hex_lower(&inbox.device_id),
        detail: "gagal menghitung next_device_head".to_owned(),
    })?;

    Ok(VerifiedEnvelope {
        actor_id: actor_bytes,
        event_type: view.event_type,
        device_kind: dev.device_kind,
        device_next_head: *next_head.as_bytes(),
        cbor_reversal_of,
        cbor_root,
    })
}

fn read_optional_reversal_of(root: &CborValue<'_>) -> Option<Option<[u8; UUID_LEN]>> {
    let CborValue::Map(root_entries) = root else {
        return None;
    };
    let body_val = root_entries
        .iter()
        .find(|(k, _)| *k == KEY_BODY)
        .map(|(_, v)| v)?;
    let CborValue::Map(body_entries) = body_val else {
        return None;
    };
    match body_entries.iter().find(|(k, _)| *k == KEY_REVERSAL_OF) {
        None => Some(None),
        Some((_, CborValue::Bytes(raw))) => <[u8; UUID_LEN]>::try_from(*raw).ok().map(Some),
        Some(_) => None,
    }
}

fn verify_journal_consistency(
    event_id_hex: &str,
    policy: JournalPolicyKind,
    root: &CborValue<'_>,
    db_entries: &[&AuditJournalEntry],
) -> Result<(), AuditorError> {
    let cbor_rows =
        extract_journal_rows(root).map_err(|code| AuditorError::LedgerEntriesMismatch {
            event_id_hex: event_id_hex.to_owned(),
            detail: format!("payload CBOR gagal pemeriksaan jurnal: {code:?}"),
        })?;

    match policy {
        JournalPolicyKind::Forbidden => {
            if !db_entries.is_empty() || !cbor_rows.is_empty() {
                return Err(AuditorError::LedgerEntriesMismatch {
                    event_id_hex: event_id_hex.to_owned(),
                    detail: "event ber-policy FORBIDDEN tidak boleh membawa baris jurnal"
                        .to_owned(),
                });
            }
            Ok(())
        }
        JournalPolicyKind::Required => {
            if db_entries.len() < 2 {
                return Err(AuditorError::LedgerEntriesMismatch {
                    event_id_hex: event_id_hex.to_owned(),
                    detail:
                        "event ber-policy REQUIRED harus memiliki minimal 2 baris ledger_entries"
                            .to_owned(),
                });
            }
            let mut debit_sum: i128 = 0;
            let mut credit_sum: i128 = 0;
            for (expected_line_no, entry) in db_entries.iter().enumerate() {
                if usize::try_from(entry.line_no).ok() != Some(expected_line_no) {
                    return Err(AuditorError::LedgerEntriesMismatch {
                        event_id_hex: event_id_hex.to_owned(),
                        detail: "line_no ledger_entries tidak berurutan mulai 0".to_owned(),
                    });
                }
                if entry.amount_minor <= 0 {
                    return Err(AuditorError::LedgerEntriesMismatch {
                        event_id_hex: event_id_hex.to_owned(),
                        detail: "amount_minor ledger_entries harus positif".to_owned(),
                    });
                }
                match entry.side.as_str() {
                    DIRECTION_DEBIT => {
                        debit_sum = debit_sum
                            .checked_add(i128::from(entry.amount_minor))
                            .ok_or_else(|| AuditorError::LedgerEntriesMismatch {
                                event_id_hex: event_id_hex.to_owned(),
                                detail: "overflow jumlah DEBIT".to_owned(),
                            })?;
                    }
                    DIRECTION_CREDIT => {
                        credit_sum = credit_sum
                            .checked_add(i128::from(entry.amount_minor))
                            .ok_or_else(|| AuditorError::LedgerEntriesMismatch {
                                event_id_hex: event_id_hex.to_owned(),
                                detail: "overflow jumlah CREDIT".to_owned(),
                            })?;
                    }
                    other => {
                        return Err(AuditorError::LedgerEntriesMismatch {
                            event_id_hex: event_id_hex.to_owned(),
                            detail: format!("arah jurnal tidak valid: {other}"),
                        });
                    }
                }
            }
            if debit_sum <= 0 || debit_sum != credit_sum {
                return Err(AuditorError::LedgerEntriesMismatch {
                    event_id_hex: event_id_hex.to_owned(),
                    detail: format!(
                        "jurnal tidak seimbang (debit={debit_sum}, credit={credit_sum})"
                    ),
                });
            }

            if !cbor_rows.is_empty() {
                if cbor_rows.len() != db_entries.len() {
                    return Err(AuditorError::LedgerEntriesMismatch {
                        event_id_hex: event_id_hex.to_owned(),
                        detail: "jumlah baris CBOR entries tidak sama dengan ledger_entries"
                            .to_owned(),
                    });
                }
                for (cbor_row, db_row) in cbor_rows.iter().zip(db_entries.iter()) {
                    let expected_side = match cbor_row.side {
                        JournalSide::Debit => DIRECTION_DEBIT,
                        JournalSide::Credit => DIRECTION_CREDIT,
                    };
                    if cbor_row.entry_id != db_row.entry_id
                        || cbor_row.account_code != db_row.account_code
                        || expected_side != db_row.side
                        || cbor_row.amount_minor != db_row.amount_minor
                    {
                        return Err(AuditorError::LedgerEntriesMismatch {
                            event_id_hex: event_id_hex.to_owned(),
                            detail: format!(
                                "isi ledger_entries baris {} tidak cocok dengan payload CBOR",
                                db_row.line_no
                            ),
                        });
                    }
                }
            }
            Ok(())
        }
    }
}

struct VtWitnessExpected<'a> {
    event_id_hex: &'a str,
    device_id: [u8; UUID_LEN],
    actor_id: [u8; UUID_LEN],
    expected_origin: Option<&'a str>,
}

struct VtWitnessState<'a> {
    creds: &'a BTreeMap<&'a [u8], &'a AuditWebAuthnCred>,
    seen_challenges: BTreeSet<[u8; UUID_LEN]>,
    seen_challenge_bytes: BTreeSet<[u8; HASH_LEN]>,
    cred_last_sign_count: BTreeMap<&'a [u8], u32>,
}

fn verify_one_vt_witness<'a>(
    expected: &VtWitnessExpected<'_>,
    witness: &'a AuditWitness,
    state: &mut VtWitnessState<'a>,
) -> Result<(), AuditorError> {
    if !witness.user_verified {
        return Err(AuditorError::WebAuthnEvidenceViolation {
            event_id_hex: expected.event_id_hex.to_owned(),
            detail: "user_verified pada witness harus true".to_owned(),
        });
    }
    if witness.device_id != expected.device_id || witness.actor_id != expected.actor_id {
        return Err(AuditorError::WebAuthnEvidenceViolation {
            event_id_hex: expected.event_id_hex.to_owned(),
            detail: "device_id atau actor_id pada witness tidak cocok dengan event".to_owned(),
        });
    }
    if !state.seen_challenges.insert(witness.challenge_id)
        || !state.seen_challenge_bytes.insert(witness.challenge_bytes)
    {
        return Err(AuditorError::WebAuthnEvidenceViolation {
            event_id_hex: expected.event_id_hex.to_owned(),
            detail: "challenge FIDO2 terdeteksi dipakai ulang lintas event/witness".to_owned(),
        });
    }

    let cred = state
        .creds
        .get(witness.credential_id.as_slice())
        .copied()
        .ok_or_else(|| AuditorError::WebAuthnEvidenceViolation {
            event_id_hex: expected.event_id_hex.to_owned(),
            detail: "credential_id pada witness tidak ditemukan".to_owned(),
        })?;
    if cred.actor_id != expected.actor_id || cred.rp_id != witness.rp_id {
        return Err(AuditorError::WebAuthnEvidenceViolation {
            event_id_hex: expected.event_id_hex.to_owned(),
            detail: "aktor atau rp_id kredensial tidak cocok dengan witness".to_owned(),
        });
    }

    let extracted_count = verify_stored_fido2_witness(&WitnessVerifyInput {
        cose_pubkey: &cred.cose_pubkey,
        cose_alg: cred.cose_alg,
        rp_id: &witness.rp_id,
        expected_origin: expected.expected_origin,
        challenge_bytes: &witness.challenge_bytes,
        authenticator_data: &witness.authenticator_data,
        client_data_json: &witness.client_data_json,
        signature: &witness.signature,
    })
    .map_err(|reason| AuditorError::WebAuthnEvidenceViolation {
        event_id_hex: expected.event_id_hex.to_owned(),
        detail: reason.to_owned(),
    })?;

    if extracted_count != witness.sign_count_after {
        return Err(AuditorError::WebAuthnEvidenceViolation {
            event_id_hex: expected.event_id_hex.to_owned(),
            detail: "sign_count_after witness tidak cocok dengan authenticatorData".to_owned(),
        });
    }
    if witness.sign_count_after > cred.sign_count {
        return Err(AuditorError::WebAuthnEvidenceViolation {
            event_id_hex: expected.event_id_hex.to_owned(),
            detail: "sign_count_after witness melampaui sign_count terbaru kredensial".to_owned(),
        });
    }
    if let Some(&prev_count) = state
        .cred_last_sign_count
        .get(witness.credential_id.as_slice())
    {
        if (prev_count > 0 || witness.sign_count_after > 0)
            && witness.sign_count_after <= prev_count
        {
            return Err(AuditorError::WebAuthnEvidenceViolation {
                event_id_hex: expected.event_id_hex.to_owned(),
                detail: format!(
                    "sign_count historis tidak monotonik: {} diikuti {}",
                    prev_count, witness.sign_count_after
                ),
            });
        }
    }
    state
        .cred_last_sign_count
        .insert(witness.credential_id.as_slice(), witness.sign_count_after);
    Ok(())
}

fn verify_unbranched_device_chain(
    device_id: &[u8; UUID_LEN],
    expected_head_hash: &[u8; HASH_LEN],
    edges: &[([u8; HASH_LEN], [u8; HASH_LEN])],
) -> Result<(), AuditorError> {
    let dev_hex = hex_lower(device_id);
    if edges.is_empty() {
        if expected_head_hash != &GENESIS_DEVICE_HEAD {
            return Err(AuditorError::DeviceChainBroken {
                device_id_hex: dev_hex,
                detail: "perangkat tanpa event tidak ber-head nol genesis".to_owned(),
            });
        }
        return Ok(());
    }

    let mut next_by_prev: BTreeMap<[u8; HASH_LEN], [u8; HASH_LEN]> = BTreeMap::new();
    for &(prev_h, next_h) in edges {
        if next_by_prev.insert(prev_h, next_h).is_some() {
            return Err(AuditorError::DeviceChainBroken {
                device_id_hex: dev_hex,
                detail: "percabangan (fork) terdeteksi pada device_prev_hash".to_owned(),
            });
        }
    }

    let mut cur = GENESIS_DEVICE_HEAD;
    let mut visited = 0usize;
    while let Some(&next_h) = next_by_prev.get(&cur) {
        visited = visited.saturating_add(1);
        if visited > edges.len() {
            return Err(AuditorError::DeviceChainBroken {
                device_id_hex: dev_hex,
                detail: "siklus terdeteksi pada rantai perangkat".to_owned(),
            });
        }
        cur = next_h;
    }

    if visited != edges.len() {
        return Err(AuditorError::DeviceChainBroken {
            device_id_hex: dev_hex,
            detail: "segmen rantai perangkat terputus atau tidak berakar dari genesis".to_owned(),
        });
    }
    if &cur != expected_head_hash {
        return Err(AuditorError::DeviceChainBroken {
            device_id_hex: dev_hex,
            detail: "ujung rantai perangkat tidak cocok dengan tenant_devices.device_head_hash"
                .to_owned(),
        });
    }
    Ok(())
}

fn index_seal_keys(rows: &[AuditSealKey]) -> Result<BTreeMap<String, &AuditSealKey>, AuditorError> {
    let mut map = BTreeMap::new();
    for r in rows {
        if map.insert(r.key_id.clone(), r).is_some() {
            return Err(AuditorError::InvalidArgument {
                detail: format!("duplikasi key_id pada server_seal_keys: {}", r.key_id),
            });
        }
    }
    Ok(map)
}

fn index_devices(
    rows: &[AuditDevice],
) -> Result<BTreeMap<[u8; UUID_LEN], &AuditDevice>, AuditorError> {
    let mut map = BTreeMap::new();
    for r in rows {
        if map.insert(r.device_id, r).is_some() {
            return Err(AuditorError::InvalidArgument {
                detail: "duplikasi device_id pada tenant_devices".to_owned(),
            });
        }
    }
    Ok(map)
}

fn index_actors(
    rows: &[AuditActor],
) -> Result<BTreeMap<[u8; UUID_LEN], &AuditActor>, AuditorError> {
    let mut map = BTreeMap::new();
    for r in rows {
        if map.insert(r.actor_id, r).is_some() {
            return Err(AuditorError::InvalidArgument {
                detail: "duplikasi actor_id pada actors".to_owned(),
            });
        }
    }
    Ok(map)
}

fn index_inbox(
    rows: &[AuditInboxRow],
) -> Result<BTreeMap<[u8; UUID_LEN], &AuditInboxRow>, AuditorError> {
    let mut map = BTreeMap::new();
    for r in rows {
        if map.insert(r.event_id, r).is_some() {
            return Err(AuditorError::InvalidArgument {
                detail: "duplikasi event_id pada sync_inbox".to_owned(),
            });
        }
    }
    Ok(map)
}

fn index_creds(
    rows: &[AuditWebAuthnCred],
) -> Result<BTreeMap<&[u8], &AuditWebAuthnCred>, AuditorError> {
    let mut map = BTreeMap::new();
    for r in rows {
        if map.insert(r.credential_id.as_slice(), r).is_some() {
            return Err(AuditorError::InvalidArgument {
                detail: "duplikasi credential_id pada actor_webauthn_credentials".to_owned(),
            });
        }
    }
    Ok(map)
}

fn index_journal_entries(
    rows: &[AuditJournalEntry],
) -> Result<BTreeMap<[u8; UUID_LEN], Vec<&AuditJournalEntry>>, AuditorError> {
    let mut map: BTreeMap<[u8; UUID_LEN], Vec<&AuditJournalEntry>> = BTreeMap::new();
    let mut seen_entry_ids = BTreeSet::new();
    for r in rows {
        if !seen_entry_ids.insert(r.entry_id) {
            return Err(AuditorError::LedgerEntriesMismatch {
                event_id_hex: hex_lower(&r.event_id),
                detail: "duplikasi entry_id lintas/dalam ledger_entries".to_owned(),
            });
        }
        map.entry(r.event_id).or_default().push(r);
    }
    for list in map.values_mut() {
        list.sort_by_key(|e| e.line_no);
    }
    Ok(map)
}

type WitnessByEvent<'a> = BTreeMap<[u8; UUID_LEN], BTreeMap<WitnessRole, &'a AuditWitness>>;

fn index_witnesses(rows: &[AuditWitness]) -> Result<WitnessByEvent<'_>, AuditorError> {
    let mut map: WitnessByEvent<'_> = BTreeMap::new();
    for r in rows {
        let per_ev = map.entry(r.event_id).or_default();
        if per_ev.insert(r.witness_role, r).is_some() {
            return Err(AuditorError::WebAuthnEvidenceViolation {
                event_id_hex: hex_lower(&r.event_id),
                detail: "duplikasi witness_role untuk event yang sama".to_owned(),
            });
        }
    }
    Ok(map)
}

fn verify_expirations_and_epoch_checkpoints(
    input: &AuditInput,
    seen_ledger_events: &BTreeSet<[u8; UUID_LEN]>,
    journal_by_event: &BTreeMap<[u8; UUID_LEN], Vec<&AuditJournalEntry>>,
) -> Result<(), AuditorError> {
    for q_exp in &input.quarantine_expirations {
        if !is_beyond_quarantine_ttl(q_exp.occurred_at_us, q_exp.expired_at_us) {
            return Err(AuditorError::EpochCheckpointViolation {
                detail: format!(
                    "quarantine_expirations {} kedaluwarsa sebelum TTL 90 hari dari occurred_at_us",
                    hex_lower(&q_exp.event_id)
                ),
            });
        }
        if seen_ledger_events.contains(&q_exp.event_id) {
            return Err(AuditorError::EpochCheckpointViolation {
                detail: format!(
                    "event {} berada sekaligus di ledger dan quarantine_expirations",
                    hex_lower(&q_exp.event_id)
                ),
            });
        }
    }

    for p_exp in &input.pending_expirations {
        if !is_beyond_quarantine_ttl(p_exp.occurred_at_us, p_exp.expired_at_us) {
            return Err(AuditorError::EpochCheckpointViolation {
                detail: format!(
                    "pending_causal_expirations {} kedaluwarsa sebelum TTL 90 hari dari occurred_at_us",
                    hex_lower(&p_exp.event_id)
                ),
            });
        }
        if seen_ledger_events.contains(&p_exp.event_id) {
            return Err(AuditorError::EpochCheckpointViolation {
                detail: format!(
                    "event {} berada sekaligus di ledger dan pending_causal_expirations",
                    hex_lower(&p_exp.event_id)
                ),
            });
        }
    }

    if input.epoch_checkpoints.is_empty() {
        return Ok(());
    }

    let max_ledger_seq = input.ledger.last().map_or(0, |r| r.seq);
    let mut by_projector: BTreeMap<&str, Vec<&AuditEpochCheckpoint>> = BTreeMap::new();
    for cp in &input.epoch_checkpoints {
        by_projector
            .entry(cp.projector_name.as_str())
            .or_default()
            .push(cp);
    }

    for (projector_name, mut cps) in by_projector {
        cps.sort_by_key(|c| c.epoch_seq);
        let mut prev_epoch = 0u64;
        let mut prev_frontier = 0i64;
        let mut prev_seq = 0i64;

        let mut ledger_cursor = 0usize;
        let mut counters: BTreeMap<[u8; UUID_LEN], (u128, u128)> = BTreeMap::new();
        let mut active_sales: BTreeMap<[u8; UUID_LEN], (&[u8], DecodedSale)> = BTreeMap::new();
        let mut reversed_sales: BTreeSet<[u8; UUID_LEN]> = BTreeSet::new();

        for (idx, cp) in cps.iter().enumerate() {
            let expected_epoch = prev_epoch.saturating_add(1);
            if cp.epoch_seq != expected_epoch {
                return Err(AuditorError::EpochCheckpointViolation {
                    detail: format!(
                        "epoch_seq {projector_name} melompat: diharapkan {expected_epoch}, didapat {}",
                        cp.epoch_seq
                    ),
                });
            }
            if cp.frontier_us < 0
                || cp.offline_window_us < 0
                || cp.last_server_seq < 0
                || cp.sealed_at_us < 0
            {
                return Err(AuditorError::EpochCheckpointViolation {
                    detail: "koordinat epoch checkpoint bernilai negatif".to_owned(),
                });
            }
            if idx > 0 {
                if cp.frontier_us < prev_frontier || cp.last_server_seq < prev_seq {
                    return Err(AuditorError::EpochCheckpointViolation {
                        detail: format!(
                            "koordinat checkpoint {projector_name} epoch {} mundur",
                            cp.epoch_seq
                        ),
                    });
                }
                if cp.frontier_us == prev_frontier && cp.last_server_seq == prev_seq {
                    return Err(AuditorError::EpochCheckpointViolation {
                        detail: format!(
                            "checkpoint {projector_name} epoch {} tidak memajukan frontier maupun seq",
                            cp.epoch_seq
                        ),
                    });
                }
            }
            if cp.last_server_seq > max_ledger_seq {
                return Err(AuditorError::EpochCheckpointViolation {
                    detail: format!(
                        "last_server_seq ({}) melampaui head ledger ({max_ledger_seq})",
                        cp.last_server_seq
                    ),
                });
            }
            let eff_win = effective_compaction_window_us(cp.offline_window_us);
            let base_bound = if cp.sealed_at_us >= eff_win {
                cp.sealed_at_us - eff_win
            } else {
                0
            };
            if cp.frontier_us > base_bound {
                return Err(AuditorError::EpochCheckpointViolation {
                    detail: format!(
                        "frontier_us ({}) melampaui batas aman ({base_bound})",
                        cp.frontier_us
                    ),
                });
            }

            for pending in &input.active_pending_timestamps {
                if pending.occurred_at_us < cp.frontier_us {
                    return Err(AuditorError::EpochCheckpointViolation {
                        detail: format!(
                            "DualCoordinateConsistency gagal: pending {} ({}) < frontier ({})",
                            hex_lower(&pending.event_id),
                            pending.occurred_at_us,
                            cp.frontier_us
                        ),
                    });
                }
            }
            for quar in &input.active_releasable_quarantine_timestamps {
                if quar.occurred_at_us < cp.frontier_us {
                    return Err(AuditorError::EpochCheckpointViolation {
                        detail: format!(
                            "DualCoordinateConsistency gagal: karantina releasable {} ({}) < frontier ({})",
                            hex_lower(&quar.event_id),
                            quar.occurred_at_us,
                            cp.frontier_us
                        ),
                    });
                }
            }

            let seq_u64 = u64::try_from(cp.last_server_seq).map_err(|_| {
                AuditorError::EpochCheckpointViolation {
                    detail: "last_server_seq negatif".to_owned(),
                }
            })?;
            let expected_hash = compute_checkpoint_snapshot_hash(
                &EpochSnapshotHeader {
                    tenant_id: &input.tenant_id,
                    projector_name: &cp.projector_name,
                    epoch_seq: cp.epoch_seq,
                    frontier_us: cp.frontier_us,
                    offline_window_us: cp.offline_window_us,
                    last_server_seq: seq_u64,
                },
                &cp.items,
                &cp.sales,
            )
            .map_err(|_| AuditorError::EpochCheckpointViolation {
                detail: "gagal menyusun hash kanonik checkpoint".to_owned(),
            })?;
            if expected_hash.as_bytes() != &cp.snapshot_hash {
                return Err(AuditorError::EpochCheckpointViolation {
                    detail: format!(
                        "snapshot_hash {projector_name} epoch {} tidak cocok",
                        cp.epoch_seq
                    ),
                });
            }

            if projector_name == "pos_m1_catalog" {
                while let Some(row) = input.ledger.get(ledger_cursor) {
                    if row.seq > cp.last_server_seq {
                        break;
                    }
                    let (_, view) = decode_payload(&row.payload).map_err(|_| {
                        AuditorError::MalformedPayload {
                            event_id_hex: hex_lower(&row.event_id),
                        }
                    })?;
                    match view.event_type {
                        EVENT_TYPE_SALE => {
                            let sale = parse_sale_payload(&row.payload).map_err(|_| {
                                AuditorError::MalformedPayload {
                                    event_id_hex: hex_lower(&row.event_id),
                                }
                            })?;
                            for line in &sale.items {
                                let entry = counters.entry(*line.item_id.as_bytes()).or_default();
                                entry.1 = entry.1.saturating_add(u128::from(line.qty_scaled));
                            }
                            active_sales.insert(row.event_id, (row.payload.as_slice(), sale));
                        }
                        EVENT_TYPE_SALE_REVERSAL => {
                            let rev = parse_sale_reversal_payload(&row.payload).map_err(|_| {
                                AuditorError::MalformedPayload {
                                    event_id_hex: hex_lower(&row.event_id),
                                }
                            })?;
                            let parent_bytes = *rev.reversal_of.as_bytes();
                            let (_, parent_sale) = active_sales
                                .remove(&parent_bytes)
                                .ok_or_else(|| AuditorError::EpochCheckpointViolation {
                                    detail: format!(
                                        "reversal {} di epoch {} merujuk parent hilang/sudah dibatalkan",
                                        hex_lower(&row.event_id),
                                        cp.epoch_seq
                                    ),
                                })?;
                            verify_reversal_matches_parent_sale(&parent_sale, &rev).map_err(
                                |_| AuditorError::ReversalIntegrityError {
                                    event_id_hex: hex_lower(&row.event_id),
                                    detail: "payload reversal tidak cocok saat verifikasi epoch"
                                        .to_owned(),
                                },
                            )?;
                            let empty_entries: &[&AuditJournalEntry] = &[];
                            let actual_rev_rows = journal_by_event
                                .get(&row.event_id)
                                .map(Vec::as_slice)
                                .unwrap_or(empty_entries);
                            let rev_jrows = to_core_journal_rows(actual_rev_rows)?;
                            verify_reversal_journal_entries(&parent_sale.entries, &rev_jrows)
                                .map_err(|_| AuditorError::LedgerEntriesMismatch {
                                    event_id_hex: hex_lower(&row.event_id),
                                    detail: "jurnal reversal tidak cocok saat verifikasi epoch"
                                        .to_owned(),
                                })?;
                            for line in &parent_sale.items {
                                let entry = counters.entry(*line.item_id.as_bytes()).or_default();
                                entry.0 = entry.0.saturating_add(u128::from(line.qty_scaled));
                            }
                            reversed_sales.insert(parent_bytes);
                        }
                        _ => {}
                    }
                    ledger_cursor = ledger_cursor.saturating_add(1);
                }

                verify_epoch_items_and_sales_match_replay(
                    cp,
                    &counters,
                    &active_sales,
                    &reversed_sales,
                )?;
            }

            prev_epoch = cp.epoch_seq;
            prev_frontier = cp.frontier_us;
            prev_seq = cp.last_server_seq;
        }
    }

    Ok(())
}

fn to_core_journal_rows(
    entries: &[&AuditJournalEntry],
) -> Result<Vec<atago_core::journal_rows::JournalRow>, AuditorError> {
    let mut out = Vec::with_capacity(entries.len());
    for e in entries {
        let side = match e.side.as_str() {
            DIRECTION_DEBIT => JournalSide::Debit,
            DIRECTION_CREDIT => JournalSide::Credit,
            _ => {
                return Err(AuditorError::EpochCheckpointViolation {
                    detail: format!("arah jurnal tidak valid: {}", e.side),
                })
            }
        };
        out.push(atago_core::journal_rows::JournalRow {
            entry_id: e.entry_id,
            account_code: e.account_code.clone(),
            side,
            amount_minor: e.amount_minor,
        });
    }
    Ok(out)
}

fn verify_epoch_items_and_sales_match_replay(
    cp: &AuditEpochCheckpoint,
    counters: &BTreeMap<[u8; UUID_LEN], (u128, u128)>,
    active_sales: &BTreeMap<[u8; UUID_LEN], (&[u8], DecodedSale)>,
    reversed_sales: &BTreeSet<[u8; UUID_LEN]>,
) -> Result<(), AuditorError> {
    let mut expected_items: BTreeMap<[u8; UUID_LEN], (u128, u128, i64, bool)> = BTreeMap::new();
    for (id, (pos, neg)) in counters {
        let pos_i128 =
            i128::try_from(*pos).map_err(|_| AuditorError::EpochCheckpointViolation {
                detail: "positive_scaled melampaui i128".to_owned(),
            })?;
        let neg_i128 =
            i128::try_from(*neg).map_err(|_| AuditorError::EpochCheckpointViolation {
                detail: "negative_scaled melampaui i128".to_owned(),
            })?;
        let net_i128 = pos_i128.checked_sub(neg_i128).ok_or_else(|| {
            AuditorError::EpochCheckpointViolation {
                detail: "overflow net_stock_scaled".to_owned(),
            }
        })?;
        let net_i64 =
            i64::try_from(net_i128).map_err(|_| AuditorError::EpochCheckpointViolation {
                detail: "net_stock_scaled melampaui i64".to_owned(),
            })?;
        expected_items.insert(*id, (*pos, *neg, net_i64, *pos < *neg));
    }

    let mut actual_items: BTreeMap<[u8; UUID_LEN], (u128, u128, i64, bool)> = BTreeMap::new();
    for item in &cp.items {
        if actual_items
            .insert(
                *item.item_id.as_bytes(),
                (
                    item.positive_scaled,
                    item.negative_scaled,
                    item.net_stock_scaled,
                    item.oversell_flag,
                ),
            )
            .is_some()
        {
            return Err(AuditorError::EpochCheckpointViolation {
                detail: "duplikasi item_id pada checkpoint".to_owned(),
            });
        }
    }
    if expected_items != actual_items {
        return Err(AuditorError::EpochCheckpointViolation {
            detail: format!(
                "hasil item checkpoint epoch {} tidak cocok dengan replay ledger prefix",
                cp.epoch_seq
            ),
        });
    }

    let mut actual_active: BTreeMap<[u8; UUID_LEN], Vec<u8>> = BTreeMap::new();
    let mut actual_reversed: BTreeSet<[u8; UUID_LEN]> = BTreeSet::new();
    for s in &cp.sales {
        match (s.state, s.sale_payload.as_ref()) {
            (EpochCheckpointSaleState::Active, Some(payload)) => {
                if actual_active
                    .insert(*s.sale_event_id.as_bytes(), payload.clone())
                    .is_some()
                {
                    return Err(AuditorError::EpochCheckpointViolation {
                        detail: "duplikasi sale ACTIVE pada checkpoint".to_owned(),
                    });
                }
            }
            (EpochCheckpointSaleState::Reversed, None) => {
                if !actual_reversed.insert(*s.sale_event_id.as_bytes()) {
                    return Err(AuditorError::EpochCheckpointViolation {
                        detail: "duplikasi sale REVERSED pada checkpoint".to_owned(),
                    });
                }
            }
            _ => {
                return Err(AuditorError::EpochCheckpointViolation {
                    detail: "status sale checkpoint tidak konsisten".to_owned(),
                });
            }
        }
    }
    let expected_active: BTreeMap<[u8; UUID_LEN], Vec<u8>> = active_sales
        .iter()
        .map(|(k, (payload, _))| (*k, (*payload).to_vec()))
        .collect();
    if expected_active != actual_active || reversed_sales != &actual_reversed {
        return Err(AuditorError::EpochCheckpointViolation {
            detail: format!(
                "set sale ACTIVE/REVERSED checkpoint epoch {} tidak cocok dengan replay ledger prefix",
                cp.epoch_seq
            ),
        });
    }

    Ok(())
}

struct ReversalEventRef<'a> {
    event_id: [u8; UUID_LEN],
    event_id_hex: &'a str,
    reversal_of: Option<[u8; UUID_LEN]>,
    entries: &'a [&'a AuditJournalEntry],
}

fn verify_ledger_reversal_link(
    ev: ReversalEventRef<'_>,
    seen_ledger_events: &BTreeSet<[u8; UUID_LEN]>,
    seen_reversal_parents: &mut BTreeSet<[u8; UUID_LEN]>,
    reversal_events: &mut BTreeSet<[u8; UUID_LEN]>,
    entries_by_event: &BTreeMap<[u8; UUID_LEN], Vec<&AuditJournalEntry>>,
) -> Result<(), AuditorError> {
    let Some(parent_id) = ev.reversal_of else {
        return Ok(());
    };
    if parent_id == ev.event_id {
        return Err(AuditorError::ReversalIntegrityError {
            event_id_hex: ev.event_id_hex.to_owned(),
            detail: "self-reversal terlarang".to_owned(),
        });
    }
    if !seen_ledger_events.contains(&parent_id) {
        return Err(AuditorError::ReversalIntegrityError {
            event_id_hex: ev.event_id_hex.to_owned(),
            detail: "event induk reversal belum ada sebelum seq ini".to_owned(),
        });
    }
    if reversal_events.contains(&parent_id) {
        return Err(AuditorError::ReversalIntegrityError {
            event_id_hex: ev.event_id_hex.to_owned(),
            detail: "chained reversal terhadap event reversal terlarang".to_owned(),
        });
    }
    if !seen_reversal_parents.insert(parent_id) {
        return Err(AuditorError::ReversalIntegrityError {
            event_id_hex: ev.event_id_hex.to_owned(),
            detail: "duplikasi reversal terhadap event induk yang sama".to_owned(),
        });
    }
    let parent_raw = entries_by_event
        .get(&parent_id)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let parent_rows = to_core_journal_rows_for_event(ev.event_id_hex, parent_raw)?;
    let rev_rows = to_core_journal_rows_for_event(ev.event_id_hex, ev.entries)?;
    verify_general_reversal_journal(&parent_rows, &rev_rows).map_err(|_| {
        AuditorError::ReversalIntegrityError {
            event_id_hex: ev.event_id_hex.to_owned(),
            detail: "jurnal reversal bukan inversi penuh yang sah dari event induk".to_owned(),
        }
    })?;
    reversal_events.insert(ev.event_id);
    Ok(())
}

fn to_core_journal_rows_for_event(
    event_id_hex: &str,
    entries: &[&AuditJournalEntry],
) -> Result<Vec<JournalRow>, AuditorError> {
    let mut out = Vec::with_capacity(entries.len());
    for e in entries {
        let side = match e.side.as_str() {
            DIRECTION_DEBIT => JournalSide::Debit,
            DIRECTION_CREDIT => JournalSide::Credit,
            other => {
                return Err(AuditorError::ReversalIntegrityError {
                    event_id_hex: event_id_hex.to_owned(),
                    detail: format!("arah jurnal tidak valid: {other}"),
                })
            }
        };
        out.push(JournalRow {
            entry_id: e.entry_id,
            account_code: e.account_code.clone(),
            side,
            amount_minor: e.amount_minor,
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct V2CatalogRow {
    sku: Option<String>,
    sku_wm: LwwWatermark,
    item_name: Option<String>,
    item_name_wm: LwwWatermark,
    selling_price_minor: Option<i64>,
    price_wm: LwwWatermark,
    is_active: bool,
    is_active_wm: LwwWatermark,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct V2CostRow {
    cost_price_minor: Option<i64>,
    cost_wm: LwwWatermark,
    selling_price_minor: Option<i64>,
    price_wm: LwwWatermark,
    margin_minor: Option<i64>,
    payout_minor: i64,
    payout_wm: LwwWatermark,
}

#[derive(Default)]
struct V2ReplayState<'a> {
    catalog: BTreeMap<ItemId, V2CatalogRow>,
    costs: BTreeMap<ItemId, V2CostRow>,
    active_journals: BTreeMap<[u8; UUID_LEN], Vec<&'a AuditJournalEntry>>,
    reversal_journals: BTreeMap<[u8; UUID_LEN], Vec<&'a AuditJournalEntry>>,
    reversed_journals: BTreeSet<[u8; UUID_LEN]>,
}

fn apply_v2_catalog_fields(
    row: &mut V2CatalogRow,
    hlc_us: i64,
    event_id: EventId,
    sku: Option<&str>,
    item_name: Option<&str>,
    selling_price_minor: Option<i64>,
    is_active: Option<bool>,
) {
    if let Some(s) = sku {
        if is_newer_lww(hlc_us, &event_id, &row.sku_wm) {
            row.sku = Some(s.to_owned());
            row.sku_wm = LwwWatermark { hlc_us, event_id };
        }
    }
    if let Some(n) = item_name {
        if is_newer_lww(hlc_us, &event_id, &row.item_name_wm) {
            row.item_name = Some(n.to_owned());
            row.item_name_wm = LwwWatermark { hlc_us, event_id };
        }
    }
    if let Some(p) = selling_price_minor {
        if is_newer_lww(hlc_us, &event_id, &row.price_wm) {
            row.selling_price_minor = Some(p);
            row.price_wm = LwwWatermark { hlc_us, event_id };
        }
    }
    if let Some(a) = is_active {
        if is_newer_lww(hlc_us, &event_id, &row.is_active_wm) {
            row.is_active = a;
            row.is_active_wm = LwwWatermark { hlc_us, event_id };
        }
    }
}

fn apply_v2_cost_fields(
    row: &mut V2CostRow,
    hlc_us: i64,
    event_id: EventId,
    cost_price_minor: Option<i64>,
    selling_price_minor: Option<i64>,
    payout_minor: Option<i64>,
) -> Result<(), AuditorError> {
    if let Some(c) = cost_price_minor {
        if is_newer_lww(hlc_us, &event_id, &row.cost_wm) {
            row.cost_price_minor = Some(c);
            row.cost_wm = LwwWatermark { hlc_us, event_id };
        }
    }
    if let Some(p) = selling_price_minor {
        if is_newer_lww(hlc_us, &event_id, &row.price_wm) {
            row.selling_price_minor = Some(p);
            row.price_wm = LwwWatermark { hlc_us, event_id };
        }
    }
    if let Some(pay) = payout_minor {
        if is_newer_lww(hlc_us, &event_id, &row.payout_wm) {
            row.payout_minor = pay;
            row.payout_wm = LwwWatermark { hlc_us, event_id };
        }
    }
    row.margin_minor = match (row.selling_price_minor, row.cost_price_minor) {
        (Some(sp), Some(cp)) => Some(compute_margin_minor(sp, cp).map_err(|_| {
            AuditorError::EpochCheckpointViolation {
                detail: "margin_minor V2 melampaui batas i64".to_owned(),
            }
        })?),
        _ => None,
    };
    Ok(())
}

impl<'a> V2ReplayState<'a> {
    fn apply_catalog_patch(
        &mut self,
        row: &'a AuditLedgerRow,
        event_entries: &[&'a AuditJournalEntry],
        is_upsert: bool,
    ) -> Result<(), AuditorError> {
        if row.reversal_of.is_some() || !event_entries.is_empty() {
            return Err(AuditorError::EpochCheckpointViolation {
                detail: format!(
                    "event katalog LWW {} tidak boleh membawa reversal_of atau entri jurnal",
                    hex_lower(&row.event_id)
                ),
            });
        }
        let ev_id = EventId::from_bytes(row.event_id);
        let (item_id, sku, item_name, selling, cost, payout, active) = if is_upsert {
            let p = parse_catalog_item_upsert_payload(&row.payload).map_err(|_| {
                AuditorError::MalformedPayload {
                    event_id_hex: hex_lower(&row.event_id),
                }
            })?;
            (
                p.item_id,
                p.sku,
                p.item_name,
                p.selling_price_minor,
                p.cost_price_minor,
                p.payout_minor,
                p.is_active,
            )
        } else {
            let p = parse_catalog_price_update_payload(&row.payload).map_err(|_| {
                AuditorError::MalformedPayload {
                    event_id_hex: hex_lower(&row.event_id),
                }
            })?;
            (
                p.item_id,
                None,
                None,
                p.selling_price_minor,
                p.cost_price_minor,
                p.payout_minor,
                p.is_active,
            )
        };
        let mut cat = self.catalog.get(&item_id).cloned().unwrap_or(V2CatalogRow {
            is_active: true,
            ..V2CatalogRow::default()
        });
        apply_v2_catalog_fields(
            &mut cat,
            row.occurred_at_us,
            ev_id,
            sku.as_deref(),
            item_name.as_deref(),
            selling,
            active,
        );
        self.catalog.insert(item_id, cat);
        if cost.is_some()
            || selling.is_some()
            || payout.is_some()
            || self.costs.contains_key(&item_id)
        {
            let mut crow = self.costs.get(&item_id).copied().unwrap_or_default();
            apply_v2_cost_fields(&mut crow, row.occurred_at_us, ev_id, cost, selling, payout)?;
            self.costs.insert(item_id, crow);
        }
        Ok(())
    }

    fn apply_row(
        &mut self,
        row: &'a AuditLedgerRow,
        entries_by_event: &BTreeMap<[u8; UUID_LEN], Vec<&'a AuditJournalEntry>>,
    ) -> Result<(), AuditorError> {
        let (_, view) =
            decode_payload(&row.payload).map_err(|_| AuditorError::MalformedPayload {
                event_id_hex: hex_lower(&row.event_id),
            })?;
        let ev_entries = entries_by_event
            .get(&row.event_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        match view.event_type {
            EVENT_TYPE_SALE | EVENT_TYPE_SALE_REVERSAL => Ok(()),
            EVENT_TYPE_CATALOG_ITEM_UPSERT => {
                self.apply_catalog_fields_dispatch(row, ev_entries, true)
            }
            EVENT_TYPE_CATALOG_PRICE_UPDATE => {
                self.apply_catalog_fields_dispatch(row, ev_entries, false)
            }
            EVENT_TYPE_QUICK_SKU_CREATE => self.apply_quick_sku_create(row, ev_entries),
            _ => match row.reversal_of {
                None => {
                    if !ev_entries.is_empty() {
                        self.active_journals
                            .insert(row.event_id, ev_entries.to_vec());
                    }
                    Ok(())
                }
                Some(parent_id) => {
                    if self.active_journals.remove(&parent_id).is_none() {
                        return Err(AuditorError::EpochCheckpointViolation {
                            detail: format!(
                                "reversal non-POS {} merujuk induk tidak aktif {}",
                                hex_lower(&row.event_id),
                                hex_lower(&parent_id)
                            ),
                        });
                    }
                    self.reversed_journals.insert(parent_id);
                    self.reversal_journals
                        .insert(row.event_id, ev_entries.to_vec());
                    Ok(())
                }
            },
        }
    }

    fn apply_catalog_fields_dispatch(
        &mut self,
        row: &'a AuditLedgerRow,
        event_entries: &[&'a AuditJournalEntry],
        is_upsert: bool,
    ) -> Result<(), AuditorError> {
        self.apply_catalog_patch(row, event_entries, is_upsert)
    }

    fn apply_quick_sku_create(
        &mut self,
        row: &'a AuditLedgerRow,
        event_entries: &[&'a AuditJournalEntry],
    ) -> Result<(), AuditorError> {
        if row.reversal_of.is_some() || !event_entries.is_empty() {
            return Err(AuditorError::EpochCheckpointViolation {
                detail: format!(
                    "quick_sku_create {} tidak boleh membawa reversal_of atau entri jurnal",
                    hex_lower(&row.event_id)
                ),
            });
        }
        let p = parse_quick_sku_create_payload(&row.payload).map_err(|_| {
            AuditorError::MalformedPayload {
                event_id_hex: hex_lower(&row.event_id),
            }
        })?;
        if self.catalog.contains_key(&p.item_id) {
            return Ok(());
        }
        let ev_id = EventId::from_bytes(row.event_id);
        self.insert_quick_sku_v2_rows(
            row.occurred_at_us,
            ev_id,
            p.item_id,
            p.sku.as_str(),
            p.item_name.as_str(),
            p.selling_price_minor,
        )
    }

    fn insert_quick_sku_v2_rows(
        &mut self,
        occurred_at_us: i64,
        ev_id: EventId,
        item_id: ItemId,
        sku: &str,
        item_name: &str,
        selling_price_minor: i64,
    ) -> Result<(), AuditorError> {
        let mut cat = V2CatalogRow {
            is_active: true,
            ..V2CatalogRow::default()
        };
        apply_v2_catalog_fields(
            &mut cat,
            occurred_at_us,
            ev_id,
            Some(sku),
            Some(item_name),
            Some(selling_price_minor),
            Some(true),
        );
        self.catalog.insert(item_id, cat);
        let mut crow = V2CostRow::default();
        apply_v2_cost_fields(
            &mut crow,
            occurred_at_us,
            ev_id,
            None,
            Some(selling_price_minor),
            None,
        )?;
        self.costs.insert(item_id, crow);
        Ok(())
    }
}

fn validate_v2_cost_margins(cost_entries: &[EpochCheckpointCostEntry]) -> Result<(), AuditorError> {
    for c in cost_entries {
        if c.cost_hlc_us < 0 || c.price_hlc_us < 0 || c.payout_hlc_us < 0 || c.payout_minor < 0 {
            return Err(AuditorError::EpochCheckpointViolation {
                detail: "koordinat HLC atau payout biaya V2 negatif".to_owned(),
            });
        }
        let expected_margin = match (c.selling_price_minor, c.cost_price_minor) {
            (Some(sp), Some(cp)) => Some(compute_margin_minor(sp, cp).map_err(|_| {
                AuditorError::EpochCheckpointViolation {
                    detail: "selisih margin V2 tidak valid".to_owned(),
                }
            })?),
            _ => None,
        };
        if c.margin_minor != expected_margin {
            return Err(AuditorError::EpochCheckpointViolation {
                detail: "margin_minor checkpoint V2 tidak konsisten dengan harga jual dan pokok"
                    .to_owned(),
            });
        }
    }
    Ok(())
}

fn verify_v2_catalog_matches_replay(
    cp: &AuditEpochCheckpointV2,
    expected: &BTreeMap<ItemId, V2CatalogRow>,
) -> Result<(), AuditorError> {
    let mut actual: BTreeMap<ItemId, V2CatalogRow> = BTreeMap::new();
    for c in &cp.catalog_entries {
        let row = V2CatalogRow {
            sku: c.sku.clone(),
            sku_wm: LwwWatermark {
                hlc_us: c.sku_hlc_us,
                event_id: c.sku_event_id,
            },
            item_name: c.item_name.clone(),
            item_name_wm: LwwWatermark {
                hlc_us: c.item_name_hlc_us,
                event_id: c.item_name_event_id,
            },
            selling_price_minor: c.selling_price_minor,
            price_wm: LwwWatermark {
                hlc_us: c.price_hlc_us,
                event_id: c.price_event_id,
            },
            is_active: c.is_active,
            is_active_wm: LwwWatermark {
                hlc_us: c.is_active_hlc_us,
                event_id: c.is_active_event_id,
            },
        };
        if actual.insert(c.item_id, row).is_some() {
            return Err(AuditorError::EpochCheckpointViolation {
                detail: "duplikasi item_id katalog pada checkpoint V2".to_owned(),
            });
        }
    }
    if expected != &actual {
        return Err(AuditorError::EpochCheckpointViolation {
            detail: format!(
                "hasil katalog V2 epoch {} tidak cocok dengan replay ledger prefix",
                cp.epoch_seq
            ),
        });
    }
    Ok(())
}

fn verify_v2_cost_matches_replay(
    cp: &AuditEpochCheckpointV2,
    expected: &BTreeMap<ItemId, V2CostRow>,
) -> Result<(), AuditorError> {
    let mut actual: BTreeMap<ItemId, V2CostRow> = BTreeMap::new();
    for c in &cp.cost_entries {
        let row = V2CostRow {
            cost_price_minor: c.cost_price_minor,
            cost_wm: LwwWatermark {
                hlc_us: c.cost_hlc_us,
                event_id: c.cost_event_id,
            },
            selling_price_minor: c.selling_price_minor,
            price_wm: LwwWatermark {
                hlc_us: c.price_hlc_us,
                event_id: c.price_event_id,
            },
            margin_minor: c.margin_minor,
            payout_minor: c.payout_minor,
            payout_wm: LwwWatermark {
                hlc_us: c.payout_hlc_us,
                event_id: c.payout_event_id,
            },
        };
        if actual.insert(c.item_id, row).is_some() {
            return Err(AuditorError::EpochCheckpointViolation {
                detail: "duplikasi item_id biaya pada checkpoint V2".to_owned(),
            });
        }
    }
    if expected != &actual {
        return Err(AuditorError::EpochCheckpointViolation {
            detail: format!(
                "hasil biaya/margin V2 epoch {} tidak cocok dengan replay ledger prefix",
                cp.epoch_seq
            ),
        });
    }
    Ok(())
}

fn normalize_audit_journal_lines(entries: &[&AuditJournalEntry]) -> Vec<(String, String, i64)> {
    let mut norm: Vec<(String, String, i64)> = entries
        .iter()
        .map(|e| (e.account_code.clone(), e.side.clone(), e.amount_minor))
        .collect();
    norm.sort();
    norm
}

fn normalize_checkpoint_journal_lines(
    entries: &[EpochCheckpointJournalRow],
) -> Vec<(String, String, i64)> {
    let mut norm: Vec<(String, String, i64)> = entries
        .iter()
        .map(|e| (e.account_code.clone(), e.direction.clone(), e.amount_minor))
        .collect();
    norm.sort();
    norm
}

fn verify_v2_journals_match_replay(
    cp: &AuditEpochCheckpointV2,
    replay: &V2ReplayState<'_>,
) -> Result<(), AuditorError> {
    let mut actual_active: BTreeMap<[u8; UUID_LEN], Vec<(String, String, i64)>> = BTreeMap::new();
    let mut actual_reversed: BTreeSet<[u8; UUID_LEN]> = BTreeSet::new();
    for j in &cp.journal_events {
        let ev_bytes = *j.event_id.as_bytes();
        if actual_active.contains_key(&ev_bytes) || actual_reversed.contains(&ev_bytes) {
            return Err(AuditorError::EpochCheckpointViolation {
                detail: "duplikasi event_id jurnal pada checkpoint V2".to_owned(),
            });
        }
        match j.state {
            EpochCheckpointSaleState::Reversed => {
                if !j.entries.is_empty() {
                    return Err(AuditorError::EpochCheckpointViolation {
                        detail: "jurnal REVERSED V2 tidak boleh membawa entri".to_owned(),
                    });
                }
                actual_reversed.insert(ev_bytes);
            }
            EpochCheckpointSaleState::Active => {
                actual_active.insert(ev_bytes, normalize_checkpoint_journal_lines(&j.entries));
            }
        }
    }
    let mut expected_active: BTreeMap<[u8; UUID_LEN], Vec<(String, String, i64)>> = BTreeMap::new();
    for (ev_id, rows) in replay
        .active_journals
        .iter()
        .chain(replay.reversal_journals.iter())
    {
        expected_active.insert(*ev_id, normalize_audit_journal_lines(rows));
    }
    if expected_active != actual_active || replay.reversed_journals != actual_reversed {
        return Err(AuditorError::EpochCheckpointViolation {
            detail: format!(
                "set jurnal non-POS V2 epoch {} tidak cocok dengan replay ledger prefix",
                cp.epoch_seq
            ),
        });
    }
    Ok(())
}

fn verify_v2_epoch_checkpoints(
    input: &AuditInput,
    checkpoints_v2: &[AuditEpochCheckpointV2],
    entries_by_event: &BTreeMap<[u8; UUID_LEN], Vec<&AuditJournalEntry>>,
) -> Result<(), AuditorError> {
    let mut v1_by_key: BTreeMap<(&str, u64), &AuditEpochCheckpoint> = BTreeMap::new();
    for cp in &input.epoch_checkpoints {
        if v1_by_key
            .insert((cp.projector_name.as_str(), cp.epoch_seq), cp)
            .is_some()
        {
            return Err(AuditorError::EpochCheckpointViolation {
                detail: "duplikasi header checkpoint V1".to_owned(),
            });
        }
    }
    let mut by_projector: BTreeMap<&str, Vec<&AuditEpochCheckpointV2>> = BTreeMap::new();
    for cp in checkpoints_v2 {
        by_projector
            .entry(cp.projector_name.as_str())
            .or_default()
            .push(cp);
    }
    for (projector_name, mut cps) in by_projector {
        cps.sort_by_key(|c| c.epoch_seq);
        verify_v2_projector_series(input, projector_name, &cps, &v1_by_key, entries_by_event)?;
    }
    Ok(())
}

fn verify_v2_projector_series(
    input: &AuditInput,
    projector_name: &str,
    cps: &[&AuditEpochCheckpointV2],
    v1_by_key: &BTreeMap<(&str, u64), &AuditEpochCheckpoint>,
    entries_by_event: &BTreeMap<[u8; UUID_LEN], Vec<&AuditJournalEntry>>,
) -> Result<(), AuditorError> {
    let mut prev_epoch = 0u64;
    let mut prev_frontier = 0i64;
    let mut prev_seq = 0i64;
    let mut ledger_cursor = 0usize;
    let mut replay = V2ReplayState::default();

    for (idx, cp) in cps.iter().enumerate() {
        let expected_epoch = prev_epoch.saturating_add(1);
        if cp.epoch_seq != expected_epoch {
            return Err(AuditorError::EpochCheckpointViolation {
                detail: format!(
                    "epoch_seq V2 {projector_name} melompat pada {}",
                    cp.epoch_seq
                ),
            });
        }
        if cp.frontier_us < 0 || cp.offline_window_us < 0 || cp.last_server_seq < 0 {
            return Err(AuditorError::EpochCheckpointViolation {
                detail: "koordinat checkpoint V2 bernilai negatif".to_owned(),
            });
        }
        if idx > 0
            && (cp.frontier_us < prev_frontier
                || cp.last_server_seq < prev_seq
                || (cp.frontier_us == prev_frontier && cp.last_server_seq == prev_seq))
        {
            return Err(AuditorError::EpochCheckpointViolation {
                detail: format!("koordinat checkpoint V2 {projector_name} tidak maju monotonik"),
            });
        }
        let cp_v1 = v1_by_key
            .get(&(projector_name, cp.epoch_seq))
            .copied()
            .ok_or_else(|| AuditorError::EpochCheckpointViolation {
                detail: format!(
                    "checkpoint V2 {projector_name} epoch {} tidak memiliki header V1",
                    cp.epoch_seq
                ),
            })?;
        if cp_v1.frontier_us != cp.frontier_us
            || cp_v1.offline_window_us != cp.offline_window_us
            || cp_v1.last_server_seq != cp.last_server_seq
        {
            return Err(AuditorError::EpochCheckpointViolation {
                detail: "koordinat checkpoint V2 tidak cocok dengan header V1".to_owned(),
            });
        }
        validate_v2_cost_margins(&cp.cost_entries)?;
        let seq_u64 = u64::try_from(cp.last_server_seq).map_err(|_| {
            AuditorError::EpochCheckpointViolation {
                detail: "last_server_seq V2 negatif".to_owned(),
            }
        })?;
        let expected_v2 = compute_checkpoint_snapshot_hash_v2(
            &EpochSnapshotHeader {
                tenant_id: &input.tenant_id,
                projector_name: &cp.projector_name,
                epoch_seq: cp.epoch_seq,
                frontier_us: cp.frontier_us,
                offline_window_us: cp.offline_window_us,
                last_server_seq: seq_u64,
            },
            &cp_v1.items,
            &cp_v1.sales,
            &cp.catalog_entries,
            &cp.cost_entries,
            &cp.journal_events,
        )
        .map_err(|_| AuditorError::EpochCheckpointViolation {
            detail: "gagal menyusun hash kanonik checkpoint V2".to_owned(),
        })?;
        if expected_v2.as_bytes() != &cp.snapshot_hash_v2 {
            return Err(AuditorError::EpochCheckpointViolation {
                detail: format!(
                    "snapshot_hash_v2 {projector_name} epoch {} tidak cocok",
                    cp.epoch_seq
                ),
            });
        }
        if projector_name == "pos_m1_catalog" {
            while let Some(row) = input.ledger.get(ledger_cursor) {
                if row.seq > cp.last_server_seq {
                    break;
                }
                replay.apply_row(row, entries_by_event)?;
                ledger_cursor = ledger_cursor.saturating_add(1);
            }
            verify_v2_catalog_matches_replay(cp, &replay.catalog)?;
            verify_v2_cost_matches_replay(cp, &replay.costs)?;
            verify_v2_journals_match_replay(cp, &replay)?;
        }
        prev_epoch = cp.epoch_seq;
        prev_frontier = cp.frontier_us;
        prev_seq = cp.last_server_seq;
    }
    Ok(())
}
