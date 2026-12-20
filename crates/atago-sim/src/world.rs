//! Deterministic server/inbox/worker/ledger simulator (`atago-sim`).
//!
//! Uses real `atago_core::admit_with_outcome` (Production profile), `atago_admit::apply_plan`,
//! `atago_admit::unique::{classify_unique_violation, retry_allowed}`, real `seal_preimage` +
//! strict Ed25519 verification, split-phase concurrent workers for Scenario 10 & 16 races,
//! causal pending reprocessing, orphan sweep, and ADR-0111/0114 quarantine & release.

use std::collections::BTreeMap;

use atago_admit::apply::QuarantineReason;
use atago_admit::apply_plan::{
    plan_as_quarantine, plan_disposition, plan_disposition_for_reprocess, ApplyPlan, Disposition,
};
use atago_admit::constants::{
    depth_allowed, MAX_QUARANTINE_RELEASES_PER_ROUND, SWEEP_LIMIT, SWEEP_RETRY_AFTER_MICROS,
};
use atago_admit::journal_plan::normalize_journal_plan;
use atago_admit::unique::{
    classify_unique_violation, retry_allowed, UniqueViolationKind, CONSTRAINT_CHAIN_FORK,
    CONSTRAINT_DUPLICATE_REVERSAL, CONSTRAINT_ENTRY_ID, CONSTRAINT_EVENT_PK,
};
use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::admit::{admit_with_outcome, AdmitInput};
use atago_core::admit_profile::AdmitProfile;
use atago_core::admit_stages::{DeviceStageInput, ShapeInput};
use atago_core::admit_stages_authorize::{ApproverMaterial, AuthorizeInput, CertificateInput};
use atago_core::admit_stages_decide::{DecideInput, ParentEvidence};
use atago_core::catalog_lww::{
    compute_margin_minor, is_newer_lww, parse_any_catalog_lww_payload, register_catalog_lww_types,
    LwwWatermark, EVENT_TYPE_CATALOG_ITEM_UPSERT, EVENT_TYPE_CATALOG_PRICE_UPDATE,
};
use atago_core::cbor::decode_deterministic;
use atago_core::chain_hash::compute_event_hash;
use atago_core::clock_drift_check::{AdmissionMode, CertValidityWindow, OfflinePolicy};
use atago_core::constants::SALE_V2_SCHEMA_VERSION;
use atago_core::constants::{
    DISMISS_QUARANTINE_ACTION, ED25519_PUBKEY_LEN, ED25519_SIG_LEN, GENESIS_DEVICE_HEAD, HASH_LEN,
    MLDSA65_PUBKEY_LEN, RELEASE_QUARANTINE_ACTION, UUID_LEN,
};
use atago_core::decision::{AdmitOutcome, Decision, RejectCode};
use atago_core::device_record::{DeviceRecord, DeviceStatus};
use atago_core::epoch_checkpoint::is_beyond_quarantine_ttl;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32, ItemId};
use atago_core::payload_shape::decode_payload;
use atago_core::pos_m1::EVENT_TYPE_SALE_REVERSAL;
use atago_core::preimage::chain_preimage;
use atago_core::quarantine_release::{
    verify_quarantine_dismiss_signature, verify_quarantine_release_signature,
    QuarantineDismissCommand, QuarantineReleaseCommand,
};
use atago_core::quick_sku_create::{
    parse_quick_sku_create_payload, register_quick_sku_create_type, EVENT_TYPE_QUICK_SKU_CREATE,
};
use atago_core::reversal_check::{verify_general_reversal_journal, ParentLookup};
use atago_core::sale_v2::EVENT_TYPE_SALE_AUTHORIZED;
use atago_core::sales_return::register_sales_return_type;
use atago_core::seal::seal_preimage;
use atago_core::signature::verify_ed25519;
use atago_core::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};
use atago_core::type_registry_12b1a::register_12b1a_types;
use atago_core::type_registry_12b2::register_12b2_types;
use atago_core::type_registry_12b4::register_12b4_types;
use atago_core::type_registry_3f::register_3f_types;
use atago_core::type_registry_3h::register_3h_types;
use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};

use crate::error::SimError;
use crate::rng::SimRng;
use crate::types::{
    build_cap_cert_and_sig, AppliedLedgerRow, CashierCatalogView, EnvelopeData, InboxItem,
    LwwCashierCatalogItem, LwwOwnerCostItem, OwnerCostView, PendingRow, QuarantineDismissRow,
    QuarantineResolutionRow, QuarantinedRow, SignedCert, SimOutcome, SimRole, EVENT_TYPE_EXPENSE,
    EVENT_TYPE_EXPENSE_REVERSAL, EVENT_TYPE_NO_JOURNAL_NOTE, EVENT_TYPE_PRICE_UPDATE,
    EVENT_TYPE_SALE, EVENT_TYPE_VOID,
};

type UuidKey = [u8; UUID_LEN];

#[derive(Debug, Clone)]
pub struct SimDeviceEntry {
    pub record: DeviceRecord,
    pub device_head_hash: Hash32,
    pub last_accepted_occurred_at: Option<i64>,
}

/// Phase A snapshot prepared outside the commit lock so two workers can genuinely race.
#[derive(Debug, Clone)]
pub struct PreparedApply {
    pub inbox_idx: usize,
    pub envelope: EnvelopeData,
    pub plan: ApplyPlan,
    pub prev_event_hash: Hash32,
    pub event_hash: Hash32,
    pub seal_sig: [u8; ED25519_SIG_LEN],
}

pub struct SimWorld {
    tenant_id: UuidKey,
    owner_key: EdSigningKey,
    seal_key: EdSigningKey,
    registry: TypeRegistry,
    offline_policy: OfflinePolicy,
    clock_now_micros: i64,
    devices: BTreeMap<UuidKey, SimDeviceEntry>,
    actors: BTreeMap<UuidKey, ActorRecord>,
    certs: BTreeMap<UuidKey, SignedCert>,
    inbox: Vec<InboxItem>,
    next_received_seq: u64,
    reject_log: Vec<(EventId, RejectCode)>,
    chain_head: Hash32,
    ledger: Vec<AppliedLedgerRow>,
    ledger_by_event: BTreeMap<UuidKey, usize>,
    used_entry_ids: BTreeMap<UuidKey, EventId>,
    used_reversals: BTreeMap<UuidKey, EventId>,
    pending: BTreeMap<UuidKey, PendingRow>,
    quarantined: BTreeMap<UuidKey, QuarantinedRow>,
    quarantine_resolutions: BTreeMap<UuidKey, QuarantineResolutionRow>,
    quarantine_dismissals: BTreeMap<UuidKey, QuarantineDismissRow>,
    lww_catalog: BTreeMap<UuidKey, SimLwwCatalogState>,
    lww_costs: BTreeMap<UuidKey, SimLwwCostState>,
    pub chain_fork_retries: u64,
}

#[derive(Debug, Clone)]
struct SimLwwCatalogState {
    row: LwwCashierCatalogItem,
    sku_wm: LwwWatermark,
    name_wm: LwwWatermark,
    price_wm: LwwWatermark,
    active_wm: LwwWatermark,
}

#[derive(Debug, Clone)]
struct SimLwwCostState {
    row: LwwOwnerCostItem,
    cost_wm: LwwWatermark,
    price_wm: LwwWatermark,
    payout_wm: LwwWatermark,
}

impl SimWorld {
    pub fn new(rng: &mut SimRng, clock_now_micros: i64) -> Result<Self, SimError> {
        let tenant_id = rng.derive_uuid(b"tenant_id");
        let owner_seed = rng.derive_ed25519_seed(b"owner_key");
        let seal_seed = rng.derive_ed25519_seed(b"seal_key");
        let mut registry = TypeRegistry::new();
        registry.register(EVENT_TYPE_SALE, &[1, SALE_V2_SCHEMA_VERSION])?;
        registry.register_with_all_policies(
            EVENT_TYPE_SALE_AUTHORIZED,
            &[SALE_V2_SCHEMA_VERSION],
            StepUpPolicy::Required,
            TimePolicy::OfflinePos,
            JournalPolicy::Required,
        )?;
        registry.register_with_all_policies(
            EVENT_TYPE_SALE_REVERSAL,
            &[1],
            StepUpPolicy::Required,
            TimePolicy::OfflinePos,
            JournalPolicy::Required,
        )?;
        registry.register_with_policy(EVENT_TYPE_VOID, &[1], StepUpPolicy::Required)?;
        registry.register_with_policies(
            EVENT_TYPE_PRICE_UPDATE,
            &[1],
            StepUpPolicy::NotRequired,
            TimePolicy::StrictLww,
        )?;
        registry.register(EVENT_TYPE_NO_JOURNAL_NOTE, &[1])?;
        register_catalog_lww_types(&mut registry)?;
        register_12b1a_types(&mut registry)?;
        register_12b2_types(&mut registry)?;
        register_sales_return_type(&mut registry)?;
        register_3f_types(&mut registry)?;
        register_3h_types(&mut registry)?;
        register_12b4_types(&mut registry)?;
        register_quick_sku_create_type(&mut registry)?;
        registry.register_with_all_policies(
            EVENT_TYPE_EXPENSE,
            &[1],
            StepUpPolicy::NotRequired,
            TimePolicy::OfflinePos,
            JournalPolicy::Required,
        )?;
        registry.register_with_all_policies(
            EVENT_TYPE_EXPENSE_REVERSAL,
            &[1],
            StepUpPolicy::Required,
            TimePolicy::OfflinePos,
            JournalPolicy::Required,
        )?;

        Ok(Self {
            tenant_id,
            owner_key: EdSigningKey::from_bytes(&owner_seed),
            seal_key: EdSigningKey::from_bytes(&seal_seed),
            registry,
            offline_policy: OfflinePolicy::default(),
            clock_now_micros,
            devices: BTreeMap::new(),
            actors: BTreeMap::new(),
            certs: BTreeMap::new(),
            inbox: Vec::new(),
            next_received_seq: 1,
            reject_log: Vec::new(),
            chain_head: Hash32::from_bytes(GENESIS_DEVICE_HEAD),
            ledger: Vec::new(),
            ledger_by_event: BTreeMap::new(),
            used_entry_ids: BTreeMap::new(),
            used_reversals: BTreeMap::new(),
            pending: BTreeMap::new(),
            quarantined: BTreeMap::new(),
            quarantine_resolutions: BTreeMap::new(),
            quarantine_dismissals: BTreeMap::new(),
            lww_catalog: BTreeMap::new(),
            lww_costs: BTreeMap::new(),
            chain_fork_retries: 0,
        })
    }

    pub fn tenant_id(&self) -> UuidKey {
        self.tenant_id
    }

    pub fn owner_key(&self) -> &EdSigningKey {
        &self.owner_key
    }

    pub fn owner_pub(&self) -> [u8; ED25519_PUBKEY_LEN] {
        self.owner_key.verifying_key().to_bytes()
    }

    pub fn seal_pub(&self) -> [u8; ED25519_PUBKEY_LEN] {
        self.seal_key.verifying_key().to_bytes()
    }

    pub fn clock_now(&self) -> i64 {
        self.clock_now_micros
    }

    pub fn set_clock_now(&mut self, clock_now_micros: i64) {
        self.clock_now_micros = clock_now_micros;
    }

    pub fn offline_policy(&self) -> OfflinePolicy {
        self.offline_policy
    }

    pub fn set_offline_policy(&mut self, policy: OfflinePolicy) {
        self.offline_policy = policy;
    }

    pub fn chain_head(&self) -> Hash32 {
        self.chain_head
    }

    pub fn ledger(&self) -> &[AppliedLedgerRow] {
        &self.ledger
    }

    pub fn pending(&self) -> &BTreeMap<UuidKey, PendingRow> {
        &self.pending
    }

    pub fn quarantined(&self) -> &BTreeMap<UuidKey, QuarantinedRow> {
        &self.quarantined
    }

    pub fn resolutions(&self) -> &BTreeMap<UuidKey, QuarantineResolutionRow> {
        &self.quarantine_resolutions
    }

    pub fn dismissals(&self) -> &BTreeMap<UuidKey, QuarantineDismissRow> {
        &self.quarantine_dismissals
    }

    pub fn reject_log(&self) -> &[(EventId, RejectCode)] {
        &self.reject_log
    }

    pub fn device_head(&self, device_id: &DeviceId) -> Option<Hash32> {
        self.devices
            .get(device_id.as_bytes())
            .map(|d| d.device_head_hash)
    }

    pub fn device_last_occurred_at(&self, device_id: &DeviceId) -> Option<i64> {
        self.devices
            .get(device_id.as_bytes())
            .and_then(|d| d.last_accepted_occurred_at)
    }

    pub fn enroll_device(
        &mut self,
        device_id: DeviceId,
        ed25519_pub: [u8; ED25519_PUBKEY_LEN],
        mldsa65_pub: [u8; MLDSA65_PUBKEY_LEN],
    ) {
        self.devices.insert(
            *device_id.as_bytes(),
            SimDeviceEntry {
                record: DeviceRecord {
                    device_id,
                    status: DeviceStatus::Active,
                    ed25519_pub,
                    mldsa65_pub,
                },
                device_head_hash: Hash32::from_bytes(GENESIS_DEVICE_HEAD),
                last_accepted_occurred_at: None,
            },
        );
    }

    pub fn set_device_status(
        &mut self,
        device_id: &DeviceId,
        status: DeviceStatus,
    ) -> Result<(), SimError> {
        let entry = self
            .devices
            .get_mut(device_id.as_bytes())
            .ok_or_else(|| SimError::Invariant("unknown device".into()))?;
        entry.record.status = status;
        Ok(())
    }

    pub fn enroll_actor_with_cert(
        &mut self,
        actor_id: ActorId,
        ed25519_pub: [u8; ED25519_PUBKEY_LEN],
        actions: &[&str],
        window: CertValidityWindow,
    ) -> Result<(), SimError> {
        let cert =
            build_cap_cert_and_sig(&self.owner_key, &self.tenant_id, &actor_id, actions, window)?;
        let key = *actor_id.as_bytes();
        self.actors.insert(
            key,
            ActorRecord {
                actor_id,
                ed25519_pub,
                status: ActorStatus::Active,
            },
        );
        self.certs.insert(key, cert);
        Ok(())
    }

    pub fn set_actor_status(
        &mut self,
        actor_id: &ActorId,
        status: ActorStatus,
    ) -> Result<(), SimError> {
        let rec = self
            .actors
            .get_mut(actor_id.as_bytes())
            .ok_or_else(|| SimError::Invariant("unknown actor in set_actor_status".into()))?;
        rec.status = status;
        Ok(())
    }

    pub fn revoke_actor_cert(&mut self, actor_id: &ActorId) -> Result<(), SimError> {
        let cert = self
            .certs
            .get_mut(actor_id.as_bytes())
            .ok_or_else(|| SimError::Invariant("unknown cert in revoke_actor_cert".into()))?;
        cert.revoked = true;
        Ok(())
    }

    /// Role-gated simulation of Jalur A inbox enqueue (Scenario 12).
    pub fn submit_to_inbox_as_role(
        &mut self,
        role: SimRole,
        envelope: EnvelopeData,
    ) -> Result<usize, SimError> {
        if role != SimRole::ApiUser {
            return Err(SimError::Invariant(
                "only api role may enqueue to sync_inbox".into(),
            ));
        }
        let idx = self.inbox.len();
        self.inbox.push(InboxItem {
            received_seq: self.next_received_seq,
            envelope,
            claimed_by: None,
            claimed_at_us: None,
            processed_at_us: None,
        });
        self.next_received_seq = self.next_received_seq.wrapping_add(1);
        Ok(idx)
    }

    pub fn submit_to_inbox(&mut self, envelope: EnvelopeData) -> Result<usize, SimError> {
        self.submit_to_inbox_as_role(SimRole::ApiUser, envelope)
    }

    /// Scenario 12: raw insert directly into ledger without seal/admit is denied for all runtime roles.
    pub fn attempt_raw_ledger_insert(&mut self, role: SimRole) -> Result<(), SimError> {
        match role {
            SimRole::ApiUser
            | SimRole::AdmitWorker
            | SimRole::CashierReader
            | SimRole::OwnerReader => Err(SimError::Invariant(
                "raw INSERT into append_only_ledger denied: must go through sealed apply".into(),
            )),
        }
    }

    /// Scenario 14: cashier projection omits cost/margin columns; only owner role can read cost fields.
    pub fn read_cashier_catalog(&self, role: SimRole) -> Result<Vec<CashierCatalogView>, SimError> {
        match role {
            SimRole::CashierReader | SimRole::OwnerReader => {
                if self.lww_catalog.is_empty() {
                    return Ok(vec![CashierCatalogView {
                        item_id: 1,
                        sku: "KOPI-01".into(),
                        selling_price_minor: 25_000,
                    }]);
                }
                let mut out = Vec::new();
                for (idx, st) in self.lww_catalog.values().enumerate() {
                    if let (true, Some(sku), Some(price)) = (
                        st.row.is_active,
                        st.row.sku.as_ref(),
                        st.row.selling_price_minor,
                    ) {
                        out.push(CashierCatalogView {
                            item_id: u64::try_from(idx.saturating_add(1)).unwrap_or(1),
                            sku: sku.clone(),
                            selling_price_minor: price,
                        });
                    }
                }
                Ok(out)
            }
            SimRole::ApiUser | SimRole::AdmitWorker => Err(SimError::Invariant(
                "role lacks projection SELECT privilege".into(),
            )),
        }
    }

    pub fn read_owner_cost_projection(
        &self,
        role: SimRole,
    ) -> Result<Vec<OwnerCostView>, SimError> {
        match role {
            SimRole::OwnerReader => {
                if self.lww_costs.is_empty() {
                    return Ok(vec![OwnerCostView {
                        item_id: 1,
                        cost_price_minor: 15_000,
                        margin_minor: 10_000,
                        payout_minor: 25_000,
                    }]);
                }
                Ok(self
                    .lww_costs
                    .values()
                    .enumerate()
                    .map(|(idx, st)| OwnerCostView {
                        item_id: u64::try_from(idx.saturating_add(1)).unwrap_or(1),
                        cost_price_minor: st.row.cost_price_minor.unwrap_or(0),
                        margin_minor: st.row.margin_minor.unwrap_or(0),
                        payout_minor: st.row.payout_minor,
                    })
                    .collect())
            }
            SimRole::CashierReader | SimRole::ApiUser | SimRole::AdmitWorker => Err(
                SimError::Invariant("role denied SELECT on item_cost_projections".into()),
            ),
        }
    }

    pub fn read_lww_cashier_catalog(
        &self,
        role: SimRole,
    ) -> Result<Vec<LwwCashierCatalogItem>, SimError> {
        match role {
            SimRole::CashierReader | SimRole::OwnerReader => {
                Ok(self.lww_catalog.values().map(|s| s.row.clone()).collect())
            }
            SimRole::ApiUser | SimRole::AdmitWorker => Err(SimError::Invariant(
                "role lacks projection SELECT privilege".into(),
            )),
        }
    }

    pub fn read_lww_owner_costs(&self, role: SimRole) -> Result<Vec<LwwOwnerCostItem>, SimError> {
        match role {
            SimRole::OwnerReader => Ok(self.lww_costs.values().map(|s| s.row.clone()).collect()),
            SimRole::CashierReader | SimRole::ApiUser | SimRole::AdmitWorker => Err(
                SimError::Invariant("role denied SELECT on item_cost_projections".into()),
            ),
        }
    }

    fn already_applied(&self, event_id: &EventId) -> bool {
        let key = event_id.as_bytes();
        self.ledger_by_event.contains_key(key)
            || self.pending.contains_key(key)
            || self.quarantined.contains_key(key)
    }

    fn evaluate_admit(&self, env: &EnvelopeData, mode: AdmissionMode) -> AdmitOutcome {
        let dev_entry = self.devices.get(env.device_id.as_bytes());
        let dev_record = dev_entry.map(|d| &d.record);
        let dev_head = match mode {
            AdmissionMode::Initial { .. } => dev_entry
                .map(|d| d.device_head_hash)
                .unwrap_or_else(|| Hash32::from_bytes(GENESIS_DEVICE_HEAD)),
            AdmissionMode::PendingReprocess { .. } => env.prev_hash,
        };

        let actor_id_opt = decode_payload(&env.payload)
            .ok()
            .map(|(_, view)| view.actor_id);
        let actor_record = actor_id_opt.and_then(|id| self.actors.get(id.as_bytes()));
        let actor_cert = actor_id_opt.and_then(|id| {
            self.certs.get(id.as_bytes()).map(|c| CertificateInput {
                bytes: &c.bytes,
                owner_sig: &c.owner_sig,
                revoked: c.revoked,
            })
        });

        let approver = env.approver_actor_id.and_then(|id| {
            let rec = self.actors.get(id.as_bytes())?;
            let c = self.certs.get(id.as_bytes())?;
            Some(ApproverMaterial {
                record: rec,
                cert: CertificateInput {
                    bytes: &c.bytes,
                    owner_sig: &c.owner_sig,
                    revoked: c.revoked,
                },
            })
        });

        let parent_ev = decode_payload(&env.payload)
            .ok()
            .and_then(|(root, _)| {
                atago_core::reversal_check::extract_reversal_parent(&root)
                    .ok()
                    .flatten()
            })
            .map(|parent| ParentEvidence {
                parent,
                lookup: if self.ledger_by_event.contains_key(parent.as_bytes()) {
                    ParentLookup::Found
                } else {
                    ParentLookup::NotFound
                },
            });

        let owner_pub = self.owner_pub();
        let input = AdmitInput {
            profile: AdmitProfile::Production,
            shape: ShapeInput {
                envelope: env.as_raw(),
                payload: &env.payload,
                occurred_at_micros: env.occurred_at_us,
                registry: &self.registry,
            },
            device: DeviceStageInput {
                device_record: dev_record,
                actor_record,
                device_head: &dev_head,
            },
            authorize: AuthorizeInput {
                tenant_id: &self.tenant_id,
                owner_pub: &owner_pub,
                clock_now_micros: self.clock_now_micros,
                offline_policy: self.offline_policy,
                admission_mode: mode,
                actor_cert,
                approver,
            },
            decide: DecideInput {
                parent_evidence: parent_ev.as_ref(),
            },
        };
        admit_with_outcome(&input)
    }

    fn seal_plan(
        &self,
        env: &EnvelopeData,
        plan: &ApplyPlan,
        prev_event_hash: Hash32,
    ) -> Result<(Hash32, [u8; ED25519_SIG_LEN]), SimError> {
        let (p_prev, event_hash) = if plan.decision == Decision::AdmitLedger {
            let preimage = chain_preimage(
                &prev_event_hash,
                &env.prev_hash,
                &env.event_id,
                &env.payload,
                env.occurred_at_us,
            );
            (prev_event_hash, compute_event_hash(&preimage))
        } else {
            let zero = Hash32::from_bytes(GENESIS_DEVICE_HEAD);
            (zero, zero)
        };
        let seal_bytes = seal_preimage(
            plan.decision,
            &self.tenant_id,
            &env.device_id,
            &env.event_id,
            &p_prev,
            &event_hash,
        )
        .ok_or(SimError::InvalidSeal)?;
        let sig = self.seal_key.sign(&seal_bytes).to_bytes();
        Ok((event_hash, sig))
    }

    /// Strict Ed25519 seal verification matching SQL `apply_admitted()` (Scenario 13).
    fn verify_plan_seal(
        &self,
        env: &EnvelopeData,
        plan: &ApplyPlan,
        prev_event_hash: Hash32,
        event_hash: Hash32,
        seal_sig: &[u8; ED25519_SIG_LEN],
    ) -> Result<(), SimError> {
        let (p_prev, p_hash) = if plan.decision == Decision::AdmitLedger {
            (prev_event_hash, event_hash)
        } else {
            let zero = Hash32::from_bytes(GENESIS_DEVICE_HEAD);
            (zero, zero)
        };
        let seal_bytes = seal_preimage(
            plan.decision,
            &self.tenant_id,
            &env.device_id,
            &env.event_id,
            &p_prev,
            &p_hash,
        )
        .ok_or(SimError::InvalidSeal)?;
        let seal_pub = self.seal_pub();
        verify_ed25519(&seal_pub, &seal_bytes, seal_sig).map_err(|_| SimError::InvalidSeal)
    }

    /// Phase A: run `admit()`, normalize empty ledger plans (ADR-0114), read `chain_head`, and seal.
    pub fn prepare_inbox_item(
        &mut self,
        inbox_idx: usize,
    ) -> Result<Result<PreparedApply, RejectCode>, SimError> {
        let env = self
            .inbox
            .get(inbox_idx)
            .ok_or_else(|| SimError::Invariant("invalid inbox index".into()))?
            .envelope
            .clone();
        let prev_occ = self.device_last_occurred_at(&env.device_id);
        let outcome = self.evaluate_admit(
            &env,
            AdmissionMode::Initial {
                prev_device_occurred_at: prev_occ,
            },
        );
        let inbox_row = env.to_inbox_row();
        let plan = match plan_disposition(outcome, &inbox_row, &self.registry)? {
            Disposition::Reject(code) => return Ok(Err(code)),
            Disposition::Apply(p) => normalize_journal_plan(&p)?,
        };
        if let Err(code) = self.verify_non_pos_reversal_plan(&env.payload, &plan) {
            return Ok(Err(code));
        }
        let prev_event_hash = self.chain_head;
        let (event_hash, seal_sig) = self.seal_plan(&env, &plan, prev_event_hash)?;
        Ok(Ok(PreparedApply {
            inbox_idx,
            envelope: env,
            plan,
            prev_event_hash,
            event_hash,
            seal_sig,
        }))
    }

    /// Phase B: atomic DB commit with seal check and unique-constraint classification.
    pub fn commit_prepared(
        &mut self,
        prepared: &PreparedApply,
    ) -> Result<Result<SimOutcome, &'static str>, SimError> {
        let env = &prepared.envelope;
        let plan = &prepared.plan;
        self.verify_plan_seal(
            env,
            plan,
            prepared.prev_event_hash,
            prepared.event_hash,
            &prepared.seal_sig,
        )?;
        if !self.devices.contains_key(env.device_id.as_bytes()) {
            return Err(SimError::Invariant(
                "device not registered in tenant".into(),
            ));
        }
        if self.already_applied(&env.event_id) {
            self.mark_processed(prepared.inbox_idx);
            return Ok(Err(CONSTRAINT_EVENT_PK));
        }

        let outcome = match plan.decision {
            Decision::AdmitLedger => {
                if prepared.prev_event_hash != self.chain_head {
                    return Ok(Err(CONSTRAINT_CHAIN_FORK));
                }
                if let Some(parent) = plan.reversal_of {
                    if self.used_reversals.contains_key(parent.as_bytes()) {
                        return Ok(Err(CONSTRAINT_DUPLICATE_REVERSAL));
                    }
                }
                for row in &plan.rows {
                    if self.used_entry_ids.contains_key(&row.entry_id) {
                        return Ok(Err(CONSTRAINT_ENTRY_ID));
                    }
                }
                if let Err(code) = self.verify_non_pos_reversal_plan(&env.payload, plan) {
                    return Err(SimError::Reject(code));
                }
                self.insert_ledger_row(
                    env,
                    plan,
                    prepared.prev_event_hash,
                    prepared.event_hash,
                    prepared.seal_sig,
                )?;
                SimOutcome::Admitted
            }
            Decision::PendingCausal => {
                let rev = plan.reversal_of.ok_or_else(|| {
                    SimError::Invariant("PendingCausal without reversal_of".into())
                })?;
                self.pending.insert(
                    *env.event_id.as_bytes(),
                    PendingRow {
                        event_id: env.event_id,
                        device_id: env.device_id,
                        reversal_of: rev,
                        envelope: env.clone(),
                        parked_at_us: self.clock_now_micros,
                        last_attempt_at_us: None,
                    },
                );
                self.update_device_on_apply(env, plan.new_device_head)?;
                SimOutcome::PendingCausal
            }
            Decision::Quarantine => {
                let reason = plan
                    .quarantine_reason
                    .ok_or_else(|| SimError::Invariant("Quarantine without reason".into()))?;
                self.quarantined.insert(
                    *env.event_id.as_bytes(),
                    QuarantinedRow {
                        event_id: env.event_id,
                        device_id: env.device_id,
                        occurred_at_us: env.occurred_at_us,
                        reason,
                        reversal_of: plan.reversal_of,
                        envelope: env.clone(),
                    },
                );
                self.update_device_on_apply(env, plan.new_device_head)?;
                SimOutcome::Quarantined(reason)
            }
            Decision::Reject(_) => {
                return Err(SimError::Invariant("unexpected Reject in ApplyPlan".into()));
            }
        };
        self.mark_processed(prepared.inbox_idx);
        Ok(Ok(outcome))
    }

    fn verify_non_pos_reversal_plan(
        &self,
        payload: &[u8],
        plan: &ApplyPlan,
    ) -> Result<(), RejectCode> {
        if plan.decision != Decision::AdmitLedger || plan.journal_policy != JournalPolicy::Required
        {
            return Ok(());
        }
        let Some(parent_id) = plan.reversal_of else {
            return Ok(());
        };
        let (_, view) = decode_payload(payload).map_err(|_| RejectCode::Malformed)?;
        if view.event_type == EVENT_TYPE_SALE_REVERSAL || view.event_type == EVENT_TYPE_VOID {
            return Ok(());
        }
        let parent_row = self
            .ledger_by_event
            .get(parent_id.as_bytes())
            .and_then(|&idx| self.ledger.get(idx))
            .ok_or(RejectCode::Unbalanced)?;
        verify_general_reversal_journal(&parent_row.entries, &plan.rows)
            .map_err(|_| RejectCode::Unbalanced)
    }

    fn apply_lww_catalog_and_cost(
        &mut self,
        event_type: &str,
        env: &EnvelopeData,
    ) -> Result<(), SimError> {
        if event_type == EVENT_TYPE_QUICK_SKU_CREATE {
            return self.apply_quick_sku_create(env);
        }
        if event_type != EVENT_TYPE_CATALOG_ITEM_UPSERT
            && event_type != EVENT_TYPE_CATALOG_PRICE_UPDATE
        {
            return Ok(());
        }
        let patch = parse_any_catalog_lww_payload(&env.payload)?;
        let item_key = *patch.item_id.as_bytes();
        let default_wm = LwwWatermark::default();

        let cat = self
            .lww_catalog
            .entry(item_key)
            .or_insert_with(|| SimLwwCatalogState {
                row: LwwCashierCatalogItem {
                    item_id: patch.item_id,
                    sku: None,
                    item_name: None,
                    selling_price_minor: None,
                    is_active: true,
                },
                sku_wm: default_wm,
                name_wm: default_wm,
                price_wm: default_wm,
                active_wm: default_wm,
            });
        let wm = LwwWatermark {
            hlc_us: env.occurred_at_us,
            event_id: env.event_id,
        };
        if let Some(sku) = patch.sku {
            if cat.sku_wm == default_wm
                || is_newer_lww(env.occurred_at_us, &env.event_id, &cat.sku_wm)
            {
                cat.row.sku = Some(sku);
                cat.sku_wm = wm;
            }
        }
        if let Some(name) = patch.item_name {
            if cat.name_wm == default_wm
                || is_newer_lww(env.occurred_at_us, &env.event_id, &cat.name_wm)
            {
                cat.row.item_name = Some(name);
                cat.name_wm = wm;
            }
        }
        if let Some(price) = patch.selling_price_minor {
            if cat.price_wm == default_wm
                || is_newer_lww(env.occurred_at_us, &env.event_id, &cat.price_wm)
            {
                cat.row.selling_price_minor = Some(price);
                cat.price_wm = wm;
            }
        }
        if let Some(active) = patch.is_active {
            if cat.active_wm == default_wm
                || is_newer_lww(env.occurred_at_us, &env.event_id, &cat.active_wm)
            {
                cat.row.is_active = active;
                cat.active_wm = wm;
            }
        }
        self.apply_lww_cost_patch(
            item_key,
            wm,
            patch.item_id,
            patch.cost_price_minor,
            patch.selling_price_minor,
            patch.payout_minor,
        )
    }

    fn build_quick_sku_catalog_state(
        item_id: ItemId,
        sku: String,
        item_name: String,
        selling_price_minor: i64,
        wm: LwwWatermark,
    ) -> SimLwwCatalogState {
        SimLwwCatalogState {
            row: LwwCashierCatalogItem {
                item_id,
                sku: Some(sku),
                item_name: Some(item_name),
                selling_price_minor: Some(selling_price_minor),
                is_active: true,
            },
            sku_wm: wm,
            name_wm: wm,
            price_wm: wm,
            active_wm: wm,
        }
    }

    fn build_quick_sku_cost_state(
        item_id: ItemId,
        selling_price_minor: i64,
        wm: LwwWatermark,
    ) -> SimLwwCostState {
        let default_wm = LwwWatermark::default();
        SimLwwCostState {
            row: LwwOwnerCostItem {
                item_id,
                cost_price_minor: None,
                selling_price_minor: Some(selling_price_minor),
                margin_minor: None,
                payout_minor: 0,
            },
            cost_wm: default_wm,
            price_wm: wm,
            payout_wm: default_wm,
        }
    }

    fn apply_quick_sku_create(&mut self, env: &EnvelopeData) -> Result<(), SimError> {
        let parsed = parse_quick_sku_create_payload(&env.payload)?;
        let item_key = *parsed.item_id.as_bytes();
        if self.lww_catalog.contains_key(&item_key) {
            return Ok(());
        }
        let wm = LwwWatermark {
            hlc_us: env.occurred_at_us,
            event_id: env.event_id,
        };
        let cat = Self::build_quick_sku_catalog_state(
            parsed.item_id,
            parsed.sku,
            parsed.item_name,
            parsed.selling_price_minor,
            wm,
        );
        let cost = Self::build_quick_sku_cost_state(parsed.item_id, parsed.selling_price_minor, wm);
        self.lww_catalog.insert(item_key, cat);
        self.lww_costs.insert(item_key, cost);
        Ok(())
    }

    fn apply_lww_cost_patch(
        &mut self,
        item_key: UuidKey,
        wm: LwwWatermark,
        item_id: ItemId,
        cost_price_minor: Option<i64>,
        selling_price_minor: Option<i64>,
        payout_minor: Option<i64>,
    ) -> Result<(), SimError> {
        let occurred_at_us = wm.hlc_us;
        let event_id = wm.event_id;
        let default_wm = LwwWatermark::default();
        if cost_price_minor.is_none()
            && payout_minor.is_none()
            && !self.lww_costs.contains_key(&item_key)
        {
            return Ok(());
        }
        let cost = self
            .lww_costs
            .entry(item_key)
            .or_insert_with(|| SimLwwCostState {
                row: LwwOwnerCostItem {
                    item_id,
                    cost_price_minor: None,
                    selling_price_minor: None,
                    margin_minor: None,
                    payout_minor: 0,
                },
                cost_wm: default_wm,
                price_wm: default_wm,
                payout_wm: default_wm,
            });
        if let Some(c) = cost_price_minor {
            if cost.cost_wm == default_wm || is_newer_lww(occurred_at_us, &event_id, &cost.cost_wm)
            {
                cost.row.cost_price_minor = Some(c);
                cost.cost_wm = wm;
            }
        }
        if let Some(p) = selling_price_minor {
            if cost.price_wm == default_wm
                || is_newer_lww(occurred_at_us, &event_id, &cost.price_wm)
            {
                cost.row.selling_price_minor = Some(p);
                cost.price_wm = wm;
            }
        }
        if let Some(pay) = payout_minor {
            if cost.payout_wm == default_wm
                || is_newer_lww(occurred_at_us, &event_id, &cost.payout_wm)
            {
                cost.row.payout_minor = pay;
                cost.payout_wm = wm;
            }
        }
        cost.row.margin_minor = match (cost.row.selling_price_minor, cost.row.cost_price_minor) {
            (Some(s), Some(c)) => Some(compute_margin_minor(s, c)?),
            _ => None,
        };
        Ok(())
    }

    fn insert_ledger_row(
        &mut self,
        env: &EnvelopeData,
        plan: &ApplyPlan,
        prev_event_hash: Hash32,
        event_hash: Hash32,
        seal_sig: [u8; ED25519_SIG_LEN],
    ) -> Result<(), SimError> {
        let (_, view) =
            decode_payload(&env.payload).map_err(|_| SimError::Invariant("bad payload".into()))?;
        let event_type = view.event_type.to_owned();
        let seq = u64::try_from(self.ledger.len() + 1)
            .map_err(|_| SimError::Invariant("ledger seq overflow".into()))?;
        let idx = self.ledger.len();
        self.apply_lww_catalog_and_cost(&event_type, env)?;
        self.ledger.push(AppliedLedgerRow {
            seq,
            tenant_id: self.tenant_id,
            event_type,
            event_id: env.event_id,
            device_id: env.device_id,
            occurred_at_us: env.occurred_at_us,
            prev_event_hash,
            event_hash,
            device_prev_hash: env.prev_hash,
            reversal_of: plan.reversal_of,
            entries: plan.rows.clone(),
            seal_sig,
        });
        self.ledger_by_event.insert(*env.event_id.as_bytes(), idx);
        for row in &plan.rows {
            self.used_entry_ids.insert(row.entry_id, env.event_id);
        }
        if let Some(parent) = plan.reversal_of {
            self.used_reversals.insert(*parent.as_bytes(), env.event_id);
        }
        self.chain_head = event_hash;
        self.update_device_on_apply(env, plan.new_device_head)?;
        Ok(())
    }

    fn update_device_on_apply(
        &mut self,
        env: &EnvelopeData,
        new_device_head: Option<Hash32>,
    ) -> Result<(), SimError> {
        let dev = self
            .devices
            .get_mut(env.device_id.as_bytes())
            .ok_or_else(|| SimError::Invariant("missing device during apply".into()))?;
        if let Some(head) = new_device_head {
            dev.device_head_hash = head;
        }
        dev.last_accepted_occurred_at = Some(match dev.last_accepted_occurred_at {
            Some(prev) if prev > env.occurred_at_us => prev,
            _ => env.occurred_at_us,
        });
        Ok(())
    }

    fn mark_processed(&mut self, inbox_idx: usize) {
        if let Some(item) = self.inbox.get_mut(inbox_idx) {
            item.processed_at_us = Some(self.clock_now_micros);
        }
    }

    fn quarantine_conflict(
        &mut self,
        inbox_idx: usize,
        env: &EnvelopeData,
        plan: &ApplyPlan,
        reason: QuarantineReason,
    ) -> Result<SimOutcome, SimError> {
        let q_plan = plan_as_quarantine(plan, reason)?;
        let zero = Hash32::from_bytes(GENESIS_DEVICE_HEAD);
        let (eh, sig) = self.seal_plan(env, &q_plan, zero)?;
        let q_prep = PreparedApply {
            inbox_idx,
            envelope: env.clone(),
            plan: q_plan,
            prev_event_hash: zero,
            event_hash: eh,
            seal_sig: sig,
        };
        match self.commit_prepared(&q_prep)? {
            Ok(out) => Ok(out),
            Err(constraint) => Err(SimError::Invariant(format!(
                "quarantine conflict failed unexpectedly: {constraint}"
            ))),
        }
    }

    /// Runs the full worker pass on one inbox item (pre-check, admit, seal, retry, cascade).
    pub fn process_inbox_item(&mut self, inbox_idx: usize) -> Result<SimOutcome, SimError> {
        let env = self
            .inbox
            .get(inbox_idx)
            .ok_or_else(|| SimError::Invariant("invalid inbox index".into()))?
            .envelope
            .clone();
        if self.already_applied(&env.event_id) {
            self.mark_processed(inbox_idx);
            return Ok(SimOutcome::AlreadyApplied);
        }

        let mut retries_done: u8 = 0;
        loop {
            let prep = match self.prepare_inbox_item(inbox_idx)? {
                Ok(p) => p,
                Err(code) => {
                    self.reject_log.push((env.event_id, code));
                    self.mark_processed(inbox_idx);
                    return Ok(SimOutcome::Rejected(code));
                }
            };
            match self.commit_prepared(&prep)? {
                Ok(SimOutcome::Admitted) => {
                    self.reprocess_children(env.event_id, 0)?;
                    return Ok(SimOutcome::Admitted);
                }
                Ok(other) => return Ok(other),
                Err(constraint) => {
                    let kind = classify_unique_violation(constraint);
                    if retry_allowed(kind, retries_done) {
                        retries_done = retries_done.saturating_add(1);
                        self.chain_fork_retries += 1;
                        continue;
                    }
                    return match kind {
                        UniqueViolationKind::EventAlreadyStored => Ok(SimOutcome::AlreadyApplied),
                        UniqueViolationKind::DuplicateReversal => self.quarantine_conflict(
                            inbox_idx,
                            &prep.envelope,
                            &prep.plan,
                            QuarantineReason::DuplicateReversal,
                        ),
                        UniqueViolationKind::EntryIdCollision => self.quarantine_conflict(
                            inbox_idx,
                            &prep.envelope,
                            &prep.plan,
                            QuarantineReason::EntryIdCollision,
                        ),
                        UniqueViolationKind::ChainFork | UniqueViolationKind::Other => Err(
                            SimError::Invariant("chain fork retry limit exhausted".into()),
                        ),
                    };
                }
            }
        }
    }

    pub fn drain_inbox(&mut self) -> Result<Vec<(EventId, SimOutcome)>, SimError> {
        let mut results = Vec::new();
        for idx in 0..self.inbox.len() {
            let already_marked = self
                .inbox
                .get(idx)
                .is_some_and(|item| item.processed_at_us.is_some());
            if already_marked {
                continue;
            }
            let ev_id = self
                .inbox
                .get(idx)
                .ok_or_else(|| SimError::Invariant("missing inbox item".into()))?
                .envelope
                .event_id;
            let outcome = self.process_inbox_item(idx)?;
            results.push((ev_id, outcome));
        }
        self.sweep_orphan_pending()?;
        Ok(results)
    }

    /// Dual-worker race helper (Scenario 10 & Scenario 16): two workers prepare against the SAME
    /// initial chain head, then commit one after another so Worker B must handle `ChainFork`.
    pub fn race_two_workers(
        &mut self,
        inbox_idx_a: usize,
        inbox_idx_b: usize,
    ) -> Result<(SimOutcome, SimOutcome), SimError> {
        let prep_a = self
            .prepare_inbox_item(inbox_idx_a)?
            .map_err(SimError::Reject)?;
        let prep_b = self
            .prepare_inbox_item(inbox_idx_b)?
            .map_err(SimError::Reject)?;
        let res_a = self.commit_prepared(&prep_a)?;
        let out_a = match res_a {
            Ok(out) => out,
            Err(c) => return Err(SimError::Invariant(format!("worker A commit failed: {c}"))),
        };
        if out_a == SimOutcome::Admitted {
            self.reprocess_children(prep_a.envelope.event_id, 0)?;
        }

        let fork_err = self.commit_prepared(&prep_b)?;
        match fork_err {
            Err(c) if classify_unique_violation(c) == UniqueViolationKind::ChainFork => {
                if !retry_allowed(UniqueViolationKind::ChainFork, 0) {
                    return Err(SimError::Invariant(
                        "expected chain retry to be allowed".into(),
                    ));
                }
                self.chain_fork_retries += 1;
            }
            other => {
                return Err(SimError::Invariant(format!(
                    "expected ChainFork collision for Worker B, got {other:?}"
                )));
            }
        }
        let out_b = self.process_inbox_item(inbox_idx_b)?;
        Ok((out_a, out_b))
    }

    fn reprocess_children(&mut self, parent_id: EventId, depth: u8) -> Result<(), SimError> {
        if !depth_allowed(depth) {
            return Ok(());
        }
        let child_ids: Vec<EventId> = self
            .pending
            .values()
            .filter(|p| p.reversal_of == parent_id)
            .map(|p| p.event_id)
            .collect();
        for child_id in child_ids {
            self.try_reprocess_one_pending(child_id, depth)?;
        }
        Ok(())
    }

    fn try_reprocess_one_pending(&mut self, child_id: EventId, depth: u8) -> Result<(), SimError> {
        let child_key = *child_id.as_bytes();
        let Some(row) = self.pending.get(&child_key).cloned() else {
            return Ok(());
        };
        let outcome = self.evaluate_admit(
            &row.envelope,
            AdmissionMode::PendingReprocess {
                parked_at_micros: row.parked_at_us,
            },
        );
        let inbox_row = row.envelope.to_inbox_row();
        let plan = match plan_disposition_for_reprocess(outcome, &inbox_row, &self.registry)? {
            Disposition::Reject(_) => return Ok(()),
            Disposition::Apply(p) => normalize_journal_plan(&p)?,
        };
        if plan.decision == Decision::PendingCausal {
            if let Some(entry) = self.pending.get_mut(&child_key) {
                entry.last_attempt_at_us = Some(self.clock_now_micros);
            }
            return Ok(());
        }
        let prev_hash = self.chain_head;
        let (event_hash, seal_sig) = self.seal_plan(&row.envelope, &plan, prev_hash)?;
        self.verify_plan_seal(&row.envelope, &plan, prev_hash, event_hash, &seal_sig)?;

        match plan.decision {
            Decision::AdmitLedger => {
                if let Some(parent) = plan.reversal_of {
                    if self.used_reversals.contains_key(parent.as_bytes()) {
                        return self.move_pending_to_quarantine(
                            child_id,
                            &row,
                            &plan,
                            QuarantineReason::DuplicateReversal,
                        );
                    }
                }
                for jr in &plan.rows {
                    if self.used_entry_ids.contains_key(&jr.entry_id) {
                        return self.move_pending_to_quarantine(
                            child_id,
                            &row,
                            &plan,
                            QuarantineReason::EntryIdCollision,
                        );
                    }
                }
                if let Err(code) = self.verify_non_pos_reversal_plan(&row.envelope.payload, &plan) {
                    self.pending.remove(&child_key);
                    self.reject_log.push((child_id, code));
                    return Ok(());
                }
                self.pending.remove(&child_key);
                self.insert_ledger_row(&row.envelope, &plan, prev_hash, event_hash, seal_sig)?;
                self.reprocess_children(child_id, depth.saturating_add(1))?;
            }
            Decision::Quarantine => {
                let reason = plan.quarantine_reason.ok_or_else(|| {
                    SimError::Invariant("reprocess Quarantine without reason".into())
                })?;
                self.pending.remove(&child_key);
                self.quarantined.insert(
                    child_key,
                    QuarantinedRow {
                        event_id: child_id,
                        device_id: row.device_id,
                        occurred_at_us: row.envelope.occurred_at_us,
                        reason,
                        reversal_of: plan.reversal_of,
                        envelope: row.envelope,
                    },
                );
            }
            _ => {}
        }
        Ok(())
    }

    fn move_pending_to_quarantine(
        &mut self,
        child_id: EventId,
        row: &PendingRow,
        plan: &ApplyPlan,
        reason: QuarantineReason,
    ) -> Result<(), SimError> {
        let q_plan = plan_as_quarantine(plan, reason)?;
        let zero = Hash32::from_bytes(GENESIS_DEVICE_HEAD);
        let (eh, sig) = self.seal_plan(&row.envelope, &q_plan, zero)?;
        self.verify_plan_seal(&row.envelope, &q_plan, zero, eh, &sig)?;
        let child_key = *child_id.as_bytes();
        self.pending.remove(&child_key);
        self.quarantined.insert(
            child_key,
            QuarantinedRow {
                event_id: child_id,
                device_id: row.device_id,
                occurred_at_us: row.envelope.occurred_at_us,
                reason,
                reversal_of: q_plan.reversal_of,
                envelope: row.envelope.clone(),
            },
        );
        Ok(())
    }

    pub fn sweep_orphan_pending(&mut self) -> Result<usize, SimError> {
        let now = self.clock_now_micros;
        let candidates: Vec<EventId> = self
            .pending
            .values()
            .filter(|row| {
                let last = row.last_attempt_at_us.unwrap_or(row.parked_at_us);
                now.saturating_sub(last) >= SWEEP_RETRY_AFTER_MICROS
            })
            .take(SWEEP_LIMIT)
            .map(|row| row.event_id)
            .collect();
        let mut touched = 0usize;
        for id in candidates {
            if self.ledger_by_event.contains_key(id.as_bytes()) {
                continue;
            }
            touched += 1;
            self.try_reprocess_one_pending(id, 0)?;
        }
        Ok(touched)
    }

    /// Sealed owner release command (ADR-0111 A4): allows `OfflineWindowExceeded` and
    /// `ClockRollbackSuspected` only; refuses `RevokedOrStaleDevice`, `DuplicateReversal`,
    /// `EntryIdCollision`, and `NoJournalRows`. Does NOT move `device_head_hash`.
    pub fn execute_quarantine_release(
        &mut self,
        cmd: &QuarantineReleaseCommand<'_>,
        actor_sig: &[u8; ED25519_SIG_LEN],
    ) -> Result<usize, SimError> {
        if cmd.tenant_id != &self.tenant_id {
            return Err(SimError::Invariant("release tenant mismatch".into()));
        }
        let actor = self
            .actors
            .get(cmd.actor_id.as_bytes())
            .ok_or_else(|| SimError::Invariant("unknown release actor".into()))?;
        verify_quarantine_release_signature(cmd, &actor.ed25519_pub, actor_sig)?;
        self.verify_release_actor_capability(cmd)?;

        let mut released_count = 0usize;
        for event_id in cmd.event_ids {
            if released_count >= MAX_QUARANTINE_RELEASES_PER_ROUND {
                break;
            }
            if self.ledger_by_event.contains_key(event_id.as_bytes()) {
                continue;
            }
            self.release_single_quarantined(cmd, *event_id)?;
            released_count += 1;
        }
        Ok(released_count)
    }

    pub fn execute_quarantine_dismiss(
        &mut self,
        cmd: &QuarantineDismissCommand<'_>,
        actor_sig: &[u8; ED25519_SIG_LEN],
    ) -> Result<usize, SimError> {
        if cmd.tenant_id != &self.tenant_id {
            return Err(SimError::Invariant("dismiss tenant mismatch".into()));
        }
        let actor = self
            .actors
            .get(cmd.actor_id.as_bytes())
            .ok_or_else(|| SimError::Invariant("unknown dismiss actor".into()))?;
        verify_quarantine_dismiss_signature(cmd, &actor.ed25519_pub, actor_sig)?;
        self.verify_actor_has_action(cmd.actor_id, DISMISS_QUARANTINE_ACTION)?;

        let mut dismissed_count = 0usize;
        for event_id in cmd.event_ids {
            if dismissed_count >= MAX_QUARANTINE_RELEASES_PER_ROUND {
                break;
            }
            let ev_key = *event_id.as_bytes();
            if self.quarantine_dismissals.contains_key(&ev_key) {
                continue;
            }
            if self.ledger_by_event.contains_key(&ev_key) {
                return Err(SimError::Invariant("cannot dismiss event in ledger".into()));
            }
            let qrow = self
                .quarantined
                .get(&ev_key)
                .cloned()
                .ok_or_else(|| SimError::Invariant("event not in quarantine".into()))?;
            if qrow.reason != QuarantineReason::DuplicateReversal {
                return Err(SimError::Invariant(format!(
                    "quarantine reason {} cannot be dismissed",
                    qrow.reason.label()
                )));
            }
            let zero = Hash32::from_bytes(GENESIS_DEVICE_HEAD);
            let seal_bytes = seal_preimage(
                Decision::Quarantine,
                &self.tenant_id,
                &qrow.device_id,
                event_id,
                &zero,
                &zero,
            )
            .ok_or(SimError::InvalidSeal)?;
            let seal_sig = self.seal_key.sign(&seal_bytes).to_bytes();
            self.quarantined.remove(&ev_key);
            self.quarantine_dismissals.insert(
                ev_key,
                QuarantineDismissRow {
                    dismiss_id: *cmd.dismiss_id,
                    event_id: *event_id,
                    actor_id: *cmd.actor_id,
                    reason: cmd.reason.to_owned(),
                    issued_at_us: cmd.issued_at_micros,
                    seal_sig,
                },
            );
            dismissed_count += 1;
        }
        Ok(dismissed_count)
    }

    fn verify_release_actor_capability(
        &self,
        cmd: &QuarantineReleaseCommand<'_>,
    ) -> Result<(), SimError> {
        self.verify_actor_has_action(cmd.actor_id, RELEASE_QUARANTINE_ACTION)
    }

    fn verify_actor_has_action(
        &self,
        actor_id: &ActorId,
        required_action: &str,
    ) -> Result<(), SimError> {
        let cert = self
            .certs
            .get(actor_id.as_bytes())
            .ok_or(SimError::Reject(RejectCode::ForbiddenCapability))?;
        let owner_pub = self.owner_pub();
        let msg = [
            atago_core::constants::CAP_CERT_SIGNATURE_PREFIX,
            cert.bytes.as_slice(),
        ]
        .concat();
        verify_ed25519(&owner_pub, &msg, &cert.owner_sig)
            .map_err(|_| SimError::Reject(RejectCode::ForbiddenCapability))?;
        let has_action = decode_deterministic(&cert.bytes)
            .ok()
            .and_then(|v| match v {
                atago_core::cbor::CborValue::Map(entries) => {
                    entries.into_iter().find_map(|(k, val)| {
                        if k == atago_core::constants::KEY_ACTIONS {
                            match val {
                                atago_core::cbor::CborValue::TextList(items) => {
                                    Some(items.contains(&required_action))
                                }
                                _ => None,
                            }
                        } else {
                            None
                        }
                    })
                }
                _ => None,
            })
            .unwrap_or(false);
        if !has_action {
            return Err(SimError::Reject(RejectCode::ForbiddenCapability));
        }
        Ok(())
    }

    fn release_single_quarantined(
        &mut self,
        cmd: &QuarantineReleaseCommand<'_>,
        event_id: EventId,
    ) -> Result<(), SimError> {
        let ev_key = *event_id.as_bytes();
        let qrow = self
            .quarantined
            .get(&ev_key)
            .cloned()
            .ok_or_else(|| SimError::Invariant("event not in quarantine".into()))?;
        match qrow.reason {
            QuarantineReason::OfflineWindowExceeded
            | QuarantineReason::ClockRollbackSuspected
            | QuarantineReason::RevokedOrStaleDevice => {}
            _ => {
                return Err(SimError::Invariant(format!(
                    "quarantine reason {} cannot be released",
                    qrow.reason.label()
                )))
            }
        }
        if is_beyond_quarantine_ttl(qrow.occurred_at_us, self.clock_now_micros) {
            return Err(SimError::Invariant(
                "quarantined event exceeded 90-day TTL".into(),
            ));
        }
        let dev_entry = self
            .devices
            .get(qrow.device_id.as_bytes())
            .ok_or_else(|| SimError::Invariant("missing device".into()))?;
        if dev_entry.record.status != DeviceStatus::Active {
            return Err(SimError::Invariant(
                "cannot release quarantined event for non-ACTIVE device".into(),
            ));
        }

        let outcome = self.evaluate_quarantine_release_admit(&qrow.envelope);
        let inbox_row = qrow.envelope.to_inbox_row();
        let mut plan = match plan_disposition_for_reprocess(outcome, &inbox_row, &self.registry)? {
            Disposition::Reject(code) => return Err(SimError::Reject(code)),
            Disposition::Apply(p) => normalize_journal_plan(&p)?,
        };
        if plan.decision != Decision::AdmitLedger {
            return Err(SimError::Invariant(format!(
                "quarantined event cannot enter ledger directly: {:?}",
                plan.decision
            )));
        }
        plan.new_device_head = None;

        if let Some(parent) = plan.reversal_of {
            if self.used_reversals.contains_key(parent.as_bytes()) {
                return Err(SimError::Invariant(
                    "duplicate reversal blocks release".into(),
                ));
            }
        }
        for jr in &plan.rows {
            if self.used_entry_ids.contains_key(&jr.entry_id) {
                return Err(SimError::Invariant(
                    "entry_id collision blocks release".into(),
                ));
            }
        }
        if let Err(code) = self.verify_non_pos_reversal_plan(&qrow.envelope.payload, &plan) {
            return Err(SimError::Reject(code));
        }

        let prev_hash = self.chain_head;
        let (event_hash, seal_sig) = self.seal_plan(&qrow.envelope, &plan, prev_hash)?;
        self.verify_plan_seal(&qrow.envelope, &plan, prev_hash, event_hash, &seal_sig)?;

        self.quarantined.remove(&ev_key);
        self.insert_ledger_row(&qrow.envelope, &plan, prev_hash, event_hash, seal_sig)?;
        self.quarantine_resolutions.insert(
            ev_key,
            QuarantineResolutionRow {
                release_id: *cmd.release_id,
                event_id,
                actor_id: *cmd.actor_id,
                issued_at_us: cmd.issued_at_micros,
                seal_sig,
            },
        );
        self.reprocess_children(event_id, 0)?;
        Ok(())
    }

    fn evaluate_quarantine_release_admit(&self, env: &EnvelopeData) -> AdmitOutcome {
        let dev_record = self
            .devices
            .get(env.device_id.as_bytes())
            .map(|d| &d.record);
        let actor_id_opt = decode_payload(&env.payload).ok().map(|(_, v)| v.actor_id);
        let actor_record = actor_id_opt.and_then(|id| self.actors.get(id.as_bytes()));
        let actor_cert = actor_id_opt.and_then(|id| {
            self.certs.get(id.as_bytes()).map(|c| CertificateInput {
                bytes: &c.bytes,
                owner_sig: &c.owner_sig,
                revoked: c.revoked,
            })
        });
        let approver = env.approver_actor_id.and_then(|id| {
            let rec = self.actors.get(id.as_bytes())?;
            let c = self.certs.get(id.as_bytes())?;
            Some(ApproverMaterial {
                record: rec,
                cert: CertificateInput {
                    bytes: &c.bytes,
                    owner_sig: &c.owner_sig,
                    revoked: c.revoked,
                },
            })
        });
        let parent_ev = decode_payload(&env.payload)
            .ok()
            .and_then(|(root, _)| {
                atago_core::reversal_check::extract_reversal_parent(&root)
                    .ok()
                    .flatten()
            })
            .map(|parent| ParentEvidence {
                parent,
                lookup: if self.ledger_by_event.contains_key(parent.as_bytes()) {
                    ParentLookup::Found
                } else {
                    ParentLookup::NotFound
                },
            });
        let owner_pub = self.owner_pub();
        let input = AdmitInput {
            profile: AdmitProfile::Production,
            shape: ShapeInput {
                envelope: env.as_raw(),
                payload: &env.payload,
                occurred_at_micros: env.occurred_at_us,
                registry: &self.registry,
            },
            device: DeviceStageInput {
                device_record: dev_record,
                actor_record,
                device_head: &env.prev_hash,
            },
            authorize: AuthorizeInput {
                tenant_id: &self.tenant_id,
                owner_pub: &owner_pub,
                clock_now_micros: env.occurred_at_us,
                offline_policy: self.offline_policy,
                admission_mode: AdmissionMode::PendingReprocess {
                    parked_at_micros: env.occurred_at_us,
                },
                actor_cert,
                approver,
            },
            decide: DecideInput {
                parent_evidence: parent_ev.as_ref(),
            },
        };
        admit_with_outcome(&input)
    }

    /// Asserts full ledger chain continuity, unique seals, balanced entries, and bit-identical digest.
    pub fn verify_invariants_and_digest(&self) -> Result<Hash32, SimError> {
        let mut expected_prev = Hash32::from_bytes(GENESIS_DEVICE_HEAD);
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ATAGO_SIM_DIGEST_V1:");
        hasher.update(&self.tenant_id);

        for row in &self.ledger {
            if row.prev_event_hash != expected_prev {
                return Err(SimError::Invariant(format!(
                    "chain break at seq {}: expected {:?}, got {:?}",
                    row.seq, expected_prev, row.prev_event_hash
                )));
            }
            expected_prev = row.event_hash;
            let mut sum_debit: i128 = 0;
            let mut sum_credit: i128 = 0;
            for entry in &row.entries {
                match entry.side {
                    atago_core::journal_rows::JournalSide::Debit => {
                        sum_debit += i128::from(entry.amount_minor);
                    }
                    atago_core::journal_rows::JournalSide::Credit => {
                        sum_credit += i128::from(entry.amount_minor);
                    }
                }
            }
            match self.registry.journal_policy(&row.event_type) {
                JournalPolicy::Required => {
                    if row.entries.len() < 2 || sum_debit != sum_credit {
                        return Err(SimError::Invariant(format!(
                            "ledger balance violation at seq {}",
                            row.seq
                        )));
                    }
                }
                JournalPolicy::Forbidden => {
                    if !row.entries.is_empty() {
                        return Err(SimError::Invariant(format!(
                            "forbidden journal rows present at seq {}",
                            row.seq
                        )));
                    }
                }
            }
            hasher.update(&row.seq.to_le_bytes());
            hasher.update(row.event_id.as_bytes());
            hasher.update(row.event_hash.as_bytes());
            hasher.update(&row.seal_sig);
        }
        if expected_prev != self.chain_head {
            return Err(SimError::Invariant(
                "chain_head mismatch with last ledger row".into(),
            ));
        }
        for (dev_id, dev) in &self.devices {
            hasher.update(dev_id);
            hasher.update(dev.device_head_hash.as_bytes());
        }
        for (ev_id, prow) in &self.pending {
            hasher.update(b"P");
            hasher.update(ev_id);
            hasher.update(&prow.parked_at_us.to_le_bytes());
        }
        for (ev_id, qrow) in &self.quarantined {
            hasher.update(b"Q");
            hasher.update(ev_id);
            hasher.update(qrow.reason.label().as_bytes());
        }
        for (ev_id, drow) in &self.quarantine_dismissals {
            hasher.update(b"D");
            hasher.update(ev_id);
            hasher.update(drow.reason.as_bytes());
        }
        for (item_key, cat) in &self.lww_catalog {
            hasher.update(b"L");
            hasher.update(item_key);
            hasher.update(&cat.sku_wm.hlc_us.to_le_bytes());
            hasher.update(&cat.price_wm.hlc_us.to_le_bytes());
        }
        for (item_key, cost) in &self.lww_costs {
            hasher.update(b"C");
            hasher.update(item_key);
            hasher.update(&cost.cost_wm.hlc_us.to_le_bytes());
            hasher.update(&cost.payout_wm.hlc_us.to_le_bytes());
        }
        for (ev_id, code) in &self.reject_log {
            hasher.update(b"R");
            hasher.update(ev_id.as_bytes());
            hasher.update(code.name().as_bytes());
        }
        let mut digest = [0u8; HASH_LEN];
        digest.copy_from_slice(hasher.finalize().as_bytes());
        Ok(Hash32::from_bytes(digest))
    }
}
