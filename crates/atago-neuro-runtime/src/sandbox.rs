//! Isolated `:neuro` process sandbox contract, privilege specification, and supervisor
//! (`13B-delta`, ADR-0173).
//!
//! Enforces zero network egress, zero vault/ledger access, zero filesystem writes,
//! single-slot `0 ms` cashier fail-open eviction, monotonic epoch fencing over `AGNR`
//! IPC frames, and automatic `2x` crash/OOM degradation to `DegradedManualTier0`.

use std::collections::VecDeque;
use std::fmt;

use atago_neuro_core::{cluster_prior_pack, BusinessCluster, NeuroRoleKind, ALL_BUSINESS_CLUSTERS};
use zeroize::Zeroizing;

use crate::ambient_stt::compile_stt_transcript;
use crate::cancel::RuntimeCancelToken;
use crate::constants::{MAX_CONSECUTIVE_CRASHES, MAX_IPC_FRAME_BYTES, MAX_PREPROCESS_BYTES};
use crate::error::NeuroRuntimeError;
use crate::fsm::{BoundedNeuroFsm, NeuroFsmState, NeuroOperatingMode};
use crate::ipc_frame::{decode_neuro_ipc_frame, encode_neuro_ipc_frame, NeuroIpcFrame, NeuroIpcOp};
use crate::preprocess::{preprocess_luma_bounded, GrayImageView, PreprocessedLuma};
use crate::sensor::{OcrFrameInput, SttTranscriptInput};

/// Canonical OS process suffix for the isolated neuro worker (`android:process=":neuro"`).
pub const NEURO_SANDBOX_PROCESS_NAME: &str = ":neuro";

const LUMA_PAYLOAD_HEADER_LEN: usize = 12;
const STT_PAYLOAD_HEADER_LEN: usize = 3;

/// Fail-closed privilege specification for the isolated `:neuro` sandbox process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxPrivilegeSpec {
    pub process_name: &'static str,
    pub allow_network_egress: bool,
    pub allow_ledger_or_vault_access: bool,
    pub allow_filesystem_write: bool,
    pub max_ipc_frame_bytes: usize,
    pub max_preprocess_bytes: usize,
    pub crash_degrade_threshold: u8,
}

impl SandboxPrivilegeSpec {
    /// Returns the ratified least-privilege `:neuro` sandbox policy (`ADR-0173`).
    pub const fn strict_default() -> Self {
        Self {
            process_name: NEURO_SANDBOX_PROCESS_NAME,
            allow_network_egress: false,
            allow_ledger_or_vault_access: false,
            allow_filesystem_write: false,
            max_ipc_frame_bytes: MAX_IPC_FRAME_BYTES,
            max_preprocess_bytes: MAX_PREPROCESS_BYTES,
            crash_degrade_threshold: MAX_CONSECUTIVE_CRASHES,
        }
    }

    /// Rejects any relaxation of sandbox isolation or memory/IPC hard caps fail-closed.
    pub fn validate(&self) -> Result<(), NeuroRuntimeError> {
        if self.process_name != NEURO_SANDBOX_PROCESS_NAME
            || self.allow_network_egress
            || self.allow_ledger_or_vault_access
            || self.allow_filesystem_write
        {
            return Err(NeuroRuntimeError::SandboxPrivilegeViolation);
        }
        if self.max_ipc_frame_bytes == 0
            || self.max_ipc_frame_bytes > MAX_IPC_FRAME_BYTES
            || self.max_preprocess_bytes == 0
            || self.max_preprocess_bytes > MAX_PREPROCESS_BYTES
            || self.crash_degrade_threshold != MAX_CONSECUTIVE_CRASHES
        {
            return Err(NeuroRuntimeError::SandboxPrivilegeViolation);
        }
        Ok(())
    }
}

/// Deterministic fault injection kinds for crash-loop guard verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerFaultKind {
    ProcessCrash,
    OomKilled,
}

/// Typed output returned by a `NeuroSandboxWorker` across the `:neuro` IPC boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxResponse {
    Preprocessed(PreprocessedLuma),
    CompiledOcr(OcrFrameInput),
}

/// Execution boundary representing the isolated `:neuro` OS worker process.
pub trait NeuroSandboxWorker {
    fn execute_frame(
        &mut self,
        wire_frame: &[u8],
        cancel: &RuntimeCancelToken,
    ) -> Result<SandboxResponse, NeuroRuntimeError>;
}

/// Deterministic in-process simulation worker enforcing `AGNR` IPC decoding, `Luma8` bounds,
/// STT cluster normalization, and injectable crash/OOM faults (zero catalog/vault access).
#[derive(Default)]
pub struct InProcessSimSandboxWorker {
    injected_faults: VecDeque<WorkerFaultKind>,
    executed_frames: u64,
}

impl fmt::Debug for InProcessSimSandboxWorker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InProcessSimSandboxWorker")
            .field("pending_faults", &self.injected_faults.len())
            .field("executed_frames", &self.executed_frames)
            .finish()
    }
}

impl InProcessSimSandboxWorker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inject_next_fault(&mut self, fault: WorkerFaultKind) {
        self.injected_faults.push_back(fault);
    }

    pub const fn executed_frames(&self) -> u64 {
        self.executed_frames
    }
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, NeuroRuntimeError> {
    let end = offset
        .checked_add(4)
        .ok_or(NeuroRuntimeError::InvalidIpcFrame)?;
    let slice = bytes
        .get(offset..end)
        .ok_or(NeuroRuntimeError::InvalidIpcFrame)?;
    let mut arr = [0u8; 4];
    arr.copy_from_slice(slice);
    Ok(u32::from_le_bytes(arr))
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, NeuroRuntimeError> {
    let end = offset
        .checked_add(2)
        .ok_or(NeuroRuntimeError::InvalidIpcFrame)?;
    let slice = bytes
        .get(offset..end)
        .ok_or(NeuroRuntimeError::InvalidIpcFrame)?;
    let mut arr = [0u8; 2];
    arr.copy_from_slice(slice);
    Ok(u16::from_le_bytes(arr))
}

fn cluster_to_u8(cluster: BusinessCluster) -> u8 {
    match cluster {
        BusinessCluster::Sembako => 0,
        BusinessCluster::BuildingMaterials => 1,
        BusinessCluster::FoodAndBeverage => 2,
        BusinessCluster::Pharmacy => 3,
        BusinessCluster::WorkshopElectronics => 4,
        BusinessCluster::ReturnableContainer => 5,
        BusinessCluster::Ppob => 6,
        BusinessCluster::LaundryServices => 7,
    }
}

fn cluster_from_u8(code: u8) -> Result<BusinessCluster, NeuroRuntimeError> {
    ALL_BUSINESS_CLUSTERS
        .get(usize::from(code))
        .copied()
        .ok_or(NeuroRuntimeError::InvalidIpcFrame)
}

fn encode_luma_payload(
    view: GrayImageView<'_>,
    max_frame_bytes: usize,
) -> Result<Vec<u8>, NeuroRuntimeError> {
    let total = LUMA_PAYLOAD_HEADER_LEN
        .checked_add(view.luma.len())
        .ok_or(NeuroRuntimeError::IpcPayloadTooLarge)?;
    if total > max_frame_bytes {
        return Err(NeuroRuntimeError::IpcPayloadTooLarge);
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&view.width.to_le_bytes());
    out.extend_from_slice(&view.height.to_le_bytes());
    out.extend_from_slice(&view.stride.to_le_bytes());
    out.extend_from_slice(view.luma);
    Ok(out)
}

fn encode_stt_payload(
    input: &SttTranscriptInput,
    max_frame_bytes: usize,
) -> Result<Vec<u8>, NeuroRuntimeError> {
    input.validate()?;
    let raw = input.transcript.as_bytes();
    let total = STT_PAYLOAD_HEADER_LEN
        .checked_add(raw.len())
        .ok_or(NeuroRuntimeError::IpcPayloadTooLarge)?;
    if total > max_frame_bytes {
        return Err(NeuroRuntimeError::IpcPayloadTooLarge);
    }
    let mut out = Vec::with_capacity(total);
    out.push(cluster_to_u8(input.cluster));
    out.extend_from_slice(&input.confidence_bps.to_le_bytes());
    out.extend_from_slice(raw);
    Ok(out)
}

impl NeuroSandboxWorker for InProcessSimSandboxWorker {
    fn execute_frame(
        &mut self,
        wire_frame: &[u8],
        cancel: &RuntimeCancelToken,
    ) -> Result<SandboxResponse, NeuroRuntimeError> {
        if cancel.is_cancelled() {
            return Err(NeuroRuntimeError::Cancelled);
        }
        let frame = decode_neuro_ipc_frame(wire_frame)?;
        if self.injected_faults.pop_front().is_some() {
            return Err(NeuroRuntimeError::SandboxWorkerFault);
        }
        self.executed_frames = self.executed_frames.saturating_add(1);
        match frame.op {
            NeuroIpcOp::RunPreprocess => {
                if frame.payload.len() < LUMA_PAYLOAD_HEADER_LEN {
                    return Err(NeuroRuntimeError::InvalidIpcFrame);
                }
                let width = read_u32_le(&frame.payload, 0)?;
                let height = read_u32_le(&frame.payload, 4)?;
                let stride = read_u32_le(&frame.payload, 8)?;
                let luma = frame
                    .payload
                    .get(LUMA_PAYLOAD_HEADER_LEN..)
                    .ok_or(NeuroRuntimeError::InvalidIpcFrame)?;
                let res = preprocess_luma_bounded(
                    GrayImageView {
                        width,
                        height,
                        stride,
                        luma,
                    },
                    cancel,
                )?;
                Ok(SandboxResponse::Preprocessed(res))
            }
            NeuroIpcOp::RunTier0Parse => {
                if frame.payload.len() < STT_PAYLOAD_HEADER_LEN {
                    return Err(NeuroRuntimeError::InvalidIpcFrame);
                }
                let cluster_byte = *frame
                    .payload
                    .first()
                    .ok_or(NeuroRuntimeError::InvalidIpcFrame)?;
                let cluster = cluster_from_u8(cluster_byte)?;
                let confidence_bps = read_u16_le(&frame.payload, 1)?;
                let text_slice = frame
                    .payload
                    .get(STT_PAYLOAD_HEADER_LEN..)
                    .ok_or(NeuroRuntimeError::InvalidIpcFrame)?;
                let transcript = std::str::from_utf8(text_slice)
                    .map_err(|_| NeuroRuntimeError::InvalidIpcFrame)?
                    .to_owned();
                let stt = SttTranscriptInput {
                    epoch_session_gen: frame.epoch_session_gen,
                    role: frame.role,
                    cluster,
                    transcript,
                    confidence_bps,
                };
                let prior = cluster_prior_pack(cluster);
                let ocr = compile_stt_transcript(&stt, &prior)?;
                Ok(SandboxResponse::CompiledOcr(ocr))
            }
            _ => Err(NeuroRuntimeError::InvalidIpcFrame),
        }
    }
}

/// Host-side supervisor binding `SandboxPrivilegeSpec`, `BoundedNeuroFsm`, and `NeuroSandboxWorker`.
pub struct NeuroSandboxSupervisor<W: NeuroSandboxWorker> {
    spec: SandboxPrivilegeSpec,
    fsm: BoundedNeuroFsm,
    worker: W,
}

impl<W: NeuroSandboxWorker> NeuroSandboxSupervisor<W> {
    pub fn new(
        spec: SandboxPrivilegeSpec,
        initial_epoch: u64,
        worker: W,
    ) -> Result<Self, NeuroRuntimeError> {
        spec.validate()?;
        let fsm = BoundedNeuroFsm::new(initial_epoch)?;
        Ok(Self { spec, fsm, worker })
    }

    pub const fn spec(&self) -> &SandboxPrivilegeSpec {
        &self.spec
    }

    pub const fn fsm_state(&self) -> NeuroFsmState {
        self.fsm.state()
    }

    pub const fn operating_mode(&self) -> NeuroOperatingMode {
        self.fsm.operating_mode()
    }

    pub const fn epoch_session_gen(&self) -> u64 {
        self.fsm.epoch_session_gen()
    }

    pub const fn consecutive_crashes(&self) -> u8 {
        self.fsm.consecutive_crashes()
    }

    pub fn worker(&self) -> &W {
        &self.worker
    }

    pub fn worker_mut(&mut self) -> &mut W {
        &mut self.worker
    }

    /// Cancels and evicts any active slot immediately for `0 ms` cashier fail-open.
    pub fn evict_for_cashier(&mut self) -> bool {
        self.fsm.evict_or_cancel()
    }

    /// Acknowledges eviction once the isolated worker confirms slot teardown.
    pub fn acknowledge_eviction(&mut self) -> Result<(), NeuroRuntimeError> {
        self.fsm.acknowledge_eviction()
    }

    /// Advances the monotonic epoch on session lock/downgrade and drops in-flight work.
    pub fn on_session_lock(&mut self, new_epoch: u64) -> Result<(), NeuroRuntimeError> {
        self.fsm.on_session_locked_or_epoch_change(new_epoch)
    }

    /// Resets the crash-loop guard when explicitly requested by a fresh operator session.
    pub fn reset_crash_guard(&mut self) -> Result<(), NeuroRuntimeError> {
        self.fsm.reset_crash_guard()
    }

    /// Decodes an inbound `:neuro` IPC frame and rejects any stale `epoch_session_gen` fail-closed.
    pub fn verify_inbound_frame_epoch(
        &self,
        wire_frame: &[u8],
    ) -> Result<NeuroIpcFrame, NeuroRuntimeError> {
        let frame = decode_neuro_ipc_frame(wire_frame)?;
        if frame.epoch_session_gen != self.fsm.epoch_session_gen() {
            return Err(NeuroRuntimeError::StaleEpochGeneration);
        }
        Ok(frame)
    }

    fn execute_sandboxed(
        &mut self,
        op: NeuroIpcOp,
        role: NeuroRoleKind,
        expected_epoch: u64,
        now_ms: u64,
        budget_ms: u64,
        payload: Vec<u8>,
    ) -> Result<SandboxResponse, NeuroRuntimeError> {
        if self.fsm.is_degraded_to_manual() {
            return Err(NeuroRuntimeError::DegradedToManualMode);
        }
        if expected_epoch != self.fsm.epoch_session_gen() {
            return Err(NeuroRuntimeError::StaleEpochGeneration);
        }
        let (meta, cancel) = self.fsm.start_sensor(role, now_ms, budget_ms)?;
        let frame = NeuroIpcFrame {
            op,
            role,
            epoch_session_gen: meta.epoch_session_gen,
            job_id: meta.job_id,
            payload,
        };
        let wire = match encode_neuro_ipc_frame(&frame) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(err) => {
                let _ = self.fsm.evict_or_cancel();
                let _ = self.fsm.acknowledge_eviction();
                return Err(err);
            }
        };
        match self.worker.execute_frame(&wire, &cancel) {
            Ok(resp) => {
                self.fsm.complete_tier0(expected_epoch)?;
                Ok(resp)
            }
            Err(NeuroRuntimeError::SandboxWorkerFault) => {
                let _ = self.fsm.record_worker_crash();
                if self.fsm.state() == NeuroFsmState::Evicted {
                    let _ = self.fsm.acknowledge_eviction();
                }
                Err(NeuroRuntimeError::SandboxWorkerFault)
            }
            Err(other) => {
                let _ = self.fsm.evict_or_cancel();
                if self.fsm.state() == NeuroFsmState::Evicted {
                    let _ = self.fsm.acknowledge_eviction();
                }
                Err(other)
            }
        }
    }

    /// Runs bounded `Luma8` preprocessing across the isolated `:neuro` IPC boundary.
    pub fn run_preprocess(
        &mut self,
        role: NeuroRoleKind,
        expected_epoch: u64,
        now_ms: u64,
        budget_ms: u64,
        view: GrayImageView<'_>,
    ) -> Result<PreprocessedLuma, NeuroRuntimeError> {
        let payload = encode_luma_payload(view, self.spec.max_ipc_frame_bytes)?;
        match self.execute_sandboxed(
            NeuroIpcOp::RunPreprocess,
            role,
            expected_epoch,
            now_ms,
            budget_ms,
            payload,
        )? {
            SandboxResponse::Preprocessed(out) => Ok(out),
            SandboxResponse::CompiledOcr(_) => Err(NeuroRuntimeError::InvalidIpcFrame),
        }
    }

    /// Runs cluster-aware ambient STT compilation across the isolated `:neuro` IPC boundary.
    pub fn run_stt_compile(
        &mut self,
        input: &SttTranscriptInput,
        now_ms: u64,
        budget_ms: u64,
    ) -> Result<OcrFrameInput, NeuroRuntimeError> {
        let payload = encode_stt_payload(input, self.spec.max_ipc_frame_bytes)?;
        match self.execute_sandboxed(
            NeuroIpcOp::RunTier0Parse,
            input.role,
            input.epoch_session_gen,
            now_ms,
            budget_ms,
            payload,
        )? {
            SandboxResponse::CompiledOcr(out) => Ok(out),
            SandboxResponse::Preprocessed(_) => Err(NeuroRuntimeError::InvalidIpcFrame),
        }
    }
}
