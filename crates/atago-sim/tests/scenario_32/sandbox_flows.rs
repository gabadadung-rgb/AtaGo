//! Isolated `:neuro` sandbox flows for Scenario 32 (ADR-0173).

use atago_neuro_core::{BusinessCluster, NeuroRoleKind};
use atago_neuro_runtime::{
    encode_neuro_ipc_frame, GrayImageView, InProcessSimSandboxWorker, NeuroIpcFrame, NeuroIpcOp,
    NeuroOperatingMode, NeuroRuntimeError, NeuroSandboxSupervisor, SandboxPrivilegeSpec,
    SttTranscriptInput, WorkerFaultKind,
};
use atago_sim::error::SimError;

pub struct SandboxFlowSummary {
    pub luma_digest: [u8; 32],
    pub stt_digest: [u8; 32],
    pub degraded_after_two_faults: bool,
    pub recovered_frames: u64,
}

fn map_rt_err(err: NeuroRuntimeError) -> SimError {
    SimError::Invariant(format!("s32 sandbox error: {err:?}"))
}

pub fn run_sandbox_flows(seed: u64) -> Result<SandboxFlowSummary, SimError> {
    let mut relaxed = SandboxPrivilegeSpec::strict_default();
    relaxed.allow_ledger_or_vault_access = true;
    if relaxed.validate() != Err(NeuroRuntimeError::SandboxPrivilegeViolation) {
        return Err(SimError::Invariant(
            "sandbox must reject ledger/vault access".into(),
        ));
    }

    let mut sup = NeuroSandboxSupervisor::new(
        SandboxPrivilegeSpec::strict_default(),
        1,
        InProcessSimSandboxWorker::new(),
    )
    .map_err(map_rt_err)?;

    let ink_val = u8::try_from(15 + (seed % 20)).unwrap_or(20);
    let mut img = vec![235u8; 64 * 64];
    for r in 12..24 {
        for c in 6..58 {
            if let Some(slot) = img.get_mut(r * 64 + c) {
                *slot = ink_val;
            }
        }
    }
    let pre = sup
        .run_preprocess(
            NeuroRoleKind::Cashier,
            1,
            1_000,
            50,
            GrayImageView {
                width: 64,
                height: 64,
                stride: 64,
                luma: &img,
            },
        )
        .map_err(map_rt_err)?;
    if pre.row_bands.is_empty() {
        return Err(SimError::Invariant("s32 expected luma row bands".into()));
    }

    let stt1 = SttTranscriptInput {
        epoch_session_gen: 1,
        role: NeuroRoleKind::Cashier,
        cluster: BusinessCluster::Sembako,
        transcript: format!("indomi grg {} bks", 2 + (seed % 3)),
        confidence_bps: 9_400,
    };
    let ocr1 = sup.run_stt_compile(&stt1, 2_000, 50).map_err(map_rt_err)?;

    // Session lock advances epoch -> old frame rejected fail-closed.
    let stale_wire = encode_neuro_ipc_frame(&NeuroIpcFrame {
        op: NeuroIpcOp::Ping,
        role: NeuroRoleKind::Cashier,
        epoch_session_gen: 1,
        job_id: 1,
        payload: vec![0xAA; 8],
    })
    .map_err(map_rt_err)?;
    sup.on_session_lock(2).map_err(map_rt_err)?;
    if sup.verify_inbound_frame_epoch(&stale_wire) != Err(NeuroRuntimeError::StaleEpochGeneration) {
        return Err(SimError::Invariant("expected StaleEpochGeneration".into()));
    }

    // 2x consecutive worker crash/OOM -> DegradedManualTier0 -> reset -> recover.
    sup.worker_mut()
        .inject_next_fault(WorkerFaultKind::ProcessCrash);
    sup.worker_mut()
        .inject_next_fault(WorkerFaultKind::OomKilled);
    let stt2 = SttTranscriptInput {
        epoch_session_gen: 2,
        role: NeuroRoleKind::Owner,
        cluster: BusinessCluster::BuildingMaterials,
        transcript: "semen 10 sak".to_owned(),
        confidence_bps: 9_300,
    };
    if sup.run_stt_compile(&stt2, 3_000, 50) != Err(NeuroRuntimeError::SandboxWorkerFault) {
        return Err(SimError::Invariant(
            "expected first SandboxWorkerFault".into(),
        ));
    }
    if sup.run_stt_compile(&stt2, 3_500, 50) != Err(NeuroRuntimeError::SandboxWorkerFault) {
        return Err(SimError::Invariant(
            "expected second SandboxWorkerFault".into(),
        ));
    }
    let degraded_after_two_faults = sup.operating_mode() == NeuroOperatingMode::DegradedManualTier0;
    if !degraded_after_two_faults {
        return Err(SimError::Invariant(
            "expected DegradedManualTier0 after 2 crashes".into(),
        ));
    }
    if sup.run_stt_compile(&stt2, 4_000, 50) != Err(NeuroRuntimeError::DegradedToManualMode) {
        return Err(SimError::Invariant("expected DegradedToManualMode".into()));
    }

    sup.reset_crash_guard().map_err(map_rt_err)?;
    let _ = sup.run_stt_compile(&stt2, 4_500, 50).map_err(map_rt_err)?;

    Ok(SandboxFlowSummary {
        luma_digest: pre.blake3_digest,
        stt_digest: ocr1.input_digest,
        degraded_after_two_faults,
        recovered_frames: sup.worker().executed_frames(),
    })
}
