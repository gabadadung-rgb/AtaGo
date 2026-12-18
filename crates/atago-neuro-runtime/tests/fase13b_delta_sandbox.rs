use atago_neuro_core::{BusinessCluster, NeuroRoleKind};
use atago_neuro_runtime::{
    encode_neuro_ipc_frame, GrayImageView, InProcessSimSandboxWorker, NeuroFsmState, NeuroIpcFrame,
    NeuroIpcOp, NeuroOperatingMode, NeuroRuntimeError, NeuroSandboxSupervisor,
    SandboxPrivilegeSpec, SttTranscriptInput, WorkerFaultKind,
};

#[test]
fn sandbox_privilege_spec_rejects_any_relaxation_fail_closed() {
    let base = SandboxPrivilegeSpec::strict_default();
    assert!(base.validate().is_ok());

    let mut net = base;
    net.allow_network_egress = true;
    assert_eq!(
        net.validate(),
        Err(NeuroRuntimeError::SandboxPrivilegeViolation)
    );

    let mut vault = base;
    vault.allow_ledger_or_vault_access = true;
    assert_eq!(
        vault.validate(),
        Err(NeuroRuntimeError::SandboxPrivilegeViolation)
    );

    let mut fs_w = base;
    fs_w.allow_filesystem_write = true;
    assert_eq!(
        fs_w.validate(),
        Err(NeuroRuntimeError::SandboxPrivilegeViolation)
    );

    let mut wrong_proc = base;
    wrong_proc.process_name = ":main";
    assert_eq!(
        wrong_proc.validate(),
        Err(NeuroRuntimeError::SandboxPrivilegeViolation)
    );
}

#[test]
fn supervisor_enforces_ipc_preprocess_stt_stale_epoch_and_2x_crash_degradation() {
    let mut sup = NeuroSandboxSupervisor::new(
        SandboxPrivilegeSpec::strict_default(),
        1,
        InProcessSimSandboxWorker::new(),
    )
    .expect("supervisor init");

    // 1. Luma8 preprocess across AGNR IPC boundary.
    let mut img = vec![235u8; 64 * 64];
    for row in 16..28 {
        for col in 8..56 {
            img[row * 64 + col] = 25;
        }
    }
    let pre = sup
        .run_preprocess(
            NeuroRoleKind::Cashier,
            1,
            100,
            50,
            GrayImageView {
                width: 64,
                height: 64,
                stride: 64,
                luma: &img,
            },
        )
        .expect("preprocess ok");
    assert!(!pre.row_bands.is_empty());
    assert_eq!(sup.fsm_state(), NeuroFsmState::Idle);

    // 2. Ambient STT compile across AGNR IPC boundary.
    let stt = SttTranscriptInput {
        epoch_session_gen: 1,
        role: NeuroRoleKind::Cashier,
        cluster: BusinessCluster::Sembako,
        transcript: "indomi grg 2 bks".to_owned(),
        confidence_bps: 9_200,
    };
    let ocr = sup.run_stt_compile(&stt, 200, 50).expect("stt ok");
    assert_eq!(ocr.tokens.len(), 1);
    assert_eq!(sup.worker().executed_frames(), 2);

    // 3. Stale epoch rejected fail-closed after session lock.
    let old_frame = encode_neuro_ipc_frame(&NeuroIpcFrame {
        op: NeuroIpcOp::Ping,
        role: NeuroRoleKind::Cashier,
        epoch_session_gen: 1,
        job_id: 1,
        payload: vec![1, 2, 3],
    })
    .expect("enc");
    sup.on_session_lock(2).expect("epoch 2");
    assert_eq!(
        sup.verify_inbound_frame_epoch(&old_frame),
        Err(NeuroRuntimeError::StaleEpochGeneration)
    );
    assert_eq!(
        sup.run_stt_compile(&stt, 300, 50),
        Err(NeuroRuntimeError::StaleEpochGeneration)
    );

    // 4. 2x consecutive faults (ProcessCrash + OomKilled) degrade to DegradedManualTier0.
    sup.worker_mut()
        .inject_next_fault(WorkerFaultKind::ProcessCrash);
    sup.worker_mut()
        .inject_next_fault(WorkerFaultKind::OomKilled);
    let stt2 = SttTranscriptInput {
        epoch_session_gen: 2,
        role: NeuroRoleKind::Cashier,
        cluster: BusinessCluster::Sembako,
        transcript: "gula 1 kg".to_owned(),
        confidence_bps: 9_100,
    };
    assert_eq!(
        sup.run_stt_compile(&stt2, 400, 50),
        Err(NeuroRuntimeError::SandboxWorkerFault)
    );
    assert_eq!(sup.operating_mode(), NeuroOperatingMode::Active);
    assert_eq!(sup.consecutive_crashes(), 1);

    assert_eq!(
        sup.run_stt_compile(&stt2, 500, 50),
        Err(NeuroRuntimeError::SandboxWorkerFault)
    );
    assert_eq!(
        sup.operating_mode(),
        NeuroOperatingMode::DegradedManualTier0
    );
    assert_eq!(sup.consecutive_crashes(), 2);
    assert_eq!(
        sup.run_stt_compile(&stt2, 600, 50),
        Err(NeuroRuntimeError::DegradedToManualMode)
    );

    // 5. Explicit reset recovers active mode cleanly.
    sup.reset_crash_guard().expect("reset");
    assert_eq!(sup.operating_mode(), NeuroOperatingMode::Active);
    let recovered = sup.run_stt_compile(&stt2, 700, 50).expect("recovered");
    assert_eq!(recovered.tokens.len(), 1);
}
