use atago_neuro_core::{cluster_prior_pack, BusinessCluster, NeuroRoleKind};
use atago_neuro_runtime::constants::MAX_PREPROCESS_BYTES;
use atago_neuro_runtime::{
    compile_stt_transcript, decode_neuro_ipc_frame, encode_neuro_ipc_frame,
    preprocess_luma_bounded, BoundedNeuroFsm, GrayImageView, MockSensorAdapter, NeuroFsmState,
    NeuroIpcFrame, NeuroIpcOp, NeuroOperatingMode, NeuroRuntimeError, NormalizedBox, OcrFrameInput,
    RuntimeCancelToken, SensorAdapter, SensorOcrToken, SensorSourceKind, SttTranscriptInput,
};

#[test]
fn luma8_preprocess_detects_text_bands_and_enforces_2mb_budget_and_cancel() {
    let width = 64u32;
    let height = 48u32;
    let mut img = vec![230u8; (width * height) as usize];
    for y in 8..14 {
        for x in 10..50 {
            img[(y * width + x) as usize] = 30;
        }
    }
    for y in 26..32 {
        for x in 8..54 {
            img[(y * width + x) as usize] = 25;
        }
    }

    let cancel = RuntimeCancelToken::new();
    let out = preprocess_luma_bounded(
        GrayImageView {
            width,
            height,
            stride: width,
            luma: &img,
        },
        &cancel,
    )
    .expect("preprocess ok");
    assert!(out.working_bytes <= MAX_PREPROCESS_BYTES);
    assert_eq!(out.row_bands.len(), 2);

    // Pre-cancelled token fails fast.
    cancel.cancel();
    assert_eq!(
        preprocess_luma_bounded(
            GrayImageView {
                width,
                height,
                stride: width,
                luma: &img,
            },
            &cancel,
        ),
        Err(NeuroRuntimeError::Cancelled)
    );

    // Truncated small frame rejected fail-closed.
    let fresh = RuntimeCancelToken::new();
    assert_eq!(
        preprocess_luma_bounded(
            GrayImageView {
                width,
                height,
                stride: width,
                luma: &img[..100],
            },
            &fresh,
        ),
        Err(NeuroRuntimeError::TruncatedImageBuffer)
    );

    // > 2 MiB budget rejected fail-closed.
    let huge = vec![200u8; 2048 * 1025];
    assert_eq!(
        preprocess_luma_bounded(
            GrayImageView {
                width: 2048,
                height: 1025,
                stride: 2048,
                luma: &huge,
            },
            &fresh,
        ),
        Err(NeuroRuntimeError::ImageMemoryBudgetExceeded)
    );
}

#[test]
fn ambient_stt_compiles_cluster_slang_into_normalized_tokens() {
    let stt = SttTranscriptInput {
        epoch_session_gen: 3,
        role: NeuroRoleKind::Cashier,
        cluster: BusinessCluster::Sembako,
        transcript: "dua bks indomi, terus satu dus migor sama tiga gln air".to_owned(),
        confidence_bps: 9_100,
    };
    let prior = cluster_prior_pack(BusinessCluster::Sembako);
    let frame = compile_stt_transcript(&stt, &prior).expect("stt compiles");
    assert_eq!(frame.tokens.len(), 3);
    assert_eq!(frame.tokens[0].text, "2 bungkus indomie");
    assert_eq!(frame.tokens[1].text, "1 karton minyak goreng");
    assert_eq!(frame.tokens[0].source, SensorSourceKind::VoiceStt);

    let mut mock = MockSensorAdapter {
        next_ocr: Some(frame),
        next_stt: Some(stt),
    };
    let cancel = RuntimeCancelToken::new();
    assert_eq!(
        mock.capture_ocr_frame(&cancel).expect("ocr").tokens.len(),
        3
    );
    assert!(mock.capture_voice_transcript(&cancel).is_ok());
}

#[test]
fn bounded_fsm_enforces_single_slot_crash_loop_guard_and_epoch_reset() {
    let mut fsm = BoundedNeuroFsm::new(1).expect("init");
    let (_, tok) = fsm
        .start_sensor(NeuroRoleKind::Cashier, 100, 500)
        .expect("start sensor");
    assert_eq!(fsm.state(), NeuroFsmState::SensorActive);
    assert_eq!(
        fsm.start_sensor(NeuroRoleKind::Cashier, 110, 500)
            .unwrap_err(),
        NeuroRuntimeError::SlotBusy
    );
    assert_eq!(
        fsm.start_heavy(120, 5_000),
        Err(NeuroRuntimeError::InvalidFsmTransition)
    );
    fsm.drop_sensor_buffers().expect("drop sensor");
    fsm.start_heavy(125, 5_000).expect("start heavy");
    assert_eq!(fsm.state(), NeuroFsmState::HeavyActive);

    // 1st crash -> Evicted, still Active.
    assert_eq!(fsm.record_worker_crash(), NeuroOperatingMode::Active);
    assert!(tok.is_cancelled());
    fsm.acknowledge_eviction().expect("ack");

    // 2nd consecutive crash -> DegradedManualTier0 (0 ms fail-open).
    fsm.start_sensor(NeuroRoleKind::Cashier, 200, 500)
        .expect("s2");
    fsm.drop_sensor_buffers().expect("d2");
    assert_eq!(
        fsm.record_worker_crash(),
        NeuroOperatingMode::DegradedManualTier0
    );
    assert!(fsm.is_degraded_to_manual());
    fsm.acknowledge_eviction().expect("ack2");

    // Heavy now fails open immediately.
    fsm.start_sensor(NeuroRoleKind::Cashier, 300, 500)
        .expect("s3");
    fsm.drop_sensor_buffers().expect("d3");
    assert_eq!(
        fsm.start_heavy(310, 5_000),
        Err(NeuroRuntimeError::DegradedToManualMode)
    );

    // Session lock advances epoch and evicts cleanly while preserving crash-loop degradation.
    fsm.on_session_locked_or_epoch_change(2).expect("epoch 2");
    assert_eq!(fsm.state(), NeuroFsmState::Idle);
    assert_eq!(fsm.epoch_session_gen(), 2);
    assert!(fsm.is_degraded_to_manual());
}

#[test]
fn ipc_frame_roundtrip_tamper_detection_and_redacted_debug() {
    let frame = NeuroIpcFrame {
        op: NeuroIpcOp::RunTier0Parse,
        role: NeuroRoleKind::Owner,
        epoch_session_gen: 7,
        job_id: 99,
        payload: b"SENSITIVE_RAW_RECEIPT_TEXT".to_vec(),
    };
    let debug_str = format!("{frame:?}");
    assert!(!debug_str.contains("SENSITIVE_RAW_RECEIPT_TEXT"));

    let mut wire = encode_neuro_ipc_frame(&frame).expect("encode");
    let decoded = decode_neuro_ipc_frame(&wire).expect("decode");
    assert_eq!(decoded, frame);

    // Tamper role byte -> BLAKE3 mismatch.
    wire[6] = 1;
    assert_eq!(
        decode_neuro_ipc_frame(&wire),
        Err(NeuroRuntimeError::IpcIntegrityMismatch)
    );

    // Validate NormalizedBox bounds and OcrFrameInput fail-closed check.
    assert_eq!(
        NormalizedBox::new(9_500, 0, 600, 100),
        Err(NeuroRuntimeError::InvalidCoordinates)
    );
    let bad_frame = OcrFrameInput {
        epoch_session_gen: 0,
        role: NeuroRoleKind::Cashier,
        cluster: BusinessCluster::Ppob,
        tokens: vec![SensorOcrToken::validated(
            "token pln".to_owned(),
            NormalizedBox::new(0, 0, 1000, 500).expect("box"),
            9000,
            SensorSourceKind::OsOcr,
        )
        .expect("tok")],
        input_digest: [0u8; 32],
    };
    assert_eq!(
        bad_frame.validate(),
        Err(NeuroRuntimeError::InvalidEpochGeneration)
    );
}
