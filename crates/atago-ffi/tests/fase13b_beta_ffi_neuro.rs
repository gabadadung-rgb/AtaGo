use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use atago_client_engine::{
    NeuroDraftKind, NeuroDraftLineView, NeuroDraftView, NeuroRuntimeStatusView,
};
use atago_ffi::neuro_convert::{neuro_draft_to_ffi, neuro_runtime_status_to_ffi};
use atago_ffi::types::{FfiEngineEvent, FfiProtectionLevel, FfiSessionLockReason};
use atago_ffi::{FfiEngineHandle, FfiEngineObserver};
use atago_neuro_core::{CropBbox, SourceTier};
use atago_neuro_runtime::{NeuroFsmState, NeuroOperatingMode};

struct NullObserver;
impl FfiEngineObserver for NullObserver {
    fn on_event(&self, _event: FfiEngineEvent) {}
}

#[test]
fn ffi_neuro_conversion_and_session_lock_clear_draft_with_zero_hpp() {
    let status = NeuroRuntimeStatusView {
        fsm_state: NeuroFsmState::Evicted,
        operating_mode: NeuroOperatingMode::DegradedManualTier0,
        epoch_session_gen: 4,
        consecutive_crashes: 2,
        degraded_to_manual: true,
    };
    let ffi_status = neuro_runtime_status_to_ffi(status);
    assert!(ffi_status.degraded_to_manual);
    assert_eq!(ffi_status.epoch_session_gen, 4);

    let draft = NeuroDraftView {
        draft_id: [0x12u8; 16],
        kind: NeuroDraftKind::SaleCart,
        epoch_session_gen: 1,
        requires_owner_role: false,
        supplier_label: None,
        lines: vec![NeuroDraftLineView {
            item_id: Some([0x34u8; 16]),
            unmapped_suggested_name: None,
            qty_scaled: 10_000,
            uom_code: "pcs".to_owned(),
            unit_price_minor: 5_000,
            line_discount_minor: 0,
            line_total_minor: 5_000,
            needs_attention: false,
            bbox: CropBbox::new(10, 20, 300, 400).expect("bbox"),
            source_tier: SourceTier::Tier0Exact,
            confidence_bps: 9_900,
        }],
        holes: Vec::new(),
        grand_total_minor: 5_000,
        confirmed: false,
    };
    let ffi_draft = neuro_draft_to_ffi(&draft);
    assert_eq!(ffi_draft.grand_total_minor, 5_000);
    assert_eq!(ffi_draft.lines.len(), 1);

    let handle = FfiEngineHandle::new(
        "Warung FFI".to_owned(),
        "0123456789abcdef0123456789abcdef".to_owned(),
        FfiProtectionLevel::Hardware,
        Arc::new(NullObserver),
    )
    .expect("handle");
    assert!(handle.stage_neuro_draft_preview(ffi_draft).is_err());
    handle
        .lock_session(FfiSessionLockReason::ShiftChange)
        .expect("lock");
    assert!(handle.active_neuro_draft().expect("get").is_none());
}

#[test]
fn r2_zero_hpp_guard_for_ffi_and_agent_neuro_sources() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let crates_dir = manifest_dir.parent().expect("crates dir");
    let forbidden = [
        "opening_cost_minor",
        "cost_price_minor",
        "margin_minor",
        "payout_minor",
        "OwnerCostEntry",
        "biller_cost_minor",
    ];
    let files = [
        crates_dir.join("atago-ffi/src/neuro_types.rs"),
        crates_dir.join("atago-ffi/src/neuro_convert.rs"),
        crates_dir.join("atago-agent/src/neuro_ipc.rs"),
    ];
    for path in files {
        let src = fs::read_to_string(&path).expect("read src");
        for tok in forbidden {
            assert!(
                !src.contains(tok),
                "Zero-HPP violation: forbidden `{tok}` found in {}",
                path.display()
            );
        }
    }
}
