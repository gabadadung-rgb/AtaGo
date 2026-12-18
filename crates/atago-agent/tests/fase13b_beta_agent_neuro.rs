use atago_agent::neuro_ipc::{serialize_neuro_draft_json, serialize_neuro_status_json};
use atago_client_engine::{NeuroDraftKind, NeuroDraftView, NeuroRuntimeStatusView};
use atago_neuro_runtime::{NeuroFsmState, NeuroOperatingMode};

#[test]
fn agent_neuro_json_serializers_are_deterministic_and_zero_hpp() {
    let status = NeuroRuntimeStatusView {
        fsm_state: NeuroFsmState::Idle,
        operating_mode: NeuroOperatingMode::Active,
        epoch_session_gen: 3,
        consecutive_crashes: 0,
        degraded_to_manual: false,
    };
    let s_json = serialize_neuro_status_json(&status);
    assert!(s_json.contains("\"epoch_session_gen\":3"));
    assert!(s_json.contains("\"degraded_to_manual\":false"));

    let draft = NeuroDraftView {
        draft_id: [0xABu8; 16],
        kind: NeuroDraftKind::SaleCart,
        epoch_session_gen: 3,
        requires_owner_role: false,
        supplier_label: None,
        lines: Vec::new(),
        holes: Vec::new(),
        grand_total_minor: 15_000,
        confirmed: false,
    };
    let d_json = serialize_neuro_draft_json(&draft);
    assert!(d_json.contains("\"kind\":\"SALE_CART\""));
    assert!(d_json.contains("\"grand_total_minor\":15000"));
    assert!(!d_json.contains("cost_price"));
    assert!(!d_json.contains("margin"));
}
