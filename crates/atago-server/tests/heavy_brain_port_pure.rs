use std::sync::Arc;

use atago_server::heavy_brain_error::HeavyBrainError;
use atago_server::heavy_brain_mock::{MockSimVlm, MOCK_SIM_VLM_PROVIDER_CODE};
use atago_server::heavy_brain_port::{HeavyBrainAdapterRegistry, HeavyBrainServerPort};
use atago_server::heavy_brain_types::{
    AiRawLineInput, HeavyBrainExtractCall, MAX_AI_REQUEST_BYTES, MAX_SINGLE_CROP_BYTES,
    MAX_TOTAL_CROP_BYTES,
};
use atago_server::payment_gateway_types::ServerRuntimeProfile;

#[test]
fn mock_sim_vlm_is_rejected_fail_closed_in_production_at_construction_and_registry() {
    assert_eq!(
        MockSimVlm::new(ServerRuntimeProfile::Production).unwrap_err(),
        HeavyBrainError::MockAdapterForbiddenInProduction
    );

    let mock = Arc::new(MockSimVlm::new(ServerRuntimeProfile::TestSimulation).expect("dev mock"));
    let mut prod_reg = HeavyBrainAdapterRegistry::new(ServerRuntimeProfile::Production);
    assert_eq!(
        prod_reg.register(Arc::clone(&mock) as Arc<dyn HeavyBrainServerPort>),
        Err(HeavyBrainError::MockAdapterForbiddenInProduction)
    );

    let mut dev_reg = HeavyBrainAdapterRegistry::new(ServerRuntimeProfile::TestSimulation);
    dev_reg
        .register(mock as Arc<dyn HeavyBrainServerPort>)
        .expect("dev register");
    assert_eq!(
        dev_reg.registered_providers(),
        vec![MOCK_SIM_VLM_PROVIDER_CODE]
    );
    let resolved = dev_reg
        .resolve(MOCK_SIM_VLM_PROVIDER_CODE)
        .expect("resolve");
    assert!(resolved.is_simulation_adapter());
}

#[test]
fn mock_sim_vlm_extracts_raw_lines_and_debug_redacts_receipt_text() {
    assert_eq!(MAX_AI_REQUEST_BYTES, 655_360);
    assert_eq!(MAX_SINGLE_CROP_BYTES, 131_072);
    assert_eq!(MAX_TOTAL_CROP_BYTES, 524_288);

    let mock = MockSimVlm::new(ServerRuntimeProfile::TestSimulation).expect("mock");
    let raw_line = AiRawLineInput {
        row_index: 0,
        item_text: "  Indomie   Goreng  ".to_owned(),
        qty_text: "2".to_owned(),
        uom_text: "bks".to_owned(),
        price_text: "Rp 3.500".to_owned(),
    };
    assert!(!format!("{raw_line:?}").contains("Indomie"));

    let call = HeavyBrainExtractCall {
        request_blake3: [0x11; 32],
        lines: &[raw_line],
        crops: &[],
        max_output_tokens: 512,
    };
    let out = mock.extract_lines(&call).expect("extract");
    assert_eq!(out.lines.len(), 1);
    assert_eq!(out.lines[0].item_text, "Indomie Goreng");
    assert_eq!(out.lines[0].price_text, "3.500");
    assert!(!format!("{:?}", out.lines[0]).contains("Indomie"));
}
