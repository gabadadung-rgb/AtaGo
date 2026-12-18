//! Deterministic simulation adapter (`MockSimVlm`) for dev/test/sim, strictly rejected on
//! `ServerRuntimeProfile::Production` (ADR-0173).

use crate::heavy_brain_error::HeavyBrainError;
use crate::heavy_brain_port::HeavyBrainServerPort;
use crate::heavy_brain_types::{
    validate_ai_text_field, AiExtractedLine, HeavyBrainExtractCall, HeavyBrainExtractOutput,
    MAX_AI_LINES,
};
use crate::payment_gateway_types::ServerRuntimeProfile;

/// Canonical provider code for the deterministic simulation VLM adapter.
pub const MOCK_SIM_VLM_PROVIDER_CODE: &str = "mock_sim_vlm";

const TOKENS_PER_EXTRACTED_LINE: u32 = 24;
const TOKENS_PER_CROP_HINT: u32 = 16;

/// Deterministic offline simulation Cloud VLM adapter (forbidden in Production).
#[derive(Debug, Clone)]
pub struct MockSimVlm {
    forced_output_tokens: Option<u32>,
}

impl MockSimVlm {
    /// Creates a `MockSimVlm` instance, refusing `ServerRuntimeProfile::Production` fail-closed.
    pub fn new(profile: ServerRuntimeProfile) -> Result<Self, HeavyBrainError> {
        if profile.is_production() {
            return Err(HeavyBrainError::MockAdapterForbiddenInProduction);
        }
        Ok(Self {
            forced_output_tokens: None,
        })
    }

    /// Configures a deterministic simulated `output_tokens` count for token-budget failure tests.
    pub fn with_forced_output_tokens(mut self, tokens: u32) -> Self {
        self.forced_output_tokens = Some(tokens);
        self
    }
}

fn normalize_spaces(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<&str>>().join(" ")
}

fn normalize_numeric_text(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_digit() || matches!(c, '.' | ','))
        .collect();
    if cleaned.is_empty() {
        raw.trim().to_owned()
    } else {
        cleaned
    }
}

impl HeavyBrainServerPort for MockSimVlm {
    fn provider_code(&self) -> &'static str {
        MOCK_SIM_VLM_PROVIDER_CODE
    }

    fn is_simulation_adapter(&self) -> bool {
        true
    }

    fn extract_lines(
        &self,
        call: &HeavyBrainExtractCall<'_>,
    ) -> Result<HeavyBrainExtractOutput, HeavyBrainError> {
        if call.lines.len() > MAX_AI_LINES {
            return Err(HeavyBrainError::InvalidField { field: "lines" });
        }
        let mut extracted = Vec::with_capacity(call.lines.len().max(call.crops.len()));
        for row in call.lines {
            let item_text = normalize_spaces(&row.item_text);
            let qty_text = normalize_numeric_text(&row.qty_text);
            let uom_text = normalize_spaces(&row.uom_text);
            let price_text = normalize_numeric_text(&row.price_text);
            validate_ai_text_field(&item_text, "item_text")?;
            validate_ai_text_field(&qty_text, "qty_text")?;
            validate_ai_text_field(&uom_text, "uom_text")?;
            validate_ai_text_field(&price_text, "price_text")?;
            extracted.push(AiExtractedLine {
                row_index: row.row_index,
                item_text,
                qty_text,
                uom_text,
                price_text,
                confidence_bps: 9_400,
            });
        }
        if extracted.is_empty() {
            for (idx, crop) in call.crops.iter().enumerate() {
                let row_index = u16::try_from(idx).unwrap_or(u16::MAX);
                extracted.push(AiExtractedLine {
                    row_index,
                    item_text: format!("CROP_HOLE_{}", crop.hole_id),
                    qty_text: "1".to_owned(),
                    uom_text: "pcs".to_owned(),
                    price_text: "0".to_owned(),
                    confidence_bps: 8_200,
                });
            }
        }
        let default_tokens = u32::try_from(extracted.len())
            .unwrap_or(u32::MAX)
            .saturating_mul(TOKENS_PER_EXTRACTED_LINE)
            .saturating_add(
                u32::try_from(call.crops.len())
                    .unwrap_or(u32::MAX)
                    .saturating_mul(TOKENS_PER_CROP_HINT),
            )
            .max(1);
        let output_tokens = self.forced_output_tokens.unwrap_or(default_tokens);
        Ok(HeavyBrainExtractOutput {
            lines: extracted,
            output_tokens,
        })
    }
}
