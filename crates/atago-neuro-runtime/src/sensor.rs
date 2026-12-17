//! Platform-neutral OS sensor adapter contracts for OCR `(x, y)` and ambient STT (ADR-0173).

use atago_neuro_core::{BusinessCluster, NeuroRoleKind};

use crate::cancel::RuntimeCancelToken;
use crate::constants::{
    CONFIDENCE_BPS_MAX, COORD_SCALE, MAX_OCR_TOKENS_PER_FRAME, MAX_OCR_TOKEN_TEXT_BYTES,
    MAX_STT_TRANSCRIPT_BYTES,
};
use crate::error::NeuroRuntimeError;

/// Origin sensor kind for a normalized input token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SensorSourceKind {
    OsOcr,
    VoiceStt,
    Barcode,
}

/// Normalized integer bounding box in `0..=10_000` space (zero floating-point values).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NormalizedBox {
    x: u16,
    y: u16,
    w: u16,
    h: u16,
}

impl NormalizedBox {
    /// Constructs a validated bounding box strictly inside `0..=10_000`.
    pub fn new(x: u16, y: u16, w: u16, h: u16) -> Result<Self, NeuroRuntimeError> {
        if w == 0 || h == 0 {
            return Err(NeuroRuntimeError::InvalidCoordinates);
        }
        let x_end = x
            .checked_add(w)
            .ok_or(NeuroRuntimeError::InvalidCoordinates)?;
        let y_end = y
            .checked_add(h)
            .ok_or(NeuroRuntimeError::InvalidCoordinates)?;
        if x_end > COORD_SCALE || y_end > COORD_SCALE {
            return Err(NeuroRuntimeError::InvalidCoordinates);
        }
        Ok(Self { x, y, w, h })
    }

    pub const fn x(self) -> u16 {
        self.x
    }

    pub const fn y(self) -> u16 {
        self.y
    }

    pub const fn w(self) -> u16 {
        self.w
    }

    pub const fn h(self) -> u16 {
        self.h
    }
}

/// Single validated token captured from ML Kit Android, Apple Vision iOS, or ambient STT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensorOcrToken {
    pub text: String,
    pub bbox: NormalizedBox,
    pub confidence_bps: u16,
    pub source: SensorSourceKind,
}

impl SensorOcrToken {
    /// Validates token text length, confidence bounds, and control characters.
    pub fn validated(
        text: String,
        bbox: NormalizedBox,
        confidence_bps: u16,
        source: SensorSourceKind,
    ) -> Result<Self, NeuroRuntimeError> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(NeuroRuntimeError::EmptySensorInput);
        }
        if trimmed.len() > MAX_OCR_TOKEN_TEXT_BYTES {
            return Err(NeuroRuntimeError::TokenTextTooLong);
        }
        if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(NeuroRuntimeError::InvalidTranscriptControlChar);
        }
        if confidence_bps > CONFIDENCE_BPS_MAX {
            return Err(NeuroRuntimeError::InvalidConfidenceBps);
        }
        Ok(Self {
            text: trimmed.to_owned(),
            bbox,
            confidence_bps,
            source,
        })
    }
}

/// Role-scoped OCR token frame bound to an active session generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcrFrameInput {
    pub epoch_session_gen: u64,
    pub role: NeuroRoleKind,
    pub cluster: BusinessCluster,
    pub tokens: Vec<SensorOcrToken>,
    pub input_digest: [u8; 32],
}

impl OcrFrameInput {
    /// Enforces hard frame bounds before forwarding into `atago-neuro-core`.
    pub fn validate(&self) -> Result<(), NeuroRuntimeError> {
        if self.epoch_session_gen == 0 {
            return Err(NeuroRuntimeError::InvalidEpochGeneration);
        }
        if self.tokens.is_empty() {
            return Err(NeuroRuntimeError::EmptySensorInput);
        }
        if self.tokens.len() > MAX_OCR_TOKENS_PER_FRAME {
            return Err(NeuroRuntimeError::TooManyTokens);
        }
        for tok in &self.tokens {
            if tok.text.is_empty() || tok.text.len() > MAX_OCR_TOKEN_TEXT_BYTES {
                return Err(NeuroRuntimeError::TokenTextTooLong);
            }
            if tok.confidence_bps > CONFIDENCE_BPS_MAX {
                return Err(NeuroRuntimeError::InvalidConfidenceBps);
            }
        }
        Ok(())
    }
}

/// Role-scoped voice transcript captured by OS speech recognition for Zero-UI Ambient input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SttTranscriptInput {
    pub epoch_session_gen: u64,
    pub role: NeuroRoleKind,
    pub cluster: BusinessCluster,
    pub transcript: String,
    pub confidence_bps: u16,
}

impl SttTranscriptInput {
    /// Validates epoch generation, transcript length, confidence, and control bytes.
    pub fn validate(&self) -> Result<(), NeuroRuntimeError> {
        if self.epoch_session_gen == 0 {
            return Err(NeuroRuntimeError::InvalidEpochGeneration);
        }
        if self.confidence_bps > CONFIDENCE_BPS_MAX {
            return Err(NeuroRuntimeError::InvalidConfidenceBps);
        }
        if self.transcript.len() > MAX_STT_TRANSCRIPT_BYTES {
            return Err(NeuroRuntimeError::TranscriptTooLong);
        }
        if self.transcript.trim().is_empty() {
            return Err(NeuroRuntimeError::EmptySensorInput);
        }
        if self
            .transcript
            .bytes()
            .any(|b| (b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t') || b == 0x7f)
        {
            return Err(NeuroRuntimeError::InvalidTranscriptControlChar);
        }
        Ok(())
    }
}

/// Platform-neutral sensor port implemented by Android ML Kit, Apple Vision, or Desktop HAL.
pub trait SensorAdapter {
    fn capture_ocr_frame(
        &mut self,
        cancel: &RuntimeCancelToken,
    ) -> Result<OcrFrameInput, NeuroRuntimeError>;

    fn capture_voice_transcript(
        &mut self,
        cancel: &RuntimeCancelToken,
    ) -> Result<SttTranscriptInput, NeuroRuntimeError>;
}

/// Deterministic in-memory sensor adapter for unit tests and `atago-sim`.
#[derive(Debug, Clone, Default)]
pub struct MockSensorAdapter {
    pub next_ocr: Option<OcrFrameInput>,
    pub next_stt: Option<SttTranscriptInput>,
}

impl SensorAdapter for MockSensorAdapter {
    fn capture_ocr_frame(
        &mut self,
        cancel: &RuntimeCancelToken,
    ) -> Result<OcrFrameInput, NeuroRuntimeError> {
        if cancel.is_cancelled() {
            return Err(NeuroRuntimeError::Cancelled);
        }
        let frame = self
            .next_ocr
            .take()
            .ok_or(NeuroRuntimeError::SensorUnavailable)?;
        frame.validate()?;
        Ok(frame)
    }

    fn capture_voice_transcript(
        &mut self,
        cancel: &RuntimeCancelToken,
    ) -> Result<SttTranscriptInput, NeuroRuntimeError> {
        if cancel.is_cancelled() {
            return Err(NeuroRuntimeError::Cancelled);
        }
        let stt = self
            .next_stt
            .take()
            .ok_or(NeuroRuntimeError::SensorUnavailable)?;
        stt.validate()?;
        Ok(stt)
    }
}
