//! AtaGO isolated `:neuro` runtime contracts (`13B`, ADR-0173).
//!
//! Strictly pure safe Rust, zero floating-point arithmetic, zero `atago-core`, zero `openssl`,
//! and zero `tokio` dependencies.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::fallible_impl_from
)]

pub mod ambient_stt;
pub mod cancel;
pub mod constants;
pub mod error;
pub mod fsm;
pub mod ipc_frame;
pub mod pii_redactor;
mod pii_wire;
pub mod preprocess;
pub mod sandbox;
pub mod sensor;

pub use ambient_stt::compile_stt_transcript;
pub use cancel::RuntimeCancelToken;
pub use error::NeuroRuntimeError;
pub use fsm::{BoundedNeuroFsm, FsmJobMetadata, NeuroFsmState, NeuroOperatingMode};
pub use ipc_frame::{decode_neuro_ipc_frame, encode_neuro_ipc_frame, NeuroIpcFrame, NeuroIpcOp};
pub use pii_redactor::{
    build_allowlist_redaction_preview, confirm_vlm_payload, BoundedRedactedCrop,
    ConfirmedCloudVlmPayload, ReceiptZoneInput, ReceiptZoneRow, RedactedLinePayload,
    RedactionPreview,
};
pub use preprocess::{preprocess_luma_bounded, GrayImageView, PreprocessedLuma, RowBand};
pub use sandbox::{
    InProcessSimSandboxWorker, NeuroSandboxSupervisor, NeuroSandboxWorker, SandboxPrivilegeSpec,
    SandboxResponse, WorkerFaultKind, NEURO_SANDBOX_PROCESS_NAME,
};
pub use sensor::{
    MockSensorAdapter, NormalizedBox, OcrFrameInput, SensorAdapter, SensorOcrToken,
    SensorSourceKind, SttTranscriptInput,
};
