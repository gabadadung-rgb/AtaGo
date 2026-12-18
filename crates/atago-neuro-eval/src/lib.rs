//! AtaGO deterministic golden benchmark harness for `atago-neuro` (`13A-delta`, ADR-0172).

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

pub mod catalog;
pub mod corpus_adversarial;
pub mod corpus_noisy;
pub mod corpus_printed;
pub mod corpus_security;
pub mod corpus_slang;
pub mod runner;
pub mod runtime_eval;
pub mod types;

pub use runner::{build_golden_corpus, run_golden_benchmark};
pub use runtime_eval::{run_runtime_13b_eval, Runtime13bEvalReport};
pub use types::{
    verify_dod_thresholds, AdversarialProbe, BusinessCluster, EvalCase, EvalCaseKind, EvalCategory,
    EvalExpected, EvalGateFailure, EvalRoleTarget, EvalSummaryReport, LayoutAndRouteInput,
    SecurityProbe, MIN_PRINTED_MATH_EXACT_BPS, NEURO_EVAL_MIN_BENCHMARK_CASES,
};
