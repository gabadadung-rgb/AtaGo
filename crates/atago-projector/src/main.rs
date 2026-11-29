//! Thin binary entrypoint for `atago-projector` (SAD 7.5, ADR-0121).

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

use std::io;
use std::process::ExitCode;

use atago_projector::cli::run_projector_main;

fn main() -> ExitCode {
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    let code = run_projector_main(std::env::args().skip(1), &mut stdout, &mut stderr);
    ExitCode::from(code)
}
