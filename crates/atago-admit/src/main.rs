//! Entry point for the `atago-admit` worker binary (Step 6G-4, ADR-0100, ADR-0101).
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

use std::process::ExitCode;

use atago_admit::cli::run_main;

fn main() -> ExitCode {
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    let code = run_main(std::env::args(), &mut stdout, &mut stderr);
    ExitCode::from(code)
}
