//! Thin binary entrypoint for `atago-server` (SAD 2, 7.1; ADR-0113).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::float_arithmetic,
    clippy::fallible_impl_from
)]

use std::io;
use std::process::ExitCode;

use atago_server::cli::run_server_main;

fn main() -> ExitCode {
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    let code = run_server_main(std::env::args().skip(1), &mut stdout, &mut stderr);
    ExitCode::from(code)
}
