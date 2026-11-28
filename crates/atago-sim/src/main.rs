//! Deterministic simulator CLI (`atago-sim --seed <u64>`).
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

use atago_sim::error::SimError;
use atago_sim::scenarios::run_all_with_seed;

const DEFAULT_SEED: u64 = 42;

fn parse_seed<I: Iterator<Item = String>>(mut args: I) -> Result<u64, SimError> {
    let _bin = args.next();
    let mut seed = DEFAULT_SEED;
    while let Some(flag) = args.next() {
        if flag == "--seed" {
            let val = args
                .next()
                .ok_or_else(|| SimError::InvalidArg("--seed requires u64 value".into()))?;
            seed = val.parse::<u64>().map_err(|_| {
                SimError::InvalidArg("seed must be an unsigned 64-bit integer".into())
            })?;
        } else {
            return Err(SimError::InvalidArg(format!("unknown argument: {flag}")));
        }
    }
    Ok(seed)
}

fn hex_digest(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn main() -> ExitCode {
    let seed = match parse_seed(std::env::args()) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("ERR atago-sim: {err}");
            return ExitCode::from(2);
        }
    };
    match run_all_with_seed(seed) {
        Ok(summary) => {
            println!(
                "OK atago-sim seed={} scenarios=21 ledger_events={} retries={} digest={}",
                summary.seed,
                summary.ledger_events,
                summary.chain_fork_retries,
                hex_digest(summary.digest.as_bytes()),
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("FAIL atago-sim: {err}");
            ExitCode::FAILURE
        }
    }
}
