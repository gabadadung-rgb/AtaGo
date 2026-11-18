//! Guard: tests of admit() run only with the `foundation-ed25519` feature (ADR-0031).
//! Without it, `cargo test` would pass while skipping every admit() test.

#[cfg(not(feature = "foundation-ed25519"))]
compile_error!("Run tests with: --features foundation-ed25519 (ADR-0031)");

#[cfg(feature = "foundation-ed25519")]
#[test]
fn the_foundation_profile_feature_is_enabled() {}
