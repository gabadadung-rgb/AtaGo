//! Local bucket-valve error stays distinguishable from a locked vault (ADR-0142 decision 7).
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

use atago_client_engine::lan_bucket_build::LanBucketBuildError;
use atago_client_engine::lan_bucket_sync::{LanSyncError, LanSyncStoreError};
use atago_core::error::DomainError;

#[test]
fn bucket_too_large_maps_to_its_own_store_error() {
    assert_eq!(
        LanSyncStoreError::from(LanBucketBuildError::BucketTooLarge),
        LanSyncStoreError::BucketTooLarge
    );
}

#[test]
fn every_other_build_error_stays_unavailable() {
    for error in [
        LanBucketBuildError::InvalidRange,
        LanBucketBuildError::WindowTooWide,
        LanBucketBuildError::OutOfOrder,
        LanBucketBuildError::EnvelopeMismatch,
        LanBucketBuildError::Store(DomainError::DatabaseUnavailable),
    ] {
        assert_eq!(
            LanSyncStoreError::from(error),
            LanSyncStoreError::Unavailable
        );
    }
}

#[test]
fn valve_message_does_not_blame_the_vault_lock() {
    let valve = LanSyncError::Store(LanSyncStoreError::BucketTooLarge).to_string();
    let other = LanSyncError::Store(LanSyncStoreError::Unavailable).to_string();
    assert!(valve.contains("terlalu banyak"));
    assert!(!valve.contains("Buka kunci"));
    assert_ne!(valve, other);
}
