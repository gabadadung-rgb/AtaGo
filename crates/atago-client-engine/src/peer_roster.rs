//! Store roster freshness evaluation and UI view state (`ADR-0143`).
//!
//! Freshness limits only gate incoming LAN peer ingestion (`30d` standard with `14d`/`21d` soft
//! warnings; `14d` high-value with `7d` soft warning). Local cashier sales are NEVER blocked.

pub use atago_vault_sql::peer_roster::{
    RosterActorEntry, RosterCertEntry, RosterDeviceEntry, RosterOwnerKey, RosterOwnerKeyStatus,
    RosterSaveOutcome, StoreRiskTier, StoreRosterSnapshot, StoredStoreRoster,
    STORE_ROSTER_SCHEMA_V1,
};

use crate::constants::{
    HIGH_VALUE_ROSTER_MAX_AGE_DAYS, HIGH_VALUE_ROSTER_SOFT_WARN_DAYS, MICROS_PER_DAY,
    STANDARD_ROSTER_MAX_AGE_DAYS, STANDARD_ROSTER_SOFT_WARN_STAGE1_DAYS,
    STANDARD_ROSTER_SOFT_WARN_STAGE2_DAYS,
};

/// Graduated freshness classification of the cached store roster (`ADR-0143`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RosterFreshnessLevel {
    #[default]
    NotLoaded,
    Fresh,
    SoftWarningStage1,
    SoftWarningStage2,
    ExpiredLanSyncBlocked,
}

/// Cashier-safe status view of cached store roster freshness exposed via [`crate::AppViewState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterStatusView {
    pub loaded: bool,
    pub roster_seq: Option<u64>,
    pub store_tier: Option<StoreRiskTier>,
    pub age_days: Option<u64>,
    pub level: RosterFreshnessLevel,
    pub lan_peer_sync_allowed: bool,
    pub local_sales_allowed: bool,
    pub user_notice: Option<String>,
}

impl Default for RosterStatusView {
    fn default() -> Self {
        Self {
            loaded: false,
            roster_seq: None,
            store_tier: None,
            age_days: None,
            level: RosterFreshnessLevel::NotLoaded,
            lan_peer_sync_allowed: false,
            local_sales_allowed: true,
            user_notice: None,
        }
    }
}

/// Evaluates whether LAN peer ingestion is permitted at `now_us`. Local cashier sales always stay allowed.
pub fn evaluate_roster_freshness(
    stored: Option<&StoredStoreRoster>,
    now_us: i64,
) -> RosterStatusView {
    let Some(roster) = stored else {
        return RosterStatusView::default();
    };
    let elapsed_us = now_us
        .saturating_sub(roster.snapshot.issued_at_micros)
        .max(0);
    let age_days = u64::try_from(elapsed_us / MICROS_PER_DAY).unwrap_or(u64::MAX);
    let (level, lan_peer_sync_allowed, user_notice) = match roster.snapshot.store_tier {
        StoreRiskTier::Standard => classify_standard(age_days),
        StoreRiskTier::HighValue => classify_high_value(age_days),
    };
    RosterStatusView {
        loaded: true,
        roster_seq: Some(roster.snapshot.roster_seq),
        store_tier: Some(roster.snapshot.store_tier),
        age_days: Some(age_days),
        level,
        lan_peer_sync_allowed,
        local_sales_allowed: true,
        user_notice,
    }
}

fn classify_standard(age_days: u64) -> (RosterFreshnessLevel, bool, Option<String>) {
    if age_days >= STANDARD_ROSTER_MAX_AGE_DAYS {
        (
            RosterFreshnessLevel::ExpiredLanSyncBlocked,
            false,
            Some(
                "Daftar perangkat toko sudah melewati batas 30 hari. Sinkronisasi LAN antar kasir ditahan sementara sampai terhubung ke internet, tetapi kasir lokal tetap dapat berjualan normal."
                    .to_owned(),
            ),
        )
    } else if age_days >= STANDARD_ROSTER_SOFT_WARN_STAGE2_DAYS {
        (
            RosterFreshnessLevel::SoftWarningStage2,
            true,
            Some(
                "Daftar perangkat toko sudah 21 hari belum diperbarui. Silakan sambungkan ke internet bila sempat; kasir dan sinkronisasi LAN masih berjalan."
                    .to_owned(),
            ),
        )
    } else if age_days >= STANDARD_ROSTER_SOFT_WARN_STAGE1_DAYS {
        (
            RosterFreshnessLevel::SoftWarningStage1,
            true,
            Some(
                "Daftar perangkat toko sudah 14 hari belum diperbarui. Kasir dan sinkronisasi LAN masih berjalan normal."
                    .to_owned(),
            ),
        )
    } else {
        (RosterFreshnessLevel::Fresh, true, None)
    }
}

fn classify_high_value(age_days: u64) -> (RosterFreshnessLevel, bool, Option<String>) {
    if age_days >= HIGH_VALUE_ROSTER_MAX_AGE_DAYS {
        (
            RosterFreshnessLevel::ExpiredLanSyncBlocked,
            false,
            Some(
                "Daftar perangkat toko bernilai tinggi sudah melewati batas 14 hari. Sinkronisasi LAN antar kasir ditahan sementara sampai terhubung ke internet, tetapi kasir lokal tetap dapat berjualan normal."
                    .to_owned(),
            ),
        )
    } else if age_days >= HIGH_VALUE_ROSTER_SOFT_WARN_DAYS {
        (
            RosterFreshnessLevel::SoftWarningStage1,
            true,
            Some(
                "Daftar perangkat toko bernilai tinggi sudah 7 hari belum diperbarui. Kasir dan sinkronisasi LAN masih berjalan normal."
                    .to_owned(),
            ),
        )
    } else {
        (RosterFreshnessLevel::Fresh, true, None)
    }
}
