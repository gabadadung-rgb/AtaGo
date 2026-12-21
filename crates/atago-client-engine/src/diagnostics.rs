//! Actionable Indonesian operational diagnostics (`SAD §6.2 #5`, `D4`, `RFC vault-recovery-v1 §7.4`).
//!
//! Translates internal engine/outbox states (`NEEDS_RECOVERY`, `QUARANTINE`,
//! `PENDING_CAUSAL`, `oversell_flag`, `SYNC_OVERDUE`) into concise neutral Indonesian guidance with
//! exactly one recovery action, never exposing raw technical codes or HPP data.

use atago_core::clock_drift_check::OfflinePolicy;
use atago_vault_sql::vault_recovery_sql::{
    SyncOverdueScan, SYNC_OVERDUE_OVERDUE_PCT, SYNC_OVERDUE_URGENT_PCT, SYNC_OVERDUE_WARNING_PCT,
};

/// Categorized operational alert surfaced on [`crate::AppViewState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationalAlertKind {
    QueueRecoveryNeeded,
    OwnerReviewQuarantine,
    PendingCausalReversal,
    StockOversellDetected,
    TenderSagaTakeoverNeeded,
    PinBackoffActive,
    SyncOverdue,
}

/// Non-blocking `SYNC_OVERDUE` severity tiers (`RFC vault-recovery-v1 §7.4`, `D9`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncOverdueSeverity {
    Warning,
    Urgent,
    Overdue,
}

/// Evaluated non-blocking `SYNC_OVERDUE` status (integer-only, Zero-HPP).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncOverdueStatus {
    pub severity: SyncOverdueSeverity,
    pub notify_owner_recommended: bool,
    pub oldest_strict_lww_age_us: Option<u64>,
    pub oldest_offline_pos_age_us: Option<u64>,
}

/// Single structured recovery action paired with an [`OperationalAlertView`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryActionKind {
    ResignOrAbandonRecovery,
    NotifyOwnerForReview,
    SyncNow,
    ScheduleStockCheck,
    TakeoverTenderSaga,
    WaitForPinBackoff,
}

/// Raw counts collected by the engine before mapping into cashier-safe alerts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OperationalAlertCounts {
    pub recovery_needed_count: usize,
    pub quarantine_count: usize,
    pub pending_causal_count: usize,
    pub oversell_item_count: usize,
}

/// Neutral Indonesian operational status item rendered by thin cashier UIs (Zero-HPP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationalAlertView {
    pub kind: OperationalAlertKind,
    pub title: String,
    pub message: String,
    pub action: RecoveryActionKind,
    pub action_label: String,
    pub affected_count: usize,
}

/// Builds prioritized cashier-safe operational alerts from raw engine counts.
pub fn build_operational_alerts(counts: OperationalAlertCounts) -> Vec<OperationalAlertView> {
    let mut alerts = Vec::with_capacity(4);
    if counts.recovery_needed_count > 0 {
        alerts.push(OperationalAlertView {
            kind: OperationalAlertKind::QueueRecoveryNeeded,
            title: "Antrean transaksi perlu diselaraskan".to_owned(),
            message:
                "Antrean transaksi perlu diselaraskan ulang sebelum transaksi baru dapat dicatat."
                    .to_owned(),
            action: RecoveryActionKind::ResignOrAbandonRecovery,
            action_label: "Selesaikan pemulihan antrean".to_owned(),
            affected_count: counts.recovery_needed_count,
        });
    }
    if counts.quarantine_count > 0 {
        alerts.push(OperationalAlertView {
            kind: OperationalAlertKind::OwnerReviewQuarantine,
            title: "Menunggu pemeriksaan pemilik".to_owned(),
            message: "Sebagian transaksi sedang menunggu pemeriksaan pemilik toko.".to_owned(),
            action: RecoveryActionKind::NotifyOwnerForReview,
            action_label: "Beri tahu pemilik untuk pemeriksaan".to_owned(),
            affected_count: counts.quarantine_count,
        });
    }
    if counts.pending_causal_count > 0 {
        alerts.push(OperationalAlertView {
            kind: OperationalAlertKind::PendingCausalReversal,
            title: "Pembatalan menunggu transaksi asal".to_owned(),
            message: "Pembatalan menunggu transaksi asalnya selesai terkirim ke server.".to_owned(),
            action: RecoveryActionKind::SyncNow,
            action_label: "Sinkronkan sekarang".to_owned(),
            affected_count: counts.pending_causal_count,
        });
    }
    if counts.oversell_item_count > 0 {
        alerts.push(OperationalAlertView {
            kind: OperationalAlertKind::StockOversellDetected,
            title: "Stok tercatat kurang dari penjualan".to_owned(),
            message: "Jumlah stok tercatat kurang dari barang terjual.".to_owned(),
            action: RecoveryActionKind::ScheduleStockCheck,
            action_label: "Tandai untuk cek stok fisik".to_owned(),
            affected_count: counts.oversell_item_count,
        });
    }
    alerts
}

/// Appends a neutral Indonesian alert when claimable cross-shift `TenderSaga` rows exist.
pub fn append_claimable_saga_alert(alerts: &mut Vec<OperationalAlertView>, claimable_count: usize) {
    if claimable_count == 0 {
        return;
    }
    alerts.push(OperationalAlertView {
        kind: OperationalAlertKind::TenderSagaTakeoverNeeded,
        title: "Transaksi pembayaran bertahap perlu pengambilalihan".to_owned(),
        message: "Terdapat transaksi pembayaran bertahap dari shift sebelumnya dengan dana eksternal tertangkap yang memerlukan pengambilalihan supervisor.".to_owned(),
        action: RecoveryActionKind::TakeoverTenderSaga,
        action_label: "Ambil alih transaksi dengan persetujuan supervisor".to_owned(),
        affected_count: claimable_count,
    });
}

/// Builds a neutral Indonesian backoff alert (Zero-HPP, never exposes slot count or other actors).
pub fn build_pin_backoff_alert(remaining_ms: u64) -> OperationalAlertView {
    let remaining_secs = remaining_ms.saturating_add(999) / 1_000;
    OperationalAlertView {
        kind: OperationalAlertKind::PinBackoffActive,
        title: "Percobaan PIN dijeda sementara".to_owned(),
        message: format!(
            "Silakan tunggu sekitar {remaining_secs} detik sebelum mencoba membuka kunci lagi."
        ),
        action: RecoveryActionKind::WaitForPinBackoff,
        action_label: "Tunggu hingga jeda selesai".to_owned(),
        affected_count: 1,
    }
}

/// Pure evaluation of [`SyncOverdueScan`] against [`OfflinePolicy`] (`RFC §7.4`, integer-only).
pub fn evaluate_sync_overdue_status(
    scan: SyncOverdueScan,
    offline_policy: OfflinePolicy,
) -> Option<SyncOverdueStatus> {
    let threshold = scan.highest_threshold_pct(offline_policy)?;
    let (severity, notify_owner_recommended) = match threshold {
        SYNC_OVERDUE_OVERDUE_PCT => (SyncOverdueSeverity::Overdue, true),
        SYNC_OVERDUE_URGENT_PCT => (SyncOverdueSeverity::Urgent, true),
        SYNC_OVERDUE_WARNING_PCT => (SyncOverdueSeverity::Warning, false),
        _ => return None,
    };
    Some(SyncOverdueStatus {
        severity,
        notify_owner_recommended,
        oldest_strict_lww_age_us: scan.oldest_strict_lww_age_us,
        oldest_offline_pos_age_us: scan.oldest_offline_pos_age_us,
    })
}

/// Maps a [`SyncOverdueStatus`] into a non-blocking neutral Indonesian alert (`RFC §7.4`).
pub fn build_sync_overdue_alert(status: SyncOverdueStatus) -> OperationalAlertView {
    let (title, message) = match status.severity {
        SyncOverdueSeverity::Warning => (
            "Sinkronisasi disarankan",
            "Sebagian catatan belum terkirim. Sambungkan internet atau sinkronkan lewat LAN saat sempat.",
        ),
        SyncOverdueSeverity::Urgent => (
            "Sinkronisasi segera diperlukan",
            "Catatan transaksi mendekati batas waktu tunggu. Mohon sambungkan internet atau beri tahu pemilik toko.",
        ),
        SyncOverdueSeverity::Overdue => (
            "Batas waktu sinkronisasi terlewati",
            "Catatan tidak hilang dan tetap tersimpan. Saat terkirim nanti, catatan akan menunggu peninjauan pemilik toko.",
        ),
    };
    OperationalAlertView {
        kind: OperationalAlertKind::SyncOverdue,
        title: title.to_owned(),
        message: message.to_owned(),
        action: RecoveryActionKind::SyncNow,
        action_label: "Sinkronkan sekarang".to_owned(),
        affected_count: 1,
    }
}

/// Appends a non-blocking `SYNC_OVERDUE` alert when any threshold (`50`/`80`/`100%`) is met.
pub fn append_sync_overdue_alert(
    alerts: &mut Vec<OperationalAlertView>,
    status: Option<SyncOverdueStatus>,
) {
    if let Some(status) = status {
        alerts.push(build_sync_overdue_alert(status));
    }
}
