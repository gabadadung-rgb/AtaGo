//! Errors of the worker configuration text (Step 6G-1, ADR-0100, ADR-0108, ADR-0118).
//! Local to this module on purpose: a new `WorkerError` variant would touch every existing
//! match on it.
//!
//! Every message tells what happened and that the process did not start, without blaming
//! anyone. Line numbers start at 1.

use std::fmt;

/// The configuration text cannot be used, so the process must refuse to start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// No `tenant` line.
    NoTenants,
    /// No `event_type` line (an empty type list is refused, ADR-0100 item 2).
    NoEventTypes,
    /// No `worker_id` line.
    MissingWorkerId,
    /// No `seal_key_id` line.
    MissingSealKeyId,
    /// `worker_id` or `seal_key_id` appears more than once.
    DuplicateKey { line: usize },
    /// A value is empty or has the wrong shape.
    InvalidValue { line: usize },
    /// A line without the `key = value` shape.
    MalformedLine { line: usize },
    /// A key that is not part of the format.
    UnknownKey { line: usize },
    /// A `tenant` value that is not two 32-character hexadecimal ids.
    InvalidTenant { line: usize },
    /// The same `tenant_id` written twice.
    DuplicateTenant { line: usize },
    /// An `event_type` value missing its name, `schemas=`, or `step_up=`, or with a bad schema.
    InvalidEventType { line: usize },
    /// The same event type name written twice.
    DuplicateEventType { line: usize },
    /// The name `approve` is reserved for the approver capability (ADR-0106).
    ReservedEventTypeName { line: usize },
    /// No `pending_alarm_max_count` line (ADR-0108).
    MissingPendingAlarmMaxCount,
    /// No `pending_alarm_max_age_secs` line (ADR-0108).
    MissingPendingAlarmMaxAgeSecs,
    /// No `max_pending_per_tenant` line (ADR-0118).
    MissingMaxPendingPerTenant,
    /// No `stuck_alarm_max_age_secs` line (ADR-0118).
    MissingStuckAlarmMaxAgeSecs,
    /// Invalid `offline_max_normal_age_secs` or `rollback_tolerance_secs` bounds (ADR-0111).
    InvalidOfflinePolicy { line: usize },
}

impl ConfigError {
    /// The line the error points at, when it points at one.
    pub fn line(&self) -> Option<usize> {
        match self {
            Self::DuplicateKey { line }
            | Self::InvalidValue { line }
            | Self::MalformedLine { line }
            | Self::UnknownKey { line }
            | Self::InvalidTenant { line }
            | Self::DuplicateTenant { line }
            | Self::InvalidEventType { line }
            | Self::DuplicateEventType { line }
            | Self::ReservedEventTypeName { line }
            | Self::InvalidOfflinePolicy { line } => Some(*line),
            Self::NoTenants
            | Self::NoEventTypes
            | Self::MissingWorkerId
            | Self::MissingSealKeyId
            | Self::MissingPendingAlarmMaxCount
            | Self::MissingPendingAlarmMaxAgeSecs
            | Self::MissingMaxPendingPerTenant
            | Self::MissingStuckAlarmMaxAgeSecs => None,
        }
    }

    fn text(&self) -> &'static str {
        match self {
            Self::NoTenants => "Berkas konfigurasi belum memuat tenant. Proses belum dimulai.",
            Self::NoEventTypes => "Berkas konfigurasi belum memuat tipe event. Proses belum dimulai.",
            Self::MissingWorkerId => "Pengaturan worker_id belum ada. Proses belum dimulai.",
            Self::MissingSealKeyId => "Pengaturan seal_key_id belum ada. Proses belum dimulai.",
            Self::DuplicateKey { .. } => "pengaturan ini sudah ditulis sebelumnya dan hanya boleh satu kali. Proses belum dimulai.",
            Self::InvalidValue { .. } => "nilai pengaturan kosong atau bentuknya belum sesuai. Proses belum dimulai.",
            Self::MalformedLine { .. } => "baris belum berbentuk 'kunci = nilai'. Proses belum dimulai.",
            Self::UnknownKey { .. } => "nama pengaturan belum dikenal. Proses belum dimulai.",
            Self::InvalidTenant { .. } => "nilai tenant belum berbentuk dua id heksadesimal 32 karakter. Proses belum dimulai.",
            Self::DuplicateTenant { .. } => "tenant_id ini sudah tertulis di baris sebelumnya. Proses belum dimulai.",
            Self::InvalidEventType { .. } => "nilai event_type belum lengkap: nama, schemas=, dan step_up=yes atau step_up=no wajib ada. Proses belum dimulai.",
            Self::DuplicateEventType { .. } => "nama tipe event ini sudah tertulis sebelumnya. Proses belum dimulai.",
            Self::ReservedEventTypeName { .. } => "nama tipe approve dicadangkan untuk hak persetujuan. Proses belum dimulai.",
            Self::MissingPendingAlarmMaxCount => "Pengaturan pending_alarm_max_count belum ada. Proses belum dimulai.",
            Self::MissingPendingAlarmMaxAgeSecs => "Pengaturan pending_alarm_max_age_secs belum ada. Proses belum dimulai.",
            Self::MissingMaxPendingPerTenant => "Pengaturan max_pending_per_tenant belum ada. Proses belum dimulai.",
            Self::MissingStuckAlarmMaxAgeSecs => "Pengaturan stuck_alarm_max_age_secs belum ada. Proses belum dimulai.",
            Self::InvalidOfflinePolicy { .. } => "nilai kebijakan jendela offline atau toleransi rollback di luar batas yang diizinkan. Proses belum dimulai.",
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line() {
            Some(line) => write!(f, "Baris {line}: {}", self.text()),
            None => write!(f, "{}", self.text()),
        }
    }
}

impl std::error::Error for ConfigError {}
