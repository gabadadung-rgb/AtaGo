//! Sequential multi-tenant worker loop and eviction policy (Step 6G-3, ADR-0097,
//! ADR-0100 items 1, 4, and 5).
//!
//! Processes configured tenants sequentially in a single thread, evicts tenants with
//! inactive/mismatched sessions or invalid worker IDs without retrying them until restart,
//! and halts immediately on any infrastructure or batch-fatal error.

use std::collections::BTreeSet;
use std::fmt;
use std::io::ErrorKind;
use std::time::Duration;

use atago_core::error::DomainError;
use atago_core::quick_sku_create::register_quick_sku_create_type;
use atago_core::sales_return::register_sales_return_type;
use atago_core::type_registry::{JournalPolicy, StepUpPolicy, TimePolicy, TypeRegistry};
use atago_core::type_registry_12b1a::register_12b1a_types;
use atago_core::type_registry_12b2::register_12b2_types;
use atago_core::type_registry_12b4::register_12b4_types;
use atago_core::type_registry_3f::register_3f_types;
use atago_core::type_registry_3h::register_3h_types;

use crate::config_error::ConfigError;
use crate::constants::POLL_INTERVAL_MS;
use crate::error::WorkerError;
use crate::process_batch::BatchReport;
use crate::round_log::RoundLogError;
use crate::session::WorkerSession;
use crate::worker_config::{EventTypeEntry, TenantEntry, TenantErrorPolicy, WorkerConfig};

const MIN_SCHEMA_VERSION: u64 = 1;

/// Builds a `TypeRegistry` from validated worker configuration entries (ADR-0100 item 2).
pub fn build_type_registry(config: &WorkerConfig) -> Result<TypeRegistry, ConfigError> {
    if config.event_types.is_empty() {
        return Err(ConfigError::NoEventTypes);
    }
    let mut registry = TypeRegistry::new();
    for entry in &config.event_types {
        register_entry(
            &mut registry,
            entry,
            config.time_policy_for(&entry.name),
            config.journal_policy_for(&entry.name),
        )?;
    }
    register_12b1a_types(&mut registry).map_err(map_registry_error)?;
    register_12b2_types(&mut registry).map_err(map_registry_error)?;
    register_sales_return_type(&mut registry).map_err(map_registry_error)?;
    register_3f_types(&mut registry).map_err(map_registry_error)?;
    register_3h_types(&mut registry).map_err(map_registry_error)?;
    register_12b4_types(&mut registry).map_err(map_registry_error)?;
    register_quick_sku_create_type(&mut registry).map_err(map_registry_error)?;
    Ok(registry)
}

fn register_entry(
    registry: &mut TypeRegistry,
    entry: &EventTypeEntry,
    time_policy: TimePolicy,
    journal_policy: JournalPolicy,
) -> Result<(), ConfigError> {
    if entry.schemas.is_empty()
        || entry
            .schemas
            .iter()
            .any(|&version| version < MIN_SCHEMA_VERSION)
    {
        return Err(ConfigError::InvalidEventType { line: 0 });
    }
    let policy = if entry.step_up {
        StepUpPolicy::Required
    } else {
        StepUpPolicy::NotRequired
    };
    registry
        .register_with_all_policies(
            &entry.name,
            &entry.schemas,
            policy,
            time_policy,
            journal_policy,
        )
        .map_err(map_registry_error)
}

fn map_registry_error(error: DomainError) -> ConfigError {
    match error {
        DomainError::DuplicateTypeRegistration => ConfigError::DuplicateEventType { line: 0 },
        DomainError::ReservedEventType => ConfigError::ReservedEventTypeName { line: 0 },
        _ => ConfigError::InvalidEventType { line: 0 },
    }
}

/// True when `error` evicts only the affected tenant rather than stopping the whole process
/// (ADR-0100 item 4).
pub const fn is_tenant_evictable(error: &WorkerError) -> bool {
    matches!(
        error,
        WorkerError::SessionNotActive
            | WorkerError::SessionTenantMismatch
            | WorkerError::InvalidWorkerId
    )
}

/// True when `error` isolates/evicts only the failing tenant under `policy` (ADR-0097, ADR-0133).
/// Global infrastructure and audit errors (`DatabaseUnavailable`, `DatabasePermissionDenied`,
/// `DatabaseOther`, `ClockUnavailable`, `SealSignerUnavailable`, `RejectLogFailed`) remain
/// strictly fatal in all policies.
pub const fn is_tenant_isolatable(error: &WorkerError, policy: TenantErrorPolicy) -> bool {
    if is_tenant_evictable(error) {
        return true;
    }
    match policy {
        TenantErrorPolicy::HaltAll => false,
        TenantErrorPolicy::QuarantineTenant => matches!(
            error,
            WorkerError::OwnerKeyUnavailable
                | WorkerError::InvalidDatabaseValue
                | WorkerError::AdmissionInconsistent
                | WorkerError::ReprocessDepthExceeded
        ),
    }
}

/// Record of one tenant removed from the active list due to an evictable session/worker error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantEviction {
    pub tenant_id: [u8; 16],
    pub session_id: [u8; 16],
    pub error: WorkerError,
}

/// Successful `process_batch` result for one tenant in a round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantBatchOutcome {
    pub tenant_id: [u8; 16],
    pub report: BatchReport,
}

/// Summary of one sequential pass across all active tenants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundReport {
    pub processed: Vec<TenantBatchOutcome>,
    pub evicted: Vec<TenantEviction>,
}

/// Reason the worker runner stopped with a non-zero exit status (ADR-0100 items 4 and 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopStopError {
    /// A non-evictable error aborted the round and halted the process immediately.
    Fatal {
        tenant_id: [u8; 16],
        error: WorkerError,
    },
    /// `--once` mode finished its single round with at least one tenant evicted.
    EvictedInOnceMode { round: RoundReport },
    /// Polling loop mode stopped because every configured tenant has been evicted.
    AllTenantsEvicted { last_round: RoundReport },
    /// Writing or flushing the round log to stderr failed (ADR-0107, D3).
    RoundLogFailed { io_kind: ErrorKind },
}

impl fmt::Display for LoopStopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fatal { error, .. } => {
                write!(f, "Proses dihentikan karena gangguan sistem: {error}")
            }
            Self::EvictedInOnceMode { round } => write!(
                f,
                "Mode sekali jalan selesai dengan {} tenant dikeluarkan karena sesi atau identitas tidak valid.",
                round.evicted.len()
            ),
            Self::AllTenantsEvicted { .. } => write!(
                f,
                "Semua tenant telah dikeluarkan karena sesi atau identitas tidak valid. Proses dihentikan."
            ),
            Self::RoundLogFailed { io_kind } => write!(
                f,
                "Log putaran worker gagal ditulis ({io_kind:?}). Proses dihentikan."
            ),
        }
    }
}

impl std::error::Error for LoopStopError {}

impl From<RoundLogError> for LoopStopError {
    fn from(error: RoundLogError) -> Self {
        match error {
            RoundLogError::WriteFailed { io_kind } => Self::RoundLogFailed { io_kind },
        }
    }
}

/// Sequential multi-tenant runner. Evicted tenants stay removed until process restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantLoopRunner {
    worker_id: String,
    active_tenants: Vec<TenantEntry>,
    error_policy: TenantErrorPolicy,
}

impl TenantLoopRunner {
    /// Creates a runner from a validated `WorkerConfig`.
    pub fn from_config(config: &WorkerConfig) -> Result<Self, ConfigError> {
        if config.worker_id.is_empty() || config.worker_id.chars().any(char::is_whitespace) {
            return Err(ConfigError::InvalidValue { line: 0 });
        }
        if config.tenants.is_empty() {
            return Err(ConfigError::NoTenants);
        }
        let mut seen = BTreeSet::new();
        for tenant in &config.tenants {
            if !seen.insert(tenant.tenant_id) {
                return Err(ConfigError::DuplicateTenant { line: 0 });
            }
        }
        Ok(Self {
            worker_id: config.worker_id.clone(),
            active_tenants: config.tenants.clone(),
            error_policy: config.tenant_error_policy,
        })
    }

    /// Configured multi-tenant error isolation policy.
    pub const fn error_policy(&self) -> TenantErrorPolicy {
        self.error_policy
    }

    /// Number of tenants still active in this process.
    pub fn active_count(&self) -> usize {
        self.active_tenants.len()
    }

    /// Slice of currently active tenants in sequential execution order.
    pub fn active_tenants(&self) -> &[TenantEntry] {
        &self.active_tenants
    }

    /// Runs one sequential pass across active tenants. Evicted tenants are removed from
    /// subsequent rounds; any non-evictable error stops the round immediately.
    pub fn run_round<F>(&mut self, mut run_batch: F) -> Result<RoundReport, LoopStopError>
    where
        F: FnMut(&WorkerSession, &str) -> Result<BatchReport, WorkerError>,
    {
        let previous = std::mem::take(&mut self.active_tenants);
        let mut still_active = Vec::with_capacity(previous.len());
        let mut processed = Vec::with_capacity(previous.len());
        let mut evicted = Vec::new();
        let mut iter = previous.into_iter();

        while let Some(entry) = iter.next() {
            let session = WorkerSession {
                tenant_id: entry.tenant_id,
                session_id: entry.session_id,
            };
            match run_batch(&session, &self.worker_id) {
                Ok(report) => {
                    processed.push(TenantBatchOutcome {
                        tenant_id: entry.tenant_id,
                        report,
                    });
                    still_active.push(entry);
                }
                Err(error) if is_tenant_isolatable(&error, self.error_policy) => {
                    evicted.push(TenantEviction {
                        tenant_id: entry.tenant_id,
                        session_id: entry.session_id,
                        error,
                    });
                }
                Err(error) => {
                    let failed_tenant = entry.tenant_id;
                    still_active.push(entry);
                    still_active.extend(iter);
                    self.active_tenants = still_active;
                    return Err(LoopStopError::Fatal {
                        tenant_id: failed_tenant,
                        error,
                    });
                }
            }
        }

        self.active_tenants = still_active;
        Ok(RoundReport { processed, evicted })
    }

    /// `--once` mode: executes a single round and returns `Err(EvictedInOnceMode)` if at least
    /// one tenant was evicted (ADR-0100 item 5).
    pub fn run_once<F>(&mut self, run_batch: F) -> Result<RoundReport, LoopStopError>
    where
        F: FnMut(&WorkerSession, &str) -> Result<BatchReport, WorkerError>,
    {
        let round = self.run_round(run_batch)?;
        if round.evicted.is_empty() {
            Ok(round)
        } else {
            Err(LoopStopError::EvictedInOnceMode { round })
        }
    }

    /// Continuous polling loop with an injectable observer and pause function.
    pub fn run_loop<F, O, S>(
        &mut self,
        mut run_batch: F,
        mut on_round: O,
        mut sleep_fn: S,
    ) -> LoopStopError
    where
        F: FnMut(&WorkerSession, &str) -> Result<BatchReport, WorkerError>,
        O: FnMut(&RoundReport) -> Result<(), RoundLogError>,
        S: FnMut(Duration),
    {
        loop {
            let round = match self.run_round(&mut run_batch) {
                Ok(round) => round,
                Err(stop) => return stop,
            };
            if let Err(error) = on_round(&round) {
                return LoopStopError::from(error);
            }
            if self.active_tenants.is_empty() {
                return LoopStopError::AllTenantsEvicted { last_round: round };
            }
            sleep_fn(Duration::from_millis(POLL_INTERVAL_MS));
        }
    }

    /// Continuous polling loop sleeping `POLL_INTERVAL_MS` between rounds (ADR-0100 item 5).
    pub fn run_polling_loop<F, O>(&mut self, run_batch: F, on_round: O) -> LoopStopError
    where
        F: FnMut(&WorkerSession, &str) -> Result<BatchReport, WorkerError>,
        O: FnMut(&RoundReport) -> Result<(), RoundLogError>,
    {
        self.run_loop(run_batch, on_round, std::thread::sleep)
    }
}
