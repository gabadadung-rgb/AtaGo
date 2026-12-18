//! Single-slot bounded FSM, fail-open cancellation, and crash-loop guard (`2x` -> Manual/Tier-0).

use atago_neuro_core::NeuroRoleKind;

use crate::cancel::RuntimeCancelToken;
use crate::constants::MAX_CONSECUTIVE_CRASHES;
use crate::error::NeuroRuntimeError;

/// Strict single-slot lifecycle state of the isolated `:neuro` runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NeuroFsmState {
    Idle,
    SensorActive,
    SensorDropped,
    HeavyActive,
    Evicted,
}

/// Operating degradation state controlled by the crash-loop guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NeuroOperatingMode {
    Active,
    DegradedManualTier0,
}

/// Metadata for the single in-flight runtime job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsmJobMetadata {
    pub job_id: u64,
    pub epoch_session_gen: u64,
    pub role: NeuroRoleKind,
    pub started_at_ms: u64,
    pub deadline_ms: u64,
}

/// Single-slot bounded finite state machine enforcing `0 ms` cashier fail-open isolation.
#[derive(Debug, Clone)]
pub struct BoundedNeuroFsm {
    state: NeuroFsmState,
    operating_mode: NeuroOperatingMode,
    epoch_session_gen: u64,
    next_job_id: u64,
    consecutive_crashes: u8,
    active_job: Option<FsmJobMetadata>,
    cancel_token: RuntimeCancelToken,
}

impl BoundedNeuroFsm {
    /// Initializes an idle single-slot FSM at epoch generation `1` (infallible).
    pub fn new_epoch_one() -> Self {
        Self {
            state: NeuroFsmState::Idle,
            operating_mode: NeuroOperatingMode::Active,
            epoch_session_gen: 1,
            next_job_id: 1,
            consecutive_crashes: 0,
            active_job: None,
            cancel_token: RuntimeCancelToken::new(),
        }
    }

    /// Initializes an idle single-slot FSM bound to a positive session epoch.
    pub fn new(epoch_session_gen: u64) -> Result<Self, NeuroRuntimeError> {
        if epoch_session_gen == 0 {
            return Err(NeuroRuntimeError::InvalidEpochGeneration);
        }
        Ok(Self {
            state: NeuroFsmState::Idle,
            operating_mode: NeuroOperatingMode::Active,
            epoch_session_gen,
            next_job_id: 1,
            consecutive_crashes: 0,
            active_job: None,
            cancel_token: RuntimeCancelToken::new(),
        })
    }

    pub const fn state(&self) -> NeuroFsmState {
        self.state
    }

    pub const fn operating_mode(&self) -> NeuroOperatingMode {
        self.operating_mode
    }

    pub const fn epoch_session_gen(&self) -> u64 {
        self.epoch_session_gen
    }

    pub const fn consecutive_crashes(&self) -> u8 {
        self.consecutive_crashes
    }

    pub const fn active_job(&self) -> Option<FsmJobMetadata> {
        self.active_job
    }

    pub fn is_degraded_to_manual(&self) -> bool {
        self.operating_mode == NeuroOperatingMode::DegradedManualTier0
    }

    pub fn cancel_token(&self) -> RuntimeCancelToken {
        self.cancel_token.clone()
    }

    /// Transitions `Idle -> SensorActive` for a single bounded capture job.
    pub fn start_sensor(
        &mut self,
        role: NeuroRoleKind,
        now_ms: u64,
        budget_ms: u64,
    ) -> Result<(FsmJobMetadata, RuntimeCancelToken), NeuroRuntimeError> {
        if self.state != NeuroFsmState::Idle {
            return Err(NeuroRuntimeError::SlotBusy);
        }
        let job_id = self.next_job_id;
        self.next_job_id = self.next_job_id.saturating_add(1);
        let cancel = RuntimeCancelToken::new();
        let meta = FsmJobMetadata {
            job_id,
            epoch_session_gen: self.epoch_session_gen,
            role,
            started_at_ms: now_ms,
            deadline_ms: now_ms.saturating_add(budget_ms),
        };
        self.cancel_token = cancel.clone();
        self.active_job = Some(meta);
        self.state = NeuroFsmState::SensorActive;
        Ok((meta, cancel))
    }

    /// Transitions `SensorActive -> SensorDropped` to guarantee sensor buffers are freed first.
    pub fn drop_sensor_buffers(&mut self) -> Result<(), NeuroRuntimeError> {
        if self.state != NeuroFsmState::SensorActive {
            return Err(NeuroRuntimeError::InvalidFsmTransition);
        }
        self.state = NeuroFsmState::SensorDropped;
        Ok(())
    }

    /// Completes a fast Tier-0 job directly (`SensorActive | SensorDropped -> Idle`).
    pub fn complete_tier0(&mut self, expected_epoch: u64) -> Result<(), NeuroRuntimeError> {
        if expected_epoch != self.epoch_session_gen {
            return Err(NeuroRuntimeError::StaleEpochGeneration);
        }
        if !matches!(
            self.state,
            NeuroFsmState::SensorActive | NeuroFsmState::SensorDropped
        ) {
            return Err(NeuroRuntimeError::InvalidFsmTransition);
        }
        self.active_job = None;
        self.consecutive_crashes = 0;
        self.state = NeuroFsmState::Idle;
        Ok(())
    }

    /// Transitions `SensorDropped -> HeavyActive`; fails open immediately when degraded.
    pub fn start_heavy(
        &mut self,
        now_ms: u64,
        heavy_budget_ms: u64,
    ) -> Result<FsmJobMetadata, NeuroRuntimeError> {
        if self.is_degraded_to_manual() {
            return Err(NeuroRuntimeError::DegradedToManualMode);
        }
        if self.state != NeuroFsmState::SensorDropped {
            return Err(NeuroRuntimeError::InvalidFsmTransition);
        }
        let mut meta = self
            .active_job
            .ok_or(NeuroRuntimeError::InvalidFsmTransition)?;
        meta.started_at_ms = now_ms;
        meta.deadline_ms = now_ms.saturating_add(heavy_budget_ms);
        self.active_job = Some(meta);
        self.state = NeuroFsmState::HeavyActive;
        Ok(meta)
    }

    /// Transitions `HeavyActive -> Idle` on clean completion and resets crash counter.
    pub fn complete_heavy(&mut self, expected_epoch: u64) -> Result<(), NeuroRuntimeError> {
        if expected_epoch != self.epoch_session_gen {
            return Err(NeuroRuntimeError::StaleEpochGeneration);
        }
        if self.state != NeuroFsmState::HeavyActive {
            return Err(NeuroRuntimeError::InvalidFsmTransition);
        }
        self.active_job = None;
        self.consecutive_crashes = 0;
        self.state = NeuroFsmState::Idle;
        Ok(())
    }

    /// Immediately cancels and evicts any active slot so cashier paths experience `0 ms` lag.
    pub fn evict_or_cancel(&mut self) -> bool {
        self.cancel_token.cancel();
        let was_active = matches!(
            self.state,
            NeuroFsmState::SensorActive | NeuroFsmState::SensorDropped | NeuroFsmState::HeavyActive
        );
        self.active_job = None;
        if was_active {
            self.state = NeuroFsmState::Evicted;
        }
        was_active
    }

    /// Acknowledges worker eviction (`Evicted -> Idle`) and arms a fresh cancellation token.
    pub fn acknowledge_eviction(&mut self) -> Result<(), NeuroRuntimeError> {
        if self.state != NeuroFsmState::Evicted {
            return Err(NeuroRuntimeError::InvalidFsmTransition);
        }
        self.cancel_token = RuntimeCancelToken::new();
        self.state = NeuroFsmState::Idle;
        Ok(())
    }

    /// Records a `:neuro` crash or OOM; `2x` consecutive crashes degrade to Manual / Tier-0.
    pub fn record_worker_crash(&mut self) -> NeuroOperatingMode {
        self.cancel_token.cancel();
        self.active_job = None;
        self.state = NeuroFsmState::Evicted;
        self.consecutive_crashes = self.consecutive_crashes.saturating_add(1);
        if self.consecutive_crashes >= MAX_CONSECUTIVE_CRASHES {
            self.operating_mode = NeuroOperatingMode::DegradedManualTier0;
        }
        self.operating_mode
    }

    /// Cancels in-flight work on `SessionLocked`/`ShiftChange`/`PinWipe` and advances epoch.
    pub fn on_session_locked_or_epoch_change(
        &mut self,
        new_epoch_gen: u64,
    ) -> Result<(), NeuroRuntimeError> {
        if new_epoch_gen <= self.epoch_session_gen {
            return Err(NeuroRuntimeError::StaleEpochGeneration);
        }
        self.cancel_token.cancel();
        self.active_job = None;
        self.epoch_session_gen = new_epoch_gen;
        self.cancel_token = RuntimeCancelToken::new();
        self.state = NeuroFsmState::Idle;
        Ok(())
    }

    /// Returns `true` when an active job has exceeded its hard deadline.
    pub fn is_deadline_expired(&self, now_ms: u64) -> bool {
        match self.active_job {
            Some(meta) => now_ms >= meta.deadline_ms,
            None => false,
        }
    }

    /// Explicitly resets the crash-loop guard from `Idle` after recovery or update.
    pub fn reset_crash_guard(&mut self) -> Result<(), NeuroRuntimeError> {
        if self.state != NeuroFsmState::Idle {
            return Err(NeuroRuntimeError::InvalidFsmTransition);
        }
        self.consecutive_crashes = 0;
        self.operating_mode = NeuroOperatingMode::Active;
        Ok(())
    }
}
