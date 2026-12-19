//! Pure state machine transitions for `pin_state.bin` v2 (explicit clock arguments).

use crate::vault_v2::consts::{
    ACTOR_BACKOFF_3_MS, ACTOR_BACKOFF_4_MS, ACTOR_BACKOFF_5_MS, ACTOR_BACKOFF_6_MS,
    ACTOR_BACKOFF_7_PLUS_MS, MAX_BACKOFF_MS, MAX_PIN_ACTOR_ENTRIES,
    MIN_OWNER_PIN_CHANGE_INTERVAL_MS, MISSING_PIN_STATE_DEVICE_FAILURES, SPRAY_BACKOFF_15_MS,
    SPRAY_BACKOFF_16_MS, SPRAY_BACKOFF_17_MS, SPRAY_BACKOFF_18_PLUS_MS,
};
use crate::vault_v2::pin_policy::PinFailurePolicy;
use crate::vault_v2::types::{
    ActorId, ActorPinState, BackoffTimer, DeviceId, PinStateV2, SlotStatus, TenantId, TimerEval,
    VaultKeyringV2,
};

/// Per-actor backoff duration schedule (non-HighValue).
pub const fn actor_backoff_ms(failed_count: u16) -> u64 {
    match failed_count {
        0..=2 => 0,
        3 => ACTOR_BACKOFF_3_MS,
        4 => ACTOR_BACKOFF_4_MS,
        5 => ACTOR_BACKOFF_5_MS,
        6 => ACTOR_BACKOFF_6_MS,
        _ => ACTOR_BACKOFF_7_PLUS_MS,
    }
}

/// Global device anti-spray backoff schedule (non-HighValue).
pub const fn device_spray_backoff_ms(device_failed_count: u16) -> u64 {
    match device_failed_count {
        0..=14 => 0,
        15 => SPRAY_BACKOFF_15_MS,
        16 => SPRAY_BACKOFF_16_MS,
        17 => SPRAY_BACKOFF_17_MS,
        _ => SPRAY_BACKOFF_18_PLUS_MS,
    }
}

/// Builds the fail-closed 4-hour locked state persisted when `pin_state.bin` is missing/corrupt
/// on a non-HighValue tenant while a valid `VaultKeyringV2` exists.
pub fn make_missing_pin_state_lock(
    tenant_id: TenantId,
    device_id: DeviceId,
    now_mono_ms: u64,
    anchored_server_us: Option<i64>,
) -> PinStateV2 {
    let mut state = PinStateV2::new_empty(tenant_id, device_id);
    state.device_failed_count = MISSING_PIN_STATE_DEVICE_FAILURES;
    state.device_timer = BackoffTimer::new_active(MAX_BACKOFF_MS, now_mono_ms, anchored_server_us);
    state
}

/// Removes actor entries whose `actor_id` is no longer `Active` in `keyring`.
/// Returns true if any entry was removed.
pub fn prune_orphan_actors(state: &mut PinStateV2, keyring: &VaultKeyringV2) -> bool {
    let before = state.actors.len();
    state.actors.retain(|entry| {
        keyring
            .slots
            .iter()
            .any(|slot| slot.actor_id == entry.actor_id && slot.status == SlotStatus::Active)
    });
    state.actors.len() != before
}

/// Evaluates device and actor backoff timers.
/// Returns `(dirty_due_to_reboot_reset, active_remaining_ms)`.
pub fn evaluate_timers_for_actor(
    state: &mut PinStateV2,
    actor_id: ActorId,
    now_mono_ms: u64,
    anchored_server_us: Option<i64>,
) -> (bool, Option<u64>) {
    let mut dirty = false;
    let mut max_remaining: Option<u64> = None;

    match state.device_timer.evaluate(now_mono_ms, anchored_server_us) {
        TimerEval::Unlocked => {}
        TimerEval::Locked { remaining_ms } => {
            max_remaining = Some(remaining_ms);
        }
        TimerEval::RebootReset { remaining_ms } => {
            dirty = true;
            max_remaining = Some(remaining_ms);
        }
    }

    if let Some(entry) = state.actors.iter_mut().find(|a| a.actor_id == actor_id) {
        match entry.actor_timer.evaluate(now_mono_ms, anchored_server_us) {
            TimerEval::Unlocked => {}
            TimerEval::Locked { remaining_ms } => {
                max_remaining = Some(max_remaining.map_or(remaining_ms, |m| m.max(remaining_ms)));
            }
            TimerEval::RebootReset { remaining_ms } => {
                dirty = true;
                max_remaining = Some(max_remaining.map_or(remaining_ms, |m| m.max(remaining_ms)));
            }
        }
    }

    (dirty, max_remaining)
}

/// Evaluates `owner_pin_change_timer`. Returns `(dirty_due_to_reboot_reset, remaining_ms)`.
pub fn evaluate_owner_change_timer(
    state: &mut PinStateV2,
    now_mono_ms: u64,
    anchored_server_us: Option<i64>,
) -> (bool, Option<u64>) {
    match state
        .owner_pin_change_timer
        .evaluate(now_mono_ms, anchored_server_us)
    {
        TimerEval::Unlocked => (false, None),
        TimerEval::Locked { remaining_ms } => (false, Some(remaining_ms)),
        TimerEval::RebootReset { remaining_ms } => (true, Some(remaining_ms)),
    }
}

/// Installs the 5-minute owner PIN change throttle timer (never reset by unlock success).
pub fn install_owner_change_timer(
    state: &mut PinStateV2,
    now_mono_ms: u64,
    anchored_server_us: Option<i64>,
) {
    state.owner_pin_change_timer = BackoffTimer::new_active(
        MIN_OWNER_PIN_CHANGE_INTERVAL_MS,
        now_mono_ms,
        anchored_server_us,
    );
}

/// Computes the pessimistic write-ahead state BEFORE invoking Argon2id.
/// Returns `(next_state, effective_backoff_ms_on_failure)`.
pub fn record_attempt_write_ahead(
    current: &PinStateV2,
    policy: PinFailurePolicy,
    actor_id: ActorId,
    now_mono_ms: u64,
    anchored_server_us: Option<i64>,
) -> (PinStateV2, u64) {
    let mut next = current.clone();
    next.device_failed_count = next.device_failed_count.saturating_add(1);

    let is_high_value_wipe5 = policy.wipe_after() == Some(5);
    if is_high_value_wipe5 {
        return (next, 0);
    }

    let spray_ms = device_spray_backoff_ms(next.device_failed_count);
    if spray_ms > 0 {
        next.device_timer = BackoffTimer::new_active(spray_ms, now_mono_ms, anchored_server_us);
    }

    let actor_ms = bump_actor_entry(&mut next, actor_id, now_mono_ms, anchored_server_us);
    (next, actor_ms.max(spray_ms))
}

fn bump_actor_entry(
    state: &mut PinStateV2,
    actor_id: ActorId,
    now_mono_ms: u64,
    anchored_server_us: Option<i64>,
) -> u64 {
    if let Some(entry) = state.actors.iter_mut().find(|a| a.actor_id == actor_id) {
        entry.failed_count = entry.failed_count.saturating_add(1);
        let backoff = actor_backoff_ms(entry.failed_count);
        if backoff > 0 {
            entry.actor_timer = BackoffTimer::new_active(backoff, now_mono_ms, anchored_server_us);
        }
        return backoff;
    }
    if state.actors.len() < MAX_PIN_ACTOR_ENTRIES {
        state.actors.push(ActorPinState {
            actor_id,
            failed_count: 1,
            actor_timer: BackoffTimer::inactive(),
        });
    }
    0
}

/// Resets ONLY `actor_id`'s failure counter/timer and the global device counter/timer.
/// NEVER touches `owner_pin_change_timer` or any other actor's state.
pub fn record_attempt_success(current: &PinStateV2, actor_id: ActorId) -> PinStateV2 {
    let mut next = current.clone();
    next.device_failed_count = 0;
    next.device_timer = BackoffTimer::inactive();
    next.actors.retain(|entry| entry.actor_id != actor_id);
    next
}
