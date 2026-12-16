//! Scenario 30 idle lock, shift change, step-up takeover, compensation, draft cleanup, and PinWipe.

use atago_client_engine::{
    ClientEngineError, EcrCardKind, EngineEvent, Intent, OperationalAlertKind,
    RecordCompensationRequest, SessionLockReason, StandaloneEdcSlipInput,
    TakeoverTenderSagaRequest, TenderCompensationKind, TenderSagaStatus, UnlockVaultRequest,
};
use atago_core::constants::UUID_LEN;
use atago_core::pos_m1::QTY_SCALE;
use atago_core::tender_saga_takeover::{parse_tender_saga_takeover, TenderSagaTakeoverOutcome};
use atago_sim::error::SimError;
use atago_sim::types::SimOutcome;
use zeroize::Zeroizing;

use crate::harness::{map_engine_err, S30Harness, POS_PIN};
use crate::tender_split::{default_begin, require_err};

const IDLE_LOCK_ADVANCE_SECS: u64 = 301;
const TAKEOVER_EDC_AMOUNT_MINOR: i64 = 40_000;
const MAX_PIN_WIPE_PROBE_ATTEMPTS: u8 = 10;

fn begin_takeover_saga(h: &mut S30Harness) -> Result<[u8; UUID_LEN], SimError> {
    h.pos_engine
        .dispatch_local(Intent::AddCartItem {
            item_id: h.item_rice,
            qty_scaled: QTY_SCALE,
        })
        .map_err(|(e, _)| map_engine_err(e))?;
    let saga_id = h.rng.derive_uuid(b"s30_saga_takeover");
    h.pos_engine
        .dispatch_local(Intent::BeginTenderSaga(Box::new(default_begin(saga_id))))
        .map_err(|(e, _)| map_engine_err(e))?;
    h.pos_engine
        .dispatch_local(Intent::CaptureStandaloneEdcLeg {
            amount_minor: TAKEOVER_EDC_AMOUNT_MINOR,
            slip: StandaloneEdcSlipInput {
                card_kind: EcrCardKind::Debit,
                card_network: "GPN".to_owned(),
                rrn: "555666777888".to_owned(),
                approval_code: "112233".to_owned(),
                batch_no: None,
                trace_no: Some("000077".to_owned()),
            },
        })
        .map_err(|(e, _)| map_engine_err(e))?;
    Ok(saga_id)
}

fn verify_idle_lock_preserves_saga(
    h: &mut S30Harness,
    saga_id: [u8; UUID_LEN],
) -> Result<(), SimError> {
    h.time.advance_seconds(IDLE_LOCK_ADVANCE_SECS);
    let _ = h.pos_engine.dispatch_local(Intent::CheckIdleTimer);
    let locked_view = h.pos_engine.view_state();
    if locked_view.active_tender_saga.is_some() || !locked_view.claimable_tender_sagas.is_empty() {
        return Err(SimError::Invariant(
            "tender saga leaked while idle-locked".into(),
        ));
    }
    let out_restore = h
        .pos_engine
        .dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: Zeroizing::new(POS_PIN.to_vec()),
            actor: h.cashier_a.credentials(h.cert_window),
        }))
        .map_err(|(e, _)| map_engine_err(e))?;
    if out_restore
        .state
        .active_tender_saga
        .as_ref()
        .map(|s| (s.saga_id, s.captured_total_minor))
        != Some((saga_id, TAKEOVER_EDC_AMOUNT_MINOR))
    {
        return Err(SimError::Invariant(
            "saga not restored on same-cashier unlock".into(),
        ));
    }
    Ok(())
}

fn verify_shift_change_exposes_claimable(h: &mut S30Harness) -> Result<(), SimError> {
    let _ = h.pos_engine.lock_shift_change();
    let out_b = h
        .pos_engine
        .dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: Zeroizing::new(POS_PIN.to_vec()),
            actor: h.cashier_b.credentials(h.cert_window),
        }))
        .map_err(|(e, _)| map_engine_err(e))?;
    let has_alert = out_b
        .state
        .operational_alerts
        .iter()
        .any(|a| a.kind == OperationalAlertKind::TenderSagaTakeoverNeeded);
    if out_b.state.active_tender_saga.is_some()
        || out_b.state.claimable_tender_sagas.len() != 1
        || !has_alert
    {
        return Err(SimError::Invariant(
            "shift-change claimable saga or alert missing".into(),
        ));
    }
    Ok(())
}

fn assert_takeover_payload(
    h: &S30Harness,
    saga_id: [u8; UUID_LEN],
    tk_payload: &[u8],
) -> Result<(), SimError> {
    let parsed_tk = parse_tender_saga_takeover(tk_payload)?;
    if parsed_tk.saga_id != saga_id
        || parsed_tk.from_actor_id != h.cashier_a.actor_id
        || parsed_tk.actor_id != h.cashier_b.actor_id
    {
        return Err(SimError::Invariant("takeover payload mismatch".into()));
    }
    Ok(())
}

fn perform_step_up_takeover_and_bridge(
    h: &mut S30Harness,
    saga_id: [u8; UUID_LEN],
) -> Result<([u8; UUID_LEN], u64), SimError> {
    h.time.advance_seconds(1);
    let out_tk = h
        .pos_engine
        .dispatch_local(Intent::TakeoverTenderSaga(Box::new(
            TakeoverTenderSagaRequest {
                saga_id,
                outcome: TenderSagaTakeoverOutcome::ClaimedForCompensation,
                approver: h.supervisor.step_up(),
                note: "Pengambilalihan shift untuk void EDC".to_owned(),
            },
        )))
        .map_err(|(e, _)| map_engine_err(e))?;
    let claimed = out_tk
        .state
        .active_tender_saga
        .as_ref()
        .ok_or_else(|| SimError::Invariant("missing claimed saga".into()))?;
    if claimed.status != TenderSagaStatus::CompensatingRequired {
        return Err(SimError::Invariant(
            "claimed saga must be CompensatingRequired".into(),
        ));
    }
    let tk_event_id = claimed
        .takeover_event_id
        .ok_or_else(|| SimError::Invariant("missing takeover_event_id".into()))?;
    let leg_id = claimed
        .legs
        .first()
        .ok_or_else(|| SimError::Invariant("missing captured EDC leg".into()))?
        .leg_id;
    let (tk_payload, outcome) = h.bridge_client_event_to_world(&tk_event_id)?;
    assert_takeover_payload(h, saga_id, &tk_payload)?;
    Ok((leg_id, u64::from(outcome == SimOutcome::Admitted)))
}

fn compensate_claimed_leg(h: &mut S30Harness, leg_id: [u8; UUID_LEN]) -> Result<(), SimError> {
    let out_comp = h
        .pos_engine
        .dispatch_local(Intent::RecordTenderLegCompensation(
            RecordCompensationRequest {
                leg_id,
                kind: TenderCompensationKind::EdcVoid,
                reference: "VOID-S30-000077".to_owned(),
            },
        ))
        .map_err(|(e, _)| map_engine_err(e))?;
    if out_comp.state.active_tender_saga.is_some()
        || !out_comp.state.claimable_tender_sagas.is_empty()
    {
        return Err(SimError::Invariant(
            "saga not closed after compensation".into(),
        ));
    }
    Ok(())
}

fn verify_local_draft_cleaned_on_shift_change(h: &mut S30Harness) -> Result<(), SimError> {
    h.pos_engine
        .dispatch_local(Intent::AddCartItem {
            item_id: h.item_rice,
            qty_scaled: QTY_SCALE,
        })
        .map_err(|(e, _)| map_engine_err(e))?;
    let draft_id = h.rng.derive_uuid(b"s30_saga_local_draft");
    h.pos_engine
        .dispatch_local(Intent::BeginTenderSaga(Box::new(default_begin(draft_id))))
        .map_err(|(e, _)| map_engine_err(e))?;
    let _ = h.pos_engine.lock_shift_change();
    let out_clean = h
        .pos_engine
        .dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: Zeroizing::new(POS_PIN.to_vec()),
            actor: h.cashier_b.credentials(h.cert_window),
        }))
        .map_err(|(e, _)| map_engine_err(e))?;
    if out_clean.state.active_tender_saga.is_some()
        || !out_clean.state.claimable_tender_sagas.is_empty()
    {
        return Err(SimError::Invariant(
            "local-only draft was not cleaned on ShiftChange".into(),
        ));
    }
    Ok(())
}

fn assert_pin_wipe_event(events: &[EngineEvent]) -> Result<(), SimError> {
    let found = events.iter().any(|ev| match ev {
        EngineEvent::SessionLocked { reason, state } => {
            *reason == SessionLockReason::PinWipe
                && state.active_tender_saga.is_none()
                && state.claimable_tender_sagas.is_empty()
        }
        _ => false,
    });
    if !found {
        return Err(SimError::Invariant(
            "PinWipe must emit SessionLocked(PinWipe) with cleared saga views".into(),
        ));
    }
    Ok(())
}

fn record_decreasing_remaining(prev: &mut Option<u8>, remaining: u8) -> Result<(), SimError> {
    if let Some(last) = *prev {
        if remaining >= last {
            return Err(SimError::Invariant(format!(
                "InvalidPin remaining must decrease: prev={last} now={remaining}"
            )));
        }
    }
    *prev = Some(remaining);
    Ok(())
}

fn probe_wrong_pins_until_wipe(h: &mut S30Harness) -> Result<(), SimError> {
    let mut prev_remaining: Option<u8> = None;
    for _ in 0..MAX_PIN_WIPE_PROBE_ATTEMPTS {
        let res = h
            .pos_engine
            .dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
                pin: Zeroizing::new(b"000000".to_vec()),
                actor: h.cashier_b.credentials(h.cert_window),
            }));
        match res {
            Err((ClientEngineError::InvalidPin { remaining }, _)) => {
                record_decreasing_remaining(&mut prev_remaining, remaining)?;
            }
            Err((ClientEngineError::PinWipeRequired, events)) => {
                if prev_remaining.is_none() {
                    return Err(SimError::Invariant(
                        "expected decreasing InvalidPin before PinWipeRequired".into(),
                    ));
                }
                return assert_pin_wipe_event(&events);
            }
            other => {
                return Err(SimError::Invariant(format!(
                    "unexpected wrong-PIN unlock outcome: {other:?}"
                )));
            }
        }
    }
    Err(SimError::Invariant(
        "wrong PIN attempts did not trigger PinWipeRequired".into(),
    ))
}

fn verify_pin_wipe_severs_access(h: &mut S30Harness) -> Result<(), SimError> {
    h.pos_engine
        .dispatch_local(Intent::AddCartItem {
            item_id: h.item_rice,
            qty_scaled: QTY_SCALE,
        })
        .map_err(|(e, _)| map_engine_err(e))?;
    let wipe_saga_id = h.rng.derive_uuid(b"s30_saga_pin_wipe");
    h.pos_engine
        .dispatch_local(Intent::BeginTenderSaga(Box::new(default_begin(
            wipe_saga_id,
        ))))
        .map_err(|(e, _)| map_engine_err(e))?;
    let _ = h.pos_engine.lock_shift_change();
    probe_wrong_pins_until_wipe(h)?;
    require_err(
        h.pos_engine
            .dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
                pin: Zeroizing::new(POS_PIN.to_vec()),
                actor: h.cashier_b.credentials(h.cert_window),
            })),
        ClientEngineError::PinWipeRequired,
        "correct PIN after PinWipe",
    )
}

pub fn run_session_takeover_compensation_and_pin_wipe(h: &mut S30Harness) -> Result<u64, SimError> {
    let saga_id = begin_takeover_saga(h)?;
    verify_idle_lock_preserves_saga(h, saga_id)?;
    verify_shift_change_exposes_claimable(h)?;
    let (leg_id, admitted_events) = perform_step_up_takeover_and_bridge(h, saga_id)?;
    compensate_claimed_leg(h, leg_id)?;
    verify_local_draft_cleaned_on_shift_change(h)?;
    verify_pin_wipe_severs_access(h)?;
    Ok(admitted_events)
}
