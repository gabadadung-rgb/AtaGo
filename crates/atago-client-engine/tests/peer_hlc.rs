//! Bounded Peer HLC contract tests (`lan-p2p-bounded-hlc-contract.md` section 3, ADR-0142).

use atago_client_engine::peer_hlc::{
    evaluate_peer_occurred_at, PeerHlcDecision, PeerHlcError, LAN_PEER_DRIFT_BOUND_MICROS,
    PEER_CLOCK_AHEAD_WARNING_MESSAGE,
};

const NOW_US: i64 = 1_800_000_000_000_000;
const MINUTE_US: i64 = 60_000_000;

#[test]
fn drift_bound_is_five_minutes() {
    assert_eq!(LAN_PEER_DRIFT_BOUND_MICROS, 5 * MINUTE_US);
}

#[test]
fn advances_when_peer_newer_within_bound() {
    let peer = NOW_US + MINUTE_US;
    let got = evaluate_peer_occurred_at(peer, Some(NOW_US), NOW_US, None);
    assert_eq!(got, Ok(PeerHlcDecision::Advance(peer)));
}

#[test]
fn keeps_local_when_peer_equal() {
    let got = evaluate_peer_occurred_at(NOW_US, Some(NOW_US), NOW_US, None);
    assert_eq!(got, Ok(PeerHlcDecision::KeepLocal));
}

#[test]
fn keeps_local_when_peer_older() {
    let got = evaluate_peer_occurred_at(NOW_US - MINUTE_US, Some(NOW_US), NOW_US, None);
    assert_eq!(got, Ok(PeerHlcDecision::KeepLocal));
}

#[test]
fn advances_when_no_local_state_yet() {
    let peer = NOW_US + MINUTE_US;
    let got = evaluate_peer_occurred_at(peer, None, NOW_US, None);
    assert_eq!(got, Ok(PeerHlcDecision::Advance(peer)));
}

#[test]
fn accepts_peer_exactly_at_bound() {
    let peer = NOW_US + LAN_PEER_DRIFT_BOUND_MICROS;
    let got = evaluate_peer_occurred_at(peer, Some(NOW_US), NOW_US, None);
    assert_eq!(got, Ok(PeerHlcDecision::Advance(peer)));
}

#[test]
fn warns_one_microsecond_over_bound() {
    let peer = NOW_US + LAN_PEER_DRIFT_BOUND_MICROS + 1;
    let got = evaluate_peer_occurred_at(peer, Some(NOW_US), NOW_US, None);
    assert_eq!(got, Ok(PeerHlcDecision::PeerClockAheadWarning));
}

#[test]
fn warns_when_peer_two_hours_ahead() {
    let peer = NOW_US + 120 * MINUTE_US;
    let got = evaluate_peer_occurred_at(peer, None, NOW_US, None);
    assert_eq!(got, Ok(PeerHlcDecision::PeerClockAheadWarning));
}

#[test]
fn warns_even_when_local_state_is_already_newer() {
    let local = NOW_US + 60 * MINUTE_US;
    let peer = NOW_US + 30 * MINUTE_US;
    let got = evaluate_peer_occurred_at(peer, Some(local), NOW_US, None);
    assert_eq!(got, Ok(PeerHlcDecision::PeerClockAheadWarning));
}

#[test]
fn higher_anchor_than_physical_clock_is_the_reference() {
    let anchor = NOW_US + 10 * MINUTE_US;
    let at_limit = anchor + LAN_PEER_DRIFT_BOUND_MICROS;
    let ok = evaluate_peer_occurred_at(at_limit, None, NOW_US, Some(anchor));
    assert_eq!(ok, Ok(PeerHlcDecision::Advance(at_limit)));
    let over = evaluate_peer_occurred_at(at_limit + 1, None, NOW_US, Some(anchor));
    assert_eq!(over, Ok(PeerHlcDecision::PeerClockAheadWarning));
}

#[test]
fn higher_physical_clock_than_anchor_is_the_reference() {
    let anchor = NOW_US - 10 * MINUTE_US;
    let at_limit = NOW_US + LAN_PEER_DRIFT_BOUND_MICROS;
    let ok = evaluate_peer_occurred_at(at_limit, None, NOW_US, Some(anchor));
    assert_eq!(ok, Ok(PeerHlcDecision::Advance(at_limit)));
    let over = evaluate_peer_occurred_at(at_limit + 1, None, NOW_US, Some(anchor));
    assert_eq!(over, Ok(PeerHlcDecision::PeerClockAheadWarning));
}

#[test]
fn rejects_negative_peer_timestamp() {
    let got = evaluate_peer_occurred_at(-1, None, NOW_US, None);
    assert_eq!(got, Err(PeerHlcError::InvalidTimestamp));
}

#[test]
fn rejects_negative_physical_clock() {
    let got = evaluate_peer_occurred_at(NOW_US, None, -1, None);
    assert_eq!(got, Err(PeerHlcError::InvalidTimestamp));
}

#[test]
fn rejects_negative_anchor() {
    let got = evaluate_peer_occurred_at(NOW_US, None, NOW_US, Some(-1));
    assert_eq!(got, Err(PeerHlcError::InvalidTimestamp));
}

#[test]
fn rejects_negative_local_state() {
    let got = evaluate_peer_occurred_at(NOW_US, Some(-1), NOW_US, None);
    assert_eq!(got, Err(PeerHlcError::InvalidLocalState));
}

#[test]
fn fails_closed_on_reference_overflow() {
    let got = evaluate_peer_occurred_at(0, None, i64::MAX, None);
    assert_eq!(got, Err(PeerHlcError::TimestampOverflow));
}

#[test]
fn warning_message_is_neutral_indonesian_and_mentions_five_minutes() {
    assert!(PEER_CLOCK_AHEAD_WARNING_MESSAGE.contains("5 menit"));
}
