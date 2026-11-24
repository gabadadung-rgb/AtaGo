//! Pure tests for the server clock (Step 6F-1, ADR-0088).

use std::time::{Duration, UNIX_EPOCH};

use atago_admit::batch_ports::{micros_from_system_time, ServerClock, SystemClock};
use atago_admit::error::WorkerError;
use atago_admit::process_event::is_batch_fatal;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct FailingClock;

impl ServerClock for FailingClock {
    fn now_micros(&self) -> Result<i64, WorkerError> {
        Err(WorkerError::ClockUnavailable)
    }
}

#[test]
fn a_duration_after_the_epoch_becomes_microseconds() {
    let micros = micros_from_system_time(Ok(Duration::from_micros(1_700_000_000_123_456)));
    assert_eq!(micros, Ok(1_700_000_000_123_456));
}

#[test]
fn the_epoch_itself_is_zero_and_valid() {
    assert_eq!(micros_from_system_time(Ok(Duration::ZERO)), Ok(0));
}

#[test]
fn a_clock_before_the_epoch_is_an_error_not_zero() {
    let before = UNIX_EPOCH.duration_since(UNIX_EPOCH + Duration::from_secs(1));
    assert_eq!(
        micros_from_system_time(before),
        Err(WorkerError::ClockUnavailable)
    );
}

#[test]
fn the_largest_representable_instant_is_accepted() -> TestResult {
    let max = u64::try_from(i64::MAX)?;
    let micros = micros_from_system_time(Ok(Duration::from_micros(max)));
    assert_eq!(micros, Ok(i64::MAX));
    Ok(())
}

#[test]
fn one_microsecond_beyond_i64_is_an_error_not_a_clamp() -> TestResult {
    let beyond = u64::try_from(i64::MAX)? + 1;
    let micros = micros_from_system_time(Ok(Duration::from_micros(beyond)));
    assert_eq!(micros, Err(WorkerError::ClockUnavailable));
    Ok(())
}

#[test]
fn the_system_clock_reports_a_plausible_time() -> TestResult {
    let now = SystemClock.now_micros()?;
    assert!(
        now > 1_700_000_000_000_000,
        "the system clock must be after November 2023, got {now}"
    );
    Ok(())
}

#[test]
fn a_clock_may_report_that_it_is_unavailable() {
    assert_eq!(
        FailingClock.now_micros(),
        Err(WorkerError::ClockUnavailable)
    );
}

#[test]
fn a_clock_failure_stops_the_whole_batch() {
    assert!(is_batch_fatal(&WorkerError::ClockUnavailable));
}

#[test]
fn the_clock_error_explains_itself_without_blame() {
    let text = WorkerError::ClockUnavailable.to_string();
    assert!(text.contains("jam"), "message: {text}");
}
