//! H1-alpha tests: monotonic clock, backoff timer, reboot detection, server shortcut,
//! and static source hygiene scanner for `vault_v2/*`.

use std::fs;
use std::path::Path;

use atago_core::vault_v2::clock::FakeMonotonicClock;
use atago_core::vault_v2::consts::MAX_BACKOFF_MS;
use atago_core::vault_v2::ports::MonotonicClockPort;
use atago_core::vault_v2::types::{BackoffTimer, TimerEval};

#[test]
fn h1_clock_forward_5h_boundary_exact() {
    let clock = FakeMonotonicClock::new(1_000_000);
    let mut timer = BackoffTimer::new_active(MAX_BACKOFF_MS, clock.now_mono_ms().unwrap(), None);

    // 1 ms before 4-hour boundary stays locked.
    clock.advance(MAX_BACKOFF_MS - 1);
    let eval_before = timer.evaluate(clock.now_mono_ms().unwrap(), None);
    assert_eq!(eval_before, TimerEval::Locked { remaining_ms: 1 });

    // Exactly at 4-hour boundary unlocks.
    clock.advance(1);
    let eval_at = timer.evaluate(clock.now_mono_ms().unwrap(), None);
    assert_eq!(eval_at, TimerEval::Unlocked);

    // Moving forward 5 hours total stays unlocked.
    clock.advance(3_600_000);
    assert_eq!(
        timer.evaluate(clock.now_mono_ms().unwrap(), None),
        TimerEval::Unlocked
    );
}

#[test]
fn h1_sleep_counts_monotonic_boottime() {
    let clock = FakeMonotonicClock::new(50_000);
    let mut timer = BackoffTimer::new_active(30_000, 50_000, None);

    // Simulate device sleeping for 25 seconds (boottime advances during sleep).
    clock.advance(25_000);
    assert_eq!(
        timer.evaluate(clock.now_mono_ms().unwrap(), None),
        TimerEval::Locked {
            remaining_ms: 5_000
        }
    );

    // Sleep another 5 seconds.
    clock.advance(5_000);
    assert_eq!(
        timer.evaluate(clock.now_mono_ms().unwrap(), None),
        TimerEval::Unlocked
    );
}

#[test]
fn h1_reboot_resets_full_duration() {
    let clock = FakeMonotonicClock::new(100_000);
    let mut timer = BackoffTimer::new_active(120_000, 100_000, None);

    // Advance 60 seconds before reboot.
    clock.advance(60_000);
    assert_eq!(
        timer.evaluate(clock.now_mono_ms().unwrap(), None),
        TimerEval::Locked {
            remaining_ms: 60_000
        }
    );

    // Simulate reboot: clock rewinds below last_seen_mono_ms.
    clock.rewind(1_000);
    let eval_reboot = timer.evaluate(clock.now_mono_ms().unwrap(), None);
    assert_eq!(
        eval_reboot,
        TimerEval::RebootReset {
            remaining_ms: 120_000
        }
    );
    assert_eq!(timer.lock_started_mono_ms, 1_000);
    assert_eq!(timer.last_seen_mono_ms, 1_000);

    // Full 120_000 ms must now elapse from 1_000.
    clock.advance(119_999);
    assert_eq!(
        timer.evaluate(clock.now_mono_ms().unwrap(), None),
        TimerEval::Locked { remaining_ms: 1 }
    );
    clock.advance(1);
    assert_eq!(
        timer.evaluate(clock.now_mono_ms().unwrap(), None),
        TimerEval::Unlocked
    );
}

#[test]
fn h1_server_shortcut_all_cases() {
    let start_server_us: i64 = 1_700_000_000_000_000;
    let backoff_ms: u64 = 600_000; // 10 min
    let backoff_us: i64 = 600_000 * 1_000;

    // Timer created with server timestamp set.
    let mut timer = BackoffTimer::new_active(backoff_ms, 50_000, Some(start_server_us));
    assert_eq!(timer.server_flag, 1);
    assert_eq!(timer.lock_started_server_us, start_server_us);

    // Case 1: reboot + server time NOT yet sufficient -> reset full.
    let eval_short = timer.evaluate(100, Some(start_server_us + backoff_us - 1));
    assert_eq!(
        eval_short,
        TimerEval::RebootReset {
            remaining_ms: backoff_ms
        }
    );

    // Case 2: reboot + server time == None -> reset full.
    let mut timer2 = BackoffTimer::new_active(backoff_ms, 50_000, Some(start_server_us));
    assert_eq!(
        timer2.evaluate(100, None),
        TimerEval::RebootReset {
            remaining_ms: backoff_ms
        }
    );

    // Case 3: reboot + server_flag == 0 -> reset full even if server time is far ahead.
    let mut timer3 = BackoffTimer::new_active(backoff_ms, 50_000, None);
    assert_eq!(timer3.server_flag, 0);
    assert_eq!(timer3.lock_started_server_us, 0);
    assert_eq!(
        timer3.evaluate(100, Some(start_server_us + backoff_us * 10)),
        TimerEval::RebootReset {
            remaining_ms: backoff_ms
        }
    );

    // Case 4: reboot + server time overflow -> fail-closed (RebootReset).
    let mut timer4 = BackoffTimer::new_active(backoff_ms, 50_000, Some(i64::MAX - 10));
    assert_eq!(
        timer4.evaluate(100, Some(i64::MAX)),
        TimerEval::RebootReset {
            remaining_ms: backoff_ms
        }
    );

    // Case 5: reboot + server time >= start + backoff -> unlocked!
    let mut timer5 = BackoffTimer::new_active(backoff_ms, 50_000, Some(start_server_us));
    assert_eq!(
        timer5.evaluate(100, Some(start_server_us + backoff_us)),
        TimerEval::Unlocked
    );
}

#[test]
fn h1_clock_wall_jump_independent_static_scanner() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/vault_v2");
    assert!(dir.is_dir(), "src/vault_v2 directory must exist");

    let forbidden = [
        "SystemTime",
        "Instant",
        "CLOCK_UPTIME_RAW",
        "KERN_BOOTTIME",
        "getrandom",
        "f32",
        "f64",
        "unsafe",
    ];

    let mut checked = 0usize;
    for entry in fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let content = fs::read_to_string(&path).unwrap();
        for needle in forbidden {
            assert!(
                !content.contains(needle),
                "forbidden token '{needle}' found in {}",
                path.display()
            );
        }
        checked += 1;
    }
    assert!(
        checked >= 10,
        "expected vault_v2 source files to be scanned"
    );
}
