//! Pure tests for Step 6G-1 (ADR-0100): parsing of the worker configuration text. No database
//! and no file access.

use std::collections::BTreeMap;

use atago_admit::config_error::ConfigError;
use atago_admit::worker_config::{
    parse_worker_config, EventTypeEntry, PendingAlarmThresholds, StuckAlarmThresholds, TenantEntry,
    WorkerConfig,
};
use atago_core::clock_drift_check::OfflinePolicy;
use atago_core::type_registry::TimePolicy;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const WORKER_ID: &str = "worker-1";
const SEAL_KEY_ID: &str = "seal-key-1";
const ID_LEN: usize = 16;
const TENANT_BYTE: u8 = 0x11;
const SESSION_BYTE: u8 = 0x22;
const OTHER_SESSION_BYTE: u8 = 0x33;
/// The base text has four lines, so a line appended to it is line 5.
const EXTRA_LINE: usize = 9;

fn hex_id(byte: u8) -> String {
    format!("{byte:02x}").repeat(ID_LEN)
}

fn tenant_line(tenant_byte: u8, session_byte: u8) -> String {
    format!("tenant = {} {}", hex_id(tenant_byte), hex_id(session_byte))
}

fn base_lines() -> Vec<String> {
    vec![
        format!("worker_id = {WORKER_ID}"),
        format!("seal_key_id = {SEAL_KEY_ID}"),
        "pending_alarm_max_count = 10".to_string(),
        "pending_alarm_max_age_secs = 60".to_string(),
        "max_pending_per_tenant = 1000".to_string(),
        "stuck_alarm_max_age_secs = 300".to_string(),
        tenant_line(TENANT_BYTE, SESSION_BYTE),
        "event_type = test.event schemas=1,2 step_up=no".to_string(),
    ]
}

fn without(lines: Vec<String>, prefix: &str) -> Vec<String> {
    lines
        .into_iter()
        .filter(|line| !line.starts_with(prefix))
        .collect()
}

fn with_extra(mut lines: Vec<String>, extra: &str) -> Vec<String> {
    lines.push(extra.to_string());
    lines
}

fn text_with(lines: &[String]) -> String {
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

fn expected_config() -> WorkerConfig {
    WorkerConfig {
        worker_id: WORKER_ID.to_string(),
        seal_key_id: SEAL_KEY_ID.to_string(),
        pending_alarm: PendingAlarmThresholds {
            max_count: 10,
            max_age_secs: 60,
        },
        max_pending_per_tenant: 1000,
        stuck_alarm: StuckAlarmThresholds { max_age_secs: 300 },
        tenant_error_policy: atago_admit::worker_config::TenantErrorPolicy::HaltAll,
        default_offline_policy: OfflinePolicy::default(),
        tenant_offline_policies: BTreeMap::new(),
        event_time_policies: BTreeMap::new(),
        event_journal_policies: BTreeMap::new(),
        tenants: vec![TenantEntry {
            tenant_id: [TENANT_BYTE; ID_LEN],
            session_id: [SESSION_BYTE; ID_LEN],
        }],
        event_types: vec![EventTypeEntry {
            name: "test.event".to_string(),
            schemas: vec![1, 2],
            step_up: false,
        }],
    }
}

#[test]
fn a_valid_text_parses_into_the_expected_config() -> TestResult {
    let text = text_with(&base_lines());
    let config = match parse_worker_config(&text) {
        Ok(config) => config,
        Err(error) => return Err(format!("unexpected config error: {error:?}").into()),
    };
    assert_eq!(config, expected_config());
    Ok(())
}

#[test]
fn a_config_without_tenants_is_refused() {
    let text = text_with(&without(base_lines(), "tenant"));
    let expected = Err(ConfigError::NoTenants);
    assert_eq!(parse_worker_config(&text), expected);
}

#[test]
fn a_config_without_event_types_is_refused() {
    let text = text_with(&without(base_lines(), "event_type"));
    let expected = Err(ConfigError::NoEventTypes);
    assert_eq!(parse_worker_config(&text), expected);
}

#[test]
fn a_config_without_worker_id_is_refused() {
    let text = text_with(&without(base_lines(), "worker_id"));
    let expected = Err(ConfigError::MissingWorkerId);
    assert_eq!(parse_worker_config(&text), expected);
}

#[test]
fn a_repeated_tenant_id_is_refused() {
    let repeated = tenant_line(TENANT_BYTE, OTHER_SESSION_BYTE);
    let text = text_with(&with_extra(base_lines(), &repeated));
    let expected = Err(ConfigError::DuplicateTenant { line: EXTRA_LINE });
    assert_eq!(parse_worker_config(&text), expected);
}

#[test]
fn the_type_name_approve_is_refused() {
    let extra = "event_type = approve schemas=1 step_up=yes";
    let text = text_with(&with_extra(base_lines(), extra));
    let expected = Err(ConfigError::ReservedEventTypeName { line: EXTRA_LINE });
    assert_eq!(parse_worker_config(&text), expected);
}

#[test]
fn an_event_type_without_step_up_is_refused() {
    let extra = "event_type = other.event schemas=1";
    let text = text_with(&with_extra(base_lines(), extra));
    let expected = Err(ConfigError::InvalidEventType { line: EXTRA_LINE });
    assert_eq!(parse_worker_config(&text), expected);
}

#[test]
fn an_unknown_key_is_refused() {
    let text = text_with(&with_extra(base_lines(), "color = blue"));
    let expected = Err(ConfigError::UnknownKey { line: EXTRA_LINE });
    assert_eq!(parse_worker_config(&text), expected);
}

#[test]
fn offline_policies_and_event_time_policies_parse_and_override() -> TestResult {
    let mut lines = base_lines();
    lines.push("offline_max_normal_age_secs = 3600".to_string());
    lines.push("rollback_tolerance_secs = 120".to_string());
    lines.push(format!(
        "tenant = {} {} max_age_secs=7200 rollback_secs=30",
        hex_id(0x77),
        hex_id(0x88)
    ));
    lines.push("event_type = ledger.close schemas=1 step_up=no time_policy=strict_lww".to_string());
    let cfg = match parse_worker_config(&text_with(&lines)) {
        Ok(c) => c,
        Err(e) => return Err(format!("unexpected config error: {e:?}").into()),
    };
    assert_eq!(
        cfg.default_offline_policy.max_normal_age_micros(),
        3_600_000_000
    );
    assert_eq!(
        cfg.default_offline_policy.rollback_tolerance_micros(),
        120_000_000
    );
    assert_eq!(
        cfg.offline_policy_for(&[TENANT_BYTE; ID_LEN]),
        cfg.default_offline_policy
    );
    let override_pol = cfg.offline_policy_for(&[0x77; ID_LEN]);
    assert_eq!(override_pol.max_normal_age_micros(), 7_200_000_000);
    assert_eq!(override_pol.rollback_tolerance_micros(), 30_000_000);
    assert_eq!(cfg.time_policy_for("test.event"), TimePolicy::OfflinePos);
    assert_eq!(cfg.time_policy_for("ledger.close"), TimePolicy::StrictLww);
    Ok(())
}

#[test]
fn out_of_bounds_offline_policy_or_bad_time_policy_is_refused() {
    let mut too_small = base_lines();
    too_small.push("offline_max_normal_age_secs = 60".to_string());
    assert!(matches!(
        parse_worker_config(&text_with(&too_small)),
        Err(ConfigError::InvalidOfflinePolicy { .. })
    ));

    let mut bad_time = base_lines();
    bad_time.push("event_type = bad.policy schemas=1 step_up=no time_policy=magic".to_string());
    assert!(matches!(
        parse_worker_config(&text_with(&bad_time)),
        Err(ConfigError::InvalidEventType { .. })
    ));
}
