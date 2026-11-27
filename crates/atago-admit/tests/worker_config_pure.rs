//! Pure tests for Step 6G-1 (ADR-0100): parsing of the worker configuration text. No database
//! and no file access.

use atago_admit::config_error::ConfigError;
use atago_admit::worker_config::{
    parse_worker_config, EventTypeEntry, PendingAlarmThresholds, TenantEntry, WorkerConfig,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const WORKER_ID: &str = "worker-1";
const SEAL_KEY_ID: &str = "seal-key-1";
const ID_LEN: usize = 16;
const TENANT_BYTE: u8 = 0x11;
const SESSION_BYTE: u8 = 0x22;
const OTHER_SESSION_BYTE: u8 = 0x33;
/// The base text has four lines, so a line appended to it is line 5.
const EXTRA_LINE: usize = 7;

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
