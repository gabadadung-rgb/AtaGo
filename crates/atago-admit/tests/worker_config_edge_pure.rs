//! Edge-case tests for Step 6G-1 (ADR-0100): the refusal rules of the configuration text that
//! `worker_config_pure.rs` does not cover, and the shape of the error messages. No database.

use atago_admit::config_error::ConfigError;
use atago_admit::worker_config::{parse_worker_config, WorkerConfig};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const WORKER_ID: &str = "worker-1";
const SEAL_KEY_ID: &str = "seal-key-1";
const ID_LEN: usize = 16;
const TENANT_BYTE: u8 = 0x11;
const SESSION_BYTE: u8 = 0x22;
const OTHER_TENANT_BYTE: u8 = 0x44;
/// The base text has four lines, so a line appended to it is line 5.
const EXTRA_LINE: usize = 9;

const BAD_EVENT_TYPES: [&str; 12] = [
    "event_type = other.event schemas=0 step_up=no",
    "event_type = other.event schemas=1,0 step_up=no",
    "event_type = other.event schemas=x step_up=no",
    "event_type = other.event schemas=-1 step_up=no",
    "event_type = other.event schemas= step_up=no",
    "event_type = other.event schemas=1,,2 step_up=no",
    "event_type = other.event schemas=1 step_up=maybe",
    "event_type = other.event schemas=1 step_up=",
    "event_type = other.event schemas=1 step_up=no extra",
    "event_type = other.event step_up=no schemas=1",
    "event_type = other.event",
    "event_type =",
];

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

fn text_with(lines: &[String]) -> String {
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

fn parse_with_extra(extra: &str) -> Result<WorkerConfig, ConfigError> {
    let mut lines = base_lines();
    lines.push(extra.to_string());
    parse_worker_config(&text_with(&lines))
}

fn every_error() -> [ConfigError; 17] {
    let line = EXTRA_LINE;
    [
        ConfigError::NoTenants,
        ConfigError::NoEventTypes,
        ConfigError::MissingWorkerId,
        ConfigError::MissingSealKeyId,
        ConfigError::DuplicateKey { line },
        ConfigError::InvalidValue { line },
        ConfigError::MalformedLine { line },
        ConfigError::UnknownKey { line },
        ConfigError::InvalidTenant { line },
        ConfigError::DuplicateTenant { line },
        ConfigError::InvalidEventType { line },
        ConfigError::DuplicateEventType { line },
        ConfigError::ReservedEventTypeName { line },
        ConfigError::MissingPendingAlarmMaxCount,
        ConfigError::MissingPendingAlarmMaxAgeSecs,
        ConfigError::MissingMaxPendingPerTenant,
        ConfigError::MissingStuckAlarmMaxAgeSecs,
    ]
}

#[test]
fn a_config_without_seal_key_id_is_refused() {
    let lines: Vec<String> = base_lines()
        .into_iter()
        .filter(|line| !line.starts_with("seal_key_id"))
        .collect();
    let expected = Err(ConfigError::MissingSealKeyId);
    assert_eq!(parse_worker_config(&text_with(&lines)), expected);
}

#[test]
fn a_repeated_worker_id_or_seal_key_id_is_refused() {
    for extra in ["worker_id = other", "seal_key_id = other"] {
        let expected = Err(ConfigError::DuplicateKey { line: EXTRA_LINE });
        assert_eq!(parse_with_extra(extra), expected, "{extra}");
    }
}

#[test]
fn an_empty_or_spaced_worker_id_is_refused() {
    for first in ["worker_id =", "worker_id = two words"] {
        let mut lines = base_lines();
        lines.remove(0);
        lines.insert(0, first.to_string());
        let expected = Err(ConfigError::InvalidValue { line: 1 });
        assert_eq!(parse_worker_config(&text_with(&lines)), expected, "{first}");
    }
}

#[test]
fn a_line_without_an_equals_sign_is_refused() {
    let expected = Err(ConfigError::MalformedLine { line: EXTRA_LINE });
    assert_eq!(parse_with_extra("just some words"), expected);
}

#[test]
fn a_malformed_tenant_value_is_refused() {
    let good = hex_id(OTHER_TENANT_BYTE);
    let short = "abcd";
    let not_hex = "zz".repeat(ID_LEN);
    let cases = [
        "tenant =".to_string(),
        format!("tenant = {good}"),
        format!("tenant = {good} {short}"),
        format!("tenant = {short} {good}"),
        format!("tenant = {good} {not_hex}"),
        format!("tenant = {not_hex} {good}"),
        format!("tenant = {good} {good} {good}"),
    ];
    for extra in &cases {
        let expected = Err(ConfigError::InvalidTenant { line: EXTRA_LINE });
        assert_eq!(parse_with_extra(extra), expected, "{extra}");
    }
}

#[test]
fn a_repeated_event_type_name_is_refused() {
    let extra = "event_type = test.event schemas=3 step_up=yes";
    let expected = Err(ConfigError::DuplicateEventType { line: EXTRA_LINE });
    assert_eq!(parse_with_extra(extra), expected);
}

#[test]
fn a_malformed_event_type_value_is_refused() {
    for extra in BAD_EVENT_TYPES {
        let expected = Err(ConfigError::InvalidEventType { line: EXTRA_LINE });
        assert_eq!(parse_with_extra(extra), expected, "{extra}");
    }
}

#[test]
fn a_second_event_type_keeps_its_order_and_step_up_flag() -> TestResult {
    let config = parse_with_extra("event_type = risky.event schemas=7 step_up=yes")
        .map_err(|error| format!("unexpected config error: {error:?}"))?;
    let names: Vec<&str> = config
        .event_types
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    assert_eq!(names, ["test.event", "risky.event"]);
    let second = config.event_types.get(1).ok_or("missing second type")?;
    assert_eq!(second.schemas, [7u64]);
    assert!(second.step_up);
    Ok(())
}

#[test]
fn comments_blank_lines_and_extra_spaces_are_ignored() {
    let text = [
        "# worker settings".to_string(),
        String::new(),
        format!("  worker_id   =   {WORKER_ID}  "),
        format!("seal_key_id={SEAL_KEY_ID}"),
        "  pending_alarm_max_count  =  10  ".to_string(),
        "pending_alarm_max_age_secs=60".to_string(),
        "  max_pending_per_tenant = 1000  ".to_string(),
        "stuck_alarm_max_age_secs=300".to_string(),
        "   # a comment".to_string(),
        tenant_line(TENANT_BYTE, SESSION_BYTE),
        "event_type =   test.event    schemas=1,2   step_up=no".to_string(),
    ]
    .join("\n");
    let plain = parse_worker_config(&text_with(&base_lines()));
    assert!(plain.is_ok());
    assert_eq!(parse_worker_config(&text), plain);
}

#[test]
fn messages_name_the_line_only_when_the_error_has_one() {
    let prefix = format!("Baris {EXTRA_LINE}: ");
    for error in every_error() {
        let message = error.to_string();
        assert!(!message.trim().is_empty());
        match error.line() {
            Some(line) => {
                assert_eq!(line, EXTRA_LINE);
                assert!(message.starts_with(&prefix), "{message}");
            }
            None => assert!(!message.starts_with("Baris"), "{message}"),
        }
    }
}

#[test]
fn every_message_says_the_process_did_not_start() {
    for error in every_error() {
        let message = error.to_string();
        assert!(message.contains("Proses belum dimulai"), "{message}");
    }
}
