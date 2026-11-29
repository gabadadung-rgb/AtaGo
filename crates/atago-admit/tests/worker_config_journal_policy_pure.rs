//! Journal policy token of `worker.conf` (ADR-0120 item 1.3). Pure: no file, no database.

use atago_admit::config_error::ConfigError;
use atago_admit::tenant_loop::build_type_registry;
use atago_admit::worker_config::parse_worker_config;
use atago_core::type_registry::{JournalPolicy, TimePolicy};

const BASE: &str = "worker_id = w1\n\
seal_key_id = seal-v1-active\n\
pending_alarm_max_count = 10\n\
pending_alarm_max_age_secs = 3600\n\
max_pending_per_tenant = 100\n\
stuck_alarm_max_age_secs = 3600\n\
tenant = 019a1101000070008000000000000001 019a1101000070008000000000000102\n";

fn config_with(event_lines: &[&str]) -> String {
    let mut text = BASE.to_owned();
    for line in event_lines {
        text.push_str("event_type = ");
        text.push_str(line);
        text.push('\n');
    }
    text
}

fn is_invalid_event_type(text: &str) -> bool {
    matches!(
        parse_worker_config(text),
        Err(ConfigError::InvalidEventType { .. })
    )
}

#[test]
fn old_configuration_without_the_token_is_valid_and_required() {
    let cfg = parse_worker_config(&config_with(&["sale schemas=1 step_up=no"])).expect("valid");
    assert_eq!(cfg.journal_policy_for("sale"), JournalPolicy::Required);
}

#[test]
fn explicit_forbidden_and_required_are_read() {
    let cfg = parse_worker_config(&config_with(&[
        "catalog.item schemas=1 step_up=no journal_policy=forbidden",
        "sale schemas=1 step_up=no journal_policy=required",
    ]))
    .expect("valid");
    assert_eq!(
        cfg.journal_policy_for("catalog.item"),
        JournalPolicy::Forbidden
    );
    assert_eq!(cfg.journal_policy_for("sale"), JournalPolicy::Required);
}

#[test]
fn unknown_type_is_required() {
    let cfg = parse_worker_config(&config_with(&["sale schemas=1 step_up=no"])).expect("valid");
    assert_eq!(
        cfg.journal_policy_for("not.configured"),
        JournalPolicy::Required
    );
}

#[test]
fn both_tokens_are_accepted_in_either_order() {
    let cfg = parse_worker_config(&config_with(&[
        "a schemas=1 step_up=no time_policy=strict_lww journal_policy=forbidden",
        "b schemas=1 step_up=no journal_policy=forbidden time_policy=strict_lww",
    ]))
    .expect("valid");
    for name in ["a", "b"] {
        assert_eq!(
            cfg.journal_policy_for(name),
            JournalPolicy::Forbidden,
            "{name}"
        );
        assert_eq!(cfg.time_policy_for(name), TimePolicy::StrictLww, "{name}");
    }
}

#[test]
fn time_policy_alone_still_works_and_keeps_journal_required() {
    let cfg = parse_worker_config(&config_with(&[
        "ledger.close schemas=1 step_up=no time_policy=strict_lww",
    ]))
    .expect("valid");
    assert_eq!(cfg.time_policy_for("ledger.close"), TimePolicy::StrictLww);
    assert_eq!(
        cfg.journal_policy_for("ledger.close"),
        JournalPolicy::Required
    );
}

#[test]
fn bad_journal_tokens_are_refused() {
    for tail in [
        "journal_policy=",
        "journal_policy=FORBIDDEN",
        "journal_policy=Forbidden",
        "journal_policy=maybe",
        "journal_policy=forbidden journal_policy=forbidden",
        "journal_policy=forbidden journal_policy=required",
        "time_policy=strict_lww time_policy=offline_pos",
        "journal_policy=forbidden extra",
        "journalpolicy=forbidden",
    ] {
        let text = config_with(&[&format!("x schemas=1 step_up=no {tail}")]);
        assert!(is_invalid_event_type(&text), "harus ditolak: {tail}");
    }
}

#[test]
fn registry_is_built_with_the_configured_journal_policy() {
    let cfg = parse_worker_config(&config_with(&[
        "catalog.item schemas=1 step_up=no time_policy=strict_lww journal_policy=forbidden",
        "sale schemas=1 step_up=no",
    ]))
    .expect("valid");
    let registry = build_type_registry(&cfg).expect("registry");
    assert_eq!(
        registry.journal_policy("catalog.item"),
        JournalPolicy::Forbidden
    );
    assert_eq!(registry.journal_policy("sale"), JournalPolicy::Required);
    assert_eq!(registry.time_policy("catalog.item"), TimePolicy::StrictLww);
}
