//! Parsing of the worker configuration text (Step 6G-1, ADR-0100 item 2, ADR-0111, ADR-0118).
//!
//! Pure: it receives the text and returns a value or a `ConfigError`. It reads no file and
//! opens no connection. One setting per line in the form `key = value`; blank lines and lines
//! starting with `#` are ignored. Line numbers in errors start at 1.

use std::collections::BTreeMap;

use atago_core::clock_drift_check::OfflinePolicy;
use atago_core::constants::{
    APPROVE_ACTION as RESERVED_TYPE_NAME, DEFAULT_OFFLINE_NORMAL_AGE_MICROS,
    DEFAULT_ROLLBACK_TOLERANCE_MICROS, MICROS_PER_SEC as CORE_MICROS_PER_SEC,
};
use atago_core::type_registry::{JournalPolicy, TimePolicy};

use crate::config_error::ConfigError;

const KEY_WORKER_ID: &str = "worker_id";
const KEY_SEAL_KEY_ID: &str = "seal_key_id";
const KEY_TENANT: &str = "tenant";
const KEY_EVENT_TYPE: &str = "event_type";
const KEY_PENDING_ALARM_MAX_COUNT: &str = "pending_alarm_max_count";
const KEY_PENDING_ALARM_MAX_AGE_SECS: &str = "pending_alarm_max_age_secs";
const KEY_MAX_PENDING_PER_TENANT: &str = "max_pending_per_tenant";
const KEY_STUCK_ALARM_MAX_AGE_SECS: &str = "stuck_alarm_max_age_secs";
const KEY_OFFLINE_MAX_AGE_SECS: &str = "offline_max_normal_age_secs";
const KEY_ROLLBACK_TOLERANCE_SECS: &str = "rollback_tolerance_secs";
const KEY_TENANT_ERROR_POLICY: &str = "tenant_error_policy";
const POLICY_HALT_ALL: &str = "halt_all";
const POLICY_QUARANTINE_TENANT: &str = "quarantine_tenant";
const MIN_POSITIVE_SETTING: u64 = 1;
const MICROS_PER_SEC: u64 = 1_000_000;
const SCHEMAS_PREFIX: &str = "schemas=";
const STEP_UP_PREFIX: &str = "step_up=";
const TIME_POLICY_PREFIX: &str = "time_policy=";
const TIME_POLICY_OFFLINE_POS: &str = "offline_pos";
const TIME_POLICY_STRICT_LWW: &str = "strict_lww";
const JOURNAL_POLICY_PREFIX: &str = "journal_policy=";
const JOURNAL_POLICY_REQUIRED: &str = "required";
const JOURNAL_POLICY_FORBIDDEN: &str = "forbidden";
const TENANT_MAX_AGE_PREFIX: &str = "max_age_secs=";
const TENANT_ROLLBACK_PREFIX: &str = "rollback_secs=";
const STEP_UP_YES: &str = "yes";
const STEP_UP_NO: &str = "no";
const COMMENT_PREFIX: char = '#';
const SEPARATOR: char = '=';
const SCHEMA_SEPARATOR: char = ',';
/// The payload `schema` is at least 1 (CLAUDE.md 5.2).
const MIN_SCHEMA_VERSION: u64 = 1;
const ID_LEN: usize = 16;
const HEX_CHARS_PER_BYTE: usize = 2;
const ID_HEX_LEN: usize = ID_LEN * HEX_CHARS_PER_BYTE;
const HEX_RADIX: u32 = 16;
const NIBBLE_BITS: u32 = 4;

/// One tenant the process serves, with the database session it uses (ADR-0097).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantEntry {
    pub tenant_id: [u8; ID_LEN],
    pub session_id: [u8; ID_LEN],
}

/// One event type for the registry. `schemas` and `step_up` have no default (ADR-0100).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventTypeEntry {
    pub name: String,
    pub schemas: Vec<u64>,
    pub step_up: bool,
}

/// Mandatory thresholds for the `PENDING_CAUSAL` stderr alarm (Step 6H-5b, ADR-0108).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAlarmThresholds {
    pub max_count: u64,
    pub max_age_secs: u64,
}

/// Mandatory age threshold for the `U3` (`sync_inbox`) stuck stderr alarm (ADR-0118).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StuckAlarmThresholds {
    pub max_age_secs: u64,
}

#[derive(Debug, Clone, Copy)]
struct TenantOverrideRaw {
    line: usize,
    max_age_secs: Option<u64>,
    rollback_secs: Option<u64>,
}

/// Multi-tenant error isolation mode for `TenantLoopRunner` (ADR-0097, ADR-0133).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TenantErrorPolicy {
    /// Any non-session worker error halts the entire process immediately.
    #[default]
    HaltAll,
    /// Tenant-scoped errors quarantine/evict only the failing tenant; infrastructure and audit
    /// failures still halt the process immediately.
    QuarantineTenant,
}

/// A configuration that passed every rule of ADR-0100 item 2, ADR-0108, ADR-0111, ADR-0118, and ADR-0133.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerConfig {
    pub worker_id: String,
    pub seal_key_id: String,
    pub pending_alarm: PendingAlarmThresholds,
    pub max_pending_per_tenant: u64,
    pub stuck_alarm: StuckAlarmThresholds,
    pub tenant_error_policy: TenantErrorPolicy,
    pub default_offline_policy: OfflinePolicy,
    pub tenant_offline_policies: BTreeMap<[u8; ID_LEN], OfflinePolicy>,
    pub event_time_policies: BTreeMap<String, TimePolicy>,
    pub event_journal_policies: BTreeMap<String, JournalPolicy>,
    pub tenants: Vec<TenantEntry>,
    pub event_types: Vec<EventTypeEntry>,
}

impl WorkerConfig {
    /// Returns the effective `OfflinePolicy` for `tenant_id` (tenant override or process default).
    pub fn offline_policy_for(&self, tenant_id: &[u8; ID_LEN]) -> OfflinePolicy {
        self.tenant_offline_policies
            .get(tenant_id)
            .copied()
            .unwrap_or(self.default_offline_policy)
    }

    /// Returns the `TimePolicy` for `event_type`, defaulting to `TimePolicy::OfflinePos`.
    pub fn time_policy_for(&self, event_type: &str) -> TimePolicy {
        self.event_time_policies
            .get(event_type)
            .copied()
            .unwrap_or(TimePolicy::OfflinePos)
    }

    /// Returns the `JournalPolicy` for `event_type`, defaulting to `JournalPolicy::Required`
    /// (ADR-0120): a type without the token keeps today's strict behaviour.
    pub fn journal_policy_for(&self, event_type: &str) -> JournalPolicy {
        self.event_journal_policies
            .get(event_type)
            .copied()
            .unwrap_or(JournalPolicy::Required)
    }
}

#[derive(Default)]
struct Builder {
    worker_id: Option<String>,
    seal_key_id: Option<String>,
    pending_alarm_max_count: Option<u64>,
    pending_alarm_max_age_secs: Option<u64>,
    max_pending_per_tenant: Option<u64>,
    stuck_alarm_max_age_secs: Option<u64>,
    tenant_error_policy: Option<TenantErrorPolicy>,
    default_max_age_secs: Option<(usize, u64)>,
    default_rollback_secs: Option<(usize, u64)>,
    tenants: Vec<TenantEntry>,
    tenant_overrides: BTreeMap<[u8; ID_LEN], TenantOverrideRaw>,
    event_types: Vec<EventTypeEntry>,
    event_time_policies: BTreeMap<String, TimePolicy>,
    event_journal_policies: BTreeMap<String, JournalPolicy>,
}

impl Builder {
    fn add_tenant(&mut self, line: usize, value: &str) -> Result<(), ConfigError> {
        let (entry, override_raw) = parse_tenant(line, value)?;
        if self
            .tenants
            .iter()
            .any(|known| known.tenant_id == entry.tenant_id)
        {
            return Err(ConfigError::DuplicateTenant { line });
        }
        if let Some(ov) = override_raw {
            self.tenant_overrides.insert(entry.tenant_id, ov);
        }
        self.tenants.push(entry);
        Ok(())
    }

    fn add_event_type(&mut self, line: usize, value: &str) -> Result<(), ConfigError> {
        let (entry, time_policy, journal_policy) = parse_event_type(line, value)?;
        if self
            .event_types
            .iter()
            .any(|known| known.name == entry.name)
        {
            return Err(ConfigError::DuplicateEventType { line });
        }
        if let Some(policy) = time_policy {
            self.event_time_policies.insert(entry.name.clone(), policy);
        }
        if let Some(policy) = journal_policy {
            self.event_journal_policies
                .insert(entry.name.clone(), policy);
        }
        self.event_types.push(entry);
        Ok(())
    }

    fn finish(self) -> Result<WorkerConfig, ConfigError> {
        let worker_id = self.worker_id.ok_or(ConfigError::MissingWorkerId)?;
        let seal_key_id = self.seal_key_id.ok_or(ConfigError::MissingSealKeyId)?;
        let max_count = self
            .pending_alarm_max_count
            .ok_or(ConfigError::MissingPendingAlarmMaxCount)?;
        let max_age_secs = self
            .pending_alarm_max_age_secs
            .ok_or(ConfigError::MissingPendingAlarmMaxAgeSecs)?;
        let max_pending_per_tenant = self
            .max_pending_per_tenant
            .ok_or(ConfigError::MissingMaxPendingPerTenant)?;
        let stuck_max_age_secs = self
            .stuck_alarm_max_age_secs
            .ok_or(ConfigError::MissingStuckAlarmMaxAgeSecs)?;
        if self.tenants.is_empty() {
            return Err(ConfigError::NoTenants);
        }
        if self.event_types.is_empty() {
            return Err(ConfigError::NoEventTypes);
        }
        let default_offline_policy =
            resolve_offline_policy(self.default_max_age_secs, self.default_rollback_secs)?;
        let mut tenant_offline_policies = BTreeMap::new();
        for (tid, ov) in self.tenant_overrides {
            let age_us = match ov.max_age_secs {
                Some(s) => secs_to_micros(ov.line, s)?,
                None => default_offline_policy.max_normal_age_micros(),
            };
            let rb_us = match ov.rollback_secs {
                Some(s) => secs_to_micros(ov.line, s)?,
                None => default_offline_policy.rollback_tolerance_micros(),
            };
            let policy = OfflinePolicy::new(age_us, rb_us)
                .map_err(|_| ConfigError::InvalidOfflinePolicy { line: ov.line })?;
            tenant_offline_policies.insert(tid, policy);
        }
        Ok(WorkerConfig {
            worker_id,
            seal_key_id,
            pending_alarm: PendingAlarmThresholds {
                max_count,
                max_age_secs,
            },
            max_pending_per_tenant,
            stuck_alarm: StuckAlarmThresholds {
                max_age_secs: stuck_max_age_secs,
            },
            tenant_error_policy: self.tenant_error_policy.unwrap_or_default(),
            default_offline_policy,
            tenant_offline_policies,
            event_time_policies: self.event_time_policies,
            event_journal_policies: self.event_journal_policies,
            tenants: self.tenants,
            event_types: self.event_types,
        })
    }
}

fn secs_to_micros(line: usize, secs: u64) -> Result<i64, ConfigError> {
    let us = secs
        .checked_mul(CORE_MICROS_PER_SEC)
        .ok_or(ConfigError::InvalidOfflinePolicy { line })?;
    i64::try_from(us).map_err(|_| ConfigError::InvalidOfflinePolicy { line })
}

fn resolve_offline_policy(
    max_age_secs: Option<(usize, u64)>,
    rollback_secs: Option<(usize, u64)>,
) -> Result<OfflinePolicy, ConfigError> {
    let line = max_age_secs
        .map(|(l, _)| l)
        .or_else(|| rollback_secs.map(|(l, _)| l))
        .unwrap_or(1);
    let age_us = match max_age_secs {
        Some((l, s)) => secs_to_micros(l, s)?,
        None => DEFAULT_OFFLINE_NORMAL_AGE_MICROS,
    };
    let rb_us = match rollback_secs {
        Some((l, s)) => secs_to_micros(l, s)?,
        None => DEFAULT_ROLLBACK_TOLERANCE_MICROS,
    };
    OfflinePolicy::new(age_us, rb_us).map_err(|_| ConfigError::InvalidOfflinePolicy { line })
}

/// Parses the whole configuration text. The first broken line stops the parsing.
pub fn parse_worker_config(text: &str) -> Result<WorkerConfig, ConfigError> {
    let mut builder = Builder::default();
    for (index, raw) in text.lines().enumerate() {
        let line = index.saturating_add(1);
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with(COMMENT_PREFIX) {
            continue;
        }
        let (key, value) = trimmed
            .split_once(SEPARATOR)
            .ok_or(ConfigError::MalformedLine { line })?;
        apply_line(&mut builder, line, key.trim(), value.trim())?;
    }
    builder.finish()
}

fn apply_line(
    builder: &mut Builder,
    line: usize,
    key: &str,
    value: &str,
) -> Result<(), ConfigError> {
    match key {
        KEY_WORKER_ID => set_once(&mut builder.worker_id, line, value),
        KEY_SEAL_KEY_ID => set_once(&mut builder.seal_key_id, line, value),
        KEY_PENDING_ALARM_MAX_COUNT => {
            set_once_positive_u64(&mut builder.pending_alarm_max_count, line, value)
        }
        KEY_PENDING_ALARM_MAX_AGE_SECS => {
            set_once_age_secs(&mut builder.pending_alarm_max_age_secs, line, value)
        }
        KEY_MAX_PENDING_PER_TENANT => {
            set_once_positive_u64(&mut builder.max_pending_per_tenant, line, value)
        }
        KEY_STUCK_ALARM_MAX_AGE_SECS => {
            set_once_age_secs(&mut builder.stuck_alarm_max_age_secs, line, value)
        }
        KEY_OFFLINE_MAX_AGE_SECS => {
            set_once_policy_secs(&mut builder.default_max_age_secs, line, value)
        }
        KEY_ROLLBACK_TOLERANCE_SECS => {
            set_once_policy_secs(&mut builder.default_rollback_secs, line, value)
        }
        KEY_TENANT_ERROR_POLICY => {
            set_once_tenant_error_policy(&mut builder.tenant_error_policy, line, value)
        }
        KEY_TENANT => builder.add_tenant(line, value),
        KEY_EVENT_TYPE => builder.add_event_type(line, value),
        _ => Err(ConfigError::UnknownKey { line }),
    }
}

fn set_once_tenant_error_policy(
    slot: &mut Option<TenantErrorPolicy>,
    line: usize,
    value: &str,
) -> Result<(), ConfigError> {
    if slot.is_some() {
        return Err(ConfigError::DuplicateKey { line });
    }
    let policy = match value {
        POLICY_HALT_ALL => TenantErrorPolicy::HaltAll,
        POLICY_QUARANTINE_TENANT => TenantErrorPolicy::QuarantineTenant,
        _ => return Err(ConfigError::InvalidValue { line }),
    };
    *slot = Some(policy);
    Ok(())
}

fn set_once_policy_secs(
    slot: &mut Option<(usize, u64)>,
    line: usize,
    value: &str,
) -> Result<(), ConfigError> {
    if slot.is_some() {
        return Err(ConfigError::DuplicateKey { line });
    }
    let parsed: u64 = value
        .parse()
        .map_err(|_| ConfigError::InvalidValue { line })?;
    let micros = secs_to_micros(line, parsed)?;
    let _ = micros;
    *slot = Some((line, parsed));
    Ok(())
}

fn set_once_positive_u64(
    slot: &mut Option<u64>,
    line: usize,
    value: &str,
) -> Result<(), ConfigError> {
    if slot.is_some() {
        return Err(ConfigError::DuplicateKey { line });
    }
    let parsed: u64 = value
        .parse()
        .map_err(|_| ConfigError::InvalidValue { line })?;
    if parsed < MIN_POSITIVE_SETTING {
        return Err(ConfigError::InvalidValue { line });
    }
    *slot = Some(parsed);
    Ok(())
}

fn set_once_age_secs(slot: &mut Option<u64>, line: usize, value: &str) -> Result<(), ConfigError> {
    if slot.is_some() {
        return Err(ConfigError::DuplicateKey { line });
    }
    let mut candidate = None;
    set_once_positive_u64(&mut candidate, line, value)?;
    let secs = candidate.ok_or(ConfigError::InvalidValue { line })?;
    if secs.checked_mul(MICROS_PER_SEC).is_none() {
        return Err(ConfigError::InvalidValue { line });
    }
    *slot = Some(secs);
    Ok(())
}

fn set_once(slot: &mut Option<String>, line: usize, value: &str) -> Result<(), ConfigError> {
    if slot.is_some() {
        return Err(ConfigError::DuplicateKey { line });
    }
    if value.is_empty() || value.chars().any(char::is_whitespace) {
        return Err(ConfigError::InvalidValue { line });
    }
    *slot = Some(value.to_owned());
    Ok(())
}

fn parse_tenant(
    line: usize,
    value: &str,
) -> Result<(TenantEntry, Option<TenantOverrideRaw>), ConfigError> {
    let invalid = ConfigError::InvalidTenant { line };
    let mut parts = value.split_whitespace();
    let tenant = parts.next().ok_or(invalid.clone())?;
    let session = parts.next().ok_or(invalid.clone())?;
    let (Some(tenant_id), Some(session_id)) = (parse_hex_id(tenant), parse_hex_id(session)) else {
        return Err(invalid);
    };
    let mut max_age_secs: Option<u64> = None;
    let mut rollback_secs: Option<u64> = None;
    for extra in parts {
        if let Some(raw) = extra.strip_prefix(TENANT_MAX_AGE_PREFIX) {
            if max_age_secs.is_some() {
                return Err(ConfigError::InvalidOfflinePolicy { line });
            }
            let parsed: u64 = raw
                .parse()
                .map_err(|_| ConfigError::InvalidOfflinePolicy { line })?;
            max_age_secs = Some(parsed);
        } else if let Some(raw) = extra.strip_prefix(TENANT_ROLLBACK_PREFIX) {
            if rollback_secs.is_some() {
                return Err(ConfigError::InvalidOfflinePolicy { line });
            }
            let parsed: u64 = raw
                .parse()
                .map_err(|_| ConfigError::InvalidOfflinePolicy { line })?;
            rollback_secs = Some(parsed);
        } else {
            return Err(ConfigError::InvalidTenant { line });
        }
    }
    let ov = (max_age_secs.is_some() || rollback_secs.is_some()).then_some(TenantOverrideRaw {
        line,
        max_age_secs,
        rollback_secs,
    });
    Ok((
        TenantEntry {
            tenant_id,
            session_id,
        },
        ov,
    ))
}

fn parse_event_type(
    line: usize,
    value: &str,
) -> Result<(EventTypeEntry, Option<TimePolicy>, Option<JournalPolicy>), ConfigError> {
    let invalid = || ConfigError::InvalidEventType { line };
    let mut parts = value.split_whitespace();
    let name = parts.next().ok_or_else(invalid)?;
    if name == RESERVED_TYPE_NAME {
        return Err(ConfigError::ReservedEventTypeName { line });
    }
    let schemas_text = parts
        .next()
        .and_then(|part| part.strip_prefix(SCHEMAS_PREFIX))
        .ok_or_else(invalid)?;
    let step_up_text = parts
        .next()
        .and_then(|part| part.strip_prefix(STEP_UP_PREFIX))
        .ok_or_else(invalid)?;
    let (time_policy, journal_policy) = parse_optional_policies(parts).ok_or_else(invalid)?;
    Ok((
        EventTypeEntry {
            name: name.to_owned(),
            schemas: parse_schemas(schemas_text).ok_or_else(invalid)?,
            step_up: parse_step_up(step_up_text).ok_or_else(invalid)?,
        },
        time_policy,
        journal_policy,
    ))
}

/// Optional `time_policy=` and `journal_policy=` tokens, in any order, each at most once.
/// Any other token, a repeated token, or an unknown value makes the line invalid.
fn parse_optional_policies<'a>(
    tokens: impl Iterator<Item = &'a str>,
) -> Option<(Option<TimePolicy>, Option<JournalPolicy>)> {
    let mut time = None;
    let mut journal = None;
    for token in tokens {
        if let Some(raw) = token.strip_prefix(TIME_POLICY_PREFIX) {
            if time.is_some() {
                return None;
            }
            time = Some(parse_time_policy(raw)?);
            continue;
        }
        let raw = token.strip_prefix(JOURNAL_POLICY_PREFIX)?;
        if journal.is_some() {
            return None;
        }
        journal = Some(parse_journal_policy(raw)?);
    }
    Some((time, journal))
}

fn parse_journal_policy(text: &str) -> Option<JournalPolicy> {
    match text {
        JOURNAL_POLICY_REQUIRED => Some(JournalPolicy::Required),
        JOURNAL_POLICY_FORBIDDEN => Some(JournalPolicy::Forbidden),
        _ => None,
    }
}

fn parse_time_policy(text: &str) -> Option<TimePolicy> {
    match text {
        TIME_POLICY_OFFLINE_POS => Some(TimePolicy::OfflinePos),
        TIME_POLICY_STRICT_LWW => Some(TimePolicy::StrictLww),
        _ => None,
    }
}

fn parse_schemas(text: &str) -> Option<Vec<u64>> {
    let mut versions = Vec::new();
    for part in text.split(SCHEMA_SEPARATOR) {
        let version: u64 = part.parse().ok()?;
        if version < MIN_SCHEMA_VERSION {
            return None;
        }
        versions.push(version);
    }
    Some(versions)
}

fn parse_step_up(text: &str) -> Option<bool> {
    match text {
        STEP_UP_YES => Some(true),
        STEP_UP_NO => Some(false),
        _ => None,
    }
}

fn parse_hex_id(text: &str) -> Option<[u8; ID_LEN]> {
    if text.len() != ID_HEX_LEN {
        return None;
    }
    let mut id = [0u8; ID_LEN];
    let (pairs, _rest) = text.as_bytes().as_chunks::<HEX_CHARS_PER_BYTE>();
    for (slot, pair) in id.iter_mut().zip(pairs) {
        *slot = hex_pair(pair)?;
    }
    Some(id)
}

fn hex_pair(pair: &[u8]) -> Option<u8> {
    let [high, low] = pair else {
        return None;
    };
    Some((hex_digit(*high)? << NIBBLE_BITS) | hex_digit(*low)?)
}

fn hex_digit(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(HEX_RADIX)
        .and_then(|digit| u8::try_from(digit).ok())
}
