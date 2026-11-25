//! Parsing of the worker configuration text (Step 6G-1, ADR-0100 item 2).
//!
//! Pure: it receives the text and returns a value or a `ConfigError`. It reads no file and
//! opens no connection. One setting per line in the form `key = value`; blank lines and lines
//! starting with `#` are ignored. Line numbers in errors start at 1.

use crate::config_error::ConfigError;

const KEY_WORKER_ID: &str = "worker_id";
const KEY_SEAL_KEY_ID: &str = "seal_key_id";
const KEY_TENANT: &str = "tenant";
const KEY_EVENT_TYPE: &str = "event_type";
const SCHEMAS_PREFIX: &str = "schemas=";
const STEP_UP_PREFIX: &str = "step_up=";
const STEP_UP_YES: &str = "yes";
const STEP_UP_NO: &str = "no";
/// Not usable until the SAD decides the namespace of action names (SAD 14, ADR-0100 item 2).
const RESERVED_TYPE_NAME: &str = "approve";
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

/// A configuration that passed every rule of ADR-0100 item 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerConfig {
    pub worker_id: String,
    pub seal_key_id: String,
    pub tenants: Vec<TenantEntry>,
    pub event_types: Vec<EventTypeEntry>,
}

#[derive(Default)]
struct Builder {
    worker_id: Option<String>,
    seal_key_id: Option<String>,
    tenants: Vec<TenantEntry>,
    event_types: Vec<EventTypeEntry>,
}

impl Builder {
    fn add_tenant(&mut self, line: usize, value: &str) -> Result<(), ConfigError> {
        let entry = parse_tenant(line, value)?;
        if self
            .tenants
            .iter()
            .any(|known| known.tenant_id == entry.tenant_id)
        {
            return Err(ConfigError::DuplicateTenant { line });
        }
        self.tenants.push(entry);
        Ok(())
    }

    fn add_event_type(&mut self, line: usize, value: &str) -> Result<(), ConfigError> {
        let entry = parse_event_type(line, value)?;
        if self
            .event_types
            .iter()
            .any(|known| known.name == entry.name)
        {
            return Err(ConfigError::DuplicateEventType { line });
        }
        self.event_types.push(entry);
        Ok(())
    }

    fn finish(self) -> Result<WorkerConfig, ConfigError> {
        let worker_id = self.worker_id.ok_or(ConfigError::MissingWorkerId)?;
        let seal_key_id = self.seal_key_id.ok_or(ConfigError::MissingSealKeyId)?;
        if self.tenants.is_empty() {
            return Err(ConfigError::NoTenants);
        }
        if self.event_types.is_empty() {
            return Err(ConfigError::NoEventTypes);
        }
        Ok(WorkerConfig {
            worker_id,
            seal_key_id,
            tenants: self.tenants,
            event_types: self.event_types,
        })
    }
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
        KEY_TENANT => builder.add_tenant(line, value),
        KEY_EVENT_TYPE => builder.add_event_type(line, value),
        _ => Err(ConfigError::UnknownKey { line }),
    }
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

fn parse_tenant(line: usize, value: &str) -> Result<TenantEntry, ConfigError> {
    let invalid = ConfigError::InvalidTenant { line };
    let mut parts = value.split_whitespace();
    let tenant = parts.next();
    let session = parts.next();
    let extra = parts.next();
    let (Some(tenant), Some(session), None) = (tenant, session, extra) else {
        return Err(invalid);
    };
    match (parse_hex_id(tenant), parse_hex_id(session)) {
        (Some(tenant_id), Some(session_id)) => Ok(TenantEntry {
            tenant_id,
            session_id,
        }),
        _ => Err(invalid),
    }
}

fn parse_event_type(line: usize, value: &str) -> Result<EventTypeEntry, ConfigError> {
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
    if parts.next().is_some() {
        return Err(invalid());
    }
    Ok(EventTypeEntry {
        name: name.to_owned(),
        schemas: parse_schemas(schemas_text).ok_or_else(invalid)?,
        step_up: parse_step_up(step_up_text).ok_or_else(invalid)?,
    })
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
