//! MAC-then-parse binary codec for `pin_state.bin` v2.
//!
//! Legacy `b"ATAGOPIN"` magic is checked strictly BEFORE verifying the V2 MAC so legacy
//! files are never misclassified as corrupt or overwritten.

use crate::constants::{KDF_SECRET_LEN, UUID_LEN};
use crate::vault_v2::aad::{compute_mac, derive_pin_state_mac_key, verify_mac_ct};
use crate::vault_v2::consts::{
    MAC_LEN, MAX_BACKOFF_MS, MAX_PIN_ACTOR_ENTRIES, MAX_PIN_STATE_BYTES, PIN_ACTOR_ENTRY_LEN,
    PIN_GLOBAL_BLOCK_LEN, PIN_STATE_HEADER_LEN, PIN_STATE_MAGIC, PIN_STATE_MIN_LEN,
    PIN_STATE_V1_MAGIC, PIN_STATE_VERSION, SERVER_FLAG_ABSENT, SERVER_FLAG_PRESENT,
};
use crate::vault_v2::error::VaultV2Error;
use crate::vault_v2::generation::PinStateMagic;
use crate::vault_v2::types::{
    ActorId, ActorPinState, BackoffTimer, DeviceId, LoadedPinState, PinStateV2, TenantId,
};

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], ()> {
        let end = self.pos.checked_add(N).ok_or(())?;
        let slice = self.data.get(self.pos..end).ok_or(())?;
        self.pos = end;
        <[u8; N]>::try_from(slice).map_err(|_| ())
    }

    fn take_u8(&mut self) -> Result<u8, ()> {
        Ok(self.take_array::<1>()?[0])
    }

    fn take_u16_be(&mut self) -> Result<u16, ()> {
        Ok(u16::from_be_bytes(self.take_array::<2>()?))
    }

    fn take_u64_be(&mut self) -> Result<u64, ()> {
        Ok(u64::from_be_bytes(self.take_array::<8>()?))
    }

    fn take_i64_be(&mut self) -> Result<i64, ()> {
        Ok(i64::from_be_bytes(self.take_array::<8>()?))
    }

    fn is_eof(&self) -> bool {
        self.pos == self.data.len()
    }
}

/// Inspects raw `pin_state.bin` magic bytes without touching MAC verification.
pub fn peek_pin_state_magic(bytes: Option<&[u8]>) -> PinStateMagic {
    let Some(data) = bytes else {
        return PinStateMagic::Absent;
    };
    if data.starts_with(&PIN_STATE_V1_MAGIC) {
        return PinStateMagic::V1;
    }
    if data.starts_with(&PIN_STATE_MAGIC) {
        return PinStateMagic::V2;
    }
    PinStateMagic::Unknown
}

fn validate_timer(timer: &BackoffTimer) -> bool {
    if timer.backoff_ms > MAX_BACKOFF_MS {
        return false;
    }
    if timer.server_flag != SERVER_FLAG_ABSENT && timer.server_flag != SERVER_FLAG_PRESENT {
        return false;
    }
    if timer.server_flag == SERVER_FLAG_ABSENT && timer.lock_started_server_us != 0 {
        return false;
    }
    if timer.backoff_ms == 0 {
        return timer.lock_started_mono_ms == 0
            && timer.last_seen_mono_ms == 0
            && timer.server_flag == SERVER_FLAG_ABSENT
            && timer.lock_started_server_us == 0;
    }
    timer.last_seen_mono_ms >= timer.lock_started_mono_ms
}

fn write_timer(out: &mut Vec<u8>, timer: &BackoffTimer) {
    out.extend_from_slice(&timer.backoff_ms.to_be_bytes());
    out.extend_from_slice(&timer.lock_started_mono_ms.to_be_bytes());
    out.extend_from_slice(&timer.last_seen_mono_ms.to_be_bytes());
    out.push(timer.server_flag);
    out.extend_from_slice(&timer.lock_started_server_us.to_be_bytes());
}

fn read_timer(cursor: &mut Cursor<'_>) -> Result<BackoffTimer, ()> {
    let timer = BackoffTimer {
        backoff_ms: cursor.take_u64_be()?,
        lock_started_mono_ms: cursor.take_u64_be()?,
        last_seen_mono_ms: cursor.take_u64_be()?,
        server_flag: cursor.take_u8()?,
        lock_started_server_us: cursor.take_i64_be()?,
    };
    if !validate_timer(&timer) {
        return Err(());
    }
    Ok(timer)
}

fn validate_pin_state_for_encode(state: &PinStateV2) -> Result<u8, VaultV2Error> {
    if state.actors.len() > MAX_PIN_ACTOR_ENTRIES
        || !validate_timer(&state.device_timer)
        || !validate_timer(&state.owner_pin_change_timer)
        || state.actors.iter().any(|e| !validate_timer(&e.actor_timer))
    {
        return Err(VaultV2Error::StateWriteFailed);
    }
    u8::try_from(state.actors.len()).map_err(|_| VaultV2Error::StateWriteFailed)
}

fn write_actor_entries(out: &mut Vec<u8>, actors: &[ActorPinState]) {
    for entry in actors {
        out.extend_from_slice(&entry.actor_id.0);
        out.extend_from_slice(&entry.failed_count.to_be_bytes());
        write_timer(out, &entry.actor_timer);
    }
}

/// Encodes and MAC-signs a validated `PinStateV2`.
pub fn encode_pin_state(
    state: &PinStateV2,
    device_secret: &[u8; KDF_SECRET_LEN],
) -> Result<Vec<u8>, VaultV2Error> {
    let actor_count = validate_pin_state_for_encode(state)?;
    let capacity = PIN_STATE_HEADER_LEN
        + PIN_GLOBAL_BLOCK_LEN
        + 1
        + state.actors.len() * PIN_ACTOR_ENTRY_LEN
        + MAC_LEN;
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(&PIN_STATE_MAGIC);
    out.extend_from_slice(&PIN_STATE_VERSION.to_be_bytes());
    out.extend_from_slice(&state.tenant_id.0);
    out.extend_from_slice(&state.device_id.0);
    out.extend_from_slice(&state.device_failed_count.to_be_bytes());
    write_timer(&mut out, &state.device_timer);
    write_timer(&mut out, &state.owner_pin_change_timer);
    out.push(actor_count);
    write_actor_entries(&mut out, &state.actors);
    let key = derive_pin_state_mac_key(device_secret);
    out.extend_from_slice(&compute_mac(&key, &out));
    if out.len() > MAX_PIN_STATE_BYTES {
        return Err(VaultV2Error::StateWriteFailed);
    }
    Ok(out)
}

fn check_pin_state_header(
    cursor: &mut Cursor<'_>,
    expected_tenant: TenantId,
    expected_device: DeviceId,
) -> Option<LoadedPinState> {
    let Ok(magic) = cursor.take_array::<4>() else {
        return Some(LoadedPinState::Corrupt);
    };
    if magic != PIN_STATE_MAGIC {
        return Some(LoadedPinState::Corrupt);
    }
    let Ok(version) = cursor.take_u16_be() else {
        return Some(LoadedPinState::Corrupt);
    };
    if version != PIN_STATE_VERSION {
        return Some(LoadedPinState::UnsupportedVersion);
    }
    let (Ok(tenant_bytes), Ok(device_bytes)) = (
        cursor.take_array::<UUID_LEN>(),
        cursor.take_array::<UUID_LEN>(),
    ) else {
        return Some(LoadedPinState::Corrupt);
    };
    if TenantId(tenant_bytes) != expected_tenant || DeviceId(device_bytes) != expected_device {
        return Some(LoadedPinState::Corrupt);
    }
    None
}

fn read_actor_entries(
    cursor: &mut Cursor<'_>,
    actor_count: usize,
) -> Result<Vec<ActorPinState>, ()> {
    if actor_count > MAX_PIN_ACTOR_ENTRIES {
        return Err(());
    }
    let mut actors = Vec::with_capacity(actor_count);
    for _ in 0..actor_count {
        let actor_id = ActorId(cursor.take_array::<UUID_LEN>()?);
        let failed_count = cursor.take_u16_be()?;
        let actor_timer = read_timer(cursor)?;
        if actors
            .iter()
            .any(|a: &ActorPinState| a.actor_id == actor_id)
        {
            return Err(());
        }
        actors.push(ActorPinState {
            actor_id,
            failed_count,
            actor_timer,
        });
    }
    Ok(actors)
}

fn parse_pin_state_body(
    body: &[u8],
    expected_tenant: TenantId,
    expected_device: DeviceId,
) -> LoadedPinState {
    let mut cursor = Cursor::new(body);
    if let Some(err_state) = check_pin_state_header(&mut cursor, expected_tenant, expected_device) {
        return err_state;
    }
    let (Ok(device_failed_count), Ok(device_timer), Ok(owner_pin_change_timer), Ok(count_u8)) = (
        cursor.take_u16_be(),
        read_timer(&mut cursor),
        read_timer(&mut cursor),
        cursor.take_u8(),
    ) else {
        return LoadedPinState::Corrupt;
    };
    let Ok(actors) = read_actor_entries(&mut cursor, usize::from(count_u8)) else {
        return LoadedPinState::Corrupt;
    };
    if !cursor.is_eof() {
        return LoadedPinState::Corrupt;
    }
    LoadedPinState::Valid(PinStateV2 {
        tenant_id: expected_tenant,
        device_id: expected_device,
        device_failed_count,
        device_timer,
        owner_pin_change_timer,
        actors,
    })
}

/// Checks legacy V1 magic first, then verifies MAC in constant time, then parses strictly.
pub fn decode_pin_state(
    bytes: &[u8],
    device_secret: &[u8; KDF_SECRET_LEN],
    expected_tenant: TenantId,
    expected_device: DeviceId,
) -> LoadedPinState {
    if bytes.starts_with(&PIN_STATE_V1_MAGIC) {
        return LoadedPinState::LegacyV1;
    }
    if bytes.len() < PIN_STATE_HEADER_LEN + MAC_LEN || bytes.len() > MAX_PIN_STATE_BYTES {
        return LoadedPinState::Corrupt;
    }
    let body_len = bytes.len() - MAC_LEN;
    let Some((body, mac_slice)) = bytes.split_at_checked(body_len) else {
        return LoadedPinState::Corrupt;
    };
    let key = derive_pin_state_mac_key(device_secret);
    if !verify_mac_ct(&key, body, mac_slice) {
        return LoadedPinState::Corrupt;
    }
    if bytes.len() < PIN_STATE_MIN_LEN {
        return parse_version_only(body);
    }
    parse_pin_state_body(body, expected_tenant, expected_device)
}

fn parse_version_only(body: &[u8]) -> LoadedPinState {
    let mut cursor = Cursor::new(body);
    if let (Ok(magic), Ok(version)) = (cursor.take_array::<4>(), cursor.take_u16_be()) {
        if magic == PIN_STATE_MAGIC && version != PIN_STATE_VERSION {
            return LoadedPinState::UnsupportedVersion;
        }
    }
    LoadedPinState::Corrupt
}
