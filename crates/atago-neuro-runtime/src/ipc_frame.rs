//! Bounded, authenticated IPC frame codec for the isolated `:neuro` OS process (ADR-0173).
//!
//! Zero `usize` fields on the wire, explicit little-endian integers, BLAKE3 integrity check,
//! redacted `Debug`, and automatic payload zeroization on `Drop`.

use std::fmt;

use atago_neuro_core::NeuroRoleKind;
use zeroize::Zeroize;

use crate::constants::{
    MAX_IPC_FRAME_BYTES, NEURO_IPC_HEADER_LEN, NEURO_IPC_MAGIC, NEURO_IPC_VERSION,
};
use crate::error::NeuroRuntimeError;

const IPC_HASH_DOMAIN: &[u8] = b"ATAGO_NEURO_IPC_FRAME_V1:";
const HEADER_PREFIX_LEN: usize = 27;

/// Operation code carried by a `:neuro` isolated-process IPC message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum NeuroIpcOp {
    Ping = 1,
    RunPreprocess = 2,
    RunTier0Parse = 3,
    CancelJob = 4,
    AckEvicted = 5,
    WorkerError = 6,
}

impl NeuroIpcOp {
    fn from_byte(byte: u8) -> Result<Self, NeuroRuntimeError> {
        match byte {
            1 => Ok(Self::Ping),
            2 => Ok(Self::RunPreprocess),
            3 => Ok(Self::RunTier0Parse),
            4 => Ok(Self::CancelJob),
            5 => Ok(Self::AckEvicted),
            6 => Ok(Self::WorkerError),
            _ => Err(NeuroRuntimeError::InvalidIpcFrame),
        }
    }
}

fn encode_role(role: NeuroRoleKind) -> u8 {
    match role {
        NeuroRoleKind::Cashier => 1,
        NeuroRoleKind::Owner => 2,
    }
}

fn decode_role(byte: u8) -> Result<NeuroRoleKind, NeuroRuntimeError> {
    match byte {
        1 => Ok(NeuroRoleKind::Cashier),
        2 => Ok(NeuroRoleKind::Owner),
        _ => Err(NeuroRuntimeError::InvalidIpcFrame),
    }
}

/// Authenticated IPC message crossing the main-app <-> `:neuro` process boundary.
#[derive(Clone, PartialEq, Eq)]
pub struct NeuroIpcFrame {
    pub op: NeuroIpcOp,
    pub role: NeuroRoleKind,
    pub epoch_session_gen: u64,
    pub job_id: u64,
    pub payload: Vec<u8>,
}

impl Drop for NeuroIpcFrame {
    fn drop(&mut self) {
        self.payload.zeroize();
    }
}

impl fmt::Debug for NeuroIpcFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NeuroIpcFrame")
            .field("op", &self.op)
            .field("role", &self.role)
            .field("epoch_session_gen", &self.epoch_session_gen)
            .field("job_id", &self.job_id)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

fn compute_frame_hash(header_prefix: &[u8], payload: &[u8]) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(IPC_HASH_DOMAIN);
    hasher.update(header_prefix);
    hasher.update(payload);
    hasher.finalize()
}

fn read_array<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], NeuroRuntimeError> {
    let end = offset
        .checked_add(N)
        .ok_or(NeuroRuntimeError::InvalidIpcFrame)?;
    let slice = bytes
        .get(offset..end)
        .ok_or(NeuroRuntimeError::InvalidIpcFrame)?;
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    Ok(out)
}

/// Encodes a validated `:neuro` IPC frame into canonical wire bytes.
pub fn encode_neuro_ipc_frame(frame: &NeuroIpcFrame) -> Result<Vec<u8>, NeuroRuntimeError> {
    if frame.epoch_session_gen == 0 {
        return Err(NeuroRuntimeError::InvalidEpochGeneration);
    }
    if frame.payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(NeuroRuntimeError::IpcPayloadTooLarge);
    }
    let payload_len =
        u32::try_from(frame.payload.len()).map_err(|_| NeuroRuntimeError::IpcPayloadTooLarge)?;
    let total_len = NEURO_IPC_HEADER_LEN
        .checked_add(frame.payload.len())
        .ok_or(NeuroRuntimeError::IpcPayloadTooLarge)?;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&NEURO_IPC_MAGIC);
    out.push(NEURO_IPC_VERSION);
    out.push(frame.op as u8);
    out.push(encode_role(frame.role));
    out.extend_from_slice(&frame.epoch_session_gen.to_le_bytes());
    out.extend_from_slice(&frame.job_id.to_le_bytes());
    out.extend_from_slice(&payload_len.to_le_bytes());
    let digest = compute_frame_hash(&out, &frame.payload);
    out.extend_from_slice(digest.as_bytes());
    out.extend_from_slice(&frame.payload);
    Ok(out)
}

/// Decodes and integrity-checks a `:neuro` IPC wire frame (fail-closed on trailing bytes).
pub fn decode_neuro_ipc_frame(bytes: &[u8]) -> Result<NeuroIpcFrame, NeuroRuntimeError> {
    if bytes.len() < NEURO_IPC_HEADER_LEN {
        return Err(NeuroRuntimeError::InvalidIpcFrame);
    }
    let magic = read_array::<4>(bytes, 0)?;
    if magic != NEURO_IPC_MAGIC {
        return Err(NeuroRuntimeError::InvalidIpcFrame);
    }
    let version = *bytes.get(4).ok_or(NeuroRuntimeError::InvalidIpcFrame)?;
    if version != NEURO_IPC_VERSION {
        return Err(NeuroRuntimeError::InvalidIpcFrame);
    }
    let op = NeuroIpcOp::from_byte(*bytes.get(5).ok_or(NeuroRuntimeError::InvalidIpcFrame)?)?;
    let role = decode_role(*bytes.get(6).ok_or(NeuroRuntimeError::InvalidIpcFrame)?)?;
    let epoch_session_gen = u64::from_le_bytes(read_array::<8>(bytes, 7)?);
    if epoch_session_gen == 0 {
        return Err(NeuroRuntimeError::InvalidEpochGeneration);
    }
    let job_id = u64::from_le_bytes(read_array::<8>(bytes, 15)?);
    let payload_len = usize::try_from(u32::from_le_bytes(read_array::<4>(bytes, 23)?))
        .map_err(|_| NeuroRuntimeError::IpcPayloadTooLarge)?;
    if payload_len > MAX_IPC_FRAME_BYTES {
        return Err(NeuroRuntimeError::IpcPayloadTooLarge);
    }
    let expected_total = NEURO_IPC_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(NeuroRuntimeError::IpcPayloadTooLarge)?;
    if bytes.len() != expected_total {
        return Err(NeuroRuntimeError::InvalidIpcFrame);
    }
    let wire_hash = blake3::Hash::from(read_array::<32>(bytes, HEADER_PREFIX_LEN)?);
    let header_prefix = bytes
        .get(0..HEADER_PREFIX_LEN)
        .ok_or(NeuroRuntimeError::InvalidIpcFrame)?;
    let payload_slice = bytes
        .get(NEURO_IPC_HEADER_LEN..expected_total)
        .ok_or(NeuroRuntimeError::InvalidIpcFrame)?;
    if compute_frame_hash(header_prefix, payload_slice) != wire_hash {
        return Err(NeuroRuntimeError::IpcIntegrityMismatch);
    }
    Ok(NeuroIpcFrame {
        op,
        role,
        epoch_session_gen,
        job_id,
        payload: payload_slice.to_vec(),
    })
}
