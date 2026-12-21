//! Envelope value types. Every type that can carry `display_name` / `contact_phone` has a
//! manual, redacted `Debug` so raw PII never reaches logs.

use std::fmt;

use crate::constants::{ED25519_SIG_LEN, HASH_LEN, UUID_LEN};

use super::consts::{
    MAX_CONTACT_PHONE_BYTES, MAX_DISPLAY_NAME_BYTES, NONCE_LEN, OP_ERASE, OP_UPSERT,
};
use super::reject::PiiRejectCode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PiiOp {
    Upsert,
    Erase,
}

impl PiiOp {
    pub const fn code(self) -> u8 {
        match self {
            Self::Upsert => OP_UPSERT,
            Self::Erase => OP_ERASE,
        }
    }

    pub fn from_code(code: u64) -> Option<Self> {
        match code {
            c if c == u64::from(OP_UPSERT) => Some(Self::Upsert),
            c if c == u64::from(OP_ERASE) => Some(Self::Erase),
            _ => None,
        }
    }
}

/// Envelope body. `H5` supports `party_kind = CUSTOMER (1)` only, so it is implicit.
#[derive(Clone, PartialEq, Eq)]
pub enum PiiBody {
    Upsert {
        display_name: String,
        contact_phone: Option<String>,
    },
    Erase,
}

impl PiiBody {
    pub fn op(&self) -> PiiOp {
        match self {
            Self::Upsert { .. } => PiiOp::Upsert,
            Self::Erase => PiiOp::Erase,
        }
    }

    /// Length and control-character rules of the body text fields.
    pub fn validate(&self) -> Result<(), PiiRejectCode> {
        match self {
            Self::Erase => Ok(()),
            Self::Upsert {
                display_name,
                contact_phone,
            } => {
                valid_text(display_name, MAX_DISPLAY_NAME_BYTES)?;
                contact_phone
                    .as_deref()
                    .map_or(Ok(()), |phone| valid_text(phone, MAX_CONTACT_PHONE_BYTES))
            }
        }
    }
}

fn valid_text(text: &str, max_bytes: usize) -> Result<(), PiiRejectCode> {
    if text.is_empty() || text.len() > max_bytes || text.chars().any(char::is_control) {
        return Err(PiiRejectCode::MalformedEnvelope);
    }
    Ok(())
}

impl fmt::Debug for PiiBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Erase => f.write_str("PiiBody::Erase"),
            Self::Upsert { contact_phone, .. } => f
                .debug_struct("PiiBody::Upsert")
                .field("display_name", &"<redacted>")
                .field(
                    "contact_phone",
                    &contact_phone.as_ref().map(|_| "<redacted>"),
                )
                .finish(),
        }
    }
}

/// A fully signed envelope as it travels on the wire.
#[derive(Clone, PartialEq, Eq)]
pub struct PiiEnvelope {
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub party_ref: [u8; UUID_LEN],
    pub nonce_128: [u8; NONCE_LEN],
    pub occurred_at: i64,
    pub body: PiiBody,
    pub sig_device: [u8; ED25519_SIG_LEN],
    pub sig_actor: [u8; ED25519_SIG_LEN],
}

impl fmt::Debug for PiiEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PiiEnvelope")
            .field("op", &self.body.op())
            .field("occurred_at", &self.occurred_at)
            .field("body", &self.body)
            .finish_non_exhaustive()
    }
}

/// Result of a successful live or historical verification.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedPii {
    pub op: PiiOp,
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub party_ref: [u8; UUID_LEN],
    pub occurred_at_us: i64,
    pub envelope_hash: [u8; HASH_LEN],
    pub body: PiiBody,
}

impl fmt::Debug for VerifiedPii {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedPii")
            .field("op", &self.op)
            .field("occurred_at_us", &self.occurred_at_us)
            .field("body", &self.body)
            .finish_non_exhaustive()
    }
}
