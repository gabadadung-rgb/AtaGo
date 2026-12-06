//! Fixed-size raw byte types (SAD 4.1): UUID/ULID = 16 raw bytes, hash = 32 raw bytes.

use crate::constants::{HASH_LEN, UUID_LEN};
use crate::error::DomainError;

macro_rules! define_fixed_bytes {
    ($(#[$meta:meta])* $name:ident, $len:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; $len]);

        impl $name {
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            pub const fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            pub fn try_from_slice(bytes: &[u8]) -> Result<Self, DomainError> {
                let array: [u8; $len] =
                    bytes.try_into().map_err(|_| DomainError::InvalidLength {
                        field: stringify!($name),
                        expected: $len,
                        actual: bytes.len(),
                    })?;
                Ok(Self(array))
            }
        }
    };
}

define_fixed_bytes!(
    /// Event identifier, 16 raw bytes in network order.
    EventId,
    UUID_LEN
);
define_fixed_bytes!(
    /// Device identifier, 16 raw bytes in network order.
    DeviceId,
    UUID_LEN
);
define_fixed_bytes!(
    /// Actor (person) identifier, 16 raw bytes in network order.
    ActorId,
    UUID_LEN
);
define_fixed_bytes!(
    /// Catalog item identifier, 16 raw bytes in network order.
    ItemId,
    UUID_LEN
);
define_fixed_bytes!(
    /// 32 raw hash bytes.
    Hash32,
    HASH_LEN
);

impl Hash32 {
    /// 32 zero bytes: tenant genesis `prev_event_hash` (SAD 4.3).
    /// Also used as device genesis `device_prev_hash` by Vektor Emas 001 (K8).
    pub const ZERO: Self = Self([0u8; HASH_LEN]);
}

define_fixed_bytes!(
    /// Branch or warehouse identifier (`location_id`), 16 raw bytes in network order.
    LocationId,
    UUID_LEN
);
define_fixed_bytes!(
    /// Price book identifier, 16 raw bytes in network order.
    PriceBookId,
    UUID_LEN
);
define_fixed_bytes!(
    /// Promo identifier, 16 raw bytes in network order.
    PromoId,
    UUID_LEN
);
define_fixed_bytes!(
    /// Pseudonymous customer identifier, 16 raw bytes (no PII in the ledger).
    CustomerId,
    UUID_LEN
);
