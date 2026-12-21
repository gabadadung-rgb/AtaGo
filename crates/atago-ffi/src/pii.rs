//! Redacted PII side-channel adapter over [`ClientEngineCore`] (`H5-eta2`).
//!
//! Uses `#![forbid(unsafe_code)]`-clean pure Rust types, `Zeroizing<String>` buffers,
//! manual redacted `Debug` implementations, and sanitized error messages.

use std::fmt;

use atago_client_engine::{
    ClientEngineCore, ClientPiiError, ClientPiiLookup, ClientPiiTombstoneTrust,
    ClientPiiUpsertInput, ClientPiiUpsertOutcome, PiiSearchHit, TimeSource,
};
use atago_core::constants::{HASH_LEN, UUID_LEN};
use atago_core::pii_envelope::PiiServerKey;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::{ActorSignerPort, DeviceSignerPort};
use zeroize::Zeroizing;

/// Redacted PII search result returned by [`FfiPiiAdapter::search_customers`].
pub struct FfiPiiSearchHit {
    pub party_ref: [u8; UUID_LEN],
    pub display_name: Zeroizing<String>,
    pub contact_phone: Option<Zeroizing<String>>,
    pub version_occurred_at_us: i64,
    pub version_hash: [u8; HASH_LEN],
}

impl fmt::Debug for FfiPiiSearchHit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiPiiSearchHit")
            .field("party_ref", &self.party_ref)
            .field("display_name", &"<redacted>")
            .field(
                "contact_phone",
                &self.contact_phone.as_ref().map(|_| "<redacted>"),
            )
            .field("version_occurred_at_us", &self.version_occurred_at_us)
            .finish_non_exhaustive()
    }
}

impl From<PiiSearchHit> for FfiPiiSearchHit {
    fn from(hit: PiiSearchHit) -> Self {
        Self {
            party_ref: hit.party_ref,
            display_name: hit.display_name,
            contact_phone: hit.contact_phone,
            version_occurred_at_us: hit.version_occurred_at_us,
            version_hash: hit.version_hash,
        }
    }
}

/// Lookup result for a single `party_ref`.
pub enum FfiPiiLookup {
    Active(FfiPiiSearchHit),
    Tombstoned,
    Absent,
}

impl fmt::Debug for FfiPiiLookup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Active(hit) => f.debug_tuple("Active").field(hit).finish(),
            Self::Tombstoned => f.write_str("Tombstoned"),
            Self::Absent => f.write_str("Absent"),
        }
    }
}

impl From<ClientPiiLookup> for FfiPiiLookup {
    fn from(lookup: ClientPiiLookup) -> Self {
        match lookup {
            ClientPiiLookup::Active(hit) => Self::Active(hit.into()),
            ClientPiiLookup::Tombstoned => Self::Tombstoned,
            ClientPiiLookup::Absent => Self::Absent,
        }
    }
}

/// Upsert input carrying zeroized PII text buffers with redacted `Debug`.
pub struct FfiPiiUpsertInput {
    pub party_ref: [u8; UUID_LEN],
    pub display_name: Zeroizing<String>,
    pub contact_phone: Option<Zeroizing<String>>,
    pub occurred_at_us: i64,
}

impl fmt::Debug for FfiPiiUpsertInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiPiiUpsertInput")
            .field("party_ref", &self.party_ref)
            .field("display_name", &"<redacted>")
            .field(
                "contact_phone",
                &self.contact_phone.as_ref().map(|_| "<redacted>"),
            )
            .field("occurred_at_us", &self.occurred_at_us)
            .finish()
    }
}

/// Sanitized FFI PII error (never includes raw customer names, phones, or envelopes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FfiPiiError {
    VaultLocked,
    OwnerSessionRequired,
    ActorMismatch,
    PartyRefErased,
    VerifyKeyConflict,
    InvalidInput,
    Rejected,
    SigningFailed,
    StorageFailed,
    CompressionForbidden,
}

impl fmt::Display for FfiPiiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::VaultLocked => "vault terkunci",
            Self::OwnerSessionRequired => "memerlukan sesi owner aktif",
            Self::ActorMismatch => "penanda tangan aktor tidak cocok dengan sesi aktif",
            Self::PartyRefErased => "referensi pelanggan telah dihapus",
            Self::VerifyKeyConflict => "konflik kunci verifikasi tombstone",
            Self::InvalidInput => "input permintaan pii tidak valid",
            Self::Rejected => "amplop pii ditolak",
            Self::SigningFailed => "penandatanganan amplop pii gagal",
            Self::StorageFailed => "operasi penyimpanan pii lokal gagal",
            Self::CompressionForbidden => "kompresi payload pii dilarang",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for FfiPiiError {}

impl From<ClientPiiError> for FfiPiiError {
    fn from(err: ClientPiiError) -> Self {
        match err {
            ClientPiiError::VaultLocked => Self::VaultLocked,
            ClientPiiError::OwnerSessionRequired => Self::OwnerSessionRequired,
            ClientPiiError::ActorMismatch => Self::ActorMismatch,
            ClientPiiError::PartyRefErased => Self::PartyRefErased,
            ClientPiiError::VerifyKeyConflict => Self::VerifyKeyConflict,
            ClientPiiError::InvalidInput => Self::InvalidInput,
            ClientPiiError::Rejected(_) => Self::Rejected,
            ClientPiiError::SigningFailed => Self::SigningFailed,
            ClientPiiError::StorageFailed => Self::StorageFailed,
            ClientPiiError::CompressionForbidden => Self::CompressionForbidden,
        }
    }
}

/// Real PII adapter wrapping [`ClientEngineCore`] without breaking `FfiEngineHandle`.
pub struct FfiPiiAdapter<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    engine: ClientEngineCore<S, P, D, E, T>,
}

impl<S, P, D, E, T> fmt::Debug for FfiPiiAdapter<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiPiiAdapter")
            .field("ram_index_len", &self.engine.pii_ram_index().len())
            .finish()
    }
}

impl<S, P, D, E, T> FfiPiiAdapter<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    pub fn new(engine: ClientEngineCore<S, P, D, E, T>) -> Self {
        Self { engine }
    }

    pub fn engine(&self) -> &ClientEngineCore<S, P, D, E, T> {
        &self.engine
    }

    pub fn engine_mut(&mut self) -> &mut ClientEngineCore<S, P, D, E, T> {
        &mut self.engine
    }

    pub fn into_inner(self) -> ClientEngineCore<S, P, D, E, T> {
        self.engine
    }

    pub fn ram_index_len(&self) -> usize {
        self.engine.pii_ram_index().len()
    }

    pub fn search_customers(
        &mut self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<FfiPiiSearchHit>, FfiPiiError> {
        let hits = self.engine.pii_search_customers(query, limit)?;
        Ok(hits.into_iter().map(FfiPiiSearchHit::from).collect())
    }

    pub fn get_customer(&mut self, party_ref: [u8; UUID_LEN]) -> Result<FfiPiiLookup, FfiPiiError> {
        Ok(self.engine.pii_get_customer(party_ref)?.into())
    }

    pub fn upsert_customer(
        &mut self,
        input: FfiPiiUpsertInput,
        actor_signer: &dyn ActorSignerPort,
    ) -> Result<ClientPiiUpsertOutcome, FfiPiiError> {
        let core_input = ClientPiiUpsertInput {
            party_ref: input.party_ref,
            display_name: input.display_name,
            contact_phone: input.contact_phone,
            occurred_at_us: input.occurred_at_us,
        };
        Ok(self.engine.pii_upsert_customer(core_input, actor_signer)?)
    }

    pub fn build_erase_frame(
        &mut self,
        party_ref: [u8; UUID_LEN],
        occurred_at_us: i64,
        actor_signer: &dyn ActorSignerPort,
    ) -> Result<Vec<u8>, FfiPiiError> {
        Ok(self
            .engine
            .pii_build_erase_frame(party_ref, occurred_at_us, actor_signer)?)
    }

    pub fn upsert_verify_keys(&mut self, keys: &[PiiServerKey]) -> Result<usize, FfiPiiError> {
        Ok(self.engine.pii_upsert_verify_keys(keys)?)
    }

    pub fn apply_tombstone(
        &mut self,
        tombstone_cbor: &[u8],
        trust: &ClientPiiTombstoneTrust,
    ) -> Result<bool, FfiPiiError> {
        Ok(self
            .engine
            .pii_apply_tombstone_owned(tombstone_cbor, trust)?)
    }

    /// Locks the underlying session immediately and zeroizes `PiiRamIndex`.
    pub fn lock_and_zeroize(&mut self) {
        let _ = self.engine.lock_shift_change();
    }
}
