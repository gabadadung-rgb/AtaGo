//! Public PII side-channel helpers on [`ClientEngineCore`] (`H5-eta2`).
//!
//! Keeps `atago-vault-sql` types private to `atago-client-engine` so thin boundary crates
//! (`atago-ffi`, `atago-agent`) only depend on pure types and redacted DTOs.

use std::fmt;

use atago_core::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN, HASH_LEN, UUID_LEN};
use atago_core::idle_lock::MonotonicMicros;
use atago_core::pii_envelope::{
    decode_envelope, encode_envelope, envelope_hash, envelope_preimage, frame_envelope,
    verify_tombstone, MergeOutcome, PiiActor, PiiBody, PiiCert, PiiChannel, PiiDevice, PiiEnvelope,
    PiiOp, PiiRejectCode, PiiServerKey, PiiTrust, VerifiedPii,
};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::{ActorSignerPort, DeviceSignerPort};
use atago_vault_sql::pii_store::PiiStoreError;
use zeroize::Zeroizing;

use super::{vault_v2_session, ActiveSession, ClientEngineCore, EngineGuard, TimeSource};
use crate::error::ClientEngineError;
use crate::pii_ram_index::PiiSearchHit;

/// Hard upper bound for `pii_search_customers` result count.
pub const MAX_PII_SEARCH_LIMIT: usize = 64;

/// Sanitized error type for PII side-channel operations (never contains raw PII).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientPiiError {
    VaultLocked,
    OwnerSessionRequired,
    ActorMismatch,
    PartyRefErased,
    VerifyKeyConflict,
    InvalidInput,
    Rejected(PiiRejectCode),
    SigningFailed,
    StorageFailed,
    CompressionForbidden,
}

impl fmt::Display for ClientPiiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VaultLocked => f.write_str("pii operation requires unlocked vault"),
            Self::OwnerSessionRequired => f.write_str("pii erase requires active owner session"),
            Self::ActorMismatch => f.write_str("pii actor signer does not match active session"),
            Self::PartyRefErased => f.write_str("party reference has been erased"),
            Self::VerifyKeyConflict => f.write_str("pii verify key conflict"),
            Self::InvalidInput => f.write_str("invalid pii request input"),
            Self::Rejected(code) => write!(f, "pii envelope rejected: {code}"),
            Self::SigningFailed => f.write_str("pii envelope signing failed"),
            Self::StorageFailed => f.write_str("pii local storage operation failed"),
            Self::CompressionForbidden => f.write_str("pii payload compression is forbidden"),
        }
    }
}

impl std::error::Error for ClientPiiError {}

impl From<PiiRejectCode> for ClientPiiError {
    fn from(code: PiiRejectCode) -> Self {
        if code == PiiRejectCode::PartyRefErased {
            Self::PartyRefErased
        } else {
            Self::Rejected(code)
        }
    }
}

impl From<PiiStoreError> for ClientPiiError {
    fn from(err: PiiStoreError) -> Self {
        match err {
            PiiStoreError::Rejected(PiiRejectCode::PartyRefErased) => Self::PartyRefErased,
            PiiStoreError::Rejected(code) => Self::Rejected(code),
            PiiStoreError::VerifyKeyConflict => Self::VerifyKeyConflict,
            PiiStoreError::InvalidInput => Self::InvalidInput,
            PiiStoreError::Database(atago_core::error::DomainError::VaultLocked) => {
                Self::VaultLocked
            }
            PiiStoreError::Database(_) | PiiStoreError::SyncSeqRegression => Self::StorageFailed,
        }
    }
}

impl From<ClientEngineError> for ClientPiiError {
    fn from(err: ClientEngineError) -> Self {
        match err {
            ClientEngineError::OwnerRoleRequired => Self::OwnerSessionRequired,
            ClientEngineError::VaultLocked | ClientEngineError::SessionLocked(_) => {
                Self::VaultLocked
            }
            _ => Self::StorageFailed,
        }
    }
}

/// Lookup result for a single `party_ref`.
pub enum ClientPiiLookup {
    Active(PiiSearchHit),
    Tombstoned,
    Absent,
}

impl fmt::Debug for ClientPiiLookup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Active(hit) => f.debug_tuple("Active").field(hit).finish(),
            Self::Tombstoned => f.write_str("Tombstoned"),
            Self::Absent => f.write_str("Absent"),
        }
    }
}

/// Input payload for `ClientEngineCore::pii_upsert_customer`.
pub struct ClientPiiUpsertInput {
    pub party_ref: [u8; UUID_LEN],
    pub display_name: Zeroizing<String>,
    pub contact_phone: Option<Zeroizing<String>>,
    pub occurred_at_us: i64,
}

impl fmt::Debug for ClientPiiUpsertInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientPiiUpsertInput")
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

/// Outcome of a local PII upsert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientPiiUpsertOutcome {
    Applied {
        envelope_hash: [u8; HASH_LEN],
        occurred_at_us: i64,
    },
    IgnoredOlder,
}

/// Owned capability certificate for cross-thread `ClientEngineHandle` tombstone verification.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnedPiiCert {
    pub subject_actor_id: [u8; UUID_LEN],
    pub cert_cbor: Vec<u8>,
    pub owner_sig: [u8; ED25519_SIG_LEN],
    pub revoked: bool,
}

impl fmt::Debug for OwnedPiiCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedPiiCert")
            .field("subject_actor_id", &self.subject_actor_id)
            .field("cert_cbor_len", &self.cert_cbor.len())
            .field("revoked", &self.revoked)
            .finish_non_exhaustive()
    }
}

/// Owned trust bundle passed across the worker channel for tombstone verification.
#[derive(Clone, Default)]
pub struct ClientPiiTombstoneTrust {
    pub owner_pubs: Vec<[u8; ED25519_PUBKEY_LEN]>,
    pub devices: Vec<PiiDevice>,
    pub actors: Vec<PiiActor>,
    pub certs: Vec<OwnedPiiCert>,
}

impl fmt::Debug for ClientPiiTombstoneTrust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientPiiTombstoneTrust")
            .field("owner_pubs", &self.owner_pubs.len())
            .field("devices", &self.devices.len())
            .field("actors", &self.actors.len())
            .field("certs", &self.certs.len())
            .finish()
    }
}

struct TombstoneTrustRef<'a> {
    owner_pubs: &'a [[u8; ED25519_PUBKEY_LEN]],
    devices: &'a [PiiDevice],
    actors: &'a [PiiActor],
    certs: &'a [PiiCert<'a>],
}

fn validate_nonzero_party_ref(party_ref: &[u8; UUID_LEN]) -> Result<(), ClientPiiError> {
    if party_ref.iter().all(|b| *b == 0) {
        return Err(ClientPiiError::InvalidInput);
    }
    Ok(())
}

fn decode_active_hit(
    party_ref: [u8; UUID_LEN],
    cbor: &[u8],
) -> Result<PiiSearchHit, ClientPiiError> {
    let env = decode_envelope(cbor)?;
    let preimage = envelope_preimage(&env)?;
    let PiiBody::Upsert {
        display_name,
        contact_phone,
    } = env.body
    else {
        return Err(ClientPiiError::Rejected(PiiRejectCode::MalformedEnvelope));
    };
    Ok(PiiSearchHit {
        party_ref,
        display_name: Zeroizing::new(display_name),
        contact_phone: contact_phone.map(Zeroizing::new),
        version_occurred_at_us: env.occurred_at,
        version_hash: envelope_hash(&preimage),
    })
}

fn fill_nonzero_nonce(entropy: &mut impl EntropyPort) -> Result<[u8; 16], ClientPiiError> {
    let mut nonce = [0u8; 16];
    for _ in 0..4 {
        entropy
            .fill(&mut nonce)
            .map_err(|_| ClientPiiError::SigningFailed)?;
        if nonce != [0u8; 16] {
            return Ok(nonce);
        }
    }
    Err(ClientPiiError::SigningFailed)
}

fn sign_envelope<D: DeviceSignerPort>(
    device_signer: &D,
    actor_signer: &dyn ActorSignerPort,
    tenant_id: [u8; UUID_LEN],
    party_ref: [u8; UUID_LEN],
    nonce_128: [u8; 16],
    occurred_at: i64,
    body: PiiBody,
) -> Result<([u8; HASH_LEN], Vec<u8>, PiiEnvelope), ClientPiiError> {
    let mut env = PiiEnvelope {
        tenant_id,
        device_id: *device_signer.device_id().as_bytes(),
        actor_id: *actor_signer.actor_id().as_bytes(),
        party_ref,
        nonce_128,
        occurred_at,
        body,
        sig_device: [0u8; ED25519_SIG_LEN],
        sig_actor: [0u8; ED25519_SIG_LEN],
    };
    let preimage = envelope_preimage(&env)?;
    let hash = envelope_hash(&preimage);
    env.sig_device = device_signer
        .sign_device_preimage(&preimage)
        .map_err(|_| ClientPiiError::SigningFailed)?;
    env.sig_actor = actor_signer
        .sign_actor_preimage(&preimage)
        .map_err(|_| ClientPiiError::SigningFailed)?;
    let cbor = encode_envelope(&env)?;
    Ok((hash, cbor, env))
}

fn to_verified_upsert(hash: [u8; HASH_LEN], env: PiiEnvelope) -> VerifiedPii {
    VerifiedPii {
        op: PiiOp::Upsert,
        tenant_id: env.tenant_id,
        device_id: env.device_id,
        actor_id: env.actor_id,
        party_ref: env.party_ref,
        occurred_at_us: env.occurred_at,
        envelope_hash: hash,
        body: env.body,
    }
}

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    pub(super) fn rebuild_pii_ram_with_guard(
        &mut self,
        guard: &EngineGuard,
    ) -> Result<(), ClientEngineError> {
        let rows = guard
            .list_active_party_pii(&self.config.tenant_id)
            .map_err(|_| ClientEngineError::InvalidConfig("pii store gagal dibaca".to_owned()))?;
        self.pii_ram_index
            .rebuild_from_store(&rows)
            .map_err(|_| ClientEngineError::InvalidConfig("pii index gagal dibangun".to_owned()))
    }

    fn require_pii_session(
        &mut self,
        owner_only: bool,
    ) -> Result<(MonotonicMicros, atago_core::ids::ActorId), ClientPiiError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let session = self
            .active_session
            .as_ref()
            .ok_or(ClientPiiError::VaultLocked)?;
        if owner_only && !matches!(session, ActiveSession::Owner(_)) {
            return Err(ClientPiiError::OwnerSessionRequired);
        }
        Ok((now, session.actor_id()))
    }

    /// Searches active customer PII strictly in zeroized RAM (`limit <= 64`).
    pub fn pii_search_customers(
        &mut self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<PiiSearchHit>, ClientPiiError> {
        let _ = self.require_pii_session(false)?;
        if limit > MAX_PII_SEARCH_LIMIT {
            return Err(ClientPiiError::InvalidInput);
        }
        Ok(self.pii_ram_index.search(query, limit))
    }

    /// Looks up one `party_ref`, distinguishing `Active`, `Tombstoned`, and `Absent`.
    pub fn pii_get_customer(
        &mut self,
        party_ref: [u8; UUID_LEN],
    ) -> Result<ClientPiiLookup, ClientPiiError> {
        let _ = self.require_pii_session(false)?;
        validate_nonzero_party_ref(&party_ref)?;
        let guard = self.guard.as_ref().ok_or(ClientPiiError::VaultLocked)?;
        if guard.has_party_tombstone(&self.config.tenant_id, &party_ref)? {
            return Ok(ClientPiiLookup::Tombstoned);
        }
        match guard.get_party_pii_envelope(&self.config.tenant_id, &party_ref)? {
            Some(cbor) => Ok(ClientPiiLookup::Active(decode_active_hit(
                party_ref, &cbor,
            )?)),
            None => Ok(ClientPiiLookup::Absent),
        }
    }

    /// Signs, persists atomically (`local_party_pii` + `pii_outbox`), and indexes a local upsert.
    pub fn pii_upsert_customer(
        &mut self,
        input: ClientPiiUpsertInput,
        actor_signer: &dyn ActorSignerPort,
    ) -> Result<ClientPiiUpsertOutcome, ClientPiiError> {
        let (now, active_actor) = self.require_pii_session(false)?;
        if actor_signer.actor_id() != active_actor {
            return Err(ClientPiiError::ActorMismatch);
        }
        validate_nonzero_party_ref(&input.party_ref)?;
        let body = PiiBody::Upsert {
            display_name: input.display_name.as_str().to_owned(),
            contact_phone: input.contact_phone.as_ref().map(|p| p.as_str().to_owned()),
        };
        body.validate()?;
        let nonce = fill_nonzero_nonce(&mut self.entropy)?;
        let (hash, cbor, env) = sign_envelope(
            &self.device_signer,
            actor_signer,
            self.config.tenant_id,
            input.party_ref,
            nonce,
            input.occurred_at_us,
            body,
        )?;
        let verified = to_verified_upsert(hash, env);
        let outcome = self.persist_local_upsert(now, &verified, &cbor)?;
        self.apply_upsert_outcome(outcome, verified)
    }

    /// Signs, persists atomically, and indexes a local upsert using the active locked session signer.
    pub fn pii_upsert_customer_active(
        &mut self,
        input: ClientPiiUpsertInput,
    ) -> Result<ClientPiiUpsertOutcome, ClientPiiError> {
        let (now, active_actor) = self.require_pii_session(false)?;
        let actor_signer = self
            .active_locked_actor
            .as_ref()
            .ok_or(ClientPiiError::VaultLocked)?;
        if actor_signer.actor_id() != active_actor {
            return Err(ClientPiiError::ActorMismatch);
        }
        validate_nonzero_party_ref(&input.party_ref)?;
        let body = PiiBody::Upsert {
            display_name: input.display_name.as_str().to_owned(),
            contact_phone: input.contact_phone.as_ref().map(|p| p.as_str().to_owned()),
        };
        body.validate()?;
        let nonce = fill_nonzero_nonce(&mut self.entropy)?;
        let (hash, cbor, env) = sign_envelope(
            &self.device_signer,
            actor_signer,
            self.config.tenant_id,
            input.party_ref,
            nonce,
            input.occurred_at_us,
            body,
        )?;
        let verified = to_verified_upsert(hash, env);
        let outcome = self.persist_local_upsert(now, &verified, &cbor)?;
        self.apply_upsert_outcome(outcome, verified)
    }

    fn persist_local_upsert(
        &mut self,
        now: MonotonicMicros,
        verified: &VerifiedPii,
        cbor: &[u8],
    ) -> Result<MergeOutcome, ClientPiiError> {
        let mut guard = self.guard.take().ok_or(ClientPiiError::VaultLocked)?;
        let outcome = {
            let mut session = vault_v2_session::make_active_vault_session(
                &mut self.v2_idle_tracker,
                &self.key_page,
                &mut self.vault,
            );
            guard.enqueue_local_pii_upsert(&mut session, now, verified, cbor)
        };
        self.guard = Some(guard);
        Ok(outcome?)
    }

    fn apply_upsert_outcome(
        &mut self,
        outcome: MergeOutcome,
        verified: VerifiedPii,
    ) -> Result<ClientPiiUpsertOutcome, ClientPiiError> {
        match outcome {
            MergeOutcome::Apply(_) => {
                if let PiiBody::Upsert {
                    display_name,
                    contact_phone,
                } = verified.body
                {
                    self.pii_ram_index.apply_upsert(
                        verified.party_ref,
                        display_name,
                        contact_phone,
                        verified.occurred_at_us,
                        verified.envelope_hash,
                    );
                }
                Ok(ClientPiiUpsertOutcome::Applied {
                    envelope_hash: verified.envelope_hash,
                    occurred_at_us: verified.occurred_at_us,
                })
            }
            MergeOutcome::NoOp => Ok(ClientPiiUpsertOutcome::IgnoredOlder),
        }
    }

    /// Builds a fixed-bucket (`256..=4096`) Owner-signed `PII_ERASE` frame without deleting locally.
    pub fn pii_build_erase_frame(
        &mut self,
        party_ref: [u8; UUID_LEN],
        occurred_at_us: i64,
        actor_signer: &dyn ActorSignerPort,
    ) -> Result<Vec<u8>, ClientPiiError> {
        let (_now, active_actor) = self.require_pii_session(true)?;
        if actor_signer.actor_id() != active_actor {
            return Err(ClientPiiError::ActorMismatch);
        }
        validate_nonzero_party_ref(&party_ref)?;
        let nonce = fill_nonzero_nonce(&mut self.entropy)?;
        let (_hash, cbor, _env) = sign_envelope(
            &self.device_signer,
            actor_signer,
            self.config.tenant_id,
            party_ref,
            nonce,
            occurred_at_us,
            PiiBody::Erase,
        )?;
        Ok(frame_envelope(&cbor)?)
    }

    /// Stores append-only server tombstone verify keys into `local_pii_verify_keys`.
    pub fn pii_upsert_verify_keys(
        &mut self,
        keys: &[PiiServerKey],
    ) -> Result<usize, ClientPiiError> {
        let (now, _actor) = self.require_pii_session(false)?;
        let mut guard = self.guard.take().ok_or(ClientPiiError::VaultLocked)?;
        let res = {
            let mut session = vault_v2_session::make_active_vault_session(
                &mut self.v2_idle_tracker,
                &self.key_page,
                &mut self.vault,
            );
            guard.upsert_pii_verify_keys(&mut session, now, &self.config.tenant_id, keys)
        };
        self.guard = Some(guard);
        Ok(res?)
    }

    /// Verifies a server tombstone (historical mode + `local_pii_verify_keys`), purges
    /// `local_party_pii` & `pii_outbox` atomically, and removes the party from `PiiRamIndex`.
    pub fn pii_apply_tombstone(
        &mut self,
        tombstone_cbor: &[u8],
        trust_owner_pubs: &[[u8; ED25519_PUBKEY_LEN]],
        trust_devices: &[PiiDevice],
        trust_actors: &[PiiActor],
        trust_certs: &[PiiCert<'_>],
    ) -> Result<bool, ClientPiiError> {
        let (now, _actor) = self.require_pii_session(false)?;
        let trust_ref = TombstoneTrustRef {
            owner_pubs: trust_owner_pubs,
            devices: trust_devices,
            actors: trust_actors,
            certs: trust_certs,
        };
        let mut guard = self.guard.take().ok_or(ClientPiiError::VaultLocked)?;
        let outcome = self.verify_and_store_tombstone(&mut guard, now, tombstone_cbor, &trust_ref);
        self.guard = Some(guard);
        let (party_ref, inserted) = outcome?;
        self.pii_ram_index.remove_party(&party_ref);
        Ok(inserted)
    }

    fn verify_and_store_tombstone(
        &mut self,
        guard: &mut EngineGuard,
        now: MonotonicMicros,
        tombstone_cbor: &[u8],
        trust_ref: &TombstoneTrustRef<'_>,
    ) -> Result<([u8; UUID_LEN], bool), ClientPiiError> {
        let server_keys = guard.list_pii_verify_keys(&self.config.tenant_id)?;
        let trust = PiiTrust {
            tenant_id: self.config.tenant_id,
            channel: PiiChannel::Lan,
            devices: trust_ref.devices,
            actors: trust_ref.actors,
            certs: trust_ref.certs,
            owner_pubs: trust_ref.owner_pubs,
            server_keys: &server_keys,
        };
        let verified = verify_tombstone(tombstone_cbor, &trust)?;
        let mut session = vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        let inserted =
            guard.apply_verified_pii_tombstone(&mut session, now, &verified, tombstone_cbor)?;
        Ok((verified.party_ref, inserted))
    }

    /// Applies a tombstone using an owned [`ClientPiiTombstoneTrust`] bundle.
    pub fn pii_apply_tombstone_owned(
        &mut self,
        tombstone_cbor: &[u8],
        trust: &ClientPiiTombstoneTrust,
    ) -> Result<bool, ClientPiiError> {
        let certs: Vec<PiiCert<'_>> = trust
            .certs
            .iter()
            .map(|c| PiiCert {
                subject_actor_id: c.subject_actor_id,
                cert_cbor: c.cert_cbor.as_slice(),
                owner_sig: &c.owner_sig,
                revoked: c.revoked,
            })
            .collect();
        self.pii_apply_tombstone(
            tombstone_cbor,
            &trust.owner_pubs,
            &trust.devices,
            &trust.actors,
            &certs,
        )
    }
}
