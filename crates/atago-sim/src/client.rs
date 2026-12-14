//! Simulated POS device backed by real `VaultSession`, `GuardedDb` (SQLCipher),
//! Ed25519 + hedged ML-DSA-65 signing, and post-`REJECT` local recovery.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use atago_core::argon2id::KdfParams;
use atago_core::cbor::{decode_deterministic, CborValue};
use atago_core::constants::{
    ED25519_PUBKEY_LEN, ED25519_SEED_LEN, ED25519_SIG_LEN, IDLE_LOCK_TIMEOUT_SECS,
    KDF_MIN_M_COST_KIB, KDF_MIN_P_COST, KDF_MIN_T_COST, KDF_SECRET_LEN, KEY_APPROVER_ACTOR_ID,
    KEY_DEVICE_ID, KEY_DEVICE_PREV_HASH, KEY_EVENT_ID, KEY_OCCURRED_AT, KEY_PAYLOAD,
    KEY_SIG_ACTOR_ED25519, KEY_SIG_APPROVER_ED25519, KEY_SIG_ED25519, KEY_SIG_MLDSA65,
    MLDSA65_PUBKEY_LEN, MLDSA65_SEED_LEN, MLDSA65_SIG_LEN, UUID_LEN, VAULT_DEK_LEN, VAULT_ID_LEN,
};
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::mldsa_blob::open_mldsa_seed;
use atago_core::payload::encode_validated_payload;
use atago_core::pin_attempt_store::{PinAttemptStore, StoredPinState};
use atago_core::ports::DeviceSecretPort;
use atago_core::preimage::device_preimage;
use atago_core::signer::{
    ActorSignerPort, DeviceMldsaSignerPort, DeviceSignerPort, SoftwareEd25519ActorSigner,
    SoftwareEd25519DeviceSigner, SoftwareMldsa65DeviceSigner,
};
use atago_core::vault_blob::{seal_vault, VaultBlob, VaultContext};
use atago_core::vault_gate::SubmitPinOutcome;
use atago_core::vault_unlock::VaultSession;
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::parked_carts::{
    AutoIdleCartInput, ManualParkedCartInput, ParkedCartLine, StoredParkedCart,
};
use atago_vault_sql::record::SignedRecordInput;
use atago_vault_sql::recovery::{OutboxEntry, ReconcileReport, ResignInput, SyncStatusReply};
use atago_vault_sql::{inspect_query_blob, inspect_query_text};
use zeroize::Zeroizing;

use crate::error::SimError;
use crate::rng::{DeterministicEntropy, SimRng};
use crate::types::EnvelopeData;

static DB_COUNTER: AtomicU64 = AtomicU64::new(0);
const CLIENT_PIN_BYTES: &[u8] = b"246810";

pub struct MemPinStore(pub StoredPinState);

impl PinAttemptStore for MemPinStore {
    fn load(&self) -> Result<StoredPinState, DomainError> {
        Ok(self.0)
    }

    fn persist(&mut self, failures: u8) -> Result<(), DomainError> {
        self.0 = StoredPinState::Provisioned { failures };
        Ok(())
    }
}

pub struct SimDeviceSecret(pub [u8; KDF_SECRET_LEN]);

impl DeviceSecretPort for SimDeviceSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new(self.0))
    }
}

struct TempDbGuard(PathBuf);

impl Drop for TempDbGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Real vault + SQLCipher local POS client driven deterministically by the simulator.
pub struct SimClient {
    tenant_id: [u8; UUID_LEN],
    device_id: DeviceId,
    actor_id: ActorId,
    device_seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    actor_seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    mldsa_seed: Zeroizing<[u8; MLDSA65_SEED_LEN]>,
    dek: Zeroizing<[u8; VAULT_DEK_LEN]>,
    secret: SimDeviceSecret,
    blob: VaultBlob,
    session: VaultSession<MemPinStore>,
    guarded: GuardedDb<SoftwareEd25519ActorSigner, SoftwareMldsa65DeviceSigner>,
    entropy: DeterministicEntropy,
    mldsa_pub: [u8; MLDSA65_PUBKEY_LEN],
    db_path: PathBuf,
    _db_guard: TempDbGuard,
}

impl SimClient {
    pub fn provision(
        rng: &mut SimRng,
        tenant_id: [u8; UUID_LEN],
        tag: &str,
        now: MonotonicMicros,
    ) -> Result<Self, SimError> {
        let device_id = DeviceId::from_bytes(rng.derive_uuid(b"device_id"));
        let actor_id = ActorId::from_bytes(rng.derive_uuid(b"actor_id"));
        let device_seed = rng.derive_ed25519_seed(b"device_ed25519");
        let actor_seed = rng.derive_ed25519_seed(b"actor_ed25519");
        let dek = Zeroizing::new(rng.derive_32(b"vault_dek"));
        let secret = SimDeviceSecret(rng.derive_32(b"device_secret"));
        let mut entropy = rng.fork_entropy(b"client_entropy");

        let seq = DB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let db_path =
            std::env::temp_dir().join(format!("atago_sim_{tag}_{}_{seq}.db", std::process::id()));
        let _ = std::fs::remove_file(&db_path);
        let db_guard = TempDbGuard(db_path.clone());

        let dev_id_bytes: [u8; VAULT_ID_LEN] = *device_id.as_bytes();
        let ten_id_bytes: [u8; VAULT_ID_LEN] = tenant_id;
        let ctx = VaultContext {
            device_id: &dev_id_bytes,
            tenant_id: &ten_id_bytes,
        };
        let params = KdfParams::new(KDF_MIN_M_COST_KIB, KDF_MIN_T_COST, KDF_MIN_P_COST)?;
        let blob = seal_vault(&dek, CLIENT_PIN_BYTES, &ctx, params, &secret, &mut entropy)?;
        let mut session = VaultSession::open(
            MemPinStore(StoredPinState::NotProvisioned),
            IDLE_LOCK_TIMEOUT_SECS,
        )?;
        let outcome =
            session.unlock_with_pin(blob.as_bytes(), CLIENT_PIN_BYTES, &ctx, &secret, now)?;
        if outcome != SubmitPinOutcome::Unlocked {
            return Err(SimError::Invariant("initial vault unlock failed".into()));
        }

        let actor_signer = SoftwareEd25519ActorSigner::new(actor_id, actor_seed.clone());
        let guarded = GuardedDb::open_with_dek_mldsa(
            &db_path,
            &mut session,
            device_id,
            actor_signer,
            &mut entropy,
            now,
        )?;
        let mldsa_pub = guarded
            .mldsa_public_key()
            .ok_or_else(|| SimError::Invariant("missing mldsa public key".into()))?;
        let mldsa_seed = read_mldsa_seed(&db_path, &dek, &device_id)?;

        Ok(Self {
            tenant_id,
            device_id,
            actor_id,
            device_seed,
            actor_seed,
            mldsa_seed,
            dek,
            secret,
            blob,
            session,
            guarded,
            entropy,
            mldsa_pub,
            db_path,
            _db_guard: db_guard,
        })
    }

    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    pub fn actor_id(&self) -> ActorId {
        self.actor_id
    }

    pub fn device_ed25519_pub(&self) -> [u8; ED25519_PUBKEY_LEN] {
        SoftwareEd25519DeviceSigner::new(self.device_id, self.device_seed.clone())
            .public_key_bytes()
    }

    pub fn device_mldsa65_pub(&self) -> [u8; MLDSA65_PUBKEY_LEN] {
        self.mldsa_pub
    }

    pub fn actor_ed25519_pub(&self) -> [u8; ED25519_PUBKEY_LEN] {
        SoftwareEd25519ActorSigner::new(self.actor_id, self.actor_seed.clone()).public_key_bytes()
    }

    pub fn is_open(&self) -> bool {
        self.guarded.is_open()
    }

    pub fn has_actor_key(&self) -> bool {
        self.guarded.has_actor_key()
    }

    pub fn has_mldsa_key(&self) -> bool {
        self.guarded.has_mldsa_key()
    }

    pub fn sync_lock(&mut self, now: MonotonicMicros) -> LockState {
        self.guarded.sync_lock(&mut self.session, now)
    }

    pub fn unlock_and_reopen(&mut self, now: MonotonicMicros) -> Result<(), SimError> {
        let dev_id_bytes: [u8; VAULT_ID_LEN] = *self.device_id.as_bytes();
        let ten_id_bytes: [u8; VAULT_ID_LEN] = self.tenant_id;
        let ctx = VaultContext {
            device_id: &dev_id_bytes,
            tenant_id: &ten_id_bytes,
        };
        let outcome = self.session.unlock_with_pin(
            self.blob.as_bytes(),
            CLIENT_PIN_BYTES,
            &ctx,
            &self.secret,
            now,
        )?;
        if outcome != SubmitPinOutcome::Unlocked {
            return Err(SimError::Invariant("re-unlock failed".into()));
        }
        let actor_signer = SoftwareEd25519ActorSigner::new(self.actor_id, self.actor_seed.clone());
        self.guarded
            .reopen_with_dek_mldsa(&mut self.session, actor_signer, now)?;
        Ok(())
    }

    pub fn record_event(
        &mut self,
        input: &SignedRecordInput<'_>,
        now: MonotonicMicros,
    ) -> Result<(i64, EnvelopeData), SimError> {
        let dev_signer = SoftwareEd25519DeviceSigner::new(self.device_id, self.device_seed.clone());
        let effective = self.guarded.record(
            &mut self.session,
            &dev_signer,
            &mut self.entropy,
            now,
            input,
        )?;
        let env = self.read_stored_envelope(&input.event_id)?;
        Ok((effective, env))
    }

    /// Signs a raw packet directly with this client's keys (bypassing client HLC guard to
    /// simulate a device snapshot/clock rollback reaching the server for Scenario 18).
    pub fn sign_bypassing_local_hlc(
        &mut self,
        event_id: EventId,
        event_type: &str,
        body_cbor: &[u8],
        occurred_at_us: i64,
        prev_hash: Hash32,
    ) -> Result<EnvelopeData, SimError> {
        let dev_signer = SoftwareEd25519DeviceSigner::new(self.device_id, self.device_seed.clone());
        let act_signer = SoftwareEd25519ActorSigner::new(self.actor_id, self.actor_seed.clone());
        let mldsa_signer =
            SoftwareMldsa65DeviceSigner::new(self.device_id, self.mldsa_seed.clone())?;
        let payload = encode_validated_payload(1, event_type, body_cbor, &self.actor_id)?;
        let preimage = device_preimage(
            &self.device_id,
            &event_id,
            &prev_hash,
            occurred_at_us,
            &payload,
        );
        let sig_ed25519 = dev_signer.sign_device_preimage(&preimage)?;
        let sig_mldsa65 = mldsa_signer
            .sign_device_preimage_mldsa65(&preimage, &mut self.entropy)?
            .to_vec();
        let sig_actor_ed25519 = act_signer.sign_actor_preimage(&preimage)?;
        Ok(EnvelopeData {
            tenant_id: self.tenant_id,
            event_id,
            device_id: self.device_id,
            prev_hash,
            occurred_at_us,
            payload,
            sig_ed25519,
            sig_mldsa65,
            sig_actor_ed25519,
            approver_actor_id: None,
            sig_approver_ed25519: None,
        })
    }

    pub fn reconcile_sync_status(
        &mut self,
        now: MonotonicMicros,
        reply: &SyncStatusReply,
    ) -> Result<ReconcileReport, SimError> {
        Ok(self
            .guarded
            .reconcile_sync_status(&mut self.session, now, reply)?)
    }

    pub fn resign_after_reject(
        &mut self,
        now: MonotonicMicros,
        input: &ResignInput<'_>,
    ) -> Result<(i64, EnvelopeData), SimError> {
        let dev_signer = SoftwareEd25519DeviceSigner::new(self.device_id, self.device_seed.clone());
        let new_id = input.new_event_id;
        let effective = self.guarded.resign_after_reject(
            &mut self.session,
            &dev_signer,
            &mut self.entropy,
            now,
            input,
        )?;
        let env = self.read_stored_envelope(&new_id)?;
        Ok((effective, env))
    }

    pub fn outbox_entry(&self, event_id: &EventId) -> Result<Option<OutboxEntry>, SimError> {
        Ok(self.guarded.outbox_entry(event_id)?)
    }

    pub fn save_auto_idle_cart(
        &mut self,
        now: MonotonicMicros,
        lines: &[ParkedCartLine],
        updated_at_micros: i64,
    ) -> Result<(), SimError> {
        self.guarded.save_auto_idle_cart(
            &mut self.session,
            now,
            &AutoIdleCartInput {
                tenant_id: &self.tenant_id,
                actor_id: &self.actor_id,
                lines,
                updated_at_micros,
            },
        )?;
        Ok(())
    }

    pub fn load_auto_idle_cart(
        &self,
        actor_id: &ActorId,
    ) -> Result<Option<StoredParkedCart>, SimError> {
        Ok(self
            .guarded
            .load_auto_idle_cart(&self.tenant_id, actor_id)?)
    }

    pub fn save_manual_parked_cart(
        &mut self,
        now: MonotonicMicros,
        cart_id: [u8; UUID_LEN],
        label: &str,
        lines: &[ParkedCartLine],
        updated_at_micros: i64,
    ) -> Result<(), SimError> {
        self.guarded.save_manual_parked_cart(
            &mut self.session,
            now,
            &ManualParkedCartInput {
                tenant_id: &self.tenant_id,
                actor_id: &self.actor_id,
                cart_id,
                label,
                lines,
                updated_at_micros,
            },
        )?;
        Ok(())
    }

    pub fn list_manual_parked_carts(
        &self,
        actor_id: &ActorId,
    ) -> Result<Vec<StoredParkedCart>, SimError> {
        Ok(self
            .guarded
            .list_manual_parked_carts(&self.tenant_id, actor_id)?)
    }

    pub fn take_manual_parked_cart(
        &mut self,
        now: MonotonicMicros,
        cart_id: [u8; UUID_LEN],
    ) -> Result<Option<StoredParkedCart>, SimError> {
        Ok(self.guarded.take_manual_parked_cart(
            &mut self.session,
            now,
            &self.tenant_id,
            &self.actor_id,
            &cart_id,
        )?)
    }

    pub fn read_stored_envelope(&self, event_id: &EventId) -> Result<EnvelopeData, SimError> {
        let hex = encode_hex_upper(event_id.as_bytes());
        let sql = format!("SELECT cbor FROM local_events WHERE hex(event_id) = '{hex}'");
        let cbor = inspect_query_blob(&self.db_path, &self.dek, &sql)?
            .ok_or_else(|| SimError::Invariant("missing stored envelope".into()))?;
        decode_stored_envelope(self.tenant_id, &cbor)
    }
}

fn read_mldsa_seed(
    db_path: &std::path::Path,
    dek: &[u8; VAULT_DEK_LEN],
    device_id: &DeviceId,
) -> Result<Zeroizing<[u8; MLDSA65_SEED_LEN]>, SimError> {
    let hex = inspect_query_text(
        db_path,
        dek,
        "SELECT value FROM local_meta WHERE key = 'mldsa65_seed_blob'",
    )?
    .ok_or_else(|| SimError::Invariant("missing mldsa65_seed_blob".into()))?;
    let blob = decode_hex_bytes(&hex)?;
    Ok(open_mldsa_seed(&blob, dek, device_id)?)
}

fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, SimError> {
    let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(SimError::Invariant("odd hex length".into()));
    }
    let mut out = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let part =
            std::str::from_utf8(pair).map_err(|_| SimError::Invariant("non-utf8 hex".into()))?;
        let val = u8::from_str_radix(part, 16)
            .map_err(|_| SimError::Invariant("invalid hex byte".into()))?;
        out.push(val);
    }
    Ok(out)
}

fn encode_hex_upper(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02X}"));
    }
    out
}

fn find_bytes<'a>(
    entries: &'a [(&'a str, CborValue<'a>)],
    key: &str,
) -> Result<&'a [u8], SimError> {
    entries
        .iter()
        .find_map(|(k, v)| match v {
            CborValue::Bytes(b) if *k == key => Some(*b),
            _ => None,
        })
        .ok_or_else(|| SimError::Invariant(format!("missing envelope bytes key {key}")))
}

fn find_opt_bytes<'a>(entries: &'a [(&'a str, CborValue<'a>)], key: &str) -> Option<&'a [u8]> {
    entries.iter().find_map(|(k, v)| match v {
        CborValue::Bytes(b) if *k == key => Some(*b),
        _ => None,
    })
}

fn find_uint(entries: &[(&str, CborValue<'_>)], key: &str) -> Result<u64, SimError> {
    entries
        .iter()
        .find_map(|(k, v)| match v {
            CborValue::Uint(val) if *k == key => Some(*val),
            _ => None,
        })
        .ok_or_else(|| SimError::Invariant(format!("missing envelope uint key {key}")))
}

fn fixed_arr<const N: usize>(bytes: &[u8]) -> Result<[u8; N], SimError> {
    bytes
        .try_into()
        .map_err(|_| SimError::Invariant("unexpected byte array length".into()))
}

fn decode_stored_envelope(
    tenant_id: [u8; UUID_LEN],
    cbor: &[u8],
) -> Result<EnvelopeData, SimError> {
    let CborValue::Map(entries) = decode_deterministic(cbor)? else {
        return Err(SimError::Invariant("envelope not a CBOR map".into()));
    };
    let event_id = EventId::try_from_slice(find_bytes(&entries, KEY_EVENT_ID)?)?;
    let device_id = DeviceId::try_from_slice(find_bytes(&entries, KEY_DEVICE_ID)?)?;
    let prev_hash = Hash32::try_from_slice(find_bytes(&entries, KEY_DEVICE_PREV_HASH)?)?;
    let occurred_at = i64::try_from(find_uint(&entries, KEY_OCCURRED_AT)?)
        .map_err(|_| DomainError::InvalidTimestamp)?;
    let payload = find_bytes(&entries, KEY_PAYLOAD)?.to_vec();
    let sig_ed25519 = fixed_arr::<ED25519_SIG_LEN>(find_bytes(&entries, KEY_SIG_ED25519)?)?;
    let mldsa_slice = find_bytes(&entries, KEY_SIG_MLDSA65)?;
    if mldsa_slice.len() != MLDSA65_SIG_LEN {
        return Err(SimError::Invariant("unexpected mldsa sig length".into()));
    }
    let sig_actor_ed25519 =
        fixed_arr::<ED25519_SIG_LEN>(find_bytes(&entries, KEY_SIG_ACTOR_ED25519)?)?;
    let approver_actor_id = find_opt_bytes(&entries, KEY_APPROVER_ACTOR_ID)
        .map(ActorId::try_from_slice)
        .transpose()?;
    let sig_approver_ed25519 = find_opt_bytes(&entries, KEY_SIG_APPROVER_ED25519)
        .map(fixed_arr::<ED25519_SIG_LEN>)
        .transpose()?;

    Ok(EnvelopeData {
        tenant_id,
        event_id,
        device_id,
        prev_hash,
        occurred_at_us: occurred_at,
        payload,
        sig_ed25519,
        sig_mldsa65: mldsa_slice.to_vec(),
        sig_actor_ed25519,
        approver_actor_id,
        sig_approver_ed25519,
    })
}
