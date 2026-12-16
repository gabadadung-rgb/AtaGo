//! Deterministic Scenario 31 harness bridging `ClientEngineCore`, `SimClient`, and `SimWorld`.

use std::path::Path;

use atago_client_engine::{
    ClientEngineCore, ClientEngineError, EngineRuntimeConfig, Intent, ProvisionVaultRequest,
    UnlockVaultRequest,
};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{APPROVE_ACTION, ED25519_SEED_LEN, MICROS_PER_SEC, UUID_LEN};
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::ids::{ActorId, DeviceId, EventId};
use atago_core::ppob_common::{
    EVENT_TYPE_PPOB_DEPOSIT_TOPUP, EVENT_TYPE_PPOB_REFUND, EVENT_TYPE_PPOB_SALE,
    EVENT_TYPE_PPOB_SETTLED,
};
use atago_core::signer::SoftwareEd25519DeviceSigner;
use atago_sim::client::SimClient;
use atago_sim::error::SimError;
use atago_sim::rng::{DeterministicEntropy, SimRng, SimSeed};
use atago_sim::types::{EnvelopeData, SimOutcome};
use atago_sim::world::SimWorld;
use atago_vault_sql::record::{SignedRecordInput, StepUpApproval};
use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

use crate::envelope_codec::decode_client_envelope;
pub use crate::harness_types::{
    ActorSpec, ControlledTime, HwSecurity, S31Engine, SeededSecret, TempDirGuard,
};

pub const BASE_WALL_MICROS: i64 = 1_700_000_000_000_000;
pub const CERT_NOT_BEFORE_US: i64 = 1_600_000_000_000_000;
pub const CERT_NOT_AFTER_US: i64 = 1_900_000_000_000_000;
pub const POS_PIN: &[u8] = b"246810";

struct PosEngineInit {
    tenant_id: [u8; UUID_LEN],
    location_id: [u8; UUID_LEN],
    device_id: DeviceId,
    device_pub: [u8; 32],
    device_seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    secret: SeededSecret,
    entropy: DeterministicEntropy,
}

pub struct S31Harness {
    _dir: TempDirGuard,
    pub rng: SimRng,
    pub time: ControlledTime,
    pub world: SimWorld,
    pub location_id: [u8; UUID_LEN],
    pub profile_id: [u8; UUID_LEN],
    pub cert_window: CertValidityWindow,
    pub cashier: ActorSpec,
    pub supervisor: ActorSpec,
    pub pos_engine: S31Engine,
    pub topup_client: SimClient,
    pub settler_client: SimClient,
}

pub fn map_engine_err(err: ClientEngineError) -> SimError {
    SimError::Invariant(format!("client engine error: {err:?}"))
}

fn derive_pos_device(
    rng: &mut SimRng,
    tenant_id: [u8; UUID_LEN],
    location_id: [u8; UUID_LEN],
) -> PosEngineInit {
    let device_id = DeviceId::from_bytes(rng.derive_uuid(b"s31_pos_device_id"));
    let device_seed = rng.derive_ed25519_seed(b"s31_pos_device_ed25519");
    let device_pub = SigningKey::from_bytes(&device_seed)
        .verifying_key()
        .to_bytes();
    let secret = SeededSecret(Zeroizing::new(rng.derive_32(b"s31_pos_secret")));
    let entropy = rng.fork_entropy(b"s31_pos_entropy");
    PosEngineInit {
        tenant_id,
        location_id,
        device_id,
        device_pub,
        device_seed,
        secret,
        entropy,
    }
}

fn build_pos_engine(
    dir: &Path,
    init: PosEngineInit,
    time: ControlledTime,
    cashier: &ActorSpec,
    cert_window: CertValidityWindow,
) -> Result<S31Engine, SimError> {
    let config = EngineRuntimeConfig::new(
        "Warung PPOB Maju",
        init.device_id,
        init.tenant_id,
        dir.join("pin_state.bin"),
        dir.join("dek.blob"),
        dir.join("vault.db"),
    )
    .with_location_id(init.location_id);
    let signer = SoftwareEd25519DeviceSigner::new(init.device_id, init.device_seed);
    let mut engine =
        ClientEngineCore::open(config, init.secret, HwSecurity, signer, init.entropy, time)
            .map_err(map_engine_err)?;
    engine
        .dispatch_local(Intent::ProvisionVault(ProvisionVaultRequest {
            pin: Zeroizing::new(POS_PIN.to_vec()),
        }))
        .map_err(|(e, _)| map_engine_err(e))?;
    engine
        .dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: Zeroizing::new(POS_PIN.to_vec()),
            actor: cashier.credentials(cert_window),
        }))
        .map_err(|(e, _)| map_engine_err(e))?;
    Ok(engine)
}

fn provision_sim_client(
    rng: &mut SimRng,
    world: &mut SimWorld,
    label: &str,
    actions: &[&str],
    cert_window: CertValidityWindow,
    mono: MonotonicMicros,
) -> Result<SimClient, SimError> {
    let client = SimClient::provision(rng, world.tenant_id(), label, mono)?;
    world.enroll_device(
        client.device_id(),
        client.device_ed25519_pub(),
        client.device_mldsa65_pub(),
    );
    world.enroll_actor_with_cert(
        client.actor_id(),
        client.actor_ed25519_pub(),
        actions,
        cert_window,
    )?;
    Ok(client)
}

pub fn setup_harness(seed: u64) -> Result<S31Harness, SimError> {
    let dir = TempDirGuard::new(seed)?;
    let mut rng = SimRng::new(SimSeed(seed));
    let time = ControlledTime::new(MICROS_PER_SEC, BASE_WALL_MICROS);
    let mut world = SimWorld::new(&mut rng, BASE_WALL_MICROS)?;
    let location_id = rng.derive_uuid(b"s31_location_id");
    let profile_id = rng.derive_uuid(b"s31_ppob_profile_id");
    let cert_window = CertValidityWindow::new(CERT_NOT_BEFORE_US, CERT_NOT_AFTER_US)?;
    let cashier = ActorSpec {
        actor_id: ActorId::from_bytes(rng.derive_uuid(b"s31_cashier")),
        seed: rng.derive_ed25519_seed(b"s31_cashier_ed25519"),
    };
    let supervisor = ActorSpec {
        actor_id: ActorId::from_bytes(rng.derive_uuid(b"s31_supervisor")),
        seed: rng.derive_ed25519_seed(b"s31_supervisor_ed25519"),
    };
    let init = derive_pos_device(&mut rng, world.tenant_id(), location_id);
    let (device_id, device_pub) = (init.device_id, init.device_pub);
    let mut pos_engine = build_pos_engine(dir.path(), init, time.clone(), &cashier, cert_window)?;
    let mldsa_pub = pos_engine
        .device_mldsa65_public_key()
        .map_err(map_engine_err)?;
    world.enroll_device(device_id, device_pub, mldsa_pub);
    world.enroll_actor_with_cert(
        cashier.actor_id,
        cashier.pub_key(),
        &[
            EVENT_TYPE_PPOB_DEPOSIT_TOPUP,
            EVENT_TYPE_PPOB_SALE,
            EVENT_TYPE_PPOB_REFUND,
        ],
        cert_window,
    )?;
    world.enroll_actor_with_cert(
        supervisor.actor_id,
        supervisor.pub_key(),
        &[APPROVE_ACTION],
        cert_window,
    )?;
    let topup_client = provision_sim_client(
        &mut rng,
        &mut world,
        "s31_topup_pos",
        &[EVENT_TYPE_PPOB_DEPOSIT_TOPUP],
        cert_window,
        time.mono(),
    )?;
    let settler_client = provision_sim_client(
        &mut rng,
        &mut world,
        "s31_ppob_settler",
        &[EVENT_TYPE_PPOB_SETTLED],
        cert_window,
        time.mono(),
    )?;
    Ok(S31Harness {
        _dir: dir,
        rng,
        time,
        world,
        location_id,
        profile_id,
        cert_window,
        cashier,
        supervisor,
        pos_engine,
        topup_client,
        settler_client,
    })
}

impl S31Harness {
    pub fn bridge_client_event_to_world(
        &mut self,
        event_id: &EventId,
    ) -> Result<(Vec<u8>, SimOutcome), SimError> {
        let raw = self
            .pos_engine
            .read_recorded_envelope(event_id)
            .map_err(map_engine_err)?
            .ok_or_else(|| SimError::Invariant("missing client recorded envelope".into()))?;
        let env = decode_client_envelope(self.world.tenant_id(), &raw)?;
        let payload = env.payload.clone();
        self.world.set_clock_now(self.time.unix());
        let idx = self.world.submit_to_inbox(env)?;
        let outcome = self.world.process_inbox_item(idx)?;
        if outcome != SimOutcome::Admitted {
            return Err(SimError::Invariant(format!(
                "expected Admitted for client PPOB event, got {outcome:?}"
            )));
        }
        Ok((payload, outcome))
    }

    pub fn record_sim_envelope(
        &mut self,
        use_settler: bool,
        schema: u64,
        event_type: &str,
        body_cbor: &[u8],
        with_supervisor: bool,
    ) -> Result<EnvelopeData, SimError> {
        self.time.advance_seconds(1);
        let occurred_at = self.time.unix();
        let mono = self.time.mono();
        let event_id = EventId::from_bytes(self.rng.derive_uuid(b"s31_sim_event"));
        let sup_signer = self.supervisor.signer();
        let step_up = with_supervisor.then_some(StepUpApproval {
            approver_signer: &sup_signer,
        });
        let input = SignedRecordInput {
            event_id,
            schema,
            event_type,
            body_cbor,
            occurred_at_micros: occurred_at,
            cert_validity: self.cert_window,
            step_up,
        };
        let client = if use_settler {
            &mut self.settler_client
        } else {
            &mut self.topup_client
        };
        if client.sync_lock(mono) == LockState::Locked {
            client.unlock_and_reopen(mono)?;
        }
        let (_, env) = client.record_event(&input, mono)?;
        Ok(env)
    }

    pub fn record_and_admit_sim(
        &mut self,
        use_settler: bool,
        schema: u64,
        event_type: &str,
        body_cbor: &[u8],
        with_supervisor: bool,
    ) -> Result<(EnvelopeData, SimOutcome), SimError> {
        let env =
            self.record_sim_envelope(use_settler, schema, event_type, body_cbor, with_supervisor)?;
        self.world.set_clock_now(env.occurred_at_us);
        let idx = self.world.submit_to_inbox(env.clone())?;
        let outcome = self.world.process_inbox_item(idx)?;
        Ok((env, outcome))
    }
}
