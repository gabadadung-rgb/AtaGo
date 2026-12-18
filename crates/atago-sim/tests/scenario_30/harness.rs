//! Deterministic harness bridging real `ClientEngineCore`, `SimClient`, and `SimWorld`.

use std::path::Path;

use atago_client_engine::{
    ClientEngineCore, ClientEngineError, EnabledCapabilities, EngineRuntimeConfig, Intent,
    ProvisionVaultRequest, UnlockVaultRequest,
};
use atago_core::catalog_lww::LwwWatermark;
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{APPROVE_ACTION, ED25519_SEED_LEN, MICROS_PER_SEC, UUID_LEN};
use atago_core::digital_payment_common::EVENT_TYPE_DIGITAL_PAYMENT_SETTLED;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::ids::{ActorId, DeviceId, EventId, ItemId};
use atago_core::pos_m1::QTY_SCALE;
use atago_core::sale_v2::EVENT_TYPE_SALE_V2;
use atago_core::signer::SoftwareEd25519DeviceSigner;
use atago_core::tender_saga_takeover::EVENT_TYPE_TENDER_SAGA_TAKEOVER;
use atago_sim::client::SimClient;
use atago_sim::error::SimError;
use atago_sim::rng::{DeterministicEntropy, SimRng, SimSeed};
use atago_sim::types::{EnvelopeData, SimOutcome};
use atago_sim::world::SimWorld;
use atago_vault_sql::projection::{CatalogCacheSnapshotItem, LwwCatalogSnapshotItem};
use atago_vault_sql::record::SignedRecordInput;
use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

use crate::envelope_codec::decode_client_envelope;
pub use crate::harness_types::{
    ActorSpec, ControlledTime, HwSecurity, S30Engine, SeededSecret, TempDirGuard,
};

pub const BASE_WALL_MICROS: i64 = 1_700_000_000_000_000;
pub const CERT_NOT_BEFORE_US: i64 = 1_600_000_000_000_000;
pub const CERT_NOT_AFTER_US: i64 = 1_900_000_000_000_000;
pub const POS_PIN: &[u8] = b"135790";

struct PosEngineInit {
    tenant_id: [u8; UUID_LEN],
    location_id: [u8; UUID_LEN],
    device_id: DeviceId,
    device_pub: [u8; 32],
    device_seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    secret: SeededSecret,
    entropy: DeterministicEntropy,
}

struct PosActors {
    cashier_a: ActorSpec,
    cashier_b: ActorSpec,
    supervisor: ActorSpec,
}

pub struct S30Harness {
    _dir: TempDirGuard,
    pub rng: SimRng,
    pub time: ControlledTime,
    pub world: SimWorld,
    pub location_id: [u8; UUID_LEN],
    pub cert_window: CertValidityWindow,
    pub item_rice: ItemId,
    pub cashier_a: ActorSpec,
    pub cashier_b: ActorSpec,
    pub supervisor: ActorSpec,
    pub pos_engine: S30Engine,
    pub online_pos_client: SimClient,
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
    let device_id = DeviceId::from_bytes(rng.derive_uuid(b"s30_pos_device_id"));
    let device_seed = rng.derive_ed25519_seed(b"s30_pos_device_ed25519");
    let device_pub = SigningKey::from_bytes(&device_seed)
        .verifying_key()
        .to_bytes();
    let secret = SeededSecret(Zeroizing::new(rng.derive_32(b"s30_pos_secret")));
    let entropy = rng.fork_entropy(b"s30_pos_entropy");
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

fn derive_pos_actors(rng: &mut SimRng) -> PosActors {
    PosActors {
        cashier_a: ActorSpec {
            actor_id: ActorId::from_bytes(rng.derive_uuid(b"s30_cashier_a")),
            seed: rng.derive_ed25519_seed(b"s30_cashier_a_ed25519"),
        },
        cashier_b: ActorSpec {
            actor_id: ActorId::from_bytes(rng.derive_uuid(b"s30_cashier_b")),
            seed: rng.derive_ed25519_seed(b"s30_cashier_b_ed25519"),
        },
        supervisor: ActorSpec {
            actor_id: ActorId::from_bytes(rng.derive_uuid(b"s30_supervisor")),
            seed: rng.derive_ed25519_seed(b"s30_supervisor_ed25519"),
        },
    }
}

fn build_engine_config(dir: &Path, init: &PosEngineInit) -> EngineRuntimeConfig {
    EngineRuntimeConfig::new(
        "Warung Sembako Maju",
        init.device_id,
        init.tenant_id,
        dir.join("pin_state.bin"),
        dir.join("dek.blob"),
        dir.join("vault.db"),
    )
    .with_location_id(init.location_id)
    .with_capabilities(EnabledCapabilities {
        uom_packaging: true,
        fractional_scale_qty: true,
        wholesale_price_tiers: true,
        split_and_credit_payments: true,
        returnable_containers: true,
        ..EnabledCapabilities::default()
    })
}

fn build_pos_engine(
    dir: &Path,
    init: PosEngineInit,
    time: ControlledTime,
    cashier_a: &ActorSpec,
    cert_window: CertValidityWindow,
) -> Result<S30Engine, SimError> {
    let config = build_engine_config(dir, &init);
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
            actor: cashier_a.credentials(cert_window),
        }))
        .map_err(|(e, _)| map_engine_err(e))?;
    Ok(engine)
}

fn load_initial_catalog(engine: &mut S30Engine, item_rice: ItemId) -> Result<(), SimError> {
    engine
        .dispatch_local(Intent::LoadCatalogSnapshot {
            snapshot: vec![LwwCatalogSnapshotItem {
                item: CatalogCacheSnapshotItem {
                    item_id: item_rice,
                    sku: Some("BRS-5KG".to_owned()),
                    item_name: Some("Beras Premium 5kg".to_owned()),
                    selling_price_minor: Some(70_000),
                    stock_qty_scaled: 100 * QTY_SCALE as i64,
                    is_active: true,
                },
                sku_wm: LwwWatermark::default(),
                item_name_wm: LwwWatermark::default(),
                price_wm: LwwWatermark::default(),
                is_active_wm: LwwWatermark::default(),
            }],
            quarantined_ids: Default::default(),
        })
        .map_err(|(e, _)| map_engine_err(e))?;
    Ok(())
}

fn enroll_pos_actors(
    world: &mut SimWorld,
    device_id: DeviceId,
    device_pub: [u8; 32],
    pos_engine: &mut S30Engine,
    actors: &PosActors,
    cert_window: CertValidityWindow,
) -> Result<(), SimError> {
    let mldsa_pub = pos_engine
        .device_mldsa65_public_key()
        .map_err(map_engine_err)?;
    world.enroll_device(device_id, device_pub, mldsa_pub);
    let cashier_actions = [EVENT_TYPE_SALE_V2, EVENT_TYPE_TENDER_SAGA_TAKEOVER];
    world.enroll_actor_with_cert(
        actors.cashier_a.actor_id,
        actors.cashier_a.pub_key(),
        &cashier_actions,
        cert_window,
    )?;
    world.enroll_actor_with_cert(
        actors.cashier_b.actor_id,
        actors.cashier_b.pub_key(),
        &cashier_actions,
        cert_window,
    )?;
    world.enroll_actor_with_cert(
        actors.supervisor.actor_id,
        actors.supervisor.pub_key(),
        &[APPROVE_ACTION],
        cert_window,
    )?;
    Ok(())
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

fn provision_sim_clients(
    rng: &mut SimRng,
    world: &mut SimWorld,
    cert_window: CertValidityWindow,
    mono: MonotonicMicros,
) -> Result<(SimClient, SimClient), SimError> {
    let online = provision_sim_client(
        rng,
        world,
        "s30_online_pos",
        &[EVENT_TYPE_SALE_V2],
        cert_window,
        mono,
    )?;
    let settler = provision_sim_client(
        rng,
        world,
        "s30_settler",
        &[EVENT_TYPE_DIGITAL_PAYMENT_SETTLED],
        cert_window,
        mono,
    )?;
    Ok((online, settler))
}

fn init_enrolled_pos_engine(
    dir: &Path,
    rng: &mut SimRng,
    world: &mut SimWorld,
    location_id: [u8; UUID_LEN],
    cert_window: CertValidityWindow,
    time: ControlledTime,
) -> Result<(S30Engine, PosActors, ItemId), SimError> {
    let init = derive_pos_device(rng, world.tenant_id(), location_id);
    let (device_id, device_pub) = (init.device_id, init.device_pub);
    let actors = derive_pos_actors(rng);
    let mut engine = build_pos_engine(dir, init, time, &actors.cashier_a, cert_window)?;
    let item_rice = ItemId::from_bytes(rng.derive_uuid(b"s30_item_rice"));
    load_initial_catalog(&mut engine, item_rice)?;
    enroll_pos_actors(
        world,
        device_id,
        device_pub,
        &mut engine,
        &actors,
        cert_window,
    )?;
    Ok((engine, actors, item_rice))
}

pub fn setup_harness(seed: u64) -> Result<S30Harness, SimError> {
    let dir = TempDirGuard::new(seed)?;
    let mut rng = SimRng::new(SimSeed(seed));
    let time = ControlledTime::new(MICROS_PER_SEC, BASE_WALL_MICROS);
    let mut world = SimWorld::new(&mut rng, BASE_WALL_MICROS)?;
    let location_id = rng.derive_uuid(b"s30_location_id");
    let cert_window = CertValidityWindow::new(CERT_NOT_BEFORE_US, CERT_NOT_AFTER_US)?;
    let (pos_engine, actors, item_rice) = init_enrolled_pos_engine(
        dir.path(),
        &mut rng,
        &mut world,
        location_id,
        cert_window,
        time.clone(),
    )?;
    let (online_pos_client, settler_client) =
        provision_sim_clients(&mut rng, &mut world, cert_window, time.mono())?;
    Ok(S30Harness {
        _dir: dir,
        rng,
        time,
        world,
        location_id,
        cert_window,
        item_rice,
        cashier_a: actors.cashier_a,
        cashier_b: actors.cashier_b,
        supervisor: actors.supervisor,
        pos_engine,
        online_pos_client,
        settler_client,
    })
}

impl S30Harness {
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
                "expected Admitted for client event, got {outcome:?}"
            )));
        }
        Ok((payload, outcome))
    }

    pub fn record_and_admit_sim_client(
        &mut self,
        use_settler: bool,
        schema: u64,
        event_type: &str,
        body_cbor: &[u8],
    ) -> Result<(EnvelopeData, SimOutcome), SimError> {
        self.time.advance_seconds(1);
        let occurred_at = self.time.unix();
        let mono = self.time.mono();
        let event_id = EventId::from_bytes(self.rng.derive_uuid(b"s30_sim_event"));
        let input = SignedRecordInput {
            event_id,
            schema,
            event_type,
            body_cbor,
            occurred_at_micros: occurred_at,
            cert_validity: self.cert_window,
            step_up: None,
        };
        let client = if use_settler {
            &mut self.settler_client
        } else {
            &mut self.online_pos_client
        };
        if client.sync_lock(mono) == LockState::Locked {
            client.unlock_and_reopen(mono)?;
        }
        let (_, env) = client.record_event(&input, mono)?;
        self.world.set_clock_now(occurred_at);
        let idx = self.world.submit_to_inbox(env.clone())?;
        let outcome = self.world.process_inbox_item(idx)?;
        Ok((env, outcome))
    }
}
