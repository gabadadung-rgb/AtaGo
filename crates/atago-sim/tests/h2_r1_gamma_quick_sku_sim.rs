//! Deterministic 2-seed simulation test for `H2-R1-gamma` (`quick_sku_create`).
//!
//! Proves on `SimWorld`:
//! - `quick_sku_create` aged 2 hours (`OfflinePos`) -> `SimOutcome::Admitted`
//! - `catalog_item_upsert` aged 2 hours (`StrictLww`) -> `Quarantined(OfflineWindowExceeded)`
//! - Second `quick_sku_create` on existing `item_id` is a total no-op (catalog + cost unchanged).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::float_arithmetic,
    clippy::indexing_slicing
)]

use atago_admit::apply::QuarantineReason;
use atago_core::catalog_lww::{
    encode_catalog_item_upsert_payload, CatalogItemUpsertSpec, EVENT_TYPE_CATALOG_ITEM_UPSERT,
};
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{GENESIS_DEVICE_HEAD, KEY_BODY};
use atago_core::device_head::next_device_head;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::{EventId, Hash32, ItemId};
use atago_core::preimage::device_preimage;
use atago_core::quick_sku_create::{
    encode_quick_sku_create_body, format_quick_sku_code, QuickSkuCreateSpec,
    EVENT_TYPE_QUICK_SKU_CREATE,
};
use atago_sim::client::SimClient;
use atago_sim::error::SimError;
use atago_sim::rng::{SimRng, SimSeed};
use atago_sim::types::{SimOutcome, SimRole};
use atago_sim::world::SimWorld;

const BASE_WALL_MICROS: i64 = 1_760_000_000_000_000;
const MICROS_PER_SEC: i64 = 1_000_000;
const HOUR_US: i64 = 3_600 * MICROS_PER_SEC;
const TWO_HOURS_US: i64 = 2 * HOUR_US;
const YEAR_US: i64 = 365 * 24 * HOUR_US;
const INITIAL_PRICE_MINOR: i64 = 12_000;
const DUPLICATE_PRICE_MINOR: i64 = 99_000;

struct SimHarness {
    rng: SimRng,
    world: SimWorld,
    client: SimClient,
    dev_head: Hash32,
}

fn build_harness(seed: u64) -> Result<SimHarness, SimError> {
    let mut rng = SimRng::new(SimSeed(seed));
    let mut world = SimWorld::new(&mut rng, BASE_WALL_MICROS)?;
    let mono_val =
        u64::try_from(MICROS_PER_SEC).map_err(|_| SimError::Invariant("mono".to_owned()))?;
    let mono = MonotonicMicros(mono_val);
    let client = SimClient::provision(&mut rng, world.tenant_id(), "h2-r1-gamma", mono)?;
    world.enroll_device(
        client.device_id(),
        client.device_ed25519_pub(),
        client.device_mldsa65_pub(),
    );
    let cert_window = CertValidityWindow::new(0, BASE_WALL_MICROS + YEAR_US)?;
    world.enroll_actor_with_cert(
        client.actor_id(),
        client.actor_ed25519_pub(),
        &[EVENT_TYPE_QUICK_SKU_CREATE, EVENT_TYPE_CATALOG_ITEM_UPSERT],
        cert_window,
    )?;
    Ok(SimHarness {
        rng,
        world,
        client,
        dev_head: Hash32::from_bytes(GENESIS_DEVICE_HEAD),
    })
}

fn submit_event(
    h: &mut SimHarness,
    tag: &[u8],
    event_type: &str,
    body_cbor: &[u8],
    occurred_at_us: i64,
) -> Result<SimOutcome, SimError> {
    let event_id = EventId::from_bytes(h.rng.derive_uuid(tag));
    let env = h.client.sign_bypassing_local_hlc(
        event_id,
        event_type,
        body_cbor,
        occurred_at_us,
        h.dev_head,
    )?;
    let pre = device_preimage(
        &env.device_id,
        &env.event_id,
        &env.prev_hash,
        env.occurred_at_us,
        &env.payload,
    );
    h.dev_head = next_device_head(&pre)?;
    let inbox_id = h.world.submit_to_inbox(env)?;
    h.world.process_inbox_item(inbox_id)
}

fn submit_quick_sku(
    h: &mut SimHarness,
    tag: &[u8],
    item_id: ItemId,
    name: &str,
    price: i64,
    occurred_at_us: i64,
) -> Result<SimOutcome, SimError> {
    let body = encode_quick_sku_create_body(&QuickSkuCreateSpec {
        actor_id: h.client.actor_id(),
        item_id,
        sku: format_quick_sku_code(&item_id),
        item_name: name.to_owned(),
        selling_price_minor: price,
    })?;
    submit_event(h, tag, EVENT_TYPE_QUICK_SKU_CREATE, &body, occurred_at_us)
}

fn extract_body(payload: &[u8]) -> Result<Vec<u8>, SimError> {
    let CborValue::Map(entries) = decode_deterministic(payload)? else {
        return Err(SimError::Invariant("payload root not map".to_owned()));
    };
    match entries.into_iter().find(|(k, _)| *k == KEY_BODY) {
        Some((_, val)) => Ok(encode(&val)?),
        None => Err(SimError::Invariant("missing body".to_owned())),
    }
}

fn submit_upsert_2h_old(h: &mut SimHarness, item_id: ItemId) -> Result<SimOutcome, SimError> {
    let payload = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: h.client.actor_id(),
        item_id,
        sku: Some("LWW-OLD".to_owned()),
        item_name: Some("Stale Upsert".to_owned()),
        selling_price_minor: Some(INITIAL_PRICE_MINOR),
        cost_price_minor: None,
        payout_minor: None,
        is_active: Some(true),
    })?;
    let body = extract_body(&payload)?;
    submit_event(
        h,
        b"upsert_ev",
        EVENT_TYPE_CATALOG_ITEM_UPSERT,
        &body,
        BASE_WALL_MICROS - TWO_HOURS_US,
    )
}

fn run_seed(seed: u64) -> Result<(), SimError> {
    let mut h = build_harness(seed)?;
    let item_id = ItemId::from_bytes(h.rng.derive_uuid(b"qsku_item"));
    let two_hours_ago = BASE_WALL_MICROS - TWO_HOURS_US;

    let d1 = submit_quick_sku(
        &mut h,
        b"qsku_ev_1",
        item_id,
        "Roti Sobek",
        INITIAL_PRICE_MINOR,
        two_hours_ago,
    )?;
    assert_eq!(d1, SimOutcome::Admitted);

    let d_old_upsert = submit_upsert_2h_old(&mut h, item_id)?;
    assert_eq!(
        d_old_upsert,
        SimOutcome::Quarantined(QuarantineReason::OfflineWindowExceeded)
    );

    let d_dup = submit_quick_sku(
        &mut h,
        b"qsku_ev_2",
        item_id,
        "Duplikat Harus NoOp",
        DUPLICATE_PRICE_MINOR,
        BASE_WALL_MICROS,
    )?;
    assert_eq!(d_dup, SimOutcome::Admitted);

    let cat = h
        .world
        .read_lww_cashier_catalog(SimRole::CashierReader)?
        .into_iter()
        .find(|row| row.item_id == item_id)
        .ok_or_else(|| SimError::Invariant("missing catalog row".to_owned()))?;
    assert_eq!(cat.item_name.as_deref(), Some("Roti Sobek"));
    assert_eq!(cat.selling_price_minor, Some(INITIAL_PRICE_MINOR));
    assert!(cat.is_active);

    let cost = h
        .world
        .read_lww_owner_costs(SimRole::OwnerReader)?
        .into_iter()
        .find(|row| row.item_id == item_id)
        .ok_or_else(|| SimError::Invariant("missing cost row".to_owned()))?;
    assert_eq!(cost.cost_price_minor, None);
    assert_eq!(cost.selling_price_minor, Some(INITIAL_PRICE_MINOR));
    assert_eq!(cost.margin_minor, None);
    assert_eq!(cost.payout_minor, 0);
    Ok(())
}

#[test]
fn h2_r1_gamma_quick_sku_create_offline_pos_and_noop_two_seeds() -> Result<(), SimError> {
    run_seed(2_026_122_001)?;
    run_seed(2_026_122_002)?;
    Ok(())
}
