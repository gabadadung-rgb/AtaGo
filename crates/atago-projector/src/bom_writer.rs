//! Item BOM projection writer (Fase 12B-1B slice E1-b; SPEC-12B1B-001..003, -007, -009).
//!
//! Same latest-wins shape as `master_writer`: the parent row carries the winner key and a winning
//! event replaces the parent and all of its components inside the caller's transaction. The
//! payload is only stored here: catalog checks (service, consignment, serial items) belong to
//! the sale-time slice (12B-3). Shared helpers come from `master_writer`.

use atago_core::ids::EventId;
use atago_core::item_bom_upsert::{
    parse_item_bom_upsert, BomComponent, ItemBomUpsertSpec, EVENT_TYPE_ITEM_BOM_UPSERT,
};
use postgres::Transaction;

use crate::error::ProjectorError;
use crate::master_writer::{exec, make_ctx, malformed, plan, record_projected, to_i64};
use crate::master_writer::{Ctx, Param, Plan};

const KEY_BOM: &str = "parent_item_id = encode($2::bytea, 'hex')::uuid";

const SQL_BOM_PARENT: &str = "INSERT INTO atago.item_boms ( \
     tenant_id, parent_item_id, win_occurred_at_us, win_actor_id, win_event_id \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, $5 \
 ) ON CONFLICT (tenant_id, parent_item_id) DO UPDATE SET \
     win_occurred_at_us = EXCLUDED.win_occurred_at_us, win_actor_id = EXCLUDED.win_actor_id, \
     win_event_id = EXCLUDED.win_event_id";

const SQL_DEL_BOM_COMPONENTS: &str = "DELETE FROM atago.item_bom_components \
 WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
   AND parent_item_id = encode($2::bytea, 'hex')::uuid";

const SQL_BOM_COMPONENT: &str = "INSERT INTO atago.item_bom_components ( \
     tenant_id, parent_item_id, component_item_id, component_base_qty_scaled \
 ) VALUES ( \
     encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
     encode($3::bytea, 'hex')::uuid, $4 \
 )";

/// True only for the BOM event type handled by this module.
pub fn is_bom_event_type(event_type: &str) -> bool {
    event_type == EVENT_TYPE_ITEM_BOM_UPSERT
}

fn insert_component(
    tx: &mut Transaction<'_>,
    ctx: &Ctx<'_>,
    parent: &[u8],
    component: &BomComponent,
) -> Result<(), ProjectorError> {
    let item: &[u8] = &component.component_item_id;
    let qty = to_i64(component.component_base_qty_scaled)?;
    exec(tx, SQL_BOM_COMPONENT, &[&ctx.tenant, &parent, &item, &qty])
}

fn upsert_bom_parent(
    tx: &mut Transaction<'_>,
    ctx: &Ctx<'_>,
    parent: &[u8],
) -> Result<(), ProjectorError> {
    exec(
        tx,
        SQL_BOM_PARENT,
        &[
            &ctx.tenant,
            &parent,
            &ctx.mark.occurred_at_us,
            &ctx.actor(),
            &ctx.event(),
        ],
    )
}

fn write_bom(
    tx: &mut Transaction<'_>,
    ctx: &Ctx<'_>,
    spec: &ItemBomUpsertSpec,
) -> Result<(), ProjectorError> {
    let parent: &[u8] = &spec.parent_item_id;
    let key: [Param<'_>; 2] = [&ctx.tenant, &parent];
    let decision = plan(tx, "item_boms", KEY_BOM, &key, &ctx.mark)?;
    if matches!(decision, Plan::Ignore) {
        return Ok(());
    }
    if matches!(decision, Plan::Replace) {
        exec(tx, SQL_DEL_BOM_COMPONENTS, &key)?;
    }
    upsert_bom_parent(tx, ctx, parent)?;
    for component in &spec.components {
        insert_component(tx, ctx, parent, component)?;
    }
    Ok(())
}

/// Projects one `item_bom_upsert` event. A payload that fails the core parser is a hard error
/// (same rule as E-055); an event that loses the latest-wins comparison changes no data but is
/// still recorded in `projected_events`.
pub fn project_bom_event(
    tx: &mut Transaction<'_>,
    tenant: &[u8],
    occurred_at_us: i64,
    event_id: &EventId,
    payload: &[u8],
) -> Result<(), ProjectorError> {
    if occurred_at_us < 0 {
        return Err(ProjectorError::MalformedEventPayload);
    }
    let spec = parse_item_bom_upsert(payload).map_err(malformed)?;
    let ctx = make_ctx(tenant, occurred_at_us, event_id, &spec.actor_id);
    write_bom(tx, &ctx, &spec)?;
    record_projected(tx, tenant, event_id, EVENT_TYPE_ITEM_BOM_UPSERT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::master_writer::is_master_event_type;

    #[test]
    fn only_the_bom_event_type_is_a_bom_event() {
        assert!(is_bom_event_type("item_bom_upsert"));
        assert!(!is_bom_event_type("promo_upsert"));
        assert!(!is_bom_event_type("stock_assembly"));
        assert!(!is_bom_event_type(""));
    }

    #[test]
    fn the_bom_type_stays_outside_the_four_master_types() {
        assert!(!is_master_event_type("item_bom_upsert"));
    }
}
