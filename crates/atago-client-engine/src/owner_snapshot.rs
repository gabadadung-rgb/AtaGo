//! Converts owner-only cost rows into the on-disk snapshot shape (ADR-0164).

use std::collections::BTreeMap;

use atago_vault_sql::snapshot::{OwnerCostRecord, OwnerSnapshot};

use crate::{Owner, OwnerCostItemView, Session};

fn record_of(item: &OwnerCostItemView) -> OwnerCostRecord {
    OwnerCostRecord {
        item_id: *item.item_id.as_bytes(),
        cost_price_minor: item.cost_price_minor,
        selling_price_minor: item.selling_price_minor,
        margin_minor: item.margin_minor,
        payout_minor: item.payout_minor,
        cost_hlc_us: item.cost_hlc_us,
    }
}

/// Builds the snapshot in `item_id` order; a repeated id keeps the last row, like the RAM state.
/// The `Session<Owner>` witness makes this unreachable from cashier code at compile time.
pub(crate) fn owner_snapshot_from(
    _owner: &Session<Owner>,
    items: &[OwnerCostItemView],
) -> OwnerSnapshot {
    let by_id: BTreeMap<[u8; 16], OwnerCostRecord> = items
        .iter()
        .map(|item| (*item.item_id.as_bytes(), record_of(item)))
        .collect();
    OwnerSnapshot {
        items: by_id.into_values().collect(),
    }
}
