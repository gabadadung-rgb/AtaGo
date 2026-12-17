//! Pure CmRDT PN-Counter stock reducer for POS M-1 (`"sale"` and `"sale_reversal"`).
//!
//! Zero I/O, zero floats, deterministic integer arithmetic with scale $10^4$ (`QTY_SCALE`).

use std::collections::{BTreeMap, BTreeSet};

use atago_core::ids::{EventId, ItemId};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::payload_shape::decode_payload;
use atago_core::pos_m1::{
    parse_sale_payload, parse_sale_reversal_payload, verify_reversal_journal_entries,
    verify_reversal_matches_parent_sale, DecodedSale, EVENT_TYPE_SALE, EVENT_TYPE_SALE_REVERSAL,
    QTY_SCALE,
};

use crate::error::ProjectorError;

/// Canonical projector name stored in `atago.projection_offsets`.
pub const PROJECTOR_NAME_POS_M1: &str = "pos_m1_catalog";

/// Maximum absolute scaled quantity supported by SQL `NUMERIC(18,4)` (`10^18 - 1`).
pub const MAX_NUMERIC_18_4_SCALED: i128 = 999_999_999_999_999_999;

/// State-based PN-Counter for a single catalog item's stock quantity (scaled by `10_000`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StockPnCounter {
    pub positive_scaled: u128,
    pub negative_scaled: u128,
}

impl StockPnCounter {
    /// Applies a `"sale"` decrement ($N \leftarrow N + `qty_scaled`$).
    pub fn apply_sale(&mut self, qty_scaled: u64) {
        self.negative_scaled = self.negative_scaled.saturating_add(u128::from(qty_scaled));
    }

    /// Applies a verified `"sale_reversal"` increment ($P \leftarrow P + `qty_scaled`$).
    pub fn apply_reversal(&mut self, qty_scaled: u64) {
        self.positive_scaled = self.positive_scaled.saturating_add(u128::from(qty_scaled));
    }

    /// Commutative join of two replicas: component-wise maximum `(max(P1, P2), max(N1, N2))`.
    pub fn merge(&self, other: &Self) -> Self {
        Self {
            positive_scaled: self.positive_scaled.max(other.positive_scaled),
            negative_scaled: self.negative_scaled.max(other.negative_scaled),
        }
    }

    /// Net stock quantity scaled by $10^4$ ($P - N$).
    pub fn net_scaled(&self) -> Result<i128, ProjectorError> {
        let pos =
            i128::try_from(self.positive_scaled).map_err(|_| ProjectorError::NumericOverflow)?;
        let neg =
            i128::try_from(self.negative_scaled).map_err(|_| ProjectorError::NumericOverflow)?;
        let net = pos
            .checked_sub(neg)
            .ok_or(ProjectorError::NumericOverflow)?;
        if net.abs() > MAX_NUMERIC_18_4_SCALED {
            return Err(ProjectorError::NumericOverflow);
        }
        Ok(net)
    }

    /// `true` iff stock quantity is strictly negative ($P < N$).
    pub fn oversell_flag(&self) -> bool {
        self.positive_scaled < self.negative_scaled
    }

    /// Formats `net_scaled` into an exact SQL `NUMERIC(18,4)` decimal string without floats.
    pub fn format_numeric_18_4(&self) -> Result<String, ProjectorError> {
        let net = self.net_scaled()?;
        let abs_val =
            u64::try_from(net.unsigned_abs()).map_err(|_| ProjectorError::NumericOverflow)?;
        let whole = abs_val / QTY_SCALE;
        let frac = abs_val % QTY_SCALE;

        let mut rev_buf = [b'0'; MAX_NUMERIC_18_4_CHARS];
        let mut len = 0usize;

        let mut f = frac;
        for _ in 0..NUMERIC_18_4_FRAC_DIGITS {
            let digit = u8::try_from(f % 10).map_err(|_| ProjectorError::NumericOverflow)?;
            push_rev_ascii(&mut rev_buf, &mut len, b'0'.saturating_add(digit))?;
            f /= 10;
        }

        push_rev_ascii(&mut rev_buf, &mut len, b'.')?;

        let mut w = whole;
        loop {
            let digit = u8::try_from(w % 10).map_err(|_| ProjectorError::NumericOverflow)?;
            push_rev_ascii(&mut rev_buf, &mut len, b'0'.saturating_add(digit))?;
            w /= 10;
            if w == 0 {
                break;
            }
        }

        if net < 0 {
            push_rev_ascii(&mut rev_buf, &mut len, b'-')?;
        }

        let mut out = String::with_capacity(MAX_NUMERIC_18_4_CHARS);
        let mut idx = len;
        while idx > 0 {
            idx = idx.saturating_sub(1);
            if let Some(&token) = rev_buf.get(idx) {
                out.push_str(ascii_numeric_str(token));
            }
        }
        Ok(out)
    }
}

const MAX_NUMERIC_18_4_CHARS: usize = 24;
const NUMERIC_18_4_FRAC_DIGITS: usize = 4;

fn push_rev_ascii(
    buf: &mut [u8; MAX_NUMERIC_18_4_CHARS],
    len: &mut usize,
    byte: u8,
) -> Result<(), ProjectorError> {
    let slot = buf.get_mut(*len).ok_or(ProjectorError::NumericOverflow)?;
    *slot = byte;
    *len = len.saturating_add(1);
    Ok(())
}

fn ascii_numeric_str(byte: u8) -> &'static str {
    match byte {
        b'0' => "0",
        b'1' => "1",
        b'2' => "2",
        b'3' => "3",
        b'4' => "4",
        b'5' => "5",
        b'6' => "6",
        b'7' => "7",
        b'8' => "8",
        b'9' => "9",
        b'.' => ".",
        _ => "-",
    }
}

/// Outcome of feeding a single ledger event into [`CatalogStockReducer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReductionDisposition {
    SaleApplied,
    ReversalApplied,
    AlreadyApplied,
    IgnoredEventType,
}

/// Verifies that persisted `ledger_entries` rows match expected payload journal rows as a multiset.
pub fn verify_ledger_entries_match(
    expected: &[JournalRow],
    actual: &[JournalRow],
) -> Result<(), ProjectorError> {
    if expected.len() != actual.len() {
        return Err(ProjectorError::JournalEntriesMismatch);
    }
    let side_rank = |s: JournalSide| match s {
        JournalSide::Debit => 0u8,
        JournalSide::Credit => 1u8,
    };
    let mut exp_norm: Vec<([u8; 16], &str, JournalSide, i64)> = expected
        .iter()
        .map(|r| (r.entry_id, r.account_code.as_str(), r.side, r.amount_minor))
        .collect();
    let mut act_norm: Vec<([u8; 16], &str, JournalSide, i64)> = actual
        .iter()
        .map(|r| (r.entry_id, r.account_code.as_str(), r.side, r.amount_minor))
        .collect();
    exp_norm.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(b.1))
            .then_with(|| side_rank(a.2).cmp(&side_rank(b.2)))
            .then_with(|| a.3.cmp(&b.3))
    });
    act_norm.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(b.1))
            .then_with(|| side_rank(a.2).cmp(&side_rank(b.2)))
            .then_with(|| a.3.cmp(&b.3))
    });
    if exp_norm == act_norm {
        Ok(())
    } else {
        Err(ProjectorError::JournalEntriesMismatch)
    }
}

/// Verifies that reversal `ledger_entries` invert parent sale `ledger_entries`.
pub fn verify_ledger_reversal_entries(
    parent_entries: &[JournalRow],
    reversal_entries: &[JournalRow],
) -> Result<(), ProjectorError> {
    verify_reversal_journal_entries(parent_entries, reversal_entries)
        .map_err(|_| ProjectorError::JournalEntriesMismatch)
}

/// Pure in-memory PN-Counter reducer across catalog items for a single tenant.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CatalogStockReducer {
    counters: BTreeMap<ItemId, StockPnCounter>,
    applied_events: BTreeSet<EventId>,
    active_sales: BTreeMap<EventId, DecodedSale>,
    reversed_sales: BTreeSet<EventId>,
}

impl CatalogStockReducer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn counter_for(&self, item_id: &ItemId) -> StockPnCounter {
        self.counters.get(item_id).copied().unwrap_or_default()
    }

    pub fn counters(&self) -> &BTreeMap<ItemId, StockPnCounter> {
        &self.counters
    }

    pub fn is_sale_active(&self, event_id: &EventId) -> bool {
        self.active_sales.contains_key(event_id)
    }

    pub fn is_sale_reversed(&self, event_id: &EventId) -> bool {
        self.reversed_sales.contains(event_id)
    }

    pub fn active_sales(&self) -> &BTreeMap<EventId, DecodedSale> {
        &self.active_sales
    }

    pub fn reversed_sales(&self) -> &BTreeSet<EventId> {
        &self.reversed_sales
    }

    /// Initializes a reducer directly from a verified epoch checkpoint snapshot.
    pub fn from_epoch_state(
        counters: BTreeMap<ItemId, StockPnCounter>,
        active_sales: BTreeMap<EventId, DecodedSale>,
        reversed_sales: BTreeSet<EventId>,
    ) -> Result<Self, ProjectorError> {
        for counter in counters.values() {
            let _ = counter.net_scaled()?;
        }
        for active_id in active_sales.keys() {
            if reversed_sales.contains(active_id) {
                return Err(ProjectorError::InvalidReversalTarget);
            }
        }
        Ok(Self {
            counters,
            applied_events: BTreeSet::new(),
            active_sales,
            reversed_sales,
        })
    }

    /// Applies one ledger event deterministically with deduplication and two-layer reversal check.
    pub fn apply_event(
        &mut self,
        event_id: EventId,
        payload_bytes: &[u8],
        ledger_entries: &[JournalRow],
    ) -> Result<ReductionDisposition, ProjectorError> {
        if self.applied_events.contains(&event_id) {
            return Ok(ReductionDisposition::AlreadyApplied);
        }
        let (_, view) =
            decode_payload(payload_bytes).map_err(|_| ProjectorError::MalformedEventPayload)?;

        match view.event_type {
            EVENT_TYPE_SALE => {
                let sale = parse_sale_payload(payload_bytes)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                verify_ledger_entries_match(&sale.entries, ledger_entries)?;
                for line in &sale.items {
                    let entry = self.counters.entry(line.item_id).or_default();
                    entry.apply_sale(line.qty_scaled);
                }
                self.active_sales.insert(event_id, sale);
                self.applied_events.insert(event_id);
                Ok(ReductionDisposition::SaleApplied)
            }
            EVENT_TYPE_SALE_REVERSAL => {
                let reversal = parse_sale_reversal_payload(payload_bytes)
                    .map_err(|_| ProjectorError::MalformedEventPayload)?;
                verify_ledger_entries_match(&reversal.entries, ledger_entries)?;
                if self.reversed_sales.contains(&reversal.reversal_of) {
                    return Err(ProjectorError::DuplicateReversal);
                }
                let parent = self
                    .active_sales
                    .get(&reversal.reversal_of)
                    .ok_or(ProjectorError::InvalidReversalTarget)?
                    .clone();
                verify_reversal_matches_parent_sale(&parent, &reversal)
                    .map_err(|_| ProjectorError::JournalEntriesMismatch)?;
                verify_ledger_reversal_entries(&parent.entries, ledger_entries)?;

                for line in &parent.items {
                    let entry = self.counters.entry(line.item_id).or_default();
                    entry.apply_reversal(line.qty_scaled);
                }
                self.active_sales.remove(&reversal.reversal_of);
                self.reversed_sales.insert(reversal.reversal_of);
                self.applied_events.insert(event_id);
                Ok(ReductionDisposition::ReversalApplied)
            }
            _ => {
                self.applied_events.insert(event_id);
                Ok(ReductionDisposition::IgnoredEventType)
            }
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_pncounter_lattice_and_reversal_invariant() {
        let a = StockPnCounter {
            positive_scaled: kani::any(),
            negative_scaled: kani::any(),
        };
        let b = StockPnCounter {
            positive_scaled: kani::any(),
            negative_scaled: kani::any(),
        };
        let c = StockPnCounter {
            positive_scaled: kani::any(),
            negative_scaled: kani::any(),
        };

        kani::assert(a.merge(&b) == b.merge(&a), "merge commutative");
        kani::assert(a.merge(&a) == a, "merge idempotent");
        kani::assert(
            a.merge(&b).merge(&c) == a.merge(&b.merge(&c)),
            "merge associative",
        );

        if let Ok(net) = a.net_scaled() {
            kani::assert(
                a.oversell_flag() == (net < 0),
                "oversell matches negative net",
            );
        }

        let qty: u64 = kani::any();
        kani::assume(a.positive_scaled <= u128::MAX - u128::from(qty));
        kani::assume(a.negative_scaled <= u128::MAX - u128::from(qty));
        let orig_net = a.net_scaled();
        let orig_oversell = a.oversell_flag();
        let mut roundtrip = a;
        roundtrip.apply_sale(qty);
        roundtrip.apply_reversal(qty);
        kani::assert(
            roundtrip.oversell_flag() == orig_oversell,
            "oversell restored",
        );
        if let Ok(expected) = orig_net {
            kani::assert(
                roundtrip.net_scaled() == Ok(expected),
                "sale+reversal net invariant",
            );
        }
    }

    #[kani::proof]
    #[kani::unwind(24)]
    fn kani_pncounter_format_numeric_no_panic() {
        let signed: i64 = kani::any();
        kani::assume((-1_000_000..=1_000_000).contains(&signed));
        let counter = if signed >= 0 {
            StockPnCounter {
                positive_scaled: signed.unsigned_abs() as u128,
                negative_scaled: 0,
            }
        } else {
            StockPnCounter {
                positive_scaled: 0,
                negative_scaled: signed.unsigned_abs() as u128,
            }
        };
        kani::assert(
            counter.format_numeric_18_4().is_ok(),
            "in-range scaled value formats cleanly",
        );

        let max_pos = StockPnCounter {
            positive_scaled: MAX_NUMERIC_18_4_SCALED as u128,
            negative_scaled: 0,
        };
        let max_neg = StockPnCounter {
            positive_scaled: 0,
            negative_scaled: MAX_NUMERIC_18_4_SCALED as u128,
        };
        let over_pos = StockPnCounter {
            positive_scaled: (MAX_NUMERIC_18_4_SCALED as u128) + 1,
            negative_scaled: 0,
        };
        let over_neg = StockPnCounter {
            positive_scaled: 0,
            negative_scaled: (MAX_NUMERIC_18_4_SCALED as u128) + 1,
        };
        kani::assert(
            max_pos.format_numeric_18_4().is_ok(),
            "max positive allowed",
        );
        kani::assert(
            max_neg.format_numeric_18_4().is_ok(),
            "max negative allowed",
        );
        kani::assert(
            over_pos.format_numeric_18_4() == Err(ProjectorError::NumericOverflow),
            "above max positive rejected",
        );
        kani::assert(
            over_neg.format_numeric_18_4() == Err(ProjectorError::NumericOverflow),
            "below max negative rejected",
        );
    }
}
