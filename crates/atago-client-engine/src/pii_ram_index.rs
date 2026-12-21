//! Zeroized in-memory PII search index (`RFC party-pii-sidechannel-v1` Addendum `H5-beta` `E-08`, `K-2`).
//!
//! No SQL index is ever created over customer names or phone numbers in `vault.db`.
//! Active decoded records live exclusively in `Zeroizing<String>` buffers inside RAM,
//! implement redacted `Debug`, and are cleared & zeroized on `idle_lock`, shift change,
//! recovery drain entry, and `Drop`.

use std::collections::BTreeMap;
use std::fmt;

use atago_core::constants::{HASH_LEN, UUID_LEN};
use atago_core::pii_envelope::{decode_envelope, PiiBody, PiiRejectCode};
use atago_vault_sql::pii_store::StoredPartyPii;
use zeroize::Zeroizing;

/// Decoded active PII entry kept solely in zeroized RAM.
struct PiiRamEntry {
    party_ref: [u8; UUID_LEN],
    display_name: Zeroizing<String>,
    contact_phone: Option<Zeroizing<String>>,
    version_occurred_at_us: i64,
    version_hash: [u8; HASH_LEN],
}

impl PiiRamEntry {
    fn from_parts(
        party_ref: [u8; UUID_LEN],
        display_name: String,
        contact_phone: Option<String>,
        version_occurred_at_us: i64,
        version_hash: [u8; HASH_LEN],
    ) -> Self {
        Self {
            party_ref,
            display_name: Zeroizing::new(display_name),
            contact_phone: contact_phone.map(Zeroizing::new),
            version_occurred_at_us,
            version_hash,
        }
    }

    fn matches_query(&self, needle_lower: &str) -> bool {
        let name_lower = Zeroizing::new(self.display_name.to_lowercase());
        if name_lower.contains(needle_lower) {
            return true;
        }
        self.contact_phone.as_ref().is_some_and(|phone| {
            let phone_lower = Zeroizing::new(phone.to_lowercase());
            phone_lower.contains(needle_lower)
        })
    }

    fn to_hit(&self) -> PiiSearchHit {
        PiiSearchHit {
            party_ref: self.party_ref,
            display_name: Zeroizing::new(self.display_name.as_str().to_owned()),
            contact_phone: self
                .contact_phone
                .as_ref()
                .map(|p| Zeroizing::new(p.as_str().to_owned())),
            version_occurred_at_us: self.version_occurred_at_us,
            version_hash: self.version_hash,
        }
    }
}

impl fmt::Debug for PiiRamEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PiiRamEntry")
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

/// One search result returned from [`PiiRamIndex::search`].
/// Implements manual redacted `Debug` so raw PII never reaches logs.
pub struct PiiSearchHit {
    pub party_ref: [u8; UUID_LEN],
    pub display_name: Zeroizing<String>,
    pub contact_phone: Option<Zeroizing<String>>,
    pub version_occurred_at_us: i64,
    pub version_hash: [u8; HASH_LEN],
}

impl fmt::Debug for PiiSearchHit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PiiSearchHit")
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

/// Deterministic, zeroized in-memory index keyed by `party_ref`.
#[derive(Default)]
pub struct PiiRamIndex {
    entries: BTreeMap<[u8; UUID_LEN], PiiRamEntry>,
}

impl fmt::Debug for PiiRamIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PiiRamIndex")
            .field("entry_count", &self.entries.len())
            .finish()
    }
}

impl Drop for PiiRamIndex {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

impl PiiRamIndex {
    /// Creates an empty in-memory PII index.
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Number of active entries currently resident in RAM.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no PII entries are resident in RAM.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Zeroizes all existing entries and rebuilds deterministically from `rows`.
    /// Rows whose envelope fails decoding or is not an `Upsert` return an error
    /// and leave the previous index cleared.
    pub fn rebuild_from_store(&mut self, rows: &[StoredPartyPii]) -> Result<(), PiiRejectCode> {
        self.clear_and_zeroize();
        let mut next = BTreeMap::new();
        for row in rows {
            let env = decode_envelope(&row.envelope)?;
            let PiiBody::Upsert {
                display_name,
                contact_phone,
            } = env.body
            else {
                return Err(PiiRejectCode::MalformedEnvelope);
            };
            let entry = PiiRamEntry::from_parts(
                row.party_ref,
                display_name,
                contact_phone,
                row.version_occurred_at_us,
                row.version_hash,
            );
            next.insert(row.party_ref, entry);
        }
        self.entries = next;
        Ok(())
    }

    /// Inserts or replaces an active entry for `party_ref`.
    /// Any overwritten entry is dropped and its `Zeroizing` fields are zeroized immediately.
    pub fn apply_upsert(
        &mut self,
        party_ref: [u8; UUID_LEN],
        display_name: String,
        contact_phone: Option<String>,
        version_occurred_at_us: i64,
        version_hash: [u8; HASH_LEN],
    ) {
        let entry = PiiRamEntry::from_parts(
            party_ref,
            display_name,
            contact_phone,
            version_occurred_at_us,
            version_hash,
        );
        drop(self.entries.insert(party_ref, entry));
    }

    /// Removes and zeroizes the entry for `party_ref` (called when applying a tombstone).
    /// Returns `true` if an entry was removed.
    pub fn remove_party(&mut self, party_ref: &[u8; UUID_LEN]) -> bool {
        self.entries.remove(party_ref).is_some()
    }

    /// Case-insensitive substring search over `display_name` and `contact_phone`.
    /// Results are deterministically ordered by `party_ref` (via `BTreeMap`) and capped at `limit`.
    pub fn search(&self, query: &str, limit: usize) -> Vec<PiiSearchHit> {
        if limit == 0 {
            return Vec::new();
        }
        let needle_lower = Zeroizing::new(query.trim().to_lowercase());
        self.entries
            .values()
            .filter(|entry| needle_lower.is_empty() || entry.matches_query(&needle_lower))
            .take(limit)
            .map(PiiRamEntry::to_hit)
            .collect()
    }

    /// Clears all entries from RAM, zeroizing every `display_name` and `contact_phone` buffer.
    pub fn clear_and_zeroize(&mut self) {
        let drained = std::mem::take(&mut self.entries);
        drop(drained);
    }
}
