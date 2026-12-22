//! Local schema definition (SAD section 6).

pub const CREATE_META: &str = "
    CREATE TABLE IF NOT EXISTS local_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
";

pub const CREATE_EVENTS: &str = "
    CREATE TABLE IF NOT EXISTS local_events (
        event_id BLOB PRIMARY KEY,
        cbor BLOB NOT NULL,
        created_at INTEGER NOT NULL
    );
";

/// Speeds up LAN bucket window reads (`created_at` equals the signed `occurred_at` of local events).
pub const INDEX_EVENTS_CREATED_AT: &str = "
    CREATE INDEX IF NOT EXISTS idx_local_events_created_at
    ON local_events(created_at);
";

pub const CREATE_OUTBOX: &str = "
    CREATE TABLE IF NOT EXISTS sync_outbox (
        event_id BLOB PRIMARY KEY,
        status INTEGER NOT NULL,
        retry_count INTEGER NOT NULL DEFAULT 0,
        reject_code TEXT,
        superseded_by BLOB
    );
";

pub const CREATE_CACHE: &str = "
    CREATE TABLE IF NOT EXISTS projection_cache (
        account_code TEXT PRIMARY KEY,
        balance_minor INTEGER NOT NULL
    );
";

pub const TRIGGER_NO_UPDATE: &str = "
    CREATE TRIGGER IF NOT EXISTS prevent_event_update
    BEFORE UPDATE ON local_events
    BEGIN
        SELECT RAISE(ABORT, 'local_events is append-only');
    END;
";

pub const TRIGGER_NO_DELETE: &str = "
    CREATE TRIGGER IF NOT EXISTS prevent_event_delete
    BEFORE DELETE ON local_events
    BEGIN
        SELECT RAISE(ABORT, 'local_events is append-only');
    END;
";

/// Legacy catalog projection table retired in K2-gamma (ADR-0164 §15).
pub const LEGACY_CATALOG_CACHE_TABLE: &str = "catalog_projection_cache";
pub const DROP_LEGACY_CATALOG_CACHE: &str = "DROP TABLE IF EXISTS catalog_projection_cache;";

/// Verified peer events replicated over LAN P2P (ADR-0142 decision 4). Never mixed into
/// `local_events` and never part of this device's own `device_prev_hash` chain.
pub const CREATE_PEER_EVENTS: &str = "
    CREATE TABLE IF NOT EXISTS peer_replicated_events (
        device_id     BLOB NOT NULL CHECK (length(device_id) = 16),
        event_id      BLOB NOT NULL CHECK (length(event_id) = 16),
        occurred_at   INTEGER NOT NULL CHECK (occurred_at >= 0),
        envelope_cbor BLOB NOT NULL CHECK (length(envelope_cbor) > 0),
        received_at   INTEGER NOT NULL CHECK (received_at >= 0),
        clock_warning INTEGER NOT NULL DEFAULT 0 CHECK (clock_warning IN (0, 1)),
        PRIMARY KEY (device_id, event_id)
    );
";

pub const INDEX_PEER_EVENTS_OCCURRED_AT: &str = "
    CREATE INDEX IF NOT EXISTS idx_peer_replicated_events_occurred_at
    ON peer_replicated_events(occurred_at);
";

pub const TRIGGER_PEER_NO_UPDATE: &str = "
    CREATE TRIGGER IF NOT EXISTS prevent_peer_event_update
    BEFORE UPDATE ON peer_replicated_events
    BEGIN
        SELECT RAISE(ABORT, 'peer_replicated_events is append-only');
    END;
";

pub const TRIGGER_PEER_NO_DELETE: &str = "
    CREATE TRIGGER IF NOT EXISTS prevent_peer_event_delete
    BEFORE DELETE ON peer_replicated_events
    BEGIN
        SELECT RAISE(ABORT, 'peer_replicated_events is append-only');
    END;
";

/// Cached server-signed store roster snapshot for offline LAN peer verification (ADR-0143).
pub const CREATE_STORE_ROSTER_CACHE: &str = "
    CREATE TABLE IF NOT EXISTS store_roster_cache (
        tenant_id          BLOB PRIMARY KEY CHECK (length(tenant_id) = 16),
        roster_seq         INTEGER NOT NULL CHECK (roster_seq >= 1),
        issued_at_micros   INTEGER NOT NULL CHECK (issued_at_micros >= 0),
        received_at_micros INTEGER NOT NULL CHECK (received_at_micros >= 0),
        store_tier         TEXT NOT NULL CHECK (store_tier IN ('STANDARD', 'HIGH_VALUE')),
        roster_cbor        BLOB NOT NULL CHECK (length(roster_cbor) > 0)
    );
";

/// Authoritative local view of each peer device's chain head without server rewind (ADR-0143).
pub const CREATE_PEER_DEVICE_HEADS: &str = "
    CREATE TABLE IF NOT EXISTS peer_device_heads (
        device_id        BLOB PRIMARY KEY CHECK (length(device_id) = 16),
        current_head     BLOB NOT NULL CHECK (length(current_head) = 32),
        last_server_head BLOB NOT NULL CHECK (length(last_server_head) = 32),
        updated_at_seq   INTEGER NOT NULL DEFAULT 0
    );
";

/// Historical chain heads already observed for each peer device to prevent LAN rewind on stale rosters.
pub const CREATE_PEER_KNOWN_CHAIN_HEADS: &str = "
    CREATE TABLE IF NOT EXISTS peer_known_chain_heads (
        device_id  BLOB NOT NULL CHECK (length(device_id) = 16),
        head_hash  BLOB NOT NULL CHECK (length(head_hash) = 32),
        PRIMARY KEY (device_id, head_hash)
    );
";

/// Single-row `rkyv` catalog snapshot (ADR-0164). Carries no cost data.
pub const CREATE_CATALOG_SNAPSHOT_BLOB: &str = "
    CREATE TABLE IF NOT EXISTS catalog_snapshot_blob (
        snapshot_id    INTEGER PRIMARY KEY CHECK (snapshot_id = 1),
        format_version INTEGER NOT NULL,
        payload        BLOB NOT NULL CHECK (length(payload) > 0)
    );
";

/// Single-row `rkyv` owner cost snapshot (ADR-0164). Only reachable through owner sessions.
pub const CREATE_OWNER_SNAPSHOT_BLOB: &str = "
    CREATE TABLE IF NOT EXISTS owner_snapshot_blob (
        snapshot_id    INTEGER PRIMARY KEY CHECK (snapshot_id = 1),
        format_version INTEGER NOT NULL,
        payload        BLOB NOT NULL CHECK (length(payload) > 0)
    );
";

/// Encrypted local parked carts (`open bill` + automatic 5m idle-lock recovery) bound to `(tenant_id, actor_id)` (`SAD §6.2 #5`, `ADR-0169`).
pub const CREATE_PARKED_CARTS: &str = "
    CREATE TABLE IF NOT EXISTS parked_carts (
        tenant_id    BLOB NOT NULL CHECK (length(tenant_id) = 16),
        actor_id     BLOB NOT NULL CHECK (length(actor_id) = 16),
        cart_id      BLOB NOT NULL CHECK (length(cart_id) = 16),
        slot_kind    TEXT NOT NULL CHECK (slot_kind IN ('AUTO_IDLE', 'MANUAL')),
        label        TEXT NOT NULL DEFAULT '',
        payload_cbor BLOB NOT NULL CHECK (length(payload_cbor) > 0),
        updated_at   INTEGER NOT NULL CHECK (updated_at >= 0),
        PRIMARY KEY (tenant_id, actor_id, cart_id)
    );
";

pub const INDEX_PARKED_CARTS_ACTOR_SLOT: &str = "
    CREATE INDEX IF NOT EXISTS idx_parked_carts_actor_slot
    ON parked_carts(tenant_id, actor_id, slot_kind, updated_at);
";

/// Encrypted local `TenderSaga` state machine persisted across idle lock & shift change (`RFC 12B-4 §2.4`).
pub const CREATE_TENDER_SAGAS: &str = "
    CREATE TABLE IF NOT EXISTS tender_sagas (
        tenant_id              BLOB NOT NULL CHECK (length(tenant_id) = 16),
        saga_id                BLOB NOT NULL CHECK (length(saga_id) = 16),
        owner_actor_id         BLOB NOT NULL CHECK (length(owner_actor_id) = 16),
        status                 TEXT NOT NULL CHECK (status IN (
            'DRAFT_CART', 'COLLECTING_TENDERS', 'READY_TO_SEAL', 'SEALED',
            'COMPENSATING_REQUIRED', 'ABORTED_COMPENSATED'
        )),
        bill_snapshot_digest   BLOB NOT NULL CHECK (length(bill_snapshot_digest) = 32),
        net_payable_minor      INTEGER NOT NULL CHECK (net_payable_minor >= 1),
        captured_external_legs INTEGER NOT NULL DEFAULT 0 CHECK (captured_external_legs >= 0),
        pending_external_legs  INTEGER NOT NULL DEFAULT 0 CHECK (pending_external_legs >= 0),
        payload_cbor           BLOB NOT NULL CHECK (length(payload_cbor) > 0),
        updated_at             INTEGER NOT NULL CHECK (updated_at >= 0),
        PRIMARY KEY (tenant_id, saga_id)
    );
";

pub const INDEX_TENDER_SAGAS_TENANT_OWNER_STATUS: &str = "
    CREATE INDEX IF NOT EXISTS idx_tender_sagas_tenant_owner_status
    ON tender_sagas(tenant_id, owner_actor_id, status, updated_at);
";

/// Persistent per-tenant industry preset state: effective preset, 8 capability flags, the Owner-set
/// PPOB profile flag, and the cash rounding step (`RFC 12B-5 P1`). Carries no cost data.
pub const CREATE_TENANT_PRESET_STATE: &str = "
    CREATE TABLE IF NOT EXISTS tenant_preset_state (
        tenant_id                 BLOB PRIMARY KEY CHECK (length(tenant_id) = 16),
        preset_id                 TEXT NOT NULL CHECK (length(preset_id) BETWEEN 1 AND 64),
        uom_packaging             INTEGER NOT NULL CHECK (uom_packaging IN (0, 1)),
        fractional_scale_qty      INTEGER NOT NULL CHECK (fractional_scale_qty IN (0, 1)),
        wholesale_price_tiers     INTEGER NOT NULL CHECK (wholesale_price_tiers IN (0, 1)),
        split_and_credit_payments INTEGER NOT NULL CHECK (split_and_credit_payments IN (0, 1)),
        returnable_containers     INTEGER NOT NULL CHECK (returnable_containers IN (0, 1)),
        ppob_enabled              INTEGER NOT NULL CHECK (ppob_enabled IN (0, 1)),
        fulfillment_picking_slip  INTEGER NOT NULL CHECK (fulfillment_picking_slip IN (0, 1)),
        quick_sku_enabled         INTEGER NOT NULL CHECK (quick_sku_enabled IN (0, 1)),
        ppob_profile_configured   INTEGER NOT NULL CHECK (ppob_profile_configured IN (0, 1)),
        cash_rounding_step_minor  INTEGER NOT NULL CHECK (cash_rounding_step_minor >= 1),
        updated_at                INTEGER NOT NULL CHECK (updated_at >= 0)
    );
";

/// Local-only provisional (quick) SKU queue. The ledger only sees an ordinary `ItemId`
/// (`RFC 12B-5 P2`); resolution is forward-only and rows are never deleted.
pub const CREATE_PROVISIONAL_SKUS: &str = "
    CREATE TABLE IF NOT EXISTS provisional_skus (
        tenant_id           BLOB NOT NULL CHECK (length(tenant_id) = 16),
        item_id             BLOB NOT NULL CHECK (length(item_id) = 16),
        actor_id            BLOB NOT NULL CHECK (length(actor_id) = 16),
        utc_day_bucket      INTEGER NOT NULL CHECK (utc_day_bucket >= 0),
        status              TEXT NOT NULL CHECK (status IN ('PENDING_MERGE', 'MERGED', 'DISMISSED')),
        merged_into_item_id BLOB CHECK (merged_into_item_id IS NULL OR length(merged_into_item_id) = 16),
        created_at          INTEGER NOT NULL CHECK (created_at >= 0),
        resolved_at         INTEGER CHECK (resolved_at IS NULL OR resolved_at >= 0),
        PRIMARY KEY (tenant_id, item_id),
        CHECK ((status = 'MERGED') = (merged_into_item_id IS NOT NULL))
    );
";

pub const INDEX_PROVISIONAL_SKUS_QUOTA: &str = "
    CREATE INDEX IF NOT EXISTS idx_provisional_skus_quota
    ON provisional_skus(tenant_id, actor_id, utc_day_bucket);
";

pub const INDEX_PROVISIONAL_SKUS_PENDING: &str = "
    CREATE INDEX IF NOT EXISTS idx_provisional_skus_pending
    ON provisional_skus(tenant_id, status, created_at);
";

pub const TRIGGER_PROVISIONAL_SKUS_GUARD_UPDATE: &str = "
    CREATE TRIGGER IF NOT EXISTS guard_provisional_sku_update
    BEFORE UPDATE ON provisional_skus
    WHEN OLD.status <> 'PENDING_MERGE'
      OR NEW.tenant_id <> OLD.tenant_id OR NEW.item_id <> OLD.item_id
      OR NEW.actor_id <> OLD.actor_id OR NEW.utc_day_bucket <> OLD.utc_day_bucket
      OR NEW.created_at <> OLD.created_at
    BEGIN
        SELECT RAISE(ABORT, 'provisional_skus resolution is forward-only');
    END;
";

pub const TRIGGER_PROVISIONAL_SKUS_NO_DELETE: &str = "
    CREATE TRIGGER IF NOT EXISTS prevent_provisional_sku_delete
    BEFORE DELETE ON provisional_skus
    BEGIN
        SELECT RAISE(ABORT, 'provisional_skus is append-only');
    END;
";

/// Staged opening-balance migration progress (`Sell First, Reconcile Later`, `RFC 12B-5 P2`).
pub const CREATE_ONBOARDING_STEPS: &str = "
    CREATE TABLE IF NOT EXISTS onboarding_steps (
        tenant_id  BLOB NOT NULL CHECK (length(tenant_id) = 16),
        step       TEXT NOT NULL CHECK (step IN (
            'OPENING_CASH', 'INITIAL_STOCK', 'OPENING_AR', 'OPENING_AP'
        )),
        status     TEXT NOT NULL CHECK (status IN ('PENDING', 'DONE')),
        draft_id   BLOB CHECK (draft_id IS NULL OR length(draft_id) = 16),
        updated_at INTEGER NOT NULL CHECK (updated_at >= 0),
        PRIMARY KEY (tenant_id, step)
    );
";

pub const TRIGGER_ONBOARDING_STEPS_DONE_IS_FINAL: &str = "
    CREATE TRIGGER IF NOT EXISTS guard_onboarding_step_done
    BEFORE UPDATE ON onboarding_steps
    WHEN OLD.status = 'DONE'
    BEGIN
        SELECT RAISE(ABORT, 'onboarding step is already done');
    END;
";

pub const TRIGGER_ONBOARDING_STEPS_NO_DELETE: &str = "
    CREATE TRIGGER IF NOT EXISTS prevent_onboarding_step_delete
    BEFORE DELETE ON onboarding_steps
    BEGIN
        SELECT RAISE(ABORT, 'onboarding_steps is append-only');
    END;
";

/// Append-only history of Owner review decisions over the `OwnerReviewInbox` queues.
pub const CREATE_OWNER_REVIEW_RESOLUTIONS: &str = "
    CREATE TABLE IF NOT EXISTS owner_review_resolutions (
        tenant_id   BLOB NOT NULL CHECK (length(tenant_id) = 16),
        queue       TEXT NOT NULL CHECK (queue IN ('QUICK_SKU', 'OVERSELL', 'SERIAL_ANOMALY')),
        item_key    BLOB NOT NULL CHECK (length(item_key) BETWEEN 1 AND 64),
        resolution  TEXT NOT NULL CHECK (resolution IN ('REVIEWED', 'DISMISSED')),
        resolved_by BLOB NOT NULL CHECK (length(resolved_by) = 16),
        resolved_at INTEGER NOT NULL CHECK (resolved_at >= 0),
        PRIMARY KEY (tenant_id, queue, item_key, resolved_at)
    );
";

pub const TRIGGER_REVIEW_RESOLUTIONS_NO_UPDATE: &str = "
    CREATE TRIGGER IF NOT EXISTS prevent_review_resolution_update
    BEFORE UPDATE ON owner_review_resolutions
    BEGIN
        SELECT RAISE(ABORT, 'owner_review_resolutions is append-only');
    END;
";

pub const TRIGGER_REVIEW_RESOLUTIONS_NO_DELETE: &str = "
    CREATE TRIGGER IF NOT EXISTS prevent_review_resolution_delete
    BEFORE DELETE ON owner_review_resolutions
    BEGIN
        SELECT RAISE(ABORT, 'owner_review_resolutions is append-only');
    END;
";

/// Owner-only per-SKU margin policy (`RFC 12B-5 S2`, `ADR-0175`).
/// Never exposed to `Session<Cashier>`, `atago-ffi`, `atago-agent`, or `atago-wasm`.
pub const CREATE_OWNER_MARGIN_POLICIES: &str = "
    CREATE TABLE IF NOT EXISTS owner_margin_policies (
        tenant_id           BLOB NOT NULL CHECK (length(tenant_id) = 16),
        item_id             BLOB NOT NULL CHECK (length(item_id) = 16),
        min_margin_bps      INTEGER NOT NULL CHECK (min_margin_bps BETWEEN 0 AND 9999),
        rounding_step_minor INTEGER NOT NULL CHECK (rounding_step_minor IN (100, 500)),
        volatile_commodity  INTEGER NOT NULL CHECK (volatile_commodity IN (0, 1)),
        allow_loss_leader   INTEGER NOT NULL CHECK (allow_loss_leader IN (0, 1)),
        updated_at          INTEGER NOT NULL CHECK (updated_at >= 0),
        PRIMARY KEY (tenant_id, item_id)
    );
";

/// Encrypted local Owner-only daily rolling audit queue (`RFC 12B-5 S5`, `ADR-0175`).
pub const CREATE_OWNER_AUDIT_QUEUE: &str = "
    CREATE TABLE IF NOT EXISTS owner_audit_queue (
        tenant_id          BLOB NOT NULL CHECK (length(tenant_id) = 16),
        utc_day_bucket     INTEGER NOT NULL CHECK (utc_day_bucket >= 0),
        item_id            BLOB NOT NULL CHECK (length(item_id) = 16),
        rank_order         INTEGER NOT NULL CHECK (rank_order >= 0 AND rank_order < 5),
        priority_tier      TEXT NOT NULL CHECK (priority_tier IN (
            'OVERSELL', 'LOW_WATER', 'STALE_HIGH_VALUE'
        )),
        uom_mode           TEXT NOT NULL CHECK (uom_mode IN (
            'AUTO_UNPACK', 'STOCK_ASSEMBLY_WASTE'
        )),
        stock_qty_scaled   INTEGER NOT NULL,
        stock_value_minor  INTEGER NOT NULL CHECK (stock_value_minor >= 0),
        last_audited_at    INTEGER CHECK (last_audited_at IS NULL OR last_audited_at >= 0),
        status             TEXT NOT NULL CHECK (status IN ('PENDING', 'DONE', 'SKIPPED')),
        created_at         INTEGER NOT NULL CHECK (created_at >= 0),
        updated_at         INTEGER NOT NULL CHECK (updated_at >= 0),
        PRIMARY KEY (tenant_id, utc_day_bucket, item_id)
    );
";

/// Cashier-safe generic review inbox trigger queue (`RFC owner-vault-split-v1 §8`).
/// Carries no HPP columns and no event type names.
pub const CREATE_REVIEW_INBOX_TRIGGERS: &str = "
    CREATE TABLE IF NOT EXISTS review_inbox_triggers (
        tenant_id       BLOB NOT NULL CHECK (length(tenant_id) = 16),
        queue           TEXT NOT NULL CHECK (queue IN ('QUICK_SKU', 'OVERSELL', 'SERIAL_ANOMALY')),
        item_key        BLOB NOT NULL CHECK (length(item_key) BETWEEN 1 AND 64),
        source_event_id BLOB NOT NULL CHECK (length(source_event_id) = 16),
        trigger_at      INTEGER NOT NULL CHECK (trigger_at >= 0),
        PRIMARY KEY (tenant_id, queue, item_key)
    );
";

/// Local active party PII envelopes (`RFC party-pii-sidechannel-v1` Addendum `H5-beta` `E-08`, `E-12`).
/// Stores opaque envelope bytes only: zero plaintext name/phone columns, zero SQL indexes on PII.
pub const CREATE_LOCAL_PARTY_PII: &str = "
    CREATE TABLE IF NOT EXISTS local_party_pii (
        tenant_id              BLOB NOT NULL CHECK (length(tenant_id) = 16 AND tenant_id <> zeroblob(16)),
        party_ref              BLOB NOT NULL CHECK (length(party_ref) = 16 AND party_ref <> zeroblob(16)),
        party_kind             INTEGER NOT NULL CHECK (party_kind = 1),
        version_occurred_at_us INTEGER NOT NULL CHECK (version_occurred_at_us >= 0),
        version_hash           BLOB NOT NULL CHECK (length(version_hash) = 32),
        envelope               BLOB NOT NULL CHECK (length(envelope) > 0 AND length(envelope) <= 4096),
        PRIMARY KEY (tenant_id, party_ref)
    ) WITHOUT ROWID;
";

/// Absorbing local party PII tombstones (`RFC party-pii-sidechannel-v1` Addendum `H5-beta` `E-09`, `E-12`).
pub const CREATE_LOCAL_PARTY_TOMBSTONES: &str = "
    CREATE TABLE IF NOT EXISTS local_party_tombstones (
        tenant_id           BLOB NOT NULL CHECK (length(tenant_id) = 16 AND tenant_id <> zeroblob(16)),
        party_ref           BLOB NOT NULL CHECK (length(party_ref) = 16 AND party_ref <> zeroblob(16)),
        erase_envelope_hash BLOB NOT NULL CHECK (length(erase_envelope_hash) = 32),
        erased_at_us        INTEGER NOT NULL CHECK (erased_at_us >= 0),
        tombstone           BLOB NOT NULL CHECK (length(tombstone) > 0 AND length(tombstone) <= 8192),
        PRIMARY KEY (tenant_id, party_ref)
    ) WITHOUT ROWID;
";

/// Dedicated PII side-channel outbox separate from ledger `sync_outbox` (`U-01`, `E-12`).
pub const CREATE_PII_OUTBOX: &str = "
    CREATE TABLE IF NOT EXISTS pii_outbox (
        envelope_hash BLOB PRIMARY KEY CHECK (length(envelope_hash) = 32),
        tenant_id     BLOB NOT NULL CHECK (length(tenant_id) = 16 AND tenant_id <> zeroblob(16)),
        party_ref     BLOB NOT NULL CHECK (length(party_ref) = 16 AND party_ref <> zeroblob(16)),
        envelope      BLOB NOT NULL CHECK (length(envelope) > 0 AND length(envelope) <= 4096),
        status        INTEGER NOT NULL CHECK (status IN (0, 1, 2)),
        reject_code   TEXT
    ) WITHOUT ROWID;
";

pub const INDEX_PII_OUTBOX_TENANT_STATUS: &str = "
    CREATE INDEX IF NOT EXISTS idx_pii_outbox_tenant_status
    ON pii_outbox (tenant_id, status);
";

pub const INDEX_PII_OUTBOX_TENANT_PARTY: &str = "
    CREATE INDEX IF NOT EXISTS idx_pii_outbox_tenant_party
    ON pii_outbox (tenant_id, party_ref);
";

/// Append-only server tombstone verification keys (`RFC party-pii-sidechannel-v1` `N-03`, `E-12`).
pub const CREATE_LOCAL_PII_VERIFY_KEYS: &str = "
    CREATE TABLE IF NOT EXISTS local_pii_verify_keys (
        tenant_id     BLOB NOT NULL CHECK (length(tenant_id) = 16 AND tenant_id <> zeroblob(16)),
        server_key_id BLOB NOT NULL CHECK (length(server_key_id) = 16 AND server_key_id <> zeroblob(16)),
        ed25519_pub   BLOB NOT NULL CHECK (length(ed25519_pub) = 32),
        key_state     INTEGER NOT NULL CHECK (key_state IN (0, 1)),
        PRIMARY KEY (tenant_id, server_key_id)
    ) WITHOUT ROWID;
";

/// Cashier-safe local fulfillment tickets (`ADR-0174` P3/P4, `RFC 12B-5` P3/P4).
/// Strictly Zero-HPP and zero PII: no price, cost, margin, or customer name/phone columns.
pub const CREATE_FULFILLMENT_TICKETS: &str = "
    CREATE TABLE IF NOT EXISTS fulfillment_tickets (
        tenant_id              BLOB NOT NULL CHECK (length(tenant_id) = 16 AND tenant_id <> zeroblob(16)),
        ticket_id              BLOB NOT NULL CHECK (length(ticket_id) = 16 AND ticket_id <> zeroblob(16)),
        sale_id                BLOB CHECK (sale_id IS NULL OR length(sale_id) = 16),
        parked_cart_id         BLOB CHECK (parked_cart_id IS NULL OR length(parked_cart_id) = 16),
        status                 TEXT NOT NULL CHECK (status IN (
            'AWAITING_PAYMENT_CHECK', 'PENDING_PICKUP', 'PARTIALLY_COLLECTED', 'HANDED_OVER'
        )),
        qty_ordered_scaled     INTEGER NOT NULL CHECK (qty_ordered_scaled > 0),
        over_collected         INTEGER NOT NULL DEFAULT 0 CHECK (over_collected IN (0, 1)),
        print_copy_counts      BLOB NOT NULL DEFAULT X'',
        release_owner_actor_id BLOB CHECK (release_owner_actor_id IS NULL OR length(release_owner_actor_id) = 16),
        release_approved_at_us INTEGER CHECK (release_approved_at_us IS NULL OR release_approved_at_us >= 0),
        release_sig_ed25519    BLOB CHECK (release_sig_ed25519 IS NULL OR length(release_sig_ed25519) = 64),
        created_at_us          INTEGER NOT NULL CHECK (created_at_us >= 0),
        updated_at_us          INTEGER NOT NULL CHECK (updated_at_us >= 0),
        PRIMARY KEY (tenant_id, ticket_id),
        CHECK (sale_id IS NOT NULL OR parked_cart_id IS NOT NULL)
    ) WITHOUT ROWID;
";

pub const INDEX_FULFILLMENT_TICKETS_STATUS: &str = "
    CREATE INDEX IF NOT EXISTS idx_fulfillment_tickets_status
    ON fulfillment_tickets (tenant_id, status, updated_at_us);
";

/// Append-only local handover events for partial/full pickups (`ADR-0174` P3, `RFC 12B-5` P3).
/// Total collected is always computed as `SUM(qty_delta_scaled)` — never `max()`.
pub const CREATE_FULFILLMENT_HANDOVER_EVENTS: &str = "
    CREATE TABLE IF NOT EXISTS fulfillment_handover_events (
        tenant_id        BLOB NOT NULL CHECK (length(tenant_id) = 16 AND tenant_id <> zeroblob(16)),
        ticket_id        BLOB NOT NULL CHECK (length(ticket_id) = 16 AND ticket_id <> zeroblob(16)),
        handover_id      BLOB NOT NULL CHECK (length(handover_id) = 16 AND handover_id <> zeroblob(16)),
        line_item_id     BLOB NOT NULL CHECK (length(line_item_id) = 16 AND line_item_id <> zeroblob(16)),
        qty_delta_scaled INTEGER NOT NULL CHECK (qty_delta_scaled > 0),
        actor_id         BLOB NOT NULL CHECK (length(actor_id) = 16 AND actor_id <> zeroblob(16)),
        device_id        BLOB NOT NULL CHECK (length(device_id) = 16 AND device_id <> zeroblob(16)),
        occurred_at_us   INTEGER NOT NULL CHECK (occurred_at_us >= 0),
        sig_ed25519      BLOB NOT NULL CHECK (length(sig_ed25519) = 64),
        PRIMARY KEY (tenant_id, ticket_id, handover_id)
    ) WITHOUT ROWID;
";

pub const INDEX_FULFILLMENT_HANDOVER_TICKET: &str = "
    CREATE INDEX IF NOT EXISTS idx_fulfillment_handover_ticket
    ON fulfillment_handover_events (tenant_id, ticket_id, occurred_at_us);
";

pub const TRIGGER_FULFILLMENT_HANDOVER_NO_UPDATE: &str = "
    CREATE TRIGGER IF NOT EXISTS prevent_fulfillment_handover_update
    BEFORE UPDATE ON fulfillment_handover_events
    BEGIN
        SELECT RAISE(ABORT, 'fulfillment_handover_events is append-only');
    END;
";

pub const TRIGGER_FULFILLMENT_HANDOVER_NO_DELETE: &str = "
    CREATE TRIGGER IF NOT EXISTS prevent_fulfillment_handover_delete
    BEFORE DELETE ON fulfillment_handover_events
    BEGIN
        SELECT RAISE(ABORT, 'fulfillment_handover_events is append-only');
    END;
";
