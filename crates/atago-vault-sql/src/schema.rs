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
