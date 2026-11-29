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

pub const CREATE_CATALOG_CACHE: &str = "
    CREATE TABLE IF NOT EXISTS catalog_projection_cache (
        item_id             BLOB PRIMARY KEY,
        sku                 TEXT,
        item_name           TEXT,
        selling_price_minor INTEGER,
        stock_qty_scaled    INTEGER NOT NULL DEFAULT 0,
        oversell_flag       INTEGER NOT NULL DEFAULT 0,
        is_active           INTEGER NOT NULL DEFAULT 1
    );
";
