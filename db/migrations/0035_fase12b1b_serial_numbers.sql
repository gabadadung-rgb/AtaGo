SET ROLE atago_migrator;

-- Fase 12B-1B, slice E3: 1:1 serial number tracking (12B-0 v5 §10.3, SPEC-12B1A-020, SPEC-12B1B-004, SPEC-12B1B-006).
-- Tracks each serial number per (tenant_id, item_id, serial_number) across inbound, outbound, and transfer events.
-- Sales-side SOLD transition is deferred to 12B-3 (SPEC-12B1B-004).
-- Anomalies (duplicate inbound, outbound before inbound, wrong branch, missing catalog) set needs_review = true
-- rather than rejecting already-admitted ledger events (SPEC-12B1B-006).
-- No foreign keys to catalog_uoms or locations: offline events may arrive out of order (E-054).
-- atago_cashier_reader receives NO privilege on this table (E-051).

CREATE TABLE atago.serial_numbers (
    tenant_id     uuid        NOT NULL,
    item_id       uuid        NOT NULL,
    serial_number text        NOT NULL CHECK (
        length(trim(serial_number)) > 0
        AND octet_length(serial_number) <= 64
        AND serial_number !~ '[[:cntrl:]]'
    ),
    location_id   uuid        NOT NULL,
    batch_code    text        NOT NULL DEFAULT '' CHECK (octet_length(batch_code) <= 32),
    status        text        NOT NULL CHECK (status IN ('IN_STOCK', 'OUT')),
    needs_review  boolean     NOT NULL DEFAULT false,
    last_event_id uuid        NOT NULL,
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, item_id, serial_number)
);

ALTER TABLE atago.serial_numbers ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.serial_numbers FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON atago.serial_numbers FOR ALL
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

-- Projector updates serial state in place; rows are never deleted.
GRANT SELECT, INSERT, UPDATE ON atago.serial_numbers TO atago_projector;
GRANT SELECT ON atago.serial_numbers TO atago_owner_reader, atago_auditor;

RESET ROLE;
