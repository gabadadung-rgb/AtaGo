SET ROLE atago_migrator;

-- Phase 12B-1A, slice D2: per-location stock balances.
-- One row per (tenant, location, item, batch, expiry). Quantity is NUMERIC(18,4): the stock
-- type fixed by the SAD (CLAUDE.md section 5.1); E-053 only covers the D1 configuration columns.
-- expiry_date = 'infinity' means "no expiry".
-- A negative balance is allowed (offline oversell); oversell_flag is derived by the database.
-- needs_review marks rows created from a transfer whose source batch was not known yet.
-- No foreign keys: offline events may arrive out of order (same rule as E-054).
-- atago_cashier_reader receives no privilege on this table.

CREATE TABLE atago.stock_balances (
    tenant_id     uuid          NOT NULL,
    location_id   uuid          NOT NULL,
    item_id       uuid          NOT NULL,
    batch_code    text          NOT NULL DEFAULT '' CHECK (octet_length(batch_code) <= 32),
    expiry_date   date          NOT NULL,
    qty           numeric(18,4) NOT NULL,
    oversell_flag boolean       NOT NULL GENERATED ALWAYS AS (qty < 0) STORED,
    needs_review  boolean       NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, location_id, item_id, batch_code, expiry_date)
);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['stock_balances'] LOOP
        EXECUTE format('ALTER TABLE atago.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE atago.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON atago.%I FOR ALL '
            'USING (tenant_id = atago.current_tenant()) '
            'WITH CHECK (tenant_id = atago.current_tenant())', t);
    END LOOP;
END
$$;

-- Projector writes balances in place; it never deletes them (rows are corrected by new events).
GRANT SELECT, INSERT, UPDATE ON atago.stock_balances TO atago_projector;
GRANT SELECT ON atago.stock_balances TO atago_owner_reader, atago_auditor;

RESET ROLE;
