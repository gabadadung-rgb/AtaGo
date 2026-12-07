SET ROLE atago_migrator;

-- Phase 12B-1A, slice D3: per-location moving-average cost (HPP MAC) ledger projection.
-- One row per (tenant, location, item). Tracks owned (non-consignment) quantity, remaining
-- inventory valuation in minor units, and current moving-average unit cost per base unit.
-- No foreign keys: offline events may arrive out of order (same rule as E-054 / 0031).
-- Zero-HPP isolation: atago_cashier_reader receives NO privilege on this table.

CREATE TABLE atago.stock_cost_balances (
    tenant_id           uuid          NOT NULL,
    location_id         uuid          NOT NULL,
    item_id             uuid          NOT NULL,
    owned_qty           numeric(18,4) NOT NULL DEFAULT 0,
    total_cost_minor    bigint        NOT NULL DEFAULT 0 CHECK (total_cost_minor >= 0),
    avg_unit_cost_minor bigint        NOT NULL DEFAULT 0 CHECK (avg_unit_cost_minor >= 0),
    needs_review        boolean       NOT NULL DEFAULT false,
    updated_at          timestamptz   NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, location_id, item_id)
);

ALTER TABLE atago.stock_cost_balances ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.stock_cost_balances FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON atago.stock_cost_balances FOR ALL
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

-- Projector updates moving-average balances in place; rows are never deleted.
GRANT SELECT, INSERT, UPDATE ON atago.stock_cost_balances TO atago_projector;
GRANT SELECT ON atago.stock_cost_balances TO atago_owner_reader, atago_auditor;

RESET ROLE;
