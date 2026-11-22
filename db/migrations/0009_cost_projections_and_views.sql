SET ROLE atago_migrator;

-- Proyeksi katalog untuk sesi kasir: TANPA kolom harga pokok, margin, atau payout (SAD 8.2, 9.2 #14)
CREATE TABLE atago.cashier_catalog_projections (
    tenant_id           uuid NOT NULL REFERENCES atago.tenants(tenant_id),
    item_id             uuid NOT NULL,
    sku                 text NOT NULL CHECK (length(trim(sku)) > 0),
    item_name           text NOT NULL CHECK (length(trim(item_name)) > 0),
    selling_price_minor bigint NOT NULL CHECK (selling_price_minor >= 0),
    stock_qty           numeric(18,4) NOT NULL DEFAULT 0,
    updated_at          timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, item_id)
);

-- Proyeksi harga pokok, margin, dan payout khusus laporan owner (SAD 8.2)
CREATE TABLE atago.item_cost_projections (
    tenant_id        uuid NOT NULL REFERENCES atago.tenants(tenant_id),
    item_id          uuid NOT NULL,
    cost_price_minor bigint NOT NULL CHECK (cost_price_minor >= 0),
    margin_minor     bigint NOT NULL,
    payout_minor     bigint NOT NULL DEFAULT 0,
    updated_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, item_id)
);

ALTER TABLE atago.cashier_catalog_projections ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.cashier_catalog_projections FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON atago.cashier_catalog_projections
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

ALTER TABLE atago.item_cost_projections ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.item_cost_projections FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON atago.item_cost_projections
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

RESET ROLE;

REVOKE ALL ON atago.cashier_catalog_projections FROM PUBLIC;
REVOKE ALL ON atago.item_cost_projections FROM PUBLIC;

-- Sesi kasir: hanya membaca katalog jual, TIDAK memiliki SELECT pada item_cost_projections
GRANT USAGE ON SCHEMA atago TO atago_cashier_reader;
GRANT SELECT ON atago.cashier_catalog_projections TO atago_cashier_reader;
GRANT EXECUTE ON FUNCTION atago.current_tenant() TO atago_cashier_reader;

-- Sesi owner & auditor: membaca katalog jual maupun harga pokok/margin
GRANT USAGE ON SCHEMA atago TO atago_owner_reader;
GRANT SELECT ON
    atago.cashier_catalog_projections,
    atago.item_cost_projections,
    atago.append_only_ledger,
    atago.ledger_entries,
    atago.tenant_chain_heads
TO atago_owner_reader;
GRANT EXECUTE ON FUNCTION atago.current_tenant() TO atago_owner_reader;

GRANT SELECT ON atago.cashier_catalog_projections, atago.item_cost_projections TO atago_auditor;
