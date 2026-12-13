SET ROLE atago_migrator;

-- Fase 12B-3G / 3H, irisan 3H-beta (ADR-0167 D1, D6, D7; SPEC-12B3-031 / E-144):
-- (1) container_location_balances: saldo fisik wadah penuh & kosong per (tenant, cabang, item),
-- (2) customer_container_balances: saldo pinjaman & deposit wadah per (tenant, pelanggan, item),
-- (3) supplier_container_balances: kumulatif tukar wadah kosong/penuh per (tenant, pemasok, item),
-- (4) container_movements: jejak delta append-only untuk audit & pembalikan deterministik sale_reversal.
-- Tanpa foreign key lintas tabel proyeksi (selaras E-054, 0040..0043).
-- Tidak menyentuh atago.stock_balances maupun atago.treasury_account_balances (0037 / Checkpoint V5).
-- Zero-HPP / D7: atago_cashier_reader dan atago_api_user ditolak seluruhnya (REVOKE ALL) hingga fase 3I.

CREATE TABLE atago.container_location_balances (
    tenant_id         uuid          NOT NULL,
    location_id       uuid          NOT NULL,
    container_item_id uuid          NOT NULL,
    full_qty          numeric(18,4) NOT NULL DEFAULT 0,
    empty_qty         numeric(18,4) NOT NULL DEFAULT 0,
    needs_review      boolean       NOT NULL DEFAULT false,
    last_event_id     uuid          NOT NULL,
    PRIMARY KEY (tenant_id, location_id, container_item_id),
    CONSTRAINT chk_container_location_balances_location_not_nil
        CHECK (location_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_container_location_balances_item_not_nil
        CHECK (container_item_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_container_location_balances_last_event_not_nil
        CHECK (last_event_id <> '00000000-0000-0000-0000-000000000000'::uuid)
);

CREATE TABLE atago.customer_container_balances (
    tenant_id         uuid          NOT NULL,
    customer_id       uuid          NOT NULL,
    container_item_id uuid          NOT NULL,
    loaned_qty        numeric(18,4) NOT NULL DEFAULT 0,
    deposit_qty       numeric(18,4) NOT NULL DEFAULT 0,
    deposit_minor     bigint        NOT NULL DEFAULT 0,
    needs_review      boolean       NOT NULL DEFAULT false,
    last_event_id     uuid          NOT NULL,
    PRIMARY KEY (tenant_id, customer_id, container_item_id),
    CONSTRAINT chk_customer_container_balances_customer_not_nil
        CHECK (customer_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_customer_container_balances_item_not_nil
        CHECK (container_item_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_customer_container_balances_last_event_not_nil
        CHECK (last_event_id <> '00000000-0000-0000-0000-000000000000'::uuid)
);

CREATE INDEX idx_customer_container_balances_customer
    ON atago.customer_container_balances (tenant_id, customer_id);

CREATE TABLE atago.supplier_container_balances (
    tenant_id         uuid          NOT NULL,
    supplier_id       uuid          NOT NULL,
    container_item_id uuid          NOT NULL,
    sent_empty_qty    numeric(18,4) NOT NULL DEFAULT 0,
    received_full_qty numeric(18,4) NOT NULL DEFAULT 0,
    needs_review      boolean       NOT NULL DEFAULT false,
    last_event_id     uuid          NOT NULL,
    PRIMARY KEY (tenant_id, supplier_id, container_item_id),
    CONSTRAINT chk_supplier_container_balances_nonneg
        CHECK (sent_empty_qty >= 0 AND received_full_qty >= 0),
    CONSTRAINT chk_supplier_container_balances_supplier_not_nil
        CHECK (supplier_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_supplier_container_balances_item_not_nil
        CHECK (container_item_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_supplier_container_balances_last_event_not_nil
        CHECK (last_event_id <> '00000000-0000-0000-0000-000000000000'::uuid)
);

CREATE TABLE atago.container_movements (
    tenant_id           uuid          NOT NULL,
    event_id            uuid          NOT NULL,
    line_no             integer       NOT NULL,
    event_type          text          NOT NULL,
    location_id         uuid          NOT NULL,
    customer_id         uuid,
    supplier_id         uuid,
    container_item_id   uuid          NOT NULL,
    full_delta          numeric(18,4) NOT NULL DEFAULT 0,
    empty_delta         numeric(18,4) NOT NULL DEFAULT 0,
    loan_delta          numeric(18,4) NOT NULL DEFAULT 0,
    deposit_qty_delta   numeric(18,4) NOT NULL DEFAULT 0,
    deposit_minor_delta bigint        NOT NULL DEFAULT 0,
    sent_empty_delta    numeric(18,4) NOT NULL DEFAULT 0,
    received_full_delta numeric(18,4) NOT NULL DEFAULT 0,
    line_cost_minor     bigint        NOT NULL DEFAULT 0,
    needs_review        boolean       NOT NULL DEFAULT false,
    occurred_at_us      bigint        NOT NULL,
    PRIMARY KEY (tenant_id, event_id, line_no),
    CONSTRAINT chk_container_movements_line_no_nonneg
        CHECK (line_no >= 0),
    CONSTRAINT chk_container_movements_event_type
        CHECK (event_type IN (
            'sale',
            'sale_authorized',
            'sale_reversal',
            'container_loan_return',
            'container_deposit_refund',
            'supplier_container_exchange'
        )),
    CONSTRAINT chk_container_movements_cost_nonneg
        CHECK (line_cost_minor >= 0),
    CONSTRAINT chk_container_movements_occurred_nonneg
        CHECK (occurred_at_us >= 0),
    CONSTRAINT chk_container_movements_event_not_nil
        CHECK (event_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_container_movements_location_not_nil
        CHECK (location_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_container_movements_item_not_nil
        CHECK (container_item_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_container_movements_customer_not_nil
        CHECK (customer_id IS NULL OR customer_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_container_movements_supplier_not_nil
        CHECK (supplier_id IS NULL OR supplier_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_container_movements_party_exclusive
        CHECK (NOT (customer_id IS NOT NULL AND supplier_id IS NOT NULL))
);

CREATE INDEX idx_container_movements_item
    ON atago.container_movements (tenant_id, container_item_id, occurred_at_us, event_id);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'container_location_balances',
        'customer_container_balances',
        'supplier_container_balances',
        'container_movements'
    ] LOOP
        EXECUTE format('ALTER TABLE atago.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE atago.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON atago.%I FOR ALL '
            'USING (tenant_id = atago.current_tenant()) '
            'WITH CHECK (tenant_id = atago.current_tenant())', t);
    END LOOP;
END
$$;

CREATE TRIGGER trg_container_movements_immutable
    BEFORE UPDATE OR DELETE ON atago.container_movements
    FOR EACH ROW EXECUTE FUNCTION atago.forbid_epoch_append_only_mutation();

GRANT SELECT, INSERT, UPDATE
    ON atago.container_location_balances,
       atago.customer_container_balances,
       atago.supplier_container_balances
    TO atago_projector;

GRANT SELECT, INSERT
    ON atago.container_movements
    TO atago_projector;

GRANT SELECT
    ON atago.container_location_balances,
       atago.customer_container_balances,
       atago.supplier_container_balances,
       atago.container_movements
    TO atago_owner_reader, atago_auditor;

REVOKE ALL
    ON atago.container_location_balances,
       atago.customer_container_balances,
       atago.supplier_container_balances,
       atago.container_movements
    FROM atago_cashier_reader, atago_api_user, PUBLIC;
