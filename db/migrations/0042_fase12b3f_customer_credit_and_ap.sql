SET ROLE atago_migrator;

-- Fase 12B-3F, irisan 3F-gamma (ADR-0166 D7, D8, D10, D12, D13):
-- (1) customer_credit_policies: kebijakan kredit LWW per (tenant_id, customer_id),
-- (2) customer_advance_balances: saldo uang muka/DP pelanggan (saldo negatif -> needs_review = true),
-- (3) customer_advance_movements: riwayat append-only setiap mutasi uang muka pelanggan,
-- (4) supplier_ap_settlements: riwayat append-only pelunasan & rebate utang pemasok.
-- Tanpa foreign key lintas tabel proyeksi (selaras E-054, 0040, 0041).
-- Zero-HPP / D12: atago_cashier_reader ditolak seluruhnya (REVOKE ALL) hingga fase 3I.

CREATE TABLE atago.customer_credit_policies (
    tenant_id                 uuid    NOT NULL,
    customer_id               uuid    NOT NULL,
    price_tier_code           text    NOT NULL CHECK (
        octet_length(price_tier_code) BETWEEN 1 AND 32
        AND btrim(price_tier_code) <> ''
        AND price_tier_code !~ '[[:cntrl:]]'
    ),
    credit_limit_minor        bigint  NOT NULL CHECK (credit_limit_minor >= 0),
    warning_threshold_bps     integer NOT NULL CHECK (warning_threshold_bps BETWEEN 0 AND 10000),
    max_container_loan_scaled bigint  NOT NULL CHECK (max_container_loan_scaled >= 0),
    credit_status             text    NOT NULL CHECK (credit_status IN ('ACTIVE', 'BLOCKED')),
    win_occurred_at_us        bigint  NOT NULL CHECK (win_occurred_at_us >= 0),
    win_actor_id              bytea   NOT NULL CHECK (octet_length(win_actor_id) = 16),
    win_event_id              bytea   NOT NULL CHECK (octet_length(win_event_id) = 16),
    PRIMARY KEY (tenant_id, customer_id),
    CONSTRAINT chk_customer_credit_policies_customer_not_nil
        CHECK (customer_id <> '00000000-0000-0000-0000-000000000000'::uuid)
);

CREATE TABLE atago.customer_advance_balances (
    tenant_id     uuid    NOT NULL,
    customer_id   uuid    NOT NULL,
    balance_minor bigint  NOT NULL DEFAULT 0,
    needs_review  boolean NOT NULL DEFAULT false,
    last_event_id uuid    NOT NULL,
    PRIMARY KEY (tenant_id, customer_id),
    CONSTRAINT chk_customer_advance_balances_customer_not_nil
        CHECK (customer_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_customer_advance_balances_last_event_not_nil
        CHECK (last_event_id <> '00000000-0000-0000-0000-000000000000'::uuid)
);

CREATE TABLE atago.customer_advance_movements (
    tenant_id      uuid   NOT NULL,
    event_id       uuid   NOT NULL,
    event_type     text   NOT NULL CHECK (event_type IN (
        'customer_deposit_in',
        'debt_settlement',
        'sale',
        'sale_authorized',
        'sales_return',
        'sale_reversal'
    )),
    customer_id    uuid   NOT NULL,
    location_id    uuid   NOT NULL,
    delta_minor    bigint NOT NULL CHECK (delta_minor <> 0),
    method_code    text   NOT NULL DEFAULT '' CHECK (method_code IN (
        '', 'CASH', 'BANK_QRIS', 'BANK_TRANSFER'
    )),
    note           text   NOT NULL DEFAULT '' CHECK (
        octet_length(note) <= 256 AND note !~ '[[:cntrl:]]'
    ),
    occurred_at_us bigint NOT NULL CHECK (occurred_at_us >= 0),
    PRIMARY KEY (tenant_id, event_id),
    CONSTRAINT chk_customer_advance_movements_event_not_nil
        CHECK (event_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_customer_advance_movements_customer_not_nil
        CHECK (customer_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_customer_advance_movements_location_not_nil
        CHECK (location_id <> '00000000-0000-0000-0000-000000000000'::uuid)
);

CREATE INDEX idx_customer_advance_movements_customer
    ON atago.customer_advance_movements (tenant_id, customer_id, occurred_at_us, event_id);

CREATE TABLE atago.supplier_ap_settlements (
    tenant_id       uuid   NOT NULL,
    event_id        uuid   NOT NULL,
    event_type      text   NOT NULL CHECK (event_type IN ('ap_settlement', 'ar_ap_adjustment')),
    ref_id          uuid   NOT NULL,
    supplier_id     uuid   NOT NULL,
    location_id     uuid   NOT NULL,
    liability_type  text   NOT NULL CHECK (liability_type IN ('AP_SUPPLIER', 'AP_CONSIGNMENT')),
    amount_minor    bigint NOT NULL CHECK (amount_minor >= 1),
    counter_account text   NOT NULL CHECK (counter_account IN (
        'CASH_DRAWER', 'BANK_TRANSFER', 'OTHER_INCOME'
    )),
    reason_code     text   NOT NULL DEFAULT '' CHECK (reason_code IN ('', 'SUPPLIER_REBATE')),
    external_ref    text   NOT NULL DEFAULT '' CHECK (
        octet_length(external_ref) <= 128 AND external_ref !~ '[[:cntrl:]]'
    ),
    note            text   NOT NULL DEFAULT '' CHECK (
        octet_length(note) <= 256 AND note !~ '[[:cntrl:]]'
    ),
    occurred_at_us  bigint NOT NULL CHECK (occurred_at_us >= 0),
    PRIMARY KEY (tenant_id, event_id),
    CONSTRAINT chk_supplier_ap_settlements_event_not_nil
        CHECK (event_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_supplier_ap_settlements_ref_not_nil
        CHECK (ref_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_supplier_ap_settlements_supplier_not_nil
        CHECK (supplier_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_supplier_ap_settlements_location_not_nil
        CHECK (location_id <> '00000000-0000-0000-0000-000000000000'::uuid)
);

CREATE INDEX idx_supplier_ap_settlements_supplier
    ON atago.supplier_ap_settlements (tenant_id, supplier_id, liability_type, occurred_at_us, event_id);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'customer_credit_policies',
        'customer_advance_balances',
        'customer_advance_movements',
        'supplier_ap_settlements'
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

CREATE TRIGGER trg_customer_advance_movements_immutable
    BEFORE UPDATE OR DELETE ON atago.customer_advance_movements
    FOR EACH ROW EXECUTE FUNCTION atago.forbid_epoch_append_only_mutation();

CREATE TRIGGER trg_supplier_ap_settlements_immutable
    BEFORE UPDATE OR DELETE ON atago.supplier_ap_settlements
    FOR EACH ROW EXECUTE FUNCTION atago.forbid_epoch_append_only_mutation();

GRANT SELECT, INSERT, UPDATE
    ON atago.customer_credit_policies, atago.customer_advance_balances
    TO atago_projector;
GRANT SELECT, INSERT
    ON atago.customer_advance_movements, atago.supplier_ap_settlements
    TO atago_projector;

GRANT SELECT
    ON atago.customer_credit_policies, atago.customer_advance_balances,
       atago.customer_advance_movements, atago.supplier_ap_settlements
    TO atago_owner_reader, atago_auditor;

REVOKE ALL
    ON atago.customer_credit_policies, atago.customer_advance_balances,
       atago.customer_advance_movements, atago.supplier_ap_settlements
    FROM atago_cashier_reader, PUBLIC;

RESET ROLE;
