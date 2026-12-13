SET ROLE atago_migrator;

-- Fase 12B-3F, irisan 3F-delta (ADR-0166 D1..D5, D10, D12; SPEC-12B3-010):
-- (1) ar_open_invoices: faktur piutang pelanggan per sale_event_id (OPEN/PARTIAL/PAID/REVERSED),
-- (2) ar_settlements: header append-only pelunasan & penyesuaian piutang,
-- (3) ar_settlement_allocations: rincian append-only alokasi per faktur (FIFO / SPECIFIC_INVOICES).
-- Tanpa foreign key lintas tabel proyeksi (selaras E-054, 0040, 0041, 0042).
-- Zero-HPP / D12: atago_cashier_reader ditolak seluruhnya (REVOKE ALL) hingga fase 3I.

CREATE TABLE atago.ar_open_invoices (
    tenant_id       uuid    NOT NULL,
    sale_event_id   uuid    NOT NULL,
    customer_id     uuid    NOT NULL,
    location_id     uuid    NOT NULL,
    occurred_at_us  bigint  NOT NULL CHECK (occurred_at_us >= 0),
    original_minor  bigint  NOT NULL CHECK (original_minor >= 1),
    remaining_minor bigint  NOT NULL CHECK (remaining_minor >= 0 AND remaining_minor <= original_minor),
    status          text    NOT NULL CHECK (status IN ('OPEN', 'PARTIAL', 'PAID', 'REVERSED')),
    needs_review    boolean NOT NULL DEFAULT false,
    last_event_id   uuid    NOT NULL,
    PRIMARY KEY (tenant_id, sale_event_id),
    CONSTRAINT chk_ar_open_invoices_sale_not_nil
        CHECK (sale_event_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_ar_open_invoices_customer_not_nil
        CHECK (customer_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_ar_open_invoices_location_not_nil
        CHECK (location_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_ar_open_invoices_last_event_not_nil
        CHECK (last_event_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_ar_open_invoices_status_balance CHECK (
        (status = 'OPEN' AND remaining_minor = original_minor)
        OR (status = 'PARTIAL' AND remaining_minor > 0 AND remaining_minor < original_minor)
        OR (status = 'PAID' AND remaining_minor = 0)
        OR (status = 'REVERSED' AND remaining_minor = 0)
    )
);

CREATE INDEX idx_ar_open_invoices_fifo
    ON atago.ar_open_invoices (tenant_id, customer_id, occurred_at_us, sale_event_id)
    WHERE status IN ('OPEN', 'PARTIAL');

CREATE TABLE atago.ar_settlements (
    tenant_id            uuid    NOT NULL,
    event_id             uuid    NOT NULL,
    event_type           text    NOT NULL CHECK (event_type IN ('debt_settlement', 'ar_ap_adjustment')),
    customer_id          uuid    NOT NULL,
    location_id          uuid    NOT NULL,
    allocation_mode      text    NOT NULL CHECK (allocation_mode IN ('FIFO_OLDEST_FIRST', 'SPECIFIC_INVOICES')),
    method_code          text    NOT NULL DEFAULT '' CHECK (method_code IN (
        '', 'CASH', 'BANK_QRIS', 'BANK_TRANSFER'
    )),
    reason_code          text    NOT NULL DEFAULT '' CHECK (reason_code IN (
        '', 'BAD_DEBT_WRITE_OFF', 'SETTLEMENT_ROUNDING_WAIVER'
    )),
    allow_advance_credit boolean NOT NULL DEFAULT false,
    paid_minor           bigint  NOT NULL CHECK (paid_minor >= 1),
    ar_minor             bigint  NOT NULL CHECK (ar_minor >= 1),
    advance_minor        bigint  NOT NULL DEFAULT 0 CHECK (advance_minor >= 0),
    applied_minor        bigint  NOT NULL CHECK (applied_minor >= 0),
    unapplied_minor      bigint  NOT NULL CHECK (unapplied_minor >= 0),
    needs_review         boolean NOT NULL DEFAULT false,
    note                 text    NOT NULL DEFAULT '' CHECK (
        octet_length(note) <= 256 AND note !~ '[[:cntrl:]]'
    ),
    occurred_at_us       bigint  NOT NULL CHECK (occurred_at_us >= 0),
    PRIMARY KEY (tenant_id, event_id),
    CONSTRAINT chk_ar_settlements_event_not_nil
        CHECK (event_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_ar_settlements_customer_not_nil
        CHECK (customer_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_ar_settlements_location_not_nil
        CHECK (location_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_ar_settlements_paid_split
        CHECK (paid_minor = ar_minor + advance_minor),
    CONSTRAINT chk_ar_settlements_ar_split
        CHECK (ar_minor = applied_minor + unapplied_minor),
    CONSTRAINT chk_ar_settlements_unapplied_review
        CHECK (unapplied_minor = 0 OR needs_review = true)
);

CREATE INDEX idx_ar_settlements_customer
    ON atago.ar_settlements (tenant_id, customer_id, occurred_at_us, event_id);

CREATE TABLE atago.ar_settlement_allocations (
    tenant_id             uuid    NOT NULL,
    settlement_event_id   uuid    NOT NULL,
    alloc_seq             integer NOT NULL CHECK (alloc_seq >= 0),
    sale_event_id         uuid    NOT NULL,
    customer_id           uuid    NOT NULL,
    allocated_minor       bigint  NOT NULL CHECK (allocated_minor >= 1),
    remaining_after_minor bigint  NOT NULL CHECK (remaining_after_minor >= 0),
    occurred_at_us        bigint  NOT NULL CHECK (occurred_at_us >= 0),
    PRIMARY KEY (tenant_id, settlement_event_id, alloc_seq),
    UNIQUE (tenant_id, settlement_event_id, sale_event_id),
    CONSTRAINT chk_ar_settlement_allocations_settlement_not_nil
        CHECK (settlement_event_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_ar_settlement_allocations_sale_not_nil
        CHECK (sale_event_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_ar_settlement_allocations_customer_not_nil
        CHECK (customer_id <> '00000000-0000-0000-0000-000000000000'::uuid)
);

CREATE INDEX idx_ar_settlement_allocations_sale
    ON atago.ar_settlement_allocations (tenant_id, sale_event_id);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'ar_open_invoices',
        'ar_settlements',
        'ar_settlement_allocations'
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

CREATE TRIGGER trg_ar_settlements_immutable
    BEFORE UPDATE OR DELETE ON atago.ar_settlements
    FOR EACH ROW EXECUTE FUNCTION atago.forbid_epoch_append_only_mutation();

CREATE TRIGGER trg_ar_settlement_allocations_immutable
    BEFORE UPDATE OR DELETE ON atago.ar_settlement_allocations
    FOR EACH ROW EXECUTE FUNCTION atago.forbid_epoch_append_only_mutation();

GRANT SELECT, INSERT, UPDATE
    ON atago.ar_open_invoices
    TO atago_projector;
GRANT SELECT, INSERT
    ON atago.ar_settlements, atago.ar_settlement_allocations
    TO atago_projector;

GRANT SELECT
    ON atago.ar_open_invoices, atago.ar_settlements, atago.ar_settlement_allocations
    TO atago_owner_reader, atago_auditor;

REVOKE ALL
    ON atago.ar_open_invoices, atago.ar_settlements, atago.ar_settlement_allocations
    FROM atago_cashier_reader, PUBLIC;

RESET ROLE;
