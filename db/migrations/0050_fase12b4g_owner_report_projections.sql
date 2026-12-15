SET ROLE atago_migrator;

-- Fase 12B-4 irisan gamma 1b (ADR-0170 §8-§9; RFC 12B-4 §7.1-§7.2; errata E-245..E-247, E-259).
-- Dua tabel proyeksi pendukung Laporan 1 (Laba Rugi), Laporan 2 (Neraca Saldo), dan
-- Laporan 5 (Audit Shift & Kliring Non-Tunai):
-- (1) atago.sales_return_line_costs: HPP retur terpulihkan per baris sales_return (E-245),
--     terpisah dari sales_return_lines (tabel Checkpoint V6 beku).
-- (2) atago.sale_payment_legs: proyeksi kaki pembayaran penjualan schema 2 per cabang, aktor,
--     kanal, status aktif/dibalik, serta atribusi shift_id opsional + needs_review (E-246, E-247).
-- Tanpa foreign key (aturan sama dengan E-054, 0040, 0041); ENABLE + FORCE RLS; Zero-HPP.

CREATE TABLE atago.sales_return_line_costs (
    tenant_id       uuid    NOT NULL,
    return_event_id uuid    NOT NULL
        CHECK (return_event_id <> '00000000-0000-0000-0000-000000000000'),
    return_line_no  integer NOT NULL
        CHECK (return_line_no >= 0),
    location_id     uuid    NOT NULL
        CHECK (location_id <> '00000000-0000-0000-0000-000000000000'),
    occurred_at_us  bigint  NOT NULL
        CHECK (occurred_at_us >= 0),
    cost_minor      bigint  NOT NULL
        CHECK (cost_minor >= 0),
    restocked       boolean NOT NULL,
    needs_review    boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, return_event_id, return_line_no),
    CONSTRAINT chk_sales_return_line_costs_unrestocked_zero
        CHECK (restocked OR cost_minor = 0)
);

CREATE INDEX idx_sales_return_line_costs_loc_time
    ON atago.sales_return_line_costs (tenant_id, occurred_at_us, location_id);

CREATE TABLE atago.sale_payment_legs (
    tenant_id            uuid    NOT NULL,
    sale_event_id        uuid    NOT NULL
        CHECK (sale_event_id <> '00000000-0000-0000-0000-000000000000'),
    leg_no               integer NOT NULL
        CHECK (leg_no >= 0 AND leg_no < 8),
    location_id          uuid    NOT NULL
        CHECK (location_id <> '00000000-0000-0000-0000-000000000000'),
    actor_id             uuid    NOT NULL
        CHECK (actor_id <> '00000000-0000-0000-0000-000000000000'),
    method_code          text    NOT NULL
        CHECK (method_code IN (
            'CASH', 'BANK_QRIS', 'BANK_TRANSFER', 'AR_CREDIT',
            'CUSTOMER_ADVANCE', 'DIGITAL_CLEARING', 'EDC_DEBIT', 'EDC_CREDIT'
        )),
    account_code         text    NOT NULL
        CHECK (account_code IN (
            'CASH_DRAWER', 'BANK_QRIS', 'BANK_TRANSFER', 'AR_RECEIVABLE',
            'CUSTOMER_ADVANCE_LIABILITY', 'CLEARING_DIGITAL_PAYMENT',
            'CLEARING_EDC_DEBIT', 'CLEARING_EDC_CREDIT'
        )),
    amount_minor         bigint  NOT NULL
        CHECK (amount_minor >= 1),
    external_ref         text    NOT NULL DEFAULT ''
        CHECK (octet_length(external_ref) <= 64 AND external_ref !~ '[[:cntrl:]]'),
    occurred_at_us       bigint  NOT NULL
        CHECK (occurred_at_us >= 0),
    status               text    NOT NULL DEFAULT 'ACTIVE'
        CHECK (status IN ('ACTIVE', 'REVERSED')),
    reversed_by_event_id uuid    NULL
        CHECK (reversed_by_event_id <> '00000000-0000-0000-0000-000000000000'),
    shift_id             uuid    NULL
        CHECK (shift_id <> '00000000-0000-0000-0000-000000000000'),
    needs_review         boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, sale_event_id, leg_no),
    CONSTRAINT chk_sale_payment_legs_method_account CHECK (
        (method_code = 'CASH' AND account_code = 'CASH_DRAWER')
        OR (method_code = 'BANK_QRIS' AND account_code = 'BANK_QRIS')
        OR (method_code = 'BANK_TRANSFER' AND account_code = 'BANK_TRANSFER')
        OR (method_code = 'AR_CREDIT' AND account_code = 'AR_RECEIVABLE')
        OR (method_code = 'CUSTOMER_ADVANCE' AND account_code = 'CUSTOMER_ADVANCE_LIABILITY')
        OR (method_code = 'DIGITAL_CLEARING' AND account_code = 'CLEARING_DIGITAL_PAYMENT')
        OR (method_code = 'EDC_DEBIT' AND account_code = 'CLEARING_EDC_DEBIT')
        OR (method_code = 'EDC_CREDIT' AND account_code = 'CLEARING_EDC_CREDIT')
    ),
    CONSTRAINT chk_sale_payment_legs_clearing_ref CHECK (
        method_code NOT IN ('DIGITAL_CLEARING', 'EDC_DEBIT', 'EDC_CREDIT')
        OR btrim(external_ref) <> ''
    ),
    CONSTRAINT chk_sale_payment_legs_reversal CHECK (
        (status = 'ACTIVE' AND reversed_by_event_id IS NULL)
        OR (status = 'REVERSED'
            AND reversed_by_event_id IS NOT NULL
            AND reversed_by_event_id <> sale_event_id)
    ),
    CONSTRAINT chk_sale_payment_legs_unattributed_review
        CHECK (shift_id IS NOT NULL OR needs_review)
);

CREATE INDEX idx_sale_payment_legs_loc_time
    ON atago.sale_payment_legs (tenant_id, occurred_at_us, location_id);

CREATE INDEX idx_sale_payment_legs_clearing
    ON atago.sale_payment_legs (tenant_id, account_code, location_id, occurred_at_us)
    WHERE status = 'ACTIVE';

CREATE INDEX idx_sale_payment_legs_shift_match
    ON atago.sale_payment_legs (tenant_id, location_id, actor_id, occurred_at_us);

-- sales_return_line_costs bersifat append-only murni (sama dengan 0041 sales_return_lines).
CREATE TRIGGER trg_sales_return_line_costs_immutable
    BEFORE UPDATE OR DELETE ON atago.sales_return_line_costs
    FOR EACH ROW EXECUTE FUNCTION atago.forbid_epoch_append_only_mutation();

-- sale_payment_legs melarang DELETE serta melindungi seluruh kolom identitas & nominal.
-- Mutasi sah terbatas pada: transisi satu arah ACTIVE -> REVERSED dan pembaruan atribusi
-- shift (shift_id, needs_review) oleh atago_projector (E-246, E-247).
CREATE FUNCTION atago.guard_sale_payment_legs_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'sale_payment_legs forbids DELETE'
            USING ERRCODE = '42501';
    END IF;
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.sale_event_id IS DISTINCT FROM OLD.sale_event_id
       OR NEW.leg_no IS DISTINCT FROM OLD.leg_no
       OR NEW.location_id IS DISTINCT FROM OLD.location_id
       OR NEW.actor_id IS DISTINCT FROM OLD.actor_id
       OR NEW.method_code IS DISTINCT FROM OLD.method_code
       OR NEW.account_code IS DISTINCT FROM OLD.account_code
       OR NEW.amount_minor IS DISTINCT FROM OLD.amount_minor
       OR NEW.external_ref IS DISTINCT FROM OLD.external_ref
       OR NEW.occurred_at_us IS DISTINCT FROM OLD.occurred_at_us THEN
        RAISE EXCEPTION 'sale_payment_legs immutable columns cannot be modified'
            USING ERRCODE = '42501';
    END IF;
    IF OLD.status = 'REVERSED'
       AND (NEW.status <> 'REVERSED'
            OR NEW.reversed_by_event_id IS DISTINCT FROM OLD.reversed_by_event_id) THEN
        RAISE EXCEPTION 'sale_payment_legs reversal is irreversible'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION atago.guard_sale_payment_legs_mutation() FROM PUBLIC;

CREATE TRIGGER trg_sale_payment_legs_guard
    BEFORE UPDATE OR DELETE ON atago.sale_payment_legs
    FOR EACH ROW EXECUTE FUNCTION atago.guard_sale_payment_legs_mutation();

-- Isolasi tenant: ENABLE + FORCE ROW LEVEL SECURITY pada kedua tabel.
ALTER TABLE atago.sales_return_line_costs ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.sales_return_line_costs FORCE ROW LEVEL SECURITY;
ALTER TABLE atago.sale_payment_legs ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.sale_payment_legs FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON atago.sales_return_line_costs FOR ALL
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

CREATE POLICY tenant_isolation ON atago.sale_payment_legs FOR ALL
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

-- Hak akses least-privilege & isolasi Zero-HPP.
GRANT SELECT, INSERT ON atago.sales_return_line_costs TO atago_projector;
GRANT SELECT ON atago.sales_return_line_costs TO atago_owner_reader, atago_auditor;
REVOKE ALL ON atago.sales_return_line_costs FROM atago_cashier_reader, atago_api_user, PUBLIC;

GRANT SELECT, INSERT ON atago.sale_payment_legs TO atago_projector;
GRANT UPDATE (status, reversed_by_event_id, shift_id, needs_review)
    ON atago.sale_payment_legs TO atago_projector;
GRANT SELECT ON atago.sale_payment_legs TO atago_owner_reader, atago_auditor;
REVOKE ALL ON atago.sale_payment_legs FROM atago_cashier_reader, atago_api_user, PUBLIC;

RESET ROLE;
