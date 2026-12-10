SET ROLE atago_migrator;

-- Fase 12B-3, irisan 3E-3: pelacak baris retur parsial penjualan (SPEC-12B3-038, E-156).
-- Menyimpan setiap baris sales_return yang diproyeksikan agar:
-- (1) retur kumulatif dapat memvalidasi proporsi TAX_PAYABLE terhadap faktur induk (E-168),
-- (2) retur ganda yang melebihi qty/nominal jual tetap tercatat dengan needs_review = true,
-- (3) pembatalan penuh (sale_reversal) atas induk yang sudah diretur sebagian dapat
--     mendeteksi retur sebelumnya dan menandai needs_review = true (E-156, SPEC-12B3-038).
-- Tanpa foreign key (aturan sama dengan E-054 dan 0040); append-only dengan FORCE RLS.
-- Zero-HPP: atago_cashier_reader tidak mendapat hak apa pun atas tabel ini.

CREATE TABLE atago.sales_return_lines (
    tenant_id              uuid          NOT NULL,
    return_event_id        uuid          NOT NULL,
    return_line_no         integer       NOT NULL CHECK (return_line_no >= 0),
    original_sale_event_id uuid          NOT NULL,
    item_id                uuid          NOT NULL,
    location_id            uuid          NOT NULL,
    base_qty_scaled        numeric(18,4) NOT NULL CHECK (base_qty_scaled > 0),
    refund_minor           bigint        NOT NULL CHECK (refund_minor > 0),
    restock                boolean       NOT NULL,
    needs_review           boolean       NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, return_event_id, return_line_no)
);

CREATE INDEX idx_sales_return_lines_parent
    ON atago.sales_return_lines (tenant_id, original_sale_event_id);

ALTER TABLE atago.sales_return_lines ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.sales_return_lines FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON atago.sales_return_lines FOR ALL
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

CREATE TRIGGER trg_sales_return_lines_immutable
    BEFORE UPDATE OR DELETE ON atago.sales_return_lines
    FOR EACH ROW EXECUTE FUNCTION atago.forbid_epoch_append_only_mutation();

GRANT SELECT, INSERT ON atago.sales_return_lines TO atago_projector;
GRANT SELECT ON atago.sales_return_lines TO atago_owner_reader, atago_auditor;
REVOKE ALL ON atago.sales_return_lines FROM atago_cashier_reader, PUBLIC;

RESET ROLE;
