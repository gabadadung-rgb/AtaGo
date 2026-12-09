SET ROLE atago_migrator;

-- Fase 12B-3, irisan 3E-1a: catatan alokasi stok dan HPP per penjualan skema 2.
-- Satu baris per irisan batch FEFO yang dipotong oleh sebuah baris penjualan. Dipakai oleh
-- pembatalan dan retur untuk mengembalikan stok ke batch asal dengan modal asal.
-- costed = false untuk konsinyasi atau katalog hilang (stok fisik dipotong, modal tidak berubah).
-- cost_minor adalah bagian modal irisan ini; jumlah semua irisan satu potongan sama persis
-- dengan modal yang diambil dari stock_cost_balances.
-- Tanpa foreign key: event offline bisa tiba tidak berurutan (aturan sama dengan E-054).
-- Zero-HPP: atago_cashier_reader tidak mendapat hak apa pun atas tabel ini.

CREATE TABLE atago.sale_stock_allocations (
    tenant_id     uuid          NOT NULL,
    sale_event_id uuid          NOT NULL,
    line_no       integer       NOT NULL CHECK (line_no >= 0),
    item_id       uuid          NOT NULL,
    location_id   uuid          NOT NULL,
    batch_code    text          NOT NULL DEFAULT '' CHECK (octet_length(batch_code) <= 32),
    expiry_date   date          NOT NULL,
    qty           numeric(18,4) NOT NULL CHECK (qty > 0),
    cost_minor    bigint        NOT NULL CHECK (cost_minor >= 0),
    costed        boolean       NOT NULL,
    needs_review  boolean       NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, sale_event_id, line_no, item_id, batch_code, expiry_date),
    CONSTRAINT sale_stock_allocations_uncosted_zero CHECK (costed OR cost_minor = 0)
);

ALTER TABLE atago.sale_stock_allocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.sale_stock_allocations FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON atago.sale_stock_allocations FOR ALL
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

CREATE TRIGGER trg_sale_stock_allocations_immutable
    BEFORE UPDATE OR DELETE ON atago.sale_stock_allocations
    FOR EACH ROW EXECUTE FUNCTION atago.forbid_epoch_append_only_mutation();

GRANT SELECT, INSERT ON atago.sale_stock_allocations TO atago_projector;
GRANT SELECT ON atago.sale_stock_allocations TO atago_owner_reader, atago_auditor;
REVOKE ALL ON atago.sale_stock_allocations FROM atago_cashier_reader, PUBLIC;

RESET ROLE;
