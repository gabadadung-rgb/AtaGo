SET ROLE atago_migrator;

-- Fase 12B-3, irisan 3C: status serial "SOLD" (SPEC-12B1B-004).
-- Penjualan schema 2 menandai nomor seri IN_STOCK menjadi SOLD di proyektor.
-- Hanya mengganti CHECK status (E-087 membatasi 'IN_STOCK' | 'OUT'); kolom, RLS, dan hak akses tidak berubah.
-- Anomali penjualan (serial tak dikenal, ganda, salah cabang) tetap tidak menolak event (SPEC-12B1B-006).

ALTER TABLE atago.serial_numbers DROP CONSTRAINT serial_numbers_status_check;
ALTER TABLE atago.serial_numbers
    ADD CONSTRAINT serial_numbers_status_check CHECK (status IN ('IN_STOCK', 'OUT', 'SOLD'));

RESET ROLE;
