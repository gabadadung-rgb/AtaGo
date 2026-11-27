# ADR-0109: Pembanding Eksplisit `p_tenant_id` terhadap `current_tenant()` di `apply_admitted()`

- **Status:** Diterima
- **Tanggal:** 2026-11-27
- **Konteks Terkait:** ADR-0073, ADR-0078, ADR-0083, ADR-0087, ADR-0108

## Konteks

Fungsi `atago.apply_admitted()` berjalan sebagai `SECURITY DEFINER` milik peran non-superuser `atago_migrator` (tanpa `BYPASSRLS`), sehingga isolasi lintas-tenant selama ini ditegakkan secara tidak langsung melalui kebijakan `FORCE ROW LEVEL SECURITY` pada tabel yang diakses (`tenant_devices`, `append_only_ledger`, `pending_causal_events`, dan `quarantined_deltas`). Namun berbeda dari prosedur `atago.note_pending_attempt()` (migrasi `0012`), `apply_admitted()` belum memiliki gerbang eksplisit yang menolak ketidakcocokan `p_tenant_id` terhadap `atago.current_tenant()` sejak baris paling awal.

## Keputusan

1. **Pemeriksaan Eksplisit di Awal `atago.apply_admitted()` (Migrasi `0013`):**
   - Menambahkan migrasi `db/migrations/0013_apply_admitted_session_tenant.sql` yang memeriksa:
     ```sql
     IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
         RAISE EXCEPTION 'tenant does not match the session'
             USING ERRCODE = 'P0001';
     END IF;
     ```
     tepat setelah pemeriksaan parameter wajib non-null dan sebelum verifikasi segel Ed25519 maupun pembacaan/penulisan tabel mana pun.
   - Menggunakan operator `IS DISTINCT FROM` agar kondisi tanpa sesi aktif, sesi tidak dikenal, sesi kedaluwarsa, maupun sesi dicabut (`atago.current_tenant()` bernilai `NULL`) tetap dievaluasi `TRUE` dan gagal tertutup dengan `ERRCODE = 'P0001'`.

2. **Pembaruan Pengujian & Mutasi:**
   - Memperbarui Uji 7 di `scripts/test_db_roles.sh` dan menambahkan uji integrasi `apply_admitted_refuses_cross_tenant_and_missing_session` di `crates/atago-admit/tests/db_apply.rs` untuk memverifikasi penolakan lintas-tenant dan tanpa sesi (termasuk ketika `FORCE ROW LEVEL SECURITY` pada tabel target dimatikan sementara).
   - Mengarahkan `MIG` pada `scripts/mut6e.sh` ke migrasi `0013` agar mutasi regresi N6–N8 tetap menyasar definisi fungsi aktif, serta menambahkan `scripts/mut6h6.sh` untuk membunuh mutan penghapusan pemeriksaan `current_tenant()`.

## Konsekuensi

- Isolasi tenant pada jalur tulis utama ke ledger kini ditegakkan secara berlapis (*defense-in-depth*): gerbang eksplisit di awal fungsi `apply_admitted()` sekaligus `FORCE ROW LEVEL SECURITY` pada seluruh tabel tenant.
- Skrip mutasi historis irisan sebelumnya (`scripts/mutation_check_db.sh` pada migrasi `0007` dan `scripts/mut6d3.sh` pada migrasi `0010`) tetap dipertahankan sebagai arsip irisan masing-masing, sementara regresi aktif pada `apply_admitted()` dijalankan melalui `scripts/mut6e.sh` dan `scripts/mut6h6.sh`.
