# ADR-0151: Proyeksi Saldo Stok per Cabang (`stock_balances`, Fase 12B-1A Irisan D2)

- **Status:** Diterima
- **Tanggal:** 2026-12-07
- **Irisan:** Fase 12B-1A, Irisan D2 (`db/migrations/0031_fase12b1a_stock_balances.sql`, `atago-projector`)

## Konteks

Setelah irisan D1 (`ADR-0150`) memproyeksikan data master lokasi, UoM, *price book*, dan promo, proyektor masih belum memproyeksikan tujuh tipe mutasi stok irisan A, B, dan C (`initial_stock`, `stock_in`, `stock_in_bonus`, `consignment_stock_in`, `stock_adjustment`, `purchase_return`, dan `stock_transfer`). Catatan stok lama pada `atago.cashier_catalog_projections.stock_qty` hanya menyimpan satu angka per barang tanpa cabang, batch, maupun tanggal kedaluwarsa.

## Keputusan

1. **Tabel `atago.stock_balances` (Migrasi `0031`):** Menyimpan saldo per `(tenant_id, location_id, item_id, batch_code, expiry_date)` dengan `qty NUMERIC(18,4)`, kolom hitung otomatis `oversell_flag` (`qty < 0`), dan penanda `needs_review`. Tanpa batch disimpan dengan `batch_code = ''`; tanpa kedaluwarsa disimpan dengan `expiry_date = 'infinity'`.
2. **Nomor Migrasi `0031`:** Kontrak `12B-0 v5` menyebut `0029`, tetapi `0029` dan `0030` sudah terpakai (`ADR-0143` dan `ADR-0150`), sehingga D2 memakai nomor baru `0031` tanpa mengubah migrasi lama.
3. **Pemisahan Irisan D2 dan D3:** D2 hanya memproyeksikan jumlah saldo stok dan batch. Perhitungan HPP MAC (termasuk alokasi ongkir) serta pemilihan batch FEFO otomatis ditunda ke irisan D3.
4. **Stok Lama Tidak Dipindah Otomatis (`E-050`):** Angka `stock_qty` lama dibiarkan untuk jalur penjualan kasir yang belum disambungkan sampai `12B-3`. Pemilik memasukkan saldo awal per cabang secara sadar lewat event `initial_stock` agar memiliki jejak audit.
5. **Saldo Minus Diizinkan:** Pengurangan atau retur yang melampaui saldo cabang tetap diterima dan menyalakan `oversell_flag = true` (kolom hitung otomatis), tanpa menghentikan proyeksi seluruh toko.
6. **Penyelesaian Kedaluwarsa `stock_transfer`:**
   - Jika cabang asal memiliki tepat satu `expiry_date` untuk `(item_id, batch_code)` yang diminta (termasuk `batch_code = ''`), tanggal tersebut disalin ke cabang tujuan.
   - Jika cabang asal memiliki lebih dari satu `expiry_date` untuk kode batch yang sama, event ditolak sebagai galat keras (`MalformedEventPayload`) dan seluruh transaksi batch dibatalkan.
   - Jika batch belum dikenal di cabang asal (misalnya event transfer tiba lebih dulu daripada barang masuk), transfer tetap diterima: cabang asal menjadi minus (`oversell_flag = true`) dan cabang tujuan dibuat dengan `expiry_date = 'infinity'` serta `needs_review = true`.
7. **Larangan Pembalikan Jurnal Umum atas Event Stok:** Penjaga `project_general_journal_event` menolak pembalikan atas ketujuh tipe stok dengan `InvalidReversalTarget`; koreksi stok wajib memakai `stock_adjustment` atau `purchase_return` baru agar buku stok dan buku uang tetap konsisten.
8. **Batas Numerik & Kebijakan Jurnal:** Nilai di atas kapasitas `NUMERIC(18,4)` ditolak basis data (`22003` -> `NumericOverflow`) dan membatalkan transaksi batch. Kebijakan jurnal (`REQUIRED` vs `FORBIDDEN`) dan kecocokan baris jurnal terhadap `ledger_entries` ditegakkan sebelum menulis saldo.
9. **Keamanan & Isolasi:** `ENABLE` dan `FORCE ROW LEVEL SECURITY` (`tenant_isolation`). Hanya `atago_projector` yang boleh menulis (`SELECT, INSERT, UPDATE` tanpa `DELETE`); `atago_owner_reader` dan `atago_auditor` hanya `SELECT`; `atago_cashier_reader` tidak diberi hak akses apa pun.

## Alternatif yang Ditolak

- **Memindahkan `stock_qty` lama otomatis ke cabang pertama:** Ditolak karena memindahkan saldo tanpa jejak event dan tanpa diketahui siapa serta kapan pemindahan dilakukan.
- **Menolak transfer untuk batch yang belum dikenal:** Ditolak karena di lapangan event dari cabang luring dapat tiba tidak berurutan, dan penolakan keras akan menghentikan proyeksi seluruh tenant.
- **Mendeduplikasi `movement_id` di proyektor:** Ditolak karena jurnal uang di buku besar sudah tercatat untuk setiap `event_id` yang sah; mengabaikan mutasi stok akan membuat buku stok dan buku uang tidak cocok. Deduplikasi dokumen menjadi tanggung jawab lapisan klien dan `admit()`.

## Konsekuensi

- Masa peralihan memiliki dua catatan stok: `stock_qty` lama untuk kasir dan `stock_balances` per cabang untuk stok/laporan baru hingga `12B-3`.
- Pembuatan cabang dan saldo awal harus melalui `location_upsert` dan `initial_stock`.

## Bukti

- Migrasi `db/migrations/0031_fase12b1a_stock_balances.sql` dan blok uji peran di `scripts/test_db_roles.sh` (termasuk penolakan kasir `42501`, larangan `DELETE` bagi `atago_projector`, isolasi antar-tenant, dan kolom `oversell_flag` otomatis).
- Implementasi di `crates/atago-projector/src/stock_writer.rs` dan `crates/atago-projector/src/worker.rs`.
- 15 skenario E2E PostgreSQL di `crates/atago-projector/tests/db_stock_balances.rs` (dijalankan via `scripts/test_db_projector.sh`), uji mutasi `M1`–`M4`, `atago-sim`, dan `scripts/gates.sh`.

## Batas Bukti

- **Urutan kedatangan pada transfer batch tak dikenal:** Jika barang masuk bertanggal kedaluwarsa tertentu tiba *setelah* transfer yang membentuk baris `'infinity'` (`needs_review = true`), kedua baris tidak otomatis bergabung; pemilik menyelaraskannya melalui `stock_adjustment`.
- **Nomor seri & epoch checkpoint:** Pelacakan `serial_numbers` 1:1 merupakan cakupan `12B-1B`, dan pengikatan `stock_balances` ke `projection_epoch_checkpoints` merupakan cakupan irisan D4.
- **Jalur `admit()`:** Ketujuh tipe stok belum didaftarkan pada `pos_type_registry()` (`SPEC-12B1A-029`), sehingga tes proyektor menyisipkan baris tervalidasi ke `append_only_ledger` secara langsung seperti pada D1.
- **Deduplikasi `movement_id`:** Dokumen dengan `movement_id` sama tetapi `event_id` berbeda tetap diproyeksikan (`SPEC-12B1A-030`).
