# ADR-0158: Proyeksi stok penjualan schema 2 (Irisan 3C)

- **Status:** Diusulkan (menunggu ratifikasi pemilik).
- **Tanggal:** 2026-12-09.
- **Konteks SAD:** SAD v0.4.7 §4.1 (kontrak byte deterministik CBOR), §5 (admit murni), §7 (proyeksi inkremental idempoten).
- **Konteks RFC:** `docs/rfc/multi-industry-kernel-and-sembako-contract.md` §6 & §10.7.
- **Irisan:** Fase 12B-3, sub-irisan `3C`.

## Konteks

Parser `sale`/`sale_authorized` schema 2 sudah selesai di `3B-2` s.d. `3B-5` (`crates/atago-core/src/sale_v2.rs`, `sale_step_up.rs`, `sale_container.rs`). Worker proyektor (`crates/atago-projector/src/worker.rs`) belum mengenal schema 2: cabang `EVENT_TYPE_SALE` memanggil `project_sale_event` (parser schema 1), dan `sale_authorized` tidak punya cabang. Akibatnya penjualan schema 2 saat ini menghasilkan `ProjectorError::MalformedEventPayload`.

Irisan `3C` menambahkan jalur proyeksi schema 2 yang **hidup berdampingan** dengan jalur schema 1, tanpa menyentuh `admit()`, `pos_m1.rs`, atau Golden Vectors `001..004`.

## Keputusan

1. **Modul baru** `crates/atago-projector/src/sale_stock_writer.rs` memuat inti `3C`: `is_sale_v2_event`, `component_qty_scaled`, `expand_line`, `deduct_stock`, `project_sale_line`, `project_sale_v2_event`. Tidak ada logika baru di `run_projection_batch` selain satu arm `match`.
2. **Reuse, bukan tulis ulang.** `stock_writer.rs` diubah visibilitasnya (`BalanceDelta`, `apply_delta`, `load_mac_state`, `save_mac_state`, `load_fefo_slots` menjadi `pub(crate)`), tanpa mengubah logika. `plan_fefo_deductions`, `compute_transfer_cost_minor`, `apply_mac_outbound` dari `cost_mac.rs` dipakai apa adanya.
3. **Serial `SOLD`.** `serial_writer.rs` mendapat `STATUS_SOLD`, `record_sold_serial`, dan `project_sale_serials`. Migrasi `db/migrations/0039_fase12b3c_serial_sold.sql` melonggarkan `serial_numbers_status_check` menjadi `IN ('IN_STOCK','OUT','SOLD')`. Hanya constraint yang berubah; kolom, RLS, dan hak akses tidak.
4. **Pembedaan schema di worker.** `worker.rs` menambah satu `use` dan satu arm `sale_v2_type if is_sale_v2_event(sale_v2_type, view.schema)` sebelum arm `EVENT_TYPE_SALE`; jalur schema 1 tidak tersentuh.
5. **Idempotensi.** `projected_events` tetap menjadi penjaga tunggal; tes E2E membuktikan proyeksi ulang tidak memotong dua kali.
6. **Perilaku sesuai errata `E-138..E-146`** (semua masih berstatus "Usulan"): oversell diterima & ditandai; resep satu tingkat half-up; jasa dilewati, konsinyasi potong fisik tanpa HPP, katalog hilang potong + `needs_review`; serial `SOLD` + anomali `needs_review`; tanpa jurnal HPP baru; `cashier_catalog_projections` tidak disentuh; `ext.container` diterima tetapi diabaikan; `sale_reversal` schema 2 gagal keras sampai `3E`; schema selain 1/2 ditolak.

## Alternatif yang Ditolak

1. **Menaruh logika `3C` langsung di `run_projection_batch`.** Ditolak: fungsi itu sudah 317 baris, dan CLAUDE.md §2 membatasi fungsi 40 baris. Menambah ~200 baris akan melanggarnya.
2. **Menambah tabel catatan HPP per penjualan.** Ditolak: menambah RLS, uji role, dan celah checkpoint baru (analog `SPEC-12B2-005`). HPP cukup di `stock_cost_balances` (keputusan Q9).
3. **Rekursi resep multi-tingkat.** Ditolak: `E-081` membolehkan resep melingkar; rekursi membuka risiko tak berujung. Satu tingkat cukup (Q2).
4. **Memperbaiki `project_sale_reversal_event` di `3C`.** Ditolak: itu wilayah `3E` (retur parsial). Cukup dikunci tes dan dicatat sebagai batas (Q12).
5. **Memperbarui `cashier_catalog_projections` untuk penjualan schema 2.** Ditolak: itu wilayah `3I` (view kasir). Mencampur dua jalur justru membuka risiko hitung dobel (Q6).

## Konsekuensi

- **Kontrak byte:** tidak ada byte baru yang ditandatangani; `SaleV2` dan `body.ext.container` sudah ada dari `3B-2`/`3B-5`.
- **Golden Vectors:** tidak tersentuh; `001..004` tetap bit-identik.
- **`admit()`:** tidak tersentuh; irisan ini murni proyeksi.
- **Batas yang diketahui:** stok kasir tidak turun untuk penjualan schema 2 sampai `3I`; pembatalan sale schema 2 gagal keras sampai `3E`. Keduanya dikunci tes.
- **Uji:** 10 tes E2E di `crates/atago-projector/tests/db_sale_stock.rs`, 2 tes unit di `sale_stock_writer.rs`, migrasi `0039` + uji role yang diperbarui, skrip mutasi `scripts/mut_12b3_3c_sale_stock.sh` (100% KILLED, baseline diperiksa).
