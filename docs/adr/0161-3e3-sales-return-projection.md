# ADR-0161: Proyeksi retur parsial penjualan (`sales_return`) dan ketahanan antrean Opsi A (Irisan 3E-3)

- **Status:** Diusulkan — Terverifikasi Lokal (Opsi A disetujui pemilik; menunggu ratifikasi akhir).
- **Tanggal:** 2026-12-10.
- **Konteks SAD:** SAD v0.4.7 §5.1 #13, §7 (proyeksi inkremental idempoten tanpa menyumbat antrean tenant).
- **Konteks RFC:** `docs/rfc/multi-industry-kernel-and-sembako-contract.md` §10.4 (`sales_return`).
- **Irisan:** Fase 12B-3, sub-irisan `3E-3` (Opsi A disetujui pemilik). Mengacu `E-169`..`E-174`, `SPEC-12B3-034`, `-038`, `-040`..`-043`.

## Konteks

Pada desain awal `3E-3`, `sales_return_writer.rs` menolak `InvalidReversalTarget` saat induk hilang (`H1`) atau sudah `REVERSED` (`H2`), dan menolak `JournalEntriesMismatch` saat kumulatif `TAX_PAYABLE` melebihi pajak induk (`H3`). Karena `admit()` §5.1 #13 hanya menunda/memeriksa `body.reversal_of` dan tidak memeriksa `body.ext.returns.original_sale_event_id`, penolakan di proyektor berisiko menahan `projection_offsets` seluruh tenant secara permanen untuk event yang sudah sah masuk buku besar. Pemilik memilih **Opsi A** tanpa migrasi DB baru dan tanpa mengubah `admit()` atau SAD.

## Keputusan

1. **Klasifikasi induk (`sales_return_writer.rs::resolve_parent_state`):** `Active` (schema-2 `sale`/`sale_authorized` aktif), `Missing` (belum ada di `projected_events`), `Reversed` (schema-2 sudah `REVERSED`), atau `NonSchema2` (schema-1 `sale` atau tipe lain).
2. **Perilaku Opsi A (`E-174`):**
   - Galat struktural (`MalformedEventPayload`, ketidakcocokan `body.entries` vs `ledger_entries` `JournalEntriesMismatch`, galat DB) tetap gagal keras dan tidak memajukan `projection_offsets`.
   - **H1 (`Missing`):** tetap diproyeksikan, `sales_return_lines.needs_review = true`; bila `restock = true` dipulihkan via `expand_line` + cadangan `('', 'infinity')` (`needs_review = true`); serial diperbarui dengan `force_review = true`.
   - **H2 (`Reversed`) & `NonSchema2`:** dicatat ke `sales_return_lines` (`needs_review = true`) dan `projected_events` (`ACTIVE`) **tanpa** memulihkan stok/HPP MAC dan **tanpa** mengubah `serial_numbers`.
   - **H3 (kelebihan kumulatif `TAX_PAYABLE`):** tetap diproyeksikan dengan `sales_return_lines.needs_review = true`.
3. **Pelacakan & audit (`SPEC-12B3-038`, `E-156`):** Migrasi `0041` (`atago.sales_return_lines`) mencatat seluruh retur parsial; `sale_reversal_v2` memeriksa tabel ini dan menyalakan `needs_review = true` pada `stock_balances` & `stock_cost_balances` bila induk sudah pernah diretur sebagian.
4. **Sambungan registri:** `register_sales_return_type` dihubungkan di `atago-admit` (`tenant_loop.rs`) dan `atago-sim` (`world.rs`). Metrik batch masih memakai `reversals_projected`.

## Alternatif yang Ditolak

1. **Menolak keras H1/H2/H3 di proyektor:** Ditolak karena menahan antrean proyeksi tenant saat retur tiba mendahului induk offline atau setelah `sale_reversal`.
2. **Menambah pemeriksaan `original_sale_event_id` ke `admit()` (Opsi B):** Ditolak pemilik karena mengubah SAD §5.1 #13 dan berisiko menolak transaksi luring yang sudah ditandatangani kasir.
3. **Menambah kolom `needs_review` di `projected_events`:** Tidak diperlukan pada irisan ini karena `sales_return_lines.needs_review` sudah mencatat status tinjauan per baris retur.

## Batas yang Diketahui & Verifikasi

1. **Verifikasi lokal (2026-12-10, 100% lulus):** unit `sales_return_writer::tests` (`3/3`), `scripts/test_db_projector.sh` (mencakup `13/13` tes E2E `db_sales_return.rs`), `scripts/mut_12b3_3e3_sales_return.sh` (`23/23` mutan KILLED, 0 survived/skipped), `scripts/test_db_roles.sh` (`sales_return_lines 0041 lulus`), dan `scripts/gates.sh` (`13/13 LULUS`, `cargo-deny 68/68`).
2. Batas gaya kode: fungsi `restock_component_slices` di `sales_return_writer.rs` berjumlah 43 baris (sedikit di atas target ~40 baris `CLAUDE.md §2`; dipertahankan agar jangkar mutan tetap stabil).
3. Tabel `atago.sales_return_lines` belum disegel di checkpoint epoch V3–V5 (`E-107`); penyegelan masuk checkpoint `V6` (`SPEC-12B3-009`).
