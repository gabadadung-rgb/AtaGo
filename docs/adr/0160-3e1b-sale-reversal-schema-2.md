# ADR-0160: Pembatalan penuh penjualan schema 2 memakai tabel alokasi (Irisan 3E-1b)

- **Status:** Diusulkan (menunggu ratifikasi pemilik).
- **Tanggal:** 2026-12-09.
- **Konteks SAD:** SAD v0.4.7 §7 (proyeksi inkremental idempoten).
- **Konteks RFC:** `docs/rfc/multi-industry-kernel-and-sembako-contract.md` §10.4 (`sale_reversal`).
- **Irisan:** Fase 12B-3, sub-irisan `3E-1b`. Menutup E-145. Memakai tabel ADR-0159.

## Konteks

Sebelum irisan ini, proyeksi `sale_reversal` menolak induk schema 2 dengan `InvalidReversalTarget` (E-145), sehingga antrean pembatalan penjualan schema 2 tertahan. Irisan `3E-1a` (ADR-0159) sudah mencatat batch dan modal tiap irisan FEFO per baris penjualan. Dengan catatan itu, pembatalan dapat mengembalikan stok ke batch asal dengan modal asal.

## Keputusan

1. **Pengarah** `route_sale_reversal` di `worker.rs` memilih jalur. Skema induk dibaca dari `append_only_ledger` lewat `decode_payload`. Induk `sale` atau `sale_authorized` schema 2 masuk jalur baru. Induk yang tidak ada, tidak bisa di-decode, atau schema 1 tetap lewat `project_sale_reversal_event` tanpa perubahan.
2. **Jalur baru** (`sale_reversal_v2.rs`) memeriksa jurnal pembatalan terhadap payload-nya sendiri dan terhadap jurnal induk, mengunci induk (`FOR UPDATE`), memulihkan tiap baris, lalu menandai induk `REVERSED` dan mencatat pembatalan sebagai `ACTIVE`.
3. **Pemulihan per baris** (`sale_restore.rs`). Bila baris punya alokasi, setiap irisan kembali ke `(batch_code, expiry_date)` asalnya, dan modal serta jumlah irisan `costed` ditambahkan ke HPP lewat `apply_mac_inbound`. Bila tidak ada alokasi, dipakai cadangan: komponen dari `expand_line` (resep saat ini) masuk ke slot sintetis `('', 'infinity')` dengan modal rata-rata saat ini (half-up) dan `needs_review = true`. Barang tidak dilacak dilewati, konsinyasi hanya stok fisik.
4. **Serial** (`serial_writer.rs`): `SOLD` kembali `IN_STOCK`. Status atau lokasi yang tidak cocok menandai `needs_review`. Serial tanpa baris dilewati.
5. **`cashier_catalog_projections` tidak disentuh** (E-143, menunggu `3I`). Tidak ada jurnal HPP baru. Tidak ada migrasi baru.
6. `project_sale_reversal_event` dan seluruh jalur schema 1 tidak diubah. Perubahan di kode lama hanya visibilitas `pub(crate)` pada `Tracking`, `Deduction`, `lookup_tracking`, `expand_line`, dan `load_event_journal_rows`.

## Batas yang diketahui

1. Cabang `DuplicateReversal` di `lock_parent` tidak terjangkau E2E: constraint `uq_ledger_single_reversal_per_parent` menolak pembatalan kedua di buku besar lebih dulu. Cabang itu pertahanan berlapis, tidak dijadikan target mutan, dan tidak diklaim teruji.
2. Pembatalan induk yang sudah diretur sebagian (E-156) belum teruji karena `sales_return` belum ada. Tesnya ditulis di `3E-3`.
3. Penjualan tanpa alokasi (diproyeksikan sebelum `0040`) dipulihkan dengan resep saat ini dan modal rata-rata saat ini. Hasilnya perkiraan dan selalu `needs_review`.
4. Tes `sale_authorized` hanya memakai alasan step-up `NEGATIVE_STOCK_OVERRIDE`. Alasan lain tidak mengubah jalur pembatalan, tetapi tidak dicoba satu per satu.

## Alternatif yang Ditolak

1. **Selalu memakai resep saat ini** (E-153 apa adanya). Ditolak: tabel alokasi merekam komponen yang benar-benar terpotong, resep saat ini bisa meleset.
2. **Mengubah `project_sale_reversal_event` agar mengenali schema 2.** Ditolak: fungsi itu sudah jauh di atas 40 baris dan jalur schema 1 harus bit-identik.
3. **Memanggil `apply_reversal_item_delta` untuk schema 2.** Ditolak: fungsi itu menyentuh `cashier_catalog_projections` (E-143).

## Verifikasi

18 tes E2E pembatalan di `db_sale_stock.rs` (17 baru ditambah tes E-145 yang dibalik), 3 tes unit `sale_restore::tests`, dan `scripts/mut_12b3_3e1b_reversal.sh` (21 mutan, 100% KILLED). Baseline: 43 tes E2E dan 50 tes unit lulus, `gates.sh` 13/13, role/RLS OK.
