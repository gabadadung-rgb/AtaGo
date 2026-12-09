# ADR-0159: Tabel alokasi stok dan HPP per penjualan schema 2 (Irisan 3E-1a)

- **Status:** Diusulkan (menunggu ratifikasi pemilik).
- **Tanggal:** 2026-12-09.
- **Konteks SAD:** SAD v0.4.7 §7 (proyeksi inkremental idempoten).
- **Konteks RFC:** `docs/rfc/multi-industry-kernel-and-sembako-contract.md` §10.4 (`sale_reversal`, `sales_return`).
- **Irisan:** Fase 12B-3, sub-irisan `3E-1a`. Membalik sebagian Alternatif 2 pada ADR-0158.

## Konteks

Penjualan schema 2 (irisan `3C`) memotong `stock_balances` per batch FEFO dan `stock_cost_balances` (HPP rata-rata bergerak), tetapi tidak mencatat batch mana yang dipotong dan berapa modalnya. Pembatalan penuh (`sale_reversal`) dan retur parsial (`sales_return`) di irisan `3E` membutuhkan data itu agar stok kembali ke batch asal dengan modal asal. ADR-0158 menolak tabel catatan per penjualan karena menambah RLS, uji role, dan celah checkpoint. Pemilik memutuskan (2026-12-09, D1a) bahwa ketepatan batch dan modal lebih penting, dan celah checkpoint ditutup oleh checkpoint V6.

## Keputusan

1. **Migrasi `0040_fase12b3e_sale_stock_allocations.sql`** membuat `atago.sale_stock_allocations`: satu baris per irisan batch per baris penjualan. Kunci utama `(tenant_id, sale_event_id, line_no, item_id, batch_code, expiry_date)`. Tanpa foreign key (E-054). `ENABLE` dan `FORCE` RLS, trigger append-only memakai `forbid_epoch_append_only_mutation`. `atago_projector` hanya `SELECT, INSERT`; owner dan auditor hanya `SELECT`; kasir dan `api_user` tanpa hak (Zero-HPP).
2. **Modul baru** `crates/atago-projector/src/sale_allocation.rs`: `merge_slices`, `split_cost_minor`, `record_allocations`. `sale_stock_writer.rs` hanya diubah kecil: `deduct_balances` mengembalikan irisan, `deduct_mac` mengembalikan modal yang diambil, dan `deduct_stock` memanggil pencatat dalam transaksi yang sama dengan penjualan.
3. **Pembagian modal** proporsional menurut jumlah, half-up, irisan terakhir menerima sisa, sehingga jumlah bagian persis sama dengan modal yang diambil.
4. **Penggabungan irisan berkunci sama** sebelum disimpan (irisan kekurangan stok memakai `('', 'infinity')` yang bisa sama dengan slot yang sudah ada). Tabel append-only, jadi `ON CONFLICT DO UPDATE` tidak tersedia.
5. **`costed`**: `false` hanya untuk konsinyasi (modal 0). Katalog hilang tetap `costed = true` dengan `needs_review = true`. Jasa tidak punya baris.
6. **Stok skema lama** (`stock_transfer`, `stock_adjustment`, `purchase_return`) tidak tersentuh: `stock_writer.rs` dan `cost_mac.rs` tidak berubah.

## Batas yang diketahui

1. Tabel baru belum disegel checkpoint V3/V4/V5 (E-107, tanpa turun versi). Disegel oleh V6 setelah `3H` (`SPEC-12B3-035`, analog `SPEC-12B2-005`).
2. Tabel tumbuh tanpa batas (`SPEC-12B3-036`, terkait `SPEC-12B1B-015`).
3. Penjualan yang diproyeksikan sebelum `0040` tidak punya alokasi. Pembatalannya memakai cadangan di `3E-1b`.

## Alternatif yang Ditolak

1. **Mengembalikan stok ke baris sintetis `('', 'infinity')` dengan modal rata-rata saat ini.** Ditolak pemilik: informasi batch dan kedaluwarsa asli hilang.
2. **`ON CONFLICT DO UPDATE` untuk irisan kembar.** Ditolak: tabel append-only.
3. **Modal per batch dari tabel `stock_cost_balances`.** Ditolak: HPP dihitung per barang, bukan per batch.

## Verifikasi

14 tes E2E `sale_v2_allocation_*` di `db_sale_stock.rs`, 5 tes unit di `sale_allocation.rs`, pemeriksaan role/RLS di `test_db_roles.sh`, dan `scripts/mut_12b3_3e1a_allocation.sh` (17 mutan, 100% KILLED).
