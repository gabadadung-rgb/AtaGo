# Errata Kontrak 12B-0 v5 — Fase 12B-1A

Dokumen ini mencatat aturan yang **disetujui pemilik** tetapi belum tertulis di
`multi-industry-kernel-and-sembako-contract.md` (12B-0 v5). Isi kontrak itu sendiri tidak diubah.
Setiap irisan 12B-1A menambah bagian baru di sini begitu selesai. Penanda `TODO(spec)` di kode
dihapus ketika aturannya sudah tercatat di sini dan pemilik meratifikasinya.

Status semua baris: **Disetujui 2026-12-06, menunggu ratifikasi**.

## Master data (irisan sebelumnya)

| ID | Aturan |
|---|---|
| E-001 | `promo_upsert.discount_value` bertipe `PERCENT_BPS` paling besar `10_000` (100%). |
| E-002 | `promo_upsert.discount_value` minimal `1`. Untuk mematikan promo, pakai `is_active = 0`. |
| E-003 | `promo_upsert.target_items[].min_qty_scaled = 0` berarti tanpa minimal pembelian. |
| E-004 | `promo_upsert`: `end_at_utc` harus lebih besar dari `start_at_utc`. |
| E-005 | `promo_upsert.promo_code`: tidak kosong, paling banyak 32 byte, tanpa karakter kontrol. |
| E-006 | `catalog_uom_upsert`: `is_consignment = 1` mewajibkan `track_inventory = 1`. |
| E-007 | `catalog_uom_upsert`: `allow_open_price = 0` mewajibkan `min_unit_price_minor = 0`. |
| E-008 | `catalog_uom_upsert`: `is_returnable = 0` mewajibkan `deposit_minor = 0` dan `sale_price_minor = 0`. |
| E-009 | `catalog_uom_upsert.price_tiers[].min_qty_scaled` minimal `1`. |
| E-010 | `catalog_uom_upsert`: batas `min_step_scaled` untuk satuan pecahan dan satuan utuh. |
| E-011 | `catalog_uom_upsert`: batas jumlah dan panjang `variant_attributes`. |
| E-012 | `price_book_upsert`: `customer_id` ada jika dan hanya jika `price_book_code = "CONTRACT"`. |

## Irisan A — mutasi stok tanpa jurnal

| ID | Aturan |
|---|---|
| E-020 | `stock_in_bonus` dan `consignment_stock_in` selalu `direction = "IN"`. Barang yang diterima tidak bisa keluar. |
| E-021 | `adjustment_reason` wajib `""` pada `stock_in_bonus` dan `consignment_stock_in`. |
| E-022 | `expiry_date_utc` (semua tipe mutasi stok): bila diisi harus tanggal kalender sungguhan `YYYY-MM-DD`; tanggal lampau boleh. |
| E-023 | Batas mutasi stok: paling banyak 256 baris per dokumen; `batch_code` 32 byte; `supplier_ref` 64 byte; nomor seri 64 byte dan paling banyak 1024 per baris. |
| E-024 | `serial_numbers` yang diisi: tidak boleh kembar, dan jumlahnya sama dengan jumlah barang utuh (kuantitas harus kelipatan satu unit dasar penuh). |
| E-025 | `stock_in_bonus` dan `consignment_stock_in`: `unit_cost_minor` dan `line_cost_minor` wajib 0. |
| E-026 | `stock_in_bonus` dan `consignment_stock_in`: `freight_minor` wajib 0, karena tidak ada jurnal yang mencatat uangnya. |
| E-027 | Satu dokumen mutasi stok tidak boleh memuat dua baris dengan kombinasi (`item_id`, `batch_code`, `expiry_date_utc`) yang sama. |

## Irisan B — mutasi stok berjurnal (`initial_stock`, `stock_in`, `stock_adjustment`, `purchase_return`)

Status E-028 s.d. E-036: **Diratifikasi pemilik 2026-12-06.** Penanda `TODO(spec)` `SPEC-12B1A-022` s.d. `-025` sudah dihapus dari kode.

| ID | Aturan |
|---|---|
| E-028 | `line_cost_minor` adalah angka resmi sebuah baris. `unit_cost_minor` wajib sama dengan `line_cost_minor × QTY_SCALE ÷ base_qty_scaled`, dibulatkan ke terdekat (setengah ke atas) dengan perhitungan 128-bit. Hasil di atas `MAX_AMOUNT_MINOR` ditolak, dan `base_qty_scaled = 0` ditolak. Alasannya, faktur "3 pcs Rp10.000" tidak habis dibagi. |
| E-029 | `stock_in`: biaya tiap baris lebih dari 0 (barang gratis memakai `stock_in_bonus`). `initial_stock`, `stock_adjustment`, `purchase_return`: sebuah baris boleh 0, tetapi total biaya baris wajib lebih dari 0 karena baris jurnal tidak boleh bernilai 0. |
| E-030 | `freight_minor` lebih dari 0 hanya boleh pada `stock_in`; tipe lain wajib 0. Total dokumen (jumlah biaya baris ditambah ongkir) paling besar `MAX_AMOUNT_MINOR`, supaya jumlah jurnal bertipe `i64` tidak meluap. |
| E-031 | Sisi persediaan jurnal wajib tepat satu baris `INVENTORY` bernilai total dokumen (pada `stock_in` termasuk ongkir). Sisinya debit untuk barang masuk dan kredit untuk barang keluar. `initial_stock` mengkredit satu baris `OPENING_EQUITY`. Akun di luar template ditolak. |
| E-032 | Sisi lawan boleh dipecah: `stock_in` mengkredit `CASH_VAULT` dan/atau `AP_SUPPLIER`; `purchase_return` mendebit `AP_SUPPLIER` dan/atau `CASH_VAULT`. Paling banyak satu baris per akun, bernilai lebih dari 0, dan jumlahnya sama dengan nilai `INVENTORY`. Kontrak menulis "atau"; ini perluasan kecil untuk DP, cicilan, dan ongkir tunai. |
| E-033 | `initial_stock` dan `stock_in` wajib `direction = "IN"`; `purchase_return` wajib `"OUT"`. `adjustment_reason` wajib `""` di luar `stock_adjustment` (perpanjangan E-021). Aturan E-022 s.d. E-024 dan E-027 berlaku juga untuk keempat tipe. |
| E-034 | `stock_adjustment`: alasan kosong ditolak. `DAMAGED_EXPIRED` dan `INTERNAL_USE_PROMO` wajib `OUT`; `OPNAME_VARIANCE` boleh `IN` atau `OUT`. Akun lawan: `OPERATING_EXPENSE` untuk `INTERNAL_USE_PROMO`, `INVENTORY_ADJUSTMENT` untuk dua alasan lainnya. |
| E-035 | `supplier_id` wajib pada `purchase_return`, dan pada `stock_in` bila jurnal memakai `AP_SUPPLIER`. `supplier_id` dan `supplier_ref` ditolak pada `initial_stock` dan `stock_adjustment`. |
| E-036 | Tambahan teknis di `ext_common.rs`: `open_ext_with_body_keys` dan `encode_inventory_payload_with_entries`, karena kontrak menaruh `entries` di dalam `body` sedangkan `open_ext` lama menolaknya. Fungsi lama tidak berubah, dan byte payload tanpa `entries` identik dengan sebelumnya. Persetujuan: opsi A. |
## Irisan C — transfer stok antar-cabang (`stock_transfer`)

Status E-037 s.d. E-039: **Disetujui pemilik 2026-12-06.**

| ID | Aturan |
|---|---|
| E-037 | Satu dokumen `stock_transfer` tidak boleh memuat dua baris dengan kombinasi (`item_id`, `batch_code`) yang sama (termasuk jika keduanya ber-`batch_code` kosong `""`). |
| E-038 | `batch_code` pada `stock_transfer` boleh kosong `""` (untuk barang non-batch/FEFO otomatis), dan bila diisi mengikuti batas `E-023` (maks. 32 byte tanpa karakter kontrol) serta aturan nomor seri `E-024`. |
| E-039 | `stock_transfer` wajib menyertakan `body.ext.step_up` dengan `reason_code = "STOCK_TRANSFER"`. |
