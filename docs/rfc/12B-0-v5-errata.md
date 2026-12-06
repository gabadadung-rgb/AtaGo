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
