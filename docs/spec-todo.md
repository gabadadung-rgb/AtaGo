# Pelacak `TODO(spec)` — Fase 12B-1A

Setiap celah spesifikasi yang ditandai `// TODO(spec): SPEC-12B1A-nnn` di kode dicatat di sini.
Cari di kode: `grep -rn "TODO(spec)" crates/`.

**Status:** `Default disetujui` = pemilik sudah memilih aturan sementara (tanggal di kolom), tetapi
kontrak `12B-0 v5` belum memuatnya. Penanda di kode baru boleh dihapus setelah aturan masuk kontrak
(errata `12B-0 v5`, dikerjakan di akhir irisan 12B-1A).

| ID | `event_type` | Celah (kontrak diam) | Aturan sementara | Lokasi kode | Status |
|---|---|---|---|---|---|
| `SPEC-12B1A-001` | `promo_upsert` | Batas atas `discount_value` `PERCENT_BPS` | `<= MAX_RATE_BPS` (100%) | `promo_upsert.rs::validate_discount` | Default disetujui 2026-12-06 |
| `SPEC-12B1A-002` | `promo_upsert` | `discount_value = 0` | Ditolak (`>= 1`) | `promo_upsert.rs::validate_discount` | Default disetujui 2026-12-06 |
| `SPEC-12B1A-003` | `promo_upsert` | `min_qty_scaled = 0` pada target | **Boleh; `0` = tanpa minimal** (berubah dari usulan awal) | `promo_upsert.rs::validate_targets` | Default disetujui 2026-12-06 |
| `SPEC-12B1A-004` | `promo_upsert` | `start_at_utc == end_at_utc` | Ditolak (`end > start`) | `promo_upsert.rs::validate_schedule` | Default disetujui 2026-12-06 |
| `SPEC-12B1A-005` | `promo_upsert` | Panjang & karakter `promo_code` | `<= 32` byte, tidak kosong, tanpa karakter kontrol | `promo_upsert.rs::MAX_PROMO_CODE_BYTES` | Default disetujui 2026-12-06 |
| `SPEC-12B1A-006` | `catalog_uom_upsert` | Konsinyasi tanpa stok | `is_consignment` ⇒ `track_inventory` | `catalog_uom_upsert.rs::validate_catalog_spec` | Default disetujui 2026-12-06 |
| `SPEC-12B1A-007` | `catalog_uom_upsert` | Batas bawah harga saat harga terkunci | `!allow_open_price` ⇒ `min_unit_price_minor == 0` | `catalog_uom_upsert.rs::validate_catalog_spec` | Default disetujui 2026-12-06 |
| `SPEC-12B1A-008` | `catalog_uom_upsert` | Deposit wadah yang tidak dikembalikan | `!is_returnable` ⇒ deposit & harga wadah `0` | `catalog_uom_upsert.rs::validate_container_policy` | Default disetujui 2026-12-06 |
| `SPEC-12B1A-009` | `catalog_uom_upsert` | Tier grosir mulai dari 0 | Ditolak (`min_qty_scaled >= 1`) | `catalog_uom_upsert.rs::validate_price_tiers` | Default disetujui 2026-12-06 |
| `SPEC-12B1A-010` | `catalog_uom_upsert` | Batas langkah jual pecahan | Pecahan `1..=QTY_SCALE`; utuh `0` atau `QTY_SCALE` | `catalog_uom_upsert.rs::validate_single_uom_option` | Default disetujui 2026-12-06 |
| `SPEC-12B1A-011` | `catalog_uom_upsert` | Batas jumlah/panjang atribut varian | Mengikuti konstanta `MAX_VARIANT_*` | `catalog_uom_upsert.rs::validate_variant_attributes` | Default disetujui 2026-12-06 |
| `SPEC-12B1A-014` | `stock_in_bonus` | Biaya baris barang bonus | `unit_cost_minor = 0` dan `line_cost_minor = 0` | `stock_movement_common.rs::validate_line_cost` | Default disetujui 2026-12-06 |
| `SPEC-12B1A-015` | `stock_*` (irisan A) | Format `expiry_date_utc` | `YYYY-MM-DD` dan dicek kalender sungguhan; tanggal lampau boleh | `stock_movement_common.rs::validate_expiry_date` | Default disetujui 2026-12-06 |
| `SPEC-12B1A-016` | `stock_*` (irisan A) | Batas panjang `batch_code`, `supplier_ref`, nomor seri | 32 / 64 / 64 byte, tanpa karakter kontrol | `stock_movement_common.rs::validate_text_limits` | Default disetujui 2026-12-06 |
| `SPEC-12B1A-017` | `stock_*` (irisan A) | Nomor seri yang diisi | Tidak boleh kembar; jumlahnya sama dengan jumlah barang utuh | `stock_movement_common.rs::validate_serials` | Default disetujui 2026-12-06 |
| `SPEC-12B1A-018` | `consignment_stock_in` | Harga pada barang titip jual | `unit_cost_minor = 0` dan `line_cost_minor = 0` (tanpa jurnal, tidak boleh ada nilai persediaan) | `stock_movement_common.rs::validate_line_cost` | Default disetujui 2026-12-06 |
| `SPEC-12B1A-019` | `stock_*` (irisan A) | Baris kembar dalam satu dokumen | Tolak kombinasi (`item_id`, `batch_code`, `expiry_date_utc`) yang sama | `stock_movement_common.rs::validate_lines_unique` | Default disetujui 2026-12-06 |
| `SPEC-12B1A-021` | `stock_in_bonus`, `consignment_stock_in` | `freight_minor` pada tipe tanpa jurnal | Wajib `0` | `stock_movement_common.rs::validate_free_receipt` | Default disetujui 2026-12-06 |
| `SPEC-12B1A-022` | `stock_in`, `initial_stock`, `stock_adjustment`, `purchase_return` | Harga satuan, baris gratis, ongkir, total dokumen | Total baris resmi; harga satuan dibulatkan setengah ke atas; `stock_in` baris > 0; tipe lain boleh 0 asal total > 0; ongkir hanya `stock_in`; total dokumen <= `MAX_AMOUNT_MINOR` | `stock_cost_check.rs` | Diratifikasi 2026-12-06 (penanda di kode dihapus); tercatat di errata E-028 s.d. E-030 |
| `SPEC-12B1A-023` | tipe berjurnal | Bentuk jurnal dan sisi lawan boleh dipecah | Satu baris `INVENTORY`; sisi lawan boleh dipecah per akun (maks. satu baris per akun) | `stock_journal_match.rs::validate_journal_matches` | Diratifikasi 2026-12-06 (penanda di kode dihapus); tercatat di errata E-031, E-032 |
| `SPEC-12B1A-024` | tipe berjurnal | Arah dan alasan penyesuaian | `initial_stock`/`stock_in` IN; `purchase_return` OUT; alasan kosong di luar `stock_adjustment`; tiga alasan penyesuaian punya arah dan akun lawan sendiri | `stock_in.rs`, `initial_stock.rs`, `purchase_return.rs`, `stock_adjustment.rs` | Diratifikasi 2026-12-06 (penanda di kode dihapus); tercatat di errata E-033, E-034 |
| `SPEC-12B1A-025` | tipe berjurnal | Aturan pemasok | `purchase_return` wajib `supplier_id`; `stock_in` wajib bila memakai `AP_SUPPLIER`; ditolak di `initial_stock` dan `stock_adjustment` | `validate_type_rules` di keempat berkas tipe | Diratifikasi 2026-12-06 (penanda di kode dihapus); tercatat di errata E-035 |

## Pengingat lintas irisan (belum ada kodenya, jangan terlupa)

| ID | Pengingat | Dikerjakan di |
|---|---|---|
| `SPEC-12B1A-012` | Barcode yang sama di dua barang berbeda: **lolos dengan `duplicate_barcode_warning`**, bukan ditolak; modul `atago-core` hanya melihat satu barang. | Migrasi `0030` dan proyektor data master (irisan D1; errata E-048) | **Selesai dan diratifikasi 2026-12-07**; lihat `ADR-0150` |
| `SPEC-12B1A-013` | Diskon tetap lebih besar dari harga barang (harga menjadi minus) dan promo yang bertabrakan. | `12B-3` (evaluasi harga/promo) |
| `SPEC-12B1A-020` | Apakah item wajib bernomor seri (`require_serial = 1`) hanya diketahui dari katalog, bukan dari payload. | Proyektor atau SQL irisan D (`0029`) |
| `SPEC-12B1A-026` | Nilai baris OUT harus cocok dengan HPP MAC asli, dan sisa pembulatan alokasi ongkir ditentukan | Migrasi `0032` dan proyektor HPP MAC/FEFO (irisan D3; errata E-065 s.d. E-072) | **Selesai dan diratifikasi 2026-12-07**; lihat `ADR-0152` |
| `SPEC-12B1A-027` | Step-up `StockAdjustmentOverThreshold`: ambangnya tidak ada di payload | `12B-3` |
| `SPEC-12B1A-028` | Batas yang diketahui: barang konsinyasi bernilai modal 0 tidak bisa disesuaikan atau diretur karena total jurnalnya Rp0; solusinya belum diputuskan | Keputusan di irisan berikutnya |
| `SPEC-12B1A-029` | Menyambungkan tipe baru 12B-1A (termasuk `initial_stock`, `stock_in`, `stock_adjustment`, `purchase_return`) ke perakit registri tipe: `pos_type_registry()` di `atago-client-engine`, `atago-admit/src/tenant_loop.rs` (server), dan `atago-sim/src/world.rs` (simulasi). Jangan disambung sebelum migrasi dan proyektor siap: tipe yang terdaftar tanpa proyektor membuat nota diterima tetapi stok tidak berubah. | Irisan D bersama migrasi dan proyektor (usulan, belum ditetapkan dokumen) |
| `SPEC-12B1A-030` | Deduplikasi `movement_id` antar-`event_id` berbeda (E-064, `ADR-0151`): proyektor tetap mencatat agar sejalan dengan jurnal uang; pencegahan duplikat di klien/`admit()` | Klien / `admit()` | Terbuka |
