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

## Pengingat lintas irisan (belum ada kodenya, jangan terlupa)

| ID | Pengingat | Dikerjakan di |
|---|---|---|
| `SPEC-12B1A-012` | Barcode yang sama di dua barang berbeda harus ditolak: indeks unik per tenant. Modul `atago-core` hanya melihat satu barang. | Migrasi PostgreSQL `0029` |
| `SPEC-12B1A-013` | Diskon tetap lebih besar dari harga barang (harga menjadi minus) dan promo yang bertabrakan. | `12B-3` (evaluasi harga/promo) |
