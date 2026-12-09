# Pelacak `TODO(spec)` — Fase 12B-1A

Setiap celah spesifikasi yang ditandai `// TODO(spec): SPEC-12B1A-nnn` di kode dicatat di sini.
Cari di kode: `grep -rn "TODO(spec)" crates/`.

**Status:** `Default disetujui` = pemilik sudah memilih aturan sementara (tanggal di kolom), tetapi
kontrak `12B-0 v5` belum memuatnya. Penanda di kode baru boleh dihapus setelah aturan masuk kontrak
(errata `12B-0 v5`, dikerjakan di akhir irisan 12B-1A).

| ID | `event_type` | Celah (kontrak diam) | Aturan sementara | Lokasi kode | Status |
|---|---|---|---|---|---|
| `SPEC-12B1A-001` | `promo_upsert` | Batas atas `discount_value` `PERCENT_BPS` | `<= MAX_RATE_BPS` (100%) | `promo_upsert.rs::validate_discount` | Diratifikasi 2026-12-07 (errata E-001; penanda di kode dihapus) |
| `SPEC-12B1A-002` | `promo_upsert` | `discount_value = 0` | Ditolak (`>= 1`) | `promo_upsert.rs::validate_discount` | Diratifikasi 2026-12-07 (errata E-002; penanda di kode dihapus) |
| `SPEC-12B1A-003` | `promo_upsert` | `min_qty_scaled = 0` pada target | **Boleh; `0` = tanpa minimal** (berubah dari usulan awal) | `promo_upsert.rs::validate_targets` | Diratifikasi 2026-12-07 (errata E-003; penanda di kode dihapus) |
| `SPEC-12B1A-004` | `promo_upsert` | `start_at_utc == end_at_utc` | Ditolak (`end > start`) | `promo_upsert.rs::validate_schedule` | Diratifikasi 2026-12-07 (errata E-004; penanda di kode dihapus) |
| `SPEC-12B1A-005` | `promo_upsert` | Panjang & karakter `promo_code` | `<= 32` byte, tidak kosong, tanpa karakter kontrol | `promo_upsert.rs::MAX_PROMO_CODE_BYTES` | Diratifikasi 2026-12-07 (errata E-005; penanda di kode dihapus) |
| `SPEC-12B1A-006` | `catalog_uom_upsert` | Konsinyasi tanpa stok | `is_consignment` ⇒ `track_inventory` | `catalog_uom_upsert.rs::validate_catalog_spec` | Diratifikasi 2026-12-07 (errata E-006; penanda di kode dihapus) |
| `SPEC-12B1A-007` | `catalog_uom_upsert` | Batas bawah harga saat harga terkunci | `!allow_open_price` ⇒ `min_unit_price_minor == 0` | `catalog_uom_upsert.rs::validate_catalog_spec` | Diratifikasi 2026-12-07 (errata E-007; penanda di kode dihapus) |
| `SPEC-12B1A-008` | `catalog_uom_upsert` | Deposit wadah yang tidak dikembalikan | `!is_returnable` ⇒ deposit & harga wadah `0` | `catalog_uom_upsert.rs::validate_container_policy` | Diratifikasi 2026-12-07 (errata E-008; penanda di kode dihapus) |
| `SPEC-12B1A-009` | `catalog_uom_upsert` | Tier grosir mulai dari 0 | Ditolak (`min_qty_scaled >= 1`) | `catalog_uom_upsert.rs::validate_price_tiers` | Diratifikasi 2026-12-07 (errata E-009; penanda di kode dihapus) |
| `SPEC-12B1A-010` | `catalog_uom_upsert` | Batas langkah jual pecahan | Pecahan `1..=QTY_SCALE`; utuh `0` atau `QTY_SCALE` | `catalog_uom_upsert.rs::validate_single_uom_option` | Diratifikasi 2026-12-07 (errata E-010; penanda di kode dihapus) |
| `SPEC-12B1A-011` | `catalog_uom_upsert` | Batas jumlah/panjang atribut varian | Mengikuti konstanta `MAX_VARIANT_*` | `catalog_uom_upsert.rs::validate_variant_attributes` | Diratifikasi 2026-12-07 (errata E-011; penanda di kode dihapus) |
| `SPEC-12B1A-014` | `stock_in_bonus` | Biaya baris barang bonus | `unit_cost_minor = 0` dan `line_cost_minor = 0` | `stock_movement_common.rs::validate_line_cost` | Diratifikasi 2026-12-07 (errata E-025; penanda di kode dihapus) |
| `SPEC-12B1A-015` | `stock_*` (irisan A) | Format `expiry_date_utc` | `YYYY-MM-DD` dan dicek kalender sungguhan; tanggal lampau boleh | `stock_movement_common.rs::validate_expiry_date` | Diratifikasi 2026-12-07 (errata E-022; penanda di kode dihapus) |
| `SPEC-12B1A-016` | `stock_*` (irisan A) | Batas panjang `batch_code`, `supplier_ref`, nomor seri | 32 / 64 / 64 byte, tanpa karakter kontrol | `stock_movement_common.rs::validate_text_limits` | Diratifikasi 2026-12-07 (errata E-023; penanda di kode dihapus) |
| `SPEC-12B1A-017` | `stock_*` (irisan A) | Nomor seri yang diisi | Tidak boleh kembar; jumlahnya sama dengan jumlah barang utuh | `stock_movement_common.rs::validate_serials` | Diratifikasi 2026-12-07 (errata E-024; penanda di kode dihapus) |
| `SPEC-12B1A-018` | `consignment_stock_in` | Harga pada barang titip jual | `unit_cost_minor = 0` dan `line_cost_minor = 0` (tanpa jurnal, tidak boleh ada nilai persediaan) | `stock_movement_common.rs::validate_line_cost` | Diratifikasi 2026-12-07 (errata E-025; penanda di kode dihapus) |
| `SPEC-12B1A-019` | `stock_*` (irisan A) | Baris kembar dalam satu dokumen | Tolak kombinasi (`item_id`, `batch_code`, `expiry_date_utc`) yang sama | `stock_movement_common.rs::validate_lines_unique` | Diratifikasi 2026-12-07 (errata E-027; penanda di kode dihapus) |
| `SPEC-12B1A-021` | `stock_in_bonus`, `consignment_stock_in` | `freight_minor` pada tipe tanpa jurnal | Wajib `0` | `stock_movement_common.rs::validate_free_receipt` | Diratifikasi 2026-12-07 (errata E-026; penanda di kode dihapus) |
| `SPEC-12B1A-022` | `stock_in`, `initial_stock`, `stock_adjustment`, `purchase_return` | Harga satuan, baris gratis, ongkir, total dokumen | Total baris resmi; harga satuan dibulatkan setengah ke atas; `stock_in` baris > 0; tipe lain boleh 0 asal total > 0; ongkir hanya `stock_in`; total dokumen <= `MAX_AMOUNT_MINOR` | `stock_cost_check.rs` | Diratifikasi 2026-12-06 (penanda di kode dihapus); tercatat di errata E-028 s.d. E-030 |
| `SPEC-12B1A-023` | tipe berjurnal | Bentuk jurnal dan sisi lawan boleh dipecah | Satu baris `INVENTORY`; sisi lawan boleh dipecah per akun (maks. satu baris per akun) | `stock_journal_match.rs::validate_journal_matches` | Diratifikasi 2026-12-06 (penanda di kode dihapus); tercatat di errata E-031, E-032 |
| `SPEC-12B1A-024` | tipe berjurnal | Arah dan alasan penyesuaian | `initial_stock`/`stock_in` IN; `purchase_return` OUT; alasan kosong di luar `stock_adjustment`; tiga alasan penyesuaian punya arah dan akun lawan sendiri | `stock_in.rs`, `initial_stock.rs`, `purchase_return.rs`, `stock_adjustment.rs` | Diratifikasi 2026-12-06 (penanda di kode dihapus); tercatat di errata E-033, E-034 |
| `SPEC-12B1A-025` | tipe berjurnal | Aturan pemasok | `purchase_return` wajib `supplier_id`; `stock_in` wajib bila memakai `AP_SUPPLIER`; ditolak di `initial_stock` dan `stock_adjustment` | `validate_type_rules` di keempat berkas tipe | Diratifikasi 2026-12-06 (penanda di kode dihapus); tercatat di errata E-035 |

## Pengingat lintas irisan (belum ada kodenya, jangan terlupa)

| ID | Pengingat | Dikerjakan di |
|---|---|---|
| `SPEC-12B1A-012` | Barcode yang sama di dua barang berbeda: **lolos dengan `duplicate_barcode_warning`**, bukan ditolak; modul `atago-core` hanya melihat satu barang. | Migrasi `0030` dan proyektor data master (irisan D1; errata E-048) | **Selesai dan diratifikasi 2026-12-07**; lihat `ADR-0150` |
| `SPEC-12B1A-013` | Diskon tetap lebih besar dari harga barang (harga menjadi minus) dan promo yang bertabrakan. | `12B-3` (evaluasi harga/promo) |
| `SPEC-12B1A-020` | Apakah item wajib bernomor seri (`require_serial = 1`) hanya diketahui dari katalog, bukan dari payload. Penegakan di proyektor + pelacakan `serial_numbers` 1:1 **ditunda ke `12B-1B`** (disepakati pemilik 2026-12-07 saat irisan D4); flag katalog sudah ada sejak D1 (`catalog_uoms.require_serial`). **Selesai (`12B-1B E3`, 2026-12-08):** migrasi `0035_fase12b1b_serial_numbers.sql`, `serial_writer.rs`, `require_serial = true` tanpa serial menandai `stock_balances.needs_review` (Opsi A); penandaan `SOLD` saat penjualan tetap di `12B-3` (`SPEC-12B1B-004`) |
| `SPEC-12B1A-026` | Nilai baris OUT harus cocok dengan HPP MAC asli, dan sisa pembulatan alokasi ongkir ditentukan | Migrasi `0032` dan proyektor HPP MAC/FEFO (irisan D3; errata E-065 s.d. E-072) | **Selesai dan diratifikasi 2026-12-07**; lihat `ADR-0152` |
| `SPEC-12B1A-027` | Step-up `StockAdjustmentOverThreshold`: ambangnya tidak ada di payload | `12B-3` |
| `SPEC-12B1A-028` | Batas yang diketahui: barang konsinyasi bernilai modal 0 tidak bisa disesuaikan atau diretur karena total jurnalnya Rp0; solusinya belum diputuskan | Keputusan di irisan berikutnya |
| `SPEC-12B1A-029` | Menyambungkan seluruh tipe 12B-1A ke perakit registri klien, server admisi, dan simulator hanya setelah proyektor/checkpoint siap. | Diratifikasi 2026-12-07; registri dan checkpoint V3 selesai pada D4 (`ADR-0153`, errata E-073); gerbang 13/13, E2E proyektor, dan uji role/RLS lulus |
| `SPEC-12B1A-030` | Deduplikasi `movement_id` antar-`event_id` berbeda (E-064, `ADR-0151`): proyektor tetap mencatat agar sejalan dengan jurnal uang; pencegahan duplikat di klien/`admit()` | Klien / `admit()` | Terbuka |
| `SPEC-12B1B-001` | Resep/BOM belum bisa dimatikan atau dikosongkan (kontrak mewajibkan minimal 1 bahan, tidak ada `is_active`). Sementara: nonaktifkan barangnya di katalog. | `12B-3` (atau errata kontrak) |
| `SPEC-12B1B-002` | Pemotongan stok bahan BOM saat penjualan (`sale`/`sale_authorized`). 12B-1B hanya menyimpan resep. | `12B-3` |
| `SPEC-12B1B-003` | Resep di dalam resep (BOM bersarang) belum didukung; komponen yang punya resep sendiri dianggap barang biasa. | Keputusan di irisan berikutnya |
| `SPEC-12B1B-004` | Penandaan nomor seri "terjual" saat penjualan. 12B-1B hanya mencatat masuk, keluar, dan pindah lokasi. | `12B-3` |
| `SPEC-12B1B-005` | Barang titipan (konsinyasi), barang bernomor seri, dan jasa ditolak sebagai bahan/barang jadi produksi. Dokumen produksi di kontrak tidak punya tempat nomor seri dan tidak ada pencatatan uang barang titipan. | Tinjau ulang bila lapangan butuh |
| `SPEC-12B1B-006` | Keanehan nomor seri (masuk dua kali, keluar tanpa pernah tercatat, katalog belum sampai) hanya ditandai `needs_review`, tidak menolak. Layar tinjauan untuk pemilik belum ada. | `12B-5` (UI karantina/tinjauan) |
| `SPEC-12B1B-007` | Angka batas sementara: maks. 64 bahan per resep dan 64 baris bahan per produksi. Belum ada dasar data lapangan. | Tinjau setelah uji lapangan |
| `SPEC-12B1B-008` | Segel checkpoint baru V4 (membungkus V3, menambah tabel resep dan nomor seri). Format byte final dicatat di errata. | **Selesai (`12B-1B E4`, 2026-12-08):** format byte dicatat & diratifikasi di errata E-074 s.d. E-077; lihat `ADR-0154` |
| `SPEC-12B1B-009` | ID barang yang semua byte-nya nol (`parent_item_id`, `component_item_id`) ditolak pada resep; disepakati pemilik 2026-12-07. Aturan yang sama dipakai untuk `output_item_id` dan `item_id` bahan pada `stock_assembly`. | **Selesai:** diterapkan di E1-a dan E2; diratifikasi 2026-12-08 di errata E-079 dan E-084 |
| `SPEC-12B1B-010` | Proyektor hanya menyimpan resep; isinya tidak dicek ke katalog (barang induk atau bahan boleh belum ada; jasa, konsinyasi, dan barang bernomor seri belum ditolak sebagai bahan). Pemeriksaan itu dilakukan saat resep dipakai menjual. Disepakati pemilik 2026-12-07. | `12B-3` (penjualan paket/resep) |

| `SPEC-12B1B-014` | Potret tabel hidup (resep dan nomor seri di V4; master, stok, dan HPP di V3) diambil di transaksi `REPEATABLE READ` yang sama dengan potret checkpoint, tetapi belum terbukti sesuai `last_server_seq` yang disegel bila proyektor tertinggal dari buku besar. Belum ada tes yang membuktikannya. | **Selesai & diratifikasi 2026-12-08:** klem `last_server_seq` pada penyegel V3, V4, V5 (errata E-109, `ADR-0156`) |
| `SPEC-12B1B-015` | Jumlah baris V4 per tenant tidak dibatasi (resep dan nomor seri tumbuh sesuai data); `load_v4_rows` memuat seluruh baris satu epoch ke memori. Batas per dokumen sudah ada (`MAX_BOM_COMPONENTS = 64`, `MAX_SERIALS_PER_LINE = 1024`). | Tinjau setelah uji lapangan atau beban |
| `SPEC-12B1B-016` | Query muat stok V3 mengurutkan `batch_code` (teks) tanpa `COLLATE "C"`; belum terbukti urutannya sama dengan sisi segel di semua kolasi. Master V3 dan baris V4 sudah diseragamkan di E4. | Perbaikan kecil di irisan berikutnya (tidak mengubah hash) |

> Catatan: ID `SPEC-12B1B-011` s.d. `-013` dipensiunkan oleh pemilik (2026-12-08); nomor tidak dipakai ulang.

## Celah dan batas yang diketahui — Fase 12B-2

| ID | Celah / batas | Jawaban atau keputusan | Dikerjakan di | Status |
|---|---|---|---|---|
| `SPEC-12B2-001` | `shift_close` dengan laci kosong (`counted_cash_minor = 0` dan `variance_minor = 0`) ditolak karena jurnal `Required` butuh minimal dua baris bernilai lebih dari 0 | Pemilik memilih Opsi A (2026-12-08): kode tidak diubah (errata E-096). Opsi B (jurnal opsional) butuh jenis kebijakan jurnal baru, perubahan SAD, `admit()`, worker, dan migrasi `0038` | Irisan terpisah bila lapangan membutuhkannya | Diputuskan (Opsi A) |
| `SPEC-12B2-002` | Pemeriksaan shift `daily_close` di proyektor tidak menyaring `location_id`; shift cabang lain yang `CLOSED` ikut terhitung | Batas yang diketahui; hasilnya hanya memengaruhi `needs_review` (errata E-098), tidak ada jurnal | `12B-3` | Terbuka |
| `SPEC-12B2-003` | Shift cabang di tanggal itu yang tidak dicantumkan tidak terdeteksi; penjualan sesudah tutup buku belum diblokir | Batas yang diketahui; penguncian penjualan diperkirakan di `12B-3` | `12B-3` | Terbuka |
| `SPEC-12B2-004` | `expected_cash_minor` pada `shift_close` adalah klaim klien, hanya dicek konsistensi hitungannya dan tidak dicocokkan dengan buku besar | Batas yang diketahui; mitigasi: step-up tanda tangan kedua (E-094, E-095) | Keputusan di irisan berikutnya | Terbuka |
| `SPEC-12B2-005` | Tabel `cashier_shifts`, `treasury_account_balances`, `treasury_movements`, `daily_closes` belum disebut di berkas `checkpoint*.rs` proyektor, jadi belum ikut disegel checkpoint epoch | Batas yang diketahui; tidak disebut di ROADMAP `12B-2` | Keputusan dan tes di irisan berikutnya (usulan: sebelum `12B-3`, bersama `SPEC-12B1B-014`) | **Selesai & diratifikasi 2026-12-08:** checkpoint V5 menyegel empat tabel 12B-2 (errata E-104..E-109, `ADR-0156`, migrasi `0038`) |
| `SPEC-12B2-006` | Anomali urutan (E-100) hanya terjamin lewat kode; uji database proyektor hanya satu tes ujung ke ujung (`e2e_shift_payout_treasury_equity_and_daily_close`) | Tambahkan tes database per anomali | Irisan berikutnya | Terbuka |
| `SPEC-12B2-007` | `daily_close` dengan `total_net_sales_minor = 0` diterima kode; kontrak diam | Sementara: diterima (E-097); belum ada tes karena belum diputuskan | Keputusan pemilik | Terbuka |

## Celah dan batas yang diketahui — Fase 12B-3

Irisan `3A` (kernel harga, diskon, pajak, pembulatan) ditutup 2026-12-08. Empat belas celah di bawah
tercatat saat kernel ditulis; aturannya sudah berlaku di `sale_pricing.rs` sebelum irisan `3B`.

| ID | `event_type` | Celah (kontrak diam) | Aturan sementara | Lokasi kode | Status |
|---|---|---|---|---|---|
| `SPEC-12B3-001` | `sale`, `sale_authorized` | Pembulatan sisa `qty_scaled × unit_price_minor / 10_000` | Setengah ke atas (half-up) dengan `u128`; tidak pernah memakai pecahan biner | `sale_pricing.rs::scale_amount`, `divide_half_up` | Diratifikasi 2026-12-08 (errata E-110) |
| `SPEC-12B3-002` | `sale`, `sale_authorized` | Cara menghitung pajak inklusif dan letak service charge | Service charge dihitung dari `gross - diskon manual` lalu masuk dasar pajak; inklusif: `tax = half_up(bruto × bps / (10_000 + bps))` | `sale_pricing.rs::compute_tax`, `inclusive_tax_minor` | Diratifikasi 2026-12-08 (errata E-111) |
| `SPEC-12B3-003` | `sale`, `sale_authorized` | Diskon baris lebih besar dari subtotal baris | Ditolak `DomainError::InvalidPosPayload`; klien wajib memindahkan kelebihannya ke diskon manual sebelum menandatangani | `sale_pricing.rs::apply_line_discount` | Diratifikasi 2026-12-08 (errata E-112) |
| `SPEC-12B3-004` | `sale`, `sale_authorized` | Urutan promo yang `stackable = true` bila beberapa cocok | **Tidak digabung**: harga terendah menang, seri diputus `promo_id` terkecil | `sale_pricing.rs::best_promo_price` | Diratifikasi 2026-12-08 (errata E-113; penanda di kode dihapus di `3I`) |
| `SPEC-12B3-005` | `sale`, `sale_authorized` | Batas jendela promo (`start_at_utc`, `end_at_utc`) | Inklusif di kedua batas: `start <= t <= end` (epoch milidetik) | `sale_pricing.rs::promo_matches` | Diratifikasi 2026-12-08 (errata E-114) |
| `SPEC-12B3-006` | `sale`, `sale_authorized` | Jumlah maksimum kaki pembayaran terpisah | `MAX_PAYMENT_LEGS = 8`; total kaki harus sama persis dengan `net_payable_minor` | `sale_pricing.rs::validate_payment_legs` | Diratifikasi 2026-12-08 (errata E-115) |
| `SPEC-12B3-007` | `sale`, `sale_authorized` | Baris bernilai nol dan tagihan bernilai nol | `net_payable_minor == 0` ditolak; `line_net_minor == 0` boleh selama minimal satu baris lain > 0 | `sale_pricing.rs::compute_bill_totals` | Diratifikasi 2026-12-08 (errata E-116) |
| `SPEC-12B3-008` | `sale`, `sale_authorized` | Dua bentuk `sale` (wire M-1 lama vs. kontrak kaya) | `sale` menerima `schema {1, 2}`; `schema 1` = wire M-1 (`body.items`), `schema 2` = kontrak kaya (`body.ext.sembako_pack`, tanpa `body.items`); `sale_authorized` hanya `schema 2`; proyektor memilih jalur berdasarkan `schema` | Belum ada kode (irisan `3B`) | Diratifikasi 2026-12-08 (errata E-117) |
| `SPEC-12B3-009` | proyektor | Format byte checkpoint epoch V6 | Menunggu irisan `3D`; format byte dicatat di errata sebelum diratifikasi | Belum ada kode | Terbuka |
| `SPEC-12B3-010` | `debt_settlement` | Urutan pelunasan piutang FIFO dan pemecah seri | Menunggu irisan `3F`; invoice yang lebih tua dilunasi lebih dulu | Belum ada kode | Terbuka |
| `SPEC-12B3-011` | `sale`, `sale_authorized` | Kapan pembulatan kasir boleh dilakukan | `rounding_minor > 0` hanya bila minimal satu kaki `CASH` dan tidak ada kaki `AR_CREDIT` | `sale_pricing.rs::validate_rounding_policy` | Diratifikasi 2026-12-08 (errata E-118) |
| `SPEC-12B3-012` | `sales_return` | Ambang nilai retur yang mewajibkan step-up | Sementara `StepUpPolicy::Required` tetap berlaku; `admit()` tidak diubah | Belum ada kode (irisan `3E`) | Terbuka |
| `SPEC-12B3-013` | `sale`, `sale_authorized` | Persamaan neraca RFC 12B-0 v5 §4.2 tidak memuat `service_charge_minor`, sehingga jurnal tidak akan balance | Kernel menambahkan `service_charge_minor` ke `net_payable_minor`; kontrak wajib diperbaiki lewat errata | `sale_pricing.rs::compute_bill_totals` | Diratifikasi 2026-12-08 (errata E-119); diamendemen E-121 (2026-12-09) untuk pajak inklusif |
| `SPEC-12B3-014` | `sale`, `sale_authorized` | `PromoDiscount::FixedMinor` berlaku per unit atau per baris | **Per unit**, sejalan dengan `unit_price_minor`; hasil diklem di 0, tidak pernah negatif | `sale_pricing.rs::promo_unit_price` | Diratifikasi 2026-12-08 (errata E-120; penanda di kode dihapus di `3I`) |
| `SPEC-12B3-015` | `sale`, `sale_authorized` | Batas panjang `order_label` (RFC 12B-0 v5 §10.1 hanya menyebut teks opsional, tanpa angka) | Sementara batas teknis 64 byte, kosong boleh, karakter kontrol ditolak; belum menjadi nilai kontrak | `sale_common.rs::MAX_ORDER_LABEL_BYTES`, `validate_order_label` | Terbuka |
| `SPEC-12B3-016` | `sale`, `sale_authorized` | Batas `receipt_seq`, `external_ref`, `policy_epoch`, dan `serial_numbers` | `receipt_seq` dan `policy_epoch` `<= i64::MAX`; `external_ref` kosong atau `<= 64` byte; serial unik se-penjualan, jumlah = `base_qty_scaled / 10_000` | `sale_v2.rs` | Diratifikasi 2026-12-09 (errata E-122..E-125) |
| `SPEC-12B3-017` | `sale`, `sale_authorized` | Baris barang kembar dalam satu penjualan | **Diizinkan**; hanya serial yang tidak boleh kembar antar baris | `sale_v2.rs` | Diratifikasi 2026-12-09 (errata E-126) |
| `SPEC-12B3-018` | `sale`, `sale_authorized` | `ext.step_up` pada `sale` biasa | `sale` menolak; `sale_authorized` wajib; aturan ambang & 7 alasan penjualan diterapkan di `3B-4` | `sale_v2.rs`, `sale_step_up.rs` | Diratifikasi 2026-12-09 (errata E-127; aturan `3B-4` di E-130..E-132) |
| `SPEC-12B3-019` | `sale`, `sale_authorized` | Perlakuan `SALES` dan `TAX_PAYABLE` pada mode `INCLUSIVE` (`E-111`/`E-121`) | `SALES = gross_items_minor - tax_minor`, `TAX_PAYABLE = tax_minor`; tolak jika `gross_items_minor <= tax_minor` | `sale_journal_match.rs::expected_sales_credit_minor` | Diratifikasi 2026-12-09 (errata E-128) |
| `SPEC-12B3-020` | `sale`, `sale_authorized` | Kaki bayar sejenis pada `payment_legs` di `body.entries` | Digabung menjadi satu baris `DEBIT` per `account_code` | `sale_journal_match.rs::add_debit_legs` | Diratifikasi 2026-12-09 (errata E-129) |
| `SPEC-12B3-021` | `sale`, `sale_authorized` | Keberadaan opsional `body.ext.container` dan syarat `loan_qty_scaled > 0` mewajibkan `customer_id` | `sale_container.rs::parse_container_ext`, `validate_sale_container` | Diratifikasi 2026-12-09 (errata E-133) |
| `SPEC-12B3-022` | `sale`, `sale_authorized` | `location_id` container wajib sama dengan `location_id` pada `body.ext.sembako_pack` | `sale_container.rs::validate_sale_container` | Diratifikasi 2026-12-09 (errata E-134) |
| `SPEC-12B3-023` | `sale`, `sale_authorized` | Invarian per baris `empty + bought + loan == sold_full` (dua arah: undershoot & overshoot) | `sale_container.rs::invariant_holds`, `validate_row_invariant` | Diratifikasi 2026-12-09 (errata E-135) |
| `SPEC-12B3-024` | `sale`, `sale_authorized` | Tolak `container_item_id` kembar antar baris | `sale_container.rs::has_duplicate_container_ids` | Diratifikasi 2026-12-09 (errata E-135) |
| `SPEC-12B3-025` | `sale`, `sale_authorized` | Closed-keys 5 kunci sale per baris; field agen (`sent_empty_qty_scaled`, `received_full_qty_scaled`) ditolak; `MAX_CONTAINER_ROWS = 64`, `MIN_CONTAINER_ROWS = 1` | `sale_container.rs::ALLOWED_CONTAINER_ROW_KEYS`, konstanta | Diratifikasi 2026-12-09 (errata E-136, E-137) |
