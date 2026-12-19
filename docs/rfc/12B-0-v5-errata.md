# Errata Kontrak 12B-0 v5 — Fase 12B-1A

Dokumen ini mencatat aturan yang **disetujui pemilik** tetapi belum tertulis di
`multi-industry-kernel-and-sembako-contract.md` (12B-0 v5). Isi kontrak itu sendiri tidak diubah.
Setiap irisan 12B-1A menambah bagian baru di sini begitu selesai. Penanda `TODO(spec)` di kode
dihapus ketika aturannya sudah tercatat di sini dan pemilik meratifikasinya.

Status E-001 s.d. E-027: **Diratifikasi pemilik 2026-12-07.** Penanda `TODO(spec)` `SPEC-12B1A-001` s.d. `-011`, `-014` s.d. `-019`, dan `-021` dihapus dari kode.
Status E-028 s.d. E-073 mengikuti deklarasi pada kelompok/irisan terkait.
Status E-138 s.d. E-146: **Diratifikasi pemilik 2026-12-09** (irisan 3C; penjaga: 12 tes E2E di `db_sale_stock.rs`, mutan M01-M09 100% KILLED; E-143 dijaga tes bukan mutan).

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
| E-010 | `catalog_uom_upsert.uom_options[].min_step_scaled`: untuk satuan pecahan (`is_fractional`) harus `1` s.d. `10_000`; untuk satuan utuh harus `0` atau `10_000`. |
| E-011 | `catalog_uom_upsert.variant_attributes`: paling banyak 16 atribut; nama atribut tidak kosong dan paling banyak 64 byte; nilai atribut tidak kosong dan paling banyak 128 byte. |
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

## Irisan D1 — data master di database (migrasi 0030)

Status E-040 s.d. E-050: **Diratifikasi pemilik 2026-12-07.** Kolom diambil dari kontrak 12B-0 v5 §10.3; satu-satunya tambahan adalah penanda "yang terbaru menang" (E-046) dan `duplicate_barcode_warning` (E-048). Semua tabel berawalan `atago.`.

| ID | Aturan |
|---|---|
| E-040 | `locations`: kunci (`tenant_id`, `location_id`); kolom `location_code`, `location_name`, `location_type` (`STORE`/`WAREHOUSE`), `is_active`, `default_tax_mode`, `default_tax_bps`. |
| E-041 | `catalog_uoms` (kepala): kunci (`tenant_id`, `item_id`, `location_id`); kolom `base_uom_code`, `parent_product_id`, `variant_attributes`, `allow_open_price`, `min_unit_price_minor`, `track_inventory`, `is_consignment`, `require_serial`, `tax_mode`, `tax_bps`, serta kebijakan wadah (`is_returnable`, `deposit_minor`, `sale_price_minor`). |
| E-042 | `catalog_uom_options` (anak E-041): kunci (kepala, `uom_code`); kolom `barcode`, `base_units_per_unit_scaled`, `is_fractional`, `min_step_scaled`, `unit_price_minor`, `auto_unpack`, `duplicate_barcode_warning`. |
| E-043 | `catalog_uom_price_tiers` (anak E-042): kunci (satuan, `customer_tier_code`, `min_qty_scaled`); kolom `unit_price_minor`. |
| E-044 | `price_books` dan `price_book_entries`: kunci `price_book_id`; kolom `price_book_code`, `location_id`, `customer_id` (boleh kosong), `is_active`; rincian per (`item_id`, `uom_code`) dengan `unit_price_minor`. |
| E-045 | `promos` dan `promo_targets`: kunci `promo_id`; kolom `promo_code`, `location_id`, `start_at_utc`, `end_at_utc`, `discount_type`, `discount_value`, `stackable`, `is_active`; target per (`item_id`, `uom_code`) dengan `min_qty_scaled`. |
| E-046 | Data master memakai "yang terbaru menang" untuk satu record utuh. Pembandingnya (`occurred_at_us`, `actor_id`, `event_id`) dibaca urut, dengan `actor_id` dan `event_id` dibandingkan sebagai 16 byte mentah. Event yang lebih lama diabaikan. Event yang menang mengganti kepala dan seluruh anaknya dalam satu transaksi. Pembanding ini ditulis baru di modul terpisah; `is_newer_lww` yang lama (katalog dan harga modal) tidak diubah. |
| E-047 | Semua tabel D1: `ENABLE` dan `FORCE ROW LEVEL SECURITY` dengan aturan `tenant_isolation`. Hanya `atago_projector` yang menulis. Hak `DELETE` diberikan hanya pada tabel anak (E-042, E-043, rincian E-044, target E-045); buku besar dan `projected_events` tetap tanpa `DELETE`. Kasir hanya membaca lewat tampilan yang tidak memuat kolom modal (tabel D1 memang tidak punya kolom modal). `scripts/test_db_roles.sh` diperluas untuk menegaskan kedua sisi ini, tidak dilonggarkan. |
| E-048 | Barcode yang sama pada dua barang berbeda **lolos**; baris satuan yang terdampak diberi `duplicate_barcode_warning = true` dan dihitung ulang dalam transaksi proyeksi yang sama. Barcode kosong tidak pernah diberi peringatan. Ini menggantikan usulan indeks unik per tenant pada `SPEC-12B1A-012`. |
| E-049 | `location_code` tidak unik per tenant, supaya event dari kasir luring tidak tertahan. Harga atau data tingkat "pusat" (`location_id` kosong di event) disimpan dengan `location_id` 16 byte nol. |
| E-050 | Cabang pertama dibuat lewat event `location_upsert`, bukan diisi migrasi. Stok lama yang belum punya cabang dipetakan di D2. |

Status E-051 s.d. E-053: **Diratifikasi pemilik 2026-12-07.** Cakupan `E-053` ditegaskan pemilik 2026-12-07: hanya kolom konfigurasi D1 berskala; saldo dan mutasi stok tetap `NUMERIC(18,4)` (`ADR-0150` butir 10).

| ID | Aturan |
|---|---|
| E-051 | Migrasi `0030` tidak memberi hak baca apa pun kepada `atago_cashier_reader` pada tabel data master D1. Tampilan khusus kasir dibuat di irisan yang benar-benar mengevaluasi harga dan promo (`12B-3`). Uji peran membuktikan kasir ditolak (`42501`) pada tabel D1. Ini menggantikan kalimat "kasir membaca lewat tampilan" pada E-047 untuk irisan D1. |
| E-052 | `catalog_uoms.variant_attributes` disimpan sebagai satu kolom `jsonb` bertipe objek berisi pasangan teks. Atribut hanya dibaca utuh, tidak pernah dicari per atribut. |
| E-053 | Angka berskala pada tabel D1 (`min_qty_scaled`, `base_units_per_unit_scaled`, `min_step_scaled`) disimpan sebagai `bigint` apa adanya (sama dengan isi CBOR), bukan `NUMERIC(18,4)`. Konversi ke tampilan desimal dilakukan di lapisan atas. |

Status E-054: **Diratifikasi pemilik 2026-12-07.**

| ID | Aturan |
|---|---|
| E-054 | Pada `price_books` dan `promos`, `location_id` kosong di event ("berlaku semua cabang") disimpan sebagai uuid nol, sama seperti E-049. Tabel data master D1 tidak memakai foreign key antar-tabel master (hanya induk ke anak), karena event dari kasir luring boleh datang tidak berurutan. |

Status E-055: **Diratifikasi pemilik 2026-12-07.**

| ID | Aturan |
|---|---|
| E-055 | Pada proyektor, event `location_upsert`, `catalog_uom_upsert`, `price_book_upsert`, dan `promo_upsert` yang payload-nya tidak lolos parser, berkebijakan jurnal selain `FORBIDDEN`, membawa baris jurnal, atau membawa `reversal_of`, menghasilkan galat keras (`MalformedEventPayload` atau `JournalEntriesMismatch`). Transaksi batch dibatalkan dan offset tidak maju, sama seperti jalur katalog. D1 tidak membuat karantina. |

## Irisan D2 — saldo stok per cabang (migrasi 0031)

Status E-056 s.d. E-064: **Disetujui pemilik 2026-12-07** (`ADR-0151`).

| ID | Aturan |
|---|---|
| E-056 | `atago.stock_balances`: kunci utama (`tenant_id`, `location_id`, `item_id`, `batch_code`, `expiry_date`); `qty NUMERIC(18,4)`, `oversell_flag` kolom hitung otomatis (`qty < 0`), dan `needs_review`. Tanpa batch memakai `batch_code = ''`; tanpa kedaluwarsa memakai `expiry_date = 'infinity'`. |
| E-057 | Stok lama di `cashier_catalog_projections.stock_qty` tidak dipindahkan otomatis; saldo awal per cabang diisi lewat event `initial_stock`. Jalur penjualan lama tetap memakai `stock_qty` sampai `12B-3`. |
| E-058 | Irisan D2 hanya memproyeksikan jumlah saldo stok dan batch; perhitungan HPP MAC dan pemilihan FEFO otomatis ditunda ke irisan D3. |
| E-059 | Nomor migrasi D2 adalah `0031` (menggeser penyebutan `0029` di kontrak `12B-0 v5` karena `0029` dan `0030` sudah terpakai). |
| E-060 | Saldo per cabang boleh minus (kasir luring) dengan `oversell_flag = true`, tidak ditolak. |
| E-061 | `stock_transfer` menyalin `expiry_date` dari baris asal yang (`item_id`, `batch_code`)-nya sama (termasuk `batch_code = ''`). Lebih dari satu `expiry_date` untuk kode batch yang sama di asal ditolak keras (`MalformedEventPayload`). Jika batch belum dikenal di asal, asal menjadi minus (`oversell_flag = true`) dan tujuan dibuat dengan `expiry_date = 'infinity'` serta `needs_review = true`. |
| E-062 | Event stok tidak boleh dibalik lewat jurnal umum (ditolak dengan `InvalidReversalTarget`, induk tetap `ACTIVE`); koreksi memakai `stock_adjustment` atau `purchase_return` baru. |
| E-063 | Jumlah stok di luar batas `NUMERIC(18,4)` ditolak basis data (`22003` -> `NumericOverflow`) dan membatalkan transaksi batch. |
| E-064 | Dokumen dengan `movement_id` sama tetapi `event_id` berbeda tetap dicatat oleh proyektor agar buku stok dan buku uang sejalan; pencegahan duplikat dokumen berada di lapisan klien dan `admit()`. |

## Irisan D3 — HPP MAC per cabang, alokasi ongkir, & pemotongan FEFO (migrasi 0032)

Status E-065 s.d. E-072: **Disetujui pemilik 2026-12-07** (`ADR-0152`).

| ID | Aturan |
|---|---|
| E-065 | `atago.stock_cost_balances` (migrasi `0032`): kunci utama (`tenant_id`, `location_id`, `item_id`); menyimpan `owned_qty NUMERIC(18,4)`, `total_cost_minor BIGINT >= 0`, `avg_unit_cost_minor BIGINT >= 0`, dan `needs_review`. |
| E-066 | Seluruh perhitungan HPP MAC dan pembagian ongkir memakai aritmetika bilangan bulat `u128`/`i128` (`checked_*`). Pada `stock_in`, `freight_minor` dialokasikan proporsional terhadap `line_cost_minor`, dan sisa pembulatan diberikan ke baris dengan `line_cost_minor` terbesar (pemecah seri: indeks baris paling awal). |
| E-067 | `stock_in_bonus` menambah `owned_qty` dengan modal `0` (mengencerkan `avg_unit_cost_minor`). `consignment_stock_in` tidak dicatat di `stock_cost_balances` karena barang titip jual bukan milik toko. |
| E-068 | Saat `owned_qty` kembali menjadi `0`, `total_cost_minor` dinolkan menjadi `0` agar tidak menyisakan receh pembulatan (*ghost dust*), sedangkan `avg_unit_cost_minor` tetap menyimpan rata-rata terakhir. |
| E-069 | Jika pengeluaran mendahului stok masuk (`owned_qty < 0`), `total_cost_minor` tertahan di `0` dengan `needs_review = true`, dan penerimaan berikutnya memulihkan saldo minus tanpa menggelembungkan `avg_unit_cost_minor`. |
| E-070 | `stock_transfer` memindahkan nilai modal berdasarkan `avg_unit_cost_minor` cabang asal ke cabang tujuan; jika asal belum memiliki stok milik sendiri, cabang tujuan ditandai `needs_review = true`. |
| E-071 | Pengeluaran dengan `batch_code = ''` (`stock_transfer`, `stock_adjustment` `OUT`, `purchase_return`) memotong baris `stock_balances` secara otomatis menurut urutan FEFO: `expiry_date ASC` (termasuk tanggal yang sudah kedaluwarsa lebih dulu, `'infinity'` terakhir) lalu `batch_code ASC`. |
| E-072 | `atago.stock_cost_balances` dilindungi `FORCE ROW LEVEL SECURITY` (`tenant_isolation`). `atago_cashier_reader` tidak memiliki hak akses (`42501`, *Zero-HPP Isolation*); `atago_owner_reader` dan `atago_auditor` hanya `SELECT`; `atago_projector` hanya `SELECT, INSERT, UPDATE`. |

## Irisan D4 — checkpoint epoch V3 dan registri tipe

Status E-073: **Diratifikasi pemilik 2026-12-07** (`ADR-0153`).

| ID | Aturan |
|---|---|
| E-073 | Checkpoint V3 mengikat hash V2, delapan tabel master D1, `stock_balances`, dan `stock_cost_balances` menggunakan hash BLAKE3 32 byte. Format byte normatif dijelaskan di bawah. |

### Format byte E-073

- Header `snapshot_hash_v3` bernilai `NULL` untuk checkpoint historis tanpa V3.
  Jika hash V3 tersedia tetapi verifikasinya gagal, hasilnya galat integritas;
  pembaca tidak boleh beralih ke checkpoint V2.
- Preimage V3 adalah penggabungan byte berikut, tanpa pemisah tambahan:

  ```text
  UTF8("ATAGO_EPOCH_CHECKPOINT_V3:")
  || deterministic_cbor({
       "base_v2": bstr(32),
       "master_count": uint,
       "stock_count": uint,
       "stock_cost_count": uint
     })
  || master rows
  || stock rows
  || stock-cost rows
  ```

  Peta metadata dan setiap peta baris memakai CBOR deterministik RFC 8949
  §4.2.1. `base_v2` berisi hash V2 mentah 32 byte. Hasil hash adalah
  `BLAKE3(preimage)` 32 byte. Setiap `*_count` menghitung jumlah baris pada
  kelompok terkait, bukan jumlah tabel.
- Delapan nama tabel master adalah `locations`, `catalog_uoms`,
  `catalog_uom_options`, `catalog_uom_price_tiers`, `price_books`,
  `price_book_entries`, `promos`, dan `promo_targets`. Baris diurutkan menurut
  `table_name` UTF-8 lalu `row_key` bytewise. Setiap baris master dikodekan
  sebagai peta `{"key": bstr, "row": bstr(canonical_row), "table": tstr}`;
  `canonical_row` adalah peta CBOR deterministik berisi kolom proyeksi
  non-`tenant_id` E-040 s.d. E-045. Baris kepala `locations`, `catalog_uoms`, `price_books`, dan
  `promos` juga memuat `win_occurred_at_us`, `win_actor_id`, dan `win_event_id`.
  UUID memakai bstr 16 byte; teks memakai UTF-8; bilangan nonnegatif memakai
  `uint`; boolean memakai `uint` 0 atau 1; `variant_attributes` adalah peta
  teks-ke-teks; kolom opsional `parent_product_id` dan `customer_id` dihilangkan
  bila `NULL`.
- `row_key` master dibentuk dari byte natural key berikut:
  - `locations`: `location_id` (16 byte).
  - `catalog_uoms`: `item_id` (16 byte) || `location_id` (16 byte).
  - `catalog_uom_options`: `item_id` (16 byte) || `location_id` (16 byte) ||
    `uom_code` UTF-8.
  - `catalog_uom_price_tiers`: `item_id` (16 byte) || `location_id` (16 byte) ||
    `u32_be(length(uom_code_utf8))` || `uom_code` UTF-8 ||
    `u32_be(length(customer_tier_code_utf8))` || `customer_tier_code` UTF-8 ||
    `min_qty_scaled` i64 big-endian.
  - `price_books`: `price_book_id` (16 byte).
  - `price_book_entries`: `price_book_id` (16 byte) || `item_id` (16 byte) ||
    `uom_code` UTF-8.
  - `promos`: `promo_id` (16 byte).
  - `promo_targets`: `promo_id` (16 byte) || `item_id` (16 byte) ||
    `uom_code` UTF-8.
  Komponen panjang pada kunci tangga harga mencegah batas teks yang berbeda
  menghasilkan `row_key` sama. Kunci duplikat pada semua kelompok baris ditolak.
- Baris stok diurutkan menurut `location_id` (16 byte), `item_id` (16 byte),
  `batch_code` UTF-8, lalu `expiry_date` UTF-8. Tiap baris adalah peta
  `{"batch_code": tstr, "expiry_date": tstr, "item_id": bstr(16),
  "location_id": bstr(16), "needs_review": uint(0|1), "qty": tstr}`.
- Baris HPP MAC diurutkan menurut `location_id` (16 byte), lalu `item_id`
  (16 byte). Tiap baris adalah peta `{"avg_unit_cost_minor": uint,
  "item_id": bstr(16), "location_id": bstr(16), "needs_review": uint(0|1),
  "owned_qty": tstr, "total_cost_minor": uint}`. `qty` dan `owned_qty` memakai
  teks desimal kanonis `[-]integer.fraction` untuk `NUMERIC(18,4)`: 1–14 digit
  integer tanpa nol awalan (kecuali `0`), tepat empat digit pecahan, tanpa
  eksponen atau tanda plus; `-0.0000` ditolak. Nilai modal negatif ditolak.

## Irisan E4 — checkpoint epoch V4 (12B-1B)

Status E-074 s.d. E-077: **Diratifikasi pemilik 2026-12-08** (`ADR-0154`).

| ID | Aturan |
|---|---|
| E-074 | Checkpoint V4 membungkus V3: hash V4 mengikat hash V3 yang sudah terverifikasi dan tiga tabel proyeksi 12B-1B (`item_boms`, `item_bom_components`, `serial_numbers`) menggunakan hash BLAKE3 32 byte. Format byte normatif dijelaskan di bawah. |
| E-075 | Urutan baris bersifat bytewise dan sama pada sisi segel dan sisi muat: `table_name` UTF-8 lalu `row_key` byte demi byte. Aturan ini berlaku khusus untuk baris master V3 dan baris V4, serta merupakan klarifikasi E-073 (yang sudah menyatakan urutan bytewise), bukan perubahan format; hash V3 tidak berubah karena fungsi hash mengurutkan sendiri. (Urutan `batch_code` pada query muat stok V3 tetap terbuka sebagai `SPEC-12B1B-016`.) |
| E-076 | Tanpa fallback dan tanpa turun versi: bila header memuat `snapshot_hash_v4` tetapi lapisan V3 hilang atau segel V4 gagal diverifikasi, hasilnya galat integritas, bukan pembacaan checkpoint versi lama. Setelah sebuah tenant memiliki header dengan hash V4, penyegelan V1, V2, atau V3 untuk tenant itu ditolak sebagai galat integritas; penyegelan berikutnya harus V4. |
| E-077 | `atago.projection_epoch_checkpoint_v4_rows` dilindungi `ENABLE` dan `FORCE ROW LEVEL SECURITY` (`tenant_isolation`) serta larangan `UPDATE`/`DELETE`. `atago_projector` hanya `SELECT, INSERT`; `atago_owner_reader` dan `atago_auditor` hanya `SELECT`; `atago_cashier_reader` dan `PUBLIC` tidak memiliki hak. `row_key` 1–256 byte dan `canonical_row` 1–65536 byte. Header menolak `snapshot_hash_v4` yang bukan 32 byte atau yang ada tanpa `snapshot_hash_v3`. |

### Format byte E-074

- Header `snapshot_hash_v4` bernilai `NULL` untuk checkpoint tanpa V4 (V1–V3).
- Preimage V4 adalah penggabungan byte berikut, tanpa pemisah tambahan:

  ```text
  UTF8("ATAGO_EPOCH_CHECKPOINT_V4:")
  || deterministic_cbor({
       "base_v3": bstr(32),
       "bom_component_count": uint,
       "bom_count": uint,
       "serial_count": uint
     })
  || rows
  ```

  `base_v3` adalah `snapshot_hash_v3` checkpoint yang sama. Hasilnya adalah hash BLAKE3
  32 byte atas preimage tersebut.
- Nama tabel hanya `item_boms`, `item_bom_components`, dan `serial_numbers`; nama lain
  ditolak. Baris diurutkan menurut `(table_name, row_key)` bytewise (E-075). Kunci
  duplikat ditolak. Tiap baris dikodekan seperti baris master E-073:
  `{"key": bstr, "row": bstr(canonical_row), "table": tstr}`.
- `row_key` dibentuk dari byte natural key berikut:
  - `item_boms`: `parent_item_id` (16 byte).
  - `item_bom_components`: `parent_item_id` (16 byte) || `component_item_id` (16 byte).
  - `serial_numbers`: `item_id` (16 byte) || `u32_be(length(serial_number_utf8))` ||
    `serial_number` UTF-8 (paling panjang 84 byte).
- `canonical_row` adalah peta CBOR deterministik tanpa `tenant_id`:
  - `item_boms`: `parent_item_id` bstr(16), `win_actor_id` bstr(16),
    `win_event_id` bstr(16), `win_occurred_at_us` uint.
  - `item_bom_components`: `component_base_qty_scaled` uint, `component_item_id`
    bstr(16), `parent_item_id` bstr(16).
  - `serial_numbers`: `batch_code` tstr, `item_id` bstr(16), `last_event_id` bstr(16),
    `location_id` bstr(16), `needs_review` uint (0 atau 1), `serial_number` tstr,
    `status` tstr.
- Kolom `updated_at` pada `serial_numbers` sengaja tidak ikut: nilainya jam tembok yang
  berbeda pada tiap salinan sehingga hash tidak akan sama di semua replika.

## Irisan E1 — resep / BOM (`item_bom_upsert`, migrasi 0034)

Status E-078 s.d. E-082: **Diratifikasi pemilik 2026-12-08**.

| ID | Aturan |
|---|---|
| E-078 | `item_bom_upsert` terdaftar sebagai `StrictLww`, `JournalPolicy::Forbidden`, dan `StepUpPolicy::NotRequired` (`register_item_bom_upsert_type`). Satu resep berlaku untuk satu `parent_item_id` di seluruh tenant (payload tidak membawa `location_id`), tanpa foreign key ke tabel katalog (`0034`). |
| E-079 | Batas dan isi `item_bom_upsert` (`validate_item_bom_upsert`): `components` berisi `1` s.d. `MAX_BOM_COMPONENTS` (`64`, sementara `SPEC-12B1B-007`), `component_base_qty_scaled` bernilai `1` s.d. `MAX_BASE_QTY_SCALED`, `parent_item_id` dan `component_item_id` tidak boleh seluruh byte-nya nol (`SPEC-12B1B-009`), komponen tidak boleh sama dengan `parent_item_id`, dan tidak boleh ada `component_item_id` kembar dalam satu resep. Kunci payload tertutup (`ALLOWED_BOM_KEYS`, `ALLOWED_COMPONENT_KEYS`). Bukti: `item_bom_upsert.rs`, `0034` (`chk_item_boms_parent_not_nil`, `chk_item_bom_components_not_self`, `chk_item_bom_components_not_nil`). |
| E-080 | Proyektor `item_bom_upsert` (`bom_writer.rs::write_bom`, `project_bom_event`) memakai pembanding "yang terbaru menang" D1 (`E-046`: `win_occurred_at_us`, `win_actor_id`, `win_event_id`). Pemenang mengganti `atago.item_boms` dan seluruh baris anaknya di `atago.item_bom_components` dalam satu transaksi; event kalah tidak mengubah data tetapi tetap dicatat di `projected_events`. Payload rusak menjadi galat keras `MalformedEventPayload` dan membatalkan batch (`E-055`). Bukti: `db_bom.rs`. |
| E-081 | Proyektor tidak memeriksa keberadaan atau kelayakan barang ke katalog saat menyimpan resep, dan resep yang saling memuat (siklus) tetap disimpan tanpa pemblokiran (`SPEC-12B1B-003`, `SPEC-12B1B-010`). Pemeriksaan kelayakan komponen dan pencegahan perulangan pemotongan stok dilakukan saat penjualan (`12B-3`). Bukti: `bom_writer.rs`, `db_bom.rs::bom_recipes_that_contain_each_other_are_stored_without_blocking`. |
| E-082 | `atago.item_boms` dan `atago.item_bom_components` dilindungi `ENABLE` dan `FORCE ROW LEVEL SECURITY` (`tenant_isolation`). `atago_projector` hanya `SELECT, INSERT, UPDATE` pada `item_boms` (tanpa `DELETE`) dan `SELECT, INSERT, UPDATE, DELETE` pada `item_bom_components`; `atago_owner_reader` dan `atago_auditor` hanya `SELECT`; `atago_cashier_reader` tidak memiliki hak akses (`42501`, `E-051`). Bukti: `0034`, `scripts/test_db_roles.sh:1334-1395`, `db_bom.rs::bom_projection_is_isolated_between_tenants`. |

## Irisan E2 — produksi / repacking (`stock_assembly`)

Status E-083 s.d. E-086: **Diratifikasi pemilik 2026-12-08**.

| ID | Aturan |
|---|---|
| E-083 | `stock_assembly` terdaftar sebagai `OfflinePos`, `JournalPolicy::Forbidden`, dan `StepUpPolicy::NotRequired` (`register_stock_assembly_type`). Event `stock_assembly` tidak boleh membawa baris jurnal dan tidak dapat dibalik lewat jurnal umum. Bukti: `stock_assembly.rs`, `db_stock_assembly.rs::rejects_journal_rows_and_reversal_of_stock_assembly`. |
| E-084 | Batas dan isi `stock_assembly` (`validate_stock_assembly`, `validate_input_line`): `output_base_qty_scaled` bernilai `1` s.d. `MAX_BASE_QTY_SCALED`; `inputs` berisi `1` s.d. `MAX_ASSEMBLY_INPUTS` (`64`, sementara `SPEC-12B1B-007`); `output_item_id` dan `item_id` bahan tidak boleh nol (`SPEC-12B1B-009`); `item_id` bahan tidak boleh sama dengan `output_item_id`; kombinasi (`item_id`, `batch_code`) pada `inputs` tidak boleh kembar; `used_base_qty_scaled + waste_base_qty_scaled` tidak boleh meluap dan bernilai `1` s.d. `MAX_BASE_QTY_SCALED`. `output_batch_code` dan `batch_code` mengikuti batas teks `E-023` (32 byte tanpa karakter kontrol) dan `output_expiry_date_utc` mengikuti `E-022`. Baris bahan dengan sisa buangan saja (`used_base_qty_scaled = 0`, `waste_base_qty_scaled > 0`) sah diterima (diratifikasi pemilik 2026-12-08; `validates_output_and_input_quantities`). |
| E-085 | Kelayakan katalog `stock_assembly` (`stock_writer.rs::project_assembly`): untuk `output_item_id` dan setiap `item_id` bahan, proyektor mencari `catalog_uoms` cabang lalu pusat (`00000000-...`). Jika baris katalog belum ada, proyeksi tetap jalan dengan `needs_review = true`. Jika baris katalog ada dan `!track_inventory` (jasa), `is_consignment` (titipan), atau `require_serial` (bernomor seri), proyeksi gagal keras (`MalformedEventPayload`, `SPEC-12B1B-005`). Bukti: `db_stock_assembly.rs::missing_catalog_row_still_projects_with_needs_review`, `rejects_service_consignment_and_serial_items_in_catalog`. |
| E-086 | Dampak stok dan HPP MAC `stock_assembly` (`stock_writer.rs::project_assembly`): tiap bahan memotong `stock_balances` sebesar `used_base_qty_scaled + waste_base_qty_scaled` (`batch_code = ''` memakai FEFO `E-071`; kekurangan stok menandai `oversell_flag` dan `needs_review`), dan biaya modal seluruh bahan (termasuk `waste`) dari `avg_unit_cost_minor` dijumlahkan dengan `checked_add` (`NumericOverflow` bila meluap). Keluaran menambah `stock_balances` (`output_expiry_date_utc` kosong menjadi `'infinity'`) dan `stock_cost_balances` via `apply_mac_inbound` dengan total biaya bahan tersebut serta mewarisi `needs_review`. Bukti: `db_stock_assembly.rs`. |

## Irisan E3 — nomor seri 1:1 (`serial_numbers`, migrasi 0035)

Status E-087 s.d. E-089: **Diratifikasi pemilik 2026-12-08**.

| ID | Aturan |
|---|---|
| E-087 | `atago.serial_numbers` (`0035`) melacak nomor seri 1:1 per (`tenant_id`, `item_id`, `serial_number`) sehingga nomor seri sama boleh ada pada `item_id` berbeda, dengan kolom `location_id`, `batch_code` (maks. 32 byte, default `''`), `status` (`'IN_STOCK'` atau `'OUT'`), `needs_review`, `last_event_id`, dan `updated_at`. `serial_number` wajib tidak kosong setelah `trim`, maks. 64 byte, tanpa karakter kontrol. Tanpa foreign key ke `catalog_uoms` atau `locations` (`E-054`). Bukti: `0035`, `db_serial_numbers.rs::e3_catalog_missing_non_serial_mismatch_and_shared_serial_across_items`. |
| E-088 | `atago.serial_numbers` dilindungi `ENABLE` dan `FORCE ROW LEVEL SECURITY` (`tenant_isolation`). `atago_projector` hanya `SELECT, INSERT, UPDATE` (tanpa `DELETE`); `atago_owner_reader` dan `atago_auditor` hanya `SELECT`; `atago_cashier_reader` dan `PUBLIC` tidak memiliki hak (`42501`, `E-051`). Bukti: `0035`, `scripts/test_db_roles.sh:1398-1447`. |
| E-089 | Penegakan `require_serial` dan toleransi anomali (`serial_writer.rs`, `stock_writer.rs`): (1) `project_movement_serials` dan `project_transfer_serials` dipanggil sesudah `apply_delta` sehingga baris `stock_balances` sudah tersedia; (2) jika `serial_numbers` kosong padahal katalog cabang/pusat mensyaratkan `require_serial = true`, `stock_balances.needs_review` ditandai `true` pada cabang terkait (`stock_transfer`: asal dan tujuan; Opsi A `SPEC-12B1A-020`); (3) jika `serial_numbers` terisi saat katalog belum ada atau `require_serial = false`, baris `serial_numbers` ditandai `needs_review = true`; (4) anomali masuk ganda (`IN_STOCK`), keluar/transfer seri tak dikenal, keluar ganda (`OUT`), atau salah lokasi hanya menyetel `needs_review = true` secara lengket (`existing.needs_review \|\| ...`) tanpa menolak event ledger (`SPEC-12B1B-006`). Penandaan status terjual (`SOLD`) ditunda ke `12B-3` (`SPEC-12B1B-004`). Bukti: `serial_writer.rs`, `stock_writer.rs:388,445,481,493,538`, dan 6 tes `db_serial_numbers.rs` (`e3_*`). |

## Irisan F — siklus laci, treasury, modal/prive, dan tutup buku (12B-2, migrasi 0037)

Status E-090 s.d. E-103: **Diratifikasi pemilik 2026-12-08**.

| ID | Aturan |
|---|---|
| E-090 | ID 16 byte yang semua byte-nya nol ditolak pada `shift_id`, `location_id`, `expense_id`, `transfer_id`, `movement_id`, dan setiap elemen `closed_shift_ids` (`validate_non_nil_id`; pola sama dengan `E-079`). Bukti: `fase12b2_shift_treasury_contracts.rs::shift_open_roundtrip_and_zero_or_nil_rejected`, `fase12b2_edge_cases.rs` (`treasury_transfer_nil_id_*`, `equity_movement_nil_id_*`, `daily_close_shift_count_bounds_and_nil_ids_rejected`). |
| E-091 | Jumlah uang pada `shift_open` (`opening_cash_minor`), `cash_payout`, `treasury_expense`, `treasury_transfer`, dan `equity_movement` wajib `1..=MAX_AMOUNT_MINOR` (`validate_positive_minor`); **modal awal 0 ditolak**. Bukti: `fase12b2_edge_cases.rs::zero_amount_is_rejected_for_every_cash_movement`, `shift_open_roundtrip_and_zero_or_nil_rejected`. |
| E-092 | Batas teks (`shift_cash_common.rs`): `expense_category` wajib (tidak kosong setelah `trim`, maks. `MAX_EXPENSE_CATEGORY_BYTES` = 64 byte, tanpa karakter kontrol); `external_ref` maks. `MAX_EXTERNAL_REF_BYTES` = 64 byte; `note` maks. `MAX_NOTE_BYTES` = 256 byte. Bukti: `validate_required_text` dan `validate_optional_text`. |
| E-093 | Akun treasury hanya `CASH_VAULT` atau `BANK_TRANSFER` (`TreasuryAccount::parse`); `treasury_transfer` dengan `from_account` sama dengan `to_account` ditolak. Bukti: `validate_treasury_transfer`, `cash_payout_and_treasury_expense_and_transfer_roundtrip`. |
| E-094 | Alasan step-up wajib cocok dengan tipenya: `CashPayout`, `TreasuryExpense`, `TreasuryTransfer`, `EquityMovement`, `ShiftVariance` (`shift_close`), dan `DailyClose`; tipe lain ditolak. Bukti: `fase12b2_edge_cases.rs` (kasus `wrong_step_up`). |
| E-095 | `shift_close`: arah `NONE` hanya sah bila `variance_minor = 0` dan `counted_cash_minor = expected_cash_minor`; `OVER` dan `SHORT` wajib `variance_minor > 0` dan pas penjumlahan (`checked_add`, tanpa meluap); ketiga angka maks. `MAX_AMOUNT_MINOR`. Jurnal setoran (DEBIT `CASH_VAULT` / CREDIT `CASH_DRAWER`) hanya bila `counted_cash_minor > 0`; jurnal selisih hanya bila `variance_minor > 0` (`OVER`: DEBIT `CASH_DRAWER` / CREDIT `CASH_OVER_SHORT`; `SHORT`: DEBIT `CASH_OVER_SHORT` / CREDIT `CASH_DRAWER`); jumlah baris harus persis sama dengan yang diharapkan. Bukti: `shift_close_exact_over_short_and_zero_both_rejected`, `shift_close_over_accepted_and_wrong_journal_rows_rejected`, `shift_close_inconsistent_variance_math_rejected`. |
| E-096 | `shift_close` dengan `counted_cash_minor = 0` dan `variance_minor = 0` (laci kosong) ditolak, karena jurnal `Required` butuh minimal dua baris bernilai lebih dari 0. Pemilik memilih Opsi A (kode tidak diubah); Opsi B (jurnal opsional) ditunda sebagai irisan terpisah (`SPEC-12B2-001`). Bukti: `shift_close_exact_over_short_and_zero_both_rejected`. |
| E-097 | `daily_close`: `business_date_utc` wajib 10 karakter dan valid menurut kalender (`validate_expiry_date`; tanggal lampau boleh); `closed_shift_ids` berisi 1 sampai `MAX_DAILY_CLOSE_SHIFTS` = 64 elemen, tanpa kembar; `total_net_sales_minor` maks. `MAX_AMOUNT_MINOR` (nilai 0 diterima, `SPEC-12B2-007`). Bukti: `fase12b2_edge_cases.rs::daily_close_shift_count_bounds_and_nil_ids_rejected`, `daily_close_bad_dates_wrong_step_up_and_oversized_sales_rejected`. |
| E-098 | Proyektor `daily_close` (`project_daily_close`): bila sebagian `closed_shift_ids` belum berstatus `CLOSED` di `cashier_shifts`, `daily_closes.needs_review = true` dan event tetap diterima. Penulisan memakai "yang terbaru menang" per (`tenant_id`, `location_id`, `business_date_utc`) dengan jejak `win_occurred_at_us`, `win_actor_id`, `win_event_id`. Pemeriksaan tidak menyaring `location_id` shift dan tidak mendeteksi shift yang tidak dicantumkan (`SPEC-12B2-002`, `SPEC-12B2-003`). Bukti: `shift_treasury_writer.rs`, `db_shift_treasury.rs`. |
| E-099 | Jalur B menolak lebih awal (`DomainRuleRejected`) sebelum `consume_vt_assertions`, sehingga assertion FIDO2 tidak terpakai oleh permintaan cacat: payload `daily_close` harus lolos `parse_daily_close` (fungsi `atago-core`, tidak disalin), `body.actor_id` harus sama dengan aktor FIDO2 yang terautentikasi, dan approver wajib ada. `default_step_up_types` memuat enam tipe 12B-2 (`shift_close`, `cash_payout`, `treasury_expense`, `treasury_transfer`, `equity_movement`, `daily_close`; `shift_open` tidak) dan lima tipe 12B-1A (`location_upsert`, `initial_stock`, `stock_transfer`, `stock_adjustment`, `purchase_return`) sesuai kolom step-up kontrak. Bukti: `lane_b_vt_events.rs::validate_vt_domain_payload`, `tests/lane_b_vt_events.rs::daily_close_lane_b_enforces_domain_and_approver_match`, `scripts/test_db_lane_b.sh`. |
| E-100 | Anomali urutan hanya ditandai `needs_review` secara lengket, tanpa menolak event ledger (pola `SPEC-12B1B-006`): `shift_open` kedua untuk `shift_id` yang sama; `cash_payout` pada shift berstatus bukan `OPEN`; `shift_close` pada shift yang sudah `CLOSED`; dan saldo `treasury_account_balances` yang menjadi minus. Bukti: `shift_treasury_writer.rs` (klausa `needs_review` pada `cashier_shifts` dan `treasury_account_balances`); belum ada tes khusus per anomali (`SPEC-12B2-006`). |
| E-101 | `daily_close` yang membawa baris jurnal masuk karantina `UNEXPECTED_JOURNAL_ROWS` (bukan ditolak sebagai `Unbalanced`), baik jurnalnya seimbang maupun tidak, sesuai SAD v0.4.7 dan `ADR-0120`; kebijakan `Forbidden` ditegakkan oleh worker dan database. Bukti: skenario simulator 25 (`scenarios_12b2.rs`). |
| E-102 | Tujuh tipe 12B-2 didaftarkan lewat `register_12b2_types` ke registri klien (`peer_verify.rs`), admisi (`tenant_loop.rs`), dan simulator (`world.rs`) dengan kebijakan: `shift_open` (`OfflinePos`, `Required`, tanpa step-up); `shift_close`, `cash_payout`, `treasury_expense`, `treasury_transfer`, `equity_movement` (`OfflinePos`, `Required`, step-up `Required`); `daily_close` (`StrictLww`, `Forbidden`, step-up `Required`). Bukti: `fase12b2_shift_treasury_contracts.rs::registry_registers_all_seven_12b2_types_with_exact_policies`. |
| E-103 | Migrasi `0037` membuat empat tabel: `cashier_shifts`, `treasury_account_balances`, `treasury_movements`, dan `daily_closes`. Hak akses dan `ROW LEVEL SECURITY` diverifikasi oleh `scripts/test_db_roles.sh` (lulus 2026-12-08). Tabel-tabel ini disegel checkpoint epoch V5 (E-104 s.d. E-109; `SPEC-12B2-005` selesai). |

## Irisan G — checkpoint epoch V5 (12B-2) dan batas `last_server_seq`

Status E-104 s.d. E-109: **Diratifikasi pemilik 2026-12-08** (`ADR-0156`).

| ID | Aturan |
|---|---|
| E-104 | Checkpoint V5 membungkus V4: hash V5 mengikat hash V4 yang sudah terverifikasi dan empat tabel proyeksi 12B-2 (`cashier_shifts`, `treasury_account_balances`, `treasury_movements`, `daily_closes`) dengan hash BLAKE3 32 byte. Format byte normatif dijelaskan di bawah. |
| E-105 | Urutan baris bersifat bytewise: `table_name` UTF-8 lalu `row_key` byte demi byte. Kunci kembar ditolak. Nama tabel di luar empat nama di atas ditolak. Pada sisi segel dan sisi muat urutannya sama. |
| E-106 | Kolom bernilai `NULL` dihilangkan dari peta CBOR `canonical_row` (nilai `NULL` berbeda dari `0`). Saldo `treasury_account_balances` disimpan sebagai besaran (`balance_abs_minor`) dan penanda (`balance_negative`), bukan bilangan bertanda. `tenant_id` tidak ikut dikodekan. |
| E-107 | Tanpa fallback dan tanpa turun versi: bila lapisan V4 gagal diverifikasi atau hash V5 tidak cocok, hasilnya galat integritas, bukan pembacaan checkpoint versi lama. Setelah sebuah tenant memiliki header dengan `snapshot_hash_v5`, penyegelan versi yang lebih lama ditolak; penyegelan berikutnya harus V5. |
| E-108 | Migrasi `0038` menambah kolom `snapshot_hash_v5` (boleh `NULL`) pada `projection_epoch_checkpoints` dengan constraint panjang 32 byte dan `chk_projection_epoch_snapshot_hash_v5_requires_v4`, serta tabel `projection_epoch_checkpoint_v5_rows` (`row_key` 1–256 byte, `canonical_row` 1–65536 byte). Tabel itu dilindungi `ENABLE` dan `FORCE ROW LEVEL SECURITY` (`tenant_isolation`) dan trigger larangan `UPDATE`/`DELETE`. `atago_projector` hanya `SELECT, INSERT`; `atago_owner_reader` dan `atago_auditor` hanya `SELECT`; `atago_cashier_reader` dan `atago_api_user` tidak memiliki hak. Diverifikasi oleh `scripts/test_db_roles.sh` (lulus). |
| E-109 | Batas `last_server_seq` (`SPEC-12B1B-014`): penyegel V3, V4, dan V5 memotret tabel hidup, sehingga `last_server_seq` yang disegel dibatasi oleh yang lebih kecil antara seq ledger tertinggi dan `last_ledger_seq` pada `atago.projection_offsets` milik proyektor (`0` bila tenant belum pernah memproyeksikan). Nilai itu dibaca di transaksi potret yang sama. Bila seq epoch sebelumnya lebih tinggi dari batas ini, tidak ada epoch baru yang disegel sampai proyektor mengejar (keadaan aman dan pulih sendiri). Penyegel V1 dan V2 tidak berubah. |

### Format byte E-104

- Header `snapshot_hash_v5` bernilai `NULL` untuk checkpoint tanpa V5 (V1–V4).
- Preimage V5 adalah penggabungan byte berikut, tanpa pemisah tambahan:

  ```text
  UTF8("ATAGO_EPOCH_CHECKPOINT_V5:")
  || deterministic_cbor({
       "base_v4": bstr(32),
       "cashier_shift_count": uint,
       "daily_close_count": uint,
       "treasury_balance_count": uint,
       "treasury_movement_count": uint
     })
  || rows
  ```

  `base_v4` adalah `snapshot_hash_v4` checkpoint yang sama. Hasilnya adalah hash BLAKE3
  32 byte atas preimage tersebut. Tiap baris dikodekan seperti baris master E-073:
  `{"key": bstr, "row": bstr(canonical_row), "table": tstr}`.
- `row_key` dibentuk dari byte natural key berikut:
  - `cashier_shifts`: `shift_id` (16 byte).
  - `treasury_account_balances`: `location_id` (16 byte) || `u32_be(length(account_code_utf8))` || `account_code` UTF-8.
  - `treasury_movements`: `event_id` (16 byte).
  - `daily_closes`: `location_id` (16 byte) || `business_date_utc` ASCII (tepat 10 byte, `YYYY-MM-DD`).
- `canonical_row` adalah peta CBOR deterministik tanpa `tenant_id`:
  - `cashier_shifts`: `location_id`, `needs_review` (0 atau 1), `shift_id`, `status`, `total_payout_minor`, ditambah kolom opsional yang dihilangkan bila `NULL`: `closed_at_us`, `closed_event_id`, `counted_cash_minor`, `expected_cash_minor`, `opened_at_us`, `opened_by_actor_id`, `opened_event_id`, `opening_cash_minor`, `variance_direction`, `variance_minor` (paling banyak 15 kolom).
  - `treasury_account_balances`: `account_code`, `balance_abs_minor`, `balance_negative` (0 atau 1), `last_event_id`, `location_id`, `needs_review`.
  - `treasury_movements`: `amount_minor`, `credit_account`, `debit_account`, `event_id`, `event_type`, `expense_category`, `external_ref`, `location_id`, `note`, `occurred_at_us`, `ref_id`. Teks kosong tetap ditulis sebagai string kosong.
  - `daily_closes`: `business_date_utc`, `closed_shift_ids` (gabungan byte seluruh `shift_id` menurut urutan tabel), `location_id`, `needs_review`, `total_net_sales_minor`, `win_actor_id`, `win_event_id`, `win_occurred_at_us`.
- Vektor emas: `crates/atago-core/tests/checkpoint_v5_golden.rs`, dihitung ulang secara independen oleh `hitung_vektor_checkpoint_v5.py`.

## Irisan H — harga, diskon, dan pajak penjualan (12B-3)

Status E-110 s.d. E-120: **Diratifikasi pemilik 2026-12-08**.

| ID | Aturan |
|---|---|
| E-110 | Pembulatan sisa `qty_scaled × unit_price_minor / 10_000` dan seluruh perhitungan persentase memakai pembulatan setengah ke atas (half-up) atas bilangan bulat lebar `u128`. Hasil akhir wajib `<= MAX_AMOUNT_MINOR`; kelebihan ditolak, tidak dipotong. Tidak ada aritmetika pecahan biner di jalur uang (`SPEC-12B3-001`). |
| E-111 | Urutan perhitungan tagihan: `bruto = gross_items - manual_discount + service_charge`; `service_charge = half_up((gross_items - manual_discount) × service_charge_bps / 10_000)`. Pajak inklusif: `tax_minor = half_up(bruto × tax_bps / (10_000 + tax_bps))`, dan `bruto` sudah termasuk pajak itu. Pajak eksklusif: `tax_minor = half_up(bruto × tax_bps / 10_000)` ditambahkan di atasnya. `tax_mode = "NONE"` mewajibkan `tax_bps = 0`. Bila `tax_mode` tidak diketahui, bawaan tenant adalah tanpa pajak (warung non-PKP); PB1 hanya berlaku bila `location_upsert.default_tax_mode` menyatakannya (`SPEC-12B3-002`). |
| E-112 | `line_discount_minor > line_subtotal_minor` ditolak dengan `DomainError::InvalidPosPayload`. Klien wajib menggeser kelebihan diskon baris ke `manual_discount_minor` sebelum menandatangani; `manual_discount_minor > gross_items_minor` juga ditolak (`SPEC-12B3-003`). |
| E-113 | Promo `stackable` **tidak digabung**. Bila beberapa promo cocok pada satu baris, yang berlaku adalah harga satuan terendah setelah diskon promo; bila harganya seri, `promo_id` terkecil menang. Penggabungan berantai ditolak karena tidak dapat dijelaskan ke kasir dan rawan salah hitung (`SPEC-12B3-004`). |
| E-114 | Jendela promo inklusif di kedua batas: promo berlaku bila `start_at_utc <= occurred_at_utc <= end_at_utc`. `location_id` kosong berarti berlaku di semua cabang tenant (`SPEC-12B3-005`). |
| E-115 | Tagihan boleh dipecah paling banyak `MAX_PAYMENT_LEGS = 8` kaki. Jumlah seluruh kaki wajib sama persis dengan `net_payable_minor`, setiap kaki wajib `> 0`, dan hanya satu kaki boleh berjenis `AR_CREDIT`. Kaki `AR_CREDIT` dan `CUSTOMER_ADVANCE` mewajibkan pelanggan terdaftar (`SPEC-12B3-006`). |
| E-116 | `net_payable_minor == 0` ditolak pada `sale` dan `sale_authorized`; `line_net_minor == 0` diperbolehkan selama minimal satu baris lain bernilai lebih dari 0. Tagihan tanpa baris ditolak (`SPEC-12B3-007`). |
| E-117 | `sale` menerima dua bentuk payload yang dibedakan kolom `schema`. `schema = 1` adalah wire M-1 yang sudah dibekukan (`body.items`, tanpa `body.ext.sembako_pack`). `schema = 2` adalah bentuk kaya kontrak (`body.ext.sembako_pack`, tanpa `body.items`). `sale_authorized` hanya menerima `schema = 2`. Proyektor memilih jalur proyeksi berdasarkan kolom `schema`, bukan berdasarkan kehadiran `body.ext` (`SPEC-12B3-008`). |
| E-118 | Pembulatan kasir `rounding_minor > 0` hanya boleh bila tagihan memuat minimal satu kaki `CASH` dan tidak memuat kaki `AR_CREDIT`. Arah `GAIN` menambah, `LOSS` mengurangi; `rounding_direction = "NONE"` mewajibkan `rounding_minor = 0` (`SPEC-12B3-011`). |
| E-119 | Persamaan neraca RFC 12B-0 v5 §4.2 diperbaiki menjadi `net_payable = gross_items - manual_discount + service_charge + tax + rounding`. `service_charge_minor` wajib ikut dijumlahkan; tanpa itu jurnal penjualan tidak balance (`SPEC-12B3-013`). |
| E-120 | `PromoDiscount::FixedMinor` berlaku **per unit** (`unit_price_minor`), bukan per baris, dan hasilnya diklem di 0 sehingga harga satuan tidak pernah negatif. `PromoDiscount::PercentBps` juga per unit dengan batas `<= MAX_RATE_BPS` (`SPEC-12B3-014`). |

## Amendemen irisan H — pajak inklusif

Status E-121: **Disetujui pemilik 2026-12-09**.

| ID | Aturan |
|---|---|
| E-121 | Mengamendemen E-119 agar selaras dengan E-111. `net_payable = gross_items - manual_discount + service_charge + added_tax + rounding`, dengan `added_tax = tax_minor` hanya pada `tax_mode = "EXCLUSIVE"` dan `0` pada `"INCLUSIVE"` maupun `"NONE"`. Pada mode inklusif `tax_minor` tetap dihitung dan dicatat, tetapi tidak ditambahkan ke tagihan. |
| E-122 | `receipt_seq` wajib `> 0` dan `<= MAX_AMOUNT_MINOR` (`i64::MAX`), mengikuti plafon u63 yang sama dengan semua angka u64 lain, sehingga selalu muat di kolom `BIGINT` (`SPEC-12B3-016`). |
| E-123 | `external_ref` pada kaki pembayaran bersifat opsional: kosong boleh; bila terisi maksimal `MAX_EXTERNAL_REF_BYTES = 64` byte dan tanpa karakter kontrol (`SPEC-12B3-016`). |
| E-124 | `policy_epoch` wajib berupa angka `<= MAX_AMOUNT_MINOR`. Parser penjualan hanya memeriksa bentuknya; pencocokan dengan kebijakan `StrictLww` yang aktif bukan tugas parser (`SPEC-12B3-016`). |
| E-125 | `serial_numbers` pada baris penjualan bersifat opsional (kosong boleh; wajib-tidaknya per item adalah data katalog di luar `atago-core`). Bila terisi: tiap serial bersih dan maksimal `MAX_SERIAL_BYTES = 64` byte, maksimal `MAX_SERIALS_PER_LINE = 1024` per baris, unik di seluruh penjualan (bukan hanya per baris), `base_qty_scaled` kelipatan `10_000`, dan jumlah serial sama dengan `base_qty_scaled / 10_000`; mengikuti E-024 (`SPEC-12B3-016`). |
| E-126 | Baris barang kembar (`item_id` dan `uom_code` sama) pada satu penjualan **diizinkan**, berbeda dari aturan stok E-027, karena kasir sah menjual barang yang sama dengan harga bebas berbeda. Keunikan serial lintas baris tetap berlaku (E-125) (`SPEC-12B3-017`). |
| E-127 | `sale` (`StepUpPolicy::NotRequired`) menolak `body.ext.step_up`; `sale_authorized` (`StepUpPolicy::Required`) wajib membawanya. Nilai ambang pemicu step-up belum ditetapkan dan diputuskan di irisan 3B-4 (`SPEC-12B3-018`). |

Status E-122 s.d. E-127: **Diratifikasi pemilik 2026-12-09**.

## Irisan H (lanjutan) — pencocokan jurnal penjualan schema 2 (`3B-3`)

Status E-128 s.d. E-129: **Diratifikasi pemilik 2026-12-09.**

| ID | Aturan |
|---|---|
| E-128 | Pada `tax_mode = "INCLUSIVE"` dengan `tax_minor > 0`, kredit `SALES` bernilai `gross_items_minor - tax_minor` dan `TAX_PAYABLE` dikredit sebesar `tax_minor` agar jurnal tetap seimbang tanpa menagih pajak dua kali. Jika `gross_items_minor <= tax_minor` (sehingga `SALES <= 0`), transaksi ditolak (`SPEC-12B3-019`). |
| E-129 | Kaki pembayaran (`payment_legs`) dengan `method_code` yang sama digabung menjadi satu baris `DEBIT` per akun pada `body.entries`, sehingga seluruh jurnal penjualan schema 2 memuat paling banyak satu baris per `account_code` (`SPEC-12B3-020`). |

## Irisan H (lanjutan) — aturan `step_up` `sale_authorized` (`3B-4`)

Status E-130 s.d. E-132: **Diratifikasi pemilik 2026-12-09**.

| ID | Aturan |
|---|---|
| E-130 | Kernel `atago-core` bersifat stateless dan tidak menyimpan ambang kebijakan per-tenant/cabang; validasi `body.ext.step_up` memeriksa konsistensi antara `threshold_value` dan `observed_value` terhadap fakta tagihan di payload (`SPEC-12B3-018`). |
| E-131 | `sale_authorized` hanya mengizinkan 7 `reason_code` penjualan dari RFC §10.2 (`DISCOUNT_OVER_THRESHOLD`, `OPEN_PRICE_BELOW_MIN`, `ROUNDING_OVER_THRESHOLD`, `CREDIT_LIMIT_EXCEEDED`, `OVERDUE_OVERRIDE`, `NEGATIVE_STOCK_OVERRIDE`, `CONTAINER_LOAN_OVER_THRESHOLD`); 17 `reason_code` non-penjualan ditolak. |
| E-132 | Arah pembanding dan pencocokan fakta `sale_authorized`: `OPEN_PRICE_BELOW_MIN` mewajibkan `observed_value < threshold_value` dan ada baris dengan `unit_price_minor == observed_value`; keenam alasan lain mewajibkan `observed_value > threshold_value`. Selain itu: `DISCOUNT_OVER_THRESHOLD` wajib `observed_value == manual_discount_minor + sum(line_discount_minor) > 0`; `ROUNDING_OVER_THRESHOLD` wajib `rounding_minor > 0` dan `observed_value == rounding_minor`; `CREDIT_LIMIT_EXCEEDED` wajib ada kaki `AR_CREDIT` dan `observed_value >= ar_credit_amount`; `OVERDUE_OVERRIDE` wajib ada kaki `AR_CREDIT`; `CONTAINER_LOAN_OVER_THRESHOLD` wajib ada `customer_id`. |

## Irisan H (lanjutan) — `body.ext.container` pada `sale`/`sale_authorized` (`3B-5`, E-133..E-137)

Status E-133 s.d. E-137: **Diratifikasi pemilik 2026-12-09.**

| ID | Aturan |
|---|---|
| E-133 | `body.ext.container` **OPSIONAL** pada `sale` dan `sale_authorized`; bila hadir wajib memuat `location_id` (`bstr(16)`) dan `containers` (`MapList`, `MIN_CONTAINER_ROWS = 1` s.d. `MAX_CONTAINER_ROWS = 64` baris). `loan_qty_scaled > 0` mewajibkan `sale.customer_id.is_some()`; penegakan ini independen dari aturan `step_up` (`E-130..E-132`). |
| E-134 | `ext.container.location_id` wajib identik dengan `ext.sembako_pack.location_id`; ketidakcocokan ditolak `DomainError::InvalidPosPayload` (mencegah klaim wadah di cabang lain). |
| E-135 | Invarian per baris: `empty_returned_qty_scaled + bought_or_deposit_qty_scaled + loan_qty_scaled == sold_full_qty_scaled` (dua arah: undershoot maupun overshoot ditolak). `container_item_id` tidak boleh kembar antar baris dalam satu penjualan. |
| E-136 | Baris wadah pada `sale` dan `sale_authorized` memakai closed-keys 5 kunci sale (`container_item_id`, `sold_full_qty_scaled`, `empty_returned_qty_scaled`, `bought_or_deposit_qty_scaled`, `loan_qty_scaled`). Field agen `sent_empty_qty_scaled` dan `received_full_qty_scaled` (khusus `supplier_container_exchange`) ditolak di konteks sale. |
| E-137 | `MAX_CONTAINER_ROWS = 64` (lebih ketat dari batas koleksi umum `ADR-0123` = 256) dan `MIN_CONTAINER_ROWS = 1`. Nilai di luar rentang ditolak `DomainError::InvalidPosPayload`. |
| E-138 | Penjualan `sale`/`sale_authorized` schema 2 yang melebihi stok FEFO **diterima** proyektor; `stock_balances.qty` menjadi negatif pada baris sintetis `batch_code = ''` dan `expiry_date = 'infinity'`, dengan `needs_review = true`; `stock_cost_balances.needs_review = true` juga. Analog `E-060`/`E-071` (transfer/adjustment/purchase_return). Proyeksi ulang tidak memotong dua kali karena `projected_events`. |
| E-139 | Menjual item yang punya baris `atago.item_boms` + `item_bom_components` hanya memotong komponen (satu tingkat, tanpa rekursi); item induk tidak dipotong stok fisik maupun HPP-nya. Komponen yang juga beresep diperlakukan sebagai barang biasa (`SPEC-12B1B-002`, `-010`). |
| E-140 | Kebutuhan komponen resep = `base_qty_scaled * component_base_qty_scaled / 10_000`, dibulatkan half-up dengan `i128` (analog `E-110`). Hasil 0 dilewati tanpa galat. |
| E-141 | Pada penjualan schema 2: `track_inventory = false` (jasa) dilewati, tanpa stok/HPP. `is_consignment = true` memotong stok fisik, `stock_cost_balances` tidak disentuh. Baris `catalog_uoms` tidak ditemukan tetap dipotong + `needs_review = true`. Komponen resep yang jasa/konsinyasi/bernomor-seri tetap diproses + `needs_review`. Berbeda dari `stock_assembly` (`E-085`) yang menolak keras, karena penjualan sudah masuk buku besar. |
| E-142 | Nomor seri `IN_STOCK` di cabang yang sama menjadi `SOLD` saat dijual (`SPEC-12B1B-004`). Serial tak dikenal, kembar, sudah `OUT`/`SOLD`, atau salah cabang hanya menandai `needs_review = true` (`E-089` analog). Item wajib serial dengan `serial_numbers` kosong: `needs_review` pada saldo stok. Migrasi `0039` melonggarkan `serial_numbers_status_check` menjadi `IN ('IN_STOCK','OUT','SOLD')`. |
| E-143 | Penjualan schema 2 tidak menambah baris `journal_entries`/`ledger_entries` untuk HPP (`E-128`, `E-129` hanya mengatur `SALES`, `TAX_PAYABLE`, dan kaki bayar). HPP hanya berubah di `stock_cost_balances` (`apply_mac_outbound`). `cashier_catalog_projections.stock_qty` tidak disentuh; tampilan kasir diperbarui di irisan `3I`. |
| E-144 | Kehadiran `body.ext.container` pada `sale`/`sale_authorized` diterima parser (`E-133..E-137`), tetapi proyektor `3C` mengabaikannya sepenuhnya; `stock_balances` item wadah tidak berubah. Pemrosesan wadah di `container_loan_return`/`container_deposit_refund`/`supplier_container_exchange` ada di `3H`. |
| E-145 | Proyeksi `sale_reversal`/`sale_authorized_reversal` yang menargetkan sale schema 2 gagal keras `ProjectorError::InvalidReversalTarget` karena `project_sale_reversal_event` memakai parser schema 1. Stok tidak berubah, tetapi antrean proyeksi berhenti sampai pembatalan schema 2 diimplementasikan di irisan `3E`. Dikunci oleh tes `reversal_of_schema_two_sale_is_rejected_and_blocks_queue_until_3e`. |
| E-146 | Worker proyektor membedakan sale lewat `is_sale_v2_event`: schema 1 memakai `project_sale_event` (jalur lama, tidak berubah); schema 2 `sale`/`sale_authorized` memakai `project_sale_v2_event`. Schema selain 1 dan 2 ditolak `ProjectorError::MalformedEventPayload`. |

Bukti: `crates/atago-core/tests/sale_v2_container_contract.rs` (17 kasus), `scripts/mut_12b3_3b5_container.sh` (10 dari 10 mutan KILLED), dan `scripts/gates.sh` (13 dari 13 gerbang lulus).

## Irisan I — alokasi stok penjualan schema 2 dan keputusan pembatalan/retur (12B-3, migrasi 0040)

Status E-147 s.d. E-156: **Diratifikasi pemilik 2026-12-09**. E-147..E-152 dijaga 14 tes E2E `sale_v2_allocation_*`, 5 tes unit `sale_allocation::tests`, dan mutan A01-A11 + W01-W06 100% KILLED (`scripts/mut_12b3_3e1a_allocation.sh`). E-153..E-156 adalah keputusan pemilik untuk irisan `3E-1b`..`3E-3` dan belum dikodekan.

| ID | Aturan |
|---|---|
| E-147 | Proyeksi `sale`/`sale_authorized` schema 2 mencatat satu baris `atago.sale_stock_allocations` per irisan batch FEFO per baris penjualan, dalam transaksi yang sama dengan penjualan. Kunci: `(tenant_id, sale_event_id, line_no, item_id, batch_code, expiry_date)`. Tabel append-only, RLS `FORCE`, tanpa foreign key, dan tanpa hak apa pun untuk `atago_cashier_reader` dan `atago_api_user` (Zero-HPP). Barang resep hanya mencatat komponen. |
| E-148 | Modal yang diambil dibagi ke irisan proporsional menurut jumlah, dibulatkan half-up. Irisan terakhir menerima sisa dan tidak ada bagian yang melebihi sisa, sehingga jumlah bagian persis sama dengan modal yang diambil dari `stock_cost_balances`. Irisan berkunci `(batch_code, expiry_date)` sama digabung dulu: jumlah dijumlahkan dan `needs_review` di-OR. |
| E-149 | `costed = false` dan `cost_minor = 0` hanya untuk barang konsinyasi. Katalog hilang: `costed = true`, modal dicatat, `needs_review = true`. Jasa (tidak dilacak) tidak punya baris. CHECK database: `costed OR cost_minor = 0`. |
| E-150 | `line_no` adalah indeks nol baris dalam `body.lines` penjualan, sehingga baris barang kembar (E-126) tidak bertabrakan. |
| E-151 | Penjualan yang diproyeksikan sebelum migrasi `0040` tidak punya alokasi. Pembatalannya di `3E-1b` memakai baris sintetis `('', 'infinity')` dengan modal rata-rata saat ini dan `needs_review = true`. |
| E-152 | Koreksi E-145 dan `SPEC-12B3-032`: nama tipe `sale_authorized_reversal` tidak ada di kode maupun kontrak. Pembatalan penjualan `sale_authorized` adalah `sale_reversal` dengan induk bertipe `sale_authorized`. Kode lama menolak induk selain `sale`, jadi `3E-1b` harus menerima induk `sale_authorized` schema 2. |
| E-153 | (`3E-1b`, keputusan D2) Pembatalan penjualan berresep memakai resep saat ini, bukan resep saat jual. `needs_review` bila resep berbeda atau hilang. Jasa dilewati, konsinyasi hanya stok fisik, dan serial `SOLD` kembali `IN_STOCK`. |
| E-154 | (`3E-1b`, keputusan D3) Hanya induk yang tidak ada atau bukan penjualan yang ditolak keras. Anomali lain ditandai `needs_review`. Induk yang sudah `REVERSED` tetap `DuplicateReversal`. |
| E-155 | (`3E-2`, keputusan D5) `sales_return` tidak punya ambang nilai: selalu `step_up` Required (kontrak §10.4). Menutup `SPEC-12B3-012`. |
| E-156 | (`3E-1b`/`3E-3`, keputusan D6) Pembatalan induk yang sudah diretur sebagian ditandai `needs_review` dan dicatat sebagai batas yang diketahui. Tabel pelacak retur (keputusan D4) dan penyegelannya diputuskan bersama V6. |

## Irisan J — pembatalan penuh penjualan schema 2 (12B-3, irisan 3E-1b)

Status E-157 s.d. E-163: **Diratifikasi pemilik 2026-12-09** (`ADR-0160`). E-157..E-161 dijaga 17 tes E2E baru, 3 tes unit `sale_restore::tests`, dan 21 mutan 100% KILLED (`scripts/mut_12b3_3e1b_reversal.sh`). E-162 dan E-163 adalah batas yang diketahui. Tidak ada aturan yang sudah diratifikasi diubah: E-153 disempurnakan oleh E-157, bukan diganti.

| ID | Aturan |
|---|---|
| E-157 | Menyempurnakan E-153. Pembatalan penjualan schema 2 memakai catatan `sale_stock_allocations` bila ada: tiap irisan kembali ke `(batch_code, expiry_date)` asal. Resep saat ini dipakai hanya sebagai cadangan untuk penjualan tanpa alokasi. |
| E-158 | Cadangan ditentukan per baris penjualan, bukan per penjualan. Tanpa alokasi, `expand_line` dan `lookup_tracking` dijalankan: barang tidak dilacak dilewati, konsinyasi hanya stok fisik, barang dilacak masuk ke slot sintetis `('', 'infinity')`. Baris jasa tidak membuat baris stok. |
| E-159 | Jalur alokasi menambahkan ke HPP jumlah dan `cost_minor` irisan `costed` lewat `apply_mac_inbound`, lalu rata-rata dihitung ulang. Jalur cadangan memakai modal rata-rata saat ini (half-up). `needs_review` mengikuti irisan alokasi atau cadangan (cadangan selalu menyala) dan tidak pernah dihapus. |
| E-160 | Serial: `SOLD` kembali `IN_STOCK` di lokasi penjualan. Status atau lokasi yang tidak cocok menandai `needs_review`. Serial tanpa baris dilewati karena tidak ada yang dipulihkan. |
| E-161 | Menutup E-145. Pembatalan induk `sale` atau `sale_authorized` schema 2 lolos dan tidak lagi menahan antrean. Jalur dipilih dari schema induk di `append_only_ledger`. Induk schema 1, tidak ada, atau tidak bisa di-decode tetap lewat fungsi lama tanpa perubahan. `cashier_catalog_projections` tidak disentuh (E-143). |
| E-162 | Klarifikasi E-154: induk `REVERSED` memang berarti `DuplicateReversal`, tetapi di E2E pembatalan kedua ditolak lebih dulu oleh constraint `uq_ledger_single_reversal_per_parent`. Cabang `DuplicateReversal` di `lock_parent` adalah pertahanan berlapis, tidak terjangkau E2E, tidak dijadikan target mutan, dan tidak diklaim teruji. |
| E-163 | Pembatalan induk yang sudah diretur sebagian (E-156) belum teruji di `3E-1b` karena `sales_return` belum ada. Tesnya dijadwalkan di `3E-3`. |

## Irisan K — retur parsial penjualan di `atago-core` (`sales_return`, irisan 3E-2)

Status E-164 s.d. E-168: **Diratifikasi pemilik 2026-12-10**. Dijaga oleh 7 tes kontrak `sales_return_contract.rs`, 9 dari 9 mutan KILLED (`scripts/mut_12b3_3e2_sales_return.sh`), `scripts/gates.sh` 13/13, dan `atago-sim`.

| ID | Aturan |
|---|---|
| E-164 | `sales_return` (`schema = 1`, `OfflinePos`, `JournalPolicy::Required`, `StepUpPolicy::Required`) wajib membawa `body.ext.returns` (kunci tertutup: `return_id`, `location_id`, `original_sale_event_id`, `refund_method_code`, `customer_id` opsional, `lines`) dan `body.ext.step_up`. Seluruh ID 16-byte (`return_id`, `location_id`, `original_sale_event_id`, `customer_id` jika diisi, `item_id`) tidak boleh seluruh byte-nya nol; `customer_id` wajib ada bila `refund_method_code` adalah `"AR_CREDIT"` atau `"CUSTOMER_ADVANCE"`. |
| E-165 | Batas baris `MAX_RETURN_LINES = 256` (`ADR-0123`). Baris `(item_id, uom_code)` kembar dalam satu dokumen retur **diizinkan** (selaras `E-126`). `serial_numbers` bersifat opsional baik saat `restock = 1` maupun `restock = 0` dengan aturan keunikan lintas dokumen dan kelipatan `INVENTORY_QTY_SCALE` (`E-125`). Total `sum(lines.refund_minor)` wajib `1..=MAX_AMOUNT_MINOR` (dijumlahkan dengan `u128`). |
| E-166 | Melengkapi `E-155`: `body.ext.step_up` pada `sales_return` wajib memakai `reason_code = "SALES_RETURN"`, `threshold_value = 0`, dan `observed_value == total_refund_minor` (`> 0`). |
| E-167 | Pencocokan `body.entries` `sales_return`: sisi `CREDIT` tepat 1 baris pada akun pemetaan `refund_method_code` (`"CASH"` -> `CASH_DRAWER`, `"BANK_TRANSFER"` -> `BANK_TRANSFER`, `"AR_CREDIT"` -> `AR_RECEIVABLE`, `"CUSTOMER_ADVANCE"` -> `CUSTOMER_ADVANCE_LIABILITY`) bernilai `total_refund_minor`; sisi `DEBIT` wajib 1 baris `SALES_RETURN` (`> 0`) plus opsional 1 baris `TAX_PAYABLE` (`> 0`), dengan jumlah `DEBIT` tepat `== total_refund_minor`. |
| E-168 | Batas yang diketahui (`3E-2`): `register_sales_return_type` sudah tersedia di `atago-core`, namun penyambungan ke `atago-admit`/`atago-sim` dan validasi proporsi `TAX_PAYABLE` terhadap faktur induk ditunda ke `3E-3` / `3I`. |

## Irisan L — proyeksi retur parsial penjualan (`sales_return`, irisan 3E-3)

Status E-169 s.d. E-174: **Implementasi Opsi A selesai di `3E-3`, menunggu verifikasi lokal** (`db_sales_return.rs`, `scripts/test_db_roles.sh`, `scripts/mut_12b3_3e3_sales_return.sh`, `scripts/gates.sh`). E-174 menggantikan bagian penolakan keras pada E-170 dan E-171.

| ID | Aturan |
|---|---|
| E-169 | Migrasi `0041` menambah tabel `atago.sales_return_lines` (append-only dengan trigger `forbid_epoch_append_only_mutation`, `ENABLE` + `FORCE ROW LEVEL SECURITY` `tenant_isolation`, Zero-HPP `REVOKE ALL` dari `atago_cashier_reader, PUBLIC`) untuk melacak setiap baris `sales_return` yang diproyeksikan (`SPEC-12B3-038`). |
| E-170 | *Digantikan oleh E-174* (semula menolak induk hilang/`REVERSED` dengan `InvalidReversalTarget`). |
| E-171 | *Digantikan oleh E-174* (semula menolak kelebihan kumulatif `TAX_PAYABLE` dengan `JournalEntriesMismatch`). |
| E-172 | Saat `restock = true` pada induk `Active` atau `Missing`, stok dan HPP MAC (`apply_mac_inbound`) dipulihkan proporsional dari `sale_stock_allocations` induk (atau jalur cadangan `('', 'infinity')` dengan `needs_review = true`), termasuk ekspansi BOM/resep dan pengecualian MAC untuk konsinyasi serta jasa tidak dilacak. Saat `restock = false` (atau induk `Reversed`/`NonSchema2`), stok dan HPP MAC tidak disentuh. |
| E-173 | `serial_numbers` pada `sales_return` (`serial_writer.rs::project_sales_return_serials`) untuk induk `Active`/`Missing` bertransisi ke `IN_STOCK` (`restock = true`) atau `OUT` (`restock = false`); serial tidak dikenal, bukan `SOLD`, salah cabang, atau induk `Missing` (`force_review = true`) ditandai `needs_review = true`. Menutup `E-156`/`E-163`/`SPEC-12B3-038`: `sale_reversal_v2` menandai `needs_review = true` bila induk sudah pernah diretur sebagian; `register_sales_return_type` disambungkan di `atago-admit` dan `atago-sim`. |
| E-174 | **Keputusan Opsi A (ratifikasi pemilik untuk irisan 3E-3):** Proyektor `sales_return` tetap memvalidasi keras struktur payload (`MalformedEventPayload`), pencocokan 1:1 `body.entries` terhadap `ledger_entries` (`JournalEntriesMismatch`), dan galat basis data. Selain itu: **(H1)** induk belum terproyeksi (`Missing`) tetap diproyeksikan dengan `needs_review = true`, pemulihan cadangan saat `restock = true`, dan `force_review = true` pada serial (`SPEC-12B3-041`); **(H2 & NonSchema2)** induk sudah `REVERSED` atau bukan `sale`/`sale_authorized` schema 2 dicatat di `sales_return_lines` (`needs_review = true`) dan `projected_events` (`ACTIVE`) tanpa memulihkan stok/HPP maupun mengubah `serial_numbers` (`SPEC-12B3-041`, `-042`); **(H3)** kumulatif debit `TAX_PAYABLE` melebihi `tax_minor` induk tetap diproyeksikan dengan `needs_review = true` (`SPEC-12B3-043`). |

## Irisan M — kebijakan kredit pelanggan & uang muka di `atago-core` (irisan 3F-α)

Status E-175 s.d. E-177: **Diratifikasi pemilik 2026-12-12** (`ADR-0166`, commit kode `7a56af3`). Dijaga oleh 8 tes kontrak baru (`customer_credit_policy_upsert_contract.rs` 4/4, `customer_deposit_in_contract.rs` 4/4) dan `scripts/gates.sh` 13/13.

| ID | Aturan |
|---|---|
| E-175 | (`3F-α`, `ADR-0166` D9a, D10) `customer_credit_policy_upsert` (`schema = 1`, `StrictLww`, `JournalPolicy::Forbidden`, `StepUpPolicy::Required`) memakai `body.ext.ar_credit` berkunci tertutup (`customer_id`, `price_tier_code`, `credit_limit_minor`, `warning_threshold_bps`, `max_container_loan_scaled`, `credit_status`) dan `body.ext.step_up` (`reason_code = "CUSTOMER_POLICY"`, `threshold_value = 0`, `observed_value == credit_limit_minor`). `actor_id` dan `customer_id` wajib bukan nol; `price_tier_code` terbuka 1–32 byte UTF-8 non-kosong tanpa karakter kontrol; `credit_limit_minor` boleh `0` hingga `MAX_AMOUNT_MINOR`; `warning_threshold_bps <= 10_000`; `max_container_loan_scaled <= MAX_AMOUNT_MINOR`; `credit_status` hanya `"ACTIVE"` atau `"BLOCKED"`. Kunci `body.entries` dan kunci PII ditolak. |
| E-176 | (`3F-α`, `ADR-0166` D4a) `customer_deposit_in` (`schema = 1`, `OfflinePos`, `JournalPolicy::Required`, `StepUpPolicy::NotRequired`) memakai `body.ext.ar_credit` berkunci tertutup (`customer_id`, `location_id`, `amount_minor`, `method_code`, `note` opsional 0–256 byte tanpa karakter kontrol) dan melarang `body.ext.step_up`. `actor_id`, `customer_id`, `location_id` wajib bukan nol; `amount_minor` dalam `1..=MAX_AMOUNT_MINOR`; `method_code` hanya `"CASH"` → `CASH_DRAWER`, `"BANK_QRIS"` → `BANK_QRIS`, atau `"BANK_TRANSFER"` → `BANK_TRANSFER`. Jurnal wajib tepat 2 baris bernilai `amount_minor`: `DEBIT <akun metode>` dan `CREDIT CUSTOMER_ADVANCE_LIABILITY`. |
| E-177 | Batas yang diketahui (`3F-α`): `register_3f_types` belum disambungkan ke `atago-admit` maupun `atago-sim` hingga proyektor `3F` tersedia; `debt_settlement`, `ap_settlement`, `ar_ap_adjustment`, penutupan `SPEC-12B3-010`, migrasi `0042`/`0043`, dan proyektor Opsi A dijadwalkan pada irisan `3F-β` s.d. `3F-ε`. |

## Irisan N — pelunasan piutang, utang pemasok, & penyesuaian AR/AP di `atago-core` (irisan 3F-β)

Status E-178 s.d. E-182: **Diratifikasi pemilik 2026-12-12/13** (`ADR-0166`, commit kode `93ce9ab`). Dijaga oleh 11 tes kontrak baru (`debt_settlement_and_fifo_contract.rs` 5/5, `ap_settlement_contract.rs` 3/3, `ar_ap_adjustment_contract.rs` 3/3) dan `scripts/gates.sh` 13/13.

| ID | Aturan |
|---|---|
| E-178 | (`3F-β`, `ADR-0166` D1–D3, D5, inti `SPEC-12B3-010`) Modul murni `ar_allocation` menetapkan urutan alokasi FIFO deterministik `(occurred_at_us ASC, sale_event_id ASC)` bytewise tanpa bergantung urutan masukan. Pada `FIFO_OLDEST_FIRST`, hanya faktur `Open` dengan `remaining_minor > 0` yang dialokasikan; sisa dana melebihi total piutang terbuka menjadi `unapplied_minor` dengan `needs_review = true`. Pada `SPECIFIC_INVOICES`, daftar target wajib `1..=64` (`MAX_SETTLEMENT_INVOICES`) dengan `sale_event_id` unik bukan nol, `allocated_minor > 0`, dan `sum(allocated_minor) == ar_minor`; target yang belum terproyeksi, sudah `Settled`/`Reversed`, atau melampaui sisa faktur dicatat sebagai kelebihan `unapplied_minor` dengan `needs_review = true` (Opsi A). |
| E-179 | (`3F-β`, `ADR-0166` D3–D5) `debt_settlement` (`schema = 1`, `OfflinePos`, `JournalPolicy::Required`, `StepUpPolicy::NotRequired`) memakai `body.ext.ar_credit` berkunci tertutup (`settlement_id`, `customer_id`, `location_id`, `paid_minor`, `method_code`, `allocation_mode`, `allow_advance_credit`, opsional `allocations` & `note`) dan melarang `body.ext.step_up`. `allocations` wajib hadir (`1..=64`) hanya saat `allocation_mode = "SPECIFIC_INVOICES"` dan wajib absen/kosong saat `"FIFO_OLDEST_FIRST"`. Jurnal wajib `DEBIT <akun metode>` sebesar `paid_minor`, `CREDIT AR_RECEIVABLE` (`ar_minor >= 1`), ditambah opsional `CREDIT CUSTOMER_ADVANCE_LIABILITY` (`advance_minor >= 1`, hanya sah bila `allow_advance_credit = 1`) dengan `ar_minor + advance_minor == paid_minor`; titipan uang muka murni tanpa bagian AR ditolak (wajib `customer_deposit_in`). |
| E-180 | (`3F-β`, `ADR-0166` D8, D9a, D13) `ap_settlement` (`schema = 1`, `OfflinePos`, `JournalPolicy::Required`, `StepUpPolicy::Required`) memakai `body.ext.ar_credit` berkunci tertutup (`settlement_id`, `supplier_id`, `location_id`, `liability_type`, `paid_minor`, `method_code`, opsional `external_ref` 0–128 byte & `note` 0–256 byte) dan `body.ext.step_up` (`reason_code = "AP_SETTLEMENT"`, `threshold_value = 0`, `observed_value == paid_minor`). `liability_type` hanya `"AP_SUPPLIER"` atau `"AP_CONSIGNMENT"`; `method_code` hanya `"CASH"` (`CASH_DRAWER`) atau `"BANK_TRANSFER"` (`BANK_TRANSFER`). Jurnal wajib tepat 2 baris bernilai `paid_minor`: `DEBIT <akun liability_type>` dan `CREDIT <akun method_code>`. |
| E-181 | (`3F-β`, `ADR-0166` D9, D9a, `note A`) `ar_ap_adjustment` (`schema = 1`, `OfflinePos`, `JournalPolicy::Required`, `StepUpPolicy::Required`) memakai `body.ext.ar_credit` berkunci tertutup (`adjustment_id`, `party_type`, `party_id`, `location_id`, `reason_code`, `amount_minor`, `note`) dan `body.ext.step_up` (`reason_code = "AR_AP_ADJUSTMENT"`, `threshold_value = 0`, `observed_value == amount_minor`). `note` bersifat **wajib** (`1..=256` byte UTF-8 non-kosong tanpa karakter kontrol). Pemetaan akun tertutup: `CUSTOMER_AR` + (`BAD_DEBT_WRITE_OFF` atau `SETTLEMENT_ROUNDING_WAIVER`) → `DEBIT BAD_DEBT_EXPENSE / CREDIT AR_RECEIVABLE`; `SUPPLIER_AP` + `SUPPLIER_REBATE` → `DEBIT AP_SUPPLIER / CREDIT OTHER_INCOME`; seluruh kombinasi lain ditolak. |
| E-182 | Batas yang diketahui (`3F-β`): `register_3f_types` kini mendaftarkan seluruh 5 tipe event `3F` di `atago-core`, namun penyambungan ke `atago-admit`/`atago-sim`, migrasi SQL `0042`/`0043`, proyektor Opsi A, uji peran DB (`scripts/test_db_roles.sh`), dan penutupan penuh `SPEC-12B3-010` di `docs/spec-todo.md` dijadwalkan pada irisan `3F-γ` s.d. `3F-ε`. |

## Irisan O — migrasi `0042` & proyektor kebijakan kredit/uang muka (irisan 3F-γ)

Status E-183 s.d. E-186: **Diratifikasi pemilik 2026-12-13** (`ADR-0166`, commit kode `a078188`). Dijaga oleh `db_ar_credit_gamma.rs` (`4/4` PG18 E2E + `1` uji unit dalam `13/13` suite `scripts/test_db_projector.sh`), `scripts/test_db_roles.sh`, dan `scripts/gates.sh` 13/13.

| ID | Aturan |
|---|---|
| E-183 | (`3F-γ`, `ADR-0166` D7, D8, D10, D12) Migrasi `0042_fase12b3f_customer_credit_and_ap.sql` menambahkan empat tabel: `atago.customer_credit_policies`, `atago.customer_advance_balances`, `atago.customer_advance_movements` (*append-only*), dan `atago.supplier_ap_settlements` (*append-only*). Seluruhnya wajib `ENABLE + FORCE ROW LEVEL SECURITY` (`tenant_isolation`), kedua tabel *append-only* dilindungi pemicu `forbid_epoch_append_only_mutation`, serta seluruh hak dicabut (`REVOKE ALL`) dari `atago_cashier_reader` dan `PUBLIC` (diverifikasi penolakan runtime `42501` di `scripts/test_db_roles.sh`). |
| E-184 | (`3F-γ`, `ADR-0166` D7, D10, D13) Proyektor `customer_credit_policy_upsert` menerapkan resolusi LWW deterministik via `master_writer::plan` (`win_occurred_at_us`, `win_actor_id`, `win_event_id`) dengan `actor_id` dari `open_ar_credit_ext`. Proyektor `customer_deposit_in` memverifikasi payload dan kecocokan jurnal 1:1 (`verify_ledger_entries_match`), memperbarui saldo kumulatif `customer_advance_balances`, serta mencatat riwayat `customer_advance_movements` tanpa mengubah `atago.treasury_account_balances` (`0037`) sehingga segel Checkpoint V5 tetap utuh. |
| E-185 | (`3F-γ`, `ADR-0166` D7) Tipe event `3F` yang dikenali `is_ar_credit_event_type` diarahkan ke `ar_credit_writer::project_ar_credit_event` dan ditolak oleh jalur pembatalan jurnal umum (`project_general_journal_event`). Helper `adjust_customer_advance_balance` menandai `needs_review = true` (latch satu arah) apabila saldo uang muka pelanggan menjadi negatif. |
| E-186 | Batas yang diketahui (`3F-γ`): `atago.supplier_ap_settlements` belum diisi hingga `3F-ε`; migrasi `0043` (faktur terbuka & alokasi), kait `sale`/`sales_return`/`sale_reversal` (`D6`), proyektor `debt_settlement` Opsi A (`3F-δ`), proyektor `ap_settlement`/`ar_ap_adjustment`, penyambungan `register_3f_types` ke `atago-admit`/`atago-sim`, dan penutupan penuh `SPEC-12B3-010` di `docs/spec-todo.md` dijadwalkan pada irisan `3F-δ` dan `3F-ε`. |

## Irisan P — migrasi `0043`, kait penjualan/retur/pembatalan, & proyektor `debt_settlement` Opsi A (irisan 3F-δ)

Status E-187 s.d. E-190: **Diratifikasi pemilik 2026-12-13** (`ADR-0166`, commit kode `32bf323`). Dijaga oleh `db_ar_credit_delta.rs` (`4/4` PG18 E2E skenario normal & abnormal A1–A5/B1–B4 + `1` uji unit dalam `14/14` suite `scripts/test_db_projector.sh`), `scripts/test_db_roles.sh`, dan `scripts/gates.sh` 13/13.

| ID | Aturan |
|---|---|
| E-187 | (`3F-δ`, `ADR-0166` D1–D5, D12) Migrasi `0043_fase12b3f_ar_open_invoices_and_allocations.sql` menambahkan tiga tabel: `atago.ar_open_invoices`, `atago.ar_settlements` (*append-only*), dan `atago.ar_settlement_allocations` (*append-only*). Seluruhnya wajib `ENABLE + FORCE ROW LEVEL SECURITY` (`tenant_isolation`), kedua tabel *append-only* dilindungi pemicu `forbid_epoch_append_only_mutation`, dijaga 9 *CHECK constraint* integritas (status-saldo faktur, pemisahan `paid_minor` & `ar_minor`, serta `unapplied_minor > 0 -> needs_review = true`), dan seluruh hak dicabut (`REVOKE ALL`) dari `atago_cashier_reader` dan `PUBLIC` (diverifikasi `42501` di `scripts/test_db_roles.sh`). |
| E-188 | (`3F-δ`, `ADR-0166` D6, D7) Kait `ar_invoice_writer.rs` pada `sale`/`sale_authorized` schema 2 membuka baris `ar_open_invoices` saat ada leg `AR_RECEIVABLE` serta mengurangi `customer_advance_balances` (+ catat `customer_advance_movements`, latch `needs_review = true` bila negatif) saat ada leg `CUSTOMER_ADVANCE_LIABILITY`. Kait pada `sales_return` mengurangi `remaining_minor` faktur (menjepit ke `0` dengan `needs_review = true` bila retur melampaui sisa, atau membuka review bila faktur induk absen/sudah `REVERSED`) dan mengembalikan saldo uang muka saat refund ke uang muka. Kait pada `sale_reversal` schema 2 membalik status faktur menjadi `REVERSED` dengan `remaining_minor = 0` dan menandai `needs_review = true` bila faktur telah menerima alokasi sebagian/lunas. |
| E-189 | (`3F-δ`, `ADR-0166` D1–D5, D7, D13) Proyektor `debt_settlement` Opsi A (`project_debt_settlement`) memverifikasi payload dan kecocokan jurnal 1:1 (`verify_ledger_entries_match`), mengunci faktur terbuka pelanggan dengan `FOR UPDATE` dalam urutan deterministik `(occurred_at_us ASC, sale_event_id ASC)`, menerapkan `plan_fifo_allocation` atau `plan_specific_allocation`, serta mencatat kelebihan dana maupun target spesifik yang belum terproyeksi/sudah lunas/melampaui sisa sebagai `unapplied_minor` dengan `needs_review = true`. Bagian `advance_minor > 0` menambah `customer_advance_balances` dan `customer_advance_movements`; tabel `atago.treasury_account_balances` (`0037`) tidak disentuh. |
| E-190 | Batas yang diketahui (`3F-δ`): proyektor `ap_settlement` (mengisi `supplier_ap_settlements`) dan `ar_ap_adjustment`, penyambungan `register_3f_types` ke `atago-admit` & `atago-sim`, skenario deterministik `3F` di `atago-sim`, uji mutasi, serta penutupan penuh `ADR-0166`, `SPEC-12B3-010` di `docs/spec-todo.md`, dan butir induk `3F` di `ROADMAP.md` dijadwalkan pada irisan terakhir `3F-ε`. |

## Irisan Q — migrasi `0044`, proyektor `ap_settlement` & `ar_ap_adjustment`, serta sambungan `atago-admit`/`atago-sim` (irisan 3F-ε)

Status E-191 s.d. E-194: **Diratifikasi pemilik 2026-12-13** (`ADR-0166` Diterima penuh, commit kode `ea31a7e`). Dijaga oleh `db_ar_credit_epsilon.rs` (`4/4` PG18 E2E + `1` uji unit dalam `15/15` suite `scripts/test_db_projector.sh`), `scripts/test_db_roles.sh` (`0001..0044`), `tenant_loop_pure.rs` (`10/10`), `sim_all.rs` (Skenario 26 deterministik), dan `scripts/gates.sh` 13/13.

| ID | Aturan |
|---|---|
| E-191 | (`3F-ε`, klarifikasi `E-180`, `ADR-0166` D8, D13) Mengklarifikasi teks `E-180`: untuk `ap_settlement`, `method_code = "CASH"` memetakan akun kredit ke `CASH_VAULT` (bukan `CASH_DRAWER`), sejalan dengan `ap_settlement.rs` (`3F-β`) dan RFC 12B-0 v5 §10.6. Migrasi *append-only* `0044_fase12b3f_supplier_ap_cash_vault_check.sql` mengganti *CHECK constraint* `atago.supplier_ap_settlements.counter_account` menjadi `IN ('CASH_VAULT', 'BANK_TRANSFER', 'OTHER_INCOME')` tanpa mengubah migrasi `0042`; diverifikasi di `scripts/test_db_roles.sh` (`'CASH_DRAWER'` ditolak `23514`, `'CASH_VAULT'` dan `'OTHER_INCOME'` diterima). |
| E-192 | (`3F-ε`, `ADR-0166` D8, D9, D13) Proyektor `ap_settlement` (`AP_SUPPLIER` & `AP_CONSIGNMENT`) dan `ar_ap_adjustment` sisi `SUPPLIER_AP` (`SUPPLIER_REBATE`) memverifikasi payload dan kecocokan jurnal 1:1 (`verify_ledger_entries_match`), menulis baris *append-only* secara idempoten ke `atago.supplier_ap_settlements`, tidak menyentuh `atago.treasury_account_balances` (`0037`) agar segel Checkpoint V5 tetap utuh, serta ditolak dari jalur pembatalan jurnal umum (`InvalidReversalTarget`). |
| E-193 | (`3F-ε`, `ADR-0166` D1, D9) Proyektor `ar_ap_adjustment` sisi `CUSTOMER_AR` (`BAD_DEBT_WRITE_OFF`, `SETTLEMENT_ROUNDING_WAIVER`) memakai ulang jalur alokasi FIFO deterministik `ar_invoice_writer::apply_ar_settlement_allocation` (`FIFO_OLDEST_FIRST`, penguncian `FOR UPDATE` berurutan `(occurred_at_us ASC, sale_event_id ASC)`, `allow_advance_credit = false`, `advance_minor = 0`). Penyesuaian yang melampaui sisa piutang terbuka, tanpa faktur induk (*orphan*), atau setelah `sale_reversal` dicatat pada `unapplied_minor` dengan `needs_review = true` (Opsi A) dan tidak pernah menambah `customer_advance_balances`. |
| E-194 | (`3F-ε`, penutupan `3F` & `SPEC-12B3-010`) `register_3f_types` (5 tipe event `3F`) disambungkan ke `atago-admit` (`build_type_registry`) dan `atago-sim` (`World`, Skenario 26 dengan verifikasi determinisme identik per bit). `SPEC-12B3-010` di `docs/spec-todo.md`, `ADR-0166`, dan butir `3F` pada `ROADMAP.md` resmi ditutup. Batas pasca-`3F` yang tetap di luar ruang lingkup: penyegelan `Checkpoint V6 + MMR` (setelah `3G`/`3H`), tampilan kasir aman (`atago_cashier_reader` tetap `REVOKE ALL`), UI/klien `atago-client-engine`/`atago-ffi` (`3I`), dan siklus wadah tukar (`3G`/`3H`). |

## Irisan R — kontrak siklus wadah tukar & pemecahan jurnal wadah di `atago-core` (irisan 3H-α)

Status E-195 s.d. E-198: **Diratifikasi pemilik 2026-12-13** (`ADR-0167`, commit kode `63f0dc3`). Dijaga oleh 12 tes kontrak baru (`container_3h_contract.rs` 7/7, `sale_v2_container_journal_contract.rs` 5/5) dan `scripts/gates.sh` 13/13.

| ID | Aturan |
|---|---|
| E-195 | (`3H-α`, `ADR-0167` D3) `container_loan_return` (`schema = 1`, `OfflinePos`, `JournalPolicy::Forbidden`, `StepUpPolicy::NotRequired`) memakai `body.ext.container` berkunci tertutup (`return_id`, `customer_id`, `location_id`, `rows[1..=64]` berisi `container_item_id` unik bukan nol & `returned_qty_scaled` dalam `1..=MAX_QTY_SCALED`, `note` opsional `0..=256` byte tanpa karakter kontrol) dan menolak `body.entries`, `body.ext.step_up`, serta kunci PII. |
| E-196 | (`3H-α`, `ADR-0167` D4) `container_deposit_refund` (`schema = 1`, `OfflinePos`, `JournalPolicy::Required`, `StepUpPolicy::Required`) memakai `body.ext.container` berkunci tertutup (`refund_id`, `customer_id` opsional untuk *walk-in*, `location_id`, `method_code` hanya `"CASH"` → `CASH_DRAWER` atau `"BANK_TRANSFER"` → `BANK_TRANSFER`, `rows[1..=64]` berisi `container_item_id` unik bukan nol, `returned_qty_scaled` dalam `1..=MAX_QTY_SCALED`, `refund_minor` dalam `1..=MAX_AMOUNT_MINOR`, `note` opsional) dan `body.ext.step_up` (`reason_code = "DEPOSIT_REFUND"`, `threshold_value = 0`, `observed_value == sum(refund_minor)`). Jurnal wajib tepat 2 baris bernilai total refund: `DEBIT CONTAINER_DEPOSIT` / `CREDIT <akun metode>`. |
| E-197 | (`3H-α`, `ADR-0167` D5) `supplier_container_exchange` (`schema = 1`, `OfflinePos`, `JournalPolicy::Required`, `StepUpPolicy::NotRequired`) memakai `body.ext.container` berkunci tertutup (`exchange_id`, `supplier_id`, `location_id`, `rows[1..=64]` berisi `container_item_id` unik bukan nol, `sent_empty_qty_scaled` dalam `0..=MAX_QTY_SCALED`, `received_full_qty_scaled` dalam `1..=MAX_QTY_SCALED`, `line_cost_minor` dalam `1..=MAX_AMOUNT_MINOR`, `external_ref` opsional `0..=128` byte, `note` opsional `0..=256` byte) dan menolak `body.ext.step_up`. Jurnal memakai `DEBIT INVENTORY` sebesar total `line_cost_minor` melawan `CREDIT` dari `{CASH_DRAWER, CASH_VAULT, AP_SUPPLIER}` (diizinkan *split* tanpa akun ganda). |
| E-198 | (`3H-α`, `ADR-0167` D2) Pada `sale`/`sale_authorized` schema 2, ketika `body.ext.container` hadir dengan `sum(bought_or_deposit_qty_scaled) > 0`, jurnal kredit boleh dipecah ke `SALES` (opsional bila 100% penjualan wadah), `CONTAINER_SALES` (opsional), dan `CONTAINER_DEPOSIT` (opsional) tanpa duplikasi akun selama total ketiganya sama persis dengan `expected_sales_credit_minor`. Ketika `body.ext.container` absen atau `sum(bought_or_deposit_qty_scaled) == 0`, akun `CONTAINER_SALES` dan `CONTAINER_DEPOSIT` wajib ditolak. Batas yang diketahui (`3H-α`): migrasi `0045`, proyektor Opsi A, sambungan `atago-admit`/`atago-sim`, dan penutupan `SPEC-12B3-031` (`E-144`) dijadwalkan pada irisan `3H-β` dan `3H-γ`. |

## Irisan S — migrasi `0045`, proyektor Opsi A wadah tukar, dan kait penjualan/retur/pembatalan (irisan 3H-β)

Status E-199 s.d. E-202: **Diratifikasi pemilik 2026-12-13** (`ADR-0167`, commit kode `2509b66`). Dijaga oleh `db_container.rs` (`4/4` PG18 E2E + `1` uji unit dalam `16/16` suite `scripts/test_db_projector.sh`), `scripts/test_db_roles.sh` (`0001..0045`), dan `scripts/gates.sh` 13/13.

| ID | Aturan |
|---|---|
| E-199 | (`3H-β`, klarifikasi `E-197`, `ADR-0167` D1, D7) Mengklarifikasi teks `E-197`: bidang referensi pemasok pada `supplier_container_exchange` adalah `supplier_ref` opsional `0..=64` byte (sesuai `supplier_container_exchange.rs`). Migrasi *append-only* `0045_fase12b3h_returnable_containers.sql` menambahkan empat tabel (`atago.container_location_balances`, `atago.customer_container_balances`, `atago.supplier_container_balances`, dan `atago.container_movements` *append-only* dengan pemicu `trg_container_movements_immutable`), seluruhnya `ENABLE + FORCE ROW LEVEL SECURITY` (`tenant_isolation`), serta `REVOKE ALL` bagi `atago_cashier_reader`, `atago_api_user`, dan `PUBLIC` (diverifikasi `42501` di `scripts/test_db_roles.sh`). |
| E-200 | (`3H-β`, `ADR-0167` D1, D2, D6) Kait `container_writer::apply_sale_container_hooks` pada `sale`/`sale_authorized` schema 2 mengalokasikan kredit `CONTAINER_DEPOSIT` secara proporsional bilangan bulat atas `bought_or_deposit_qty_scaled` (sisa ke baris terakhir yang memenuhi syarat), memperbarui `container_location_balances` dan (bila `customer_id` hadir dengan delta pinjaman/deposit) `customer_container_balances`, memeriksa `max_container_loan_scaled` atas total `loaned_qty` lintas seluruh `container_item_id` pelanggan, serta mencatat `container_movements` (`customer_id = NULL` untuk *walk-in*). Anomali katalog non-returnable/absen, saldo negatif, atau batas pinjaman terlampaui/absen menyalakan `needs_review = true` (Opsi A) tanpa menyentuh `atago.stock_balances`. |
| E-201 | (`3H-β`, `ADR-0167` D3–D6) Proyektor `container_loan_return`, `container_deposit_refund` (termasuk *walk-in*), dan `supplier_container_exchange` (termasuk *out-of-order* `empty_qty < 0` + latch `needs_review = true`) memverifikasi jurnal 1:1 untuk dua tipe berjurnal, idempoten melalui `projected_events`, tidak menyentuh `atago.treasury_account_balances` (`0037` / Checkpoint V5), dan ditolak dari jalur pembatalan jurnal umum (`InvalidReversalTarget`). Kait `sale_reversal` membalik saldo wadah secara identik per bit dari `container_movements` (menyalakan `needs_review = true` bila ada `sales_return` sebelumnya), sedangkan `sales_return` yang menyentuh `container_item_id` penjualan induk menandai `sales_return_lines.needs_review = true` tanpa mengubah saldo wadah. |
| E-202 | Batas yang diketahui (`3H-β`): penyambungan `register_3h_types` ke `atago-admit` & `atago-sim` (Skenario 27 deterministik), audit akhir, serta penutupan `SPEC-12B3-031` (`E-144`), `ADR-0167`, dan butir induk `3G`/`3H` di `ROADMAP.md` dijadwalkan pada irisan penutup `3H-γ`. |

## Irisan T — sambungan `atago-admit`/`atago-sim` (Skenario 27) & penutupan `3G`/`3H` (irisan 3H-γ)

Status E-203 s.d. E-205: **Diratifikasi pemilik 2026-12-13** (`ADR-0167` Diterima penuh, commit kode `4bf8eed`). Dijaga oleh `tenant_loop_pure.rs` (`11/11`), `sim_all.rs` (Skenario 27 + determinisme bit-identik `4/4`), `scripts/test_db_roles.sh` (`0001..0045`), `scripts/test_db_projector.sh` (`16/16` suite), dan `scripts/gates.sh` `13/13`.

| ID | Aturan |
|---|---|
| E-203 | (`3H-γ`, `ADR-0167`) `register_3h_types` (3 tipe event siklus wadah tukar `schema = 1`) resmi disambungkan ke `atago-admit` (`build_type_registry`) dan `atago-sim` (`World`). Kebijakan skema, waktu (`OfflinePos`), jurnal (`Forbidden` untuk `container_loan_return`; `Required` untuk `container_deposit_refund` & `supplier_container_exchange`), serta *step-up* (`Required` hanya untuk `container_deposit_refund`) terkunci melalui uji murni `tenant_loop_pure.rs`. |
| E-204 | (`3H-γ`, `ADR-0167`) Skenario 27 deterministik (`scenarios_3h.rs::scenario_27_fase12b3h_returnable_containers`) menguji alur normal ketiga tipe wadah (termasuk *split credit* `CASH_VAULT` + `AP_SUPPLIER` dan refund deposit *walk-in* tanpa `customer_id`) serta 5 penegakan kebijakan abnormal (`StepUpRequired`, `UnexpectedJournalRows`, `NoJournalRows`, `Unbalanced`) melalui `admit()` nyata dengan digest BLAKE3 identik per bit pada seed sama dan berbeda antar-seed. |
| E-205 | (`3H-γ`, penutupan `3G`/`3H` & `SPEC-12B3-031`) Menggantikan status penangguhan `E-144`: `body.ext.container` kini diproyeksikan penuh lewat 4 tabel khusus `0045` (`E-195`–`E-204`) tanpa menyentuh `atago.stock_balances` maupun `atago.treasury_account_balances` (`0037` / Checkpoint V5). `SPEC-12B3-031` di `docs/spec-todo.md`, `ADR-0167`, dan butir `3G`/`3H` pada `ROADMAP.md` resmi ditutup. Batas pasca-`3G`/`3H`: penyegelan `Checkpoint V6 + MMR` (`SPEC-12B3-009`), tampilan aman kasir (`REVOKE ALL` tetap berlaku), serta integrasi UI/klien `atago-client-engine`/`atago-ffi` (`3I`). |

## Irisan U — kontrak inti Checkpoint Epoch V6, MMR Peaks, & `daily_account_rollups` (irisan V6-α)

Status E-206 s.d. E-210: **Diratifikasi pemilik 2026-12-13** (`ADR-0168` Diterima penuh, commit kode `02d7599`, ditutup bersama `V6-γ` `0bc2894`). Dijaga oleh `mmr_contract.rs` (`6/6`), `checkpoint_v6_contract.rs` (`7/7`), `checkpoint_v6_golden.rs` (`3/3`), dan `scripts/gates.sh` `13/13`.

| ID | Aturan |
|---|---|
| E-206 | (`V6-α`, `ADR-0168` D1, D2, D3; `SPEC-12B3-009`, `SPEC-12B3-035`) Format byte normatif **Checkpoint Epoch V6** membungkus `base_v5` (32 byte), `mmr_leaf_count` (`u64`), `mmr_root` (32 byte), 7 tabel mutable 12B-3 (`customer_credit_policies`, `customer_advance_balances`, `ar_open_invoices`, `container_location_balances`, `customer_container_balances`, `supplier_container_balances`, `daily_account_rollups`) dalam bentuk baris kanonik terurut `(table_name, key)`, serta pasangan `(row_count, digest)` untuk 7 tabel *append-only* (`sale_stock_allocations`, `sales_return_lines`, `customer_advance_movements`, `supplier_ap_settlements`, `ar_settlements`, `ar_settlement_allocations`, `container_movements`). Awalan hash V6 adalah `"ATAGO_EPOCH_CHECKPOINT_V6:"`; awalan sidik jari streaming tiap tabel *append-only* adalah `"ATAGO_V6_APPEND_TABLE_V1:"` yang menuntut urutan kunci naik ketat dan mengikat `table_name` serta `row_count` di akhir. |
| E-207 | (`V6-α`, `ADR-0168` D4, D5) Akumulator **Merkle Mountain Range (MMR)** atas urutan `event_hash` tenant berurutan `seq` memakai tiga awalan domain terpisah: `"ATAGO_MMR_LEAF_V1:"` (daun), `"ATAGO_MMR_NODE_V1:"` (simpul dalam), dan `"ATAGO_MMR_ROOT_V1:"` (akar atas `leaf_count u64 BE` diikuti puncak gunung tertinggi ke terendah sebanyak tepat `leaf_count.count_ones() <= 64`). Kasus kosong `leaf_count = 0` dikunci secara eksplisit (`peaks = []`, `mmr_peaks = 0 byte`, akar deterministik, bukti inklusi ditolak). Bukti inklusi `O(log N)` diverifikasi secara luring terhadap `(event_hash, leaf_index, leaf_count, siblings, peaks, expected_root)`. |
| E-208 | (`V6-α`, `ADR-0168` D6, D7-B1, D8) Tabel agregat `daily_account_rollups` memakai kunci `(tenant_id, location_id, business_date_utc, account_code)` dengan `business_date_utc` diturunkan murni dari `occurred_at_us` dalam UTC dan penjumlahan `debit_minor`, `credit_minor`, `entry_count` (`i64 >= 0`) berpengecekan *overflow* atomik. Seluruh 19 jalur event berjurnal modern wajib menyertakan `location_id` non-nol (*fail-closed*); khusus 3 jalur lama/umum (`sale` skema 1, `sale_reversal` skema 1, dan event jurnal umum `other_type`) dipetakan ke `LEGACY_UNSCOPED_LOCATION_ID` (`00000000-0000-0000-0000-000000000000`) agar seluruh uji lama tetap berlaku dan kecocokan total auditor `SUM(daily_account_rollups) == SUM(ledger_entries)` tetap eksak 100%. |
| E-209 | (`V6-α`, `ADR-0168` D10; `SPEC-12B3-036`) Kebijakan siklus hidup 7 tabel *append-only* 12B-3 (termasuk `sale_stock_allocations` dan `sales_return_lines`) adalah **tanpa penghapusan fisik** (*no pruning*) agar pemulihan modal/stok pada pembatalan dan retur tetap eksak; pemadatan penyimpanan jangka panjang dilakukan melalui partisi dan `ALTER TABLE ... DETACH PARTITION` pasca-segel V6 + verifikasi auditor pada Gelombang 2 (`ROADMAP.md §4.1`). |
| E-210 | (`V6-α`, `ADR-0168` D12, D13) Empat Vektor Emas independen V6 + MMR (dihitung dari referensi Python + BLAKE3 yang terverifikasi terhadap Vektor Emas V5 beku) dikunci di `crates/atago-core/tests/checkpoint_v6_golden.rs` beserta entri allowlist `hex` di `scripts/secrets_allowlist.txt`. Batas yang diketahui pasca-`V6-α`: migrasi `0046`/`0047` (termasuk `REVOKE ALL` pada `projection_epoch_checkpoint_v6_rows` bagi kasir/API/PUBLIC), proyektor PG18 (transisi V5 → V6 *catch-up* → V6 inkremental), skenario simulator 28, verifikator auditor, serta penutupan `SPEC-12B3-009`/`035`/`036` dijadwalkan pada `V6-β` dan `V6-γ`. |

## Irisan V — migrasi `0046`/`0047` dan proyektor PG18 `daily_account_rollups` & `checkpoint_v6*` (irisan V6-β)

Status E-211 s.d. E-214: **Diratifikasi pemilik 2026-12-13** (`ADR-0168` Diterima penuh, commit kode `443c297`, ditutup bersama `V6-γ` `0bc2894`). Dijaga oleh `scripts/test_db_projector.sh` (`18/18` suite termasuk `db_daily_rollups.rs` `3/3` dan `db_checkpoint_v6.rs` `4/4`), `scripts/test_db_roles.sh` (`0001..0047` lulus penuh), dan `scripts/gates.sh` `13/13`.

| ID | Aturan |
|---|---|
| E-211 | (`V6-β`, `ADR-0168` D6, D8, D11) Migrasi *append-only* `0046_fase12b3_daily_account_rollups.sql` membentuk `atago.daily_account_rollups` berkunci `(tenant_id, location_id, business_date_utc, account_code)` dengan `ENABLE + FORCE ROW LEVEL SECURITY` (`tenant_isolation`), pemicu anti-`DELETE` (`trg_daily_account_rollups_no_delete`, `ERRCODE = 42501`), hak `SELECT, INSERT, UPDATE` bagi `atago_projector`, `SELECT` bagi `atago_owner_reader`/`atago_auditor`, serta `REVOKE ALL` dari `atago_cashier_reader`, `atago_api_user`, dan `PUBLIC` (isolasi HPP). |
| E-212 | (`V6-β`, `ADR-0168` D1–D5, D11, D13; `SPEC-12B3-009`, `SPEC-12B3-035`) Migrasi *append-only* `0047_fase12b3_checkpoint_v6_and_mmr.sql` menambahkan `snapshot_hash_v6`, `mmr_leaf_count`, `mmr_root`, dan `mmr_peaks` pada `atago.projection_epoch_checkpoints` dengan pagar *all-or-none*, kewajiban `snapshot_hash_v5 IS NOT NULL`, serta konsistensi kardinalitas eksak `octet_length(mmr_peaks) = bit_count(mmr_leaf_count::bit(64)) * 32`, membuat `atago.projection_epoch_checkpoint_v6_rows` (`FORCE RLS`, immutable anti-`UPDATE`/`DELETE`, `REVOKE ALL` dari `atago_cashier_reader`, `atago_api_user`, dan `PUBLIC`), serta memasang pemicu `trg_projection_epoch_checkpoints_no_v6_downgrade` yang menolak penyisipan epoch tanpa V6 setelah pernah ada epoch V6 pada `(tenant_id, projector_name)`. |
| E-213 | (`V6-β`, `ADR-0168` D7-B1, D8) `daily_rollup_writer.rs` yang disambungkan atomik di `worker.rs` dalam transaksi yang sama dengan `projected_events` mengekstrak `location_id` non-nol secara *fail-closed* dari `body.ext.<ns>.location_id` (atau induk skema 2 untuk `sale_reversal`) bagi seluruh jalur berjurnal modern, dan memetakan khusus 3 jalur lama/umum (`sale` skema 1, `sale_reversal` induk skema 1, dan event jurnal umum `other_type`) ke `LEGACY_UNSCOPED_LOCATION_ID`. Kegagalan pada satu event membatalkan seluruh batch secara atomik sehingga `SUM(daily_account_rollups) == SUM(ledger_entries)` selalu terjaga. |
| E-214 | (`V6-β`, `ADR-0168` D2–D5, D13) `checkpoint_v6_seal.rs` mendukung tenant kosong (`mmr_leaf_count = 0`, `mmr_peaks = []`), transisi V5 → V6 pertama dengan *catch-up* MMR penuh dari `seq > 0` hingga `last_server_seq`, serta V6 → V6 berikutnya secara inkremental dari puncak epoch sebelumnya (identik dengan hitung ulang penuh), sambil menghitung digest streaming 7 tabel *append-only* terfilter `append_only_ledger.seq <= last_server_seq` dan memverifikasi ulang seluruh lapisan saat `load_latest_epoch_checkpoint_v6` sehingga pemalsuan tabel mutable, tabel *append-only*, maupun MMR langsung ditolak (`CheckpointIntegrityViolation`). |

## Irisan W — perbaikan `test_db_roles.sh`, Skenario 28 (`atago-sim`), verifikator `atago-auditor` V6 + MMR, & penutupan penuh `V6 + MMR` (irisan V6-γ)

Status E-215 s.d. E-218: **Diratifikasi pemilik 2026-12-13** (`ADR-0168` Diterima penuh, commit kode `0bc2894`). Dijaga oleh `scripts/test_db_roles.sh` (`0001..0047` lulus penuh via `sudo -v`), `sim_all.rs` (`5/5` termasuk Skenario 28 & determinisme bit-identik), `tenant_loop_pure.rs` (`11/11`), `scripts/test_db_auditor.sh` (termasuk `checkpoint_v6_pure` `3/3` & `db_checkpoint_v6_auditor` `1/1`), `scripts/test_db_projector.sh` (`18/18` suite), dan `scripts/gates.sh` `13/13`.

| ID | Aturan |
|---|---|
| E-215 | (`V6-γ`, `ADR-0168` D13) Pengujian migrasi `0047` di `scripts/test_db_roles.sh` wajib menyetel sesi tenant aktif (`SET LOCAL app.current_session_id = '${SESSION_T1}'`) dan koordinat `frontier_us`/`sealed_at_us` yang mematuhi `validate_projection_epoch_checkpoint()` agar seluruh uji `CHECK` (`23514`), pemicu larangan turun versi (`forbid_checkpoint_v6_downgrade`), serta pemicu immutable (`UPDATE`/`DELETE` → `42501`) pada `atago.projection_epoch_checkpoint_v6_rows` benar-benar menguji targetnya dan lulus penuh (`0001..0047`). |
| E-216 | (`V6-γ`, `ADR-0168` D4, D6, D7-B1) Skenario 28 deterministik (`crates/atago-sim/src/scenarios_v6.rs::scenario_28_fase12b3_v6_mmr_and_daily_rollups`) memverifikasi akumulator MMR penuh vs inkremental, bukti inklusi luring seluruh daun, serta rekonsiliasi `daily_account_rollups == ledger_entries` melintasi jalur lama `D7-B1` (`LEGACY_UNSCOPED_LOCATION_ID`), pembatalan (*void*), jalur modern 3H berjurnal & non-jurnal, dua cabang berbeda, dan dua tanggal UTC berbeda dengan digest bit-identik pada seed sama dan berbeda antar-seed. |
| E-217 | (`V6-γ`, `ADR-0168` D1–D5, D13) `atago-auditor` (`checkpoint_v6_verify.rs`, `checkpoint_v6_db.rs`, `db.rs`, `main.rs`) memverifikasi seluruh epoch V6 dalam transaksi `REPEATABLE READ` read-only (`atago_auditor` + `FORCE RLS`): menghitung ulang MMR dari `append_only_ledger` (`seq <= last_server_seq`), memverifikasi `mmr_leaf_count`/`mmr_root`/`mmr_peaks`, memverifikasi `snapshot_hash_v6` atas `snapshot_hash_v5` + 7 tabel mutable + digest streaming 7 tabel *append-only* (`<= last_server_seq`), menolak downgrade V6 → V5, dan menegakkan kecocokan eksak `SUM(daily_account_rollups) == SUM(ledger_entries)` secara *fail-closed* (teruji murni & PG18 E2E lewat `scripts/test_db_auditor.sh`). |
| E-218 | (`V6-γ`, penutupan `V6 + MMR`) `ADR-0168` resmi berstatus **Diterima penuh**; utang spesifikasi `SPEC-12B3-009`, `SPEC-12B3-035`, dan `SPEC-12B3-036` di `docs/spec-todo.md` serta butir `V6 + MMR` di `ROADMAP.md §2.2` resmi ditutup. Ekspor bukti inklusi MMR via CLI dan arsip dingin S3 WORM Parquet (`ALTER TABLE ... DETACH PARTITION`) tetap berada pada cakupan Gelombang 2 (`ROADMAP.md §4.1` `S4`). |

## Irisan X — ergonomi klien lokal, `parked_carts`, diagnostik operasional, & ratifikasi `order_label` (irisan 3I-α)

Status E-219 s.d. E-221: **Diratifikasi pemilik 2026-12-14** (`ADR-0169`, commit kode `3b728ec`). Dijaga oleh `parked_carts.rs` (`2/2` uji integrasi SQLCipher), `fase12b3i_alpha_ergonomics.rs` (`7/7` uji integrasi mesin klien), dan `scripts/gates.sh` `13/13`.

| ID | Aturan |
|---|---|
| E-219 | (`3I-α`, `ADR-0169` D7; menutup `SPEC-12B3-015`) Panjang `order_label` pada `sale`/`sale_authorized` schema 2 dan label `parked_carts` dikunci maksimal `64` byte UTF-8 (`MAX_ORDER_LABEL_BYTES = 64`), boleh kosong, dan menolak seluruh karakter kontrol. |
| E-220 | (`3I-α`, `ADR-0169` D3; `SAD §6.2 Butir 5`) Tabel SQLCipher lokal `parked_carts` (`CREATE TABLE IF NOT EXISTS`, idempoten untuk upgrade vault lama) dikunci pada `(tenant_id, actor_id, cart_id)` dengan 1 slot otomatis `AUTO_IDLE` dan maksimal `16` slot manual `MANUAL` (`open bill`), diserialkan dengan CBOR deterministik. Saat *idle lock* 5 menit, kunci kriptografi dihapus dari RAM dan tampilan terkunci mengosongkan `cart`/`parked_carts`; saat kasir yang sama membuka kunci kembali, keranjang otomatis dipulihkan utuh. Pada `ShiftChange`, keranjang otomatis dibersihkan dan keranjang kasir sebelumnya tidak pernah terbuka ke kasir lain; pada `PinWipe`, akses terputus permanen bersama DEK vault. |
| E-221 | (`3I-α`, `ADR-0169` D4; `SAD §6.2 Butir 5`) Empat status teknis internal (`NEEDS_RECOVERY`/`DEVICE_CHAIN_GAP`, `QUARANTINE`, `PENDING_CAUSAL`, `oversell_flag`) dipetakan terpusat di `atago-client-engine::diagnostics` ke `OperationalAlertView` berbahasa Indonesia netral (*no-blame*) dengan tepat satu `RecoveryActionKind`, serta `ClientEngineError::Display` dibersihkan dari kode galat/enum mentah tanpa memuat data HPP/modal. |

## Irisan Y — pengikatan alur schema 2, *single-intent* `3F`/`3H`, & 8 jenis struk kasir (irisan 3I-β)

Status E-222 s.d. E-224: **Diratifikasi pemilik 2026-12-14** (`ADR-0169`, commit kode `c951117`). Dijaga oleh `fase12b3i_beta_cashier_flows.rs` (`3/3`, termasuk verifikasi amplop nyata lewat `atago_core::admit()` profil `Production`), `atago-agent`, dan `scripts/gates.sh` `13/13`.

| ID | Aturan |
|---|---|
| E-222 | (`3I-β`, `ADR-0169` D2, D5; `SAD §6.2 Butir 5`) Jalur tunai reguler `AddCartItem` → `CheckoutSale` tetap maksimal 2 aksi, sementara alur kaya (`CheckoutSaleV2` / `CheckoutSaleWithHooks`, `VoidSale` induk schema 1 & 2, `RecordSalesReturn`, `RecordCustomerDeposit`, `RecordDebtSettlement`, `RecordContainerLoanReturn`, `RecordContainerDepositRefund`, `RecordSupplierContainerExchange`) diikat sebagai *single-intent* di `atago-client-engine` dengan dukungan 5 metode bayar (termasuk `CustomerAdvance`) dan idempotensi `client_intent_id` + `BLAKE3("ATAGO_INTENT_V1:" || ...)` (`IdempotencyConflict`). |
| E-223 | (`3I-β`, `ADR-0169` D5; `SAD §8.2`) `ReceiptKind` diperluas menjadi 8 jenis (`Sale`, `SaleReversal`, `SalesReturn`, `CustomerDeposit`, `DebtSettlement`, `ContainerLoanReturn`, `ContainerDepositRefund`, `SupplierContainerExchange`) dengan cetakan ESC/POS 32-kolom integer murni yang menampilkan potongan, *service charge*, pajak, pembulatan, kaki pembayaran campuran, `receipt_seq`, `order_label`, serta ringkasan wadah tukar tanpa pernah memuat field/teks HPP, modal, atau margin. |
| E-224 | (`3I-β`, `ADR-0169` D5) Proyeksi lokal SQLCipher (`atago-vault-sql::projection`) melipat `sale`/`sale_authorized` schema 2, pembatalan `sale_reversal` atas induk schema 1 & 2, serta `sales_return` (`restock = true`) secara deterministik, dan `pos_type_registry()` di `atago-client-engine` mendaftarkan seluruh tipe `sale` (schema 1 & 2), `sale_authorized`, `sales_return`, `3F`, serta `3H`. |

## Irisan Z — sinkronisasi kontrak UniFFI `atago-ffi` & pembersihan tampilan terkunci (irisan 3I-γ)

Status E-225 s.d. E-226: **Diratifikasi pemilik 2026-12-14** (`ADR-0169`, commit kode `e2f73d5`). Dijaga oleh `fase12b3i_gamma_ffi_contract.rs` (`3/3`), `ios_ffi_contract.rs` (`4/4`), dan `scripts/gates.sh` `13/13`.

| ID | Aturan |
|---|---|
| E-225 | (`3I-γ`, `ADR-0169` D1, D3, D4, D5; `SAD §8.2`) Cermin UniFFI `atago-ffi` menyinkronkan secara 1:1 seluruh tipe tampilan `atago-client-engine` (5 `FfiPaymentMethodKind` + `CustomerAdvance`, 8 `FfiStepUpReason` + `OpenPriceBelowMin`, 8 `FfiReceiptKind`, `FfiParkedCartSummaryView`, `FfiOperationalAlertView`, serta `FfiReceiptViewState` lengkap siap cetak) melalui konverter murni integer-only di `convert.rs` tanpa pernah membawa field HPP/modal/margin. |
| E-226 | (`3I-γ`, `ADR-0169` D3) Transisi `lock_session` dan *PIN wipe* di `FfiEngineHandle` wajib mengosongkan `active_actor_id_hex`, `cart`, `parked_carts`, `operational_alerts`, dan `last_receipt` pada snapshot `FfiAppViewState` yang terekspos ke UI tipis Android/iOS. |

## Irisan AA — Skenario 29 deterministik menyeluruh `3I` di `atago-sim` (irisan 3I-δ)

Status E-227: **Diratifikasi pemilik 2026-12-14** (`ADR-0169`, commit kode `1abea3c`). Dijaga oleh `atago-sim::tests::sim_all` (`6/6`, termasuk `fase12b3i_simulator_is_bit_identical_for_same_seed_and_varies_across_seeds`) dan `scripts/gates.sh` `13/13`.

| ID | Aturan |
|---|---|
| E-227 | (`3I-δ`, `ADR-0169` D6; `SAD §9`) Skenario 29 (`scenarios_3i.rs`) mengunci determinisme bit-identik per *seed* lintas seluruh alur `3I` (penjualan `schema 2`, `sale_authorized`, `3F` DP/pelunasan, `sales_return`, `sale_reversal` atas `schema 2`, siklus wadah `3H`, pemulihan `ClockDrift` → `NeedsRecovery` → `resign_after_reject`, *idle lock* 5 menit dengan isolasi aktor `parked_carts` SQLCipher, dan isolasi Zero-HPP) pada profil `Production`. |

## Irisan AB — kanal pembayaran digital/EDC, pembulatan *split-payment*, & *step-up* #25–#27 (irisan 12B-4α1)

Status E-228 s.d. E-232: **Diratifikasi pemilik 2026-12-14** (`ADR-0170`, commit kode `d7e2379` untuk `α1` dan `d80b5d5` untuk validator `E-229` di `α2`). Dijaga oleh `fase12b4_alpha1_contract.rs` (`20/20`), `fase12b4_alpha2_contract.rs` (`10/10`), dan `scripts/gates.sh` `13/13`.

| ID | Aturan |
|---|---|
| E-228 | (`12B-4α1`, `ADR-0170` D1) `RoundingDirection::Up`/`Down` pada RFC 12B-4 sama dengan `Gain` (`ROUNDING_GAIN`)/`Loss` (`ROUNDING_LOSS`) di kode. Enum dan *wire string* tidak diganti nama. |
| E-229 | (`ADR-0170` R3) Pada `STATIC_MDR_DEDUCTION`, `gross_minor` adalah total dana QRIS statis yang sudah dibukukan `BANK_QRIS` saat `sale` untuk *batch* tersebut, `net_settled_minor = gross - mdr`, `external_ref` adalah ID *batch*/penyelesaian, dan jurnal hanya memuat `mdr`. |
| E-230 | (`12B-4α1`, `ADR-0170` D3) Pembulatan `GAIN` tidak boleh melebihi total kaki `CASH` (dijumlah `u128`); `LOSS` wajib memiliki total `CASH >= 1`. Kaki `AR_CREDIT` tetap melarang pembulatan. |
| E-231 | (`12B-4α1`, `ADR-0170` D2) `PaymentLegKind` ditambah `DIGITAL_CLEARING`, `EDC_DEBIT`, `EDC_CREDIT` yang dijurnal ke `CLEARING_DIGITAL_PAYMENT`, `CLEARING_EDC_DEBIT`, `CLEARING_EDC_CREDIT`; ketiganya wajib `external_ref` `1..=64` byte, tidak boleh hanya spasi, dan tanpa karakter kontrol. |
| E-232 | (`12B-4α1`, `ADR-0170` D4) Kode *step-up* #25–#27: `PPOB_DEPOSIT_TOPUP`, `PPOB_REFUND_FAILED_BILLER`, `TENDER_SAGA_TAKEOVER`. Daftar 24 kode lama tidak diubah, dan `sale_authorized` tetap menolak ketiga kode baru. |

## Irisan AC — mesin hitung murni laporan owner 1–2 & penjaga isolasi R2 (irisan 12B-4α3)

Status E-233 s.d. E-235: **Diratifikasi pemilik 2026-12-14** (`ADR-0170`, commit kode `91b2e15`). Dijaga oleh `fase12b4_alpha3_contract.rs` (`8/8`), `./scripts/gates.sh` `13/13`, dan `./scripts/check_secrets.sh` (`1104` berkas).

| ID | Aturan |
|---|---|
| E-233 | (`12B-4α3`, `ADR-0170` D6, D8, R4) Parameter tanggal laporan Owner (`from_date_utc`, `to_date_utc`, `as_of_date_utc`) memakai kalender Gregorian UTC `YYYY-MM-DD` berbasis aritmetika integer murni dengan batas anti-DoS `MAX_REPORT_RANGE_DAYS = 366` inklusif, `MAX_REPORT_PAGE_LIMIT = 1000`, dan `MAX_TRIAL_BALANCE_ACCOUNTS = 256`. Seluruh akumulasi memakai `i128` (`checked_add`/`checked_sub`) dengan konversi akhir `i64::try_from` *fail-closed* ke tipe galat lokal `OwnerReportError` (`RangeTooLarge`, `InvalidDateRange`, `InvalidPageLimit`, `TooManyAccounts`, `AmountOverflow`, `LedgerImbalance`, `InvalidDate`, `InvalidLocationId`, `NegativeAmount`) tanpa mengubah `DomainError`. |
| E-234 | (`12B-4α3`, `ADR-0170` D6; `RFC 12B-4 §7.2` butir 1) Laporan 1 (Laba Rugi) memisahkan HPP barang dagang (`SUM(sale_stock_allocations.cost_minor)` aktif dikurangi `SUM(sales_return_lines.cost_minor)` berstatus `restocked = true`, sesuai `E-143`) dari beban pokok PPOB (`PPOB_BILLER_COST`), menghitung `net_ppob_revenue_minor` dari `net_credit(PPOB_SALES)`, dan menyertakan rincian opsional `mdr_by_channel` terurut kanonik ASCII berdasarkan `clearing_channel.as_code()`. |
| E-235 | (`12B-4α3`, `ADR-0170` D6, R2; `RFC 12B-4 §7.2` butir 2) Laporan 2 (Neraca Saldo) mengurutkan akun secara ASCII berdasarkan `account_code`, menolak ketidakseimbangan debit-kredit (`LedgerImbalance`), menyertakan metadata wajib `inventory_basis = "PRE_MAC_COGS_ADJUSTMENT"` beserta `projected_merchandise_cogs_minor`, serta memicu `aged_clearing_alerts` hanya untuk saldo `CLEARING_DIGITAL_PAYMENT`, `CLEARING_EDC_DEBIT`, atau `CLEARING_EDC_CREDIT` yang mengendap ketat `> 48` jam (`> 172_800_000_000` µs). Seluruh berkas `.rs` di `atago-client-engine`, `atago-ffi`, `atago-agent`, dan `atago-wasm` dilarang memuat rujukan `owner_report` (`R2`). |

## Irisan AD — mesin hitung murni laporan owner 3–5, paginasi kursor deterministik, & penutupan `12B-4α` (irisan 12B-4α4)

Status E-236 s.d. E-239: **Diratifikasi pemilik 2026-12-15** (`ADR-0170`, commit kode `494ec79`). Dijaga oleh `fase12b4_alpha4_contract.rs` (`8/8`), `./scripts/gates.sh` `13/13`, dan `./scripts/check_secrets.sh` (`1108` berkas).

| ID | Aturan |
|---|---|
| E-236 | (`12B-4α4`, `ADR-0170` D6, D8; `RFC 12B-4 §7.1`) Paginasi kursor deterministik laporan Owner menggunakan tipe generik `CursorPage<T, K>` berbasis kunci utama terurut (`key > after_cursor`, tanpa `OFFSET`) dengan `resolve_page_limit` (`None` → `DEFAULT_REPORT_PAGE_LIMIT = 100`, validasi ketat `1..=1000` atau `OwnerReportError::InvalidPageLimit`). Selisih hari bertanda antar tanggal UTC memakai `IsoDate::signed_days_since` berpengecekan `checked_sub`. |
| E-237 | (`12B-4α4`, `ADR-0170` D6; `RFC 12B-4 §7.2` butir 3) Laporan 3 (*AR/AP Aging*) mengklasifikasikan faktur berstatus `Open`/`Partial` (`remaining_minor > 0`) berdasarkan `days_past_due = as_of_date_utc - due_or_issue_date_utc` ke dalam 5 bucket (`<= 0`, `1..=30`, `31..=60`, `61..=90`, `> 90` hari), mengecualikan `Paid`/`Reversed` dari bucket sambil tetap menghitung `needs_review`, mengizinkan `customer_advance_balances.balance_minor < 0` (`E-185`; baris tingkat tenant `location_id: None` hanya masuk mode konsolidasi), serta melaporkan posisi saldo `AR_RECEIVABLE`, `AP_SUPPLIER`, dan `AP_CONSIGNMENT` dari `daily_account_rollups` `<= as_of_date_utc` beserta ringkasan `supplier_ap_settlements`. |
| E-238 | (`12B-4α4`, `ADR-0170` D6; `RFC 12B-4 §7.2` butir 4; `E-049`, `E-056`, `E-067`) Laporan 4 (Valuasi Persediaan FEFO/MAC & Peringatan Kedaluwarsa) menyelesaikan metadata katalog cabang terlebih dahulu lalu pusat (`LEGACY_UNSCOPED_LOCATION_ID`), mengecualikan jasa (`track_inventory = false`) sepenuhnya, mengecualikan barang konsinyasi (`is_consignment = true`) dari `total_mac_valuation_minor` (`E-067`), memaginasi anomali *oversell* (`qty_scaled < 0` atau `needs_review = true`) dengan kursor PK yang mengurutkan tanggal terbatas sebelum `None`/`'infinity'`, serta mengelompokkan batch positif bertanggal terbatas ke dalam 3 bucket FEFO (`< 0`, `0..=7`, `8..=30` hari; `None`/`"infinity"` dan `> 30` hari di luar peringatan). |
| E-239 | (`12B-4α4`, `ADR-0170` D6, R2; `RFC 12B-4 §7.2` butir 5) Laporan 5 (Audit Shift Kasir & Pencocokan EDC) memvalidasi rentang `<= 366` hari inklusif dan `as_of_micros >= 0`, menghitung selisih kas bertanda (`OVER`/`SHORT`/`NONE`), menyajikan rekap non-tunai kanonik ASCII untuk seluruh 5 kanal (`EDC_CREDIT`, `EDC_DEBIT`, `QRIS_DYNAMIC`, `QRIS_STATIC`, `VIRTUAL_ACCOUNT`) guna pencocokan langsung dengan *Settlement Slip* mesin EDC, memicu `aged_clearing_alerts` ketat `> 48` jam (`> 172_800_000_000` µs), melampirkan pengungkapan wajib batas `SPEC-12B2-002`–`004`, serta mengunci penjaga isolasi Zero-HPP `R2` atas 4 crate klien. |

## Irisan AE — migrasi `0048` & proyektor pembayaran digital (irisan 12B-4β)

Status: perilaku terimplementasi pada commit `2149826` (`ADR-0170`). E-244 **disetujui pemilik 2026-12-15**. Dijaga oleh `db_digital_payment.rs` (`9/9`) dan `test_db_roles.sh`, kecuali bila disebut lain.

| ID | Aturan |
|---|---|
| E-240 | (`RFC 12B-4 §3.2` butir 5, `§4.2`) Basis data meniru matriks mode × kanal × bank milik validator `atago-core`, termasuk aturan `intent_id` dan `mdr_fee_minor`; `ORPHAN_OVERPAYMENT` wajib `needs_review = true`. |
| E-241 | (`§4.2`) Pasangan `(clearing_channel, external_ref)` yang berulang tetap disimpan; hanya baris yang datang belakangan ditandai `needs_review` (Opsi A). |
| E-242 | (`§6.2`) `REVERSAL_AFTER_SETTLEMENT` mencocokkan kanal dan `external_ref` secara persis se-tenant. Batas: referensi batch yang berbeda dari RRN tidak terdeteksi; referensi sama di cabang lain ikut ditandai; settlement yang diproyeksikan sesudah `sale_reversal` tidak ditandai. |
| E-243 | (`§6.2`) `digital_payment_settled` tidak dapat dibalik lewat `general_reversal` (diuji) maupun `sale_reversal` (ditolak pemeriksaan tipe induk yang sudah ada; belum ada tes khusus). |
| E-244 | (`ADR-0170`, `RFC 12B-4 §8.3`) Kueri SQL `atago_owner_reader` untuk laporan Owner dikerjakan di `γ` bersama endpoint pemakainya, bukan di `β`. |

## Irisan AF — keputusan desain sebelum implementasi 12B-4γ (γ0)

Status: E-245 s.d. E-253 dan E-255 s.d. E-260 **disetujui pemilik 2026-12-15** (`ADR-0170` §8). E-254 **disetujui pemilik 2026-12-15**. Seluruhnya **belum diimplementasikan** dan belum dijaga tes. Acuan temuan: kode pada `ecc1d95`.

| ID | Aturan |
|---|---|
| E-245 | (`RFC 12B-4 §7.2` butir 1, 2) HPP retur yang di-*restock* disimpan pada tabel proyeksi baru `atago.sales_return_line_costs`. `sales_return_lines` tidak diubah karena termasuk tabel Checkpoint V6. |
| E-246 | (`§7.2` butir 2, 5) Kaki pembayaran penjualan diproyeksikan ke tabel baru `atago.sale_payment_legs` (kanal, nominal, `external_ref`, cabang, aktor, waktu). Laporan tidak mengurai payload CBOR ledger saat permintaan. |
| E-247 | (`§7.2` butir 5) `sale` tidak membawa `shift_id`. Kaki non-tunai diatribusikan lewat cabang, aktor pembuka shift, dan rentang waktu shift. Kaki yang tidak cocok dengan tepat satu shift tetap masuk total sebagai "tanpa shift" dan ditandai untuk ditinjau. Kontrak *wire* `sale` tidak berubah. |
| E-248 | (`§7.2` butir 2, 5) Sisa kliring dihitung per cabang dan akun: pasangan `(clearing_channel, external_ref)` yang persis dicocokkan lebih dahulu, lalu sisa *settlement* dialokasikan FIFO ke kaki tertua. Penjualan yang sudah dibalik tidak dihitung. Alert `> 48` jam hanya untuk sisa yang belum tertutup. |
| E-249 | (`§7.1`) Kueri laporan memverifikasi sesi Owner lewat `atago.current_lane_b_session()` (`EXECUTE` diberikan ke `atago_owner_reader`) dalam satu transaksi `REPEATABLE READ READ ONLY` yang sama dengan pembacaan data. `current_tenant()` saja tidak memeriksa peran. |
| E-250 | (`§8.1`) Rute `intents/create`, `intents/status`, dan `intents/cancel` memakai sesi perangkat (`role_name = 'API'`) pada prefiks `/v1/digital-payments/`. Rute profil tetap sesi Owner pada prefiks `/v1/b/` (menggantikan `/v1/lane-b/`). Rute laporan tetap `/v1/owner/reports/*`, juga sesi Owner. |
| E-251 | (`§7.1`) Variabel sesi RLS yang berlaku adalah `app.current_session_id`, bukan `app.current_tenant`. |
| E-252 | (`§8.1`) Ditambahkan rute `intents/cancel` yang mengunci baris intent; intent yang sudah `PAID`/`SETTLED` tidak dapat dibatalkan. `external_ref` intent dibuat oleh server dan unik per tenant lintas vendor. |
| E-253 | (`§3.2` butir 5) Saat dana masuk: ada kaki penjualan yang cocok → `CLEARING_SETTLEMENT`; tidak ada dan intent `CANCELLED`/`EXPIRED` → `ORPHAN_OVERPAYMENT`; tidak ada dan intent `PENDING`/`PAID` → ditahan dan Owner diberi tahu. Tidak ada penetapan *orphan* hanya karena waktu, karena `digital_payment_settled` tidak dapat dibalik (`E-243`). |
| E-254 | Penajaman E-253: (a) "kaki yang cocok" berarti penjualan masih `ACTIVE`; penjualan yang sudah dibalik dianggap tidak ada. (b) Nominal kaki harus sama dengan `gross` vendor; bila beda, ditahan dan Owner diberi tahu. (c) `ORPHAN_OVERPAYMENT` hanya diterbitkan setelah proyektor tidak menyisakan antrean event tenant tersebut. |
| E-255 | (`§3.2`, `§4`) Notifikasi `PAID` hanya mengubah status intent. `digital_payment_settled` terbit setelah `gross`, MDR, dan net terverifikasi dari vendor. MDR tidak pernah dihitung dari tarif asumsi. |
| E-256 | (`§3.2` butir 4) Kunci `GATEWAY_SETTLER` dibuat di KMS; perangkat, aktor, dan sertifikatnya didaftarkan Owner lewat rute *enrollment* Jalur B yang ada. Server tidak menerbitkan sertifikatnya sendiri. Rantai `device_prev_hash` diserialkan mengikuti pola *Virtual Terminal*: kunci baris perangkat, cek *head*, sisipkan `sync_inbox`, majukan *head* dalam satu transaksi. `admit()` tidak berubah. |
| E-257 | (`§3.2`, `§8.3`) `γ` hanya menyediakan `PaymentGatewayPort` dan adaptor `mock_sim` (ditolak pada profil produksi). `bi_snap` dan `aggregator_hmac` menyusul setelah dokumen vendor tersedia. Profil `TENANT_OWNED_CREDENTIALS` ditolak. Akibatnya QRIS Dinamis dan VA belum dapat dipakai di produksi setelah `γ`. |
| E-258 | (`§2.4`, `§6.1`) Pengambilalihan `TenderSaga` dicatat lewat event baru `tender_saga_takeover` (`JournalPolicy::Forbidden`, `StepUp = Required`, alasan `TENDER_SAGA_TAKEOVER`). Skema *wire* event ini dan *preimage* `bill_snapshot_digest` **belum ditetapkan** dan wajib diratifikasi sebelum irisan `TenderSaga`. `E-232` tetap berlaku. |
| E-259 | (`§8.3`, direvisi pada `γ1a` 2026-12-15) Migrasi `0049` memuat batas sesi Owner (`GRANT EXECUTE` `atago.current_lane_b_session()` ke `atago_owner_reader`); tabel proyeksi laporan `γ1b` bergeser ke `0050`; penulis pembayaran dan `GATEWAY_SETTLER` ke `0051`; PPOB bergeser ke `0052`. |
| E-260 | (`§8.3`) Urutan `γ`: `γ1a` (batas Owner, laporan 3 dan 4), `γ1b` (proyektor, *backfill*, laporan 1, 2, 5), `γ2` (port), `γ3` (intent, *webhook*, settler), `γ4` (`TenderSaga`), `γ5` (Skenario 30). Data lama di-*backfill*; yang tidak dapat direkonstruksi persis ditandai `needs_review`. Jumlah baris sumber per laporan dibatasi dan ditolak bila terlampaui; nilainya ditetapkan pada rencana `γ1a`. |

## Irisan AG — batas sesi Owner, pemuat & endpoint Laporan 3–4, wire CBOR/zstd, & flag CLI (irisan 12B-4γ1a)

Status: **Diratifikasi pemilik 2026-12-15** (`ADR-0170` §9, commit kode `e56a4c3`). Dijaga oleh `db_owner_report.rs` (`11/11` PG18 E2E + `1` uji konstanta), `owner_report_wire_pure.rs` (`5/5`), `owner_report_http_pure.rs` (`6/6`), `scripts/test_db_roles.sh` (`0001..0049`), `scripts/test_db_worker.sh`, dan `scripts/gates.sh` (`13/13`).

| ID | Aturan |
|---|---|
| E-261 | (`12B-4γ1a`, `ADR-0170` §9; `RFC 12B-4 §7.1`, `§7.2` butir 3–4, `§8.1`) Kontrak realisasi laporan Owner tahap `γ1a`: **(1) Plafon baris sumber:** `MAX_REPORT_SOURCE_ROWS = 100_000` dihitung bersama lintas seluruh tabel sumber per laporan; kelebihan ditolak *fail-closed* dengan `HTTP 422 REPORT_SOURCE_TOO_LARGE` (tidak pernah dipotong). **(2) Jembatan skema Laporan 3 (*Aging*):** `ar_open_invoices` tidak memiliki kolom jatuh tempo sehingga `due_or_issue_date_utc` diisi tanggal terbit UTC (`occurred_at_us`); hanya baris `OPEN`/`PARTIAL` atau `needs_review = true` yang dimuat; `customer_advance_balances` tidak memiliki kolom cabang (`location_id = None`, sehingga pada filter satu cabang uang muka tercatat `0`); `remaining_minor` mencerminkan keadaan saat ini sehingga `as_of_date_utc` historis bersifat perkiraan untuk piutang (AP dan rollup tetap dibatasi `<= as_of_date_utc`). **(3) Jembatan skema Laporan 4 (*Inventory Valuation*):** `stock_balances` menyaring `qty <> 0 OR needs_review` (memetakan `expiry_date = 'infinity'` ke `None`, `E-056`), `stock_cost_balances` menyaring `total_cost_minor <> 0 OR needs_review`, kueri `catalog_uoms` dengan filter satu cabang ikut memuat baris pusat UUID nol (`E-049`), dan posisi stok/HPP mencerminkan keadaan terkini. **(4) Wire CBOR (Pilihan C1):** memakai subset beku `atago_core::cbor` (`bool` → `0`/`1`, `Option::None` dihilangkan, `i64` bertanda → pasangan `<field>_abs` + `<field>_negative` ala `E-106`, dan plafon halaman wire `MAX_OWNER_REPORT_WIRE_PAGE_LIMIT = 256` agar seluruh respons *roundtrip* via `decode_deterministic`). **(5) Kompresi respons & transport (Opsi B1):** endpoint `/v1/owner/reports/*` wajib TLS 1.3 dengan permintaan CBOR polos `<= 64 KiB` (`Content-Encoding` absen/`identity`, selaras `/v1/b/*`), dan menegoisasi respons `Content-Encoding: zstd` + `Vary: accept-encoding` bila klien mengirim `Accept-Encoding: zstd` dengan bobot valid `q > 0` (parsing bebas *float*), ukuran CBOR `>= 256` byte, serta hasil kompresi lebih kecil; seluruh respons galat selalu polos. **(6) Galat terstruktur & CLI:** `OwnerReportConnectorUnavailable` (`HTTP 503`), `OwnerReportRejected(OwnerReportError)` (`HTTP 422` untuk input/batas, `HTTP 500` untuk *overflow*/*imbalance*/*negative*), serta flag CLI wajib-TLS `--owner-db-user` dan `--owner-db-password-file`. |
## Irisan AH — proyeksi laporan `0050`, backfill idempoten, pencocok kliring `E-248`, & endpoint Laporan 1, 2, 5 (irisan 12B-4γ1b)

Status: **Diratifikasi pemilik 2026-12-15** (`ADR-0170` §10, commit kode `6141109`). Merealisasikan `E-245` s.d. `E-248` dan `E-260` (bagian `γ1b`). Dijaga oleh `db_owner_report_projections.rs` (`4/4`), `owner_report_clearing_pure.rs` (`5/5`), `owner_report_wire_extra_pure.rs` (`4/4`), `owner_report_http_extra_pure.rs` (`1/1`), `db_owner_report_extra.rs` (`3/3`), `scripts/test_db_roles.sh` (`0001..0050`), `scripts/test_db_projector.sh`, `scripts/test_db_worker.sh`, dan `scripts/gates.sh` (`13/13`).

| ID | Aturan |
|---|---|
| E-262 | (`12B-4γ1b`, `ADR-0170` §10; `RFC 12B-4 §7.1`, `§7.2` butir 1, 2, 5, `§8.1`) Kontrak realisasi laporan Owner tahap `γ1b`: **(1) Migrasi `0050`:** menambah tabel `atago.sales_return_line_costs` dan `atago.sale_payment_legs` (`ENABLE` + `FORCE ROW LEVEL SECURITY`, `REVOKE ALL` kasir/API/PUBLIC, `SELECT` hanya `atago_owner_reader`, anti-`DELETE`, transisi searah `ACTIVE -> REVERSED`) tanpa mengubah tabel Checkpoint V6. **(2) Proyektor & backfill:** kaki pembayaran penjualan diproyeksikan otomatis ke `sale_payment_legs` (atribusi shift berdasarkan cabang + aktor + jendela waktu; ketidakpastian atau ketiadaan shift tunggal dicatat `shift_id = NULL` dengan `needs_review = true`, `E-247`), HPP retur *restock* ditulis ke `sales_return_line_costs`, `sale_reversal` membalik status kaki ke `REVERSED`, dan perintah CLI `--backfill-gamma1b` bersifat idempoten serta menandai baris historis tak terekonstruksi persis dengan `needs_review = true` (`E-260`). **(3) Pencocok kliring `E-248`:** memisahkan saldo kliring per cabang dan akun (`CLEARING_DIGITAL_PAYMENT`, `CLEARING_EDC_DEBIT`, `CLEARING_EDC_CREDIT`), mencocokkan pasangan persis `(clearing_channel, external_ref)` terlebih dahulu, lalu mengalokasikan sisa *settlement* secara FIFO ke kaki `ACTIVE` tertua; `aged_clearing_alerts` hanya diterbitkan untuk sisa belum tertutup berumur ketat `> 48` jam. **(4) Pemuat, wire C1, & HTTP B1:** pemuat Laporan 1, 2, dan 5 memakai sesi `OWNER` terverifikasi `atago.current_lane_b_session()` dalam transaksi `REPEATABLE READ READ ONLY` dengan plafon bersama `MAX_REPORT_SOURCE_ROWS = 100_000`; wire CBOR (`owner_report_wire_extra.rs`) mengikuti C1 (`_abs`/`_negative` `E-106`, batas halaman `256`); endpoint `/v1/owner/reports/{income-statement,trial-balance,shift-audit}` mewajibkan TLS 1.3 (`403 TLS_REQUIRED_FOR_LANE_B`), payload CBOR polos `<= 64 KiB`, serta negosiasi `Content-Encoding: zstd` + `Vary: accept-encoding` bebas *float*. |
## Irisan AI — kontrak `PaymentGatewayPort`, penjaga profil produksi, & adaptor `mock_sim` (irisan 12B-4γ2)

Status: **Diratifikasi pemilik 2026-12-15** (`ADR-0170` §11, commit kode `255a614`). Merealisasikan `E-257` dan `E-260` (bagian `γ2`). Dijaga oleh `payment_gateway_port_pure.rs` (`9/9`), `./scripts/check_secrets.sh`, dan `./scripts/gates.sh` (`13/13`).

| ID | Aturan |
|---|---|
| E-263 | (`12B-4γ2`, `ADR-0170` §11; `RFC 12B-4 §1.2`, `§3.1`–`§3.2`, `§4.2`, `E-252`, `E-255`, `E-257`) Kontrak realisasi port gateway tahap `γ2`: **(1) Port sinkron deterministik:** `PaymentGatewayPort: Send + Sync` di `atago-server` menerima stempel waktu eksplisit (`now_us`/`received_at_us`) tanpa jam sistem tersembunyi dan menyediakan `create_intent`, `query_status` (*Active Pull*), `cancel_intent` (hanya status `PENDING`, `E-252`), serta `verify_and_parse_webhook`. **(2) Penjaga profil produksi berlapis:** `ServerRuntimeProfile::Production` adalah bawaan (`Default`); `MockSimPaymentGateway` menolak profil `Production` pada konstruksi maupun setiap metode port (`MockAdapterForbiddenInProduction`, `HTTP 403`), dan `GatewayAdapterRegistry` menolak registrasi maupun resolusi adaptor simulasi apa pun di profil `Production`. **(3) Penolakan profil & invarian nominal:** `TENANT_OWNED_CREDENTIALS` dan keberadaan `encrypted_credentials_blob` pada `PlatformSubAccount` ditolak *fail-closed*; `DRAINING_ONLY` memblokir `create_intent` namun mengizinkan `query_status` dan rekonsiliasi *webhook*; rincian *settlement* wajib memenuhi `gross == net + mdr`, `net >= 1`, pasangan kanal/bank *online* sah (`E-255`, `RFC §4.2`), dan konsisten dengan status *webhook*. **(4) Kriptografi & anti-bocor `mock_sim`:** tanpa menambah dependensi crate baru, `mock_sim` memakai `HMAC-SHA256` dengan pembandingan waktu-konstan `openssl::memcmp::eq` (`CRYPTO_memcmp`), `SHA-256` untuk `payload_sha256`, batas muatan *webhook* `64 KiB` dan jendela waktu `±300` detik, rahasia 32-byte dibungkus `Zeroizing` dan disamarkan pada `Debug`, serta galat `PaymentGatewayError` berbahasa Indonesia netral tanpa pantulan input mentah. |
## Irisan AJ — migrasi `0051`, rute pembayaran digital, *webhook*, & jembatan `GATEWAY_SETTLER` (irisan 12B-4γ3)

Status: **Diratifikasi pemilik 2026-12-15** (`ADR-0170` §12, commit kode `0785803`). Merealisasikan `E-250`–`E-257`, `E-259`, dan `E-260` (bagian `γ3`). Dijaga oleh `digital_payment_gateway_pure.rs` (`5/5`), `db_digital_payment_gateway.rs` (`4/4` PG18 E2E termasuk `atago_admit::process_batch` nyata), `scripts/test_db_roles.sh` (`0001..0051`), `scripts/test_db_worker.sh`, `./scripts/check_secrets.sh`, dan `./scripts/gates.sh` (`13/13`).

| ID | Aturan |
|---|---|
| E-264 | (`12B-4γ3`, `ADR-0170` §12, `D1`–`D6`; `RFC 12B-4 §3.2`, `§4.2`, `§8.1`, `E-250`–`E-257`) Kontrak realisasi gateway & `GATEWAY_SETTLER` tahap `γ3`: **(1) Migrasi `0051` & `tenant_gateway_settlers` (`D1`):** menambahkan tabel `atago.tenant_gateway_settlers` (`ENABLE` + `FORCE RLS`, `REVOKE ALL` non-berwenang, mewajibkan perangkat `OFFLINE_VAULT` aktif + aktor bersertifikat Owner + `queued_head_hash`), kolom `hold_reason` pada `digital_payment_intents`, indeks unik lintas vendor `uq_digital_payment_intents_tenant_external_ref`, serta 9 RPC `SECURITY DEFINER` terpisah peran (`dp_lane_b_*`, `dp_api_*`, `dp_lookup_*`, `dp_evaluate_gateway_delivery`, `dp_commit_settler_event`). **(2) RBAC rute & `external_ref` (`D4`, `E-250`, `E-252`, `E-257`):** seluruh 6 rute wajib TLS 1.3; `/v1/b/digital-payments/{profiles/upsert,settler/configure}` wajib sesi Owner `LaneBSession` (menolak `TENANT_OWNED_CREDENTIALS` & `encrypted_credentials_blob`, mendukung `DRAINING_ONLY`); `/v1/digital-payments/intents/{create,status,cancel}` wajib sesi perangkat `ApiSession`, membangkitkan `external_ref` server `atg_<32-hex>` (128-bit CSPRNG), dan memblokir pembatalan status `PAID`/`SETTLED`/`ORPHAN_OVERPAID`. **(3) Penyelarasan batas `payment_instruction` (`D5`):** persistensi dan rute HTTP `γ3` menegakkan batas ketat `1..=1024` byte (`MAX_PERSISTED_PAYMENT_INSTRUCTION_BYTES`) agar selaras dengan kendala `CHECK` migrasi beku `0048` (lebih ketat dari batas atas tipe memori `MAX_PAYMENT_INSTRUCTION_BYTES = 2_048` pada `payment_gateway_types.rs`). **(4) Kripto pra-transaksi, pagar bersama, & penahanan (`D3`, `E-253`–`E-255`):** `/v1/webhooks/payment/{provider}` menegakkan batas `64 KiB` dan verifikasi tanda tangan waktu-konstan pra-transaksi DB; *webhook* dan *Active Pull* berbagi pagar `payment_webhook_deliveries` (`409` pada konflik `payload_sha256`); kasus `HELD_PENDING_SALE`, `HELD_PROJECTOR_LAG`, dan `HELD_AMOUNT_MISMATCH` menandai `needs_review = true` + `hold_reason`, mengembalikan `200 OK` (`delivery_status: "HELD"`), dan pulih lewat *Active Pull* atau pengiriman ulang *webhook*. **(5) Jembatan `GATEWAY_SETTLER` & profil produksi (`D2`, `D6`, `E-256`):** memakai ulang `VirtualTerminalSigner` (`settler_signer` / fallback `vt_signer`, tanpa `approver_actor_id`) di luar transaksi DB, hanya menyisipkan `digital_payment_settled` ke `atago.sync_inbox` (tidak pernah ke `append_only_ledger`) dengan pengulangan konflik *head*; `ServerAppState` produksi tetap terkunci ke `ServerRuntimeProfile::Production` (`D6`). |
| E-265 | (`12B-4γ4`, `ADR-0170` §13, `D1`–`D7`; `RFC 12B-4 §2.3`–`§2.4`, `E-230`, `E-252`, `E-258`, `E-264`) Kontrak `TenderSaga`, ratifikasi wire `E-258`, `EdcTerminalPort`, & integrasi klien pembayaran digital tahap `γ4`: **(1) Wire `tender_saga_takeover` (`D1`, `E-258`):** event `schema = 1`, `JournalPolicy::Forbidden`, `step_up_required = true`, membawa `body.ext.tender_saga` beserta `bill_snapshot_digest = BLAKE3("ATAGO_BILL_SNAPSHOT_V1:" || canonical_bill_cbor)`; terdaftar otomatis di `register_12b4_types` (`atago-core`/`atago-admit`), diproyeksikan `ACTIVE` pada `projected_events` tanpa jurnal, dan memblokir `general_reversal` di `atago-projector`. **(2) Mesin status `TenderSaga` & larangan abort diam-diam (`D2`, Catatan #1):** persistensi SQLCipher `tender_sagas` menegakkan *Price Freeze*, *No Silent Drop*, *External-First / Residual-Last*, ruang pembulatan tunai (`E-230`), pelestarian lintas *idle lock* 5 menit, pembersihan draf lokal pada `ShiftChange` sambil menjaga saga berkaki eksternal di `claimable_tender_sagas`, serta pemutusan permanen pada `PinWipe`. `AbortTenderSaga` menolak pembatalan bila ada kaki `EcrInquiryRequired` atau `PendingGateway*`; bila `intents/cancel` dibalas `409 Conflict` (`E-252`), klien mengambil `intents/status`, menaikkan kaki ke `Captured`, dan masuk `CompensatingRequired`. **(3) EDC Mode 1/2 & PCI-DSS Zero-Scope (`D3`):** `EdcTerminalPort` & validator slip menolak PAN 13–19 digit dan Track 1/2 serta menulis `EcrInquiryRequired` sebelum `ecr_sale` agar retry buta terblokir hingga `ecr_last_tx_inquiry` selesai. **(4) Wire CBOR `γ3` 1:1 & VA (`D4`, Catatan #2, `E-264`):** klien memakai plain deterministic CBOR tanpa zstd atas TLS 1.3 + SPKI pinning, boolean `Uint(0|1)`, batas `payment_instruction` `1..=1024` byte, serta catatan struk VA `"MENUNGGU PEMBAYARAN VA"` (utuh dalam 32 kolom ESC/POS 58mm) khusus `VIRTUAL_ACCOUNT`. **(5) UniFFI Zero-HPP (`D5`–`D7`, `E-226`):** `atago-ffi` mengekspor `DigitalClearing`/`EdcDebit`/`EdcCredit`, `FfiTenderSagaView`, `FfiClaimableTenderSagaView`, dan membersihkan slice saga pada `clear_locked_view_state`. |

## Irisan AK — Skenario 30 deterministik pembayaran digital & `TenderSaga` (irisan 12B-4γ5)

Status: **Diratifikasi pemilik 2026-12-16** (`ADR-0170` §14, commit kode `7749ecc`). Menuntaskan urutan `E-260` (bagian `γ5`). Dijaga oleh `scenario_30` (`2/2`), `sim_all` (`6/6`), `scripts/test_db_roles.sh` (`0001..0051`), `scripts/test_db_projector.sh`, `scripts/test_db_worker.sh`, `./scripts/check_secrets.sh`, dan `./scripts/gates.sh` (`13/13`).

| ID | Aturan |
|---|---|
| E-266 | (`12B-4γ5`, `ADR-0170` §14, `D1`–`D8`; `RFC 12B-4`, `E-229`, `E-230`, `E-252`, `E-253`, `E-257`, `E-258`, `E-260`) Kontrak Skenario 30 deterministik pada `atago-sim`: **(1) Penempatan & dependensi (`D1`–`D2`):** `atago-client-engine` dan `atago-server` hanya berada di `[dev-dependencies]` `atago-sim` (0 crate pihak ketiga baru di `Cargo.lock`); Skenario 30 hidup di `crates/atago-sim/tests/scenario_30/` agar berjalan otomatis pada `cargo test --workspace`, sementara `SimWorld` mendaftarkan event `12B-4` via `register_12b4_types`. **(2) Kebenaran alur tanpa pintasan (`D3`–`D5`):** penjualan daring/statis memakai body `sale` schema 2 yang wajib lolos `parse_and_validate_sale_v2_with_journal`; nominal `digital_payment_settled` bersumber dari keluaran terverifikasi `verify_and_parse_webhook`/`query_status` `mock_sim` dan kaki EDC teramati; *orphan* (`E-253`) berasal dari *webhook* bertanda tangan `OrphanOverpaid` atas intent yang dibuat lalu dibatalkan (`Cancelled`); kedaluwarsa intent diuji via `MIN_INTENT_TTL_US` -> `Expired` + `IntentNotCancellable`; aturan PCI-DSS Track 1/2 & PAN diisolasi; dan `PinWipe` memverifikasi `InvalidPin` menurun, `PinWipeRequired` + `SessionLocked(PinWipe)`, serta penolakan PIN benar pasca-wipe. **(3) Determinisme & batas bukti (`D6`, `D8`):** seed `12030` bit-identik dan berbeda dari `12031` atas digest `SimWorld` + hasil teramati nyata (tanpa byte tanda tangan), direktori SQLCipher sementara dibersihkan saat `drop`, serta Skenario 30 tidak mengklaim bukti atas proyektor PG18, keputusan SQL `HELD`/orphan, orkestrasi settler server, atau TLS. |

## Irisan AL — kontrak inti PPOB Non-Custodial, migrasi 0052, & proyektor (irisan 12B-4δ1)

Status: **Diratifikasi pemilik 2026-12-16** (`ADR-0170` §15, commit kode `eaf6042`). Dijaga oleh `fase12b4_delta1_ppob_contract` (`8/8`), `tenant_loop_pure`, `scenario_30` (`2/2`), `db_ppob` (`4/4` via `scripts/test_db_projector.sh`), `scripts/test_db_worker.sh`, blok `0052` pada `scripts/test_db_roles.sh` (terverifikasi pada klaster PG18 terisolasi), `./scripts/check_secrets.sh`, dan `./scripts/gates.sh` (`13/13`).

| ID | Aturan |
|---|---|
| E-267 | (`12B-4δ1`, `ADR-0170` §15, `Q1`–`Q4`; `RFC 12B-4 §5`, `E-250`, `E-257`, `E-259`) Kontrak inti PPOB Non-Custodial, migrasi `0052`, & proyektor tahap `δ1`: **(1) Pemisah *preimage* `target_hash` (`Q1`, opsi `1b`):** `target_hash = BLAKE3("ATAGO_PPOB_TARGET_V1:" || tenant_id(16) || product_code || ":" || raw_target)` memakai pemisah eksplisit `b":"` antara `product_code` dan `raw_target` untuk mencegah tabrakan batas string; `sn_hash` tetap literal `BLAKE3("ATAGO_PPOB_SN_V1:" || tenant_id(16) || intent_id(16) || raw_sn_or_token)`. **(2) Empat event PPOB & Zero-HPP:** `ppob_deposit_topup` (`step_up: PPOB_DEPOSIT_TOPUP`), `ppob_sale` (6 metode lunas, 0% `biller_cost_minor`, `customer_admin_minor < sell_price_minor`, wajib `payment_external_ref` pada 3 kanal kliring), `ppob_settled` (server-only `GATEWAY_SETTLER`, dikecualikan dari `register_12b4_client_ppob_types` & 4 crate klien), dan `ppob_refund` (`step_up: PPOB_REFUND_FAILED_BILLER`, wajib `note` `1..=256` byte). **(3) Migrasi tunggal `0052` (`Q2`, opsi `2a`):** menyatukan 4 tabel (`tenant_ppob_profiles` dengan penolakan `TENANT_OWNED_CREDENTIALS` & hak `SELECT` per kolom, `ppob_provider_sku_map` + `sell_price_minor`/`customer_admin_minor`, `ppob_intents`, `ppob_transactions`), `FORCE RLS`, `REVOKE ALL`, trigger anti-mutasi/profil aktif, serta 8 RPC `SECURITY DEFINER` milik `atago_rls_resolver` sehingga `0052` tidak berubah pada `δ2`. **(4) Proyektor atomik & `sale_payment_legs` (`Q3`):** `ppob_writer` memproyeksikan 4 event secara Opsi A (`SAD §4.5`, *out-of-order* & refund pasca-settled menandai `needs_review = true`), memblokir `general_reversal` pada 4 event PPOB, serta menyisipkan kaki pembayaran `ppob_sale` (`leg_no = 0`, `status = 'ACTIVE'`) ke `atago.sale_payment_legs` dan menjaganya tetap `ACTIVE` meski terjadi `ppob_refund`. **(5) Penyelarasan rute server `δ2` (`Q4`, `E-250`):** Owner `/v1/b/ppob/{profiles/upsert,sku-map/upsert}`, POS `/v1/ppob/{inquiry,execute,status}`, dan webhook `/v1/webhooks/ppob/{provider}`. |

## Irisan AM — server Jalur B PPOB, `PpobBillerPort`, migrasi `0053`, & integrasi Laporan 1 (irisan 12B-4δ2)

Status: **Diratifikasi pemilik 2026-12-16** (`ADR-0170` §16, commit kode `826bf90`). Dijaga oleh `ppob_biller_port_pure` (`5/5`), `db_ppob_server` (`2/2` via `scripts/test_db_worker.sh` penuh 24 suite PG18.7), blok `0053` pada `scripts/test_db_roles.sh`, `./scripts/check_secrets.sh`, dan `./scripts/gates.sh` (`13/13`).

| ID | Aturan |
|---|---|
| E-268 | (`12B-4δ2`, `ADR-0170` §16, `Q1`–`Q3` + Opsi B; `RFC 12B-4 §5`, `§8.1`, `E-250`, `E-257`, `E-267`) Kontrak server Jalur B PPOB Non-Custodial tahap `δ2`: **(1) Port & adaptor *fail-closed*:** `PpobBillerPort`, `PpobBillerRegistry` (terkunci `ServerRuntimeProfile::Production`), & `MockSimPpobBiller` (`mock_ppob`, `HMAC-SHA256` waktu-konstan, `Zeroizing`, batas `64 KiB` / `±300` detik, ditolak di produksi). **(2) 6 rute HTTPS TLS 1.3 (`Q1`, `Q2`):** Owner `/v1/b/ppob/{profiles/upsert,sku-map/upsert}`, POS `/v1/ppob/{inquiry,execute,status}` (`execute` membawa `product_kind` eksplisit; `PREPAID` memasking target deterministik `mask_customer_target` tanpa menyimpan nomor mentah; balasan & galat `PPOB_BELOW_COST_BLOCKED` bebas HPP/modal), dan webhook `/v1/webhooks/ppob/{provider}` (verifikasi kripto pra-transaksi). **(3) Pagar *edge case* & migrasi aditif `0053` (Opsi B):** menambah RPC `SECURITY DEFINER` `atago.ppob_api_verify_intent_target_hash(uuid, uuid, bytea) RETURNS boolean` (`GRANT EXECUTE TO atago_api_user`) tanpa mengubah `0001..0052` agar `POST /v1/ppob/execute` (`POSTPAID`) memverifikasi `compute_ppob_target_hash == ppob_intents.target_hash` (*fail-closed* `PPOB_TARGET_HASH_MISMATCH`); status `SUCCESS` dari biller wajib membawa `serial_or_token` non-kosong (`PPOB_MISSING_SERIAL_OR_TOKEN`) untuk membentuk `sn_hash` non-nil pada `ppob_settled`. **(4) Jembatan `GATEWAY_SETTLER` & Laporan 1 (`Q3`):** `ppob_settler.rs` mengantrekan `ppob_settled` ke `sync_inbox` lewat pagar bersama `payment_webhook_deliveries` (`HELD_PENDING_SALE` pulih lewat Active Pull); `owner_report_income_loader.rs` + `owner_report_http.rs` menghitung baris `needs_review = true` dari `atago.ppob_transactions` dalam `RowBudget` ke `report.needs_review_count` tanpa mengubah `atago-core`. |
## Irisan AN — integrasi klien/FFI/Agent Zero-HPP, `ReceiptKind::PpobReceipt` 32 kolom, & Skenario 31 (irisan 12B-4δ3)

Status: **Diratifikasi pemilik 2026-12-17** (`ADR-0170` §17, penutup milestone `12B-4`). Dijaga oleh `fase12b4_delta1_ppob_contract` (`8/8` termasuk perluasan penjaga `R2`), `fase12b4_delta3_ppob_client` (`4/4`), `fase12b4_delta3_ppob_ffi_contract` (`2/2`), `fase12b4_delta3_ppob_agent` (`1/1`), `scenario_31` (`1/1` deterministik lintas seed `12031` vs `12032`), `scenario_30` (`2/2`), `sim_all` (`6/6`), `./scripts/check_secrets.sh` (`1205` berkas), dan `./scripts/gates.sh` (`13/13` LULUS).

| ID | Aturan |
|---|---|
| E-269 | (`12B-4δ3`, `ADR-0170` §17; `RFC 12B-4 §5`, `§8.1`, `E-226`, `E-257`, `E-267`, `E-268`) Penutup milestone `12B-4`: **(1) Registri klien & Zero-HPP:** `pos_type_registry()` mendaftarkan 3 event klien PPOB (`ppob_deposit_topup`, `ppob_sale`, `ppob_refund`) via `register_12b4_client_ppob_types` dan menolak `ppob_settled` *fail-closed* (`RejectCode::UnknownType`); penjaga `R2` di `fase12b4_delta1_ppob_contract.rs` diperluas atas 4 crate klien; `active_ppob_intent` & `last_receipt` dibersihkan saat kunci sesi / ganti shift / *PIN wipe*. **(2) Wire CBOR 1:1 & struk 32 kolom:** kodek `ppob_wire.rs` mengunci request/reply `/v1/ppob/{inquiry,execute,status}` 1:1 terhadap `atago-server::ppob_wire` (plain deterministic CBOR atas TLS 1.3 + SPKI pinning, 0% HPP); `ReceiptKind::PpobReceipt` (ESC/POS 32 kolom) merender status Indonesia netral, nomor tujuan tersamar, dan *wrapping* Token PLN / SN penuh tanpa pemotongan maupun data HPP. **(3) UniFFI & Agent:** `atago-ffi` mengekspor `FfiReceiptKind::PpobReceipt`, `FfiReceiptPpobDetailsView`, dan `FfiPpobIntentView` (`_minor` + `_formatted` integer-only); `atago-agent` (`ppob_ipc.rs`) menyediakan serializer JSON Zero-HPP + 6 rute loopback `/api/v1/ppob/*` dengan OS PIN gate untuk Step-Up dan cetak/laci pasca-commit. **(4) Skenario 31 deterministik:** `crates/atago-sim/tests/scenario_31/` (`7` berkas `< 500` baris, `0` `#[allow(`) membuktikan determinisme bit-identik per seed atas alur klien, `MockSimPpobBiller`, *webhook* HMAC & *Active Pull* saat `DRAINING_ONLY`, `SimWorld::admit(Production)`, dan Laporan Owner 1. |

## Irisan AO — fondasi platform `IndustryPreset` (Opsi B PPOB), profil `SembakoGrosir` (`S1`), *onboarding* bertahap, *Quick SKU* berpagar, & `OwnerReviewInbox` (irisan 12B-5α)

Status: **Terverifikasi lokal 2026-12-18** (`ADR-0174`, `ADR-0175`, commit kode `bf8c30a`). Dijaga oleh suite `atago-vault-sql` (`fase12b5_alpha_local_tables`, `fase12b5_alpha_local_resolution`), `atago-client-engine` (`fase12b5_alpha_preset` `6/6`, `fase12b5_alpha_preset_persistence` `4/4`, `fase12b5_alpha_quick_sku_and_wa` `4/4`, `fase12b5_alpha_owner_review_and_onboarding` `5/5`, serta doctest `compile_fail` `owner_inbox_pending_count`), `atago-ffi` (`fase12b5_alpha_ffi_contract` `3/3`), penjaga `R2` (`crates/atago-core/tests/fase12b5_alpha_r2_guard.rs` `1/1`), `./scripts/check_secrets.sh` (`1337` berkas), dan `./scripts/gates.sh` (`13/13` LULUS). `0` perubahan pada `crates/atago-core/src/**`, `docs/SAD-v0.5.0.md`, `deny.toml`, `Cargo.lock`, maupun Golden Vectors `001–005`.

| ID | Aturan |
|---|---|
| E-270 | (`12B-5α`, `ADR-0174` `P1`/`P2`/`P7`, `ADR-0175` `S1`; commit `bf8c30a`) Kontrak implementasi fondasi preset industri & `SembakoGrosir`: **(1) Opsi B PPOB & persistensi preset:** `EnabledCapabilities` diperluas aditif menjadi 8 bendera (`ppob_enabled`, `fulfillment_picking_slip`, `quick_sku_enabled`, cermin 1:1 di `FfiEnabledCapabilities`); visibilitas tab PPOB di Wajah Kasir dikunci `show_ppob_tab = ppob_enabled && ppob_profile_configured` (pada `SembakoGrosir` bawaan `ppob_enabled = false`, nol tombol mati; `transfer_check_threshold_minor = None`; `cash_rounding_step_minor = 100`; 4 preset `cash_payout` & 18 UoM *dual-mode*); mutasi kapabilitas eksklusif `Session<Owner>` dan persisten pada tabel SQLCipher lokal `tenant_preset_state`. **(2) *Quick SKU* berpagar, kuota anti-*clock-rewind*, & *WA draft staging*:** `create_quick_sku` menjalankan pencocokan duplikat lokal via `suggest_duplicate_skus`, membatasi kuota harian per aktor (`<= 20`/hari) menggunakan `utc_day_bucket` monoton anti-rollback jam perangkat, mensintesis kode SKU deterministik `QSKU-<8hex>` saat `sku: None`, dan mencatat metadata lokal pada `provisional_skus` tanpa mengubah `atago_core::admit()`; `stage_order_draft_to_parked_cart` mementaskan draf pesanan WA ke `parked_carts` dengan `0` event buku besar. **(3) *Merge* *append-only*, *dual-store alias* Zero-HPP, & `stock_review_needed`:** `owner_merge_quick_sku` (`Session<Owner>`) bersifat *append-only* tanpa memutasi buku besar lama, menonaktifkan SKU sementara, menyinkronkan alias lokal *dual-store* (`owner_alias_edges` + `cashier_alias_edges`, *fail-open* & bebas HPP), dan mengembalikan bendera `stock_review_needed` bila saldo stok SKU sementara non-nol. **(4) `OwnerReviewInbox` & penutupan `SPEC-12B1B-006`:** `OwnerReviewInbox` menyatukan 3 antrean tinjauan eksklusif `Session<Owner>` (*Quick SKU* menunggu *merge*, `oversell_flag`, dan anomali serial `needs_review` yang menutup `SPEC-12B1B-006`), dengan bukti typestate `compile_fail` pada `owner_inbox_pending_count` yang menolak `Session<Cashier>` di waktu kompilasi; progres *onboarding* bertahap disimpan di `onboarding_steps` & resolusi tinjauan di `owner_review_resolutions`. **(5) Penjaga `R2` Zero-HPP & catatan operasional kapabilitas kasir:** `fase12b5_alpha_r2_guard` menegakkan batas Zero-HPP & isolasi Owner atas `atago-ffi/src`, `atago-agent/src`, dan `atago-wasm/src` (`atago-ffi/src/convert.rs` `< 498` baris, semua berkas baru `< 500` baris); secara operasional, sertifikat kapabilitas perangkat kasir **wajib** menyertakan kapabilitas `catalog_item_upsert` agar kasir dapat menerbitkan *Quick SKU* sah di buku besar. |
| E-271 | (`12B-5β-1`, `ADR-0174` `P7`, `ADR-0175` `S2`; commit `13a5047`) Modul Owner-only *Live Margin Gravity*, *Dual-Basis Commodity Shield*, & draf *Batch Reprice* Zero-HPP: **(1) Kebijakan margin Owner:** tabel SQLCipher lokal `owner_margin_policies` menyimpan kebijakan margin per SKU secara terpisah dari jalur kasir (`Session<Owner>` only). **(2) Lantai biaya integer murni:** barang reguler memakai `mac_cost_minor`, sedangkan komoditas fluktuatif memakai `max(mac_cost_minor, last_supplier_cost_minor)` tanpa *float* dan tanpa mengubah MAC pembukuan `atago-core`. **(3) Draf *Batch Reprice* & pagar anti-*alert fatigue*:** mengecualikan `allow_loss_leader` dan `kulakan_darurat`, menghasilkan draf Zero-HPP siap siar. **(4) Penjaga `R2`:** menambahkan suite `fase12b5_beta_r2_guard` untuk mencegah kebocoran tipe/token HPP `12B-5β` ke batas kasir (`atago-ffi`, `atago-agent`, `atago-wasm`). *Wiring* ke `engine_core` dan siaran LAN P2P dijadwalkan di `12B-5γ`. |
| E-272 | (`12B-5β-2` & `12B-5β-3`, `ADR-0174` `P7`, `ADR-0175` `S3`; commit `88713f1`, `ddfbb35`) *Supplier Price-Creep*, *Missing-Bonus Guard*, & pengikatan nota `BLAKE3` di `OwnerMemoryStore`: **(1) Normalisasi satuan dasar:** perbandingan lintas kemasan memakai `cost_per_base_unit` integer (`u128` *half-up* -> `i64`) terhadap nota terakhir distributor yang sama dan harga termurah 30 hari lintas distributor. **(2) Deteksi bonus hilang:** memeriksa riwayat `stock_in_bonus` rutin dengan pengabaian 1-ketuk yang aman terhadap reaktivasi *out-of-order*. **(3) Bukti nota & skema v3:** `OwnerMemoryStore` menyimpan `owner_supplier_receipts` (*write-once* `BLAKE3` terikat `event_id` `stock_in`, nol perubahan `atago_core::admit()`), `owner_supplier_price_history`, dan `owner_supplier_bonus_guards`. **(4) Siklus hidup & retensi (`ddfbb35`):** `OwnerMemoryStore::purge_tenant` kini membersihkan ketiga tabel `owner_supplier_*` (`owner_deferred_vlm_inbox` tetap lewat `purge_all_deferred_vlm`); `list_supplier_price_history` dibatasi `MAX_SUPPLIER_PRICE_HISTORY_LIST = 500`; `prune_expired_supplier_price_history` memakai `SUPPLIER_PRICE_HISTORY_RETENTION_MICROS` (365 hari) dan **tidak pernah** menghapus `owner_supplier_receipts`. Penjadwalan otomatis *prune* berada di luar `12B-5β` (`12B-5δ`/`12B-6`). |
| E-273 | (`12B-5β-3`, `ADR-0174` `P7`, `ADR-0175` `S5`; commit `ddfbb35`) *Zero-Downtime Rolling Audit* 30-detik & perluasan penjaga `R2`: **(1) Generator antrean mikro:** modul `crates/atago-client-engine/src/grosir/rolling_audit.rs` (`MAX_DAILY_ROLLING_AUDIT_ITEMS = 5`, `LOW_WATER_MAX_WHOLE_UNITS = 3`, `STALE_AUDIT_WINDOW_MICROS` 30 hari, `MAX_ROLLING_AUDIT_CANDIDATES = 5_000`), klasifikasi *dual-mode* satuan (`DualModeUnitGuidance`, `classify_uom_mode`), `AuditPriorityTier`, `build_daily_rolling_audit_queue` (dengan doctest `compile_fail` menolak `&Session<Cashier>`), dan `build_rolling_audit_variance_draft` yang memakai ulang `build_stock_adjustment_draft`. **(2) Persistensi SQLCipher:** tabel `owner_audit_queue` (`crates/atago-vault-sql/src/owner_audit_queue.rs`) menyimpan antrean Owner dengan `OwnerAuditStatusUpdate`, redaksi `Debug` atas `stock_value_minor`, dan `updated_at` monoton (penjaga *stale-timestamp* `WHEN ?5 >= updated_at` dicatat bila kelak direplikasi lintas perangkat). **(3) Penjaga `R2`:** `FORBIDDEN_BOUNDARY_TOKENS` di `fase12b5_beta_r2_guard` diperluas menjadi 23 token (menambah `DualModeUnitGuidance`, `AuditPriorityTier`). *Wiring* `grosir::*` ke `engine_core` serta cermin `atago-ffi`/`atago-agent` dijadwalkan di `12B-5γ`; uji `db_*` PG18 / OpenBao / perangkat fisik tidak berubah/belum dijalankan pada irisan ini. |
