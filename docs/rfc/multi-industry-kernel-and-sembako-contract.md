# RFC: Kontrak Kernel Bisnis Lintas-Industri & Paket *Sembako Advance*

- **Status:** Spesifikasi Kontrak Final Terkunci (`12B-0 v5` — Complete Universal Multi-Industry Kernel, Treasury/Equity, UU PDP & Paket Sembako)
- **Komponen Terkait:** `atago-client-engine`, `atago-ffi` (`Fase 11A`), modul bisnis `atago-core` & `atago-projector` (`Fase 12B`)
- **Prinsip Mutlak:** Kontrak byte Bagian 4, fungsi murni `atago_core::admit()`, enum `Decision`/`RejectCode`, pemeriksaan `#1`–`#15`, Vektor Emas `001`–`004`, serta tanda tangan approver `"ATAGO_APPROVE_V1:" || preimage` (`docs/SAD-v0.4.7.md`) **tetap beku 100%** dan tidak diubah satu byte pun.

---

## 1. Tujuan & Pemisahan Lapisan (Satu Kernel, Banyak Industri)

Agar satu kernel bisnis melayani banyak industri (**Sembako/Grosir**, **F&B**, **Ritel Varian/Apotek**, **Jasa/Bengkel**) tanpa percabangan `if industry == ...` yang saling mengganggu, sistem dibagi menjadi 4 lapisan tegas:

1. **Fondasi Kriptografi & Konsensus (`atago-core`, Beku):** `admit()`, preimage biner, `BLAKE3`, `Ed25519 + ML-DSA-65`, sertifikat kapabilitas, `StepUpPolicy`, dan verifikasi keseimbangan `body.entries`.
2. **Kernel Aplikasi & Kontrak Klien (`atago-client-engine` -> `atago-ffi`):** Tipe data universal (`EnabledCapabilities`, `CatalogItemView`, `CustomerSummaryView`, `CheckoutIntent`, `ReceiptViewState`), aritmetika integer (`i64` minor & `QTY_SCALE = 10_000`), serta eksekusi *off-main-thread*.
3. **Alur *Pipeline* & *Domain Extension Hooks* (`Rust Traits`):** Pemisahan deterministik menjadi 4 tahap:
   `PolicyRiskEvaluator -> PricingAndUomResolver -> VerticalExtensionHooks -> JournalCompiler`.
4. **Proyektor & Ekstensi CBOR Terisolasi (*Namespaced*):** Data spesifik industri dikurung di sub-map `body.ext.<namespace>` (`SAD §4.1`). Paket Sembako hanya membaca `body.ext.sembako_pack` dan `body.ext.container`; penambahan paket F&B (`body.ext.fnb_kitchen`) atau Apotek (`body.ext.pharma_fefo`) di masa depan **0% menyentuh** kode maupun data Sembako.

---

## 2. Lima Kontrak Inti Lintas-Industri (Bekal `Fase 11A / atago-ffi`)

Lapisan UI tipis (Android/Desktop/iOS/Web) tidak pernah mengetahui jenis industri toko. Seluruh perilaku antarmuka dikendalikan oleh kapabilitas dan kontrak berikut:

### 2.1 `EnabledCapabilities` (Deklarasi Kemampuan di `AppViewState`)
- `uom_packaging: bool` — tampilkan pemilih kemasan (`BKS` / `RCG` / `DUS`).
- `fractional_scale_qty: bool` — izinkan kuantitas pecahan berbasis `QTY_SCALE = 10_000` (mis. `0.25 KG`).
- `wholesale_price_tiers: bool` — tampilkan tangga harga grosir & kontrak pelanggan.
- `split_and_credit_payments: bool` — izinkan pembayaran campuran (*Cash + QRIS + Kasbon*) & panel pelanggan.
- `returnable_containers: bool` — tampilkan kontrol tukar/deposit/pinjam wadah (`FULL`/`EMPTY`/`LOAN`).
- Fitur industri lain nanti cukup menambah flag baru bernilai bawaan `false`.

### 2.2 Katalog & Pemisahan Satuan (`CatalogItemView` & `UomOptionView`)
Setiap produk memiliki 1 `base_uom_code` inventori atomik (`PCS` atau `GRAM`/`KG`) dan daftar `uom_options: Vec<UomOptionView>`:
- `uom_code: String`, `barcode: Option<String>` (karena *barcode* eceran, renceng, dan karton berbeda).
- `base_units_per_unit_scaled: u64` (konversi integer presisi penuh tanpa pembagian pecahan).
- `qty_rule: QtyInputRule`:
  - `WholeUnitOnly` (`DUS`, `RCG`, `BKS`) — engine menolak jika `qty_scaled % QTY_SCALE != 0` (mustahil menjual `0.3` dus).
  - `FractionalScaled { min_step_scaled: u64 }` (`KG`, `G`, `LTR`) — mendukung input timbangan presisi (`0.25 KG` = `2_500`).
- `unit_price_minor: i64`, `price_tiers: Vec<PriceTierView>`, `auto_unpack_from_parent: bool`, dan `container_policy: Option<ContainerPolicyView>`.

### 2.3 Ringkasan Plafon & Risiko Pelanggan (`CustomerSummaryView`)
- `customer_id`, `display_name`, `price_tier_code` (`UMUM`, `WARUNG`, `GROSIR`).
- `credit_limit_minor: i64`, `active_ar_minor: i64`, `overdue_ar_minor: i64`, dan **`available_credit_minor: i64`** (dihitung oleh Rust, bukan oleh UI).
- `credit_status: CustomerCreditStatus` (`Active`, `OverdueWarning`, `Blocked`) dan `active_container_loans: u64` (`QTY_SCALE`).

### 2.4 Visibilitas Data Sensitif (`Zero-HPP Isolation`, `SAD §8.2`)
- `atago-ffi`, `CatalogItemView`, `AppViewState`, maupun `ReceiptViewState` **dilarang keras** memuat field HPP (*Moving Average Cost*), nilai persediaan modal, atau margin keuntungan.
- Perhitungan HPP tetap hidup eksklusif di proyektor sisi server (`atago.item_cost_projections`) dan pandangan pemilik ber-`FORCE RLS`.

---

## 3. Kontrak Idempotensi, *Replay*, & Konflik Kebijakan (`StrictLww`)

### 3.1 Idempotensi Ketat `CheckoutIntent`
- Setiap `CheckoutIntent` wajib menyertakan `client_intent_id: [u8; 16]` yang dihasilkan sekali per aksi pembayaran.
- Sebelum merakit event, `atago-client-engine` menghitung:
  `intent_digest = BLAKE3("ATAGO_INTENT_V1:" || canonical_cbor(intent_payload_without_creds))`
  dan mengindeks `(client_intent_id, intent_digest, event_id)` di SQLCipher lokal:
  1. **`client_intent_id` sama + `intent_digest` identik:** eksekusi *idempotent replay* yang langsung mengembalikan `ReceiptViewState` terdahulu tanpa membuat event atau baris jurnal baru (*aman saat timeout jaringan/printer*).
  2. **`client_intent_id` sama + `intent_digest` berbeda:** tolak segera dengan `IdempotencyConflict` (*mencegah perubahan item, `payment_legs`, `rounding_minor`, atau `container_swaps` secara diam-diam saat percobaan ulang*).

### 3.2 Transaksi Offline vs Pembaruan Kebijakan Owner (`StrictLww`)
- Event offline yang sudah sah ditandatangani perangkat/aktor sebelum pembaruan kebijakan Owner tiba **tetap valid di `admit()`** berdasarkan sertifikat pada `occurred_at` (`SAD §5`).
- Payload transaksi menyertakan `body.policy_ref` (`policy_epoch` / `policy_event_id` yang aktif di perangkat saat transaksi disusun):
  - Proyektor menerima fakta kas/stok yang sudah terjadi dan memunculkan **`POLICY_DRIFT_ALERT`** di dasbor Owner bila kebijakan terbaru ternyata lebih ketat daripada versi saat offline.
  - Begitu kebijakan `StrictLww` terbaru tersinkron ke perangkat, **seluruh transaksi baru setelah sinkronisasi** wajib mematuhi kebijakan terbaru.

---

## 4. Aturan Harga, `rounding_minor`, & Persamaan Jurnal Eksak

### 4.1 Urutan Prioritas Evaluasi Harga (*Deterministic Precedence*)
Evaluasi harga satuan di Rust mengikuti urutan tegas (tertinggi ke terendah):
1. **Harga Kontrak Pelanggan (`CustomerContractPrice`):** harga khusus `(customer_id, item_id, uom_code)`.
2. **Tangga Grosir (*Tier + Quantity Ladder*):** kelompok `(customer_tier, uom_code)` dengan `min_qty_scaled` tertinggi yang tercapai.
3. **Promo Berwaktu (`ActiveTimeBoundedPromo`):** diverifikasi terhadap `occurred_at`; bawaan memakai `BestPriceWins` terhadap harga dasar (tanpa diskon ganda kecuali ditandai `Stackable` oleh Owner).
4. **Harga Katalog Dasar UoM (`BaseCatalogUomPrice`)**, dilanjutkan pengurangan *Manual Discount* (`>= 0`) serta *Cashier Rounding* (`rounding_minor: i64` bertanda).

### 4.2 Persamaan Keseimbangan Tagihan & Jurnal (`SAD §5.3`)
Dengan seluruh angka dalam `i64` (perhitungan menengah `i128` anti-overflow):
- `net_payable_minor = gross_items_minor - manual_discount_minor + tax_minor + rounding_minor`
- Wajib berlaku: **`sum(payment_legs.amount_minor) == net_payable_minor`** (setiap leg `amount_minor > 0`; maksimal 1 leg `ArCredit` dan wajib terikat `customer_id`).

Penerbitan `body.entries` (**wajib `sum(DEBIT) == sum(CREDIT)` dan dilarang keras menyisipkan baris `amount_minor == 0`**):
- **Sisi `DEBIT`:**
  - Setiap *payment leg* (`> 0`): `CASH`, `BANK_QRIS`, `BANK_TRANSFER`, atau `AR_RECEIVABLE`
  - Jika `manual_discount_minor > 0`: `SALES_DISCOUNT` (`manual_discount_minor`)
  - Jika `rounding_minor < 0`: `ROUNDING_LOSS` (`-rounding_minor`)
- **Sisi `CREDIT`:**
  - Pendapatan barang/isi (`SALES`, dan `CONTAINER_SALES` / `CONTAINER_DEPOSIT` bila ada komponen wadah terpisah) sejumlah `gross_items_minor`
  - Jika `tax_minor > 0`: `TAX_PAYABLE` (`tax_minor`)
  - Jika `rounding_minor > 0`: `ROUNDING_GAIN` (`rounding_minor`)

*(Secara aljabar, kedua sisi selalu bernilai identik `gross_items_minor + tax_minor + max(0, rounding_minor)` dengan setiap baris pasti `> 0`.)*

---

## 5. Siklus Piutang / Kasbon (`ArCredit`) & Pelunasan (`debt_settlement`)

### 5.1 Evaluasi Risiko Plafon
1. **`Warning` (Non-Blokir):** `active_ar_minor + new_credit <= credit_limit_minor`, utilitas mencapai `>= warning_threshold_bps`, dan `overdue_ar_minor == 0` -> transaksi tetap memakai `"sale"` disertai penanda peringatan pada UI.
2. **`StepUpRequired` (`"sale_authorized"`):** `(active_ar_minor + new_credit > credit_limit_minor)` **atau** `(overdue_ar_minor > 0)` (ketika kebijakan Owner mengizinkan override berotorisasi; bila `HardBlocked`, ditolak mutlak).
3. **Konflik Multi-Kasir Offline:** Bila 2 kasir offline memberi kasbon bersamaan hingga gabungan sinkron melewati plafon, proyektor tetap membukukan fakta piutang dan memicu **`OVER_LIMIT_ALERT`** ke Owner.

### 5.2 Aturan Pelunasan Cicilan (`debt_settlement`)
- Mode alokasi eksplisit: **`FifoOldestFirst`** (bawaan, melunasi faktur tertua yang masih terbuka lebih dulu) atau **`SpecificInvoices`** (urutan daftar ID faktur terikat).
- **Pembayaran Parsial (*Underpayment*):** Mengurangi sisa saldo faktur target; status faktur tetap terbuka (`PARTIAL`) hingga sisa `0`.
- **Pembayaran Berlebih (*Overpayment*):** Bawaan ditolak (**`RejectOverpayment`**); hanya diterima jika Owner mengaktifkan `CustomerAdvanceCredit`, di mana kelebihan masuk akun kewajiban **`CUSTOMER_ADVANCE_LIABILITY`** (`DEBIT CASH / CREDIT CUSTOMER_ADVANCE_LIABILITY`).
- Jurnal pelunasan baku: `DEBIT CASH` / `BANK_QRIS` vs `CREDIT AR_RECEIVABLE`.

---

## 6. Siklus Wadah Tukar (*Returnable Containers*: Gas LPG & Galon)

Seluruh kuantitas memakai `QTY_SCALE = 10_000` (tanpa *float*) dan mutasi tercatat eksplisit di `body.ext.container`:

1. **Tukar Kosong–Isi (`CheckoutIntent`):**
   - Stok **`FULL` berkurang `-sold_full_qty`**, stok **`EMPTY` bertambah `+empty_returned_qty`**, pendapatan `SALES` hanya nilai isi (`REFILL`).
2. **Beli / Deposit Tanpa Wadah Kosong (`CheckoutIntent`):**
   - Stok **`FULL` berkurang `-sold_full_qty`**, stok `EMPTY` tidak berubah, tagihan ditambah `CONTAINER_SALES` (jual putus) atau `CONTAINER_DEPOSIT` (titipan jaminan).
3. **Pinjam Wadah (`CheckoutIntent`, `loan_qty > 0`):**
   - **Wajib `customer_id`**; menambah saldo pinjaman wadah pelanggan (`active_container_loans += loan_qty`), dan naik menjadi `"sale_authorized"` bila melewati batas pinjam kebijakan Owner.
   - **Invarian wajib saat penjualan:** `empty_returned_qty + bought_or_deposit_qty + loan_qty == sold_full_qty`.
4. **Pengembalian Pinjaman (`container_return`) & Penyetoran ke Agen (`supplier_container_exchange`):**
   - Pelanggan mengembalikan wadah pinjaman: **`EMPTY += returned_qty`**, `active_container_loans -= returned_qty`; bila disertai pengembalian uang jaminan: `DEBIT CONTAINER_DEPOSIT / CREDIT CASH`.
   - Penyetoran ke agen/distributor (*restock*): **`EMPTY -= sent_empty_qty`**, **`FULL += received_full_qty`**, dan mencatat biaya kulakan isi (`DEBIT INVENTORY / CREDIT CASH` atau `AP_SUPPLIER`).

---

## 7. Pengikatan Konteks *Step-Up* (`"sale_authorized"`, `SAD §4.8 & §5.2`)

- UI tidak pernah menandatangani token atau mengirim `step_up_challenge_id` terpisah. UI hanya meneruskan `StepUpApproverCredentials` + `step_up_reason: StepUpReason` (`DiscountOverThreshold`, `RoundingOverThreshold`, `CreditLimitExceeded`, `OverdueAccountOverride`, `NegativeStockOverride`, `ContainerLoanOverThreshold`, `StockAdjustmentOverThreshold`).
- Engine menyisipkan `body.ext.step_up` (`reason_code`, `threshold_value`, `observed_value`) ke payload CBOR lalu menandatangani **preimage perangkat utuh** menggunakan `"ATAGO_APPROVE_V1:" || preimage` (`SAD §4.8`).
- Karena tipe eventnya dinaikkan menjadi **`"sale_authorized"`** (`StepUpPolicy::Required` di `TypeRegistry` server), aturan persetujuan kedua ditegakkan secara kriptografis oleh `admit()` (`#12`), bukan sekadar validasi sisi klien.

---

## 8. Aturan Tipe Wire CBOR, Pemisahan Kebijakan Jurnal, & Kepatuhan UU PDP (`SAD §4.1` & `§5.3`)

Seluruh struktur di dalam `body` dan `body.ext.<namespace>` wajib mematuhi pembaca CBOR deterministik ketat `atago-core`:
1. **Hanya 6 Tipe Nilai CBOR Sah:** integer tak bertanda (`u64`, batas maksimum `i64::MAX` untuk nilai waktu/uang), `bstr` (byte string), `text` (UTF-8), `TextList` (array string), `MapList` (array map berpanjang definit), dan `Map` (kunci teks terurut bytewise).
2. **Larangan Integer Negatif & Boolean CBOR:** Karena integer negatif dan nilai sederhana (`true`/`false`) ditolak sebagai `MALFORMED` oleh `admit()`, setiap besaran bertanda wajib dipecah menjadi `u64` + teks arah (mis. `rounding_direction: "GAIN" | "LOSS"` dan `rounding_minor: u64`), serta setiap bendera biner dikodekan sebagai `u64` (`0` = nonaktif, `1` = aktif).
3. **Daftar Item/Faktur sebagai `MapList`:** Array primitif selain teks tidak didukung; daftar barang, satuan, tangga harga, komponen BOM, atau alokasi faktur wajib dikodekan sebagai `MapList` (`[{...}, {...}]`).
4. **Pemisahan `JournalPolicy`:** Event bermutasi uang (`JournalPolicy::Required`) wajib menyertakan `2..=128` baris `body.entries` dengan `amount_minor > 0`. Event master data atau mutasi fisik internal tanpa arus uang (`JournalPolicy::Forbidden`) dilarang keras menyertakan kunci `entries`.
5. **Keranjang Tahan Lokal (*Parked Cart / Open Bill*):** Disimpan eksklusif di tabel lokal SQLCipher `parked_carts` pada `atago-client-engine` dan tidak pernah dikirim ke buku besar sebelum dieksekusi menjadi `sale` / `sale_authorized`.
6. **Isolasi Data Pribadi (`UU PDP` / *Right to Erasure*):** Karena buku besar `events` bersifat *append-only* dan permanen, payload CBOR di dalam `body` dan `body.ext.*` dilarang keras menyimpan PII mentah (nama lengkap, nomor HP/WA, NIK, atau alamat pelanggan/pemasok). Ledger hanya menyimpan identitas biner pseudonim (`customer_id: bstr(16)`, `supplier_id: bstr(16)`), sedangkan profil PII disimpan pada tabel direktori terpisah yang dapat disunting atau dianonimkan tanpa merusak integritas hash ledger.

---

## 9. Tabel Registri Event Resmi Fase 12B (`TypeRegistry`, `schema = 1`, Total 33 Tipe)

Seluruh 33 tipe berikut didaftarkan di `TypeRegistry` tanpa mengubah `atago-core::admit()`:

| Kelompok | `event_type` | `JournalPolicy` | `TimePolicy` | `StepUpPolicy` | Template Jurnal (`DEBIT` / `CREDIT`) |
|---|---|---|---|---|---|
| **Master Lokasi, Katalog, Harga, BOM, & Pelanggan (6)** | `location_upsert` | `Forbidden` | `StrictLww` | `Required` | *(Tanpa jurnal; cabang toko/gudang `location_id` + default mode pajak)* |
| | `catalog_uom_upsert` | `Forbidden` | `StrictLww` | `NotRequired` | *(Tanpa jurnal; LWW UoM, harga pusat/per-cabang, varian, open price, pajak, jasa/konsinyasi/serial)* |
| | `price_book_upsert` | `Forbidden` | `StrictLww` | `NotRequired` | *(Tanpa jurnal; daftar harga per saluran jual `WALK_IN`/`GOFOOD`/`GRABFOOD` & kontrak khusus pelanggan)* |
| | `promo_upsert` | `Forbidden` | `StrictLww` | `NotRequired` | *(Tanpa jurnal; promo berwaktu `start_at_utc`–`end_at_utc` & aturan `stackable`)* |
| | `item_bom_upsert` | `Forbidden` | `StrictLww` | `NotRequired` | *(Tanpa jurnal; komposisi paket bundling atau resep BOM saat jual)* |
| | `customer_credit_policy_upsert` | `Forbidden` | `StrictLww` | `Required` | *(Tanpa jurnal; atur plafon `credit_limit_minor` & batas pinjam wadah)* |
| **Inventori, FEFO, Produksi, & Transfer (8)** | `initial_stock` | `Required` | `OfflinePos` | `Required` | `DEBIT INVENTORY` / `CREDIT OPENING_EQUITY` |
| | `stock_in` | `Required` | `OfflinePos` | `NotRequired` | `DEBIT INVENTORY` *(termasuk alokasi proporsional `freight_minor`)* / `CREDIT CASH_VAULT` atau `AP_SUPPLIER` |
| | `stock_in_bonus` | `Forbidden` | `OfflinePos` | `NotRequired` | *(Tanpa jurnal; penerimaan 100% barang bonus pemasok Rp0, menurunkan HPP MAC)* |
| | `consignment_stock_in` | `Forbidden` | `OfflinePos` | `NotRequired` | *(Tanpa jurnal; penerimaan barang titip jual per `location_id`)* |
| | `stock_assembly` | `Forbidden` | `OfflinePos` | `NotRequired` | *(Tanpa jurnal; produksi/repacking bahan baku menjadi barang siap jual + HPP MAC)* |
| | `stock_transfer` | `Forbidden` | `OfflinePos` | `Required` | *(Tanpa jurnal; mutasi stok & HPP MAC antar-cabang `from_location_id -> to_location_id`)* |
| | `stock_adjustment` | `Required` | `OfflinePos` | `Required` | Opname/Rusak: `DEBIT/CREDIT INVENTORY_ADJUSTMENT` vs `INVENTORY`<br>Tester/Promo Internal: `DEBIT OPERATING_EXPENSE` / `CREDIT INVENTORY` |
| | `purchase_return` | `Required` | `OfflinePos` | `Required` | `DEBIT AP_SUPPLIER` atau `CASH_VAULT` / `CREDIT INVENTORY` *(retur ke pemasok)* |
| **Siklus Laci, Treasury, Modal, & Tutup Buku (7)** | `shift_open` | `Required` | `OfflinePos` | `NotRequired` | `DEBIT CASH_DRAWER` / `CREDIT CASH_VAULT` *(modal awal laci cabang)* |
| | `shift_close` | `Required` | `OfflinePos` | `Required` | Setor laci: `DEBIT CASH_VAULT` / `CREDIT CASH_DRAWER` (`counted_cash_minor`)<br>Selisih: `DEBIT/CREDIT CASH_OVER_SHORT` vs `CASH_DRAWER` |
| | `cash_payout` | `Required` | `OfflinePos` | `Required` | `DEBIT OPERATING_EXPENSE` / `CREDIT CASH_DRAWER` *(kas kecil dari laci)* |
| | `treasury_expense` | `Required` | `OfflinePos` | `Required` | `DEBIT OPERATING_EXPENSE` / `CREDIT CASH_VAULT` atau `BANK_TRANSFER` *(listrik, sewa, gaji)* |
| | `treasury_transfer` | `Required` | `OfflinePos` | `Required` | Setor/Tarik Brankas <-> Bank: `DEBIT BANK_TRANSFER` vs `CREDIT CASH_VAULT` |
| | `equity_movement` | `Required` | `OfflinePos` | `Required` | Suntik Modal: `DEBIT CASH_VAULT/BANK` / `CREDIT OWNER_EQUITY`<br>Tarik Prive: `DEBIT OWNER_DRAW` / `CREDIT CASH_VAULT/BANK` |
| | `daily_close` | `Forbidden` | `StrictLww` | `Required` | *(Jalur B ACID; mengunci ringkasan periode harian cabang & pemicu jangkar audit)* |
| **Penjualan, Void, & Retur Parsial (4)** | `sale` | `Required` | `OfflinePos` | `NotRequired` | `DEBIT` (`CASH_DRAWER` / `BANK_QRIS` / `BANK_TRANSFER` / `AR_RECEIVABLE` / `CUSTOMER_ADVANCE_LIABILITY` / `SALES_DISCOUNT` / `ROUNDING_LOSS`)<br>`CREDIT` (`SALES` / `CONTAINER_SALES` / `CONTAINER_DEPOSIT` / `SERVICE_CHARGE_PAYABLE` / `TAX_PAYABLE` / `ROUNDING_GAIN`)<br>*(Jika item konsinyasi: `DEBIT CONSIGNMENT_COST` / `CREDIT AP_CONSIGNMENT`)* |
| | `sale_authorized` | `Required` | `OfflinePos` | `Required` | Sama dengan `sale` *(diskon/open-price/rounding/plafon/stok minus/pinjam wadah di atas ambang)* |
| | `sale_reversal` | `Required` | `OfflinePos` | `Required` | Void penuh 1:1 `DEBIT <-> CREDIT` dari event induk (`body.reversal_of`) |
| | `sales_return` | `Required` | `OfflinePos` | `Required` | `DEBIT SALES_RETURN` (+ `TAX_PAYABLE` proporsional) / `CREDIT CASH_DRAWER` atau `AR_RECEIVABLE` atau `CUSTOMER_ADVANCE_LIABILITY` |
| **Piutang, Utang Pemasok, & Wadah (8)** | `customer_deposit_in` | `Required` | `OfflinePos` | `NotRequired` | `DEBIT CASH_DRAWER` atau `BANK_QRIS` / `CREDIT CUSTOMER_ADVANCE_LIABILITY` *(DP pelanggan)* |
| | `debt_settlement` | `Required` | `OfflinePos` | `NotRequired` | `DEBIT CASH_DRAWER` atau `BANK_QRIS` / `CREDIT AR_RECEIVABLE` *(opsional `CUSTOMER_ADVANCE_LIABILITY`)* |
| | `ap_settlement` | `Required` | `OfflinePos` | `Required` | `DEBIT AP_SUPPLIER` atau `AP_CONSIGNMENT` / `CREDIT CASH_VAULT` atau `BANK_TRANSFER` |
| | `ar_ap_adjustment` | `Required` | `OfflinePos` | `Required` | Hapus/Diskon Piutang: `DEBIT BAD_DEBT_EXPENSE` / `CREDIT AR_RECEIVABLE`<br>Rabat Pemasok: `DEBIT AP_SUPPLIER` / `CREDIT OTHER_INCOME` |
| | `container_loan_return` | `Forbidden` | `OfflinePos` | `NotRequired` | *(Tanpa jurnal; pengembalian wadah pinjaman murni tanpa uang jaminan)* |
| | `container_deposit_refund` | `Required` | `OfflinePos` | `Required` | `DEBIT CONTAINER_DEPOSIT` / `CREDIT CASH_DRAWER` |
| | `supplier_container_exchange` | `Required` | `OfflinePos` | `NotRequired` | `DEBIT INVENTORY` / `CREDIT CASH_DRAWER` atau `AP_SUPPLIER` |
| | `digital_payment_settled` | `Required` | `StrictLww` | `NotRequired` | `DEBIT BANK_QRIS` (`net_settled_minor`) + opsional `DEBIT PAYMENT_GATEWAY_FEE` (`mdr_fee_minor`) / `CREDIT CLEARING_DIGITAL_PAYMENT` (`gross_minor`) |

---

## 10. Spesifikasi Skema CBOR Eksplisit (`body.ext.*`)

Setiap payload memiliki akar tertutup `{ "schema": 1, "type": "<event_type>", "body": { "actor_id": bstr(16), "ext": { ... }, ... } }`.

### 10.1 `body.ext.sembako_pack` (untuk `sale`, `sale_authorized`)
- `client_intent_id`: `bstr(16)` (wajib; kunci idempotensi lokal)
- `location_id`: `bstr(16)` (wajib; identitas cabang/toko tempat transaksi terjadi)
- `receipt_seq`: `u64` (`> 0`; nomor urut struk manusia per cabang/perangkat)
- `order_label`: `text` (opsional; `""` jika kosong, atau label meja/antrean/platform/kendaraan seperti `"Meja 4"`, `"GoFood #882"`, `"Antrean 12"`)
- `policy_epoch`: `u64` (wajib; versi kebijakan `StrictLww` aktif)
- `price_book_code`: `text` (wajib; bawaan `"WALK_IN"`, atau `"GOFOOD"` / `"GRABFOOD"` / `"RESELLER"`)
- `customer_id`: `bstr(16)` (opsional; wajib jika memakai `AR_CREDIT`, `CUSTOMER_ADVANCE`, atau `loan_qty > 0`)
- `tax_mode`: `text` (`"NONE"` | `"EXCLUSIVE"` | `"INCLUSIVE"`)
- `service_charge_bps`: `u64` (`0` jika non-F&B; dihitung sebelum pajak)
- `service_charge_minor`: `u64`
- `tax_bps`: `u64` (`0` jika mode `"NONE"`)
- `tax_minor`: `u64`
- `lines`: `MapList` (`>= 1` baris), tiap elemen:
  - `item_id`: `bstr(16)`
  - `uom_code`: `text`
  - `qty_scaled`: `u64` (`> 0`, skala `10_000`)
  - `base_qty_scaled`: `u64` (`> 0`)
  - `unit_price_minor`: `u64` (harga satuan efektif setelah evaluasi kontrak/price book/tier/promo atau open price)
  - `line_subtotal_minor`: `u64` (nilai baris sebelum diskon per item)
  - `line_discount_minor`: `u64` (`0` jika tidak ada diskon per baris item)
  - `line_net_minor`: `u64` (`line_subtotal_minor - line_discount_minor`; jumlah seluruh `line_net_minor` membentuk `gross_items_minor`)
  - `serial_numbers`: `TextList` (opsional; wajib diisi jika item ber-`require_serial = 1`)
- `manual_discount_minor`: `u64` (`0` jika tidak ada diskon tambahan level struk)
- `rounding_direction`: `text` (`"NONE"` | `"GAIN"` | `"LOSS"`)
- `rounding_minor`: `u64` (`0` jika `"NONE"`)
- `payment_legs`: `MapList` (`>= 1` baris), tiap elemen:
  - `method_code`: `text` (`"CASH"` | `"BANK_QRIS"` | `"BANK_TRANSFER"` | `"AR_CREDIT"` | `"CUSTOMER_ADVANCE"`)
  - `amount_minor`: `u64` (`> 0`)
  - `external_ref`: `text` (opsional; ID referensi QRIS/VA)

### 10.2 `body.ext.step_up` (wajib pada semua event `StepUpPolicy::Required`)
- `reason_code`: `text` (`"DISCOUNT_OVER_THRESHOLD"` | `"OPEN_PRICE_BELOW_MIN"` | `"ROUNDING_OVER_THRESHOLD"` | `"CREDIT_LIMIT_EXCEEDED"` | `"OVERDUE_OVERRIDE"` | `"NEGATIVE_STOCK_OVERRIDE"` | `"CONTAINER_LOAN_OVER_THRESHOLD"` | `"STOCK_ADJUSTMENT"` | `"INITIAL_STOCK"` | `"STOCK_TRANSFER"` | `"PURCHASE_RETURN"` | `"SALES_RETURN"` | `"AP_SETTLEMENT"` | `"AR_AP_ADJUSTMENT"` | `"TREASURY_EXPENSE"` | `"TREASURY_TRANSFER"` | `"EQUITY_MOVEMENT"` | `"SHIFT_VARIANCE"` | `"CASH_PAYOUT"` | `"DEPOSIT_REFUND"` | `"SALE_REVERSAL"` | `"LOCATION_POLICY"` | `"CUSTOMER_POLICY"` | `"DAILY_CLOSE"`)
- `threshold_value`: `u64`
- `observed_value`: `u64`

### 10.3 `body.ext.inventory` (Lokasi, Katalog, Varian, Harga, BOM, Mutasi Stok, Produksi, & Transfer)
- **Pada `location_upsert`:**
  - `location_id`: `bstr(16)`, `location_code`: `text`, `location_name`: `text`
  - `location_type`: `text` (`"STORE"` | `"WAREHOUSE"`), `is_active`: `u64` (`0` | `1`)
  - `default_tax_mode`: `text` (`"NONE"` | `"EXCLUSIVE"` | `"INCLUSIVE"`), `default_tax_bps`: `u64`
- **Pada `catalog_uom_upsert`:**
  - `item_id`: `bstr(16)`, `base_uom_code`: `text`
  - `location_id`: `bstr(16)` (opsional; kosong = harga pusat seluruh cabang, terisi = menimpa harga khusus cabang tersebut)
  - `parent_product_id`: `bstr(16)` (opsional; pengelompok matriks varian ukuran/warna)
  - `variant_attributes`: `Map` (opsional; mis. `{ "size": "L", "color": "HITAM" }`)
  - `allow_open_price`: `u64` (`0` = harga terkunci katalog, `1` = kasir dapat mengubah harga saat transaksi)
  - `min_unit_price_minor`: `u64` (`0` jika tanpa batas; batas bawah sebelum memicu *step-up* `"OPEN_PRICE_BELOW_MIN"`)
  - `track_inventory`: `u64` (`0` = jasa/non-stok, `1` = barang stok)
  - `is_consignment`: `u64` (`0` = beli putus, `1` = konsinyasi/titip jual)
  - `require_serial`: `u64` (`0` | `1`)
  - `tax_mode`: `text` (`"NONE"` | `"EXCLUSIVE"` | `"INCLUSIVE"`), `tax_bps`: `u64`
  - `uom_options`: `MapList`, tiap elemen:
    - `{ "uom_code": text, "barcode": text, "base_units_per_unit_scaled": u64, "is_fractional": u64 (0|1), "min_step_scaled": u64, "unit_price_minor": u64, "auto_unpack": u64 (0|1), "price_tiers": MapList }`
    - Skema tiap elemen `price_tiers`: `{ "customer_tier_code": text, "min_qty_scaled": u64, "unit_price_minor": u64 }`
  - `container_policy`: `Map` (opsional: `{ "is_returnable": u64 (0|1), "deposit_minor": u64, "sale_price_minor": u64 }`)
- **Pada `price_book_upsert`:**
  - `price_book_id`: `bstr(16)`
  - `price_book_code`: `text` (`"WALK_IN"` | `"GOFOOD"` | `"GRABFOOD"` | `"RESELLER"` | `"CONTRACT"`)
  - `location_id`: `bstr(16)` (opsional; kosong = berlaku semua cabang)
  - `customer_id`: `bstr(16)` (opsional; wajib diisi jika `price_book_code == "CONTRACT"`)
  - `is_active`: `u64` (`0` | `1`)
  - `entries`: `MapList` (`>= 1` baris), tiap elemen: `{ "item_id": bstr(16), "uom_code": text, "unit_price_minor": u64 }`
- **Pada `promo_upsert`:**
  - `promo_id`: `bstr(16)`, `promo_code`: `text`
  - `location_id`: `bstr(16)` (opsional; kosong = berlaku semua cabang)
  - `start_at_utc`: `u64` (epoch ms), `end_at_utc`: `u64` (epoch ms)
  - `discount_type`: `text` (`"PERCENT_BPS"` | `"FIXED_MINOR"`), `discount_value`: `u64`
  - `stackable`: `u64` (`0` = `BestPriceWins`, `1` = dapat digabung dengan harga tier/channel), `is_active`: `u64` (`0` | `1`)
  - `target_items`: `MapList` (`>= 1` baris), tiap elemen: `{ "item_id": bstr(16), "uom_code": text, "min_qty_scaled": u64 }`
- **Pada `item_bom_upsert`:**
  - `parent_item_id`: `bstr(16)`
  - `components`: `MapList` (`>= 1` baris), tiap elemen: `{ "component_item_id": bstr(16), "component_base_qty_scaled": u64 }`
- **Pada `initial_stock`, `stock_in`, `stock_in_bonus`, `consignment_stock_in`, `stock_adjustment`, `purchase_return`:**
  - `movement_id`: `bstr(16)` (wajib; idempotensi dokumen)
  - `location_id`: `bstr(16)` (wajib; cabang/gudang tujuan atau asal)
  - `direction`: `text` (`"IN"` | `"OUT"`)
  - `adjustment_reason`: `text` (wajib pada `stock_adjustment`: `"OPNAME_VARIANCE"` | `"DAMAGED_EXPIRED"` | `"INTERNAL_USE_PROMO"`; kosong `""` pada tipe lain)
  - `supplier_id`: `bstr(16)` (opsional), `supplier_ref`: `text` (opsional)
  - `freight_minor`: `u64` (`0` jika tanpa ongkir/kuli bongkar; pada `stock_in` dialokasikan proporsional berdasarkan `line_cost_minor` ke HPP MAC `INVENTORY`)
  - `lines`: `MapList` (`>= 1` baris), tiap elemen:
    - `item_id`: `bstr(16)`
    - `base_qty_scaled`: `u64` (`> 0`)
    - `unit_cost_minor`: `u64` (`>= 0`; wajib `0` pada `stock_in_bonus`)
    - `line_cost_minor`: `u64`
    - `batch_code`: `text` (opsional; `""` jika tanpa batch)
    - `expiry_date_utc`: `text` (opsional; `"YYYY-MM-DD"` atau `""` jika non-kedaluwarsa)
    - `serial_numbers`: `TextList` (opsional; wajib jika `require_serial = 1`)
- **Pada `stock_assembly`:**
  - `assembly_id`: `bstr(16)`, `location_id`: `bstr(16)`
  - `output_item_id`: `bstr(16)`, `output_base_qty_scaled`: `u64` (`> 0`)
  - `output_batch_code`: `text` (opsional), `output_expiry_date_utc`: `text` (opsional)
  - `inputs`: `MapList` (`>= 1` baris), tiap elemen: `{ "item_id": bstr(16), "used_base_qty_scaled": u64, "waste_base_qty_scaled": u64, "batch_code": text }`
- **Pada `stock_transfer`:**
  - `transfer_id`: `bstr(16)`
  - `from_location_id`: `bstr(16)`, `to_location_id`: `bstr(16)` (wajib `!= from_location_id`)
  - `lines`: `MapList` (`>= 1` baris), tiap elemen: `{ "item_id": bstr(16), "base_qty_scaled": u64, "batch_code": text, "serial_numbers": TextList }`

### 10.4 `body.ext.returns` (untuk `sales_return` — Retur Parsial)
- `return_id`: `bstr(16)`, `location_id`: `bstr(16)`, `original_sale_event_id`: `bstr(16)`
- `refund_method_code`: `text` (`"CASH"` | `"BANK_TRANSFER"` | `"AR_CREDIT"` | `"CUSTOMER_ADVANCE"`)
- `customer_id`: `bstr(16)` (opsional; wajib jika refund memotong `AR_CREDIT` atau masuk `CUSTOMER_ADVANCE`)
- `lines`: `MapList` (`>= 1` baris), tiap elemen:
  - `item_id`: `bstr(16)`, `uom_code`: `text`, `qty_scaled`: `u64` (`> 0`), `base_qty_scaled`: `u64` (`> 0`)
  - `refund_minor`: `u64` (`> 0`), `restock`: `u64` (`1` = kembalikan ke stok cabang, `0` = rusak/susut)
  - `serial_numbers`: `TextList` (opsional)

### 10.5 `body.ext.shift_cash` (untuk `shift_open`, `shift_close`, `cash_payout`, `treasury_expense`, `treasury_transfer`, `equity_movement`, `daily_close`)
- **Pada `shift_open`:** `{ "shift_id": bstr(16), "location_id": bstr(16), "opening_cash_minor": u64 }`
- **Pada `shift_close`:** `{ "shift_id": bstr(16), "location_id": bstr(16), "expected_cash_minor": u64, "counted_cash_minor": u64, "variance_direction": text ("NONE"|"OVER"|"SHORT"), "variance_minor": u64 }`
- **Pada `cash_payout`:** `{ "shift_id": bstr(16), "location_id": bstr(16), "expense_category": text, "amount_minor": u64, "note": text }`
- **Pada `treasury_expense`:** `{ "expense_id": bstr(16), "location_id": bstr(16), "source_account": text ("CASH_VAULT"|"BANK_TRANSFER"), "expense_category": text, "amount_minor": u64, "external_ref": text, "note": text }`
- **Pada `treasury_transfer`:** `{ "transfer_id": bstr(16), "location_id": bstr(16), "from_account": text ("CASH_VAULT"|"BANK_TRANSFER"), "to_account": text ("CASH_VAULT"|"BANK_TRANSFER"), "amount_minor": u64, "external_ref": text }`
- **Pada `equity_movement`:** `{ "movement_id": bstr(16), "location_id": bstr(16), "direction": text ("INJECT"|"DRAW"), "account_code": text ("CASH_VAULT"|"BANK_TRANSFER"), "amount_minor": u64, "external_ref": text, "note": text }`
- **Pada `daily_close`:** `{ "location_id": bstr(16), "business_date_utc": text ("YYYY-MM-DD"), "closed_shift_ids": MapList ([{ "shift_id": bstr(16) }]), "total_net_sales_minor": u64 }`

### 10.6 `body.ext.ar_credit` (Pelanggan, DP, Piutang, Utang Pemasok, Penyesuaian AR/AP, & Settlement Digital)
- **Pada `customer_credit_policy_upsert`:** `{ "customer_id": bstr(16), "price_tier_code": text, "credit_limit_minor": u64, "warning_threshold_bps": u64, "max_container_loan_scaled": u64, "credit_status": text ("ACTIVE"|"BLOCKED") }`
- **Pada `customer_deposit_in`:** `{ "customer_id": bstr(16), "location_id": bstr(16), "amount_minor": u64, "method_code": text ("CASH"|"BANK_QRIS"|"BANK_TRANSFER"), "note": text }`
- **Pada `debt_settlement`:**
  - `customer_id`: `bstr(16)`, `location_id`: `bstr(16)`
  - `allocation_mode`: `text` (`"FIFO_OLDEST_FIRST"` | `"SPECIFIC_INVOICES"`)
  - `allow_advance_credit`: `u64` (`0` | `1`), `paid_minor`: `u64` (`> 0`), `method_code`: `text` (`"CASH"` | `"BANK_QRIS"` | `"BANK_TRANSFER"`)
  - `specific_invoices`: `MapList` (opsional; `[{ "sale_event_id": bstr(16), "allocated_minor": u64 }]`)
- **Pada `ap_settlement`:**
  - `settlement_id`: `bstr(16)`, `location_id`: `bstr(16)`, `supplier_id`: `bstr(16)`
  - `liability_type`: `text` (`"AP_SUPPLIER"` | `"AP_CONSIGNMENT"`)
  - `paid_minor`: `u64` (`> 0`), `method_code`: `text` (`"CASH_VAULT"` | `"BANK_TRANSFER"`), `external_ref`: `text` (opsional)
- **Pada `ar_ap_adjustment`:**
  - `adjustment_id`: `bstr(16)`, `location_id`: `bstr(16)`
  - `party_type`: `text` (`"CUSTOMER_AR"` | `"SUPPLIER_AP"`), `party_id`: `bstr(16)`
  - `reason_code`: `text` (`"BAD_DEBT_WRITE_OFF"` | `"SETTLEMENT_ROUNDING_WAIVER"` | `"SUPPLIER_REBATE"`)
  - `amount_minor`: `u64` (`> 0`), `note`: `text`
- **Pada `digital_payment_settled`:**
  - `settlement_id`: `bstr(16)`, `location_id`: `bstr(16)`
  - `method_code`: `text` (`"BANK_QRIS"` | `"BANK_TRANSFER"`), `external_ref`: `text`
  - `gross_minor`: `u64`, `mdr_fee_minor`: `u64`, `net_settled_minor`: `u64` (wajib `gross_minor == net_settled_minor + mdr_fee_minor`)

### 10.7 `body.ext.container` (untuk `sale`, `sale_authorized`, `container_loan_return`, `container_deposit_refund`, `supplier_container_exchange`)
- `location_id`: `bstr(16)`
- `containers`: `MapList` (`>= 1` baris), tiap elemen:
  - `container_item_id`: `bstr(16)`
  - `sold_full_qty_scaled`: `u64`
  - `empty_returned_qty_scaled`: `u64`
  - `bought_or_deposit_qty_scaled`: `u64`
  - `loan_qty_scaled`: `u64`
  - `sent_empty_qty_scaled`: `u64` & `received_full_qty_scaled`: `u64`

---

## 11. Bagan Akun Baku Fase 12B (`account_code`, Total 29 Akun) & Isolasi Peran

Seluruh kode akun mematuhi pola `[A-Z0-9_]{1,32}` (`SAD §5.3`) dan diproyeksikan oleh `atago_projector` di bawah `FORCE ROW LEVEL SECURITY`:

| `account_code` | Kelompok Akun | Saldo Normal | Akses Baca (`RLS`) |
|---|---|---|---|
| `CASH_DRAWER` | Kas Laci Kasir Aktif (per Cabang) | `DEBIT` | Kasir (shift aktif) & Owner |
| `CASH_VAULT` | Kas Utama / Brankas Toko | `DEBIT` | Owner & Auditor |
| `BANK_QRIS` / `BANK_TRANSFER` | Rekening / Settlement Digital | `DEBIT` | Owner & Auditor |
| `CLEARING_DIGITAL_PAYMENT` | Akun Perantara QRIS/VA | `CREDIT` | Owner & Auditor |
| `AR_RECEIVABLE` | Piutang Pelanggan (*Kasbon*) | `DEBIT` | Kasir (plafon pelanggan) & Owner |
| `INVENTORY` | Persediaan Barang Dagang (Nilai Modal) | `DEBIT` | **Hanya Owner & Auditor** (`Zero-HPP`) |
| `CONTAINER_DEPOSIT` | Titipan Jaminan Wadah Pelanggan | `CREDIT` | Kasir & Owner |
| `CUSTOMER_ADVANCE_LIABILITY` | Uang Muka / DP & Kelebihan Bayar Pelanggan | `CREDIT` | Kasir & Owner |
| `AP_SUPPLIER` / `AP_CONSIGNMENT` | Utang Pemasok Putus & Utang Konsinyasi | `CREDIT` | Owner & Auditor |
| `OPENING_EQUITY` | Modal Saldo Awal Sistem | `CREDIT` | Owner & Auditor |
| `OWNER_EQUITY` / `OWNER_DRAW` | Suntik Modal Pemilik & Tarik Prive | `CREDIT` / `DEBIT` | Owner & Auditor |
| `SALES` / `CONTAINER_SALES` | Pendapatan Penjualan Barang & Wadah | `CREDIT` | Owner & Auditor |
| `OTHER_INCOME` | Pendapatan Lain-Lain & Rabat Pemasok | `CREDIT` | Owner & Auditor |
| `SALES_DISCOUNT` / `SALES_RETURN` | Potongan Penjualan & Retur Parsial | `DEBIT` | Owner & Auditor |
| `SERVICE_CHARGE_PAYABLE` | Titipan / Pendapatan *Service Charge* | `CREDIT` | Owner & Auditor |
| `TAX_PAYABLE` | Utang PPN / PB1 Penjualan | `CREDIT` | Owner & Auditor |
| `ROUNDING_GAIN` / `ROUNDING_LOSS` | Selisih Pembulatan Kasir | `CREDIT` / `DEBIT` | Owner & Auditor |
| `CASH_OVER_SHORT` | Selisih Kas Laci (*Shift Close*) | `DEBIT` | Owner & Auditor |
| `INVENTORY_ADJUSTMENT` | Selisih Opname / Susut Persediaan | `DEBIT` | **Hanya Owner & Auditor** |
| `CONSIGNMENT_COST` | Beban Bagi Hasil Barang Konsinyasi | `DEBIT` | **Hanya Owner & Auditor** |
| `OPERATING_EXPENSE` | Biaya Operasional Kas Kecil / Brankas / Promo | `DEBIT` | Owner & Auditor |
| `PAYMENT_GATEWAY_FEE` | Biaya MDR / Administrasi QRIS & VA | `DEBIT` | Owner & Auditor |
| `BAD_DEBT_EXPENSE` | Beban Penghapusan Piutang & Selisih Pelunasan | `DEBIT` | Owner & Auditor |

---

## 12. Peta Eksekusi Bertahap Fase 12B (Selaras `ROADMAP.md`)

| Sub-Irisan | Fokus Pekerjaan | Kriteria Selesai (*Done*) |
|---|---|---|
| **`12B-0`** | Pengesahan kontrak final (`12B-0 v5`) di RFC & sinkronisasi `ROADMAP.md` (`SAD-v0.4.7.md` -> `SAD-v0.5.0.md`). | Seluruh 33 `event_type`, multivarian harga, CBOR `body.ext.*`, 29 bagan akun, & isolasi PII UU PDP dikunci tanpa celah. |
| **`12B-1A`** | **Multi-Cabang, Multi-UoM, Varian, Price Book, Saldo Awal, Batch FEFO, & HPP MAC:** `location_upsert`, `catalog_uom_upsert`, `price_book_upsert`, `promo_upsert`, `initial_stock`, `stock_in` (+ `freight_minor`), `stock_in_bonus`, `consignment_stock_in`, `stock_transfer`, `stock_adjustment`, `purchase_return`, & migrasi RLS `0029`. | Stok, harga per cabang/saluran, & HPP MAC (termasuk alokasi ongkir) terhitung otomatis dengan pemotongan FEFO dan isolasi HPP 100%. |
| **`12B-1B`** | **Bundling / Resep (`BOM`), Produksi (`stock_assembly`), & Serial/IMEI:** `item_bom_upsert`, `stock_assembly`, serta pelacakan `serial_numbers` 1:1. | Produksi bahan baku dan penjualan paket/menu otomatis memotong komponen stok & mencatat nomor seri unit. |
| **`12B-2`** | **Shift Kasir, Payout, Treasury, Modal/Prive, & Tutup Buku Cabang:** `shift_open`, `shift_close` (`CASH_OVER_SHORT`), `cash_payout`, `treasury_expense`, `treasury_transfer`, `equity_movement`, & `daily_close` (Jalur B ACID). | Laci kasir terikat *shift* & `location_id`, beban brankas/bank & modal/prive tercatat, & selisih kas terkunci. |
| **`12B-3`** | **POS Lanjutan, Retur Parsial, Pajak, DP, Piutang, AP, & Wadah:** `sale_authorized`, `sales_return`, `customer_deposit_in`, `debt_settlement` (`FIFO`), `ap_settlement`, `ar_ap_adjustment`, `container_*`, evaluasi *price book*/promo/*open price*/diskon baris, mode pajak `"NONE"\|"INCLUSIVE"\|"EXCLUSIVE"` + *service charge*, `receipt_seq`/`order_label`, & *parked cart* lokal. | Seluruh transaksi kompleks, utang pemasok, penyesuaian AR/AP, & retur sebagian lulus `atago-sim` deterministik. |
| **`12B-4`** | **QRIS/VA Jalur B (MDR) & Laporan Owner Multi-Cabang:** `digital_payment_settled` (`PAYMENT_GATEWAY_FEE`) + laporan laba rugi / HPP MAC / peringatan kedaluwarsa di `atago_owner_reader`. | Pembayaran digital ACID (termasuk potongan MDR) & laporan owner per cabang/konsolidasi lulus `13/13` gerbang `gates.sh`. |
| **`12B-5`** | **Operasional Lapangan & *Onboarding*:** *Self-Service Tenant Sign-Up*, QR *Invite Pairing* kasir, impor katalog massal, ekspor *backup* SQLCipher terenkripsi, & UI *recovery* karantina. | Siap uji coba pengguna nyata di lapangan tanpa konfigurasi manual sysadmin. |
