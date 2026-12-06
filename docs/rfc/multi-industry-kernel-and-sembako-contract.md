# RFC: Kontrak Kernel Bisnis Lintas-Industri & Paket *Sembako Advance*

- **Status:** Spesifikasi Kontrak Terkunci (`12B-0` — Acuan Resmi `Fase 12B`)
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

## 8. Aturan Tipe Wire CBOR & Pemisahan Kebijakan Jurnal (`SAD §4.1` & `§5.3`)

Seluruh struktur di dalam `body` dan `body.ext.<namespace>` wajib mematuhi pembaca CBOR deterministik ketat `atago-core`:
1. **Hanya 6 Tipe Nilai CBOR Sah:** integer tak bertanda (`u64`, batas maksimum `i64::MAX` untuk nilai waktu/uang), `bstr` (byte string), `text` (UTF-8), `TextList` (array string), `MapList` (array map berpanjang definit), dan `Map` (kunci teks terurut bytewise).
2. **Larangan Integer Negatif & Boolean CBOR:** Karena integer negatif dan nilai sederhana (`true`/`false`) ditolak sebagai `MALFORMED` oleh `admit()`, setiap besaran bertanda wajib dipecah menjadi `u64` + teks arah (misalnya `rounding_direction: "GAIN" | "LOSS"` dan `rounding_minor: u64`), serta setiap bendera biner dikodekan sebagai `u64` (`0` = nonaktif, `1` = aktif).
3. **Daftar Item/Faktur sebagai `MapList`:** Array primitif selain teks tidak didukung; daftar barang, satuan, atau alokasi faktur wajib dikodekan sebagai `MapList` (`[{...}, {...}]`).
4. **Pemisahan `JournalPolicy`:** Event yang membawa mutasi uang (`JournalPolicy::Required`) wajib menyertakan `2..=128` baris `body.entries` dengan `amount_minor > 0`. Event master data atau mutasi fisik murni tanpa uang (`JournalPolicy::Forbidden`) dilarang keras menyertakan kunci `entries`.

---

## 9. Tabel Registri Event Resmi Fase 12B (`TypeRegistry`, `schema = 1`)

Seluruh tipe berikut didaftarkan di `TypeRegistry` tanpa mengubah `atago-core::admit()`:

| Kelompok | `event_type` | `JournalPolicy` | `TimePolicy` | `StepUpPolicy` | Template Jurnal (`DEBIT` / `CREDIT`) |
|---|---|---|---|---|---|
| **Master Katalog & Pelanggan** | `catalog_uom_upsert` | `Forbidden` | `StrictLww` | `NotRequired` | *(Tanpa jurnal; LWW per atribut UoM & tangga harga)* |
| | `customer_credit_policy_upsert` | `Forbidden` | `StrictLww` | `Required` | *(Tanpa jurnal; atur plafon `credit_limit_minor` & batas pinjam wadah)* |
| **Inventori & HPP MAC** | `initial_stock` | `Required` | `OfflinePos` | `Required` | `DEBIT INVENTORY` / `CREDIT OPENING_EQUITY` |
| | `stock_in` | `Required` | `OfflinePos` | `NotRequired` | `DEBIT INVENTORY` / `CREDIT CASH` atau `AP_SUPPLIER` |
| | `stock_adjustment` | `Required` | `OfflinePos` | `Required` | Susut/Rusak: `DEBIT INVENTORY_ADJUSTMENT` / `CREDIT INVENTORY`<br>Lebih Opname: `DEBIT INVENTORY` / `CREDIT INVENTORY_ADJUSTMENT` |
| **Siklus Laci & Tutup Buku** | `shift_open` | `Required` | `OfflinePos` | `NotRequired` | `DEBIT CASH_DRAWER` / `CREDIT CASH_VAULT` *(modal awal laci)* |
| | `shift_close` | `Required` | `OfflinePos` | `Required` | Setor laci: `DEBIT CASH_VAULT` / `CREDIT CASH_DRAWER` (`counted_cash_minor`)<br>Jika selisih: `DEBIT CASH_OVER_SHORT` / `CREDIT CASH_DRAWER` *(kurang)* atau `DEBIT CASH_DRAWER` / `CREDIT CASH_OVER_SHORT` *(lebih)* |
| | `cash_payout` | `Required` | `OfflinePos` | `Required` | `DEBIT OPERATING_EXPENSE` / `CREDIT CASH_DRAWER` |
| | `daily_close` | `Forbidden` | `StrictLww` | `Required` | *(Jalur B ACID; mengunci ringkasan periode harian & pemicu jangkar audit)* |
| **Penjualan & Reversal** | `sale` | `Required` | `OfflinePos` | `NotRequired` | `DEBIT` (`CASH_DRAWER` / `BANK_QRIS` / `BANK_TRANSFER` / `AR_RECEIVABLE` / `SALES_DISCOUNT` / `ROUNDING_LOSS`)<br>`CREDIT` (`SALES` / `CONTAINER_SALES` / `CONTAINER_DEPOSIT` / `TAX_PAYABLE` / `ROUNDING_GAIN`) |
| | `sale_authorized` | `Required` | `OfflinePos` | `Required` | Sama dengan `sale` *(untuk diskon/rounding/plafon/stok minus/pinjam wadah di atas ambang)* |
| | `sale_reversal` | `Required` | `OfflinePos` | `Required` | Pembalikan 1:1 `DEBIT <-> CREDIT` dari event induk (`body.reversal_of`, tanpa kuantitas independen) |
| **Piutang & Wadah Tukar** | `debt_settlement` | `Required` | `OfflinePos` | `NotRequired` | `DEBIT CASH_DRAWER` atau `BANK_QRIS` / `CREDIT AR_RECEIVABLE` *(opsional `CUSTOMER_ADVANCE_LIABILITY`)* |
| | `container_loan_return` | `Forbidden` | `OfflinePos` | `NotRequired` | *(Tanpa jurnal; pengembalian wadah pinjaman murni tanpa uang jaminan)* |
| | `container_deposit_refund` | `Required` | `OfflinePos` | `Required` | `DEBIT CONTAINER_DEPOSIT` / `CREDIT CASH_DRAWER` |
| | `supplier_container_exchange` | `Required` | `OfflinePos` | `NotRequired` | `DEBIT INVENTORY` / `CREDIT CASH_DRAWER` atau `AP_SUPPLIER` *(kulakan isi + tukar wadah kosong)* |
| **Pembayaran Digital** | `digital_payment_settled` | `Required` | `StrictLww` | `NotRequired` | `DEBIT BANK_QRIS` atau `BANK_TRANSFER` / `CREDIT CLEARING_DIGITAL_PAYMENT` *(konfirmasi Jalur B)* |

---

## 10. Spesifikasi Skema CBOR Eksplisit (`body.ext.*`)

Setiap payload tetap memiliki akar tertutup `{ "schema": 1, "type": "<event_type>", "body": { "actor_id": bstr(16), "ext": { ... }, ... } }`.

### 10.1 `body.ext.sembako_pack` (untuk `sale`, `sale_authorized`)
- `client_intent_id`: `bstr(16)` (wajib; kunci idempotensi lokal)
- `policy_epoch`: `u64` (wajib; referensi versi kebijakan `StrictLww` saat transaksi dibuat)
- `customer_id`: `bstr(16)` (opsional; wajib jika ada leg `AR_RECEIVABLE` atau `loan_qty > 0`)
- `lines`: `MapList` (wajib, `>= 1` baris), tiap elemen:
  - `item_id`: `bstr(16)`
  - `uom_code`: `text` (mis. `"DUS"`, `"RCG"`, `"PCS"`, `"KG"`)
  - `qty_scaled`: `u64` (`> 0`, skala `10_000`)
  - `base_qty_scaled`: `u64` (`> 0`, hasil konversi ke satuan atomik inventori)
  - `unit_price_minor`: `u64`
  - `line_gross_minor`: `u64`
- `manual_discount_minor`: `u64` (`0` jika tidak ada)
- `tax_minor`: `u64` (`0` jika tidak ada)
- `rounding_direction`: `text` (`"NONE"` | `"GAIN"` | `"LOSS"`)
- `rounding_minor`: `u64` (`0` jika `"NONE"`)
- `payment_legs`: `MapList` (wajib, `>= 1` baris), tiap elemen:
  - `method_code`: `text` (`"CASH"` | `"BANK_QRIS"` | `"BANK_TRANSFER"` | `"AR_CREDIT"`)
  - `amount_minor`: `u64` (`> 0`)
  - `external_ref`: `text` (opsional; ID referensi QRIS/VA)

### 10.2 `body.ext.step_up` (wajib pada semua event `StepUpPolicy::Required`)
- `reason_code`: `text` (`"DISCOUNT_OVER_THRESHOLD"` | `"ROUNDING_OVER_THRESHOLD"` | `"CREDIT_LIMIT_EXCEEDED"` | `"OVERDUE_OVERRIDE"` | `"NEGATIVE_STOCK_OVERRIDE"` | `"CONTAINER_LOAN_OVER_THRESHOLD"` | `"STOCK_ADJUSTMENT"` | `"INITIAL_STOCK"` | `"SHIFT_VARIANCE"` | `"CASH_PAYOUT"` | `"DEPOSIT_REFUND"` | `"SALE_REVERSAL"` | `"CUSTOMER_POLICY"` | `"DAILY_CLOSE"`)
- `threshold_value`: `u64`
- `observed_value`: `u64`

### 10.3 `body.ext.inventory` (untuk `catalog_uom_upsert`, `initial_stock`, `stock_in`, `stock_adjustment`)
- **Pada `catalog_uom_upsert`:**
  - `item_id`: `bstr(16)`
  - `base_uom_code`: `text` (mis. `"PCS"`, `"GRAM"`)
  - `uom_options`: `MapList`, tiap elemen: `{ "uom_code": text, "barcode": text, "base_units_per_unit_scaled": u64, "is_fractional": u64 (0|1), "min_step_scaled": u64, "unit_price_minor": u64, "auto_unpack": u64 (0|1), "price_tiers": MapList }`
  - `container_policy`: `Map` (opsional: `{ "is_returnable": u64 (0|1), "deposit_minor": u64, "sale_price_minor": u64 }`)
- **Pada `initial_stock`, `stock_in`, `stock_adjustment`:**
  - `movement_id`: `bstr(16)` (wajib; idempotensi dokumen penerimaan/opname)
  - `direction`: `text` (`"IN"` untuk `initial_stock`/`stock_in`, atau `"IN"` | `"OUT"` untuk `stock_adjustment`)
  - `supplier_ref`: `text` (opsional; nomor nota kulakan pada `stock_in`)
  - `lines`: `MapList` (`>= 1` baris), tiap elemen:
    - `item_id`: `bstr(16)`
    - `base_qty_scaled`: `u64` (`> 0`)
    - `unit_cost_minor`: `u64` (`>= 0`; wajib `> 0` pada `initial_stock` & `stock_in` untuk pembaruan *HPP Moving Average Cost* di `atago.item_cost_projections`)
    - `line_cost_minor`: `u64`

### 10.4 `body.ext.shift_cash` (untuk `shift_open`, `shift_close`, `cash_payout`, `daily_close`)
- **Pada `shift_open`:** `{ "shift_id": bstr(16), "opening_cash_minor": u64 }` (`> 0` jika jurnal `Required`, atau `1` minimal)
- **Pada `shift_close`:** `{ "shift_id": bstr(16), "expected_cash_minor": u64, "counted_cash_minor": u64, "variance_direction": text ("NONE"|"OVER"|"SHORT"), "variance_minor": u64 }`
- **Pada `cash_payout`:** `{ "shift_id": bstr(16), "expense_category": text, "amount_minor": u64, "note": text }`
- **Pada `daily_close`:** `{ "business_date_utc": text ("YYYY-MM-DD"), "closed_shift_ids": MapList ([{ "shift_id": bstr(16) }]), "total_net_sales_minor": u64 }`

### 10.5 `body.ext.ar_credit` (untuk `customer_credit_policy_upsert`, `debt_settlement`)
- **Pada `customer_credit_policy_upsert`:** `{ "customer_id": bstr(16), "price_tier_code": text, "credit_limit_minor": u64, "warning_threshold_bps": u64, "max_container_loan_scaled": u64, "credit_status": text ("ACTIVE"|"BLOCKED") }`
- **Pada `debt_settlement`:**
  - `customer_id`: `bstr(16)`
  - `allocation_mode`: `text` (`"FIFO_OLDEST_FIRST"` | `"SPECIFIC_INVOICES"`)
  - `allow_advance_credit`: `u64` (`0` | `1`)
  - `paid_minor`: `u64` (`> 0`)
  - `method_code`: `text` (`"CASH"` | `"BANK_QRIS"` | `"BANK_TRANSFER"`)
  - `specific_invoices`: `MapList` (opsional; `[{ "sale_event_id": bstr(16), "allocated_minor": u64 }]`)

### 10.6 `body.ext.container` (untuk `sale`, `sale_authorized`, `container_loan_return`, `container_deposit_refund`, `supplier_container_exchange`)
- `containers`: `MapList` (`>= 1` baris), tiap elemen:
  - `container_item_id`: `bstr(16)`
  - `sold_full_qty_scaled`: `u64` (pada penjualan)
  - `empty_returned_qty_scaled`: `u64` (pada penjualan / `container_loan_return` / `container_deposit_refund`)
  - `bought_or_deposit_qty_scaled`: `u64` (pada penjualan tanpa tukar kosong)
  - `loan_qty_scaled`: `u64` (pada penjualan pinjam wadah; wajib `customer_id`)
  - `sent_empty_qty_scaled`: `u64` & `received_full_qty_scaled`: `u64` (pada `supplier_container_exchange`)

---

## 11. Bagan Akun Baku Fase 12B (`account_code`) & Isolasi Peran

Seluruh kode akun mematuhi pola `[A-Z0-9_]{1,32}` (`SAD §5.3`) dan diproyeksikan oleh `atago_projector` di bawah `FORCE ROW LEVEL SECURITY`:

| `account_code` | Kelompok Akun | Saldo Normal | Akses Baca (`RLS`) |
|---|---|---|---|
| `CASH_DRAWER` | Kas Laci Kasir Aktif | `DEBIT` | Kasir (shift aktif) & Owner |
| `CASH_VAULT` | Kas Utama / Brankas Toko | `DEBIT` | Owner & Auditor |
| `BANK_QRIS` / `BANK_TRANSFER` | Rekening / Settlement Digital | `DEBIT` | Owner & Auditor |
| `CLEARING_DIGITAL_PAYMENT` | Akun Perantara QRIS/VA | `CREDIT` | Owner & Auditor |
| `AR_RECEIVABLE` | Piutang Pelanggan (*Kasbon*) | `DEBIT` | Kasir (plafon pelanggan) & Owner |
| `INVENTORY` | Persediaan Barang Dagang (Nilai Modal) | `DEBIT` | **Hanya Owner & Auditor** (`Zero-HPP`) |
| `CONTAINER_DEPOSIT` | Titipan Jaminan Wadah Pelanggan | `CREDIT` | Kasir & Owner |
| `CUSTOMER_ADVANCE_LIABILITY` | Uang Muka / Kelebihan Bayar Pelanggan | `CREDIT` | Kasir & Owner |
| `AP_SUPPLIER` | Utang Dagang ke Pemasok | `CREDIT` | Owner & Auditor |
| `OPENING_EQUITY` | Modal Saldo Awal Sistem | `CREDIT` | Owner & Auditor |
| `SALES` / `CONTAINER_SALES` | Pendapatan Penjualan Barang & Wadah | `CREDIT` | Owner & Auditor |
| `SALES_DISCOUNT` | Potongan Penjualan | `DEBIT` | Owner & Auditor |
| `TAX_PAYABLE` | Utang PPN / Pajak Penjualan | `CREDIT` | Owner & Auditor |
| `ROUNDING_GAIN` / `ROUNDING_LOSS` | Selisih Pembulatan Kasir | `CREDIT` / `DEBIT` | Owner & Auditor |
| `CASH_OVER_SHORT` | Selisih Kas Laci (*Shift Close*) | `DEBIT` | Owner & Auditor |
| `INVENTORY_ADJUSTMENT` | Selisih Opname / Susut Persediaan | `DEBIT` | **Hanya Owner & Auditor** |
| `OPERATING_EXPENSE` | Biaya Operasional Kas Kecil (*Payout*) | `DEBIT` | Owner & Auditor |

---

## 12. Peta Eksekusi Bertahap Fase 12B (Selaras `ROADMAP.md`)

| Sub-Irisan | Fokus Pekerjaan | Kriteria Selesai (*Done*) |
|---|---|---|
| **`12B-0`** | Pengesahan tabel kontrak ini ke `docs/rfc/multi-industry-kernel-and-sembako-contract.md` & sinkronisasi `SAD-v0.4.7.md` -> `SAD-v0.5.0.md`. | Seluruh `event_type`, CBOR `body.ext.*`, dan kode akun dikunci tanpa ambiguitas. |
| **`12B-1`** | **Inventory, Multi-UoM, Saldo Awal, & HPP MAC:** `catalog_uom_upsert`, `initial_stock`, `stock_in`, `stock_adjustment`, proyeksi `item_cost_projections` (MAC), & migrasi RLS `0029`. | Siklus barang masuk -> konversi UoM -> penjualan `M-1` -> HPP MAC terhitung otomatis tanpa bocor ke kasir. |
| **`12B-2`** | **Shift Kasir, Payout, & Tutup Buku:** `shift_open`, `shift_close` (`CASH_OVER_SHORT`), `cash_payout`, & `daily_close` (Jalur B ACID). | Laci kasir terikat *shift*, pergantian kasir memicu `SessionLocked`, & selisih kas tercatat. |
| **`12B-3`** | **POS Lanjutan (`ArCredit`, `ContainerSwap`, Diskon Bertingkat):** `sale_authorized`, `debt_settlement` (`FIFO`), `container_loan_return`, `container_deposit_refund`, & `supplier_container_exchange`. | Piutang, tukar tabung/galon, & tangga harga grosir lulus `atago-sim` deterministik. |
| **`12B-4`** | **QRIS/VA Jalur B & Laporan Owner:** `digital_payment_settled` + tampilan laporan laba rugi / HPP MAC di `atago_owner_reader`. | Pembayaran digital ACID & laporan margin owner berjalan di atas `13/13` gerbang `gates.sh`. |
