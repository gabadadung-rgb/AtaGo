# RFC: Kontrak Kernel Bisnis Lintas-Industri & Paket *Sembako Advance*

- **Status:** Spesifikasi Kontrak Pra-`Fase 11A` (Acuan untuk `atago-ffi` & `Fase 12B`)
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

## 8. Peta Eksekusi Bertahap (`Fase 11A` -> `Fase 12B`)

| Tahap | Cakupan | Status |
|---|---|---|
| **Sekarang (RFC Ini)** | Mengunci kontrak ekstensi lintas-industri, idempotensi, persamaan jurnal, `ArCredit`, `ContainerSwap`, dan *step-up* `"sale_authorized"`. | **Selesai (Spesifikasi)** |
| **`Fase 11A` (`ADR-0138`)** | Membungkus `atago-client-engine` ke `atago-ffi` (`UniFFI`) + Android (Kotlin/Compose, `StrongBox`, `BiometricPrompt`, PIN *zeroize*, printer ESC/POS) dengan *extension hooks* siap pakai (`EnabledCapabilities`, struktur item/keranjang, `payment_legs`, metadata *step-up*). | **Langkah Aktif Berikutnya** |
| **`Fase 12B` — Sembako Inti** | Implementasi *Multi-UoM*, *Auto-Break Pack*, *Precedence Pricing Engine*, *Rounding Journal*, & *HPP Moving Average Cost* di `atago-projector`. | **Terjadwal (`Fase 12B`)** |
| **`Fase 12B` — Sembako Advance** | Implementasi *ArCredit + FIFO Settlement*, *Returnable Containers* (`FULL`/`EMPTY`/`LOAN`/agen), & *Blind Stock Opname*/Susut. | **Terjadwal (`Fase 12B`)** |
