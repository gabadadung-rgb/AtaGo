# ADR-0166: Fase 12B-3F — Siklus Pelanggan, Uang Muka, Piutang/Kasbon, Utang Pemasok, & Penyesuaian AR/AP

- **Status:** Diterima sebagian (irisan `3F-α` di `7a56af3`, `3F-β` di `93ce9ab`, dan `3F-γ` di `a078188` selesai; irisan `3F-δ` dan `3F-ε` menunggu pelaksanaan)
- **Tanggal:** 2026-12-13
- **Acuan:** `docs/SAD-v0.5.0.md` §4, §5, §9, §10; `docs/rfc/multi-industry-kernel-and-sembako-contract.md` §5.1, §5.2, §8.6, §9, §10.6; `docs/rfc/12B-0-v5-errata.md` (`E-051`, `E-164`–`E-174`); `ROADMAP.md` §2.2 (`3F`); `docs/spec-todo.md` (`SPEC-12B3-010`); `CLAUDE.md`.
- **Basis commit:** `8632bff` (`K3` penuh); commit kode `3F-α`: `7a56af3`; commit kode `3F-β`: `93ce9ab`; commit kode `3F-γ`: `a078188`.

---

## 1. Konteks & Strategi Pemecahan

Butir `3F` pada `ROADMAP.md §2.2` mencakup lima *event type* baru di bawah namespace `body.ext.ar_credit` (`customer_credit_policy_upsert`, `customer_deposit_in`, `debt_settlement`, `ap_settlement`, dan `ar_ap_adjustment`), penutupan utang spesifikasi `SPEC-12B3-010`, migrasi SQL, serta proyektor Opsi A (`needs_review = true` bila pelunasan tiba mendahului faktur *offline*).

Pemeriksaan kode menunjukkan bahwa proyektor belum memiliki tabel faktur terbuka (`AR_RECEIVABLE`), saldo uang muka pelanggan (`CUSTOMER_ADVANCE_LIABILITY`), maupun riwayat pelunasan utang pemasok. Karena itu, pengerjaan `3F` dipecah menjadi lima irisan kecil yang masing-masing wajib lulus gerbang penuh `13/13`:

1. **`3F-α` (selesai, `7a56af3`):** `atago-core` murni untuk `EXT_NS_AR_CREDIT`, `ar_credit_common.rs`, `customer_credit_policy_upsert`, `customer_deposit_in`, dan `type_registry_3f.rs`.
2. **`3F-β` (selesai, `93ce9ab`):** `atago-core` murni untuk `ar_allocation` (alokasi murni FIFO/SPECIFIC inti `SPEC-12B3-010`), `debt_settlement`, `ap_settlement`, dan `ar_ap_adjustment`.
3. **`3F-γ` (selesai, `a078188`):** Migrasi `0042` (kebijakan kredit, saldo uang muka, riwayat utang pemasok), proyektor kebijakan & DP, serta uji izin peran `scripts/test_db_roles.sh`.
4. **`3F-δ`:** Migrasi `0043` (faktur terbuka & alokasi pelunasan), kait tambahan di penulis `sale`/`sales_return`/`sale_reversal`, proyektor `debt_settlement` Opsi A, serta `scripts/test_db_roles.sh`.
5. **`3F-ε`:** Proyektor `ap_settlement` & `ar_ap_adjustment`, sambungan `register_3f_types` ke `atago-admit` dan `atago-sim`, audit akhir, serta penutupan `ADR-0166` dan `ROADMAP.md` (`3F`).

---

## 2. Keputusan Pemilik yang Diratifikasi (`D1`–`D13`)

Seluruh detail yang didiamkan oleh SAD/RFC telah dikonfirmasi pemilik pada 2026-12-12:

- **`D1` (Urutan FIFO & pemecah seri `SPEC-12B3-010`):** Urut `occurred_at` faktur naik, lalu byte `event_id` faktur naik (*lexicographic*). Deterministik lintas perangkat.
- **`D2` (Pelunasan sebelum faktur *offline*, Opsi A):** Alokasi diputuskan saat proyeksi dan bersifat *append-only* final; anomali ditandai `needs_review = true`. Faktur yang datang belakangan tetap terbuka tanpa alokasi ulang otomatis.
- **`D3` (Kelebihan bayar / `RejectOverpayment`):** Di `atago-core`, kaki `CREDIT CUSTOMER_ADVANCE_LIABILITY` pada `debt_settlement` hanya sah bila `allow_advance_credit = 1`. Di proyektor, kelebihan bayar terhadap piutang terproyeksi tidak menghentikan proyektor, melainkan dicatat sebagai `unapplied_minor` dengan `needs_review = true`. Kebijakan *tenant-level* Owner berada di luar `3F`.
- **`D4` (Bentuk jurnal `debt_settlement`):** `DEBIT <akun metode>` sebesar `paid_minor`, `CREDIT AR_RECEIVABLE` minimal `1` minor unit, ditambah opsional `CREDIT CUSTOMER_ADVANCE_LIABILITY` (hanya saat `allow_advance_credit = 1`). Titipan uang muka murni wajib memakai `customer_deposit_in`.
- **`D4a` (Pemetaan akun metode pelanggan):** `CASH` → `CASH_DRAWER`, `BANK_QRIS` → `BANK_QRIS`, `BANK_TRANSFER` → `BANK_TRANSFER`.
- **`D5` (`SPECIFIC_INVOICES`):** Wajib ada hanya pada mode `SPECIFIC_INVOICES` dan wajib kosong/absen pada `FIFO_OLDEST_FIRST`; `sale_event_id` tidak boleh duplikat; jumlah `allocated_minor` harus sama persis dengan bagian `AR_RECEIVABLE`; batas baris `MAX_SETTLEMENT_INVOICES = 64`; kelebihan alokasi terhadap sisa faktur saat proyeksi menandai `needs_review = true`.
- **`D6` (Kait proyektor penjualan & retur):** Disetujui menambah kait di penulis `sale`/`sale_authorized` (kaki `AR_CREDIT`), `sales_return` (refund `AR_CREDIT`), dan pembatalan penjualan di `3F-δ`. Uji `3E` tetap menjadi uji regresi.
- **`D7` (Saldo uang muka pelanggan):** Dibuat di `3F` (sumber: `customer_deposit_in`, kelebihan bayar `debt_settlement`, pemakaian kaki `CUSTOMER_ADVANCE` saat jual, dan refund `CUSTOMER_ADVANCE` saat retur). Saldo negatif ditandai `needs_review = true`.
- **`D8` (Utang pemasok `AP_SUPPLIER` & `AP_CONSIGNMENT`):** Karena penjualan konsinyasi mengkredit `AP_CONSIGNMENT` tanpa `supplier_id`, `3F` mencatat riwayat `ap_settlement` per `(supplier_id, liability_type)` tanpa saldo terbuka per pemasok; pemeriksaan kelebihan bayar AP dicatat sebagai batas yang diketahui (`SPEC` lanjutan).
- **`D9` (`ar_ap_adjustment`):** Pemetaan tertutup:
  - `BAD_DEBT_WRITE_OFF` + `CUSTOMER_AR` → `DEBIT BAD_DEBT_EXPENSE / CREDIT AR_RECEIVABLE`
  - `SETTLEMENT_ROUNDING_WAIVER` + `CUSTOMER_AR` → `DEBIT BAD_DEBT_EXPENSE / CREDIT AR_RECEIVABLE`
  - `SUPPLIER_REBATE` + `SUPPLIER_AP` → `DEBIT AP_SUPPLIER / CREDIT OTHER_INCOME`
  - Kombinasi lain ditolak. Penghapusan piutang memakai alokasi FIFO yang sama dengan `D1`.
  - **Klarifikasi `note A` (diratifikasi 2026-12-13):** Kolom `note` pada `ar_ap_adjustment` bersifat **wajib** (`1..=256` byte UTF-8 non-kosong tanpa karakter kontrol) sebagai jejak audit penghapusan/potongan.
- **`D9a` (Bukti `body.ext.step_up`):** Event wajib step-up pada `3F` menggunakan `threshold_value = 0` dengan `observed_value` masing-masing: `credit_limit_minor` (`customer_credit_policy_upsert`), `paid_minor` (`ap_settlement`), dan `amount_minor` (`ar_ap_adjustment`).
- **`D10` (Validasi `customer_credit_policy_upsert`):** `credit_limit_minor = 0` diizinkan (tanpa kredit), `warning_threshold_bps <= 10_000`, `credit_status` hanya `ACTIVE` atau `BLOCKED`, `price_tier_code` berupa teks terbuka 1–32 byte tanpa karakter kontrol. Penulisan LWW per `customer_id` mengikuti `ADR-0150`.
- **`D11` (`OVER_LIMIT_ALERT` & `CustomerSummaryView`):** Ditunda ke `3I` / `V6`.
- **`D12` (Izin `atago_cashier_reader` pada tabel baru `0042`/`0043`):** Ditolak seluruhnya (`REVOKE ALL`) hingga fase antarmuka `3I` (selaras `E-051`).
- **`D13` (Isolasi terhadap tabel kas/bank `0037` / Checkpoint V5):** `ap_settlement` tidak mengubah `treasury_account_balances` (`0037`) agar segel Checkpoint V5 tidak terganggu; agregasi dilakukan pada Checkpoint V6.

---

## 3. Implementasi & Bukti Verifikasi (`3F-α`, commit `7a56af3`)

- **Berkas kode baru/diubah (`atago-core` murni):**
  - `crates/atago-core/src/constants.rs`: menambah `EXT_NS_AR_CREDIT = "ar_credit"`.
  - `crates/atago-core/src/ar_credit_common.rs`: enum `CustomerPaymentMethod`, `CreditStatus`, pembaca/penulis deterministik CBOR `open_ar_credit_ext` & `encode_ar_credit_payload`, validasi `u63`, catatan opsional, dan keunikan `entry_id`.
  - `crates/atago-core/src/customer_credit_policy_upsert.rs`: `CustomerCreditPolicyUpsert`, `validate_`/`encode_`/`parse_`/`register_customer_credit_policy_upsert_type` (`StrictLww`, `JournalPolicy::Forbidden`, `StepUpPolicy::Required` dengan `CUSTOMER_POLICY`).
  - `crates/atago-core/src/customer_deposit_in.rs`: `CustomerDepositIn`, `validate_`/`encode_`/`parse_`/`parse_and_validate_customer_deposit_in_with_journal`/`register_customer_deposit_in_type` (`OfflinePos`, `JournalPolicy::Required`, `StepUpPolicy::NotRequired`, jurnal 2 baris).
  - `crates/atago-core/src/type_registry_3f.rs`: `register_3f_types` (tahap `3F-α`).
  - `crates/atago-core/src/lib.rs`: ekspor modul di atas.
- **Uji kontrak baru:**
  - `crates/atago-core/tests/customer_credit_policy_upsert_contract.rs` (`4/4` lulus).
  - `crates/atago-core/tests/customer_deposit_in_contract.rs` (`4/4` lulus).
- **Verifikasi mesin:** `./scripts/gates.sh` lulus penuh **13/13** (`fmt`, `secrets`, `produksi`, `clippy`, `test`, `test workspace` termasuk `atago-sim`, `core no getrandom`, `uji core no getrandom`, `uji check_secrets`, `uji gates`, `uji gates strict`, `uji check_deny`, `deny`). Dampak ke kontrak byte beku (`SAD §4`) dan Vektor Emas = **nol**.

---

### 3.2 Implementasi & Bukti Verifikasi (`3F-β`, commit `93ce9ab`)

- **Berkas kode baru/diubah (`atago-core` murni):**
  - `crates/atago-core/src/ar_credit_common.rs`: ekspor ulang `ACCOUNT_AP_SUPPLIER`, konstanta `ACCOUNT_AP_CONSIGNMENT`, `ACCOUNT_BAD_DEBT_EXPENSE`, `ACCOUNT_OTHER_INCOME`, `MAX_SETTLEMENT_INVOICES = 64`, serta helper step-up berambang nol, validasi teks opsional berbatas, dan keunikan 3 `entry_id`.
  - `crates/atago-core/src/ar_allocation.rs`: perencana alokasi deterministik murni (`plan_fifo_allocation` urut `(occurred_at_us ASC, sale_event_id ASC)`, `plan_specific_allocation` berbatas `1..=64` unik, kelebihan alokasi menjadi `unapplied_minor` dengan `needs_review = true`).
  - `crates/atago-core/src/debt_settlement.rs`: `DebtSettlement`, `AllocationMode`, `DebtSettlementJournalSplit`, validasi jurnal 2/3 baris (`DEBIT <metode>`, `CREDIT AR_RECEIVABLE >= 1`, opsional `CREDIT CUSTOMER_ADVANCE_LIABILITY` hanya jika `allow_advance_credit = 1`; uang muka murni wajib lewat `customer_deposit_in`).
  - `crates/atago-core/src/ap_settlement.rs`: `ApSettlement`, `ApLiabilityType` (`AP_SUPPLIER` / `AP_CONSIGNMENT`), step-up wajib `AP_SETTLEMENT` (`threshold_value = 0`), jurnal 2 baris (`DEBIT AP_*` / `CREDIT CASH_DRAWER|BANK_TRANSFER`), `external_ref` opsional (`0..=128` byte).
  - `crates/atago-core/src/ar_ap_adjustment.rs`: `ArApAdjustment`, `AdjustmentPartyType`, `AdjustmentReasonCode`, pemetaan akun tertutup (`D9`), step-up wajib `AR_AP_ADJUSTMENT`, dan `note` wajib `1..=256` byte (`note A`).
  - `crates/atago-core/src/type_registry_3f.rs` & `crates/atago-core/src/lib.rs`: `register_3f_types` kini mendaftarkan seluruh 5 tipe event `3F`.
- **Uji kontrak baru (`11/11` lulus):**
  - `crates/atago-core/tests/debt_settlement_and_fifo_contract.rs` (`5/5` lulus).
  - `crates/atago-core/tests/ap_settlement_contract.rs` (`3/3` lulus).
  - `crates/atago-core/tests/ar_ap_adjustment_contract.rs` (`3/3` lulus).
- **Verifikasi mesin:** `./scripts/gates.sh` lulus penuh **13/13** (`fmt`, `secrets` 1031 berkas, `produksi`, `clippy` 0 peringatan di seluruh 13 crate, `test`, `test workspace` termasuk `atago-sim`, `core no getrandom`, seluruh uji skrip gerbang, `deny`). Dampak ke kontrak byte beku (`SAD §4`) dan Vektor Emas = **nol**.

---

### 3.3 Implementasi & Bukti Verifikasi (`3F-γ`, commit `a078188`)

- **Berkas kode & migrasi baru/diubah:**
  - `db/migrations/0042_fase12b3f_customer_credit_and_ap.sql`: menambah 4 tabel (`atago.customer_credit_policies`, `atago.customer_advance_balances`, `atago.customer_advance_movements`, `atago.supplier_ap_settlements`), seluruhnya dilindungi `ENABLE + FORCE ROW LEVEL SECURITY` (`tenant_isolation`), pemicu imutabilitas *append-only* (`forbid_epoch_append_only_mutation`) pada 2 tabel riwayat, hak `atago_projector`/`atago_owner_reader`/`atago_auditor`, serta `REVOKE ALL` bagi `atago_cashier_reader` dan `PUBLIC` (`D12`).
  - `crates/atago-projector/src/ar_credit_writer.rs`: proyektor `customer_credit_policy_upsert` (LWW deterministik via `master_writer::plan` dengan `actor_id` dari `open_ar_credit_ext`, `D10`), proyektor `customer_deposit_in` (validasi payload & kecocokan jurnal 1:1 via `verify_ledger_entries_match`, saldo kumulatif `customer_advance_balances`, riwayat *append-only* `customer_advance_movements`, nol sentuhan pada `treasury_account_balances` `0037` / `D13`), serta helper `pub(crate)` `adjust_customer_advance_balance` dan `record_customer_advance_movement` (latch `needs_review = true` saat negatif, `D7`) untuk kait `3F-δ`.
  - `crates/atago-projector/src/lib.rs` & `worker.rs`: mengekspor `ar_credit_writer`, menyambungkan cabang proyeksi tipe `3F` pada `run_projection_batch`, serta menolak tipe `3F` di jalur pembatalan jurnal umum (`project_general_journal_event`).
- **Uji PG18 E2E & izin peran baru:**
  - `crates/atago-projector/tests/db_ar_credit_gamma.rs` (`1` uji unit + `4` uji PG18 E2E: LWW insert/replace/stale/tie-breaker/`credit_limit=0`, deposit kumulatif + imutabilitas runtime + nol baris di `treasury_account_balances` + idempotensi, penolakan payload/jurnal/pembatalan umum, serta isolasi RLS lintas-tenant `atago_owner_reader`) terdaftar di `scripts/test_db_projector.sh`.
  - `scripts/test_db_roles.sh`: diperluas untuk memverifikasi RLS, pemicu imutabilitas, matriks 5 peran, penolakan `42501` bagi `atago_cashier_reader`, isolasi `atago_owner_reader`, dan CHECK constraint pada migrasi `0042`.
- **Verifikasi mesin:**
  - `scripts/test_db_projector.sh`: seluruh **13/13** suite PG18 E2E lulus (`db_ar_credit_gamma` 4/4, `db_checkpoint_v5` 9/9, `db_sale_stock` 43/43, `db_sales_return` 13/13).
  - `scripts/test_db_roles.sh`: lulus penuh untuk `0042` dan seluruh migrasi sebelumnya.
  - `./scripts/gates.sh`: lulus penuh **13/13** (0 peringatan clippy). Dampak ke kontrak byte beku (`SAD §4`), Checkpoint V5, dan Vektor Emas = **nol**.


---

### 3.4 Implementasi & Bukti Verifikasi (`3F-δ`, commit `32bf323`)

- **Berkas kode & migrasi baru/diubah:**
  - `db/migrations/0043_fase12b3f_ar_open_invoices_and_allocations.sql`: menambah 3 tabel (`atago.ar_open_invoices`, `atago.ar_settlements`, `atago.ar_settlement_allocations`), seluruhnya dilindungi `ENABLE + FORCE ROW LEVEL SECURITY` (`tenant_isolation`), pemicu imutabilitas *append-only* (`forbid_epoch_append_only_mutation`) pada `ar_settlements` dan `ar_settlement_allocations`, 9 *CHECK constraint* integritas status-saldo/split/review, hak 5 peran, serta `REVOKE ALL` bagi `atago_cashier_reader` dan `PUBLIC` (`D12`).
  - `crates/atago-projector/src/ar_invoice_writer.rs`: proyektor Opsi A untuk `debt_settlement` (`project_debt_settlement`) beserta helper `apply_ar_settlement_allocation` (siap pakai ulang untuk `ar_ap_adjustment` sisi AR pada `3F-ε`), penguncian baris `FOR UPDATE` deterministik `(occurred_at_us ASC, sale_event_id ASC)`, serta kait transaksi `apply_sale_ar_and_advance_hooks`, `apply_sales_return_ar_and_advance_hooks`, dan `apply_sale_reversal_ar_and_advance_hooks` (`D1`–`D7`).
  - `crates/atago-projector/src/ar_credit_writer.rs`, `lib.rs`, `sale_stock_writer.rs`, `sales_return_writer.rs`, `sale_reversal_v2.rs`, dan `worker.rs`: menyambungkan `debt_settlement` ke cabang proyektor `3F`, menolak `debt_settlement` pada pembatalan jurnal umum, serta menyambungkan kait piutang & uang muka pada penjualan, retur, dan pembatalan penjualan schema 2.
- **Uji PG18 E2E & izin peran baru:**
  - `crates/atago-projector/tests/db_ar_credit_delta.rs` (`1` uji unit + `4` uji PG18 E2E yang mencakup alur normal FIFO/tie-breaker/uang muka/idempotensi serta seluruh skenario tidak normal **A1–A5** & **B1–B4**: pelunasan sebelum faktur, kelebihan bayar & target spesifik hilang/lunas/berlebih, retur & pembatalan pasca-pelunasan parsial/lunas, saldo uang muka negatif, dan penolakan struktural/RLS lintas-tenant) terdaftar di `scripts/test_db_projector.sh`.
  - `scripts/test_db_roles.sh`: diperluas untuk memverifikasi `0043` (RLS, pemicu imutabilitas, matriks 5 peran, penolakan `42501` kasir, isolasi `atago_owner_reader`, dan 9 CHECK constraint negatif).
- **Verifikasi mesin:**
  - `scripts/test_db_projector.sh`: seluruh **14/14** suite PG18 E2E lulus (`db_ar_credit_delta` 4/4, `db_ar_credit_gamma` 4/4, `db_checkpoint_v5` 9/9, `db_sale_stock` 43/43, `db_sales_return` 13/13).
  - `scripts/test_db_roles.sh`: lulus penuh untuk `0043` dan seluruh migrasi sebelumnya.
  - `./scripts/gates.sh`: lulus penuh **13/13** (0 peringatan clippy). Dampak ke kontrak byte beku (`SAD §4`), migrasi `0001`–`0042`, Checkpoint V5, dan Vektor Emas = **nol**.
---

## 4. Alternatif yang Ditolak

1. **Menyambungkan `atago-admit` dan `atago-sim` sejak `3F-α`:** Ditolak karena proyektor belum mendukung `customer_credit_policy_upsert` dan `customer_deposit_in` hingga `3F-γ`, sehingga dapat menimbulkan celah proyeksi di antara irisan.
2. **Menunda `scripts/test_db_roles.sh` hingga `3F-ε`:** Ditolak agar setiap migrasi SQL (`0042` di `3F-γ`, `0043` di `3F-δ`) langsung diverifikasi izin perannya pada irisan yang sama.
3. **Mengubah tabel `treasury_account_balances` (`0037`) dari `ap_settlement`:** Ditolak demi menjaga keutuhan Checkpoint V5.
4. **Menutup daftar `price_tier_code` menjadi enum baku:** Ditolak karena RFC hanya mencontohkan nama tier.

---

## 5. Batas yang Diketahui (`3F-δ`)

- `register_3f_types` (5 tipe event) belum disambungkan ke `atago-admit` maupun `atago-sim` hingga proyektor seluruh event `3F` selesai di `3F-ε`.
- Tabel `atago.supplier_ap_settlements` (`0042`) telah dibuat beserta kebijakan RLS dan izin perannya, namun pengisian baris oleh proyektor `ap_settlement` dan `ar_ap_adjustment` (`SUPPLIER_AP`) dijadwalkan pada `3F-ε`.
- Proyektor Opsi A untuk `ap_settlement` & `ar_ap_adjustment`, skenario deterministik `atago-sim`, uji mutasi, perubahan status `ADR-0166` menjadi *Diterima penuh*, serta penutupan `SPEC-12B3-010` di `docs/spec-todo.md` dijadwalkan pada irisan terakhir `3F-ε`.
- Butir induk `3F` pada `ROADMAP.md` tetap terbuka (`[ ]`) hingga `3F-ε` selesai dan terverifikasi.
