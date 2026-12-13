# ADR-0167: Fase 12B-3G / 3H — Siklus Wadah Tukar (*Returnable Containers*)

- **Status:** Diterima penuh (seluruh irisan `3H-α` di `63f0dc3`, `3H-β` di `2509b66`, dan `3H-γ` di `4bf8eed` selesai)
- **Tanggal:** 2026-12-13
- **Acuan:** `docs/SAD-v0.5.0.md` §4, §5, §9, §10; `docs/rfc/multi-industry-kernel-and-sembako-contract.md` §5.1, §8.5, §9, §10.5; `docs/rfc/12B-0-v5-errata.md` (`E-051`, `E-144`, `E-195`–`E-205`); `ROADMAP.md` §2.2 (`3G`/`3H`); `docs/spec-todo.md` (`SPEC-12B3-031`); `CLAUDE.md`.
- **Basis commit:** `0655f54` (`3F` penuh); commit kode `3H-α`: `63f0dc3`; commit kode `3H-β`: `2509b66`; commit kode `3H-γ`: `4bf8eed`.

---

## 1. Konteks & Strategi Pemecahan

Butir `3G` / `3H` pada `ROADMAP.md §2.2` mencakup siklus penuh wadah tukar (*returnable containers* — seperti tabung LPG 3 kg/12 kg dan galon air) serta penutupan utang spesifikasi `SPEC-12B3-031` (`E-144`):

- Tiga *event type* baru di bawah namespace `body.ext.container`: `container_loan_return`, `container_deposit_refund`, dan `supplier_container_exchange`.
- Pemecahan kredit jurnal penjualan schema 2 (`sale` / `sale_authorized`) ke `CONTAINER_SALES` dan `CONTAINER_DEPOSIT` ketika transaksi memuat pembelian/deposit wadah.
- Rekonsiliasi saldo wadah fisik per cabang (`full` / `empty`), saldo pinjaman & deposit pelanggan, saldo tukar pemasok, serta kait dari `sale`, `sale_authorized`, `sales_return`, dan `sale_reversal` dengan pola proyektor **Opsi A** (`needs_review = true`).

Agar setiap perubahan kecil, mudah diaudit, dan wajib lulus gerbang penuh `13/13`, pengerjaan dibagi menjadi tiga irisan:

1. **`3H-α` (selesai, `63f0dc3`):** Kontrak murni `atago-core` untuk `container_common.rs`, `container_loan_return.rs`, `container_deposit_refund.rs`, `supplier_container_exchange.rs`, `type_registry_3h.rs`, serta dukungan pemecahan kredit `CONTAINER_SALES` & `CONTAINER_DEPOSIT` pada `sale_journal_match.rs`.
2. **`3H-β` (selesai, `2509b66`):** Migrasi *append-only* `0045` (4 tabel dengan `ENABLE + FORCE RLS` dan `REVOKE ALL` kasir), uji peran `scripts/test_db_roles.sh`, proyektor Opsi A (`container_writer.rs` + kait `sale_stock_writer`, `sale_reversal_v2`, `sales_return_writer`, `worker`), serta uji PG18 E2E `db_container.rs` (suite ke-16 di `scripts/test_db_projector.sh`).
3. **`3H-γ` (selesai, `4bf8eed`):** Penyambungan `register_3h_types` ke `atago-admit` (`build_type_registry`) dan `atago-sim` (`World`, Skenario 27 deterministik), verifikasi akhir seluruh gerbang, serta penutupan `ADR-0167`, `SPEC-12B3-031` (`E-144`), dan butir `3G`/`3H` di `ROADMAP.md`.

---

## 2. Keputusan Pemilik yang Diratifikasi (`D1`–`D7` & 6 *Edge Case*)

Seluruh keputusan berikut diratifikasi pemilik pada 2026-12-13:

- **`D1` (Skema tabel terpisah `0045`, isolasi `stock_balances` & Checkpoint V5):** Proyektor `3H` memakai empat tabel khusus:
  1. `atago.container_location_balances` (`tenant_id, location_id, container_item_id`, `full_qty`, `empty_qty`, `needs_review`, `last_event_id`) — tanpa *CHECK* `>= 0` agar anomali *out-of-order* Opsi A dapat tercatat sementara negatif.
  2. `atago.customer_container_balances` (`tenant_id, customer_id, container_item_id`, `loaned_qty`, `deposit_qty`, `deposit_minor`, `needs_review`, `last_event_id`).
  3. `atago.supplier_container_balances` (`tenant_id, supplier_id, container_item_id`, `sent_empty_qty`, `received_full_qty`, `needs_review`, `last_event_id`).
  4. `atago.container_movements` (*append-only*, dilindungi `forbid_epoch_append_only_mutation`) sebagai jejak delta eksak setiap baris wadah untuk audit & pembalikan deterministik `sale_reversal`.
  Tabel `atago.stock_balances` untuk `container_item_id` tetap tidak tersentuh, dan `atago.treasury_account_balances` (`0037` / Checkpoint V5) tetap terisolasi penuh.
- **`D2` (Pemecahan kredit jurnal `sale` / `sale_authorized` schema 2):** Ketika `body.ext.container` hadir dengan `sum(bought_or_deposit_qty_scaled) > 0`, akun kredit `CONTAINER_SALES` dan `CONTAINER_DEPOSIT` diizinkan (opsional, maksimal 1 baris per akun, bernilai positif) selama `SALES + CONTAINER_SALES + CONTAINER_DEPOSIT == expected_sales_credit_minor`. Penjualan khusus wadah 100% (tanpa baris `SALES`) diizinkan selama total kredit sama persis dengan `expected_sales_credit_minor`. Ketika `body.ext.container` absen atau `sum(bought_or_deposit_qty_scaled) == 0`, kedua akun wadah wajib ditolak.
- **`D3` (`container_loan_return`):** `schema = 1`, `OfflinePos`, `JournalPolicy::Forbidden`, `StepUpPolicy::NotRequired`; memakai `body.ext.container` berkunci tertutup (`return_id`, `customer_id`, `location_id`, `rows[1..=64]` berisi `container_item_id` unik bukan nol & `returned_qty_scaled` dalam `1..=MAX_QTY_SCALED`, `note` opsional `0..=256` byte).
- **`D4` (`container_deposit_refund`):** `schema = 1`, `OfflinePos`, `JournalPolicy::Required`, `StepUpPolicy::Required` (`reason_code = "DEPOSIT_REFUND"`, `threshold_value = 0`, `observed_value = total_refund_minor`); memakai `body.ext.container` berkunci tertutup (`refund_id`, `customer_id` opsional untuk pelanggan *walk-in*, `location_id`, `method_code` hanya `"CASH"` → `CASH_DRAWER` atau `"BANK_TRANSFER"` → `BANK_TRANSFER`, `rows[1..=64]` berisi `container_item_id` unik, `returned_qty_scaled`, `refund_minor`, `note` opsional). Jurnal wajib tepat 2 baris bernilai `total_refund_minor`: `DEBIT CONTAINER_DEPOSIT` / `CREDIT <akun metode>`.
- **`D5` (`supplier_container_exchange`):** `schema = 1`, `OfflinePos`, `JournalPolicy::Required`, `StepUpPolicy::NotRequired`; memakai `body.ext.container` berkunci tertutup (`exchange_id`, `supplier_id`, `location_id`, `rows[1..=64]` berisi `container_item_id` unik, `sent_empty_qty_scaled` dalam `0..=MAX_QTY_SCALED`, `received_full_qty_scaled` dalam `1..=MAX_QTY_SCALED`, `line_cost_minor` dalam `1..=MAX_AMOUNT_MINOR`, `supplier_ref` opsional `0..=64` byte, `note` opsional `0..=256` byte). Jurnal memakai pola `DEBIT INVENTORY` sebesar total `line_cost_minor` melawan `CREDIT` dari `{CASH_DRAWER, CASH_VAULT, AP_SUPPLIER}` (boleh *split* tanpa akun ganda).
- **`D6` (Proyektor Opsi A & latch `needs_review`):** Anomali domain/urutan *offline* tidak memblokir proyektor, melainkan menyalakan latch satu arah `needs_review = true`: kelebihan pengembalian pinjaman/deposit, total pinjaman pelanggan melampaui `max_container_loan_scaled` atau kebijakan kredit belum tersedia, `sent_empty > empty_qty` di cabang, `container_item_id` belum ada di katalog atau tidak bertanda `is_returnable_container`, atau `sales_return` menyentuh `container_item_id` milik penjualan induk.
- **`D7` (RLS & hak peran 5 peran):** Seluruh tabel `0045` wajib `ENABLE + FORCE ROW LEVEL SECURITY` (`tenant_isolation`), `REVOKE ALL` bagi `atago_cashier_reader`, `atago_api_user`, dan `PUBLIC` hingga irisan `3I` (`E-051`).
- **Enam *Edge Case* yang diratifikasi:**
  1. Pelanggan *walk-in* (`customer_id = None`) diizinkan untuk `CONTAINER_DEPOSIT` saat penjualan dan `container_deposit_refund` (memperbarui `container_location_balances` + mencatat `container_movements` dengan `customer_id = NULL`, tanpa menulis `customer_container_balances`).
  2. Penjualan khusus wadah murni (0 baris `SALES`, 100% `CONTAINER_SALES` dan/atau `CONTAINER_DEPOSIT`) diizinkan saat `sum(bought_or_deposit_qty_scaled) > 0`.
  3. Alokasi multi-baris `CONTAINER_DEPOSIT` bersifat deterministik (proporsional bilangan bulat atas `bought_or_deposit_qty_scaled`, sisa pembagian ke baris terakhir yang memenuhi syarat) dan setiap delta disimpan di `container_movements` agar `sale_reversal` membalik secara identik per bit.
  4. Pemeriksaan `max_container_loan_scaled` di `customer_credit_policies` dihitung atas total `loaned_qty` aktif lintas seluruh `container_item_id` milik `(tenant_id, customer_id)`.
  5. `supplier_container_exchange` *out-of-order* (`sent_empty > empty_qty`) diizinkan menghasilkan `empty_qty` negatif sementara di `container_location_balances` disertai `needs_review = true`.
  6. Kompatibilitas penuh `sale_step_up.rs` (`3B-4`) dipertahankan; pembatalan jurnal umum untuk ketiga tipe event wadah ditolak (`InvalidReversalTarget`); seluruh proyeksi idempoten lewat `projected_events`.

---

## 3. Implementasi & Bukti Verifikasi (`3H-α`, commit `63f0dc3`)

- **Berkas kode baru/diubah (`atago-core` murni):**
  - `crates/atago-core/src/container_common.rs`: enum `DepositRefundMethod`, pembaca/penulis deterministik CBOR `open_container_ext` & `encode_container_payload`, pemeriksaan `u63`, keunikan `container_item_id` bukan nol, dan keunikan `entry_id`.
  - `crates/atago-core/src/container_loan_return.rs`: `ContainerLoanReturn`, `ContainerLoanReturnRow`, serta `register_`/`validate_`/`encode_`/`parse_container_loan_return`.
  - `crates/atago-core/src/container_deposit_refund.rs`: `ContainerDepositRefund`, `ContainerDepositRefundRow`, serta `register_`/`validate_`/`encode_`/`parse_`/`parse_and_validate_container_deposit_refund_with_journal`.
  - `crates/atago-core/src/supplier_container_exchange.rs`: `SupplierContainerExchange`, `SupplierContainerExchangeRow`, `SUPPLIER_CONTAINER_EXCHANGE_TEMPLATE`, serta `register_`/`validate_`/`encode_`/`parse_`/`parse_and_validate_supplier_container_exchange_with_journal`.
  - `crates/atago-core/src/type_registry_3h.rs`: `register_3h_types` untuk seluruh 3 tipe event `3H`.
  - `crates/atago-core/src/sale_journal_match.rs`: penambahan `ACCOUNT_CONTAINER_SALES`, `ACCOUNT_CONTAINER_DEPOSIT`, alias `ExpectedJournalMap`, dan aturan pemecahan kredit kondisional `D2`.
  - `crates/atago-core/src/lib.rs`: ekspor kelima modul baru secara alfabetis.
- **Uji kontrak baru:**
  - `crates/atago-core/tests/container_3h_contract.rs` (`7/7` lulus).
  - `crates/atago-core/tests/sale_v2_container_journal_contract.rs` (`5/5` lulus).
- **Verifikasi mesin:** `./scripts/gates.sh` lulus penuh **13/13** (`fmt`, `secrets`, `produksi`, `clippy`, `test`, `test workspace` termasuk `atago-sim`, `core no getrandom`, `uji core no getrandom`, `uji check_secrets`, `uji gates`, `uji gates strict`, `uji check_deny`, `deny`). Dampak ke kontrak byte beku (`SAD §4`), Checkpoint V5, dan Vektor Emas = **nol**.

---

## 3b. Implementasi & Bukti Verifikasi (`3H-β`, commit `2509b66`)

- **Migrasi SQL & peran (`0045`):**
  - `db/migrations/0045_fase12b3h_returnable_containers.sql`: membuat empat tabel (`atago.container_location_balances`, `atago.customer_container_balances`, `atago.supplier_container_balances`, `atago.container_movements` *append-only* dengan pemicu `trg_container_movements_immutable`), seluruhnya berstatus `ENABLE + FORCE ROW LEVEL SECURITY` (`tenant_isolation`), `REVOKE ALL` bagi `atago_cashier_reader`, `atago_api_user`, dan `PUBLIC`, serta tanpa menyentuh `atago.stock_balances` maupun `atago.treasury_account_balances` (`0037` / Checkpoint V5).
  - `scripts/test_db_roles.sh`: diperluas untuk memverifikasi peran dan isolasi `42501` atas keempat tabel `0045` (`0001..0045` lulus).
- **Proyektor Opsi A & kait lintas transaksi:**
  - `crates/atago-projector/src/container_writer.rs`: alokasi proporsional deterministik `allocate_deposit_minor`, kait `apply_sale_container_hooks`, pembalikan bit-identik `apply_sale_reversal_container_hooks`, deteksi `sales_return_touches_parent_container`, serta proyeksi `container_loan_return`, `container_deposit_refund` (termasuk *walk-in*), dan `supplier_container_exchange` (termasuk *out-of-order* `empty_qty < 0` + latch `needs_review = true`).
  - Kait dipasang di `sale_stock_writer.rs`, `sale_reversal_v2.rs`, `sales_return_writer.rs`, `worker.rs` (termasuk blokir pembatalan jurnal umum `InvalidReversalTarget` untuk ketiga tipe wadah), dan diekspor di `lib.rs`.
- **Uji PG18 E2E & gerbang mesin:**
  - `crates/atago-projector/tests/db_container.rs` (`4/4` uji PG18 E2E + `1` uji unit) ditambahkan sebagai suite ke-16 di `scripts/test_db_projector.sh` (**16/16 suite lulus**).
  - `./scripts/test_db_roles.sh` lulus (`0001..0045`).
  - `./scripts/gates.sh` lulus penuh **13/13** (`OK gates`).

---

## 3c. Implementasi & Bukti Verifikasi (`3H-γ`, commit `4bf8eed`)

- **Sambungan `atago-admit` & `atago-sim`:**
  - `crates/atago-admit/src/tenant_loop.rs` & `crates/atago-admit/tests/tenant_loop_pure.rs`: menyambungkan `register_3h_types` ke `build_type_registry` dan memverifikasi kebijakan skema (`schema = 1`, skema 2 ditolak), waktu (`OfflinePos`), jurnal (`Forbidden`/`Required`), serta *step-up* (`container_deposit_refund`) ketiga tipe event `3H` (**11/11** uji murni lulus).
  - `crates/atago-sim/src/world.rs`, `lib.rs`, `scenarios_3h.rs`, & `tests/sim_all.rs`: menyambungkan `register_3h_types` ke `World`, menambahkan **Skenario 27** (`scenario_27_fase12b3h_returnable_containers`) yang menguji jalur normal seluruh 3 tipe event wadah (termasuk *split credit* `CASH_VAULT` + `AP_SUPPLIER` dan refund *walk-in* `customer_id = None`) plus 5 kasus abnormal (`StepUpRequired`, `UnexpectedJournalRows`, `NoJournalRows`, dan `Unbalanced`), serta uji determinisme identik per bit pada seed yang sama dan berbeda antar-seed (**4/4** `sim_all` lulus).
- **Verifikasi mesin akhir penuh:**
  - `scripts/test_db_roles.sh`: lulus penuh untuk seluruh migrasi `0001`–`0045`.
  - `scripts/test_db_projector.sh`: seluruh **16/16** suite PG18 E2E lulus (`db_container` 4/4, `db_ar_credit_epsilon` 4/4, `db_ar_credit_delta` 4/4, `db_ar_credit_gamma` 4/4, `db_sales_return` 13/13, `db_sale_stock` 43/43, `db_checkpoint_v5` 9/9).
  - `./scripts/gates.sh`: lulus penuh **13/13** (`OK gates`, 0 peringatan clippy). Dampak ke kontrak byte beku (`SAD §4`), migrasi `0001`–`0044`, Checkpoint V5 (`0037`), dan Vektor Emas = **nol**.

---

## 4. Alternatif yang Ditolak

1. **Menggabungkan stok wadah ke `atago.stock_balances`:** Ditolak karena stok wadah memiliki dua keadaan fisik (`full_qty` & `empty_qty`), saldo pinjaman/deposit per pelanggan, dan uji regresi `3C` (`db_sale_stock.rs`) mengunci bahwa `stock_balances` untuk `container_item_id` tidak diubah oleh `body.ext.container`.
2. **Menyambungkan `register_3h_types` ke `atago-admit`/`atago-sim` sejak `3H-α`:** Ditolak agar tidak muncul celah penerimaan event sebelum proyektor `0045` tersedia pada `3H-β`.
3. **Mengubah `atago.treasury_account_balances` (`0037`) dari `container_deposit_refund` atau `supplier_container_exchange`:** Ditolak demi menjaga keutuhan segel Checkpoint V5.

---

## 5. Batas yang Diketahui (Pasca-Penutupan `3G`/`3H`)

- Keempat tabel proyeksi wadah `0045` (`container_location_balances`, `customer_container_balances`, `supplier_container_balances`, `container_movements`) belum terikat ke dalam segel checkpoint hingga irisan **`Checkpoint V6 + MMR`** (`SPEC-12B3-009`).
- Peran `atago_cashier_reader` dan `atago_api_user` tetap berstatus `REVOKE ALL` pada seluruh tabel wadah `0045` hingga irisan **`3I`** menyediakan tampilan baca aman serta integrasi alur klien (`atago-client-engine` dan `atago-ffi`).
- Skenario 27 di `atago-sim` memverifikasi 3 tipe event wadah `3H` (skema 1) melalui `admit()` nyata; pemecahan jurnal & kait wadah pada penjualan/retur/pembatalan skema 2 dijaga oleh 22 uji kontrak `atago-core` (`sale_v2_container_contract` 17/17, `sale_v2_container_journal_contract` 5/5) dan PG18 E2E (`db_container` 4/4), sedangkan simulasi klien multi-alur menyeluruh dijadwalkan pada **`3I`**.
