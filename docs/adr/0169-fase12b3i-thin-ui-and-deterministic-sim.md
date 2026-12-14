# ADR-0169: Fase 12B-3I — Integrasi UI Tipis Kasir (`atago-client-engine`) & Uji Deterministik Menyeluruh (`atago-sim`)

- **Tanggal:** 2026-12-14
- **Status:** Diterima / Selesai penuh (`3I-α` `3b728ec`, `3I-β` `c951117`, `3I-γ` `e2f73d5`, `3I-δ` `1abea3c`)
- **Basis commit:** `737e007` (`V6 + MMR` penuh); `3I-α`: `3b728ec`; `3I-β`: `c951117`; `3I-γ`: `e2f73d5`; `3I-δ`: `1abea3c`.
- **Acuan:** `docs/SAD-v0.5.0.md` §4, §5, §6.1, §6.2 Butir 5, §8.2, §9, §10; `docs/rfc/multi-industry-kernel-and-sembako-contract.md` §2–§10; `docs/rfc/12B-0-v5-errata.md` (`E-143`, `E-194`, `E-205`, `E-219`–`E-227`); `docs/adr/0167-fase12b3h-returnable-containers.md` §5; `docs/spec-todo.md` (`SPEC-12B3-004`, `-014`, `-015`); `ROADMAP.md` §2.2 (`3I`); `CLAUDE.md`.

---

## 1. Konteks & Strategi Pemecahan

Butir penutup Fase `12B-3` (`3I`) pada `ROADMAP.md §2.2` mengikat seluruh kapabilitas bisnis pasca-`3H` ke lapisan klien tipis Rust (`atago-client-engine` & `atago-ffi`), menegakkan lima invarian ergonomi `SAD §6.2 Butir 5`, serta melengkapi simulasi deterministik menyeluruh di `atago-sim` tanpa mengubah kontrak byte beku (`SAD §4`), `admit()`, Vektor Emas, maupun migrasi PostgreSQL `0001..0047`.

Pekerjaan dipecah menjadi empat irisan terukur:

1. **`3I-α` (selesai, `3b728ec`):** Persistensi SQLCipher lokal `parked_carts` terikat `(tenant_id, actor_id)` untuk pelestarian keranjang melintasi *idle lock* 5 menit + slot tahan manual (*open bill*), pemetaan 4 status teknis ke status operasional Bahasa Indonesia netral + 1 tindakan pemulihan (`diagnostics.rs` & pembersihan `error.rs`), serta ratifikasi `SPEC-12B3-015` (`E-219`).
2. **`3I-β` (selesai, `c951117`):** Pengikatan alur `schema 2` (jalur tunai reguler maks 2 aksi, *single-intent* kasbon/DP/pelunasan, retur parsial, pembatalan `schema 1 & 2`, dan siklus wadah tukar) ke `atago-client-engine` + perluasan `ReceiptViewState` (8 `ReceiptKind` + ESC/POS integer-only + jaminan Zero-HPP).
3. **`3I-γ` (selesai, `e2f73d5`):** Sinkronisasi kontrak struct cermin UniFFI di `atago-ffi` untuk klien Android/iOS dengan tipe baru `3I` (tanpa field HPP/modal).
4. **`3I-δ` (selesai, `1abea3c`):** Skenario 29 deterministik multi-alur menyeluruh di `atago-sim` (`sim_all.rs` bit-identik per seed) dan penutupan penuh `ADR-0169` serta butir `3I` di `ROADMAP.md`.

---

## 2. Keputusan Pemilik yang Diratifikasi (`D1`–`D7`, 2026-12-14)

- **`D2` (Ergonomi jalur tunai maks 2 aksi & *single-intent*):** Jalur belanja tunai reguler tetap selesai dalam maksimal 2 aksi (`AddCartItem` → `CheckoutSale`), sementara alur khusus (kasbon/DP, pelunasan, retur parsial, pembatalan, wadah tukar) dikemas sebagai satu *Intent* domain tunggal (*progressive disclosure*).
- **`D3` (Pelestarian `parked_carts` terikat `(tenant_id, actor_id)` melintasi *idle lock* 5 menit):** Tabel terenkripsi `parked_carts` (`CREATE TABLE IF NOT EXISTS`, idempoten untuk berkas SQLCipher pra-`3I`) menyimpan 1 slot otomatis `AUTO_IDLE` dan hingga 16 slot manual `MANUAL` per `(tenant_id, actor_id)`. Saat *idle lock* 5 menit, kunci kriptografi di-*zeroize* dan layar terkunci menampilkan `cart` serta `parked_carts` kosong; saat kasir yang sama membuka kunci lagi, keranjang otomatis dipulihkan utuh. Saat `ShiftChange` ke kasir lain, keranjang Kasir A tidak terbuka ke Kasir B; saat `PinWipe`, akses keranjang terputus permanen bersama DEK vault.
- **`D4` (Status teknis berorientasi tindakan Bahasa Indonesia netral):** Empat kondisi teknis (`NEEDS_RECOVERY`/`DEVICE_CHAIN_GAP`, `QUARANTINE`, `PENDING_CAUSAL`, `oversell_flag`) dipetakan oleh `diagnostics.rs` ke `OperationalAlertView` berbahasa Indonesia netral (*no-blame*) dengan tepat satu `RecoveryActionKind`, serta seluruh pesan galat `error.rs` dibersihkan dari kode internal mentah.
- **`D5` (Pengikatan alur `3F`–`3H` ke `AppViewState`/`ReceiptViewState` & Zero-HPP):** Penambahan `CustomerAdvance`, 8 jenis `ReceiptKind`, dukungan `VoidSale` untuk `schema 1 & 2`, dan uji otomatis anti-HPP di seluruh view state & struk (dieksekusi di `3I-β`).
- **`D6` (Skenario 29 deterministik menyeluruh di `atago-sim`):** Simulasi terpadu lintas penjualan `schema 2`, `sale_authorized`, kasbon/DP, retur parsial, pembatalan, siklus wadah `3H`, pemulihan gangguan, dan *idle lock* 5 menit dengan digest BLAKE3 bit-identik per seed (dieksekusi di `3I-δ`).
- **`D7` (Ratifikasi `SPEC-12B3-015`):** Batas `MAX_ORDER_LABEL_BYTES = 64` byte UTF-8 (opsional kosong, tanpa karakter kontrol) diratifikasi sebagai errata `E-219`, menutup seluruh `TODO(spec)` Fase `12B-3` di kode.

---

## 3. Implementasi & Bukti Verifikasi (`3I-α`, commit `3b728ec`)

- **`atago-core`:** `crates/atago-core/src/sale_common.rs` — penanda `TODO(spec)` `SPEC-12B3-015` dihapus dan diikat ke errata `E-219`.
- **`atago-vault-sql`:** `schema.rs`, `lib.rs`, `parked_carts.rs` (baru), `guarded.rs` — tabel `parked_carts` berkunci `(tenant_id, actor_id, cart_id)` dengan CBOR deterministik terenkripsi SQLCipher, idempoten pada upgrade file lama, dan *fail-closed* saat sesi terkunci.
- **`atago-client-engine`:** `diagnostics.rs` (baru), `engine_core/parked_carts_hooks.rs` (baru), `error.rs`, `types.rs`, `lib.rs`, `worker.rs`, `engine_core.rs` — `AppViewState` memuat `parked_carts` & `operational_alerts` (keduanya kosong saat terkunci/*wiped*), `Intent::{ParkActiveCart, ResumeParkedCart, DiscardParkedCart}`, *write-through* slot `AUTO_IDLE`, dan pembersihan `error.rs`.
- **Uji otomatis baru:**
  - `crates/atago-vault-sql/tests/parked_carts.rs` (**2/2 lulus**): isolasi `(tenant_id, actor_id)`, batas 16 slot manual, *fail-closed* saat sesi terkunci, dan upgrade idempoten file SQLCipher lama.
  - `crates/atago-client-engine/tests/fase12b3i_alpha_ergonomics.rs` (**7/7 lulus**): (a) Kasir A *idle lock* 5 menit → buka kunci utuh, (b) *idle lock* + `ShiftChange` ke Kasir B tanpa kebocoran keranjang, (c) `PinWipe` memutus akses permanen, (d) tahan/lanjut/buang manual, (e) pemetaan 4 status operasional netral bebas istilah mentah & Zero-HPP, serta `SPEC-12B3-015`.
- **Gerbang mesin:** `./scripts/gates.sh` lulus penuh **13/13** (`OK gates`, 0 peringatan `clippy`, seluruh 4 *compile-fail doc-test* Zero-HPP lulus). Dampak ke `SAD §4`, `admit()`, Vektor Emas, migrasi PostgreSQL `0001..0047`, `deny.toml`, dan `CHANGELOG.md` = **nol**.

---

## 3b. Implementasi & Bukti Verifikasi (`3I-β`, commit `c951117`)

- **`atago-vault-sql`:** `crates/atago-vault-sql/src/projection.rs` — proyeksi lokal diperluas agar melipat `sale`/`sale_authorized` schema 2, pembatalan `sale_reversal` atas induk schema 1 & 2 (dengan verifikasi pembalikan jurnal eksak), serta `sales_return` (`restock = true`) secara deterministik saat `rebuild_projection_cache`.
- **`atago-client-engine`:**
  - `receipt.rs`: perluasan `ReceiptKind` menjadi 8 jenis (`Sale`, `SaleReversal`, `SalesReturn`, `CustomerDeposit`, `DebtSettlement`, `ContainerLoanReturn`, `ContainerDepositRefund`, `SupplierContainerExchange`) plus `ReceiptPaymentLegView`, `ReceiptContainerSummaryView`, rincian diskon/*service charge*/pajak/pembulatan, `receipt_seq`, `order_label`, dan cetakan ESC/POS 32-kolom integer murni bebas HPP.
  - `engine_core/sale_v2_flows.rs` (baru): perakit CBOR `sale`/`sale_authorized` schema 2 (termasuk *split payment* 5 metode + `CustomerAdvance`, pajak `NONE`/`EXCLUSIVE`/`INCLUSIVE`, *service charge*, diskon, pembulatan, `body.ext.container` + pemecahan kredit `CONTAINER_SALES`/`CONTAINER_DEPOSIT`), idempotensi ketat `client_intent_id` + `BLAKE3("ATAGO_INTENT_V1:" || ...)` (`IdempotencyConflict`), serta pembatalan `VoidSale` untuk induk schema 2.
  - `engine_core/special_flows.rs` (baru): enam *single-intent* domain (`RecordSalesReturn`, `RecordCustomerDeposit`, `RecordDebtSettlement`, `RecordContainerLoanReturn`, `RecordContainerDepositRefund`, `RecordSupplierContainerExchange`) yang seluruhnya divalidasi balik oleh parser & pencocok jurnal `atago-core`.
  - `peer_verify.rs`, `types.rs`, `error.rs`, `lib.rs`, `worker.rs`, `engine_core.rs`: registrasi penuh `sale` schema 1 & 2, `sale_authorized`, `sales_return`, `3F`, dan `3H` pada `pos_type_registry()`, konfigurasi `location_id` & `EnabledCapabilities`, serta helper baca amplop/payload lokal.
- **`atago-agent`:** `crates/atago-agent/src/ipc_router.rs` — melengkapi pemetaan teks 8 `ReceiptKind` pada IPC desktop.
- **Uji otomatis baru (`crates/atago-client-engine/tests/fase12b3i_beta_cashier_flows.rs`, 3/3 lulus):**
  - Jalur tunai reguler maks 2 aksi (`AddCartItem` → `CheckoutSale`),
  - `sale_authorized` schema 2 (kasbon + uang muka + tunai + pajak + diskon + wadah tukar), *idempotent replay* & penolakan `IdempotencyConflict`, serta `VoidSale` induk schema 2 yang memulihkan stok lokal,
  - Seluruh 6 *single-intent* khusus + `CheckoutSaleWithHooks` menghasilkan 8 `ReceiptKind` bebas HPP dan seluruh amplop tertandatangani lulus `atago_core::admit()` nyata pada profil `Production`.
- **Gerbang mesin:** `./scripts/gates.sh` lulus penuh **13/13** (`OK gates`, 0 peringatan `clippy`, seluruh 4 *compile-fail doc-test* Zero-HPP lulus). Dampak ke `SAD §4`, `admit()`, Vektor Emas, migrasi PostgreSQL `0001..0047`, `deny.toml`, dan `CHANGELOG.md` = **nol**.

---

## 3c. Implementasi & Bukti Verifikasi (`3I-γ`, commit `e2f73d5`)

- **`atago-ffi` (`crates/atago-ffi/src/types.rs`):** Penyelarasan cermin UniFFI (Android/iOS) secara aditif & Zero-HPP terhadap seluruh kontrak `3I-α` dan `3I-β`:
  - Penambahan `FfiPaymentMethodKind::CustomerAdvance` (5 metode bayar kontrak) dan `FfiStepUpReason::OpenPriceBelowMin` (8 alasan *step-up*),
  - Penambahan `FfiReceiptKind` (8 jenis struk/bukti kasir), `FfiReceiptPaymentLegView`, `FfiReceiptContainerSummaryView`, serta rincian lengkap pada `FfiReceiptViewState` (`kind`, `approver_actor_id_hex`, `reversal_of_hex`, `receipt_seq`, `order_label`, potongan/*service charge*/pajak/pembulatan, kaki pembayaran campuran, ringkasan wadah tukar, catatan, `escpos_lines`) sambil mempertahankan `is_reversal` untuk kompatibilitas,
  - Penambahan `FfiParkedCartSummaryView`, `FfiOperationalAlertKind`, `FfiRecoveryActionKind`, dan `FfiOperationalAlertView`, serta penyambungan `parked_carts` dan `operational_alerts` pada `FfiAppViewState`.
- **`atago-ffi` (`crates/atago-ffi/src/convert.rs`, baru):** Fungsi konversi murni 1:1 antara `atago-client-engine` dan tipe `Ffi*` (`from_engine_app_view_state`, `from_engine_receipt_view`, `from_engine_payment_method`/`to_engine_payment_method`, `from_engine_step_up_reason`/`to_engine_step_up_reason`, `from_engine_receipt_kind`) dengan pemformatan IDR/kuantitas integer murni, *fail-closed* untuk varian `ProtectionLevel` tak dikenal, nol `unsafe`, nol float, dan nol `#[allow(...)]`.
- **`atago-ffi` (`crates/atago-ffi/src/lib.rs`, `src/ios.rs`):** `lock_session` dan *PIN wipe* otomatis mengosongkan `active_actor_id_hex`, `cart`, `parked_carts`, `operational_alerts`, dan `last_receipt` pada snapshot `FfiAppViewState`.
- **Uji otomatis baru (`crates/atago-ffi/tests/fase12b3i_gamma_ffi_contract.rs`, 3/3 lulus):**
  - *Roundtrip* penuh 5 `PaymentMethodKind`, 8 `StepUpReason`, dan 8 `ReceiptKind`,
  - Pemetaan lengkap `AppViewState` → `FfiAppViewState` (termasuk `parked_carts`, 4 peringatan operasional Bahasa Indonesia netral tanpa jargon teknis mentah, `ReceiptViewState` penuh, serta jaminan Zero-HPP di seluruh dump struct),
  - Pembersihan *slice* tampilan saat `lock_session`.
- **Gerbang mesin:** `./scripts/gates.sh` lulus penuh **13/13** (`OK gates`, 0 peringatan `clippy`, `atago-ffi` 8/8 lulus). Dampak ke `SAD §4`, `admit()`, Vektor Emas, migrasi PostgreSQL `0001..0047`, `deny.toml`, dan `CHANGELOG.md` = **nol**.

---

## 3d. Implementasi & Bukti Verifikasi (`3I-δ`, commit `1abea3c`)

- **`atago-sim` (`crates/atago-sim/src/world.rs`, `src/client.rs`, `src/lib.rs`):**
  - `SimWorld::new` mendaftarkan `sale` skema `[1, 2]`, `sale_authorized` skema `[2]` (*step-up*), dan `sale_reversal` skema `[1]` (*step-up*) selaras dengan `pos_type_registry()` klien.
  - `SimClient` menambahkan pembungkus tipis `parked_carts` (`save_auto_idle_cart`, `load_auto_idle_cart`, `save_manual_parked_cart`, `list_manual_parked_carts`, `take_manual_parked_cart`) langsung di atas `GuardedDb` SQLCipher.
- **`atago-sim` (`crates/atago-sim/src/scenarios_3i.rs`, baru & `tests/sim_all.rs`):**
  - Mengimplementasikan `run_3i_scenario_digest(seed)` dan `scenario_29_fase12b3i_end_to_end_multi_flow()` yang memverifikasi dalam satu lintasan deterministik lewat `atago_core::admit()` profil `Production`:
    1. Penjualan `schema 2` (`sale` & `sale_authorized` + *step-up*),
    2. Alur `3F` (`customer_deposit_in`, `debt_settlement`),
    3. Retur parsial (`sales_return` + *step-up*),
    4. Pembatalan `sale_reversal` atas penjualan `schema 2` (+ *step-up*),
    5. Siklus wadah tukar `3H` (`container_loan_return`, `container_deposit_refund`, `supplier_container_exchange`),
    6. Pemulihan gangguan `ClockDrift` (`reconcile_sync_status` `NeedsRecovery` → `resign_after_reject` → *admitted* tanpa *chain fork*),
    7. *Idle lock* 5 menit dengan persistensi `parked_carts` SQLCipher (*fail-closed* saat terkunci, pulih utuh untuk Kasir A, terisolasi dari Kasir B) serta batas Zero-HPP `SimRole::CashierReader`.
  - Uji `fase12b3i_simulator_is_bit_identical_for_same_seed_and_varies_across_seeds` memastikan digest BLAKE3 identik bit-demi-bit pada *seed* sama (`12_029 == 12_029`) dan berbeda pada *seed* lain (`12_029 != 12_030`).
- **Gerbang mesin:** `./scripts/gates.sh` lulus penuh **13/13** (`OK gates`, 0 peringatan `clippy`, `sim_all` 6/6 lulus). Dampak ke `SAD §4`, `admit()`, Vektor Emas, migrasi PostgreSQL `0001..0047`, `deny.toml`, dan `CHANGELOG.md` = **nol**.

---

## 4. Alternatif yang Ditolak

1. **Menyimpan keranjang *idle lock* hanya di RAM:** Ditolak karena hilang bila aplikasi dimatikan OS dan tidak memanfaatkan enkripsi SQLCipher.
2. **Menambahkan migrasi PostgreSQL `0048` di `3I`:** Ditolak agar `3I` tetap murni pada lapisan klien Rust & simulasi tanpa menyentuh zona beku skema `0001..0047`.
3. **Menerjemahkan status teknis di masing-masing UI platform:** Ditolak karena melanggar prinsip *Zero-Logic UI* dan rawan inkonsistensi pesan antar-platform.

---

## 5. Batas yang Diketahui (Pasca-`3I` Selesai)

- Seluruh ruang lingkup `3I-α` s.d. `3I-δ` pada `ADR-0169` telah selesai dan terverifikasi 13/13 gerbang mesin. Pembuatan UI grafis Android/iOS/Desktop di atas kontrak `atago-ffi`/`atago-agent` tetap berada di lapisan presentasi klien tipis tanpa logika bisnis tambahan.
