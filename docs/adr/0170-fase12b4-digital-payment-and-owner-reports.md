# ADR-0170: Fase 12B-4 — Pembayaran Digital Multi-Kanal, Multi-Payment Saga, PPOB Non-Custodial, & Laporan Owner Multi-Cabang

- **Tanggal:** 2026-12-14
- **Status:** **Diratifikasi pemilik 2026-12-14** untuk `D1`–`D8` (§2, §6). Seluruh irisan **`12B-4α` (`α1`–`α4`, lapisan murni `atago-core`) selesai**: `α1` (`D2`–`D4`) pada commit `d7e2379`, `α2` (`D5` + validator `E-229`) pada commit `d80b5d5`, `α3` (`D6` laporan 1–2 + `D8` + `R2`) pada commit `91b2e15`, dan `α4` (`D6` laporan 3–5 + paginasi kursor deterministik + `R2`) pada commit `494ec79`. Irisan **`12B-4β`** selesai pada commit `2149826`. Irisan **`12B-4γ1a`** (batas sesi Owner `0049`, pemuat & endpoint Laporan 3–4, wire CBOR/zstd, & flag CLI) selesai pada commit `e56a4c3`. Irisan **`12B-4γ1b`** (proyeksi `0050`, proyektor & *backfill* idempoten, pencocok kliring `E-248`, serta pemuat/wire/endpoint Laporan 1, 2, dan 5) selesai pada commit `6141109`. Irisan **`12B-4γ2`** (`PaymentGatewayPort`, `GatewayAdapterRegistry`, tipe domain/galat, penolakan `TENANT_OWNED_CREDENTIALS`, & adaptor `mock_sim` *fail-closed* di produksi) selesai pada commit `255a614`. Irisan **`12B-4γ3`** (migrasi `0051`, rute pembayaran digital, *webhook* pra-transaksi, & jembatan `GATEWAY_SETTLER`) selesai pada commit `0785803`. Irisan **`12B-4γ4`** (`TenderSaga`, ratifikasi wire `E-258`, `EdcTerminalPort`, & integrasi klien/UniFFI) selesai pada commit `0dd8db5`. Irisan **`12B-4γ5`** (Skenario 30 deterministik `atago-sim`) selesai pada commit `7749ecc`, sehingga seluruh rangkaian **`12B-4γ`** selesai. Irisan **`12B-4δ1`** (kontrak 4 event PPOB Non-Custodial `atago-core`, migrasi `0052` termasuk 4 tabel + 8 RPC `SECURITY DEFINER`, & proyektor `ppob_writer`) selesai pada commit `eaf6042`. Irisan **`12B-4δ2`** (server Jalur B PPOB, `PpobBillerPort`, adaptor `mock_ppob` *fail-closed*, 6 rute HTTPS TLS 1.3, migrasi aditif `0053`, jembatan `GATEWAY_SETTLER`, & integrasi `needs_review` Laporan 1) selesai pada commit `826bf90`; dan **`12B-4δ3`** (klien/FFI/Agent Zero-HPP, `ReceiptKind::PpobReceipt` 32 kolom, penguncian `pos_type_registry()`, perluasan penjaga `R2`, & Skenario 31 deterministik) selesai pada penutupan milestone `12B-4` (adaptor vendor produksi `bi_snap`/`aggregator_hmac`, `E-257`, tetap berada di luar cakupan `12B-4`).
- **Basis commit:** `3036cac` (draf ADR: `d9fe531`)
- **Acuan:** `docs/rfc/12B-4-digital-payment-and-owner-reports-contract.md` (§2, §4, §6, §7, §8.3); `docs/SAD-v0.5.0.md` §4, §8.2; `docs/adr/0163-k1-compile-time-zero-hpp-typestate-session.md`; `docs/adr/0168-fase12b3-checkpoint-v6-and-mmr.md`; `docs/adr/0169-fase12b3i-thin-ui-and-deterministic-sim.md`; `docs/rfc/12B-0-v5-errata.md`; `CLAUDE.md`.

---

## 1. Konteks

RFC `12B-4 v2` sudah menjadi kontrak normatif. ADR ini mencatat keputusan teknis untuk irisan **`12B-4α`** (`atago-core` saja). Irisan `β` (migrasi `0048`, proyektor, `atago-admit`), `γ` (server, klien, sim), dan `δ` (PPOB) dicatat pada ADR yang sama saat dikerjakan.

Hasil inspeksi *read-only* pada `3036cac` (pohon kerja bersih) menemukan hal-hal berikut. Semuanya diverifikasi terhadap kode, bukan diasumsikan.

1. **Nama enum berbeda dari RFC.** RFC §2.4 menulis `RoundingDirection::Up` / `::Down`. Kode (`sale_pricing.rs`) memakai `RoundingDirection::{None, Gain, Loss}` dengan *wire string* `"NONE"`/`"GAIN"`/`"LOSS"`.
2. **Aturan pembulatan sudah sebagian ada.** `validate_rounding_policy` sudah mewajibkan minimal satu kaki `CASH` dan nol kaki `AR_CREDIT` untuk `rounding_minor > 0`. Yang belum ada hanya batas `rounding_minor <= sum(CASH)` untuk arah naik.
3. **`PaymentLegKind` dicocokkan secara eksaustif** di dua tempat `atago-core`: `sale_v2.rs::parse_method_code` (plus `ALLOWED_METHOD_CODES: [&str; 5]`) dan `sale_journal_match.rs::leg_account_code` (`const fn`). `atago-projector` (`ar_invoice_writer.rs`) dan `sale_step_up.rs` hanya memakai `==`, sehingga tidak pecah.
4. **`ALL_STEP_UP_REASON_CODES` bertipe `[&str; 24]` dan `pub`.** Mengubahnya menjadi 27 mengubah tipe publik dan tes `all_24_reason_codes_roundtrip`. `read_choice` di decoder memakai daftar ini.
5. **`journal_rows`, `daily_rollup` (`RollupLocationScope::StrictBranch`), dan konstanta akun (`shift_cash_common`)** sudah tersedia untuk dipakai ulang. Tidak ada dependensi baru yang dibutuhkan (`Cargo.toml` tetap).
6. **Pemeriksaan `#10`** hanya membatasi bentuk/panjang `account_code`, bukan daftar putih akun, sehingga delapan akun baru RFC §2.1 tidak menyentuh `admit()`.
7. **Putaran 2 (diverifikasi dari kode):** `MAX_EXTERNAL_REF_BYTES = 64` dan `MAX_NOTE_BYTES = 256` (`shift_cash_common.rs`); akun `OTHER_INCOME`, `BAD_DEBT_EXPENSE`, `INVENTORY_ADJUSTMENT`, `SALES_RETURN`, `CASH_OVER_SHORT`, `OPERATING_EXPENSE`, `SALES_DISCOUNT` sudah ada sebagai konstanta; `ALL_STEP_UP_REASON_CODES` hanya dipakai di `ext_step_up.rs` (3 titik); `sale_step_up.rs` memakai daftar putih `is_sale_authorized_reason` dengan cabang `_ => Err`, sehingga kode #25–#27 otomatis ditolak pada `sale_authorized`; `DomainError` **tidak** punya varian luapan numerik (hanya `CborLengthOverflow` yang bermakna CBOR); `atago-client-engine`, `atago-ffi`, `atago-agent`, dan `atago-wasm` semuanya bergantung pada `atago-core`.

---

## 2. Keputusan (Diratifikasi 2026-12-14)

- **`D1` Penamaan pembulatan.** `Up` ≡ `Gain` (`ROUNDING_GAIN`), `Down` ≡ `Loss` (`ROUNDING_LOSS`). Enum dan *wire string* **tidak diganti nama**. RFC diselaraskan lewat errata baru (nomor diambil berikutnya setelah `E-227`).
- **`D2` Perluasan `PaymentLegKind`.** Tiga varian aditif: `DigitalClearing` (`"DIGITAL_CLEARING"` → `CLEARING_DIGITAL_PAYMENT`), `EdcDebit` (`"EDC_DEBIT"` → `CLEARING_EDC_DEBIT`), `EdcCredit` (`"EDC_CREDIT"` → `CLEARING_EDC_CREDIT`). `ALLOWED_METHOD_CODES` menjadi 8 entri. Ketiganya wajib `external_ref` `1..=64` byte, tidak kosong/spasi saja, tanpa karakter kontrol. Penggabungan baris `body.entries` per akun memakai perilaku `add_debit_legs` yang sudah ada.
- **`D3` Penguatan pembulatan.** `validate_rounding_policy` (signature publik tetap) ditambah: `Gain` ⇒ `rounding_minor <= sum(CASH)` (dihitung `u128`/`checked_add`). `Loss` ⇒ `sum(CASH) >= 1`, yang secara perilaku sudah tercakup syarat "ada kaki `CASH`" karena tiap kaki `>= 1`; dicatat dan diberi tes regresi, bukan perilaku baru.
- **`D4` Step-up #25–#27.** Tambah tiga varian `StepUpReasonCode` dan konstanta daftar 27 kode untuk decoder. `ALL_STEP_UP_REASON_CODES` (24) **dibiarkan utuh** beserta tesnya. Setiap event tetap wajib memakai `parse_required_step_up_with_reason` dengan kode yang dimaksud, sehingga kode baru tidak sah di event yang tidak menyebutnya.
- **`D5` `digital_payment_settled`.** Tiga berkas baru, masing-masing satu tanggung jawab: `digital_payment_common.rs` (konstanta, enum kanal/mode/bank), `digital_payment.rs` (parser + validator wire tertutup, RFC §4.1), `digital_payment_journal_match.rs` (pencocok 1:1, RFC §4.2). Galat memakai `DomainError::InvalidPosPayload` seperti parser lain. `location_id` divalidasi lewat `resolve_rollup_location(StrictBranch(..))`.
- **`D6` Mesin laporan Owner.** Fungsi murni atas irisan baris masukan (tanpa SQL, tanpa jam tersembunyi), akumulator `i128` → `i64` *fail-closed* dengan tipe galat laporan sendiri (`D8`), tanpa dependensi tanggal (tanggal ISO `YYYY-MM-DD` diurai dengan aritmetika integer). Satu berkas per laporan: `owner_report_common.rs` (`MAX_REPORT_RANGE_DAYS = 366`, `MAX_REPORT_PAGE_LIMIT = 1000`, `MAX_TRIAL_BALANCE_ACCOUNTS = 256`, pembantu `net_debit`/`net_credit`), `owner_report_income.rs`, `owner_report_trial_balance.rs`, `owner_report_aging.rs`, `owner_report_inventory.rs`, `owner_report_shift_audit.rs`.
- **`D7` Pemecahan commit.** `α1` (`D2`+`D3`+`D4`), `α2` (`D5`), `α3` (laporan 1–2), `α4` (laporan 3–5). Tiap irisan: TDD Red → Green → `./scripts/gates.sh` 13/13 → `./scripts/check_secrets.sh`, lalu *commit* kode dan *commit* dokumentasi terpisah.

- **`D8` Tipe galat laporan (diratifikasi 2026-12-14).** Laporan Owner bukan muatan event, jadi tidak memakai `DomainError`. Dibuat `OwnerReportError` lokal di `owner_report_common.rs` (varian wajib: `RangeTooLarge`, `InvalidDateRange`, `InvalidPageLimit`, `TooManyAccounts`, `AmountOverflow`, `LedgerImbalance`, `InvalidDate`, ditambah proteksi input `InvalidLocationId` dan `NegativeAmount`) dengan pesan Indonesia netral. `DomainError` tidak diubah.

---

## 3. Vektor Merah (Daftar Tes yang Ditulis Lebih Dulu)

- **`α1`:** tiga kanal baru diterima/ditolak tanpa `external_ref` atau dengan `external_ref` 65 byte/spasi/kontrol; jurnal menggabungkan dua kaki `EDC_CREDIT` menjadi satu baris `CLEARING_EDC_CREDIT`; `Gain` dengan `rounding_minor > sum(CASH)` ditolak, `==` diterima; `Loss` tanpa `CASH` ditolak; `AR_CREDIT` + pembulatan tetap ditolak; 24 kode lama tetap *roundtrip*, 3 kode baru *roundtrip*, kode baru ditolak pada event yang mengharuskan kode lain.
- **`α2`:** 3 mode × kanal sah/tidak sah sesuai matriks RFC §4.2 (termasuk `QRIS_STATIC` ditolak pada `CLEARING_SETTLEMENT`/`ORPHAN_OVERPAYMENT`); `gross != net + mdr`; `intent_id` wajib/dilarang/opsional per mode; `mdr = 0` melarang baris `PAYMENT_GATEWAY_FEE`; `STATIC_MDR_DEDUCTION` dengan `mdr = 0` ditolak; kunci `ext` asing, `step_up` di `ext`, `location_id` nol; `external_ref` batas/kontrol; jurnal tidak seimbang, akun ganda, sisi terbalik; luapan `u64`.
- **`α3`/`α4`:** setiap rumus RFC §7.2 dengan angka tangan; `from > to`, rentang 367 hari, 257 akun, `limit` 0/1001; luapan `i128 → i64`; debit ≠ kredit pada neraca saldo; `aged_clearing_alerts` tepat pada batas 48 jam; bucket umur pada batas `0/1/30/31/60/61/90/91`; determinisme (urutan masukan acak, hasil identik).

---

## 4. Alternatif yang Ditolak

1. **Mengganti nama `Gain`/`Loss` menjadi `Up`/`Down`.** Mengubah *wire* dan seluruh pemanggil di `atago-client-engine`; manfaatnya hanya kosmetik.
2. **Mengubah `ALL_STEP_UP_REASON_CODES` menjadi `[&str; 27]`.** Mengubah tipe publik dan melemahkan tes 24 kode yang harus tetap utuh.
3. **Varian `DomainError` baru untuk setiap pelanggaran.** Menyimpang dari pola parser yang ada dan memperbesar permukaan perubahan.
4. **Memakai crate tanggal eksternal.** Melanggar prinsip dependensi minimal (`CLAUDE.md` §8) untuk satu konversi tanggal.

---

## 5. Konsekuensi & Risiko

- **`R1` Aturan `Gain` yang lebih ketat — sebagian terverifikasi.** Tes inti yang ada tetap lolos secara matematis (`cash_rounding_requires_cash_and_no_credit` memakai `Gain 200` dengan kaki `CASH 50_000`). `atago-client-engine` (`convert_hooks_to_sale_v2`) menurunkan arah pembulatan dari tanda `rounding_minor` dan menerima `payment_legs` dari pemanggil tanpa memeriksa `rounding <= sum(CASH)`; jadi klien tidak menjamin aturan baru, melainkan `atago-core` yang menolak. Skenario `atago-sim` belum diperiksa satu per satu. **Sisa risiko ditutup oleh gerbang `test workspace`** (`cargo test --workspace --exclude atago-core`) pada akhir `α1`; bila ada tes lain yang gagal karena aturan ini, keputusan `D3` dibawa kembali ke pemilik, tes tidak dilonggarkan (`CLAUDE.md` §7).
- **`R2` (diputuskan)** Laporan tetap di `atago-core` sesuai RFC §8.3, tanpa *re-export* ke `atago-client-engine`/`atago-ffi`, ditambah satu tes yang membaca `src/` kedua crate itu dan gagal bila ada rujukan `owner_report`. Crate `atago-agent` dan `atago-wasm` ikut diperiksa tes yang sama karena juga bergantung pada `atago-core`.
- **`R3` (diputuskan)** `STATIC_MDR_DEDUCTION`: `gross_minor` = total dana QRIS statis yang sudah dibukukan `BANK_QRIS` saat `sale` untuk batch itu; `net_settled_minor = gross - mdr`; `external_ref` = ID batch/penyelesaian; jurnal hanya memuat `mdr`. Kode hanya memvalidasi `gross == net + mdr`; maknanya dicatat sebagai errata (nomor berikutnya setelah `E-227`).
- **`R4` (selesai)** Seluruh akun rumus §7.2 sudah ada sebagai konstanta. Delapan akun baru RFC §2.1 dibuat sebagai konstanta baru.
- **`R5` (diputuskan)** Registri `digital_payment_settled` ditunda ke `β` bersama proyektor dan `atago-admit`. Validator `α2` diuji langsung tanpa registri.
- Dampak ke `SAD §4`, `admit()`, `Decision`/`RejectCode`, `#1`–`#15`, Vektor Emas `001`–`004`, migrasi `0001..0047`, `deny.toml`, `CHANGELOG.md`: **nol**, dijaga oleh gerbang (bukan klaim).

---

## 6. Keputusan Pemilik (2026-12-14)

1. `D1`/`D3`: `Up`≡`Gain`, `Down`≡`Loss` tanpa ganti nama; aturan `Gain <= sum(CASH)` berlaku, bersyarat `R1`.
2. `R3`: arti `gross`/`net` pada `STATIC_MDR_DEDUCTION` sesuai butir `R3`.
3. `R2`: laporan tetap di `atago-core` dengan tes pelarangan rujukan.
4. `R5`: registri event ditunda ke `β`.
5. `D7`: empat sub-irisan `α1`–`α4`, satu sesi dan satu pasang *commit* per sub-irisan.
6. `D8` disetujui pemilik: laporan Owner memakai tipe galat lokal `OwnerReportError`; `DomainError` tidak diubah.

---

## 7. Bukti & Batas Bukti

- **Baseline sebelum perubahan** (pohon kerja `d9fe531`, hanya dokumen yang berubah sejak `3036cac`): `cargo test -p atago-core --features foundation-ed25519` selesai dengan `exit=0` (976 tes lulus pada jumlah ringkasan per *suite*, 0 gagal, 3 diabaikan yang sudah ada sebelumnya); `cargo clippy -p atago-core --all-targets --features foundation-ed25519 -- -D warnings` `exit=0`. Log: `~/Downloads/12b4a_round2_20261214_182427/`.
- **Bukti `α1` (commit `d7e2379`):** tes merah gagal kompilasi karena simbol belum ada; sesudah implementasi, `fase12b4_alpha1_contract` 20/20 lulus, `./scripts/gates.sh` 13/13 lulus, dan `./scripts/check_secrets.sh` lulus. Risiko `R1` tidak memecahkan tes mana pun di *workspace*, termasuk `atago-sim`.
- **Bukti `α2` (commit `d80b5d5`):** tes merah (`fase12b4_alpha2_contract.rs`) gagal kompilasi (`E0432`) karena modul `digital_payment*` belum ada; sesudah implementasi tiga modul baru (`digital_payment_common.rs`, `digital_payment.rs`, `digital_payment_journal_match.rs`) dan ekspor di `lib.rs`, `fase12b4_alpha2_contract` 10/10 lulus (mencakup matriks eksaustif 30 kombinasi mode×kanal×bank, validator `E-229`, batas aritmetika/luapan, dan penolakan jurnal tak cocok), `./scripts/gates.sh` 13/13 lulus (termasuk `check_no_foundation` bebas `rkyv`/`memlock`, `core no getrandom`, `clippy`, `test workspace`, dan `deny`), serta `./scripts/check_secrets.sh` lulus (1100 berkas). Tidak ada regresi `R1` di seluruh *workspace*.
- **Bukti `α3` (commit `91b2e15`):** tes merah (`fase12b4_alpha3_contract.rs`) gagal kompilasi (`E0432`) karena modul `owner_report*` belum ada; sesudah implementasi tiga modul baru (`owner_report_common.rs`, `owner_report_income.rs`, `owner_report_trial_balance.rs`) dan ekspor di `lib.rs`, `fase12b4_alpha3_contract` 8/8 lulus (mencakup angka tangan Laporan 1 Laba Rugi, Laporan 2 Neraca Saldo, batas tepat >48 jam `aged_clearing_alerts`, tahun kabisat Gregorian, batas anti-DoS 366 hari / 256 akun / 1000 limit, luapan `i128 -> i64`, determinisme urutan acak, serta pemindaian isolasi `R2` atas `atago-client-engine`, `atago-ffi`, `atago-agent`, dan `atago-wasm`), `./scripts/gates.sh` 13/13 lulus, dan `./scripts/check_secrets.sh` lulus (1104 berkas).
- **Bukti `α4` (commit `494ec79`):** tes merah (`fase12b4_alpha4_contract.rs`) gagal kompilasi (`E0432`/`E0599`) karena modul laporan 3–5 dan pembantu kursor belum ada; sesudah penambahan aditif pembantu kursor deterministik di `owner_report_common.rs`, implementasi tiga modul baru (`owner_report_aging.rs`, `owner_report_inventory.rs`, `owner_report_shift_audit.rs`), dan ekspor di `lib.rs`, `fase12b4_alpha4_contract` 8/8 lulus (mencakup 5 bucket umur piutang pada titik batas `-5/0/1/30/31/60/61/90/91`, 3 bucket kedaluwarsa FEFO `-1/0/7/8/30/31` & `'infinity'`, pengecualian konsinyasi dari MAC `E-067`, paginasi kursor deterministik `limit` `1..=1000` bawaan `100`, rekap non-tunai ASCII 5 kanal untuk *Settlement Slip* EDC, batas tepat `> 48` jam `aged_clearing_alerts`, pengungkapan `SPEC-12B2-002`–`004`, tahun kabisat & rentang 366 hari, luapan `i128 -> i64`, determinisme urutan acak, serta pemindaian isolasi `R2` atas 4 crate klien), `./scripts/gates.sh` 13/13 lulus (0 peringatan), dan `./scripts/check_secrets.sh` lulus (1108 berkas).
- **Bukti `β` (commit `2149826`):** tes merah gagal karena fitur belum ada (registri `UnknownType`; 9 tes `db_digital_payment` gagal). Sesudah implementasi: `db_digital_payment` 9/9, `tenant_loop_pure` 12/12, `./scripts/test_db_projector.sh`, `./scripts/test_db_roles.sh`, dan `./scripts/test_db_worker.sh` lulus, `./scripts/gates.sh` 13/13, serta `./scripts/check_secrets.sh` (1116 berkas). Gerbang penuh dijalankan sebelum satu spasi di ujung baris `scripts/test_db_roles.sh` dibuang; uji peran dan worker diulang sesudahnya.
- **Batas bukti:** Irisan `12B-4α` terverifikasi pada lapisan `atago-core`; `12B-4β` mencakup migrasi `0048`, proyektor `digital_payment_writer`, dan registri `atago-admit`. Belum dikerjakan: kueri SQL `atago_owner_reader` (dipindahkan dari `β` ke `γ`, disetujui pemilik 2026-12-15), endpoint HTTP `/v1/owner/reports/*` & `/v1/webhooks/*`, penulis profil/intent/webhook, `TenderSaga`, Skenario 30 `atago-sim` (`γ`), dan PPOB Non-Custodial (`δ`). Penolakan `sale_reversal` atas induk `digital_payment_settled` diverifikasi lewat pembacaan kode, belum lewat tes khusus.

---

## 8. Adendum γ0 (2026-12-15): Keputusan Sebelum Implementasi `12B-4γ`

### Konteks
Inspeksi *read-only* pada `ecc1d95` menemukan: HPP retur yang di-*restock* dan kaki pembayaran penjualan tidak tersimpan pada tabel yang dibaca laporan; `sale` tidak membawa `shift_id`; `current_tenant()` tidak memeriksa peran; sesi Jalur B hanya untuk `OWNER`; dan `RFC 12B-4 §8.1` tidak memiliki rute pembatalan intent.

### Keputusan
Disetujui pemilik 2026-12-15: `E-245`–`E-253` dan `E-255`–`E-260` (errata 12B-0 v5, Irisan AF). `E-254` disetujui pemilik 2026-12-15.

### Alternatif yang Ditolak
1. **Menambah kolom HPP pada `sales_return_lines`.** Tabel tersebut bagian dari Checkpoint V6.
2. **Mengurai payload CBOR ledger saat laporan diminta.** Beban kerja tumbuh tanpa batas mengikuti rentang tanggal.
3. **Menambah `shift_id` pada *wire* `sale`.** Mengubah kontrak event dan seluruh klien.
4. **Menetapkan *orphan* berdasarkan batas waktu.** Penjualan yang terlambat sinkron akan terbukukan ganda dan tidak dapat dibalik.
5. **Menebak format tanda tangan vendor.** Melanggar `CLAUDE.md` §1.
6. **Menyimpan persetujuan `TENDER_SAGA_TAKEOVER` hanya di SQLCipher.** Tidak teraudit di ledger.

### Konsekuensi
Dua migrasi baru sebelum PPOB; proyektor bertambah dan memerlukan *backfill*; `γ` belum menghasilkan pembayaran digital *online* yang siap produksi.

### Bukti
Pembacaan `db/migrations` (`0008`, `0021`, `0025`, `0040`, `0041`, `0048`), `sales_return_writer.rs`, `lane_b_session.rs`, `session.rs`, `capability_check.rs`, dan `owner_report_*.rs`.

### Batas Bukti
Belum ada kode, migrasi, tes, atau gerbang yang dijalankan untuk adendum ini. Keberadaan data transaksi produksi (menentukan cara *backfill*) belum dikonfirmasi pemilik.

---

## 9. Adendum γ1a (2026-12-15): Batas Sesi Owner (`0049`), Pemuat & Endpoint Laporan 3–4, Wire CBOR/Zstd, & Flag CLI

### Konteks
Menjalankan irisan pertama dari urutan `E-260` (`12B-4γ1a`): membangun batas pembacaan PostgreSQL `atago_owner_reader` terverifikasi sesi `OWNER` (`E-249`), pemuat terikat anti-DoS untuk Laporan 3 (*AR/AP Aging*) dan Laporan 4 (*FEFO/MAC Inventory Valuation*), lapisan wire CBOR deterministik, dua endpoint HTTP `/v1/owner/reports/aging` & `/v1/owner/reports/inventory-valuation`, serta flag CLI `--owner-db-user` / `--owner-db-password-file`.

### Keputusan
Diratifikasi pemilik 2026-12-15 dan dicatat sebagai **`E-261`** serta revisi **`E-259`**:
1. **Migrasi `0049` terfokus batas sesi Owner:** `0049_fase12b4g_owner_report_session.sql` memberikan `EXECUTE` pada `atago.current_lane_b_session()` ke `atago_owner_reader`. Tabel proyeksi `γ1b` bergeser ke `0050`, pembayaran/`GATEWAY_SETTLER` ke `0051`, dan PPOB ke `0052` (revisi `E-259`).
2. **Batas sesi & plafon sumber:** `owner_report_session.rs` membuka transaksi `REPEATABLE READ READ ONLY` terikat `app.current_session_id` dan memverifikasi sesi `OWNER` aktif + kecocokan tenant/perangkat dalam snapshot yang sama. Plafon bersama `MAX_REPORT_SOURCE_ROWS = 100_000` menolak kelebihan baris dengan `HTTP 422 REPORT_SOURCE_TOO_LARGE` tanpa pemotongan.
3. **Jembatan skema Laporan 3–4 tanpa mengubah mesin beku `α4`:** tanggal terbit mengisi `due_or_issue_date_utc`, uang muka tanpa cabang memakai `location_id = None`, `as_of` pada piutang & stok mencerminkan keadaan kini, baris bersaldo nol non-`needs_review` disaring pada Laporan 4, dan katalog pusat UUID nol (`E-049`) selalu ikut dimuat pada filter satu cabang.
4. **Wire CBOR (Pilihan C1) & kompresi respons (Opsi B1):** memakai subset beku `atago_core::cbor` (`_abs`/`_negative` ala `E-106`, boolean `0`/`1`, batas halaman wire `256` agar 100% *roundtrip* `decode_deterministic`); permintaan CBOR polos `<= 64 KiB` wajib TLS 1.3, dan respons menegosiasikan `Content-Encoding: zstd` + `Vary: accept-encoding` via `Accept-Encoding: zstd` (parsing bebas *float*, ambang 256 byte, galat selalu polos).
5. **Galat terstruktur & CLI:** menambah `ServerError::OwnerReportConnectorUnavailable` (`503`), `ServerError::OwnerReportRejected(OwnerReportError)` (`422`/`500` dengan pesan Indonesia netral `D8`), serta flag wajib-TLS `--owner-db-user` & `--owner-db-password-file`.

### Alternatif yang Ditolak
1. **Memaksa kompresi `zstd` pada *request body* laporan (Opsi B2).** Permintaan hanya ~60–120 byte, menyulitkan klien Web Owner, dan menyimpang dari amplop `/v1/b/*`.
2. **Mengubah `atago_core::cbor` untuk menambah integer bertanda atau melonggarkan batas 256 elemen (Pilihan C2).** Melanggar zona beku `SAD §4` dan bukti formal Kani.
3. **Menambah kolom cabang/jatuh tempo pada migrasi yang sudah diterapkan.** Melanggar kunci cakupan `CLAUDE.md §7`.

### Konsekuensi
Owner kini dapat meminta Laporan 3 dan 4 secara aman melalui HTTPS TLS 1.3 tanpa mengubah kontrak byte `atago-core`, tanpa menambah dependensi, dan dengan isolasi *Zero-HPP* (`R2`) tetap utuh. Pembatasan historis `as_of` untuk piutang/stok dan uang muka per cabang terdokumentasi eksplisit di `E-261`.

### Bukti
Commit kode **`e56a4c3`**:
- `owner_report_wire_pure` (`5/5`), `owner_report_http_pure` (`6/6`), dan penjaga isolasi Zero-HPP `R2` (`fase12b4_alpha4_contract`) lulus.
- `./scripts/gates.sh` penuh **`13/13` LULUS** (`fmt`, `secrets` 1116 berkas, `produksi`, `clippy` 0 peringatan, `test`, `test workspace` termasuk `atago-sim` `6/6`, `core no getrandom`, seluruh suite uji gerbang, dan `cargo-deny`).
- `./scripts/test_db_worker.sh` penuh lulus pada PostgreSQL 18.7 (termasuk `db_owner_report` **`11/11`**, mencakup sesi Owner, pemuat Laporan 3 & 4, dan HTTP E2E polos/`zstd` + penolakan kasir).
- `./scripts/test_db_roles.sh` penuh (`0001..0049`) lulus.

### Batas Bukti
Belum mencakup: tabel proyeksi `0050`, proyektor & *backfill*, serta endpoint Laporan 1, 2, dan 5 (`γ1b`); `PaymentGatewayPort` & adaptor `mock_sim` (`γ2`); intent, *webhook*, dan `GATEWAY_SETTLER` (`γ3`); `TenderSaga` & ratifikasi wire `E-258` (`γ4`); Skenario 30 `atago-sim` (`γ5`); serta modul PPOB (`δ`).
---

## 10. Adendum γ1b (2026-12-15): Proyeksi `0050`, Backfill Idempoten, Pencocok Kliring `E-248`, & Endpoint Laporan 1, 2, 5

### Konteks
Menuntaskan irisan kedua dari urutan `E-260` (`12B-4γ1b`): menambahkan tabel proyeksi khusus laporan Owner tanpa menyentuh tabel Checkpoint V6 (`E-245`, `E-246`), memperbarui proyektor beserta perintah *backfill* idempoten (`E-260`), mengimplementasikan pencocok kliring `E-248` dan pemuat terikat anti-DoS untuk Laporan 1 (Laba Rugi), Laporan 2 (Neraca Saldo), dan Laporan 5 (Audit Shift Kasir & EDC), serta membuka tiga endpoint HTTP `/v1/owner/reports/{income-statement,trial-balance,shift-audit}`.

### Keputusan
Diratifikasi pemilik 2026-12-15 dan dicatat sebagai **`E-262`**:
1. **Migrasi `0050_fase12b4g_owner_report_projections.sql`:** menambah `atago.sales_return_line_costs` (HPP baris retur yang di-*restock*, tanpa mengubah `sales_return_lines` V6) dan `atago.sale_payment_legs` (kaki pembayaran penjualan beserta kanal, nominal, `external_ref`, cabang, aktor, waktu, status `ACTIVE`/`REVERSED`, serta atribut shift). Keduanya menerapkan `ENABLE` + `FORCE ROW LEVEL SECURITY` (`atago.current_tenant()`), `REVOKE ALL` dari `PUBLIC`/`atago_cashier_reader`/`atago_api_user`, `SELECT` hanya untuk `atago_owner_reader`, serta pemicu anti-`DELETE` dan transisi searah `ACTIVE -> REVERSED`.
2. **Proyektor & `--backfill-gamma1b` (`atago-projector`):** `sale_stock_writer` memproyeksikan kaki pembayaran penjualan ke `sale_payment_legs` dengan atribusi shift otomatis (cabang + aktor + rentang waktu shift; jika tidak tepat satu shift tetap disimpan dengan `shift_id = NULL`, `needs_review = true`, `E-247`); `sale_reversal_v2` menandai kaki menjadi `REVERSED`; `sales_return_writer` menulis HPP *restock* ke `sales_return_line_costs`; `shift_treasury_writer` ikut memperbarui keterkaitan saat penutupan shift; dan `gamma1b_backfill.rs` (`--backfill-gamma1b`) membangun ulang data historis secara idempoten sambil menandai baris tak terekonstruksi persis dengan `needs_review = true` (`E-260`).
3. **Pencocok kliring `E-248` & pemuat terikat (`atago-server`):** `owner_report_clearing.rs` menghitung sisa saldo kliring per cabang dan akun dengan mencocokkan pasangan persis `(clearing_channel, external_ref)` terlebih dahulu lalu mengalokasikan sisa *settlement* secara FIFO ke kaki `ACTIVE` tertua, dan menerbitkan `aged_clearing_alerts` hanya untuk sisa yang mengendap `> 48` jam. `owner_report_income_loader.rs`, `owner_report_trial_balance_loader.rs`, dan `owner_report_shift_audit_loader.rs` berjalan di dalam transaksi `REPEATABLE READ READ ONLY` terverifikasi `atago.current_lane_b_session()` dengan plafon bersama `MAX_REPORT_SOURCE_ROWS = 100_000`.
4. **Wire CBOR (`owner_report_wire_extra.rs`) & HTTP (`owner_report_http.rs`, `http_transport.rs`):** memperluas kontrak C1 (`_abs`/`_negative` `E-106`, boolean `0`/`1`, batas halaman wire `256`) dan Opsi B1 (wajib TLS 1.3 `403 TLS_REQUIRED_FOR_LANE_B`, permintaan CBOR polos `<= 64 KiB`, negosiasi respons `Content-Encoding: zstd` + `Vary: accept-encoding` bebas *float*) ke rute `/v1/owner/reports/income-statement`, `/v1/owner/reports/trial-balance`, dan `/v1/owner/reports/shift-audit`.

### Alternatif yang Ditolak
1. **Menambah kolom HPP ke `sales_return_lines` atau `shift_id` ke wire `sale`.** Melanggar kontrak Checkpoint V6 (`E-245`) dan membebani seluruh klien (`E-247`).
2. **Mengurai CBOR ledger secara langsung saat laporan diminta.** Tidak terikat biaya baca pada rentang hingga 366 hari (`E-246`).
3. **Membuang kaki non-tunai tanpa shift dari total audit shift.** Menyembunyikan potensi kebocoran rekonsiliasi EDC; keputusan Q2/`E-247` memasukkannya ke rekap "tanpa shift" dengan bendera `needs_review = true`.

### Konsekuensi
Seluruh 5 Laporan Owner pada `RFC 12B-4 §7` kini lengkap dari proyeksi PostgreSQL 18 hingga endpoint HTTPS TLS 1.3 tanpa mengubah kontrak byte `atago-core`, tanpa menambah dependensi, dan dengan isolasi *Zero-HPP* (`R2`) tetap terverifikasi penuh.

### Bukti
Commit kode **`6141109`**:
- Uji murni: `owner_report_clearing_pure` (`5/5`), `owner_report_wire_extra_pure` (`4/4`), `owner_report_http_extra_pure` (`1/1`), `owner_report_wire_pure` (`5/5`), `owner_report_http_pure` (`6/6`), dan penjaga isolasi Zero-HPP `R2` (`fase12b4_alpha3_contract` `8/8`, `fase12b4_alpha4_contract` `8/8`) lulus.
- `./scripts/gates.sh` penuh **`13/13` LULUS** (`fmt`, `secrets` 1125 berkas, `produksi`, `clippy` 0 peringatan, `test`, `test workspace` termasuk `atago-sim` `6/6`, `core no getrandom`, seluruh suite uji gerbang, dan `cargo-deny`).
- `./scripts/test_db_roles.sh` penuh (`0001..0050`) lulus (verifikasi RLS, isolasi Zero-HPP, anti-`DELETE`, dan transisi status `0050`).
- `./scripts/test_db_projector.sh` penuh lulus pada PostgreSQL 18 (termasuk `db_owner_report_projections` **`4/4`** mencakup proyektor live, `sale_reversal`, retur *restock*, dan `--backfill-gamma1b` idempoten).
- `./scripts/test_db_worker.sh` penuh lulus pada PostgreSQL 18 (termasuk `db_owner_report` **`11/11`** dan `db_owner_report_extra` **`3/3`** mencakup E2E HTTP/zstd/RLS untuk Laporan 1, 2, dan 5).
- Audit kode produksi: `0` atribut `#[allow(` pada seluruh berkas `src/` yang disentuh.

### Batas Bukti
Belum mencakup: `PaymentGatewayPort` & adaptor `mock_sim` (`γ2`); intent, *webhook*, dan `GATEWAY_SETTLER` (`γ3`); `TenderSaga` & ratifikasi wire `E-258` (`γ4`); Skenario 30 `atago-sim` (`γ5`); serta modul PPOB (`δ`).
---

## 11. Adendum γ2 (2026-12-15): `PaymentGatewayPort`, Penjaga Profil Produksi, & Adaptor `mock_sim`

### Konteks
Menuntaskan irisan ketiga dari urutan `E-260` (`12B-4γ2`): menyediakan batas port heksagonal `PaymentGatewayPort` beserta tipe domain/konfigurasi profil gateway, galat terstruktur berbahasa Indonesia netral, penolakan tegas `TENANT_OWNED_CREDENTIALS` (`E-257`), serta adaptor deterministik `mock_sim` yang tertolak *fail-closed* pada profil produksi (`RFC 12B-4 §3.2`, `E-257`).

### Keputusan
Diratifikasi pemilik 2026-12-15 dan dicatat sebagai **`E-263`**:
1. **Port sinkron dengan waktu eksplisit (`D1`, `payment_gateway_port.rs`):** `PaymentGatewayPort: Send + Sync` menyediakan `provider_code`, `is_simulation_adapter`, `create_intent`, `query_status` (*Active Pull*, `RFC §3.2` butir 3), `cancel_intent` (`E-252`), dan `verify_and_parse_webhook` dengan argumen waktu `now_us`/`received_at_us` eksplisit (tanpa jam sistem tersembunyi) agar deterministik di `atago-sim` dan dapat dijalankan lewat `spawn_blocking` di `atago-server` pada `γ3`.
2. **Penjaga profil produksi berlapis (`D2`, `payment_gateway_types.rs`, `payment_gateway_port.rs`, `payment_gateway_mock.rs`):** `ServerRuntimeProfile` menetapkan `Production` sebagai bawaan (`Default`). `MockSimPaymentGateway::new` dan setiap metode port langsung menolak `Production` dengan `MockAdapterForbiddenInProduction` (`HTTP 403`), dan `GatewayAdapterRegistry` menolak registrasi maupun resolusi adaptor simulasi pada profil `Production`.
3. **Penolakan `TENANT_OWNED_CREDENTIALS`, aturan `DRAINING_ONLY`, & invarian `E-255` (`payment_gateway_types.rs`, `payment_gateway_error.rs`):** `validate_profile_for_intent_creation` dan `validate_profile_for_status_or_webhook` menolak `TENANT_OWNED_CREDENTIALS` (`E-257`) serta keberadaan `encrypted_credentials_blob` pada `PlatformSubAccount`; `DRAINING_ONLY` memblokir `create_intent` tetapi mengizinkan `query_status` dan rekonsiliasi *webhook*; `validate_settlement_detail` memverifikasi `gross == net + mdr`, `net >= 1`, dan pasangan kanal/bank *online* (`E-255`, `RFC §4.2`). Seluruh galat `PaymentGatewayError` memetakan kode ASCII tertutup, status HTTP kanonik, dan pesan Indonesia netral (*no-blame*) tanpa memantulkan rahasia.
4. **Kriptografi & higiene `mock_sim` tanpa dependensi baru (`D3`–`D4`, `payment_gateway_mock.rs`):** Tanpa menambah dependensi baru di `Cargo.toml`, `mock_sim` memakai `HMAC-SHA256` (`openssl::sign::Signer`) yang dibandingkan secara waktu-konstan melalui `openssl::memcmp::eq` (`CRYPTO_memcmp`) serta `SHA-256` (`openssl::sha::sha256`) untuk `payload_sha256`, batas muatan *webhook* `64 KiB` dan jendela waktu `±300` detik, pembungkusan rahasia 32-byte dengan `zeroize::Zeroizing`, penyamaran `Debug` (`[REDACTED]`), serta penolakan payload kontradiktif antara status dan rincian *settlement*.

### Alternatif yang Ditolak
1. **Menggunakan `async fn` pada *trait* `PaymentGatewayPort` atau membaca `SystemTime::now()` di dalam adaptor.** Menyulitkan simulasi deterministik bit-identik di `atago-sim` dan tidak sejalan dengan pola konektor sinkron `postgres::Client` di `atago-server`.
2. **Menambah fitur kompilasi baru untuk menyembunyikan `mock_sim` atau menambah dependensi `blake3` baru ke `atago-server`.** Bertentangan dengan disiplin dependensi minimal (`CLAUDE.md §8`) dan gerbang `check_no_foundation.sh`; penjaga runtime berlapis dengan `Production` bawaan + OpenSSL `HMAC-SHA256`/`CRYPTO_memcmp` yang sudah tersedia sudah menutup celah tanpa menambah crate.
3. **Menghitung tarif MDR otomatis di `mock_sim`.** Melanggar `E-255` bahwa MDR selalu berasal dari angka terverifikasi vendor.

### Konsekuensi
Kontrak port gateway dan adaptor simulasi deterministik kini siap disambungkan ke tabel/rute HTTP, *webhook*, dan `GATEWAY_SETTLER` pada `12B-4γ3` serta Skenario 30 pada `12B-4γ5`, tanpa menyentuh `atago-core`, migrasi SQL, `Cargo.toml`/`deny.toml`, maupun 4 crate klien.

### Bukti
Commit kode **`255a614`**:
- Uji kontrak & adversarial murni: `payment_gateway_port_pure` **`9/9`** lulus (mencakup penolakan *fail-closed* `mock_sim` di profil `Production`, penolakan `TENANT_OWNED_CREDENTIALS` & penyamaran `Debug`, `DRAINING_ONLY`, siklus penuh `DYNAMIC_QRIS` & `VIRTUAL_ACCOUNT`, `cancel_intent` `E-252`, tanda tangan `HMAC-SHA256` waktu-konstan, batas `64 KiB` & `±300` detik, invarian `E-255`, isolasi lintas sub-akun, determinisme instruksi, dan *roundtrip* enum).
- `./scripts/gates.sh` penuh **`13/13` LULUS** (`fmt`, `secrets` 1138 berkas, `produksi`, `clippy` 0 peringatan, `test`, `test workspace` termasuk `atago-sim` `6/6`, `core no getrandom`, seluruh suite uji gerbang, dan `cargo-deny`).
- `./scripts/check_secrets.sh` lulus (`1138` berkas, mode penuh).
- Audit kode produksi: `0` atribut `#[allow(` pada seluruh berkas `src/` baru dan nol sentuhan pada zona beku.

### Batas Bukti
Belum mencakup: migrasi `0051`, persistensi/rute HTTP intent & *webhook*, serta `GATEWAY_SETTLER` (`12B-4γ3`); `TenderSaga` & ratifikasi wire `E-258` (`12B-4γ4`); Skenario 30 `atago-sim` (`12B-4γ5`); modul PPOB & migrasi `0052` (`12B-4δ`); serta adaptor vendor produksi `bi_snap` dan `aggregator_hmac` (`E-257`).
---

## 12. Adendum γ3 (2026-12-15): Migrasi `0051`, Persistensi/Rute Pembayaran Digital, Webhook, & `GATEWAY_SETTLER`

### Konteks
Menuntaskan irisan keempat dari urutan `E-260` (`12B-4γ3`): menghubungkan port `PaymentGatewayPort` (`γ2`) dengan persistensi PostgreSQL 18 (`0048`/`0051`), enam rute HTTPS TLS 1.3 (konfigurasi profil & settler Owner, pembuatan/status/pembatalan intent POS, dan penerima *webhook* terverifikasi), serta jembatan tiga fase `GATEWAY_SETTLER` ke `atago.sync_inbox` tanpa menyentuh `admit()` atau tabel Checkpoint V6 (`E-250`–`E-257`, `E-259`, `E-260`).

### Keputusan
Diratifikasi pemilik 2026-12-15 (`D1`–`D6`) dan dicatat sebagai **`E-264`**:
1. **Migrasi `0051_fase12b4g3_digital_payment_gateway.sql` & `atago.tenant_gateway_settlers` (`D1`, `D4`, `E-251`, `E-256`):** menambahkan tabel `atago.tenant_gateway_settlers` (`ENABLE` + `FORCE ROW LEVEL SECURITY` berbasis `atago.current_tenant()`, `REVOKE ALL` dari `PUBLIC`/`atago_cashier_reader`/`atago_owner_reader`, mengikat perangkat `OFFLINE_VAULT` aktif + aktor bersertifikat Owner + `queued_head_hash`), menambahkan indeks unik lintas vendor per tenant `uq_digital_payment_intents_tenant_external_ref`, menambahkan kolom `hold_reason` pada `digital_payment_intents`, serta menyediakan 9 RPC `SECURITY DEFINER` terbatas peran untuk konfigurasi Owner (`dp_lane_b_upsert_profile`, `dp_lane_b_configure_gateway_settler`), operasi POS (`dp_api_prepare_intent`, `dp_api_persist_intent`, `dp_api_get_intent`, `dp_api_cancel_intent`), dan rekonsiliasi/settler (`dp_lookup_intent_by_external_ref`, `dp_evaluate_gateway_delivery`, `dp_commit_settler_event`).
2. **Pemisahan RBAC rute & generator `external_ref` server (`D4`, `D5`, `E-250`, `E-252`, `E-257`):** seluruh rute wajib TLS 1.3 (`403 TLS_REQUIRED_FOR_LANE_B`). Rute Owner (`POST /v1/b/digital-payments/profiles/upsert`, `POST /v1/b/digital-payments/settler/configure`) diverifikasi lewat `LaneBSession` (`atago_auth_user`), menolak `TENANT_OWNED_CREDENTIALS` dan `encrypted_credentials_blob` (`E-257`), serta mendukung `DRAINING_ONLY`. Rute POS (`POST /v1/digital-payments/intents/{create,status,cancel}`) memakai `ApiSession` (`atago_api_user`), menghasilkan `external_ref` server `atg_<32-hex>` (128-bit CSPRNG `openssl::rand::rand_bytes`), menegakkan batas persistensi `payment_instruction` `1..=1024` byte (`D5`, selaras `0048`), dan memblokir pembatalan intent `PAID`/`SETTLED`/`ORPHAN_OVERPAID` (`E-252`).
3. **Verifikasi kripto pra-transaksi & pagar idempoten bersama (`D3`, `E-253`–`E-255`):** `POST /v1/webhooks/payment/{provider}` membatasi muatan `<= 64 KiB` (`413`), menolak adaptor simulasi pada profil `Production` (`D6`), serta menjalankan verifikasi tanda tangan waktu-konstan dan jendela waktu `±300` detik **sebelum membuka transaksi DB**. Baik *webhook* maupun *Active Pull* (`intents/status`) melewati pagar bersama `atago.payment_webhook_deliveries` (`dp_evaluate_gateway_delivery`) sehingga balapan serentak hanya menghasilkan satu *settlement* dan tabrakan `payload_sha256` ditolak `409`. Kasus tertahan (`HELD_PENDING_SALE`, `HELD_PROJECTOR_LAG`, `HELD_AMOUNT_MISMATCH`) dicatat dengan `needs_review = true` + `hold_reason`, membalas `200 OK` (`delivery_status: "HELD"`), dan dapat pulih melalui *Active Pull* atau pengiriman ulang *webhook*.
4. **Jembatan 3-fase `GATEWAY_SETTLER` (`D2`, `E-253`–`E-256`):** memakai ulang `VirtualTerminalSigner` (`settler_signer` dengan fallback `vt_signer`, `approver_actor_id: None`) untuk menandatangani event `digital_payment_settled` (`CLEARING_SETTLEMENT` atau `ORPHAN_OVERPAYMENT`) di luar transaksi DB, lalu menyisipkan ke `atago.sync_inbox` (tidak pernah menulis langsung ke `append_only_ledger`), memajukan `queued_head_hash` secara atomik dengan pengulangan terbatas atas konflik *head*, dan menandai intent `SETTLED` atau `ORPHAN_OVERPAID`. Profil CLI produksi `ServerAppState` tetap terkunci ke `ServerRuntimeProfile::Production` (`D6`).

### Alternatif yang Ditolak
1. **Menulis langsung ke `append_only_ledger` dari handler *webhook*.** Melanggar invarian inti bahwa seluruh mutasi buku besar harus melalui `sync_inbox` dan `atago_core::admit()`.
2. **Menandatangani envelope KMS di dalam transaksi PostgreSQL atau mengizinkan `WEB_VIRTUAL_TERMINAL` sebagai settler.** Menahan kunci baris DB selama panggilan jaringan KMS dan mencampurkan peran *Virtual Terminal* dengan perangkat *settler* `OFFLINE_VAULT` (`D1`, `E-256`).
3. **Membuka flag CLI untuk mengaktifkan `mock_sim` di biner server produksi.** Memperlebar permukaan salah konfigurasi di produksi; `TestSimulation` hanya disuntikkan lewat konstruktor uji (`D6`).

### Konsekuensi
Alur pembayaran digital ujung-ke-ujung di server (profil Owner, pendaftaran settler, intent POS, *webhook* & *Active Pull* idempoten, penahanan & pemulihan *orphan*, hingga penerimaan nyata di `atago_admit::process_batch`) kini terverifikasi penuh di PostgreSQL 18 tanpa menyentuh `atago-core`, 4 crate klien, atau dependensi baru.

### Bukti
Commit kode **`0785803`**:
- Uji murni: `digital_payment_gateway_pure` **`5/5`** lulus (generator `external_ref`, codec wire & penolakan `TENANT_OWNED_CREDENTIALS`, batas TLS 1.3 di 6 rute, batas 64 KiB, penjaga profil `Production`, dan kripto pra-transaksi dengan `0` panggilan DB).
- `./scripts/gates.sh` penuh **`13/13` LULUS** (`fmt`, `secrets` 1143 berkas, `produksi`, `clippy` 0 peringatan, `test`, `test workspace` termasuk `atago-sim` `6/6`, `core no getrandom`, seluruh suite uji gerbang, dan `cargo-deny`).
- `./scripts/check_secrets.sh` lulus (`1143` berkas, mode penuh).
- `./scripts/test_db_roles.sh` penuh (`0001..0051`) lulus (verifikasi `FORCE RLS`, `REVOKE ALL`, dan isolasi peran atas `0051`).
- `./scripts/test_db_worker.sh` penuh lulus pada PostgreSQL 18.7 (termasuk `db_digital_payment_gateway` **`4/4`** mencakup RBAC profil & `DRAINING_ONLY`, konfigurasi settler, pembatalan non-`PAID`, penjaga *webhook*, balapan serentak *webhook* vs *Active Pull* + `atago_admit::process_batch`, serta `HELD_AMOUNT_MISMATCH`, `HELD_PENDING_SALE`, `HELD_PROJECTOR_LAG` -> `ORPHAN_OVERPAYMENT` + `process_batch`).
- Audit kode produksi: `0` atribut `#[allow(` dan `0` pola terlarang pada seluruh berkas `digital_payment_*.rs`.

### Batas Bukti
Belum mencakup: `TenderSaga` & ratifikasi wire `E-258` (`12B-4γ4`); Skenario 30 `atago-sim` (`12B-4γ5`); modul PPOB & migrasi `0052` (`12B-4δ`); serta adaptor vendor produksi `bi_snap` dan `aggregator_hmac` (`E-257`).

---

## 13. Adendum γ4 (2026-12-16): `TenderSaga`, Ratifikasi Wire `E-258`, `EdcTerminalPort`, & Integrasi Klien Pembayaran Digital

### Konteks
Menuntaskan irisan kelima dari urutan `E-260` (`12B-4γ4`): meratifikasi format wire event `tender_saga_takeover` + `bill_snapshot_digest` (`E-258`), menambahkan persistensi SQLCipher `tender_sagas` pada `atago-vault-sql`, mengimplementasikan mesin status `TenderSaga` beserta adaptor EDC Mode 1/Mode 2 dan klien HTTPS TLS 1.3 + SPKI pinning atas rute `12B-4γ3` pada `atago-client-engine`, serta menyelaraskan kontrak tampilan UniFFI (`atago-ffi`) tanpa menyentuh zona beku maupun `Cargo.toml`.

### Keputusan
Diratifikasi pemilik 2026-12-16 (`D1`–`D7` beserta 4 catatan wajib) dan dicatat sebagai **`E-265`**:
1. **Ratifikasi wire `tender_saga_takeover` & `bill_snapshot_digest` (`D1`, `E-258`):** `crates/atago-core/src/tender_saga_takeover.rs` menetapkan tipe event `tender_saga_takeover` (`schema = 1`, `JournalPolicy::Forbidden`, `step_up_required = true`, `body.ext.tender_saga`, dan `bill_snapshot_digest = BLAKE3("ATAGO_BILL_SNAPSHOT_V1:" || canonical_bill_cbor)`), didaftarkan otomatis di `register_12b4_types` (`atago-core` & `atago-admit`). Proyektor (`atago-projector/src/worker.rs`) memvalidasi `FORBIDDEN`, 0 baris jurnal, mem-parsing payload, mencatat status `ACTIVE` pada `projected_events`, serta menolak `general_reversal` atas event takeover.
2. **Persistensi SQLCipher `tender_sagas` & mesin status `TenderSaga` (`D2`, Catatan #1):** tabel `tender_sagas` pada `atago-vault-sql` menyimpan snapshot tagihan beku + daftar kaki tender per `(tenant_id, owner_actor_id)` di bawah kunci DEK SQLCipher. Mesin status pada `atago-client-engine` menegakkan *Price Freeze*, *No Silent Drop*, *External-First / Residual-Last*, ruang pembulatan tunai (`E-230`), pelestarian lintas *idle lock* 5 menit, pembersihan draf lokal pada `ShiftChange` sambil mempertahankan saga berkaki eksternal pada `claimable_tender_sagas` + peringatan `TenderSagaTakeoverNeeded` untuk alih shift ber-Step-Up Supervisor (`TakeoverTenderSaga`), serta pemutusan permanen pada `PinWipe`. Pembatalan (`AbortTenderSaga`) dilarang diam-diam bila masih ada kaki `EcrInquiryRequired` atau `PendingGateway*`; bila `intents/cancel` mengembalikan `409 Conflict` karena pembayaran sudah masuk (`E-252`), worker mengambil status terbaru (`intents/status`), menaikkan kaki ke `Captured`, dan masuk `CompensatingRequired`.
3. **EDC Mode 1 Standalone & Mode 2 `EdcTerminalPort` (`D3`):** `crates/atago-client-engine/src/edc_port.rs` memvalidasi slip non-sensitif dengan *PCI-DSS Zero-Scope* (menolak PAN 13–19 digit dan penanda Track 1/2) serta write-ahead `EcrInquiryRequired` sebelum panggilan `ecr_sale` untuk mencegah penagihan ganda (*double charge*) bila koneksi terminal terputus hingga `ecr_last_tx_inquiry` selesai.
4. **Klien wire CBOR `γ3` 1:1 & VA eksplisit (`D4`, Catatan #2):** `crates/atago-client-engine/src/digital_payment_wire.rs` dan `JalurASyncClient::post_plain_cbor` mengunci seluruh field request/response `/v1/digital-payments/intents/{create,status,cancel}` 1:1 terhadap `atago-server/src/digital_payment_wire.rs` (plain deterministic CBOR tanpa zstd, boolean `Uint(0|1)`, batas `payment_instruction` `1..=1024` byte sesuai `E-264`, wajib TLS 1.3 + SPKI pinning). Untuk `VIRTUAL_ACCOUNT`, `AuthorizeVirtualAccountInvoice` menandai kaki siap segel dengan catatan struk `"MENUNGGU PEMBAYARAN VA"` (31 karakter dengan awalan `"Catatan: "`, utuh dalam 32 kolom ESC/POS 58mm) dan ditolak untuk `DYNAMIC_QRIS`.
5. **Sinkronisasi UniFFI Zero-HPP (`D5`–`D7`):** `atago-ffi` menambahkan varian `DigitalClearing`/`EdcDebit`/`EdcCredit`, alert `TenderSagaTakeoverNeeded`/`TakeoverTenderSaga`, serta view `FfiTenderSagaView` & `FfiClaimableTenderSagaView` (format IDR integer-only bebas HPP), sekaligus mengosongkan slice saga pada `clear_locked_view_state` (`E-226`). `atago-agent`, `atago-wasm`, dan seluruh `Cargo.toml` tidak diubah.

### Alternatif yang Ditolak
1. **Mengizinkan `AbortTenderSaga` membatalkan saga secara lokal saat kaki QRIS/ECR masih `PENDING`.** Berisiko *double charge* atau dana pelanggan masuk tanpa jejak kompensasi (`Catatan #1`, `E-252`).
2. **Menambahkan dependensi `Cargo.toml` baru untuk harness E2E.** Tidak diperlukan karena `atago-client-engine` sudah memiliki `atago-server` di `[dev-dependencies]`.

### Konsekuensi
Alur pembayaran digital & EDC di sisi klien (offline split-tender EDC + tunai, ECR write-ahead inquiry, QRIS/VA daring melalui TLS 1.3 + SPKI pinning, kompensasi pembatalan, *idle lock* 5 menit, dan *takeover* lintas shift ber-Step-Up Supervisor yang lolos `atago_core::admit(Production)` dan `atago-projector`) kini lengkap dan siap diuji pada Skenario 30 deterministik `atago-sim` (`12B-4γ5`).

### Bukti
Commit kode **`0dd8db5`**:
- `atago-core`: `fase12b4_gamma4_takeover_contract` **`3/3`** lulus (termasuk verifikasi `admit(AdmitProfile::Production)` nyata); regresi `atago-admit` `tenant_loop_pure` **`12/12`** lulus.
- `atago-vault-sql`: `tender_sagas` **`2/2`** & regresi `parked_carts` **`2/2`** lulus.
- `atago-client-engine`: `fase12b4_gamma4_tender_saga` **`4/4`** lulus (offline split EDC + `E-230` rounding + Price Freeze + PCI-DSS + Mode 2 ECR inquiry lock + idle lock + takeover Step-Up + kompensasi + PIN wipe + `admit(Production)`) dan `fase12b4_gamma4_online_gateway_e2e` **`4/4`** lulus (wire 1:1 `γ3`/`E-264`, QRIS create idempoten/poll/split cash/seal, cancel pending vs cancel `409`/paid `E-252` -> `CompensatingRequired`, serta VA authorize + struk ESC/POS).
- `atago-ffi`: `fase12b4_gamma4_ffi_contract` **`2/2`** + regresi `fase12b3i_gamma_ffi_contract` **`3/3`** + `ios_ffi_contract` **`4/4`** lulus.
- `scripts/gates.sh` penuh **`13/13` LULUS** (11 gerbang lokal via `CARGO_BUILD_JOBS=2 ./scripts/gates.sh` + `./scripts/check_deny.sh` `OK check_deny` + `./scripts/test_check_deny.sh` `68 lolos, 0 gagal`).
- `./scripts/check_secrets.sh` lulus (`1151` berkas, mode penuh) & `--staged` (`38` berkas).
- `CARGO_BUILD_JOBS=2 ./scripts/test_db_projector.sh` lulus penuh pada PG18 (termasuk `db_tender_saga_takeover` **`1/1`**) & `./scripts/test_db_worker.sh` lulus penuh pada PG18 (`./scripts/test_db_roles.sh` tidak dijalankan karena meminta kata sandi `sudo` interaktif; 0 migrasi/role disentuh).
- Audit kode produksi: `0` atribut `#[allow(` dan `0` pola terlarang (`unwrap`/`expect`/`panic`/`todo`/`unimplemented`/`unsafe`) pada seluruh kode baru/diubah; 0 sentuhan pada zona beku & `Cargo.toml`.

### Batas Bukti
Belum mencakup: Skenario 30 `atago-sim` (`12B-4γ5`); modul PPOB & migrasi `0052` (`12B-4δ`); serta adaptor vendor produksi `bi_snap` dan `aggregator_hmac` (`E-257`).

---

## 14. Adendum γ5 (2026-12-16): Skenario 30 Deterministik Pembayaran Digital & `TenderSaga` di `atago-sim`

### Konteks
Menuntaskan irisan penutup rangkaian `12B-4γ` (`E-260`, bagian `γ5`): menambahkan Skenario 30 deterministik pada `atago-sim` yang menguji secara terpadu mesin klien nyata `ClientEngineCore` (`TenderSaga`, EDC Mode 1/Mode 2, *idle lock*, *shift change*, *step-up takeover*, kompensasi, `PinWipe`), adaptor gateway deterministik `MockSimPaymentGateway`, serta pendaftaran dan penerimaan `digital_payment_settled` & `tender_saga_takeover` pada `SimWorld` (`admit(Production)`) tanpa menyentuh zona beku maupun menambah crate pihak ketiga.

### Keputusan
Diratifikasi pemilik (`D1`–`D8`) dan dicatat sebagai **`E-266`**:
1. **Batas dependensi & lokasi uji (`D1`, `D2`):** `atago-client-engine` dan `atago-server` hanya ditambahkan di `[dev-dependencies]` `crates/atago-sim/Cargo.toml` (`+2` baris internal di `Cargo.lock`, `0` crate pihak ketiga baru, tanpa siklus). Skenario 30 ditempatkan sebagai *integration test* modular `crates/atago-sim/tests/scenario_30/` (`14` berkas `< 500` baris, seluruh fungsi `<= 40` baris) agar dijalankan otomatis oleh `cargo test --workspace` tanpa memperlebar dependensi produksi `atago-sim`. `crates/atago-sim/src/world.rs` memanggil `register_12b4_types(&mut registry)` agar `digital_payment_settled` dan `tender_saga_takeover` terdaftar di `SimWorld`.
2. **Pemodelan deterministik bebas jaringan (`D3`, `D4`):** tanpa soket atau TLS; alur gateway dijalankan langsung lewat `MockSimPaymentGateway` (`TestSimulation`) dengan jam terkendali dan *settler* dimodelkan melalui encoder `atago_core::digital_payment_journal_match` serta perangkat simulasi `SimClient` (`sync_inbox -> admit(Production)`), tanpa menyalin aturan SQL `HELD`/orphan ke simulator.
3. **Cakupan invarian Skenario 30 (`D5`):**
   - **Sisi klien (`ClientEngineCore` + SQLCipher temp):** split tender EDC Debit + EDC Kredit + tunai berpembulatan (`E-230` *rounding headroom*), *Price Freeze* & *No Silent Drop*, *External-First / Residual-Last*, isolasi *PCI-DSS Zero-Scope* (PAN 16-digit serta Track 1/2 `%B...` dan `;...=...`), Mode 2 ECR terputus -> retry/abort terblokir -> `InquireLastEcrTx` menagih tepat sekali, *idle lock* 5 menit yang memulihkan saga bagi kasir sama, *shift change* yang membersihkan draf lokal sambil mengekspos saga berkaki eksternal di `claimable_tender_sagas`, *step-up takeover* (`tender_saga_takeover` diterima `SimWorld`), kompensasi `EdcVoid`, dan `PinWipe` (`InvalidPin { remaining }` menurun -> `PinWipeRequired` + event `SessionLocked(PinWipe)` -> PIN benar tetap ditolak `PinWipeRequired`).
   - **Sisi gateway & buku besar:** penolakan `Production` (`MockAdapterForbiddenInProduction`, `E-257`) dan `TENANT_OWNED_CREDENTIALS`; siklus intent QRIS Dinamis, VA, pembatalan, dan kedaluwarsa (`MIN_INTENT_TTL_US` -> `Expired` + `IntentNotCancellable`); *webhook* terverifikasi beserta 3 uji negatif (tanda tangan rusak, timestamp kedaluwarsa, muatan `> 64 KiB`); penjualan daring/statis berformat `sale` schema 2 yang wajib lolos `parse_and_validate_sale_v2_with_journal`; penerbitan ketiga varian `SettlementMode` (`ClearingSettlement`, `StaticMdrDeduction` `E-229`, dan `OrphanOverpayment` `E-253` dari *webhook* bertanda tangan atas intent yang telah `Cancelled`) bersumber dari hasil terverifikasi `verify_and_parse_webhook`/`query_status` dan kaki EDC teramati; *replay* mengembalikan `AlreadyApplied` tanpa menambah baris ledger; seluruh saldo `CLEARING_*` bersih nol; serta total debit = kredit, MDR, dan liabilitas *orphan* cocok persis.
4. **Determinisme digest & kebersihan SQLCipher (`D6`):** seed utama `12030` (bit-identik lintas dua kali jalan) dibandingkan dengan seed `12031` (berbeda); digest BLAKE3 menggabungkan digest `SimWorld` dengan seluruh metrik teramati nyata tanpa byte tanda tangan; direktori SQLCipher sementara dibuat unik per panggilan dan dihapus otomatis saat `drop`.

### Alternatif yang Ditolak
1. **Menambahkan `atago-client-engine` dan `atago-server` sebagai dependensi produksi `[dependencies]` `atago-sim`.** Memperlebar graf kompilasi normal `atago-sim` dan tidak diperlukan untuk pengujian integrasi (`D1`, `D2`).
2. **Menyalin aturan SQL `HELD`/orphan proyektor ke dalam `SimWorld` atau memakai body `sale` schema 1 buatan tangan.** Menduplikasi logika basis data (`D4`) dan gagal membuktikan kesesuaian penuh kontrak schema 2 `sale_journal_match`.

### Konsekuensi
Rangkaian **`12B-4γ` (`γ1a`–`γ5`)** kini selesai sepenuhnya dengan bukti simulasi deterministik lintas klien, gateway `mock_sim`, dan buku besar `admit(Production)` yang ikut berjalan otomatis di gerbang workspace.

### Bukti
Commit kode **`7749ecc`**:
- `cargo test -p atago-sim --test scenario_30`: **`2/2`** lulus (`sim_world_registers_12b4_event_types`, `scenario_30_is_bit_identical_for_same_seed_and_varies_across_seeds`).
- `cargo test -p atago-sim --test sim_all`: **`6/6`** lulus (regresi Skenario 1–29 utuh).
- `./scripts/gates.sh` penuh **`13/13` LULUS** (`fmt`, `secrets` `1166` berkas, `produksi`, `clippy` 0 peringatan, `test`, `test workspace` termasuk `scenario_30` `2/2` & `sim_all` `6/6`, `core no getrandom`, seluruh uji gerbang, serta `cargo-deny`).
- `./scripts/check_secrets.sh` lulus (`1166` berkas, mode penuh) & `--staged` lulus sebelum masing-masing commit.
- Suite PostgreSQL 18 (`D7`): `./scripts/test_db_roles.sh` (`0001..0051`), `./scripts/test_db_projector.sh` (termasuk `db_digital_payment` `9/9`, `db_owner_report_projections` `4/4`, `db_tender_saga_takeover` `1/1`), dan `./scripts/test_db_worker.sh` (PostgreSQL 18.7, termasuk `db_owner_report` `11/11`, `db_owner_report_extra` `3/3`, `db_digital_payment_gateway` `4/4`) seluruhnya lulus.
- Audit higiene & batas ukuran: `14` berkas di `crates/atago-sim/tests/scenario_30/` seluruhnya `< 500` baris, `0` fungsi `> 40` baris, `0` `#[allow(`, `0` `unwrap`/`expect`/`panic`/`todo`/`unimplemented` di S30 dan `crates/atago-sim/src/world.rs`, serta `0` sentuhan pada zona beku.

### Batas Bukti
- Skenario 30 tidak membuktikan proyektor PostgreSQL, keputusan SQL `HELD`/orphan, orkestrasi *settler* server, maupun transpor TLS (bagian tersebut dibuktikan oleh suite PG18 pada `12B-4β` dan `12B-4γ3`).
- Adaptor `mock_sim` tidak memindahkan status intent dari `Cancelled` ke `OrphanOverpaid`; bukti *orphan* di Skenario 30 adalah verifikasi *webhook* bertanda tangan `OrphanOverpaid` atas intent yang sebelumnya dibuat dan dibatalkan (`Cancelled`), bukan hasil `query_status`.
- Skenario 29 lama di `atago-sim` masih memakai body `sale`/`sales_return` tanpa `body.ext` dan sengaja tidak diubah agar regresi historis tetap utuh.
- Belum mencakup modul PPOB & migrasi `0052` (`12B-4δ`) serta adaptor vendor produksi `bi_snap` dan `aggregator_hmac` (`E-257`).

---

## 15. Adendum δ1 (2026-12-16): Kontrak Inti PPOB Non-Custodial, Migrasi 0052, & Proyektor

### Konteks
Memulai modul PPOB Non-Custodial (`RFC 12B-4 §5`) secara terukur agar setiap berkas tetap `< 500` baris dan mudah diaudit. Modul `12B-4δ` dipecah menjadi tiga sub-irisan yang diratifikasi pemilik: **`δ1`** (kontrak inti `atago-core`, migrasi tunggal `0052`, proyektor `atago-projector`, & pendaftaran registri), **`δ2`** (`PpobBillerPort`, adaptor `mock_ppob`, rute server Owner/POS/Webhook, & jembatan `GATEWAY_SETTLER`), serta **`δ3`** (integrasi klien/UniFFI Zero-HPP & simulasi deterministik). Adendum ini mencatat realisasi **`12B-4δ1`** tanpa menyentuh zona beku maupun menambah crate baru.

### Keputusan
Diratifikasi pemilik (`Q1`–`Q4`) dan dicatat sebagai **`E-267`**:
1. **Empat event PPOB & pemisah *preimage* `target_hash` (`Q1`, opsi `1b`):**
   - Menambahkan modul murni `ppob_common`, `ppob_deposit_topup`, `ppob_sale`, `ppob_settled`, dan `ppob_refund` di `atago-core` beserta pendaftaran pada `register_12b4_types` (`atago-admit` & `atago-sim` ikut mendaftarkan otomatis) dan `register_12b4_client_ppob_types` (khusus klien, mengecualikan `ppob_settled` untuk menjaga isolasi Zero-HPP).
   - `target_hash` memakai pemisah eksplisit `b":"` antara `product_code` dan `raw_target`: `BLAKE3("ATAGO_PPOB_TARGET_V1:" || tenant_id(16) || product_code || ":" || raw_target)` guna mencegah tabrakan batas string; `sn_hash` tetap literal `BLAKE3("ATAGO_PPOB_SN_V1:" || tenant_id(16) || intent_id(16) || raw_sn_or_token)`.
   - `ppob_sale` wajib lunas (6 metode: `CASH`, `BANK_TRANSFER`, `EWALLET`, `DIGITAL_CLEARING`, `EDC_DEBIT`, `EDC_CREDIT`; menolak `AR_CREDIT`/`CUSTOMER_ADVANCE`), tanpa `biller_cost_minor`, `customer_admin_minor < sell_price_minor`, serta mewajibkan `payment_external_ref` `1..=64` byte pada 3 kanal kliring. `ppob_settled` (server-only `GATEWAY_SETTLER`) memisahkan modal biller (`DEBIT PPOB_BILLER_COST / CREDIT PPOB_DEPOSIT_BALANCE`) sepenuhnya dari payload perangkat kasir.
2. **Migrasi tunggal `0052` mencakup 4 tabel + 8 RPC `SECURITY DEFINER` (`Q2`, opsi `2a`):**
   - `db/migrations/0052_fase12b4d_ppob_non_custodial.sql` (`497` baris) membuat `tenant_ppob_profiles` (`mode = 'TENANT_OWNED_CREDENTIALS'` ditolak sesuai `E-257`, `encrypted_credentials_blob` tersembunyi melalui hak `SELECT` per kolom), `ppob_provider_sku_map` (dengan `sell_price_minor` & `customer_admin_minor`), `ppob_intents` (kunci unik `external_ref` per tenant lintas vendor + `hold_reason`), dan `ppob_transactions` (trigger `guard_ppob_transactions_mutation` & `require_active_ppob_profile`).
   - Seluruh 4 tabel menerapkan `ENABLE + FORCE ROW LEVEL SECURITY`, `REVOKE ALL` dari peran aplikasi/publik, serta 8 RPC `SECURITY DEFINER` milik `atago_rls_resolver` (`ppob_lane_b_upsert_profile`, `ppob_lane_b_upsert_sku_map`, `ppob_api_prepare_intent`, `ppob_api_persist_intent`, `ppob_api_get_intent`, `ppob_resolve_intent_by_external_ref`, `ppob_evaluate_biller_delivery`, `ppob_settler_commit_event`) dengan pembatasan `EXECUTE` per peran sehingga `0052` tidak perlu diubah lagi pada `δ2`.
3. **Proyeksi kaki pembayaran `ppob_sale` ke `sale_payment_legs` (`Q3`):**
   - `crates/atago-projector/src/ppob_writer.rs` memproyeksikan seluruh 4 event secara atomik (Opsi A `SAD §4.5`, *out-of-order* tetap berjalan + flag `needs_review = true`, serta `ppob_refund` setelah `ppob_settled` menandai `needs_review = true` tanpa menggagalkan proyektor).
   - `ppob_sale` turut menyisipkan 1 baris ke `atago.sale_payment_legs` (`leg_no = 0`, `status = 'ACTIVE'`) dan mempertahankannya tetap `ACTIVE` meski terjadi `ppob_refund`, agar pencocokan kliring `0051` (`dp_evaluate_gateway_delivery`) dan Laporan Owner 2/5 tetap akurat.
   - `general_reversal` memblokir keempat tipe event PPOB di `atago-projector` (sebagaimana `sale_reversal` hanya menargetkan `sale`).
4. **Penyelarasan rute server untuk `δ2` (`Q4`):**
   - Selaras `E-250`, rute PPOB pada `δ2` ditetapkan: Owner `/v1/b/ppob/{profiles/upsert,sku-map/upsert}` (`LaneBSession` -> `atago_auth_user`), POS `/v1/ppob/{inquiry,execute,status}` (`ApiSession` -> `atago_api_user`), dan webhook `/v1/webhooks/ppob/{provider}`.

### Alternatif yang Ditolak
1. **Memecah DDL tabel (`0052`) dan RPC server (`0053`) ke dua migrasi terpisah.** Memerlukan migrasi tambahan di `δ2` padahal seluruh kontrak RPC dapat disatukan rapi di `0052` (`< 500` baris) sejak `δ1` (`Q2`).
2. **Menyambungkan `ppob_common.rs` ke konstanta `owner_report_common.rs`.** Melanggar penjaga isolasi Zero-HPP `R2` yang melarang referensi `owner_report` pada crate klien; konstanta akun PPOB didefinisikan lokal di `ppob_common.rs`.

### Konsekuensi
Kontrak kriptografi/CBOR, skema PostgreSQL `0052`, hak akses peran, dan proyektor atomik untuk PPOB Non-Custodial kini lengkap dan terverifikasi. Irisan `12B-4δ2` dapat langsung membangun adaptor `PpobBillerPort`, rute HTTP, dan jembatan `GATEWAY_SETTLER` di atas RPC `0052` tanpa mengubah migrasi.

### Bukti
Commit kode **`eaf6042`**:
- `cargo test -p atago-core --test fase12b4_delta1_ppob_contract`: **`8/8`** lulus (termasuk uji isolasi Zero-HPP 4 crate klien terhadap `ppob_settled`/`PpobSettled`/`biller_cost_minor`).
- `cargo test -p atago-admit --test tenant_loop_pure`: lulus (mencakup uji pendaftaran 4 tipe PPOB & kebijakan jurnal/step-up).
- `cargo test -p atago-sim --test scenario_30`: **`2/2`** lulus (memverifikasi `SimWorld` mendaftarkan 4 tipe PPOB).
- `CARGO_BUILD_JOBS=2 ./scripts/gates.sh` penuh **`13/13` LULUS** (`fmt`, `secrets`, `produksi`, `clippy` 0 peringatan, `test`, `test workspace`, `core no getrandom`, seluruh uji gerbang, serta `cargo-deny`).
- `./scripts/check_secrets.sh` lulus (`1189` berkas, mode penuh) & `--staged` lulus (`17` berkas).
- Suite PostgreSQL 18:
  - `CARGO_BUILD_JOBS=2 ./scripts/test_db_projector.sh`: **LULUS** (termasuk `db_ppob` **`4/4`** mencakup siklus hidup + `sale_payment_legs` + segel Checkpoint V6, refund tetap mempertahankan kaki kliring `ACTIVE`, Opsi A *out-of-order* & refund pasca-settled `needs_review`, serta penolakan `general_reversal`/`sale_reversal`).
  - `CARGO_BUILD_JOBS=2 ./scripts/test_db_worker.sh`: **LULUS** pada PostgreSQL 18.7 dengan migrasi `0052` terpasang.
  - Verifikasi blok `0052` dari `scripts/test_db_roles.sh` (RLS, kebijakan, `REVOKE ALL`, hak `SELECT` per kolom, matriks `EXECUTE` 8 RPC, `TENANT_OWNED_CREDENTIALS`, `below_cost_guard`, `DRAINING_ONLY`, `HELD_PENDING_SALE`, trigger `ppob_transactions`, `READY_TO_SETTLE`): **100% LULUS** pada klaster sementara PostgreSQL 18 terisolasi.
- Audit higiene & batas ukuran: seluruh berkas baru `< 500` baris (`0052` `497` baris, `ppob_common.rs` `404` baris, `ppob_writer.rs` `471` baris, `db_ppob.rs` `465` baris, `fase12b4_delta1_ppob_contract.rs` `485` baris), `0` `#[allow(`, `0` `unwrap`/`expect`/`panic`/`todo`/`unimplemented`/float/indexing mentah di `src/`, serta `0` sentuhan pada zona beku.

### Batas Bukti
- `./scripts/test_db_roles.sh` penuh memerlukan kata sandi `sudo` interaktif untuk klaster Postgres sistem WSL sehingga tidak dapat dieksekusi non-interaktif oleh agen; seluruh blok verifikasi `0052` yang ditambahkan ke `scripts/test_db_roles.sh` telah dibuktikan lulus 100% pada klaster sementara PostgreSQL 18 terisolasi. Jalankan `./scripts/test_db_roles.sh` secara interaktif bila ingin memverifikasi ulang seluruh rangkaian `0001..0052` pada klaster sistem.
- Belum mencakup adaptor biller, rute HTTP server PPOB, & orkestrasi `GATEWAY_SETTLER` (`12B-4δ2`), integrasi klien/UniFFI & simulasi PPOB (`12B-4δ3`), maupun adaptor vendor produksi (`E-257`).

---

## 16. Adendum δ2 (2026-12-16): Server Jalur B PPOB, `PpobBillerPort`, Migrasi `0053`, & Integrasi Laporan 1

### Konteks
Menuntaskan lapisan server PPOB Non-Custodial (`RFC 12B-4 §5`, `§8.1`, `E-250`, `E-267`) di `atago-server` di atas 4 tabel dan 8 RPC `0052` tanpa menyentuh `0001..0052`, `admit()`, crate klien/FFI/sim (`12B-4δ3`), maupun `Cargo.toml`/`deny.toml`.

### Keputusan
Diratifikasi pemilik (`Q1`–`Q3` + Opsi B + 2 pagar *edge case*) dan dicatat sebagai **`E-268`**:
1. **Port heksagonal & adaptor simulasi *fail-closed* (`E-257`):**
   - `PpobBillerPort` & `PpobBillerRegistry` terkunci ke `ServerRuntimeProfile::Production` pada default `ServerAppState`; `MockSimPpobBiller` (`mock_ppob`) ditolak *fail-closed* pada konstruksi, registrasi, dan setiap panggilan dalam profil produksi, memakai `HMAC-SHA256` + `CRYPTO_memcmp` waktu-konstan + `Zeroizing` + jendela timestamp `±300` detik + batas `64 KiB`.
2. **6 rute HTTPS TLS 1.3 (plain deterministic CBOR, `E-250`, `Q1`, `Q2`):**
   - Owner (`LaneBSession` -> `atago_auth_user`): `/v1/b/ppob/profiles/upsert` (tolak `TENANT_OWNED_CREDENTIALS` & blob kredensial) dan `/v1/b/ppob/sku-map/upsert`.
   - POS (`ApiSession` -> `atago_api_user`): `/v1/ppob/inquiry` (`POSTPAID`), `/v1/ppob/execute` (`product_kind` eksplisit `Q1`: `PREPAID` wajib parameter lengkap + pemaskingan deterministik `mask_customer_target` `Q2`; `POSTPAID` cukup `intent_id` + `raw_customer_target` opsional), dan `/v1/ppob/status` (Active Pull, tetap diizinkan saat `DRAINING_ONLY`).
   - Webhook (tanpa sesi POS, verifikasi kripto pra-transaksi `<= 64 KiB`): `/v1/webhooks/ppob/{provider}`.
   - Below-Cost Guard Zero-HPP ditegakkan di server dan SQL (`PPOB_BELOW_COST_BLOCKED`, `422`, pesan netral Bahasa Indonesia tanpa angka modal/HPP); `PpobIntentReply` & `PpobWebhookAckReply` bebas field biaya/HPP.
3. **Dua pagar *edge case* wajib & migrasi aditif `0053` (Opsi B):**
   - **Verifikasi `target_hash` `POSTPAID` (`0053`):** karena `0052` beku dan `ppob_api_get_intent` tidak mengekspos `target_hash`, ditambahkan migrasi aditif [0053_fase12b4d2_ppob_target_hash_verify.sql](file:///home/galang/Documents/atago/AtaGo-Warung/db/migrations/0053_fase12b4d2_ppob_target_hash_verify.sql) berisi 1 RPC `SECURITY DEFINER` `atago.ppob_api_verify_intent_target_hash(uuid, uuid, bytea) RETURNS boolean` (`OWNER atago_rls_resolver`, `GRANT EXECUTE TO atago_api_user`). Bila `raw_customer_target` disertakan pada `/v1/ppob/execute` (`POSTPAID`), ketidakcocokan `compute_ppob_target_hash` ditolak *fail-closed* (`PPOB_TARGET_HASH_MISMATCH`).
   - **Wajib `serial_or_token` non-kosong pada `SUCCESS`:** baik adaptor (`MockSimPpobBiller`) maupun orkestrator `ppob_settler.rs` menolak status `SUCCESS` tanpa `serial_or_token` valid (`PPOB_MISSING_SERIAL_OR_TOKEN`) sehingga `sn_hash` pada `ppob_settled` selalu non-nil dan tidak pernah memakai hash buatan.
4. **Jembatan 3-fase `GATEWAY_SETTLER` & integrasi `needs_review` Laporan 1 (`Q3`):**
   - `ppob_settler.rs` mengevaluasi via `ppob_evaluate_biller_delivery` (pagar bersama `payment_webhook_deliveries`, `HELD_PENDING_SALE` pulih via Active Pull), menandatangani `ppob_settled` via `VirtualTerminalSigner` di luar transaksi DB, dan mengantrekan ke `atago.sync_inbox` via `ppob_settler_commit_event` (retry konflik *head* maks 3x).
   - `owner_report_income_loader.rs` + `owner_report_http.rs` menambah kueri berbatas `RowBudget` atas `atago.ppob_transactions` (`needs_review = true`) ke `report.needs_review_count` tanpa mengubah kontrak `atago-core`.

### Bukti
Commit kode **`826bf90`**:
- `cargo test -p atago-server --test ppob_biller_port_pure`: **`5/5`** lulus.
- `CARGO_BUILD_JOBS=2 ./scripts/gates.sh` penuh **`13/13` LULUS** (`OK gates`, `0` peringatan clippy).
- `./scripts/check_secrets.sh`: lulus (`1189` berkas, mode penuh) & `--staged` lulus (`23` berkas).
- `CARGO_BUILD_JOBS=2 ./scripts/test_db_worker.sh`: **LULUS** seluruh 24 suite pada PostgreSQL 18.7 (termasuk `db_owner_report` `11/11`, `db_owner_report_extra` `3/3`, `db_digital_payment_gateway` `4/4`, dan `db_ppob_server` **`2/2`** mencakup 6 rute, `0053` `target_hash` guard, SN non-kosong, `HELD_PENDING_SALE` -> Active Pull -> `GATEWAY_SETTLER` -> `atago_admit::process_batch` nyata, Below-Cost Guard Zero-HPP, `DRAINING_ONLY`, & `needs_review_count` Laporan 1).
- Seluruh berkas baru `< 500` baris, `0` `#[allow(`, `0` crate baru, dan `0` sentuhan pada zona beku.

### Batas Bukti
- Blok `0053` yang ditambahkan ke `scripts/test_db_roles.sh` memerlukan kata sandi `sudo` interaktif untuk klaster Postgres sistem; perilaku `ppob_api_verify_intent_target_hash` dan seluruh migrasi `0001..0053` telah dibuktikan lulus pada klaster PG18 terisolasi di `test_db_worker.sh` (`db_ppob_server`).
- Belum mencakup integrasi klien/UniFFI & simulasi deterministik PPOB (`12B-4δ3`) maupun adaptor vendor produksi (`E-257`).
---

## 17. Adendum δ3 & Penutupan Milestone `12B-4` (2026-12-17): Integrasi Klien/FFI/Agent Zero-HPP, Struk 32 Kolom, & Skenario 31

### Konteks
Menuntaskan irisan penutup milestone **`12B-4`** (`12B-4δ3`, `E-260` / `E-267` / `E-268`): mengunci `pos_type_registry()` agar mendaftarkan 3 event klien PPOB dan menolak `ppob_settled` *fail-closed*, menambahkan alur PPOB lokal dan daring (`inquiry`/`execute`/`status`) Zero-HPP di `atago-client-engine` beserta `ReceiptKind::PpobReceipt` ESC/POS 32 kolom, memperluas penjaga isolasi `R2` di `atago-core/tests`, menyelaraskan `atago-ffi` dan `atago-agent` (`ppob_ipc.rs`), serta menambahkan Skenario 31 deterministik di `atago-sim` tanpa menyentuh zona beku maupun `Cargo.toml`/`deny.toml`.

### Keputusan
Diratifikasi pemilik (termasuk `Q1`–`Q3` pada ratifikasi Tahap 1) dan dicatat sebagai **`E-269`**:
1. **Registri klien & Zero-HPP (`atago-client-engine` + `atago-core/tests`):** `pos_type_registry()` memanggil `register_12b4_client_ppob_types(&mut registry)?` sehingga `ppob_deposit_topup`, `ppob_sale`, dan `ppob_refund` aktif sedangkan `ppob_settled` ditolak *fail-closed* (`RejectCode::UnknownType`). `active_ppob_intent` disimpan di RAM sesi (bukan tabel baru SQLCipher) dan dibersihkan bersama `last_receipt` saat kunci sesi, *ShiftChange*, atau *PIN wipe*. Penjaga `R2` di `crates/atago-core/tests/fase12b4_delta1_ppob_contract.rs` diperluas atas 4 crate klien (`atago-client-engine`, `atago-ffi`, `atago-agent`, `atago-wasm`).
2. **Wire CBOR 1:1 & `ReceiptKind::PpobReceipt` 32 kolom:** `ppob_types.rs`, `ppob_wire.rs`, `ppob_receipt.rs`, `engine_core/{ppob_flows,ppob_online_flows}.rs`, dan `worker_ppob.rs` mengimplementasikan kodek CBOR deterministik polos 1:1 terhadap `/v1/ppob/{inquiry,execute,status}` atas TLS 1.3 + SPKI pinning serta struk/ESC/POS 32 kolom dengan status Indonesia netral, nomor tujuan tersamar, dan *wrapping* penuh Token PLN / SN tanpa pemotongan maupun data HPP.
3. **Sinkronisasi UniFFI & Agent Zero-HPP (`atago-ffi` + `atago-agent`):** `atago-ffi` menambah `FfiReceiptKind::PpobReceipt`, `FfiPpobProductKind`, `FfiPpobBillerStatus`, `FfiReceiptPpobDetailsView`, dan `FfiPpobIntentView` (`_minor` + `_formatted` integer-only). `atago-agent` (`ppob_ipc.rs`, `ipc_router.rs`, `lib.rs`) menambah pemetaan `PPOB_RECEIPT`, serializer JSON Zero-HPP, dan 6 rute loopback `/api/v1/ppob/{inquiry,execute,status,sale,refund,deposit-topup}` dengan OS PIN gate untuk Step-Up dan pemicu cetak/laci pasca-commit.
4. **Skenario 31 deterministik (`crates/atago-sim/tests/scenario_31/`):** `7` berkas modular (`< 500` baris/berkas, fungsi `<= 40` baris, `0` `#[allow(`) membuktikan determinisme bit-identik per *seed* (`12031` vs `12032`), penolakan `ppob_settled` di registri & *peer ingest* klien, penjagaan `Production`/`TENANT_OWNED_CREDENTIALS`/`DRAINING_ONLY`, *top-up* ber-Step-Up, penjualan prabayar + *webhook* HMAC & pascabayar + *Active Pull* saat `DRAINING_ONLY`, refund gagal biller ber-Step-Up, serta konservasi buku besar & Laporan Owner 1 (`compute_income_statement`).

### Alternatif yang Ditolak
1. **Menambah kolom/tabel SQLCipher baru untuk menyimpan `active_ppob_intent`.** Tidak diperlukan karena `atago.ppob_intents` otoritatif di server (`0052`) dan event bertanda tangan sudah tersimpan di `local_events`/`sync_outbox`.
2. **Menulis seluruh rute/serializer PPOB langsung ke `ipc_router.rs` atau `ppob_flows.rs` satu berkas.** Dipecah ke modul terpisah (`ppob_ipc.rs` dan `ppob_online_flows.rs`) agar seluruh berkas tetap `< 500` baris dengan tanggung jawab tunggal.

### Konsekuensi
Seluruh rangkaian irisan `12B-4` (`12B-4α` s.d. `12B-4δ3`) telah tuntas dan terverifikasi pada gerbang mesin `13/13`, sehingga milestone `12B-4` pada `ROADMAP.md` dapat ditutup dengan catatan batas bukti yang eksplisit.

### Bukti
- `cargo clippy` pada `atago-core` (`--features foundation-ed25519`), `atago-client-engine`, `atago-ffi`, `atago-agent`, dan `atago-sim` (`--all-targets -- -D warnings`): **`0` peringatan**.
- `fase12b4_delta1_ppob_contract` **`8/8`**, `fase12b4_alpha3_contract` **`8/8`**, `fase12b4_alpha4_contract` **`8/8`**, `fase12b4_delta3_ppob_client` **`4/4`**, `fase12b4_delta3_ppob_ffi_contract` **`2/2`**, `fase12b4_gamma4_ffi_contract` **`2/2`**, `fase12b3i_gamma_ffi_contract` **`3/3`**, `ios_ffi_contract` **`4/4`**, `fase12b4_delta3_ppob_agent` **`1/1`**, `agent_security_and_pos_e2e` **`3/3`**, `scenario_31` **`1/1`**, `scenario_30` **`2/2`**, dan `sim_all` **`6/6`** seluruhnya lulus.
- `./scripts/check_secrets.sh`: **`OK check_secrets (1205 berkas, mode full)`**.
- `CARGO_BUILD_JOBS=2 ./scripts/gates.sh`: **`13/13` LULUS (`OK gates`)**.
- Audit higiene: seluruh berkas baru/diubah pada `12B-4δ3` `< 500` baris (tertinggi `convert.rs` `498` baris, `ppob_ipc.rs` `454` baris, `ppob_biller_flows.rs` `439` baris), seluruh fungsi `<= 40` baris, `0` atribut `#[allow(`, dan `0` sentuhan pada zona beku.

### Batas Bukti
- Adaptor vendor produksi `bi_snap` dan `aggregator_hmac` (`E-257`) berada di luar cakupan `12B-4` dan belum diimplementasikan.
- Pengujian ulang suite PostgreSQL 18 (`test_db_roles.sh` / `test_db_projector.sh` / `test_db_worker.sh`) tidak dijalankan ulang pada `12B-4δ3` karena perubahan terbatas pada lapisan klien/FFI/Agent/Sim dan uji `atago-core/tests`.
