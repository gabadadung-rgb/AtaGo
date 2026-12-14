# ADR-0170: Fase 12B-4 — Pembayaran Digital Multi-Kanal, Multi-Payment Saga, PPOB Non-Custodial, & Laporan Owner Multi-Cabang

- **Tanggal:** 2026-12-14
- **Status:** **DRAF — menunggu ratifikasi pemilik** (belum ada kode produksi yang disentuh)
- **Basis commit:** `3036cac`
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

---

## 2. Keputusan (Usulan — Menunggu Ratifikasi)

- **`D1` Penamaan pembulatan.** `Up` ≡ `Gain` (`ROUNDING_GAIN`), `Down` ≡ `Loss` (`ROUNDING_LOSS`). Enum dan *wire string* **tidak diganti nama**. RFC diselaraskan lewat errata baru (nomor diambil berikutnya setelah `E-227`).
- **`D2` Perluasan `PaymentLegKind`.** Tiga varian aditif: `DigitalClearing` (`"DIGITAL_CLEARING"` → `CLEARING_DIGITAL_PAYMENT`), `EdcDebit` (`"EDC_DEBIT"` → `CLEARING_EDC_DEBIT`), `EdcCredit` (`"EDC_CREDIT"` → `CLEARING_EDC_CREDIT`). `ALLOWED_METHOD_CODES` menjadi 8 entri. Ketiganya wajib `external_ref` `1..=64` byte, tidak kosong/spasi saja, tanpa karakter kontrol. Penggabungan baris `body.entries` per akun memakai perilaku `add_debit_legs` yang sudah ada.
- **`D3` Penguatan pembulatan.** `validate_rounding_policy` (signature publik tetap) ditambah: `Gain` ⇒ `rounding_minor <= sum(CASH)` (dihitung `u128`/`checked_add`). `Loss` ⇒ `sum(CASH) >= 1`, yang secara perilaku sudah tercakup syarat "ada kaki `CASH`" karena tiap kaki `>= 1`; dicatat dan diberi tes regresi, bukan perilaku baru.
- **`D4` Step-up #25–#27.** Tambah tiga varian `StepUpReasonCode` dan konstanta daftar 27 kode untuk decoder. `ALL_STEP_UP_REASON_CODES` (24) **dibiarkan utuh** beserta tesnya. Setiap event tetap wajib memakai `parse_required_step_up_with_reason` dengan kode yang dimaksud, sehingga kode baru tidak sah di event yang tidak menyebutnya.
- **`D5` `digital_payment_settled`.** Tiga berkas baru, masing-masing satu tanggung jawab: `digital_payment_common.rs` (konstanta, enum kanal/mode/bank), `digital_payment.rs` (parser + validator wire tertutup, RFC §4.1), `digital_payment_journal_match.rs` (pencocok 1:1, RFC §4.2). Galat memakai `DomainError::InvalidPosPayload` seperti parser lain. `location_id` divalidasi lewat `resolve_rollup_location(StrictBranch(..))`.
- **`D6` Mesin laporan Owner.** Fungsi murni atas irisan baris masukan (tanpa SQL, tanpa jam tersembunyi), akumulator `i128` → `i64` *fail-closed*, tanpa dependensi tanggal (tanggal ISO `YYYY-MM-DD` diurai dengan aritmetika integer). Satu berkas per laporan: `owner_report_common.rs` (`MAX_REPORT_RANGE_DAYS = 366`, `MAX_REPORT_PAGE_LIMIT = 1000`, `MAX_TRIAL_BALANCE_ACCOUNTS = 256`, pembantu `net_debit`/`net_credit`), `owner_report_income.rs`, `owner_report_trial_balance.rs`, `owner_report_aging.rs`, `owner_report_inventory.rs`, `owner_report_shift_audit.rs`.
- **`D7` Pemecahan commit.** `α1` (`D2`+`D3`+`D4`), `α2` (`D5`), `α3` (laporan 1–2), `α4` (laporan 3–5). Tiap irisan: TDD Red → Green → `./scripts/gates.sh` 13/13 → `./scripts/check_secrets.sh`, lalu *commit* kode dan *commit* dokumentasi terpisah.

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

- **`R1` Kompatibilitas aturan `Gain` yang lebih ketat.** Peristiwa lama yang sah dengan `rounding_minor > sum(CASH)` akan ditolak saat di-*parse* ulang (rebuild proyeksi, replay sim). Perlu dipastikan `sale_v2_flows.rs` (klien) dan `scenarios_*` (sim) tidak pernah menghasilkan bentuk itu. Dicek pada inspeksi putaran 2; bila ditemukan, keputusan `D3` dikembalikan ke pemilik.
- **`R2` Zero-HPP dan penempatan laporan di `atago-core`.** `atago-core` adalah dependensi crate klien. Mesin laporan yang memakai biaya MAC berada pada crate yang sama dengan jalur kasir. Mitigasi usulan: tidak ada *re-export* ke `atago-client-engine`/`atago-ffi`, ditambah tes yang menolak referensi modul `owner_report_*` dari crate klien. Alternatif (crate terpisah) menyimpang dari RFC §8.3 dan memerlukan keputusan pemilik.
- **`R3` Semantik `gross_minor`/`net_settled_minor` pada `STATIC_MDR_DEDUCTION`.** Jurnalnya hanya memuat `mdr`, tetapi RFC mewajibkan `gross == net + mdr`. Arti `gross`/`net` (mis. total penjualan QRIS statis hari itu vs. dana diterima) belum tertulis. Ditandai `// TODO(spec)` sampai dijawab.
- **`R4` Akun laporan belum diverifikasi.** `OTHER_INCOME`, `BAD_DEBT_EXPENSE`, `INVENTORY_ADJUSTMENT`, `SALES_RETURN` dipakai rumus §7.2; keberadaannya sebagai konstanta akun akan dipastikan pada putaran 2 sebelum kode ditulis.
- **`R5` Registrasi tipe event.** Penempatan registri `digital_payment_settled` (`type_registry_*.rs` di `atago-core`) pada `α` atau `β` belum diputuskan (RFC §8.3 menaruh "registrasi `atago-admit`" di `β`).
- Dampak ke `SAD §4`, `admit()`, `Decision`/`RejectCode`, `#1`–`#15`, Vektor Emas `001`–`004`, migrasi `0001..0047`, `deny.toml`, `CHANGELOG.md`: **nol** (dijaga oleh gerbang, bukan klaim).

---

## 6. Pertanyaan Terbuka untuk Pemilik

1. **`D1`/`D3`:** setuju `Up`≡`Gain`, `Down`≡`Loss` tanpa ganti nama, dan aturan `Gain <= sum(CASH)` diberlakukan walau ada `R1`?
2. **`R3`:** arti `gross_minor`/`net_settled_minor` pada `STATIC_MDR_DEDUCTION`.
3. **`R2`:** laporan tetap di `atago-core` sesuai RFC, atau crate terpisah?
4. **`R5`:** registri event masuk `α2` atau ditunda ke `β`?
5. **`D7`:** `α` dikerjakan sebagai empat sub-irisan (`α1`–`α4`), tiap sub-irisan satu sesi, atau satu irisan besar?
6. Kode galat luapan `i128 → i64`: pakai varian `DomainError` yang sudah ada (nama dipastikan dari `error.rs` pada putaran 2) atau tambah satu varian?

---

## 7. Bukti & Batas Bukti

- **Bukti:** belum ada. Tidak ada kode, tes, atau gerbang yang dijalankan untuk ADR ini. Temuan §1 berasal dari pembacaan berkas pada `3036cac`.
- **Batas bukti:** `type_registry*.rs`, `ext_common.rs`, `error.rs`, `constants.rs`, `shift_cash_common.rs`, `sale_step_up.rs`, dan `daily_rollup.rs` belum terbaca; *signature* final pada §2 dapat bergeser setelah putaran 2. Nilai `MAX_EXTERNAL_REF_BYTES` belum diverifikasi sama dengan `64`.
