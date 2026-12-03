# ADR-0135: Modul Katalog & Harga `StrictLww`, Isolasi HPP/Margin, Pemeriksa Reversal Umum, dan Penutupan Utang Karantina (`Fase 10A`)

- **Status:** Diterima untuk Spesifikasi Fase 10A
- **Tanggal:** 2026-12-03
- **Komponen:** `atago-core`, `atago-admit`, `atago-projector`, `atago-auditor`, `atago-server`, `atago-vault-sql`, `atago-sim`, `db/migrations/0028_fase10a_lww_cost_quarantine_and_v2_checkpoints.sql`
- **ADR Terkait:** `ADR-0023`, `ADR-0024`, `ADR-0041`, `ADR-0074`, `ADR-0088`, `ADR-0111`, `ADR-0119`, `ADR-0120`, `ADR-0121`, `ADR-0134`

## 1. Konteks
Sebelum melangkah ke adapter klien native dan `atago-client-engine` (`Fase 10B`–`10C`), Fondasi membutuhkan modul kedua di atas kontrak `TimePolicy::StrictLww` dan `JournalPolicy::Forbidden` (`ADR-0119`/`0120`), yaitu pengelolaan katalog & harga dengan isolasi ketat HPP (`item_cost_projections`) terhadap peran kasir dan cache SQLCipher lokal, sekaligus menutup butir spesifikasi terbuka (`ADR-0023`, `ADR-0024`, `ADR-0041`, `ADR-0088`) serta utang skrip `scripts/test_db_roles.sh` dari Fase 8A.

## 2. Keputusan Arsitektur

### 2.1 Katalog & Harga `StrictLww` per Atribut + Isolasi Nol-HPP
1. **Tipe Event & Kebijakan (`atago-core::catalog_lww`):**
   - `catalog_item_upsert` (`schema = 1`, `StepUpPolicy::NotRequired`, `TimePolicy::StrictLww`, `JournalPolicy::Forbidden`).
   - `catalog_price_update` (`schema = 1`, `StepUpPolicy::Required`, `TimePolicy::StrictLww`, `JournalPolicy::Forbidden`) — perubahan harga/HPP/payout wajib persetujuan aktor kedua.
2. **Aturan Lipatan LWW Deterministik:**
   - Setiap atribut (`sku`, `item_name`, `selling_price_minor`, `is_active`, `cost_price_minor`, `payout_minor`) menyimpan *watermark* `(hlc_us, event_id)` tersendiri; pembaruan menang jika dan hanya jika `(occurred_at_us, event_id_bytes) > (watermark_hlc_us, watermark_event_id_bytes)`.
   - `margin_minor` dihitung tepat sebagai bilangan bulat `selling_price_minor - cost_price_minor` (tanpa *floating point*; margin negatif/rugi tetap direpresentasikan utuh).
3. **Isolasi HPP Kasir:**
   - `atago.item_cost_projections` dan `atago.projection_epoch_checkpoint_costs` hanya dapat dibaca oleh `atago_owner_reader` / `atago_auditor` dan diisi oleh `atago_projector`. `atago_cashier_reader` dan `atago_api_user` ditolak di level PostgreSQL (`REVOKE` + `FORCE ROW LEVEL SECURITY`).
   - Cache lokal SQLCipher (`atago-vault-sql::catalog_projection_cache`) **dilarang** menyimpan kolom HPP, margin, maupun payout; event yang hanya menyentuh `cost_price_minor`/`payout_minor` tidak membocorkan informasi tersebut ke proyeksi kasir.

### 2.2 Pemeriksa Pembalikan Arah Jurnal Umum di Luar `M-1` (`ADR-0024`)
- `atago-core::reversal_check::verify_general_reversal_journal` memverifikasi bahwa setiap event bertipe `JournalPolicy::Required` dengan `reversal_of` di luar `"sale_reversal"` (`M-1`) dan `"void"` historis memiliki multiset baris jurnal `(account_code, opposite_side, amount_minor)` yang persis membalik jurnal induk (`DEBIT <-> CREDIT`), tanpa meniadakan pagar `uq_ledger_single_reversal_per_parent`.
- Ditegakkan pada jalur worker `atago-admit` dan simulator `atago-sim` (penolakan deterministik `RejectCode::Unbalanced`).

### 2.3 Penutupan Keputusan `ADR-0023`, `ADR-0041`, dan `ADR-0088`
1. **Event Non-Step-Up dengan Field Approver (`ADR-0023`):**
   - Untuk tipe `StepUpPolicy::NotRequired`, fungsi murni `admit()` (`check_step_up`) **resmi mengabaikan** field approver opsional yang terbawa di paket (tidak memverifikasi dan tidak menolak jika kunci approver sama dengan aktor). Kontrak wire `admit()` dan Vektor Emas `001`–`004` tetap utuh.
2. **Nasib Akhir `DUPLICATE_REVERSAL` (`ADR-0041`):**
   - Karena pembatalan ganda yang sudah tertahan karantina tidak pernah boleh masuk buku besar, pemilik (*owner*) menutupnya secara eksplisit melalui perintah bertanda tangan `QuarantineDismissCommand` (`ATAGO_QUARANTINE_DISMISS_V1:`, aksi `DISMISS_QUARANTINE_ACTION`) yang diantrekan lewat Jalur B (`0028`: `lane_b_enqueue_quarantine_dismiss` -> `worker_claim_quarantine_dismisses` -> `dismiss_quarantined_delta`).
   - Operasi bersifat idempoten, mencatat resolusi audit ke `quarantine_resolutions` (`DISMISSED`), **tidak menggeser `device_head_hash`**, hanya berlaku untuk alasan `DUPLICATE_REVERSAL`, dan ditolak jika melewati batas absolut 90 hari (`QUARANTINE_TTL_MICROS`).
3. **Pelepasan `REVOKED_OR_STALE_DEVICE` Saat Perangkat Kembali `ACTIVE` (`ADR-0088`):**
   - Event yang dikarantina dengan alasan `REVOKED_OR_STALE_DEVICE` kini dapat dilepas lewat `QuarantineReleaseCommand` **hanya apabila** perangkat terkait telah dipulihkan ke status `ACTIVE` dan usia event masih dalam batas absolut 90 hari sejak `occurred_at_us` (`is_beyond_quarantine_ttl` = false). Jika perangkat masih `REVOKED`/`STALE` atau TTL 90 hari telah habis, pelepasan tetap ditolak keras.

### 2.4 Checkpoint Proyeksi V2 (`0028`) & Verifikasi Silang
- Migrasi `0028` menambahkan tabel *checkpoint* per-epoch ber-`FORCE RLS` untuk katalog kasir (`projection_epoch_checkpoint_catalog`), biaya/margin (`projection_epoch_checkpoint_costs`), dan jurnal proyeksi (`projection_epoch_checkpoint_journals`), diverifikasi bit-identik lintas `atago-projector`, `atago-auditor`, `atago-vault-sql`, dan `atago-sim` (`checkpoint + tail == full_fold`).
- Utang skrip `scripts/test_db_roles.sh` dari Fase 8A (`eval` pembangkit vektor dan penegakan `expected_code`/`expected_msg` wajib di `run_expect_fail`) ditutup dan dilengkapi `Uji 10` untuk hak akses/RLS migrasi `0028`.

## 3. Alternatif yang Ditolak
- **Menyimpan HPP di tabel proyeksi kasir dengan filter `VIEW` saja:** Ditolak karena tetap menyisakan risiko eksposur saat kueri langsung dan melanggar prinsip isolasi nol-HPP pada level tabel PostgreSQL serta SQLCipher klien (`atago-vault-sql`).
- **Mengizinkan rilis `DUPLICATE_REVERSAL` ke buku besar:** Ditolak karena `uq_ledger_single_reversal_per_parent` melarang pembalikan ganda atas induk yang sama; resolusi pemilik wajib berupa penolakan/penutupan audit (`DISMISSED`) melalui `QuarantineDismissCommand`.
- **Menolak `StepUpPolicy::NotRequired` yang membawa field approver opsional:** Ditolak karena dapat memecah kompatibilitas klien yang menyertakan materi approver non-wajib; mengabaikan field approver saat `StepUpPolicy::NotRequired` menjaga semantik deterministik `admit()`.

## 4. Konsekuensi
- **Proyeksi & Audit Terpisah:** Proyektor dan auditor wajib menjaga konsistensi `snapshot_hash_v2` di tiga tabel checkpoint (`catalog`, `costs`, `journals`) sehingga `checkpoint + tail == full_fold` tetap bit-identik.
- **Pemulihan Perangkat Karantina:** Perangkat yang sebelumnya `REVOKED`/`STALE` dapat dipulihkan ke `ACTIVE` dan event karantinanya dilepas oleh pemilik selama belum melewati TTL absolut 90 hari (`QUARANTINE_TTL_MICROS`).
- **Skrip Uji Role Lebih Ketat:** `scripts/test_db_roles.sh` kini selalu memverifikasi `ERRCODE` + pesan galat PostgreSQL dan menguji penolakan `REVOKED_OR_STALE_DEVICE` hanya ketika status perangkat bukan `'ACTIVE'`.

## 5. Bukti
- `bash scripts/check_exec_modes.sh`: `OK check_exec_modes (77 skrip)`.
- `bash scripts/gates.sh`: **13/13 LULUS** (`fmt`, `secrets` 667 berkas, `produksi`, `clippy --all-targets --features foundation-ed25519 -- -D warnings`, `test` `atago-core`, `test workspace`, `core no getrandom`, dan seluruh uji diri skrip + `cargo-deny`).
- `cargo run -p atago-sim --locked -- --seed 42`: `scenarios=24 ledger_events=20 retries=7 digest=82c41a4857fbc74c...be8d20b41`.
- **7/7 skrip PostgreSQL 18.6 E2E LULUS:** `test_db_roles.sh` (termasuk `Uji 10` migrasi `0028`), `test_db_projector.sh` (2/2), `test_db_projection.sh`, `test_db_worker.sh` (160/160 tes integrasi `atago-admit` & `atago-server` termasuk `fase10a_server`), `test_db_lane_b.sh`, `test_db_phase9c.sh` (2/2), dan `test_db_auditor.sh` (4/4 termasuk `fase10a_verifier`).

## 6. Batas Bukti
- Lari panjang `libFuzzer` (`nightly-deep-fuzz`), verifikasi formal `TLA+`/`Kani`, serta pengujian KMS cloud/NTP/WORM S3 produksi eksternal tetap berjalan pada jalur CI/lingkungan `[B]` sesuai `ADR-0131`–`0134`.
