# ADR-0120: `JournalPolicy`, pagar basis data untuk event tanpa jurnal, dan skema proyeksi (migrasi `0019`)

- **Status:** Diterima (2026-11-29)
- **Acuan SAD:** `docs/SAD-v0.4.6.md` Bagian 3.1, 5, 5.3, 7.3, 7.5, 8.2, 13, 14
- **Berkaitan dengan:** `ADR-0019`, `ADR-0040`, `ADR-0074`, `ADR-0111`, `ADR-0114`, `ADR-0118`, `ADR-0119`

## Konteks

ADR-0119 (diratifikasi di SAD v0.4.6) menetapkan `JournalPolicy` (`Required` atau `Forbidden`) dan menyatakan event `Forbidden` diteruskan ke `atago.apply_admitted()` dengan `p_entries = []`. Pemeriksaan terhadap migrasi `0001` sampai `0018` dan kode `atago-admit` menunjukkan lima hal yang belum tertulis di ADR-0119:

1. `atago.apply_admitted()` (migrasi `0018`) melempar galat `23514` untuk `ADMIT_LEDGER` bila baris jurnal kurang dari 2. Event `Forbidden` tidak mungkin masuk ledger tanpa mengubah fungsi ini.
2. Trigger `trg_ledger_balanced_entries` (migrasi `0006`, `DEFERRABLE INITIALLY DEFERRED`) mewajibkan minimal 2 baris seimbang untuk setiap event di `append_only_ledger`. Event tanpa jurnal gagal saat COMMIT walaupun `apply_admitted()` diubah.
3. `ApplyPlan` dan `plan_disposition` di `atago-admit` tidak membawa tipe event, sehingga kebijakan jurnal tidak bisa ditentukan di sana.
4. `cashier_catalog_projections` (migrasi `0009`) belum memiliki kolom *watermark* LWW, `is_active`, maupun `oversell_flag`, dan mewajibkan `sku`, `item_name`, `selling_price_minor` terisi (`NOT NULL`). Event yang tiba tidak berurutan (misalnya penjualan sebelum event pembuatan barang dari perangkat lain) tidak dapat membuat baris.
5. Role `atago_projector` belum ada di `db/bootstrap_roles.sql`.

ADR ini melengkapi ADR-0119 tanpa mengubah teksnya. Tidak ada perubahan pada kontrak byte Bagian 4, vektor emas, urutan pemeriksaan `#1`-`#15`, enum `Decision`, `RejectCode`, maupun `atago_core::admit()`.

## Keputusan

### 1. `JournalPolicy` di `TypeRegistry` (`atago-core`)
1. `enum JournalPolicy { Required, Forbidden }` dengan bawaan `Required`.
2. `register`, `register_with_policy`, dan `register_with_policies` tetap ada dan otomatis `Required` (perilaku hari ini). Fungsi baru `register_with_all_policies(.., journal_policy)` mengisi kebijakan secara eksplisit. `journal_policy(event_type)` mengembalikan `Required` untuk tipe yang tidak terdaftar (gagal-tertutup).
3. Konfigurasi worker (`worker.conf`) mendapat token opsional `journal_policy=required|forbidden` pada baris `event_type`, mengikuti pola `time_policy=`. Bila tidak ditulis, nilainya `required`, sehingga konfigurasi lama tetap sah. Nama token ini adalah keputusan implementasi, bukan kalimat SAD.

### 2. Worker (`atago-admit`)
1. `ApplyPlan` dan `AdmittedEvent` mendapat field `journal_policy`. `plan_disposition` dan `plan_disposition_for_reprocess` menerima `&TypeRegistry` sebagai argumen wajib, sehingga pemanggil yang lupa gagal dikompilasi. Field tetap eksplisit dan tidak diturunkan dari "baris kosong", supaya event uang yang lolos tanpa jurnal karena cacat di hulu tetap ditolak basis data.
2. `normalize_empty_ledger_plan` diganti `normalize_journal_plan` dengan tiga arah untuk rencana `AdmitLedger`: `Required` tanpa baris menjadi karantina `NO_JOURNAL_ROWS` (ADR-0114, tidak berubah); `Forbidden` dengan baris menjadi karantina permanen `UNEXPECTED_JOURNAL_ROWS`; `Forbidden` tanpa baris diteruskan dengan `p_entries = []`. Keputusan selain `AdmitLedger` tidak terpengaruh.
3. `QuarantineReason::UnexpectedJournalRows` dengan teks `UNEXPECTED_JOURNAL_ROWS`.
4. `atago-sim` (`world.rs`) ikut menyesuaikan pemanggilnya pada irisan yang sama, karena workspace harus tetap terkompilasi.

### 3. Basis data (migrasi `0019`)
1. `chk_quarantined_deltas_reason` diganti dengan 8 nilai (tujuh nilai migrasi `0018` ditambah `UNEXPECTED_JOURNAL_ROWS`). `atago.release_quarantined_to_ledger()` tidak diubah: daftar putihnya (`CLOCK_ROLLBACK_SUSPECTED`, `OFFLINE_WINDOW_EXCEEDED`) sudah menolak alasan baru ini.
2. `atago.append_only_ledger` mendapat kolom `journal_policy text NOT NULL DEFAULT 'REQUIRED'` dengan `CHECK` (`REQUIRED` atau `FORBIDDEN`). Baris lama otomatis `REQUIRED`. Trigger `enforce_ledger_double_entry_balance()` bekerja per kebijakan: `REQUIRED` tetap wajib minimal 2 baris seimbang; `FORBIDDEN` wajib tepat 0 baris.
3. `atago.apply_admitted()` menjadi 15 parameter, parameter ke-15 `p_journal_policy text DEFAULT 'REQUIRED'`. Fungsi 14 parameter lama di-`DROP`, sehingga seluruh pemanggil dan uji lama tetap berjalan tanpa perubahan dan lupa mengisi berarti mode ketat. Nilai selain `REQUIRED` dan `FORBIDDEN` ditolak (`P0001`). Untuk `ADMIT_LEDGER`: `REQUIRED` mempertahankan aturan sekarang; `FORBIDDEN` menolak `p_entries` yang tidak kosong (`23514`) dan menyisipkan event tanpa baris jurnal, lalu menggeser kepala rantai seperti biasa. Cabang `PENDING_CAUSAL` dan `QUARANTINE` tidak memakai kebijakan. Preimage segel (SAD 4.4) tidak berubah. Hak `EXECUTE` hanya untuk `atago_admit` (`REVOKE ALL FROM PUBLIC` ditulis ulang untuk tanda tangan baru).
4. `atago.cashier_catalog_projections`: `sku`, `item_name`, `selling_price_minor` menjadi boleh `NULL` (constraint `CHECK` tetap berlaku untuk nilai terisi). Ditambahkan `is_active boolean NOT NULL DEFAULT true`, `oversell_flag boolean NOT NULL DEFAULT false`, dan pasangan *watermark* `<atribut>_hlc_us bigint NOT NULL DEFAULT 0` serta `<atribut>_event_id bytea NOT NULL DEFAULT` 16 byte nol dengan `CHECK (octet_length = 16)` untuk `sku`, `item_name`, `selling_price_minor`, dan `is_active`. `event_id` bertipe `BYTEA` mengikuti ADR-0119 butir 5; urutan bytewise-nya sama dengan urutan jaringan.
5. Role `atago_projector` (`NOSUPERUSER NOCREATEDB NOCREATEROLE LOGIN`, pola sama dengan role runtime lain) dibuat di `db/bootstrap_roles.sql`. Hak: `USAGE` skema, `EXECUTE atago.current_tenant()`, `SELECT` pada `append_only_ledger`, `ledger_entries`, `quarantine_resolutions`; `SELECT, INSERT, UPDATE` pada `projection_offsets`, `cashier_catalog_projections`, `item_cost_projections`. Tidak ada `DELETE` dan tidak ada hak atas `sync_inbox`, `tenant_devices`, `actors`, atau tulis ke ledger. Seluruhnya di bawah `FORCE ROW LEVEL SECURITY`.

### 4. Kewajiban pembaca katalog
Baris `cashier_catalog_projections` dengan `sku`, `item_name`, atau `selling_price_minor` kosong adalah baris belum lengkap. Pembaca untuk kasir wajib menyaringnya. Bentuk penyaringan (kueri atau *view*) diputuskan pada sesi modul `M-1`.

## Alternatif yang ditolak
- `apply_admitted()` menerima array kosong untuk semua `ADMIT_LEDGER`: melemahkan pagar basis data untuk event uang.
- Trigger saldo menerima 0 baris untuk semua event: event uang tanpa jurnal lolos di lapisan trigger.
- Menurunkan kebijakan dari "baris kosong" di `apply_once`: event uang yang kehilangan jurnal karena cacat hulu akan diterima.
- Menahan event katalog yang tiba sebelum event pembuatan di antrean: butuh tabel, batas, dan alarm baru yang belum ada di SAD.

## Konsekuensi
- Pagar dua lapis tetap utuh: kebijakan tercatat di ledger sebagai bukti audit, dan `REQUIRED` dan `FORBIDDEN` saling menutup di `apply_admitted()` maupun di trigger.
- `p_journal_policy` tidak ikut tersegel (kontrak segel beku). Worker yang sudah dipercaya mengisi `p_entries` juga dipercaya mengisi kebijakan. Menyalahgunakannya hanya dapat menaruh event tanpa jurnal di ledger, bukan memindahkan uang.
- Perubahan di `atago-admit` cukup banyak karena field baru (sekitar 22 penyusun `AdmittedEvent`, 5 penyusun `ApplyPlan`, dan sekitar 23 pemanggil `plan_disposition*`). Hampir seluruhnya mekanis dan dipaksa oleh kompiler.
- Sidik jari korpus Foundation dan Production tidak berubah karena `admit()` tidak disentuh.
- SAD perlu direvisi (dibatch dengan revisi berikutnya): Bagian 7.5 (kolom ledger, tanda tangan `apply_admitted`, alasan karantina baru, kolom proyeksi, role `atago_projector`) dan Bagian 14.
- Terbuka (`TODO(spec)`): proses atau crate runtime yang memegang sesi `atago_projector`; bentuk penyaringan baris katalog tidak lengkap; penulisan `item_cost_projections` (di luar `M-1` pertama); `server_now_micros` pada respons Jalur A dan B; `rebuild_projection_cache` di `atago-vault-sql`; kuantitas stok di CBOR (bentuk bilangan bulat berskala dan arah), penegakan larangan kuantitas pada reversal, serta nama tipe dan bentuk `body` modul `M-1`.

## Bukti

- **Build, linter, dan suite inti (`atago-core`, `atago-sim`):**
  - `cargo build --workspace --all-targets --features atago-core/foundation-ed25519`: `exit=0`.
  - `cargo clippy --workspace --all-targets --features atago-core/foundation-ed25519 -- -D warnings`: `exit=0`, tanpa peringatan.
  - `cargo test -p atago-core --features foundation-ed25519`: 68 suite, 621 uji lulus, 0 gagal (uji bertanda `ignored` merupakan uji pencetak sidik jari).
  - `cargo test -p atago-sim`: `sad_section9_all_scenarios_pass` (skenario `01..21`) lulus, serta uji determinisme.
- **Gerbang mesin & izin eksekusi:**
  - `scripts/gates.sh` (setelah seluruh perbaikan skrip di commit `26e471a`): `exit=0`, **13/13** gerbang LULUS (`OK gates`).
  - `scripts/check_exec_modes.sh`: `OK check_exec_modes (69 skrip)`.
- **Basis data, peran, proyeksi, dan worker:**
  - `scripts/test_db_roles.sh`: `exit=0`, `OK test_db_roles (...)` (menerapkan seluruh migrasi termasuk `0019`).
  - `scripts/test_db_projection.sh`: `exit=0`, `32` baris `OK` + `OK test_db_projection` (memeriksa migrasi `0019`, hak langsung `atago_projector` lewat `has_table_privilege`, dan `FORCE ROW LEVEL SECURITY`).
  - `scripts/test_db_worker.sh` (suite penuh setelah pembaruan `MIG_DIR`): `exit=0`, `WORKER DATABASE TEST PASSED`, 14 baris `test result: ok` dengan total `146` uji lulus (`21+9+23+13+25+20+7+2+3+8+4+5+1+5`), termasuk 5 uji baru di `crates/atago-admit/tests/db_journal_policy.rs`.
- **Uji mutasi per irisan & badan `apply_admitted()` (`0019`):**
  - **Irisan A (`00e810f`, `atago-core`):** suite `atago-core` hijau dan mutan `TypeRegistry` terbunuh.
  - **Irisan B (`db906e6` + perbaikan `26e471a`, `scripts/mut_adr0120.sh`):** **10/10** mutan DB terbunuh (`M1..M10`), `0` selamat, `0` galat setup.
  - **Irisan C1 (`ef4dc76`, `atago-admit`):** 11 uji murni `journal_plan_pure` + 56 uji lama lulus; 4 mutan terbunuh.
  - **Irisan C2 (`d367fc3`, `atago-admit`):** 7 uji baru `worker_config_journal_policy_pure` lulus; mutan `M2` (token ganda) dan `M5` (huruf besar) diulang pada versi akhir `parse_optional_policies` dan keduanya terbunuh oleh `bad_journal_tokens_are_refused`.
  - **Irisan C3 (`98a6d71`, `scripts/mut_adr0120_c3.sh`):** **5/5** mutan terbunuh (`M1` arti baris dibalik, `M2` label `Forbidden` salah, `M3` registri diabaikan, `M4` label `Required` salah, `M5` `reprocess` melewati `normalize_journal_plan`).
  - **Mutan kontrol `CTRL` (`test_db_roles.sh`):** mematikan verifikasi segel Ed25519 di salinan sementara `0019` **terbunuh** (`GAGAL: segel rusak 1 bit ditolak seharusnya ditolak tetapi berhasil!`), membuktikan jalur `MIG_DIR` benar-benar mengeksekusi migrasi mutan.
  - **Mutan badan `apply_admitted()` di `0019` (`scripts/mut_adr0120_apply.sh`, pada salinan `mktemp` berizin `0755` tanpa menyentuh repo):**
    - `A4` (`ALREADY_APPLIED` diganti `PENDING_RECORDED`): **terbunuh** di `test_db_worker.sh` (`replay_is_already_applied_and_the_head_does_not_move`) dan `test_db_roles.sh` (`replay tidak mengembalikan ALREADY_APPLIED`).
    - `A5` (pagar head `NULL` dimatikan): **terbunuh** di `test_db_worker.sh` (`a_ledger_event_with_a_null_head_and_no_pending_row_is_refused`).
    - `A6` (`GREATEST -> LEAST` jalur ledger): **terbunuh** di `test_db_worker.sh` (`offline_window_and_rollback_quarantine_preserve_monotonic_hwm`); selamat di `test_db_roles.sh` karena cakupan skrip tersebut.
    - `A7` (`GREATEST -> LEAST` jalur pending): selamat pada subset (`db_apply db_pending_causal db_process db_quarantine_release`), **terbunuh** pada suite worker penuh (`pending_reprocess_quarantines_empty_and_colliding_orphans_with_null_device_head`).
    - `A8` (jalur karantina): **terbunuh** di `test_db_worker.sh` (`offline_window_and_rollback_quarantine_preserve_monotonic_hwm`).
    - `A9` (pagar pending `10000 -> 10001`): **terbunuh** di `test_db_worker.sh` (`worker_cap_quarantines_overflow_and_sql_hard_cap_blocks_above_10000`).

## Batas bukti (jujur)

- **Mutan badan `apply_admitted()` yang selamat & tidak dijalankan (diterima sebagai batas bukti tanpa uji baru, sesuai persetujuan pemilik):**
  - `A1` (pagar `occurred_at_us` negatif dimatikan): selamat di `test_db_worker.sh` penuh, `test_db_roles.sh`, dan `test_db_projection.sh`. Pertahanan utama `occurred_at < 0` sudah diuji dan ditegakkan pada `admit()` `#9`; pagar SQL tetap aktif sebagai lapisan cadangan tanpa uji DB khusus. *(Catatan eksekusi: `mut_adr0120_apply.sh` memakai `IF FALSE AND (...)`, sedangkan skrip sementara `/tmp/mut_roles.sh` memakai `IF p_occurred_at_us IS NULL THEN`; keduanya mematikan pagar negatif.)*
  - `A3` (pagar panjang segel 64 byte dimatikan): selamat di worker penuh, `roles`, dan `projection`. Dugaan (belum dibuktikan terpisah): mutan setara karena `CHECK (octet_length(seal_sig) = 64)` di tabel dan `atago_ed25519_verify` tetap menolak segel dengan panjang salah.
  - `A10` (`last_accepted_occurred_at` tetap saat `p_new_device_head IS NULL`, `WHEN FALSE`): selamat di subset worker, worker penuh, `roles`, dan `projection`. Perilaku tersebut mengikuti kontrak `ADR-0078` (pemrosesan ulang pending tidak boleh memundurkan *high-water mark*), dan cabang `p_new_device_head IS NULL` belum memiliki uji penangkap khusus.
  - `A2`: tidak dijalankan karena definisinya tidak tercantum di `scripts/mut_adr0120_apply.sh` (daftar mutan: `A1, A3-A10`).
- **Temuan skrip mutasi & hak proyektor:**
  - `scripts/mut_adr0120.sh` versi lama (Irisan B) tidak sah di mesin ini karena `mktemp -d` berizin `0700` mencegah pengguna `postgres` membaca salinan migrasi sementara `stderr` dibuang, sehingga seluruh mutan tercetak `TERBUNUH` tanpa uji berjalan. Klaim `10/10` lama tidak dapat direproduksi oleh skrip lama; setelah perbaikan izin `0755`, pemisahan status `TERBUNUH/SELAMAT/GALAT SETUP`, dan log permanen (`/tmp/mut0120logs`), `10/10` terbunuh sah.
  - Mutan `M8` (`GRANT INSERT ON append_only_ledger TO atago_projector`) sempat selamat karena uji lama hanya memeriksa kode galat `42501` (objek penolak tidak diketahui; dugaan *sequence* atau FK belum dibuktikan). Ditutup di `test_db_projection.sh` lewat pemeriksaan `has_table_privilege` (9 hak); uji hak proyektor tetap mengasumsikan tepat 2 baris ledger di fixture.
  - **Mutan lama pada badan `apply_admitted()` di migrasi terdahulu:** migrasi `0019` baris 68 men-`DROP` fungsi 14 parameter dan membuat versi 15 parameter, sehingga definisi di `0007`/`0010`/`0011`/`0013`/`0014`/`0018` tidak aktif lagi (`expire_stale_devices_beyond_horizon` hanya ada di `0018` dan tetap aktif):
    - *Kelompok sah / masih berefek:* `mut_adr0118_1_2.sh` `M5–M7` (menyasar `0018` `expire_stale_devices_beyond_horizon`) serta `M1–M4` dan `M8–M9` (kode Rust, tidak terpengaruh `0019`) — belum dijalankan ulang.
    - *Kelompok hampir pasti tidak berefek (penalaran struktural, belum dieksekusi):* `mut6d3.sh` `M9/M10` (menyasar `0010`; skrip ini juga menunjuk `~/atago`, bukan repo ini, dan `M11` di sana tidak dibaca), `mut6h6.sh` dan `mut6e.sh` (menyasar `0013`), serta `mut_adr0118_1_2.sh` `M10` (pagar `10000` di badan `apply_admitted` `0018`, yang fungsinya kini di `0019` dan sudah ditutup `A9`). Catatan: `mut_adr0118_1_2.sh` bersifat *fail-fast* (berhenti di mutan pertama yang selamat).
- **Batas bukti Irisan C2, C3, `atago-sim`, dan pencacahan log:**
  - Irisan C2: satu uji (`bad_journal_tokens_are_refused`) menangkap kedua mutan `M2` dan `M5`.
  - Irisan C3 (`db_journal_policy.rs`): (a) nama uji penangkap per mutan tidak dicetak `mut_adr0120_c3.sh`, hanya hitungan gagal; (b) `M5` (`3 passed; 1 failed`) ditangkap uji pending `ADR-0114`, bukan uji C3 nomor 4 karena uji 4 memakai tipe `Required` dengan baris jurnal sehingga tidak sensitif terhadap normalisasi; (c) kombinasi `Forbidden` + `reversal_of` tidak diuji karena `TODO(spec)`; (d) Irisan C3 bukan *red-green* murni (kode produksi sudah ada dari C1/C2, bukti utamanya mutan); (e) fungsi uji di `db_journal_policy.rs` lebih dari 40 baris seperti uji `ADR-0114`.
  - `atago-sim`: 21 skenario (`01..21`) lulus, tetapi jalur `UNEXPECTED_JOURNAL_ROWS` tidak memiliki skenario simulator (buktinya berada di `db_journal_policy.rs`).
  - Hitungan baris `OK` di `test_db_projection.sh` adalah `32`; selisih dengan angka `30` di catatan lama belum ditelusuri/dibuktikan.
  - Pada `test_db_worker.sh` suite penuh, `grep '^test .* ok$'` menghasilkan `143` sedangkan jumlah resmi dari 14 baris `test result: ok` adalah `146` (selisih 3 berasal dari format baris uji, bukan kegagalan).
