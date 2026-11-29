# ADR-0120: `JournalPolicy`, pagar basis data untuk event tanpa jurnal, dan skema proyeksi (migrasi `0019`)

- **Status:** Diusulkan (2026-11-29). Menjadi **Diterima** hanya setelah 13 gerbang `scripts/gates.sh`, uji DB, dan mutan hijau (CLAUDE.md Bagian 6).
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
