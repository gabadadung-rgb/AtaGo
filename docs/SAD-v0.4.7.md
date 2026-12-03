# System Architecture Document (SAD): AtaGO Platform

> **Catatan (ADR-0065, 2026-11-21):** P5 (keystore gagal bukan PIN salah) dijawab oleh ADR-0065 (diimplementasikan dan diverifikasi, 2026-11-21). Byte blob, AAD, Vektor Emas 005, dan admit() tidak berubah.

**Versi dokumen:** 0.4.7 (draf terintegrasi, berdiri sendiri)
**Menggantikan:** SAD v0.4.6 sebagai acuan arsitektur tunggal. Berkas `docs/SAD-v0.4.6.md`, `docs/SAD-v0.4.3.md`, dan `docs/SAD-v0.4.2.md` tidak diubah dan dipertahankan sebagai riwayat.
**Status:** Final — Siap disalin ke `docs/SAD-v0.4.7.md`. Meratifikasi `ADR-0120` (`JournalPolicy` & migrasi `0019`), `ADR-0121` (modul POS pertama `M-1`, `atago-projector`, migrasi `0020`, `server_now_micros`, serta `rebuild_projection_cache`), dan `ADR-0122` (arsitektur klien 5 platform `Shared Rust Core + Thin UI`, mode `atago-agent` serta `WEB_VIRTUAL_TERMINAL`, dan kebijakan Linux `1B`), serta menyelaraskan status dokumen terhadap `ROADMAP.md`. Dokumen ini memuat seluruh isi v0.4.0–v0.4.6 dan dapat dibaca tanpa merujuk berkas lain.
**Terakhir diperbarui:** 29 November 2026 (Meratifikasi `ADR-0120`, `ADR-0121`, dan `ADR-0122`)

Dokumen ini adalah satu-satunya sumber arsitektur. Modul POS lanjutan di luar `M-1` (layar kasir lengkap, katalog LWW, diskon, shift, QRIS, bagan akun toko, HPP/laporan bisnis) tidak didefinisikan rinci di sini. Modul nanti hanya menambah `event_type`, isi `body`, dan template jurnal di atas pondasi yang sama.

Setiap kalimat yang baru sejak v0.4.3 ditandai `(Asal: <berkas ADR>)` supaya bisa ditelusuri ke `docs/adr/`.

---

## 0. Perubahan

### 0.0 Apa yang berubah dari v0.4.6

Dokumen ini menurunkan `docs/SAD-v0.4.6.md` dengan menyelaraskan implementasi `ADR-0120`, implementasi Tahap 1 modul POS pertama `M-1` (`ADR-0121`, commit `d53dcc7`), rancangan arsitektur klien multiplatform (`ADR-0122`), serta perbaikan ketidaksinkronan dokumen lama. **Kontrak byte Bagian 4, Vektor Emas `001`–`004`, fungsi murni `atago_core::admit()`, enum `Decision`/`RejectCode`, dan urutan pemeriksaan `#1`–`#15` tidak berubah satu byte pun.**

1. **Kebijakan Jurnal & Skema Proyeksi (`Bagian 7.5`, `11.1`, `14`, Asal: `ADR-0120`, migrasi `0019`):**
   - `JournalPolicy` (`Required` | `Forbidden`, bawaan `Required`) pada `TypeRegistry`, `ApplyPlan`, dan kolom `journal_policy` (`REQUIRED` | `FORBIDDEN`) di `atago.append_only_ledger` dengan *trigger* saldo per kebijakan.
   - `atago.apply_admitted()` diperbarui menjadi 15 parameter (`p_journal_policy`), alasan karantina permanen `UNEXPECTED_JOURNAL_ROWS` ditambahkan pada `atago.quarantined_deltas`, atribut katalog di `atago.cashier_catalog_projections` dibuat *nullable* bersama `is_active`, `oversell_flag`, dan kolom *watermark* LWW, serta *role* non-superuser baru **`atago_projector`** dibentuk di bawah `FORCE ROW LEVEL SECURITY`.
2. **Modul POS Pertama `M-1` & Runtime Proyektor (`Bagian 2`, `3.1`, `7.1`, `7.5`, `11.1`, `12`, Asal: `ADR-0121`, migrasi `0020`):**
   - Mengunci kontrak modul pertama `"sale"` dan `"sale_reversal"` (`schema = 1`, `QTY_SCALE = 10_000`, jurnal minimal `CASH`/`SALES`, `StepUpPolicy::Required` untuk `"sale_reversal"`, serta larangan kuantitas independen pada *reversal*).
   - Menambahkan *crate* **`atago-projector`** dan migrasi `0020_pos_m1_projections.sql` (`atago.projected_events`, *trigger* transisi `ACTIVE -> REVERSED`, dan *view* `atago.v_active_cashier_catalog`).
   - Menyertakan `server_now_micros: i64` pada respons CBOR Jalur A (`atago-server`) dan implementasi `GuardedDb::rebuild_projection_cache` serta pemajuan HLC di `atago-vault-sql`.
3. **Arsitektur Klien Multiplatform 5 Platform & Jaring Pengaman (`Bagian 1`, `2`, `3`, `6`, `8.1`, `8.3`, `10`, `11`, `13`, `14`, Asal: `ADR-0122`):**
   - Mengganti ketergantungan pada `Flutter UI` menjadi pola **`Shared Rust Core (atago-client-engine) + Thin UI`** untuk **Android, iOS, Windows, Linux, dan Web App**.
   - Memisahkan dua kelas klien: **Kelas A (`Offline Vault Terminal`)** untuk Android (Kotlin/Compose + `UniFFI`), iOS (Swift/SwiftUI + `UniFFI`), Windows & Linux (Rust Native Desktop UI atau `Web UI + atago-agent`), vs **Kelas B (`Web Backoffice & Online-Only Terminal`)** untuk browser murni tanpa *agent*.
   - Menetapkan kebijakan **Linux tanpa TPM 2.0 (`1B`)** mengizinkan mode `"perlindungan kasual"` dengan pagar seketat Windows (Argon2id `64 MiB`, cek RAM, label terlihat *owner*, dan *fail-closed* untuk *tenant* `HighValue`), serta **Web Kasir (`2B`)** meliputi mode offline `atago-agent` (*Local Root CA*/*same-origin* + *Private Network Access*, PIN via OS/Rust, anti-XSS/DNS-rebinding) dan cadangan `WEB_VIRTUAL_TERMINAL` *online-only* via Jalur B + FIDO2 Passkey (`userVerification = required`, wajib *fail-closed* saat putus jaringan, ditandatangani *KMS-backed Virtual Terminal Signer* ber-`device_kind = 'WEB_VIRTUAL_TERMINAL'` dengan bukti FIDO2 di audit, dan dapat dinonaktifkan per *tenant*).
   - Menetapkan matriks **enkripsi lalu lintas data sensitif & data diam (`Bagian 2.1` & `Bagian 4.11`)**: seluruh *hop* jaringan wajib terenkripsi kuat sesuai konteksnya (TLS 1.3 + SPKI Pinning pada Klien Kelas A, TLS 1.3 + HSTS pada Web, TLS 1.3 *loopback* + mTLS/`Noise_XX` pada `atago-agent`/LAN toko, `verify-full` TLS 1.3 untuk PostgreSQL, `https://` TLS 1.3 + SSE-KMS untuk KMS/WORM S3), serta memperjelas peran `BLAKE3` (hash/KDF/MAC, bukan enkripsi transpor) tanpa mengubah satu byte pun pada kontrak `4.1`–`4.10`.
   - Menegakkan aturan **UI Tipis (*Zero-Logic UI*)**, eksekusi kripto/SQLCipher *off-main-thread*, perancangan `ReceiptViewState` di Rust + HAL periferal tipis, sinkronisasi `SessionLocked` saat *idle lock*, larangan rahasia/antrean offline di browser, larangan lalu lintas polos di produksi, higiene log pada Bagian 13, serta urutan rilis bertahap pada Bagian 12.
4. **Pembersihan ketidaksinkronan v0.4.6:** memperbaiki typo `XChaCha20-Poly1305` (sebelumnya `Poly1035`), menyelaraskan status `ADR-0022`, `0040`, `0041`, `0060`, `0098` pada tabel `11.1`, menghapus `TODO(spec)` yang sudah ditutup (`ADR-0113`, `ADR-0114`, `ADR-0118` Butir 1.2) pada Bagian `5.3`, `5.5`, `6`, dan `14`, serta memperbarui status Langkah 1–7 di Bagian `12`.

### 0.0a Apa yang berubah dari v0.4.5

Dokumen v0.4.6 meratifikasi `ADR-0118` (batas ukuran, kapasitas *pending* `10.000`/tenant, promosi `STALE -> REVOKED` 90 hari, migrasi `0018`) serta `ADR-0119` (kontrak reduksi proyeksi CRDT *Pure CmRDT* dan enam penutup celah pada lapisan baca server/klien sebelum modul POS pertama `M-1`, tanpa mengubah kontrak biner Bagian 4 maupun pemeriksaan `#1`–`#15` pada `admit()` Bagian 5):

1. `JournalPolicy` (`Required` vs `Forbidden`) pada `TypeRegistry` dan pekerja; *event* `Forbidden` dengan `body.entries` masuk karantina permanen `UNEXPECTED_JOURNAL_ROWS` (migrasi `0019`).
2. Kolom *watermark* LWW per atribut (`sku`, `item_name`, `selling_price_minor`, `is_active` beserta `_hlc_us` & `_event_id`) serta `oversell_flag` di `atago.cashier_catalog_projections` (migrasi `0019`) dengan *tie-breaking* `(occurred_at, event_id)`.
3. Larangan kuantitas independen pada *body* *event* *reversal*; proyektor menurunkan inversi stok dari *event* induk ($-\Delta \text{qty}$) dan klien menyalin `entries` induk dengan menukar `DEBIT` $\leftrightarrow$ `CREDIT`.
4. Penyertaan `server_now_micros: i64` pada respons Jalur A (`/v1/sync/ingest`, `/v1/sync/status`) dan Jalur B agar `atago-vault-sql` memajukan `local_meta.last_local_occurred_at` secara atomik (penangkal *clock-skew poisoning* `+15 menit`).
5. Rekonstruksi atomik `rebuild_projection_cache` di SQLCipher klien (*deterministic full-fold* dari *snapshot* server + *event* lokal `{ACKED, PENDING, SENT}`), mengecualikan `REJECTED`, `SUPERSEDED`, `NEEDS_RECOVERY`, dan *event* karantina sebelum rilis *owner*.
6. *Role* runtime non-superuser khusus proyektor `atago_projector` (`NOSUPERUSER NOCREATEDB NOCREATEROLE`, migrasi `0019`) di bawah `FORCE ROW LEVEL SECURITY`.

### 0.0b Apa yang berubah dari v0.4.4

Dokumen v0.4.5 menurunkan langsung `docs/SAD-v0.4.4.md` dengan mengonsolidasikan keputusan Langkah 4 dan Langkah 6 (`ADR-0075` s.d. `ADR-0110` serta revisi Bagian 7.3 `U1`–`U5`) tanpa mengubah kontrak byte, canonical CBOR, preimage hash, maupun urutan pemeriksaan `#1`–`#15` (Asal: `ADR-0110`):

- **Pencadangan nama aksi `approve` (`Bagian 4.7`, `5.2`, `14`):** `TypeRegistry::register_with_policy` menolak nama tipe yang sama persis (peka huruf besar-kecil) dengan `approve` (`DomainError::ReservedEventType`), sehingga event bertipe `approve` ditolak `#3` sebagai `UNKNOWN_TYPE` (Asal: `ADR-0022`, `ADR-0106`).
- **Perlindungan kunci ML-DSA-65 klien (`Bagian 4.10`, `14`):** benih 32-byte dibungkus DEK vault memakai XChaCha20-Poly1305 (`MldsaSeedBlob`, 73 byte, AAD `device_id`) dengan penandatanganan *hedged* pure FIPS 204 (`SoftwareMldsa65DeviceSigner`); adapter perangkat keras tetap menunggu dukungan keystore platform (Asal: `ADR-0034`, `ADR-0093`).
- **Kebijakan perangkat dan pra-login vault (`Bagian 6`, `8.1`, `14`):** penetapan nilai enum `VaultPlatform`, `ProtectionLevel`, `DevicePasscodeStatus`, ambang RAM minimum tingkat perangkat lunak (`1.536 MiB` fisik total dan `256 MiB` tersedia), penolakan *anti-downgrade* KDF pada tahap *pre-flight* sebelum `VaultGate::submit_pin`, panjang minimum PIN baru `6` byte, serta metadata pra-login terautentikasi `vault_meta.bin` (44 byte; v2 46 byte pada `ADR-0116`) (Asal: `ADR-0060`, `ADR-0065`, `ADR-0104`, `ADR-0116`).
- **Kontrak klaim, idempotensi, dan logging worker (`Bagian 7.2`, `7.3` — `U1`, `U2`, `U3`, `entry_id`):** klaim berurutan per perangkat dengan penahanan saat ada baris macet (`U3`); pemeriksaan baca-saja `ALREADY_APPLIED` pada ledger, pending, dan karantina sebelum `admit()` (`U1`); penulisan kode tolak ke `stdout` sebelum mengisi `processed_at` (`U2`); serta status terimplementasi untuk larangan *retry* rantai pada `EntryIdCollision` (Asal: `ADR-0080`, `ADR-0085`, `ADR-0088`, `ADR-0090`, `ADR-0092`).
- **Pemrosesan ulang kausal, sapuan yatim, alarm pending, dan migrasi `0010`–`0013` (`Bagian 7.4`, `7.5` — `U4`):** pembaruan `device_head_hash` untuk cabang `PENDING_CAUSAL` dan `QUARANTINE` ketika `ROW_COUNT = 1` (`0010`), `p_new_device_head` nullable khusus *reprocess* (`0011`), `last_attempt_at_us` dan `atago.note_pending_attempt` (`0012`), validasi gerbang `p_tenant_id = atago.current_tenant()` di `apply_admitted()` (`0013`), sapuan hingga `32` pending yatim dengan jeda 2 menit, dan alarm peringatan ke `stderr` per tenant saat transisi status `Normal` <-> `Alarm` (Asal: `ADR-0078`, `ADR-0083`, `ADR-0087`, `ADR-0108`, `ADR-0109`).
- **Konfigurasi sesi dan kunci owner worker (`Bagian 14` — `U5`):** worker memproses daftar `(tenant_id, session_id)` secara berurutan dari konfigurasi dan memuat kunci publik owner dari berkas konfigurasi *read-only* saat mulai dengan perilaku gagal-tertutup (Asal: `ADR-0097`, `ADR-0099`).
- **Jendela *offline*, karantina usia/*rollback*, pelepasan karantina bersegel, dan penjaga jam lokal klien (`Bagian 4.7`, `5`, `6`, `7.3`–`7.5`, `9`, `14`):** `TimePolicy` (`StrictLww`/`OfflinePos`), `OfflinePolicy` (`15 menit`..`7 hari`, baku `24 jam`; toleransi mundur `0`..`15 menit`, baku `60 detik`), `AdmissionMode` (`Initial`/`PendingReprocess`), urutan `#14a`/`#14b`/`#14c` dan `AdmitOutcome` tanpa mengubah enum tertutup `Decision`, perintah rilis karantina bertanda tangan Ed25519 *owner* (`ATAGO_QUARANTINE_RELEASE_V1:`), migrasi `0014` (`quarantine_resolutions`, `last_accepted_occurred_at`, `atago.release_quarantined_to_ledger()`), serta penjaga HLC dan jendela sertifikat di `atago-vault-sql`. Seluruh kontrak byte Bagian 4 dan segel `ATAGO_ADMIT_SEAL_V1:` tidak berubah (Asal: `ADR-0039`, `ADR-0111`).
- **Pemulihan rantai perangkat pasca-`REJECT` & protokol Jalur A (`Bagian 6`, `7.1`, `7.3`, `7.5`, `14`):** `RejectCode::from_name`, migrasi `0015` (`atago.inbox_rejections`, `atago.record_inbox_reject`, `atago.current_api_session`, `atago.read_device_horizon`, `atago.read_device_event_statuses`), pencatatan atomik `REJECT` di `atago-admit`, crate baru `atago-server` (lapisan DB Jalur A untuk `atago_api_user`; transport HTTP/TLS dan `zstd` ditambahkan di `ADR-0113`), serta `reconcile_sync_status`, blokir `record()`, `resign_after_reject`, `abandon_recovery_event`, dan pemulihan `last_local_occurred_at` HLC di `atago-vault-sql` (Asal: `ADR-0112`, `ADR-0113`).

### 0.1 Apa yang berubah dari v0.4.3

v0.4.4 meratifikasi `ADR-0073` dan `ADR-0074` di `docs/adr/` (Langkah 5 selesai). Preimage, urutan field, panjang field, rumus hash, dan seluruh pemeriksaan `admit()` pada bagian 4 dan 5 tidak berubah. Seluruh isi v0.4.3 dipertahankan di bawah ini.

1. Bagian 2: PostgreSQL 18+ (lingkungan target 18.6) dan penegasan bahwa worker meminta KMS menandatangani preimage segel utuh. (Asal: 0073)
2. Bagian 4.4: verifikasi segel di PostgreSQL 18+ memakai ekstensi C minimal `atago_ed25519` (`crypto_sign_verify_detached` pada `libsodium`), bukan `pgsodium`. Worker mengirim preimage utuh ke KMS/HSM. (Asal: 0073)
3. Bagian 5.3, 7.3, 7.4, dan 7.5: keunikan `entry_id` antar-event, indeks reversal tunggal, dan alasan karantina `DUPLICATE_REVERSAL` berubah dari "menunggu Langkah 5" menjadi **diimplementasikan di skema**. (Asal: 0040, 0041, 0074)
4. Bagian 7.5: penyimpanan kepala rantai perangkat di sisi server, pemisahan tabel proyeksi kasir dan harga pokok, serta role baca kasir dan owner. (Asal: 0004, 0073, 0074)
5. Bagian 9.2: skenario 10 (sisi skema), 12, 13, dan 14 sudah dibuktikan pada Langkah 5. (Asal: 0073, 0074)
6. Bagian 11.1: `ADR-0073` dan `ADR-0074` berstatus Diratifikasi. (Asal: 0073, 0074)
7. Bagian 12: Langkah 5 selesai.
8. Bagian 14: butir "Skema v0.3.2" dihapus, butir `Reversal` dan `entry_id ganda` dipersempit, dan dua butir terbuka baru dicatat dari pembacaan skema untuk Langkah 6 (kepala perangkat untuk `PENDING_CAUSAL`/`QUARANTINE`; sumber kunci owner, pemilihan sertifikat, dan sesi worker).

### 0.2 Apa yang berubah dari v0.4.2

v0.4.3 meratifikasi keputusan yang tercatat pada `ADR-0039`, `ADR-0040`, `ADR-0041`, `ADR-0044`, dan `ADR-0051` di `docs/adr/`. Tidak ada aturan baru di luar berkas ADR tersebut. Preimage, urutan field, panjang field, dan rumus hash pada bagian 4.2 sampai 4.6 tidak berubah. Butir yang sudah diputuskan secara kebijakan tetapi belum masuk kode atau skema ditandai eksplisit sebagai **diputuskan, belum diimplementasikan**.

1. Bagian 4.7: penyelarasan penjelasan masa berlaku sertifikat terhadap `occurred_at` dengan arah kebijakan pengalihan event offline lama ke karantina. (Asal: 0039)
2. Bagian 5 (baris #9 dan catatan): kualifikasi mode normal untuk batas drift 15 menit dan arah kebijakan pengalihan event offline lama ke karantina. (Asal: 0039)
3. Bagian 5.1: `body.reversal_of` yang sama dengan `event_id` event itu sendiri ditolak sebagai `REJECT/MALFORMED`, diperiksa setelah #14 dan sebelum #13. (Asal: 0041, 0044)
4. Bagian 5.3: `entry_id` ganda di dalam satu event ditolak pemeriksaan #10 sebagai `REJECT/UNBALANCED`. (Asal: 0040, 0042)
5. Bagian 7.3, 7.4, dan 7.5: kontrak larangan *retry* rantai pada worker untuk galat keunikan `entry_id` antar-event dalam satu tenant, serta karantina `DUPLICATE_REVERSAL` untuk reversal ganda atas satu induk. (Asal: 0040, 0041)
6. Bagian 9 dan 9.2 (baris 17): penegasan bahwa hasil ditolak berlaku pada mode normal. (Asal: 0039)
7. Bagian 11.1: diperluas sampai `ADR-0044` dan `ADR-0051` dengan status ratifikasi. (Asal: 0044, 0051)
8. Bagian 12: catatan pemisahan Langkah 2 (`admit()` bagian 5 dan uji bagian 9) dari kesiapan produksi `admit()` yang ditegakkan pada Langkah 7, beserta klausul pembuka-kembali. (Asal: 0051)
9. Bagian 14: pembaruan butir terbuka `Event offline lama dan #9`, `Reversal`, dan `entry_id ganda`. Butir yang masih terbuka tetap `TODO(spec)` dan tidak ditulis sebagai aturan. (Asal: 0039, 0040, 0041, 0044)
10. Bagian 6, 8.1, 11.1, dan 14: spesifikasi vault (P1-B, P2-D, P3, P4, K2 per tingkat perlindungan, K3-A) diratifikasi dari `ADR-0060`; P5 dijawab `ADR-0065`. (Asal: 0060, 0065)

### 0.3 Apa yang berubah dari v0.4.1 (teks v0.4.2, tidak diubah)

v0.4.2 hanya meratifikasi keputusan yang sudah dicatat di `docs/adr/` (ADR 0009 sampai 0037). Tidak ada aturan baru di luar itu. Preimage, urutan field, panjang field, dan rumus hash pada bagian 4.2 sampai 4.6 tidak berubah. Beberapa butir mempersempit himpunan event yang sah dibanding teks v0.4.1 (akar payload tertutup, sertifikat tertutup enam kunci, baris jurnal tertutup empat kunci). Lihat ADR-0038.

1. Bagian 4.1: aturan bentuk payload (akar tertutup, kunci terlarang di body), himpunan nilai CBOR, dan pembaca ketat. (Asal: ADR-0002, 0009, 0010, 0011, 0020)
2. Bagian 4.7: bentuk sertifikat kapabilitas dan pemetaan tipe ke aksi. (Asal: 0021)
3. Bagian 4.10 (baru): ML-DSA-65. (Asal: 0035)
4. Bagian 5: masukan registri tipe, `tenant_id`, dan profil; catatan urutan eksekusi; baris 3, 13, dan 14. (Asal: 0013, 0021, 0027, 0036)
5. Bagian 5.1, 5.2, 5.3: tipe `reversal_of`, penanda step-up, dan bentuk baris jurnal. (Asal: 0024, 0023, 0019)
6. Bagian 5.4 dan 5.5 (baru): profil `admit()` dan kontrak pemanggil. (Asal: 0036; 0017, 0021, 0027, 0030, 0031)
7. Bagian 8.1: penolakan kunci ML-DSA-65 degenerate saat enrollment dan status perangkat saat ini. (Asal: 0035, 0025, 0027)
8. Bagian 9.1 dan 9.2: status vektor emas dan kolom "dibuktikan pada langkah". (Asal: 0021, 0023, 0032)
9. Bagian 11.1: diperluas sampai ADR-0037 dengan status ratifikasi.
10. Bagian 14: diperbarui. Butir yang masih terbuka tetap `TODO(spec)` dan tidak ditulis sebagai aturan.

### 0.4 Apa yang berubah dari v0.4.0 (teks v0.4.1, tidak diubah)

Semua perubahan bersumber dari keputusan yang sudah dicatat di `docs/adr/`. Tidak ada aturan baru di luar itu.

1. Bagian 4.2: genesis perangkat resmi 32 byte nol (K8). (Asal: 0004-device-chain-head-k14.md)
2. Bagian 4.6 (baru): rumus kepala rantai perangkat untuk event kedua dan seterusnya (K14). (Asal: 0004-device-chain-head-k14.md)
3. Bagian 4.4: string `decision` pada segel dan penegasan bahwa REJECT tidak disegel. (Asal: ADR-0005)
4. Bagian 4.7 (baru): byte sertifikat kapabilitas dan tanda tangan owner. (Asal: ADR-0006)
5. Bagian 4.8 (baru): tanda tangan approver, dan approver wajib berbeda dari aktor. (Asal: ADR-0007)
6. Bagian 4.9 (baru): Ed25519 diverifikasi dengan mode ketat. (Asal: ADR-0008)
7. Bagian 5: masukan admit() memakai sertifikat mentah beserta kunci publik owner tenant, dan admit() memverifikasinya sendiri. Masa berlaku dibandingkan dengan occurred_at, bukan clock_now. (Asal: ADR-0006)
8. Bagian 5: enum tertutup Decision dan 10 kode REJECT. ALREADY_APPLIED adalah hasil worker, bukan hasil admit(). (Asal: ADR-0005)
9. Bagian 9: Vektor Emas 002 dikunci. Vektor 003 dan 004 menyusul.
10. Bagian 14 (baru): daftar hal yang belum diputuskan.

### 0.4a Apa yang berubah dari v0.3.2 (teks v0.4.0, tidak diubah)

Tetap berlaku, tidak dilonggarkan:

- Tiga kemampuan: terima inbox, admit() murni, tulis buku besar hanya lewat apply_admitted().
- Rantai anti-fork struktural, tanpa pg_advisory_xact_lock.
- Double-entry yang dicek saat COMMIT.
- Preimage perangkat: device_id || event_id || device_prev_hash || occurred_at || payload.
- Hash rantai global, urutan SAD asli: BLAKE3(prev_event_hash || device_prev_hash || event_id || payload || occurred_at).
- Segel proses Ed25519 dengan preimage ATAGO_ADMIT_SEAL_V1:.
- Batch maksimal 250, zstd, drift ±15 menit, lease perangkat 30 hari.
- event_id boleh ULID atau UUIDv7, disimpan sebagai UUID 16 byte.

Ditambahkan di v0.4.0 karena sebelumnya masih kebiasaan, bukan hukum:

1. Identitas orang (actor_id) ikut ditandatangani. Kunci perangkat bukan identitas kasir.
2. Kapabilitas jabatan diverifikasi di dalam admit(), berdasarkan sertifikat yang ditandatangani owner, bukan klaim di dalam event.
3. Aksi berisiko butuh tanda tangan aktor kedua. Daftar nominal milik modul; mesin penolakannya milik pondasi.
4. Idle lock menghapus DEK dan kunci aktor dari RAM.
5. Role baca kasir tidak punya SELECT atas harga pokok dan margin.
6. Produksi: segel server lewat KMS/HSM, jangkar WORM di akun lain, atago_migrator tidak menetap, DDoS di edge bukan di Rust.

Profil uji foundation-ed25519 boleh mengisi ML-DSA dengan nol. Profil production menolak nol dan wajib memverifikasi ML-DSA-65. Produksi tidak boleh memakai profil uji.

---

## 1. Tujuan dan invarian

AtaGO adalah sistem operasi bisnis dan POS offline-first untuk ritel/UMKM hingga jaringan distribusi, dengan buku besar yang tidak bisa digerakkan hanya karena seseorang bisa menulis SQL.

1. Eksekusi lokal 0 ms pada Klien Kelas A (*Offline Vault Terminal*). Jual, void yang sudah diotorisasi secara lokal, dan cetak struk tidak menunggu jaringan, termasuk setelah boot dingin. Pengecualian eksplisit hanya berlaku pada mode *Online-Only Web Cashier* (`WEB_VIRTUAL_TERMINAL`, Klien Kelas B), yang wajib gagal-tertutup (*fail-closed*) saat koneksi putus dan dilarang mengantrekan transaksi secara offline di browser (Asal: `ADR-0122`).
2. Dua jalur. Jalur A: CRDT, HLC, eventual consistency. Jalur B: RPC ACID untuk sesi, perangkat, sertifikat kapabilitas, pembayaran digital, payout, tutup buku, serta eksekusi *Online-Only Web Cashier* jika diaktifkan oleh *tenant*. Auditor boleh membekukan jalur B tanpa menghentikan penerimaan inbox.
3. Tiga kemampuan. atago_api_user hanya menulis sync_inbox. atago_core::admit() memutuskan tanpa SQL. atago_admit menulis hanya lewat SECURITY DEFINER apply_admitted(), setelah segel Ed25519. Proyektor membaca ledger dan menulis proyeksi hanya sebagai `atago_projector`.
4. Buku besar immutable. Koreksi adalah reversal. Uang BIGINT/i64. Stok NUMERIC(18,4). Saldo jurnal nol per event_id saat COMMIT untuk tipe `JournalPolicy::Required` (`0` baris untuk `JournalPolicy::Forbidden`).
5. Anti-fork struktural. prev_event_hash bytea NOT NULL, genesis 32 byte nol, UNIQUE (tenant_id, prev_event_hash), induk wajib ada. tenant_chain_heads hanya penunjuk. Tabrakan diulang, bukan dikunci advisory.
6. Multi-tenant. FORCE ROW LEVEL SECURITY. Tenant diambil dari sesi, bukan dari body klien.
7. Orang dan perangkat terpisah. Perangkat punya kunci hardware (atau OS keystore). Orang punya kunci aktor yang terbuka hanya setelah PIN atau biometrik (atau FIDO2 Passkey pada Web Online-Only). Jabatan tidak dipercaya dari payload yang ditandatangani sendiri.
8. Uji deterministik. atago-sim wajib hijau sebelum kode pondasi masuk produksi.
9. UI Tipis (*Zero-Logic UI*) & Larangan Rahasia di Browser (Asal: `ADR-0122`). Seluruh perhitungan uang (`i64`), stok (`Decimal`), pembentukan jurnal, dan logika bisnis klien hidup di crate Rust terpusat (`atago-client-engine` + `atago-core`), bukan di kode UI (Kotlin/Swift/JS/TS). Browser murni dilarang keras menyimpan DEK vault, SQLCipher, atau kunci privat perangkat/aktor jangka panjang.

Mata uang pondasi v0.4.2: IDR, satuan minor = rupiah utuh. Bukan float.

---

## 2. Lima lapis

1. **Klien / Kasir (5 Platform, pola *Shared Rust Core + Thin UI*, Asal: `ADR-0122`):**
   - **Kelas A (`Offline Vault Terminal` — Android, iOS, Windows, Linux, serta `Web UI + atago-agent` lokal):** Layar tipis (Kotlin/Compose di Android & Swift/SwiftUI di iOS via `UniFFI`; Rust Native Desktop UI di Windows/Linux; atau Browser UI yang berbicara lewat saluran lokal terautentikasi ke daemon Rust `atago-agent`), mesin klien terpadu `atago-client-engine` + `atago-core` (CRDT, HLC, admit, jurnal, BLAKE3, modul POS), keystore perangkat & aktor, serta SQLCipher.
   - **Kelas B (`Web Backoffice & Online-Only Terminal` — Browser murni tanpa *agent*):** Web SPA/PWA untuk *Owner Backoffice*, manajemen RBAC/sertifikat, laporan HPP, monitor audit, serta opsi *Online-Only Web Cashier* (`WEB_VIRTUAL_TERMINAL`) yang berkomunikasi langsung ke Jalur B (`atago-server`) memakai WebAuthn/Passkey (`FIDO2`) dan sesi pendek `HttpOnly`; boleh mengompilasi `atago-core` ke `wasm32` hanya untuk verifikasi/pembacaan deterministik *read-only* tanpa pernah menyimpan DEK, SQLCipher, atau kunci privat jangka panjang di browser.
2. **Edge:** TLS 1.3, SPKI pin, zstd, rate limit. CDN/Shield di depan origin.
3. **Server:** Jalur A inbox saja (`/healthz`, `/v1/sync/ingest`, `/v1/sync/status`). Jalur B sesi, perangkat, kapabilitas, serta *Online-Only Web Cashier* (`WEB_VIRTUAL_TERMINAL`). `atago-admit` tanpa port, segel via KMS. `atago-projector` membaca ledger dan memperbarui proyeksi kasir/owner (`ADR-0120`, `ADR-0121`). `atago-auditor` baca saja.
4. **PostgreSQL 18+ (lingkungan target 18.6; ADR-0073):** `sync_inbox`, `apply_admitted`, `append_only_ledger` + `ledger_entries`, `projected_events`, serta tabel/view proyeksi.
5. **`atago-sim` di CI.**

Klien Kelas A menulis SQLCipher lalu mengirim delta ke Jalur A. HTTP tidak menggerakkan uang secara langsung pada Jalur A. Worker (`atago-admit`) menarik inbox, menjalankan `admit()`, meminta KMS menandatangani preimage segel (bagian 4.4), lalu memanggil `apply_admitted()`. Proyektor (`atago-projector`) mereduksi ledger ke tabel proyeksi secara inkremental dan idempoten.

### 2.1 Spesifikasi Enkripsi Lalu Lintas & Data Sensitif (*Transport & At-Rest*)

Seluruh lalu lintas data sensitif wajib terenkripsi secara kuat menggunakan primitif transpor dan penyimpanan yang sesuai perannya (bukan memakai fungsi *hash* seperti `BLAKE3` sebagai *cipher* jaringan). Spesifikasi wajib per *hop*:

| Jalur / *Hop* | Standar Enkripsi & Autentikasi Wajib | Aturan Ketat Produksi |
|---|---|---|
| **1. Klien $\leftrightarrow$ Edge / `atago-server` (Jalur A & Jalur B)** | **TLS 1.3** dengan *AEAD* ketat (`TLS_AES_256_GCM_SHA384` atau `TLS_CHACHA20_POLY1305_SHA256`), pertukaran kunci `X25519` (siap *hybrid post-quantum* `X25519MLKEM768` bila didukung *edge*). | TLS $\le 1.2$ ditolak. Klien Kelas A (`atago-client-engine` / `atago-agent`) wajib **SPKI Pinning** (minimal 2 pin: utama + cadangan rotasi). Web Kelas B wajib **HSTS** (`max-age=31536000; includeSubDomains`) dan menolak HTTP polos. |
| **2a. Browser $\leftrightarrow$ `atago-agent` (*Loopback* `127.0.0.1`)** | **TLS 1.3 (`https://` / `wss://`)** memakai **Local Root CA** per perangkat (dipasang saat instalasi *agent*, atau UI lokal terverifikasi Ed25519 disajikan *same-origin* dari `localhost`/`127.0.0.1`) + token sesi/*pairing* lokal ber-entropi tinggi + validasi ketat *header* `Origin`/`Host` + dukungan *preflight* **Private Network Access (PNA)**. | Mencegah *DNS rebinding*, *CSRF* lokal, serta pemblokiran sertifikat *self-signed* / PNA oleh browser modern; komunikasi tanpa otentikasi token/origin ditolak. |
| **2b. Browser $\leftrightarrow$ `atago-agent` (LAN Toko) & Sinkronisasi LAN (`ADR 002`)** | **Mutual TLS 1.3 (mTLS)** berbasis sertifikat CA internal *tenant*/toko **atau** saluran **Noise Protocol (`Noise_XX`)** dengan *AEAD* (`ChaCha20-Poly1305` / `AES-256-GCM`) dan *forward secrecy*. | Dilarang keras memakai `http://` atau `ws://` polos di jaringan Wi-Fi/LAN toko. |
| **3. Layanan Server (`atago-server`, `admit`, `projector`, `auditor`) $\leftrightarrow$ PostgreSQL 18+** | **TLS 1.3 (`--db-ssl-mode verify-full`)** dengan verifikasi *root CA* privat (disarankan mTLS sertifikat klien per *role*). | Mode `disable` dilarang keras di produksi dan hanya diizinkan pada *loopback* / *Unix domain socket* pengembangan lokal (`ADR-0103`). |
| **4. `atago-admit` $\leftrightarrow$ KMS/HSM & `atago-auditor` $\leftrightarrow$ WORM S3** | **HTTPS TLS 1.3** + **mTLS** / identitas *workload* IAM ke KMS (`OpenBao` / Cloud KMS); objek WORM & log audit dienkripsi *at-rest* dengan **SSE-KMS**. | Mode `http://` KMS ditolak di luar *loopback* dev lokal (`ADR-0102`); akun penyimpanan WORM terisolasi dari *root* server aplikasi. |
| **5. Vault Lokal Klien Kelas A (*At-Rest*)** | **SQLCipher** (`AES-256-CBC` + `HMAC-SHA512`), DEK 256-bit dibungkus **XChaCha20-Poly1305** + KEK **Argon2id**, `MldsaSeedBlob` dibungkus **XChaCha20-Poly1305**, metadata dilindungi `blake3::derive_key` + MAC. | *Zeroize* DEK & kunci aktor dari RAM saat *idle lock* (5 menit / ganti *shift*). PIN, DEK, kunci mentah, dan token sesi tidak pernah melintasi jaringan dalam bentuk polos maupun ditulis ke `RejectLog`/`RoundLogger`. |

**Catatan amplop CBOR (`sync_inbox`):** Payload CBOR Jalur A tidak dienkripsi *end-to-end* terhadap server karena `atago_core::admit()` dan PostgreSQL harus memeriksa `actor_id`, baris jurnal, serta `reversal_of` secara deterministik (`ADR 008`). Kerahasiaan selama transit dijamin oleh **TLS 1.3 + SPKI Pinning** (atau **mTLS / `Noise_XX`** di LAN), sedangkan keaslian dan keutuhan byte dijamin oleh **Ed25519 + ML-DSA-65 + rantai hash BLAKE3**.

---

## 3. Jalur data

| Jalur | Isi | Konsistensi |
|---|---|---|
| A, optimistic | Penjualan, void/refund, stok, katalog, harga dari Klien Kelas A. Delta maksimal 250 event, zstd, HLC, tanda tangan perangkat + aktor. | Eventual, setelah admit() |
| B, authoritative | Login, sesi, enroll/cabut perangkat, sertifikat kapabilitas, bekukan jalur B, QRIS/VA, payout, tutup buku, serta transaksi *Online-Only Web Cashier* (`WEB_VIRTUAL_TERMINAL`, via WebAuthn FIDO2). | ACID, wajib online |

Struktur CRDT yang tetap:

- Penjualan dan void: himpunan event plus reversal (`G-Set + 1:1 Reversal`). Bukan edit baris lama.
- Stok: `PN-Counter`. Oversell memunculkan flag rekonsiliasi (`oversell_flag`), bukan menghapus event.
- Katalog dan harga: `LWW-Register` per atribut berbasis HLC, drift ditolak di atas 15 menit.

### 3.1 Kontrak Proyeksi CRDT (Asal: `ADR-0119`, `ADR-0120`, `ADR-0121`)

- **Reduksi Murni & Replayable:** `atago-projector` (bekerja sebagai *role* `atago_projector`) menjalankan reduksi deterministik murni $R(\text{state}, \text{event}) \rightarrow \text{state}'$ di atas buku besar *append-only*, melacak posisi lewat `atago.projection_offsets` dan siklus hidup event via `atago.projected_events` (`ACTIVE -> REVERSED`, migrasi `0020`) dalam transaksi yang sama dengan *UPSERT* proyeksi, dan dapat di-*replay* penuh dari nol dengan hasil bit-identik.
- **Kebijakan Jurnal (`JournalPolicy`):** `Required` untuk *event* finansial (`NO_JOURNAL_ROWS` jika kosong, `ADR-0114`) dan `Forbidden` untuk *event* katalog/harga (`p_entries = []`, atau karantina permanen `UNEXPECTED_JOURNAL_ROWS` di migrasi `0019` bila membawa `body.entries`).
- **Penjualan & Void (`G-Set` + `1:1 Reversal`, `M-1` `ADR-0121`):** Pembatalan (`body.reversal_of`) mengubah status induk `ACTIVE -> REVERSED` (dijaga `uq_ledger_single_reversal_per_parent` di ledger serta `enforce_projected_event_transition()` pada `atago.projected_events`). *Reversal* dilarang membawa kuantitas/item independen; sebelum memulihkan stok ($+\Delta P$), proyektor memverifikasi terhadap `append_only_ledger` dan `ledger_entries` induk bahwa induk bertipe `"sale"` berstatus `ACTIVE`, *body* reversal bebas kunci kuantitas/item, dan multiset jurnal reversal tepat membalik induk (`DEBIT <-> CREDIT`).
- **Stok (`PN-Counter`, `NUMERIC(18,4)`):** Dalam CBOR deterministik, kuantitas disimpan sebagai integer berskala tetap `qty_scaled` ($10^4$, `QTY_SCALE = 10_000`, `> 0`); mutasi berupa delta relatif $\sum P - \sum N$; *oversell* luring tetap diterapkan sambil menyalakan `oversell_flag = true` (migrasi `0019`), dan kembali `false` bila pembatalan/penambahan memulihkan $P \ge N$.
- **Katalog & Harga (`LWW-Register` *Field-Level*):** Di bawah `TimePolicy::StrictLww`, tiap atribut (`sku`, `item_name`, `selling_price_minor`, `is_active`) menyimpan `(X_hlc_us, X_event_id)` (migrasi `0019`) dan ditimpa hanya bila `(occurred_at, event_id) > (X_hlc_us, X_event_id)`. Baris parsial yang belum memiliki data katalog lengkap (`sku IS NULL OR item_name IS NULL OR selling_price_minor IS NULL`) atau `is_active = false` tetap diakumulasi stoknya, dan disaring dari tampilan kasir melalui *view* `atago.v_active_cashier_catalog` (`WITH (security_invoker = true)`, migrasi `0020`).
- **Penangkal *Clock-Skew* (`server_now_micros`):** Respons Jalur A (`/v1/sync/ingest`, `/v1/sync/status`, diimplementasikan pada `ADR-0121`) dan Jalur B mengembalikan `server_now_micros: i64`; klien memajukan `last_local_occurred_at = max(last_local_occurred_at, server_now_micros)` secara atomik.
- **Proyeksi Optimistis Klien (`rebuild_projection_cache`):** `atago-vault-sql` (`projection.rs`, `ADR-0121`) membangun ulang `projection_cache` secara atomik lewat *full-fold* atas *snapshot* server + *event* lokal `{ACKED, PENDING, SENT}`, mengecualikan `REJECTED`, `SUPERSEDED`, `NEEDS_RECOVERY`, dan *event* karantina yang belum dilepas.

Merkle-bucket dan sinkronisasi LAN tetap ada di arsitektur, tetapi tidak boleh memperkenalkan preimage kedua. Keduanya menyusul setelah jalur server & klien dasar stabil.

### 3.2 Causal Stability, Epoch Compaction, dan Verifikasi Formal (Asal: `ADR-0134`)

Untuk menjaga biaya *replay* tetap konstan ($O(1)$ *checkpoint* + $\Delta$ epoch aktif) tanpa menyentuh *hot path* `admit()` dan **tanpa menghapus/memutasi baris `append_only_ledger`** (`NO_RAW_LEDGER_DELETE`):

- **Rumus *Frontier* & Monotonisitas:** `raw_candidate_frontier_us(T) = min(server_now_us - max(offline_window_us(T), 90d), min_pending_causal_occurred_at_us(T), min_releasable_quarantine_occurred_at_us(T))`. Nilai `new_checkpoint.frontier_us >= prev_checkpoint.frontier_us` wajib monoton tak-menurun; jika kenaikan `offline_window_us` membuat kandidat mundur, *sealing* epoch baru ditahan.
- **Koordinat Ganda (`occurred_at_us` vs `server_seq`):** `frontier_us` diukur pada `occurred_at_us`, sedangkan pemotongan *replay* (`atago-projector` & `rebuild_projection_cache`) diindeks pada `server_seq <= checkpoint.last_server_seq` (di bawah seluruh `pending_causal`/`releasable_quarantine` aktif). Event *late arrival* (`occurred_at_us <= checkpoint.frontier_us` **dan** `server_seq > checkpoint.last_server_seq`) masuk jalur *forward adjustment* pada epoch aktif tanpa pernah menulis ulang *checkpoint* tersegel.
- **Anti-*Stall* Karantina (`quarantine_ttl_us`):** Batas maksimal `<= 90 hari` dihitung **secara absolut sejak `occurred_at_us`** (bukan `received_at_us`); melewati batas tersebut tanpa rilis *owner*, statusnya menjadi terminal `QUARANTINE_EXPIRED` (non-releasable).
- **Verifikasi Silang & Formal:** `atago-auditor` memverifikasi kecocokan `checkpoint_digest` terhadap lipatan *ledger* hingga `last_server_seq`. Konkurensi & *compaction* dibuktikan dengan `TLA+` (`formal/tla/`, maks. 2 berkas `< 200` baris) dan `Kani` fungsi murni (`atago-core`, `pncounter`, *counter* `ADR-0055/0059/0065`) berstatus gerbang `[B]`.

### 3.3 Sidecar AI Terisolasi (`atago-neuro v0`, Pasca-Fase 10, Asal: `docs/rfc/atago-neuro-v0.md`)

Kecerdasan buatan beroperasi murni sebagai *sidecar* non-deterministik (*draft-only*) di luar `atago-core` (`admit()`, `append_only_ledger`, dan Golden Vectors tetap tak tersentuh):
- **Isolasi Peran (*Type-State*) & Anti-TOCTOU:** `RoleScopedNeuroBridge` memisahkan `CashierContextView` (nol HPP/margin/omzet secara tipe data) dari `OwnerContextView` (`ZeroizeOnDrop`), dengan `neuro_episodic_memory` terenkripsi per peran di SQLCipher vault; tugas inferensi diikat ke `epoch_session_gen` sehingga `SessionLocked`/ganti akun langsung membuang state & *KV-cache* (`munmap` + `zeroize`).
- **Jalur Kritis, OCR `(x, y)`, & Verifikasi Integer:** `atago-neuro-core` bebas `f32`/`f64` (*Tier-0* `aho-corasick`/BM25, GBNF, pra-proses gambar `< 2 MB` + koordinat *bounding box* `(x, y)` dari OCR, serta `SymbolicCritic` `qty_scaled` `QTY_SCALE = 10_000`/`amount_minor`/`bps`, cek anti-halusinasi SKU); `SymbolicCritic` juga menjadi *Confidence Router* (selesai offline bila `math_exact`, atau tawarkan eskalasi Cloud untuk coretan berat) dan setiap proposal wajib menjadi `DraftTicket` yang dikonfirmasi 1-ketuk manusia sebelum masuk `atago_core::admit()`.
- **Bounded FSM, *Fail-Open*, & Pengaman Cloud/OTA:** SLM opsional (`~1B Q4_K_M`, atau `1.5B` khusus RAM `>= 6 GB`/Desktop; perangkat `3 GB` berjalan di `Tier-0` + Cloud opsional) memakai *Single-Slot FSM* (`CancellationToken < 50 ms`), dan seluruh kegagalan AI bersifat *fail-open* ke input manual kasir (`0 ms` lag). Unduhan/kebijakan diverifikasi *streaming* `BLAKE3` + manifes `Ed25519` anti-rollback, *eval gate* `atago-neuro-eval`, dan Cloud `Kelas B` (`/v1/b/ai/...`) menegakkan *allowlist PII*, ekstraksi baris mentah (tanpa kirim katalog penuh), kompresi + deduplikasi `BLAKE3` gambar, serta kuota per *tenant*.

---

## 4. Kontrak byte (dibekukan)

Perubahan satu byte di bagian ini membatalkan tanda tangan lama. Hanya boleh lewat revisi dokumen, bukan lewat modul.

### 4.1 Encoding

| Field | Encoding |
|---|---|
| UUID / ULID | 16 byte mentah, urutan network. Bukan string. |
| Hash | 32 byte mentah. |
| occurred_at pada preimage | int64 big-endian, mikrodetik Unix UTC. |
| Bilangan lain pada preimage | Big-endian. |
| Payload | Satu map CBOR deterministik (RFC 8949 §4.2.1). Tanpa float, tanpa indefinite length. |

Kunci payload wajib: schema (integer ≥ 1), type (text, sama dengan event_type), body (map). body wajib memuat actor_id (UUID). body tidak memuat tanda tangan, event_id, atau device_prev_hash.

Aturan bentuk payload (v0.4.2):

- Akar payload memuat tepat tiga kunci: `schema`, `type`, `body`. Kunci lain di akar adalah MALFORMED. Evolusi format dilakukan lewat kenaikan `schema`. (Asal: 0011)
- `body` boleh memuat kunci tambahan milik modul. `body` dilarang memuat kunci `event_id`, `device_prev_hash`, dan kunci berawalan `sig_`. Larangan hanya berlaku pada kunci yang langsung berada di `body`; peta bersarang di bawahnya milik modul. `approver_actor_id` tidak dilarang di `body`, tetapi tidak pernah dibaca dari sana. (Asal: 0011)
- Nilai CBOR yang bisa dikodekan dan dibaca: integer tak bertanda, byte string, teks, daftar teks, daftar map (array berpanjang definit yang semua elemennya map), dan map berkunci teks. Integer memakai bentuk terpendek, kunci map diurutkan menurut urutan bytewise encoding kuncinya, dan kunci ganda ditolak. Float, tag, integer negatif, nilai sederhana, panjang tak tentu, dan array lain tidak sah. (Asal: 0002, 0009, 0020)
- Urutan elemen array dipertahankan persis. Array kosong dibaca sebagai daftar teks kosong. (Asal: 0009, 0020)
- Bentuk sah ditentukan oleh pembaca yang membaca byte, mengodekan ulang hasilnya, lalu membandingkan dengan byte asli. Beda satu byte adalah MALFORMED. (Asal: 0010)

Batas ukuran dan kedalaman CBOR inti (`ADR-0118` Butir 1.1, `ADR-0123`, bersifat inklusif tanpa mengubah byte payload sah atau Vektor Emas `001`–`004`):
- Ukuran mentah payload CBOR event (`MAX_EVENT_PAYLOAD_BYTES`): maksimal **65.536 byte** (`64 KiB`), diperiksa di `#2` sebelum dekode CBOR dan sebelum verifikasi tanda tangan (pelanggaran $\rightarrow$ `REJECT/MALFORMED`).
- Kedalaman sarang CBOR resmi (`MAX_CBOR_NESTING_DEPTH`): maksimal **16** tingkat (`depth > 16` $\rightarrow$ `REJECT/MALFORMED`).
- Jumlah elemen per koleksi CBOR (`MAX_CBOR_COLLECTION_ELEMENTS`): maksimal **256** entri map atau item array (`TextList`/`MapList`), diperiksa dari header panjang definit sebelum alokasi memori (pelanggaran $\rightarrow$ `REJECT/MALFORMED`). (Asal: 0010, 0020, `ADR-0118`, `ADR-0123`)

### 4.2 Preimage perangkat

device_id (16) || event_id (16) || device_prev_hash (32) || occurred_at (8) || payload CBOR

Perangkat tidak menandatangani prev_event_hash global.

Genesis perangkat: untuk event pertama sebuah perangkat, device_prev_hash adalah 32 byte 0x00, tanpa hash dan tanpa prefix. (Asal: 0004-device-chain-head-k14.md, meresmikan K8)

### 4.3 Hash rantai server

Urutan ini mengikuti SAD v0.3.2:

event_hash = BLAKE3( prev_event_hash (32) || device_prev_hash (32) || event_id (16) || payload || occurred_at (8) )

prev_event_hash dari tenant_chain_heads, atau 32 byte nol bila belum ada kepala.

### 4.4 Segel proses

Preimage tidak berubah. PostgreSQL 18+ memverifikasi lewat ekstensi C minimal `atago_ed25519`, yang membungkus `crypto_sign_verify_detached` milik `libsodium` melalui fungsi `atago.atago_ed25519_verify(sig bytea, msg bytea, pubkey bytea) RETURNS boolean`. `pgsodium` tidak dipakai karena tidak tersedia untuk PostgreSQL 18. (Asal: 0073)

UTF-8 "ATAGO_ADMIT_SEAL_V1:" || decision || ":" || tenant_id (16) || device_id (16) || event_id (16) || prev_event_hash (32 atau 32 nol) || event_hash (32 atau 32 nol)

String `decision` yang boleh disegel: `ADMIT_LEDGER`, `PENDING_CAUSAL`, `QUARANTINE`. REJECT tidak pernah disegel karena tidak menulis apa pun. (Asal: ADR-0005)

Produksi: privat segel tidak ada di env, disk, atau memori jangka panjang worker. Worker mengirim preimage utuh di atas (bukan digest, karena Ed25519 menandatangani pesan) ke KMS/HSM dan menyimpan tanda tangan 64 byte yang kembali. (Asal: 0073) Uji lokal boleh memakai kunci di memori proses uji, dan kunci itu tidak boleh dipakai di production.

### 4.5 Amplop

Sama di vault, batch, dan sync_inbox: event_id, device_id, device_prev_hash, occurred_at, payload, sig_ed25519 (64), sig_mldsa65 (3309), sig_actor_ed25519 (64), dan bila event bertipe step-up: sig_approver_ed25519 (64) plus approver_actor_id.

sig_actor_ed25519 menandatangani preimage perangkat yang sama. Dengan begitu orang dan mesin terikat pada byte yang sama.

### 4.6 Kepala rantai perangkat

device_prev_hash untuk event N+1 = BLAKE3-256( UTF-8 "ATAGO_DEVICE_HEAD_V1:" (21 byte) || preimage perangkat event N )

- Preimage perangkat event N adalah byte persis yang ditandatangani (bagian 4.2).
- Tanda tangan tidak ikut di-hash ke dalam kepala.
- Prefix hanya berlaku pada hash kepala ini. Preimage yang ditandatangani tetap tanpa prefix.
- Kepala perangkat yang diberikan kepada admit() adalah nilai rumus ini atas event terakhir perangkat itu yang sudah diterima, atau 32 byte nol bila belum ada.

(Asal: 0004-device-chain-head-k14.md)

### 4.7 Sertifikat kapabilitas

Payload sertifikat adalah satu map CBOR deterministik (aturan bagian 4.1) dengan kunci: `schema`, `tenant_id`, `actor_id`, `actions`, `not_before`, `not_after`.

Tanda tangan owner tenant (Ed25519) dihitung atas: UTF-8 "ATAGO_CAP_CERT_V1:" || byte CBOR payload sertifikat.

Tipe nilai: `schema` integer, `tenant_id` dan `actor_id` bstr 16 byte, `actions` daftar teks, `not_before` dan `not_after` mikrodetik Unix UTC. Prefix `ATAGO_CAP_CERT_V1:` hanya berlaku pada tanda tangan sertifikat.

Masa berlaku: `not_before <= occurred_at <= not_after`, kedua batas inklusif. Pembandingnya adalah `occurred_at` event, bukan `clock_now`, supaya event *offline* yang sah tidak ditolak karena telat diproses. Pada `#9`, `occurred_at < 0` dan `occurred_at > clock_now + 15 menit` selalu ditolak `CLOCK_DRIFT`, sedangkan event *offline* masa lalu yang melewati jendela normal (`TimePolicy`/`OfflinePolicy`) diarahkan ke karantina (`#14b`/`#14c`)—yang tidak berarti sah atau masuk buku besar—alih-alih ditolak permanen oleh `#9`. Di sisi klien (`atago-vault-sql`), penulisan event baru juga ditahan bila waktu lokal berada di luar jendela sertifikat `[not_before, not_after]` (Asal: `ADR-0006`, `ADR-0039`, `ADR-0111`).

Sertifikat yang tanda tangannya salah, bertenant salah, atau di luar masa berlaku menghasilkan `FORBIDDEN_CAPABILITY`. Tidak ada kode baru.

Bentuk dan pencocokan (v0.4.2): (Asal: 0021)

- Tanda tangan owner diverifikasi lebih dulu, mode ketat (bagian 4.9), sebelum byte sertifikat diurai.
- Sertifikat adalah map dengan tepat enam kunci di atas. `schema` bernilai tepat 1. `not_before` dan `not_after` berupa integer tak bertanda yang tidak melebihi `i64::MAX`, dibaca sebagai `i64`, dan `not_before` tidak boleh lebih besar dari `not_after`.
- `tenant_id` dan `actor_id` sertifikat harus sama dengan `tenant_id` dari sesi dan `actor_id` event. `tenant_id` adalah masukan `admit()` karena tidak masuk preimage mana pun (K12).
- Aksi yang dibutuhkan sebuah event sama dengan nama tipenya. Pencocokan persis, peka huruf besar-kecil, tanpa wildcard, tanpa awalan, tanpa pemangkasan spasi.
- Daftar `actions` kosong sah dan tidak memberi hak apa pun. Elemen ganda tidak ditolak. Urutan elemen tidak memengaruhi pencocokan, dan byte yang ditandatangani tetap apa adanya.
- Batas ukuran sertifikat kapabilitas (`ADR-0118` Butir 1.1, `ADR-0123`): ukuran mentah byte CBOR sertifikat maksimal **4.096 byte** (`MAX_CAPABILITY_CERT_BYTES`, diperiksa **sebelum** verifikasi tanda tangan *owner* Ed25519), daftar `actions` maksimal **64** entri (`MAX_CAPABILITY_ACTIONS`), dan panjang setiap nama aksi maksimal **64 byte** UTF-8 (`MAX_ACTION_NAME_BYTES`).
- Semua kegagalan menghasilkan `FORBIDDEN_CAPABILITY` (dan `STEP_UP_REQUIRED` pada `#12` untuk sertifikat *approver*): tanda tangan salah, kunci owner tidak valid, sertifikat atau daftar aksi melampaui batas ukuran, sertifikat cacat bentuk, tenant atau aktor berbeda, di luar masa berlaku, dan aksi tidak tercakup.
- Jabatan atau role yang tertulis di `body` tidak pernah dibaca.

Nama aksi `approve` (`APPROVE_ACTION`) dicadangkan sebagai kata kunci protokol. `TypeRegistry::register_with_policy` menolak pendaftaran tipe event yang sama persis (peka huruf besar-kecil) dengan `approve` menggunakan `DomainError::ReservedEventType`, sehingga event bertipe `approve` ditolak pada pemeriksaan `#3` sebagai `UNKNOWN_TYPE` (Asal: `ADR-0022`, `ADR-0106`).

### 4.8 Tanda tangan approver

sig_approver_ed25519 dihitung atas: UTF-8 "ATAGO_APPROVE_V1:" || preimage perangkat (bagian 4.2).

approver_actor_id wajib berbeda dari actor_id. (Asal: ADR-0007)

### 4.9 Mode verifikasi Ed25519

Semua tanda tangan Ed25519 (perangkat, aktor, approver, dan sertifikat) diverifikasi dengan mode ketat (`verify_strict` pada ed25519-dalek; menolak kunci lemah dan tanda tangan malleable), bukan verifikasi standar. Mode verifikasi menentukan tanda tangan mana yang sah, jadi dua implementasi harus memakai mode yang sama. (Asal: ADR-0008)

### 4.10 ML-DSA-65

Pemeriksaan #5 memakai aturan berikut. Setelah ada event bertanda tangan ML-DSA-65 di perangkat offline, butir 1 sampai 3 tidak bisa diubah. (Asal: 0035)

1. Mode: ML-DSA-65 murni (FIPS 204, ML-DSA.Verify). Bukan HashML-DSA. Pesan adalah preimage perangkat utuh (bagian 4.2), bukan `event_hash`, tanpa prefix domain.
2. Context string kosong (nol byte). Tanda tangan berkonteks tidak kosong ditolak.
3. Ukuran: kunci publik 1952 byte (32 byte `rho` lalu 1920 byte `t1`), tanda tangan 3309 byte.
4. Setiap kegagalan #5 (kunci tidak valid, tanda tangan tidak cocok, tidak terdekode, atau degenerate) adalah `BAD_DEVICE_SIG`. Tidak ada kode baru.
5. Verifikasi menolak kunci yang bagian `t1`-nya semua nol (apa pun nilai `rho`) dan tanda tangan yang semua byte-nya nol. Penjaga ini hanya menutup kasus degenerate paling sederhana. Pertahanan sebenarnya adalah asal-usul kunci (bagian 8.1).
6. Pustaka verifikasi bukan bagian kontrak. Pustaka yang dipakai dan syarat auditnya dicatat di ADR-0034.

Penyimpanan benih 32-byte ML-DSA-65 pada klien yang dibungkus memakai DEK vault dengan XChaCha20-Poly1305 (`MldsaSeedBlob`, tepat 73 byte, AAD `device_id`) serta penandatanganan *hedged* pure FIPS 204 (`SoftwareMldsa65DeviceSigner`) sudah diimplementasikan (Asal: `ADR-0093`). Adapter kunci perangkat keras untuk ML-DSA-65 tetap terbuka sampai platform target menyediakan dukungan keystore pasca-kuantum (Asal: `ADR-0034`).

### 4.11 Peta Primitif Kriptografi (Ringkasan Peran)

Subbagian ini merangkum pemetaan resmi setiap primitif agar tidak tertukar antara fungsi *hash*, tanda tangan, penyimpanan *at-rest*, dan enkripsi lalu lintas jaringan. **Subbagian ini bersifat informatif dan tidak mengubah satu byte pun pada kontrak `4.1`–`4.10` maupun Vektor Emas `001`–`004`.**

| Lapisan / Kebutuhan | Primitif Kriptografi Resmi | Catatan Implementasi |
|---|---|---|
| **Hash Integritas, KDF Domain & MAC Lokal** | **BLAKE3 (`256-bit`)** | Hash rantai global (`4.3`), kepala rantai perangkat (`4.6`), `blake3::derive_key`/MAC untuk `pin_state.bin` dan `vault_meta.bin` (`6.1`), serta rencana *Merkle-bucket* LAN (`ADR 002`). Bukan pengganti TLS/AEAD transpor. |
| **Autentikasi & Anti-Sangkalan (*Non-Repudiation*)** | **Ed25519 (`verify_strict`, `4.9`) + ML-DSA-65 (FIPS 204 murni, `4.10`)** | Tanda tangan perangkat (Ed25519 + ML-DSA-65), aktor, *approver* *step-up*, sertifikat kapabilitas *owner*, serta segel `ATAGO_ADMIT_SEAL_V1:` via KMS/HSM. |
| **Enkripsi Data Diam Lokal (*Vault At-Rest*)** | **Argon2id + XChaCha20-Poly1305 + SQLCipher (`AES-256-CBC` + `HMAC-SHA512`)** | KEK Argon2id (`19 MiB t=2 p=1` perangkat keras / `64 MiB t=3 p=4` perangkat lunak) membungkus DEK 256-bit dan benih ML-DSA-65 dengan **XChaCha20-Poly1305**; basis data lokal dienkripsi **SQLCipher**. |
| **Enkripsi Lalu Lintas Jaringan (*In-Transit*)** | **TLS 1.3 (`AES-256-GCM` / `ChaCha20-Poly1305`, `X25519` / siap `X25519MLKEM768`) + SPKI Pinning + mTLS / `Noise_XX`** | Melindungi seluruh *hop* klien–server, *loopback*/LAN `atago-agent`, koneksi PostgreSQL (`verify-full`), serta koneksi KMS/WORM S3 (`Bagian 2.1`). |
| **Autentikasi Browser *Online-Only*** | **WebAuthn / FIDO2 (`userVerification = required`) + Cookie `HttpOnly; Secure; SameSite=Strict`** | Khusus *Backoffice* & `WEB_VIRTUAL_TERMINAL` (`Bagian 6.2`), selalu berjalan di atas TLS 1.3 + HSTS tanpa menyimpan rahasia di browser. |

---

## 5. admit()

Murni. Tanpa SQL, tanpa jaringan, tanpa jam tersembunyi. Jam adalah argumen clock_now.

Masukan: amplop, publik perangkat, publik aktor beserta status aktor (`ACTIVE`/`SUSPENDED`/`REVOKED`), sertifikat kapabilitas mentah (payload CBOR, tanda tangan owner, dan flag pencabutan) beserta kunci publik owner tenant, status perangkat, kepala rantai perangkat, keberadaan induk reversal, clock_now. Untuk event step-up, masukan juga memuat kunci publik dan status approver beserta sertifikat mentah dan flag pencabutan approver. (Asal: ADR-0006, ADR-0029, ADR-0117; sertifikat dan kunci approver adalah konsekuensi logis ADR-0007, tanpa byte tambahan)

Masukan tambahan (v0.4.2, `ADR-0111`, `ADR-0120`): registri tipe (daftar tipe yang dikenal beserta versi `schema`, `TimePolicy`: `StrictLww` atau `OfflinePos`, `StepUpPolicy`, dan `JournalPolicy`: `Required` atau `Forbidden`), `OfflinePolicy` per tenant (`max_normal_age_micros` `15 menit`..`7 hari`, baku `24 jam`; `rollback_tolerance_micros` `0`..`15 menit`, baku `60 detik`), `AdmissionMode` (`Initial { prev_device_occurred_at }` untuk `sync_inbox` atau `PendingReprocess { parked_at_micros }` untuk pemrosesan ulang anak `PENDING_CAUSAL`), `tenant_id` dari sesi, dan profil `admit()` (bagian 5.4). Rekaman perangkat memuat kunci publik Ed25519 dan ML-DSA-65. (Asal: `0013`, `0021`, `0036`, `ADR-0111`, `ADR-0120`)

Sertifikat kapabilitas bukan field yang boleh dikarang event. Ia diterbitkan jalur B, ditandatangani kunci owner tenant (bagian 4.7), dan berisi actor_id, daftar aksi yang diizinkan, dan masa berlaku. admit() memverifikasi sendiri tanda tangan owner pada sertifikat mentah. Sertifikat yang tanda tangannya salah, bertenant salah, telah dicabut sebelum `not_after`, di luar masa berlaku (`not_before <= occurred_at <= not_after`), maupun aktor berstatus non-`ACTIVE` (`SUSPENDED`/`REVOKED`) menghasilkan `REJECT/FORBIDDEN_CAPABILITY` (dan `REJECT/STEP_UP_REQUIRED` bila menimpa approver *step-up*). Masa berlaku dibandingkan dengan `occurred_at`, bukan `clock_now`. (Asal: ADR-0006, ADR-0117)

Hasil `admit()` tetap enum tertutup `Decision`: `ADMIT_LEDGER`, `PENDING_CAUSAL`, `QUARANTINE`, atau `REJECT` dengan satu kode (Asal: `ADR-0005`). Pendampingnya `admit_with_outcome(&AdmitInput) -> AdmitOutcome` mengembalikan `decision` beserta `quarantine_reason: Option<QuarantineReason>` (`RevokedOrStaleDevice`, `ClockRollbackSuspected`, `OfflineWindowExceeded`) tanpa mengubah enum tertutup `Decision` maupun label segel `"QUARANTINE"` (Asal: `ADR-0111`).

Urutan, berhenti pada kegagalan pertama:

| # | Cek | Gagal |
|---|---|---|
| 1 | Panjang field tetap | REJECT/MALFORMED |
| 2 | CBOR deterministik + schema, type, body, actor_id | REJECT/MALFORMED |
| 3 | Tipe dikenal (terdaftar di registri, dan `schema` didukung) | REJECT/UNKNOWN_TYPE |
| 4 | Ed25519 perangkat sah (mode ketat, bagian 4.9) | REJECT/BAD_DEVICE_SIG |
| 5 | Produksi: ML-DSA-65 sah atas preimage yang sama (bagian 4.10) | REJECT/BAD_DEVICE_SIG |
| 6 | Ed25519 aktor sah atas preimage yang sama (mode ketat) | REJECT/BAD_ACTOR_SIG |
| 7 | Perangkat terdaftar pada tenant | REJECT/UNKNOWN_DEVICE |
| 8 | device_prev_hash menyambung (bagian 4.2 dan 4.6) | REJECT/DEVICE_CHAIN_GAP |
| 9 | `occurred_at < 0` atau `occurred_at > clock_now + 15 menit`; untuk masa lalu, evaluasi kandidat *rollback* (`AdmissionMode::Initial`) dan batas usia (`TimePolicy`) ke bukti internal tanpa me-`REJECT` event *offline* lama | REJECT/CLOCK_DRIFT |
| 10 | Jurnal, jika ada, seimbang dan amount > 0 | REJECT/UNBALANCED |
| 11 | Sertifikat aktor sah (tanda tangan owner, tenant, masa berlaku, belum dicabut), status aktor `ACTIVE`, dan sertifikat mencakup aksi tipe ini | REJECT/FORBIDDEN_CAPABILITY |
| 12 | Tipe step-up tanpa tanda tangan approver berstatus `ACTIVE` yang berkapabilitas approve dengan sertifikat sah dan belum dicabut, atau approver sama dengan aktor | REJECT/STEP_UP_REQUIRED |
| 13 | Reversal yang induknya belum ada, dari perangkat ACTIVE yang lulus #14a–#14c | PENDING_CAUSAL |
| 14a | Perangkat REVOKED atau STALE (kripto, jurnal, kapabilitas, dan step-up sudah lulus) | QUARANTINE (`REVOKED_OR_STALE_DEVICE`) |
| 14b | `occurred_at < prev_device_occurred_at - rollback_tolerance_micros` pada `AdmissionMode::Initial` | QUARANTINE (`CLOCK_ROLLBACK_SUSPECTED`) |
| 14c | Usia masa lalu melebihi jendela (`15 menit` untuk `StrictLww`, atau `OfflinePolicy.max_normal_age_micros` untuk `OfflinePos`); pada `PendingReprocess`, dihitung terhadap `parked_at_micros` | QUARANTINE (`OFFLINE_WINDOW_EXCEEDED`) |
| 15 | Lulus | ADMIT_LEDGER |

Urutan eksekusi: 1, 2, 3, 7, 4, 5, 6, 8, 9 (tolak negatif & masa depan > 15 menit; catat kandidat rollback/usia), 10, 11, 12, 14a, 14b, 14c, 13, 15. Nomor di tabel tidak diubah demi keterbacaan. Rekaman perangkat dicari sebelum #4, karena kunci publik perangkat berasal dari rekaman itu. Perangkat tanpa rekaman, atau dengan rekaman milik perangkat lain, ditolak UNKNOWN_DEVICE (#7) sebelum tanda tangan apa pun diverifikasi. #14 berjalan sebelum #13: perangkat REVOKED atau STALE langsung QUARANTINE tanpa melihat induk reversal. REVOKED dengan kripto rusak tetap REJECT karena #4 sampai #6 berjalan lebih dulu. (Asal: 0027, 0025)

occurred_at negatif ditolak oleh #9 sebagai CLOCK_DRIFT, apa pun nilai clock_now. Pengodean preimage tidak memeriksanya. (Asal: ADR-0008, diperjelas oleh ADR-0018) Mode ketat pada #4, #6, serta tanda tangan approver dan sertifikat berasal dari ADR-0008.

Pada pemeriksaan `#9`, `clock_now` hanya berasal dari waktu server (klien tidak pernah menentukan `clock_now`). `occurred_at < 0` serta `occurred_at > clock_now + 15 menit` (inklusif) selalu ditolak `#9` sebagai `REJECT/CLOCK_DRIFT`. Untuk arah masa lalu pada `TimePolicy::StrictLww` batas normal tetap `15 menit`, sedangkan pada `TimePolicy::OfflinePos` memakai `OfflinePolicy` per tenant (`15 menit`..`7 hari`, baku `24 jam`) tanpa batas atas `REJECT` agar transaksi *offline* berhari-hari tetap masuk karantina dan menjaga rantai perangkat. Kandidat `#14b` (`CLOCK_ROLLBACK_SUSPECTED`, saat `occurred_at < prev_device_occurred_at - rollback_tolerance_micros`) dan `#14c` (`OFFLINE_WINDOW_EXCEEDED`) dievaluasi di `#9` tetapi baru diputuskan setelah `#10`–`#12` dan `#14a`, sehingga event cacat kripto/jurnal/kapabilitas tetap di-`REJECT` dan perangkat `REVOKED`/`STALE` tetap diprioritaskan. Pada `AdmissionMode::PendingReprocess`, batas usia dihitung terhadap `parked_at_micros` dan tidak membandingkan ulang dengan `prev_device_occurred_at` baru. (Asal: `ADR-0039`, `ADR-0111`)

REJECT tidak menulis ledger, karantina, maupun pending. Delta rusak dari perangkat cabut ditolak, bukan dikarantina.

ALREADY_APPLIED bukan hasil admit(). Itu hasil worker saat event_id sudah ada (bagian 7.3). (Asal: ADR-0005)

admit() tidak menghitung kepala rantai global, tidak memilih nama akun bisnis, dan tidak percaya role yang ditulis di dalam body.

### 5.1 Reversal

body.reversal_of menandai reversal. Induk harus sudah masuk ledger dengan status `APPLIED` (bukan sekadar ada di inbox, pending, atau karantina; Asal: ADR-0031). Jurnal reversal membalik arah induk dengan amount yang sama. Tidak ada foreign key keras.

`body.reversal_of` adalah bstr 16 byte, yaitu `event_id` induk. Cacat bentuk (bukan bstr, atau panjang bukan 16) adalah MALFORMED. Tanpa `body.reversal_of`, event bukan reversal dan #13 tidak berlaku. Hanya `body.reversal_of` yang dibaca; kunci bernama sama di tempat lain tidak dikenali. (Asal: 0024)

`body.reversal_of` yang bernilai sama dengan `event_id` event itu sendiri ditolak sebagai `REJECT/MALFORMED` (menggantikan karakterisasi pending selamanya pada ADR-0024). Pemeriksaan ini berjalan pada tahap kausal setelah #14 dan sebelum pencarian induk (#13), sehingga perangkat `REVOKED` atau `STALE` tetap menghasilkan `QUARANTINE` lebih dulu dan bukti induk dari pemanggil tidak mengubah hasilnya. `event_id` dibaca dari amplop, bukan dari `body`. (Asal: 0041, 0044)

### 5.2 Step-up

Pondasi hanya mengenal mesin ini: tipe yang didaftarkan sebagai berisiko wajib membawa tanda tangan aktor kedua yang sertifikatnya berisi approve. Modul pertama yang wajib memakainya: void/refund di atas ambang (`"sale_reversal"` pada `M-1`, `ADR-0121`), diskon manual di atas ambang, ubah harga, dan penyesuaian stok. Angka ambang bukan konstanta pondasi.

Persetujuan hanya di UI, tanpa tanda tangan kedua (atau tanpa FIDO2 `userVerification = required` dari approver kedua pada `WEB_VIRTUAL_TERMINAL`), tidak sah.

Tanda tangan approver mengikuti bagian 4.8, dan approver_actor_id wajib berbeda dari actor_id. (Asal: ADR-0007)

Registri tipe menyimpan penanda step-up per tipe (tidak wajib atau wajib). Tipe tidak terdaftar tidak berisiko; penolakannya milik #3. Semua kegagalan #12 menghasilkan STEP_UP_REQUIRED. `approver_actor_id` dibaca dari amplop, tidak pernah dari `body`. Tipe yang tidak berisiko mengabaikan field approver. (Asal: 0023, 0011)

### 5.3 Mesin jurnal

Baris: entry_id, account_code [A-Z0-9_]{1,32}, DEBIT atau CREDIT, amount_minor > 0. Jika body.entries ada: minimal dua baris dan selisih debit-kredit nol. Dicek lagi oleh trigger DEFERRABLE INITIALLY DEFERRED sesuai `JournalPolicy`.

Modul mendaftarkan journal(body) dan menulis hasilnya ke payload sebelum tanda tangan. Server tidak menghitung uang.

Nama akun CASH, SALES, INVENTORY, pajak, dan diskon bukan bagian kontrak inti pondasi; modul `M-1` (`ADR-0121`) mendefinisikan penggunaan `"CASH"` dan `"SALES"` di lapisan modul.

Bentuk `body.entries` (v0.4.2): (Asal: 0019)

- `entries` adalah array CBOR berpanjang definit. Tiap elemen adalah map dengan tepat empat kunci: `entry_id` (bstr 16 byte), `account_code` (teks), `direction` (teks `DEBIT` atau `CREDIT`, huruf besar persis), `amount_minor` (integer tak bertanda).
- `account_code` diperiksa per byte: hanya `A` sampai `Z`, `0` sampai `9`, dan `_`, panjang 1 sampai 32.
- `amount_minor` lebih dari 0 dan paling besar `i64::MAX`.
- Jika `entries` ada: minimal dua baris dan maksimal **128 baris** (`MAX_JOURNAL_ENTRIES`, rentang `2..=128`, diperiksa sebelum alokasi pemeriksaan keunikan `entry_id`; `ADR-0118` Butir 1.1, `ADR-0123`), dan jumlah seluruh DEBIT sama dengan jumlah seluruh CREDIT, dihitung tanpa luapan (`i128`).
- Seluruh pelanggaran di atas, termasuk cacat bentuk baris, menghasilkan UNBALANCED di #10. Akar atau `body` yang bukan map adalah MALFORMED.
- Tanpa `entries` di `body`, #10 lolos di `admit()`; selanjutnya worker (`atago-admit`) dan basis data menegakkan `JournalPolicy` (`Required` tanpa jurnal $\rightarrow$ karantina permanen `NO_JOURNAL_ROWS` sesuai `ADR-0114`, `Forbidden` dengan jurnal $\rightarrow$ karantina permanen `UNEXPECTED_JOURNAL_ROWS` sesuai `ADR-0120`).
- Baris bersifat tertutup (tepat empat kunci). Evolusi bentuk dilakukan lewat kenaikan `schema`.
- `entry_id` ganda di dalam satu event ditolak oleh pemeriksaan #10 sebagai `REJECT/UNBALANCED` (menggantikan kelonggaran ADR-0019). `admit()` bersifat murni dan hanya memeriksa keunikan `entry_id` di dalam satu event; larangan `entry_id` yang sama pada event berbeda dalam satu tenant menjadi tanggung jawab skema (`uq_ledger_entries_tenant_entry_id`, Langkah 5; bagian 7.5) dan ditangani worker dengan karantina permanen `ENTRY_ID_COLLISION` tanpa *retry* rantai (`ADR-0114`). (Asal: 0040, 0042, 0074, `ADR-0114`)

TODO(spec): pemeriksa umum pembalikan arah jurnal reversal antar-modul di luar `M-1` (`atago-core::pos_m1` & `atago-projector`, `ADR-0121`) belum ditentukan. Batas jumlah baris `entries` (`128` baris) telah ditutup oleh `ADR-0123` (`ADR-0118` Butir 1.1). Lihat bagian 14.

### 5.4 Profil admit()

(Asal: 0036)

- Profil `Production` selalu ada. Ia memverifikasi ML-DSA-65 (#5) dan menolak tanda tangan bernilai nol.
- Profil `Foundation` hanya ada bila fitur Cargo `foundation-ed25519` aktif, dan melewati #5. Tidak ada profil bawaan; pemanggil wajib memilih.
- Build produksi tidak boleh memuat fitur `foundation-ed25519` maupun `insecure-test-seal-key`. Gerbangnya adalah `scripts/check_no_foundation.sh`, yang memverifikasi graf normal, audit manifes serta propagasi `--all-features` per anggota workspace, pemblokiran `RUSTFLAGS`/`CARGO_*_RUSTFLAGS`/`.cargo/config*`, sekering kompilasi `forbid-test-features`, serta build/clippy workspace (`ADR-0045`, `ADR-0101`, `ADR-0124`).

TODO(spec): penegakan resmi CI Langkah 7 lintas mesin belum aktif (`ADR-0045`, Bagian 14).

### 5.5 Kontrak pemanggil admit()

`admit()` murni dan mempercayai masukannya. Kebenaran hasil bergantung pada pemanggil (worker, Langkah 6). Bagian ini adalah kontrak implementasi, bukan byte. (Asal: 0017, 0021, 0027, 0030, 0031)

1. Kepala rantai perangkat adalah nilai bagian 4.6. Kepala yang keliru membuat event sah ditolak atau event palsu lolos #8.
2. `tenant_id` berasal dari sesi, dan kunci publik owner berasal dari sumber tepercaya. Keduanya keliru berarti sertifikat palsu lolos atau event sah ditolak.
3. Rekaman perangkat dicari lebih dulu dan diberikan apa adanya.
4. Untuk rekaman aktor, sertifikat aktor, dan material approver, `None` berarti "sudah dicari dan memang tidak ada". Galat pencarian database wajib ditangani pemanggil tanpa memanggil `admit()`, karena REJECT mengisi `processed_at` dan event sah tidak diproses lagi (bagian 7.3).
5. Bukti induk reversal diberikan bersama id yang dibuktikan. Bukti kosong atau untuk id lain dihitung "tidak ditemukan", sehingga hasilnya PENDING_CAUSAL, bukan REJECT. "Ditemukan" berarti induk sudah berstatus APPLIED di ledger, bukan sekadar ada di inbox, pending, atau dikarantina.

---

## 6. Vault lokal & Arsitektur Klien Multiplatform

### 6.1 Vault lokal (Klien Kelas A: Offline Vault Terminal)

Satu berkas SQLCipher per perangkat pada Klien Kelas A (`Android`, `iOS`, `Windows`, `Linux`, termasuk host desktop `atago-agent`). DEK 256-bit terbungkus. KEK = Argon2id dengan PIN sebagai *password* dan rahasia terikat perangkat sebagai *secret parameter* (Argon2 `new_with_secret`), bukan penggabungan `PIN || secret` buatan sendiri. Lima PIN gagal berturut-turut menghapus bungkus DEK. (Asal: ADR-0060, P1-B; K4-A)

**Tingkat perlindungan perangkat.** Vault mengenal dua tingkat: **perangkat keras** (`Android Keystore` `StrongBox`/`TEE`, `iOS Secure Enclave`, `Windows TPM 2.0` lewat CNG, `Linux TPM 2.0` lewat `/dev/tpmrm0`) dan **perangkat lunak** (`Windows Software Key Storage Provider` atau penyimpanan kunci OS Linux dengan izin `0600` / *kernel keyring* bila TPM tidak ada). Platform wajib melaporkan tingkat yang benar-benar didapat; laporan itu dicatat dan terlihat oleh owner tenant, bukan hanya tersimpan di log. (Asal: ADR-0060, P2-D; `ADR-0122`)

**Kebijakan per platform (Asal: `ADR-0060` P3, `ADR-0104`, `ADR-0116`, `ADR-0122`):**
- **Android dan iOS (`fail-closed`):** perangkat tanpa keystore perangkat keras ditolak.
- **Windows:** menerima tingkat perangkat lunak dengan label wajib `"perlindungan kasual"` dan pelaporan `WindowsFallbackReason` yang terlihat *owner*; *tenant* bertingkat `VaultTierPolicy::HighValue` tetap wajib perangkat keras (*fail-closed*).
- **Linux (`ADR-0122`, Keputusan `1B`):**
  - Mode *hardware* memakai **TPM 2.0** (`/dev/tpmrm0`).
  - Tanpa TPM 2.0, Linux mengizinkan tingkat perangkat lunak dengan pagar yang sama ketatnya dengan Windows: wajib Argon2id **`64 MiB`, `t=3`, `p=4`** (anti-*downgrade*), wajib memenuhi ambang RAM minimum (**`1.536 MiB` total / `256 MiB` tersedia**), wajib label **`"perlindungan kasual"`** di metadata pra-login (`vault_meta.bin`), pelaporan `LinuxFallbackReason` di `local_meta` agar terlihat oleh *owner*, izin rahasia `0600` / *kernel keyring* milik user terkait, serta **tetap *fail-closed* (wajib TPM 2.0) untuk *tenant* bertingkat `VaultTierPolicy::HighValue`**.

**Parameter Argon2id per tingkat.** Tingkat perangkat keras memakai Argon2id 19 MiB, `t=2`, `p=1`. Tingkat perangkat lunak memakai Argon2id 64 MiB, `t=3`, `p=4`, dan wajib; bila RAM perangkat di bawah ambang (`1.536 MiB` fisik total dan `256 MiB` tersedia), vault ditolak, bukan diturunkan ke parameter tingkat perangkat keras. Parameter ditulis di kepala blob sehingga vault lama tetap terbuka bila parameter dinaikkan. (Asal: ADR-0060, K2; `ADR-0104`)

**Passcode perangkat.** Wajib di iOS (syarat kelas aksesibilitas terkuat), sangat dianjurkan di Android, Windows, dan Linux; status passcode dicatat bersama tingkat perlindungan. Passcode tidak menggantikan PIN dan tidak mengubah ketahanan terhadap serangan offline. (Asal: ADR-0060, P4)

PIN tidak menandatangani event. PIN hanya membuka kunci aktor orang itu di keystore / vault. Tablet atau PC yang dipinjam tanpa PIN orang berikutnya tidak bisa menghasilkan sig_actor_ed25519.

Idle lock. Setelah menganggur 5 menit, atau saat ganti shift, proses menghapus DEK terbuka dan kunci aktor dari RAM. Penjualan berikutnya gagal sampai buka kunci lagi. Nilai 5 menit boleh diturunkan per tenant, tidak boleh dimatikan.

| Tabel lokal (SQLCipher) | Peran |
|---|---|
| local_meta | device_id, tenant_id, schema_version, kepala rantai perangkat, horizon, last_local_occurred_at, laporan perlindungan |
| local_events | Amplop tertandatangani, append-only |
| sync_outbox | PENDING, SENT, ACKED, REJECTED, SUPERSEDED, NEEDS_RECOVERY (serta `reject_code`, `superseded_by`) |
| projection_cache | Cache katalog & stok lokal hasil *full-fold* (`rebuild_projection_cache`). Boleh dihapus dan diisi ulang. Bukan sumber kebenaran. |

record_* dalam satu transaksi lokal: tulis event, geser kepala perangkat (rumus bagian 4.6), masukkan outbox, perbarui cache (via `rebuild_projection_cache`), kembali ke UI. Jaringan tidak ikut. ACKED berarti inbox sudah menerima, bukan berarti sudah masuk ledger.

---

Kebijakan perangkat dan pra-login vault diatur melalui `VaultPlatform` (`Android`, `Ios`, `Windows`, serta perluasan `Linux` pada `ADR-0122`), `ProtectionLevel` (`Hardware`, `Software`, `Unavailable`), `VaultTierPolicy` (`Standard`, `HighValue`), `WindowsFallbackReason` (serta `LinuxFallbackReason` pada `ADR-0122`), dan `DevicePasscodeStatus`, dengan ambang RAM minimum tingkat perangkat lunak `1.536 MiB` fisik total dan `256 MiB` tersedia, penolakan *anti-downgrade* KDF pada *pre-flight* sebelum `VaultGate::submit_pin`, panjang minimum PIN baru `6` byte, serta penyimpanan laporan pada berkas metadata pra-login terautentikasi `vault_meta.bin` (v1 44 byte / v2 46 byte) dan `local_meta` SQLCipher (Asal: `ADR-0060`, `ADR-0065`, `ADR-0104`, `ADR-0116`).

Penjaga jam lokal di klien (`atago-vault-sql`, `ADR-0111` A5): sebelum menandatangani event di `record_signed`, klien mengevaluasi `resolve_local_occurred_at(physical_micros, last_local_occurred_at, cert_window)`. Waktu `< 0` ditolak (`InvalidTimestamp`); bila jam lokal mundur `<= 15 menit` dibanding `local_meta.last_local_occurred_at`, klien memajukan waktu menggunakan HLC monoton `last_local_occurred_at + 1`; bila mundur `> 15 menit`, penulisan ditahan (`LocalClockSkewTooLarge`) dengan panduan netral untuk mencocokkan jam perangkat; dan bila waktu efektif di luar `[cert.not_before, cert.not_after]` (`CertValidityWindow`), penulisan ditolak (`OutsideCertificateWindow`). Nilai `last_local_occurred_at` disimpan secara atomik di `local_meta` pada transaksi yang sama dengan penulisan event. Saat merekonsiliasi balasan Jalur A (`server_now_micros`), `atago-vault-sql` memajukan `last_local_occurred_at = max(last_local_occurred_at, server_now_micros)` secara atomik (`ADR-0121`).

Pemulihan rantai pasca-`REJECT` di klien (`atago-vault-sql`, `ADR-0112`): `GuardedDb::reconcile_sync_status` menandai status `ACKED`/`REJECTED`, menelusuri rantai aktif mundur dari `local_meta.device_head`, menegakkan anti-rollback, dan ketika ada event `REJECTED` pada ekor ia menandai hilir `PENDING`/`SENT` sebagai `NEEDS_RECOVERY` sekaligus memulihkan `local_meta.device_head` dan `local_meta.last_local_occurred_at` (termasuk menghapusnya jika horizon `None`) ke horizon otoritatif server. Selama terdapat baris `NEEDS_RECOVERY` atau `REJECTED(DEVICE_CHAIN_GAP)`, `GuardedDb::record()` menolak penulisan baru (`LocalChainRecoveryRequired`) sampai baris tersebut dipulihkan lewat `resign_after_reject` (membawa `event_id` baru, memvalidasi `actor_id` dan pasangan `StepUpApproval`, serta melarang *reversal* ke induk `REJECTED`/`SUPERSEDED`) atau dibatalkan lewat `abandon_recovery_event`.

### 6.2 Kontrak UI Tipis & Keamanan Web App (Asal: `ADR-0122`)

1. **Pola *Shared Rust Core + Thin UI* (`atago-client-engine`):**
   - Seluruh logika keranjang belanja, aritmetika uang `i64` / stok `Decimal`, pembuatan jurnal modul, perancangan data cetak struk (`ReceiptViewState`), antrean sinkronisasi, dan pemulihan rantai dipusatkan di Rust (`atago-client-engine` + `atago-core`).
   - UI per platform (Kotlin/Compose & Swift/SwiftUI via `UniFFI`; Rust Desktop UI di Windows/Linux; serta Web UI) hanya mengirim *Intent* dan merender `AppViewState` / `ReceiptViewState` siap tampil, sementara adaptor *hardware* (printer thermal ESC/POS, *cash drawer*, *barcode scanner*, biometrik OS) berada di HAL tipis per OS atau `atago-agent` tanpa menyentuh `atago-core`.
   - **Eksekusi Asinkron & Sinkronisasi *Idle Lock*:** Seluruh panggilan berat ke Rust (khususnya **Argon2id** dan transaksi **SQLCipher**) wajib berjalan asinkron di luar *UI Main Thread* agar layar tetap 60–120 fps. Ketika Rust me-*zeroize* DEK dan kunci aktor pada *idle lock* 5 menit atau ganti *shift*, mesin wajib memancarkan sinyal **`SessionLocked`** agar UI langsung mengunci layar.
   - Keypad PIN di Android/iOS dilarang menahan PIN sebagai `String` *immutable* jangka panjang (gunakan buffer byte yang langsung ditimpa nol setelah dikirim ke Rust, atau kirim digit per ketukan).
2. **Mode Kasir Web Offline (`Web UI + atago-agent` lokal):**
   - Browser hanya bertindak sebagai layar penampil yang berkomunikasi dengan `atago-agent` (binary Rust ber-SQLCipher + TPM/OS Keystore sesuai Bagian 6.1 + HAL printer/scanner USB/Serial/LAN lokal) melalui saluran terautentikasi sesuai Bagian 2.1 (`Local Root CA`/*same-origin* + PNA di *loopback*, atau mTLS/`Noise_XX` di LAN toko).
   - Input PIN **wajib** dilakukan melalui dialog native OS/`atago-agent` (atau token perangkat keras), **tidak pernah** lewat `<input>` DOM atau state JavaScript.
   - Berkas statis Web UI yang disajikan secara lokal wajib terverifikasi tanda tangan Ed25519-nya (atau dilindungi *Strict CSP* + *Subresource Integrity* tanpa script pihak ketiga) beserta proteksi *origin* untuk mencegah serangan XSS dan *DNS rebinding*.
3. **Mode Kasir Web Tanpa Install (`WEB_VIRTUAL_TERMINAL` — Klien Kelas B, Keputusan `2B`):**
   - Dilarang keras menyimpan DEK, SQLCipher, kunci privat perangkat/aktor, atau antrean penjualan offline di `IndexedDB`, `localStorage`, `OPFS`, atau memori JS/WASM.
   - Wajib terhubung *online* secara penuh ke Jalur B (`atago-server`); bila jaringan terputus, antarmuka wajib langsung memblokir transaksi baru (*fail-closed*).
   - Autentikasi kasir **dan** persetujuan aksi *step-up* (dari aktor berbeda) wajib melalui **WebAuthn/FIDO2 (`userVerification = required`)** dengan sesi cookie pendek `HttpOnly; Secure; SameSite=Strict`.
   - **Alur ke Buku Besar & Auditor:** Jalur B (`atago-server`) memverifikasi *assertion* FIDO2, menyimpan bukti kriptografis FIDO2 tersebut di log sesi/audit server, lalu merakit serta menandatangani amplop Bagian 4.5 melalui **KMS-backed Virtual Terminal Signer** yang terdaftar pada `tenant_devices` dengan **`device_kind = 'WEB_VIRTUAL_TERMINAL'`** sebelum masuk ke `atago-admit` $\rightarrow$ `apply_admitted()`. `atago-auditor` memverifikasi bahwa setiap event bertipe `WEB_VIRTUAL_TERMINAL` memiliki bukti *assertion* FIDO2 yang sah dan memisahkannya secara eksplisit dari perangkat offline otonom (`OFFLINE_VAULT`), serta mode ini **dapat dinonaktifkan per *tenant*** (bawaan nonaktif untuk *tenant* `HighValue`).

---

## 7. Server, inbox, rantai, pending

### 7.1 Jalur A

atago_api_user: sesi aktif ber-`role_name = 'API'` terverifikasi lewat `atago.current_api_session()` (`atago-server::begin_api_tx`), validasi batch `<= 250` dan panjang tetap field, verifikasi kecocokan `device_id` sesi, dan `INSERT ... ON CONFLICT DO NOTHING` ke `sync_inbox` secara idempoten. Balasan status & horizon memakai `atago.read_device_horizon()` dan `atago.read_device_event_statuses()` (`ACKED`, `REJECTED(code)`, `PENDING`, `MISSING`) tanpa membuka `SELECT` langsung ke tabel ledger, perangkat, atau penolakan; tidak memanggil `admit()` dan tidak menyegel (`ADR-0112`). Transport HTTP/TLS dan dekompresi `zstd` (`1 MiB` terkompresi / `4 MiB` terdekompresi) berjalan di `crates/atago-server` (`ADR-0113`), dan respons CBOR `POST /v1/sync/ingest` serta `POST /v1/sync/status` menyertakan `server_now_micros: i64` (`CborValue::Uint(u64)`) agar klien menyelaraskan HLC (`ADR-0121`).

### 7.2 Klaim worker

sync_inbox tetap bukan uang. UPDATE hanya boleh mengubah claimed_at, claimed_by, dan processed_at. Trigger menolak ubah payload, tanda tangan, atau event_id.

Worker tanpa port mengambil paling banyak 32 baris FOR UPDATE SKIP LOCKED yang belum processed_at dan klaimnya kosong atau lebih tua dari 2 menit, berurutan `ORDER BY received_at, event_id` dengan penahanan per perangkat (`NOT EXISTS` baris lebih awal perangkat yang sama yang belum selesai; Asal: `ADR-0085`). Satu proses tidak memproses tenant yang sama secara paralel. Jika tetap bertabrakan, indeks unik yang menang.

### 7.3 Terapkan

1. Periksa baca-saja apakah `(tenant_id, event_id)` sudah tercatat di `append_only_ledger`, `pending_causal_events`, atau `quarantined_deltas` (`U1`, `ADR-0090`, `ADR-0092`); bila ada, tandai `ALREADY_APPLIED` tanpa memanggil `admit()`, segel, `apply_admitted()`, atau menulis `RejectLog`.
2. `admit()` di luar transaksi (`AdmissionMode::Initial` / `PendingReprocess`).
3. REJECT: tulis kode tolak ke `RejectLog` (`stdout`/`stderr`, tanpa payload/kunci) lebih dulu, lalu panggil `atago.record_inbox_reject(...)` untuk mencatat `(tenant_id, event_id, device_id, reject_code)` di `atago.inbox_rejections` dan mengisi `sync_inbox.processed_at` secara atomik; jangan tulis ledger atau karantina (`ADR-0085`, `ADR-0112`).
4. Selain itu: terapkan normalisasi rencana worker (`ADR-0114`, `ADR-0118`, `ADR-0120`: `ADMIT_LEDGER` `Required` tanpa baris jurnal $\rightarrow$ karantina `NO_JOURNAL_ROWS`; `ADMIT_LEDGER` `Forbidden` dengan baris jurnal $\rightarrow$ karantina `UNEXPECTED_JOURNAL_ROWS`; `PENDING_CAUSAL` penuh di atas kapasitas $\rightarrow$ karantina `PENDING_CAPACITY_EXCEEDED`), baca kepala, hitung `event_hash` dengan urutan bagian 4.3, minta segel KMS, panggil `apply_admitted()` dalam satu transaksi.
5. `unique_violation` pada `(tenant_id, prev_event_hash)`: rollback, baca kepala baru, ulang hash dan segel, maksimal 8 kali. Jika `unique_violation` terjadi karena bentrok `entry_id` antar-event (`uq_ledger_entries_tenant_entry_id`), **jangan** ulang rantai—alihkan ke karantina permanen `ENTRY_ID_COLLISION` (`ADR-0114`).
6. `event_id` sudah ada: `ALREADY_APPLIED`, kepala tidak bergeser.

### 7.4 Pending causal

Setelah event berstatus APPLIED, worker mencari pending_causal_events untuk reversal_of itu, menjalankan admit() lagi (memakai `device_prev_hash` event pending tersebut sesuai aturan K1 dan `parked_at_micros` sesuai `ADR-0111`), dan menghapus baris pending hanya di transaksi yang sama dengan sisipan ledger (kedalaman kaskade maks. `8`, `ADR-0078`).

Worker juga menyapu pending yatim di awal tiap *pass* (`SWEEP_LIMIT = 32`, jeda `2 menit`, dicatat lewat `atago.note_pending_attempt`, `ADR-0087`), mempromosikan perangkat `STALE` yang melewati horizon 90 hari menjadi `REVOKED` (`atago.expire_stale_devices_beyond_horizon`, `ADR-0118`), dan melaporkan transisi alarm `PENDING_ALARM` (`ADR-0108`) serta `STUCK_ALARM` (`ADR-0118`) ke `stderr`.

Reversal ganda (`ADR-0041`, `ADR-0074`, `ADR-0088`): reversal kedua dan berikutnya untuk satu induk yang sama dalam satu tenant tidak boleh membalik jurnal dua kali. Reversal kedua ditolak ledger oleh `uq_ledger_single_reversal_per_parent`, lalu worker mengarahkannya ke karantina dengan alasan `DUPLICATE_REVERSAL`, bukan `REJECT`, agar rantai perangkat tidak terputus. `DUPLICATE_REVERSAL` adalah alasan karantina milik worker dan skema—bukan `RejectCode` baru pada enum tertutup `admit()`—dan pembacaan `reversal_of` di worker memakai fungsi `atago-core`.

### 7.5 Skema yang mengunci

Skema v0.3.2 tetap: server_seal_keys, sync_inbox, tenant_chain_heads, append_only_ledger, ledger_entries, quarantined_deltas, pending_causal_events, trigger induk, trigger immutability, trigger saldo, dan apply_admitted().

Tambahan v0.4.0–v0.4.7:

- sync_inbox.claimed_at, sync_inbox.claimed_by.
- sync_inbox juga menyimpan sig_actor_ed25519 dan, bila ada, sig_approver_ed25519 plus approver_actor_id.
- tenant_devices: PK (tenant_id, device_id), ed25519_pub, mldsa65_pub (wajib di produksi untuk perangkat Kelas A), status, last_seen_at, revoked_at, lease_expires_at, `device_head_hash` (`bytea`, 32 byte), serta `last_accepted_occurred_at` (`bigint NULL`).
- actors: PK (tenant_id, actor_id), ed25519_pub, status (`ACTIVE`/`SUSPENDED`/`REVOKED`). Privat aktor tidak pernah masuk database.
- capability_certs: sertifikat yang payload dan tanda tangan owner-nya disimpan append-only. admit() memverifikasi ulang, tidak percaya status cache semata.
- capability_cert_revocations (`ADR-0117`, migrasi `0017`): daftar pencabutan sertifikat sebelum `not_after` (`PK (tenant_id, cert_id)`, FK komposit ke `capability_certs` dan `actors`, *append-only* dengan *trigger* mutasi dan `FORCE ROW LEVEL SECURITY`; `GRANT SELECT` khusus `atago_admit` dan `atago_auditor`).
- sessions: session_id, tenant_id, device_id, actor_id, expires_at, revoked_at, lane_b_frozen_at.
- projection_offsets: checkpoint replay.
- `atago.projected_events` (`ADR-0121`, migrasi `0020`): `PK (tenant_id, event_id)`, `event_type`, `status` (`ACTIVE` | `REVERSED`), `reversed_by_event_id`, `projected_at`; dijaga *trigger* `enforce_projected_event_transition()` (menolak `DELETE`, mengunci kolom identitas, dan hanya mengizinkan transisi `ACTIVE -> REVERSED`) serta `FORCE ROW LEVEL SECURITY` (`SELECT, INSERT, UPDATE` untuk `atago_projector`; `SELECT` untuk `atago_owner_reader` & `atago_auditor`).
- current_tenant() SECURITY DEFINER: dari app.current_session_id, hanya sesi yang belum dicabut dan belum kedaluwarsa.
- Policy: USING (tenant_id = current_tenant()) dan WITH CHECK yang sama, pada tabel tenant, dengan FORCE ROW LEVEL SECURITY.

`apply_admitted()` tetap menolak segel yang panjangnya bukan 64, kunci segel nonaktif, perangkat di luar tenant, sesi tenant tidak cocok (`p_tenant_id IS DISTINCT FROM atago.current_tenant()`, `ADR-0109`), dan keputusan yang tidak dikenal. Idempoten pada `event_id`. Hak `EXECUTE` hanya untuk `atago_admit`. Pada migrasi `0019` (`ADR-0120`), tanda tangannya diperbarui menjadi **15 parameter** (menambahkan `p_journal_policy text DEFAULT 'REQUIRED'`).

Role basis data non-superuser (`NOSUPERUSER NOCREATEDB NOCREATEROLE`): `atago_migrator` (bukan runtime), `atago_rls_resolver`, `atago_auth_user`, `atago_api_user` (hanya insert inbox & baca status lewat prosedur `0015`), `atago_admit` (hanya execute prosedur), `atago_auditor` (hanya select), `atago_cashier_reader`, `atago_owner_reader` (`ADR-0073`), dan **`atago_projector`** (`ADR-0120`, migrasi `0019`: `USAGE` skema, `EXECUTE current_tenant()`, `SELECT` pada `append_only_ledger`, `ledger_entries`, `quarantine_resolutions`, serta `SELECT, INSERT, UPDATE` pada `projection_offsets`, `cashier_catalog_projections`, `item_cost_projections`, dan `projected_events`; tanpa hak `DELETE` maupun tulis ke ledger).

Skema pondasi & modul M-1 (**diimplementasikan** melalui migrasi `db/migrations/0001..0020.sql` dan ekstensi C `db/ext/atago_ed25519`).

- Kepala rantai perangkat di sisi server: `atago.tenant_devices.device_head_hash` (`bytea`, 32 byte, default 32 byte nol). `apply_admitted()` memperbaruinya pada cabang `ADMIT_LEDGER`, `PENDING_CAUSAL`, dan `QUARANTINE` (`0010`), kecuali `p_new_device_head IS NULL` saat pemrosesan ulang pending (`0011`) atau pelepasan karantina `release_quarantined_to_ledger()` (`0014`).
- Kebijakan jurnal & saldo double-entry (`ADR-0120`, `0019`): `atago.append_only_ledger` memuat kolom `journal_policy text NOT NULL DEFAULT 'REQUIRED'` (`REQUIRED` | `FORBIDDEN`), dan *trigger* `enforce_ledger_double_entry_balance()` mewajibkan minimal 2 baris seimbang untuk `REQUIRED` serta tepat 0 baris untuk `FORBIDDEN`.
- Keunikan `entry_id` antar-event: `uq_ledger_entries_tenant_entry_id UNIQUE (tenant_id, entry_id)` pada `atago.ledger_entries`, terpisah nama dan definisinya dari `uq_append_only_ledger_tenant_prev_hash UNIQUE (tenant_id, prev_event_hash)`.
- Reversal tunggal dan karantina: `uq_ledger_single_reversal_per_parent` pada `atago.append_only_ledger`; `atago.quarantined_deltas` memuat `quarantine_reason` dengan 8 nilai sah (`REVOKED_OR_STALE_DEVICE`, `DUPLICATE_REVERSAL`, `CLOCK_ROLLBACK_SUSPECTED`, `OFFLINE_WINDOW_EXCEEDED`, `ENTRY_ID_COLLISION`, `NO_JOURNAL_ROWS`, `PENDING_CAPACITY_EXCEEDED`, `UNEXPECTED_JOURNAL_ROWS`), `reversal_of`, dan indeks `idx_quarantined_deltas_tenant_reversal_of` (`0007`, `0014`, `0016`, `0018`, `0019`).
- Pemisahan proyeksi kasir dan harga pokok (bagian 8.2, `0009`, `0019`, `0020`): `atago.cashier_catalog_projections` (`item_id`, `sku` *nullable*, `item_name` *nullable*, `selling_price_minor` *nullable*, `stock_qty`, `is_active`, `oversell_flag`, serta kolom *watermark* `<atribut>_hlc_us` dan `<atribut>_event_id` `BYTEA(16)`) serta *view* kasir `atago.v_active_cashier_catalog` (`WITH (security_invoker = true)`, menyaring baris lengkap dan `is_active = true`, `GRANT SELECT` untuk `atago_cashier_reader`, `atago_owner_reader`, `atago_auditor`) tidak memuat harga pokok, margin, atau payout. `atago.item_cost_projections` (`cost_price_minor`, `margin_minor`, `payout_minor`) hanya dapat dibaca `atago_owner_reader` dan `atago_auditor` (serta ditulis `atago_projector`); sesi kasir tidak punya `SELECT` sama sekali pada tabel ini.

### Ringkasan migrasi worker & pemulihan (0010–0020)

- **`0010`–`0014` (`ADR-0083`, `ADR-0078`, `ADR-0087`, `ADR-0109`, `ADR-0111`):** kepala perangkat pada pending/karantina (`0010`), `p_new_device_head` nullable untuk *reprocess* (`0011`), `last_attempt_at_us` + `atago.note_pending_attempt` (`0012`), cek eksplisit `p_tenant_id = atago.current_tenant()` di gerbang `apply_admitted()` (`0013`), serta jendela offline, `last_accepted_occurred_at`, `quarantine_resolutions`, dan `atago.release_quarantined_to_ledger()` bertanda tangan *owner* (`ATAGO_QUARANTINE_RELEASE_V1:`, `0014`).
- **`0015` (`ADR-0112`):** `atago.inbox_rejections`, `atago.record_inbox_reject`, `atago.current_api_session()`, `atago.read_device_horizon`, dan `atago.read_device_event_statuses`.
- **`0016` (`ADR-0114`):** karantina permanen `ENTRY_ID_COLLISION` dan `NO_JOURNAL_ROWS`.
- **`0017` (`ADR-0117`):** `atago.capability_cert_revocations` & penegakan `actors.status`.
- **`0018` (`ADR-0118` Butir 1.2):** `PENDING_CAPACITY_EXCEEDED`, batas SQL `10.000` pending per tenant, dan `atago.expire_stale_devices_beyond_horizon` (90 hari).
- **`0019` (`ADR-0120`):** `JournalPolicy`, `apply_admitted()` 15 parameter, `UNEXPECTED_JOURNAL_ROWS`, kolom *watermark* LWW & atribut *nullable* proyeksi, serta hak `atago_projector`.
- **`0020` (`ADR-0121`):** `atago.projected_events` (*trigger* transisi `ACTIVE -> REVERSED` & RLS) dan *view* `atago.v_active_cashier_catalog`.

---

## 8. Orang, laporan, dan produksi

### 8.1 Daur perangkat dan aktor

| Aksi | Akibat |
|---|---|
| Enroll perangkat (Kelas A) | Publik Ed25519 + ML-DSA-65 perangkat di `tenant_devices` (`device_kind = 'OFFLINE_VAULT'`). Privat tetap di keystore. |
| Registrasi terminal web (`WEB_VIRTUAL_TERMINAL`, Kelas B) | Terdaftar dengan `device_kind = 'WEB_VIRTUAL_TERMINAL'` + kunci publik *KMS-backed Virtual Terminal Signer* + bukti FIDO2 wajib pada audit; ditolak untuk *tenant* `HighValue` & dapat dinonaktifkan *owner*. |
| Enroll aktor | Publik aktor (atau kredensial WebAuthn/Passkey untuk akses Jalur B Web). PIN/biometrik mengikat kunci itu ke orang tersebut. |
| Heartbeat atau batch | last_seen_at, lease + 30 hari, status ACTIVE jika tidak REVOKED. |
| Lease lewat | Job membuat STALE (dan >90 hari dipromosikan ke `REVOKED` oleh `0018`). Bukan kasir. |
| Cabut | revoked_at, crypto-shred saat perangkat berikutnya terbuka, delta sah berikutnya dikarantina. |

Sertifikat kapabilitas baru atau pencabutan hak adalah event jalur B. Kasir tidak bisa memperluas haknya sendiri.

"Privat tetap di keystore" berlaku berbeda menurut tingkat perlindungan (bagian 6). Pada tingkat perangkat keras (Android TEE/StrongBox, iOS Secure Enclave, Windows/Linux TPM 2.0), privat tidak dapat diekspor. Pada tingkat perangkat lunak (Windows tanpa TPM, atau Linux tanpa TPM), "keystore" berarti *Software Key Storage Provider* atau kunci lokal terizin OS `0600`/*kernel keyring*: privat tidak diekspor lewat API, tetapi dapat diekstrak oleh penyerang dengan hak administrator/root atau akses disk. Vault pada tingkat ini diberi label `"perlindungan kasual"` dan tidak menjamin kerahasiaan terhadap penyerang offline yang memegang berkas vault beserta disk perangkat. (Asal: `ADR-0060`, P2-D, P3; `ADR-0122`)

Tambahan v0.4.2–v0.4.7:

- Enrollment perangkat Kelas A wajib menolak kunci ML-DSA-65 yang degenerate (bagian `t1` semua nol). Penjaga di verifikasi (bagian 4.10) tidak cukup, dan kunci hanya masuk `tenant_devices` lewat enrollment jalur B. (Asal: 0035)
- Status perangkat yang dipakai #14 adalah status saat ini pada rekaman yang diberikan pemanggil, bukan status pada `occurred_at`. Delta sah berikutnya dari perangkat REVOKED atau STALE dikarantina, tidak menjadi pending. (Asal: 0025, 0027)
- Status aktor (`actors.status`: `ACTIVE`/`SUSPENDED`/`REVOKED`) dan pencabutan sertifikat sebelum `not_after` (`capability_cert_revocations`) yang dipakai `#11`/`#12` dan pelepasan karantina adalah keadaan saat ini ketika worker memproses event (`ADR-0117`).

### 8.2 Harga pokok

Bukan filter di UI. Role PostgreSQL yang dipakai sesi kasir (`atago_cashier_reader`) tidak memiliki SELECT pada tabel atau view yang memuat harga pokok, margin, atau payout (`atago.item_cost_projections`), dan untuk daftar barang aktif hanya membaca `atago.v_active_cashier_catalog`. Laporan owner memakai role baca lain (`atago_owner_reader`). Proyeksi kasir dan proyeksi owner adalah dua konsumen, bukan satu tabel yang disembunyikan di handler.

### 8.3 Jika server produksi dikuasai

| Kontrol | Apa yang dicegah | Apa yang tidak dicegah |
|---|---|---|
| KMS/HSM, kunci tidak bisa diekspor | Menyalin privat segel dari disk atau env | Pemanggilan Sign oleh identitas worker yang sudah diambil alih |
| Auditor (`atago-auditor`) mengulang tanda tangan perangkat dan rantai | Segel tanpa perangkat yang sah, rantai putus | Tidak berguna jika prosesnya dimatikan dan tidak ada saksi luar; untuk `device_kind = 'WEB_VIRTUAL_TERMINAL'` wajib memverifikasi kecocokan bukti *assertion* FIDO2 server + tanda tangan KMS Virtual Terminal (`ADR-0122`) |
| WORM di akun lain | Menulis ulang head_event_hash yang sudah dijangkarkan | Memperpanjang rantai dengan segel KMS yang masih bisa diminta |
| Migrator hanya selama CI | DDL dari kredensial yang menetap di server | Superuser Postgres, yang tetap di luar model ancaman |

WORM: tiap jam dan saat tutup buku, salin tenant_id || head_event_hash ke objek write-once di akun yang tidak bisa dihapus oleh root server aplikasi. Jangkar yang berhenti bertambah adalah sinyal, bukan fitur kasir.

DDoS tidak ditangani di Rust. Origin hanya menerima trafik dari reverse proxy. Di depan proxy ada CDN atau Shield dan rate limit. Kasir Kelas A tetap menjual dari vault bila origin tidak terjangkau.

Notifikasi ke ponsel owner (void, selisih, perangkat baru) adalah modul operasi. Ia tidak menjadi syarat sahnya admit().

---

## 9. Uji yang mengunci

CI profil foundation gagal jika salah satu butir gagal. UI tidak ikut.

Vektor emas satu event, termasuk actor_id dan kedua tanda tangan Ed25519, disimpan di repo. Byte preimage dan byte event_hash wajib cocok dengan bagian 4.

| Kasus | Hasil |
|---|---|
| Amplop sah, kapabilitas cukup, jurnal seimbang | ADMIT_LEDGER |
| Satu bit payload berubah | BAD_DEVICE_SIG atau BAD_ACTOR_SIG |
| role = Owner di body, sertifikat tetap kasir | FORBIDDEN_CAPABILITY |
| Void berisiko tanpa approver | STEP_UP_REQUIRED |
| Drift > 15 menit ke masa depan (atau masa lalu mode `StrictLww`) | CLOCK_DRIFT |
| Event offline lama (`OfflinePos`) melewati jendela atau jam mundur melebihi toleransi | QUARANTINE (`OFFLINE_WINDOW_EXCEEDED` / `CLOCK_ROLLBACK_SUSPECTED`) |
| Pelepasan karantina usia/*rollback* bertanda tangan *owner* bersegel `ADMIT_LEDGER` | ADMIT_LEDGER, `device_head_hash` tetap |
| Debit tidak sama kredit, atau amount 0 | UNBALANCED |
| Reversal sebelum induk | PENDING_CAUSAL, lalu masuk setelah induk |
| REVOKED dan kripto sah | QUARANTINE |
| REVOKED dan kripto rusak | REJECT, bukan karantina |
| Dua genesis atau dua anak untuk satu induk | yang kedua gagal; retry tidak membuat fork |
| Replay event_id | ALREADY_APPLIED |
| atago_api_user atau atago_admit insert mentah ke ledger | ditolak |
| Segel salah | ditolak, nol baris |
| Sesi kasir membaca kolom harga pokok | ditolak atau nol kolom |
| Idle 5 menit | record gagal sampai buka kunci |
| Dua worker, satu tenant | satu rantai dari genesis |
| Jam dimajukan 16 menit (arah masa depan atau batas `StrictLww`) (Asal: 0039, ADR-0111) | ditolak `CLOCK_DRIFT`, kepala tidak bergerak |

atago-sim memakai seed deterministik untuk kombinasi di atas, termasuk dua perangkat offline, reversal yang mendahului sale, dan perangkat STALE.

### 9.1 Vektor emas

| Vektor | Isi | Status |
|---|---|---|
| 001 | Satu event genesis (bagian 4.1 sampai 4.3, 4.5) | Dikunci. `docs/vektor-emas-001.md` |
| 002 | Event kedua, memakai rumus kepala perangkat bagian 4.6 | Dikunci. Diuji oleh `crates/atago-core/tests/golden_vector_002.rs` dan `golden_vector_002_event.rs`. Tidak ada berkas `docs/`; byte-nya hanya terbaca lewat uji. Wajib tetap lolos mode ketat (ADR-0008). (Asal: 0004-device-chain-head-k14.md) |
| 003 | Byte sertifikat kapabilitas (bagian 4.7) | Dikunci. `docs/vektor-emas-003.md`. (Asal: 0021) |
| 004 | Event step-up, sertifikat aktor dan approver (bagian 4.8, 5.2) | Dikunci. `docs/vektor-emas-004.md`. (Asal: 0023) |

Vektor emas bersifat immutable. Perbaiki kode, bukan vektornya.

### 9.2 Dibuktikan pada langkah

Pembuktian 17 skenario dibagi menurut langkah pembangunan, karena `admit()` murni dan tidak punya database, worker, atau vault. Tidak ada skenario yang dihapus atau dilonggarkan. Sebuah langkah tidak boleh ditandai Selesai selama skenario yang diserahkan kepadanya belum hijau. (Asal: 0032)

| # | Kasus | Dibuktikan pada |
|---|---|---|
| 1 | Amplop sah | Langkah 2 |
| 2 | Satu bit payload berubah | Langkah 2 |
| 3 | role = Owner di body | Langkah 2 |
| 4 | Void berisiko tanpa approver | Langkah 2 |
| 5 | Drift 15 menit + 1 µs | Langkah 2 |
| 6 | Debit tidak sama kredit, atau amount 0 | Langkah 2 |
| 7 | Reversal sebelum induk | Langkah 2 |
| 8 | REVOKED dan kripto sah | Langkah 2 |
| 9 | REVOKED dan kripto rusak | Langkah 2 |
| 10 | Dua genesis atau dua anak untuk satu induk | Langkah 5 (skema; **terbukti**) dan 6 (retry; **terbukti**) |
| 11 | Replay event_id | Langkah 6 (**terbukti**) |
| 12 | Insert mentah ke ledger | Langkah 5 (**terbukti**) |
| 13 | Segel salah | Langkah 5 (**terbukti**) |
| 14 | Sesi kasir membaca harga pokok | Langkah 5 (**terbukti**) |
| 15 | Idle 5 menit | Langkah 4 (**terbukti**) |
| 16 | Dua worker, satu tenant | Langkah 6 (**terbukti**) dan Langkah 7 (**terbukti**) |
| 17 | Jam dimajukan 16 menit (arah masa depan / batas `StrictLww`) (Asal: 0039, ADR-0111) | Langkah 2 (ditolak), Langkah 6 (kepala tidak bergerak); skenario tambahan karantina usia/rollback, `PENDING_CAUSAL` memakai `parked_at`, dan pelepasan bersegel terbukti di ADR-0111 |

Skenario ekstensi `18`–`21` (`ADR-0111`, `ADR-0114`, `ADR-0112`, dan `ADR-0117`) serta `22`–`24` (`ADR-0135` Fase 10A) turut dibuktikan di `atago-sim` (Langkah 7 / Fase 10A).

---

## 10. Threat model ringkas

| Ancaman | Hasil |
|---|---|
| Delta palsu lewat API | Mati di admit() |
| Password role API | Paling jauh mengotori inbox |
| Password role admit tanpa hak KMS | apply_admitted() menolak |
| Password role projector | Paling jauh merusak tabel proyeksi; ledger immutable & ditolak WRITE |
| Dump database | Tidak ada privat segel dan tidak ada privat aktor |
| Worker admit diambil alih dan KMS masih bisa Sign | Bisa menyegel, tidak bisa memalsukan tanda tangan perangkat atau aktor Kelas A. Auditor dan WORM menjadi saksi. |
| PIN kasir diberikan atau tablet terbuka | Idle lock membatasi jendela. Aksi berisiko tetap butuh aktor kedua. Penjualan biasa selama sesi terbuka adalah batas yang diterima. |
| Kasir mengirim ubah harga atau stok | FORBIDDEN_CAPABILITY |
| Serangan XSS / DOM di browser pada Web Kasir + `atago-agent` | PIN berada di dialog native OS/`atago-agent`, UI lokal bertanda tangan Ed25519 + CSP ketat, DEK/ML-DSA tidak keluar dari proses Rust lokal (`ADR-0122`). |
| Koneksi putus pada `WEB_VIRTUAL_TERMINAL` | Fail-closed: browser dilarang menjual/mengantre secara offline; butuh FIDO2 `userVerification = required` & ditandai terpisah di audit (`ADR-0122`). |
| Superuser Postgres | Di luar model, sama seperti PostgreSQL pada umumnya |
| DDoS origin | Kasir Kelas A offline tetap jalan. Origin tidak diekspos. |

---

## 11. ADR

Tabel ini dipertahankan sebagai ringkasan ADR inti v0.4.0 (diperbarui pada `ADR 001` untuk v0.4.7). Nomor di sini adalah nomor arsitektur SAD, berbeda dari nomor berkas di `docs/adr/`.

| ADR | Keputusan |
|---|---|
| 001 | Satu `atago-core` untuk server, worker, proyektor, auditor, simulator, dan seluruh klien multiplatform (Android, iOS, Windows, Linux, serta verifikasi *read-only* Web WASM; diperbarui dari Flutter pada `ADR-0122`). |
| 002 | LAN dan Merkle-bucket menyusul, memakai preimage yang sama, dengan horizon agar perangkat STALE tidak menyisipkan delta usang. |
| 003 | DEK terbungkus keystore + Argon2id, wipe 5 PIN, cabut mengarah ke karantina bukan buang diam-diam. |
| 004 | Role terpisah, FORCE RLS, event_id idempoten, reversal tanpa FK keras, lease 30 hari. |
| 005 | Tanpa advisory lock. Unik (tenant_id, prev_event_hash), genesis 32 nol, retry hash + segel. |
| 006 | Ed25519 + ML-DSA-65 atas preimage yang sama. ML-DSA wajib di produksi (perangkat Kelas A). Batch 250 dan zstd. |
| 007 | atago-sim adalah gerbang CI. |
| 008 | Tiga kemampuan. HMAC di tabel ditolak. ML-DSA tidak diverifikasi di dalam SQL. |
| 009 | actor_id dan kunci aktor ada di preimage lewat payload dan sig_actor_ed25519. Kapabilitas dari sertifikat owner, dicek di admit(). |
| 010 | Tipe berisiko butuh tanda tangan approver. Idle lock menghapus kunci dari RAM. Ambang nominal milik modul. |
| 011 | Produksi menandatangani segel di KMS/HSM. WORM di akun lain. Migrator tidak menetap. |
| 012 | DDoS dan origin firewall ada di edge, tidak di crate Rust. |

### 11.1 Keputusan implementasi

Dirujuk dengan nama berkas di `docs/adr/`, bukan dengan nomor SAD di atas, supaya satu nomor tidak punya dua makna. **Diratifikasi** berarti isinya sudah menjadi kalimat SAD di bagian yang disebut; **Hanya ADR** berarti detail implementasi yang cukup tinggal di ADR; **Belum** berarti belum diratifikasi atau masih memiliki butir terbuka di bagian 14.

| Berkas | Isi | Masuk ke bagian | Status |
|---|---|---|---|
| `0001-adopt-vektor-emas-001-fixture-decisions.md` | Keputusan fixture K1 sampai K14 diikuti apa adanya | 4.1 sampai 4.3, 4.5 | Diratifikasi (v0.4.1) |
| `0002-minimal-deterministic-cbor-encoder.md` | Encoder CBOR minimal buatan sendiri | 4.1 | Diratifikasi (v0.4.1) |
| `0003-crypto-dependencies.md` | blake3 dan ed25519-dalek | 4.3, 4.9 | Diratifikasi (v0.4.1) |
| `0004-device-chain-head-k14.md` | Kepala rantai perangkat dan peresmian K8 | 4.2, 4.6 | Diratifikasi (v0.4.1) |
| `0005-admit-decision-enum.md` | Enum Decision, 10 kode REJECT, string decision pada segel | 4.4, 5 | Diratifikasi (v0.4.1) |
| `0006-capability-certificate-bytes.md` | Byte sertifikat kapabilitas, sertifikat mentah masuk admit() | 4.7, 5 | Diratifikasi (v0.4.1) |
| `0007-approver-signature-preimage.md` | Tanda tangan approver, approver berbeda dari aktor | 4.8, 5.2 | Diratifikasi (v0.4.1) |
| `0008-close-todo-spec-negative-time-and-ed25519-mode.md` | Ed25519 mode ketat, occurred_at negatif | 4.9, 5 | Diratifikasi (v0.4.1) |
| `0009-cbor-text-list.md` | Daftar teks pada encoder CBOR | 4.1 | Diratifikasi |
| `0010-strict-cbor-decoder-by-reencoding.md` | Pembaca CBOR ketat: kode ulang dan bandingkan | 4.1 | Diratifikasi |
| `0011-payload-shape-rules.md` | Akar tertutup tiga kunci, kunci terlarang di body | 4.1, 5.2 | Diratifikasi |
| `0012-payload-error-mapping.md` | Pemetaan galat decoder ke MALFORMED | tidak ada | Hanya ADR |
| `0013-type-registry.md` | Registri tipe sebagai masukan admit(); schema tak didukung menjadi UNKNOWN_TYPE | 5 | Diratifikasi |
| `0014-device-signature-check.md` | #4: kunci tidak valid dan tanda tangan salah menjadi BAD_DEVICE_SIG | 5 (#4) | Diratifikasi |
| `0015-actor-signature-check.md` | #6: kunci tidak valid dan tanda tangan salah menjadi BAD_ACTOR_SIG | 5 (#6) | Diratifikasi |
| `0016-known-device-check.md` | #7: rekaman milik perangkat lain menjadi UNKNOWN_DEVICE | 5 (#7) | Diratifikasi |
| `0017-device-chain-check.md` | #8: bandingkan device_prev_hash dengan kepala dari pemanggil | 5 (#8), 5.5 | Diratifikasi |
| `0018-clock-drift-check.md` | #9: dua arah, batas inklusif, negatif selalu CLOCK_DRIFT (diperjelas lewat `ADR-0111`) | 5 (#9), 14 | Diratifikasi sebagian (`ADR-0111`) |
| `0019-journal-entries-shape.md` | Bentuk body.entries dan pemeriksaan #10 | 5.3 | Diratifikasi |
| `0020-cbor-map-list.md` | Daftar map pada encoder dan pembaca | 4.1 | Diratifikasi |
| `0021-capability-check.md` | #11: pemetaan tipe ke aksi, bentuk sertifikat, tenant_id dari sesi | 4.7, 5 | Diratifikasi |
| `0022-approve-action-name-collision.md` | Tabrakan nama aksi approve dengan nama tipe | 4.7, 5.2, 14 | Diratifikasi (v0.4.5, lewat `ADR-0106`) |
| `0023-step-up-policy-and-check.md` | Penanda step-up di registri dan pemeriksaan #12 | 5.2 | Diratifikasi |
| `0024-reversal-parent-check.md` | body.reversal_of bstr 16 byte dan pemeriksaan #13 | 5.1 | Diratifikasi |
| `0025-device-status-quarantine.md` | #14: status saat ini | 5, 8.1 | Diratifikasi |
| `0026-admit-assembly-stages.md` | Perakitan admit() bertahap | tidak ada | Hanya ADR |
| `0027-admit-order-device-lookup-and-quarantine.md` | Urutan eksekusi: rekaman perangkat sebelum #4, #14 sebelum #13 | 5 | Diratifikasi |
| `0028-admit-device-stage.md` | Tahap perangkat: Shaped membawa event | tidak ada | Hanya ADR |
| `0029-admit-occurred-at-and-actor-record.md` | occurred_at dibawa Shaped; rekaman aktor mengikat kunci (`actors.status` ditutup `ADR-0117`) | 5, 14 | Sebagian terbuka (`TODO(spec)` aktor tak dikenal) |
| `0030-admit-authorize-stage.md` | Tahap #9 sampai #12; masukan tidak ada gagal tertutup | 5.5 | Diratifikasi |
| `0031-admit-decide-stage-and-public-admit.md` | Tahap D, ParentEvidence, arti "ditemukan" | 5.5 | Diratifikasi |
| `0032-section9-split-across-steps.md` | 17 skenario dibagi per langkah | 9.2 | Diratifikasi |
| `0033-admit-robustness-and-determinism.md` | Uji ketahanan, determinisme, sidik jari Foundation | tidak ada | Hanya ADR |
| `0034-mldsa-library.md` | Pustaka ml-dsa 0.1.2, verifikasi saja | 4.10 (butir 6) | Hanya ADR |
| `0035-mldsa-check-5.md` | Byte kontrak ML-DSA-65 dan penjaga kunci degenerate | 4.10, 8.1 | Diratifikasi |
| `0036-admit-calls-check-5-and-profile.md` | admit() memanggil #5; AdmitProfile; gerbang produksi | 5, 5.4 | Diratifikasi |
| `0037-admit-production-corpus-fingerprint.md` | Sidik jari korpus Production | tidak ada | Hanya ADR |
| `0038-reconcile-sad-v0-4-2.md` | Rekonsiliasi SAD v0.4.2 dengan ADR 0009 sampai 0037 | tidak ada | Hanya ADR |
| `0039-offline-events-vs-clock-drift.md` | Arah kebijakan event offline lama ke karantina; mode normal #9 tetap 15 menit | 4.7, 5 (#9), 9, 14 | Diratifikasi dan diimplementasikan (`ADR-0111`) |
| `0040-duplicate-entry-id.md` | `entry_id` ganda intra-event `UNBALANCED`; unik antar-event di skema dan larangan *retry* di worker | 5.3, 7.3, 7.5, 14 | Diratifikasi & diimplementasikan (`ADR-0042`, `ADR-0074`, `ADR-0088`, `ADR-0114`) |
| `0041-duplicate-and-self-reversal.md` | Reversal ke diri sendiri `MALFORMED`; reversal ganda dikarantina `DUPLICATE_REVERSAL` | 5.1, 7.4, 7.5, 14 | Diratifikasi & diimplementasikan (`ADR-0044`, `ADR-0074`, `ADR-0088`) |
| `0042-implement-duplicate-entry-id-check.md` | Implementasi penolakan `entry_id` ganda dalam satu event | 5.3 | Hanya ADR |
| `0044-self-reversal-implementation.md` | Implementasi penolakan reversal ke diri sendiri | 5.1 | Hanya ADR |
| `0051-step2-done-criteria-and-production-readiness.md` | Pemisahan Langkah 2 dari kesiapan produksi `admit()` (Langkah 7) dan klausul pembuka-kembali | 12 | Diratifikasi |
| `0060-vault-key-specification.md` | Spesifikasi kunci vault: Argon2id, DEK terbungkus, rahasia terikat perangkat | 6, 8.1, 14 | Diratifikasi & diimplementasikan (`ADR-0065`, `ADR-0104`, `ADR-0116`) |
| `0073-server-schema-decisions.md` | Verifikasi segel lewat ekstensi C `atago_ed25519` (`libsodium`), role runtime non-superuser, `FORCE ROW LEVEL SECURITY` | 2, 4.4, 7.5 | Diratifikasi (v0.4.4) |
| `0074-langkah-5-schema-and-rls-decisions.md` | Kepala perangkat di `tenant_devices`, keunikan `entry_id`, indeks reversal tunggal, isolasi HPP | 7.3, 7.4, 7.5, 8.2, 14 | Diratifikasi (v0.4.4) |
| `0075`–`0097`, `0099`–`0110` | Konsolidasi Langkah 4 & Langkah 6 (worker, OpenBao Transit lokal, TLS PostgreSQL/OpenBao, `approve`, alarm pending) | 0.0b, 6, 7, 14 | Diratifikasi (v0.4.5) |
| `0098-decision-pending-kms-owner-key-retention.md` | Kebijakan KMS segel server & retensi log audit S3 min. 5 tahun | 2, 4.4, 8.3 | Diterima via OpenBao lokal (`ADR-0102`); verifikasi KMS cloud & hukum retensi terbuka |
| `0111-offline-window-quarantine-and-release.md` | Jendela offline, karantina usia/rollback, pelepasan karantina bersegel, penjaga jam lokal klien (Paket A) | 4.7, 5, 6, 7.4, 7.5, 9, 14 | Diratifikasi (v0.4.5) |
| `0112-post-reject-device-chain-recovery.md` | Pemulihan rantai perangkat pasca-`REJECT`, protokol Jalur A, `inbox_rejections`, vault klien (Paket B) | 6, 7.1, 7.3, 7.5, 14 | Diratifikasi (v0.4.5) |
| `0113`–`0116` | Transport HTTP/TLS/`zstd` Jalur A (`0113`), karantina `ENTRY_ID_COLLISION`/`NO_JOURNAL_ROWS` (`0114`), `atago-sim` (`0115`), `VaultTierPolicy` & `WindowsFallbackReason` (`0116`) | 6, 7.1, 7.3, 7.5, 9.2, 12, 14 | Diratifikasi (v0.4.7) |
| `0117-actor-status-and-certificate-revocation.md` | Penegakan `actors.status` dan tabel *append-only* `capability_cert_revocations` (`#11`, `#12`, dan pelepasan karantina) | 5, 7.5, 8.1, 9.2, 14 | Diratifikasi (v0.4.5) |
| `0118-size-limits-and-worker-guards.md` | Butir 1.2: kapasitas *pending* `10.000`/tenant, promosi `STALE -> REVOKED` 90 hari, `STUCK_ALARM` (migrasi `0018`); Butir 1.1: batas ukuran inti (diimplementasikan di `ADR-0123`) | 4.1, 4.7, 5.3, 7.4, 7.5, 14 | Diratifikasi & diimplementasikan (Butir 1.2 v0.4.6; Butir 1.1 via `ADR-0123`) |
| `0119-crdt-projection-convergence-rules.md` | Kontrak reduksi proyeksi CRDT (*Pure CmRDT*) & enam penutup celah | 3.1, 5, 6, 7.1, 7.5, 8.2, 12, 13, 14 | Diratifikasi (v0.4.6) |
| `0120-journal-policy-and-projection-schema.md` | `JournalPolicy` (`Required`/`Forbidden`), trigger saldo per kebijakan, `apply_admitted()` 15 parameter, `UNEXPECTED_JOURNAL_ROWS`, *watermark* LWW proyeksi, dan *role* `atago_projector` (migrasi `0019`) | 3.1, 5, 7.3, 7.5, 8.2, 14 | Diratifikasi (v0.4.7) |
| `0121-pos-m1-sale-reversal-and-stock-projector.md` | Modul POS pertama `M-1` (`"sale"`, `"sale_reversal"`, `QTY_SCALE = 10_000`), *crate* `atago-projector`, migrasi `0020` (`projected_events`, `v_active_cashier_catalog`), `server_now_micros`, & `rebuild_projection_cache` | 2, 3.1, 5.2, 5.3, 6, 7.1, 7.5, 8.2, 12 | Diratifikasi (v0.4.7) |
| `0122-multiplatform-thin-ui-and-web-cashier-security.md` | Perluasan Lapis 1 ke 5 platform (*Shared Rust Core* `atago-client-engine` + *Thin UI*), kebijakan Linux tanpa TPM (`1B`), mode Web Kasir `atago-agent` & `WEB_VIRTUAL_TERMINAL` (`2B` via *KMS Virtual Terminal Signer* + FIDO2 witness), *non-blocking* UI/HAL/`ReceiptViewState`, serta spesifikasi enkripsi lalu lintas data sensitif | 1, 2, 2.1, 3, 4.11, 6, 8.1, 8.3, 10, 11, 12, 13, 14 | Diratifikasi (v0.4.7) |
| `0124-harden-no-foundation-and-cargo-deny-gates.md` | Sekering `forbid-test-features` (`--all-features`), blokir `RUSTFLAGS`/`.cargo/config*`, audit manifes & graf `--all-features`, kunci kebijakan `deny.toml`, serta uji `multiple-versions`/`wildcards`/`unknown-git` | 5.4, 12, 14 | Diratifikasi (Fase 8C) |
| `0123-implement-core-size-limits-adr-0118-1-1.md` | Penutupan `ADR-0118` Butir 1.1: 7 batas ukuran & kedalaman inti (`65.536` B payload, `16` sarang, `256` elemen CBOR, `128` baris `entries`, `4.096` B sertifikat pra-tanda-tangan, `64` aksi / `64` B nama aksi) | 4.1, 4.7, 5.3, 12, 14 | Diimplementasikan (Fase 8B) |
| `0134-causal-stability-epoch-compaction-and-formal-verification.md` | Causal stability monoton, koordinat ganda `occurred_at_us`/`server_seq`, TTL karantina 90h absolut, & TLA+/Kani terbatas | 3.2, 7.2–7.4, 12, 13 | Diterima (Fase 9D) |
| `0135-fase10a-catalog-lww-cost-isolation-and-quarantine-closure.md` | Katalog & harga `StrictLww`, isolasi HPP `item_cost_projections`, pemeriksa reversal umum luar `M-1`, `QuarantineDismissCommand`, & pelepasan `REVOKED_OR_STALE_DEVICE` | 3.1, 5.1, 5.2, 7.4, 7.5, 8.2, 9.2, 12, 14 | Diterima (Fase 10A) |

---
## 12. Urutan membangun

1. Vektor emas bagian 4, termasuk hash dengan urutan payload lalu occurred_at. **Selesai.**
2. admit() bagian 5 dan uji bagian 9. **Selesai** (sempat dibuka kembali secara terkendali sesuai `ADR-0051` butir 4 untuk `ADR-0111`, `ADR-0117`, `ADR-0118` Butir 1.2, serta `ADR-0118` Butir 1.1 via `ADR-0123`).
3. Mesin jurnal tanpa bagan akun. **Selesai.**
4. Vault, kunci aktor, idle lock, tanpa HTTP. **Selesai** (`ADR-0104`, `ADR-0116`; jembatan native keystore/TPM terikat ke proyek klien platform).
5. Migrasi skema bagian 7 plus uji role dan uji harga pokok. **Selesai** (ADR-0073, ADR-0074; `db/migrations/0001..0009.sql`).
6. Worker, KMS (atau kunci uji), retry, pending. **Berjalan** (inti fungsional & OpenBao Transit lokal selesai sampai `ADR-0120`; menunggu penutupan resmi pemilik terkait verifikasi KMS cloud `ADR-0098` & kebijakan NTP/log audit).
7. atago-sim hijau. **Selesai** (`ADR-0115`, `ADR-0117`; `21` skenario hijau + determinisme `--seed`).
   - *Kesiapan produksi `admit()` (`2-P`):* **Berjalan** (perluasan `check_no_foundation.sh` `--all-features`/`RUSTFLAGS` & pengetatan `cargo-deny` selesai pada `ADR-0124`; tersisa target `cargo-fuzz` `#4`–`#15`, penegakan CI Langkah 7 lintas mesin, dan penolakan ML-DSA *degenerate* di Jalur B).

Setelah langkah 7, modul pertama yang sah adalah satu event jual dan satu reversal (**`M-1`**, sudah diimplementasikan pada `ADR-0121` commit `d53dcc7`). Bukan aplikasi POS lengkap.

**Urutan prioritas lanjutan pasca-`M-1` Tahap 1 (`ADR-0122`):**
1. **Penutupan Pondasi & Server Inti:** (a) uji negatif PostgreSQL `0020` (**Selesai**, Fase 8A), `ADR-0118` Butir 1.1 batas ukuran CBOR/entries/cert (**Selesai**, `ADR-0123` / Fase 8B), dan gerbang `2-P` CI (Fase 8C/9C); (b) *endpoint* **Jalur B** di `atago-server` (auth, perangkat, sertifikat, rilis karantina, `device_kind` + *FIDO2 witness* untuk `WEB_VIRTUAL_TERMINAL`) + `atago-auditor` + penutup KMS cloud (`ADR-0098`); (b2) **Fase 9D (`ADR-0134`, pra-10A):** (`9D-1`) `TLA+` (`AdmitConcurrency.tla`, `CausalStabilityCompaction.tla`) + `Kani` fungsi murni (`atago-core`, `pncounter`, *counter* `ADR-0055/0059/0065`); (`9D-2`) `projection_epoch_checkpoints` (`NO_RAW_LEDGER_DELETE`, `frontier_us` monoton, koordinat ganda `occurred_at_us`/`server_seq`, TTL 90h absolut sejak `occurred_at_us`), verifikasi silang `atago-auditor`, & *rebuild* klien; dan (c) modul Katalog/Harga **`StrictLww`** + `item_cost_projections`.
2. **Inti Klien Terpusat:** Perluasan `VaultPlatform::Linux` (`1B`) di `atago-core`/`atago-vault-platform` serta pembangunan *crate* **`atago-client-engine`** (termasuk `AppViewState`, `ReceiptViewState`, dan sinyal `SessionLocked`).
3. **Klien Multiplatform Bertahap (satu target per siklus):** UI tipis pertama (**Android** Kotlin/Compose + `UniFFI` `atago-ffi`, atau **Desktop/Web** via Rust UI / `atago-agent`), diikuti platform desktop & **iOS** SwiftUI berikutnya, lalu **Web Backoffice** & `WEB_VIRTUAL_TERMINAL` (`atago-wasm` *read-only* + FIDO2).
4. **Sidecar AI Terisolasi (`atago-neuro v0`, Fase `13A`–`13C`, pasca-`10C`/`11A`):** (`13A`) Pure Rust Tier-0 + `SymbolicCritic` (`qty_scaled = 10_000`) + `neuro_episodic_memory` terenkripsi di SQLCipher + *eval harness* (`0 MB` ML); (`13B`) sensor OS/ML Kit koordinat `(x, y)` + pra-proses `< 2 MB` + kompilator konteks epoch (`ADR-0134`) + *fail-open* kasir `0 ms` + pratinjau `DraftTicket` 1-ketuk; (`13C`) SLM opsional *gated* RAM (`~1B Q4_K_M` / `1.5B` `>= 6 GB` di bawah *Single-Slot FSM*), OTA `BLAKE3/Ed25519` anti-rollback, QLoRA tersaring `SymbolicCritic`, & Cloud Escalation `Kelas B` (*allowlist PII*, ekstrak baris mentah, dedup `BLAKE3`, kuota *tenant*).

Pondasi selesai bila, tanpa layar: preimage cocok dengan vektor emas, admit() satu-satunya aturan, uang hanya bergerak lewat prosedur bersegel, fork tidak bisa ditulis, role API tidak menyentuh ledger, kasir tidak membaca harga pokok, dan simulator hijau.

Pemisahan Langkah 2 dan kesiapan produksi `admit()` (Asal: 0051): Langkah 2 mencakup fungsi murni `admit()` pada bagian 5 dan pembuktian skenario yang diserahkan kepadanya pada bagian 9, dan dapat dinyatakan selesai pada profil uji dan produksi setelah gerbang mesin serta vektor emas lulus. Syarat kesiapan produksi `admit()` yang membutuhkan infrastruktur luar `atago-core` (seperti *fuzzing*, pembanding independen `ml-dsa`, `cargo-deny`, penolakan kunci ML-DSA-65 *degenerate* saat *enrollment* jalur B, perluasan gerbang build produksi ke seluruh *workspace*, dan keseragaman antar-mesin) dipisahkan dari Langkah 2 dan ditegakkan pada Langkah 7 / CI.

---

## 13. Aturan repo (CLAUDE.md)

- Uang tidak boleh float. Stok decimal / NUMERIC(18,4).
- Jangan menyalin aturan admit() ke handler Axum.
- Jangan menyimpan privat segel atau privat aktor di tabel, migrasi, atau env produksi.
- Jangan memakai pg_advisory_xact_lock.
- Jangan UPDATE/DELETE ledger atau ledger_entries (dan jangan DELETE `projected_events`).
- Jangan menghapus, meng-`UPDATE`, atau me-`TRUNCATE` baris `append_only_ledger`, `ledger_entries`, atau `projected_events` saat *projection epoch compaction* (`ADR-0134`: `NO_RAW_LEDGER_DELETE`); arsip WORM S3 butuh ADR terpisah + verifikasi `atago-auditor`.
- Jangan memberi atago_api_user atau sesi kasir hak tulis ledger, atau hak SELECT harga pokok.
- Setiap migrasi wajib lulus uji role. Setiap ubah atago-core wajib lulus atago-sim.
- Modul tidak boleh menambah preimage, algoritma hash, atau jalan tulis selain apply_admitted().
- **Aturan Klien Tipis & Web (`ADR-0122`):** UI platform apa pun (Kotlin, Swift, Rust UI, TS/JS) dilarang menghitung uang/stok maupun menyusun isi total struk (`ReceiptViewState` berasal dari Rust), dilarang memanggil Argon2id/SQLCipher di *UI Main Thread*, wajib langsung mengunci layar saat menerima `SessionLocked`, dan dilarang menahan PIN sebagai `String` *immutable* atau state JS/DOM. Browser murni dilarang menyimpan DEK, SQLCipher, kunci privat perangkat/aktor, atau antrean penjualan offline di `IndexedDB`/`localStorage`/`OPFS`/WASM. `WEB_VIRTUAL_TERMINAL` wajib memakai FIDO2 `userVerification = required`, wajib *fail-closed* saat offline, diproses lewat *KMS Virtual Terminal Signer* (`device_kind = 'WEB_VIRTUAL_TERMINAL'`), dan diaudit beserta bukti FIDO2-nya.
- **Aturan Enkripsi Lalu Lintas & Higiene Log (`Bagian 2.1`, `ADR-0122`):** Produksi dilarang keras membuka lalu lintas polos (`http://`, `ws://`, `--db-ssl-mode disable` di luar *loopback*/*Unix domain socket* dev lokal, atau lalu lintas LAN toko tanpa mTLS/`Noise_XX`). Klien Kelas A wajib menegakkan SPKI *pinning* dan Web wajib TLS 1.3 + HSTS; *loopback* `atago-agent` memakai *Local Root CA*/*same-origin* + PNA + token *pairing*. PIN, DEK, kunci privat, token sesi, dan *payload* transaksi dilarang keras dicatat ke `RejectLog`, `RoundLogger`, `stdout`, atau `stderr`.

---

## 14. Belum diputuskan

Daftar ini sengaja dibiarkan terbuka. Setiap butir ditandai `TODO(spec)` di kode dan tidak boleh ditebak.

| Butir | Keterangan |
|---|---|
| Event offline lama dan #9 | **Ditutup** (`ADR-0111` Paket A, `ADR-0112` Paket B, `ADR-0117`): seluruh butir `#1`–`#12` sudah diimplementasikan dan diratifikasi. (Asal: `0018`, `0021`, `0039`, `ADR-0111`, `ADR-0112`, `ADR-0117`) |
| Aktor tak dikenal | Status aktor (`actors.status`: `ACTIVE`/`SUSPENDED`/`REVOKED`) telah **ditutup oleh `ADR-0117`**. Masih `TODO(spec)`: kode tolak khusus untuk rekaman aktor yang sama sekali tidak ada di `actors` (saat ini masih `BAD_ACTOR_SIG` pada `#6`). (Asal: `0029`, `ADR-0117`) |
| Pencabutan sertifikat | **Ditutup oleh `ADR-0117`** (migrasi `0017`). (Asal: `ADR-0006`, `0021`, `ADR-0117`) |
| Reversal | **Ditutup oleh `ADR-0135` (Fase 10A)** atas pemeriksa pembalikan arah jurnal umum luar `M-1` (`verify_general_reversal_journal`) dan peninjauan `DUPLICATE_REVERSAL` melalui `QuarantineDismissCommand` bertanda tangan *owner* (`DISMISSED`); penegakan ganda antar-batch ditopang `uq_ledger_single_reversal_per_parent` & karantina deterministik. (Asal: 0024, 0041, 0044, 0074, `ADR-0121`, `ADR-0135`) |
| Pending dan karantina | **Ditutup oleh `ADR-0135` (Fase 10A)**: seluruh alur pending/karantina (`ADR-0078`, `0087`, `0108`, `0111`, `0114`, `0118`, `0120`, `0134` TTL 90h absolut) serta pelepasan `REVOKED_OR_STALE_DEVICE` apabila perangkat kembali `ACTIVE` di dalam batas TTL 90 hari telah diimplementasikan. (Asal: `0024`, `0025`, `0027`, `0031`, `0078`, `0087`, `0108`, `ADR-0111`, `ADR-0114`, `ADR-0118`, `ADR-0120`, `ADR-0134`, `ADR-0135`) |
| `entry_id` ganda | **Ditutup** (`ADR-0042` intra-event `UNBALANCED`; `ADR-0074` unik skema; `ADR-0088` tanpa retry; `ADR-0114` karantina permanen `ENTRY_ID_COLLISION`). (Asal: `0019`, `0040`, `0042`, `0074`, `0088`, `ADR-0114`) |
| Batas ukuran (`ADR-0118` Butir 1.1) | **Ditutup oleh `ADR-0123`** (Fase 8B): payload CBOR maks. `65.536` byte, kedalaman sarang CBOR maks. `16`, elemen koleksi CBOR maks. `256`, baris `entries` maks. `128` (`2..=128`), sertifikat kapabilitas maks. `4.096` byte (diperiksa sebelum tanda tangan *owner*), daftar `actions` maks. `64`, panjang nama aksi maks. `64` byte UTF-8. (Asal: 0010, 0019, 0020, 0021, 0033, `ADR-0118`, `ADR-0123`) |
| Tipe non-step-up dengan field approver | **Ditutup oleh `ADR-0135` (Fase 10A)**: secara resmi diabaikan pada tipe `StepUpPolicy::NotRequired`; kunci approver tidak diverifikasi dan tidak menolak jika sama dengan aktor. (Asal: 0023, `ADR-0135`) |
| Pemulihan perangkat setelah REJECT | **Ditutup** oleh `ADR-0112` (Paket B, migrasi `0015`) dan `ADR-0113` (transport HTTP/TLS & `zstd` pada `atago-server`). |
| Kunci ML-DSA-65 di klien | Penyimpanan benih 32-byte terbungkus DEK vault dan penandatanganan *hedged* pure FIPS 204 sudah diimplementasikan (`ADR-0093`). Adapter kunci perangkat keras masih `TODO(spec)` menunggu dukungan keystore pasca-kuantum platform. (Asal: 0034, 0093) |
| Syarat produksi `admit()` (`2-P`) | Perluasan `check_no_foundation.sh` (`--all-features`/`RUSTFLAGS`) dan pengetatan/uji `cargo-deny` telah **ditutup oleh `ADR-0124`**. Tersisa: `cargo-fuzz` target `#4`–`#15` & lari panjang, penegakan CI Langkah 7 lintas mesin (determinisme, `cargo-deny`), serta penolakan ML-DSA-65 *degenerate* pada endpoint *enrollment* Jalur B. (Asal: 0034, 0035, 0036, 0037, 0045, 0046, 0050, `ADR-0124`) |
| KMS cloud & retensi log audit (`ADR-0098`) | Verifikasi langsung dengan KMS cloud produksi (AWS/GCP KMS selain OpenBao lokal), kebijakan sinkronisasi `chrony`/NTP produksi, dan konfirmasi hukum retensi log kode tolak S3 min. 5 tahun. |
| Sumber kunci owner, pemilihan sertifikat, dan sesi worker | Pembacaan daftar `(tenant_id, session_id)` berurutan dari konfigurasi (`ADR-0097`) dan pemuatan kunci publik owner dari berkas *read-only* (`ADR-0099`) telah ditetapkan. Masih `TODO(spec)`: aturan pemilihan sertifikat bila 1 aktor memiliki >1 sertifikat, serta rotasi & sumber DB kunci owner. (Asal: 0021, 0030, 0073, 0082, 0097, 0099) |
| Jalur B, Auditor, & Modul Lanjutan | Endpoint Jalur B di `atago-server` (auth, sesi, enroll/cabut perangkat & aktor, sertifikat, rilis karantina, migrasi `device_kind` + bukti *FIDO2 witness* + KMS *Virtual Terminal Signer* untuk `WEB_VIRTUAL_TERMINAL`, QRIS/VA, payout, tutup buku), crate `atago-auditor` + jangkar WORM, modul katalog/harga `StrictLww` + `item_cost_projections`, uji negatif/RLS `0020`, serta sinkronisasi LAN & Merkle-bucket. (Asal: `ADR-0120`, `ADR-0121`, `ADR-0122`) |
| Vektor Emas 002 | Tidak punya berkas di `docs/`; byte-nya hanya hidup di uji. Penulisan berkas dokumentasi bersifat opsional dan harus disalin dari skrip dan uji yang ada. |
| Vault & Klien Multiplatform | Implementasi adapter native & HAL hardware (Android Keystore Kotlin, iOS Secure Enclave Swift, Windows CNG/TPM di host Windows 11, Linux TPM 2.0 & software fallback `1B`), crate `atago-client-engine`/`atago-ffi`/`atago-wasm`/`atago-agent` (*Local Root CA*/PNA), serta kebijakan `WebAuthn` `WEB_VIRTUAL_TERMINAL` (`2B`). (Asal: `ADR-0104`, `ADR-0116`, `ADR-0122`) |
