# System Architecture Document (SAD): AtaGO Platform

> **Catatan (ADR-0065, 2026-11-21):** P5 (keystore gagal bukan PIN salah) dijawab oleh ADR-0065 (diimplementasikan dan diverifikasi, 2026-11-21). Byte blob, AAD, Vektor Emas 005, dan admit() tidak berubah.

**Versi dokumen:** 0.4.6 (terintegrasi, berdiri sendiri)
**Menggantikan:** SAD v0.4.3 sebagai acuan arsitektur tunggal. Berkas `docs/SAD-v0.4.3.md` dan `docs/SAD-v0.4.2.md` tidak diubah dan dipertahankan sebagai riwayat.
**Status:** Berlaku. Meratifikasi `ADR-0073`–`ADR-0074` (Langkah 5 selesai), konsolidasi `ADR-0110` (Langkah 4 & 6), `ADR-0111` (Paket A: jendela *offline*, karantina usia/*rollback*, pelepasan karantina bersegel, serta penjaga jam lokal klien), dan `ADR-0112` (Paket B: pemulihan rantai perangkat pasca-`REJECT`, protokol Jalur A, serta pemulihan vault klien). Dokumen ini memuat seluruh isi v0.4.3–v0.4.4 dan dapat dibaca tanpa merujuk berkas lain.
**Terakhir diperbarui:** 29 November 2026 (Meratifikasi `ADR-0118` dan `ADR-0119`)

Dokumen ini adalah satu-satunya sumber arsitektur. Modul POS (layar kasir, katalog, diskon, shift, QRIS, bagan akun toko, laporan bisnis) tidak didefinisikan di sini. Modul nanti hanya menambah event_type, isi body, dan template jurnal.

Setiap kalimat yang baru di v0.4.3 dan v0.4.4 ditandai `(Asal: <berkas ADR>)` supaya bisa ditelusuri ke `docs/adr/`.

---

## 0. Perubahan

### 0.0 Apa yang berubah dari v0.4.5

Dokumen ini menurunkan `docs/SAD-v0.4.5.md` dengan meratifikasi `ADR-0118` (batas ukuran, kapasitas *pending* `10.000`/tenant, promosi `STALE -> REVOKED` 90 hari, migrasi `0018`) serta `ADR-0119` (kontrak reduksi proyeksi CRDT *Pure CmRDT* dan enam penutup celah pada lapisan baca server/klien sebelum modul POS pertama `M-1`, tanpa mengubah kontrak biner Bagian 4 maupun pemeriksaan `#1`–`#15` pada `admit()` Bagian 5):

1. `JournalPolicy` (`Required` vs `Forbidden`) pada `TypeRegistry` dan pekerja; *event* `Forbidden` dengan `body.entries` masuk karantina permanen `UNEXPECTED_JOURNAL_ROWS` (migrasi `0019`).
2. Kolom *watermark* LWW per atribut (`sku`, `item_name`, `selling_price_minor`, `is_active` beserta `_hlc_us` & `_event_id`) serta `oversell_flag` di `atago.cashier_catalog_projections` (migrasi `0019`) dengan *tie-breaking* `(occurred_at, event_id)`.
3. Larangan kuantitas independen pada *body* *event* *reversal*; proyektor menurunkan inversi stok dari *event* induk ($-\Delta \text{qty}$) dan klien menyalin `entries` induk dengan menukar `DEBIT` $\leftrightarrow$ `CREDIT`.
4. Penyertaan `server_now_micros: i64` pada respons Jalur A (`/v1/sync/ingest`, `/v1/sync/status`) dan Jalur B agar `atago-vault-sql` memajukan `local_meta.last_local_occurred_at` secara atomik (penangkal *clock-skew poisoning* `+15 menit`).
5. Rekonstruksi atomik `rebuild_projection_cache` di SQLCipher klien (*deterministic full-fold* dari *snapshot* server + *event* lokal `{ACKED, PENDING, SENT}`), mengecualikan `REJECTED`, `SUPERSEDED`, `NEEDS_RECOVERY`, dan *event* karantina sebelum rilis *owner*.
6. *Role* runtime non-superuser khusus proyektor `atago_projector` (`NOSUPERUSER NOCREATEDB NOCREATEROLE`, migrasi `0019`) di bawah `FORCE ROW LEVEL SECURITY`.


### 0.0 Apa yang berubah dari v0.4.4

Dokumen ini menurunkan langsung `docs/SAD-v0.4.4.md` dengan mengonsolidasikan keputusan Langkah 4 dan Langkah 6 (`ADR-0075` s.d. `ADR-0110` serta revisi Bagian 7.3 `U1`–`U5`) tanpa mengubah kontrak byte, canonical CBOR, preimage hash, maupun urutan pemeriksaan `#1`–`#15` (Asal: `ADR-0110`):

- **Pencadangan nama aksi `approve` (`Bagian 4.7`, `5.2`, `14`):** `TypeRegistry::register_with_policy` menolak nama tipe yang sama persis (peka huruf besar-kecil) dengan `approve` (`DomainError::ReservedEventType`), sehingga event bertipe `approve` ditolak `#3` sebagai `UNKNOWN_TYPE` (Asal: `ADR-0022`, `ADR-0106`).
- **Perlindungan kunci ML-DSA-65 klien (`Bagian 4.10`, `14`):** benih 32-byte dibungkus DEK vault memakai XChaCha20-Poly1035 (`MldsaSeedBlob`, 73 byte, AAD `device_id`) dengan penandatanganan *hedged* pure FIPS 204 (`SoftwareMldsa65DeviceSigner`); adapter perangkat keras tetap menunggu dukungan keystore platform (Asal: `ADR-0034`, `ADR-0093`).
- **Kebijakan perangkat dan pra-login vault (`Bagian 6`, `8.1`, `14`):** penetapan nilai enum `VaultPlatform`, `ProtectionLevel`, `DevicePasscodeStatus`, ambang RAM minimum tingkat perangkat lunak (`1.536 MiB` fisik total dan `256 MiB` tersedia), penolakan *anti-downgrade* KDF pada tahap *pre-flight* sebelum `VaultGate::submit_pin`, panjang minimum PIN baru `6` byte, serta metadata pra-login terautentikasi `vault_meta.bin` (44 byte) (Asal: `ADR-0060`, `ADR-0065`, `ADR-0104`).
- **Kontrak klaim, idempotensi, dan logging worker (`Bagian 7.2`, `7.3` — `U1`, `U2`, `U3`, `entry_id`):** klaim berurutan per perangkat dengan penahanan saat ada baris macet (`U3`); pemeriksaan baca-saja `ALREADY_APPLIED` pada ledger, pending, dan karantina sebelum `admit()` (`U1`); penulisan kode tolak ke `stdout` sebelum mengisi `processed_at` (`U2`); serta status terimplementasi untuk larangan *retry* rantai pada `EntryIdCollision` (Asal: `ADR-0080`, `ADR-0085`, `ADR-0088`, `ADR-0090`, `ADR-0092`).
- **Pemrosesan ulang kausal, sapuan yatim, alarm pending, dan migrasi `0010`–`0013` (`Bagian 7.4`, `7.5` — `U4`):** pembaruan `device_head_hash` untuk cabang `PENDING_CAUSAL` dan `QUARANTINE` ketika `ROW_COUNT = 1` (`0010`), `p_new_device_head` nullable khusus *reprocess* (`0011`), `last_attempt_at_us` dan `atago.note_pending_attempt` (`0012`), validasi gerbang `p_tenant_id = atago.current_tenant()` di `apply_admitted()` (`0013`), sapuan hingga `32` pending yatim dengan jeda 2 menit, dan alarm peringatan ke `stderr` per tenant saat transisi status `Normal` <-> `Alarm` (Asal: `ADR-0078`, `ADR-0083`, `ADR-0087`, `ADR-0108`, `ADR-0109`).
- **Konfigurasi sesi dan kunci owner worker (`Bagian 14` — `U5`):** worker memproses daftar `(tenant_id, session_id)` secara berurutan dari konfigurasi dan memuat kunci publik owner dari berkas konfigurasi *read-only* saat mulai dengan perilaku gagal-tertutup (Asal: `ADR-0097`, `ADR-0099`).
- **Jendela *offline*, karantina usia/*rollback*, pelepasan karantina bersegel, dan penjaga jam lokal klien (`Bagian 4.7`, `5`, `6`, `7.3`–`7.5`, `9`, `14`):** `TimePolicy` (`StrictLww`/`OfflinePos`), `OfflinePolicy` (`15 menit`..`7 hari`, baku `24 jam`; toleransi mundur `0`..`15 menit`, baku `60 detik`), `AdmissionMode` (`Initial`/`PendingReprocess`), urutan `#14a`/`#14b`/`#14c` dan `AdmitOutcome` tanpa mengubah enum tertutup `Decision`, perintah rilis karantina bertanda tangan Ed25519 *owner* (`ATAGO_QUARANTINE_RELEASE_V1:`), migrasi `0014` (`quarantine_resolutions`, `last_accepted_occurred_at`, `atago.release_quarantined_to_ledger()`), serta penjaga HLC dan jendela sertifikat di `atago-vault-sql`. Seluruh kontrak byte Bagian 4 dan segel `ATAGO_ADMIT_SEAL_V1:` tidak berubah (Asal: `ADR-0039`, `ADR-0111`).
- **Pemulihan rantai perangkat pasca-`REJECT` & protokol Jalur A (`Bagian 6`, `7.1`, `7.3`, `7.5`, `14`):** `RejectCode::from_name`, migrasi `0015` (`atago.inbox_rejections`, `atago.record_inbox_reject`, `atago.current_api_session`, `atago.read_device_horizon`, `atago.read_device_event_statuses`), pencatatan atomik `REJECT` di `atago-admit`, crate baru `atago-server` (lapisan DB Jalur A untuk `atago_api_user`; transport HTTP/TLS dan dekompresi `zstd` dipisahkan ke ADR pembuka dependensi jaringan), serta `reconcile_sync_status`, blokir `record()`, `resign_after_reject`, `abandon_recovery_event`, dan pemulihan `last_local_occurred_at` HLC di `atago-vault-sql` (Asal: `ADR-0112`).

### 0.1 Apa yang berubah dari v0.4.3

v0.4.4 meratifikasi `ADR-0073` dan `ADR-0074` di `docs/adr/` (Langkah 5 selesai). Preimage, urutan field, panjang field, rumus hash, dan seluruh pemeriksaan `admit()` pada bagian 4 dan 5 tidak berubah. Seluruh isi v0.4.3 dipertahankan di bawah ini.

1. Bagian 2: PostgreSQL 18+ (lingkungan target 18.6) dan penegasan bahwa worker meminta KMS menandatangani preimage segel utuh. (Asal: 0073)
2. Bagian 4.4: verifikasi segel di PostgreSQL 18+ memakai ekstensi C minimal `atago_ed25519` (`crypto_sign_verify_detached` pada `libsodium`), bukan `pgsodium`. Worker mengirim preimage utuh ke KMS/HSM. (Asal: 0073)
3. Bagian 5.3, 7.3, 7.4, dan 7.5: keunikan `entry_id` antar-event, indeks reversal tunggal, dan alasan karantina `DUPLICATE_REVERSAL` berubah dari "menunggu Langkah 5" menjadi **diimplementasikan di skema**. Perilaku worker tetap **diputuskan, belum diimplementasikan** (Langkah 6). (Asal: 0040, 0041, 0074)
4. Bagian 7.5: penyimpanan kepala rantai perangkat di sisi server, pemisahan tabel proyeksi kasir dan harga pokok, serta role baca kasir dan owner. (Asal: 0004, 0073, 0074)
5. Bagian 9.2: skenario 10 (sisi skema), 12, 13, dan 14 sudah dibuktikan pada Langkah 5. (Asal: 0073, 0074)
6. Bagian 11.1: `ADR-0073` dan `ADR-0074` berstatus Diratifikasi. (Asal: 0073, 0074)
7. Bagian 12: Langkah 5 selesai.
8. Bagian 14: butir "Skema v0.3.2" dihapus, butir `Reversal` dan `entry_id ganda` dipersempit, dan dua butir terbuka baru dicatat dari pembacaan skema untuk Langkah 6 (kepala perangkat untuk `PENDING_CAUSAL`/`QUARANTINE`; sumber kunci owner, pemilihan sertifikat, dan sesi worker).

### 0.2 Apa yang berubah dari v0.4.2

v0.4.3 meratifikasi keputusan yang tercatat pada `ADR-0039`, `ADR-0040`, `ADR-0041`, `ADR-0044`, dan `ADR-0051` di `docs/adr/`. Tidak ada aturan baru di luar berkas ADR tersebut. Preimage, urutan field, panjang field, dan rumus hash pada bagian 4.2 sampai 4.6 tidak berubah. Butir yang sudah diputuskan secara kebijakan tetapi belum masuk kode atau skema ditandai eksplisit sebagai **diputuskan, belum diimplementasikan**.

1. Bagian 4.7: penyelarasan penjelasan masa berlaku sertifikat terhadap `occurred_at` dengan arah kebijakan pengalihan event offline lama ke karantina (**diputuskan, belum diimplementasikan**). (Asal: 0039)
2. Bagian 5 (baris #9 dan catatan): kualifikasi mode normal untuk batas drift 15 menit dan arah kebijakan pengalihan event offline lama ke karantina (**diputuskan, belum diimplementasikan**). (Asal: 0039)
3. Bagian 5.1: `body.reversal_of` yang sama dengan `event_id` event itu sendiri ditolak sebagai `REJECT/MALFORMED`, diperiksa setelah #14 dan sebelum #13. (Asal: 0041, 0044)
4. Bagian 5.3: `entry_id` ganda di dalam satu event ditolak pemeriksaan #10 sebagai `REJECT/UNBALANCED`. (Asal: 0040, 0042)
5. Bagian 7.3, 7.4, dan 7.5: kontrak larangan *retry* rantai pada worker untuk galat keunikan `entry_id` antar-event dalam satu tenant (**diputuskan, belum diimplementasikan**), serta karantina `DUPLICATE_REVERSAL` untuk reversal ganda atas satu induk (**diputuskan, belum diimplementasikan**). (Asal: 0040, 0041)
6. Bagian 9 dan 9.2 (baris 17): penegasan bahwa hasil ditolak berlaku pada mode normal. (Asal: 0039)
7. Bagian 11.1: diperluas sampai `ADR-0044` dan `ADR-0051` dengan status ratifikasi. (Asal: 0044, 0051)
8. Bagian 12: catatan pemisahan Langkah 2 (`admit()` bagian 5 dan uji bagian 9) dari kesiapan produksi `admit()` yang ditegakkan pada Langkah 7, beserta klausul pembuka-kembali. (Asal: 0051)
9. Bagian 14: pembaruan butir terbuka `Event offline lama dan #9`, `Reversal`, dan `entry_id ganda`. Butir yang masih terbuka tetap `TODO(spec)` dan tidak ditulis sebagai aturan. (Asal: 0039, 0040, 0041, 0044)
10. Bagian 6, 8.1, 11.1, dan 14: spesifikasi vault (P1-B, P2-D, P3, P4, K2 per tingkat perlindungan, K3-A) diratifikasi dari `ADR-0060` dengan status **diputuskan, belum diimplementasikan**; P5 tetap terbuka. (Asal: 0060)

Belum diratifikasi (tetap di Bagian 14): ADR-0018 (perilaku #9 dua arah), ADR-0022 (nama aksi `approve`), ADR-0029 (aktor tak dikenal).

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

Belum diratifikasi (tetap di Bagian 14): ADR-0018 (perilaku #9 dua arah), ADR-0022 (nama aksi `approve`), ADR-0029 (aktor tak dikenal).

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

### 0.4 Apa yang berubah dari v0.3.2 (teks v0.4.0, tidak diubah)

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

1. Eksekusi lokal 0 ms. Jual, void yang sudah diotorisasi secara lokal, dan cetak struk tidak menunggu jaringan, termasuk setelah boot dingin.
2. Dua jalur. Jalur A: CRDT, HLC, eventual consistency. Jalur B: RPC ACID untuk sesi, perangkat, sertifikat kapabilitas, pembayaran digital, payout, dan tutup buku. Auditor boleh membekukan jalur B tanpa menghentikan penerimaan inbox.
3. Tiga kemampuan. atago_api_user hanya menulis sync_inbox. atago_core::admit() memutuskan tanpa SQL. atago_admit menulis hanya lewat SECURITY DEFINER apply_admitted(), setelah segel Ed25519.
4. Buku besar immutable. Koreksi adalah reversal. Uang BIGINT/i64. Stok NUMERIC(18,4). Saldo jurnal nol per event_id saat COMMIT.
5. Anti-fork struktural. prev_event_hash bytea NOT NULL, genesis 32 byte nol, UNIQUE (tenant_id, prev_event_hash), induk wajib ada. tenant_chain_heads hanya penunjuk. Tabrakan diulang, bukan dikunci advisory.
6. Multi-tenant. FORCE ROW LEVEL SECURITY. Tenant diambil dari sesi, bukan dari body klien.
7. Orang dan perangkat terpisah. Perangkat punya kunci hardware. Orang punya kunci aktor yang terbuka hanya setelah PIN atau biometrik. Jabatan tidak dipercaya dari payload yang ditandatangani sendiri.
8. Uji deterministik. atago-sim wajib hijau sebelum kode pondasi masuk produksi.

Mata uang pondasi v0.4.2: IDR, satuan minor = rupiah utuh. Bukan float.

---

## 2. Lima lapis

1. Kasir: Flutter UI, atago-core (CRDT, HLC, admit, jurnal, BLAKE3), keystore (kunci perangkat + kunci aktor), SQLCipher.
2. Edge: TLS 1.3, SPKI pin, zstd, rate limit. CDN/Shield di depan origin.
3. Server: Jalur A inbox saja. Jalur B sesi, perangkat, kapabilitas. atago-admit tanpa port, segel via KMS. atago-auditor baca saja.
4. PostgreSQL 18+ (lingkungan target 18.6; ADR-0073): sync_inbox, apply_admitted, append_only_ledger + entries.
5. atago-sim di CI.

Klien menulis SQLCipher lalu mengirim delta. HTTP tidak menggerakkan uang. Worker menarik inbox, menjalankan admit(), meminta KMS menandatangani preimage segel (bagian 4.4), lalu memanggil apply_admitted().

---

## 3. Jalur data

| Jalur | Isi | Konsistensi |
|---|---|---|
| A, optimistic | Penjualan, void/refund, stok, katalog, harga. Delta maksimal 250 event, zstd, HLC, tanda tangan perangkat + aktor. | Eventual, setelah admit() |
| B, authoritative | Login, sesi, enroll/cabut perangkat, sertifikat kapabilitas, bekukan jalur B, QRIS/VA, payout, tutup buku. | ACID, wajib online |

Struktur CRDT yang tetap:

- Penjualan dan void: himpunan event plus reversal. Bukan edit baris lama.
- Stok: PN-Counter. Oversell memunculkan flag rekonsiliasi, bukan menghapus event.
- Katalog dan harga: LWW berbasis HLC, drift ditolak di atas 15 menit.

### 3.1 Kontrak Proyeksi CRDT (Asal: `ADR-0119`)

- **Reduksi Murni & Replayable:** Proyektor menjalankan reduksi deterministik murni $R(\text{state}, \text{event}) \rightarrow \text{state}'$ di atas buku besar *append-only*, melacak posisi lewat `atago.projection_offsets` dalam transaksi yang sama dengan *UPSERT* proyeksi, dan dapat di-*replay* penuh dari nol dengan hasil bit-identik.
- **Kebijakan Jurnal (`JournalPolicy`):** `Required` untuk *event* finansial (`NO_JOURNAL_ROWS` jika kosong, `ADR-0114`) dan `Forbidden` untuk *event* katalog/harga (`p_entries = []`, atau karantina permanen `UNEXPECTED_JOURNAL_ROWS` di migrasi `0019` bila membawa `body.entries`).
- **Penjualan & Void (`G-Set` + `1:1 Reversal`):** Pembatalan (`body.reversal_of`) mengubah status induk `ACTIVE -> REVERSED` (dijaga `uq_ledger_single_reversal_per_parent`). *Reversal* dilarang membawa kuantitas independen; inversi stok diturunkan langsung dari induk ($-\Delta \text{qty}$).
- **Stok (`PN-Counter`, `NUMERIC(18,4)`):** Mutasi berupa delta relatif $\sum P - \sum N$; *oversell* luring tetap diterapkan sambil menyalakan `oversell_flag = true` (migrasi `0019`).
- **Katalog & Harga (`LWW-Register` *Field-Level*):** Di bawah `TimePolicy::StrictLww`, tiap atribut (`sku`, `item_name`, `selling_price_minor`, `is_active`) menyimpan `(X_hlc_us, X_event_id)` (migrasi `0019`) dan ditimpa hanya bila `(occurred_at, event_id) > (X_hlc_us, X_event_id)`.
- **Penangkal *Clock-Skew* (`server_now_micros`):** Respons Jalur A (`/v1/sync/ingest`, `/v1/sync/status`) dan Jalur B mengembalikan `server_now_micros: i64`; klien memajukan `last_local_occurred_at = max(last_local_occurred_at, server_now_micros)` secara atomik.
- **Proyeksi Optimistis Klien (`rebuild_projection_cache`):** Membangun ulang `projection_cache` secara atomik lewat *full-fold* atas *snapshot* server + *event* lokal `{ACKED, PENDING, SENT}`, mengecualikan `REJECTED`, `SUPERSEDED`, `NEEDS_RECOVERY`, dan *event* karantina yang belum dilepas.

Merkle-bucket dan sinkronisasi LAN tetap ada di arsitektur, tetapi tidak boleh memperkenalkan preimage kedua. Keduanya menyusul setelah vektor kanonik v0.4.2 stabil.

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

TODO(spec): batas kedalaman sarang 16 hanya pengaman tumpukan. Batas ukuran payload dan jumlah elemen belum ditentukan. (Asal: 0010, 0020)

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
- Semua kegagalan menghasilkan `FORBIDDEN_CAPABILITY`: tanda tangan salah, kunci owner tidak valid, sertifikat cacat bentuk, tenant atau aktor berbeda, di luar masa berlaku, dan aksi tidak tercakup.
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



---

## 5. admit()

Murni. Tanpa SQL, tanpa jaringan, tanpa jam tersembunyi. Jam adalah argumen clock_now.

Masukan: amplop, publik perangkat, publik aktor beserta status aktor (`ACTIVE`/`SUSPENDED`/`REVOKED`), sertifikat kapabilitas mentah (payload CBOR, tanda tangan owner, dan flag pencabutan) beserta kunci publik owner tenant, status perangkat, kepala rantai perangkat, keberadaan induk reversal, clock_now. Untuk event step-up, masukan juga memuat kunci publik dan status approver beserta sertifikat mentah dan flag pencabutan approver. (Asal: ADR-0006, ADR-0029, ADR-0117; sertifikat dan kunci approver adalah konsekuensi logis ADR-0007, tanpa byte tambahan)

Masukan tambahan (v0.4.2 & `ADR-0111`): registri tipe (daftar tipe yang dikenal beserta versi `schema` dan `TimePolicy`: `StrictLww` atau `OfflinePos`), `OfflinePolicy` per tenant (`max_normal_age_micros` `15 menit`..`7 hari`, baku `24 jam`; `rollback_tolerance_micros` `0`..`15 menit`, baku `60 detik`), `AdmissionMode` (`Initial { prev_device_occurred_at }` untuk `sync_inbox` atau `PendingReprocess { parked_at_micros }` untuk pemrosesan ulang anak `PENDING_CAUSAL`), `tenant_id` dari sesi, dan profil `admit()` (bagian 5.4). Rekaman perangkat memuat kunci publik Ed25519 dan ML-DSA-65. (Asal: `0013`, `0021`, `0036`, `ADR-0111`)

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

body.reversal_of menandai reversal. Induk harus sudah masuk ledger atau sudah lulus di batch yang sama dan diurutkan lebih dulu. Jurnal reversal membalik arah induk dengan amount yang sama. Tidak ada foreign key keras.

`body.reversal_of` adalah bstr 16 byte, yaitu `event_id` induk. Cacat bentuk (bukan bstr, atau panjang bukan 16) adalah MALFORMED. Tanpa `body.reversal_of`, event bukan reversal dan #13 tidak berlaku. Hanya `body.reversal_of` yang dibaca; kunci bernama sama di tempat lain tidak dikenali. (Asal: 0024)

`body.reversal_of` yang bernilai sama dengan `event_id` event itu sendiri ditolak sebagai `REJECT/MALFORMED` (menggantikan karakterisasi pending selamanya pada ADR-0024). Pemeriksaan ini berjalan pada tahap kausal setelah #14 dan sebelum pencarian induk (#13), sehingga perangkat `REVOKED` atau `STALE` tetap menghasilkan `QUARANTINE` lebih dulu dan bukti induk dari pemanggil tidak mengubah hasilnya. `event_id` dibaca dari amplop, bukan dari `body`. (Asal: 0041, 0044)

### 5.2 Step-up

Pondasi hanya mengenal mesin ini: tipe yang didaftarkan sebagai berisiko wajib membawa tanda tangan aktor kedua yang sertifikatnya berisi approve. Modul pertama yang wajib memakainya: void/refund di atas ambang, diskon manual di atas ambang, ubah harga, dan penyesuaian stok. Angka ambang bukan konstanta pondasi.

Persetujuan hanya di UI, tanpa tanda tangan kedua, tidak sah.

Tanda tangan approver mengikuti bagian 4.8, dan approver_actor_id wajib berbeda dari actor_id. (Asal: ADR-0007)

Registri tipe menyimpan penanda step-up per tipe (tidak wajib atau wajib). Tipe tidak terdaftar tidak berisiko; penolakannya milik #3. Semua kegagalan #12 menghasilkan STEP_UP_REQUIRED. `approver_actor_id` dibaca dari amplop, tidak pernah dari `body`. Tipe yang tidak berisiko mengabaikan field approver. (Asal: 0023, 0011)

### 5.3 Mesin jurnal

Baris: entry_id, account_code [A-Z0-9_]{1,32}, DEBIT atau CREDIT, amount_minor > 0. Jika body.entries ada: minimal dua baris dan selisih debit-kredit nol. Dicek lagi oleh trigger DEFERRABLE INITIALLY DEFERRED.

Modul mendaftarkan journal(body) dan menulis hasilnya ke payload sebelum tanda tangan. Server tidak menghitung uang.

Nama akun CASH, SALES, INVENTORY, pajak, dan diskon bukan bagian dokumen ini.

Bentuk `body.entries` (v0.4.2): (Asal: 0019)

- `entries` adalah array CBOR berpanjang definit. Tiap elemen adalah map dengan tepat empat kunci: `entry_id` (bstr 16 byte), `account_code` (teks), `direction` (teks `DEBIT` atau `CREDIT`, huruf besar persis), `amount_minor` (integer tak bertanda).
- `account_code` diperiksa per byte: hanya `A` sampai `Z`, `0` sampai `9`, dan `_`, panjang 1 sampai 32.
- `amount_minor` lebih dari 0 dan paling besar `i64::MAX`.
- Jika `entries` ada: minimal dua baris, dan jumlah seluruh DEBIT sama dengan jumlah seluruh CREDIT, dihitung tanpa luapan (`i128`).
- Seluruh pelanggaran di atas, termasuk cacat bentuk baris, menghasilkan UNBALANCED di #10. Akar atau `body` yang bukan map adalah MALFORMED.
- Tanpa `entries` di `body`, #10 lolos.
- Baris bersifat tertutup (tepat empat kunci). Evolusi bentuk dilakukan lewat kenaikan `schema`.
- `entry_id` ganda di dalam satu event ditolak oleh pemeriksaan #10 sebagai `REJECT/UNBALANCED` (menggantikan kelonggaran ADR-0019). `admit()` bersifat murni dan hanya memeriksa keunikan `entry_id` di dalam satu event; larangan `entry_id` yang sama pada event berbeda dalam satu tenant menjadi tanggung jawab skema dan sudah ditegakkan oleh `uq_ledger_entries_tenant_entry_id` (Langkah 5; bagian 7.5). (Asal: 0040, 0042, 0074)

TODO(spec): batas jumlah baris belum ditentukan. Jurnal reversal (membalik arah induk) belum punya pemeriksa. Hasil akhir event yang bentrok `entry_id` antar-event di worker (Langkah 6) belum ditentukan. Lihat bagian 14.

### 5.4 Profil admit()

(Asal: 0036)

- Profil `Production` selalu ada. Ia memverifikasi ML-DSA-65 (#5) dan menolak tanda tangan bernilai nol.
- Profil `Foundation` hanya ada bila fitur Cargo `foundation-ed25519` aktif, dan melewati #5. Tidak ada profil bawaan; pemanggil wajib memilih.
- Build produksi tidak boleh memuat fitur `foundation-ed25519`. Gerbangnya adalah `scripts/check_no_foundation.sh`, yang saat ini hanya memeriksa `atago-core`.

TODO(spec): fitur Cargo bersifat aditif, sehingga crate lain di workspace dapat menyalakan fitur itu. Gerbang perlu diperluas ke seluruh workspace.

### 5.5 Kontrak pemanggil admit()

`admit()` murni dan mempercayai masukannya. Kebenaran hasil bergantung pada pemanggil (worker, Langkah 6). Bagian ini adalah kontrak implementasi, bukan byte. (Asal: 0017, 0021, 0027, 0030, 0031)

1. Kepala rantai perangkat adalah nilai bagian 4.6. Kepala yang keliru membuat event sah ditolak atau event palsu lolos #8.
2. `tenant_id` berasal dari sesi, dan kunci publik owner berasal dari sumber tepercaya. Keduanya keliru berarti sertifikat palsu lolos atau event sah ditolak.
3. Rekaman perangkat dicari lebih dulu dan diberikan apa adanya.
4. Untuk rekaman aktor, sertifikat aktor, dan material approver, `None` berarti "sudah dicari dan memang tidak ada". Galat pencarian database wajib ditangani pemanggil tanpa memanggil `admit()`, karena REJECT mengisi `processed_at` dan event sah tidak diproses lagi (bagian 7.3).
5. Bukti induk reversal diberikan bersama id yang dibuktikan. Bukti kosong atau untuk id lain dihitung "tidak ditemukan", sehingga hasilnya PENDING_CAUSAL, bukan REJECT. "Ditemukan" berarti induk sudah berstatus APPLIED di ledger, bukan sekadar ada atau dikarantina.

TODO(spec): butir 5 belum ditulis pada bagian 5.1 atau 7.4. Batas jumlah event PENDING_CAUSAL belum ada, sehingga bukti yang keliru bisa menahan event tanpa batas. Lihat bagian 14.

---

## 6. Vault lokal

Satu berkas SQLCipher per perangkat. DEK 256-bit terbungkus. KEK = Argon2id dengan PIN sebagai *password* dan rahasia terikat perangkat sebagai *secret parameter* (Argon2 `new_with_secret`), bukan penggabungan `PIN || secret` buatan sendiri. Lima PIN gagal berturut-turut menghapus bungkus DEK. (Asal: ADR-0060, P1-B; K4-A)

**Tingkat perlindungan perangkat.** Vault mengenal dua tingkat: **perangkat keras** (Android Keystore berbasis perangkat keras, iOS Secure Enclave, Windows TPM lewat CNG) dan **perangkat lunak** (Windows *Software Key Storage Provider* bila TPM tidak ada). Platform wajib melaporkan tingkat yang benar-benar didapat; laporan itu dicatat dan terlihat oleh owner tenant, bukan hanya tersimpan di log. (Asal: ADR-0060, P2-D)

**Platform.** Target vault: Android, iOS, dan Windows. Android dan iOS fail-closed: perangkat tanpa keystore perangkat keras ditolak. Windows menerima tingkat perangkat lunak dengan label "perlindungan kasual". (Asal: ADR-0060, P3)

**Parameter Argon2id per tingkat.** Tingkat perangkat keras memakai Argon2id 19 MiB, `t=2`, `p=1`. Tingkat perangkat lunak memakai Argon2id 64 MiB, `t=3`, `p=4`, dan wajib; bila RAM perangkat di bawah ambang, vault ditolak, bukan diturunkan ke parameter tingkat perangkat keras. Parameter ditulis di kepala blob sehingga vault lama tetap terbuka bila parameter dinaikkan. (Asal: ADR-0060, K2; ambang RAM: `TODO(spec)`, bagian 14)

**Passcode perangkat.** Wajib di iOS (syarat kelas aksesibilitas terkuat), sangat dianjurkan di Android dan Windows; status passcode dicatat bersama tingkat perlindungan. Passcode tidak menggantikan PIN dan tidak mengubah ketahanan terhadap serangan offline. (Asal: ADR-0060, P4)

PIN tidak menandatangani event. PIN hanya membuka kunci aktor orang itu di keystore. Tablet yang dipinjam tanpa PIN orang berikutnya tidak bisa menghasilkan sig_actor_ed25519.

Idle lock. Setelah menganggur 5 menit, atau saat ganti shift, proses menghapus DEK terbuka dan kunci aktor dari RAM. Penjualan berikutnya gagal sampai buka kunci lagi. Nilai 5 menit boleh diturunkan per tenant, tidak boleh dimatikan.

| Tabel lokal | Peran |
|---|---|
| local_meta | device_id, tenant_id, schema_version, kepala rantai perangkat, horizon |
| local_events | Amplop tertandatangani, append-only |
| sync_outbox | PENDING, SENT, ACKED, REJECTED, SUPERSEDED, NEEDS_RECOVERY (serta `reject_code`, `superseded_by`) |
| projection_cache | Boleh dihapus dan diisi ulang. Bukan sumber kebenaran. |

record_* dalam satu transaksi lokal: tulis event, geser kepala perangkat (rumus bagian 4.6), masukkan outbox, perbarui cache, kembali ke UI. Jaringan tidak ikut. ACKED berarti inbox sudah menerima, bukan berarti sudah masuk ledger.

---

Kebijakan perangkat dan pra-login vault diatur melalui `VaultPlatform` (`Android`, `Ios`, `Windows`), `ProtectionLevel` (`Hardware`, `Software`, `Unavailable`), dan `DevicePasscodeStatus`, dengan ambang RAM minimum tingkat perangkat lunak `1.536 MiB` fisik total dan `256 MiB` tersedia, penolakan *anti-downgrade* KDF pada *pre-flight* sebelum `VaultGate::submit_pin`, panjang minimum PIN baru `6` byte, serta penyimpanan laporan pada berkas metadata pra-login terautentikasi `vault_meta.bin` (44 byte) dan `local_meta` SQLCipher (Asal: `ADR-0060`, `ADR-0065`, `ADR-0104`).

Penjaga jam lokal di klien (`atago-vault-sql`, `ADR-0111` A5): sebelum menandatangani event di `record_signed`, klien mengevaluasi `resolve_local_occurred_at(physical_micros, last_local_occurred_at, cert_window)`. Waktu `< 0` ditolak (`InvalidTimestamp`); bila jam lokal mundur `<= 15 menit` dibanding `local_meta.last_local_occurred_at`, klien memajukan waktu menggunakan HLC monoton `last_local_occurred_at + 1`; bila mundur `> 15 menit`, penulisan ditahan (`LocalClockSkewTooLarge`) dengan panduan netral untuk mencocokkan jam perangkat; dan bila waktu efektif di luar `[cert.not_before, cert.not_after]` (`CertValidityWindow`), penulisan ditolak (`OutsideCertificateWindow`). Nilai `last_local_occurred_at` disimpan secara atomik di `local_meta` pada transaksi yang sama dengan penulisan event.

Pemulihan rantai pasca-`REJECT` di klien (`atago-vault-sql`, `ADR-0112`): `GuardedDb::reconcile_sync_status` menandai status `ACKED`/`REJECTED`, menelusuri rantai aktif mundur dari `local_meta.device_head`, menegakkan anti-rollback, dan ketika ada event `REJECTED` pada ekor ia menandai hilir `PENDING`/`SENT` sebagai `NEEDS_RECOVERY` sekaligus memulihkan `local_meta.device_head` dan `local_meta.last_local_occurred_at` (termasuk menghapusnya jika horizon `None`) ke horizon otoritatif server. Selama terdapat baris `NEEDS_RECOVERY` atau `REJECTED(DEVICE_CHAIN_GAP)`, `GuardedDb::record()` menolak penulisan baru (`LocalChainRecoveryRequired`) sampai baris tersebut dipulihkan lewat `resign_after_reject` (membawa `event_id` baru, memvalidasi `actor_id` dan pasangan `StepUpApproval`, serta melarang *reversal* ke induk `REJECTED`/`SUPERSEDED`) atau dibatalkan lewat `abandon_recovery_event`.


## 7. Server, inbox, rantai, pending

### 7.1 Jalur A

atago_api_user: sesi aktif ber-`role_name = 'API'` terverifikasi lewat `atago.current_api_session()` (`atago-server::begin_api_tx`), validasi batch `<= 250` dan panjang tetap field, verifikasi kecocokan `device_id` sesi, dan `INSERT ... ON CONFLICT DO NOTHING` ke `sync_inbox` secara idempoten. Balasan status & horizon memakai `atago.read_device_horizon()` dan `atago.read_device_event_statuses()` (`ACKED`, `REJECTED(code)`, `PENDING`, `MISSING`) tanpa membuka `SELECT` langsung ke tabel ledger, perangkat, atau penolakan; tidak memanggil `admit()` dan tidak menyegel (`ADR-0112`). Transport HTTP/TLS dan dekompresi `zstd` dipisahkan ke ADR pembuka dependensi jaringan.

### 7.2 Klaim worker

sync_inbox tetap bukan uang. UPDATE hanya boleh mengubah claimed_at, claimed_by, dan processed_at. Trigger menolak ubah payload, tanda tangan, atau event_id.

Worker tanpa port mengambil paling banyak 32 baris FOR UPDATE SKIP LOCKED yang belum processed_at dan klaimnya kosong atau lebih tua dari 2 menit. Satu proses tidak memproses tenant yang sama secara paralel. Jika tetap bertabrakan, indeks unik yang menang.

### 7.3 Terapkan

1. admit() di luar transaksi.
2. REJECT: tulis kode tolak ke `RejectLog`, lalu panggil `atago.record_inbox_reject(...)` untuk mencatat `(tenant_id, event_id, device_id, reject_code)` di `atago.inbox_rejections` dan mengisi `sync_inbox.processed_at` secara atomik; jangan tulis ledger atau karantina (`ADR-0112`).
3. Selain itu: baca kepala, hitung event_hash dengan urutan bagian 4.3, minta segel KMS, panggil apply_admitted() dalam satu transaksi.
4. unique_violation pada (tenant_id, prev_event_hash): rollback, baca kepala baru, ulang hash dan segel, maksimal 8 kali.
5. event_id sudah ada: ALREADY_APPLIED, kepala tidak bergeser.

Kontrak galat keunikan `entry_id` antar-event (skema **sudah diimplementasikan** pada Langkah 5 sebagai `uq_ledger_entries_tenant_entry_id`; perilaku worker **diputuskan, belum diimplementasikan**, menunggu Langkah 6): `entry_id` yang sama pada event berbeda dalam satu tenant dilarang di tingkat skema. Saat `apply_admitted()` gagal karena pelanggaran keunikan `entry_id` antar-event dalam satu tenant, worker wajib membedakannya dari tabrakan rantai `(tenant_id, prev_event_hash)` pada butir 4 dan **tidak boleh** memicu siklus *retry* rantai; hasil akhir bagi event yang bentrok antar-event (`REJECT` di tingkat worker atau karantina) masih `TODO(spec)` di bagian 14. (Asal: 0040)

### 7.4 Pending causal

Setelah event berstatus APPLIED, worker mencari pending_causal_events untuk reversal_of itu, menjalankan admit() lagi, dan menghapus baris pending hanya di transaksi yang sama dengan sisipan ledger.

Reversal ganda (skema **sudah diimplementasikan** pada Langkah 5; eksekusi karantina di worker **diputuskan, belum diimplementasikan**, menunggu Langkah 6): reversal ganda untuk satu induk yang sama dalam satu tenant tidak boleh membalik jurnal dua kali. Reversal kedua dan berikutnya diarahkan ke karantina dengan alasan `DUPLICATE_REVERSAL`, bukan `REJECT`, agar rantai perangkat tidak terputus. `DUPLICATE_REVERSAL` adalah alasan karantina milik worker dan skema—bukan `RejectCode` baru pada enum tertutup `admit()`—dan pembacaan `reversal_of` di worker wajib memakai fungsi `atago-core`, bukan salinan aturan di handler. Di skema, `atago.append_only_ledger` menegakkan indeks unik parsial `uq_ledger_single_reversal_per_parent` pada `(tenant_id, reversal_of) WHERE reversal_of IS NOT NULL`, dan `atago.quarantined_deltas` menyimpan `quarantine_reason` (`REVOKED_OR_STALE_DEVICE` atau `DUPLICATE_REVERSAL`) serta `reversal_of` (bagian 7.5). (Asal: 0041, 0074)

### 7.5 Skema yang mengunci

Skema v0.3.2 tetap: server_seal_keys, sync_inbox, tenant_chain_heads, append_only_ledger, ledger_entries, quarantined_deltas, pending_causal_events, trigger induk, trigger immutability, trigger saldo, dan apply_admitted().

Tambahan v0.4.0:

- sync_inbox.claimed_at, sync_inbox.claimed_by.
- sync_inbox juga menyimpan sig_actor_ed25519 dan, bila ada, sig_approver_ed25519 plus approver_actor_id.
- tenant_devices: PK (tenant_id, device_id), ed25519_pub, mldsa65_pub (wajib di produksi), status, last_seen_at, revoked_at, lease_expires_at.
- actors: PK (tenant_id, actor_id), ed25519_pub, status. Privat aktor tidak pernah masuk database.
- capability_certs: sertifikat yang payload dan tanda tangan owner-nya disimpan append-only. admit() memverifikasi ulang, tidak percaya status cache semata.
- capability_cert_revocations (`ADR-0117`, migrasi `0017`): daftar pencabutan sertifikat sebelum `not_after` (`PK (tenant_id, cert_id)`, FK komposit ke `capability_certs` dan `actors`, *append-only* dengan *trigger* mutasi dan `FORCE ROW LEVEL SECURITY`; `GRANT SELECT` khusus `atago_admit` dan `atago_auditor`).
- sessions: session_id, tenant_id, device_id, actor_id, expires_at, revoked_at, lane_b_frozen_at.
- projection_offsets: checkpoint replay.
- current_tenant() SECURITY DEFINER: dari app.current_session_id, hanya sesi yang belum dicabut dan belum kedaluwarsa.
- Policy: USING (tenant_id = current_tenant()) dan WITH CHECK yang sama, pada tabel tenant, dengan FORCE ROW LEVEL SECURITY.

apply_admitted() tetap menolak segel yang panjangnya bukan 64, kunci segel nonaktif, perangkat di luar tenant, dan keputusan yang tidak dikenal. Idempoten pada event_id. Hak EXECUTE hanya untuk atago_admit.

Enam role tidak berubah: atago_migrator (bukan runtime), atago_rls_resolver, atago_auth_user, atago_api_user (hanya insert inbox), atago_admit (hanya execute prosedur), atago_auditor (hanya select). ADR-0073 menambah dua role baca non-superuser: `atago_cashier_reader` dan `atago_owner_reader` (pemisahan harga pokok, bagian 8.2). Seluruh role runtime adalah `NOSUPERUSER NOCREATEDB NOCREATEROLE`. (Asal: 0073)

Skema Langkah 5 (**diimplementasikan**; migrasi `db/migrations/0001..0009.sql` dan ekstensi C `db/ext/atago_ed25519`; terbukti oleh `scripts/test_db_roles.sh`). (Asal: 0073, 0074)

- Kepala rantai perangkat di sisi server: `atago.tenant_devices.device_head_hash` (`bytea`, 32 byte, default 32 byte nol). `apply_admitted()` memperbaruinya pada cabang `ADMIT_LEDGER` bersama `tenant_chain_heads`. Perilaku untuk `PENDING_CAUSAL` dan `QUARANTINE` ada di bagian 14. (Asal: 0004, 0074)
- Keunikan `entry_id` antar-event: `uq_ledger_entries_tenant_entry_id UNIQUE (tenant_id, entry_id)` pada `atago.ledger_entries`, terpisah nama dan definisinya dari `uq_append_only_ledger_tenant_prev_hash UNIQUE (tenant_id, prev_event_hash)`, sehingga worker dapat membedakan keduanya. (Asal: 0040, 0074)
- Reversal tunggal dan karantina: `uq_ledger_single_reversal_per_parent` pada `atago.append_only_ledger`; `atago.quarantined_deltas` memuat `quarantine_reason` (`REVOKED_OR_STALE_DEVICE` | `DUPLICATE_REVERSAL`, dan sejak migrasi `0014` ditambah `CLOCK_ROLLBACK_SUSPECTED` | `OFFLINE_WINDOW_EXCEEDED`), `reversal_of`, dan indeks `idx_quarantined_deltas_tenant_reversal_of`. (Asal: `0041`, `0074`, `ADR-0111`)
- Pemisahan proyeksi kasir dan harga pokok (bagian 8.2): `atago.cashier_catalog_projections` (`item_id`, `sku`, `item_name`, `selling_price_minor`, `stock_qty`) dapat dibaca `atago_cashier_reader` dan tidak memuat harga pokok, margin, atau payout. `atago.item_cost_projections` (`cost_price_minor`, `margin_minor`, `payout_minor`) hanya dapat dibaca `atago_owner_reader` dan `atago_auditor`; sesi kasir tidak punya `SELECT` sama sekali pada tabel ini. Keduanya memakai `FORCE ROW LEVEL SECURITY`. (Asal: 0074)

---

### Pembaruan kontrak worker & migrasi 0010–0013 (Langkah 6)

- **Klaim berurutan & penahanan baris macet (`Bagian 7.2`, U3):** worker mengklaim baris belum selesai menurut `received_at`, lalu `event_id`; baris tidak diklaim bila ada baris lebih awal dari perangkat yang sama yang belum selesai dengan klaim masih segar (`NOT EXISTS`). Baris macet (`Stuck`) menahan baris lanjutan perangkatnya dalam *pass* tersebut tanpa menahan perangkat lain (Asal: `ADR-0085`).
- **Pemeriksaan `ALREADY_APPLIED` sebelum `admit()` (`Bagian 7.3`, U1):** sebelum `admit()`, worker memeriksa secara baca-saja apakah `(tenant_id, event_id)` sudah tercatat di `append_only_ledger`, `pending_causal_events`, atau `quarantined_deltas`; bila ada, baris ditandai selesai sebagai `ALREADY_APPLIED` tanpa memanggil `admit()`, segel, `apply_admitted()`, menggeser kepala, menulis log tolak, atau menghapus baris pending/karantina. `apply_admitted()` tetap idempoten pada `event_id` sebagai lapisan kedua (Asal: `ADR-0080`, `ADR-0090`, `ADR-0092`).
- **Urutan log tolak sebelum `processed_at` (`Bagian 7.3`, U2):** kode tolak ditulis ke log aplikasi (`stdout`, tanpa payload/kunci) sebelum `processed_at` diisi; bila gagal, baris tidak ditandai selesai dan diklaim ulang setelah batas klaim 2 menit, dengan log wajib toleran pencatatan ganda (Asal: `ADR-0085`).
- **Kontrak `entry_id` ganda & karantina `DUPLICATE_REVERSAL` (`Bagian 7.3`–`7.4`):** larangan *retry* rantai saat `EntryIdCollision` (menahan baris sebagai macet tanpa memicu *retry* rantai) serta eksekusi penyimpanan karantina `DUPLICATE_REVERSAL` di worker telah **diimplementasikan** pada Langkah 6 (Asal: `ADR-0041`, `ADR-0088`).
- **Pemrosesan ulang kausal, sapuan yatim, & alarm (`Bagian 7.4`):** setelah induk masuk ledger, worker memproses ulang anak pending dengan membaca baris asli dari `sync_inbox`, memanggil `admit()` memakai `device_prev_hash` event pending itu sendiri (aturan K1), lalu memanggil `apply_admitted()` dengan `p_new_device_head = NULL` (kedalaman berjenjang maksimum `8`; `REJECT` ditahan sebagai macet tanpa `RejectLog`). Awal tiap *pass* menyapu hingga `32` pending yatim dengan jeda minimal 2 menit (`SWEEP_RETRY_AFTER_MICROS`) dan mencatat percobaan via `atago.note_pending_attempt()`. Akhir tiap *pass* per tenant mengecek `pending_alarm_max_count` dan `pending_alarm_max_age_secs` di `worker.conf` dan menulis peringatan ke `stderr` hanya saat status berubah (`Normal` <-> `Alarm`) (Asal: `ADR-0078`, `ADR-0087`, `ADR-0108`).
- **Migrasi `0010`–`0014` (`Bagian 7.5`, U4, `ADR-0111`):** `0010_apply_admitted_device_head.sql` memperbarui `tenant_devices.device_head_hash` untuk `PENDING_CAUSAL` dan `QUARANTINE` dari `p_new_device_head` hanya saat `ROW_COUNT = 1` (`ADR-0083`); `0011_apply_admitted_nullable_device_head.sql` mengizinkan `p_new_device_head` `NULL` khusus pemrosesan ulang event pending tanpa mengubah kepala (`ADR-0078`); `0012_pending_last_attempt.sql` menambah `last_attempt_at_us bigint NULL` dan `atago.note_pending_attempt` (`SECURITY DEFINER`, `GREATEST`, cek sesi tenant) (`ADR-0087`); `0013_apply_admitted_session_tenant.sql` menambah penjagaan `p_tenant_id IS DISTINCT FROM atago.current_tenant()` (`ERRCODE = 'P0001'`) di gerbang paling atas `atago.apply_admitted()` (`ADR-0109`); serta `0014_offline_window_and_quarantine_release.sql` memperluas `CHECK quarantined_deltas.quarantine_reason` dengan `'CLOCK_ROLLBACK_SUSPECTED'` dan `'OFFLINE_WINDOW_EXCEEDED'`, menambah `tenant_devices.last_accepted_occurred_at bigint NULL` (diperbarui monoton via `GREATEST` pada cabang `ADMIT_LEDGER`, `PENDING_CAUSAL`, dan `QUARANTINE`), membuat tabel append-only `atago.quarantine_resolutions` dengan `FORCE ROW LEVEL SECURITY`, dan menyediakan prosedur atomik `SECURITY DEFINER atago.release_quarantined_to_ledger()` (Asal: `ADR-0111`).
- **Pelepasan karantina bersegel (`Bagian 7.3`–`7.5`, `ADR-0111` A4):** perintah *single* atau *bulk release* dari Jalur B oleh *owner* tenant wajib ditandatangani Ed25519 mode ketat atas preimage `UTF-8 "ATAGO_QUARANTINE_RELEASE_V1:" || CBOR_deterministik({ schema: 1, tenant_id, release_id, actor_id, issued_at, event_ids })` dari aktor berkapabilitas rilis karantina. Setelah antrean `sync_inbox` selesai, worker memproses maksimal `16` event per putaran, memverifikasi tanda tangan *owner* serta memvalidasi ulang kripto, jurnal, kapabilitas, dan status perangkat `#14a` (melewati `#14b`/`#14c`), meminta segel KMS `ATAGO_ADMIT_SEAL_V1:` (`ADMIT_LEDGER`), lalu memanggil `atago.release_quarantined_to_ledger()` tanpa menggeser `tenant_devices.device_head_hash`.
- **Migrasi `0015` — Pemulihan rantai pasca-`REJECT` (`Bagian 7.1`, `7.3`, `7.5`, `ADR-0112`):** `0015_post_reject_device_recovery.sql` menambah tabel *append-only* `atago.inbox_rejections` (tanpa FK ke `tenant_devices` agar `UNKNOWN_DEVICE` tetap tercatat; ber-`FORCE ROW LEVEL SECURITY` dengan hak `SELECT` bagi `atago_auditor`), fungsi `SECURITY DEFINER atago.record_inbox_reject` khusus `atago_admit`, resolver `SECURITY DEFINER atago.current_api_session()` milik `atago_rls_resolver` (`role_name = 'API'`), serta dua fungsi `SECURITY DEFINER` milik `atago_migrator` untuk `atago_api_user`: `atago.read_device_horizon` dan `atago.read_device_event_statuses` (gagal-tertutup bila `processed_at IS NOT NULL` tanpa hasil terminal).
- **Migrasi `0017` — Status aktor & pencabutan sertifikat (`Bagian 5`, `7.5`, `8.1`, `ADR-0117`):** `0017_actor_status_and_cert_revocations.sql` menambah tabel *append-only* `atago.capability_cert_revocations`; `atago-admit` membaca `actors.status` dan flag `EXISTS(...)` pencabutan sertifikat tanpa menyaring baris di SQL, serta menegakkan status `ACTIVE` dan sertifikat belum dicabut baik di `admit()` maupun pada `quarantine_release`.


## 8. Orang, laporan, dan produksi

### 8.1 Daur perangkat dan aktor

| Aksi | Akibat |
|---|---|
| Enroll perangkat | Publik perangkat di tenant_devices. Privat tetap di keystore. |
| Enroll aktor | Publik aktor. PIN/biometrik mengikat kunci itu ke orang tersebut. |
| Heartbeat atau batch | last_seen_at, lease + 30 hari, status ACTIVE jika tidak REVOKED. |
| Lease lewat | Job membuat STALE. Bukan kasir. |
| Cabut | revoked_at, crypto-shred saat perangkat berikutnya terbuka, delta sah berikutnya dikarantina. |

Sertifikat kapabilitas baru atau pencabutan hak adalah event jalur B. Kasir tidak bisa memperluas haknya sendiri.

"Privat tetap di keystore" berlaku berbeda menurut tingkat perlindungan (bagian 6). Pada tingkat perangkat keras, privat tidak dapat diekspor. Pada tingkat perangkat lunak (Windows tanpa TPM), "keystore" berarti *Software Key Storage Provider*: privat tidak diekspor lewat API, tetapi dapat diekstrak oleh penyerang dengan hak administrator atau akses disk. Vault pada tingkat ini diberi label "perlindungan kasual" dan tidak menjamin kerahasiaan terhadap penyerang offline yang memegang berkas vault beserta disk perangkat. (Asal: ADR-0060, P2-D, P3)

Tambahan v0.4.2:

- Enrollment perangkat wajib menolak kunci ML-DSA-65 yang degenerate (bagian `t1` semua nol). Penjaga di verifikasi (bagian 4.10) tidak cukup, dan kunci hanya masuk `tenant_devices` lewat enrollment jalur B. (Asal: 0035)
- Status perangkat yang dipakai #14 adalah status saat ini pada rekaman yang diberikan pemanggil, bukan status pada `occurred_at`. Delta sah berikutnya dari perangkat REVOKED atau STALE dikarantina, tidak menjadi pending. (Asal: 0025, 0027)
- Status aktor (`actors.status`: `ACTIVE`/`SUSPENDED`/`REVOKED`) dan pencabutan sertifikat sebelum `not_after` (`capability_cert_revocations`) yang dipakai `#11`/`#12` dan pelepasan karantina adalah keadaan saat ini ketika worker memproses event (`ADR-0117`).

### 8.2 Harga pokok

Bukan filter di UI. Role PostgreSQL yang dipakai sesi kasir tidak memiliki SELECT pada tabel atau view yang memuat harga pokok, margin, atau payout. Laporan owner memakai role baca lain. Proyeksi kasir dan proyeksi owner adalah dua konsumen, bukan satu tabel yang disembunyikan di handler.

### 8.3 Jika server produksi dikuasai

| Kontrol | Apa yang dicegah | Apa yang tidak dicegah |
|---|---|---|
| KMS/HSM, kunci tidak bisa diekspor | Menyalin privat segel dari disk atau env | Pemanggilan Sign oleh identitas worker yang sudah diambil alih |
| Auditor mengulang tanda tangan perangkat dan rantai | Segel tanpa perangkat yang sah, rantai putus | Tidak berguna jika prosesnya dimatikan dan tidak ada saksi luar |
| WORM di akun lain | Menulis ulang head_event_hash yang sudah dijangkarkan | Memperpanjang rantai dengan segel KMS yang masih bisa diminta |
| Migrator hanya selama CI | DDL dari kredensial yang menetap di server | Superuser Postgres, yang tetap di luar model ancaman |

WORM: tiap jam dan saat tutup buku, salin tenant_id || head_event_hash ke objek write-once di akun yang tidak bisa dihapus oleh root server aplikasi. Jangkar yang berhenti bertambah adalah sinyal, bukan fitur kasir.

DDoS tidak ditangani di Rust. Origin hanya menerima trafik dari reverse proxy. Di depan proxy ada CDN atau Shield dan rate limit. Kasir tetap menjual dari vault bila origin tidak terjangkau.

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
| 10 | Dua genesis atau dua anak untuk satu induk | Langkah 5 (skema; **terbukti**) dan 6 (retry) | *(Langkah 6 terbukti — Asal: `ADR-0089`/`0090`/`0092`/`0094`)*
| 11 | Replay event_id | Langkah 6 | *(Langkah 6 terbukti — Asal: `ADR-0089`/`0090`/`0092`/`0094`)*
| 12 | Insert mentah ke ledger | Langkah 5 (**terbukti**) |
| 13 | Segel salah | Langkah 5 (**terbukti**) |
| 14 | Sesi kasir membaca harga pokok | Langkah 5 (**terbukti**) |
| 15 | Idle 5 menit | Langkah 4 |
| 16 | Dua worker, satu tenant | Langkah 6 dan 7 | *(Langkah 6 terbukti — Asal: `ADR-0089`/`0090`/`0092`/`0094`)*
| 17 | Jam dimajukan 16 menit (arah masa depan / batas `StrictLww`) (Asal: 0039, ADR-0111) | Langkah 2 (ditolak), Langkah 6 (kepala tidak bergerak); skenario tambahan karantina usia/rollback, `PENDING_CAUSAL` memakai `parked_at`, dan pelepasan bersegel terbukti di ADR-0111 | *(Langkah 6 terbukti — Asal: `ADR-0089`/`0090`/`0092`/`0094`/`ADR-0111`)*

Skenario ekstensi `18`–`21` (`ADR-0111`, `ADR-0114`, `ADR-0112`, dan `ADR-0117`) turut dibuktikan di `atago-sim`.

---

## 10. Threat model ringkas

| Ancaman | Hasil |
|---|---|
| Delta palsu lewat API | Mati di admit() |
| Password role API | Paling jauh mengotori inbox |
| Password role admit tanpa hak KMS | apply_admitted() menolak |
| Dump database | Tidak ada privat segel dan tidak ada privat aktor |
| Worker admit diambil alih dan KMS masih bisa Sign | Bisa menyegel, tidak bisa memalsukan tanda tangan perangkat atau aktor. Auditor dan WORM menjadi saksi. |
| PIN kasir diberikan atau tablet terbuka | Idle lock membatasi jendela. Aksi berisiko tetap butuh aktor kedua. Penjualan biasa selama sesi terbuka adalah batas yang diterima. |
| Kasir mengirim ubah harga atau stok | FORBIDDEN_CAPABILITY |
| Superuser Postgres | Di luar model, sama seperti PostgreSQL pada umumnya |
| DDoS origin | Kasir offline tetap jalan. Origin tidak diekspos. |

---

## 11. ADR

Tabel ini tidak diubah dari v0.4.0. Nomor di sini adalah nomor arsitektur SAD, berbeda dari nomor berkas di `docs/adr/`.

| ADR | Keputusan |
|---|---|
| 001 | Satu atago-core untuk server, worker, auditor, simulator, dan Flutter. |
| 002 | LAN dan Merkle-bucket menyusul, memakai preimage yang sama, dengan horizon agar perangkat STALE tidak menyisipkan delta usang. |
| 003 | DEK terbungkus keystore + Argon2id, wipe 5 PIN, cabut mengarah ke karantina bukan buang diam-diam. |
| 004 | Role terpisah, FORCE RLS, event_id idempoten, reversal tanpa FK keras, lease 30 hari. |
| 005 | Tanpa advisory lock. Unik (tenant_id, prev_event_hash), genesis 32 nol, retry hash + segel. |
| 006 | Ed25519 + ML-DSA-65 atas preimage yang sama. ML-DSA wajib di produksi. Batch 250 dan zstd. |
| 007 | atago-sim adalah gerbang CI. |
| 008 | Tiga kemampuan. HMAC di tabel ditolak. ML-DSA tidak diverifikasi di dalam SQL. |
| 009 | actor_id dan kunci aktor ada di preimage lewat payload dan sig_actor_ed25519. Kapabilitas dari sertifikat owner, dicek di admit(). |
| 010 | Tipe berisiko butuh tanda tangan approver. Idle lock menghapus kunci dari RAM. Ambang nominal milik modul. |
| 011 | Produksi menandatangani segel di KMS/HSM. WORM di akun lain. Migrator tidak menetap. |
| 012 | DDoS dan origin firewall ada di edge, tidak di crate Rust. |

### 11.1 Keputusan implementasi

Dirujuk dengan nama berkas di `docs/adr/`, bukan dengan nomor SAD di atas, supaya satu nomor tidak punya dua makna. Kolom "Status v0.4.4": **Diratifikasi** berarti isinya sudah menjadi kalimat SAD di bagian yang disebut; **Hanya ADR** berarti detail implementasi yang cukup tinggal di ADR; **Belum** berarti belum diratifikasi dan tercatat di bagian 14. (Asal: keputusan P2 sesi sebelumnya; ratifikasi v0.4.2 dan v0.4.3)

| Berkas | Isi | Masuk ke bagian | Status v0.4.4 |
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
| `0018-clock-drift-check.md` | #9: dua arah, batas inklusif, negatif selalu CLOCK_DRIFT | Belum | **Belum** |
| `0019-journal-entries-shape.md` | Bentuk body.entries dan pemeriksaan #10 | 5.3 | Diratifikasi |
| `0020-cbor-map-list.md` | Daftar map pada encoder dan pembaca | 4.1 | Diratifikasi |
| `0021-capability-check.md` | #11: pemetaan tipe ke aksi, bentuk sertifikat, tenant_id dari sesi | 4.7, 5 | Diratifikasi |
| `0022-approve-action-name-collision.md` | Tabrakan nama aksi approve dengan nama tipe | Diratifikasi (v0.4.5, lewat ADR-0106) | **Belum** |
| `0023-step-up-policy-and-check.md` | Penanda step-up di registri dan pemeriksaan #12 | 5.2 | Diratifikasi |
| `0024-reversal-parent-check.md` | body.reversal_of bstr 16 byte dan pemeriksaan #13 | 5.1 | Diratifikasi |
| `0025-device-status-quarantine.md` | #14: status saat ini | 5, 8.1 | Diratifikasi |
| `0026-admit-assembly-stages.md` | Perakitan admit() bertahap | tidak ada | Hanya ADR |
| `0027-admit-order-device-lookup-and-quarantine.md` | Urutan eksekusi: rekaman perangkat sebelum #4, #14 sebelum #13 | 5 | Diratifikasi |
| `0028-admit-device-stage.md` | Tahap perangkat: Shaped membawa event | tidak ada | Hanya ADR |
| `0029-admit-occurred-at-and-actor-record.md` | occurred_at dibawa Shaped; rekaman aktor mengikat kunci | Belum | **Belum** |
| `0030-admit-authorize-stage.md` | Tahap #9 sampai #12; masukan tidak ada gagal tertutup | 5.5 | Diratifikasi |
| `0031-admit-decide-stage-and-public-admit.md` | Tahap D, ParentEvidence, arti "ditemukan" | 5.5 | Diratifikasi |
| `0032-section9-split-across-steps.md` | 17 skenario dibagi per langkah | 9.2 | Diratifikasi |
| `0033-admit-robustness-and-determinism.md` | Uji ketahanan, determinisme, sidik jari Foundation | tidak ada | Hanya ADR |
| `0034-mldsa-library.md` | Pustaka ml-dsa 0.1.2, verifikasi saja | 4.10 (butir 6) | Hanya ADR |
| `0035-mldsa-check-5.md` | Byte kontrak ML-DSA-65 dan penjaga kunci degenerate | 4.10, 8.1 | Diratifikasi |
| `0036-admit-calls-check-5-and-profile.md` | admit() memanggil #5; AdmitProfile; gerbang produksi | 5, 5.4 | Diratifikasi |
| `0037-admit-production-corpus-fingerprint.md` | Sidik jari korpus Production | tidak ada | Hanya ADR |
| `0038-reconcile-sad-v0-4-2.md` | Rekonsiliasi SAD v0.4.2 dengan ADR 0009 sampai 0037 | tidak ada | Hanya ADR |
| `0039-offline-events-vs-clock-drift.md` | Arah kebijakan event offline lama ke karantina; mode normal #9 tetap 15 menit | 4.7, 5 (#9), 9, 14 | Diratifikasi dan diimplementasikan lewat `ADR-0111` (Paket A) |
| `0040-duplicate-entry-id.md` | `entry_id` ganda dalam satu event ditolak #10 (`UNBALANCED`); unik antar-event di skema dan larangan *retry* rantai di worker | 5.3, 7.3, 7.5, 14 | Diratifikasi (intra-event dan skema diimplementasikan; perilaku worker **diputuskan, belum diimplementasikan**) |
| `0041-duplicate-and-self-reversal.md` | Reversal ke diri sendiri `MALFORMED`; reversal ganda dikarantina `DUPLICATE_REVERSAL` | 5.1, 7.4, 7.5, 14 | Diratifikasi (butir 3 dan skema butir 1–2 diimplementasikan; perilaku worker butir 1–2 **diputuskan, belum diimplementasikan**) |
| `0042-implement-duplicate-entry-id-check.md` | Implementasi penolakan `entry_id` ganda dalam satu event (ADR-0040 butir 1) | 5.3 | Hanya ADR |
| `0044-self-reversal-implementation.md` | Implementasi penolakan reversal ke diri sendiri (ADR-0041 butir 3) | 5.1 | Hanya ADR |
| `0051-step2-done-criteria-and-production-readiness.md` | Pemisahan Langkah 2 dari kesiapan produksi `admit()` (Langkah 7) dan klausul pembuka-kembali | 12 | Diratifikasi |
| `0060-vault-key-specification.md` | Spesifikasi kunci vault: Argon2id, DEK terbungkus, rahasia terikat perangkat | 6, 8.1, 14 | Diratifikasi (P1-B, P2-D, P3, P4, K2, K3-A diputuskan; **diputuskan, belum diimplementasikan**; P5 terbuka) |
| `0073-server-schema-decisions.md` | Verifikasi segel Ed25519 lewat ekstensi C `atago_ed25519` (`libsodium`), role runtime non-superuser termasuk `atago_cashier_reader` dan `atago_owner_reader`, `FORCE ROW LEVEL SECURITY` lewat `current_tenant()` | 2, 4.4, 7.5 | Diratifikasi (v0.4.4) |
| `0074-langkah-5-schema-and-rls-decisions.md` | Kepala perangkat di `tenant_devices`, keunikan `entry_id` antar-event, indeks reversal tunggal dan alasan karantina, isolasi proyeksi harga pokok | 7.3, 7.4, 7.5, 8.2, 14 | Diratifikasi (v0.4.4) |

---
| `0075-seal-preimage-and-journal-rows.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0076-admit-crate-skeleton.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0077-postgres-sync-client.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0078-pending-causal-reprocessing.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0079a-postgres-deps-supply-chain.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0079b-test-check-deny-gate.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0080-worker-apply-and-retry.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0081-db-apply-tests-and-test-signer.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0082-db-readers-for-admit.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0083-device-head-for-pending-and-quarantine.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0084-admit-input-assembly.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0085-worker-batch-loop-decisions.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0086-irisan-4e3-signing-and-actor-key.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0087-orphan-pending-sweep.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0088-server-clock-and-reject-log.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0089-loop-scenarios-10-11-17.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0090-already-applied-check-before-admit.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0091-two-connections-one-chain.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0092-already-applied-pending-and-quarantine.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0093-client-mldsa65-key-protection.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0094-two-worker-loops-one-chain.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0095-real-clock-and-reject-log-through-process-batch.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0096-fresh-fixture-success-path-real-clock.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0097-worker-sessions-and-clock-policy.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0098-decision-pending-kms-owner-key-retention.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Belum (kebijakan awal diterima; verifikasi KMS/retensi terbuka) |
| `0099-trusted-owner-keys-from-config.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0100-worker-binary-config-and-tenant-loop.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0101-insecure-test-seal-key-and-worker-binary.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0102-openbao-transit-seal-signer.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0103-postgres-verify-full-and-openbao-https-tls.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0104-vault-protection-policy-and-disk-guard.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0105-strict-transit-response-reader.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0106-reserved-event-type-approve.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0107-round-log-to-stderr.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0108-pending-causal-alarm-to-stderr.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0109-apply-admitted-explicit-session-tenant-check.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0110-reconcile-sad-v0-4-5.md` | Ratifikasi/rekonsiliasi Langkah 4 & 6 | Diratifikasi (v0.4.5) |
| `0111-offline-window-quarantine-and-release.md` | Jendela offline, karantina usia/rollback, pelepasan karantina bersegel, dan penjaga jam lokal klien (Paket A) | Diratifikasi (v0.4.5, Paket A) |
| `0112-post-reject-device-chain-recovery.md` | Pemulihan rantai perangkat pasca-`REJECT`, protokol Jalur A, `inbox_rejections`, dan vault klien (Paket B) | Diratifikasi (v0.4.5, Paket B) |
| `0117-actor-status-and-certificate-revocation.md` | Penegakan `actors.status` dan tabel *append-only* `capability_cert_revocations` (`#11`, `#12`, dan pelepasan karantina) | Diratifikasi (v0.4.5, `ADR-0117`) |

| `0118-size-limits-and-worker-guards.md` | Batas ukuran, kapasitas *pending* `10.000`/tenant, promosi `STALE -> REVOKED` 90 hari, `STUCK_ALARM` (migrasi `0018`) | 4.1, 7.4, 7.5, 14 | Diratifikasi (v0.4.6) |
| `0119-crdt-projection-convergence-rules.md` | Kontrak reduksi proyeksi CRDT (*CmRDT*), `JournalPolicy`, *watermark* LWW *field-level*, inversi stok *reversal*, `server_now_micros`, `rebuild_projection_cache`, dan *role* `atago_projector` (migrasi `0019`) | 3.1, 5, 6, 7.1, 7.5, 8.2, 12, 13, 14 | Diratifikasi (v0.4.6) |

## 12. Urutan membangun

1. Vektor emas bagian 4, termasuk hash dengan urutan payload lalu occurred_at.
2. admit() bagian 5 dan uji bagian 9. **Selesai** (sempat dibuka kembali secara terkendali sesuai `ADR-0051` butir 4 untuk implementasi `ADR-0111` Paket A dan `ADR-0117` status aktor/pencabutan sertifikat, lalu kembali **Selesai** setelah seluruh 13 gerbang lulus).
3. Mesin jurnal tanpa bagan akun.
4. Vault, kunci aktor, idle lock, tanpa HTTP.
5. Migrasi skema bagian 7 plus uji role dan uji harga pokok. **Selesai** (ADR-0073, ADR-0074; `db/migrations/0001..0009.sql`).
6. Worker, KMS (atau kunci uji), retry, pending.
7. atago-sim hijau.

Setelah langkah 7, modul pertama yang sah adalah satu event jual dan satu reversal. Bukan aplikasi POS lengkap.

Pondasi selesai bila, tanpa layar: preimage cocok dengan vektor emas, admit() satu-satunya aturan, uang hanya bergerak lewat prosedur bersegel, fork tidak bisa ditulis, role API tidak menyentuh ledger, kasir tidak membaca harga pokok, dan simulator hijau.

Pemisahan Langkah 2 dan kesiapan produksi `admit()` (Asal: 0051): Langkah 2 mencakup fungsi murni `admit()` pada bagian 5 dan pembuktian skenario yang diserahkan kepadanya pada bagian 9, dan dapat dinyatakan selesai pada profil uji dan produksi setelah gerbang mesin serta vektor emas lulus. Syarat kesiapan produksi `admit()` yang membutuhkan infrastruktur luar `atago-core` (seperti *fuzzing*, pembanding independen `ml-dsa`, `cargo-deny`, penolakan kunci ML-DSA-65 *degenerate* saat *enrollment* jalur B, perluasan gerbang build produksi ke seluruh *workspace*, dan keseragaman antar-mesin) dipisahkan dari Langkah 2 dan ditegakkan pada Langkah 7. Perubahan perilaku `admit()` yang disengaja setelahnya—termasuk implementasi arah kebijakan ADR-0039—wajib melalui ADR baru dan membuka kembali status Langkah 2 sampai seluruh gerbang kembali lulus.

---

## 13. Aturan repo (CLAUDE.md)

- Uang tidak boleh float. Stok decimal / NUMERIC(18,4).
- Jangan menyalin aturan admit() ke handler Axum.
- Jangan menyimpan privat segel atau privat aktor di tabel, migrasi, atau env produksi.
- Jangan memakai pg_advisory_xact_lock.
- Jangan UPDATE/DELETE ledger atau ledger_entries.
- Jangan memberi atago_api_user atau sesi kasir hak tulis ledger, atau hak SELECT harga pokok.
- Setiap migrasi wajib lulus uji role. Setiap ubah atago-core wajib lulus atago-sim.
- Modul tidak boleh menambah preimage, algoritma hash, atau jalan tulis selain apply_admitted().

---

## 14. Belum diputuskan

Daftar ini sengaja dibiarkan terbuka. Setiap butir ditandai `TODO(spec)` di kode dan tidak boleh ditebak. Butir yang sudah diputuskan di v0.4.3, v0.4.4, dan v0.4.5 diperbarui pada daftar ini.

| Butir | Keterangan |
|---|---|
| Event offline lama dan #9 | **Paket A diimplementasikan oleh `ADR-0111`** (menutup butir #1, #2, #3, #5, #6, #7, #9, #10, #11, dan #12): jendela *offline* normal memakai `TimePolicy` (`StrictLww` `15 menit` vs `OfflinePos` memakai `OfflinePolicy` `15 menit`..`7 hari`, baku `24 jam`, toleransi mundur baku `60 detik`), `#9` hanya me-`REJECT` waktu `< 0` atau `> clock_now + 15 menit`, posisi karantina `#14b` (`CLOCK_ROLLBACK_SUSPECTED`) dan `#14c` (`OFFLINE_WINDOW_EXCEEDED`) dijalankan setelah `#10`–`#12` dan `#14a`, kepala rantai perangkat (`device_head_hash` & `last_accepted_occurred_at`) tetap digeser saat karantina (`0010`/`0014`), `PendingReprocess` memakai `parked_at_micros`, pelepasan karantina usia/rollback memakai perintah bertanda tangan *owner* (`ATAGO_QUARANTINE_RELEASE_V1:`) + `atago.release_quarantined_to_ledger()`, serta klien `atago-vault-sql` menegakkan penjaga HLC dan `CertValidityWindow`. Butir **(8)** telah **ditutup** oleh `ADR-0112` (Paket B) dan butir **(4)** pencabutan sertifikat sebelum `not_after` telah **ditutup** oleh `ADR-0117` (seluruh butir `#1`–`#12` selesai). (Asal: `0018`, `0021`, `0039`, `ADR-0111`, `ADR-0112`, `ADR-0117`) |
| Aktor tak dikenal | Status aktor (`actors.status`: `ACTIVE`/`SUSPENDED`/`REVOKED`) telah **ditutup oleh `ADR-0117`** (migrasi `0017`; `REJECT/FORBIDDEN_CAPABILITY` pada `#11` dan `REJECT/STEP_UP_REQUIRED` untuk approver non-`ACTIVE` pada `#12`). Masih `TODO(spec)`: kode tolak khusus untuk rekaman aktor yang sama sekali tidak ada di `actors` (saat ini masih `BAD_ACTOR_SIG` pada `#6`). (Asal: `0029`, `ADR-0117`) |
| Pencabutan sertifikat | **Ditutup oleh `ADR-0117`** (migrasi `0017`): pencabutan sebelum `not_after` dicatat di tabel *append-only* `capability_cert_revocations` (`PK (tenant_id, cert_id)`, `FORCE ROW LEVEL SECURITY`), dibaca worker via `EXISTS(...)` di `lookup_cert`, dan ditolak `admit()` pada `#11` sebagai `REJECT/FORBIDDEN_CAPABILITY` (atau `REJECT/STEP_UP_REQUIRED` untuk approver `#12`) serta pada pelepasan karantina bersegel. (Asal: `ADR-0006`, `0021`, `ADR-0117`) |
| Reversal | Reversal ke diri sendiri (`reversal_of == event_id`) sudah diputuskan dan diimplementasikan sebagai `REJECT/MALFORMED` (bagian 5.1; ADR-0041 butir 3, ADR-0044). Reversal ganda untuk satu induk dalam satu tenant telah **diputuskan oleh ADR-0041 butir 1–2** dengan eksekusi karantina `DUPLICATE_REVERSAL` di worker **diimplementasikan pada Langkah 6**. Masih `TODO(spec)`: (1) siapa memverifikasi pembalikan arah jurnal induk; (2) penegakan ganda antar-batch dan konkurensi worker lanjutan; dan (3) pelepasan karantina serta nasib reversal `DUPLICATE_REVERSAL` setelah ditinjau. (Asal: 0024, 0041, 0044, 0074) |
| Pending dan karantina | Pemrosesan ulang kausal (`ADR-0078`), sapuan pending yatim (`ADR-0087`), alarm peringatan jumlah/umur pending tertua ke `stderr` (`ADR-0108`), pelepasan karantina usia/rollback bertanda tangan *owner* dan penggunaan status perangkat saat ini (`ADR-0111`, bagian `8.1`), serta penutupan `TODO(spec)` `ADMIT_LEDGER` tanpa baris jurnal (`NO_JOURNAL_ROWS`, `ADR-0084` D5) menjadi karantina permanen tanpa *retry* dan ditolak `release_quarantined_to_ledger()` (`ADR-0114`, migrasi `0016`) telah **diimplementasikan**. Batas horizon perangkat `STALE` 90 hari sebelum promosi permanen menjadi `REVOKED` (`expire_stale_devices_beyond_horizon`, Opsi A), batas keras jumlah `PENDING_CAUSAL` per *tenant* (`max_pending_per_tenant` + pagar DB 10.000 baris -> karantina permanen `PENDING_CAPACITY_EXCEEDED`), serta alarm transisi status `STUCK_ALARM` ke `stderr` untuk baris macet `U3` telah **diimplementasikan oleh `ADR-0118` Butir 1.2** (migrasi `0018`). Masih `TODO(spec)`: pelepasan karantina dan nasib event karantina `REVOKED_OR_STALE_DEVICE` bila perangkat kembali `ACTIVE`. (Asal: `0024`, `0025`, `0027`, `0031`, `0078`, `0087`, `0108`, `ADR-0111`, `ADR-0114`, `ADR-0118`) |
| `entry_id` ganda | Duplikat `entry_id` di dalam satu event sudah diputuskan dan diimplementasikan sebagai `REJECT/UNBALANCED` pada #10 (bagian 5.3; ADR-0040 butir 1, ADR-0042). Larangan `entry_id` yang sama pada event berbeda dalam satu tenant ditegakkan skema (`uq_ledger_entries_tenant_entry_id`, Langkah 5, `ADR-0074`), larangan *retry* rantai pada worker diimplementasikan pada Langkah 6 (`ADR-0088`), dan hasil akhirnya telah **ditutup oleh `ADR-0114`** (migrasi `0016`): dialihkan tanpa *retry* rantai ke karantina permanen `ENTRY_ID_COLLISION` dengan pergeseran `device_head_hash` pada jalur normal, serta ditolak oleh `atago.release_quarantined_to_ledger()`. (Asal: `0019`, `0040`, `0042`, `0074`, `0088`, `ADR-0114`) |
| Batas ukuran | Ukuran payload, jumlah baris `entries`, ukuran sertifikat, jumlah aksi, panjang teks aksi, dan kedalaman sarang. (Asal: 0010, 0019, 0020, 0021, 0033) |
| Tipe non-step-up dengan field approver | Sementara diabaikan. Kunci publik approver sama dengan kunci aktor tidak dilarang. (Asal: 0023) |
| Pemulihan perangkat setelah REJECT | **Diimplementasikan (Paket B, `ADR-0112`)**: migrasi `0015` (`inbox_rejections`, `record_inbox_reject`, `current_api_session`, `read_device_horizon`, `read_device_event_statuses`), pencatatan atomik `REJECT` di `atago-admit`, crate `atago-server` (lapisan DB Jalur A untuk `atago_api_user`), serta rekonsiliasi/resign/abandon & pemulihan HLC di `atago-vault-sql`. Lapisan transport HTTP/TLS + dekompresi `zstd` pada `atago-server` masih dipisahkan ke ADR pembuka dependensi jaringan. (Asal: `0004`, `0017`, `ADR-0112`) |
| Kunci ML-DSA-65 di klien | Penyimpanan benih 32-byte terbungkus DEK vault dan penandatanganan *hedged* pure FIPS 204 sudah diimplementasikan (`ADR-0093`). Adapter kunci perangkat keras masih `TODO(spec)` menunggu dukungan keystore platform. (Asal: 0034, 0093) |
| Syarat produksi `admit()` | Audit independen `ml-dsa`, `cargo-deny`, `cargo-fuzz`, dan perluasan gerbang build produksi ke seluruh workspace. (Asal: 0034, 0036, 0037) |
| Sumber kunci owner, pemilihan sertifikat, dan sesi worker | Pembacaan daftar `(tenant_id, session_id)` berurutan dari konfigurasi (`ADR-0097`) dan pemuatan kunci publik owner dari berkas *read-only* gagal-tertutup saat mulai (`ADR-0099`) telah ditetapkan. Masih `TODO(spec)`: aturan pemilihan sertifikat dan rotasi kunci owner. (Asal: 0021, 0030, 0073, 0097, 0099) |
| Vektor Emas 002 | Tidak punya berkas di `docs/`; byte-nya hanya hidup di uji. Penulisan berkas dokumentasi bersifat opsional dan harus disalin dari skrip dan uji yang ada. |
| Vault: kebijakan lanjutan & platform | Nilai enum `VaultPlatform`, `ProtectionLevel`, `DevicePasscodeStatus`, ambang RAM (`1.536 MiB` total / `256 MiB` tersedia), *anti-downgrade* KDF, PIN min `6` byte, `vault_meta.bin` v1/v2 (44/46 byte), kebijakan *tenant* bernilai tinggi (`VaultTierPolicy::HighValue`), alasan *fallback* Windows CNG/TPM ter-audit (`WindowsFallbackReason`), dan pembangunan `PRAGMA key` satu-alokasi `Zeroizing<String>` tanpa `format!` telah diratifikasi dan diimplementasikan (`ADR-0104`, `ADR-0116`). Tersisa di luar WSL: eksekusi nyata Windows CNG/TPM di host Windows 11 dan jembatan native Android Keystore / iOS Secure Enclave pada proyek Flutter (`ADR-0104` butir 6). (Asal: ADR-0060, 0065, 0104, 0116) |
