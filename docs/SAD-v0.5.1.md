# System Architecture Document (SAD): AtaGO Platform

> **Catatan (ADR-0065, 2026-11-21):** P5 (keystore gagal bukan PIN salah) dijawab oleh ADR-0065 (diimplementasikan dan diverifikasi, 2026-11-21). Byte blob, AAD, Vektor Emas 005, dan admit() tidak berubah.

**Versi dokumen:** 0.5.1 (amandemen `ADR-0176` atas v0.5.0; berdiri sendiri)
**Menggantikan:** SAD v0.5.0 (dan v0.4.7) sebagai acuan arsitektur tunggal. `docs/SAD-v0.5.0.md` tidak diubah dan dipertahankan sebagai riwayat. Berkas `docs/SAD-v0.4.7.md`, `docs/SAD-v0.4.6.md`, `docs/SAD-v0.4.3.md`, dan `docs/SAD-v0.4.2.md` tidak diubah dan dipertahankan sebagai riwayat.
**Status:** Final — Diratifikasi bersama `ADR-0176` (Rev. 3) sebagai acuan arsitektur tunggal AtaGO. Mengonsolidasikan `docs/SAD-v0.5.0.md` (Fase 8–12B, `ADR-0123` s.d. `ADR-0175`) serta amandemen penguatan desain `ADR-0176` Rev. 3. Dokumen ini memuat seluruh isi v0.4.0–v0.5.0 dan dapat dibaca tanpa merujuk berkas lain.
**Terakhir diperbarui:** 19 Desember 2026 (Ratifikasi `SAD v0.5.1` & `ADR-0176` Rev. 3)

Dokumen ini adalah satu-satunya sumber arsitektur. Kontrak modul bisnis lintas-industri dan paket Sembako terkunci pada `docs/rfc/multi-industry-kernel-and-sembako-contract.md` (`12B-0 v5` beserta errata tervalidasi), kontrak *sidecar* AI terkunci pada `docs/rfc/atago-neuro-v1.md` (menggantikan `atago-neuro-v0.md`), dan addendum eksoskeleton ekstrem serta ekstensi *frontier* terkunci pada `docs/rfc/exoskeleton-extreme-and-frontier-v1.md` (`ADR-0171`). Modul masa depan hanya menambah `event_type`, sub-map `body.ext.<namespace>`, dan template jurnal di atas pondasi yang sama.

Setiap kalimat yang baru sejak v0.4.3 ditandai `(Asal: <berkas ADR>)` supaya bisa ditelusuri ke `docs/adr/`.

---

## 0. Perubahan

### 0.00 Apa yang berubah dari v0.5.0 ke v0.5.1 (Asal: `ADR-0176`)

Amandemen desain hasil evaluasi 19 Desember 2026 (`ADR-0176` Rev. 3, **Diratifikasi**). Kontrak byte Bagian 4, `admit()` `#1`–`#15`, `Decision`/`RejectCode`, dan Vektor Emas `001`–`005` **tidak berubah**.

1. **Kebijakan PIN, `VaultKeyringV2`, `vault_recovery.bin`, & Backoff Monotonik (`§6.1`, D3):** format aditif `VaultKeyringV2` (multi-slot per `actor_id`, `device_bound_secret` wajib pada Kasir & Owner, uji beda PIN saat enroll Kasir; Kasir lupa PIN = cabut slot + *re-enroll* Jalur B); jeda bertahap berbasis **jam monotonik OS bebas NTP yang terus berdetak saat tidur (`CLOCK_BOOTTIME`/`elapsedRealtime`/`CLOCK_MONOTONIC_RAW`/`GetTickCount64`)** (`BackoffOnly` per-aktor + anti-*spray* perangkat); `WipeAfter(5)` global khusus `HighValue`; `WipeAfter(10)` opt-in dengan berkas pemulihan mandiri `vault_recovery.bin` (membungkus `DEK_main || DEK_owner || owner_actor_ed25519_seed`, mode `ResetPinAndContinue` vs `RecoveryDrainOnly`); klasifikasi `quick_sku_create` sebagai `OfflinePos` dan alarm `SYNC_OVERDUE` berbasis rasio per `TimePolicy`.
2. **Pemisahan data pemilik di perangkat (`§6.1`, `§8.2`, D4):** `owner_vault.db` terpisah dengan `DEK_owner`; pemisahan `review_inbox_triggers` (non-HPP di `vault.db`, atomik 1 transaksi Kasir) dari `owner_review_resolutions` (`owner_vault.db`); `owner_neuro_memory.db` tetap berkas terpisah memakai `DEK_neuro_owner` yang hanya dibuka host `atago-client-engine` tanpa menyentuh proses `:neuro`.
3. **PII di luar buku besar (`§8.4`, D5):** `party_ref` di ledger; data pribadi di `tenant_party_pii`; verifikator murni amplop PII (`"ATAGO_PII_V1:"`) di `atago_core::pii_envelope` (tidak menyentuh `device_prev_hash`); `PII_UPSERT` offline + `LanPiiSyncBatch` (`12A`); `PII_ERASE` **wajib *online-only* Jalur B** eksklusif Owner dengan *legal hold* piutang aktif (`ar_open_invoices`).
4. **Kelayakan arsip partisi & batas reversal (`§7.5`, D6):** segel berkala semua tenant, `MAX_REVERSAL_AND_RETURN_WINDOW_DAYS = 180` (`180 + 90 < 365`, ditegakkan di klien + `atago-admit` -> `REVERSAL_WINDOW_EXCEEDED`, `0` perubahan `admit()`), syarat ketiadaan pending/karantina yang merujuk induk di partisi `P`, dan retensi `ledger_event_keys`.
5. **Gerbang Bukti Lapangan `G-FIELD` & status `[K]/[T]` (`§12`, `§14`, D1/D2)**, **pembekuan skala (D7)**, **audit independen terbatas `A-1` + Profil Operasi Pilot & strategi `SPKI Pinning` OpenBao Private CA + `ATAGO_PIN_BUNDLE_V1:` (D8)**.
6. **Sinkronisasi penuh lintas dokumen (D9):** `SAD-v0.5.1.md`, `ROADMAP.md`, `CLAUDE.md`, dan `ADR-0176` Rev. 3 (Diratifikasi).

### 0.0 Apa yang berubah dari v0.4.7

Dokumen ini menurunkan `docs/SAD-v0.4.7.md` dengan mengonsolidasikan implementasi yang telah lulus gerbang mesin (`ADR-0123`–`ADR-0161`) dan menetapkan spesifikasi arsitektur eksoskeleton performa tinggi serta *perimeter edge* mandiri (`ADR-0162`). **Kontrak byte Bagian 4, Vektor Emas `001`–`004` (event) dan `005` (blob vault), fungsi murni `atago_core::admit()`, enum `Decision`/`RejectCode`, urutan pemeriksaan `#1`–`#15`, dan tanda tangan *approver* `"ATAGO_APPROVE_V1:" || preimage` tidak berubah satu byte pun.**

1. **Sovereign Perimeter Edge & Zero-Trust Origin Cloaking (`Bagian 2`, `2.1`, `2.2`, `8.3`, `10`, `11`, Asal: `ADR-0162`):**
   - Menggantikan ketergantungan pada CDN/WAF pihak ketiga dengan arsitektur **Sovereign Edge Stack** mandiri di node perbatasan terpisah (`atago-edge` berbasis Rust **`Pingora`** + `rustls` TLS 1.3 + Linux **`eBPF/XDP`** `aya` + **`nftables`**) yang terhubung ke *origin* tertutup melalui **`WireGuard` + `mTLS 1.3`**.
   - Pengelolaan PKI mandiri melalui **`OpenBao` / `step-ca`** agar rotasi sertifikat dan **SPKI Pinning (`>= 2` pin)** pada Klien Kelas A berada dalam kendali penuh AtaGO tanpa risiko pemutusan oleh pihak ketiga.
   - Perlindungan *API Shield* & anti-bot tanpa *script* pihak ketiga (menjaga *Strict CSP* tetap bersih dengan PoW JS murni tanpa `wasm-unsafe-eval`): *GCRA rate limiter*, inspeksi awal bingkai CBOR/`zstd` pasca-terminasi TLS (`<= 1 MiB` rute umum, `<= 2 MiB` khusus `/v1/sync/ingest`, pengecualian *allowlist* *webhook* JSON+HMAC `<= 64 KiB`), dan tantangan **BLAKE3 Proof-of-Work (PoW)** pada rute autentikasi Web Kelas B.
   - Klarifikasi `ADR 012`: proses *origin* (`atago-server`, `atago-admit`) tetap bebas dari logika DDoS, sedangkan proksi perimeter terpisah `atago-edge` bertanggung jawab atas pertahanan tepi.
2. **Eksoskeleton Klien Kelas A & LAN P2P (`Bagian 3`, `6.1`, `6.2`, `10`, `13`, Asal: `ADR-0145`–`0149`, `ADR-0162`):**
   - **Zero-Copy `rkyv` Cache:** `projection_cache` lokal menggunakan struktur `rkyv` bertipe *little-endian* eksplisit (`rkyv::rend::i64_le`, `u64_le`) dengan validator aman `rkyv::access` (0 `unsafe`, lintas arsitektur ARM & x86_64) untuk pembacaan katalog/harga tanpa alokasi *heap*.
   - **Kompresi `Zstd Dictionary` & *Fallback* Standar:** Diterapkan pada bingkai transpor jaringan (`Jalur A` & `LAN P2P`, dengan `dict_id` eksplisit di *header* bingkai serta *fallback* otomatis ke `zstd` standar tanpa kamus bagi klien *offline* lama) dan halaman `projection_cache` lokal (sementara `append_only_ledger.payload` tetap CBOR kanonis mentah agar verifikasi audit historis tidak bergantung pada versi kamus eksternal).
   - **Compile-Time Zero-HPP (`Typestate Session<Role>`):** `atago-client-engine` memisahkan `Session<Cashier>` dan `Session<Owner>` pada level tipe kompiler Rust sebagai lapis pertahanan tambahan di atas PostgreSQL `FORCE RLS` dan SQLCipher.
   - **RAM Key Locking (`mlock` / `VirtualLock`):** FFI `mlock`/`VirtualLock` diisolasi di crate nol-dependensi `crates/atago-memlock-sys` (`ADR-0165`) dan dibungkus *trait* aman `SecretMemoryLocker` di `atago-vault-platform` khusus halaman kunci kecil (4–16 KiB berisi DEK & benih tanda tangan), menjaga `#![forbid(unsafe_code)]` pada `atago-core`, `atago-vault-platform`, `atago-vault-sql`, dan `atago-client-engine`, dengan degradasi anggun bila kuota `RLIMIT_MEMLOCK` terbatas.
   - **Blackbox Ring Buffer & `SQLCipher auto_vacuum`:** Buffer telemetri biner siklik 1–2 MB di RAM (bebas PIN/DEK/kunci/payload mentah) yang ditulis terenkripsi ke disk hanya saat terjadi *error* atau `QUARANTINE`, disertai `SQLCipher auto_vacuum` agar ukuran berkas `.db` lokal tetap beberapa MB di perangkat RAM 3–4 GB.
   - **Invarian Ergonomi Alur Kerja (`Bagian 6.2`):** Mengunci kontrak perilaku *zero-friction* pada `atago-client-engine` (jalur tunai maksimal 2 aksi, *single-intent* dengan *progressive disclosure* untuk kasbon/retur/wadah, pelestarian keranjang `parked_carts` saat *idle lock*, serta pemetaan status teknis ke tindakan operasional tanpa mengunci detail visual).
   - **LAN P2P `IBLT (1-RTT)` + `Merkle-bucket`:** Menambahkan sketsa *Invertible Bloom Lookup Table* (IBLT) 1-RTT di depan protokol `Merkle-bucket` (`mTLS 1.3 + X25519MLKEM768`, `ADR-0145`–`0149`) untuk menyamakan selisih hingga ~500 event dalam satu putaran paket Wi-Fi, dengan *fallback* otomatis ke `Merkle-bucket` bila sketsa jenuh.
3. **Eksoskeleton Ingestion & Worker (`Bagian 7.1`–`7.3`, `10`, `13`, Asal: `ADR-0162`):**
   - **`tenant_shard_map`:** Tabel direktori perutean sel database (*Cell Sharding*) di `atago-server` / `atago-edge` untuk penskalaan horizontal multi-klaster PostgreSQL 18.
   - **`LMAX Single-Writer Ring Buffer`:** Antrean bebas kunci (*lock-free ring buffer*) per kelompok tenant di dalam `atago-admit` untuk menghilangkan rebutan kunci baris antar-thread.
   - **Paralel `verify_strict` (`rayon`):** Verifikasi batch 250 tanda tangan Ed25519 dijalankan paralel lintas inti CPU menggunakan `verify_strict` (mempertahankan kepatuhan ketat `SAD §4.9` / `ADR-0008` dan menghindari celah *malleability* pada `verify_batch` standar).
   - **Compile-Time KMS Seal (`AdmitResult<KmsSealed>`):** Pembungkus tipe status di `atago-admit` yang menjamin secara kompilasi bahwa `apply_admitted()` mustahil dipanggil tanpa tanda tangan segel KMS yang sah, dikombinasikan dengan penyisipan massal `UNNEST`.
4. **Upgrade Skema PostgreSQL 18, `Checkpoint V6 + MMR`, & Arsip Dingin S3 WORM Parquet (`Bagian 3.1`, `3.2`, `7.5`, `8.3`, `13`, Asal: `ADR-0162`):**
   - **Partisi Harian `sync_inbox` (`pg_partman`, Anti-TOCTOU):** Partisi berbasis `received_day` (PK `(tenant_id, event_id, received_day)`). Penghapusan wajib menunggu `received_day < CURRENT_DATE - 2`, menjalankan `ALTER TABLE ... DETACH PARTITION CONCURRENTLY`, memverifikasi `NOT EXISTS (... WHERE processed_at IS NULL)` pada tabel yang sudah terlepas, baru `DROP TABLE`.
   - **Cell Sharding + Flat Monthly `RANGE (applied_at)`, Global Guard Tables, `UUIDv7/ULID`, `PgBouncer`, & `FILLFACTOR 100/70` (Amandemen `ADR-0171`):** Menggantikan subpartisi `RANGE × HASH` dengan *Cell Sharding* (`tenant_shard_map`) + partisi datar bulanan `PARTITION BY RANGE (applied_at)` (`FILLFACTOR = 100`, indeks `tenant_id`-first) pada tabel riwayat volume tinggi, serta `FILLFACTOR = 70` (*HOT updates*) pada tabel mutabel. Keunikan global lintas bulan dijaga tabel kunci non-partisi tipis (`ledger_event_keys`, `ledger_entry_keys`), sedangkan anti-*fork* global dikunci *Compare-And-Swap* eksplisit pada `tenant_chain_heads` (`ROW_COUNT = 1`). Generator wajib memancarkan `UUIDv7`/`ULID` kronologis (*append-right* B-Tree), dan koneksi produksi melewati `PgBouncer` (*transaction pooling* + `SET LOCAL`) dengan `current_tenant()` bertipe `STABLE`.
   - **Agregat Harian (`daily_account_rollups`) & `Checkpoint V6 + MMR Peaks`:** `atago-projector` memperbarui `daily_account_rollups` secara atomik (mesin laporan laba rugi `12B-4`) sekaligus memelihara puncak **Merkle Mountain Range (MMR)** di dalam **Checkpoint Epoch V6**, menghasilkan bukti inklusi logaritmik $O(\log N)$ (~500 byte) untuk `atago-auditor`.
   - **Arsip Dingin S3 WORM Parquet (`ZSTD-9`) + `DuckDB`:** Amandemen terukur atas `NO_RAW_LEDGER_DELETE` (`SAD §13`, `ADR-0134`): partisi buku besar berusia >1 tahun yang telah tersegel di `Checkpoint V6 + MMR` dan terverifikasi `atago-auditor` dapat dilepas memakai `ALTER TABLE ... DETACH PARTITION` (bukan `DELETE`) ke **berkas Apache Parquet (`ZSTD-9`) terenkripsi per tenant** (`<tenant_id>.parquet`, syarat `MAX(seq) <= checkpoint_v6.last_server_seq` + verifikasi auditor) di **`Garage` / `MinIO`** (*Object Lock `COMPLIANCE`* + `SSE-KMS`), bebas PII sesuai UU PDP (`12B-0 v5 §8`), dan di-query dari `Session<Owner>` menggunakan **`DuckDB`** (*presigned URL* per tenant).
5. **Simulasi Chaos DST & Observability Ringan (`Bagian 8.3`, `9`, `12`, Asal: `ADR-0162`):**
   - Penambahan **Full Deterministic Simulation Testing (Chaos Injection)** pada `atago-sim` (injeksi lonjakan jam, partisi jaringan, disk penuh/korup, *crash* worker/KMS) serta tumpukan pemantauan ringan **`Vector` + `VictoriaMetrics` + `VictoriaLogs`** (tersaring ketat dari rahasia dan payload mentah).

### 0.0a Apa yang berubah dari v0.4.6 ke v0.4.7

Dokumen v0.4.7 menyelaraskan implementasi `ADR-0120` (`JournalPolicy` & migrasi `0019`), Tahap 1 modul POS pertama `M-1` (`ADR-0121`, `atago-projector`, migrasi `0020`, `server_now_micros`, `rebuild_projection_cache`), serta arsitektur klien multiplatform 5 platform (`ADR-0122`: *Shared Rust Core + Thin UI*, Linux `1B`, Web `atago-agent` & `WEB_VIRTUAL_TERMINAL`, matriks enkripsi `Bagian 2.1` & `4.11`).

### 0.0b Apa yang berubah dari v0.4.5 ke v0.4.6

Dokumen v0.4.6 meratifikasi `ADR-0118` (batas ukuran, kapasitas *pending* `10.000`/tenant, promosi `STALE -> REVOKED` 90 hari, migrasi `0018`) serta `ADR-0119` (kontrak reduksi proyeksi CRDT *Pure CmRDT* dan enam penutup celah pada lapisan baca server/klien).

### 0.0c Apa yang berubah dari v0.4.4 ke v0.4.5

Dokumen v0.4.5 mengonsolidasikan keputusan Langkah 4 dan Langkah 6 (`ADR-0075` s.d. `ADR-0117`) tanpa mengubah kontrak byte, canonical CBOR, preimage hash, maupun urutan pemeriksaan `#1`–`#15`.

### 0.1–0.4 Riwayat v0.4.0 s.d. v0.4.4

Seluruh ketetapan v0.4.0–v0.4.4 (`ADR-0001`–`ADR-0074`, ekstensi C `atago_ed25519` pada PostgreSQL 18+, `FORCE ROW LEVEL SECURITY`, Vektor Emas `001`–`004`) tetap berlaku penuh dan tidak berubah.

---

## 1. Tujuan dan invarian

AtaGO adalah sistem operasi bisnis dan POS offline-first untuk ritel/UMKM hingga jaringan distribusi, dengan buku besar yang tidak bisa digerakkan hanya karena seseorang bisa menulis SQL.

1. Eksekusi lokal 0 ms pada Klien Kelas A (*Offline Vault Terminal*). Jual, void yang sudah diotorisasi secara lokal, dan cetak struk tidak menunggu jaringan, termasuk setelah boot dingin. Pengecualian eksplisit hanya berlaku pada mode *Online-Only Web Cashier* (`WEB_VIRTUAL_TERMINAL`, Klien Kelas B), yang wajib gagal-tertutup (*fail-closed*) saat koneksi putus dan dilarang mengantrekan transaksi secara offline di browser (Asal: `ADR-0122`).
2. Dua jalur. Jalur A: CRDT, HLC, eventual consistency. Jalur B: RPC ACID untuk sesi, perangkat, sertifikat kapabilitas, pembayaran digital, payout, tutup buku, serta eksekusi *Online-Only Web Cashier* jika diaktifkan oleh *tenant*. Auditor boleh membekukan jalur B tanpa menghentikan penerimaan inbox.
3. Tiga kemampuan. atago_api_user hanya menulis sync_inbox. atago_core::admit() memutuskan tanpa SQL. atago_admit menulis hanya lewat SECURITY DEFINER apply_admitted(), setelah segel Ed25519 (`AdmitResult<KmsSealed>`). Proyektor membaca ledger dan menulis proyeksi hanya sebagai `atago_projector`.
4. Buku besar immutable. Koreksi adalah reversal. Uang BIGINT/i64. Stok NUMERIC(18,4). Saldo jurnal nol per event_id saat COMMIT untuk tipe `JournalPolicy::Required` (`0` baris untuk `JournalPolicy::Forbidden`).
5. Anti-fork struktural. prev_event_hash bytea NOT NULL, genesis 32 byte nol, induk wajib ada. Anti-fork lintas partisi waktu dikunci lewat Compare-And-Swap atomik eksplisit pada tenant_chain_heads (`UPDATE ... WHERE tenant_id = $t AND head_event_hash = $expected_prev` wajib mengubah 1 baris) disertai tabel kunci global non-partisi (`ledger_event_keys`, `ledger_entry_keys`) saat partisi bulanan `RANGE (applied_at)` aktif (`S3+`, `ADR-0171`). Tabrakan diulang, bukan dikunci advisory.
6. Multi-tenant. FORCE ROW LEVEL SECURITY. Tenant diambil dari sesi, bukan dari body klien.
7. Orang dan perangkat terpisah. Perangkat punya kunci hardware (atau OS keystore). Orang punya kunci aktor yang terbuka hanya setelah PIN atau biometrik (atau FIDO2 Passkey pada Web Online-Only). Jabatan tidak dipercaya dari payload yang ditandatangani sendiri.
8. Uji deterministik. atago-sim (termasuk Chaos DST) wajib hijau sebelum kode pondasi masuk produksi.
9. UI Tipis (*Zero-Logic UI*) & Larangan Rahasia di Browser (Asal: `ADR-0122`). Seluruh perhitungan uang (`i64`), stok (`Decimal`), pembentukan jurnal, dan logika bisnis klien hidup di crate Rust terpusat (`atago-client-engine` + `atago-core`), bukan di kode UI (Kotlin/Swift/JS/TS). Browser murni dilarang keras menyimpan DEK vault, SQLCipher, atau kunci privat perangkat/aktor jangka panjang.
10. Kedaulatan Infrastruktur (*Zero Vendor Lock-In*, Asal: `ADR-0162`). Seluruh komponen *edge*, PKI, antrean, penyimpanan panas/dingin, dan pemantauan berjalan di atas primitif kernel/open-source yang dapat di-host mandiri tanpa ketergantungan pada CDN atau layanan tertutup pihak ketiga.

Mata uang pondasi: IDR, satuan minor = rupiah utuh. Bukan float.

---

## 2. Lima lapis & Sovereign Perimeter Edge

1. **Klien / Kasir (5 Platform, pola *Shared Rust Core + Thin UI*, Asal: `ADR-0122`, `ADR-0162`):**
   - **Kelas A (`Offline Vault Terminal` — Android, iOS, Windows, Linux, serta `Web UI + atago-agent` lokal):** Layar tipis (Kotlin/Compose di Android & Swift/SwiftUI di iOS via `UniFFI`; Rust Native Desktop UI di Windows/Linux; atau Browser UI yang berbicara lewat saluran lokal terautentikasi ke daemon Rust `atago-agent`), mesin klien terpadu `atago-client-engine` + `atago-core` (`Typestate Session<Role>`, *zero-copy* `rkyv` cache, `Zstd Dict`, `mlock` halaman kunci di `crates/atago-memlock-sys` via `atago-vault-platform`, *Blackbox Ring Buffer*, `SQLCipher auto_vacuum`, serta sinkronisasi LAN P2P `IBLT 1-RTT` + `Merkle-bucket`).
   - **Kelas B (`Web Backoffice & Online-Only Terminal` — Browser murni tanpa *agent*):** Web SPA/PWA untuk *Owner Backoffice*, manajemen RBAC/sertifikat, laporan HPP, monitor audit, serta opsi *Online-Only Web Cashier* (`WEB_VIRTUAL_TERMINAL`) yang berkomunikasi langsung ke Jalur B (`atago-server`) memakai WebAuthn/Passkey (`FIDO2`) dan sesi pendek `HttpOnly`; mengompilasi `atago-core` ke `wasm32` hanya untuk verifikasi/pembacaan deterministik *read-only* tanpa pernah menyimpan DEK, SQLCipher, atau kunci privat jangka panjang di browser.
2. **Sovereign Perimeter Edge (`atago-edge` + `XDP`, Asal: `ADR-0162`):**
   - Proksi perbatasan Rust mandiri berbasis **`Pingora`** (`rustls` TLS 1.3) di belakang filter kernel Linux **`eBPF/XDP`** (`aya` pada *crate* terisolasi `atago-xdp`) dan **`nftables`** SYN cookies.
   - `atago-xdp` (`eBPF/XDP`) dibatasi pada pertahanan **L3/L4** (payload terenkripsi TLS 1.3 / QUIC). Pasca-terminasi TLS, `atago-edge` menjalankan PKI sesuai jenis klien (CA publik ACME untuk browser Web Kelas B; **`OpenBao` / `step-ca`** + **SPKI Pinning `>= 2` pin** untuk Klien Kelas A), *GCRA rate limiting*, inspeksi bingkai CBOR/`zstd` (**`<= 2 MiB`** khusus `/v1/sync/ingest`, `<= 1 MiB` rute umum, *allowlist* *webhook* JSON+HMAC `<= 64 KiB`), tantangan **BLAKE3 PoW** JS murni untuk login Web Kelas B, serta terowongan tertutup **`WireGuard` + `mTLS 1.3`** menuju *origin*.
3. **Origin Server & Worker (Tertutup di balik WireGuard, tanpa port publik):**
   - `atago-server` (Jalur A inbox `/healthz`, `/v1/sync/ingest`, `/v1/sync/status` & Jalur B RPC ACID + perutean sel via `tenant_shard_map`).
   - `atago-admit` tanpa port: *LMAX Single-Writer Ring Buffer* per kelompok tenant, paralel `verify_strict` via `rayon`, fungsi murni `admit()`, dan tipe segel wajib `AdmitResult<KmsSealed>` lewat KMS (`OpenBao` / Cloud KMS).
   - `atago-projector` membaca ledger dan memperbarui proyeksi kasir/owner, `daily_account_rollups`, serta puncak **MMR** (`Checkpoint Epoch V6`).
   - `atago-auditor` verifikasi rantai, FIDO2 witness, bukti inklusi MMR $O(\log N)$, dan jangkar WORM.
4. **Hot, Warm, & Cold Storage (`PostgreSQL 18+` + `Garage/MinIO WORM Parquet` + `DuckDB`):**
   - PostgreSQL 18 (lingkungan target 18.6+): partisi harian `sync_inbox` (`pg_partman`, anti-TOCTOU `DETACH PARTITION CONCURRENTLY`), *Cell Sharding* + partisi datar bulanan `RANGE (applied_at)` (`ADR-0171`) dengan tabel kunci global non-partisi (`ledger_event_keys`, `ledger_entry_keys`), `FILLFACTOR 100/70`, `PgBouncer` (*transaction pooling*), kompresi TOAST (`EXTERNAL`/`lz4`) + Btrfs/ZFS `zstd`, `apply_admitted()`, dan `FORCE ROW LEVEL SECURITY`.
   - Arsip dingin yang memenuhi `MAX(seq) <= checkpoint_v6.last_server_seq` + verifikasi auditor di-`DETACH PARTITION` ke **Parquet (`ZSTD-9`) terenkripsi per tenant** di **`Garage` / `MinIO`** (*S3 Object Lock `COMPLIANCE`* + `SSE-KMS`) bersama bukti MMR, untuk kueri `Session<Owner>` via **`DuckDB`**.
5. **`atago-sim` (Full DST Chaos Injection), `TLA+`, & `Kani` di CI.**

### 2.1 Spesifikasi Enkripsi Lalu Lintas & Data Sensitif (*Transport & At-Rest*)

Seluruh lalu lintas data sensitif wajib terenkripsi secara kuat menggunakan primitif transpor dan penyimpanan yang sesuai perannya. Spesifikasi wajib per *hop*:

| Jalur / *Hop* | Standar Enkripsi & Autentikasi Wajib | Aturan Ketat Produksi |
|---|---|---|
| **1. Klien $\leftrightarrow$ Sovereign Edge (`atago-edge`, Jalur A & B)** | **TLS 1.3** *AEAD* ketat (`TLS_AES_256_GCM_SHA384` / `TLS_CHACHA20_POLY1305_SHA256`), `X25519` / `X25519MLKEM768`; **CA publik (ACME)** untuk browser Web Kelas B, **`OpenBao`/`step-ca`** untuk Klien Kelas A. | TLS $\le 1.2$ ditolak. Klien Kelas A wajib **SPKI Pinning** (`>= 2` pin). Pada Profil Operasi Pilot (sebelum `E1+`), reverse proxy TLS 1.3 memisahkan listener Web Kelas B (ACME publik) dari listener Klien Kelas A (Private CA `OpenBao`, 2 pin SPKI Intermediate CA aktif + cadangan). Prosedur pemulihan pin kedaluwarsa (`Pin-Expiry Recovery`): perangkat tetap berjalan lokal 0 ms tanpa menurunkan TLS, dan dipulihkan via pembaruan aplikasi bertanda tangan atau impor `ATAGO_PIN_BUNDLE_V1:` bertanda tangan Root Pinning Key AtaGO oleh `Session<Owner>`. Web Kelas B wajib **HSTS** (`max-age=31536000; includeSubDomains`) & menolak HTTP polos. |
| **1b. `atago-edge` $\leftrightarrow$ Origin (`atago-server`)** | **WireGuard** (UDP terenkripsi) dibungkus **Mutual TLS 1.3 (mTLS)** sertifikat *internal CA* per node. | Node *origin* menutup 100% port publik; trafik di luar antarmuka `wg0` dijatuhkan pada level firewall host. |
| **2a. Browser $\leftrightarrow$ `atago-agent` (*Loopback* `127.0.0.1`)** | **TLS 1.3 (`https://` / `wss://`)** memakai **Local Root CA** per perangkat dengan ekstensi X.509 **`Name Constraints`** kritis (`localhost`, `127.0.0.1`, `::1`; LAN memakai CA baris `2b`) + token *pairing* lokal + validasi ketat `Origin`/`Host` + *preflight* **PNA**. | Mencegah *DNS rebinding*, *CSRF* lokal, serta pemblokiran PNA oleh browser modern; komunikasi tanpa otentikasi token/origin ditolak. |
| **2b. Browser $\leftrightarrow$ `atago-agent` (LAN Toko) & Sinkronisasi LAN (`12A`)** | **Mutual TLS 1.3 (mTLS)** berbasis sertifikat CA internal *tenant*/toko + pertukaran kunci *hybrid post-quantum* **`X25519MLKEM768`** (`ADR-0145`). | Dilarang keras memakai `http://` atau `ws://` polos di jaringan Wi-Fi/LAN toko. |
| **3. Layanan Origin (`server`, `admit`, `projector`, `auditor`) $\leftrightarrow$ PostgreSQL 18+** | **TLS 1.3 (`--db-ssl-mode verify-full`)** dengan verifikasi *root CA* privat (disarankan mTLS sertifikat klien per *role*). | Mode `disable` dilarang keras di produksi dan hanya diizinkan pada *loopback* / *Unix domain socket* pengembangan lokal (`ADR-0103`). |
| **4. `atago-admit` $\leftrightarrow$ KMS/HSM & `atago-auditor` $\leftrightarrow$ WORM S3 (`Garage`/`MinIO`)** | **HTTPS TLS 1.3** + **mTLS** / identitas *workload* IAM ke KMS (`OpenBao` / Cloud KMS); objek WORM Parquet & log audit dienkripsi *at-rest* dengan **SSE-KMS**. | Mode `http://` KMS ditolak di luar *loopback* dev lokal (`ADR-0102`); akun/bucket penyimpanan WORM terkunci *Object Lock `COMPLIANCE`*. |
| **5. Vault Lokal Klien Kelas A (*At-Rest*)** | **SQLCipher** (`AES-256-CBC` + `HMAC-SHA512`), DEK 256-bit dibungkus **XChaCha20-Poly1305** + KEK **Argon2id**, `MldsaSeedBlob` dibungkus **XChaCha20-Poly1305**, halaman kunci dikunci **`mlock`/`VirtualLock`**, metadata dilindungi `blake3::derive_key` + MAC. | *Zeroize* DEK & kunci aktor dari RAM saat *idle lock* (5 menit / ganti *shift*). PIN, DEK, kunci mentah, token sesi, dan *payload* sensitif tidak pernah dikirim polos maupun dicetak ke `RejectLog`, `RoundLogger`, *Blackbox Ring Buffer*, atau `VictoriaLogs`. |

### 2.2 Matriks Teknologi Terpadu (Zero Vendor Lock-In, Asal: `ADR-0162`)

| Lapisan | Teknologi Inti & Pendamping | Peran dalam Arsitektur AtaGO |
|---|---|---|
| **Klien Kelas A (`11A`–`11D`)** | Rust (`atago-client-engine`), `SQLCipher`, `rkyv` (`i64_le`/`u64_le`), `Zstd Dict`, `mlock`, *Blackbox Ring Buffer* | Eksekusi POS 0 ms, *zero-copy cache* tanpa alokasi *heap*, *compile-time* `Session<Cashier>` vs `Session<Owner>`, dan ukuran DB kecil via `auto_vacuum`. |
| **Sinkronisasi LAN (`12A`)** | `mTLS 1.3` + `X25519MLKEM768`, `IBLT (1-RTT)`, `Merkle-bucket` | Rekonsiliasi delta antar-kasir dalam 1 RTT Wi-Fi ($\le 500$ event selisih), dengan *fallback* otomatis ke `Merkle-bucket` saat jenuh. |
| **Sovereign Edge** | Linux `eBPF/XDP` (`aya`), `nftables`, Rust `Pingora`, `OpenBao`/`step-ca`, `WireGuard` | Mitigasi DDoS L3/L4 di level NIC, terminasi TLS 1.3, PKI SPKI Pinning mandiri, *GCRA rate limit*, *BLAKE3 PoW* anti-bot, dan *origin cloaking*. |
| **Ingestion & Worker** | `tenant_shard_map`, `LMAX Ring Buffer`, `rayon` (`verify_strict`), `AdmitResult<KmsSealed>`, `UNNEST` | Penskalaan horizontal *cell-sharding*, antrean *single-writer* bebas *lock*, verifikasi ketat paralel, dan jaminan kompilasi segel KMS. |
| **Storage & Analitik** | `PostgreSQL 18`, `pg_partman`, `PgBouncer`, `Btrfs/ZFS zstd`, `Parquet (ZSTD-9)`, `Garage`/`MinIO` WORM, `DuckDB` | Partisi harian `sync_inbox` (anti-TOCTOU `DETACH CONCURRENTLY`), *Cell Sharding* + datar bulanan `RANGE (applied_at)` + tabel kunci global (`ledger_event_keys`, `ledger_entry_keys`), `UUIDv7`/`ULID`, MMR Peaks (`Checkpoint V6`), dan Parquet per tenant terenkripsi. |
| **Observability & Verifikasi** | `Vector`, `VictoriaMetrics`, `VictoriaLogs`, `atago-sim` (Chaos DST), `TLA+`, `Kani` | Telemetri ringan bebas kebocoran rahasia, simulasi kekacauan multi-tahun dalam hitungan menit, dan bukti formal konkurensi. |

---

## 3. Jalur data

| Jalur | Isi | Konsistensi |
|---|---|---|
| A, optimistic | Penjualan, void/refund, stok, katalog, harga dari Klien Kelas A. Delta maksimal 250 event **atau** plafon *byte-budget* (`<= 12 MiB` tak-terkompresi, target `<= 1,5 MiB` terkompresi; plafon `/v1/sync/ingest` `2 MiB`), `zstd` (dengan dukungan kamus ternegosiasi pada bingkai transpor), HLC, tanda tangan perangkat + aktor. | Eventual, setelah admit() |
| B, authoritative | Login, sesi, enroll/cabut perangkat, sertifikat kapabilitas, bekukan jalur B, QRIS/VA, payout, tutup buku, serta transaksi *Online-Only Web Cashier* (`WEB_VIRTUAL_TERMINAL`, via WebAuthn FIDO2). | ACID, wajib online |

Struktur CRDT yang tetap:

- Penjualan dan void: himpunan event plus reversal (`G-Set + 1:1 Reversal`). Bukan edit baris lama.
- Stok: `PN-Counter`. Oversell memunculkan flag rekonsiliasi (`oversell_flag` / `needs_review`), bukan menghapus event.
- Katalog dan harga: `LWW-Register` per atribut berbasis HLC; drift masa depan `> 15 menit` ditolak `CLOCK_DRIFT`, sedangkan *timestamp* masa lalu `> 15 menit` pada mutasi katalog/harga eksisting (`StrictLww`) masuk `QUARANTINE (OFFLINE_WINDOW_EXCEEDED)`. Tipe `OfflinePos` (penjualan, `quick_sku_create` *create-only* ber-ID unik `QSKU-<8hex>`, dan sejenisnya) memakai `OfflinePolicy.max_normal_age_micros` per tenant (`15 menit`..`7 hari`, baku `24 jam`) (`§5 #9 & #14c`). Perangkat yang offline melewati jendela ini tidak kehilangan event: seluruhnya masuk karantina menunggu rilis owner, dan klien memberi peringatan dini `SYNC_OVERDUE` berbasis rasio terketat per `TimePolicy` (`§6.1`, `ADR-0176` D3d).

### 3.1 Kontrak Proyeksi CRDT & Rollup Harian (Asal: `ADR-0119`, `ADR-0120`, `ADR-0121`, `ADR-0162`)

- **Reduksi Murni & Replayable:** `atago-projector` (bekerja sebagai *role* `atago_projector`) menjalankan reduksi deterministik murni $R(\text{state}, \text{event}) \rightarrow \text{state}'$ di atas buku besar *append-only*, melacak posisi lewat `atago.projection_offsets` dan siklus hidup event via `atago.projected_events` (`ACTIVE -> REVERSED`, migrasi `0020`) dalam transaksi yang sama dengan *UPSERT* proyeksi, dan dapat di-*replay* penuh dari nol dengan hasil bit-identik.
- **Agregat Akuntansi Harian (`daily_account_rollups`, Asal: `ADR-0162`):** Dalam transaksi proyeksi yang sama dengan `projected_events`, `atago-projector` mengakumulasikan mutasi debit dan kredit per `(tenant_id, location_id, business_date_utc, account_code)` ke tabel `atago.daily_account_rollups` (dilindungi `FORCE ROW LEVEL SECURITY` dan *Zero-HPP Isolation* terhadap `atago_cashier_reader`), sehingga laporan laba rugi dan neraca saldo multi-cabang (`12B-4`) terbaca dalam $O(1)$ tanpa memindai ulang jutaan baris `ledger_entries`.
- **Kebijakan Jurnal (`JournalPolicy`):** `Required` untuk *event* finansial (`NO_JOURNAL_ROWS` jika kosong, `ADR-0114`) dan `Forbidden` untuk *event* katalog/harga/mutasi non-jurnal (`p_entries = []`, atau karantina permanen `UNEXPECTED_JOURNAL_ROWS` di migrasi `0019` bila membawa `body.entries`).
- **Penjualan, Void, & Retur Parsial (`G-Set` + `1:1 Reversal` + `sales_return`, `ADR-0121`, `ADR-0160`, `ADR-0161`):** Pembatalan penuh (`body.reversal_of`) mengubah status induk `ACTIVE -> REVERSED` (dijaga `uq_ledger_single_reversal_per_parent` di ledger serta `enforce_projected_event_transition()` pada `atago.projected_events`), memulihkan alokasi batch FEFO dari `atago.sale_stock_allocations`. Retur parsial (`sales_return`) memulihkan stok dan HPP MAC secara proporsional sesuai `E-164`–`E-174`.
- **Stok (`PN-Counter`, `NUMERIC(18,4)`):** Dalam CBOR deterministik, kuantitas disimpan sebagai integer berskala tetap `qty_scaled` ($10^4$, `QTY_SCALE = 10_000`, `> 0`); mutasi berupa delta relatif $\sum P - \sum N$; *oversell* luring tetap diterapkan sambil menyalakan `oversell_flag = true` / `needs_review = true`.
- **Katalog & Harga (`LWW-Register` *Field-Level*):** Di bawah `TimePolicy::StrictLww`, tiap atribut menyimpan `(X_hlc_us, X_event_id)` dan ditimpa hanya bila `(occurred_at, event_id) > (X_hlc_us, X_event_id)`.
- **Penangkal *Clock-Skew* (`server_now_micros`):** Respons Jalur A (`/v1/sync/ingest`, `/v1/sync/status`, `ADR-0121`) dan Jalur B mengembalikan `server_now_micros: i64`; klien memajukan `last_local_occurred_at = max(last_local_occurred_at, server_now_micros)` secara atomik.
- **Proyeksi Optimistis Klien (`rebuild_projection_cache`):** `atago-vault-sql` (`projection.rs`, `ADR-0121`) membangun ulang `projection_cache` (dikodekan ke halaman `rkyv` *little-endian* terkompresi *Zstd Dict*) secara atomik lewat *full-fold* atas *snapshot* server + *event* lokal `{ACKED, PENDING, SENT}`, mengecualikan `REJECTED`, `SUPERSEDED`, `NEEDS_RECOVERY`, dan *event* karantina yang belum dilepas.

### 3.2 Causal Stability, Epoch Compaction (`V1`–`V6`), MMR Peaks, dan Verifikasi Formal (Asal: `ADR-0134`, `ADR-0153`–`0156`, `ADR-0162`)

Untuk menjaga biaya *replay* tetap konstan ($O(1)$ *checkpoint* + $\Delta$ epoch aktif) serta mendukung bukti inklusi logaritmik dan pengarsipan dingin:

- **Rumus *Frontier* & Monotonisitas:** `raw_candidate_frontier_us(T) = min(server_now_us - max(offline_window_us(T), 90d), min_pending_causal_occurred_at_us(T), min_releasable_quarantine_occurred_at_us(T))`. Nilai `new_checkpoint.frontier_us >= prev_checkpoint.frontier_us` wajib monoton tak-menurun; jika kenaikan `offline_window_us` membuat kandidat mundur, *sealing* epoch baru ditahan.
- **Koordinat Ganda (`occurred_at_us` vs `server_seq`):** `frontier_us` diukur pada `occurred_at_us`, sedangkan pemotongan *replay* (`atago-projector` & `rebuild_projection_cache`) diindeks pada `server_seq <= checkpoint.last_server_seq` (diklem terhadap `projection_offsets.last_ledger_seq` sesuai `E-109`). Event *late arrival* (`occurred_at_us <= checkpoint.frontier_us` **dan** `server_seq > checkpoint.last_server_seq`) masuk jalur *forward adjustment* pada epoch aktif tanpa pernah menulis ulang *checkpoint* tersegel.
- **Rantai Checkpoint Bertingkat (`V1` $\rightarrow$ `V2` $\rightarrow$ `V3` $\rightarrow$ `V4` $\rightarrow$ `V5` $\rightarrow$ `V6 + MMR`):** Setiap versi *checkpoint* membungkus hash versi sebelumnya secara kriptografis tanpa *fallback* ke versi lama (`E-076`, `E-107`). **Checkpoint Epoch V6** membungkus `snapshot_hash_v5`, tabel-tabel baru Fase 12B-3 (`sale_stock_allocations`, `sales_return_lines`, tabel piutang/utang/wadah `3F`–`3H`, `daily_account_rollups`), serta puncak **Merkle Mountain Range (MMR Peaks)** atas urutan `event_hash` hingga `last_server_seq` (`ADR-0162`).
- **Bukti Inklusi MMR $O(\log N)$, Audit Inkremental, & Pengarsipan Partisi Dingin:** Puncak MMR memungkinkan `atago-auditor` menerbitkan bukti inklusi ~500 byte untuk setiap `event_hash` historis yang dapat diverifikasi secara mandiri tanpa koneksi ke basis data produksi. Partisi buku besar yang memenuhi `MAX(seq) <= checkpoint_v6.last_server_seq` dan terverifikasi auditor dapat dilepas dengan `ALTER TABLE ... DETACH PARTITION` ke **berkas Apache Parquet (`ZSTD-9`) terenkripsi per tenant** (`<tenant_id>.parquet`) di penyimpanan objek WORM (`Garage`/`MinIO`, Object Lock `COMPLIANCE` + `SSE-KMS`) (Asal: `ADR-0162`, `ADR-0171`). Pada mode rutin pasca-`DETACH`, `atago-auditor` memverifikasi secara inkremental berjangkar `Checkpoint V6 + MMR` terakhir + *tail* panas (`seq > last_server_seq`), sementara audit penuh membaca gabungan Parquet WORM + arsip amplop WORM + *tail* panas.
- **Anti-*Stall* Karantina & `PENDING_CAUSAL` (`quarantine_ttl_us`):** Batas maksimal `<= 90 hari` dihitung **secara absolut sejak `occurred_at_us`** (`QUARANTINE_TTL_DAYS = 90`). Untuk karantina, melewati batas tanpa rilis *owner* menjadi terminal `QUARANTINE_EXPIRED`. Untuk `PENDING_CAUSAL` yatim yang melewati `90 hari`, `atago-admit::process_batch()` memanggil `expire_pending_causal_beyond_ttl` (`0027`) sehingga baris dipindahkan ke `pending_causal_expirations` (`REJECTED_STALE_HORIZON`) dan tidak lagi menahan `min_pending_causal_occurred_at_us(T)` pada `Checkpoint V6`.
- **Verifikasi Silang & Formal:** `atago-auditor` memverifikasi kecocokan `checkpoint_digest` dan puncak MMR terhadap lipatan *ledger* hingga `last_server_seq`. Konkurensi & *compaction* dibuktikan dengan `TLA+` (`formal/tla/`, `AdmitConcurrency.tla`, `CausalStabilityCompaction.tla`) dan `Kani` fungsi murni berstatus gerbang `[B]`.

### 3.3 Sidecar AI Terisolasi (`atago-neuro v1`, Asal: `docs/rfc/atago-neuro-v1.md`)

Kecerdasan buatan beroperasi murni sebagai *sidecar* *Noisy-Input Compiler* & *Vanishing AI* (*draft-only*) di luar `atago-core` (`admit()`, `append_only_ledger`, dan Golden Vectors tetap tak tersentuh 0 byte):
- **Isolasi Proses OS (`:neuro`) & Zero-HPP 4-Lapis:** Runtime ML/C++ dikurung pada proses OS terpisah (`isolatedProcess` / *child process* IPC) tanpa berbagi *virtual address space* dengan `LockedKeyPage`/DEK/kunci privat. `RoleScopedNeuroBridge` memisahkan `CashierContextView` dari `OwnerContextView` (`ZeroizeOnDrop`), `neuro_episodic_memory` terpisah per peran di SQLCipher, seluruh tugas terikat `epoch_session_gen` (`zeroize` + `munmap` saat `SessionLocked`), dan *LAN Tensor-Swarm* menegakkan *Role-Bound Swarm* Mutlak (inferensi `OwnerContextView` dilarang menyentuh node `Cashier`; *Numeric Blindness Wrapper* khusus tambahan narasi non-HPP).
- **Kompiler Deterministik, *Vanishing AI*, & *Proof-Carrying `DraftTicket`* (`13A`–`13B`, sebelum `12B-5`):** `atago-neuro-core` (`#![forbid(unsafe_code)]`, bebas `f32`/`f64`) menjalankan *2D Layout AST* (`0..=10_000` integer), *Algebraic Self-Healing OCR Solver*, *HDC `10.000-bit`*, *Zero-Float `SymbolicCritic`* (`QTY_SCALE = 10_000`, `amount_minor`), serta *Non-Turing Bounded DAG Crystallizer* (`rkyv` + *gas limit* + *auto-demote*). Seluruh keluaran wajib berupa *Proof-Carrying `DraftTicket`* (termasuk `BootstrapAndStockIn` untuk `12B-5`) dengan konfirmasi 1-ketuk manusia dan *fail-open* penuh ke input manual kasir (`0 ms` lag, `CancellationToken < 50 ms`).
- ***Sovereign HeavyBrainPort* (`13B` MVP $\rightarrow$ `13C` Pasca-Pilot):** Di MVP, `HeavyBrainPort` terhubung *opt-in* ke Cloud VLM (`/v1/b/ai/...` dengan *Allowlist PII Redactor* + dedup `BLAKE3` + baris mentah) disertai *Interactive Crop-Assist* & *Deferred Encrypted VLM Inbox* untuk warung 1-HP offline. Pasca-pilot (`13C`), backend lokal bebas lisensi (`Apache-2.0`/`MIT`) dicolok ke trait yang sama: *Epoch-Anchored Living State* (`RWKV-7` `O(1)`, *rolling local re-seed* harian + jangkar penuh di `Checkpoint V6`), *Vocab Surgery* + `T-MAC` + *Dynamic Catalog Grammar* + *Zero-Trust Streaming OTA* (`BLAKE3`/`Ed25519`), serta *LAN Tensor-Swarm* (Teks 14B & VLM 7B–11B) di atas `12A` `mTLS 1.3 + X25519MLKEM768`.

---

## 4. Kontrak byte (dibekukan)

Perubahan satu byte di bagian ini membatalkan tanda tangan lama. Hanya boleh lewat revisi dokumen, bukan lewat modul.

### 4.1 Encoding

| Field | Encoding |
|---|---|
| UUID / ULID | 16 byte mentah, urutan network. Bukan string. Generator klien & server wajib memakai `UUIDv7` (RFC 9562) atau `ULID` kronologis (dilarang `UUIDv4` acak) untuk `event_id` & `entry_id` agar penyisipan B-Tree selalu *append-right* (`admit()` tetap menerima semua 16-byte UUID/ULID untuk kompatibilitas mundur). |
| Hash | 32 byte mentah. |
| occurred_at pada preimage | int64 big-endian, mikrodetik Unix UTC. |
| Bilangan lain pada preimage | Big-endian. |
| Payload | Satu map CBOR deterministik (RFC 8949 §4.2.1). Tanpa float, tanpa indefinite length. |

Kunci payload wajib: schema (integer ≥ 1), type (text, sama dengan event_type), body (map). body wajib memuat actor_id (UUID). body tidak memuat tanda tangan, event_id, atau device_prev_hash.

Aturan bentuk payload:

- Akar payload memuat tepat tiga kunci: `schema`, `type`, `body`. Kunci lain di akar adalah MALFORMED. Evolusi format dilakukan lewat kenaikan `schema`. (Asal: 0011)
- `body` boleh memuat kunci tambahan milik modul (`body.ext.<namespace>`). `body` dilarang memuat kunci `event_id`, `device_prev_hash`, dan kunci berawalan `sig_`. Larangan hanya berlaku pada kunci yang langsung berada di `body`; peta bersarang di bawahnya milik modul. `approver_actor_id` tidak dilarang di `body`, tetapi tidak pernah dibaca dari sana. (Asal: 0011)
- Nilai CBOR yang bisa dikodekan dan dibaca: integer tak bertanda, byte string, teks, daftar teks, daftar map (array berpanjang definit yang semua elemennya map), dan map berkunci teks. Integer memakai bentuk terpendek, kunci map diurutkan menurut urutan bytewise encoding kuncinya, dan kunci ganda ditolak. Float, tag, integer negatif, nilai sederhana, panjang tak tentu, dan array lain tidak sah. (Asal: 0002, 0009, 0020)
- Urutan elemen array dipertahankan persis. Array kosong dibaca sebagai daftar teks kosong. (Asal: 0009, 0020)
- Bentuk sah ditentukan oleh pembaca yang membaca byte, mengodekan ulang hasilnya, lalu membandingkan dengan byte asli. Beda satu byte adalah MALFORMED. (Asal: 0010)
- **Penyimpanan `append_only_ledger.payload`:** Kolom buku besar menyimpan byte CBOR deterministik mentah di atas tanpa pembungkus kamus Zstd agar `atago-auditor` dapat menghitung ulang `event_hash` dan memverifikasi tanda tangan bertahun-tahun kemudian secara mandiri (`ADR-0162`).

Batas ukuran dan kedalaman CBOR inti (`ADR-0118` Butir 1.1, `ADR-0123`, bersifat inklusif tanpa mengubah byte payload sah atau Vektor Emas `001`–`004`):
- Ukuran mentah payload CBOR event (`MAX_EVENT_PAYLOAD_BYTES`): maksimal **65.536 byte** (`64 KiB`), diperiksa di `#2` sebelum dekode CBOR dan sebelum verifikasi tanda tangan (pelanggaran $\rightarrow$ `REJECT/MALFORMED`).
- Kedalaman sarang CBOR resmi (`MAX_CBOR_NESTING_DEPTH`): maksimal **16** tingkat (`depth > 16` $\rightarrow$ `REJECT/MALFORMED`).
- Jumlah elemen per koleksi CBOR (`MAX_CBOR_COLLECTION_ELEMENTS`): maksimal **256** entri map atau item array (`TextList`/`MapList`), diperiksa dari header panjang definit sebelum alokasi memori (pelanggaran $\rightarrow$ `REJECT/MALFORMED`). (Asal: 0010, 0020, `ADR-0118`, `ADR-0123`)

### 4.2 Preimage perangkat

device_id (16) || event_id (16) || device_prev_hash (32) || occurred_at (8) || payload CBOR

Perangkat tidak menandatangani prev_event_hash global.

Genesis perangkat: untuk event pertama sebuah perangkat, device_prev_hash adalah 32 byte 0x00, tanpa hash dan tanpa prefix. (Asal: 0004-device-chain-head-k14.md, meresmikan K8)

### 4.3 Hash rantai server

event_hash = BLAKE3( prev_event_hash (32) || device_prev_hash (32) || event_id (16) || payload || occurred_at (8) )

prev_event_hash dari tenant_chain_heads, atau 32 byte nol bila belum ada kepala.

### 4.4 Segel proses

PostgreSQL 18+ memverifikasi lewat ekstensi C minimal `atago_ed25519`, yang membungkus `crypto_sign_verify_detached` milik `libsodium` melalui fungsi `atago.atago_ed25519_verify(sig bytea, msg bytea, pubkey bytea) RETURNS boolean`. `pgsodium` tidak dipakai karena tidak tersedia untuk PostgreSQL 18. (Asal: 0073)

UTF-8 "ATAGO_ADMIT_SEAL_V1:" || decision || ":" || tenant_id (16) || device_id (16) || event_id (16) || prev_event_hash (32 atau 32 nol) || event_hash (32 atau 32 nol)

String `decision` yang boleh disegel: `ADMIT_LEDGER`, `PENDING_CAUSAL`, `QUARANTINE`. REJECT tidak pernah disegel karena tidak menulis apa pun. (Asal: ADR-0005)

Produksi: privat segel tidak ada di env, disk, atau memori jangka panjang worker. Worker mengirim preimage utuh di atas (bukan digest, karena Ed25519 menandatangani pesan) ke KMS/HSM dan membungkus tanda tangan 64 byte yang kembali ke dalam tipe statis **`AdmitResult<KmsSealed>`** sebelum memanggil `apply_admitted()` (`ADR-0073`, `ADR-0162`).

### 4.5 Amplop

Sama di vault, batch, dan sync_inbox: event_id, device_id, device_prev_hash, occurred_at, payload, sig_ed25519 (64), sig_mldsa65 (3309), sig_actor_ed25519 (64), dan bila event bertipe step-up: sig_approver_ed25519 (64) plus approver_actor_id.

sig_actor_ed25519 menandatangani preimage perangkat yang sama. Dengan begitu orang dan mesin terikat pada byte yang sama.

### 4.6 Kepala rantai perangkat

device_prev_hash untuk event N+1 = BLAKE3-256( UTF-8 "ATAGO_DEVICE_HEAD_V1:" (21 byte) || preimage perangkat event N )

- Preimage perangkat event N adalah byte persis yang ditandatangani (bagian 4.2).
- Tanda tangan tidak ikut di-hash ke dalam kepala.
- Prefix hanya berlaku pada hash kepala ini. Preimage yang ditandatangani tetap tanpa prefix.
- Kepala perangkat yang diberikan kepada admit() adalah nilai rumus ini atas event terakhir perangkat itu yang sudah diterima (termasuk `PENDING_CAUSAL` dan `QUARANTINE` saat pertama masuk di migrasi `0018`/`0019`, sehingga pelepasan karantina tidak menggeser `device_head_hash` lagi), atau 32 byte nol bila belum ada.

(Asal: 0004-device-chain-head-k14.md)

### 4.7 Sertifikat kapabilitas

Payload sertifikat adalah satu map CBOR deterministik (aturan bagian 4.1) dengan kunci: `schema`, `tenant_id`, `actor_id`, `actions`, `not_before`, `not_after`.

Tanda tangan owner tenant (Ed25519) dihitung atas: UTF-8 "ATAGO_CAP_CERT_V1:" || byte CBOR payload sertifikat.

Tipe nilai: `schema` integer, `tenant_id` dan `actor_id` bstr 16 byte, `actions` daftar teks, `not_before` dan `not_after` mikrodetik Unix UTC. Prefix `ATAGO_CAP_CERT_V1:` hanya berlaku pada tanda tangan sertifikat.

Masa berlaku: `not_before <= occurred_at <= not_after`, kedua batas inklusif. Pembandingnya adalah `occurred_at` event, bukan `clock_now`, supaya event *offline* yang sah tidak ditolak karena telat diproses. Pada `#9`, `occurred_at < 0` dan `occurred_at > clock_now + 15 menit` selalu ditolak `CLOCK_DRIFT`, sedangkan event *offline* masa lalu yang melewati jendela normal (`TimePolicy`/`OfflinePolicy`) diarahkan ke karantina (`#14b`/`#14c`)—yang tidak berarti sah atau masuk buku besar—alih-alih ditolak permanen oleh `#9`. Di sisi klien (`atago-vault-sql`), penulisan event baru juga ditahan bila waktu lokal berada di luar jendela sertifikat `[not_before, not_after]` (Asal: `ADR-0006`, `ADR-0039`, `ADR-0111`).

Bentuk dan pencocokan: (Asal: 0021)

- Tanda tangan owner diverifikasi lebih dulu, mode ketat (bagian 4.9), sebelum byte sertifikat diurai.
- Sertifikat adalah map dengan tepat enam kunci di atas. `schema` bernilai tepat 1. `not_before` dan `not_after` berupa integer tak bertanda yang tidak melebihi `i64::MAX`, dibaca sebagai `i64`, dan `not_before` tidak boleh lebih besar dari `not_after`.
- `tenant_id` dan `actor_id` sertifikat harus sama dengan `tenant_id` dari sesi dan `actor_id` event. `tenant_id` adalah masukan `admit()` karena tidak masuk preimage mana pun (K12).
- Aksi yang dibutuhkan sebuah event sama dengan nama tipenya. Pencocokan persis, peka huruf besar-kecil, tanpa wildcard, tanpa awalan, tanpa pemangkasan spasi.
- Daftar `actions` kosong sah dan tidak memberi hak apa pun. Elemen ganda tidak ditolak. Urutan elemen tidak memengaruhi pencocokan, dan byte yang ditandatangani tetap apa adanya.
- Batas ukuran sertifikat kapabilitas (`ADR-0118` Butir 1.1, `ADR-0123`): ukuran mentah byte CBOR sertifikat maksimal **4.096 byte** (`MAX_CAPABILITY_CERT_BYTES`, diperiksa **sebelum** verifikasi tanda tangan *owner* Ed25519), daftar `actions` maksimal **64** entri (`MAX_CAPABILITY_ACTIONS`), dan panjang setiap nama aksi maksimal **64 byte** UTF-8 (`MAX_ACTION_NAME_BYTES`).
- Semua kegagalan menghasilkan `FORBIDDEN_CAPABILITY` (dan `STEP_UP_REQUIRED` pada `#12` untuk sertifikat *approver*).
- Jabatan atau role yang tertulis di `body` tidak pernah dibaca.

Nama aksi `approve` (`APPROVE_ACTION`) dicadangkan sebagai kata kunci protokol (`DomainError::ReservedEventType`, `ADR-0022`, `ADR-0106`).

### 4.8 Tanda tangan approver

sig_approver_ed25519 dihitung atas: UTF-8 "ATAGO_APPROVE_V1:" || preimage perangkat (bagian 4.2).

approver_actor_id wajib berbeda dari actor_id. (Asal: ADR-0007)

### 4.9 Mode verifikasi Ed25519

Semua tanda tangan Ed25519 (perangkat, aktor, approver, dan sertifikat) diverifikasi dengan mode ketat (`verify_strict` pada ed25519-dalek; menolak kunci lemah dan tanda tangan malleable), bukan verifikasi standar. Pada pemrosesan batch 250 event di `atago-admit`, percepatan CPU dilakukan dengan menjalankan `verify_strict` secara paralel lintas inti via `rayon`, bukan memakai `verify_batch` standar yang memakai perkalian kofaktor 8. (Asal: `ADR-0008`, `ADR-0162`)

### 4.10 ML-DSA-65

Pemeriksaan #5 memakai aturan berikut: (Asal: 0035)

1. Mode: ML-DSA-65 murni (FIPS 204, ML-DSA.Verify). Bukan HashML-DSA. Pesan adalah preimage perangkat utuh (bagian 4.2), bukan `event_hash`, tanpa prefix domain.
2. Context string kosong (nol byte). Tanda tangan berkonteks tidak kosong ditolak.
3. Ukuran: kunci publik 1952 byte (32 byte `rho` lalu 1920 byte `t1`), tanda tangan 3309 byte.
4. Setiap kegagalan #5 (kunci tidak valid, tanda tangan tidak cocok, tidak terdekode, atau degenerate) adalah `BAD_DEVICE_SIG`. Tidak ada kode baru.
5. Verifikasi menolak kunci yang bagian `t1`-nya semua nol (apa pun nilai `rho`) dan tanda tangan yang semua byte-nya nol.
6. Pustaka verifikasi bukan bagian kontrak (`ADR-0034`).

Penyimpanan benih 32-byte ML-DSA-65 pada klien yang dibungkus memakai DEK vault dengan XChaCha20-Poly1305 (`MldsaSeedBlob`, tepat 73 byte, AAD `device_id`) serta penandatanganan *hedged* pure FIPS 204 (`SoftwareMldsa65DeviceSigner`) sudah diimplementasikan (Asal: `ADR-0093`).

### 4.11 Peta Primitif Kriptografi (Ringkasan Peran)

Subbagian ini merangkum pemetaan resmi setiap primitif agar tidak tertukar antara fungsi *hash*, tanda tangan, penyimpanan *at-rest*, dan enkripsi lalu lintas jaringan. **Subbagian ini bersifat informatif dan tidak mengubah satu byte pun pada kontrak `4.1`–`4.10` maupun Vektor Emas `001`–`004`.**

| Lapisan / Kebutuhan | Primitif Kriptografi Resmi | Catatan Implementasi |
|---|---|---|
| **Hash Integritas, KDF Domain, MMR & PoW Edge** | **BLAKE3 (`256-bit`)** | Hash rantai global (`4.3`), kepala rantai perangkat (`4.6`), akumulator *Merkle Mountain Range* (`V6 + MMR`), *Merkle-bucket* LAN (`12A`), tantangan anti-bot *Proof-of-Work* di `atago-edge`, serta `blake3::derive_key`/MAC untuk `pin_state.bin` dan `vault_meta.bin` (`6.1`). |
| **Autentikasi & Anti-Sangkalan (*Non-Repudiation*)** | **Ed25519 (`verify_strict`, `4.9`) + ML-DSA-65 (FIPS 204 murni, `4.10`)** | Tanda tangan perangkat (Ed25519 + ML-DSA-65), aktor, *approver* *step-up*, sertifikat kapabilitas *owner*, serta segel `ATAGO_ADMIT_SEAL_V1:` via KMS/HSM (`AdmitResult<KmsSealed>`). |
| **Enkripsi Data Diam Lokal (*Vault At-Rest*)** | **Argon2id + XChaCha20-Poly1305 + SQLCipher (`AES-256-CBC` + `HMAC-SHA512`)** | KEK Argon2id (`19 MiB t=2 p=1` perangkat keras / `64 MiB t=3 p=4` perangkat lunak) membungkus DEK 256-bit dan benih ML-DSA-65 dengan **XChaCha20-Poly1305**; halaman kunci dikunci `mlock`/`VirtualLock`; basis data lokal dienkripsi **SQLCipher**. |
| **Enkripsi Lalu Lintas Jaringan (*In-Transit*)** | **TLS 1.3 (`AES-256-GCM` / `ChaCha20-Poly1305`, `X25519` / `X25519MLKEM768`) + SPKI Pinning + mTLS / WireGuard** | Melindungi seluruh *hop* klien–`atago-edge` (PKI mandiri `OpenBao`/`step-ca`), `atago-edge`–*origin* (`WireGuard` + `mTLS 1.3`), *loopback*/LAN (`mTLS 1.3 + X25519MLKEM768`), koneksi PostgreSQL (`verify-full`), serta koneksi KMS/WORM S3 (`Bagian 2.1`). |
| **Autentikasi Browser *Online-Only*** | **WebAuthn / FIDO2 (`userVerification = required`) + Cookie `HttpOnly; Secure; SameSite=Strict`** | Khusus *Backoffice* & `WEB_VIRTUAL_TERMINAL` (`Bagian 6.2`), selalu berjalan di atas TLS 1.3 + HSTS tanpa menyimpan rahasia di browser. |

---

## 5. admit()

Murni. Tanpa SQL, tanpa jaringan, tanpa jam tersembunyi. Jam adalah argumen clock_now.

Masukan: amplop, publik perangkat, publik aktor beserta status aktor (`ACTIVE`/`SUSPENDED`/`REVOKED`), sertifikat kapabilitas mentah (payload CBOR, tanda tangan owner, dan flag pencabutan) beserta kunci publik owner tenant, status perangkat, kepala rantai perangkat, keberadaan induk reversal, clock_now. Untuk event step-up, masukan juga memuat kunci publik dan status approver beserta sertifikat mentah dan flag pencabutan approver. (Asal: ADR-0006, ADR-0029, ADR-0117)

Masukan tambahan (`ADR-0111`, `ADR-0120`): registri tipe (daftar tipe yang dikenal beserta versi `schema`, `TimePolicy`: `StrictLww` atau `OfflinePos`, `StepUpPolicy`, dan `JournalPolicy`: `Required` atau `Forbidden`), `OfflinePolicy` per tenant (`max_normal_age_micros` `15 menit`..`7 hari`, baku `24 jam`; `rollback_tolerance_micros` `0`..`15 menit`, baku `60 detik`), `AdmissionMode` (`Initial { prev_device_occurred_at }` untuk `sync_inbox` atau `PendingReprocess { parked_at_micros }` untuk pemrosesan ulang anak `PENDING_CAUSAL`), `tenant_id` dari sesi, dan profil `admit()` (bagian 5.4).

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
| 10 | Jurnal, jika ada, seimbang dan amount > 0 *(penegakan `JournalPolicy::Required`/`Forbidden` dijalankan deterministik oleh `atago-admit::journal_plan::normalize_journal_plan` $\rightarrow$ `NO_JOURNAL_ROWS`/`UNEXPECTED_JOURNAL_ROWS` dan trigger SQL `0019`)* | REJECT/UNBALANCED |
| 11 | Sertifikat aktor sah (tanda tangan owner, tenant, masa berlaku, belum dicabut), status aktor `ACTIVE`, dan sertifikat mencakup aksi tipe ini | REJECT/FORBIDDEN_CAPABILITY |
| 12 | Tipe step-up tanpa tanda tangan approver berstatus `ACTIVE` yang berkapabilitas approve dengan sertifikat sah dan belum dicabut, atau approver sama dengan aktor | REJECT/STEP_UP_REQUIRED |
| 13 | Reversal yang induknya belum ada, dari perangkat ACTIVE yang lulus #14a–#14c | PENDING_CAUSAL |
| 14a | Perangkat REVOKED atau STALE (kripto, jurnal, kapabilitas, dan step-up sudah lulus) | QUARANTINE (`REVOKED_OR_STALE_DEVICE`) |
| 14b | `occurred_at < prev_device_occurred_at - rollback_tolerance_micros` pada `AdmissionMode::Initial` | QUARANTINE (`CLOCK_ROLLBACK_SUSPECTED`) |
| 14c | Usia masa lalu melebihi jendela (`15 menit` untuk `StrictLww`, atau `OfflinePolicy.max_normal_age_micros` untuk `OfflinePos`); pada `PendingReprocess`, dihitung terhadap `parked_at_micros` | QUARANTINE (`OFFLINE_WINDOW_EXCEEDED`) |
| 15 | Lulus | ADMIT_LEDGER |

Urutan eksekusi: 1, 2, 3, 7, 4, 5, 6, 8, 9, 10, 11, 12, 14a, 14b, 14c, 13, 15. *(Catatan normatif: tabel `1`–`15` di atas adalah katalog logis pemeriksaan, sedangkan urutan eksekusi ini—mengecek `#7` eksistensi perangkat sebelum verifikasi ML-DSA-65 `#5`, serta menyaring `#14a`–`#14c` karantina sebelum `#13` parkir `PENDING_CAUSAL`—adalah urutan *short-circuit* wajib bagi kode dan audit tanpa mengubah keputusan akhir.)*

REJECT tidak menulis ledger, karantina, maupun pending. Delta rusak dari perangkat cabut ditolak, bukan dikarantina. ALREADY_APPLIED bukan hasil admit(). Itu hasil worker saat event_id sudah ada (bagian 7.3).

### 5.1 Reversal

body.reversal_of menandai reversal. Induk harus sudah masuk ledger dengan status `APPLIED` (Asal: ADR-0031). `body.reversal_of` adalah bstr 16 byte (`event_id` induk). `body.reversal_of` yang bernilai sama dengan `event_id` event itu sendiri ditolak sebagai `REJECT/MALFORMED` (Asal: 0041, 0044). Pemeriksa pembalikan arah jurnal umum luar `M-1` (`verify_general_reversal_journal`) ditegakkan di `atago-admit` dan `atago-sim` (Asal: `ADR-0135`).

### 5.2 Step-up

Tipe yang didaftarkan sebagai berisiko wajib membawa tanda tangan aktor kedua yang sertifikatnya berisi approve (`"ATAGO_APPROVE_V1:" || preimage`, bagian 4.8), dengan `approver_actor_id != actor_id`. Tipe `StepUpPolicy::NotRequired` yang membawa field approver opsional secara resmi diabaikan dalam `admit()` demi kompatibilitas wire (Asal: `ADR-0023`, `ADR-0135`).

### 5.3 Mesin jurnal

Baris: `entry_id` (`UUIDv7`/`ULID` kronologis), `account_code` `[A-Z0-9_]{1,32}`, `direction` (`DEBIT` atau `CREDIT`), `amount_minor > 0` (`<= i64::MAX`). Jika `entries` ada: `2..=128` baris (`MAX_JOURNAL_ENTRIES`, `ADR-0123`), `entry_id` unik intra-event, dan jumlah `DEBIT == CREDIT` (`i128`). Keunikan `entry_id` antar-event dalam satu tenant ditegakkan pada `uq_ledger_entries_tenant_entry_id` (dan saat partisi bulanan `RANGE (applied_at)` aktif di `S3+`, melalui tabel kunci global non-partisi `ledger_entry_keys`) dengan karantina permanen `ENTRY_ID_COLLISION` tanpa *retry* rantai (`ADR-0114`, `ADR-0171`).

### 5.4 Profil admit()

- Profil `Production` selalu ada (memverifikasi ML-DSA-65 `#5` dan menolak tanda tangan nol).
- Profil `Foundation` hanya ada bila fitur Cargo `foundation-ed25519` aktif.
- Build produksi dilarang memuat fitur `foundation-ed25519` maupun `insecure-test-seal-key`, diverifikasi oleh `scripts/check_no_foundation.sh` (`--all-features`, pemblokiran `RUSTFLAGS`/`.cargo/config*`, dan sekering kompilasi `forbid-test-features`) serta CI lintas mesin (`ADR-0124`, `ADR-0132`).

### 5.5 Kontrak pemanggil admit()

1. Kepala rantai perangkat mengikuti rumus bagian 4.6.
2. `tenant_id` berasal dari sesi, dan kunci publik owner berasal dari sumber tepercaya (`file` / tabel terotori `0026_owner_key_rotation.sql`, `ADR-0133`).
3. Galat pencarian database wajib ditangani pemanggil tanpa memanggil `admit()`.
4. Bukti induk reversal hanya sah bila induk berstatus `APPLIED` di `append_only_ledger`.

---

## 6. Vault lokal & Arsitektur Klien Multiplatform

### 6.1 Vault lokal & Eksoskeleton Klien (Kelas A: Offline Vault Terminal)

Penyimpanan lokal Klien Kelas A (`Android`, `iOS`, `Windows`, `Linux`, termasuk host desktop `atago-agent`) memisahkan berkas SQLCipher berdasarkan batas keamanan: (1) vault utama **`vault.db`** (`DEK_main` 256-bit) untuk operasi kasir dan rantai event bebas HPP, (2) **`owner_vault.db`** (`DEK_owner` 256-bit terpisah, hanya terbuka dengan PIN Owner) untuk data HPP/margin/tinjauan Owner, serta (3) berkas memori AI **`atago-neuro-memory`** terpisah per peran (`cashier_neuro_memory.db` dan `owner_neuro_memory.db` ber-`DEK_neuro_owner`) yang hanya dibuka oleh host `atago-client-engine` (bukan proses `:neuro`).

**Kontrak Penguncian Kunci (`VaultKeyringV2`) & Kebijakan Gagal PIN (`ADR-0176` Rev. 3 D3a–D3b):** Format V1 tetap dipertahankan utuh demi **Vektor Emas `005`**; perangkat baru dan migrasi menggunakan `VaultKeyringV2` (multi-slot per `actor_id`, ber-MAC `BLAKE3` berjangkar `device_bound_secret`). Setiap `KeySlot` menurunkan `KEK_actor = Argon2id(password = PIN_actor, secret = device_bound_secret, salt, params)` yang membungkus `DEK_main || actor_ed25519_seed` (untuk `Cashier`) atau `DEK_main || actor_ed25519_seed || DEK_owner` (untuk `Owner`) memakai `XChaCha20-Poly1305`. Pada tenant non-`HighValue`, PIN salah berturut-turut dikenai jeda bertahap **per `actor_id`** (`30 dtk` gagal ke-3 sampai `4 jam` gagal ke-7+, ditambah pagar anti-*spray* perangkat pada `15` gagal lintas slot) dan **tidak** menghapus DEK (`PinFailurePolicy::BackoffOnly`). Durasi jeda diukur secara ketat memakai **`MonotonicClockPort`** yang terus berdetak saat tidur dan bebas geseran NTP (**`CLOCK_BOOTTIME`** Linux, **`SystemClock.elapsedRealtime()`** Android, **`CLOCK_MONOTONIC_RAW`/`mach_continuous_time()`** iOS, **`GetTickCount64()`** Windows; dilarang memakai *wall-clock*, `CLOCK_UPTIME_RAW`, atau `KERN_BOOTTIME`). Deteksi *reboot* (`current_mono_ms < last_seen_mono_ms`) mereset titik mulai jeda secara atomik sehingga durasi tunggu berjalan penuh kecuali dipersingkat oleh `server_now_micros` TLS 1.3 terjangkar; bila `pin_state.bin` hilang/rusak MAC-nya sementara `VaultKeyringV2` sah, klien bersifat *fail-closed* (segera menulis `pin_state.bin` baru terkunci `4 jam` pada non-`HighValue`; picu wipe pada `HighValue`). Tenant `VaultTierPolicy::HighValue` tetap memakai `WipeAfter(5)` global per perangkat tanpa `vault_recovery.bin`; owner non-`HighValue` dapat memilih `WipeAfter(10)` bila `vault_recovery.bin` terdaftar. `Session<Owner>` dapat mencabut `KeySlot` kasir yang berhenti atau lupa PIN secara lokal tanpa menghapus `vault.db` (demi *non-repudiation*, Kasir lupa PIN wajib rotasi / *re-enroll* pasangan kunci baru via Jalur B). (Asal: ADR-0060, P1-B; K4-A; `ADR-0176` Rev. 3 D3a–D3b)

**Tingkat perlindungan perangkat:**
- **Perangkat keras:** `Android Keystore` (`StrongBox`/`TEE`), `iOS Secure Enclave`, `Windows TPM 2.0` (CNG), `Linux TPM 2.0` (`/dev/tpmrm0`, `ADR-0136`). Argon2id `19 MiB`, `t=2`, `p=1`.
- **Perangkat lunak (`Windows` & `Linux 1B` tanpa TPM):** wajib Argon2id `64 MiB`, `t=3`, `p=4` (anti-*downgrade*), memenuhi RAM minimum (`1.536 MiB` fisik total dan `256 MiB` tersedia), label `"perlindungan kasual"` pada metadata pra-login (`vault_meta.bin`), pelaporan fallback terlihat oleh *owner*, dan **tetap *fail-closed* (wajib hardware) untuk *tenant* `VaultTierPolicy::HighValue`** (`ADR-0104`, `ADR-0116`, `ADR-0122`, `ADR-0136`).

**Eksoskeleton Performa Klien Kelas A (Asal: `ADR-0162`):**
1. **RAM Key Locking (`SecretMemoryLocker`):** Halaman memori kecil (4–16 KiB) yang menyimpan DEK aktif dan kunci/benih penandatanganan aktor dikunci dari *swap* OS memakai `mlock` (Linux/Android/iOS) atau `VirtualLock` (Windows). Pemanggilan FFI OS ini diisolasi di crate nol-dependensi `crates/atago-memlock-sys` (`ADR-0165`) dan dibungkus `SecretMemoryLocker` di `atago-vault-platform` sehingga `atago-core`, `atago-vault-platform`, `atago-vault-sql`, dan `atago-client-engine` tetap `#![forbid(unsafe_code)]`; bila kuota `RLIMIT_MEMLOCK` perangkat tidak mencukupi, klien mencatat degradasi non-rahasia tanpa gagal membuka aplikasi.
2. **Zero-Copy `rkyv` Cache & `Zstd Dictionary`:** `projection_cache` menyimpan snapshot katalog, tangga harga, dan saldo stok sebagai byte tervalidasi **`rkyv`** menggunakan tipe *little-endian* eksplisit (`rkyv::rend::i64_le`, `u64_le`) agar portabel lintas CPU ARM dan x86_64. Pembacaan pada *hot path* kasir memakai validator aman `rkyv::access` (0 `unsafe`, 0 alokasi *heap*), dan halaman cache maupun bingkai delta jaringan dipadatkan dengan **Zstd Dictionary** (bingkai jaringan membawa `dict_id` eksplisit dengan *fallback* otomatis ke `zstd` standar bila versi kamus tidak dikenal).
3. **Compile-Time Zero-HPP (`Typestate Session<Role>`):** `atago-client-engine` memodelkan sesi terbuka menggunakan parameter tipe `Session<Cashier>` dan `Session<Owner>`. Struktur dan metode yang mengakses data HPP MAC, nilai modal, atau margin hanya diimplementasikan pada `Session<Owner>`, sehingga kode UI maupun alur kasir mustahil mengakses HPP secara kompilasi.
4. **Blackbox Ring Buffer & `SQLCipher auto_vacuum`:** Mesin klien memelihara buffer telemetri siklik biner 1–2 MB di RAM yang mencatat jejak waktu eksekusi dan kode peristiwa internal (dilarang memuat PIN, DEK, kunci privat, token sesi, atau payload transaksi). Buffer hanya ditulis terenkripsi ke disk bila terjadi galat kritis atau event masuk `QUARANTINE`, sementara `PRAGMA auto_vacuum = INCREMENTAL` dijalankan berkala (`PRAGMA temp_store = MEMORY` wajib diaktifkan pada proses rebuild `VACUUM;` satu kali pra-K3 agar tidak menulis berkas sementara non-terenkripsi) agar berkas SQLCipher tetap ringkas beberapa MB.

**Idle lock:** Setelah menganggur 5 menit, atau saat ganti shift, proses me-*zeroize* DEK terbuka dan kunci aktor dari RAM, membuka kunci `mlock`, dan memancarkan `SessionLocked`. Nilai 5 menit boleh diturunkan per tenant, tidak boleh dimatikan.

**Data pemilik terpisah (`ADR-0176` D4):** data HPP/margin/tinjauan milik peran Owner (`owner_snapshot_blob`, `owner_margin_policies`, `owner_audit_queue`, `owner_review_resolutions`) berada di berkas SQLCipher terpisah **`owner_vault.db`** dengan `DEK_owner` 256-bit yang hanya dibungkus di `KeySlot` Owner (`KEK_owner` mengikat `PIN_owner` + `device_bound_secret`); PIN kasir tidak dapat membukanya. Agar jalur tulis Kasir tetap atomik 1 transaksi `BEGIN IMMEDIATE` (`Patch A2`), pemicu tinjauan non-HPP (`quick_sku`, `oversell`, `over_collected`) ditulis ke **`review_inbox_triggers`** di `vault.db` (bebas token `R2`) dan digabungkan secara idempoten dengan `owner_review_resolutions` saat `Session<Owner>` aktif. `owner_neuro_memory.db` (`OwnerMemoryStore`) tetap berkas SQLCipher terpisah memakai `DEK_neuro_owner = blake3::derive_key("ATAGO_NEURO_OWNER_DB_V1:", DEK_owner || device_id)` yang hanya dibuka host `atago-client-engine` (proses `:neuro` tidak pernah menerima `DEK_owner` atau `DEK_neuro_owner`). `Session<Owner>` hanya dapat dibangun bersama *capability* `OwnerVault`, dengan *idle lock* `120 detik` (`OWNER_IDLE_LOCK_TIMEOUT_SECS`, `ADR-0179`). Saat `KeySlot` kasir didaftarkan, sistem membuktikan secara *in-memory* bahwa PIN kasir tidak dapat membuka `KeySlot` Owner (wajib berbeda); pada mode pemilik tunggal tanpa kasir, UI menampilkan label status secara permanen.

**Kunci Pemulihan Pemilik & Berkas Mandiri `vault_recovery.bin` (tenant non-`HighValue`, `ADR-0176` Rev. 3 D3c, `ADR-0180`):** `recovery_secret` 256-bit (CSPRNG, ditampilkan sekali sebagai kode Crockford Base32 56 karakter ber-*checksum* 3 byte saat *enroll* Owner, tidak pernah dikirim ke server/log/*Blackbox*) menurunkan `RK = blake3::derive_key("ATAGO_VAULT_RECOVERY_V1", recovery_secret)` dan membungkus **`DEK_main(32) || DEK_owner(32) || owner_actor_ed25519_seed(32)`** ke dalam berkas mandiri *self-authenticating* **`vault_recovery.bin`** (`AGVR`, `190` byte, `XChaCha20-Poly1305`, AAD `73` byte `"ATAGO_RECOVERY_WRAP_V1:" || tenant_id(16) || device_id(16) || owner_actor_id(16) || format_version(2)`, terpisah dari `VaultKeyringV2` dan bebas `device_bound_secret` sehingga tahan reset keystore OS pada perangkat yang sama). Saat `WipeAfter(10)` terpicu pada kondisi terkunci, mesin menulis penanda *write-ahead* atomik `wipe_state = RecoveryDrainOnly (1)` pada berkas mandiri **`vault_wipe_state.bin`** (`AGWS`, `71` byte ber-MAC `BLAKE3`, menggantikan penempatan di `vault_meta.bin`) sebelum memusnahkan seluruh `KeySlot` di `VaultKeyringV2`. Kunci ini memulihkan data lokal pada **perangkat yang sama** dan **bukan** cadangan cloud untuk HP hilang/rusak fisik (ganti HP rusak memakai `90-Second Phone Rescue` `P6`). Mendukung dua mode deterministik (anti-*downgrade*): (1) **`ResetPinAndContinue`** hanya bila `wipe_state == None`, keystore OS utuh, dan `KeySlot` Owner masih aktif di `VaultKeyringV2` (membangun ulang `KeySlot` Owner dengan PIN baru menggunakan `owner_actor_ed25519_seed` dari `vault_recovery.bin`), dan (2) **`RecoveryDrainOnly`** otomatis pasca-`WipeAfter(10)` **atau** pasca-reset keystore OS (segera me-*zeroize* `owner_actor_ed25519_seed`, menghapus atomik baris `MldsaSeedBlob`, `parked_carts`, dan `tender_sagas` di `vault.db` saat pembukaan dengan `BEGIN IMMEDIATE`, melaporkan `unrecoverable_needs_recovery_count` secara jujur, hanya mengirim `local_events` bertanda tangan ke server/LAN, melarang event baru, wajib *re-enroll* perangkat setelah outbox kosong; catatan: drain LAN `12A` gagal bila kunci mTLS perangkat ikut hilang saat reset keystore OS). Tenant `HighValue` dilarang memiliki `vault_recovery.bin`.

**Alarm antrean belum tersinkron (`ADR-0176` D3d):** mesin klien menghitung rasio usia maksimum per kebijakan tipe `max((now_us - occurred_at) / window_us(time_policy))` melintasi seluruh antrean `PENDING`/`SENT` (`StrictLww = 15 menit`; `OfflinePos = OfflinePolicy.max_normal_age_micros`): `>= 50%` banner kuning, `>= 80%` banner merah + notifikasi sesi Owner via LAN, `>= 100%` pesan bahwa event akan masuk karantina saat tiba. Status operasional `SYNC_OVERDUE`; tidak pernah memblokir penjualan.

| Berkas / Tabel lokal (SQLCipher) | Peran |
|---|---|
| `vault.db` — `local_meta` | `device_id`, `tenant_id`, `schema_version`, kepala rantai perangkat, horizon, `last_local_occurred_at`, laporan perlindungan |
| `vault.db` — `local_events` | Amplop ledger tertandatangani, *append-only*, bebas HPP & bebas PII |
| `vault.db` — `sync_outbox` | `PENDING`, `SENT`, `ACKED`, `REJECTED`, `SUPERSEDED`, `NEEDS_RECOVERY` (`reject_code`, `superseded_by`) |
| `vault.db` — `projection_cache` | Cache katalog & stok lokal hasil *full-fold* (`rebuild_projection_cache`) berformat *zero-copy* `rkyv` + *Zstd Dict*. Bukan sumber kebenaran. |
| `vault.db` — `parked_carts` | Keranjang tahan lokal (*open bill*) khusus klien sebelum checkout (`12B-0 v5 §8`) |
| `vault.db` — `review_inbox_triggers` | Antrean pemicu tinjauan non-HPP (*append-only*) yang ditulis atomik oleh jalur Kasir (`Quick SKU`, `oversell`, `over_collected`), bebas token `R2` (`ADR-0176` D4) |
| `vault.db` — `local_party_pii` | Cache mutabel lokal PII pelanggan (`party_ref` -> identitas, mendukung *tombstone* `PII_ERASE`), disinkronkan via `LanPiiSyncBatch` & server (`ADR-0176` D5) |
| `owner_vault.db` (berkas terpisah, `DEK_owner`) | `owner_snapshot_blob`, `owner_margin_policies`, `owner_audit_queue`, `owner_review_resolutions`; hanya terbuka oleh `KeySlot` Owner (`ADR-0176` D4) |
| `owner_neuro_memory.db` (berkas terpisah, `DEK_neuro_owner`) | `OwnerMemoryStore` (alias episodik Owner, *Deferred Encrypted VLM Inbox*, `owner_supplier_receipts`); dibuka eksklusif oleh host `atago-client-engine` saat `Session<Owner>` aktif, nol akses bagi proses `:neuro` (`ADR-0176` D4) |

Penjaga jam lokal (`resolve_local_occurred_at`, `ADR-0111`) dan pemulihan rantai pasca-`REJECT` (`GuardedDb::reconcile_sync_status`, `resign_after_reject`, `abandon_recovery_event`, `ADR-0112`) berjalan atomik dalam transaksi SQLCipher lokal.

### 6.2 Kontrak UI Tipis, Keamanan Web App, & Sinkronisasi LAN `IBLT` (Asal: `ADR-0122`, `ADR-0145`–`0149`, `ADR-0162`)

1. **Pola *Shared Rust Core + Thin UI* (`atago-client-engine`):**
   - Seluruh logika keranjang belanja, aritmetika uang `i64` / stok `Decimal`, pembuatan jurnal modul, perancangan `ReceiptViewState`, antrean sinkronisasi, dan pemulihan rantai dipusatkan di Rust (`atago-client-engine` + `atago-core`).
   - UI per platform (Kotlin/Compose, Swift/SwiftUI, Rust Desktop UI, Web UI) hanya mengirim *Intent* dan merender `AppViewState` / `ReceiptViewState` siap tampil, sementara adaptor *hardware* (printer ESC/POS, *cash drawer*, *barcode scanner*, biometrik OS) berada di HAL tipis per OS atau `atago-agent`.
   - Seluruh pemanggilan berat (`Argon2id`, transaksi `SQLCipher`) berjalan asinkron di luar *UI Main Thread*. Keypad PIN dilarang menahan PIN sebagai `String` *immutable*.
2. **Mode Kasir Web Offline (`Web UI + atago-agent` lokal, `ADR-0139`):**
   - Browser berkomunikasi dengan `atago-agent` melalui saluran terautentikasi Bagian 2.1 (`Local Root CA` + PNA + token *pairing* di *loopback*, atau mTLS di LAN toko). Input PIN wajib lewat dialog native OS/`atago-agent`, dan berkas UI lokal diverifikasi tanda tangan Ed25519 + *Strict CSP*.
3. **Mode Kasir Web Tanpa Install (`WEB_VIRTUAL_TERMINAL` — Klien Kelas B, `ADR-0128`–`0130`):**
   - Dilarang menyimpan DEK, SQLCipher, kunci privat, atau antrean penjualan offline di `IndexedDB`/`localStorage`/`OPFS`/WASM. Wajib *online* via Jalur B dengan WebAuthn/FIDO2 (`userVerification = required`), ditandatangani *KMS-backed Virtual Terminal Signer* (`device_kind = 'WEB_VIRTUAL_TERMINAL'`), dan diaudit beserta bukti FIDO2-nya.
4. **Sinkronisasi LAN P2P (`IBLT 1-RTT` di depan `Merkle-bucket`, `ADR-0145`–`0149`, `ADR-0162`):**
   - Berjalan di atas `mTLS 1.3` + *hybrid post-quantum* `X25519MLKEM768` dengan sertifikat *roster-first* dan penghentian sesi otomatis saat vault terkunci atau shift berganti.
   - Pertukaran diawali sketsa **IBLT (*Invertible Bloom Lookup Table*)** 1-RTT yang mengodekan himpunan `event_id` aktif sehingga perbedaan hingga ~500 event antar-kasir terdeteksi dan dikirim dalam satu putaran paket Wi-Fi tanpa pertukaran daftar ID panjang. Bila dekode IBLT jenuh akibat selisih besar, protokol otomatis mundur ke sinkronisasi rentang **Merkle-bucket** Fase 12A.
5. **Invarian Ergonomi Alur Kerja (*Zero-Friction POS Ergonomics*, Asal: `ADR-0122`, `ADR-0162`):**
   - **Jalur Tunai Reguler Maksimal Dua Aksi (*Two-Action Happy Path*):** Transaksi penjualan tunai standar wajib selesai dalam maksimal 2 langkah interaksi kasir (*pindai/pilih barang* $\rightarrow$ *bayar*). Resolusi cabang aktif, *price book*, promo, pajak (`NONE`/`INCLUSIVE`/`EXCLUSIVE`), alokasi batch FEFO, pemecahan resep BOM, dan perakitan jurnal *double-entry* dieksekusi otomatis oleh `atago-client-engine` tanpa dialog tambahan.
   - **Pengungkapan Bertahap (*Progressive Disclosure*) & *Single-Intent* Alur Khusus:** Kompleksitas akuntansi dan stok untuk kasbon (`AR_CREDIT`), uang muka pelanggan, retur parsial (`sales_return`), pembatalan (`sale_reversal`), maupun pertukaran wadah galon/tabung (`3H`) dikemas sebagai satu *Intent* domain tunggal di `atago-client-engine`; kasir hanya mengisi parameter lapangan minimal, sementara konstruksi CBOR dan keseimbangan jurnal ditangani otomatis oleh Rust.
   - **Kontinuitas Kerja Lintas *Idle Lock* & *Step-Up* Selektif:** Ketika *idle lock* 5 menit me-*zeroize* kunci kriptografi dan mengunci layar (`SessionLocked`), mesin klien wajib mempertahankan keranjang belanja aktif di `parked_carts` agar kasir dapat langsung melanjutkan transaksi setelah membuka kunci via biometrik atau PIN singkat. Dialog otorisasi *approver* (`STEP_UP_REQUIRED`) hanya dipicu bila ambang risiko atau kebijakan modul benar-benar mewajibkannya.
   - **Status Teknis Berorientasi Tindakan (*Actionable Diagnostics*):** Status internal mesin seperti `QUARANTINE`, `NEEDS_RECOVERY`, `PENDING_CAUSAL`, atau `oversell_flag` dilarang ditampilkan sebagai kode galat mentah kepada kasir; `atago-client-engine` memetakannya menjadi status operasional ringkas beserta satu tindakan pemulihan yang jelas (misalnya instruksi tanda tangan ulang pasca-`REJECT`).
   - **Pemisahan Kontrak Perilaku vs Desain Visual:** `SAD §6.2` hanya mengunci kontrak perilaku `atago-client-engine`, sedangkan tata letak visual, tipografi, dan gaya komponen layar per platform diatur terpisah di luar SAD agar evolusi desain antarmuka tidak mengubah dokumen arsitektur inti.

---

## 7. Server, inbox, rantai, pending, & PostgreSQL 18

### 7.1 Jalur A & Cell Sharding (`tenant_shard_map`)

- **Perutean Sel (`tenant_shard_map`, Asal: `ADR-0162`):** `atago-edge` dan `atago-server` memetakan `tenant_id` ke *Cell* PostgreSQL 18 aktif melalui tabel direktori `tenant_shard_map` (di-cache di memori dengan TTL pendek dan invalidasi eksplisit saat migrasi sel), memungkinkan penambahan klaster PostgreSQL 18 baru tanpa mengubah logika aplikasi.
- **Ingest & Status:** `atago_api_user` memverifikasi sesi aktif via `atago.current_api_session()`, menerima batch `<= 250` event (klien menerapkan *Dynamic Byte-Budget* `<= 12 MiB` tak-terkompresi, target `<= 1,5 MiB` terkompresi di bawah batas keras `/v1/sync/ingest` **`2 MiB`**, baik `zstd` standar maupun *Zstd Dictionary* ber-`dict_id` dengan *fallback* otomatis), memverifikasi kecocokan `device_id`, dan menyisipkan secara idempoten ke partisi harian `sync_inbox` (`INSERT ... ON CONFLICT DO NOTHING`). Respons CBOR menyertakan `server_now_micros: i64` (`ADR-0121`).

### 7.2 Klaim & Antrean Worker (`LMAX Single-Writer Ring Buffer`)

- `sync_inbox` tetap bukan uang; trigger menolak ubah payload, tanda tangan, atau `event_id`.
- **Single-Writer Ring Buffer per Kelompok Tenant (Asal: `ADR-0162`):** Di dalam `atago-admit`, klaim batch dari PostgreSQL 18 (`ORDER BY received_at, event_id` dengan penahanan per perangkat, `ADR-0085`) disalurkan ke *ring buffer* terpartisi berdasarkan `hash(tenant_id) % num_ring_lanes` di mana setiap jalur (*lane*) memiliki tepat satu *consumer* berurutan (*single-writer*). Desain ini menghilangkan rebutan kunci baris (*lock contention*) pada `tenant_chain_heads` dan `tenant_devices` tanpa pernah memakai `pg_advisory_xact_lock`.

### 7.3 Terapkan (`Paralel verify_strict` & `AdmitResult<KmsSealed>`)

1. Periksa baca-saja apakah `(tenant_id, event_id)` sudah tercatat di `append_only_ledger`, `pending_causal_events`, atau `quarantined_deltas` (`U1`, `ADR-0090`, `ADR-0092`); bila ada, tandai `ALREADY_APPLIED`.
2. **Verifikasi Kriptografi Paralel (`rayon`, Asal: `ADR-0162`):** Sebelum memanggil `admit()`, worker menjalankan `ed25519_dalek::verify_strict` (bagian 4.9) dan verifikasi tanda tangan lainnya secara paralel lintas inti CPU menggunakan `rayon` untuk seluruh batch 250 event.
3. `admit()` dijalankan murni di luar transaksi database (`AdmissionMode::Initial` / `PendingReprocess`).
4. `REJECT`: tulis kode tolak ke `RejectLog` (`stdout`/`stderr`, tanpa payload/kunci), lalu panggil `atago.record_inbox_reject(...)` untuk mencatat di `atago.inbox_rejections` dan mengisi `sync_inbox.processed_at` secara atomik (`ADR-0112`).
5. **Segel KMS Wajib Secara Kompilasi (`AdmitResult<KmsSealed>`, Asal: `ADR-0162`):** Hasil non-`REJECT` (setelah normalisasi rencana `NO_JOURNAL_ROWS`, `UNEXPECTED_JOURNAL_ROWS`, `PENDING_CAPACITY_EXCEEDED`) dihitung `event_hash`-nya (bagian 4.3), lalu tanda tangan segel 64-byte diminta dari KMS (`OpenBao` / Cloud KMS) untuk membentuk nilai bertipe **`AdmitResult<KmsSealed>`**. Fungsi pembungkus SQL `apply_admitted()` hanya menerima parameter bertipe `AdmitResult<KmsSealed>`, sehingga secara kompilasi mustahil menulis ke buku besar tanpa melewati segel KMS. Penyisipan batch memakai array **`UNNEST`** dalam satu perjalanan pulang-pergi (*round-trip*) PostgreSQL 18.
6. Bentrok kepala rantai (`ROW_COUNT = 0` pada *Compare-And-Swap* `tenant_chain_heads` atau `unique_violation` partisi `prev_event_hash`): rollback, baca kepala baru, ulang hash dan segel maksimal 8 kali. Jika bentrok `uq_ledger_entries_tenant_entry_id`, alihkan ke karantina permanen `ENTRY_ID_COLLISION` tanpa *retry* rantai (`ADR-0114`).

### 7.4 Pending causal

Setelah event berstatus `APPLIED`, worker memproses ulang anak `pending_causal_events` (`kedalaman kaskade maks. 8`, `ADR-0078`) memakai `parked_at_micros` (`ADR-0111`). Worker juga menyapu pending yatim (`SWEEP_LIMIT = 32`, jeda `2 menit`, `ADR-0087`), mempromosikan perangkat `STALE` >90 hari menjadi `REVOKED` (`ADR-0118`), dan melaporkan alarm `PENDING_ALARM` / `STUCK_ALARM` ke `stderr` / `Vector`.

### 7.5 Skema yang mengunci & Tata Letak Fisik PostgreSQL 18

Seluruh tabel *tenant* dilindungi `ENABLE ROW LEVEL SECURITY` dan `FORCE ROW LEVEL SECURITY` (`USING (tenant_id = current_tenant())` dan `WITH CHECK` yang sama), serta ekstensi C `db/ext/atago_ed25519` (`libsodium`).

**Optimasi Tata Letak Fisik, Koneksi, & Partisi PostgreSQL 18 (Asal: `ADR-0162`):**
- **Partisi Harian `sync_inbox` (`pg_partman`, Anti-TOCTOU & Arsip WORM Wajib):** `sync_inbox` adalah *transient ingest queue* terpartisi `RANGE (received_day)` harian (`PRIMARY KEY (tenant_id, event_id, received_day)`, `FILLFACTOR = 90`). Sebelum `DROP TABLE`, pemeliharaan harian wajib: (1) menunggu `received_day < CURRENT_DATE - 2`, (2) `ALTER TABLE ... DETACH PARTITION CONCURRENTLY`, (3) memastikan `NOT EXISTS (SELECT 1 FROM <partisi_terlepas> WHERE processed_at IS NULL)`, dan (4) mengekspor partisi *detached* ke arsip amplop WORM (`Garage`/`MinIO`). Agar siklus 90 hari tidak bergantung pada `sync_inbox`, `pending_causal_events` dan `quarantined_deltas` menyimpan salinan *self-contained* kolom bukti amplop (`device_prev_hash`, `sig_ed25519`, `sig_mldsa65`, `sig_actor_ed25519`, `approver_actor_id`, `sig_approver_ed25519`).
- **Cell Sharding + Flat Monthly `RANGE (applied_at)` & `FILLFACTOR 100/70` (Amandemen `ADR-0171`):** Mengganti subpartisi `RANGE × HASH` dengan *Cell Sharding* (`tenant_shard_map`) + partisi datar bulanan **`PARTITION BY RANGE (applied_at)`** (`FILLFACTOR = 100`) pada `append_only_ledger`, `ledger_entries`, `projected_events`, dan `sale_stock_allocations`. Tabel status mutabel memakai `FILLFACTOR = 70` (*HOT updates*). Pelepasan partisi arsip dingin wajib memenuhi **`MAX(seq) <= checkpoint_v6.last_server_seq`** **dan** terverifikasi `atago-auditor`.
- **Anti-*Fork* Global, Global Guard Tables, & Indeks Kronologis `UUIDv7`/`ULID`:** Karena PostgreSQL mewajibkan indeks `UNIQUE`/`PK` tabel terpartisi mencakup `applied_at`, keunikan global lintas bulan wajib dijaga tabel kunci non-partisi tipis per Cell (`ledger_event_keys (tenant_id, event_id, reversal_of, applied_at)` dan `ledger_entry_keys (tenant_id, entry_id)`). Anti-*fork* global dikunci *Compare-And-Swap* eksplisit pada `tenant_chain_heads` (`UPDATE ... WHERE tenant_id = $t AND head_event_hash = $expected_prev`, wajib `ROW_COUNT = 1`; dijadwalkan menggantikan `ON CONFLICT` saat `S3+`). Seluruh `event_id` dan `entry_id` baru wajib memakai `UUIDv7` (RFC 9562) atau `ULID` terurut waktu untuk mencegah *page split* acak dan lonjakan *Full Page Writes* WAL pada indeks miliaran baris.
- **Kelayakan Arsip Partisi, Batas Reversal di Luar `admit()`, & Segel Berkala (spesifikasi `ADR-0176` Rev. 3 D6, dibangun saat `S3+` dibuka):** Tetapkan `MAX_REVERSAL_AND_RETURN_WINDOW_DAYS = 180` dengan invarian `180 + QUARANTINE_TTL_DAYS (90) < ARCHIVE_MIN_AGE_DAYS (365)`. Tanpa mengubah `atago_core::admit()`, batas ini ditegakkan di dua titik: (a) `atago-client-engine` menolak membuat `sale_reversal`/`sales_return` atas induk `> 180 hari`, dan (b) `atago-admit` pra-`apply_admitted` memeriksa `applied_at` induk (via `ledger_event_keys.applied_at` / `append_only_ledger.applied_at`) lalu mengarahkan pelanggaran ke karantina permanen **`REVERSAL_WINDOW_EXCEEDED`**; koreksi di atas 180 hari wajib memakai penyesuaian maju (*forward adjustment*). Partisi bulanan `P` (`applied_at`) boleh `DETACH` hanya bila: (1) akhir bulan `P` berumur `>= 365 hari`, (2) untuk **setiap tenant `t`** yang memiliki baris di `P` ada Checkpoint V6 tersegel dan terverifikasi auditor dengan `last_server_seq_t >= max(seq_t di P)`, dan (3) tidak ada baris aktif di `pending_causal_events` atau `quarantined_deltas` (`<= 90 hari`) yang merujuk induk di `P`. Tabel non-partisi `ledger_event_keys` tetap mempertahankan `(tenant_id, event_id, applied_at)` agar idempotensi global (`ALREADY_APPLIED`) dan cek 180 hari terjaga pasca-`DETACH`. Pekerjaan `seal_monthly` menyegel V6 untuk semua tenant (termasuk yang tidak aktif) minimal sebulan sekali; alarm `ARCHIVE_BLOCKED` menyala bila partisi `> 120 hari` pasca-jatuh-tempo belum eligible. Urutan: `DETACH` → ekspor Parquet per tenant → verifikasi (jumlah baris, lipatan hash terhadap MMR, *read-back* WORM) → `DROP`. Tidak ada `DELETE` atau pemindahan baris ledger.
- **Connection Pooling (`PgBouncer`) & Optimasi `FORCE RLS`:** Koneksi layanan ke setiap *Cell* PostgreSQL 18 wajib melewati **`PgBouncer` mode *transaction pooling*** yang menyetel konteks sesi tenant lewat `SET LOCAL` di awal transaksi. Fungsi `atago.current_tenant()` wajib dideklarasikan **`STABLE`** agar perencana kueri PostgreSQL mengevaluasi predikat `FORCE RLS` sekali per kueri, bukan berulang per baris.
- **Kompresi Disk Tanpa Mengubah Byte Audit:** Kolom `append_only_ledger.payload` tetap `bytea` CBOR kanonis mentah dan dikompresi transparan di tingkat blok oleh **TOAST PostgreSQL 18** dan sistem berkas **Btrfs / ZFS (`zstd`)**.
- **Tabel Agregat & Checkpoint V6:** `atago.daily_account_rollups` menyimpan akumulasi saldo harian per cabang/akun (`FORCE RLS`, `Zero-HPP Isolation`), sementara `projection_epoch_checkpoints` diperluas menjadi **V6** dengan menyimpan `snapshot_hash_v6` dan puncak **MMR Peaks** (`bytea`) untuk bukti inklusi $O(\log N)$ dan pengarsipan partisi >1 tahun ke **S3 WORM Parquet (`ZSTD-9`)** di `Garage`/`MinIO`.

**Ringkasan Migrasi Terimplementasi:**
- `0001`–`0020`: Skema dasar, `atago_ed25519`, `FORCE RLS`, role non-superuser, kepala perangkat, keunikan `entry_id`, reversal tunggal, jendela offline & rilis karantina, `inbox_rejections`, pencabutan sertifikat, kapasitas pending, `JournalPolicy`, dan proyektor `M-1` (`SAD v0.4.7`).
- `0021`–`0029`: Jalur B (`devices`, `actors`, `certs`, `session`, `quarantine/release`), `device_kind` (`OFFLINE_VAULT` vs `WEB_VIRTUAL_TERMINAL`) + FIDO2 witness (`ADR-0128`–`0130`), rotasi owner key `0026` (`ADR-0133`), `projection_epoch_checkpoints` V2 (`0027`, `ADR-0134`), dan katalog `StrictLww` + `item_cost_projections` (`0028`–`0029`, `ADR-0135`).
- `0030`–`0041`: Kernel multi-industri `12B-1A` (`locations`, `catalog_uoms`, `price_books`, `promos`, `stock_balances`, `stock_cost_balances`, Checkpoint V3, `ADR-0150`–`0153`), `12B-1B` (`item_boms`, `serial_numbers`, Checkpoint V4, `ADR-0154`), `12B-2` (`cashier_shifts`, `treasury_*`, `daily_closes`, Checkpoint V5 + klem `last_server_seq`, `ADR-0155`–`0156`), serta `12B-3` bagian awal (`serial_numbers` `SOLD`, `sale_stock_allocations`, `sales_return_lines`, `ADR-0159`–`0161`).
- `0042`–`0054` (Selesai, `ADR-0166`–`ADR-0173`): Piutang/utang/AR-AP (`0042`–`0044`), wadah tukar (`0045`), `daily_account_rollups` (`0046`), Checkpoint V6 + MMR (`0047`), pembayaran digital/laporan owner/PPOB non-kustodial (`0048`–`0053`), dan `HeavyBrainServerPort` AI opt-in (`0054`).
- `0055` (`0055_h5_party_pii_sidechannel.sql`) & `0056` (`0056_h5_zeta_pii_read_grants.sql`): side-channel PII pihak `H5` (`tenant_party_pii`, `pii_audit_log`, `pii_sync_heads`, `party_hold_guard`, `FORCE RLS`, *legal hold* anti-*write-skew*, `ADR-0181`).
- `0057+` (Direncanakan): partisi harian `sync_inbox`, tabel kunci global `ledger_event_keys`/`ledger_entry_keys`, dan partisi datar bulanan `RANGE (applied_at)` (`S3+`, `ADR-0171`), serta job purge fisik `tenant_ai_dedup_cache` (`NL-09`).

---

## 8. Orang, laporan, dan produksi

### 8.1 Daur perangkat dan aktor

| Aksi | Akibat |
|---|---|
| Enroll perangkat (Kelas A) | Publik Ed25519 + ML-DSA-65 perangkat di `tenant_devices` (`device_kind = 'OFFLINE_VAULT'`). Privat tetap di keystore (`mlock` saat terbuka). |
| Registrasi terminal web (`WEB_VIRTUAL_TERMINAL`, Kelas B) | Terdaftar dengan `device_kind = 'WEB_VIRTUAL_TERMINAL'` + kunci publik *KMS-backed Virtual Terminal Signer* + bukti FIDO2 wajib pada audit; ditolak untuk *tenant* `HighValue` & dapat dinonaktifkan *owner*. |
| Enroll aktor | Publik aktor (atau kredensial WebAuthn/Passkey untuk akses Jalur B Web). PIN/biometrik mengikat kunci itu ke orang tersebut. |
| Heartbeat atau batch | last_seen_at, lease + 30 hari, status ACTIVE jika tidak REVOKED. |
| Lease lewat | Job membuat STALE (dan >90 hari dipromosikan ke `REVOKED` oleh `0018`). Bukan kasir. |
| Cabut | revoked_at, crypto-shred saat perangkat berikutnya terbuka, delta sah berikutnya dikarantina. |

### 8.2 Harga pokok (*Zero-HPP Isolation* Berlapis)

Isolasi harga pokok (HPP MAC), modal persediaan, dan margin ditegakkan pada **tiga lapisan** (lapis 1 hanya ada di server; lapis 3 di perangkat diperkuat pemisahan kriptografis `owner_vault.db`, `ADR-0176` D4; batas jaminan di bawah):
1. **Lapisan Basis Data (`FORCE RLS` & Hak Peran):** Role baca kasir (`atago_cashier_reader`) tidak memiliki `SELECT` pada `atago.item_cost_projections`, `atago.stock_cost_balances`, `atago.sale_stock_allocations`, `atago.sales_return_lines`, maupun akun modal/HPP di `atago.daily_account_rollups`.
2. **Lapisan Antarmuka FFI / Kontrak (`12B-0 v5 §2.4`):** `atago-ffi`, `CatalogItemView`, `AppViewState`, dan `ReceiptViewState` tidak memuat field HPP atau margin.
3. **Lapisan Tipe Kompiler Rust (`Typestate Session<Cashier>`, `ADR-0162`):** `atago-client-engine` membatasi akses struktur biaya modal hanya pada `Session<Owner>`, sehingga alur kasir tidak dapat mengompilasi pembacaan HPP.

**Batas jaminan di perangkat Kelas A (`ADR-0176` D4):** pemisahan melindungi dari pegawai yang memakai aplikasi biasa atau menyalin berkas (vault utama tidak memuat HPP; `owner_vault.db` tidak dapat dibuka dengan PIN kasir). Pemisahan **tidak** melindungi dari perangkat ter-*root* dengan *dump* RAM saat sesi Owner terbuka, dan tidak dari pemilik yang membocorkan PIN-nya. Pada mode pemilik-merangkap-kasir tidak ada pemisahan.

### 8.3 Pertahanan Produksi, Sovereign Edge, & Observability

| Kontrol | Apa yang dicegah | Apa yang tidak dicegah |
|---|---|---|
| **Sovereign Edge (`XDP` + `atago-edge` Pingora + `WireGuard`)** | *SYN flood* L3/L4 di level NIC, banjir koneksi HTTP, pembobolan IP *origin*, dan pemutusan *SPKI Pinning* oleh rotasi CDN pihak ketiga (`ADR-0162`). | Penyerang dengan kredensial perangkat + aktor sah yang mengirim transaksi dalam batas laju wajar. |
| **KMS/HSM + `AdmitResult<KmsSealed>`** | Menyalin privat segel dari disk/env atau memanggil `apply_admitted()` tanpa segel KMS secara kompilasi. | Pemanggilan Sign oleh identitas worker yang sudah diambil alih. |
| **Auditor (`atago-auditor`) + MMR $O(\log N)$** | Segel tanpa perangkat sah, rantai putus, ketidakcocokan bukti FIDO2 `WEB_VIRTUAL_TERMINAL`, atau pemalsuan arsip Parquet dingin. | Tidak berguna jika prosesnya dimatikan dan tidak ada saksi luar. |
| **WORM Parquet (`Garage`/`MinIO`, Object Lock `COMPLIANCE`)** | Penghapusan atau penulisan ulang `head_event_hash` dan partisi arsip >1 tahun oleh root server aplikasi. | Memperpanjang rantai dengan segel KMS yang masih bisa diminta. |
| **Observability (`Vector` + `VictoriaMetrics` + `VictoriaLogs`)** | Blind-spot antrean *ring buffer*, latensi KMS, dan alarm `PENDING_ALARM`/`STUCK_ALARM` dengan jejak bebas rahasia. | Superuser Postgres, yang tetap di luar model ancaman. |

### 8.4 Data pribadi (PII) di luar buku besar (Asal: `ADR-0176` D5)

`append_only_ledger.payload`, `ledger_entries`, `projected_events`, `sync_inbox`, arsip Parquet, dan arsip amplop WORM hanya memuat `party_ref` (16 byte acak, bukan turunan nama/telepon). Nama, telepon, alamat, nomor identitas, dan teks bebas yang dapat memuat identitas disimpan di `tenant_party_pii` (mutabel, `FORCE RLS`, tidak pernah diekspor ke WORM) dan disinkronkan lewat amplop PII tersendiri (`PII_UPSERT`/`PII_ERASE`, domain separation `"ATAGO_PII_V1:"`, CBOR deterministik, tidak melewati `admit()`, kontrak byte di `docs/rfc/party-pii-sidechannel-v1.md`).

Verifikasi kriptografi amplop PII (tanda tangan Ed25519 perangkat + aktor `verify_strict`, status perangkat `ACTIVE`, dan sertifikat kapabilitas Owner yang sah dan belum dicabut) wajib tinggal di modul murni **`atago_core::pii_envelope`** (dipanggil oleh `atago-server` dan peer LAN `12A`, bukan disalin ke handler HTTP) dan **tidak pernah menyentuh `device_prev_hash` rantai ledger** agar penolakan PII tidak memutus rantai ledger. `PII_UPSERT` mewajibkan kapabilitas `pii_upsert` dan boleh dibuat offline lalu direplikasi via `LanPiiSyncBatch` (`12A`, `mTLS 1.3 + X25519MLKEM768`). Sebaliknya, `PII_ERASE` mewajibkan kapabilitas **`pii_erase` eksklusif Owner** dan bersifat **wajib *online-only* (Jalur B)** agar tidak terjadi *split-brain* dengan *legal hold* server: server menolak (`PII_ERASE_BLOCKED_ACTIVE_AR`) selama `party_ref` masih memiliki faktur piutang terbuka di `ar_open_invoices` (`open_balance_minor > 0`). Klien hanya mengosongkan `local_party_pii` dan menyebarkan bukti *tombstone* bertanda tangan server ke LAN (`LanPiiSyncBatch`) setelah menerima konfirmasi server. `PII_ERASE` adalah *tombstone* LWW permanen; pelanggan yang kembali pasca-`PII_ERASE` wajib mendapat `party_ref` 16-byte acak baru. Cadangan yang memuat `tenant_party_pii` berumur maksimal `35 hari` (usulan). Retensi pembukuan (`party_ref` + nominal) terhadap UU PDP dan ketentuan *legal hold* piutang memerlukan konfirmasi penasihat hukum. Field teks bebas pada `body` dibatasi ke daftar pilihan/kode atau dipindah ke tabel samping.

---

## 9. Uji yang mengunci & Chaos DST

CI profil foundation gagal jika salah satu butir gagal. UI tidak ikut.

Vektor emas satu event, termasuk actor_id dan kedua tanda tangan Ed25519, disimpan di repo. Byte preimage dan byte event_hash wajib cocok dengan bagian 4.

| Kasus | Hasil |
|---|---|
| Amplop sah, kapabilitas cukup, jurnal seimbang | ADMIT_LEDGER |
| Satu bit payload berubah | BAD_DEVICE_SIG atau BAD_ACTOR_SIG |
| role = Owner di body, sertifikat tetap kasir | FORBIDDEN_CAPABILITY |
| Void berisiko tanpa approver | STEP_UP_REQUIRED |
| Drift > 15 menit ke masa depan | CLOCK_DRIFT |
| Event offline lama (`OfflinePos`) melewati jendela atau jam mundur melebihi toleransi | QUARANTINE (`OFFLINE_WINDOW_EXCEEDED` / `CLOCK_ROLLBACK_SUSPECTED`) |
| Pelepasan karantina usia/*rollback* bertanda tangan *owner* bersegel `ADMIT_LEDGER` | ADMIT_LEDGER, `device_head_hash` tetap |
| Debit tidak sama kredit, atau amount 0 | UNBALANCED |
| Reversal sebelum induk | PENDING_CAUSAL, lalu masuk setelah induk |
| REVOKED dan kripto sah | QUARANTINE |
| REVOKED dan kripto rusak | REJECT, bukan karantina |
| Dua genesis atau dua anak untuk satu induk | yang kedua gagal; retry tidak membuat fork |
| Replay event_id | ALREADY_APPLIED |
| atago_api_user atau atago_admit insert mentah ke ledger | ditolak |
| Segel salah atau tanpa `AdmitResult<KmsSealed>` | ditolak, nol baris |
| Sesi kasir membaca kolom harga pokok (`SQL` / `Session<Cashier>`) | ditolak DB (`42501`) / gagal kompilasi |
| Idle 5 menit | record gagal sampai buka kunci; halaman `mlock` di-zeroize & dilepas |
| Dua worker / *ring buffer lanes*, satu tenant | satu rantai dari genesis |
| Jam dimajukan 16 menit ke masa depan (masa lalu `StrictLww` > 15 menit $\rightarrow$ `QUARANTINE/OFFLINE_WINDOW_EXCEEDED`) | ditolak `CLOCK_DRIFT`, kepala tidak bergerak |
| Injeksi *Chaos DST* (partisi jaringan, lonjakan jam, disk penuh, *crash* KMS/worker, bukti MMR & `DETACH PARTITION`) | nol fork, nol kehilangan uang, bukti MMR $O(\log N)$ valid 100% (`ADR-0162`) |

### 9.1 Vektor emas

| Vektor | Isi | Status |
|---|---|---|
| 001 | Satu event genesis (bagian 4.1 sampai 4.3, 4.5) | Dikunci. `docs/vektor-emas-001.md` |
| 002 | Event kedua, memakai rumus kepala perangkat bagian 4.6 | Dikunci. Diuji oleh `crates/atago-core/tests/golden_vector_002.rs` dan `golden_vector_002_event.rs`. Wajib tetap lolos mode ketat (ADR-0008). |
| 003 | Byte sertifikat kapabilitas (bagian 4.7) | Dikunci. `docs/vektor-emas-003.md`. |
| 004 | Event step-up, sertifikat aktor dan approver (bagian 4.8, 5.2) | Dikunci. `docs/vektor-emas-004.md`. |
| 005 | Penyelarasan keystore gagal vs PIN salah (`ADR-0065`, tanpa mengubah byte blob/AAD/`admit()`) | Dikunci. Lihat catatan `ADR-0065`. |
| `vault_recovery_golden` | Pemulihan vault mandiri `vault_recovery.bin` (`AGVR`, `190` byte, AAD `73` byte), kode Crockford Base32 56 karakter, & `vault_wipe_state.bin` (`AGWS`, `71` byte) (`ADR-0180`; terpisah dari `vector_seal_006` hash segel uji) | Dikunci (`fb52a8d`). Diuji oleh `crates/atago-core/tests/vault_recovery_golden.rs` & `vault_recovery_data.rs` (array byte Rust). |

Vektor emas bersifat immutable. Perbaiki kode, bukan vektornya.

### 9.2 Dibuktikan pada langkah

Skenario 1–17 telah seluruhnya dibuktikan pada Langkah 2 s.d. Langkah 7 (`ADR-0001`–`ADR-0117`), diperluas oleh skenario `18`–`25+` pada Fase 10A dan Fase 12B (`ADR-0135`, `ADR-0153`–`0161`), dan akan diperluas dengan skenario *Full DST (Chaos Injection)* serta bukti MMR $O(\log N)$ pada implementasi `ADR-0162`.

---

## 10. Threat model ringkas

| Ancaman | Hasil |
|---|---|
| Banjir DDoS L3/L4/L7 atau pemutusan SPKI CDN pihak ketiga | Ditahan `eBPF/XDP` + `atago-edge` (`Pingora`) di perimeter; *origin* tersembunyi di balik `WireGuard + mTLS 1.3`; PKI SPKI Pinning dikendalikan penuh oleh AtaGO (`ADR-0162`). |
| Delta palsu lewat API | Mati di admit() |
| Password role API | Paling jauh mengotori inbox |
| Password role admit tanpa hak KMS | Diblokir saat kompilasi (`AdmitResult<KmsSealed>`) dan ditolak `apply_admitted()` |
| Password role projector | Paling jauh merusak tabel proyeksi; ledger immutable & ditolak WRITE |
| Dump database atau pencurian file arsip Parquet | Tidak ada privat segel, tidak ada privat aktor, dan tidak ada PII mentah di payload ledger (`UU PDP`) |
| Pencurian RAM / *swap* pada perangkat kasir | Halaman kunci dikunci `mlock`/`VirtualLock` dan di-*zeroize* saat *idle lock* 5 menit; *Blackbox Ring Buffer* bebas rahasia |
| Kebocoran HPP ke tampilan kasir | Diblokir tiga lapis: PostgreSQL `FORCE RLS`, kontrak `atago-ffi`, dan *typestate* kompilasi `Session<Cashier>` |
| Serangan XSS / DOM di browser pada Web Kasir + `atago-agent` | PIN berada di dialog native OS/`atago-agent`, UI lokal bertanda tangan Ed25519 + *Strict CSP* (tanpa *script* CAPTCHA eksternal), DEK/ML-DSA tidak keluar dari proses Rust lokal |
| Koneksi putus pada `WEB_VIRTUAL_TERMINAL` | Fail-closed: browser dilarang menjual/mengantre secara offline; butuh FIDO2 `userVerification = required` & ditandai terpisah di audit |
| Bug C++/OOM runtime ML, *prompt injection* nota, atau *activation inversion* di *LAN Tensor-Swarm* (`atago-neuro v1`) | Proses OS terisolasi `:neuro` (nol akses `LockedKeyPage`/DEK, *fail-open* kasir `0 ms`), *Non-Turing Bounded DAG* + `SymbolicCritic` (konfirmasi 1-ketuk manusia), *Role-Bound Swarm* Mutlak (inferensi `OwnerContextView` dilarang menyentuh node `Cashier`; *Numeric Blindness Wrapper* khusus tambahan narasi non-HPP), serta *rolling local re-seed* harian + *Epoch-Anchored Re-Seeding* `RWKV-7` pada `Checkpoint V6` |
| Menebak PIN langsung di perangkat kasir / memajukan jam OS / tidur / *reboot* | Jeda bertahap per-aktor + anti-*spray* perangkat berbasis **`MonotonicClockPort`** bebas NTP yang terus berdetak saat tidur (`CLOCK_BOOTTIME`/`elapsedRealtime`/`CLOCK_MONOTONIC_RAW`/`GetTickCount64`) dan mereset jeda saat *reboot* (`ADR-0176` Rev. 3 D3a); `pin_state.bin` hilang segera ditulis ulang terkunci 4 jam *fail-closed*. Penyalinan berkas `vault.db`/`owner_vault.db` dilawan Argon2id + `device_bound_secret` pada kedua peran. |
| Kasir nakal menghapus PII pelanggan kasbon atau *split-brain* `PII_ERASE` offline | Ditolak `atago_core::pii_envelope` (`pii_erase` eksklusif Owner), `PII_ERASE` wajib *online-only* Jalur B, dan *legal hold* server (`PII_ERASE_BLOCKED_ACTIVE_AR` selama `ar_open_invoices > 0`) (`ADR-0176` Rev. 3 D5). |
| Pegawai membaca modal/margin di HP kasir | Vault utama tidak memuat HPP; `owner_vault.db` berkunci terpisah dan hanya terbuka oleh PIN pemilik (`ADR-0176` D4). Tidak tertutup: perangkat ter-*root* + *dump* RAM saat sesi Owner terbuka |
| Permintaan hapus data pribadi pelanggan | PII hanya di `tenant_party_pii` (mutabel) dan klien; ledger/WORM hanya `party_ref` (`ADR-0176` D5) |
| Superuser Postgres | Di luar model, sama seperti PostgreSQL pada umumnya |

---

## 11. ADR

| ADR | Keputusan |
|---|---|
| 001 | Satu `atago-core` untuk server, worker, proyektor, auditor, simulator, dan seluruh klien multiplatform (`Android`, `iOS`, `Windows`, `Linux`, serta verifikasi *read-only* Web WASM). |
| 002 | LAN P2P menggunakan `mTLS 1.3 + X25519MLKEM768` dengan akselerasi `IBLT (1-RTT)` di depan `Merkle-bucket`, memakai preimage Bagian 4 yang sama. |
| 003 | DEK terbungkus keystore + Argon2id (`VaultKeyringV2` multi-aktor + `device_bound_secret` + `mlock` halaman kunci), backoff bertahap jam monotonik baku (`BackoffOnly`, `ADR-0176` D3; `WipeAfter(5)` khusus `HighValue`, `WipeAfter(10)` opt-in dengan Kunci Pemulihan), cabut mengarah ke karantina bukan buang diam-diam. |
| 004 | Role terpisah, FORCE RLS, event_id idempoten, reversal tanpa FK keras, lease 30 hari. |
| 005 | Tanpa advisory lock. Unik (tenant_id, prev_event_hash), genesis 32 nol, retry hash + segel (`LMAX Ring Buffer` per kelompok tenant). |
| 006 | Ed25519 (`verify_strict` paralel) + ML-DSA-65 atas preimage yang sama. ML-DSA wajib di produksi (perangkat Kelas A). Batch 250 dan zstd. |
| 007 | atago-sim (termasuk Chaos DST) adalah gerbang CI. |
| 008 | Tiga kemampuan. HMAC di tabel ditolak. ML-DSA tidak diverifikasi di dalam SQL. |
| 009 | actor_id dan kunci aktor ada di preimage lewat payload dan sig_actor_ed25519. Kapabilitas dari sertifikat owner, dicek di admit(). |
| 010 | Tipe berisiko butuh tanda tangan approver. Idle lock menghapus kunci dari RAM. Ambang nominal milik modul. |
| 011 | Produksi menandatangani segel di KMS/HSM (`AdmitResult<KmsSealed>`). WORM Parquet (`Garage`/`MinIO`) terisolasi dari root aplikasi. Migrator tidak menetap. |
| 012 | DDoS dan origin firewall tidak berada di dalam *origin* (`atago-server`/`atago-admit`), melainkan ditangani di node perimeter terpisah (`eBPF/XDP` + `atago-edge` Pingora) di depan terowongan `WireGuard + mTLS 1.3` (`ADR-0162`). |

### 11.1 Keputusan implementasi

| Berkas / Rentang ADR | Isi | Masuk ke bagian | Status |
|---|---|---|---|
| `0001`–`0074` | Pondasi kriptografi Bagian 4, `admit()` Bagian 5, Vault lokal, Skema PostgreSQL 18+ (`0001`–`0009`), ekstensi `atago_ed25519`, dan isolasi HPP | 2–9, 12 | Diratifikasi (v0.4.4) |
| `0075`–`0118` | Worker `atago-admit`, OpenBao Transit, TLS PostgreSQL/OpenBao, jendela offline & rilis karantina, pemulihan rantai pasca-`REJECT`, `atago-sim`, `actors.status`, `capability_cert_revocations`, & batas kapasitas | 4–9, 14 | Diratifikasi (v0.4.6) |
| `0119`–`0122` | Kontrak proyeksi CRDT, `JournalPolicy` (`0019`), modul POS pertama `M-1` (`0020`), dan arsitektur 5 platform *Shared Rust Core + Thin UI* | 1–14 | Diratifikasi (v0.4.7) |
| `0123`–`0135` | Batas ukuran `ADR-0118` 1.1 (`0123`), gerbang `--all-features`/`cargo-deny` (`0124`), Jalur B & `WEB_VIRTUAL_TERMINAL` + FIDO2 witness + `atago-auditor` (`0125`–`0130`), KMS cloud & `cargo-fuzz` CI (`0131`–`0133`), *Causal Stability* + `TLA+`/`Kani` (`0134`), & Katalog `StrictLww` + penutupan karantina (`0135`) | 3.1, 3.2, 5, 7, 8, 12, 14 | Diratifikasi & Diimplementasikan (Fase 8–10A) |
| `0136`–`0141` | Linux TPM 2.0 / `1B` (`0136`), `atago-client-engine` (`0137`), Android Kotlin/Compose + `UniFFI` (`0138`), Desktop `atago-agent` + Windows CNG (`0139`), iOS SwiftUI + Secure Enclave (`0140`), & Web Kelas B `atago-wasm` (`0141`) | 6, 8.1, 12 | Diimplementasikan (Fase 10B–11D) |
| `0145`–`0149` | LAN P2P `mTLS 1.3` + `X25519MLKEM768` + `Merkle-bucket` + auto-lock sesi | 2.1, 6.2, 12 | Diimplementasikan (Fase 12A) |
| `0150`–`0161` | Kernel universal `12B-0 v5` (`E-001`..`E-174`): Master D1, Stok FEFO D2, HPP MAC D3, Checkpoint V3 D4, BOM/Serial & Checkpoint V4 (`12B-1B`), Shift/Treasury/DailyClose & Checkpoint V5 + klem `last_server_seq` (`12B-2`), serta harga/pajak/step-up/alokasi/reversal/retur parsial Opsi A (`12B-3` `3A`–`3E-3`) | 3.1, 3.2, 7.5, 12 | Diimplementasikan (Fase 12B-1A s.d. `12B-3` `3E-3`) |
| `0162-exoskeleton-sovereign-edge-and-pg18-architecture.md` | Pondasi eksoskeleton & Sovereign Edge (sebagian tata letak partisi `RANGE(created_at) + HASH(tenant_id)` **diamandemen `ADR-0171`** menjadi *Cell Sharding* + datar bulanan `RANGE (applied_at)` + tabel kunci global + arsip amplop `sync_inbox` ke WORM sebelum `DROP`) | 0–14 | Diratifikasi (Diamandemen `ADR-0171`) |
| `0163`–`0170` | Eksoskeleton klien `K1`–`K3` (`crates/atago-memlock-sys`, `rkyv`, `Zstd Dict`, *Blackbox*, `auto_vacuum`), tuntas `12B-3` (`3F`, `3H`, `V6 + MMR`, `3I`), dan `12B-4` (QRIS/VA/EDC, `TenderSaga`, PPOB non-kustodial, Laporan Owner) | 2.1, 3.1, 3.2, 6.1, 7.5, 8.2 | Diimplementasikan |
| `0171-exoskeleton-extreme-and-frontier-commerce-addendum.md` | Addendum aditif `ADR-0162` (`docs/rfc/exoskeleton-extreme-and-frontier-v1.md`, direvisi 2026-12-18): `K4`, `S1+` (`ATAGO_ADMIT_SEAL_V2` + `SAVEPOINT` per tenant), `S2+` (*fencing*), `S3+` (`RANGE (applied_at)` + global guard tables + CAS + anti-TOCTOU `sync_inbox`), `S4+` (Parquet per tenant untuk `Client-Side DuckDB`), `E1+` (`QUIC 0-RTT` Jalur A saja, `XDP` L3/L4, `AGZ\x01` pasca-TLS + *allowlist* *webhook* + `2 MiB` ingest), `atago-bench`, serta Fase 14 (`F1`–`F4`; *F5* dipindah ke `13B` & `12B-5γ`) | 0, 11–14 | Diratifikasi (Addendum v0.5.0) |
| `0172`–`0173` | Fase `13A` (Pure Rust Neuro-Symbolic Core `0 MB` ML, `220/220` eval) dan `13B` (OS Sensors, Sandbox `:neuro`, Cloud VLM MVP `0054`, *Zero-UI Ambient*) | 3.3, 10, 12, 13 | Diimplementasikan |
| `0174`–`0175` | Fase `12B-5` fondasi platform (`IndustryPreset`, Opsi B PPOB, *Quick SKU* `utc_day_bucket`, `fulfillment_handover_events`, Owner Ed25519 LAN, *Sandbox* *watermark* + blokir hardware, *Phone Rescue*) & vertikal `SembakoGrosir` (`12B-5α` selesai, `β`–`δ` aktif) | 6.2, 8.2, 12 | `12B-5α`–`β` selesai; `γ`–`δ` disetujui |
| `0176` | Penguatan desain Rev. 3 hasil evaluasi 2026-12-19: `VaultKeyringV2` + backoff `MonotonicClockPort` bebas NTP + `vault_recovery.bin` (`DEK_main\|\|DEK_owner\|\|owner_actor_ed25519_seed`, `ResetPinAndContinue`/`RecoveryDrainOnly`) + `SYNC_OVERDUE` per `TimePolicy` (D3), `owner_vault.db` + `review_inbox_triggers` + `owner_neuro_memory.db` (D4), `atago_core::pii_envelope` + `PII_ERASE` *online-only* Jalur B + *legal hold* AR + `LanPiiSyncBatch` (D5), kelayakan arsip + batas reversal 180 hari di luar `admit()` (`REVERSAL_WINDOW_EXCEEDED`) (D6), `G-FIELD-0/1/2` (D1), status `[K]/[T]` (D2), pembekuan skala (D7), audit `A-1` + POP + `SPKI Pinning` OpenBao Private CA (D8), sinkron 4 dokumen termasuk `CLAUDE.md` (D9) | 0, 2.1, 3, 6.1, 7.5, 8.2, 8.4, 10, 11–14 | Diratifikasi (Rev. 3) |
| `0177`–`0180` | Implementasi `H1` (`ADR-0177` batas jam monotonik FFI & `VaultKeyringV2`), `H2` (`ADR-0178` inventaris PII, RFC `party-pii-sidechannel-v1`, & pemindai `H2-γ`), `H3` (`ADR-0179` pemisahan fisik `owner_vault.db`, KDF 48 byte `B-5`, pagar HPP 3 titik + Errata Opsi A `supplier_container_exchange`, `LEGACY_OWNER_TABLES_MAX = 0`, & penjaga `R2` 38 token), dan `H4` (`ADR-0180` `vault_recovery.bin` `AGVR`, `vault_wipe_state.bin` `AGWS`, `ResetPinAndContinue`/`RecoveryDrainOnly`, purge atomik `BEGIN IMMEDIATE`, & `SYNC_OVERDUE` non-blocking) | 6.1, 8.2, 8.4, 9.1, 10, 13–14 | Diimplementasikan (`13/13` gerbang) |

---

## 12. Urutan membangun

1. **Langkah 1–7, `M-1`, & Fase 8–12A:** **Selesai** (`ADR-0001`–`ADR-0149`; seluruh 17+ skenario Bagian 9, gerbang `2-P` CI, `TLA+`/`Kani`, `atago-client-engine`, klien 5 platform `11A`–`11D`, dan sinkronisasi LAN P2P `12A` lulus 13/13 gerbang).
2. **Fase `12B-0` s.d. `12B-3` (`3A`–`3E-3`):** **Selesai** (`ADR-0150`–`ADR-0161`; migrasi `0030`–`0041`).
3. **Gelombang Integrasi `SAD v0.5.0` (`ADR-0162`) & Penyelesaian `12B-3`–`12B-5`:**
   - **Tahap I — Eksoskeleton Klien & Tipe Kompilasi:** Terapkan *Typestate* `Session<Cashier>` vs `Session<Owner>` di `atago-client-engine`, *zero-copy* `projection_cache` berbasis `rkyv` (`i64_le`/`u64_le` + `rkyv::access`) + *Zstd Dict*, `mlock`/`VirtualLock` terisolasi di `crates/atago-memlock-sys` (`ADR-0165`), *Blackbox Ring Buffer* 1–2 MB terenkripsi saat galat/karantina, serta `SQLCipher auto_vacuum`.
   - **Tahap II — Lanjutan `12B-3` (`3F`, `3H`, `V6 + MMR`, `3I`) & `12B-4`:** Selesaikan piutang/DP/utang pemasok/penyesuaian AR-AP (`3F`), siklus wadah tukar (`3H`), tabel agregat `daily_account_rollups`, penyegelan **Checkpoint Epoch V6 + MMR Peaks**, pengujian deterministik `atago-sim` (`3I`), serta QRIS/VA MDR & laporan owner multi-cabang (`12B-4`).
   - **Tahap III — Eksoskeleton Server, PostgreSQL 18 Partitioning, & S3 WORM Parquet:** Terapkan `AdmitResult<KmsSealed>`, `LMAX Single-Writer Ring Buffer`, paralel `verify_strict` (`rayon`), `tenant_shard_map`, `PgBouncer` (*transaction pooling* + `current_tenant()` `STABLE`), generator kronologis `UUIDv7`/`ULID`, migrasi partisi harian `sync_inbox` (`pg_partman` + pagar `processed_at IS NULL`) dan partisi datar bulanan `RANGE (applied_at)` + tabel kunci global non-partisi (`ledger_event_keys`, `ledger_entry_keys`, `FILLFACTOR 100/70`, CAS eksplisit `tenant_chain_heads`, `ADR-0171`), *exporter* arsip Parquet (`ZSTD-9`) ke `Garage`/`MinIO` WORM via `DETACH PARTITION`, serta verifikator bukti MMR $O(\log N)$ di `atago-auditor`.
   - **Tahap IV — Sovereign Perimeter Edge, LAN `IBLT 1-RTT`, `Chaos DST`, & `12B-5`:** Bangun proksi perimeter `atago-edge` (`Pingora` + `rustls` + *GCRA* + *BLAKE3 PoW* + PKI `OpenBao`/`step-ca`) beserta filter `atago-xdp` (`eBPF/XDP` + `nftables`) di depan `WireGuard + mTLS 1.3`, tambahkan sketsa `IBLT 1-RTT` di depan `Merkle-bucket` LAN, aktifkan *Chaos Injection* di `atago-sim` + telemetri `Vector`/`VictoriaMetrics`, dan selesaikan *onboarding* lapangan (`12B-5`).
4. **Fase 13 (`atago-neuro v1` — dipecah via `HeavyBrainPort`):** **`13A`–`13B`** (Pure Rust *Noisy-Input Compiler* + *Vanishing AI* + OS Sensors `(x, y)` + Sandbox `:neuro` + *Proof-Carrying `DraftTicket`* + *Zero-UI Ambient* + Cloud VLM *opt-in*) dieksekusi sebelum **`12B-5`** (termasuk *90-Second Phone Rescue*) untuk MVP tertanam AI & *auto-onboarding*; **`13C`** (*Epoch-Anchored `RWKV-7`*, *Vocab Surgery* + `T-MAC` + *Dynamic Catalog Grammar*, serta *LAN Tensor-Swarm* 14B/VLM di atas `12A` mTLS) menyusul pasca-pilot.
5. **Eksoskeleton Ekstrem & Fase 14 *Frontier* (`ADR-0171`, DIBEKUKAN oleh `ADR-0176` D7 sampai pemicunya terpenuhi, lihat butir 6):** Peningkatan aditif `K4`, `S1+`–`S4+`, `E1+`, & `atago-bench` dieksekusi bertahap di jalur skala server/edge; ekstensi *Frontier* (`F1` *Acoustic & RF Mesh DTN*, `F2` *MMR Credit Passport & ZK Business Proof*, `F3` *B2B QR Handshake & Multilateral Debt Clearing*, `F4` *Cryptographic Receipt Proof & What-If Simulator*) menyusul pasca-pilot tanpa menyentuh `SAD §4`.
6. **Gerbang Bukti Lapangan & Pembekuan Skala (`ADR-0176` Rev. 3 Diratifikasi, D1, D2, D7):** urutan baru sebelum `12B-5δ` ditutup dan sebelum pilot: `H0` (selesai)→`H1`→`H2`→`H3`→`H4`→`H5`→`G-FIELD-0`→`12B-5γ`→`12B-5δ`, dengan `G-FIELD-1` (perangkat nyata: TPM/Keystore/Secure Enclave/LAN, anggaran ukur HP terendah) sebelum `12B-5δ` diratifikasi dan `G-FIELD-2` (14 hari mode bayangan di satu warung) sebelum pilot *live*. Audit kripto terbatas `A-1` oleh peninjau manusia independen sebelum uang sungguhan. Irisan §5 butir 5 (`K4`, `S1+`–`S4+`, `E1+`, `E2`, `E3-b`, `13C`, `F1`–`F4`) dibuka hanya oleh pemicu terukur di `ROADMAP §8`. Status fase memakai `[K]` (kontrak lulus) dan `[T]` (terpakai end-to-end).

---

## 13. Aturan repo (CLAUDE.md)

- Uang tidak boleh float (`f32`/`f64`/`FLOAT` dilarang). Stok decimal / `NUMERIC(18,4)` / `QTY_SCALE = 10_000`.
- Jangan menyalin aturan `admit()` ke handler Axum (`atago-server`) maupun proksi `atago-edge`.
- Jangan menyimpan privat segel atau privat aktor di tabel, migrasi, atau env produksi.
- Jangan memakai `pg_advisory_xact_lock`.
- Jangan `UPDATE`/`DELETE` `append_only_ledger` atau `ledger_entries` (dan jangan `DELETE` `projected_events`).
- **Aturan Pemadatan & Arsip Dingin (`ADR-0134`, `ADR-0162`, `ADR-0171`):** Dilarang melakukan `DELETE` atau `TRUNCATE` pada `append_only_ledger`, `ledger_entries`, maupun `projected_events` saat *projection epoch compaction*. Pelepasan partisi buku besar ke arsip dingin **Parquet (`ZSTD-9`) terenkripsi per tenant** wajib menggunakan `ALTER TABLE ... DETACH PARTITION` **hanya** setelah `MAX(seq) <= checkpoint_v6.last_server_seq` dan terverifikasi oleh `atago-auditor`. Penghapusan partisi harian `sync_inbox` wajib menunggu `received_day < CURRENT_DATE - 2`, `DETACH PARTITION CONCURRENTLY`, verifikasi nol baris `processed_at IS NULL`, dan ekspor arsip amplop ke WORM.
- **Isolasi `unsafe` & Kriptografi Ketat:** `atago-core` dan `atago-client-engine` wajib mempertahankan `#![forbid(unsafe_code)]`. Pemanggilan FFI `mlock`/`VirtualLock` dikurung di `crates/atago-memlock-sys` (`ADR-0165`) dan kode `eBPF/XDP` dikurung di *crate* perimeter `atago-xdp` dengan ADR tersendiri. Pembacaan `rkyv` wajib memakai validator aman `rkyv::access` dengan tipe *little-endian* eksplisit. Verifikasi batch Ed25519 wajib memakai `verify_strict` paralel (`rayon`), dilarang memakai `verify_batch` standar.
- Jangan memberi `atago_api_user` atau sesi kasir hak tulis ledger, atau hak `SELECT` harga pokok (`Zero-HPP Isolation` pada SQL, FFI, dan *typestate* `Session<Cashier>`).
- **Aturan Klien Tipis & Web (`ADR-0122`):** UI platform apa pun dilarang menghitung uang/stok maupun menyusun isi total struk (`ReceiptViewState` berasal dari Rust), dilarang memanggil Argon2id/SQLCipher di *UI Main Thread*, wajib langsung mengunci layar saat menerima `SessionLocked`, dan dilarang menahan PIN sebagai `String` *immutable* atau state JS/DOM. Browser murni dilarang menyimpan DEK, SQLCipher, kunci privat, atau antrean penjualan offline di `IndexedDB`/`localStorage`/`OPFS`/WASM.
- **Aturan Enkripsi Lalu Lintas, Sovereign Edge, & Higiene Log (`Bagian 2.1`, `ADR-0122`, `ADR-0162`):** Produksi dilarang membuka lalu lintas polos (`http://`, `ws://`, `--db-ssl-mode disable` di luar *loopback* dev lokal). Node *origin* wajib tertutup di balik `WireGuard + mTLS 1.3`. PIN, DEK, kunci privat, token sesi, dan *payload* transaksi mentah dilarang keras dicatat ke `RejectLog`, `RoundLogger`, *Blackbox Ring Buffer*, `VictoriaLogs`, `stdout`, atau `stderr`.
- **Aturan Batasan & Keamanan Sidecar AI (`docs/rfc/atago-neuro-v1.md`):** `atago-neuro-core` dan `atago-neuro-memory` wajib `#![forbid(unsafe_code)]` serta bebas `f32`/`f64`; runtime ML/C++ wajib terkurung di proses OS terisolasi `:neuro` (tanpa akses `LockedKeyPage`/DEK); seluruh hasil AI wajib *draft-only* dengan konfirmasi 1-ketuk manusia dan *fail-open* `0 ms` pada jalur kasir; aturan *Crystallizer* wajib *Non-Turing Bounded DAG*; serta *LAN Tensor-Swarm* wajib berjalan di atas `12A` `mTLS 1.3` dengan *Role-Bound Swarm* Mutlak (inferensi `OwnerContextView` dilarang menyentuh node `Cashier`; *Numeric Blindness Wrapper* khusus tambahan narasi non-HPP).
- **Aturan Kebijakan PIN, Data Pemilik, & PII (`ADR-0176` Rev. 3, Diratifikasi):** PIN salah tidak menghapus DEK pada tenant non-`HighValue` kecuali owner memilih `WipeAfter(10)` dengan `vault_recovery.bin` terdaftar. Durasi backoff PIN dilarang diukur dengan *wall-clock* OS, `CLOCK_UPTIME_RAW`, atau `KERN_BOOTTIME` (wajib `MonotonicClockPort`: `CLOCK_BOOTTIME`/`elapsedRealtime`/`CLOCK_MONOTONIC_RAW`/`GetTickCount64`). Tidak boleh ada field biaya modal/margin (`R2`) di `local_events` atau `vault.db`; data Owner hanya di `owner_vault.db` (`DEK_owner`) dan `owner_neuro_memory.db` (`DEK_neuro_owner`), keduanya terikat `device_bound_secret` melalui `KeySlot` Owner dan dilarang keras diakses proses `:neuro`. Payload ledger, `ledger_entries`, `sync_inbox`, dan arsip Parquet/WORM dilarang memuat nama, telepon, alamat, nomor identitas, atau teks bebas identitas (hanya `party_ref`); verifikasi amplop PII wajib melalui `atago_core::pii_envelope` tanpa menyentuh `device_prev_hash`, dan `PII_ERASE` wajib *online-only* Jalur B. `recovery_secret` tidak pernah dikirim ke server atau dicatat ke log/*Blackbox*.

---

## 14. Belum diputuskan & Batas Bukti Aktif

| Butir | Keterangan |
|---|---|
| Butir pondasi `SAD v0.4.0`–`v0.4.7` | Seluruh butir aturan inti (`#1`–`#15`, jendela offline, pencabutan sertifikat, reversal umum, pelepasan karantina, `entry_id` ganda, batas ukuran `ADR-0123`, `2-P` CI, `TLA+`/`Kani`, katalog `StrictLww`) telah **ditutup** (`ADR-0111`–`0135`). |
| Aktor tak dikenal & kunci hardware ML-DSA-65 | Telemetri `unknown_actor_rejects` sudah aktif (`ADR-0133`); kode tolak khusus di luar `BAD_ACTOR_SIG` dan adapter hardware ML-DSA-65 menunggu dukungan keystore OS (`ADR-0029`, `ADR-0034`). |
| Verifikasi fisik hardware klien & KMS cloud eksternal | Implementasi Rust `10B`–`12A` selesai (`ADR-0136`–`0149`); verifikasi runtime pada chip TPM 2.0 fisik, Windows 11 CNG, Android Keystore, iOS Secure Enclave, jaringan LAN multi-perangkat fisik, serta endpoint KMS cloud produksi (`ADR-0098`) menjadi batas bukti lingkungan pengujian. |
| `12B-3`–`12B-4`, `13A`–`13B`, `12B-5α`–`12B-5β` | Seluruh sub-irisan ini telah lulus gerbang `13/13` (`ADR-0166`–`ADR-0170`, `ADR-0172`–`ADR-0173`, `12B-5α` `bf8c30a`, `12B-5β` `[K]` `13a5047`/`88713f1`/`ddfbb35`). Seluruh temuan audit desain & kode (`A1`–`A4`, `B1` `1383cb1`; `B2` & hardening `4831039`, `13/13`) telah selesai, dan `H0` (`ADR-0176` Rev. 3 + `SAD v0.5.1`) telah **diratifikasi**. `H1` (`ADR-0177`), `H2` (`ADR-0178`), `H3` (`ADR-0179`), `H4` (`ADR-0180`), dan `H5` (`ADR-0181`, `13/13`) selesai; sisa aktif: `G-FIELD-0`, `H6`–`H8`, serta wiring end-to-end `12B-5γ`–`12B-5δ` (dan utang terbuka `H2-R2`, `H2-R3`, `LQ-01`–`LQ-07`). |
| Implementasi Eksoskeleton & Sovereign Edge (`ADR-0162`, `ADR-0171`) | Gelombang 1 klien (`K1`–`K3`) selesai (`ADR-0163`–`0165`); addendum Eksoskeleton Ekstrem (`K4`, `S1+`–`S4+` termasuk `ATAGO_ADMIT_SEAL_V2`, `E1+`, `atago-bench`) dan Fase 14 *Frontier* (`F1`–`F4`, `docs/rfc/exoskeleton-extreme-and-frontier-v1.md`) telah diratifikasi di `ADR-0171` dan dijadwalkan bertahap per irisan di bawah gerbang `scripts/gates.sh`. **Dibekukan oleh `ADR-0176` D7** sampai pemicu terukur (`ROADMAP §8`) dan `G-FIELD-1` terpenuhi; `E3-a` (injeksi kekacauan di `atago-sim`) tidak dibekukan. |
| Gerbang Bukti Lapangan `G-FIELD-1`/`G-FIELD-2` (`ADR-0176` D1) | Belum dijalankan. Mencakup verifikasi TPM/CNG/Keystore/Secure Enclave/LAN fisik, anggaran ukur HP terendah, uji sengaja merusak, dan 14 hari mode bayangan di satu warung. Wajib sebelum `12B-5δ` ditutup dan sebelum pilot *live*. |
| Audit independen terbatas `A-1` & Profil Operasi Pilot (`ADR-0176` D8) | Belum dijadwalkan. Peninjau manusia independen atas `SAD §4`, `admit()`, vault/PIN, ekstensi `atago_ed25519`, dan tabel *provenance* dependensi kripto; POP + latihan pemulihan PG/OpenBao + auditor sebagai saksi luar. Wajib sebelum uang sungguhan. |
| Konfirmasi hukum retensi pembukuan vs UU PDP (`ADR-0176` D5) | Belum diminta ke penasihat hukum; keputusan teknis `party_ref` + tabel samping tidak menggantikannya. |
