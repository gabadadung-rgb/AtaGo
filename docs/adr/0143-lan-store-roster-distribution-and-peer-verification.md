# ADR-0143: Distribusi Roster Toko Lokal dan Verifikasi Peer Pra-HLC (Fase 12A Tahap B3 Inti)

- **Status:** Diterima
- **Tanggal:** 2026-12-04
- **Terkait:** `docs/SAD-v0.4.7.md` §4–§10, `docs/rfc/lan-p2p-bounded-hlc-contract.md` §3, `docs/adr/0133-*.md`, `docs/adr/0142-*.md`, `ROADMAP.md` (Fase 12A Tahap B3 Inti)

## Konteks

Pada Tahap B1 dan B2 (`ADR-0142`), klien sudah memiliki tabel `peer_replicated_events`, aturan jam Bounded Peer HLC (`peer_hlc` & `peer_ingest`), pembangun ringkasan ember 1 jam (`build_lan_buckets`), serta penggabungan event lokal dan peer ke dalam `catalog_projection_cache`. Namun, `peer_ingest` sebelumnya menegaskan bahwa verifikasi kriptografi, rantai perangkat peer, sertifikat kapabilitas, status perangkat/aktor, serta daftar perangkat toko lokal belum tersedia (masih diserahkan ke Tahap B3).

Agar perangkat kasir di LAN toko dapat saling memverifikasi transaksi secara aman **tanpa** bergantung pada koneksi internet saat berjualan offline, klien harus menyimpan salinan daftar kepercayaan toko (*Store Roster*) di SQLCipher terenkripsi dan menegakkan verifikasi *fail-closed* sebelum jam HLC maju atau baris event peer disimpan.

Selain itu, audit internal atas Tahap B1–B2 menemukan dua hal penting yang harus ditutup bersamaan:
1. Keunikan `event_id` lintas tabel baru dicek satu arah (`peer_store.rs` mengecek `local_events`), sedangkan jalur penulisan event lokal (`record.rs::insert_event`) belum mengecek apakah `event_id` sudah dipakai di `peer_replicated_events`.
2. Kebijakan batas usia kesegaran daftar perangkat (*roster freshness*) harus cukup panjang agar tidak mengganggu operasional toko standar yang sesekali offline, tetap menjaga keamanan toko bernilai tinggi (*HighValue*), memberi peringatan bertahap sebelum jeda, serta **tidak pernah** memblokir transaksi kasir lokal secara mendadak.

## Keputusan

### 1. Pemisahan Irisan B3 Inti vs B3-Server
Tahap B3 dibagi menjadi dua irisan bersih:
- **B3 Inti (ADR ini):** Skema SQLCipher lokal (`lan_roster_state`, `peer_device_heads`, `peer_known_chain_heads`), model & anti-rollback `StoreRosterSnapshot`, evaluasi kesegaran roster, pipeline verifikasi *fail-closed* pra-HLC (`verify_and_ingest_peer_event`), perbaikan keunikan 2-arah `event_id` di `record.rs`, serta integrasi ke `ClientEngineCore` (`LoadStoreRoster`, `IngestPeerEnvelope`, pemanggilan `rebuild_active_projection`, dan status pada `AppViewState`).
- **B3-Server (irisan lanjutan):** Migrasi PostgreSQL & endpoint HTTPS Jalur A `GET/POST /v1/sync/roster` pada `atago-server`.

### 2. Model `StoreRosterSnapshot` & Kesiapan Gosip B4
- `StoreRosterSnapshot` diserialisasikan dengan CBOR deterministik (`schema = 1`, `tenant_id`, `roster_seq`, `issued_at_micros`, `store_tier`, `owner_keys`, `devices`, `actors`, `certs`, `revoked_cert_ids`, dan slot opsional `server_roster_sig`).
- Slot `server_roster_sig` memakai domain separation `ATAGO_STORE_ROSTER_V1:` (Ed25519) agar siap diverifikasi saat endpoint server B3-Server hadir dan saat pertukaran roster antarperangkat (gosip) pada Tahap B4.
- Penyimpanan roster di `lan_roster_state` menegakkan **anti-rollback**: `roster_seq` yang lebih kecil dari yang sudah tersimpan, atau `roster_seq` sama dengan `issued_at_micros` lebih kecil, ditolak (`RosterSaveOutcome::RollbackRejected`).
- Mendukung **rotasi kunci pemilik (`ADR-0133`)**: tanda tangan sertifikat kapabilitas (`ATAGO_CAP_CERT_V1:`) diterima jika cocok dengan kunci pemilik berstatus `ACTIVE` atau `GRACE`; kunci `REVOKED` selalu ditolak.

### 3. Kebijakan Kesegaran Roster (*Owner Decision*) & Perlindungan Kasir
- **Toko Standar (`StoreRiskTier::Standard`, bawaan):**
  - Peringatan halus tahap 1 mulai **hari ke-14** (`STANDARD_ROSTER_SOFT_WARN_STAGE1_DAYS = 14`).
  - Peringatan halus tahap 2 mulai **hari ke-21** (`STANDARD_ROSTER_SOFT_WARN_STAGE2_DAYS = 21`).
  - Batas keras penundaan sinkronisasi LAN masuk pada **hari ke-30** (`STANDARD_ROSTER_MAX_AGE_DAYS = 30`, selaras dengan masa sewa perangkat 30 hari di server).
- **Toko HighValue (`StoreRiskTier::HighValue`):**
  - Peringatan halus mulai **hari ke-7** (`HIGH_VALUE_ROSTER_SOFT_WARN_DAYS = 7`).
  - Batas keras penundaan sinkronisasi LAN masuk pada **hari ke-14** (`HIGH_VALUE_ROSTER_MAX_AGE_DAYS = 14`).
- **Jaminan Kasir Lokal (Wajib):** Roster yang belum dimuat atau melampaui batas hari **tidak pernah memblokir** pencatatan penjualan kasir lokal (`CheckoutSale`, `VoidSale`, `UpsertCatalogItem` tetap 0 ms offline). Yang dijeda sementara hanyalah penerimaan event peer via LAN (`PeerVerifyError::RosterTooStale`), disertai pesan bahasa Indonesia netral (*no-blame*) di `AppViewState.roster_status`.

### 4. Verifikasi *Fail-Closed* Pra-HLC (`RFC §3 langkah 1`) dan Kontinuitas Rantai Peer
Sebelum `last_local_occurred_at` dimajukan atau baris masuk ke `peer_replicated_events`, event peer wajib lolos seluruh pemeriksaan murni (menggunakan primitif `atago-core` tanpa menyalin aturan bisnis palsu dan tanpa menyentuh `atago_core::admit()`):
1. Dekode CBOR amplop & tolak event milik perangkat sendiri (`OwnDeviceEvent`).
2. Roster terpasang, `tenant_id` cocok, dan kesegaran roster belum kedaluwarsa (`RosterTooStale`).
3. `check_fixed_lengths`, `decode_payload`, `check_known_type` (`TypeRegistry` POS).
4. Perangkat peer terdaftar di roster, tanda tangan **Ed25519** dan **ML-DSA-65** (`AdmitProfile::Production`) sah.
5. Aktor terdaftar, tanda tangan aktor Ed25519 sah, dan `ActorStatus::Active` (`SUSPENDED`/`REVOKED` ditolak sebagai `ForbiddenCapability`).
6. Validasi jurnal (`check_journal` dan kebijakan jurnal tipe event).
7. Verifikasi sertifikat kapabilitas (tidak tercantum di `revoked_cert_ids` / `cert.revoked`, ditandatangani kunci pemilik `ACTIVE`/`GRACE`, cocok tenant, aktor, jendela waktu, dan aksi).
8. Verifikasi tanda tangan persetujuan kedua (*step-up*, misalnya `sale_reversal`, `catalog_price_update`) saat diwajibkan oleh `TypeRegistry`.
9. Di dalam satu transaksi `BEGIN IMMEDIATE`:
   - Tolak konflik `event_id` lintas tabel (`local_events` atau peer lain -> `ConflictingEventId`).
   - Cek pasangan `(device_id, event_id)`: byte amplop identik mengembalikan `AlreadyPresent` (idempoten); byte berbeda ditolak keras (`EquivocatingEvent`).
   - Cek status perangkat di roster: `STALE` atau `REVOKED` ditolak setelah kriptografi sah sebagai `PeerStaleOrRevokedBlocked` (kriptografi rusak tetap gagal di langkah 4 sebagai `BadDeviceSig`, sesuai `SAD §5 baris 14` dan `§9`).
   - Cek kesinambungan `device_prev_hash` terhadap `peer_device_heads.current_head_hash` (`check_device_chain` -> `DeviceChainGap` bila putus).
   - Evaluasi Bounded Peer HLC dan simpan `peer_replicated_events`, mutakhirkan `peer_device_heads` + `peer_known_chain_heads`, serta naikkan `last_local_occurred_at` secara atomik.

### 5. Sinkronisasi `peer_device_heads` Saat Roster Diperbarui & Keunikan 2-Arah `event_id`
- Saat roster baru disimpan, kepala rantai peer di `peer_device_heads` hanya berpindah ke `server_device_head_hash` baru apabila nilainya berubah dari nilai server sebelumnya **dan** hash tersebut belum tercatat di `peer_known_chain_heads` perangkat tersebut. Dengan demikian, perangkat A yang sudah menerima event LAN terbaru (#7) tidak akan mundur (*rewind*) jika server baru menerima hingga #6.
- `atago-vault-sql/src/record.rs::insert_event` kini memeriksa `EXISTS(SELECT 1 FROM peer_replicated_events WHERE event_id = ?1)` di dalam transaksi penulisan `local_events` (berlaku untuk transaksi baru maupun `resign_after_reject`), menegakkan keunikan `event_id` dua arah lintas ember waktu mana pun.

## Alternatif yang Ditolak
- **Menggunakan batas keras 7 hari untuk toko standar:** Terlalu cepat memutus sinkronisasi antar-kasir pada warung yang jarang terhubung internet, padahal `lease_expires_at` server bernilai 30 hari.
- **Memblokir `CheckoutSale` saat roster kedaluwarsa:** Melanggar prinsip offline-first 0 ms untuk kasir lokal.
- **Memodifikasi `atago_core::admit()` atau kontrak byte `SAD §4`:** Tidak diperlukan karena `atago-core` sudah menyediakan fungsi pemeriksaan murni per tahap yang dapat disusun di `atago-client-engine` tanpa mengganggu `atago-sim` maupun Vektor Emas `001`–`004`.

## Konsekuensi
- Pembacaan ember jaringan tetap terisolasi hanya melalui `build_lan_buckets`.
- Komunikasi `mTLS 1.3` LAN belum ditambahkan pada irisan ini (tetap bagian Tahap B4).
- `ClientEngineCore` langsung memanggil `rebuild_active_projection` setelah event peer terverifikasi berhasil masuk sehingga kasir lain langsung melihat pembaruan stok/katalog.

## Bukti
- Berkas uji `crates/atago-vault-sql/tests/peer_roster_and_conflicts.rs`
- Berkas uji `crates/atago-client-engine/tests/peer_verify_and_ingest.rs`
- Berkas uji sisi server & DB: `crates/atago-server/tests/{store_roster_server,roster_signer_pure,cli_roster_pure,db_roster}.rs`
- Berkas uji kontrak wire & klien: `crates/atago-client-engine/tests/{store_roster_wire_contract,store_roster_sync,store_roster_fetch_policy}.rs`
- Gerbang mesin penuh `./scripts/gates.sh` (13/13 lulus) dan `ATAGO_DB_TESTS=db_roster ./scripts/test_db_worker.sh` (`=== WORKER DATABASE TEST PASSED ===`).
- Uji role migrasi `0029` (`./scripts/test_db_roles.sh`): lulus setelah migrasi `0029` dibuat (tidak ada perubahan SQL setelahnya; memerlukan konfirmasi `sudo`).

## Batas Bukti
- Transport `mTLS 1.3` antarperangkat di LAN toko berada di Tahap B4.
- Pembatasan laju (*rate limiting*) server untuk `POST /v1/sync/roster` berada di keputusan terpisah pasca-B3-Server.

---

## Adendum B3-Server (2026-12-05): Distribusi Roster Terpusat Server & Sinkronisasi Klien

### Konteks Tambahan
Irisan B3-Server menutup kesenjangan jaringan yang sebelumnya dicatat pada Batas Bukti: `atago-server` menerbitkan `StoreRosterSnapshot` bertanda tangan Ed25519 dari PostgreSQL melalui endpoint Jalur A `POST /v1/sync/roster`, dan `atago-client-engine` mengambil serta memverifikasinya secara berkala dalam siklus `SyncNow`.

### Keputusan Pemilik & Arsitektur B3-Server
1. **Sumber Kunci Pemilik Tunggal (`tenant_owner_keys`):** Cadangan `key_id` dari `BLAKE3("ATAGO_OWNER_KEY_ID_V1:"...)` dihapus; seluruh kunci publik pemilik dibaca eksklusif dari tabel `tenant_owner_keys` (migrasi `0026`), dan `build_signed_store_roster` tidak lagi menerima `OwnerPubResolver`. Tenant tanpa kunci pemilik tetap menerima roster dengan `owner_keys` kosong sehingga klien menolak seluruh sertifikat secara *fail-closed*.
2. **Retensi Sertifikat 90 Hari (`CERT_RETENTION_DAYS`):** Sertifikat kedaluwarsa lebih dari 90 hari hanya dipangkas apabila jumlah sertifikat melampaui `MAX_CBOR_COLLECTION_ELEMENTS`. Daftar `revoked_cert_ids` tetap mempertahankan seluruh ID sertifikat yang dicabut termasuk yang dipangkas. Jika setelah pemangkasan jumlah sertifikat masih melampaui batas, server mengembalikan galat internal 500 (*fail-closed*).
3. **Penandatanganan di Dalam Transaksi Database:** `issue_and_sign_store_roster` memanggil KMS OpenBao (`--roster-kms-*`, terpisah penuh dari `--vt-kms-*` tanpa ikatan WebAuthn) di dalam transaksi database setelah `atago.issue_store_roster_snapshot`. Bila KMS gagal, transaksi dibatalkan sehingga `roster_seq` tetap berurutan tanpa lubang.
4. **Penolakan Perangkat `REVOKED` & ML-DSA-65 NULL:** Fungsi SQL `atago.issue_store_roster_snapshot` (migrasi `0029_store_roster_distribution.sql`, `SECURITY DEFINER`, RLS aktif+dipaksa pada `atago.tenant_roster_sequences`) menolak perangkat berstatus `REVOKED` (`42501`), tetap mengizinkan `STALE` agar dapat pulih lewat sinkronisasi, dan kode Rust menolak perangkat dengan kunci `ML-DSA-65` `NULL` secara *fail-closed*.
5. **Throttling Klien 24 Jam & Penolakan Kunci Lemah:** Klien hanya meminta `/v1/sync/roster` bila `trusted_server_roster_pub` terpasang dan usia `received_at_micros` tersimpan >= 24 jam (`ROSTER_REFRESH_MIN_INTERVAL_MICROS`, atau selisih waktu negatif). `ClientEngineCore::open` memvalidasi `trusted_server_roster_pub` lewat `validate_ed25519_enrollment_key` dan menolak kunci lemah/all-zero.
6. **Aturan Lunak vs Keras Klien:**
   - Tanpa `trusted_server_roster_pub`: pengambilan roster dilewati (*fail-closed*), sinkronisasi transaksi tetap berjalan normal.
   - Galat transport (`HttpTransportFailed`) atau penolakan HTTP (mis. `503 ROSTER_SIGNER_UNAVAILABLE`): diperlakukan lunak (`RosterFetchOutcome::Unavailable`), tidak menggagalkan `SyncNow`, `last_sync_error` tetap kosong.
   - Respons CBOR rusak (`InvalidServerResponse`), tanda tangan tidak sah (`BadSignature`), atau `tenant_id` tidak cocok (`TenantMismatch`): gagal keras dengan `record_sync_error`, tanpa memancarkan `SyncCompleted`, dan salinan roster lama tetap utuh.
   - `RosterSaveOutcome::RollbackRejected` (nomor `seq` lebih rendah atau timestamp lebih lama): bukan galat, salinan yang lebih tinggi tetap dipertahankan.
   - Pengambilan roster latar belakang tidak memanggil `touch_unlocked` agar tidak memperpanjang timer *idle lock* secara diam-diam.

### Alternatif yang Ditolak (B3-Server)
- **Menghasilkan `seq` di luar transaksi KMS:** Ditolak karena kegagalan jaringan/KMS akan menciptakan celah nomor `seq` dan menyulitkan deteksi rollback/hilangnya snapshot.
- **Menjadikan HTTP 503 sebagai gagal keras `SyncNow`:** Ditolak karena penandatangan roster yang sementara tidak tersedia tidak boleh menghalangi pengunggahan transaksi penjualan (`post_ingest` / `post_status`).

### Kompromi & Risiko yang Diterima
- **Kunci Baris Tenant Selama Panggilan KMS:** Karena penandatanganan berlangsung di dalam transaksi SQL, kunci baris toko pada `tenant_roster_sequences` ditahan selama panggilan KMS.
- **Kenaikan `seq` di Setiap Permintaan:** `seq` dinaikkan setiap `POST /v1/sync/roster` dipanggil, bukan hanya saat isi berubah. Klien terautentikasi yang mengabaikan batas 24 jam dapat menaikkan `seq` atau mengantrekan kunci baris; pembatasan laju di sisi server dicatat sebagai keputusan terpisah setelah B3-Server.
- **Penamaan Varian Galat Startup:** Galat konfigurasi signer roster saat startup masih memakai `StartupConfigError::VtKmsConfigInvalid` dengan awalan `roster:`.
