# ADR-0113: Transport HTTP/TLS dan Dekompresi `zstd` pada `atago-server` (Jalur A)

- **Status:** Diterima
- **Tanggal:** 2026-11-28
- **Acuan SAD:** `docs/SAD-v0.4.5.md` Bagian 2, 3, 4.1, 4.5, 7.1, 13; `ADR-0103`; `ADR-0112`

## Konteks

Paket B (`ADR-0112`) telah menyediakan lapisan protokol database Jalur A pada `crates/atago-server` (`begin_api_tx`, `ingest_sync_batch`, `query_device_horizon`, `query_device_event_statuses`, dan `query_sync_recovery_reply`) untuk peran runtime `atago_api_user` (`role_name = 'API'`). Lapisan transport jaringan HTTP/TLS (`Axum`) dan dekompresi `zstd` sengaja dipisahkan ke ADR pembuka dependensi jaringan tersendiri agar:

1. Penambahan dependensi jaringan tetap mematuhi kebijakan rantai pasok `deny.toml` (`multiple-versions = "deny"`, `wildcards = "deny"`) tanpa menarik tumpukan TLS ganda.
2. Permintaan jaringan mentah yang terkompresi `zstd` dilindungi dari serangan *decompression bomb* sebelum penguraian payload dilakukan.
3. Tidak ada satu pun aturan admisi `atago_core::admit()` maupun pergerakan buku besar yang bocor ke *handler* HTTP.

## Keputusan

1. **Dependensi Jaringan & TLS (`crates/atago-server/Cargo.toml`):**
   - Membuka `axum`, `bytes`, `http`, `http-body-util`, `hyper`, `hyper-util`, `tower`, `tokio`, `tokio-openssl`, `openssl`, `postgres-openssl`, dan `zstd` khusus pada `atago-server` (`atago-core` tetap murni tanpa jaringan atau `getrandom`).
   - Memakai OpenSSL (`tokio-openssl` + `openssl`) untuk TLS server agar berbagi tumpukan TLS yang sudah diaudit di `Cargo.lock` (`ADR-0103`) tanpa menambah `rustls` atau `ring`.
   - Menambahkan `"BSD-2-Clause"` ke `[licenses].allow` pada `deny.toml` (serta `scripts/test_check_deny.sh`) untuk `zstd-sys` (`BSD-3-Clause AND BSD-2-Clause`), tanpa menambah pengecualian pada `[bans].skip`.

2. **Batas Ukuran `zstd` Anti-*Decompression Bomb* (`zstd_codec.rs`):**
   - Ukuran badan permintaan terkompresi dibatasi maksimal `MAX_ZSTD_COMPRESSED_BYTES = 2 * 1024 * 1024` (2 MiB).
   - Ukuran keluaran hasil dekompresi dibatasi maksimal `MAX_ZSTD_DECOMPRESSED_BYTES = 4 * 1024 * 1024` (4 MiB) secara *streaming* per potongan 16 KiB (`ZSTD_READ_CHUNK_BYTES`), tanpa memercayai bidang ukuran frame mentah. Batas 4 MiB diturunkan dari *overhead* tetap amplop SAD §4.5 (~3.589 byte/event × maksimal 250 event ≈ 876 KiB) ditambah ruang aman payload POS.

3. **Format *Wire* CBOR Deterministik (`wire_cbor.rs`):**
   - Seluruh badan permintaan setelah dekompresi `zstd` dan seluruh badan balasan memakai `application/cbor` yang dikodekan/diuraikan lewat `atago_core::cbor` (`schema = 1`), menghindari pembengkakan Base64 atas tanda tangan `ML-DSA-65` (3.309 byte).
   - Rute Jalur A yang disediakan:
     - `GET /healthz`: pemeriksaan kesehatan proses tanpa menyentuh database.
     - `POST /v1/sync/ingest`: menerima daftar 1..250 amplop mentah, memvalidasi panjang tetap via `validate_raw_submission`, dan menyisipkannya secara idempoten lewat `ingest_sync_batch`.
     - `POST /v1/sync/status`: menerima hingga 250 `event_id` (kelipatan 16 byte) dan mengembalikan `DeviceHorizon` beserta status (`ACKED`, `REJECTED(code)`, `PENDING`, `MISSING`) lewat `query_sync_recovery_reply`.

4. **Otentikasi Sesi & Pemisahan Tugas (`http_transport.rs`):**
   - Setiap permintaan Jalur A wajib menyertakan header `Authorization: Bearer <session_id_hex>`, `X-Tenant-Id: <tenant_id_hex>`, dan `X-Device-Id: <device_id_hex>` (masing-masing 32 karakter heksadesimal = 16 byte UUID).
   - Lapisan HTTP hanya memvalidasi format heksadesimal header lalu meneruskannya ke `begin_api_tx` di dalam `tokio::task::spawn_blocking`, sehingga `atago.current_api_session()` di PostgreSQL tetap menjadi satu-satunya penentu keaktifan sesi, peran `'API'`, tenant, dan kepemilikan perangkat.

5. **Kebijakan TLS Server *Fail-Closed* (`tls_server.rs`, `cli.rs`):**
   - Alamat ikat (*bind*) selain loopback (`127.0.0.1` dan `::1`) wajib memakai `--tls-cert` dan `--tls-key`; menjalankan server tanpa TLS pada alamat jaringan lain ditolak saat startup (kode keluar 2).
   - Mode HTTP polos pada loopback hanya diizinkan bila bendera eksplisit `--allow-insecure-loopback-http` diberikan (untuk skenario di belakang *reverse proxy* lokal sesuai SAD §2).

## Konsekuensi

- `atago-server` kini memiliki pustaka transport HTTP/TLS + `zstd` sekaligus biner `atago-server` yang siap dipakai pada pengujian integrasi end-to-end maupun simulator Langkah 7 (`atago-sim`).
- Seluruh penegakan kriptografi, kapabilitas, anti-fork, dan buku besar tetap terisolasi pada worker `atago-admit` (`admit()`) dan prosedur `apply_admitted()`.

## Bukti Verifikasi (2026-11-28)
- Modul transport Jalur A lengkap di `crates/atago-server`: `zstd_codec.rs` (batas `1 MiB` terkompresi / `4 MiB` terdekompresi), `wire_cbor.rs` (CBOR deterministik `schema = 1`), `http_transport.rs` (`Axum` `/healthz`, `/v1/sync/ingest`, `/v1/sync/status`), `tls_server.rs` (`OpenSSL` TLS + batas waktu *handshake* 10 detik + `PostgresApiConnector` `atago_api_user`), `cli.rs`, dan biner `atago-server` (`main.rs`).
- Kebijakan lisensi `deny.toml` diperbarui dengan `"BSD-2-Clause"` untuk `zstd-sys` (`BSD-3-Clause AND BSD-2-Clause`) tanpa pengecualian pada `[bans].skip`.
- `cargo test -p atago-server` lulus penuh (termasuk HTTPS/TLS OpenSSL ujung-ke-ujung, penolakan *plaintext*, batas waktu *handshake* TLS, *decompression bomb* `zstd`, dan `POST /v1/sync/ingest` + `POST /v1/sync/status` penuh terhadap PostgreSQL 18 via `scripts/test_db_worker.sh`).
- `scripts/gates.sh` lulus **13/13** gerbang (`OK gates`).
