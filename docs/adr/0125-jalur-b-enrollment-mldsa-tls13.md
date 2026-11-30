# ADR-0125: Fondasi Endpoint Enrollment Jalur B, Penolakan ML-DSA-65 Degenerate, serta TLS 1.3 + HSTS (Fase 9A-1)

- **Status:** Diratifikasi (2026-11-30)
- **Menggantikan / Memperluas:** `ADR-0035`, `ADR-0113`, `ADR-0117`
- **Bagian SAD Terkait:** `docs/SAD-v0.4.7.md` §2.1, §4.7, §4.9, §4.10, §7.1, §7.5, §8.1, §12, §14

## Konteks

Pada `docs/SAD-v0.4.7.md` §12 dan `ROADMAP.md` (Fase 9A), terdapat tiga kebutuhan mendesak pada permukaan server otoritatif (**Jalur B**) serta transport HTTP/TLS:
1. `crates/atago-core` sudah memiliki `is_degenerate_mldsa65_pubkey`, tetapi batas *enrollment* perangkat pada PostgreSQL (`tenant_devices.mldsa65_pub`) baru memeriksa panjang `1952` byte dan belum ada validator penerimaan kunci publik di sisi pendaftaran Jalur B untuk Ed25519 (*weak/small-order key*) maupun ML-DSA-65 (*degenerate* `t1` nol).
2. `crates/atago-server/src/tls_server.rs` masih memakai profil `SslAcceptor::mozilla_intermediate_v5` (yang mengizinkan TLS 1.2 dan *cipher suite* AES-128) serta belum mengirim header `Strict-Transport-Security` (HSTS), sementara SAD §2.1 dan §12 mewajibkan TLS 1.3 + HSTS untuk Jalur B/Web tanpa memutus kontrak uji *loopback* `InsecureLoopbackHttp` untuk `/healthz` dan Jalur A (`ADR-0113`).
3. Endpoint Jalur B untuk *enrollment*/pencabutan perangkat, aktor, dan sertifikat kapabilitas belum tersedia pada `atago-server`, sementara pemakaian ulang `check_certificate(..., now)` pada saat penerbitan sertifikat akan keliru menolak daftar `actions` kosong (sah menurut SAD §4.7) maupun rentang `not_before` masa depan. Selain itu, seluruh tabel identitas terikat `FORCE ROW LEVEL SECURITY` (`0008`), dan hak `UPDATE (lane_b_frozen_at)` langsung pada `atago.sessions` tidak semestinya dipegang role aplikasi `atago_auth_user`.

## Keputusan

1. **Validator Enrollment & Sertifikat di `atago-core` (`ADR-0035`, `ADR-0117`, SAD §4.7):**
   - Menambahkan `validate_ed25519_enrollment_key` pada `crates/atago-core/src/signature.rs` yang memvalidasi panjang `32` byte, keteruraian titik kurva, dan menolak kunci berorde kecil (`VerifyingKey::is_weak()`).
   - Menambahkan `validate_mldsa65_enrollment_key` pada `crates/atago-core/src/mldsa_signature.rs` yang menolak panjang selain `1952` byte, kunci *degenerate* (`t1` byte `32..1952` seluruhnya nol berapa pun nilai `rho`), dan kunci yang gagal `pkDecode`.
   - Menambahkan `validate_capability_cert_for_issuance` pada `crates/atago-core/src/capability_check.rs` yang memeriksa batas `4.096` byte sebelum tanda tangan Ed25519 `owner_pub`, CBOR deterministik `schema = 1`, `not_before <= not_after`, batas `actions` (`<= 64`, tiap item `<= 64` byte), dan ikatan `tenant_id` + `subject_actor_id` tanpa memaksa keterikatan waktu `occurred_at` atau aksi non-kosong.
2. **Migrasi Skema `0021_lane_b_enrollment_and_certs.sql`:**
   - Menambahkan kendala `chk_tenant_devices_mldsa65_non_degenerate` pada `atago.tenant_devices` (mengizinkan `NULL` hanya demi kompatibilitas fixture migrasi terdahulu, dan menolak setiap kunci non-`NULL` dengan byte `33..1952` seluruhnya nol).
   - Memperketat `atago_auth_user` pada `atago.sessions` dengan mencabut hak `UPDATE (lane_b_frozen_at)` langsung.
   - Menambahkan `atago.current_lane_b_session()` milik `atago_rls_resolver` (`BYPASSRLS + NOLOGIN`, `SECURITY DEFINER`) yang mensyaratkan sesi `role_name = 'OWNER'`, `revoked_at IS NULL`, `expires_at > now()`, `lane_b_frozen_at IS NULL`, **dan** perangkat serta aktor masih berstatus `'ACTIVE'`.
   - Menambahkan 6 RPC `SECURITY DEFINER` milik `atago_migrator` (`lane_b_enroll_device`, `lane_b_revoke_device`, `lane_b_enroll_actor`, `lane_b_revoke_actor`, `lane_b_issue_capability_cert`, `lane_b_revoke_capability_cert`) yang hanya diberi `EXECUTE` kepada `atago_auth_user`. Pencabutan perangkat/aktor secara atomik menutup semua sesi terbuka terkait dalam transaksi yang sama; pencabutan aktor melarang pencabutan aktor pemilik sesi aktif pemanggil; penerbitan sertifikat mensyaratkan aktor subjek berstatus `'ACTIVE'`; pencabutan sertifikat mengisi `revoked_by_actor_id` dari `current_lane_b_session().actor_id`.
3. **Transport TLS 1.3 + HSTS & Endpoint `/v1/b/...` pada `atago-server`:**
   - Mengunci `build_ssl_acceptor` ke `TLS1_3` (minimum & maksimum) dengan *cipher suite* `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256`, menambahkan header `Strict-Transport-Security: max-age=31536000; includeSubDomains` pada respons HTTPS melalui middleware Axum, dan menolak rute `/v1/b/...` secara *fail-closed* bila server dijalankan dalam mode `InsecureLoopbackHttp`.
   - Memisahkan konektor PostgreSQL `atago_api_user` (Jalur A) dan `atago_auth_user` (Jalur B, via `--auth-db-user` & `--auth-db-password-file`), memakai `AuthDbConnector` yang *dyn-compatible*, serta memuat peta kunci publik Ed25519 pemilik tepercaya melalui `--owner-keys` (`FileOwnerPubMap`).
   - Menyediakan 6 endpoint Jalur B (`POST /v1/b/devices/{enroll,revoke}`, `/v1/b/actors/{enroll,revoke}`, `/v1/b/certs/{issue,revoke}`) dengan CBOR deterministik terikat `64 KiB` dan `server_now_micros`, memverifikasi `owner_pub` & `verify_cert_issuance` **setelah** transaksi `begin_lane_b_tx` mengonfirmasi sesi `OWNER` aktif agar tidak menjadi *oracle* kunci tenant.

## Alternatif yang Ditolak

- **Memakai ulang `check_certificate(..., now)` untuk `certs/issue`:** Ditolak karena keliru menolak sertifikat sah berdaftar `actions` kosong dan sertifikat dengan `not_before` di masa depan.
- **Memakai `INSERT ... ON CONFLICT DO UPDATE` pada `enroll_device` / `enroll_actor`:** Ditolak karena berisiko menimpa kunci publik perangkat/aktor yang sudah terdaftar atau dicabut dan merusak integritas rantai hash perangkat (`device_head_hash`).
- **Mengizinkan rute `/v1/b/...` lewat `InsecureLoopbackHttp`:** Ditolak agar antarmuka administratif pemilik (*owner*) hanya dapat dilayani di atas TLS 1.3 + HSTS (*fail-closed*).

## Konsekuensi

- Kunci ML-DSA-65 *degenerate* dan Ed25519 berorde kecil ditolak berlapis baik di Rust (`atago-core` & `atago-server`) maupun di kendala skema/RPC PostgreSQL.
- Role aplikasi `atago_auth_user` tidak dapat menghapus pembekuan `lane_b_frozen_at` pada `atago.sessions`.
- Sesi `OWNER` yang perangkat atau aktornya baru dicabut langsung tidak sah di `current_lane_b_session()` serta sesi terbukanya ditutup atomik.

## Bukti

- `cargo clippy -p atago-core --lib --locked -- -D warnings`, `cargo clippy -p atago-core --all-targets --features foundation-ed25519 --locked -- -D warnings`, dan `cargo test -p atago-core --features foundation-ed25519 --locked` -> lulus (unit 22, integrasi `vault_policy_pure` 8, doc-test 4).
- `cargo clippy -p atago-server --all-targets --locked -- -D warnings` -> lulus tanpa peringatan.
- `cargo test -p atago-server --locked` -> lulus (`http_transport` 8, `lane_b_enrollment` 3 + 1 ignored, `protocol_pure` 2, `tls13` 2, `db_server` 5 ignored).
- `bash scripts/gates.sh` -> lulus seluruh 13/13 gerbang (`OK gates`).
- `bash scripts/check_exec_modes.sh`, `bash scripts/test_db_lane_b.sh`, `bash scripts/test_db_roles.sh`, dan `bash scripts/test_db_worker.sh` -> seluruhnya lulus (`live_postgres_jalur_b_enrollment_revocation_certs_and_frozen_session ... ok`, `=== WORKER DATABASE TEST PASSED ===`).

## Batas Bukti

- Endpoint otentikasi sesi Jalur B (`/v1/b/session/{challenge,login,revoke}`) masuk ke Irisan **9A-2** (`ADR-0126`), dan antrean pelepasan karantina (`POST /v1/b/quarantine/release` + worker `atago-admit`) masuk ke Irisan **9A-3** (`ADR-0127`).
- Pada Irisan 9A-1, uji integrasi DB dan server menyuntikkan baris sesi `OWNER` uji langsung ke `atago.sessions` hingga endpoint login 9A-2 tersedia.
