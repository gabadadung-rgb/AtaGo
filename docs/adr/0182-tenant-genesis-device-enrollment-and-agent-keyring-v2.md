# ADR-0182: Tenant Genesis Otomatis, Device Enrollment *Zero-Hex*, & Migrasi `atago-agent` ke `VaultKeyringV2`

- **Status:** Diusulkan — Mengunci Kontrak Irisan 2–3 (UI Ditunda ke Irisan 4)
- **Tanggal:** 2026-12-22
- **Acuan:** `docs/SAD-v0.5.1.md`, [`docs/rfc/tenant-genesis-and-enrollment-v1.md`](../rfc/tenant-genesis-and-enrollment-v1.md), `docs/adr/0181-party-pii-sidechannel-v1.md`
- **Baseline:** commit `494f71d`, migrasi terakhir `0056_h5_zeta_pii_read_grants.sql`

---

## 1. Konteks

Pada baseline `494f71d`, jalur inti kriptografi, pemisahan `owner_vault.db` (`H3`), pemulihan `vault_recovery.bin` (`H4`), dan *side-channel* PII pelanggan (`H5`) telah selesai. Namun, alur *onboarding* tenant baru dan daemon `atago-agent` belum selaras dengan arsitektur produksi:

1. **Pendaftaran tenant belum *self-serve*:** `atago.admin_register_initial_owner_key(uuid, uuid, bytea)` (`0026_owner_key_rotation.sql`) hanya di-`GRANT` ke `atago_migrator`, sehingga belum ada protokol *online, self-serve* tanpa intervensi manual developer.
2. **Daemon `atago-agent` masih tertinggal di V1:** `crates/atago-agent/src/main.rs:140` masih mengarang `tenant.id` acak, baris `141-143` belum membuat `MldsaSeedBlob` 73 byte, baris `149-156` memakai berkas V1 (`pin.state`, `dek.blob`, `pos.sqlite`), dan baris `192` menyuntikkan `MemoryActorCredentialStore::default()` kosong.
3. **Alur unlock dan Step-Up di `ipc_router.rs` belum lengkap:** `route_vault_unlock` (`ipc_router.rs:439`) masih memanggil `Intent::UnlockVault` V1 (`403 ACTOR_UNAVAILABLE` di biner mandiri), sedangkan `route_catalog_price` (`542`), `route_sale_void` (`813`), dan `route_recovery_resign` (`890`) membuang PIN supervisor ke `let _pin` dan membaca kredensial dari `credential_resolver`.
4. **Pemisahan fondasi dari UI:** protokol registrasi, skema DB, keamanan server, dan migrasi `atago-agent` perlu dikunci terlebih dahulu tanpa memaksa keputusan stack/layout UI Irisan 4 (Web Online Kelas B vs Web Lokal + `atago-agent` vs Native Desktop/Mobile).

---

## 2. Keputusan Arsitektur yang Dikunci

Seluruh spesifikasi rinci berada di [`docs/rfc/tenant-genesis-and-enrollment-v1.md`](../rfc/tenant-genesis-and-enrollment-v1.md). Ringkasan keputusan yang dikunci:

1. **Online-Bootstrap / Offline-Daily dengan `PowOnly` *Stateless*:**
   - Pendaftaran dan pengelolaan identitas berjalan *online & self-serve* melalui `RegistrationGatePort` dengan implementasi awal `PowOnly`. Operasional harian Kelas A tetap offline 0 ms.
   - `POST /v1/genesis/challenge` menghasilkan token ber-MAC *stateless* (`0` tulis DB) dengan kunci CSPRNG *in-memory* (rotasi per jam atau *workload key* berkas/KMS; dilarang di env produksi/DB/kode sumber).
   - Rate-limit memakai normalisasi IPv4 `/32` dan IPv6 `/64` dengan `ATAGO_TRUSTED_PROXIES` bawaan kosong (`X-Forwarded-For` kanan-ke-kiri hanya dari peer tepercaya).
   - Pada `PowOnly`, server dilarang mengirim notifikasi WhatsApp/email otomatis selama `verified_at IS NULL`.
2. **Dua Jalur Pendaftaran Otomatis:**
   - **`DirectGenesis` (`POST /v1/genesis/direct`):** jalur Native/Kelas A yang langsung memverifikasi idempotensi (`registration_id`, `request_digest`) sebelum konsumsi `challenge_id`, PoP 3-kunci, dan sertifikat awal `ATAGO_CAP_CERT_V1:`.
   - **`PendingGenesis -> ClaimGenesis` (`pending`, `claim/prepare`, `claim/commit`):** jalur browser tanpa PIN dan tanpa kunci privat; mengembalikan kode aktivasi 12 simbol sekali saja (`replay` idempoten mengembalikan `claim_code: null, code_already_issued: true`). `claim/prepare` tidak pernah mengembalikan PII WA/email.
3. **Kode Manusiawi `<lookup_4>-<secret_8>` & PoP 3-Kunci:**
   - Alfabet 30 simbol tanpa `0/O/1/I/L/U` (`UNAMBIGUOUS_CODE_ALPHABET`), dipilih via *rejection sampling* CSPRNG, ditampilkan sebagai `XXXX-XXXX-XXXX` (ruang $30^{12} \approx 58{,}9$ bit).
   - Disimpan sebagai hash `BLAKE3` ber-domain (`lookup_code` unik parsial di `PENDING`), diverifikasi *constant-time* dengan dummy hash saat lookup tidak ditemukan, dan hangus pada `5×` salah.
   - Proof of Possession wajib mencakup Ed25519 Owner + Ed25519 Device + **ML-DSA-65 pure FIPS 204** (`3_309` byte, tolak `t1` nol & sig nol).
4. **Isolasi Skema `0057_tenant_genesis_and_enrollment.sql`:**
   - Tabel terikat tenant (`ENABLE` + `FORCE RLS`): `tenant_billing_contacts` (dengan `created_at` & `updated_at`), `tenant_profiles`, `enrollment_join_codes`, `enrollment_cert_requests` (dengan `expires_at` 7 hari). `tenant_billing_contacts` dilarang masuk buku besar/WORM/log dan di-`REVOKE` dari `atago_cashier_reader` & `atago_api_user`.
   - Tabel pra-tenant (`REVOKE ALL` dari `PUBLIC`, `atago_cashier_reader`, `atago_api_user`, `atago_auth_user`; akses eksklusif RPC `SECURITY DEFINER` milik `atago_rls_resolver`): `genesis_consumed_challenges`, `genesis_idempotency`, `genesis_rate_limits`, `tenant_genesis_claims` (status `PENDING`/`CLAIMED`/`EXPIRED`), `enrollment_code_routes` (**0 PII**), dan `enrollment_request_routes` (**0 PII**).
   - *Bounded opportunistic cleanup* (`CLEANUP_BATCH_LIMIT = 256`) di setiap RPC; `admin_register_initial_owner_key` (`0026`) tetap tidak diubah.
5. **Kuota `INITIAL` Saja, Trigger Anti-Bypass `0057`, `claim-status`, & Perpanjangan:**
   - Kuota `5/10` (`SELECT ... FOR UPDATE` pada `tenant_profiles`) wajib ditegakkan atomik saat `requests/approve` (di `/v1/enrollment/claim` hanya *early pre-check*). Trigger `BEFORE INSERT` di `0057` pada `tenant_devices` dan `actors` menegakkan kuota hanya jika baris `tenant_profiles` ada untuk `NEW.tenant_id` (anti-*bypass* rute lama `0021`/`0024` tanpa merusak uji lama).
   - `POST /v1/enrollment/claim-status` mengautentikasi dengan tanda tangan Ed25519 perangkat atas `"ATAGO_ENROLL_STATUS_V1:" || request_id(16) || ts_micros_be(8)` (`±300` detik) melalui `enrollment_request_routes`, sehingga tetap bekerja setelah `join_code` `CONSUMED`/lewat 15 menit.
   - `POST /v1/enrollment/renew-request` mengautentikasi dengan tanda tangan 3-kunci (bukan sertifikat aktif), sehingga sertifikat kedaluwarsa tetap dapat meminta perpanjangan. Penarikan sertifikat wajib menyinkronkan `/v1/sync/roster` bertanda tangan terlebih dahulu.
6. **Migrasi `atago-agent` ke `VaultKeyringV2`:**
   - Pensiunkan `tenant.id` acak, berkas V1, `MemoryActorCredentialStore`, dan `Intent::UnlockVault` V1.
   - Tambahkan `MldsaSeedBlob` (`73` byte, `XChaCha20-Poly1305` di bawah `DEK_main`, `AAD = device_id`) dan `SoftwareMldsa65DeviceSigner` agar event lolos `admit()` profil `Production`.
   - Terapkan *crash-safe staging* hingga `enrollment_commit.marker` (kerusakan pasca-marker *fail-closed* `503`), *cert re-verify* pasca-`verify_strict` terhadap `max(wall_clock_now_us, last_local_occurred_at)`, serta kepatuhan *software fallback* (`Argon2id 64 MiB, t=3, p=4`, tolak `HighValue`).
   - Perbaiki `let _pin` pada Step-Up: prioritaskan slot `Cashier` `"approve"`; fallback Owner dijalankan dan di-*zeroize* penuh di internal `atago-client-engine` tanpa mengembalikan `DEK_owner`, tanpa `Session<Owner>`, dan tanpa membuka `owner_vault.db`.
7. **Pesan Galat Natural (*No-Blame*), Pergeseran `NL-09`, & Penundaan UI:**
   - Seluruh 20 pesan galat pengguna akhir (plus catatan non-galat *replay* `PendingGenesis`) menggunakan Bahasa Indonesia natural sebagaimana ditetapkan di `RFC §9`.
   - Tindak lanjut `NL-09` (`atago.tenant_ai_dedup_cache` dari `ADR-0181 §3`) digeser dari `0057_*` ke **`0058_*`**.
   - Pilihan UI (stack, warna, layout) ditunda ke Irisan 4.

---

## 3. Alternatif yang Ditolak

1. ***Onboarding* manual developer melalui `admin_register_initial_owner_key` (`0026`):** ditolak karena tidak *self-serve*, tidak skalabel, dan berisiko memperbesar permukaan hak akses `atago_migrator`.
2. **Server memegang kunci privat Owner atau menerima PIN dari browser pada `PendingGenesis`:** ditolak karena melanggar prinsip tanpa kustodi kunci privat (*zero-custody*) / kedaulatan kunci pemilik toko dan memperluas dampak kompromi server.
3. **Kode pendek 8 simbol tanpa `lookup_code` atau PoW ber-state di `/v1/genesis/challenge`:** kode tanpa `lookup_code` menyulitkan penegakan batas `failed_attempts <= 5` yang konstan-waktu, sedangkan PoW ber-state membuka serangan kelelahan tulis basis data (*DoS* tanpa autentikasi).
4. **Menyimpan kontak WhatsApp/email di buku besar/`tenants` terbuka bagi kasir atau mengirim pesan keluar otomatis saat `PowOnly`:** melanggar prinsip *least privilege*/privasi PII (`H5`) dan membuka celah *SMS/WhatsApp bombing* ke nomor pihak ketiga.
5. **Membangun UI sebelum fondasi registrasi & `atago-agent` V2 selesai:** berisiko mengunci asumsi UI di atas jalur V1 yang rusak (`403 ACTOR_UNAVAILABLE`, ketiadaan `MldsaSeedBlob`, dan celah `let _pin`).

---

## 4. Konsekuensi & Zona Beku

- **Konsekuensi implementasi Irisan 2 (`atago-server` + DB `0057`):**
  - Penambahan `DefaultBodyLimit::max(16_384)` pada rute `/v1/genesis/*` dan `/v1/enrollment/*`.
  - Penambahan ekstraksi peer `SocketAddr` di `crates/atago-server/src/http_transport.rs` untuk normalisasi IP & `ATAGO_TRUSTED_PROXIES`.
  - Fakta terverifikasi (`RFC §10.3`): `atago_rls_resolver` (`BYPASSRLS + NOLOGIN`), GUC `app.current_session_id`, `role_name IN ('CASHIER', 'OWNER')`, `vault_tier_policy IN ('STANDARD', 'HIGH_VALUE')`, `device_kind IN ('OFFLINE_VAULT', 'WEB_VIRTUAL_TERMINAL')`, `0021` dimiliki `atago_migrator`, `test_db_roles.sh` memuat `*.sql | sort -V`, `tls_server.rs` memakai `hyper::service::service_fn` + `listener.accept()`, `EnrollOwnerV2Request` memakai 1 `owner_ed25519_seed`, dan `ClientEngineHandle` belum punya signer *ephemeral* `"ATAGO_APPROVE_V1:"`.
- **Konsekuensi implementasi Irisan 3 (`atago-agent`):**
  - Migrasi 5 suite uji integrasi dari `MemoryActorCredentialStore`: `agent_security_and_pos_e2e.rs`, `fase12b4_delta3_ppob_agent.rs`, `fase12b5_gamma5_agent_ipc.rs`, `h3_zeta_agent_zero_hpp_boundary.rs`, `h5_eta2_agent_pii.rs`.
  - Penambahan eksposur `ClientEngineHandle` untuk V2 dan penandatanganan *ephemeral* `"ATAGO_APPROVE_V1:"` bila diperlukan.
- **Konsekuensi Irisan 4 (UI):**
  - Jika Web Online Kelas B dipilih, diperlukan penambahan `Set-Cookie` (`HttpOnly; Secure; SameSite=Strict`), `CORS`/reverse proxy, dan integrasi `crates/atago-wasm/`.
- **Zona beku (0 diff):** `docs/SAD-v0.5.1.md` §4, `atago_core::admit()`, Vektor Emas `001`–`005` & `vault_recovery_golden`, migrasi `0001..0056_*.sql`, dan `scripts/**`.

---

## 5. Bukti & Batas Bukti (Jujur)

- **Irisan 1 (dokumen ini):** hanya mengunci kontrak desain RFC dan `ADR-0182` pada baseline `494f71d`. Belum ada kode, migrasi SQL, maupun berkas `ROADMAP.md` yang diubah.
- **Irisan 2 & 3 (mendatang):** bukti implementasi `0057`, `atago-server`, `atago-agent` V2, dan `./scripts/gates.sh` akan dicatat setelah implementasi lulus.
- **Status perangkat fisik `[T]`:** verifikasi *hardware keystore*/TPM dan kalibrasi waktu PoW ~200–400 ms pada perangkat lapangan nyata menunggu gerbang `G-FIELD-1`.
- **Batas risiko tersisa:** pertahanan terhadap botnet sangat terdistribusi tetap membutuhkan proteksi tepi/firewall (`E1+` / reverse proxy); bila satu-satunya perangkat Owner dan `vault_recovery.bin` sama-sama hilang, tidak ada pintu belakang server untuk memulihkan akses.
