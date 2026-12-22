# RFC Normatif: `tenant-genesis-and-enrollment-v1` (ADR-0182, Irisan 1)

| Atribut | Nilai |
|---|---|
| **Status** | `PROPOSED — Final Terkunci untuk Irisan 2–3 (UI Ditunda ke Irisan 4)` |
| **Tanggal** | `2026-12-22` |
| **Baseline Commit** | `494f71d` (`main`) |
| **ADR Terkait** | [`docs/adr/0182-tenant-genesis-device-enrollment-and-agent-keyring-v2.md`](../adr/0182-tenant-genesis-device-enrollment-and-agent-keyring-v2.md) |
| **Acuan Tunggal** | `CLAUDE.md`, `docs/SAD-v0.5.1.md`, `docs/adr/0181-party-pii-sidechannel-v1.md` |
| **Migrasi Terakhir Eksisting** | `db/migrations/0056_h5_zeta_pii_read_grants.sql` |
| **Migrasi Target** | `db/migrations/0057_tenant_genesis_and_enrollment.sql` (`NL-09` digeser ke `0058_*`) |
| **Sifat Kontrak UI** | **UI-Agnostic** (tidak mengunci stack, warna, atau layout Irisan 4) |

---

## 1. Ruang Lingkup, Zona Beku, & Prinsip Online-Bootstrap / Offline-Daily

### 1.1 Tujuan
Menetapkan protokol pendaftaran tenant otomatis (*online, self-serve*, nol kerja manual developer), *enrollment* perangkat & aktor kasir berbasis kode manusiawi (*zero-hex*), skema PostgreSQL 18 `0057_tenant_genesis_and_enrollment.sql`, rute `atago-server` Jalur A/pra-tenant/Jalur B, serta migrasi daemon `atago-agent` ke `VaultKeyringV2` dan `MldsaSeedBlob`.

### 1.2 Prinsip Online-Bootstrap / Offline-Daily
- **Bootstrap & manajemen identitas wajib online (`Jalur B`):** pembuatan tenant baru, klaim aktivasi, penerbitan/pencabutan `join_code`, persetujuan/penolakan sertifikat perangkat, serta perpanjangan sertifikat memerlukan koneksi ke `atago-server` (*self-serve* penuh tanpa campur tangan developer).
- **Operasional harian Kelas A tetap offline 0 ms:** setelah perangkat aktif memiliki `VaultKeyringV2`, `MldsaSeedBlob`, sertifikat kapabilitas `ATAGO_CAP_CERT_V1:` valid, dan salinan roster bertanda tangan, transaksi kasir harian berjalan lokal tanpa ketergantungan internet.
- **UI-Agnostic:** RFC ini hanya mengunci kontrak protokol, keamanan, dan perilaku batas. Keputusan stack/layout Irisan 4 (Web Online Kelas B vs Web Lokal + `atago-agent` vs Native Desktop/Mobile) tetap terbuka di luar dokumen ini.

### 1.3 Zona Beku (*Zero Diff*)
Seluruh komponen berikut **dilarang** diubah oleh implementasi `ADR-0182`:
- `docs/SAD-v0.5.1.md` §4 (kontrak byte kanonik).
- Fungsi murni `atago_core::admit()`, `Decision`, `RejectCode`.
- Vektor Emas `001`–`005` dan `vault_recovery_golden`.
- Migrasi historis `db/migrations/0001..0056_*.sql` (termasuk `atago.admin_register_initial_owner_key(uuid, uuid, bytea)` pada `0026_owner_key_rotation.sql` yang hanya di-`GRANT` ke `atago_migrator`).
- `scripts/**` (termasuk `scripts/gates.sh`, `scripts/test_db_roles.sh`, `scripts/test_db_lane_b.sh`).

### 1.4 Pergeseran `NL-09`
`ADR-0181 §3` mencatat tindak lanjut purge fisik `atago.tenant_ai_dedup_cache` (migrasi `0054`) pada slot `0057_*`. Karena `0057` dipakai oleh `0057_tenant_genesis_and_enrollment.sql`, **`NL-09` secara eksplisit digeser ke `0058_*`**.

### 1.5 Fakta Kode Eksisting Terverifikasi (Baseline `494f71d`)
- **Preset industri:** `IndustryPresetId` (`crates/atago-client-engine/src/industry_preset/mod.rs:25`), saat ini hanya memiliki varian `IndustryPresetId::SembakoGrosir` (`PRESET_ID_SEMBAKO_GROSIR = "SEMBAKO_GROSIR"`) dengan metode `as_str()` dan `from_id_str(raw: &str) -> Option<Self>`. Kontrak kawat memakai nilai kanonik `as_str()` dan terbuka untuk varian baru secara aditif.
- **Vault V2 & Engine eksisting:**
  - `VaultKeyringV2` (`atago-core::vault_v2::types`)
  - `CertValidityWindow` (`atago-core::clock_drift_check`)
  - `FileKeyringV2Store`, `FilePinStateStoreV2` (`atago-vault-store::vault_v2_store`)
  - `OsMonotonicClock` (`atago-vault-platform::os_clock`)
  - Request types (`atago-client-engine::vault_v2_types`): `EnrollOwnerV2Request`, `EnrollCashierV2Request`, `RevokeCashierSlotV2Request`, `ChangeOwnerPinV2Request`, `UnlockVaultV2Request`, `UnlockOwnerVaultV2Request`
  - Builder `ClientEngineCore` (`crates/atago-client-engine/src/engine_core/vault_v2_flows.rs`): `with_monotonic_clock`, `with_device_secret_destroyer`, `with_vault_v2_expected_kdf`, `with_vault_v2_policy`.
- **Celah `atago-agent` saat ini:**
  - `crates/atago-agent/src/main.rs:140` mengarang `tenant.id` acak; baris `141-143` baru membuat `device_ed25519.seed` (**belum ada `MldsaSeedBlob` 73 byte**); baris `149-156` memakai berkas V1 (`pin.state`, `dek.blob`, `pos.sqlite`); baris `192` menyuntikkan `MemoryActorCredentialStore::default()` kosong.
  - `crates/atago-agent/src/ipc_router.rs:439` (`route_vault_unlock`) masih memanggil `Intent::UnlockVault` V1 (`403 ACTOR_UNAVAILABLE` di biner mandiri).
  - `crates/atago-agent/src/ipc_router.rs:542`, `813`, `890` (`route_catalog_price`, `route_sale_void`, `route_recovery_resign`) membuang PIN supervisor ke `let _pin` dan mengambil kredensial dari `credential_resolver`.
  - Lima suite uji integrasi masih memakai `MemoryActorCredentialStore`: `agent_security_and_pos_e2e.rs`, `fase12b4_delta3_ppob_agent.rs`, `fase12b5_gamma5_agent_ipc.rs`, `h3_zeta_agent_zero_hpp_boundary.rs`, `h5_eta2_agent_pii.rs`.
  - `STRICT_WEB_UI_CSP` (`crates/atago-agent/src/static_ui.rs:13`) sudah memuat `img-src 'self' data:`.
- **Skema, peran, & transport `atago-server` / PostgreSQL 18:**
  - Tabel inti: `atago.tenants` (`tenant_id`, `name`, `created_at`, `lane_b_frozen_at`, `vault_tier_policy`, `web_virtual_terminal_enabled`), `atago.tenant_devices` (termasuk `device_kind` dari `0024`, `vt_queued_head_hash` dari `0025`), `atago.actors` (`role_name`), `atago.capability_certs` (append-only `trg_capability_certs_append_only`), `atago.tenant_owner_keys` (`0026_owner_key_rotation.sql`, constraint `chk_tenant_owner_keys_v1_bootstrap` & `chk_tenant_owner_keys_status_timestamps`).
  - Pola Jalur B: `atago_auth_user` memanggil RPC `SECURITY DEFINER` milik `atago_rls_resolver` via `AuthDbConnector`; `atago_api_user` khusus Jalur A; `atago_cashier_reader` wajib *zero-grant* pada tabel PII kontak tagihan & data Owner.
  - `crates/atago-server/src/http_transport.rs` memakai CBOR deterministik (`cbor_response`), `DefaultBodyLimit`, `with_tls_enabled`, `with_auth_connector`, `apply_hsts_middleware`. Belum ada ekstraksi peer `SocketAddr` maupun header `Set-Cookie`/`CORS`.
  - Jalur `WEB_VIRTUAL_TERMINAL` (`/v1/b/vt/*`, `/v1/b/webauthn/*`, `webauthn.rs` `userVerification = required`) dan `crates/atago-wasm/` sudah ada di repo.

---

## 2. Konstanta Bernama Terkunci (*No Magic Numbers*)

| Konstanta | Nilai | Keterangan |
|---|---|---|
| `POW_TARGET_BITS_MIN` | `12` | Batas bawah env `ATAGO_GENESIS_POW_TARGET_BITS` |
| `POW_TARGET_BITS_MAX` | `26` | Batas atas env `ATAGO_GENESIS_POW_TARGET_BITS` |
| `POW_TARGET_BITS_DEFAULT` | `18` | Dikalibrasi ~200–400 ms di target klien nyata |
| `POW_CHALLENGE_TTL_SECS` | `300` | 5 menit; token *stateless* ber-MAC |
| `GENESIS_IDEMPOTENCY_TTL_SECS` | `86_400` | 24 jam |
| `GENESIS_RATE_LIMIT_PER_HOUR_PER_IP` | `5` | Bucket IPv4 `/32`, IPv6 `/64`; `ATAGO_TRUSTED_PROXIES` bawaan kosong |
| `CODE_VERIFY_RATE_LIMIT_PER_MIN_PER_IP` | `15` | Untuk `claim/prepare`, `claim/commit`, `enrollment/claim`, `enrollment/claim-status` |
| `MAX_ACTIVE_JOIN_CODES_PER_TENANT` | `10` | Batas `enrollment_join_codes` aktif (`PENDING`) per tenant |
| `STANDARD_QUOTA_MAX_DEVICES` | `5` | Kuota perangkat aktif paket `STANDARD` |
| `STANDARD_QUOTA_MAX_ACTORS` | `10` | Kuota aktor aktif paket `STANDARD` |
| `STORE_NAME_MAX_CHARS` | `80` | Batas karakter Unicode nama toko |
| `STORE_NAME_MAX_BYTES` | `320` | Batas byte UTF-8 nama toko |
| `DISPLAY_NAME_MAX_CHARS` | `32` | Batas karakter Unicode nama tampilan |
| `DISPLAY_NAME_MAX_BYTES` | `128` | Batas byte UTF-8 nama tampilan |
| `BILLING_EMAIL_MAX_CHARS` | `254` | Batas karakter email tagihan opsional |
| `BILLING_EMAIL_MAX_BYTES` | `254` | Batas byte UTF-8 email tagihan opsional |
| `WHATSAPP_E164_MIN_DIGITS` | `8` | Minimum digit setelah `+` (duplikasi lintas tenant diizinkan) |
| `WHATSAPP_E164_MAX_DIGITS` | `15` | Maksimum digit setelah `+` (duplikasi lintas tenant diizinkan) |
| `UNAMBIGUOUS_CODE_ALPHABET` | `"23456789ABCDEFGHJKMNPQRSTVWXYZ"` | **30 simbol**, tanpa `0/O/1/I/L/U`; dipilih via *rejection sampling* CSPRNG bebas *modulo bias* |
| `CODE_LOOKUP_LEN` | `4` | $30^4 = 810{,}000$ kemungkinan lookup |
| `CODE_SECRET_LEN` | `8` | $30^8 = 656{,}1\text{ miliar}$ kemungkinan rahasia |
| `CLAIM_CODE_TTL_SECS` | `86_400` | 24 jam |
| `CLAIM_CODE_MAX_ATTEMPTS` | `5` | Gagal ke-5 menghanguskan kode |
| `JOIN_CODE_TTL_SECS` | `900` | 15 menit |
| `JOIN_CODE_MAX_ATTEMPTS` | `5` | Gagal ke-5 menghanguskan kode |
| `JOIN_CODE_GENERATION_MAX_RETRIES` | `5` | Batas *retry* CSPRNG saat `23505` pada `enrollment_code_routes` |
| `ENROLLMENT_REQUEST_TTL_SECS` | `604_800` | 7 hari masa berlaku `enrollment_cert_requests` & `enrollment_request_routes` |
| `ENROLLMENT_STATUS_CLOCK_SKEW_SECS` | `300` | Toleransi jam `±5` menit pada autentikasi `claim-status` |
| `CERT_DEFAULT_VALIDITY_DAYS` | `30` | Masa berlaku sertifikat baku |
| `CERT_MAX_VALIDITY_DAYS` | `90` | Batas atas masa berlaku sertifikat |
| `CERT_AUTO_RENEW_THRESHOLD_DAYS` | `7` | Ambang *auto-renew* pada `sync/now` |
| `GENESIS_MAX_BODY_BYTES` | `16_384` | Route-level `DefaultBodyLimit::max` untuk `/v1/genesis/*` & `/v1/enrollment/*` |
| `CLEANUP_BATCH_LIMIT` | `256` | *Bounded opportunistic cleanup* per RPC |

**Catatan ukuran `GENESIS_MAX_BODY_BYTES`:** puncak payload kriptografis adalah `1_952` (`mldsa65_pub`) + `3_309` (`sig_device_mldsa65_pop`) + `4_096` (`cert_cbor` sesuai `SAD §4.7`) = `9_357` byte, masih menyisakan `> 6 KiB` ruang metadata CBOR.

**Catatan format kode `12` simbol:** total panjang kode adalah `CODE_LOOKUP_LEN + CODE_SECRET_LEN = 12` simbol dengan tampilan manusia `XXXX-XXXX-XXXX` (total ruang tebakan $30^{12} \approx 5{,}31 \times 10^{17}$ atau $\approx 58{,}9$ bit). Normalisasi input: `trim`, hapus `-`, ubah ke *uppercase*; simbol di luar `UNAMBIGUOUS_CODE_ALPHABET` **ditolak** (tidak ditebak/dipetakan ulang).

**Catatan `SAD §4.7` tetap:** `cert_cbor` maks `4_096` byte, `64` aksi, `64` byte per aksi.

---

## 3. *Domain Separation* Baru (`ADR-0182`, 0 Perubahan `SAD §4`)

### 3.1 Proof of Work (PoW) & Stateless Challenge Token
- **Hash PoW:**
  ```text
  BLAKE3("ATAGO_GENESIS_POW_V1:" || challenge_id(16) || nonce(32) || target_bits(1) || reserved_tenant_id(16) || solution_nonce_u64_be(8))
  ```
  Sah apabila jumlah *leading zero bits* `>= target_bits`.
- **Stateless Challenge Token MAC:**
  ```text
  blake3::keyed_hash(
      node_pow_mac_key,
      "ATAGO_GENESIS_POW_TOK_V1:" || challenge_id(16) || nonce(32) || target_bits(1) || reserved_tenant_id(16) || expires_at_us_be(8) || ip_bucket_hash(32)
  )
  ```
  `node_pow_mac_key` adalah kunci CSPRNG *in-memory* (rotasi per jam dengan overlap `current_key` + `prev_key`, atau *workload key* dari berkas/KMS untuk deployment multi-node). **Dilarang** menyimpan `node_pow_mac_key` di variabel lingkungan produksi, basis data, maupun kode sumber (`CLAUDE.md §5.5`).

### 3.2 Idempotensi & Hash Rahasia Kode
- **Request Digest Idempotensi:**
  ```text
  BLAKE3("ATAGO_GENESIS_REQ_V1:" || canonical_cbor_tanpa_gate_proof)
  ```
- **Hash Rahasia Kode (tidak pernah disimpan plaintext):**
  ```text
  claim_secret_hash = BLAKE3("ATAGO_GENESIS_CLAIM_V1:" || lookup_code(4) || secret(8))
  join_secret_hash  = BLAKE3("ATAGO_JOIN_CODE_V1:"     || lookup_code(4) || secret(8))
  ```
  Lookup SQL memakai `lookup_code` (unik parsial pada baris `PENDING`), lalu verifikasi hash di Rust memakai perbandingan *constant-time* bebas *short-circuit* mengikuti konvensi workspace. Bila `lookup_code` tidak ditemukan, server **tetap** menjalankan dummy `BLAKE3` + perbandingan *constant-time* sebelum mengembalikan galat.

### 3.3 Proof of Possession (PoP) Lengkap (Ed25519 + ML-DSA-65 Pure FIPS 204)
- `sig_owner_pop` (`verify_strict`):
  ```text
  "ATAGO_GENESIS_OWNER_POP_V1:" || tenant_id(16) || owner_actor_id(16) || device_id(16) || initial_cert_blake3(32)
  ```
- `sig_device_pop` (`verify_strict`):
  ```text
  "ATAGO_GENESIS_DEVICE_POP_V1:" || tenant_id(16) || device_id(16) || owner_ed25519_pub(32) || initial_cert_blake3(32)
  ```
- `sig_device_mldsa65_pop` (FIPS 204 pure, konteks kosong, tolak `t1` nol & sig nol, tepat `3_309` byte):
  ```text
  "ATAGO_GENESIS_DEVICE_MLDSA_POP_V1:" || tenant_id(16) || device_id(16) || device_ed25519_pub(32) || cert_or_ctx_blake3(32)
  ```
  Pada `/v1/enrollment/claim` (sebelum sertifikat terbit), gunakan `BLAKE3(join_secret_hash || actor_id || actor_ed25519_pub)` sebagai `cert_or_ctx_blake3` agar unik per klaim.
- `sig_actor_pop` (`verify_strict`, pada `/v1/enrollment/claim`):
  ```text
  "ATAGO_ENROLL_ACTOR_POP_V1:" || join_secret_hash(32) || device_id(16) || actor_id(16)
  ```
- `sig_status_pop` (`verify_strict`, pada `/v1/enrollment/claim-status`):
  ```text
  "ATAGO_ENROLL_STATUS_V1:" || request_id(16) || ts_micros_be(8)
  ```
  Toleransi jam `±ENROLLMENT_STATUS_CLOCK_SKEW_SECS` (`300` detik).
- `sig_device_ed25519` (`verify_strict`), `sig_device_mldsa65` (FIPS 204 pure, konteks kosong), dan `sig_actor_ed25519` (`verify_strict`, pada `/v1/enrollment/renew-request`):
  ```text
  "ATAGO_ENROLL_RENEW_REQ_V1:" || tenant_id(16) || device_id(16) || actor_id(16) || request_id(16) || ts_micros_be(8)
  ```
  Toleransi jam `±ENROLLMENT_STATUS_CLOCK_SKEW_SECS` (`300` detik); `request_id(16)` diikat di dalam preimage.

### 3.4 Payload QR *Zero-Hex*
- `atago://claim?v=1&c=<CLAIM_CODE_12>` (12 simbol tanpa tanda hubung)
- `atago://join?v=1&c=<JOIN_CODE_12>` (12 simbol tanpa tanda hubung)

---

## 4. Tenant Genesis (`RegistrationGatePort`, `PowOnly`, & 2 Jalur Otomatis)

### 4.1 Abstraksi Gate & Normalisasi IP
- `atago-server` memisahkan verifikasi anti-penyalahgunaan di balik trait `RegistrationGatePort` dengan implementasi awal **`PowOnly`**.
- **Normalisasi IP:** IPv4 di-mask `/32`, IPv6 di-mask `/64`. `ip_bucket_hash` diturunkan dari bucket kanonik tersebut.
- **`ATAGO_TRUSTED_PROXIES`:** bawaan **kosong**. Header `X-Forwarded-For` hanya dibaca **kanan-ke-kiri** apabila alamat direct peer `SocketAddr` terdaftar di `ATAGO_TRUSTED_PROXIES`.
- **Larangan pesan keluar otomatis pada `PowOnly`:** dilarang mengirim notifikasi WhatsApp atau email otomatis selama `verified_at IS NULL` untuk mencegah *spam/bombing* ke kontak pihak ketiga.
- **Validasi input teks:** seluruh field teks bebas (`store_name`, `display_name`, `email`) wajib menolak karakter kontrol `0x00..=0x1F`, `0x7F`, **serta** Unicode *bidi override/isolate* (`U+202A..=U+202E`, `U+2066..=U+2069`). `whatsapp_e164` wajib cocok regex `^\+[0-9]{8,15}$`.

### 4.2 Rute Genesis
Seluruh rute memakai encoding CBOR deterministik (`cbor_response`) dan `DefaultBodyLimit::max(GENESIS_MAX_BODY_BYTES)`.

1. **`POST /v1/genesis/challenge`**
   - **0 tulis DB.** Memeriksa rate-limit `genesis` in-memory/prefilter bila perlu, lalu menerbitkan `challenge_id` (UUIDv7), `nonce` (32 byte CSPRNG), `target_bits`, `reserved_tenant_id` (UUIDv7), `expires_at_us`, dan `challenge_token` (MAC *stateless*).
2. **`POST /v1/genesis/direct`** (Jalur A1: Native / Kelas A)
   - **Urutan validasi terkunci:**
     1. Cek **idempotensi `(registration_id, request_digest)`** terlebih dahulu: jika cocok `request_digest`, kembalikan `response_cbor` tersimpan tanpa gagal PoW ulang; jika beda `request_digest`, tolak `409 Conflict` (`GENESIS_IDEMPOTENCY_CONFLICT`).
     2. Validasi seluruh sintaks teks, solusi PoW, MAC token *stateless*, TTL, kecocokan `ip_bucket_hash`, PoP 3-kunci (`sig_owner_pop`, `sig_device_pop`, `sig_device_mldsa65_pop`), `role_name IN ('CASHIER', 'OWNER')`, `mldsa65_pub` `1952` byte + tolak `t1` nol (`ERRCODE = '23514'` selaras `0021`), serta sertifikat awal `ATAGO_CAP_CERT_V1:` (`cert_cbor` `1..=4096` byte, berisi `reserved_tenant_id` dan aksi `"approve"`) **di CPU**.
     3. Dalam **1 transaksi DB**: cek rate-limit `GENESIS_RATE_LIMIT_PER_HOUR_PER_IP`, konsumsi atomik `challenge_id` ke `genesis_consumed_challenges`, dan eksekusi insert `genesis_commit_direct` (`tenants`, `tenant_profiles`, `tenant_billing_contacts` dengan `verified_at = NULL`, `tenant_devices`, `actors`, `capability_certs`, serta `tenant_owner_keys` `key_version = 1`, `status = 'ACTIVE'`, `rotated_by_key_id = NULL`, `rotation_sig_ed25519 = NULL`) tanpa mengubah `admin_register_initial_owner_key` (`0026`).
3. **`POST /v1/genesis/pending`** (Jalur A2 tahap 1: Browser tanpa PIN & tanpa kunci privat)
   - **Urutan validasi terkunci:**
     1. Cek **idempotensi `(registration_id, request_digest)`** terlebih dahulu. Pada *replay* idempoten (`registration_id` + `request_digest` sama), server **tidak** mengembalikan ulang `claim_code` plaintext: `{ ..., code_already_issued: true }` (key `claim_code` dan `qr_payload` dihilangkan saat di-withhold karena `atago_core::cbor::CborValue` tidak memiliki varian `Null`); jika beda digest, tolak `409 Conflict` (`GENESIS_IDEMPOTENCY_CONFLICT`).
     2. Validasi seluruh sintaks teks, solusi PoW, MAC token *stateless*, TTL, dan kecocokan `ip_bucket_hash` **di CPU**.
     3. Dalam **1 transaksi DB**: cek rate-limit `GENESIS_RATE_LIMIT_PER_HOUR_PER_IP`, konsumsi atomik `challenge_id` ke `genesis_consumed_challenges`, dan simpan baris `PENDING` pada `atago.tenant_genesis_claims`.
   - Tidak meminta PIN maupun kunci privat dari browser; menerbitkan `claim_code` 12 simbol (`lookup_4` + `secret_8`, hanya dikembalikan sekali) beserta `{ claim_id, tenant_id, claim_code, qr_payload, expires_at_us, code_already_issued: false }`.
4. **`POST /v1/genesis/claim/prepare`**
   - Rate-limit `CODE_VERIFY_RATE_LIMIT_PER_MIN_PER_IP`.
   - Normalisasi kode, lookup `lookup_code` (`WHERE status = 'PENDING'`), verifikasi `claim_secret_hash` *constant-time* (dengan dummy hash bila baris tidak ditemukan).
   - Gagal: naikkan `failed_attempts`; pada kegagalan ke-`CLAIM_CODE_MAX_ATTEMPTS` (`5`), setel `status = 'EXPIRED'` dan `failed_attempts = 5`, lalu kembalikan `429` (`CLAIM_CODE_ATTEMPTS_EXCEEDED`).
   - Sukses: **hanya** mengembalikan `{ claim_id, tenant_id, store_name, industry_preset_id, expires_at_us }` **tanpa PII WhatsApp maupun email**.
5. **`POST /v1/genesis/claim/commit`**
   - Rate-limit `CODE_VERIFY_RATE_LIMIT_PER_MIN_PER_IP`.
   - Verifikasi ulang `lookup_code` + `claim_secret_hash`, TTL, batas `failed_attempts`, PoP 3-kunci (`sig_owner_pop`, `sig_device_pop`, `sig_device_mldsa65_pop`), aturan `role_name IN ('CASHIER', 'OWNER')`, `mldsa65_pub` `1952` byte + tolak `t1` nol (`ERRCODE = '23514'`), dan sertifikat awal `ATAGO_CAP_CERT_V1:` (`cert_cbor` `1..=4096` byte).
   - Promosikan atomik dari `tenant_genesis_claims` ke tenant aktif (`genesis_commit_claim`) dan tandai klaim sebagai `CLAIMED`.

---

## 5. Skema Migrasi `0057_tenant_genesis_and_enrollment.sql`

### 5.1 Tabel Terikat Tenant (`ENABLE` + `FORCE RLS` berbasis `atago.current_tenant()`)
1. **`atago.tenant_billing_contacts`**
   - Mutabel; `tenant_id PK`, `whatsapp_e164` (`CHECK` regex `^\+[0-9]{8,15}$`), `email NULL`, `verified_at timestamptz NULL`, `created_at timestamptz NOT NULL DEFAULT now()`, `updated_at timestamptz`.
   - `REVOKE ALL` dari `PUBLIC`, `atago_cashier_reader`, dan `atago_api_user`.
   - **Larangan keras:** data ini dilarang masuk buku besar (`append_only_ledger`), `sync_inbox`, arsip WORM, maupun log server.
2. **`atago.tenant_profiles`** (aditif; tidak mengubah `0002` `atago.tenants`)
   - `tenant_id PK`, `industry_preset_id`, `plan_tier` (baku `'STANDARD'`), `max_devices` (baku `5`), `max_actors` (baku `10`), `created_at`, `updated_at`.
   - **Trigger kuota atomik (`BEFORE INSERT` di `0057`):** pada `atago.tenant_devices` dan `atago.actors`, trigger **hanya** menegakkan `max_devices`/`max_actors` apabila baris `atago.tenant_profiles` ada untuk `NEW.tenant_id`. Ini menutup celah *bypass* dari rute lama (`0021`/`0024`) tanpa merusak uji lama `test_db_roles.sh` yang tidak membuat baris `tenant_profiles`.
3. **`atago.enrollment_join_codes`**
   - `join_code_id PK`, `tenant_id`, `lookup_code` (4 simbol), `join_secret_hash` (32 byte), `status` (`PENDING`, `CONSUMED`, `REVOKED`, `EXPIRED`), `failed_attempts` (`CHECK 0..=5`), `expires_at`, `created_by_actor_id`, `created_at`.
   - Partial unique index pada `(lookup_code) WHERE status = 'PENDING'` untuk mencegah bentrokan kode aktif.
4. **`atago.enrollment_cert_requests`**
   - `request_id PK`, `tenant_id`, `kind` (`'INITIAL'` / `'RENEWAL'`), `device_id`, `device_ed25519_pub` (32 B), `device_mldsa65_pub` (1.952 B), `actor_id`, `actor_ed25519_pub` (32 B), `display_name` (PII mutabel di luar buku besar/WORM, maks `32` char / `128` byte), `status` (`PENDING_OWNER_APPROVAL`, `APPROVED`, `REJECTED`, `EXPIRED`), `issued_cert_id NULL`, `reject_code NULL`, `expires_at timestamptz NOT NULL` (`now() + ENROLLMENT_REQUEST_TTL_SECS`), `created_at`, `updated_at`.
   - Partial unique index pada permintaan `PENDING_OWNER_APPROVAL` agar tidak terjadi spam duplikat untuk pasangan `(tenant_id, device_id, actor_id)`.

### 5.2 Tabel Pra-Tenant (Tanpa Akses Langsung Role Aplikasi)
Seluruh tabel di bawah mendapat **`REVOKE ALL` dari `PUBLIC`, `atago_cashier_reader`, `atago_api_user`, dan `atago_auth_user`**. Akses eksklusif melalui RPC `SECURITY DEFINER` milik `atago_rls_resolver`:
1. **`atago.genesis_consumed_challenges`**: `challenge_id PK`, `expires_at`, `consumed_at`.
2. **`atago.genesis_idempotency`**: `registration_id PK`, `mode`, `request_digest` (32 B), `tenant_id NULL`, `claim_id NULL`, `response_cbor`, `expires_at`.
3. **`atago.genesis_rate_limits`**: `scope`, `ip_bucket_hash` (32 B), `window_start`, `attempt_count`, **PK gabungan `(scope, ip_bucket_hash, window_start)`** — mendukung `scope = 'genesis'` (per jam) dan `scope = 'code_verify'` (per menit).
4. **`atago.tenant_genesis_claims`**: `claim_id PK`, `lookup_code`, `claim_secret_hash` (32 B), `reserved_tenant_id`, `store_name`, `industry_preset_id`, `whatsapp_e164`, `email NULL`, `status` (`PENDING`, `CLAIMED`, `EXPIRED`), `failed_attempts` (`CHECK 0..=5`), `expires_at`, `created_at`. Partial unique index `(lookup_code) WHERE status = 'PENDING'`.
5. **`atago.enrollment_code_routes`** (**0 PII**): `lookup_code PK`, `tenant_id`, `join_code_id`, `expires_at`. Digunakan untuk *lookup* perangkat `UNENROLLED` sebelum sesi Jalur B terbentuk. Dihapus atomik saat `join-codes/revoke` maupun `enrollment/claim` (`CONSUMED`).
6. **`atago.enrollment_request_routes`** (**0 PII**): `request_id PK`, `tenant_id`, `device_ed25519_pub` (32 B), `expires_at`. Digunakan untuk *lookup* dan autentikasi `POST /v1/enrollment/claim-status` setelah `join_code` `CONSUMED` atau lewat 15 menit.

### 5.3 *Bounded Opportunistic Cleanup* & Aturan Peran
- Setiap RPC genesis, klaim, maupun enrollment menjalankan pembersihan oportunistik terbatas (`DELETE ... WHERE expires_at <= now() LIMIT CLEANUP_BATCH_LIMIT`, dengan `CLEANUP_BATCH_LIMIT = 256`) agar tabel pra-tenant tetap ramping tanpa membutuhkan *cron* eksternal pada hari pertama.
- **Tidak mengubah `0026`:** `atago.admin_register_initial_owner_key(uuid, uuid, bytea)` tetap eksklusif `atago_migrator`. RPC `genesis_commit_direct` dan `genesis_commit_claim` menyisipkan baris awal `tenant_owner_keys` secara langsung (`key_version = 1`, `status = 'ACTIVE'`, `rotated_by_key_id = NULL`, `rotation_sig_ed25519 = NULL`).
- **Catatan pra-syarat wajib Irisan 2:** sebelum menulis SQL `0057`, lakukan verifikasi baca-saja atas atribut `BYPASSRLS` milik `atago_rls_resolver`, nama GUC `atago.current_tenant()`, serta mekanisme pemuatan migrasi di `scripts/test_db_roles.sh` dan `scripts/test_db_lane_b.sh` (tanpa mengubah `scripts/`).

---

## 6. Enrollment *Zero-Hex*, Kuota `INITIAL` vs `RENEWAL`, & Siklus Sertifikat

### 6.1 Rute Enrollment & Persetujuan
| Rute | Jalur / Auth | Ringkasan Perilaku |
|---|---|---|
| `POST /v1/b/enrollment/join-codes/create` | Jalur B (Owner) | Terbitkan kode 12 simbol; tolak bila kode `PENDING >= MAX_ACTIVE_JOIN_CODES_PER_TENANT (10)`. Jalankan cleanup kedaluwarsa + *retry* CSPRNG maks `JOIN_CODE_GENERATION_MAX_RETRIES (5)` bila terjadi `23505` pada `enrollment_code_routes` (*0-PII*). |
| `POST /v1/b/enrollment/join-codes/revoke` | Jalur B (Owner) | Cabut kode aktif & hapus baris `enrollment_code_routes` secara atomik. |
| `POST /v1/enrollment/claim` | Pra-tenant (`join_code`) | Rate-limit `CODE_VERIFY_RATE_LIMIT_PER_MIN_PER_IP = 15`. Verifikasi `lookup_code` + `join_secret_hash` *constant-time*, `sig_device_pop`, **`sig_device_mldsa65_pop`** (dengan `cert_or_ctx_blake3 = BLAKE3(join_secret_hash || actor_id || actor_ed25519_pub)`), dan `sig_actor_pop`. *Early pre-check* kuota `5/10` (`kind = 'INITIAL'`). Hapus atomik baris `enrollment_code_routes` saat `CONSUMED`, simpan `PENDING_OWNER_APPROVAL` (`expires_at = now() + ENROLLMENT_REQUEST_TTL_SECS`), dan catat rute ke `enrollment_request_routes`. |
| `POST /v1/enrollment/claim-status` | Pra-tenant (Ed25519 device) | Rate-limit `15/menit/IP`. Autentikasi dengan tanda tangan Ed25519 perangkat atas `"ATAGO_ENROLL_STATUS_V1:" \|\| request_id(16) \|\| ts_micros_be(8)` (toleransi jam `±ENROLLMENT_STATUS_CLOCK_SKEW_SECS`, dicocokkan terhadap `enrollment_request_routes.device_ed25519_pub`), sehingga tetap berfungsi setelah `join_code` `CONSUMED`/lewat 15 menit. Mengambil status (`PENDING_OWNER_APPROVAL` / `APPROVED` + sertifikat / `REJECTED` + `reject_code` / `EXPIRED`). |
| `POST /v1/enrollment/renew-request` | Kunci perangkat/aktor | Autentikasi dengan tanda tangan `device_ed25519 + device_mldsa65 + actor_ed25519` (**bukan** sertifikat aktif), sehingga perangkat yang sertifikatnya sudah kedaluwarsa tetap dapat meminta perpanjangan (`kind = 'RENEWAL'`). |
| `POST /v1/b/enrollment/requests/list` | Jalur B (Owner) | Menampilkan antrean `enrollment_cert_requests`. |
| `POST /v1/b/enrollment/requests/approve` | Jalur B (Owner) | Penegakan atomik kuota `5/10` (`SELECT ... FOR UPDATE` pada `tenant_profiles` untuk `kind = 'INITIAL'`), validasi `role_name IN ('CASHIER', 'OWNER')`, `mldsa65_pub` `1952` byte + tolak `t1` nol (`ERRCODE = '23514'` selaras `0021`), dan `cert_cbor` `1..=4096` byte bertanda tangan `owner_ed25519`. Simpan ke `capability_certs` (append-only) dan perbarui status `APPROVED` + `issued_cert_id`. |
| `POST /v1/b/enrollment/requests/reject` | Jalur B (Owner) | Menandai `REJECTED` beserta `reject_code`. |

### 6.2 Kuota `INITIAL` vs `RENEWAL`
- Pemeriksaan kuota `STANDARD_QUOTA_MAX_DEVICES = 5` dan `STANDARD_QUOTA_MAX_ACTORS = 10` menggunakan **`SELECT ... FOR UPDATE`** pada baris `atago.tenant_profiles` **wajib dieksekusi secara atomik saat `requests/approve`** (pada `/v1/enrollment/claim` hanya berupa *early pre-check*).
- Trigger `BEFORE INSERT` pada `atago.tenant_devices` dan `atago.actors` di migrasi `0057` menjadi jaring pengaman anti-*bypass* bagi rute lama (`0021`/`0024`), aktif **hanya** bila baris `atago.tenant_profiles` ada untuk `NEW.tenant_id`.
- Kuota **HANYA** dicek untuk `kind = 'INITIAL'` (penambahan `device_id`/`actor_id` baru), **TIDAK** untuk `kind = 'RENEWAL'`.
- Permintaan `INITIAL` yang membawa `device_id` atau `actor_id` yang sudah aktif di tenant wajib ditolak dengan **`409 Conflict` (`DEVICE_OR_ACTOR_ALREADY_EXISTS`)**.

### 6.3 Siklus Sertifikat & Rotasi Kunci Owner
- Masa berlaku sertifikat: baku `CERT_DEFAULT_VALIDITY_DAYS = 30`, maksimum `CERT_MAX_VALIDITY_DAYS = 90`, dengan ambang *auto-renew* 2-langkah `< CERT_AUTO_RENEW_THRESHOLD_DAYS (7)` hari saat `sync/now` (patuh eksklusivitas `owner_ed25519` sesuai `SAD §6.2`).
- Saat klien menarik sertifikat baru (baik perpanjangan maupun persetujuan awal), klien **wajib** menyinkronkan `/v1/sync/roster` terlebih dahulu (atau menerima bundel roster bertanda tangan bersama respons) agar rotasi kunci Owner (`0026`) tetap dapat diverifikasi secara offline. Bila kunci penanda tangan sertifikat belum dikenal roster lokal, tolak dengan `OWNER_KEY_ROSTER_SYNC_REQUIRED`.

### 6.4 Kebijakan Lupa PIN (Jujur & Tanpa Pintu Belakang)
- **Kasir lupa PIN:** cabut `KeySlot` lokal, panggil `/v1/b/actors/revoke` dan `/v1/b/certs/revoke`, lalu lakukan *re-enroll* dengan pasangan kunci baru.
- **Owner lupa PIN:** gunakan kode pemulihan 56 karakter `vault_recovery.bin` (`ResetPinAndContinue` atau `RecoveryDrainOnly`).
- **Batas jujur:** jika satu-satunya perangkat Owner dan `vault_recovery.bin` sama-sama hilang, **tidak ada pintu belakang server** untuk memulihkan kunci privat Owner maupun data terenkripsi lokal.

---

## 7. Migrasi Daemon `atago-agent` (`VaultKeyringV2`, `MldsaSeedBlob`, Step-Up Zero-HPP)

### 7.1 Pensiun Jalur V1
- Hapus pembuatan `tenant.id` acak (`crates/atago-agent/src/main.rs:140`).
- Pensiunkan berkas V1 (`pin.state`, `dek.blob`, `pos.sqlite` di `main.rs:149-156`).
- Hapus injeksi `MemoryActorCredentialStore::default()` (`main.rs:192`).
- Ganti `route_vault_unlock` (`crates/atago-agent/src/ipc_router.rs:439`) dari `Intent::UnlockVault` V1 ke alur `VaultKeyringV2` (`UnlockVaultV2Request`).
- Migrasikan 5 suite uji integrasi dari `MemoryActorCredentialStore`:
  1. `agent_security_and_pos_e2e.rs`
  2. `fase12b4_delta3_ppob_agent.rs`
  3. `fase12b5_gamma5_agent_ipc.rs`
  4. `h3_zeta_agent_zero_hpp_boundary.rs`
  5. `h5_eta2_agent_pii.rs`

### 7.2 `MldsaSeedBlob` & `SoftwareMldsa65DeviceSigner`
- Selain `device_ed25519.seed`, `atago-agent` wajib membuat, membungkus, dan memuat **`MldsaSeedBlob`** (dienkripsi `XChaCha20-Poly1305` di bawah `DEK_main`, `AAD = device_id`, tepat **`73` byte**).
- Muat `SoftwareMldsa65DeviceSigner` dari `MldsaSeedBlob` saat unlock agar setiap event yang dikirim `atago-agent` lolos `atago_core::admit()` pada profil `Production`.

### 7.3 Kepatuhan *Software Fallback* (`SAD §6.1`)
Pada host tanpa TPM / hardware keystore:
- Wajib memakai `Argon2id` (`64 MiB`, `t = 3`, `p = 4`).
- Prasyarat memori minimum: `1.536 MiB` RAM total / `256 MiB` RAM tersedia.
- Wajib berlabel `"perlindungan kasual"`.
- Wajib *fail-closed* menolak `VaultTierPolicy::HighValue` dengan `SOFTWARE_FALLBACK_DISALLOWED_HIGH_VALUE`.

### 7.4 State Machine Startup & *Crash-Safe Staging*
Urutan tulis atomik saat provisioning/enrollment lokal (tiap langkah `fsync` + *atomic rename*):
1. Tulis ke direktori *staging*.
2. Commit `vault_meta.bin`.
3. Commit `vault_keyring_v2.bin` (beserta `MldsaSeedBlob` dan `FilePinStateStoreV2`).
4. Commit `cashier_profile.json` + salinan sertifikat mentah bertanda tangan (`cert_cbor` + `owner_sig_ed25519`).
5. Commit `enrollment_commit.marker` terakhir (`rename` + `fsync`).

Aturan pemulihan:
- **Crash sebelum `enrollment_commit.marker`:** dianggap `Unenrolled`; staging lama dibersihkan dan enrollment dapat diulang bersih.
- **Berkas hilang/rusak/mismatch setelah `enrollment_commit.marker`:** wajib *fail-closed* (`AGENT_STATE_CORRUPT_OR_INCOMPLETE`, `503`); **dilarang** turun diam-diam ke status `Unenrolled`.
- **Saat `Enrolled`:** seluruh rute enrollment pada `atago-agent` mengembalikan `409 Conflict` (`AGENT_ALREADY_ENROLLED`).

### 7.5 Anti-Tamper Sertifikat Offline & `cashier_profile.json`
- Simpan salinan mentah `cert_cbor` + `owner_sig_ed25519` yang terikat `owner_ed25519_pub` hasil `/v1/sync/roster` bertanda tangan.
- Baca `CertValidityWindow` **pasca-`verify_strict`** dan bandingkan terhadap `max(wall_clock_now_us, last_local_occurred_at)` (mikrodetik Unix UTC). **Dilarang** mempercayai angka `cert_not_after_us` dari JSON polos. (`OsMonotonicClock` dipakai khusus untuk durasi *backoff* `PinAttemptStore` v2, bukan untuk perbandingan `CertValidityWindow`.)
- `cashier_profile.json` murni metadata tampilan non-otoritatif: `display_name` (maks `32` char / `128` byte, tanpa karakter kontrol/bidi) dan `role_label`, **0 rahasia / 0 HPP**.

### 7.6 Step-Up Supervisor & Isolasi Zero-HPP
- Perbaiki penghapusan `let _pin` di `crates/atago-agent/src/ipc_router.rs:542` (`route_catalog_price`), `813` (`route_sale_void`), dan `890` (`route_recovery_resign`).
- Prioritaskan `KeySlot` tingkat `Cashier` yang memiliki kapabilitas `"approve"` (tanpa `DEK_owner`).
- Apabila slot Owner terpaksa dipakai pada perangkat bersama, `atago-client-engine` mengeksekusi unwrap, penandatanganan `"ATAGO_APPROVE_V1:" || preimage`, *zeroize*, dan `munlock` seluruhnya di internal engine:
  - **Tidak pernah** mengembalikan `DEK_owner` ke `atago-agent`.
  - **Tidak** membentuk `Session<Owner>`.
  - **Tidak** membuka `owner_vault.db`.
- PIN supervisor salah wajib menggerakkan `PinAttemptStore` v2 per `actor_id` serta mekanisme anti-*spray* `15×`.
- Tolak persetujuan diri sendiri dengan `APPROVER_SAME_AS_ACTOR`; tolak slot supervisor yang belum terpasang dengan `SUPERVISOR_SLOT_NOT_ENROLLED`.
- `atago-agent` tetap mempertahankan **0** rute `/api/v1/owner/*`, **0** `UnlockOwner`, dan **0** akses `owner_vault.db`.

---

## 8. Batas Kontrak UI Netral-Platform (Ditunda ke Irisan 4)

Dokumen ini **tidak** menentukan framework, tema, warna, atau tata letak UI Irisan 4. Batas keamanan perilaku yang wajib dipatuhi UI apa pun kelak:
1. **Zero-Logic UI:** validasi otoritatif, PoP, PoW policy, dan verifikasi sertifikat tetap berada di engine/server.
2. **Layar kunci penuh saat `SessionLocked`:** tidak menampilkan data operasional sebelum unlock berhasil.
3. ***Zero-Hex* enrollment:** pengguna akhir hanya melihat/memasukkan kode `XXXX-XXXX-XXXX` atau QR `atago://claim` / `atago://join`.
4. **Larangan rahasia di penyimpanan browser:** PIN, seed kunci privat, dan kode klaim aktif tidak boleh disimpan di `localStorage` / `sessionStorage` / `IndexedDB` polos.
5. **Mode Web Lokal (bila dipilih):** tetap tunduk pada `STRICT_WEB_UI_CSP` (`crates/atago-agent/src/static_ui.rs:13`, sudah memuat `img-src 'self' data:`).
6. **Prasyarat bila Irisan 4 memilih Web Online Kelas B:** `atago-server` perlu penambahan header `Set-Cookie` (`HttpOnly; Secure; SameSite=Strict`), konfigurasi `CORS`/reverse proxy eksplisit, serta integrasi `crates/atago-wasm/` (**khusus verifikasi/codec *read-only* tanpa menyimpan rahasia maupun antrean offline** sesuai `SAD §2`).

---

## 9. Tabel Pesan Galat Pengguna Akhir (Natural, *No-Blame*)

Seluruh implementasi server, engine, agent, dan UI Irisan 4 wajib menjaga makna natural berikut:

| Kode Galat | HTTP | Pesan Pengguna Akhir (Eksak) |
|---|---|---|
| `POW_INVALID_OR_EXPIRED` | `400` | `"Verifikasi pendaftaran barusan sudah habis waktunya. Coba ulangi sebentar lagi."` |
| `GENESIS_RATE_LIMITED` | `429` | `"Pendaftaran dari jaringan ini lagi agak ramai. Tunggu sebentar, lalu coba lagi."` |
| `GENESIS_IDEMPOTENCY_CONFLICT` | `409` | `"Pendaftaran ini sudah tercatat untuk data toko yang lain. Mulai pendaftaran baru kalau mau buat toko berbeda."` |
| `INVALID_INPUT_FIELD` | `400` | `"Ada isian yang formatnya belum pas. Cek kembali nama, nomor WhatsApp, atau email yang dimasukkan."` |
| `DEVICE_KEY_INVALID_OR_POP_FAILED` | `400` | `"Kunci perangkat belum terbaca dengan benar. Coba ulangi proses pendaftarannya."` |
| `DEVICE_OR_ACTOR_ALREADY_EXISTS` | `409` | `"Perangkat atau akun ini sudah dipakai di toko. Pakai perangkat atau akun baru untuk mendaftar."` |
| `CLAIM_CODE_INVALID_OR_EXPIRED` | `400` | `"Kode aktivasi belum cocok atau sudah habis waktunya. Coba buat pendaftaran baru dari awal."` |
| `CLAIM_CODE_ATTEMPTS_EXCEEDED` | `429` | `"Kode aktivasi ini sudah terlalu sering dicoba, jadi ditutup dulu. Silakan ulangi pendaftaran dari awal."` |
| `JOIN_CODE_INVALID_OR_EXPIRED` | `400` | `"Kode undangan belum cocok atau sudah habis waktunya. Cek lagi atau minta kode baru dari pemilik toko."` |
| `JOIN_CODE_ATTEMPTS_EXCEEDED` | `429` | `"Kode undangan ini sudah terlalu sering dicoba, jadi ditutup dulu. Minta kode baru dari pemilik toko."` |
| `QUOTA_DEVICES_EXCEEDED` | `409` | `"Jumlah perangkat di paket sekarang sudah penuh (maksimal 5). Lepas perangkat yang tidak dipakai kalau mau tambah yang baru."` |
| `QUOTA_ACTORS_EXCEEDED` | `409` | `"Jumlah akun staf di paket sekarang sudah penuh (maksimal 10). Nonaktifkan akun yang sudah tidak dipakai untuk menambah baru."` |
| `CERT_EXPIRED_OFFLINE` | `403` | `"Akses perangkat ini perlu diperpanjang dulu. Sambungkan ke internet sebentar supaya pemilik toko bisa menyetujuinya."` |
| `OWNER_KEY_ROSTER_SYNC_REQUIRED` | `409` | `"Data kunci pemilik toko baru diperbarui. Sambungkan ke internet dan tarik pembaruan data toko dulu, ya."` |
| `AGENT_ALREADY_ENROLLED` | `409` | `"Perangkat ini sudah terhubung ke sebuah toko."` |
| `AGENT_UNENROLLED` | `409` | `"Perangkat ini belum terhubung ke toko mana pun. Masukkan kode undangan dari pemilik toko dulu."` |
| `AGENT_STATE_CORRUPT_OR_INCOMPLETE` | `503` | `"Data pengaturan perangkat ini belum lengkap atau tidak terbaca. Biarkan dulu data yang ada dan minta pemilik toko mengeceknya."` |
| `APPROVER_SAME_AS_ACTOR` | `403` | `"Persetujuan ini perlu pakai akun supervisor lain, bukan akun yang sedang aktif."` |
| `SUPERVISOR_SLOT_NOT_ENROLLED` | `403` | `"Akun supervisor ini belum terdaftar di perangkat ini. Minta pemilik toko menambahkannya dulu."` |
| `SOFTWARE_FALLBACK_DISALLOWED_HIGH_VALUE` | `403` | `"Toko ini wajib memakai perangkat dengan chip keamanan bawaan (TPM/Keystore). Gunakan perangkat yang mendukung untuk lanjut."` |

**Catatan non-galat (*replay* idempoten `PendingGenesis`, key `claim_code` dihilangkan, `code_already_issued: true`):**
`"Pendaftaran toko sudah tercatat. Kalau kode sebelumnya belum sempat tersimpan, ulangi pendaftaran setelah jeda sebentar."`

---

## 10. Matriks Ancaman (`SAD §9`–`§10`), Matriks Uji Irisan 2–3, & Pra-Syarat Baca-Saja

### 10.1 Matriks Ancaman
| Ancaman | Mitigasi Terkunci |
|---|---|
| Spam tulis DB di `/v1/genesis/challenge` | Token *stateless* ber-MAC (`0` tulis DB), rotasi kunci in-memory per jam / KMS. |
| *Replay* tantangan PoW atau idempotensi lintas payload | Konsumsi atomik `genesis_consumed_challenges`; cek idempotensi `(registration_id, request_digest)` sebelum konsumsi; beda digest ditolak `409`. |
| *Spoofing* `X-Forwarded-For` & rotasi IPv6 | Normalisasi IPv4 `/32`, IPv6 `/64`; `ATAGO_TRUSTED_PROXIES` bawaan kosong, baca kanan-ke-kiri hanya dari peer tepercaya. |
| *Brute force* / *timing oracle* pada `claim_code` / `join_code` | Ruang $30^{12}$ (`lookup_4` + `secret_8`), hash `BLAKE3` ber-domain, perbandingan *constant-time* dengan dummy hash saat `lookup_code` absen, `failed_attempts <= 5`, rate-limit `15/menit`. |
| *Spam/bombing* WhatsApp/email pihak ketiga | Dilarang mengirim pesan keluar otomatis selama `verified_at IS NULL` pada mode `PowOnly`. |
| Injeksi kontrol / spoofing arah teks (bidi) | Tolak `0x00..=0x1F`, `0x7F`, `U+202A..=U+202E`, dan `U+2066..=U+2069`. |
| Kebocoran PII kontak tagihan ke kasir / ledger | `tenant_billing_contacts` dipisah dari `tenants`, `REVOKE ALL` dari `atago_cashier_reader` & `atago_api_user`, dilarang masuk ledger/WORM/log. |
| Pemalsuan kunci perangkat PQ / Ed25519 | PoP 3-kunci wajib (`verify_strict` Ed25519 + ML-DSA-65 pure FIPS 204 tolak `t1`/sig nol) baik di genesis maupun enrollment. |
| Tamper `cert_not_after_us` lokal / mundur jam | Verifikasi `cert_cbor` + `owner_sig_ed25519` mentah terhadap roster bertanda tangan; baca `CertValidityWindow` pasca-`verify_strict` vs `max(wall_clock_now_us, last_local_occurred_at)`. |
| *Crash* saat provisioning agent / downgrade ke `Unenrolled` | Staging atomik + `enrollment_commit.marker` terakhir; kerusakan pasca-marker *fail-closed* `503`. |
| Kebocoran `DEK_owner` saat Step-Up di `atago-agent` | Prioritas slot `Cashier` `"approve"`; fallback Owner dieksekusi & di-*zeroize* penuh di internal engine tanpa `Session<Owner>` atau akses `owner_vault.db`. |
| Kehilangan botnet terdistribusi / kehilangan total kunci Owner | **Batas risiko jujur:** botnet sangat terdistribusi tetap memerlukan pertahanan tepi/firewall (`E1+` / reverse proxy) dan pemantauan metrik; bila satu-satunya perangkat Owner dan `vault_recovery.bin` sama-sama hilang, tidak ada pintu belakang server. |

### 10.2 Matriks Uji Wajib Irisan 2–3
- **Irisan 2 (DB `0057` & `atago-server`):**
  - Uji PoW valid/kedaluwarsa/bit kurang, rotasi `current_key` + `prev_key`, normalisasi IPv6 `/64`, dan pengabaian `X-Forwarded-For` dari peer non-tepercaya.
  - Uji idempotensi `DirectGenesis` (sama digest & beda digest `409`) dan `PendingGenesis` (key `claim_code` dihilangkan, `code_already_issued: true`).
  - Uji *dummy hash* & batas `failed_attempts = 5` pada `claim_code` dan `join_code`, serta `prepare` bebas PII WA/email.
  - Uji `FORCE RLS` dan *zero-grant* `atago_cashier_reader` / `atago_api_user` pada `tenant_billing_contacts` dan seluruh tabel pra-tenant; uji *bounded cleanup* `<= 256`.
  - Uji kuota `5/10` *concurrent* (`FOR UPDATE`): `INITIAL` menolak `409`, `RENEWAL` lolos meski kuota penuh, bentrokan ID `INITIAL` menolak `409`.
  - Uji `renew-request` berhasil dengan sertifikat sudah kedaluwarsa menggunakan tanda tangan 3-kunci.
- **Irisan 3 (`atago-agent` V2):**
  - Uji pembuatan/pemuatan `MldsaSeedBlob` 73 byte & penerimaan event `atago-agent` oleh `admit()` profil `Production`.
  - Uji *crash-safe staging* (crash sebelum marker vs berkas rusak sesudah marker -> `503`).
  - Uji *anti-tamper* sertifikat offline (ubah JSON polos, mundurkan jam, rotasi kunci Owner tanpa sync roster -> `OWNER_KEY_ROSTER_SYNC_REQUIRED`).
  - Uji *software fallback* (`Argon2id 64 MiB, t=3, p=4`, tolak `HighValue`).
  - Uji Step-Up supervisor (`let _pin` terhapus, slot `Cashier` `"approve"`, fallback Owner tanpa bocor `DEK_owner`, `APPROVER_SAME_AS_ACTOR`, `SUPERVISOR_SLOT_NOT_ENROLLED`, `PinAttemptStore` v2 + anti-*spray* `15×`).
  - Migrasi dan kelulusan 5 suite uji integrasi `atago-agent` + seluruh gate `./scripts/gates.sh`.

### 10.3 Fakta Terverifikasi & Pra-Syarat Baca-Saja Sebelum Irisan 2
Fakta hasil audit baca-saja yang sudah terverifikasi pada baseline `494f71d`:
1. `atago_rls_resolver` memiliki atribut **`BYPASSRLS + NOLOGIN`**; isolasi RLS memakai GUC **`app.current_session_id`**.
2. Constraint `CHECK` eksisting: `role_name IN ('CASHIER', 'OWNER')`, `vault_tier_policy IN ('STANDARD', 'HIGH_VALUE')`, dan `device_kind IN ('OFFLINE_VAULT', 'WEB_VIRTUAL_TERMINAL')`.
3. Migrasi `0021` dimiliki oleh `atago_migrator`; `scripts/test_db_roles.sh` memuat migrasi melalui `*.sql | sort -V`.
4. `crates/atago-server/src/tls_server.rs` memakai `hyper::service::service_fn` + `listener.accept()`, sehingga ekstraksi direct peer `SocketAddr` dapat ditambahkan tanpa mengubah protokol transport.
5. `EnrollOwnerV2Request` memakai **1** `owner_ed25519_seed`; `ClientEngineHandle` **belum** memiliki signer *ephemeral* `"ATAGO_APPROVE_V1:"`.

Pemeriksaan lanjutan pra-Irisan 2 (baca-saja): `db/bootstrap_roles.sql`, mekanisme pemuatan migrasi di `scripts/test_db_lane_b.sh` / `scripts/test_db_worker.sh`, dependensi `crates/atago-server/Cargo.toml`, serta `lib.rs` / `api_error.rs` `atago-server`.
