# Inventaris Fakta `H4-alpha` — `vault-recovery-v1`

- **Basis commit:** `df55b55` (`main`, tepat setelah penutupan `H2-R1`)
- **Status:** Inventaris fakta berbasis inspeksi kode aktual (`0` baris kode Rust diubah)
- **Acuan normatif:** `docs/adr/0176-design-hardening-and-field-evidence-gates.md` (Rev. 3 — `D3c`, `D3d`), `docs/SAD-v0.5.1.md`, dan keputusan terkunci `D3`–`D12`
- **Zona beku:** Byte fixture Vektor Emas `vault_recovery.bin` (`VE-006`) belum ditulis pada irisan ini (baru dikunci pada `H4-gamma`).

---

## A.1. `atago-core::vault_v2` (Keyring, Bundle, State Machine, & `WipeAfter(10)`)

| ID | Berkas & Baris | Fakta Kode Aktual | Implikasi untuk `H4` |
|---|---|---|---|
| `EVID-H4-01` | `crates/atago-core/src/vault_v2/consts.rs:11-33` | `KEYRING_MAGIC = *b"AGKR"`, `KEYRING_FORMAT_VERSION = 0x0002`, `KEYRING_HEADER_LEN = 47`, `KEYRING_SLOT_FIXED_LEN = 72`, `KEYRING_MAC_CONTEXT = "ATAGO_KEYRING_MAC_V2:"`, `KEYSLOT_AAD_PREFIX = b"ATAGO_KEYSLOT_V2:"`, `KEYSLOT_AAD_LEN = 68`, `MAX_KEY_SLOTS = 64`, `MAX_ACTIVE_OWNER_SLOTS = 1`, `MAX_ACTIVE_CASHIER_SLOTS = 7`, `MAX_KEYRING_FILE_BYTES = 16_384`. | Konvensi wire `vault_v2`: magic 4 byte, versi `u16` big-endian, ID 16 byte, dan konteks BLAKE3 berawalan `ATAGO_*`. |
| `EVID-H4-02` | `crates/atago-core/src/vault_v2/aad.rs:12-38` | `build_slot_aad` mengodekan `KEYRING_FORMAT_VERSION.to_be_bytes()`; `derive_keyring_mac_key` dan `derive_pin_state_mac_key` memakai `blake3::derive_key` atas `device_secret`. | `vault_recovery.bin` menyelaraskan endianness `format_version(2)` big-endian (`D3`). |
| `EVID-H4-03` | `crates/atago-core/src/vault_v2/bundle.rs:11-13,53-54,76,98` | `CashierBundle` = `DEK_main(32) \|\| actor_ed25519_seed(32)` (64B, tidak memuat `DEK_owner`). `OwnerBundle` = `DEK_main(32) \|\| actor_ed25519_seed(32) \|\| DEK_owner(32)` (96B, menolak `DEK_owner` nol atau sama dengan `DEK_main`). | Urutan byte `OwnerBundle` berbeda dengan plaintext `vault_recovery.bin` di `ADR-0176 D3c` (`DEK_main(32) \|\| DEK_owner(32) \|\| owner_actor_ed25519_seed(32)`). Wajib memakai struct `RecoveryBundle` (`ZeroizeOnDrop`) terpisah. |
| `EVID-H4-04` | `crates/atago-core/src/vault_v2/consts.rs:81-90` | `MAX_DEVICE_CONSECUTIVE_PIN_FAILURES = 15`, `MISSING_PIN_STATE_DEVICE_FAILURES = 18`, `WIPE_THRESHOLD_HIGH_VALUE = 5`, `WIPE_THRESHOLD_STANDARD_RECOVERY = 10`. | Konstanta ambang `10` sudah tersedia. |
| `EVID-H4-05` | `crates/atago-core/src/vault_v2/ports.rs:37-49` | Trait `RecoveryRegistration` (`fn is_registered(&self) -> bool`) dan marker `NoRecoveryRegistered` (selalu `false`) sudah ada. | `H4-epsilon` mengganti marker dengan implementasi nyata berbasis keberadaan & validitas struktur `vault_recovery.bin`. |
| `EVID-H4-06` | `crates/atago-core/src/vault_v2/pin_policy.rs:47-80` | `resolve_policy`: `VaultTierPolicy::HighValue` hanya mengizinkan `WipeAfter(5)`. Non-`HighValue` mengizinkan `BackoffOnly` atau `WipeAfter(10)` hanya jika `recovery.is_registered()` bernilai `true` (bila tidak, `RecoveryRequiredForWipeAfter10`). | Validasi kebijakan sudah siap; `H4-epsilon` wajib memasok `RecoveryRegistration` nyata dan menolak keberadaan `vault_recovery.bin` pada `HighValue`. |
| `EVID-H4-07` | `crates/atago-core/src/vault_v2/pin_machine.rs:134-156` | `record_attempt_write_ahead` selalu menaikkan `device_failed_count` global dan hanya melewati perhitungan backoff bila `policy.wipe_after() == Some(5)`. | Pada `WipeAfter(10)`, gagal ke-1..9 tetap terkena jadwal backoff/spray eksisting, lalu gagal ke-10 memicu wipe (`D10`). |
| `EVID-H4-08` | `crates/atago-core/src/vault_v2/pin_machine.rs:184-190` | `record_attempt_success` mereset `device_failed_count = 0`, `device_timer = BackoffTimer::inactive()`, dan menghapus hanya entri `actor_id` terkait (mempertahankan counter/timer aktor lain dan `owner_pin_change_timer`). | Selaras 1:1 dengan cakupan reset `ResetPinAndContinue` (`D10`). |
| `EVID-H4-09` | `crates/atago-core/src/vault_v2/pin_gate.rs:398-428,442-477` | `finalize_verify` dan `has_high_value_wipe_count` hanya mengeksekusi wipe untuk `self.tier == VaultTierPolicy::HighValue && device_failed_count >= 5`. `execute_wipe_sequence` menghapus `VaultKeyringV2` dan memanggil `destroy_port.destroy_device_secret()` tanpa menghapus `pin_state.bin`. | Cabang `WipeAfter(10)` (non-`HighValue`) belum ada di kode. Wipe `WipeAfter(10)` wajib menghapus `VaultKeyringV2` + menulis `vault_wipe_state.bin` (`D4`), tanpa menghapus `vault.db`, `owner_vault.db`, atau `vault_recovery.bin`. Catatan: `#[allow(clippy::too_many_arguments)]` sudah pra-ada di `pin_gate.rs:398` dan `keyring_ops.rs:191,245` (jangan tambah `#[allow]` baru). |
| `EVID-H4-10` | `crates/atago-core/src/vault_v2/keyring_ops.rs:151-183,192-243` | `probe_cashiers_constant_work` mencoba *unwrap* seluruh `KeySlot` Kasir `Active` tanpa *early exit*, langsung men-*zeroize* buffer `dst`, dan tidak menyentuh `PinStateV2`. | Dapat dipakai ulang langsung pada `ResetPinAndContinue` untuk mencegah bypass aturan beda PIN `H3` (`D10`). |
| `EVID-H4-11` | `scripts/check_core_no_getrandom.sh` (gerbang `gates.sh`) | `atago-core` dilarang menarik `getrandom`. | Fungsi `wrap` `vault_recovery.bin` wajib menerima `nonce` (24B) dan `recovery_secret` (32B) sebagai argumen; CSPRNG hidup di luar `atago-core` (`EntropyPort`). |

---

## A.2. `atago-vault-store` (Penyimpanan Atomik, `vault_meta.bin`, & `wipe_state`)

| ID | Berkas & Baris | Fakta Kode Aktual | Implikasi untuk `H4` |
|---|---|---|---|
| `EVID-H4-12` | `crates/atago-vault-store/src/vault_meta.rs:103-123,361-368` | `vault_meta.bin` v1 (44B) dan v2 (46B) tidak memiliki field `wipe_state`. `compute_meta_tag` menghitung BLAKE3 **tanpa kunci rahasia** atas `VAULT_META_HASH_DOMAIN \|\| device_id \|\| tenant_id \|\| header`. | Pemalsuan `wipe_state` pada tag tanpa kunci tidak terdeteksi oleh tag saja. `D4` memisahkan `wipe_state` ke berkas mandiri `vault_wipe_state.bin` (magic `AGWS`, MAC berkunci `device_bound_secret`). |
| `EVID-H4-13` | `crates/atago-client-engine/src/engine_core/vault_v2_session.rs:390-398,418-434` | `load_verified_meta` membaca `vault_meta.bin` pra-login tanpa `device_bound_secret`. `load_v2_gate` langsung mengembalikan `VaultNotProvisioned` bila `vault_keyring_v2.bin` tidak ada. | Memisahkan `vault_wipe_state.bin` menjaga pembacaan pra-login v1/v2 tetap kompatibel. Jalur pembukaan/pemulihan `H4-eta` wajib membedakan "belum pernah enroll" vs "sudah ter-wipe ke `RecoveryDrainOnly`". |
| `EVID-H4-14` | `crates/atago-vault-store/src/vault_v2_store.rs:25,74-108` | `FileKeyringV2Store` (`vault_keyring_v2.bin`) menggunakan `write_atomic_durable_with_retry` (mode `0600`) dan `overwrite_zeros` -> `sync_all` -> `remove_file` -> `sync_parent_dir`. | Pola yang sama dipakai ulang untuk `vault_recovery.bin` dan `vault_wipe_state.bin`. |
| `EVID-H4-15` | Pencarian `wipe_state\|RecoveryDrain\|vault_recovery` di `crates/` | Hanya komentar `ports.rs:36` yang menyebut `vault_recovery.bin` ("added in H4"); belum ada implementasi `vault_wipe_state.bin`, `vault_recovery.bin`, atau `RecoveryDrainOnly`. | Seluruh fitur `H4` bersifat murni aditif tanpa migrasi berkas lapangan (`V-1`). |

---

## A.3. `atago-vault-sql` (Skema Purge Atomik, Identitas Meta, & Outbox `SYNC_OVERDUE`)

| ID | Berkas & Baris | Fakta Kode Aktual | Implikasi untuk `H4` |
|---|---|---|---|
| `EVID-H4-16` | `crates/atago-vault-sql/src/record.rs:34-36,44,296` | `local_meta` menyimpan `META_KEY_DEVICE_HEAD = "device_head"`, `META_KEY_DEVICE_ID = "device_id"`, `META_KEY_MLDSA_BLOB = "mldsa65_seed_blob"`, dan `META_KEY_LAST_LOCAL_OCCURRED_AT = "last_local_occurred_at"`. **Tidak ada** konstanta `META_KEY_TENANT_ID` di `record.rs`. | `MldsaSeedBlob` dihapus dari `local_meta` lewat `key = 'mldsa65_seed_blob'`. Cek silang `tenant_id` pasca-dekripsi `RecoveryDrainOnly` (`D3`) wajib memakai `owner_meta` di `owner_vault.db` serta tabel ber-`tenant_id` yang ada di `vault.db` bila terisi (mis. `store_roster_cache`, `tenant_preset_state`, `parked_carts`, `tender_sagas`). |
| `EVID-H4-17` | `crates/atago-vault-sql/src/schema.rs:3-55,146-182` | Trigger `prevent_event_update` dan `prevent_event_delete` hanya dipasang pada `local_events`. Tidak ada trigger `NO_DELETE` pada `local_meta`, `parked_carts`, maupun `tender_sagas`. | Transaksi `BEGIN IMMEDIATE` `RecoveryDrainOnly` dapat menghapus `local_meta['mldsa65_seed_blob']`, `parked_carts`, dan `tender_sagas` sambil menjaga `local_events` dan `sync_outbox` utuh byte-per-byte. |
| `EVID-H4-18` | `crates/atago-vault-sql/src/schema.rs:165-182` & `crates/atago-vault-sql/src/tender_sagas.rs:24-31,64-71` | `tender_sagas` memiliki kolom `saga_id`, `owner_actor_id`, `status` (6 varian termasuk `CompensatingRequired`), `net_payable_minor`, `captured_external_legs`, `pending_external_legs`. `TenderLegStatus` memiliki 6 varian termasuk `Captured` dan `EcrInquiryRequired`. | Sesuai `D6`, sebelum `DELETE FROM tender_sagas` di transaksi `BEGIN IMMEDIATE` yang sama, mesin membaca ringkasan `PurgedExternalTenderWarning` (`Zero-HPP`) untuk rekonsiliasi dana eksternal Owner. |
| `EVID-H4-19` | `crates/atago-vault-sql/src/owner_vault/mod.rs:40,46-57`, `db.rs:46`, `meta.rs:88-102` | `owner_vault.db` terpisah dengan `OwnerVaultSessionPort` (terpisah dari `VaultSessionPort`) dan `ensure_or_verify_owner_meta` mengikat `(tenant_id, device_id)` di tabel `owner_meta`. | Pembukaan `owner_vault.db` pada `RecoveryDrainOnly` otomatis menolak *swap* `vault_recovery.bin` lintas perangkat/tenant secara *fail-closed*. |
| `EVID-H4-20` | `crates/atago-vault-sql/src/record.rs:45-50` & `crates/atago-vault-sql/src/schema.rs:10-32` | `sync_outbox.status`: `Pending = 0`, `Sent = 1`, `Acked = 2`, `Rejected = 3`, `Superseded = 4`, `NeedsRecovery = 5`. `local_events.created_at` (sama dengan `occurred_at` bertanda tangan) memiliki indeks `idx_local_events_created_at`. | `is_outbox_drained` memeriksa `PENDING == 0 && SENT == 0` (`D7`); baris `NeedsRecovery` dilaporkan sebagai `unrecoverable_needs_recovery_count`. Kueri `SYNC_OVERDUE` dapat memindai urut `created_at ASC` dengan *early-exit* setelah menemukan baris tertua untuk **kedua** kategori (`StrictLww` dan `OfflinePos`, `D8`). |

---

## A.4. `atago-client-engine` (Siklus `PinWipe`, Config, & Diagnostik)

| ID | Berkas & Baris | Fakta Kode Aktual | Implikasi untuk `H4` |
|---|---|---|---|
| `EVID-H4-21` | `crates/atago-client-engine/src/engine_core.rs:2359-2362` & `engine_core/owner_vault_flows.rs:22,33-40` | Saat `reason == SessionLockReason::PinWipe`, `clear_ram_session` memanggil `best_effort_remove_owner_vault_files(&owner_path)` yang menghapus `owner_vault.db` beserta *sidecar* `-wal`/`-shm`/`-journal`. | `WipeAfter(10)` **dilarang** memakai `SessionLockReason::PinWipe` apa adanya karena `RecoveryDrainOnly` mewajibkan `vault.db`, `owner_vault.db`, dan `vault_recovery.bin` tetap utuh. Wajib varian `SessionLockReason` / cabang terpisah. |
| `EVID-H4-22` | `crates/atago-client-engine/src/types.rs:141-159` & pencarian `OfflinePolicy` di `crates/` | `OfflinePolicy` (batas uji `15m..=7d` dan rollback `0..=15m`, baku `24h` / `60s` di `atago-core/tests/quarantine_offline_window.rs:39-60`) belum ada pada `EngineRuntimeConfig` di `atago-client-engine/src`. | Sesuai `D8`, tambahkan `offline_policy: OfflinePolicy` (baku `OfflinePolicy::default()` = 24 jam) ke `EngineRuntimeConfig` tanpa mengubah wire Jalur A. |
| `EVID-H4-23` | `crates/atago-client-engine/src/types.rs:338-352` | `SessionLockReason` = `{ IdleTimeout, ClockRollback, ShiftChange, PinWipe }`. `VaultUiStatus` = `{ NotProvisioned, Locked, Unlocked, WipedLocked }`. | Diperluas secara aditif di `H4-eta` untuk status `RecoveryDrainOnly` dan `ReEnrollRequired` (plus pemetaan `atago-ffi`). |
| `EVID-H4-24` | `crates/atago-client-engine/src/diagnostics.rs:9-47` | Pola diagnostik `3I-alpha` tersedia: `OperationalAlertKind`, `RecoveryActionKind`, `OperationalAlertCounts`, `OperationalAlertView`. | Alarm `SYNC_OVERDUE` (`50%`/`80%`/`100%` + flag `notify_owner_recommended`, `D9`) dipasang di modul ini tanpa memblokir penjualan. |

---

## A.5. Batas Klien `atago-ffi`, `atago-agent`, `atago-wasm`, & Penjaga `R2`

| ID | Berkas & Baris | Fakta Kode Aktual | Implikasi untuk `H4` |
|---|---|---|---|
| `EVID-H4-25` | `crates/atago-core/tests/h3_owner_vault_r2_guard.rs:21-32` | Penjaga `H3` memindai kode maupun komentar pada `atago-ffi/src`, `atago-agent/src`, dan `atago-wasm/src` terhadap 8 token: `owner_vault`, `OwnerVault`, `OwnerGuardedDb`, `OwnerVaultDb`, `DEK_owner`, `owner_snapshot_blob`, `owner_meta`, `owner_dek_page`. | Penambahan API pemulihan atau `SYNC_OVERDUE` pada `atago-ffi`/`atago-agent` dilarang menyebut 8 token ini (bahkan di doc-comment). |
| `EVID-H4-26` | `crates/atago-vault-sql/tests/h3_vault_db_r2_dump_probe/drift.rs:73-75,84-86` | `drift.rs` memverifikasi 1:1 tiga array token kanonik (`FORBIDDEN_TOKENS` di `atago-core/tests/fase12b5_alpha_r2_guard.rs`, `FORBIDDEN_BOUNDARY_TOKENS` di `fase12b5_beta_r2_guard.rs`, dan `H3_OWNER_VAULT_R2_TOKENS` di `h3_owner_vault_r2_guard.rs`). | Catatan: daftar literal 7 token alpha dan 23 token beta tidak disalin di `drift.rs`; tetap dijaga utuh oleh uji `h3_vault_db_r2_dump_probe` (`11/11`). |
| `EVID-H4-27` | `crates/atago-agent/src/pin_dialog.rs:29-33` | `PinPromptPurpose` hanya memiliki 3 varian: `InitialProvision`, `UnlockCashier`, `StepUpApproval { action_label: String }`. | Tetap tanpa varian unlock Owner di `atago-agent`. |

---

## A.6. Konvensi Vektor Emas `VE-005`, Tabrakan Nama `006`, & `scripts/check_secrets.sh`

| ID | Berkas & Baris | Fakta Kode Aktual | Implikasi untuk `H4` |
|---|---|---|---|
| `EVID-H4-28` | `crates/atago-core/tests/vault_blob_golden.rs:1-58` | Pola `VE-005`: berkas `vault_blob_golden.rs` + `mod vault_blob_data`, memakai input deterministik dari `std::array::from_fn` dan `EntropyPort` `Scripted` (bebas literal 64-hex di kode input). | Konvensi yang sama dipakai untuk `vault_recovery_golden.rs` + `vault_recovery_data.rs`. |
| `EVID-H4-29` | `scripts/secrets_allowlist.txt:1-5,43` | Format allowlist: `jenis\|nilai\|alasan`. Baris `43` sudah dipakai `file\|crates/atago-core/tests/vector_seal_006/mod.rs\|Vektor Emas 006...` (hash segel uji, bukan `vault_recovery.bin`). | Hindari menimpa `vector_seal_006`. Gunakan nama berkas `vault_recovery_golden.rs` + `vault_recovery_data.rs` dan catat pembeda penomoran ini di `H4-beta` / `SAD §9.1`. |
| `EVID-H4-30` | `scripts/check_secrets.sh:24,85,91` | `DEFAULT_ALLOWLIST = "scripts/secrets_allowlist.txt"`; mode penuh hanya memindai berkas terlacak, dan setiap untai tepat 64-hex tanpa entri allowlist menggagalkan gerbang `secrets`. | Karena `D12` menetapkan `0 diff` pada `scripts/**`, di `H4-gamma` pilih salah satu sebelum menulis kode: (a) susun input/expected 32B sebagai array `[u8; 32]` (seperti `VE-005`) agar `scripts/secrets_allowlist.txt` tetap `0 diff`, atau (b) izinkan pengecualian 1 baris pada `scripts/secrets_allowlist.txt` (semua `scripts/*.sh` tetap `0 diff`). |

---

## A.7. Jawaban Kritis: `vault_recovery.bin`, Transport Jalur A, & LAN Pasca-Reset Keystore OS

1. **Dekripsi `vault_recovery.bin` pasca-reset keystore OS:** Tetap **berhasil** selama `vault_recovery.bin`, `vault.db`, `owner_vault.db`, dan `recovery_secret` tersedia, karena sesuai `ADR-0176 D3c` berkas mandiri `vault_recovery.bin` **bebas `device_bound_secret`** (hanya memakai `RK = blake3::derive_key("ATAGO_VAULT_RECOVERY_V1", recovery_secret)` dan AAD identitas 73 byte). Hilangnya `device_bound_secret` menyebabkan `VaultKeyringV2` dan `vault_wipe_state.bin` gagal MAC, yang justru memicu mode wajib `RecoveryDrainOnly` (bukan kegagalan dekripsi).
2. **Transport Jalur A (`/v1/sync/ingest`, `/v1/sync/status`):** Berdasarkan `crates/atago-client-engine/src/wire_client.rs:94-135,149-182,374` dan `crates/atago-client-engine/src/spki_tls.rs:202-230` (`build_strict_tls13_connector` hanya menerima CA opsional, tanpa sertifikat/kunci klien), `JalurASyncClient` saat ini memakai TLS 1.3 SPKI-pinned + `Authorization: Bearer <bearer_session_id>` + `x-tenant-id` + `x-device-id`, **tanpa** sertifikat klien mTLS dan **tanpa** memanggil `DeviceSignerPort` per permintaan. Drain Jalur A tetap dapat berjalan selama `bearer_session_id` masih valid dan opsi server `client_mtls` (`crates/atago-server/src/cli.rs:144`, `tls_server.rs:332`) tidak diaktifkan dengan sertifikat terikat keystore OS. Jika `client_mtls` aktif atau sesi Bearer kedaluwarsa, drain online terhalang sampai *re-enroll* (batas jujur yang wajib dicatat di `H4-beta` & `ADR-0180`).
3. **Transport LAN `12A` (`mTLS 1.3`):** `crates/atago-client-engine/src/lan_transport.rs:977` menggunakan `SslConnector::builder(SslMethod::tls_client())` untuk mTLS perangkat; bila kunci/sertifikat perangkat di keystore OS ikut hilang saat reset, handshake LAN `12A` tidak dapat berjalan. Sebaliknya, pada `WipeAfter(10)` (keystore OS masih utuh), baik Jalur A maupun identitas TLS perangkat tetap utuh.

---

## A.8. Matriks Kesiapan Keputusan Terkunci `D3`–`D12`

| Kode | Ringkasan Keputusan Terkunci | Status di Kode Saat Ini | Catatan untuk `H4-beta` |
|---|---|---|---|
| `D3` | `vault_recovery.bin` 190B (`AGVR`), AAD 73B, `RecoveryBundle` terpisah, cek silang `(tenant_id, device_id)` pasca-dekripsi | Belum ada; `OwnerBundle` berbeda urutan (`EVID-H4-03`); `local_meta` belum simpan `tenant_id` (`EVID-H4-16`) | Kunci `RecoveryBundle` & strategi cek silang `vault.db` + `owner_meta`. |
| `D4` | `vault_wipe_state.bin` (`AGWS`) ber-MAC `device_bound_secret` | Belum ada (`EVID-H4-12`, `EVID-H4-15`) | Tentukan layout biner eksak `AGWS` & perilaku bila MAC gagal/hilang -> `RecoveryDrainOnly`. |
| `D5` | Kode pemulihan Crockford Base32 56 karakter (`32B + 3B chk`), QR `ATAGO-RCV1:<56-char>` | Belum ada (`EVID-H4-15`) | Kunci alfabet, posisi checksum BLAKE3, dan uji typo. |
| `D6` | Hapus 100% `local_meta['mldsa65_seed_blob']`, `parked_carts`, `tender_sagas` di `BEGIN IMMEDIATE` + tangkap `PurgedExternalTenderWarning` | Skema siap tanpa trigger `NO_DELETE` (`EVID-H4-17`, `EVID-H4-18`) | Kunci field `PurgedExternalTenderWarning` (Zero-HPP). |
| `D7` | `is_outbox_drained` = `PENDING == 0 && SENT == 0`; hitung `unrecoverable_needs_recovery_count` | Status outbox `0..=5` sudah ada (`EVID-H4-20`) | Dokumentasikan batas jujur baris `NeedsRecovery` yang tersangkut. |
| `D8` | `EngineRuntimeConfig.offline_policy` (baku 24 jam); `now_us = max(wall, last_local_occurred_at)`; *early-exit* 2 kategori | Belum ada di `EngineRuntimeConfig` (`EVID-H4-22`); `idx_local_events_created_at` & `last_local_occurred_at` siap (`EVID-H4-16`, `EVID-H4-20`) | Kunci rumus integer-only (`u128`/`i128`, usia negatif dijepit `0`). |
| `D9` | Banner `SYNC_OVERDUE` 50%/80%/100% + `notify_owner_recommended`; pesan wire LAN ditunda ke `12B-5gamma` | Pola `diagnostics.rs` siap (`EVID-H4-24`) | Kunci teks Bahasa Indonesia netral & *non-blocking*. |
| `D10` | `WipeAfter(10)` global (`device_failed_count >= 10`) tanpa hapus DB; `ResetPinAndContinue` reset Owner+spray & probe Kasir constant-work | `resolve_policy`, `record_attempt_success`, & `probe_cashiers_constant_work` siap (`EVID-H4-06`..`10`); cabang wipe 10x & pemisahan `PinWipe` belum ada (`EVID-H4-09`, `EVID-H4-21`) | Kunci `SessionLockReason` terpisah agar `owner_vault.db` tidak ikut terhapus pada `WipeAfter(10)`. |
| `D11` | Gerbang satu arah pasca-drain -> `ReEnrollRequired` | `VaultUiStatus` siap diperluas (`EVID-H4-23`) | Kunci larangan tulis/tanda tangan baru di runtime + typestate. |
| `D12` | `0 diff` pada `scripts/**` (`gates.sh` tetap 13 gerbang) | Berlaku; perhatian khusus `scripts/secrets_allowlist.txt` (`EVID-H4-30`) | Putuskan opsi `[u8; 32]` vs pengecualian 1 baris `secrets_allowlist.txt` sebelum `H4-gamma`. |
