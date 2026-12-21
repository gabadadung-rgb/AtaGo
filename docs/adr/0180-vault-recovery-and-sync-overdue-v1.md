# ADR-0180: Pemulihan Vault Mandiri (`vault_recovery.bin`), `vault_wipe_state.bin`, & Peringatan `SYNC_OVERDUE` (`H4`)

- **Status:** Diterima / Implemented (penutup `H4`, `H4-θ`)
- **Tanggal:** 2026-12-21
- **Acuan:** `docs/adr/0176-design-hardening-and-field-evidence-gates.md` (Rev. 3 — D3c, D3d); `docs/adr/0179-owner-vault-split-and-zero-hpp-isolation.md` (`owner_vault.db`, 38 token `R2`); `docs/SAD-v0.5.1.md` §4, §6.1, §9.1, §10; `docs/rfc/vault-recovery-v1.md` (`H4-β`); `docs/rfc/vault-recovery-v1-annex-a-inventory.md` (`H4-α`).
- **Rantai bukti commit:** `2140ac1` (`H4-α`), `648949e` (`H4-β`), `fb52a8d` (`H4-γ`), `8f94ced` (`H4-δ`), `cbeb8ff` (`H4-ε`), `c05091b` (`H4-ζ`), `b9dfb16` (`H4-η1`), `8013a1a` (`H4-η2`).

---

## 1. Konteks

Sebelum `H4`, pemilik toko non-`HighValue` yang lupa PIN Owner, memicu batas gagal PIN `WipeAfter(10)`, atau kehilangan `device_bound_secret` akibat reset keystore OS belum memiliki mekanisme pemulihan mandiri yang *self-authenticating* di perangkat yang sama. Selain itu, klien belum memiliki mekanisme peringatan dini non-blocking `SYNC_OVERDUE` berbasis jendela `TimePolicy` (`StrictLww` 15 menit vs `OfflinePos`) untuk mencegah transaksi menumpuk diam-diam melewati ambang karantina.

Audit inventaris `H4-α` (`2140ac1`, `EVID-H4-01`..`30`) dan RFC normatif `H4-β` (`648949e`) juga menetapkan tiga koreksi desain penting terhadap draf awal `ADR-0176 D3c`:

1. **Penanda `wipe_state` terpisah dari `vault_meta.bin`:** penempatan `wipe_state` dipisahkan ke berkas biner mandiri **`vault_wipe_state.bin`** (`AGWS`, 71 byte ber-MAC `BLAKE3` berjangkar `device_bound_secret`) agar format `vault_meta.bin` dan `VaultKeyringV2` yang sudah terkunci tidak berubah.
2. **Pembedaan urutan `RecoveryBundle` dari `OwnerBundle`:** plaintext `vault_recovery.bin` memakai urutan `DEK_main || DEK_owner || owner_actor_ed25519_seed` (bukan urutan `OwnerBundle`), dikurung pada struct `RecoveryBundle` (`ZeroizeOnDrop`) tersendiri agar tidak pernah tertukar.
3. **Pembedaan penamaan vektor emas:** karena `scripts/secrets_allowlist.txt` baris `43` sudah dipakai oleh `vector_seal_006` (hash segel uji), vektor emas pemulihan vault menggunakan nama `vault_recovery_golden.rs` + `vault_recovery_data.rs` berbasis array byte Rust (`[u8; N]`) tanpa string hex 64-karakter sehingga `scripts/**` tetap `0 diff`.

---

## 2. Keputusan Arsitektur yang Dikunci

Seluruh kontrak normatif [`docs/rfc/vault-recovery-v1.md`](../rfc/vault-recovery-v1.md) dikunci dan telah diimplementasikan:

1. **Format Biner `vault_recovery.bin` (`AGVR`, `190` byte) & Kode Crockford Base32 (`H4-γ` `fb52a8d`):**
   - `vault_recovery.bin` (`RECOVERY_MAGIC = *b"AGVR"`, `RECOVERY_FORMAT_VERSION = 0x0001`, `RECOVERY_FILE_LEN = 190`) bersifat *self-authenticating* dengan `XChaCha20-Poly1305` dan bebas `device_bound_secret`.
   - Derivasi kunci memakai `RK = blake3::derive_key("ATAGO_VAULT_RECOVERY_V1", recovery_secret[32])` (tanpa menarik `getrandom` ke `atago-core`; `nonce` dan `recovery_secret` disuntik dari luar).
   - AAD identitas sepanjang `73` byte: `b"ATAGO_RECOVERY_WRAP_V1:" (23) || tenant_id (16) || device_id (16) || owner_actor_id (16) || format_version (2 BE)`.
   - Plaintext `RecoveryBundle` (`96` byte, `ZeroizeOnDrop`, `Debug` ter-redact) berurutan **`DEK_main (32) || DEK_owner (32) || owner_actor_ed25519_seed (32)`**, dengan validasi tidak seluruhnya nol dan `DEK_owner != DEK_main`.
   - Kode pemulihan manusia memakai Crockford Base32 **56 karakter** (tanpa padding `=`, alfabet tanpa `I/L/O/U`) atas payload `recovery_secret (32) || checksum (3)` (`checksum = blake3::derive_key("ATAGO_RECOVERY_CODE_CHK_V1", recovery_secret)[0..3]`), tampilan cetak 14×4 bertanda hubung, dan QR `ATAGO-RCV1:<56-char>`.

2. **Format Biner `vault_wipe_state.bin` (`AGWS`, `71` byte) (`H4-γ` `fb52a8d`):**
   - Berkas `vault_wipe_state.bin` (`WIPE_STATE_MAGIC = *b"AGWS"`, `WIPE_STATE_VERSION = 0x0001`, `WIPE_STATE_FILE_LEN = 71`, konteks MAC `"ATAGO_WIPE_STATE_MAC_V1:"`) menggantikan penempatan `wipe_state` di `vault_meta.bin`.
   - Menyimpan status monotonic satu arah: `WipeState::None (0)`, `WipeState::RecoveryDrainOnly (1)`, atau `WipeState::ReEnrollRequired (2)`.

3. **Penyimpanan Atomik Disk & Registrasi Fail-Closed (`H4-δ` `8f94ced`):**
   - `FileRecoveryStore` (`vault_recovery.bin`) dan `FileWipeStateStore` (`vault_wipe_state.bin`) di `atago-vault-store` menulis secara atomik (`0600`, temp + `fsync` + `rename` + `fsync` direktori) menggunakan `write_atomic_durable_with_retry`.
   - `StoreRecoveryRegistration::is_registered()` bersifat *fail-closed* terhadap berkas hilang atau galat baca/MAC.

4. **Matriks Mode Anti-Downgrade, `WipeAfter(10)`, `ResetPinAndContinue`, & `DrainKeys` (`H4-ε` `cbeb8ff`):**
   - `resolve_recovery_mode` menegakkan matriks anti-downgrade RFC §5.4 berdasarkan `(wipe_state, keystore_status, keyring_status)`.
   - `WipeAfter(10)` menulis *write-ahead* `AGWS = RecoveryDrainOnly (1)` **sebelum** menghancurkan `VaultKeyringV2`, menghasilkan `SessionLockReason::RecoveryWipe`, **tidak** memanggil `DeviceSecretDestroyPort`, dan tetap menjaga `vault.db`, `owner_vault.db`, serta `vault_recovery.bin`.
   - `ResetPinAndContinue` hanya tersedia saat `wipe_state == None`, keystore OS utuh, dan `KeySlot` Owner masih aktif; memverifikasi identitas `(tenant_id, device_id)` dan `owner_actor_id`, menegakkan aturan beda PIN `H3` via `probe_cashiers_constant_work` tanpa menaikkan counter gagal Kasir, lalu membangun ulang `KeySlot` Owner dengan `new_owner_pin` + `owner_actor_ed25519_seed`.
   - `RecoveryDrainOnly` (`DrainKeys`) segera me-*zeroize* `owner_actor_ed25519_seed` (termasuk pasca-reset keystore OS tanpa `device_bound_secret`), melarang tanda tangan event baru, dan menegakkan gerbang satu arah ke `ReEnrollRequired (2)` setelah purge dan drain tuntas.

5. **Purge SQLCipher Atomik, `OutboxDrainStatus`, & Pemindaian `SYNC_OVERDUE` (`H4-ζ` `c05091b`):**
   - Cek silang identitas pasca-dekripsi memverifikasi `owner_meta` di `owner_vault.db`, `local_meta['device_id']` di `vault.db`, serta tabel ber-`tenant_id` bila terisi.
   - `RecoveryVaultDb::purge_for_recovery_drain` menjalankan satu transaksi atomik **`BEGIN IMMEDIATE`**: membaca baris `tender_sagas` non-terminal untuk menyusun `PurgedExternalTenderWarning` (Zero-HPP, bebas *false positive* dari `SEALED`/`ABORTED_COMPENSATED`), lalu menghapus `local_meta['mldsa65_seed_blob']`, `parked_carts`, dan `tender_sagas` sambil menjaga `local_events`, `sync_outbox`, serta metadata perangkat lainnya utuh.
   - `OutboxDrainStatus::is_outbox_drained()` bernilai `true` saat `PENDING == 0 && SENT == 0`, sembari melaporkan `unrecoverable_needs_recovery_count` secara jujur dan terpisah.
   - Pemindaian `SYNC_OVERDUE` memanfaatkan `SQL_SYNC_OVERDUE_SCAN` (*early-exit* berbasis indeks `idx_local_events_created_at`) dengan aritmetika integer murni `u128` (`compute_effective_now_us`, `0` float) pada ambang `50%` (`Warning`), `80%` (`Urgent`), dan `100%` (`Overdue`) untuk `StrictLww` (15 menit) dan `OfflinePos` (`OfflinePolicy.max_normal_age_micros`, baku 24 jam).

6. **Integrasi Engine, Diagnostik Non-Blocking, DTO Zero-HPP, & Simulasi Deterministik (`H4-η1` `b9dfb16`, `H4-η2` `8013a1a`):**
   - `atago-client-engine` menambahkan `EngineRuntimeConfig.offline_policy`, alur `recovery_flow.rs`, pemisahan `SessionLockReason::RecoveryWipe` dari `PinWipe`, serta salinan Bahasa Indonesia netral §7.4 di `diagnostics.rs` (`OperationalAlertKind::SyncOverdue`) yang **non-blocking** (tidak pernah memblokir transaksi kasir).
   - `atago-ffi` dan `atago-agent` hanya mengekspor DTO Zero-HPP; notifikasi LAN `notify_owner_recommended` ditunda ke `12B-5γ`.
   - `atago-sim` menambahkan suite deterministik `scenario_h4_vault_recovery` (5 skenario + bukti determinisme 2x run).

7. **Isolasi Ketat & Pagar Keamanan:**
   - Tenant `VaultTierPolicy::HighValue` tetap **bebas `vault_recovery.bin`** (menolak registrasi/keberadaan secara fail-closed; `WipeAfter(5)` → `SessionLockReason::PinWipe` + `DeviceSecretDestroyPort`).
   - `0` dependensi eksternal baru, `0` `getrandom` di `atago-core`, `0` `unsafe`, `0` float, `0` `#[allow]` baru.
   - `0` token `R2` di `atago-ffi/src`, `atago-agent/src`, dan `atago-wasm/src` (38 token terjaga: `7 + 23 + 8`).
   - `PinPromptPurpose` di `atago-agent/src/pin_dialog.rs` tetap tepat 3 varian tanpa varian unlock Owner.

---

## 3. Alternatif yang Ditolak

1. **Menyimpan `wipe_state` di dalam `vault_meta.bin`:** ditolak agar format biner dan test existing `vault_meta.bin` / `VaultKeyringV2` tidak tersentuh; berkas mandiri `vault_wipe_state.bin` (`AGWS`, 71B) lebih terisolasi dan atomik.
2. **Menggabungkan `RecoveryBundle` dengan struct `OwnerBundle`:** ditolak karena urutan byte berbeda (`DEK_main || DEK_owner || owner_actor_ed25519_seed` vs `DEK_main || actor_ed25519_seed || DEK_owner`); pemisahan tipe mencegah salah urut diam-diam.
3. **Menimpa `vector_seal_006` atau menambah allowlist hex di `scripts/secrets_allowlist.txt`:** ditolak karena baris 43 allowlist sudah dipakai hash segel uji dan `scripts/**` wajib tetap `0 diff`; array byte Rust pada `vault_recovery_data.rs` memecahkan keduanya sekaligus.
4. **Mengizinkan `ResetPinAndContinue` pasca-`WipeAfter(10)` atau pasca-reset keystore OS:** ditolak karena melanggar prinsip *defense-in-depth*; kondisi tersebut wajib turun satu arah ke `RecoveryDrainOnly` lalu `ReEnrollRequired`.

---

## 4. Dampak pada Komponen Beku & Batas Irisan

- **Nol perubahan (`0 diff`)** terhadap: `docs/SAD-v0.5.1.md` §4, fungsi murni `atago_core::admit()` (`#1`–`#15`), enum `Decision`/`RejectCode`, Vektor Emas `001`–`005`, `scripts/**` (`13` gerbang), `db/migrations/**`, `atago-server`, `atago-admit`, `atago-projector`, dan `atago-neuro-memory`.
- `0` dependensi eksternal baru (`Cargo.toml` `atago-sim` dan `Cargo.lock` hanya mencatat 1 baris wiring dev-dependency workspace internal pada `H4-η2`).

---

## 5. Daftar Bukti Verifikasi & Batas Jujur

### Tabel Jejak Implementasi & Verifikasi (`H4-α` s.d. `H4-η2`)

| Irisan | Commit | Ringkasan Cakupan & Bukti Uji |
|---|---|---|
| `H4-α` | `2140ac1` | Inventaris fakta Annex A terverifikasi (`docs/rfc/vault-recovery-v1-annex-a-inventory.md`, `EVID-H4-01`..`30`) |
| `H4-β` | `648949e` | RFC normatif `docs/rfc/vault-recovery-v1.md` |
| `H4-γ` | `fb52a8d` | `atago-core`: `AGVR`, kode Base32 56-char, `AGWS`, & vektor emas array byte (`11/11` `vault_recovery_golden`) |
| `H4-δ` | `8f94ced` | `atago-vault-store`: `FileRecoveryStore` & `FileWipeStateStore` atomik `0600` (`6/6` `vault_recovery_store`) |
| `H4-ε` | `cbeb8ff` | `atago-core`: `recovery_mode`, `WipeAfter(10)`, `ResetPinAndContinue`, & `DrainKeys` (`11/11` `h4_epsilon_recovery_ops`) |
| `H4-ζ` | `c05091b` | `atago-vault-sql`: cek silang identitas, purge atomik `BEGIN IMMEDIATE`, `OutboxDrainStatus`, & `SYNC_OVERDUE` *early-exit* (`7/7` `h4_zeta_recovery_sql`) |
| `H4-η1` | `b9dfb16` | `atago-client-engine`, `atago-ffi`, `atago-agent`: wiring recovery, `SYNC_OVERDUE` non-blocking, DTO Zero-HPP (`8/8` `h4_eta_recovery_engine`, guard 38 token `R2` hijau) |
| `H4-η2` | `8013a1a` | `atago-sim`: 5 skenario deterministik + bukti determinisme 2x run (`6/6` `scenario_h4_vault_recovery`) & **`./scripts/gates.sh` 13/13 LULUS** (`OK gates`) |

### Batas Bukti Jujur

1. **Transport pasca-reset keystore OS:** dekripsi `vault_recovery.bin` tetap berhasil tanpa `device_bound_secret`, tetapi drain online Jalur A bergantung pada validitas `bearer_session_id` dan tidak terhalang `client_mtls`; drain LAN `12A` (`mTLS 1.3`) gagal bila kunci/sertifikat perangkat ikut hilang saat reset keystore OS.
2. **Baris `NeedsRecovery` (`status = 5`):** tidak dapat ditandatangani ulang karena `mldsa65_seed_blob` dan `owner_actor_ed25519_seed` telah dihapus/di-*zeroize* pada `RecoveryDrainOnly`; jumlahnya dilaporkan lewat `unrecoverable_needs_recovery_count`.
3. **Bukan cadangan cloud:** `vault_recovery.bin` hanya memulihkan data lokal pada **perangkat yang sama** (bukan pengganti `90-Second Phone Rescue` `P6` untuk HP hilang/rusak fisik).
4. **Lingkungan uji:** seluruh pengujian `H4` dijalankan di Linux/WSL dan simulator; perilaku fisik reset Android Keystore / iOS Secure Enclave / Windows CNG serta *power-loss* I/O perangkat nyata menunggu gerbang `G-FIELD-0`/`G-FIELD-1`.
5. **Notifikasi LAN `SYNC_OVERDUE`:** pengiriman pesan wire LAN dari `notify_owner_recommended` ke sesi Owner ditunda ke irisan `12B-5γ`.
