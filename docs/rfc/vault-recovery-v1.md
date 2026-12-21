# RFC Normatif `vault-recovery-v1` (Irisan `H4`)

## 1. Metadata & Ringkasan Tujuan

| Atribut | Nilai |
|---|---|
| **Status** | `IMPLEMENTED — diratifikasi & ditutup pada ADR-0180 (./scripts/gates.sh 13/13 lulus)` |
| **Irisan** | `H4-α`..`H4-θ` (Selesai; rantai commit `2140ac1`..`8013a1a`) |
| **Basis commit** | `2140ac1` (`main`, inventaris `H4-α`); penutupan pada basis `8013a1a` (`H4-η2`) |
| **Acuan normatif** | [`docs/adr/0176-design-hardening-and-field-evidence-gates.md`](../../docs/adr/0176-design-hardening-and-field-evidence-gates.md) (Rev. 3 — `D3c`, `D3d`) |
| **Inventaris fakta** | [`docs/rfc/vault-recovery-v1-annex-a-inventory.md`](../../docs/rfc/vault-recovery-v1-annex-a-inventory.md) (`EVID-H4-01`..`30`) |
| **ADR penutupan** | [`docs/adr/0180-vault-recovery-and-sync-overdue-v1.md`](../adr/0180-vault-recovery-and-sync-overdue-v1.md) (`ADR-0180`, Diterima / Implemented) |
| **Zona beku** | Byte fixture `vault_recovery.bin` dikunci sebagai array byte Rust di `crates/atago-core/tests/vault_recovery_data.rs` (`H4-γ`, `fb52a8d`). |

**Tujuan:** Menetapkan spesifikasi biner, aturan validasi, mesin status pemulihan pemilik, mekanisme peringatan `SYNC_OVERDUE`, batas jujur transport pasca-reset keystore OS, dan rencana irisan implementasi untuk fase `H4`. Setiap detail baru yang belum terkunci secara eksplisit di `ADR-0176` atau keputusan `D3`–`D12` diberi label eksplisit **`[USULAN H4-β]`** agar direview sebelum `H4-γ` dimulai.

---

## 2. Arsitektur & Invarian Keamanan

1. **Kemurnian `atago-core` (tanpa entropi):** Sesuai [`scripts/check_core_no_getrandom.sh`](../../scripts/check_core_no_getrandom.sh) (`EVID-H4-11`), grafik dependensi `atago-core` (`normal` dan `build`, semua target) dilarang menarik `getrandom`. Fungsi enkripsi/pembungkusan `vault_recovery.bin` di `atago-core` wajib menerima `nonce: [u8; 24]` dan `recovery_secret: [u8; 32]` sebagai argumen dari luar; pembangkitan CSPRNG hidup di lapisan platform/port (`EntropyPort`).
2. **Disiplin kode tanpa kompromi:** Seluruh kode baru `H4` wajib memiliki `0` `unsafe`, `0` aritmetika float (`f32`/`f64`), dan `0` `#[allow(...)]` baru (catatan: `#[allow(clippy::too_many_arguments)]` yang sudah pra-ada di `pin_gate.rs:398` dan `keyring_ops.rs:191,245` tidak boleh diperbanyak — `EVID-H4-09`).
3. **Isolasi `DEK_owner` & 38 token `R2`:** Penambahan API pemulihan maupun peringatan `SYNC_OVERDUE` di crate batas Kasir (`atago-ffi/src`, `atago-agent/src`, `atago-wasm/src`) wajib bebas dari seluruh token `R2` yang dijaga oleh:
   - 7 token alpha (`fase12b5_alpha_r2_guard.rs`),
   - 23 token beta (`fase12b5_beta_r2_guard.rs`), dan
   - 8 token `H3` (`owner_vault`, `OwnerVault`, `OwnerGuardedDb`, `OwnerVaultDb`, `DEK_owner`, `owner_snapshot_blob`, `owner_meta`, `owner_dek_page`) di [`crates/atago-core/tests/h3_owner_vault_r2_guard.rs:23-32`](../../crates/atago-core/tests/h3_owner_vault_r2_guard.rs#L23-L32) (`EVID-H4-25`, `EVID-H4-26`) — baik di kode maupun di komentar/doc-comment.
4. **Batas `atago-agent`:** `PinPromptPurpose` di `crates/atago-agent/src/pin_dialog.rs:29-33` (`EVID-H4-27`) tetap hanya memiliki 3 varian (`InitialProvision`, `UnlockCashier`, `StepUpApproval { action_label: String }`) tanpa varian unlock Owner.
5. **Kerahasiaan `recovery_secret`:** Kode pemulihan tidak pernah dikirim ke server, tidak disimpan dalam bentuk plaintext di disk, dan tidak pernah ditulis ke log, `Blackbox`, atau pesan galat UI.
6. **Larangan pada `HighValue`:** Sesuai `ADR-0176 D3b` dan `pin_policy.rs:47-80` (`EVID-H4-06`), tenant bertingkat `VaultTierPolicy::HighValue` **dilarang** mendaftarkan atau memiliki berkas `vault_recovery.bin`. Keberadaan `vault_recovery.bin` pada konfigurasi `HighValue` wajib ditolak secara fail-closed.
7. **Sifat aditif (`V-1`):** Belum ada vault lapangan (`EVID-H4-15`). Seluruh perubahan `H4` bersifat murni aditif dan tidak mengubah kontrak byte `SAD §4`, `atago_core::admit()`, `VaultKeyringV2`, `vault_meta.bin`, maupun Vektor Emas `001`–`005`.

---

## 3. Spesifikasi Biner `vault_recovery.bin` (`AGVR`, 190B) & AAD 73B (`D3`)

Berkas `vault_recovery.bin` adalah berkas mandiri yang *self-authenticating* melalui tag AEAD `XChaCha20-Poly1305` dan **bebas `device_bound_secret`**, sehingga tetap dapat didekripsi meskipun keystore OS perangkat telah di-reset (`EVID-H4-01`, `EVID-H4-02`, `A.7`).

### 3.1. Derivasi Kunci Pemulihan

```text
RK = blake3::derive_key("ATAGO_VAULT_RECOVERY_V1", recovery_secret[32])
```

- `recovery_secret`: 32 byte acak dari CSPRNG (diserahkan lewat parameter di `atago-core`).
- Konteks domain mengikuti konvensi `ATAGO_*` pada [`crates/atago-core/src/vault_v2/consts.rs`](../../crates/atago-core/src/vault_v2/consts.rs) (`EVID-H4-01`, `EVID-H4-02`).

### 3.2. Tata Letak Biner `vault_recovery.bin` (Total Tepat `190` Byte)

Seluruh integer wire menggunakan urutan **big-endian** (tanpa `usize`).

| Offset | Ukuran | Field | Nilai / Keterangan | Status |
|---|---|---|---|---|
| `0..4` | `4` | `magic` | `*b"AGVR"` | `D3` |
| `4..6` | `2` | `format_version` | `u16` big-endian; nilai awal `0x0001` | `D3` (`0x0001` **`[USULAN H4-β]`**) |
| `6..22` | `16` | `tenant_id` | UUID/ID tenant (16 byte) | **`[USULAN H4-β]`** (urutan header) |
| `22..38` | `16` | `device_id` | UUID/ID perangkat (16 byte) | **`[USULAN H4-β]`** (urutan header) |
| `38..54` | `16` | `owner_actor_id` | UUID/ID aktor Owner (16 byte) | **`[USULAN H4-β]`** (urutan header) |
| `54..78` | `24` | `nonce` | Nonce `XChaCha20-Poly1305` (24 byte) | **`[USULAN H4-β]`** (urutan header) |
| `78..174` | `96` | `ciphertext` | Plaintext `RecoveryBundle` (96 byte) terenkripsi | `D3` |
| `174..190` | `16` | `poly1305_tag` | Tag autentikasi AEAD Poly1305 (16 byte) | `D3` |
| **Total** | **`190`** | — | `4 + 2 + 16 + 16 + 16 + 24 + 96 + 16 = 190` | **Tepat 190 byte** |

Nama berkas konstanta yang diusulkan **`[USULAN H4-β]`**: `VAULT_RECOVERY_FILE_NAME = "vault_recovery.bin"`, `RECOVERY_MAGIC = *b"AGVR"`, `RECOVERY_FORMAT_VERSION = 0x0001`, `RECOVERY_FILE_LEN = 190`.

### 3.3. AAD Identitas (Total Tepat `73` Byte)

Sesuai `ADR-0176 D3c`:

| Offset | Ukuran | Komponen | Nilai |
|---|---|---|---|
| `0..23` | `23` | `domain_prefix` | `b"ATAGO_RECOVERY_WRAP_V1:"` |
| `23..39` | `16` | `tenant_id` | Identik dengan byte `6..22` berkas |
| `39..55` | `16` | `device_id` | Identik dengan byte `22..38` berkas |
| `55..71` | `16` | `owner_actor_id` | Identik dengan byte `38..54` berkas |
| `71..73` | `2` | `format_version` | `format_version.to_be_bytes()` (`0x00, 0x01`) |
| **Total** | **`73`** | — | `23 + 16 + 16 + 16 + 2 = 73` |

Parser wajib memeriksa panjang berkas **tepat** `190` byte, memeriksa `magic == *b"AGVR"`, dan memeriksa `format_version == 0x0001` sebelum menurunkan kunci atau melakukan dekripsi AEAD.

### 3.4. Plaintext `RecoveryBundle` (`96` Byte, `ZeroizeOnDrop`)

> [!IMPORTANT]
> Urutan byte plaintext `vault_recovery.bin` **berbeda** dari `OwnerBundle` di [`crates/atago-core/src/vault_v2/bundle.rs:53-54`](../../crates/atago-core/src/vault_v2/bundle.rs#L53-L54) (`EVID-H4-03`). `OwnerBundle` memakai `DEK_main || actor_ed25519_seed || DEK_owner`, sedangkan `RecoveryBundle` memakai `DEK_main || DEK_owner || owner_actor_ed25519_seed`. Wajib memakai struct `RecoveryBundle` (`Zeroize`, `Drop`, `ZeroizeOnDrop`, `Debug` ter-redact) yang **terpisah** agar tidak pernah tertukar.

| Offset | Ukuran | Field | Validasi pasca-dekripsi |
|---|---|---|---|
| `0..32` | `32` | `DEK_main` | Tidak boleh seluruhnya nol **`[USULAN H4-β]`** |
| `32..64` | `32` | `DEK_owner` | Tidak boleh seluruhnya nol dan wajib `!= DEK_main` (selaras `bundle.rs:76,98`) |
| `64..96` | `32` | `owner_actor_ed25519_seed` | Tidak boleh seluruhnya nol **`[USULAN H4-β]`** |
| **Total** | **`96`** | — | `32 + 32 + 32 = 96` |

### 3.5. Cek Silang `(tenant_id, device_id)` Pasca-Dekripsi (`D3`)

Karena `local_meta` di `vault.db` **tidak** menyimpan `META_KEY_TENANT_ID` (`EVID-H4-16`), cek silang identitas pasca-dekripsi `RecoveryBundle` wajib dilakukan berlapis:

1. **Verifikasi `owner_meta` di `owner_vault.db` (`EVID-H4-19`):** Membuka `owner_vault.db` dengan `DEK_owner` hasil dekripsi dan memanggil `ensure_or_verify_owner_meta` untuk memverifikasi kecocokan pasangan `(tenant_id, device_id)` dengan header `vault_recovery.bin`. Ketidakcocokan menolak pemulihan secara fail-closed (mencegah *swap* `vault_recovery.bin` lintas perangkat/tenant).
2. **Verifikasi `local_meta['device_id']` di `vault.db` (`EVID-H4-16`):** Membuka `vault.db` dengan `DEK_main` dan membandingkan `local_meta['device_id']` dengan `header.device_id`.
3. **Verifikasi tabel ber-`tenant_id` di `vault.db` (bila terisi):** Memeriksa konsistensi `tenant_id` pada tabel yang memuat kolom `tenant_id` jika memiliki baris: `tenant_preset_state` ([`crates/atago-vault-sql/src/schema.rs:192`](../../crates/atago-vault-sql/src/schema.rs#L192)), `store_roster_cache`, `parked_carts`, dan `tender_sagas`.
   - **Errata `H5-β` (`E-04`, `U-09`):** Merujuk [`party-pii-sidechannel-v1.md`](party-pii-sidechannel-v1.md), pada irisan **`H5-δ`** cek silang `tenant_id` di `RecoveryVaultDb::verify_identity` diperluas ke `local_party_pii`, `local_party_tombstones`, `pii_outbox`, dan `local_pii_verify_keys`.
4. **Verifikasi `owner_actor_id` **`[USULAN H4-β]`**:** Pada mode `ResetPinAndContinue`, pastikan `header.owner_actor_id` cocok dengan slot Owner `Active` di `VaultKeyringV2`.

---

## 4. Spesifikasi Kode Pemulihan Crockford Base32 (`D5`)

Kode pemulihan ditampilkan **sekali** saat *enroll* Owner (teks berkelompok untuk cetak/tulis tangan + QR) dan dipakai untuk membentuk ulang `recovery_secret` 32 byte tanpa bergantung pada server.

### 4.1. Encoding (32B Secret + 3B Checksum -> 56 Karakter)

- **Payload biner:** `recovery_secret(32) || checksum(3)` = `35` byte = `280` bit.
- **Perhitungan checksum 3 byte **`[USULAN H4-β]`**:**
  ```text
  checksum_full = blake3::derive_key("ATAGO_RECOVERY_CODE_CHK_V1", recovery_secret)
  checksum      = checksum_full[0..3]
  ```
- **Alfabet Crockford Base32 (32 simbol, tanpa `I`, `L`, `O`, `U`):**
  `0123456789ABCDEFGHJKMNPQRSTVWXYZ`
- **Panjang karakter:** `280 / 5 = 56` karakter tepat (tanpa *padding* `=`).
- **Pengelompokan tampilan cetak **`[USULAN H4-β]`**:** 14 kelompok × 4 karakter dipisahkan tanda hubung (`XXXX-XXXX-...-XXXX`), hanya untuk keterbacaan manusia.
- **Format QR:** `ATAGO-RCV1:<56-char>` (tepat `67` karakter bila tanpa tanda hubung; awalan versi `ATAGO-RCV1:` wajib diperiksa saat pemindaian QR).

### 4.2. Normalisasi & Aturan Penolakan Input

Saat pengguna memasukkan kode manual atau hasil pindai QR:

1. Jika input diawali `ATAGO-RCV1:` (setelah trim whitespace tepi dan uppercase), kupas prefix tersebut.
2. Buang seluruh pemisah: spasi `' '`, tab `'\t'`, CR `'\r'`, LF `'\n'`, dan tanda hubung `'-'`.
3. Konversi seluruh karakter ASCII ke huruf besar (*uppercase*).
4. Terapkan pemetaan toleransi typo visual Crockford:
   - `'O'` -> `'0'`
   - `'I'` -> `'1'`
   - `'L'` -> `'1'`
5. Validasi ketat (fail-closed):
   - Panjang hasil normalisasi **wajib** tepat `56` karakter.
   - Setiap karakter wajib berada dalam alfabet Crockford Base32 (tolak simbol lain termasuk `'U'` dan byte non-ASCII).
   - Gunakan `to_ascii_uppercase()` (khusus ASCII) lalu dekode 56 karakter (`5` bit/simbol, urutan bit **MSB-first** big-endian tanpa padding) menjadi `35` byte (`secret[32] || expected_chk[3]`).
   - Hitung ulang `actual_chk = blake3::derive_key("ATAGO_RECOVERY_CODE_CHK_V1", secret)[0..3]` dan bandingkan terhadap `expected_chk` secara waktu konstan.
   - Jika salah satu gagal -> kembalikan galat tanpa membocorkan apakah kesalahan berada di payload atau checksum.
6. **Uji wajib `H4-γ`:** Mutasi 1 karakter di setiap posisi (`0..56`) dan transposisi dua karakter bersebelahan wajib terdeteksi oleh validasi checksum (`D5`). (Catatan jujur: checksum 24-bit memiliki peluang tabrakan acak $2^{-24} \approx 1 / 16{,}78\text{ juta}$; perlindungan akhir tetap tag Poly1305 128-bit saat membuka `vault_recovery.bin`.)

---

## 5. Spesifikasi Biner `vault_wipe_state.bin` (`AGWS`, `D4`)

`vault_meta.bin` (v1: `VAULT_META_LEN = 44`, v2: `VAULT_META_V2_LEN = 46` di [`crates/atago-vault-store/src/constants.rs:51,57`](../../crates/atago-vault-store/src/constants.rs#L51-L57)) memakai `compute_meta_tag` BLAKE3 **tanpa kunci rahasia** (`EVID-H4-12`). Oleh sebab itu, status wipe **dilarang** disimpan di `vault_meta.bin`. Status wipe disimpan di berkas mandiri **`vault_wipe_state.bin`** yang di-MAC dengan kunci turunan `device_bound_secret`.

### 5.1. Derivasi Kunci MAC **`[USULAN H4-β]`**

```text
wipe_mac_key = blake3::derive_key("ATAGO_WIPE_STATE_MAC_V1:", device_bound_secret)
```

Verifikasi MAC memakai perbandingan waktu konstan (`blake3::Hash` equality, mengikuti `verify_mac_ct` di `crates/atago-core/src/vault_v2/aad.rs:45-53`).

### 5.2. Tata Letak Biner `vault_wipe_state.bin` (Total `71` Byte) **`[USULAN H4-β]`**

Seluruh integer wire big-endian.

| Offset | Ukuran | Field | Nilai / Keterangan |
|---|---|---|---|
| `0..4` | `4` | `magic` | `*b"AGWS"` |
| `4..6` | `2` | `format_version` | `u16` big-endian; `0x0001` |
| `6..22` | `16` | `tenant_id` | UUID/ID tenant (16 byte) |
| `22..38` | `16` | `device_id` | UUID/ID perangkat (16 byte) |
| `38..39` | `1` | `wipe_state` | `0 = None`, `1 = RecoveryDrainOnly`, `2 = ReEnrollRequired` |
| `39..71` | `32` | `mac` | `blake3::keyed_hash(&wipe_mac_key, &buf[0..39])` |
| **Total** | **`71`** | — | `4 + 2 + 16 + 16 + 1 + 32 = 71` |

Konstanta yang diusulkan **`[USULAN H4-β]`**: `VAULT_WIPE_STATE_FILE_NAME = "vault_wipe_state.bin"`, `WIPE_STATE_MAGIC = *b"AGWS"`, `WIPE_STATE_VERSION = 0x0001`, `WIPE_STATE_FILE_LEN = 71`.

### 5.3. Penyimpanan Atomik & Mode Berkas

Mengikuti pola `FileKeyringV2Store` (`EVID-H4-14`):
- Tulis lewat `write_atomic_durable_with_retry` di [`crates/atago-vault-store/src/atomic_io.rs:125`](../../crates/atago-vault-store/src/atomic_io.rs#L125) (`create_new -> write_all -> sync_all -> rename -> sync_parent_dir`).
- Izin berkas Unix: `FILE_MODE_UNIX = 0o600` ([`crates/atago-vault-store/src/constants.rs:35`](../../crates/atago-vault-store/src/constants.rs#L35), `atomic_io.rs:31`).
- Penghapusan aman (untuk `VaultKeyringV2` pada `WipeAfter(10)`): `overwrite_zeros -> sync_all -> remove_file -> sync_parent_dir`.

### 5.4. Matriks Perilaku (Fail-Closed)

| Kondisi `device_bound_secret` | Kondisi `vault_wipe_state.bin` | Kondisi `VaultKeyringV2` | Kondisi `vault_recovery.bin` | Mode yang Diizinkan / Status |
|---|---|---|---|---|
| **Ada** | Tidak ada (`None`) | Ada, MAC sah, slot Owner `Active` | Ada | Normal / boleh `ResetPinAndContinue` bila lupa PIN |
| **Ada** | `None` (`0`) | Ada, MAC sah, slot Owner `Active` | Ada | Normal / boleh `ResetPinAndContinue` bila lupa PIN |
| **Ada** | `RecoveryDrainOnly` (`1`), MAC sah | Apa pun (jika masih ada akibat crash, segera shred) | Ada | **Wajib `RecoveryDrainOnly`** (blokir `ResetPinAndContinue`) |
| **Ada** | `ReEnrollRequired` (`2`), MAC sah | Apa pun | Ada/opsional | **Wajib `ReEnrollRequired`** (satu arah; blokir tanda tangan & tulis baru; rollback `2 -> 1` juga dicegah oleh hilangnya `mldsa65_seed_blob` di `vault.db`) |
| **Ada** | Rusak / gagal MAC / `tenant_id`/`device_id` tak cocok | Apa pun | Ada | **Fail-closed -> `RecoveryDrainOnly`** (anggap sudah ter-wipe/diubah) |
| **Ada** | Tidak ada | Tidak ada, tapi `vault.db` / `vault_recovery.bin` ada | Ada | **Fail-closed -> `RecoveryDrainOnly`** (`EVID-H4-13`: bedakan dari `NotProvisioned`) |
| **Absen** (keystore OS ter-reset) | Tidak ada / gagal MAC | Tidak ada / gagal MAC | Ada | **Wajib `RecoveryDrainOnly`** (buka `vault_recovery.bin` tanpa `device_bound_secret`) |
| **Ada** | Tidak ada / `None` (`0`) | Ada, MAC sah, slot Owner `Active` | Tidak ada (`BackoffOnly` / `HighValue`) | Normal tanpa `vault_recovery.bin` (wajib tetap tolak `vault_recovery.bin` pada `HighValue`) |
| **Ada** | Rusak / gagal MAC / ID tak cocok | Apa pun | Tidak ada (`HighValue` / tanpa recovery) | **Fail-closed `WipedLocked`** (tolak login & tolak drain tanpa berkas recovery) |
| **Absen** atau **Ada** | Tidak ada | Tidak ada | Tidak ada (`vault.db` juga tidak ada) | `NotProvisioned` (perangkat baru belum *enroll*) |

---

## 6. Mesin Status Pemulihan (`WipeAfter(10)`, `ResetPinAndContinue`, `RecoveryDrainOnly`, `ReEnrollRequired`)

### 6.1. Diagram Alur Mesin Status

```text
                        [Active / Locked]
                          (wipe_state = None)
                           /      |       \
         Owner lupa PIN   /       |        \   device_failed_count >= 10
       (keyring & OS OK) /        |         \  (non-HighValue + RecoveryRegistration)
                        v         |          v
             [ResetPinAndContinue]|   [WipeAfter(10) sequence]
             - buka vault_recovery|   - write-ahead vault_wipe_state.bin = RecoveryDrainOnly (1)
             - zeroize seed stlh  |   - shred VaultKeyringV2
               bangun ulang slot  |   - JAGA vault.db, owner_vault.db, vault_recovery.bin
             - probe_cashiers_    |   - JANGAN panggil SessionLockReason::PinWipe
               constant_work()    |          |
             - record_attempt_    |          |     [OS Keystore reset /
               success() (Owner + |          |      MAC wipe_state gagal]
               device global)     |          |          /
                        |         |          v         v
                        v         |     [RecoveryDrainOnly]
                  [Active/Normal] |     - buka vault_recovery.bin (RK bebas device_secret)
                                  |     - cek silang (tenant_id, device_id)
                                  |     - zeroize owner_actor_ed25519_seed di RAM
                                  |     - BEGIN IMMEDIATE purge vault.db:
                                  |         baca PurgedExternalTenderWarning (Zero-HPP)
                                  |         DELETE mldsa65_seed_blob, parked_carts, tender_sagas
                                  |         (local_events & sync_outbox utuh)
                                  |     - hanya kirim outbox (PENDING/SENT) ke server/LAN
                                  |          |
                                  |          | is_outbox_drained (PENDING == 0 && SENT == 0)
                                  |          v
                                  |     [ReEnrollRequired]  (GERBANG SATU ARAH)
                                  |     - tulis wipe_state = ReEnrollRequired (2) (bila secret ada)
                                  |     - blokir tanda tangan & penulisan event baru permanen
                                  |     - laporkan unrecoverable_needs_recovery_count (jujur)
                                  |     - wajib re-enroll perangkat baru via Jalur B
```

### 6.2. `WipeAfter(10)` vs `SessionLockReason::PinWipe` (`D10`, `EVID-H4-21`)

- Kebijakan `WipeAfter(10)` hanya aktif pada tenant non-`HighValue` bila `RecoveryRegistration::is_registered()` mengembalikan `true` (`EVID-H4-05`, `EVID-H4-06`).
- Pemicu: `device_failed_count >= WIPE_THRESHOLD_STANDARD_RECOVERY` (`10`, `EVID-H4-04`). Gagal ke-1..9 tetap terkena jadwal backoff/anti-spray eksisting (`EVID-H4-07`).
- **Larangan keras:** Cabang `WipeAfter(10)` **dilarang** memakai `SessionLockReason::PinWipe`, karena di [`crates/atago-client-engine/src/engine_core.rs:2359-2362`](../../crates/atago-client-engine/src/engine_core.rs#L2359-L2362) `PinWipe` memanggil `best_effort_remove_owner_vault_files(&owner_path)` yang menghapus `owner_vault.db` beserta sidecar `-wal`/`-shm`/`-journal` (`EVID-H4-21`).
- **Varian baru (`[USULAN H4-β]` — disetujui):**
  - `SessionLockReason::RecoveryWipe`: membersihkan rahasia di RAM (dan mengunci/menutup `neuro_host` via `on_session_locked_or_wipe` tanpa menghapus `vault.db`, `owner_vault.db`, maupun `vault_recovery.bin`).
  - `VaultUiStatus::RecoveryDrainOnly` dan `VaultUiStatus::ReEnrollRequired` (aditif di `crates/atago-client-engine/src/types.rs:346-352`, `EVID-H4-23`).
- Pada `WipeAfter(10)`, sistem melakukan **write-ahead** `vault_wipe_state.bin` dengan `wipe_state = RecoveryDrainOnly (1)` secara atomik (`fsync`) **lebih dulu**, baru kemudian memanggil `execute_wipe_sequence` untuk menghapus `VaultKeyringV2` secara aman. `pin_state.bin` dipertahankan sebagaimana perilaku eksisting (`EVID-H4-09`).

### 6.3. `ResetPinAndContinue` (`D10`)

Hanya diizinkan bila `wipe_state == None`, `device_bound_secret` utuh, dan `KeySlot` Owner berstatus `Active` dengan MAC `VaultKeyringV2` valid:

1. Dekripsi `vault_recovery.bin` -> `RecoveryBundle` (`ZeroizeOnDrop`).
2. Lakukan cek silang `(tenant_id, device_id)` (Bagian 3.5) dan pastikan `header.owner_actor_id` cocok dengan slot Owner aktif.
3. **Cegah bypass aturan beda PIN `H3`:** Uji kandidat `new_owner_pin` memakai `probe_cashiers_constant_work` (`crates/atago-core/src/vault_v2/keyring_ops.rs:151-183,192-243`, `EVID-H4-10`) tanpa *early exit* dan **tanpa** menaikkan counter gagal Kasir. Jika cocok dengan salah satu slot Kasir aktif, tolak dengan galat PIN harus berbeda.
4. Validasi `new_owner_pin >= MIN_VAULT_PIN_LEN`, bangkitkan `salt` (16B) & `nonce` (24B) baru via `EntropyPort`, bangun ulang `KeySlot` Owner dengan `new_owner_pin` + `owner_actor_ed25519_seed` hasil dekripsi sambil mempertahankan seluruh `KeySlot` Kasir eksisting, naikkan `generation` (`saturating_add(1)`), dan simpan `VaultKeyringV2` secara atomik.
5. Panggil `record_attempt_success` (`crates/atago-core/src/vault_v2/pin_machine.rs:184-190`, `EVID-H4-08`) untuk mereset hanya counter/timer Owner serta `device_failed_count = 0` dan `device_timer = BackoffTimer::inactive()` (mempertahankan counter/timer Kasir dan `owner_pin_change_timer`).
6. `RecoveryBundle` otomatis di-*zeroize* saat keluar dari scope.

### 6.4. Purge Atomik `RecoveryDrainOnly` & `PurgedExternalTenderWarning` (`D6`, `D7`)

Sebelum UI atau worker sync membaca antrean pasca-dekripsi `vault_recovery.bin` pada mode `RecoveryDrainOnly`:

1. Segera *zeroize* `owner_actor_ed25519_seed` di RAM (dilarang menandatangani event baru).
2. Jalankan **1 transaksi atomik `BEGIN IMMEDIATE`** di `vault.db` (`EVID-H4-17`, tidak ada trigger `NO_DELETE` pada tabel sasaran):
   - **Langkah A (baca sebelum hapus):** Baca hanya baris `tender_sagas` **non-terminal** (`WHERE status NOT IN ('SEALED', 'ABORTED_COMPENSATED') AND (captured_external_legs > 0 OR pending_external_legs > 0 OR status = 'COMPENSATING_REQUIRED')` — `EVID-H4-18`) untuk menyusun **`PurgedExternalTenderWarning`** (Zero-HPP, bebas field biaya modal dan bebas *false positive* dari transaksi selesai).
   - **Langkah B (hapus):**
     - `DELETE FROM local_meta WHERE key = 'mldsa65_seed_blob';` (`EVID-H4-16`)
     - `DELETE FROM parked_carts;`
     - `DELETE FROM tender_sagas;`
   - **Langkah C (jaga utuh):** `local_events` (dilindungi trigger `prevent_event_update` & `prevent_event_delete`), `sync_outbox`, serta kunci `local_meta` selain `mldsa65_seed_blob` (`device_id`, `device_head`, `last_local_occurred_at`, metadata proteksi) **dibiarkan utuh byte-per-byte**.
   - **Commit** transaksi. Bila gagal di tengah, seluruh perubahan di-rollback dan mesin tetap tertutup (fail-closed).
3. **Skema `PurgedExternalTenderWarning` (Zero-HPP) `[USULAN H4-β]`:**
   - `saga_id: [u8; 16]` (`BLOB(16)` pada skema `tender_sagas`),
   - `owner_actor_id: [u8; 16]`,
   - `status: TenderSagaStatus` (nilai DB `'DRAFT_CART'`, `'COLLECTING_TENDERS'`, `'READY_TO_SEAL'`, atau `'COMPENSATING_REQUIRED'`; baris terminal `'SEALED'`/`'ABORTED_COMPENSATED'` tidak ikut memicu peringatan),
   - `net_payable_minor: i64`,
   - `captured_external_leg_count: usize`,
   - `pending_external_leg_count: usize`.
4. **Status Drain (`D7`, `EVID-H4-20`):**
   - `is_outbox_drained = (pending_count == 0 && sent_count == 0)` (`status IN (0, 1)`).
   - Baris berstatus `NeedsRecovery` (`status = 5`) **tidak** menghalangi `is_outbox_drained`, tetapi wajib dilaporkan secara terpisah lewat field **`unrecoverable_needs_recovery_count: usize`** sebagai batas jujur bahwa baris tersebut tidak dapat di-drain otomatis.
   - **Errata `H5-β` (`E-04`, `U-09`):** Merujuk [`party-pii-sidechannel-v1.md`](party-pii-sidechannel-v1.md), saat `RecoveryDrainOnly` tabel `local_party_pii` ikut di-purge atomik, `local_party_tombstones` dan `local_pii_verify_keys` dipertahankan, dan `pii_outbox` di-drain secara `upload_only` tanpa menghalangi transisi ke `ReEnrollRequired`.

### 6.5. Gerbang Satu Arah `ReEnrollRequired` (`D11`)

- Begitu purge atomik tuntas **dan** `is_outbox_drained == true`, status berpindah **permanen dan satu arah** ke `ReEnrollRequired`.
- Jika `device_bound_secret` masih tersedia, tulis `vault_wipe_state.bin` dengan `wipe_state = ReEnrollRequired (2)` secara atomik.
- Di runtime maupun typestate, `ReEnrollRequired` melarang keras penandatanganan event baru, penulisan `local_events` baru, maupun pengembalian ke `Active` atau `ResetPinAndContinue`. Satu-satunya jalan lanjut adalah *re-enroll* perangkat baru via Jalur B.

---

## 7. Peringatan `SYNC_OVERDUE` (`D8`, `D9`)

### 7.1. Konfigurasi `EngineRuntimeConfig.offline_policy`

Tambahkan field **`offline_policy: OfflinePolicy`** pada `EngineRuntimeConfig` di [`crates/atago-client-engine/src/types.rs:141-159`](../../crates/atago-client-engine/src/types.rs#L141-L159) (`EVID-H4-22`):

- **Nilai baku:** `OfflinePolicy::default()` -> `max_normal_age_micros = 24 jam` (`86_400_000_000` µs), `rollback_tolerance_micros = 60 detik` (`60_000_000` µs).
- **Batas validasi:**
  - `max_normal_age_micros`: `15 menit ..= 7 hari` (`900_000_000 ..= 604_800_000_000` µs).
  - `rollback_tolerance_micros`: `0 ..= 15 menit` (`0 ..= 900_000_000` µs).
- Tidak mengubah format wire Jalur A.

### 7.2. Perhitungan `now_us` & Usia Integer-Only

- Ambil `last_local_occurred_at_us` dari `local_meta['last_local_occurred_at']` (`EVID-H4-16`).
- Hitung:
  ```text
  now_us = max(local_wall_clock_us, last_local_occurred_at_us)
  age_us = (now_us as i128 - event_created_at_us as i128).max(0) as u128
  ```
- Perbandingan ambang **wajib integer-only** (`u128`, `0` float):
  ```text
  tercapai_persen(pct) := age_us.saturating_mul(100) >= window_us.saturating_mul(pct)
  ```
- Jendela per kategori `TimePolicy` (`ADR-0176 D3d`):
  - `StrictLww` (mutasi katalog/harga eksisting): `15 menit` (`900_000_000` µs).
  - `OfflinePos` (penjualan & `quick_sku_create`): `offline_policy.max_normal_age_micros` (baku `24 jam`).

### 7.3. Kueri Early-Exit `idx_local_events_created_at`

Memanfaatkan indeks `idx_local_events_created_at` pada `local_events.created_at` (`EVID-H4-20`):

- Pindai baris `local_events` yang terhubung dengan `sync_outbox` berstatus `PENDING (0)` atau `SENT (1)` berurut `created_at ASC`.
- Begitu event tertua untuk **masing-masing** kategori (`StrictLww` dan `OfflinePos`) ditemukan, hentikan pemindaian (*early-exit*) — tidak perlu memindai seluruh antrean.
- Dekode header/tipe `local_events.cbor` untuk menentukan `TimePolicy`; bila salah satu kategori belum memiliki baris `PENDING`/`SENT`, pemindaian berlanjut hingga akhir antrean aktif (terbatas oleh ukuran antrean belum terkirim lokal).
- Evaluasi rasio maksimum dari kedua kategori tersebut untuk menentukan tingkat banner.

### 7.4. Ambang Banner & Teks Bahasa Indonesia Netral (`D9`)

Ditempatkan di atas pola [`crates/atago-client-engine/src/diagnostics.rs:9-47`](../../crates/atago-client-engine/src/diagnostics.rs#L9-L47) (`EVID-H4-24`). **Sifat: non-blocking** (tidak pernah memblokir transaksi penjualan kasir) dan **Zero-HPP**.

| Ambang | Tingkat (`[USULAN H4-β]`) | `notify_owner_recommended` | Judul & Pesan Bahasa Indonesia Netral (`[USULAN H4-β]`) |
|---|---|---|---|
| `>= 50%` dan `< 80%` | `Warning` (kuning) | `false` | Judul: *"Sinkronisasi disarankan"* — Pesan: *"Sebagian catatan belum terkirim. Sambungkan internet atau sinkronkan lewat LAN saat sempat."* |
| `>= 80%` dan `< 100%` | `Urgent` (merah) | `true` | Judul: *"Sinkronisasi segera diperlukan"* — Pesan: *"Catatan transaksi mendekati batas waktu tunggu. Mohon sambungkan internet atau beri tahu pemilik toko."* |
| `>= 100%` | `Overdue` (merah + info karantina) | `true` | Judul: *"Batas waktu sinkronisasi terlewati"* — Pesan: *"Catatan tidak hilang dan tetap tersimpan. Saat terkirim nanti, catatan akan menunggu peninjauan pemilik toko."* |

- Varian baru yang diusulkan di `diagnostics.rs` **`[USULAN H4-β]`**: `OperationalAlertKind::SyncOverdue` dan `RecoveryActionKind::SyncNow` (sudah ada di `diagnostics.rs:23`), serta struct `SyncOverdueStatus { severity, notify_owner_recommended, oldest_strict_lww_age_us, oldest_offline_pos_age_us }`.
- **Integrasi `R2` (`H4-η`):** Saat memetakan `SyncOverdueStatus` ke `OperationalAlertCounts` / `AppViewState` dan `atago-ffi`, wajib lulus kembali `h3_owner_vault_r2_guard` dan `h3_vault_db_r2_dump_probe` (`0` pelanggaran atas 38 token: `7` alpha + `23` beta + `8` H3).
- **Penundaan LAN:** Pesan wire LAN untuk meneruskan notifikasi `notify_owner_recommended` ke sesi Owner ditunda ke irisan **`12B-5gamma`** (`D9`).

---

## 8. Transport & Batas Jujur Pasca-Reset Keystore OS

Berdasarkan temuan `A.7`, `EVID-H4-16`, dan `EVID-H4-20` pada Annex A:

1. **Dekripsi `vault_recovery.bin` tetap berhasil:** Karena berkas ini bebas `device_bound_secret`, reset keystore OS tidak menghalangi dekripsi `RecoveryBundle` selama `vault_recovery.bin`, `vault.db`, `owner_vault.db`, dan kode pemulihan tersedia. Hilangnya `device_bound_secret` justru memicu mode wajib `RecoveryDrainOnly` secara otomatis.
2. **Drain via Jalur A (`/v1/sync/ingest`, `/v1/sync/status`):** Berdasarkan `wire_client.rs:94-135,149-182,374` dan `spki_tls.rs:202-230` (`build_strict_tls13_connector`), `JalurASyncClient` saat ini memakai TLS 1.3 SPKI-pinned + `Authorization: Bearer <bearer_session_id>` + `x-tenant-id` + `x-device-id`, **tanpa** sertifikat klien mTLS dan **tanpa** memanggil `DeviceSignerPort` per permintaan.
   - **Kondisi berhasil:** Drain Jalur A tetap berjalan selama `bearer_session_id` masih valid dan opsi server `client_mtls` tidak diaktifkan dengan sertifikat terikat keystore OS.
   - **Batas jujur:** Apabila `client_mtls` server diaktifkan (`cli.rs:144`, `tls_server.rs:332`) dengan kunci yang hilang bersama keystore OS, **atau** `bearer_session_id` telah kedaluwarsa, drain online Jalur A akan terhalang sampai perangkat di-*re-enroll*.
3. **Drain via LAN `12A` (`mTLS 1.3`):** `lan_transport.rs:977` memakai `SslConnector::builder(SslMethod::tls_client())` untuk mTLS perangkat. Jika kunci/sertifikat perangkat di keystore OS ikut hilang saat reset, handshake LAN `12A` gagal dan tidak dapat dipakai untuk drain. Sebaliknya, pada `WipeAfter(10)` (keystore OS masih utuh), identitas TLS perangkat tetap utuh.
4. **Baris `NeedsRecovery` (`status = 5`):** Tidak dapat ditandatangani ulang karena `mldsa65_seed_blob` dan `owner_actor_ed25519_seed` telah dihapus/di-*zeroize* pada `RecoveryDrainOnly`. Jumlahnya dilaporkan secara transparan melalui `unrecoverable_needs_recovery_count` (`D7`).
5. **Batas fungsi `vault_recovery.bin`:** Hanya memulihkan data lokal pada **perangkat yang sama**, bukan cadangan cloud untuk HP hilang/rusak fisik (`P6` *Phone Rescue*).

---

## 9. Strategi Vektor Emas `vault_recovery_golden.rs` & Pemetaan ke `SAD §9.1`

1. **Pencegahan tabrakan penamaan (`EVID-H4-29`):** Baris `43` pada `scripts/secrets_allowlist.txt` sudah dipakai oleh `crates/atago-core/tests/vector_seal_006/mod.rs` (hash segel uji, bukan `vault_recovery.bin`). Oleh karena itu, berkas uji Vektor Emas `H4` **tidak** menimpa `vector_seal_006`, melainkan memakai nama:
   - `crates/atago-core/tests/vault_recovery_golden.rs`
   - `crates/atago-core/tests/vault_recovery_data.rs`
   (mengikuti pola `VE-005` `vault_blob_golden.rs`, `EVID-H4-28`). Pembeda penomoran ini dicatat pula pada pembaruan `SAD §9.1` saat penutupan `H4`.
2. **Strategi `0 diff` pada `scripts/**` (`D12`, `EVID-H4-30`):** Dipilih **opsi (a)**: seluruh input deterministik dan byte expected (`[u8; 32]` untuk kunci/secret, `[u8; 24]` untuk nonce, `[u8; 73]` untuk AAD, `[u8; 96]` untuk `RecoveryBundle`, dan `[u8; 190]` untuk `vault_recovery.bin`) ditulis sebagai array byte Rust (`[u8; N]` / `std::array::from_fn`) tanpa string hex 64-karakter. Dengan demikian `scripts/secrets_allowlist.txt` dan seluruh `scripts/*.sh` tetap `0 diff` dan `gates.sh` tetap `13` gerbang.
3. **Verifikasi independen (`H4-γ`):** Sebelum membekukan `vault_recovery_data.rs`, jalankan skrip Python independen (disimpan di scratch/tidak dikomit ke `scripts/`) yang menurunkan `RK`, menyusun AAD 73B, mengenkripsi `RecoveryBundle` 96B dengan `XChaCha20-Poly1305`, memverifikasi total 190B, dan mencocokkan byte-demi-byte terhadap output Rust serta uji Crockford Base32 56 karakter.

---

## 10. Rencana Irisan Implementasi (`H4-γ` s.d. Penutupan `ADR-0180`) & Kriteria Selesai (`DoD`)

Setiap irisan mengikuti siklus disiplin `CLAUDE.md` dan wajib lulus `./scripts/gates.sh` (`13/13`, `0 diff` pada `scripts/**`).

| Irisan | Cakupan Crate / Berkas | Isi & Uji Wajib |
|---|---|---|
| **`H4-γ`** | `atago-core` (`vault_recovery*`, `wipe_state*`) | `RecoveryBundle` (`ZeroizeOnDrop`), `wrap`/`unwrap` `AGVR` 190B & AAD 73B (tanpa `getrandom`), Crockford Base32 56-char + normalisasi + uji typo 1-karakter/transposisi, format/MAC `AGWS` 71B, `vault_recovery_golden.rs` + `vault_recovery_data.rs` (opsi array byte `D12`) + verifikasi skrip Python independen. |
| **`H4-δ`** | `atago-vault-store` | `FileRecoveryStore` (`vault_recovery.bin`) & `FileWipeStateStore` (`vault_wipe_state.bin`) memakai `write_atomic_durable_with_retry` (`FILE_MODE_UNIX = 0o600`), uji fault-injection gagal tulis/sync/rename & uji MAC rusak. |
| **`H4-ε`** | `atago-core::vault_v2` | Implementasi `RecoveryRegistration` nyata (mengganti `NoRecoveryRegistered`), cabang `WipeAfter(10)` pada `pin_gate.rs` (tanpa hapus `vault.db`/`owner_vault.db`/`vault_recovery.bin`), tolak `vault_recovery.bin` pada `HighValue`, serta alur murni `ResetPinAndContinue` (`probe_cashiers_constant_work` + `record_attempt_success`). |
| **`H4-ζ`** | `atago-vault-sql` | Transaksi `BEGIN IMMEDIATE` purge `RecoveryDrainOnly` (`mldsa65_seed_blob`, `parked_carts`, `tender_sagas`) + `PurgedExternalTenderWarning` (Zero-HPP), cek silang `(tenant_id, device_id)` via `local_meta['device_id']` + tabel ber-`tenant_id`, hitung `is_outbox_drained` (`PENDING == 0 && SENT == 0`) & `unrecoverable_needs_recovery_count`, serta kueri early-exit `SYNC_OVERDUE` (`idx_local_events_created_at`). |
| **`H4-η`** | `atago-client-engine`, `atago-ffi`, `atago-agent`, `atago-sim` | `EngineRuntimeConfig.offline_policy`, pemisahan `SessionLockReason::RecoveryWipe` dari `PinWipe`, `VaultUiStatus::{RecoveryDrainOnly, ReEnrollRequired}` (gerbang satu arah `D11`), banner `SYNC_OVERDUE` (`50%`/`80%`/`100%` + `notify_owner_recommended`) di `diagnostics.rs`, pemetaan FFI/agent bebas 38 token `R2`, dan skenario `atago-sim` (lupa PIN, `WipeAfter(10)`, reset keystore OS, `SYNC_OVERDUE`, `HighValue` bebas recovery). |
| **`H4-θ`** | Dokumen penutupan | Ratifikasi **`ADR-0180`** (mencatat `vault_wipe_state.bin` `AGWS` menggantikan penempatan `wipe_state` di `vault_meta.bin` pada `ADR-0176 D3c`), sinkronisasi `docs/SAD-v0.5.1.md` (`§9.1` pembeda `vector_seal_006` vs `vault_recovery_golden.rs`, batas jujur transport), `ROADMAP.md`, dan `CLAUDE.md`. |

### Kriteria Selesai (`DoD`) Fase `H4` — **SELESAI (`ADR-0180`, `13/13` gerbang)**
- [x] Seluruh irisan `H4-α` (`2140ac1`), `H4-β` (`648949e`), `H4-γ` (`fb52a8d`), `H4-δ` (`8f94ced`), `H4-ε` (`cbeb8ff`), `H4-ζ` (`c05091b`), `H4-η1` (`b9dfb16`), dan `H4-η2` (`8013a1a`) lulus dan dikomit bersih; ditutup oleh **`H4-θ`** (`ADR-0180`).
- [x] `./scripts/gates.sh` lulus **13/13** (`OK gates`) dengan `0 diff` pada `scripts/**`.
- [x] Uji `h3_owner_vault_r2_guard` dan `h3_vault_db_r2_dump_probe` tetap hijau (`0` pelanggaran 38 token `R2`).
- [x] `atago-core` tetap bebas `getrandom`, `0` `unsafe`, `0` float, `0` `#[allow]` baru, dan `PinPromptPurpose` tetap tepat 3 varian.
- [x] `vault_recovery.bin` (`vault_recovery_golden.rs`) terverifikasi dan Vektor Emas `001`–`005` tidak berubah.
