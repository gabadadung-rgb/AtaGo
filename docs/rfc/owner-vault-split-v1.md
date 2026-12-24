# RFC: Pemisahan Fisik owner_vault.db dan Penegakan Zero-HPP Klien (owner-vault-split-v1)

- **Status:** Diimplementasikan & Diratifikasi (`ADR-0179`, `H3-alpha`..`H3-eta`: `1eae49f`, `0222be7`, `95045c1`, `1bb3143`, `dcfcd6e`, `1431040`, `f9222c5`, `2178c63`)
- **Tanggal:** 2026-12-20
- **Basis commit:** `1eae49f` (`main`, di atas `edaafbb`)
- **Acuan:** ADR-0176 Rev.3 (D4, R2), ADR-0178 (Q5-3, D-1, D-2), SAD v0.5.1 (§4, §6.1, §8.2), Annex A ([owner-vault-split-v1-annex-a-inventory.md](owner-vault-split-v1-annex-a-inventory.md))
- **Konvensi Status Simbol:** Simbol **eksisting** dirujuk dengan `path:baris` terverifikasi pada commit `1eae49f`. Simbol **target H3** ditandai secara eksplisit sebagai *(target H3)* sehingga batas antara implementasi saat ini dan kontrak baru tetap tegas.

---

## 1. Tujuan, Non-Tujuan, dan Batas Komponen Beku

### 1.1 Tujuan `H3`
1. **Pemisahan fisik kriptografis:** Memisahkan seluruh data HPP, margin, valuasi stok, kebijakan harga modal, dan resolusi tinjauan peran Owner ke berkas SQLCipher terpisah **`owner_vault.db`** *(target H3)* terenkripsi `DEK_owner` (256-bit), sehingga **`vault.db`** milik Kasir (`DEK_main`) memuat **0 byte HPP** dan **0 tabel Owner**.
2. **Penutupan kebocoran kritis `B-5`:** Memindahkan derivasi kunci `owner_neuro_memory.db` dan kunci AEAD `owner_deferred_vlm_inbox` dari `DEK_main` (`self.key_page`) ke **`DEK_owner`** (`self.owner_dek_page`), sehingga PIN/DEK Kasir tidak pernah mampu membuka data pemasok atau nota modal Owner.
3. **Pagar sadar-nilai HPP & penegakan `R2`:** Menambahkan pagar fail-closed pada jalur perekaman lokal, ingest peer, dan keluaran LAN di `atago-vault-sql` serta probe *dump* memori `R2` (`H3-gamma`) dan perluasan penjaga sumber batas Kasir (`H3-zeta`).
4. **Isolasi antarmuka dan siklus hidup:** Menegakkan batas kompilasi `OwnerVault` / `OwnerGuardedDb` *(target H3)*, batas *idle lock* Owner 120 detik *(target H3)*, penutupan bersih 0 *sidecar*, dan penolakan fail-closed jalur Owner V1.

### 1.2 Non-Tujuan
- Tidak menambahkan jalur tulis event berbiaya offline baru (rencana `S-B` ditunda sampai ada ADR khusus jalur rantai Owner).
- Tidak menyentuh skema PostgreSQL 18, `atago-server`, `atago-admit`, atau `atago-projector`.
- Tidak menambahkan fitur unlock Owner di `atago-agent` (`PinPromptPurpose` di `crates/atago-agent/src/pin_dialog.rs:29` tetap hanya `InitialProvision`, `UnlockCashier`, dan `StepUpApproval`) maupun di `atago-ffi`.
- Tidak mengubah mekanisme *recovery* `vault_recovery.bin` (dikerjakan pada `H4`) maupun implementasi `local_party_pii` / `atago_core::pii_envelope` (dikerjakan pada `H5`).

### 1.3 Komponen Beku (WAJIB 0 diff sepanjang `H3`)
Komponen berikut **DILARANG** dimodifikasi selama seluruh irisan `H3-alpha` sampai `H3-eta`:
- `crates/atago-core/src/**` (seluruh kode inti dan definisi `DomainError`)
- `crates/atago-neuro-memory/**` (seluruh kode toko memori neuro SQLCipher)
- `docs/SAD-v0.5.1.md` §4 (kontrak byte beku)
- Fungsi murni `atago_core::admit()`, enum `Decision` / `RejectCode`, dan Vektor Emas `001`–`005`
- Kontrak wire `K2` dan `12B-*`
- `scripts/**` (jumlah `run_gate` non-fast pada `scripts/gates.sh` **WAJIB** tetap tepat `13`)
- `Cargo.toml`, `Cargo.lock`, `deny.toml`
- `db/migrations/**`
- `atago-server`, `atago-admit`, `atago-projector`, serta seluruh crate `*-sys`

**Pengecualian tunggal** di luar crate `atago-vault-sql`, `atago-client-engine`, dan `atago-sim`: penyuntingan 1 baris *doc comment* di `crates/atago-ffi/src/clock.rs:20` pada irisan `H3-zeta` (mengganti penyebutan literal `DEK_owner` agar penjaga batas R2 tidak gagal).

---

## 2. Tata Letak Berkas, Skema, dan Binding Anti-Swap (owner_meta)

### 2.1 Konstanta Kanonik Lokasi Berkas
- **Konstanta target H3:** `OWNER_VAULT_DB_FILENAME: &str = "owner_vault.db"` (didefinisikan di `atago-vault-sql` dan diekspor ulang untuk konsumen `atago-client-engine` serta referensi `H4`).
- Berkas `owner_vault.db` **WAJIB** diletakkan pada direktori aplikasi yang sama dengan `vault.db` sehingga mekanisme *Phone Rescue* dan `vault_recovery.bin` di `H4` merujuk satu konstanta tunggal tanpa *hardcode* string nama berkas.

### 2.2 Pemisahan Skema `LocalDb` (`LocalSchemaKind`)
Skema pembukaan `LocalDb` dipisahkan melalui enum target H3 **`LocalSchemaKind`**:
- **`LocalSchemaKind::MainVault` (`vault.db`, kunci `DEK_main`):**
  - Memuat seluruh tabel operasional Kasir/bersama eksisting (`local_meta`, `local_events`, `sync_outbox`, `projection_cache`, `peer_replicated_events`, `store_roster_cache`, `peer_device_heads`, `peer_known_chain_heads`, `catalog_snapshot_blob`, `parked_carts`, `tender_sagas`, `tenant_preset_state`, `provisional_skus`, `onboarding_steps`) sebagaimana dirujuk pada `crates/atago-vault-sql/src/lib.rs:141`.
  - Menambahkan tabel generik baru **`review_inbox_triggers`** *(target H3, D-2)* yang 100% bebas kolom HPP dan bebas nama tipe event sensitif (spesifikasi di Bab 8).
  - Pada akhir `H3-epsilon2`, `vault.db` **DILARANG** memuat keempat tabel Owner (`owner_snapshot_blob`, `owner_review_resolutions`, `owner_margin_policies`, `owner_audit_queue`).
- **`LocalSchemaKind::OwnerVault` (`owner_vault.db`, kunci `DEK_owner`):**
  - Memuat tabel metadata **`owner_meta`** *(target H3)* untuk *binding* anti-swap.
  - Memuat keempat tabel Owner yang dipindahkan dari `crates/atago-vault-sql/src/schema.rs`:
    1. `owner_snapshot_blob` (asal `crates/atago-vault-sql/src/schema.rs:138`)
    2. `owner_review_resolutions` beserta trigger *append-only* (asal `crates/atago-vault-sql/src/schema.rs:289`) — meskipun tidak membawa kolom HPP, tetap dipindahkan demi pemisahan peran tegas (Annex A `F-10`).
    3. `owner_margin_policies` (asal `crates/atago-vault-sql/src/schema.rs:319`)
    4. `owner_audit_queue` (asal `crates/atago-vault-sql/src/schema.rs:333`)

### 2.3 Kontrak Tabel `owner_meta` dan Anti-Swap
Tabel **`owner_meta`** *(target H3)* menggunakan pola `key TEXT PRIMARY KEY, value TEXT NOT NULL` dengan baris wajib berikut:
| Kunci | Format Nilai | Aturan |
| --- | --- | --- |
| `schema_version` | `"1"` | Wajib cocok persis dengan versi skema `OwnerVault` aktif. |
| `tenant_id` | Hex 32 karakter *lowercase* (16 byte UUID) | Diikat ke `tenant_id` sesi Owner yang membuka vault. |
| `device_id` | Hex 32 karakter *lowercase* (16 byte UUID) | Diikat ke `device_id` perangkat lokal (`local_meta`). |

Aturan fail-closed pada pembukaan `owner_vault.db`:
1. **Pembukaan berkas baru (tabel `owner_meta` kosong):** `schema_version`, `tenant_id`, dan `device_id` **WAJIB** diinisialisasi secara atomik dalam satu transaksi `BEGIN IMMEDIATE` sebelum koneksi diserahkan kepada pemanggil.
2. **Pembukaan ulang berkas eksisting:** `schema_version`, `tenant_id`, dan `device_id` **WAJIB** diverifikasi eksak. Ketidakcocokan `device_id` atau `tenant_id` (misalnya akibat berkas `owner_vault.db` disalin atau ditukar dari perangkat/tenant lain) **WAJIB** ditolak *fail-closed* menggunakan `DomainError::LocalDeviceIdMismatch` (tersedia di `crates/atago-core/src/error.rs:70`) atau `DomainError::DatabaseCorrupt` (`crates/atago-core/src/error.rs:62`).
3. Nilai metadata yang hilang, duplikat, tidak valid hex 32 karakter *lowercase*, atau memiliki `schema_version` tak dikenal **WAJIB** ditolak dengan `DomainError::DatabaseCorrupt`.

---

## 3. Hierarki Kunci, Perbaikan Kritis B-5, dan Errata Domain Ganda

### 3.1 Kunci Pembuka `owner_vault.db`
- `owner_vault.db` dibuka langsung menggunakan **`DEK_owner`** (32 byte) yang disimpan pada halaman memori terkunci terpisah **`owner_dek_page: Option<SharedLockedKeyPage<DynSecretMemoryLocker>>`** *(eksisting di `crates/atago-client-engine/src/engine_core.rs:273`)*.
- `owner_dek_page` hanya diisi saat *unlock* V2 Owner melalui `populate_owner_dek_page` (`crates/atago-client-engine/src/engine_core/vault_v2_session.rs:297`), dipanggil dari `crates/atago-client-engine/src/engine_core/vault_v2_unlock.rs:361` dan `crates/atago-client-engine/src/engine_core/vault_v2_unlock.rs:382`.
- `V2BundleSplit` (`crates/atago-client-engine/src/engine_core/vault_v2_session.rs:154`) memisahkan `dek_main`, `actor_seed`, dan `dek_owner`; `dek_owner` hanya diisi jika `expect_owner` bernilai `true`.

### 3.2 Perbaikan Kritis `B-5` (D-5): Pemisahan Derivasi Kunci Neuro & Deferred VLM
Pada commit `1eae49f`, fungsi `derive_neuro_store_master_key` (`crates/atago-client-engine/src/engine_core/neuro_host.rs:353`) dan `derive_deferred_vlm_aead_key` (`crates/atago-client-engine/src/engine_core/neuro_host.rs:364`) masih membaca `self.key_page` (`DEK_main` milik Kasir). Celah kritis `B-5` **WAJIB** ditutup pada `H3-epsilon1` dengan masukan KDF `Zeroizing<[u8; 48]> = dek (32 B) || device_id (16 B)` sebagai berikut:

| Tujuan | Domain KDF *(target H3)* | Masukan 48 byte | Konsumen |
| --- | --- | --- | --- |
| Kunci master `owner_neuro_memory.db` | `"ATAGO_NEURO_OWNER_DB_V1:"` | `DEK_owner \|\| device_id` | `OwnerMemoryStore::open_in_app_dir` |
| Kunci AEAD XChaCha20-Poly1305 `owner_deferred_vlm_inbox` | `"ATAGO_DEFERRED_VLM_OWNER_V1:"` | `DEK_owner \|\| device_id` | Enkripsi/dekripsi `sealed_payload` & `result_blob` |
| Kunci master `cashier_neuro_memory.db` | `"ATAGO_NEURO_CASHIER_DB_V1:"` | `DEK_main \|\| device_id` | `CashierMemoryStore::open_in_app_dir` |

- Derivasi `DEK_neuro_owner` dan `K_vlm_owner` **WAJIB** dieksekusi dengan `blake3::derive_key` hanya ketika `self.owner_dek_page` terisi. Bila `self.owner_dek_page` bernilai `None`, pemanggilan **WAJIB** ditolak *fail-closed* dengan `ClientEngineError::OwnerRoleRequired` (bila sesi `Cashier`) atau `ClientEngineError::VaultLocked` (bila sesi `Locked`).
- Seluruh **9 titik panggil** eksisting yang terinventaris di Annex A §A.2 **WAJIB** diperbarui agar meneruskan kunci peran yang tepat:
  1. `crates/atago-client-engine/src/engine_core/neuro_deferred_flows.rs:97` (`derive_deferred_vlm_aead_key`)
  2. `crates/atago-client-engine/src/engine_core/neuro_deferred_flows.rs:119` (`derive_neuro_store_master_key`)
  3. `crates/atago-client-engine/src/engine_core/neuro_deferred_flows.rs:147` (`derive_neuro_store_master_key`)
  4. `crates/atago-client-engine/src/engine_core/neuro_deferred_flows.rs:178` (`derive_neuro_store_master_key`)
  5. `crates/atago-client-engine/src/engine_core/neuro_deferred_flows.rs:179` (`derive_deferred_vlm_aead_key`)
  6. `crates/atago-client-engine/src/engine_core/neuro_deferred_flows.rs:209` (`derive_neuro_store_master_key`)
  7. `crates/atago-client-engine/src/engine_core/neuro_draft_flows.rs:281` (`derive_neuro_store_master_key`)
  8. `crates/atago-client-engine/src/engine_core/provisional_sku_flows.rs:53` (`derive_neuro_store_master_key`)
  9. `crates/atago-client-engine/src/engine_core/review_inbox_flows.rs:239` (`derive_neuro_store_master_key`)

### 3.3 Errata Domain Ganda & Kompatibilitas Berkas Lama
- `OwnerMemoryStore` dan `CashierMemoryStore` di `crates/atago-neuro-memory` tetap menjalankan derivasi domain internalnya sendiri (`ATAGO_NEURO_OWNER_SQLCIPHER_V1` / `ATAGO_NEURO_CASHIER_SQLCIPHER_V1`). Karena crate `crates/atago-neuro-memory` dibekukan (0 diff), errata domain ganda ini diterima secara eksplisit: isolasi kriptografis tetap utuh karena `DEK_owner` tidak pernah dapat diturunkan atau dijangkau dari sesi Kasir.
- Proses OS terisolasi `:neuro` tetap **DILARANG** menerima `DEK_owner`, `DEK_neuro_owner`, `K_vlm_owner`, maupun `LockedKeyPage`.
- **Dampak berkas lama:** berkas SQLCipher neuro (`owner_neuro_memory.db` dan `cashier_neuro_memory.db`) yang dibuat pra-`H3` dengan domain lama (`NEURO_STORE_KEY_DOMAIN` / `DEFERRED_VLM_KEY_DOMAIN` di `crates/atago-client-engine/src/engine_core/neuro_host.rs:26`) menjadi tidak terbaca. Hal ini diterima sesuai asumsi `V-1` (0 vault lapangan aktif).

---

## 4. Capability OwnerVault, OwnerGuardedDb, dan Pagar Kompilasi

### 4.1 Pemisahan Port & Wrapper di `atago-vault-sql` (D-4)
- **Trait target H3:** `OwnerVaultSessionPort` di modul baru `crates/atago-vault-sql/src/owner_vault/`, terpisah penuh dari `VaultSessionPort` milik Kasir.
- **Wrapper target H3:** `OwnerGuardedDb` di `crates/atago-vault-sql/src/owner_vault/`, membungkus koneksi SQLCipher `owner_vault.db` sehingga `crates/atago-vault-sql/src/guarded.rs` hanya menerima perubahan minimal (penambahan pagar HPP dan pengurangan wrapper tabel Owner).
- Seluruh operasi CRUD atas keempat tabel Owner (`owner_snapshot_blob`, `owner_review_resolutions`, `owner_margin_policies`, `owner_audit_queue`) **WAJIB** hanya tersedia sebagai metode pada `OwnerGuardedDb`, bukan pada `GuardedDb`.

### 4.2 Tipe Capability `OwnerVault` di `atago-client-engine`
- **Tipe target H3:** `OwnerVault` memiliki konstruktor privat / `pub(crate)` di dalam `atago-client-engine` dan **HANYA** boleh diterbitkan setelah alur `handle_unlock_owner_v2` (`crates/atago-client-engine/src/engine_core/vault_v2_unlock.rs:386`) menuntaskan secara berurutan:
  1. Verifikasi `OwnerSessionProof` atas `actor_pub` sesi aktif.
  2. Ketersediaan `DEK_owner` pada `owner_dek_page`.
  3. Pembukaan `OwnerGuardedDb` yang lulus `PRAGMA` fail-closed (Bab 6) dan verifikasi `owner_meta` (Bab 2.3).
- **`Session<Owner>`** *(target H3)* **WAJIB** membawa bukti *capability* `OwnerVault` pada konstruksinya.

### 4.3 Kontrak `compile_fail` Wajib
Suite uji kompilasi (`doctest` atau `trybuild`) **WAJIB** membuktikan tiga larangan statis berikut:
1. `Session<Cashier>` tidak memiliki metode akses HPP, `owner_margin_policies`, `owner_audit_queue`, `owner_review_resolutions`, maupun `OwnerVault`.
2. `Session<Owner>` tidak dapat dikonstruksi di luar crate tanpa *capability* `OwnerVault`.
3. Implementasi `VaultSessionPort` milik Kasir tidak dapat dipanggil untuk membuka `OwnerGuardedDb`.

---

## 5. Mesin Keadaan Siklus Hidup, Idle 120 Detik, Downgrade, dan PinWipe

### 5.1 Mesin Keadaan Sesi
Tiga keadaan utama perangkat Kelas A:
- **`Locked`:** `key_page = None`, `owner_dek_page = None`, `guard = None`, `owner_guard = None`, `active_session = None`.
- **`CashierOpen`:** hanya `DEK_main` (`key_page`), `vault.db` (`guard`), dan `cashier_neuro_memory.db` yang boleh terbuka.
- **`OwnerOpen`:** `DEK_main` + `DEK_owner` (`owner_dek_page`), `vault.db` + `owner_vault.db` (`owner_guard`), dan `owner_neuro_memory.db` terbuka.

Aturan transisi:
- `CashierOpen -> OwnerOpen` **WAJIB** melewati autentikasi penuh `UnlockOwnerVaultV2` (verifikasi PIN Owner + `device_bound_secret` + `OwnerSessionProof`); **DILARANG** melakukan *upgrade* sesi *in-place*.
- `OwnerOpen -> CashierOpen` hanya boleh lewat `apply_downgrade_to_cashier` dengan pembersihan menyeluruh artefak Owner.
- Setiap transisi keluar ke `Locked` memicu `clear_ram_session`.

### 5.2 Batas Idle Lock Owner 120 Detik (D-7)
- **Konstanta target H3:** `pub const OWNER_IDLE_LOCK_TIMEOUT_SECS: u64 = 120;` ditempatkan di `atago-client-engine` (menjaga `crates/atago-core/src/constants.rs:145` tetap 0 diff; `IDLE_LOCK_TIMEOUT_SECS = 300` tetap berlaku untuk Kasir).
- Pada `handle_unlock_owner_v2` / `open_guard_on_v2_locked_page` (`crates/atago-client-engine/src/engine_core/vault_v2_unlock.rs:210`), `V2IdleTracker::unlocked` menerima `self.config.idle_timeout_secs.min(OWNER_IDLE_LOCK_TIMEOUT_SECS)` ketika membuka sesi Owner.
- Saat *idle timeout* tercapai, mesin **WAJIB** langsung mengunci penuh ke `SessionLocked` melalui `clear_ram_session(SessionLockReason::IdleTimeout)`.

### 5.3 Urutan Wajib pada `apply_downgrade_to_cashier`
Mengacu pada `crates/atago-client-engine/src/engine_core.rs:1490`:
1. `drop` `owner_guard` (menutup koneksi `owner_vault.db` sehingga tidak ada *handle* maupun *sidecar* tersisa).
2. Tutup `owner_neuro_memory.db` melalui `self.neuro_host.on_downgrade_to_cashier()`.
3. Panggil `owner_page.zeroize_and_unlock()` pada `self.owner_dek_page.take()`.
4. Turunkan `ActiveSession::Owner(owner)` menjadi `ActiveSession::Cashier(cashier)` (yang me-*zeroize* `OwnerCostState` di RAM).
5. `tracker` idle tidak pernah diperpanjang melebihi batas aktif tanpa autentikasi ulang.

### 5.4 Urutan Wajib pada `lock_on_shift_change` & `clear_ram_session`
Mengacu pada `crates/atago-client-engine/src/engine_core.rs:2315` dan `crates/atago-client-engine/src/engine_core/vault_v2_session.rs:140`:
1. Naikkan `self.session_epoch` secara jenuh (`saturating_add(1)`).
2. `drop` `owner_guard` dan `guard` (tutup `owner_vault.db` lalu `vault.db`).
3. Panggil `zeroize_and_unlock()` pada `owner_dek_page` dan `key_page`.
4. Kosongkan `active_session`, `v2_idle_tracker`, `last_anchored_server_us`, `cart`, `intent_receipts`, `last_receipt`, `active_ppob_intent`, dan tutup `lan_registry`.
5. Panggil `self.neuro_host.on_session_locked_or_wipe(reason, self.session_epoch, &neuro_dir)`.

### 5.5 Semantik `PinWipe` (`HighValue`)
- Selain *crypto-erase* `vault_dek.blob` melalui `reconcile_wipe` (`crates/atago-vault-store/src/wipe.rs:22`) dan penghapusan berkas memori neuro via `purge_neuro_store_files_safely` (`crates/atago-client-engine/src/engine_core/neuro_host.rs:119`), pemanggilan `clear_ram_session(SessionLockReason::PinWipe)` **WAJIB** menjalankan penghapusan fisik *best-effort* atas `owner_vault.db` beserta seluruh berkas *sidecar*-nya (`owner_vault.db-wal`, `owner_vault.db-shm`, `owner_vault.db-journal`).
- Kegagalan I/O pada penghapusan *best-effort* tersebut **DILARANG** menimpa atau menyembunyikan prioritas galat `PinWipeRequired`.

---

## 6. Kebijakan PRAGMA, Zero-Sidecar, dan Higiene SQLCipher

Pada setiap pembukaan `OwnerVaultDb::open` *(target H3, berlaku sejak `H3-delta`)*, urutan `PRAGMA` berikut **WAJIB** dieksekusi dan diverifikasi *fail-closed*:

1. `PRAGMA key = "x'...'";` (menggunakan `DEK_owner` 32 byte, pola `build_pragma_key` di `crates/atago-vault-sql/src/lib.rs:125`) diikuti verifikasi baca header cipher.
2. `PRAGMA temp_store = MEMORY;` — verifikasi *readback* bernilai `2`.
3. `PRAGMA secure_delete = ON;` — verifikasi *readback* bernilai `1` agar setiap `DELETE` atau halaman bebas langsung ditimpa nol.
4. `PRAGMA journal_mode = DELETE;` — verifikasi *readback* bernilai `"delete"`. Mode `DELETE` dipilih (bukan `WAL`) karena `owner_vault.db` adalah *single-writer* berfrekuensi tulis rendah sehingga SQLite langsung menghapus berkas *rollback journal* setiap transaksi selesai dan tidak pernah membentuk berkas `-wal` maupun `-shm`, menjamin **0 berkas samping** setelah koneksi ditutup.
5. `PRAGMA auto_vacuum = INCREMENTAL;` — diterapkan untuk berkas baru sebelum pembuatan tabel pertama mengikuti pola `crates/atago-vault-sql/src/vacuum.rs:114`.
6. `PRAGMA foreign_keys = ON;` — verifikasi *readback* bernilai `1`.

Catatan batas cakupan:
- Pengaturan `PRAGMA` eksisting pada `vault.db` dan `owner_neuro_memory.db` tidak diubah pada irisan `H3` (penambahan `secure_delete` dan kebijakan checkpoint keduanya dijadwalkan pada `H5` sesuai `D-8` dan ADR-0178 `Q5-3`).
- Dampak latensi `PRAGMA secure_delete = ON` pada `owner_vault.db` dicatat untuk diukur pada perangkat fisik saat gerbang **`G-FIELD-0`**.

---

## 7. Pagar HPP Tiga Titik Sadar-Nilai dan Vektor Masuk

### 7.1 Bukti Vektor Saat Ini (`1eae49f`)
- **Penulisan klien katalog:** `encode_catalog_upsert_body` (`crates/atago-client-engine/src/engine_core.rs:2778`) dan `encode_catalog_price_body` (`crates/atago-client-engine/src/engine_core.rs:2813`) bebas dari field biaya (`cost_price_minor` maupun `payout_minor`).
- **`CatalogBase::EpochLww` / `server_tail`:** `handle_load_epoch_lww` (`crates/atago-client-engine/src/engine_core.rs:1556`) menyimpan `checkpoint` dan `server_tail` hanya di memori RAM; `rebuild_projection_with_guard` (`crates/atago-client-engine/src/engine_core.rs:2173`) memproyeksikannya ke `catalog_snapshot_blob` yang bebas data biaya (tidak memersistenkan `server_tail` mentah ke `vault.db`).
- **Vektor masuk yang terbuka:** `store_peer_event_with_clock` (`crates/atago-vault-sql/src/peer_store.rs:184`) dan `store_verified_peer_event` (`crates/atago-vault-sql/src/peer_store.rs:257`) menulis `envelope_cbor` ke `peer_replicated_events` tanpa inspeksi isi CBOR; `for_each_lan_bucket_row` (`crates/atago-vault-sql/src/lan_bucket_rows.rs:116`) membacanya kembali untuk distribusi LAN.

### 7.2 Tiga Titik Pagar Fail-Closed di `atago-vault-sql` (`H3-delta`)
Fungsi pembantu murni *(target H3)* di `atago-vault-sql` (0 diff `atago-core`) **WAJIB** dipasang pada tiga titik:
1. **Perekaman lokal (`record.rs`):** `record_signed` dan `prepare_signed_record_payload` sebelum menulis ke `local_events` / `sync_outbox`.
2. **Ingest peer (`peer_store.rs`):** `store_peer_event_with_clock` (`crates/atago-vault-sql/src/peer_store.rs:184`) dan `store_verified_peer_event` (`crates/atago-vault-sql/src/peer_store.rs:257`) sebelum menulis ke `peer_replicated_events`.
3. **Keluaran LAN (`lan_bucket_rows.rs`):** `for_each_lan_bucket_row` (`crates/atago-vault-sql/src/lan_bucket_rows.rs:116`) sebagai pertahanan berlapis sebelum bingkai dikirim ke peer Kasir.

### 7.3 Aturan Pemeriksaan CBOR Sadar-Nilai
Pada setiap titik pagar di atas, helper pemeriksaan **WAJIB**:
1. Melakukan dekode deterministik atas *envelope*/payload CBOR. Bila CBOR rusak atau tidak valid, tolak *fail-closed* (`DomainError::MalformedCbor` / `DomainError::InvalidPosPayload`).
2. Membaca kunci tipe event root (`KEY_TYPE = "type"` pada CBOR kanonik, sebelum memindai `"body"`) dan menolak *fail-closed* (`DomainError::InvalidPosPayload`) bila bernilai `"ppob_settled"`.
3. Menolak *fail-closed* bila peta CBOR mana pun di dalam payload (termasuk `catalog_item_upsert` dan `catalog_price_update` yang membawa biaya) mengandung **kunci terlarang absolut**:
   - `cost_price_minor`
   - `payout_minor`
   - `biller_cost_minor`
   - `margin_minor`
   - `avg_unit_cost_minor`
   - `cost_per_base_minor`
4. Untuk kunci **`unit_cost_minor`** dan **`line_cost_minor`**:
   - **`unit_cost_minor`:** **TERIMA** hanya bila nilainya persis `Uint(0)` pada semua jenis event (termasuk event gratis sah `stock_in_bonus` dan `consignment_stock_in` sesuai bukti produksi `validate_line_cost` di `crates/atago-core/src/stock_movement_common.rs:290`); **TOLAK** *fail-closed* (`DomainError::InvalidPosPayload`) untuk setiap nilai non-nol atau tipe bukan `Uint`.
   - **`line_cost_minor`:** **TERIMA** hanya bila nilainya persis `Uint(0)` untuk seluruh event stok dan katalog. **Errata Opsi A (pengecualian sempit anti-bypass, `H3-delta` `1bb3143`):** `line_cost_minor` bernilai `CborValue::Uint(_)` non-nol diizinkan **khusus** pada payload root dengan `type == "supplier_container_exchange"` (wire beku `12B-3H`/`12B-3I`, kasir menukar tabung LPG/galon langsung dengan sopir agen dari laci kas). Pada pengecualian ini, 6 kunci HPP absolut dan aturan `unit_cost_minor == Uint(0)` **tetap** ditolak *fail-closed*, dan pada pemindaian peta amplop luar pengecualian selalu nonaktif. Utang terstruktur **`H3-R1`**: bila kelak toko memisahkan operasional penerimaan agen ke rantai Owner (`D-1`/`S-B`), pengecualian ini ditarik kembali.

---

## 8. review_inbox_triggers, Urutan Tulis Dua Langkah, dan Rekonsiliasi resolved_by

### 8.1 Skema `review_inbox_triggers` di `vault.db` (D-2)
Untuk mempertahankan jalur tulis atomik Kasir (`Patch A2`) tanpa menempatkan tabel Owner di `vault.db`, tabel generik *(target H3)* berikut ditambahkan ke `LocalSchemaKind::MainVault`:

```sql
CREATE TABLE IF NOT EXISTS review_inbox_triggers (
    tenant_id       BLOB NOT NULL CHECK (length(tenant_id) = 16),
    queue           TEXT NOT NULL CHECK (queue IN ('QUICK_SKU', 'OVERSELL', 'SERIAL_ANOMALY')),
    item_key        BLOB NOT NULL,
    source_event_id BLOB NOT NULL CHECK (length(source_event_id) = 16),
    trigger_at      INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, queue, item_key)
);
```

- Tabel ini **100% bebas kolom HPP** dan **bebas nama tipe event**, sehingga remediasi `H2-R1` dapat mengganti event Quick SKU ke `quick_sku_create` tanpa migrasi skema tambahan.
- Penulisan baris pemicu dilakukan atomik dalam satu transaksi `BEGIN IMMEDIATE` bersama penulisan event Kasir atau baris `provisional_skus` di `vault.db`.

### 8.2 Kontrak Urutan Tulis Dua Langkah Crash-Safe
Karena `provisional_skus` berada di `vault.db` sedangkan `owner_review_resolutions` dipindahkan ke `owner_vault.db`, fungsi `record_merge_quick_sku_atomic` (`crates/atago-vault-sql/src/guarded/onboarding_impl.rs:206`) dan `owner_resolve_review_item` pada `H3-epsilon2` **WAJIB** menggunakan protokol dua langkah *crash-safe*:
1. **Langkah 1 (`vault.db`, `BEGIN IMMEDIATE`):** Selesaikan baris `provisional_skus` (perbarui `status` dan `resolved_at`), serta (untuk operasi *merge*) rekam event deaktifasi `catalog_item_upsert` ke `local_events` dan `sync_outbox`.
2. **Langkah 2 (`owner_vault.db`, `BEGIN IMMEDIATE`):** Jalankan `INSERT OR IGNORE INTO owner_review_resolutions (...)` menggunakan `owner_actor` dari sesi aktif dan nilai `resolved_at` yang identik dari Langkah 1.

### 8.3 Replay & Rekonsiliasi `resolved_by` Tanpa Mengubah `provisional_skus`
- Tabel `provisional_skus` (`crates/atago-vault-sql/src/schema.rs:212`) tetap **tidak** diberi kolom `resolved_by`.
- Jika terjadi *crash* di antara Langkah 1 dan Langkah 2, ketika Owner membuka kotak masuk (`owner_review_inbox_with`) atau mengulang operasi *merge*, mesin **WAJIB** memindai setiap baris `provisional_skus` berstatus selain `Pending` yang belum memiliki padanan di `owner_review_resolutions`, lalu menyinkronkannya secara idempoten dengan `INSERT OR IGNORE` memakai `actor_id` Owner sesi aktif dan `resolved_at` tersimpan.
- Penyandaran ke `actor_id` Owner sesi aktif aman secara matematis karena konstanta **`MAX_ACTIVE_OWNER_SLOTS: usize = 1`** (`crates/atago-core/src/vault_v2/consts.rs:31`) menjamin hanya ada satu slot Owner aktif per perangkat.

---

## 9. Putus Bersih Legacy (D-3), Pemetaan Galat Tanpa Ubah Core, dan Penolakan V1 (D-6)

### 9.1 Strategi Putus Bersih & Deteksi Fail-Closed (D-3)
- **Fase transisi aditif (`H3-delta`):** `owner_vault.db` ditambahkan berdampingan tanpa menghapus 4 tabel Owner dari skema `vault.db` agar seluruh suite uji dan gerbang tetap hijau selama transisi bertahap.
- **Fase putus bersih (akhir `H3-epsilon2`):**
  1. Hapus seluruh pernyataan `CREATE TABLE` dan trigger untuk `owner_snapshot_blob`, `owner_review_resolutions`, `owner_margin_policies`, dan `owner_audit_queue` dari skema `LocalSchemaKind::MainVault` (`vault.db`).
  2. Tambahkan pemeriksaan `sqlite_master` di `LocalDb::open` **sebelum** `apply_schema`. Jika satu saja dari keempat tabel Owner legacy masih terdeteksi di dalam `vault.db`, pembukaan **WAJIB** langsung ditolak *fail-closed* dengan **`DomainError::DatabaseCorrupt`** (`crates/atago-core/src/error.rs:62`).
- Tidak ada kode migrasi penyalinan data *runtime* dari `vault.db` ke `owner_vault.db` (sesuai asumsi `V-1`: 0 vault lapangan aktif). Pemilihan `DomainError::DatabaseCorrupt` menjaga `crates/atago-core/src/error.rs` tetap **0 diff**.

### 9.2 Penolakan Eksplisit Jalur Owner V1 (D-6)
- **Varian galat target H3:** tambahkan `ClientEngineError::OwnerVaultUnavailableV1` pada `atago-client-engine` (0 diff `atago-core`).
- Setiap penerimaan `Intent::UnlockOwnerVault` (V1) **WAJIB** segera mengembalikan `Err(ClientEngineError::OwnerVaultUnavailableV1)` tanpa membuka `vault.db`, `owner_vault.db`, maupun sesi Owner.

---

## 10. Spesifikasi Probe Dump R2 (H3-gamma) dan Perluasan Penjaga Batas Kasir (H3-zeta)

### 10.1 Probe Dump Runtime `R2` (`H3-gamma`)
Ditempatkan di `crates/atago-vault-sql/tests/h3_vault_db_r2_dump_probe/` dengan *helper* uji bersama di `crates/atago-vault-sql/tests/support/`.

Persyaratan wajib probe:
1. **100% di memori:** seluruh dekripsi dan pemindaian berlangsung di RAM (0 berkas *dump* teks-polos ke disk, selaras `CLAUDE.md §8`).
2. **Ratchet skema `sqlite_master`:** konstanta `LEGACY_OWNER_TABLES_MAX` bernilai **`4`** pada `H3-gamma` (baseline Annex A §A.8) dan **WAJIB** diturunkan menjadi **`0`** pada akhir `H3-epsilon2`.
3. **Pemindaian sentinel 4 representasi:** tanam nilai sentinel biaya (contoh: `7_654_321`) lalu pindai `vault.db` dalam empat representasi biner:
   - ASCII desimal (`"7654321"`)
   - `i64` big-endian (`7_654_321_i64.to_be_bytes()`)
   - `i64` little-endian / `rkyv` (`7_654_321_i64.to_le_bytes()`)
   - CBOR `uint` deterministik
   Kolom BLOB (`cbor`, `envelope_cbor`, `payload_cbor`, dan snapshot `rkyv`) **WAJIB** didekode sebelum pemindaian.
4. **Kontrol positif wajib:** sentinel yang sama **HARUS** terdeteksi saat memindai `owner_vault.db` menggunakan `DEK_owner` untuk membuktikan probe tidak buta.
5. **Uji berkas samping & isolasi kunci:**
   - **0** berkas `-wal`, `-shm`, atau `-journal` tersisa di samping `owner_vault.db` setelah koneksi ditutup.
   - Membuka `owner_vault.db` maupun `owner_neuro_memory.db` dengan `DEK_main` **WAJIB** gagal.
   - Bingkai keluaran LAN menuju peer Kasir bebas dari sentinel biaya.
   - Menukar berkas `owner_vault.db` antar-tenant atau antar-device ditolak oleh verifikasi `owner_meta`.

### 10.2 Perluasan Penjaga Sumber Batas Kasir `R2` (`H3-zeta`)
- Mempertahankan **7 token alpha** (`crates/atago-core/tests/fase12b5_alpha_r2_guard.rs:11`) dan **23 token beta** (`crates/atago-core/tests/fase12b5_beta_r2_guard.rs:12`).
- Menambahkan **8 token H3 baru**:
  1. `owner_vault`
  2. `OwnerVault`
  3. `OwnerGuardedDb`
  4. `OwnerVaultDb`
  5. `DEK_owner`
  6. `owner_snapshot_blob`
  7. `owner_meta`
  8. `owner_dek_page`
- Menyunting 1 baris *doc comment* di `crates/atago-ffi/src/clock.rs:20` agar tidak memuat token `DEK_owner` (karena `scan_boundary_crates` di `crates/atago-core/tests/fase12b5_beta_r2_guard.rs:54` memindai seluruh baris termasuk komentar `//`).
- Menambahkan uji **anti-drift token** antara definisi token di `atago-core/tests` dan `crates/atago-vault-sql/tests/support`, serta uji negatif bahwa `atago-agent` tidak menyediakan rute unlock Owner.

---

## 11. Peta Irisan, Strategi Migrasi Uji, dan Rollback

### 11.1 Peta Lengkap 8 Irisan `H3`
| Irisan | Status / Jenis | Berkas Utama | Bukti Penerimaan |
| --- | --- | --- | --- |
| `H3-alpha` | Selesai (`1eae49f`), dokumen | `docs/rfc/owner-vault-split-v1-annex-a-inventory.md` | Inventaris fakta A.1–A.11 & 10 masukan A.9 |
| `H3-beta` | Dokumen ini (`0` kode) | `docs/rfc/owner-vault-split-v1.md` | 12 bab normatif, validator `/tmp/h3_beta_validate.sh` HIJAU |
| `H3-gamma` | Uji probe `R2` | `crates/atago-vault-sql/tests/h3_vault_db_r2_dump_probe/`, `tests/support/` | Probe 4 representasi + kontrol positif + `LEGACY_OWNER_TABLES_MAX = 4` |
| `H3-delta` | Kode aditif | `crates/atago-vault-sql/src/owner_vault/`, `peer_store.rs`, `lan_bucket_rows.rs`, `record.rs`, `schema.rs` | `OwnerGuardedDb`, `PRAGMA` zero-sidecar, `review_inbox_triggers`, pagar HPP 3 titik, 4 tabel legacy belum dihapus |
| `H3-epsilon1` | Kode engine + migrasi uji V1 | `atago-client-engine/src/engine_core/`, 7 berkas uji V1 | Perbaikan `B-5` (9 titik panggil), `OWNER_IDLE_LOCK_TIMEOUT_SECS = 120`, `OwnerVault`, penolakan `OwnerVaultUnavailableV1` |
| `H3-epsilon2` | Putus bersih + migrasi uji vault | `schema.rs`, `lib.rs`, `onboarding_impl.rs`, 4 berkas uji vault | Protokol 2 langkah + rekonsiliasi, hapus 4 tabel legacy, cek `DatabaseCorrupt`, `LEGACY_OWNER_TABLES_MAX = 0` |
| `H3-zeta` | Penjaga batas `R2` | `crates/atago-ffi/src/clock.rs:20`, uji penjaga `R2` & anti-drift | 38 token (7 alpha + 23 beta + 8 H3), anti-drift hijau, negatif `atago-agent` hijau |
| `H3-eta` | Penutupan & ADR | `docs/adr/`, `ROADMAP.md` | Audit akhir `[K]/[T]` `H3` & `./scripts/gates.sh` `13/13` hijau di WSL asli |

### 11.2 Strategi Migrasi Uji Terdampak
- **7 berkas uji Owner V1 (`H3-epsilon1`, sesuai Annex A §A.5):**
  `fase12b5_alpha_owner_review_and_onboarding.rs`, `fase13b_beta_client_neuro.rs`, `k3_alpha_memlock_session.rs`, `patch_a_b1_regressions.rs`, `support_12b5a/mod.rs`, `typestate_zero_hpp.rs`, dan `scenario_32/neuro_e2e_flows.rs` dimigrasikan ke *helper* unlock V2 (`UnlockOwnerVaultV2`), ditambah **1 uji negatif** yang memastikan `Intent::UnlockOwnerVault` (V1) selalu mengembalikan `ClientEngineError::OwnerVaultUnavailableV1`.
- **4 berkas uji `atago-vault-sql` (`H3-epsilon2`, sesuai Annex A §A.5):**
  `fase12b5_alpha_local_tables.rs` (baris 55, 66), `fase12b5_alpha_local_resolution.rs`, `k2_beta2_cache_dict.rs`, dan `k2_alpha_snapshot.rs` dimigrasikan ke `OwnerGuardedDb` dan `owner_vault.db`.
- **Pemakai `inspect_*` (65 kemunculan / 16 berkas):** tetap memakai `inspect_query_text` / `inspect_query_blob` / `inspect_execute_sql` pada `LocalDb` untuk `vault.db`; uji yang menyasar tabel Owner dipindahkan ke helper inspeksi `OwnerGuardedDb`.

### 11.3 Strategi Rollback
- Tidak menggunakan *feature flag* Cargo tambahan.
- Setiap irisan dapat di-*rollback* bersih menggunakan `git revert` per commit:
  - `H3-delta` bersifat aditif sehingga *revert* tidak memengaruhi jalur lama.
  - Pasca-`H3-epsilon1` dan `H3-epsilon2`, perubahan format kunci neuro dan penghapusan tabel legacy hanya berdampak pada vault uji sesuai asumsi `V-1` (0 vault lapangan aktif).

---

## 12. Prasyarat Lintas Irisan (H2-R1, H4, H5, 12B-5gamma)

1. **`H2-R1` (`quick_sku_create` `OfflinePos` + Zero-HPP):** dikerjakan **sesudah `H3`** dan **sebelum `H4`** (`D-10`, selaras ADR-0178 `D-2`). Karena `review_inbox_triggers` tidak mengikat nama tipe event, `H2-R1` cukup mengganti tipe event Quick SKU tanpa migrasi skema `vault.db`.
2. **Prasyarat `D-1` (wajib dibawa ke ADR-0179):** setiap fitur mendatang (misalnya `BootstrapAndStockIn` / pencatatan *stock in* offline pada `12B-5gamma+`) yang menulis event berbiaya non-nol **DILARANG** masuk ke `vault.db` dan wajib menunggu ADR khusus jalur rantai Owner.
3. **`H4` (*Phone Rescue* & `vault_recovery.bin`):** merujuk konstanta tunggal `OWNER_VAULT_DB_FILENAME` (`"owner_vault.db"`) dan pembungkusan `DEK_owner` di samping `DEK_main` serta `owner_actor_ed25519_seed`.
4. **`H5` (PII & higiene SQLCipher):** menambahkan `PRAGMA secure_delete = ON` serta kebijakan `wal_checkpoint(TRUNCATE)` pada `vault.db` dan memisahkan `local_party_pii` (`P2`, `vault.db`) dari data sensitif Owner (`P3`, `owner_vault.db`) sesuai ADR-0178 `Q5-3`.
5. **`G-FIELD-0`:** mengukur dampak latensi nyata `PRAGMA secure_delete = ON` dan `PRAGMA journal_mode = DELETE` pada `owner_vault.db` di perangkat Android fisik sebelum pilot lapangan penuh.

---

## 13. Adendum Pemisahan Crate FFI (`ADR-0183`)

- Seluruh jalur berotoritas Pemilik pada batas FFI mobile (`UnlockOwnerVaultV2` + `OwnerSessionProof`, onboarding genesis/claim `register_store_direct`/`prepare_claim_genesis`/`commit_claim_genesis`, dan pemulihan kode Pemilik `reset_owner_pin_with_recovery`) dipisahkan ke crate khusus **`crates/atago-owner-ffi`**.
- **`crates/atago-ffi`** tetap murni batas Kasir dengan 0 token `H3` dan menolak unlock slot `RoleClass::Owner` secara *fail-closed*.
- Distribusi **1 APK** Android digabungkan melalui crate komposisi tipis `crates/atago-mobile-ffi` (`1 cdylib`) yang berbagi satu instance `ClientEngineHandle`.
