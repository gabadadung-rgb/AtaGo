# ADR-0179: Pemisahan Fisik `owner_vault.db`, Penutupan Kebocoran KDF `B-5`, & Penegakan Zero-HPP Tiga Titik (`H3`)

- **Status:** Diterima (penutup `H3`, `H3-η`)
- **Tanggal:** 2026-12-20
- **Acuan:** `docs/adr/0176-design-hardening-and-field-evidence-gates.md` (Rev. 3 — D4, R2); `docs/adr/0178-party-pii-sidechannel-and-ledger-text-hygiene.md` (`Q5-3`, `D-1`, `D-2`); `docs/SAD-v0.5.1.md` §4, §6.1, §8.2; `docs/rfc/owner-vault-split-v1.md` (`H3-β` + Errata §7.3); `docs/rfc/owner-vault-split-v1-annex-a-inventory.md` (`H3-α`).
- **Rantai bukti commit:** `1eae49f` (`H3-α`), `0222be7` (`H3-β`), `95045c1` (`H3-γ`), `1bb3143` (`H3-δ`), `dcfcd6e` (Errata §7.3), `1431040` (`H3-ε1`), `f9222c5` (`H3-ε2`), `2178c63` (`H3-ζ`).

---

## 1. Konteks

Audit fakta `H3-α` (`1eae49f`, Lampiran A — 63 bukti `EVID`) menemukan empat celah isolasi pada perangkat Klien Kelas A sebelum `H3`:

1. **Tabel Owner bercampur di `vault.db` Kasir:** empat tabel milik peran Owner (`owner_snapshot_blob`, `owner_review_resolutions`, `owner_margin_policies`, `owner_audit_queue`) masih berada di dalam `vault.db` yang terenkripsi `DEK_main` (kunci yang dapat dibuka PIN Kasir).
2. **Kebocoran kritis `B-5` pada KDF memori AI & *Deferred VLM Inbox*:** derivasi kunci `owner_neuro_memory.db` dan kunci AEAD `owner_deferred_vlm_inbox` sebelumnya masih membaca `DEK_main` (`self.key_page`) alih-alih `DEK_owner` (`self.owner_dek_page`).
3. **Vektor masuk HPP tanpa inspeksi CBOR:** jalur perekaman lokal (`record.rs`), ingest peer LAN (`peer_store.rs`), dan pembacaan bingkai LAN (`lan_bucket_rows.rs`) belum memindai muatan CBOR terhadap kunci HPP atau `ppob_settled`.
4. **Celah siklus hidup & batas antarmuka:** jalur `UnlockOwnerVault` V1 tanpa `DEK_owner` terpisah masih aktif, batas *idle lock* Owner belum diperketat ke 120 detik, serta batas sumber `atago-ffi`/`atago-agent`/`atago-wasm` belum dijaga terhadap 8 token baru `owner_vault`.

---

## 2. Keputusan Arsitektur yang Dikunci

Seluruh kontrak normatif `docs/rfc/owner-vault-split-v1.md` (`0222be7`, beserta Errata §7.3 `dcfcd6e`) dikunci dan telah diimplementasikan:

1. **Pemisahan Fisik `owner_vault.db` + Binding Anti-Swap `owner_meta` (`H3-δ` `1bb3143`):**
   - Seluruh tabel Owner (`owner_snapshot_blob`, `owner_review_resolutions`, `owner_margin_policies`, `owner_audit_queue`) dipindahkan ke berkas SQLCipher terpisah **`owner_vault.db`** di direktori yang sama dengan `vault.db`, terenkripsi eksklusif `DEK_owner` (256-bit) melalui `OwnerVaultDb` / `OwnerGuardedDb` dan trait terpisah `OwnerVaultSessionPort` (terbukti `compile_fail` bila dicoba dibuka dengan sesi Kasir).
   - Enam `PRAGMA` *fail-closed* diverifikasi *readback* pada pembukaan `owner_vault.db`: `key`, `temp_store = MEMORY (2)`, `secure_delete = ON (1)`, `journal_mode = DELETE`, `auto_vacuum = INCREMENTAL (2)`, dan `foreign_keys = ON (1)` — menjamin **0 berkas *sidecar*** (`-wal`, `-shm`, `-journal`) pasca-tutup/*Drop*.
   - Tabel `owner_meta` mengikat `(schema_version = "1", tenant_id, device_id)` secara *fail-closed* (`LocalDeviceIdMismatch` / `DatabaseCorrupt`) untuk menolak penyalinan atau pertukaran berkas antar-perangkat/tenant.
2. **Penghapusan Bersih 4 Tabel Owner dari `vault.db` & Cutover *Fail-Closed* (`H3-ε2` `f9222c5`):**
   - Keempat DDL tabel Owner beserta seluruh wrapper *legacy* di `GuardedDb` (termasuk penghapusan `guarded/owner_grosir_impl.rs`) dihapus dari `vault.db`.
   - `LocalDb::open` memindai `sqlite_master` **sebelum** `apply_schema` dan menolak *fail-closed* (`DomainError::DatabaseCorrupt`) bila masih terdapat satu pun dari 4 tabel Owner *legacy*.
   - Ratchet *dump probe* `R2` di memori (`crates/atago-vault-sql/tests/support/mod.rs`) resmi diturunkan ke **`LEGACY_OWNER_TABLES_MAX = 0`**.
3. **Pagar HPP Tiga Titik Sadar-Nilai & Errata Sempit Opsi A (`H3-δ` `1bb3143`, `dcfcd6e`):**
   - `crates/atago-vault-sql/src/hpp_guard.rs` dipasang pada 3 titik: (1) `record.rs` (`prepare_signed_record_payload`), (2) `peer_store.rs` (`validate`), dan (3) `lan_bucket_rows.rs` (`decode_row`).
   - Pagar melakukan dekode CBOR deterministik rekursif (`MAX_SCAN_DEPTH = 32`), membaca `KEY_TYPE = "type"` root lebih dulu sebelum `"body"`, menolak *fail-closed* `ppob_settled`, 6 kunci HPP absolut (`cost_price_minor`, `payout_minor`, `biller_cost_minor`, `margin_minor`, `avg_unit_cost_minor`, `cost_per_base_minor`), dan `unit_cost_minor != Uint(0)`.
   - **Errata Opsi A (pengecualian sempit anti-bypass):** `line_cost_minor` bernilai `CborValue::Uint(_)` non-nol diizinkan **khusus** pada payload root `type == "supplier_container_exchange"` (wire beku `12B-3H`/`12B-3I`, kasir membayar tukar tabung LPG/galon dari laci kas secara *offline-first*). Enam kunci HPP absolut dan aturan `unit_cost_minor == Uint(0)` tetap ditolak *fail-closed* pada event tersebut, dan pengecualian selalu nonaktif pada pemindaian peta amplop luar. Utang terstruktur **`H3-R1`**: ditarik kembali bila operasional penerimaan agen kelak dipindah ke rantai perangkat Owner (`S-B`).
4. **Penutupan Kebocoran Kritis `B-5` (KDF 48 Byte `DEK_owner || device_id`, `H3-ε1` `1431040`):**
   - Domain KDF lama dihapus dan diganti 3 domain terpisah atas input 48 byte (`dek(32) || device_id(16)`):
     - `ATAGO_NEURO_CASHIER_DB_V1:` (`DEK_main` → `cashier_neuro_memory.db`),
     - `ATAGO_NEURO_OWNER_DB_V1:` (`DEK_owner` → `owner_neuro_memory.db`),
     - `ATAGO_DEFERRED_VLM_OWNER_V1:` (`DEK_owner` → AEAD `XChaCha20-Poly1305` *Deferred VLM Inbox*).
   - Terverifikasi secara kriptografis: kunci turunan `DEK_main` gagal membuka `owner_neuro_memory.db` maupun segel *Deferred VLM Inbox*.
5. **Capability `OwnerVault`, *Idle Lock* Owner 120 Detik, & Penolakan Owner V1 (`H3-ε1` `1431040`):**
   - `Session<Owner>` wajib membawa *capability* `OwnerVault` (terbukti `compile_fail` terhadap konstruksi eksternal).
   - `OWNER_IDLE_LOCK_TIMEOUT_SECS = 120` diterapkan pada `UnlockOwnerVaultV2` (`min(config.idle_timeout_secs, 120)`), sementara sesi Kasir tetap memakai `config.idle_timeout_secs` (baku 300 detik).
   - `Intent::UnlockOwnerVault` (V1) ditolak *fail-closed* (`ClientEngineError::OwnerVaultUnavailableV1`).
   - Penurunan peran (`DowngradeToCashier`), *idle lock*, dan `LockShiftChange` menutup `owner_guard`, menutup `owner_store`, dan me-*zeroize* `owner_dek_page` (0 *sidecar*); `PinWipe` pada `HighValue` turut menghapus berkas `owner_vault.db` beserta *sidecar*-nya secara *best-effort*.
6. **Protokol Dua Langkah `review_inbox_triggers` & Rekonsiliasi `resolved_by` (`H3-δ` `1bb3143`, `H3-ε2` `f9222c5`):**
   - `review_inbox_triggers` (non-HPP, di `vault.db`) ditulis/dihapus atomik dalam 1 transaksi `BEGIN IMMEDIATE` bersama `provisional_skus` dan event katalog Kasir (`Patch A2`).
   - Keputusan Owner (`owner_review_resolutions`) ditulis pada Langkah 2 ke `owner_vault.db`; apabila terjadi *crash* antara Langkah 1 dan Langkah 2, `reconcile_resolved_provisional_skus` (saat `owner_review_inbox_with` dan *replay* `owner_merge_quick_sku`) merekonsiliasi baris `Merged` maupun `Dismissed` secara idempoten (`INSERT OR IGNORE`, aman dengan `MAX_ACTIVE_OWNER_SLOTS = 1`).
7. **Penjaga Batas `R2` 38 Token (`7 + 23 + 8`) & Batas Desktop Agent (`H3-γ` `95045c1`, `H3-ζ` `2178c63`):**
   - Penjaga baru `crates/atago-core/tests/h3_owner_vault_r2_guard.rs` menegakkan absennya 8 token `H3` (`owner_vault`, `OwnerVault`, `OwnerGuardedDb`, `OwnerVaultDb`, `DEK_owner`, `owner_snapshot_blob`, `owner_meta`, `owner_dek_page`) di seluruh `atago-ffi/src`, `atago-agent/src`, dan `atago-wasm/src` (termasuk komentar; membersihkan 1 baris doc-comment di `crates/atago-ffi/src/clock.rs:20`).
   - `drift.rs` memverifikasi 1:1 seluruh 38 token (`7` alpha + `23` beta + `8` H3) terhadap 3 sumber kanonik di `crates/atago-core/tests/`.
   - `crates/atago-agent/tests/h3_zeta_agent_zero_hpp_boundary.rs` memastikan respons IPC Kasir bebas token HPP/H3, 5 probe rute Owner ditolak *fail-closed* (`>= 400`), `owner_vault.db` tidak tercipta, dan `PinPromptPurpose` tanpa varian unlock Owner.

---

## 3. Alternatif yang Ditolak

1. **Tetap menyimpan 4 tabel Owner di `vault.db` dengan enkripsi kolom saja:** ditolak karena `DEK_main` tetap bisa membuka skema/metadata tabel Owner dan melanggar syarat pemisahan berkas fisik `ADR-0176` D4.
2. **Menolak total `line_cost_minor > 0` pada `supplier_container_exchange` (Opsi B) atau memindahkannya ke Jalur B online (Opsi C) di `H3`:** ditolak karena mematahkan alur *offline-first* tukar tabung LPG/galon `12B-3I` yang dibayar kasir langsung dari laci kas; ditangani lewat pengecualian sempit anti-bypass Opsi A + utang `H3-R1`.
3. **Menjaga migrasi otomatis *in-place* dari `vault.db` ber-tabel Owner lama:** ditolak karena belum ada vault lapangan aktif (`V-1`, `ADR-0176 §4`); penolakan *fail-closed* `DatabaseCorrupt` jauh lebih sederhana, deterministik, dan bebas kode migrasi tak teruji.
4. **Menambah gerbang ke-14 di `scripts/gates.sh` untuk probe `R2`:** ditolak; seluruh probe dan penjaga dijalankan di dalam suite `cargo test` sehingga `scripts/gates.sh` tetap tepat 13 gerbang (`0 diff`).

---

## 4. Dampak pada Komponen Beku & Batas Irisan

- **Nol perubahan (`0 diff`)** sepanjang seluruh `H3-α`..`H3-η` pada: `crates/atago-core/src/**`, `crates/atago-neuro-memory/**`, `docs/SAD-v0.5.1.md` §4, fungsi murni `atago_core::admit()` (`#1`–`#15`), enum `Decision`/`RejectCode`, Vektor Emas `001`–`005`, kontrak wire `K2`/`12B-*`, `scripts/**` (`13` gerbang), `Cargo.toml`, `Cargo.lock`, `deny.toml`, `db/migrations/**`, `atago-server`, `atago-admit`, `atago-projector`, dan seluruh crate `*-sys`.
- Perubahan pada `crates/atago-ffi/src/` terbatas tepat 1 baris komentar dokumen (`clock.rs:20`), tanpa perubahan API/perilaku.

---

## 5. Daftar Bukti Verifikasi & Batas Jujur

- **Rantai commit `H3` (masing-masing irisan kode lulus `./scripts/gates.sh` penuh `13/13` di WSL asli):**
  - `1eae49f` (`H3-α`): Lampiran A inventaris (`63/63` bukti `EVID`).
  - `0222be7` (`H3-β`) + `dcfcd6e` (Errata §7.3): RFC normatif `docs/rfc/owner-vault-split-v1.md` (12 bab + Errata Opsi A).
  - `95045c1` (`H3-γ`): `h3_vault_db_r2_dump_probe` (`11/11` uji in-memory, 0 dump teks-polos ke disk).
  - `1bb3143` (`H3-δ`): `OwnerVaultDb`, `OwnerGuardedDb`, `review_inbox_triggers`, & pagar HPP 3 titik (`h3_delta_owner_vault` `10/10`, 2 `compile_fail`, `sim_all` `6/6`).
  - `1431040` (`H3-ε1`): capability `OwnerVault`, perbaikan kritis `B-5`, idle Owner 120 detik, tolak V1, & migrasi 7 berkas uji V1 ke V2 (`h3_eps1_owner_vault_lifecycle` `7/7`, `12/12` doc-test termasuk `6` `compile_fail`, `scenario_32` `1/1`, `scenario_h1_pin_v2` `6/6`).
  - `f9222c5` (`H3-ε2`): hapus 4 tabel Owner *legacy* dari `vault.db`, *fail-closed* `LocalDb::open`, protokol 2 langkah + rekonsiliasi crash, & `LEGACY_OWNER_TABLES_MAX = 0` (`h3_eps2_cutover` `3/3`, `h3_eps2_two_step_reconcile` `3/3`, `h3_vault_db_r2_dump_probe` `11/11`).
  - `2178c63` (`H3-ζ`): `h3_owner_vault_r2_guard` (`3/3`, TDD merah pada `clock.rs:20`), anti-drift 38 token (`7+23+8`), & `h3_zeta_agent_zero_hpp_boundary` (`2/2`).
- **Batas bukti jujur:**
  - Seluruh verifikasi `H3` dijalankan di Linux/WSL dan simulator; perilaku berkas SQLCipher, *mlock*/RAM *zeroize*, dan I/O *power-loss* fisik pada perangkat Android/iOS/Windows nyata tetap menunggu gerbang `G-FIELD-0`/`G-FIELD-1`.
  - Sesuai `SAD §8.2`, pemisahan fisik `owner_vault.db` melindungi dari penyalinan berkas dan pengguna Kasir, tetapi **tidak** melindungi dari perangkat ter-*root* dengan *dump* RAM saat sesi Owner aktif terbuka, maupun pemilik yang membocorkan PIN-nya.
  - Utang terstruktur non-pemblokir **`H3-R1`**: nominal `line_cost_minor` transaksi `supplier_container_exchange` masih berada di `local_events` (`vault.db`) sesuai Errata Opsi A; bila kelak dibutuhkan isolasi absolut 0 byte untuk harga beli tabung agen, pindahkan jalur ini ke rantai perangkat Owner (`S-B`) melalui ADR tersendiri.
