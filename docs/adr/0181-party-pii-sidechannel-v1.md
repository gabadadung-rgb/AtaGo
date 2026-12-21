# ADR-0181: Side-Channel PII Pihak di Luar Buku Besar, Sinkronisasi LAN/Jalur A, & Tombstone KMS (`H5`)

- **Status:** Ratified (2026-12-21) — penutup `H5` (`H5-θ`)
- **Tanggal:** 2026-12-21
- **Acuan:** `docs/adr/0176-design-hardening-and-field-evidence-gates.md` (Rev. 3 — D5.2, D5.3); `docs/adr/0178-party-pii-sidechannel-and-ledger-text-hygiene.md` (`H2`); `docs/adr/0179-owner-vault-split-and-zero-hpp-isolation.md` (`H3`); `docs/adr/0180-vault-recovery-and-sync-overdue-v1.md` (`H4`); `docs/SAD-v0.5.1.md` §4, §6.1, §7.5, §9.1, §10; `docs/rfc/party-pii-sidechannel-v1.md` (rev. `H5-β`, **RATIFIED**); `docs/rfc/party-pii-sidechannel-v1-annex-b-h5-inventory.md` (`H5-α`).
- **Rantai bukti commit:** `89f5666` (`H5-α`), `fc2708d` (`H5-β`), `509a9fa` (`H5-γ`), `ad22268` (`H5-δ`), `49f0a1c` (`H5-ε`), `f8a133a` (`H5-ζ`), `d09c38a` (`H5-η1`), `1d8c0db` (`H5-η2`), plus penutup `H5-θ` (`c1ecdad` skenario `atago-sim` `scenario_h5_pii_sidechannel`, `9c8d6b8` atribut `#[ignore]` uji PG18 `H5` untuk `gates.sh`, audit `NL-09`, dan dokumen ini; `./scripts/gates.sh` `13/13` LULUS).

---

## 1. Konteks

Sebelum `H5`, sistem belum memiliki jalur penyimpanan dan replikasi PII pihak (`customer`) yang terisolasi sepenuhnya dari buku besar *append-only* (`append_only_ledger`), `sync_inbox`, dan arsip WORM Parquet. Sesuai `ADR-0176` Rev. 3 (D5.2–D5.3) dan RFC `party-pii-sidechannel-v1.md`, operasi identitas pelanggan harus menggunakan pseudonim acak `party_ref` (16 byte) di buku besar, sedangkan payload PII operasional minimal (`P2`) disimpan terpisah sebagai amplop kriptografis bertanda tangan dengan *tombstone* permanen yang hanya dapat diterbitkan *online* oleh Owner via Jalur B.

Audit inventaris `H5-α` (`89f5666`, `EVID-H5-01`..`32`) dan ratifikasi errata `H5-β` (`fc2708d`) mengunci seluruh koreksi `E-01`–`E-12`, kontrak `U-01`–`U-12`, dan temuan baru `N-01`–`N-03` sebelum implementasi kode dan migrasi PG18.

---

## 2. Keputusan Arsitektur yang Dikunci

Seluruh kontrak normatif [`docs/rfc/party-pii-sidechannel-v1.md`](../rfc/party-pii-sidechannel-v1.md) dikunci dan telah diimplementasikan:

1. **Amplop PII Murni, Framing Ember Tetap, & `VE-007` (`H5-γ` `509a9fa`):**
   - Modul murni `atago_core::pii_envelope` (bebas SQL, bebas jaringan, bebas jam OS) mengimplementasikan CBOR deterministik (RFC 8949 §4.2.1), domain `"ATAGO_PII_V1:"`, `nonce_128` (`!= 0`), dan `envelope_hash = BLAKE3(preimage)` yang tidak menyentuh `admit()` maupun `device_prev_hash`.
   - `H5` mengimplementasikan `party_kind = CUSTOMER (1)` saja (`SUPPLIER (2)` dan `STAFF (3)` dicadangkan -> `UnsupportedPartyKind`).
   - **Anti-kompresi & *fixed-size bucket padding* (`K-3`):** ukuran ember `{256, 512, 1024, 2048, 4096}` byte dengan tata letak `u16 BE len || CBOR_kanonik || 0x00*`; framing `AGZ\x01`/zstd dan byte padding non-nol ditolak *fail-closed* (`CompressionForbidden` / `InvalidPadding`).
   - Vektor Emas **`VE-007`** disimpan sebagai array byte Rust `[u8; N]` (`pii_envelope_golden.rs` + `pii_envelope_data.rs`, `0` string hex 64-karakter).
   - Pemindai `h2_payload_pii_scanner` diperluas dengan kelas tertutup `PII_SIDECHANNEL` khusus `crates/atago-core/src/pii_envelope/**` tanpa menaikkan `BASELINE_MAX_ENTRIES = 19`. Aksi `"pii_upsert"` dan `"pii_erase"` dicadangkan di `TypeRegistry`.

2. **Penyimpanan Lokal SQLCipher & Higiene PRAGMA (`H5-δ` `ad22268`):**
   - `vault.db` menyimpan `local_party_pii`, `local_party_tombstones`, `pii_outbox`, dan `local_pii_verify_keys` (seluruhnya membawa kolom eksplisit `tenant_id BLOB(16)`, hanya byte `envelope` utuh, nol kolom plaintext nama/telepon, nol indeks SQL atas PII).
   - `LocalDb::open` menambahkan `PRAGMA secure_delete = ON` + readback *fail-closed* (`journal_mode = DELETE`).
   - `atago-neuro-memory` (`sqlcipher_store.rs`, mode `WAL`) menambahkan `PRAGMA secure_delete = ON`, `PRAGMA temp_store = MEMORY`, dan `PRAGMA wal_checkpoint(TRUNCATE)` saat *idle lock*/tutup.
   - `RecoveryVaultDb::verify_identity` memeriksa silang `tenant_id` keempat tabel PII lokal; `purge_for_recovery_drain` menghapus `local_party_pii` sambil mempertahankan `local_party_tombstones` dan `local_pii_verify_keys` (`U-09`).

3. **Skema PG18 (`0055` & `0056`), `FORCE RLS`, & `party_hold_guard` (`H5-ε` `49f0a1c`, `H5-ζ` `f8a133a`):**
   - Migrasi **`db/migrations/0055_h5_party_pii_sidechannel.sql`** membuat 4 tabel ber-`ENABLE/FORCE ROW LEVEL SECURITY` (`tenant_id = atago.current_tenant()`): `atago.tenant_party_pii`, `atago.pii_audit_log` (*append-only*, bebas PII mentah), `atago.pii_sync_heads`, dan `atago.party_hold_guard`.
   - Migrasi **`db/migrations/0056_h5_zeta_pii_read_grants.sql`** melengkapi *grant* baca terbatas yang diperlukan rute server `H5-ζ`.
   - **Anti-*write-skew* `READ COMMITTED`:** `pii_api_erase` menjalankan *locking upsert* pada `atago.party_hold_guard` sebelum memeriksa 3 *legal hold* aktual: `ar_open_invoices` (`remaining_minor > 0`), `customer_advance_balances` (`balance_minor <> 0`), dan `customer_container_balances` (`loaned_qty > 0 OR deposit_qty > 0 OR deposit_minor > 0`). Trigger `AFTER INSERT OR UPDATE` menandai `late_obligation_at` bila kewajiban positif masuk belakangan.
   - `pii_api_erase` `GRANT EXECUTE` hanya ke `atago_auth_user` (`REVOKE ALL` dari `PUBLIC`, `atago_cashier_reader`, dan `atago_api_user`).

4. **Signer KMS `PiiTombstoneSigner`, `/v1/b/pii/erase`, & `/v1/pii/sync` (`H5-ζ` `f8a133a`):**
   - `PiiTombstoneSigner` + adapter OpenBao Transit KMS membawa `server_key_id: [u8; 16]` eksplisit dengan domain `"ATAGO_PII_TOMBSTONE_V1:"` (terpisah dari kunci segel `atago-admit` dan `StoreRosterSigner`).
   - Endpoint `POST /v1/b/pii/erase` (`JalurB`, *online-only*, eksklusif Owner) menegakkan `SyncNotSettled` terarah (`U-08`): cek global hanya untuk `sync_inbox (processed_at IS NULL)` dan lag proyektor, sedangkan `pending_causal_events`/`quarantined_deltas` didekode CBOR dan hanya memblokir bila merujuk `p_party_ref`.
   - Endpoint `POST /v1/pii/sync` (Jalur A, tanpa kompresi `K-3`, terpisah dari `/v1/sync/ingest` & `sync_inbox`) mendistribusikan kunci publik *tombstone* secara *append-only* (`N-03`) dan mendukung mode `upload_only: true` untuk `RecoveryDrainOnly` (`U-09`).

5. **Indeks RAM Ter-*Zeroize*, `LanPiiSyncBatch`, & Boundary FFI/Agent (`H5-η1` `d09c38a`, `H5-η2` `1d8c0db`):**
   - `PiiRamIndex` (`K-2`) menyimpan data terdekripsi hanya di RAM (`Zeroizing<String>`, `Debug` manual ter-redact, dibersihkan pada *idle lock*, ganti shift, `RecoveryDrainOnly`, dan `Drop`).
   - `LanPiiSyncBatch` (`<= 64` item per daftar, tanpa kompresi, `lan_hello` kanonik `pii_sync_v = 1`, `N-01`) memisahkan verifikasi *live* dari verifikasi historis *tombstone* sehingga rotasi kunci KMS (`Active` -> `VerifyOnly`) dan pencabutan perangkat lama tidak merusak propagasi *tombstone*.
   - `atago-client-engine`, `atago-ffi`, dan `atago-agent` hanya mengekspor DTO Zero-HPP ber-`Debug` ter-redact; `0` token `R2` (38 token terjaga); `PinPromptPurpose` tetap 3 varian. `FfiPiiAdapter::build_erase_frame` hanya membangun ember `PII_ERASE` pada sesi Owner aktif tanpa menghapus data lokal sebelum *tombstone* server, dan `/api/v1/owner/pii/erase/prepare` di `atago-agent` selalu menolak `403` pada sesi Kasir tanpa jalur unlock Owner.

6. **Skenario Simulasi Deterministik `atago-sim` (`H5-θ`):**
   - `crates/atago-sim/tests/scenario_h5_pii_sidechannel/` menguji lintas komponen (`atago-core` + `atago-vault-sql` + `atago-client-engine`) dengan seed deterministik tetap:
     1. Konvergensi LWW offline-LAN, `lan_hello` `pii_sync_v = 1`, dan penolakan `AGZ\x01` (`CompressionForbidden`).
     2. Hapus PII + rotasi kunci KMS (`K1 -> VerifyOnly`, `K2 -> Active`) + perangkat lama non-aktif + verifikasi historis *tombstone* + anti-*resurrection* (`PartyRefErased`) + penolakan `PiiOp::Erase` mentah di LAN (`EraseMustBeOnline`) + `VerifyKeyConflict`.
     3. `RecoveryDrainOnly` (`upload_only: true`), pengosongan `PiiRamIndex`, penolakan item `Active` nakal (`UnexpectedActiveItemInDrain`), serta isolasi kegagalan `PiiDrainOutcome::Failed`.
     4. Invarian nol-PII pada event buku besar (`"Warung Contoh"` / `"0800-0000-0000"` tidak muncul), `Debug` ter-redact, dan bukti digest deterministik bit-identik 2x run.

---

## 3. Audit `NL-09` (`atago.tenant_ai_dedup_cache`, Migrasi `0054`)

Pemeriksaan baca-saja terhadap `db/migrations/0054_fase13b_heavy_brain_ai.sql` dan seluruh pemanggil `tenant_ai_dedup_cache` di repositori menghasilkan fakta berikut:

- **Skema & kolom terkait TTL/isi:** `request_blake3 bytea (32)`, `reply_cbor bytea (1..=262144)`, `output_tokens integer`, `created_at_us bigint`, dan **`expires_at timestamptz NOT NULL`**, disertai indeks `idx_tenant_ai_dedup_cache_expires (tenant_id, expires_at)`.
- **Apakah menyimpan PII mentah:** tidak ada kolom teks nama/telepon/alamat. Namun `reply_cbor` menyimpan hasil ekstraksi AI terkompaksi yang bergantung pada kualitas redaksi klien (`pii_redactor.rs`, fitur *opt-in* Cloud VLM).
- **Isolasi & hak akses:** `ENABLE/FORCE ROW LEVEL SECURITY` (`tenant_id = atago.current_tenant()`), `REVOKE ALL` dari `PUBLIC`, `atago_cashier_reader`, dan `atago_api_user`. Role `atago_rls_resolver` hanya memiliki `GRANT SELECT, INSERT, UPDATE` (**tanpa `DELETE`**).
- **Mekanisme kedaluwarsa aktif:**
  - *Lazy expiration on read*: `atago.ai_lane_b_begin_extract` memfilter `AND c.expires_at > now()`.
  - Penimpaan kunci identik: `atago.ai_lane_b_commit_extract` memakai `ON CONFLICT ... DO UPDATE` dengan `expires_at = now() + make_interval(secs => v_pol.dedup_ttl_secs)` (`60..=86400` detik, baku `3600` detik).
- **Tindak lanjut operasional yang terbuka:** **belum ada** fungsi SQL purge maupun *background worker* yang menjalankan `DELETE FROM atago.tenant_ai_dedup_cache WHERE expires_at <= now()`, dan `atago_rls_resolver` belum memiliki `GRANT DELETE`. Karena `db/migrations/**` dibekukan pada `H5-θ`, penghapusan fisik baris kedaluwarsa dicatat sebagai tindak lanjut terpisah (migrasi `0057_*` + role/job cleanup berkala) sebelum pilot produksi mengaktifkan Cloud VLM.

---

## 4. Batas Klaim Jujur & Utang Terbuka di Luar `H5`

1. **Klaim tepat `H5`:** `H5` menjamin jalur PII pihak (`customer` pada side-channel `atago_core::pii_envelope` / `tenant_party_pii` / `local_party_pii` / `LanPiiSyncBatch` / `/v1/pii/sync`) **tidak** menulis ke `append_only_ledger`, `ledger_entries`, `sync_inbox`, maupun arsip WORM.
2. **Utang teknis terpisah yang tetap terbuka (tidak ditutup `H5`):**
   - **`H2-R2`:** `atago.ppob_intents` (`customer_target_masked`, `target_hash`) dan penghapusan `target_hash` tanpa kunci dari payload `ppob_sale` schema v2 sebelum pilot uang sungguhan.
   - **`H2-R3`:** 19 entri `TEXT_FREE` pada baseline `A.2` (termasuk field `note` bebas pada event buku besar yang terikat `customer_id`/`party_id`).
   - **`H3-R1`:** batas pengecualian sempit `line_cost_minor` pada `supplier_container_exchange` yang diwarisi dari `H3-ζ`.
   - **`EVID-H5-30`:** ketiadaan jalur pembukaan sesi Owner pada `atago-ffi`/`atago-agent` (`PinPromptPurpose` tetap 3 varian).
3. **Keputusan hukum paralel (non-pemblokir, `LQ-01`–`LQ-07`):** seluruh pertanyaan hukum pada `party-pii-sidechannel-v1.md` Bab 14 tetap terbuka untuk kajian penasihat hukum sebelum pilot uang sungguhan, termasuk **`LQ-02`** (dasar hukum *legal hold* kewajiban aktif) dan **`LQ-03`** (retensi cadangan PG18 `<= 35 hari` vs *crypto-shredding* per-pihak pada `H7`).
4. **Cakupan `party_kind`:** `H5` hanya mengimplementasikan `CUSTOMER (1)`; `SUPPLIER (2)` dan `STAFF (3)` dicadangkan.

---

## 5. Daftar Jejak Implementasi & Verifikasi (`H5-α` s.d. `H5-θ`)

| Irisan | Commit | Ringkasan Cakupan & Bukti |
|---|---|---|
| `H5-α` | `89f5666` | Inventaris fakta Annex B (`docs/rfc/party-pii-sidechannel-v1-annex-b-h5-inventory.md`, `EVID-H5-01`..`32`) |
| `H5-β` | `fc2708d` | Ratifikasi errata `E-01`–`E-12`, kontrak `U-01`–`U-12` & `N-01`–`N-03` (`party-pii-sidechannel-v1.md`) |
| `H5-γ` | `509a9fa` | `atago-core`: `pii_envelope`, framing ember tetap, `VE-007` array byte `[u8; N]`, kelas `PII_SIDECHANNEL`, reservasi aksi |
| `H5-δ` | `ad22268` | `atago-vault-sql` & `atago-neuro-memory`: tabel PII lokal ber-`tenant_id`, `PRAGMA secure_delete = ON`, `wal_checkpoint(TRUNCATE)`, `RecoveryVaultDb` drain |
| `H5-ε` | `49f0a1c` | `db/migrations/0055_h5_party_pii_sidechannel.sql`: 4 tabel `FORCE RLS`, `party_hold_guard` anti-*write-skew*, 3 *legal hold*, uji PG18 |
| `H5-ζ` | `f8a133a` | `db/migrations/0056_h5_zeta_pii_read_grants.sql` + `atago-server`: `PiiTombstoneSigner` OpenBao Transit, `/v1/b/pii/erase`, `/v1/pii/sync`, `SyncNotSettled` terarah |
| `H5-η1` | `d09c38a` | `atago-client-engine`: `PiiRamIndex` ber-*zeroize*, sinkronisasi Jalur A/`upload_only`, `LanPiiSyncBatch`, & `lan_hello` `pii_sync_v = 1` |
| `H5-η2` | `1d8c0db` | `atago-client-engine`, `atago-ffi`, `atago-agent`: intent PII, adaptor FFI Zero-HPP, rute loopback agent |
| `H5-θ` | `c1ecdad`, `9c8d6b8` (+ commit docs) | `atago-sim` `scenario_h5_pii_sidechannel` (5/5 deterministik), audit `NL-09`, ratifikasi `ADR-0181`, pembaruan RFC/`ROADMAP`/`SAD-v0.5.1`/`CLAUDE.md`, `./scripts/gates.sh` `13/13` LULUS (`OK gates`) |
