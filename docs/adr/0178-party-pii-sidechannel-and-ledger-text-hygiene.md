# ADR-0178: Isolasi PII Pihak, Kebersihan Teks Bebas Buku Besar, & Putusan `H5` vs `12B-5γ`

- **Status:** Diterima (penutup `H2`, `H2-δ`)
- **Tanggal:** 2026-12-20
- **Acuan:** `docs/adr/0176-design-hardening-and-field-evidence-gates.md` (Rev. 3 — D5.1–D5.5, D3d); `docs/SAD-v0.5.1.md` §4, §6.1, §8.4; `docs/rfc/party-pii-sidechannel-v1.md` (`H2-β`, 14 bab); `docs/rfc/party-pii-sidechannel-v1-annex-a-inventory.md` (`H2-α`).
- **Rantai bukti commit:** `e05c7c9` (`H2-α`), `b2609ca` (`H2-β`), `c00e9e0` (`H2-γ`).

---

## 1. Konteks

Audit fakta `H2-α` (`e05c7c9`, Lampiran A) terhadap 292 definisi kunci wire non-uji di `crates/atago-core/src` (`CODE`=36, `HASH32`=4, `ID16`=73, `NUM`=105, `STRUCT`=36, `TEXT_ACCOUNT`=5, `TEXT_FREE`=7, `TEXT_ITEM`=4, `TEXT_REF`=22, `UNKNOWN`=0) menunjukkan **tidak ada** field terstruktur bernama nama, telepon, atau alamat pelanggan di payload buku besar. Namun, audit menemukan risiko nyata dan kontradiksi spesifikasi berikut:

1. **`P-1` (Teks bebas pada payload & checkpoint):** `note` (`MAX_NOTE_BYTES = 256`) hadir pada 12 tipe event, `order_label` (`MAX_ORDER_LABEL_BYTES = 64`) pada `sale`/`sale_authorized` schema 2, dan `reason` (`MAX_DISMISS_REASON_BYTES = 64`) pada `quarantine_dismiss`; nilai `note` turut disalin ke digest Checkpoint V5/V6 (`checkpoint_12b2_flow_rows.rs:55`, `checkpoint_12b3_append_rows.rs:217,239,271`).
2. **`P-2` (Hash tanpa kunci di buku besar):** `ppob_sale` schema 1 memasukkan `target_hash` (`BLAKE3` tanpa kunci atas `prefix || tenant_id || product_code || ":" || raw_target`, `ppob_common.rs:230-249`) ke payload buku besar/WORM; `sn_hash` pada `ppob_settled` juga dicatat dalam baseline A.2 (total 19 baris).
3. **`D3d` (Kontradiksi `TimePolicy` *Quick SKU*):** `create_quick_sku` (`provisional_sku_flows.rs:105-177`) menulis `catalog_item_upsert` yang terdaftar sebagai `TimePolicy::StrictLww` (15 menit, `catalog_lww.rs:55-68`), bukan `OfflinePos` seperti tercantum di `ADR-0176` D3d.
4. **`A.5` (Spesifikasi `12B-5γ`):** alur *Titip Sisa*, *Picking Slip*, draf nota WA, dan antrean verifikasi transfer pada `ADR-0174`/`ADR-0175` memiliki **0 field nama/telepon pelanggan**.
5. **Temuan non-ledger terkait:** `#[derive(Debug)]` pada `PpobInquiryRequest`/`PpobExecuteRequest` (`raw_customer_target`, `NL-11`), absennya `PRAGMA secure_delete = ON` dan kebijakan `wal_checkpoint` (`NL-04`/`NL-05`), serta lintas-referensi cetak `ATAGO_AGENT_PAIRING_TOKEN` ke `stdout` di `atago-agent/src/main.rs:198-199` (`NL-13`, ditangani di audit `atago-agent`).

---

## 2. Keputusan Arsitektur yang Dikunci

Seluruh keputusan normatif dari RFC `party-pii-sidechannel-v1.md` (`b2609ca`) dikunci sebagai kontrak `H2`:

1. **`K-1` + `Q5-1` — Penghapusan Mutabel & Audit `envelope_hash` Ber-`nonce_128`:**
   - PII aktif disimpan pada tabel mutabel (`tenant_party_pii` di PG18 dengan `FORCE RLS` dan `local_party_pii` di SQLCipher), dihapus dengan `DELETE`/pengosongan kolom saat `PII_ERASE` (*online-only* Jalur B, terblokir *legal hold* `ar_open_invoices`).
   - Jejak audit *append-only* hanya mencatat `envelope_hash` atas byte amplop yang wajib memuat `nonce_128` (128-bit CSPRNG acak per operasi) bersama `actor_id`, `device_id`, `occurred_at_us`, dan `op_kind`, bebas PII mentah.
   - *Crypto-shredding* per-pihak **ditunda**, kecuali diminta hasil kajian hukum Bab 14 RFC (`LQ-03`).
2. **`K-2` — Pencarian & Deduplikasi di Memori Klien:**
   - Pencarian/deduplikasi pelanggan wajib berjalan di memori klien atas `local_party_pii` selama sesi aktif dan dibersihkan saat *idle lock*/ganti shift.
   - Indeks SQL persisten, FTS, *trie* disk, *unkeyed hash* untuk deduplikasi, dan endpoint pencarian PII di server **dilarang**.
3. **`K-3` — Larangan Kompresi & *Fixed-Size Bucket Padding*:**
   - Amplop PII, `LanPiiSyncBatch`, dan balasan `/v1/pii/sync` **dilarang dikompres** (di luar framing `AGZ\x01`/kamus `Zstd` bersama `ADR-0164`) dan wajib di-*pad* ke ember tetap **`256`**, **`512`**, **`1024`**, **`2048`**, atau **`4096` byte**.
4. **`K-4` — Pemindai Otomatis di `crates/atago-core/tests/`:**
   - Pemindai dijalankan sebagai uji integrasi Rust `crates/atago-core/tests/h2_payload_pii_scanner/` sehingga jumlah `run_gate` non-fast pada `scripts/gates.sh` **tetap tepat `13`** (nol diff).
   - Pemeriksaan mencakup: allowlist tunggal Tabel A.1 (292 definisi), baseline menyusut Tabel A.2 (`BASELINE_MAX_ENTRIES = 19`), denylist substring identitas lapis kedua, dan *dump probe* CBOR pola `R2`.
5. **`K-5` — Taksonomi Data Staf (`P4`):**
   - Data staf/aktor di luar `actor_id` 16 byte dan kunci publik Ed25519 masuk tingkat sensitivitas `P4` dan diimplementasikan pada cakupan `H5`.
6. **`Q5-2` — Jalur A Terpisah untuk Sinkronisasi PII:**
   - Propagasi `PII_UPSERT` dan *tombstone* `PII_ERASE` (server → perangkat di luar LAN) wajib memakai endpoint dan tabel antrean/watermark terpisah (`/v1/pii/sync`), **bukan** `/v1/sync/ingest` maupun `sync_inbox` (menjaga `sync_inbox` 0 byte PII).
7. **`Q5-3` — Pemisahan PII Kasir vs Data Sensitif Owner:**
   - `vault.db` (`DEK_main`) menyimpan hanya `P2` operasional minimal Kasir (`local_party_pii`). Data sensitif Owner/pemasok (`P3`) dikurung pada `owner_vault.db` (`H3`, `DEK_owner`) dan `owner_neuro_memory.db` (`DEK_neuro_owner`). Target `H5` mewajibkan `PRAGMA secure_delete = ON`, `temp_store = MEMORY`, `auto_vacuum = INCREMENTAL`, dan `wal_checkpoint(TRUNCATE)` saat *idle lock*/tutup/pasca-`PII_ERASE`.
8. **`D-1 = (a)` — Putusan Urutan `H5` vs `12B-5γ`:**
   - **`H5` TIDAK wajib mendahului `12B-5γ`**, dengan **3 syarat pengikat keras** untuk `12B-5γ`:
     1. Nol kunci `TEXT_FREE` baru pada payload buku besar.
     2. Referensi pelanggan hanya menggunakan `customer_id` 16 byte (`ID16`).
     3. Seluruh kunci wire baru di `crates/atago-core/src` wajib didaftarkan di Annex A Tabel A.1 dan lulus pemindai `H2-γ`.
9. **`D-2 = (a)` / `H2-R1` (sebelum `H4`):**
   - Tambahkan tipe event baru **`quick_sku_create`** (*create-only*, `TimePolicy::OfflinePos`, `JournalPolicy::Forbidden`, **Zero-HPP** tanpa `cost_price_minor`). `catalog_item_upsert` tetap `TimePolicy::StrictLww` (15 menit).
10. **`D-3 = (b)` / `H2-R2` (sebelum pilot uang sungguhan):**
    - Terbitkan **`ppob_sale` schema v2** yang **menghapus `target_hash` dari payload ledger** dan mengikat transaksi via `intent_id` unik 16 byte; verifikasi `POSTPAID` (`0053`) tetap di tabel operasional `atago.ppob_intents` dengan kebijakan scrub pasca-terminal. `sn_hash` (`ppob_settled`) dan redaksi `Debug` `raw_customer_target` ikut diaudit pada irisan ini.
11. **`D-4 = (a)` / `H2-R3`:**
    - Ganti `note` bebas menjadi **kode tertutup** pada 4 tipe event yang terikat `customer_id`/`party_id`: `customer_deposit_in`, `container_loan_return`, `container_deposit_refund`, dan `ar_ap_adjustment`. Tipe memo operasional lain, `order_label`, dan `reason` dikelola melalui baseline menyusut Tabel A.2 beserta aturan UI/RFC bebas identitas. Checkpoint V5/V6 tetap kompatibel mundur (`note = ""` pada schema baru).
12. **`Q6` — Kajian Hukum Terbuka (`LQ-01`–`LQ-07`):**
    - Tujuh pertanyaan hukum terbuka di RFC Bab 14 (retensi pembukuan vs UU PDP, dasar *legal hold* piutang aktif, kecukupan retensi cadangan `<= 35 hari` vs *crypto-shredding*, Cloud VLM *opt-in*, retensi `P4`, masa scrub `ppob_intents`, dan SLA DSAR) ditangani paralel bersama penasihat hukum sebelum `H5` dan pilot uang sungguhan. Dokumen ini **tidak** menyatakan klaim kepatuhan hukum mutlak.

---

## 3. Alternatif yang Ditolak

1. ***Crypto-shredding* per-pihak langsung di `H5`:** ditunda karena menambah kompleksitas rotasi/manajemen kunci tanpa konfirmasi wajib hukum (`LQ-03`); penghapusan mutabel + `envelope_hash` ber-`nonce_128` + retensi cadangan `<= 35 hari` menjadi garis dasar sementara.
2. ***Blind index* / hash tanpa kunci untuk pencarian atau deduplikasi:** ditolak karena ruang nama dan nomor telepon berentropi rendah rentan serangan kamus dan kebocoran *equality*.
3. **Kompresi amplop PII dengan kamus `Zstd` bersama (`AGZ\x01`):** ditolak karena membuka risiko *compression oracle* (*CRIME*/*BREACH*) atas data rahasia/PII.
4. **Menambahkan HMAC `target_hash` via OpenBao di jalur POS:** ditolak dibanding menghapus `target_hash` dari payload ledger (`D-3 = (b)`), karena jalur POS offline tidak boleh bergantung pada layanan kunci eksternal untuk mencatat penjualan.
5. **Melemahkan gerbang atau menambah gerbang ke-14 di `scripts/gates.sh`:** ditolak; pemindai dijalankan di dalam suite uji `atago-core` sehingga `scripts/gates.sh` tetap tepat 13 gerbang.

---

## 4. Dampak pada Komponen Beku & Batas Irisan

- **Nol perubahan** pada `SAD §4`, fungsi murni `atago_core::admit()` (`#1`–`#15`), enum `Decision`/`RejectCode`, Vektor Emas `001`–`005`, kontrak wire `K2`/`12B-*`, serta `scripts/gates.sh` (tetap 13 gerbang).
- Fixture byte Vektor Emas **`VE-006`** (`vault_recovery.bin`) dan **`VE-007`** (amplop PII) tetap dikunci pada irisan **`H4`** dan **`H5`**.
- Karena belum ada vault lapangan aktif (`V-1`, `ADR-0176 §4`), `H2-R1`, `H2-R2`, dan `H2-R3` tidak memerlukan migrasi data produksi pelanggan.

---

## 5. Daftar Bukti Verifikasi & Batas Jujur

- **Rantai commit `H2`:**
  - `e05c7c9` (`H2-α`): `docs/rfc/party-pii-sidechannel-v1-annex-a-inventory.md` (292 baris A.1, 19 baris A.2, verifikasi `P-1`/`P-2`/`V-5`/`D3d`/`A.5`).
  - `b2609ca` (`H2-β`): `docs/rfc/party-pii-sidechannel-v1.md` (14 bab normatif, kunci `K-1`–`K-5`, `Q5-1`–`Q5-3`, `D-1`–`D-4`, `Q6`).
  - `c00e9e0` (`H2-γ`): `crates/atago-core/tests/h2_payload_pii_scanner/` (`BASELINE_MAX_ENTRIES = 19`, 13/13 uji lulus, `./scripts/gates.sh` penuh **13/13 lulus** di WSL asli).
- **Batas jujur pemindai statis (`H2-γ`):** pemindai memverifikasi konstanta `KEY_*`/`EXT_NS_*` langsung di `crates/atago-core/src`, tetapi belum dapat mendeteksi konstruksi kunci dinamis lewat makro, helper perantara di luar pola yang dipindai, maupun nilai teks bebas *runtime* yang dimasukkan kasir ke `note`/`order_label`.
- **Utang remediasi aditif & tindak lanjut paralel (non-pemblokir penutupan `H2`):**
  - `H2-R1`: **selesai** (`quick_sku_create` `OfflinePos`, *create-only*, `Forbidden`, Zero-HPP; lihat `§6`).
  - `H2-R2`: `ppob_sale` schema v2 tanpa `target_hash`, aturan scrub `ppob_intents`, audit `sn_hash`, dan redaksi `Debug` `raw_customer_target` sebelum pilot uang sungguhan.
  - `H2-R3`: kode tertutup pengganti `note` bebas pada 4 tipe terikat `customer_id`/`party_id` + kompatibilitas checkpoint `""`.
  - `H5`: implementasi `atago_core::pii_envelope` (`VE-007`), `tenant_party_pii`, `local_party_pii`, `/v1/pii/sync`, `LanPiiSyncBatch`, `PRAGMA secure_delete = ON` + kebijakan WAL, dan klasifikasi staf `P4`.
  - Kajian hukum paralel `LQ-01`–`LQ-07` sebelum `H5` dan pilot uang sungguhan; lintas-referensi `NL-13` (`stdout` `ATAGO_AGENT_PAIRING_TOKEN` di `atago-agent`).

---

## 6. Penutupan Remediasi `H2-R1` (`quick_sku_create`)

Remediasi `H2-R1` (`D-2 = (a)`, prasyarat sebelum `H4`) ditutup penuh tanpa perubahan pada `docs/SAD-v0.5.1.md` (`SAD §3` sudah memuat `quick_sku_create` = `OfflinePos`), `docs/rfc/party-pii-sidechannel-v1-annex-a-inventory.md`, `db/migrations/**`, maupun `scripts/**`:

- **Rantai commit:**
  - `7622dd8` (`H2-R1-α`): kontrak murni `atago-core`.
  - `3823df5` (`H2-R1-β`): wiring `atago-vault-sql` & `atago-client-engine` + LAN P2P.
  - `aa030bd` (`H2-R1-γ`): wiring `atago-admit`, `atago-projector`, `atago-auditor`, `atago-server`, & `atago-sim`.
- **Kontrak terkunci:**
  - `EVENT_TYPE_QUICK_SKU_CREATE = "quick_sku_create"` (schema `1`, `TimePolicy::OfflinePos`, `JournalPolicy::Forbidden`, `StepUpPolicy::NotRequired`).
  - Zero-HPP allowlist tertutup tepat 5 kunci (`actor_id`, `item_id`, `sku`, `item_name`, `selling_price_minor` `1..=MAX_AMOUNT_MINOR`) dengan *reuse* konstanta `KEY_*` eksisting (Tabel A.1 tetap `292` baris, `BASELINE_MAX_ENTRIES = 19`).
  - Format kanonik ketat `QSKU-<8HEX>` huruf besar dari 4 byte CSPRNG terakhir `item_id[12..16]` (menolak `sku` bebas).
  - Semantik *create-only* no-op bila `item_id` sudah ada lintas proyeksi lokal, PG18 `atago-projector`, `atago-auditor`, dan `atago-sim` (`0` migrasi SQL baru), sementara `catalog_item_upsert` dan `owner_merge_quick_sku` tetap `TimePolicy::StrictLww`.
- **Bukti verifikasi nyata:**
  - `./scripts/gates.sh` lulus penuh `13/13` di WSL asli pada setiap irisan (`7622dd8`, `3823df5`, `aa030bd`).
  - `scripts/test_db_projector.sh` & `scripts/test_db_auditor.sh` lulus pada PG18.
  - `db_quick_sku_create` (`3/3`, termasuk Opsi A `ADR-0176 D3d` `needs_review = true`) lulus pada PG18 sementara.
- **Batas jujur:** `db_quick_sku_create` (`#[ignore]`) belum masuk daftar eksekusi otomatis `scripts/test_db_projector.sh` demi menjaga aturan `0 diff` pada `scripts/**`, dan diverifikasi secara terarah di klaster PG18 sementara.
