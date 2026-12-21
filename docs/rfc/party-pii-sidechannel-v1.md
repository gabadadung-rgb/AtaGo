# RFC: Side-Channel PII Pihak, Kebersihan Teks Bebas, dan Isolasi Buku Besar (`party-pii-sidechannel-v1`)

> **Status:** RATIFIED (`ADR-0181`, 2026-12-21) — seluruh irisan implementasi `H5-α`..`H5-θ` selesai; meratifikasi errata & addendum normatif `H5` atas basis `H5-α` `89f5666` (menggantikan status Draf Normatif `H2-β`).
> **Baseline:** commit `e05c7c9` (`H2-α`) & `89f5666` (`H5-α`, `main`).
> **Lampiran Fakta:** [party-pii-sidechannel-v1-annex-a-inventory.md](party-pii-sidechannel-v1-annex-a-inventory.md) (baseline `e05c7c9`, **tidak diubah**) & [party-pii-sidechannel-v1-annex-b-h5-inventory.md](party-pii-sidechannel-v1-annex-b-h5-inventory.md) (basis `H5-α` `89f5666`, **tidak diubah**).
> **Acuan Arsitektur:** `docs/SAD-v0.5.1.md` (`§4`, `§6.1`, `§8.4`), `docs/adr/0176-design-hardening-and-field-evidence-gates.md` (Rev. 3), `docs/adr/0164-k2-rkyv-zstd-dict-and-wire-negotiation.md`, `docs/adr/0179-owner-vault-split-and-zero-hpp-isolation.md` (`H3`), `docs/adr/0180-vault-recovery-and-sync-overdue-v1.md` (`H4`), `docs/rfc/12B-4-digital-payment-and-owner-reports-contract.md`.
> **Catatan:** Irisan `H5-β` adalah dokumen normatif saja. Tidak ada kode Rust, migrasi SQL (`0055_*`), maupun byte fixture Vektor Emas `VE-007` yang ditulis di sini (ditunda ke `H5-γ` dalam format array byte Rust `[u8; N]`).

---

## 1. Tujuan, Non-Tujuan, dan Batas Klaim Kepatuhan

1. **Tujuan:** RFC ini menetapkan kontrak normatif untuk mengisolasi data pribadi pihak (*Personally Identifiable Information*, PII) di luar buku besar *append-only* AtaGO, menutup jalur samping (*side-channel*) pada teks bebas, hash tanpa kunci, kompresi jaringan, log, *debug*, dan penyimpanan lokal/server, serta mengunci urutan irisan remediasi (`H2-R1`, `H2-R2`, `H2-R3`, `H5`, dan `12B-5γ`).
2. **Keputusan yang dikunci:** seluruh keputusan arsitektural yang telah disetujui pemilik proyek (`K-1`–`K-5`, `Q5-1`–`Q5-3`, `D-1`–`D-4`, `Q6`) dituangkan sebagai aturan **WAJIB** / **DILARANG** pada Bab 2 sampai Bab 14.
3. **Non-tujuan:**
   - Tidak mengubah kontrak byte beku `SAD §4`, fungsi murni `atago_core::admit()` (`#1`–`#15`), enum `Decision`/`RejectCode`, maupun Vektor Emas `001`–`005`.
   - Tidak memuat implementasi kode, migrasi SQL, maupun fixture/isi byte Vektor Emas `006` atau `007` (keduanya dikunci pada `H4` dan `H5`).
   - Tidak menggantikan nasihat hukum profesional terkait UU PDP atau peraturan retensi perpajakan/pembukuan.
4. **Batas klaim kepatuhan:** RFC ini menyediakan mitigasi teknis atas risiko kebocoran dan retensi PII. Kepatuhan hukum formal merupakan hasil kajian penasihat hukum atas daftar pertanyaan terbuka di **Bab 14** (`LQ-01`–`LQ-07`).

---

## 2. Taksonomi Data Pihak dan Kelas Mesin

Setiap data yang melintasi batas `atago-core`, penyimpanan lokal, PG18, LAN P2P, atau log diklasifikasikan ke dalam **enam tingkat sensitivitas (`P0`–`P5`)** dan dipetakan ke **kelas mesin Annex A Tabel A.1** (`CODE`, `HASH32`, `ID16`, `NUM`, `STRUCT`, `TEXT_ACCOUNT`, `TEXT_FREE`, `TEXT_ITEM`, `TEXT_REF`, `UNKNOWN`).

| Tingkat | Definisi & Contoh (Fiktif) | Lokasi Diizinkan | Pemetaan Kelas Annex A Tabel A.1 |
| --- | --- | --- | --- |
| **`P0` Publik / Katalog Umum** | Kode SKU, nama barang (`"Beras Contoh 5 kg"`), kode UoM, nominal penjualan, pajak, timestamp UTC. | Buku besar, `vault.db`, `rkyv` cache, WORM Parquet. | `CODE`, `NUM`, `TEXT_ITEM` (selain kategori sensitif), `TEXT_REF` (SKU/barcode/promo non-identitas). |
| **`P1` Referensi Pseudonim** | `party_ref` / `customer_id` / `supplier_id` 16 byte acak non-turunan, `event_id`, `intent_id`, `sale_event_id`. | Buku besar, `projected_events`, `sync_inbox`, WORM Parquet, checkpoint. | `ID16`, `HASH32` berkunci/non-PII (`bill_snapshot_digest`, `device_prev_hash`). |
| **`P2` PII Operasional Pelanggan (Minimal Kasir)** | Nama tampil (`"Warung Contoh"`), nomor kontak operasional fiktif (`"0800-0000-0000"`) untuk kasbon atau *Titip Sisa*. | `tenant_party_pii` (`FORCE RLS`), `local_party_pii` di `vault.db` (`DEK_main`, sesuai `Q5-3`). **Dilarang** di buku besar & WORM. | Tidak boleh memakai field buku besar; di luar A.1 atau dikendalikan melalui `party_ref` (`ID16`). |
| **`P3` Data Sensitif Khusus Owner & Pemasok** | Identitas/kontak pemasok, nomor rekening bank, nota modal/kulakan, `owner_supplier_receipts`, kebijakan margin. | `owner_vault.db` (`H3`, `DEK_owner`), `owner_neuro_memory.db` (`DEK_neuro_owner`), tabel PG18 khusus Owner (`Q5-3`). **Dilarang** di `vault.db` Kasir & buku besar. | `TEXT_ACCOUNT` (dikontrol ketat; saat ini `read_choice` enum tertutup di A.1), `TEXT_REF` (`supplier_ref`). |
| **`P4` Data Staf / Aktor (`K-5`)** | Nama tampilan kasir/staf, nomor kontak darurat staf, atribut HR internal (di luar `actor_id` 16 byte dan kunci publik Ed25519). | Tabel samping PII khusus staf pada cakupan implementasi `H5` (pseudonim di buku besar hanya `actor_id`/`approver_actor_id`). | `ID16` di buku besar; atribut identitas staf di luar A.1 dan mengikuti kontrak `H5`. |
| **`P5` Rahasia Kriptografi & Target Sensitif Mentah** | PIN, DEK, `recovery_secret`, kunci privat, `ATAGO_AGENT_PAIRING_TOKEN`, `raw_customer_target` PPOB, teks bebas tak tersaring. | RAM terkunci (`LockedKeyPage`/`Zeroizing`) atau diproses sementara lalu dimasking/dibuang. **Dilarang** di log, stdout, Blackbox, buku besar, WORM. | `TEXT_FREE` (dibatasi/baseline A.2), `HASH32` tanpa kunci (`target_hash`, `sn_hash` — lihat `H2-R2`). |

**Catatan fakta Annex A (`e05c7c9`):** tidak ada konstanta `KEY_*` di `crates/atago-core/src` bernama `phone`, `customer_name`, atau `address` (`292` definisi: `CODE`=36, `HASH32`=4, `ID16`=73, `NUM`=105, `STRUCT`=36, `TEXT_ACCOUNT`=5, `TEXT_FREE`=7, `TEXT_ITEM`=4, `TEXT_REF`=22, `UNKNOWN`=0). Risiko nyata berasal dari `TEXT_FREE` (`note`, `order_label`, `reason`), `HASH32` tanpa kunci (`target_hash`, `sn_hash`), serta jalur non-ledger `A.3`.

---

## 3. Model Ancaman dan Batas Kepercayaan

1. **Kasir (perangkat Kelas A, `Session<Cashier>`):** dipercaya memproses penjualan dan memperbarui PII operasional minimal (`P2`) hanya bila memiliki kapabilitas `pii_upsert`. **Tidak** dipercaya mengakses data Owner (`P3`), menjalankan `PII_ERASE`, maupun melihat HPP (`R2`).
2. **Owner (`Session<Owner>`):** pemegang otoritas eksklusif `pii_erase`, akses `owner_vault.db` (`DEK_owner`), dan `owner_neuro_memory.db` (`DEK_neuro_owner`). Tetap dibatasi *legal hold* `ar_open_invoices` di server agar penghapusan PII tidak menghilangkan dasar penagihan piutang aktif.
3. **Peer LAN Toko (`12A`):** hanya menerima replikasi `LanPiiSyncBatch` di atas `mTLS 1.3 + X25519MLKEM768` dan wajib memverifikasi tanda tangan via `atago_core::pii_envelope::verify()` (serta tanda tangan konfirmasi server untuk *tombstone* `PII_ERASE`). Peer `Cashier` tidak pernah menerima `P3` maupun HPP.
4. **Server Aplikasi (`atago-server`):** memproses `PII_UPSERT`/`PII_ERASE` pada rute terpisah dari `/v1/sync/ingest` dan memanggil verifikator murni `atago_core::pii_envelope`. Tidak menyediakan pencarian berbasis PII (`K-2`).
5. **Superuser PostgreSQL 18:** secara eksplisit berada **di luar model ancaman kriptografi server** (`ADR-0176 §5`). Isolasi antar-tenant tetap ditegakkan dengan `ENABLE`/`FORCE ROW LEVEL SECURITY` terhadap seluruh *role* aplikasi.
6. **Cadangan Database & Arsip WAL:** dianggap dapat dibaca pasca-retensi bila tidak kedaluwarsa. Oleh karena itu cadangan yang memuat `tenant_party_pii` dibatasi retensinya (`<= 35 hari` usulan, Bab 10), sedangkan arsip dingin WORM Parquet wajib 100% bebas PII.
7. **Log, `RejectLog`, `RoundLogger`, *Blackbox Ring Buffer*, & `stdout`:** dianggap artefak jangka panjang dengan akses operasional luas; dilarang memuat PII mentah, token sesi/pairing, kunci, atau payload event (Bab 9).
8. **Cloud VLM Opt-In (`atago-neuro-runtime/src/pii_redactor.rs`, Annex A `NL-06`):** pihak ketiga eksternal yang hanya boleh menerima teks baris nota yang telah melewati *allowlist* zona vertikal, penyaringan pola identitas/angka sensitif, pratinjau layar, dan konfirmasi eksplisit manusia. Karena penyaringan berbasis pola masih berisiko meloloskan nama orang tanpa kata kunci header di dalam zona item, jalur ini wajib tetap *opt-in*.

---

## 4. Identitas Pseudonim, Tombstone, dan Isolasi Buku Besar

1. **Aturan `party_ref` (`ADR-0176` D5.1):**
   - `party_ref` adalah **16 byte acak kriptografis** (`UUIDv7` atau CSPRNG murni), **BUKAN** hasil hash/turunan dari nama, nomor telepon, NIK, maupun alamat.
   - Pada skema event `12B-3` (`3F`, `3H`, `sale` v2), kolom `customer_id`/`supplier_id`/`party_id` (`ID16`) berfungsi sebagai pseudonim di dalam buku besar.
2. **Isolasi absolut buku besar & arsip WORM:**
   - Tabel dan artefak berikut **DILARANG** memuat nama, telepon, alamat, nomor identitas, atau teks bebas identitas: `append_only_ledger.payload`, `ledger_entries`, `projected_events`, `sync_inbox`, arsip Parquet dingin, dan amplop WORM.
   - Setiap penghapusan PII pelanggan **tidak** memodifikasi atau menghapus baris buku besar, entri jurnal, maupun digest checkpoint.
3. **Tombstone permanen & pelanggan kembali (dipertegas `H5-β` / `E-09`):**
   - `PII_ERASE` membentuk *tombstone* sebagai **keadaan penyerap permanen** untuk `party_ref` terkait (selalu menang atas semua `PII_UPSERT` berapa pun `occurred_at_us`-nya; bukan adu timestamp LWW). LWW ketat `(occurred_at_us, envelope_hash)` hanya berlaku antar-`PII_UPSERT` sebelum `Erased`.
   - Setelah *tombstone* aktif, setiap `PII_UPSERT` berikutnya atas `party_ref` yang sama **WAJIB ditolak** (`PiiRejectCode::PartyRefErased`).
   - Pelanggan yang kembali bertransaksi setelah `PII_ERASE` **WAJIB** diberikan `party_ref` 16 byte acak baru sehingga tidak menautkan ulang identitas baru ke sejarah *tombstone* lama.

---

## 5. Penyimpanan PII, Kripto, dan Jejak Audit Bebas PII

1. **Server (`tenant_party_pii`, PostgreSQL 18 migrasi `0055_*`, `E-08` + `U-06` + `E-11`):**
   - Tabel mutabel `atago.tenant_party_pii` di luar rantai hash `append_only_ledger`, wajib `ENABLE ROW LEVEL SECURITY` dan `FORCE ROW LEVEL SECURITY` berbasis `atago.current_tenant()`.
   - **Hanya menyimpan byte `envelope` utuh** (nol kolom plaintext nama/telepon, nol indeks SQL atas PII); `H5` mengimplementasikan `party_kind = CUSTOMER (1)` saja (`SUPPLIER (2)` dan `STAFF (3)` dicadangkan per `U-11`). Penghapusan (`PII_ERASE`) mengosongkan `envelope` menjadi `NULL` sembari mempertahankan *tombstone* permanen.
   - **Tidak diekspor** ke arsip dingin Parquet maupun penyimpanan objek WORM.
2. **Klien Kelas A — Pemisahan Realistis `vault.db` vs `owner_vault.db` (`Q5-3`, `E-01`, `E-12`):**
   - **`vault.db` (`DEK_main`):** tabel mutabel `local_party_pii` menyimpan **hanya PII operasional minimal Kasir (`P2`)** sebagai byte `envelope` utuh (nol kolom plaintext, nol indeks SQL atas PII; pencarian di RAM dan di-*zeroize* saat *idle lock*/ganti shift). Tabel lokal `local_party_pii`, `local_party_tombstones`, `pii_outbox`, dan `local_pii_verify_keys` seluruhnya membawa kolom `tenant_id BLOB(16)` eksplisit (bukan `local_meta['tenant_id']`).
   - **`owner_vault.db` (`H3` `ADR-0179`, `DEK_owner`, `LEGACY_OWNER_TABLES_MAX = 0`) & `owner_neuro_memory.db` (`DEK_neuro_owner`):** `owner_vault.db` sudah aktif sejak `H3` untuk seluruh data sensitif khusus Owner (`P3`); `H5` tidak menyimpan PII `P3` di `vault.db`.
3. **Mekanisme penghapusan & jejak audit bebas PII (`K-1` + `Q5-1`, `E-05`, `E-08`):**
   - Penghapusan PII mengosongkan byte `envelope` (`NULL` di `atago.tenant_party_pii` PG18, dan hapus baris di `local_party_pii` SQLCipher) sembari mempertahankan *tombstone* permanen.
   - Setiap operasi `PII_UPSERT` dan `PII_ERASE` mencatat satu baris ke tabel audit *append-only* `atago.pii_audit_log` (bebas PII mentah) berisi: `tenant_id`, `party_ref`, `envelope_hash = BLAKE3(preimage)` (stabil terhadap padding ember dan encoding tanda tangan, tetap mengikat `nonce_128`), `actor_id`, `device_id`, `occurred_at_us`, dan `op_kind` (`UPSERT` | `ERASE`).
   - Karena setiap amplop PII **WAJIB** memuat `nonce_128` (nonce/salt acak 128-bit CSPRNG per operasi, `Q5-1`, `!= 0`), `envelope_hash` tidak dapat diuji menggunakan serangan *dictionary*/*brute-force* terhadap ruang data berentropi rendah seperti nomor telepon (`0800-0000-0000`) atau nama pendek.
   - ***Crypto-shredding* per-pihak** ditunda; hanya diaktifkan apabila kajian penasihat hukum pada **Bab 14** (`LQ-03`) mewajibkan penghapusan instan dari cadangan database yang belum kedaluwarsa.
4. **Higiene PRAGMA SQLCipher (dikoreksi `H5-β` / `E-02`, `E-03`):**
   - **`owner_vault.db` (`EVID-H5-22`):** tetap `journal_mode = DELETE` + `secure_delete = ON` + `temp_store = MEMORY` + `auto_vacuum = INCREMENTAL` (tidak ada berkas `-wal`).
   - **`vault.db` (`LocalDb::open`, `EVID-H5-21`):** tetap `journal_mode = DELETE` (bukan WAL) + `temp_store = MEMORY` + `auto_vacuum = INCREMENTAL`, dan **wajib** menambahkan **`PRAGMA secure_delete = ON`** + readback *fail-closed* pada setiap titik buka koneksi.
   - **`atago-neuro-memory` (`sqlcipher_store.rs`, mode `WAL`, `EVID-H5-23`):** **wajib** menambahkan **`PRAGMA secure_delete = ON`**, **`PRAGMA temp_store = MEMORY`**, dan **`PRAGMA wal_checkpoint(TRUNCATE)`** saat *idle lock*/tutup agar residu tidak bertahan di berkas `-wal`.

---

## 6. Kontrak Amplop PII (Spesifikasi Target `H5`)

> **Peringatan zona beku:** Byte fixture Vektor Emas **`VE-007`** (amplop PII) ditunda ke **`H5-γ`** dalam format array byte Rust `[u8; N]` (`0` string hex 64-karakter). Kontrak struktural final dikunci di bawah dan pada **Addendum `H5-β`**.

1. **Modul murni & pemisahan rantai (`ADR-0176` D5.2):**
   - Verifikasi amplop PII **WAJIB** tinggal di modul murni **`atago_core::pii_envelope`** (bebas SQL, bebas jaringan, bebas jam OS; waktu lewat argumen `clock_now`).
   - Amplop PII **TIDAK melewati `atago_core::admit()`** dan **TIDAK pernah menyentuh `device_prev_hash`** rantai buku besar agar penolakan PII tidak memutus sinkronisasi penjualan.
2. **Domain separation & preimage terkunci (`"ATAGO_PII_V1:"`, `E-05`, `E-07`, `U-02`, `U-04`):**
   - Encoding menggunakan CBOR deterministik (RFC 8949 §4.2.1, tanpa *null*, tanpa *float*, tanpa *indefinite length*, kunci tak dikenal ditolak), **tanpa kompresi** (`K-3`).
   - Preimage tanda tangan perangkat + aktor:
     `UTF-8 "ATAGO_PII_V1:"(13) || schema(u8) || op(u8) || tenant_id(16) || device_id(16) || actor_id(16) || party_ref(16) || nonce_128(16) || occurred_at(i64 BE) || body_cbor`
   - Field wajib `nonce_128` (128-bit / `16` byte acak CSPRNG per operasi, `!= 0`) memenuhi `Q5-1`; **`envelope_hash = BLAKE3(preimage)`** (stabil terhadap padding ember dan encoding tanda tangan).
   - Tanda tangan Ed25519 perangkat dan aktor diverifikasi dengan **`verify_strict`**; sertifikat kapabilitas (maks 4.096B) tetap **di luar amplop**, diverifikasi dari DB server / `store_roster_cache` (`STORE_ROSTER_SCHEMA_V1` sudah lengkap 5 komponen, `EVID-H5-01`..`02`).
3. **Kapabilitas & aturan operasi:**
   - **`PII_UPSERT`:** mewajibkan kapabilitas **`pii_upsert`**. Boleh dibuat secara *offline*, diresolusi secara LWW ketat `(occurred_at_us, envelope_hash)` antar-`PII_UPSERT` sebelum `Erased`, serta **selalu ditolak** bila `party_ref` sudah memiliki *tombstone* `PII_ERASE` (`E-09`, keadaan penyerap permanen).
   - **`PII_ERASE`:** mewajibkan kapabilitas **`pii_erase` eksklusif Owner** (dilarang diberikan kepada `Cashier`). Bersifat **wajib *online-only* via Jalur B** (`POST /v1/b/pii/erase`) agar tidak pernah terjadi *split-brain* dengan *legal hold* di server.
4. **Penegakan 3 *legal hold* & `SyncNotSettled` (dikoreksi `H5-β` / `U-07`, `U-08`, `N-02`):**
   - Pada Jalur B server, `pii_api_erase` **wajib** menjalankan *locking upsert* pada `atago.party_hold_guard` sebelum memeriksa 3 kewajiban aktual:
     1. `atago.ar_open_invoices`: `remaining_minor > 0` (dan `status IN ('OPEN', 'PARTIAL')`) -> `PII_ERASE_BLOCKED_ACTIVE_AR` (mengoreksi `open_balance_minor`).
     2. `atago.customer_advance_balances`: `balance_minor <> 0` -> `PII_ERASE_BLOCKED_ADVANCE_BALANCE`.
     3. `atago.customer_container_balances`: `loaned_qty > 0 OR deposit_qty > 0 OR deposit_minor > 0` -> `PII_ERASE_BLOCKED_ACTIVE_CONTAINER` (mengoreksi `loan_qty`).
   - `atago.price_books.customer_id` (`0030`) **bukan** *legal hold* (`N-02`). Rincian *locking upsert*, trigger `AFTER INSERT OR UPDATE`, dan `SyncNotSettled` terarah ada pada **Addendum `H5-β` §B.3–§B.4**.
   - Hanya setelah server menerima `PII_ERASE`, mengosongkan `envelope` (`NULL`), mencatat baris audit `envelope_hash`, dan mengembalikan bukti *tombstone* bertanda tangan KMS server (`PiiTombstoneSigner` dengan `server_key_id`), perangkat Owner boleh menghapus baris `local_party_pii` dan menyebarkan *tombstone* terkonfirmasi tersebut ke LAN (`LanPiiSyncBatch`) serta ke Jalur A server (`/v1/pii/sync`, `Q5-2`).
5. **Enum penolakan terpisah (`PiiRejectCode`):**
   - Tidak menyentuh enum beku `RejectCode` milik `admit()`. Nilai minimal:
     `MalformedEnvelope`, `InvalidPadding`, `UnsupportedSchema`, `UnsupportedPartyKind`, `InvalidNonce`, `InvalidSignature`, `DeviceNotActive`, `MissingCapability`, `ClockDrift`, `EraseMustBeOnline`, `PiiEraseBlockedActiveAr`, `PiiEraseBlockedAdvanceBalance`, `PiiEraseBlockedActiveContainer`, `SyncNotSettled`, `PartyRefErased`, `StaleVersion`, `PayloadTooLarge`.

---

## 7. Pencarian, Normalisasi, Deduplikasi, dan Anti-Oracle

1. **Pencarian & deduplikasi lokal di memori (`K-2`):**
   - Pencarian nama/nomor kontak pelanggan dan deteksi duplikat **WAJIB** dilakukan **di memori klien** atas baris `local_party_pii` yang sudah didekripsi selama sesi aktif, lalu dibersihkan saat *idle lock* atau ganti *shift*.
   - **DILARANG** membuat indeks SQL persisten berbasis PII (`CREATE INDEX ... ON local_party_pii(phone)` atau sejenisnya), FTS persisten atas PII, maupun *trie* di disk.
   - **DILARANG** menyimpan *unkeyed hash* atas nama, nomor telepon, atau alamat untuk keperluan deduplikasi.
2. **Larangan pencarian server:**
   - `atago-server` **tidak** menyediakan endpoint pencarian/filter berdasarkan nama, nomor telepon, alamat, maupun fragmen teks PII. Kueri server hanya menerima `tenant_id` (dari sesi) dan `party_ref` 16 byte.
3. **Anti-*existence oracle*:**
   - Pesan galat ke klien tidak boleh membocorkan apakah suatu nomor telepon atau nama pernah terdaftar sebelum *tombstone* `PII_ERASE`.
   - Pelanggan yang kembali pasca-`PII_ERASE` diperlakukan sebagai entitas baru dengan `party_ref` 16 byte acak baru (Bab 4).

---

## 8. Transportasi Wire, `LanPiiSyncBatch`, dan Sinkronisasi Tombstone Jalur A

1. **Pengecualian kompresi & *fixed-size bucket padding* (`K-3`, `E-06`, `U-03`):**
   - Mengacu `docs/adr/0164-k2-rkyv-zstd-dict-and-wire-negotiation.md` (§10, §12, §14), framing **`AGZ\x01`** dan kamus `Zstd` bersama hanya diizinkan pada `LanEnvelopeBatch` (`>= LAN_COMPRESS_MIN_BODY_BYTES`) dan halaman cache `rkyv`.
   - **Amplop PII, `LanPiiSyncBatch`, dan balasan `/v1/pii/sync` maupun `/v1/b/pii/erase` DILARANG keras dikompres** (bebas framing `AGZ\x01`, `zstd`, dan kompresi HTTP; `EVID-H5-04`, `EVID-H5-19`) agar kebal terhadap *compression oracle* (*CRIME*/*BREACH*).
   - Setiap amplop PII pada transpor kawat **WAJIB di-*pad* ke ember ukuran tetap** `{256, 512, 1024, 2048, 4096}` byte dengan format framing **`u16 BE len || CBOR_kanonik || 0x00*`**; decoder **wajib *fail-closed*** bila terdapat byte padding bukan `0x00` atau ukuran ember bukan minimal (amplop yang melebihi `4096` byte ditolak `PiiRejectCode::PayloadTooLarge`).
2. **Replikasi LAN P2P (`LanPiiSyncBatch`, `ADR-0176` D5.4):**
   - Berjalan sebagai jenis bingkai terpisah `LanPiiSyncBatch` di atas kanal **`mTLS 1.3 + X25519MLKEM768`**, terpisah tegas dari `LanEnvelopeBatch` ledger sehingga tidak pernah masuk `local_events` atau WORM.
   - Peer penerima wajib memverifikasi setiap amplop menggunakan `atago_core::pii_envelope::verify()` (dan untuk *tombstone* `PII_ERASE`, wajib memverifikasi tanda tangan konfirmasi server) sebelum menerapkan ke `local_party_pii`.
3. **Sinkronisasi Jalur A terpisah untuk propagasi `PII_UPSERT` & *tombstone* `PII_ERASE` (`Q5-2`, menutup `G-2`):**
   - Perangkat Kasir yang berada di luar jaringan LAN perangkat Owner **tetap wajib** menerima `PII_UPSERT` terbaru dan *tombstone* `PII_ERASE` dalam waktu terbatas.
   - Jalur ini **WAJIB** menggunakan **endpoint terpisah** (mis. `/v1/pii/sync` di atas TLS 1.3 + SPKI Pinning `>= 2` pin) dan **tabel antrean/watermark terpisah** di PG18 (bukan `/v1/sync/ingest` dan **BUKAN** `sync_inbox`, menjaga `sync_inbox` 100% bebas PII per `ADR-0176` D5.1).
   - Balasan `/v1/pii/sync` menggunakan *watermark* monotonik per tenant (`pii_sync_seq`), dikirim tanpa kompresi dengan *padding* ember tetap (`K-3`), dan hanya berisi baris sesuai lingkup peran (Kasir hanya `P2`, tidak pernah `P3`).

---

## 9. Log, Blackbox Ring Buffer, Struk ESC/POS, dan Redaksi Debug

1. **Redaksi `Debug` wajib (`NL-11` di Annex A `e05c7c9`):**
   - Fakta Annex A: [ppob_biller_types.rs](file:///home/galang/Documents/atago/AtaGo-Warung/crates/atago-server/src/ppob_biller_types.rs#L79-L118) menurunkan `#[derive(Debug)]` pada `PpobInquiryRequest` dan `PpobExecuteRequest` yang memuat `raw_customer_target`.
   - Aturan normatif target `H5`/`H2-R2`: setiap struct yang memuat PII mentah atau `raw_customer_target` **WAJIB** membungkus field sensitif dengan `Redacted<T>` atau mengimplementasikan `fmt::Debug` manual yang tidak pernah mencetak nilai mentah.
2. **Higiene *Blackbox Ring Buffer*, `reject_log`, & `round_log`:**
   - *Blackbox Ring Buffer* (slot tetap `16 byte` di RAM, `K3-γ`) tetap dilarang menyimpan string, payload event, PII, token, atau kunci.
   - [reject_log.rs](file:///home/galang/Documents/atago/AtaGo-Warung/crates/atago-admit/src/reject_log.rs#L13-L66) dan [round_log.rs](file:///home/galang/Documents/atago/AtaGo-Warung/crates/atago-admit/src/round_log.rs#L1-L100) (`NL-10`) hanya mencatat ID hex 16 byte dan nama kode stabil; jalur log PII kelak wajib mengikuti disiplin yang sama.
3. **Pencegahan kebocoran parameter kueri PG18:**
   - *Statement logging* PostgreSQL produksi dilarang mencatat parameter bind (`log_statement = 'none'` atau tanpa nilai bind PII) pada kueri yang menyentuh `tenant_party_pii`, `ppob_intents`, maupun endpoint `/v1/pii/sync`.
4. **Struk thermal & `ReceiptViewState` (`NL-12`):**
   - [receipt.rs](file:///home/galang/Documents/atago/AtaGo-Warung/crates/atago-client-engine/src/receipt.rs#L53-L79) memuat `order_label` dan `note` yang mengalir ke `escpos_lines`/`escpos_text` (Zero-HPP tetap terjaga). Selama baseline `A.2` masih memiliki kunci `TEXT_FREE`, UI wajib mengingatkan kasir agar tidak memasukkan nama lengkap/nomor telepon pelanggan pada `order_label`/`note`.
5. **Lintas-referensi temuan `stdout` `atago-agent` (`NL-13` di Annex A `e05c7c9`):**
   - [main.rs](file:///home/galang/Documents/atago/AtaGo-Warung/crates/atago-agent/src/main.rs#L198-L199) mencetak `ATAGO_AGENT_PAIRING_TOKEN` ke `stdout` saat startup (`P5`, di luar cakupan PII pihak tetapi merupakan risiko kebocoran rahasia lokal). Penanganannya dilacak lintas-referensi sebagai temuan keamanan terpisah pada audit/irisan `atago-agent` (bukan diubah oleh `H2-β`).

---

## 10. Matriks Retensi, Penghapusan, WORM, Cadangan, dan Arsip WAL

| Lapisan / Tabel | Isi PII / Terkait | Mekanisme Penghapusan | Batas Retensi Usulan | Catatan & Sumber |
| --- | --- | --- | --- | --- |
| `append_only_ledger`, `ledger_entries`, `projected_events` | Hanya `party_ref` (`P1`); saat ini masih ada `TEXT_FREE` baseline `A.2` dan `target_hash` (`P-2`) | **Tidak pernah dihapus/diubah** (`immutable`); remediasi lewat `H2-R2`/`H2-R3` | Permanen / ikut arsip `DETACH` `S3+` | `SAD §4`, `§7.5`, `§8.4` |
| `sync_inbox` | **0 byte PII** (hanya amplop ledger; `Q5-2` memisahkan PII) | Partisi harian `DETACH CONCURRENTLY` pasca-proses | `> 2` hari lalu `DROP` | `SAD §7.1`, `ADR-0176` D5.1 |
| Arsip dingin S3 WORM Parquet (`Garage`/`MinIO`) | **0 byte PII** (hanya `party_ref`) | Object Lock `COMPLIANCE` (tidak dihapus) | Sesuai retensi pembukuan (`LQ-01`) | `SAD §7.5`, `§8.4` |
| `atago.tenant_party_pii` (`H5`, `0055_*`) | Byte `envelope` `P2` mutabel (`CUSTOMER (1)`) | Kosongkan `envelope = NULL` saat `PII_ERASE` online-only (terblokir 3 *legal hold* `U-07` & `SyncNotSettled` `U-08`) | Sampai `PII_ERASE`; *tombstone* permanen | `K-1`, `U-06`, `U-07`, `U-11` |
| Tabel audit amplop PII `atago.pii_audit_log` (`H5`, `0055_*`) | Hanya `envelope_hash = BLAKE3(preimage)` (dengan `nonce_128`), `actor_id`, `device_id`, `occurred_at_us`, `op_kind` (0 PII mentah) | *Append-only* (tanpa PII) | Mengikuti retensi audit (`LQ-01`) | `K-1` + `Q5-1`, `U-02` |
| `local_party_pii`, `local_party_tombstones`, `pii_outbox`, `local_pii_verify_keys` (`vault.db`, `H5`) | Hanya `P2` minimal Kasir (`envelope` utuh) + *tombstone* + antrean + pubkey *verify* (`Q5-3`, `E-12`) | `DELETE` baris `local_party_pii` pasca-tombstone atau purge atomik `RecoveryDrainOnly` (`U-09`); `local_party_tombstones` dipertahankan; `pii_outbox` di-drain `upload_only`; `secure_delete = ON` (`E-02`) | `local_party_pii` sampai *tombstone* / `RecoveryDrainOnly` | `E-04`, `U-01`, `U-09`, errata `vault-recovery-v1` §3.5 & §6.4 |
| `owner_vault.db` (`H3` `ADR-0179`) & `owner_neuro_memory.db` | `P3` (pemasok, nota modal, `owner_supplier_receipts`, `alias_display`) | Kebijakan Owner + `secure_delete = ON` (`owner_vault.db`: mode `DELETE`, `E-02`; `neuro_*.db`: `WAL` + `wal_checkpoint(TRUNCATE)`, `E-03`) + `prune` 365 hari | Dikonfirmasi pada `LQ-01` | `Q5-3`, `E-01`..`E-03` |
| `parked_carts` (`NL-01`) & `tender_sagas` (`NL-02`) | `label` <=64 byte (`MAX_PARKED_CART_LABEL_BYTES`), snapshot tagihan lokal | Dihapus saat selesai/batal/`PinWipe`/`RecoveryDrainOnly` (`H4`, `vault-recovery-v1.md` §6.4) | Sementara (selama keranjang/saga aktif) | Annex A `NL-01`, `NL-02`, `E-04` |
| `atago.ppob_intents` (`NL-08`, `0052`) | `customer_target_masked` (<=64 byte), `target_hash` (32 byte) | **Target `H2-R2`:** scrub `target_hash` operasional setelah status terminal + masa rekonsiliasi selesai | Usulan: `<= 30 hari` pasca-terminal (dikonfirmasi `H2-R2` & `LQ-06`) | `D-3`, Annex A `NL-08` |
| `atago.tenant_ai_dedup_cache` (`NL-09`, `0054`) | `request_blake3`, `reply_cbor` (<=262144 byte) | *Lazy expiration* (`expires_at > now()` saat baca) & `ON CONFLICT DO UPDATE`; **belum ada job purge `DELETE` fisik** (tindak lanjut migrasi `0057_*` sebelum Cloud VLM produksi) | TTL `60..=86400` dtk (baku `3600` dtk), diaudit `H5-θ` (`ADR-0181` §3) | Annex A `NL-09` |
| Cadangan PG18 & arsip WAL (POP `H7`) | Dapat memuat salinan `tenant_party_pii` sebelum penghapusan | Rotasi & penghapusan cadangan kedaluwarsa otomatis | **`<= 35 hari`** (usulan, `ADR-0176` D5.3; wajib selaras arsip WAL di POP `H7`) | `LQ-03` |

---

## 11. Remediasi Temuan Nyata, Migrasi, dan Kompatibilitas Mundur

Seluruh temuan nyata dari Annex A (`e05c7c9`) dijadwalkan sebagai irisan kecil terpisah **tanpa mengubah `SAD §4`, `atago_core::admit()`, enum `RejectCode`, maupun Vektor Emas `001`–`005`**.

1. **`H2-R1` — Perbaikan kontradiksi `D3d` (`D-2 = (a)`, wajib sebelum `H4`):**
   - **Masalah (`A.4`):** `create_quick_sku` ([provisional_sku_flows.rs](file:///home/galang/Documents/atago/AtaGo-Warung/crates/atago-client-engine/src/engine_core/provisional_sku_flows.rs#L105-L177)) menulis `catalog_item_upsert` yang terdaftar sebagai `TimePolicy::StrictLww` (15 menit, [catalog_lww.rs](file:///home/galang/Documents/atago/AtaGo-Warung/crates/atago-core/src/catalog_lww.rs#L55-L68)), bukan `OfflinePos` seperti tertulis di `ADR-0176` D3d.
   - **Keputusan:** tambahkan tipe event baru **`quick_sku_create`** (*create-only*, `TimePolicy::OfflinePos`, `JournalPolicy::Forbidden`, **Zero-HPP** tanpa field `cost_price_minor`). `catalog_item_upsert` tetap `TimePolicy::StrictLww` untuk mutasi katalog eksisting.
2. **`H2-R2` — Penghapusan `target_hash` tanpa kunci dari payload `ppob_sale` (`D-3 = (b)`, wajib sebelum pilot uang sungguhan):**
   - **Masalah (`P-2`, `NL-08`):** `ppob_sale` schema 1 memasukkan `target_hash` (`BLAKE3` tanpa kunci atas `prefix || tenant_id || product_code || ":" || raw_target`, [ppob_common.rs](file:///home/galang/Documents/atago/AtaGo-Warung/crates/atago-core/src/ppob_common.rs#L230-L249)) ke buku besar/WORM.
   - **Keputusan:** terbitkan **`ppob_sale` schema v2** yang **menghapus `target_hash` dari payload ledger** dan mengikat transaksi ke `atago.ppob_intents` melalui `intent_id` unik 16 byte. Verifikasi anti-substitusi `POSTPAID` (`0053` `ppob_api_verify_intent_target_hash`) tetap berjalan di tabel operasional mutabel `atago.ppob_intents` (di luar buku besar/WORM), disertai aturan retensi/scrub `target_hash` operasional setelah status terminal (Bab 10).
   - **Tindak lanjut terkait:** `sn_hash` pada `ppob_settled` (Annex A `A.2`) turut diaudit pada irisan `H2-R2` yang sama; `ppob_sale` schema 1 tetap diterima untuk kompatibilitas mundur *replay* historis.
3. **`H2-R3` — Penggantian `note` bebas menjadi kode tertutup (`D-4 = (a)`):**
   - **Masalah (`P-1`, `NL-14`):** `note` bebas (`MAX_NOTE_BYTES = 256`) hadir pada 12 tipe event dan disalin ke digest checkpoint ([checkpoint_12b2_flow_rows.rs](file:///home/galang/Documents/atago/AtaGo-Warung/crates/atago-core/src/checkpoint_12b2_flow_rows.rs#L55), [checkpoint_12b3_append_rows.rs](file:///home/galang/Documents/atago/AtaGo-Warung/crates/atago-core/src/checkpoint_12b3_append_rows.rs#L217)).
   - **Keputusan:** naikkan schema untuk mengganti `note` bebas menjadi **kode tertutup** pada **4 tipe event yang terikat `customer_id`/`party_id`**:
     1. `customer_deposit_in`
     2. `container_loan_return`
     3. `container_deposit_refund`
     4. `ar_ap_adjustment`
   - Tipe memo operasional lain, `order_label`, `reason`, dan `parked_carts.label` dikelola melalui **baseline menyusut Tabel A.2** ditambah larangan pengisian identitas pribadi di UI/RFC.
   - **Kompatibilitas checkpoint:** representasi baris **Checkpoint V5/V6** tetap kompatibel mundur; pada schema baru, field `note` pada baris checkpoint diisi string kosong `""` tanpa mengubah struktur atau digest event lama.
4. **Konteks migrasi (`V-1`):** sesuai `ADR-0176 §4` (`V-1` terkonfirmasi 2026-12-19), **belum ada vault lapangan aktif**, sehingga `H2-R1`, `H2-R2`, dan `H2-R3` tidak memerlukan migrasi data produksi pelanggan.

---

## 12. Batas Tegas Lintas Irisan dan Putusan Urutan `H5` vs `12B-5γ`

1. **Putusan resmi urutan (`D-1 = (a)`):**
   - Berdasarkan Annex A `§A.5`, seluruh spesifikasi `12B-5γ` (*Titip Sisa*, *Picking Slip*, nota WA, dan antrean verifikasi transfer) memiliki **0 field nama/telepon pelanggan** dan hanya menggunakan pengenal 16 byte.
   - Oleh karena itu, **`H5` TIDAK wajib mendahului `12B-5γ`**.
2. **Tiga syarat pengikat keras untuk `12B-5γ`:**
   1. **Nol kunci `TEXT_FREE` baru** pada payload buku besar mana pun yang ditambah `12B-5γ`.
   2. Referensi pelanggan pada `12B-5γ` **hanya** menggunakan **`customer_id` 16 byte** (`ID16`).
   3. Setiap kunci wire baru di `crates/atago-core/src` **WAJIB** didaftarkan dan diklasifikasikan pada **Annex A Tabel A.1** serta lulus pemindai **`H2-γ`**.
3. **Matriks tanggung jawab lintas irisan:**

| Irisan | Tanggung Jawab PII / Side-Channel |
| --- | --- |
| **`H2-α`** (selesai `e05c7c9`) | Inventaris fakta Annex A (`A.0`–`A.6`). |
| **`H2-β`** (dokumen ini) | RFC normatif 14 bab, kunci keputusan `K-1`–`K-5`, `Q5-1`–`Q5-3`, `D-1`–`D-4`, `Q6`. |
| **`H2-γ`** | Uji integrasi pemindai otomatis di `crates/atago-core/tests/` (Bab 13); jumlah gate `gates.sh` tetap `13`. |
| **`H2-R1`** (sebelum `H4`) | Tipe event baru `quick_sku_create` (`OfflinePos`, *create-only*, `Forbidden`, Zero-HPP). |
| **`H2-R2`** (sebelum pilot uang) | `ppob_sale` schema v2 tanpa `target_hash` + aturan scrub `target_hash` di `ppob_intents` + `Debug` aman `raw_customer_target`. |
| **`H2-R3`** | Kode tertutup pengganti `note` bebas pada 4 tipe event terkait `customer_id`/`party_id` + kompatibilitas checkpoint `""`. |
| **`H3`** | Pemisahan fisik `owner_vault.db` (`DEK_owner`, `P3`) dan `owner_neuro_memory.db` (`DEK_neuro_owner`). |
| **`H4`** | `vault_recovery.bin` (`VE-006`) & alarm `SYNC_OVERDUE` per `TimePolicy` (bergantung `H2-R1`). |
| **`H5`** | `atago_core::pii_envelope` (`VE-007`), `tenant_party_pii`, `local_party_pii` (`vault.db`), tabel audit `envelope_hash`, `LanPiiSyncBatch`, Jalur A `/v1/pii/sync`, `PRAGMA secure_delete = ON` + kebijakan WAL, dan klasifikasi staf (`P4`). |
| **`H7`** | POP retensi cadangan `<= 35 hari`, rotasi arsip WAL, dan runbook insiden permintaan hapus data. |

---

## 13. Spesifikasi Gerbang dan Pemindai Otomatis (`H2-γ`)

1. **Penempatan & anggaran gerbang (`K-4`):**
   - Pemindai diimplementasikan sebagai **uji integrasi Rust di dalam `crates/atago-core/tests/`** sehingga otomatis ikut dijalankan oleh gate `test` yang sudah ada.
   - **Jumlah `run_gate` non-fast pada `scripts/gates.sh` tetap tepat `13`** (nol diff pada `scripts/gates.sh`).
2. **Empat lapis pemeriksaan pemindai `H2-γ`:**
   1. **Allowlist tunggal (Annex A Tabel A.1):** mem-parse seluruh baris `KEY_*` dan `EXT_NS_*` non-uji di `crates/atago-core/src` dan memastikan setiap `(berkas, konstanta, kunci_wire)` terdaftar di Tabel A.1 dengan salah satu dari 9 kelas sah (`UNKNOWN` ditolak untuk kode baru).
   2. **Baseline menyusut (Annex A Tabel A.2):** membatasi kunci kelas `TEXT_FREE`, `TEXT_ACCOUNT`, dan `HASH32` tanpa kunci hanya pada entri bernama dan bertanggal di Tabel A.2 dengan konstanta batas eksplisit **`BASELINE_MAX_ENTRIES`** (hanya boleh turun saat `H2-R2`/`H2-R3` selesai, dilarang naik).
   3. **Denylist nama field (lapis kedua):** menolak setiap kunci baru yang mengandung substring identitas berisiko (seperti `phone`, `telp`, `whatsapp`, `nik`, `ktp`, `npwp`, `email`, `address`, `alamat`, `customer_name`, `full_name`, `nama_`, `rekening`).
   4. **Pindai *dump* pelengkap (pola `R2`, dikoreksi `H5-β` / `E-10`):** pada uji integrasi `H5`, memindai *dump* runtime `local_events`, `sync_inbox`, `append_only_ledger`, `ledger_entries`, dan `projected_events` (menggantikan target dump Parquet karena `S3+` dibekukan) terhadap token PII fiktif uji (`"Warung Contoh"`, `"0800-0000-0000"`) untuk memastikan nol kebocoran lintas jalur. Kelas tertutup `PII_SIDECHANNEL` diatur pada **Addendum `H5-β` §B.6** (`U-10`).

---

## 14. Pertanyaan Hukum dan Kebijakan Terbuka (Non-Pemblokir)

Sesuai keputusan **`Q6`**, butir berikut **tidak memblokir** ratifikasi RFC ini maupun pengerjaan `H2-γ`/`H2-R1`/`12B-5γ`, dan wajib dikaji bersama penasihat hukum secara paralel sebelum `H5` dan pilot uang sungguhan:

- **`LQ-01` — Konflik retensi pembukuan vs hak hapus UU PDP:** jangka waktu retensi wajib pajak/akuntansi atas `append_only_ledger`, `ledger_entries`, dan arsip WORM (yang hanya memuat `party_ref` + nominal, tanpa nama/telepon), serta apakah pseudonimisasi `party_ref` pasca-`PII_ERASE` cukup memenuhi kewajiban penghapusan data pribadi.
- **`LQ-02` — Dasar hukum *legal hold* kewajiban aktif (`U-07`):** apakah penolakan `PII_ERASE` selama `ar_open_invoices.remaining_minor > 0` (`status IN ('OPEN', 'PARTIAL')`), `customer_advance_balances.balance_minor <> 0`, atau `customer_container_balances` (`loaned_qty > 0 OR deposit_qty > 0 OR deposit_minor > 0`) sah sebagai pemenuhan hak/kewajiban kontraktual dan penagihan utang menurut UU PDP.
- **`LQ-03` — Retensi cadangan `<= 35 hari` vs *crypto-shredding*:** apakah siklus penghapusan cadangan `<= 35 hari` (plus rotasi arsip WAL) mencukupi batas waktu pemenuhan permintaan hapus data, atau apakah *crypto-shredding* per-pihak wajib diaktifkan.
- **`LQ-04` — Transparansi & persetujuan pengolahan Cloud VLM *opt-in* (`pii_redactor.rs`):** syarat pemberitahuan privasi dan perjanjian pemrosesan data lintas batas (*cross-border transfer*) untuk penyedia Cloud VLM apabila tenant mengaktifkan fitur tersebut.
- **`LQ-05` — Batas penyimpanan data staf/aktor (`P4`, `K-5`):** masa retensi identitas dan riwayat akses staf pasca-berhenti bekerja (pemisahan antara `actor_id` permanen di buku besar vs atribut identitas staf mutabel).
- **`LQ-06` — Masa retensi `target_hash` dan `customer_target_masked` operasional pada `atago.ppob_intents`:** kesesuaian batas usulan `<= 30 hari` pasca-terminal terhadap kebutuhan sengketa biller/PPOB dan aturan perlindungan konsumen.
- **`LQ-07` — Prosedur & SLA penanganan permintaan subjek data (DSAR):** siapa yang berwenang memverifikasi identitas pemohon penghapusan/akses data pada toko ritel kecil, serta batas waktu respons operasional sebelum `PII_ERASE` dieksekusi Owner.

---

## Addendum `H5-β` — Errata & Keputusan Final (Basis `89f5666`)

Addendum ini bersifat **normatif dan mengikat** bagi seluruh irisan implementasi `H5-γ` s.d. `H5-θ`, disusun di atas inventaris fakta [party-pii-sidechannel-v1-annex-b-h5-inventory.md](party-pii-sidechannel-v1-annex-b-h5-inventory.md) (`EVID-H5-01`..`32`). Seluruh keputusan `U-01`–`U-12`, temuan baru `N-01`–`N-03`, dan koreksi errata `E-01`–`E-12` dikunci tanpa ambiguitas di bawah ini.

### A. Koreksi Errata `E-01`–`E-12` (Berbasis `EVID-H5-01`..`32`)

| Kode | Bagian Terdampak | Ketetapan Final `H5-β` | Bukti |
| --- | --- | --- | --- |
| **`E-01`** | §5.2 | `owner_vault.db` sudah ada sejak `H3` (`ADR-0179`, `LEGACY_OWNER_TABLES_MAX = 0`); `H5` tidak menyimpan PII `P3` di `vault.db`. | `EVID-H5-22`, `EVID-H5-25` |
| **`E-02`** | §5.4 | `owner_vault.db` tetap `journal_mode = DELETE` + `secure_delete = ON`; `vault.db` (`LocalDb::open`) tetap `DELETE` (bukan WAL) dan **wajib** menambahkan `PRAGMA secure_delete = ON` + readback *fail-closed* pada setiap titik buka koneksi. | `EVID-H5-21`, `EVID-H5-22` |
| **`E-03`** | §5.4 | `atago-neuro-memory` (`sqlcipher_store.rs`, mode `WAL`) **wajib** menambahkan `PRAGMA secure_delete = ON`, `PRAGMA temp_store = MEMORY`, dan `PRAGMA wal_checkpoint(TRUNCATE)` saat *idle lock*/tutup. | `EVID-H5-23` |
| **`E-04`** | §10 | Nasib tabel PII lokal saat `RecoveryDrainOnly` diatur oleh `U-09` dan diselaraskan via errata pada `vault-recovery-v1.md` §3.5 & §6.4. | `EVID-H5-24` |
| **`E-05`** | §5.3 vs §6.2 | Definisi tunggal **`envelope_hash = BLAKE3(preimage)`** (`U-02`): stabil terhadap padding ember dan encoding tanda tangan, tetap mengikat `nonce_128`. | `U-02`, `EVID-H5-28` |
| **`E-06`** | §8.1 | Format framing ember tetap `{256, 512, 1024, 2048, 4096}` byte adalah **`u16 BE len \|\| CBOR_kanonik \|\| 0x00*`** (`U-03`); decoder **wajib *fail-closed*** bila ada byte padding bukan `0x00` atau ukuran ember bukan minimal. Tegaskan `K-3`: **nol kompresi** (`AGZ\x01`/zstd/HTTP) pada seluruh wire & endpoint PII. | `EVID-H5-04`, `EVID-H5-19` |
| **`E-07`** | §6.2 | Sertifikat kapabilitas (maks 4.096B) tetap **di luar amplop**, diverifikasi dari DB server / `store_roster_cache` (`STORE_ROSTER_SCHEMA_V1` sudah lengkap 5 komponen, `U-04`). | `EVID-H5-01`, `EVID-H5-02` |
| **`E-08`** | §5.1, §5.3 | Klien (`local_party_pii`) dan server (`atago.tenant_party_pii`) **hanya menyimpan byte `envelope` utuh** (`U-06`: nol kolom plaintext nama/telepon, nol indeks SQL atas PII; pencarian di RAM dan di-*zeroize* saat *idle lock*/ganti shift). Penghapusan mengosongkan `envelope` (`NULL` di server, hapus baris di `local_party_pii`) sembari mempertahankan *tombstone* permanen. | `EVID-H5-25`, `EVID-H5-29` |
| **`E-09`** | §4.3 | *Tombstone* adalah **keadaan penyerap permanen** (selalu menang atas semua `PII_UPSERT` berapa pun `occurred_at_us`-nya; bukan adu timestamp LWW). LWW ketat `(occurred_at_us, envelope_hash)` hanya berlaku antar-`PII_UPSERT` sebelum `Erased`. | Kontrak `H5-β` |
| **`E-10`** | §13 lapis 4 | Target pindai runtime diganti dari dump Parquet (`S3+` dibekukan) menjadi `local_events`, `sync_inbox`, `append_only_ledger`, `ledger_entries`, dan `projected_events`. | Kontrak `H5-β` |
| **`E-11`** | Migrasi PG18 | `H5` menggunakan migrasi PG18 **`0055_*`** (`0054` adalah `0054_fase13b_heavy_brain_ai.sql`); catatan cadangan `0055+` di SAD §7.5 (di luar §4) digeser pada `H5-θ`. | `db/migrations/0054_*` |
| **`E-12`** | Skema lokal | Tabel lokal `local_party_pii`, `local_party_tombstones`, `pii_outbox`, dan `local_pii_verify_keys` membawa kolom `tenant_id BLOB(16)` eksplisit (bukan `local_meta['tenant_id']`). | `EVID-H5-24` |

### B. Kontrak Teknis Terkunci (`U-01`–`U-12`, `N-01`–`N-03`, & 6 Penguatan Arsitektur)

#### B.1. `atago_core::pii_envelope` & `VE-007` (`U-02`, `U-03`, `U-11`, `EVID-H5-28`)
- **Peta CBOR kanonik** (RFC 8949 §4.2.1, tanpa `null`, kunci tak dikenal ditolak *fail-closed*):
  `schema = 1`, `op` (`1 = UPSERT`, `2 = ERASE`), `tenant_id(16)`, `device_id(16)`, `actor_id(16)`, `party_ref(16)`, `nonce_128(16, != 0)`, `occurred_at(uint <= i64::MAX)`, `body`, `sig_device_ed25519(64)`, `sig_actor_ed25519(64)`.
- **`U-11` (Errata `K-5`):** `H5` mengimplementasikan **`party_kind = CUSTOMER (1)` saja**; nilai `SUPPLIER (2)` dan `STAFF (3)` dicadangkan (ditolak dengan `PiiRejectCode::UnsupportedPartyKind`).
  - Body `UPSERT`: `party_kind`, `display_name` (`1..=128` byte, bebas karakter kontrol), `contact_phone` opsional (`<= 32` byte).
  - Body `ERASE`: hanya `party_kind`.
- **Preimage amplop:**
  `"ATAGO_PII_V1:"(13) || schema(u8) || op(u8) || tenant_id(16) || device_id(16) || actor_id(16) || party_ref(16) || nonce_128(16) || occurred_at(i64 BE) || body_cbor`
- **`envelope_hash`:** `BLAKE3(preimage)` (`32` byte; tidak berubah oleh padding ember maupun encoding tanda tangan).
- **Framing ember tetap (`U-03`, `K-3`):** ukuran `{256, 512, 1024, 2048, 4096}` byte dengan tata letak `u16 BE len || CBOR_kanonik || 0x00*`. Decoder **wajib *fail-closed*** jika ada byte padding bukan `0x00` atau ukuran ember bukan ember minimal untuk `2 + len`.
- **Vektor Emas `VE-007` (`H5-γ`):** `crates/atago-core/tests/pii_envelope_golden.rs` + `pii_envelope_data.rs` menggunakan array byte Rust `[u8; N]`, diverifikasi skrip Python independen di scratch (`0` string hex 64-karakter, `0 diff` pada `scripts/**`).

#### B.2. Kunci *Tombstone* KMS, Distribusi *Append-Only*, & Pemisahan Verifikasi Live vs Historis (`U-05`, `N-03`, `EVID-H5-15..17`)
- **Signer KMS khusus:** trait baru `PiiTombstoneSigner` + adapter OpenBao Transit KMS (mengikuti pola `roster_signer.rs` + `vt_signer.rs`, terpisah dari kunci segel `atago-admit` dan `StoreRosterSigner`), membawa **`server_key_id: [u8; 16]`** eksplisit.
- **Preimage *tombstone*:**
  `"ATAGO_PII_TOMBSTONE_V1:" || schema(u8) || tenant_id(16) || party_ref(16) || erase_envelope_hash(32) || erased_at(i64 BE) || server_key_id(16)`
  membungkus amplop `PII_ERASE` asli Owner.
- **Distribusi kunci publik (`N-03`):** daftar kunci publik *tombstone* bersifat ***append-only*** (`Active` + `VerifyOnly` permanen, `>= 2` kunci aktif+cadangan), didistribusikan lewat respons TLS-pinned `/v1/pii/sync` dan `/v1/b/pii/erase` serta disimpan di `local_pii_verify_keys` (`vault.db`) tanpa mengubah `STORE_ROSTER_SCHEMA_V1`. Kunci publik *tombstone* **tidak pernah** dipelajari dari peer LAN.
- **Kontrak verifikasi terpisah (anti-*liveness bug* pasca-rotasi):**
  1. **Intake *live* (`POST /v1/b/pii/erase`):** mewajibkan kanal `JalurB`, peran Owner, perangkat/aktor/sertifikat berstatus `ACTIVE` saat ini, aksi `pii_erase`, dan `occurred_at` dalam `±15 menit`.
  2. **Verifikasi historis/LAN (`verify_tombstone`):** memverifikasi (a) tanda tangan server terhadap `server_key_id` di `local_pii_verify_keys` (`Active` atau `VerifyOnly`), (b) `erase_envelope_hash == BLAKE3(preimage)` serta kecocokan `(tenant_id, party_ref)`, dan (c) keabsahan tanda tangan Owner terhadap kunci/sertifikat pada rentang `occurred_at` (bukan status `ACTIVE` hari ini), sehingga *tombstone* berumur tahunan tetap diterima perangkat baru pasca-rotasi kunci/perangkat.

#### B.3. Migrasi PG18 `0055_*`, *Locking Upsert* Legal Hold, & Trigger `AFTER INSERT OR UPDATE` (`U-07`, `U-12`, `N-02`, `EVID-H5-07..14`)
- **4 tabel baru (`0055_*`):**
  1. `atago.tenant_party_pii` (menyimpan byte `envelope` utuh atau `NULL` saat `Erased`, plus kolom metadata *tombstone* & watermark).
  2. `atago.pii_audit_log` (*append-only*, bebas PII mentah).
  3. `atago.pii_sync_heads` (counter watermark monotonik berkunci baris — **bukan `SEQUENCE`**).
  4. `atago.party_hold_guard` (baris kunci serialisasi anti-*write-skew* dan penanda `late_obligation_at`).
  Seluruhnya wajib `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY` berbasis `atago.current_tenant()`, serta `REVOKE ALL` dari `PUBLIC` dan `atago_cashier_reader`.
- **RPC `SECURITY DEFINER`:** `pii_api_upsert`, `pii_api_pull`, `pii_api_erase` dengan `SET search_path = pg_catalog, atago`, `OWNER TO atago_rls_resolver`, dan pesan galat tersanitasi (anti-bocor hex `envelope` di `DETAIL`). `pii_api_erase` `GRANT EXECUTE` **hanya** ke `atago_auth_user` (`REVOKE ALL` dari `PUBLIC`, `atago_cashier_reader`, dan `atago_api_user`).
- **Koreksi kolom & 3 *legal hold* aktual (`U-07`):**
  1. `atago.ar_open_invoices`: `remaining_minor > 0` (dan `status IN ('OPEN', 'PARTIAL')`) → `PII_ERASE_BLOCKED_ACTIVE_AR` (mengoreksi `open_balance_minor` di §6.4).
  2. `atago.customer_advance_balances`: `balance_minor <> 0` → `PII_ERASE_BLOCKED_ADVANCE_BALANCE`.
  3. `atago.customer_container_balances`: `loaned_qty > 0 OR deposit_qty > 0 OR deposit_minor > 0` → `PII_ERASE_BLOCKED_ACTIVE_CONTAINER` (mengoreksi `loan_qty`).
  4. **`N-02`:** `atago.price_books.customer_id` (`0030`) **bukan** *legal hold* (tetap pseudonim UUID).
- **Anti-*write-skew* `READ COMMITTED`:** `pii_api_erase` **wajib** mengunci baris lewat ***locking upsert***:
  `INSERT INTO atago.party_hold_guard (tenant_id, party_ref) VALUES (...) ON CONFLICT (tenant_id, party_ref) DO UPDATE SET ...`
  **sebelum** menjalankan 3 kueri *legal hold* (bukan `SELECT ... FOR UPDATE` atas baris yang belum ada).
- **Trigger proyektor:** pasang trigger **`AFTER INSERT OR UPDATE`** (`SECURITY DEFINER`, `OWNER TO atago_rls_resolver`) pada ketiga tabel kewajiban (`ar_open_invoices`, `customer_advance_balances`, `customer_container_balances`) yang menyentuh `party_hold_guard` dan hanya mengisi `late_obligation_at` bila `NEW` menciptakan/menaikkan kewajiban positif (bukan saat pelunasan `>0 -> 0`).
- **Uji & disiplin `scripts/**` (`U-12`):** `0 diff` pada `scripts/**` (`test_db_*.sh` memuat `0055` secara dinamis via `find`); uji RLS, privilege negatif `PUBLIC`/`atago_cashier_reader`/`atago_api_user`, race dua koneksi, dan E2E PG18 ditulis lengkap di `crates/atago-server/tests/`.

#### B.4. `SyncNotSettled` Terarah & Perangkat Offline (`U-08`, `EVID-H5-11`)
- **Anti-*self-DoS* lintas pelanggan:** cek global hanya untuk `sync_inbox (processed_at IS NULL)` dan ketertinggalan `projection_offsets` (proyektor AR/advance/container). Untuk `pending_causal_events` dan `quarantined_deltas` (belum resolved/expired), server **wajib** mendekode CBOR dan memblokir `SyncNotSettled` **hanya** bila ada baris yang merujuk `p_party_ref` (atau *fail-closed* bila dekode gagal).
- **Perangkat offline:** perangkat yang belum sinkron ditampilkan sebagai peringatan daftar perangkat + waktu terakhir terlihat, membutuhkan konfirmasi eksplisit Owner, dan dicatat di `late_obligation_at` bila kewajiban masuk belakangan.

#### B.5. Antrean Klien `pii_outbox`, Drain `Upload-Only` `H4`, & Negosiasi `lan_hello` (`U-01`, `U-09`, `N-01`, `EVID-H5-05..06,24`)
- **`U-01`:** `pii_outbox` terpisah penuh dari `sync_outbox` buku besar.
- **`U-09` (Drain `upload_only`):** saat `RecoveryDrainOnly`, `local_party_pii` di-purge atomik, `local_party_tombstones` dan `local_pii_verify_keys` dipertahankan (agar *tombstone* yang ditarik selama drain tetap terverifikasi), dan `pii_outbox` (amplop pra-wipe yang sudah bertanda tangan) dikirim ke `/v1/pii/sync` dengan mode **`upload_only: true`** (hanya ACK + terima *tombstone*, **dilarang** mem-pull/menulis ulang `local_party_pii`); baris gagal permanen dilaporkan terpisah dan tidak menghalangi transisi `ReEnrollRequired`. Keempat tabel PII lokal (`local_party_pii`, `local_party_tombstones`, `pii_outbox`, `local_pii_verify_keys`) masuk cek silang `tenant_id` di `RecoveryVaultDb::verify_identity`.
- **`N-01` (`lan_hello` kanonik):** perluas `decode_hello_body` di `crates/atago-client-engine/src/lan_hello.rs` secara eksplisit dan deterministik agar menerima kombinasi kanonik `{supported_dict_ids?, pii_sync_v?}` (tetap menerima `[]` dan `[supported_dict_ids]` dari peer lama, tetap menolak kunci tak dikenal). Frame PII LAN baru (`LanPiiSyncBatch` dkk.) tidak pernah masuk `is_compressible_kind`.

#### B.6. Pemindai `H2-γ`, Reservasi Aksi, & Batas Klaim Penutupan (`U-10`, `EVID-H5-26..27,29..32`)
- **`U-10`:** tambahkan kelas tertutup `PII_SIDECHANNEL` di `h2_payload_pii_scanner` yang **hanya** berlaku pada `crates/atago-core/src/pii_envelope/**` dan mencakup **baik** `const KEY_*` maupun tuple CBOR inline `("...", CborValue::...)` sesuai allowlist tertutup amplop PII; `BASELINE_MAX_ENTRIES = 19` dan denylist 17 token tetap ketat di seluruh berkas lain. Tambahkan uji arsitektur bahwa `admit`, `type_registry`, `checkpoint_*`, dan encoder payload buku besar tidak mengimpor `pii_envelope`.
- **Reservasi aksi:** cadangkan `"pii_upsert"` dan `"pii_erase"` di `TypeRegistry::register_with_all_policies` mengikuti `APPROVE_ACTION`.
- **Batas `atago-ffi`/`atago-agent`:** `0` token `R2` (38 token terjaga), `PinPromptPurpose` tetap 3 varian, `PII_ERASE` tidak diekspos di `atago-ffi`/`atago-agent` (`[K]` pada engine + server Jalur B).
- **Klaim penutupan jujur:** `H5` menutup `ADR-0181` dengan klaim tepat *"jalur PII pihak tidak menulis ke buku besar/WORM"*; `H2-R2`/`H2-R3` dan kajian hukum `LQ-01`–`LQ-07` tetap di luar `H5`.

### C. Rencana Irisan `H5-α` s.d. `H5-θ` (Penutupan `ADR-0181`)

| Irisan | Status | Cakupan Utama & Kriteria Lulus |
| --- | --- | --- |
| **`H5-α`** | Selesai (`89f5666`) | Inventaris fakta Annex B (`EVID-H5-01`..`32`). |
| **`H5-β`** | Selesai (`fc2708d`) | Ratifikasi errata `E-01`–`E-12`, kontrak final `U-01`–`U-12` & `N-01`–`N-03`, dan errata terarah `vault-recovery-v1.md` §3.5 & §6.4. |
| **`H5-γ`** | Selesai (`509a9fa`) | `atago_core::pii_envelope`, framing ember tetap `U-03`, `PiiRejectCode`, `VE-007` (`pii_envelope_golden.rs` + `pii_envelope_data.rs` array byte `[u8; N]`), kelas `PII_SIDECHANNEL` di `h2_payload_pii_scanner`, uji isolasi impor, & reservasi `"pii_upsert"`/`"pii_erase"`. |
| **`H5-δ`** | Selesai (`ad22268`) | Skema lokal `vault.db` (`local_party_pii`, `local_party_tombstones`, `pii_outbox`, `local_pii_verify_keys` ber-`tenant_id BLOB(16)`), `PRAGMA secure_delete = ON` + readback di `LocalDb::open`, penambalan `atago-neuro-memory/src/sqlcipher_store.rs` (`secure_delete`, `temp_store`, `wal_checkpoint(TRUNCATE)`), & perluasan `RecoveryVaultDb::verify_identity` + purge `RecoveryDrainOnly` (`U-09`). |
| **`H5-ε`** | Selesai (`49f0a1c`) | Migrasi PG18 `0055_h5_party_pii_sidechannel.sql` (4 tabel `FORCE RLS`, RPC `SECURITY DEFINER` `OWNER TO atago_rls_resolver`, *locking upsert* `party_hold_guard`, 3 *legal hold* `U-07`, trigger `AFTER INSERT OR UPDATE`), & uji PG18/RLS/privilege/race di `crates/atago-server/tests/` (`0 diff` pada `scripts/**`). |
| **`H5-ζ`** | Selesai (`f8a133a`) | Migrasi `0056_h5_zeta_pii_read_grants.sql`, `PiiTombstoneSigner` + adapter OpenBao Transit KMS (`server_key_id`), endpoint `POST /v1/b/pii/erase` (`JalurB`, *live intake* + `SyncNotSettled` terarah `U-08`), `/v1/pii/sync` (tanpa kompresi, `upload_only: true`, distribusi pubkey *append-only* `N-03`), & E2E server. |
| **`H5-η1`** | Selesai (`d09c38a`) | `atago-client-engine`: `PiiRamIndex` (`zeroize` saat *idle lock*/shift), sync `/v1/pii/sync` (`upload_only` pada `RecoveryDrainOnly`), `LanPiiSyncBatch` bebas kompresi, & perluasan `lan_hello` kanonik (`N-01`). |
| **`H5-η2`** | Selesai (`1d8c0db`) | `atago-client-engine`, `atago-ffi`, & `atago-agent`: intent PII, adaptor FFI Zero-HPP dengan `Debug` ter-redact, rute loopback agent, `0` token `R2` (38 token terjaga), `PinPromptPurpose` tetap 3 varian. |
| **`H5-θ`** | Selesai (`c1ecdad`, `9c8d6b8`, `ADR-0181`, `gates.sh 13/13`, 2026-12-21) | `atago-sim` `scenario_h5_pii_sidechannel` (deterministik 2x run), audit `NL-09` (`0054` `tenant_ai_dedup_cache`), ratifikasi `ADR-0181`, pembaruan `ROADMAP.md`, `docs/SAD-v0.5.1.md`, dan `CLAUDE.md` dengan klaim penutupan jujur (*"jalur PII pihak tidak menulis ke buku besar/WORM"*). |
