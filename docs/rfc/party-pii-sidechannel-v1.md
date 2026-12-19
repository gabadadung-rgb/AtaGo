# RFC: Side-Channel PII Pihak, Kebersihan Teks Bebas, dan Isolasi Buku Besar (`party-pii-sidechannel-v1`)

> **Status:** Draf Normatif (pasca-`H2-α`, `ADR-0176` Rev. 3, `ROADMAP.md` baris `H2`).
> **Baseline:** commit `e05c7c9` (`main`).
> **Lampiran Fakta:** [party-pii-sidechannel-v1-annex-a-inventory.md](party-pii-sidechannel-v1-annex-a-inventory.md) (baseline `e05c7c9`, **tidak diubah** oleh irisan ini).
> **Acuan Arsitektur:** `docs/SAD-v0.5.1.md` (`§4`, `§6.1`, `§8.4`), `docs/adr/0176-design-hardening-and-field-evidence-gates.md` (Rev. 3), `docs/adr/0164-k2-rkyv-zstd-dict-and-wire-negotiation.md`, `docs/rfc/12B-4-digital-payment-and-owner-reports-contract.md`.
> **Catatan:** Irisan `H2-β` adalah dokumen normatif saja. Tidak ada kode Rust, migrasi SQL, maupun fixture Vektor Emas `006`/`007` yang dibuat di sini (keduanya baru dikunci pada `H4`–`H5`).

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
3. **Tombstone permanen & pelanggan kembali:**
   - `PII_ERASE` membentuk *tombstone* LWW permanen untuk `party_ref` terkait.
   - Setelah *tombstone* aktif, setiap `PII_UPSERT` berikutnya atas `party_ref` yang sama **WAJIB ditolak** (`PiiRejectCode::PartyRefErased`).
   - Pelanggan yang kembali bertransaksi setelah `PII_ERASE` **WAJIB** diberikan `party_ref` 16 byte acak baru sehingga tidak menautkan ulang identitas baru ke sejarah *tombstone* lama.

---

## 5. Penyimpanan PII, Kripto, dan Jejak Audit Bebas PII

1. **Server (`tenant_party_pii`, PostgreSQL 18, target `H5`):**
   - Tabel mutabel `atago.tenant_party_pii` di luar rantai hash `append_only_ledger`, wajib `ENABLE ROW LEVEL SECURITY` dan `FORCE ROW LEVEL SECURITY` berbasis `atago.current_tenant()`.
   - Kolom minimal konseptual: `tenant_id`, `party_ref` (`uuid`), `party_kind` (`CUSTOMER` | `SUPPLIER` | `STAFF`, selaras `K-5`), atribut PII terstruktur mutabel (dikosongkan/`NULL` saat `PII_ERASE`), `version_seq` / `hlc_us`, `erased_at` (`NULL` bila aktif), dan penanda waktu pembaruan.
   - **Tidak diekspor** ke arsip dingin Parquet maupun penyimpanan objek WORM.
2. **Klien Kelas A — Pemisahan Realistis `vault.db` vs `owner_vault.db` (`Q5-3`):**
   - **`vault.db` (`DEK_main`):** tabel mutabel `local_party_pii` menyimpan **hanya PII operasional minimal Kasir (`P2`)** yang diperlukan untuk transaksi kasbon/piutang atau *Titip Sisa* (nama tampil dan kontak operasional).
   - **`owner_vault.db` (`H3`, `DEK_owner`) & `owner_neuro_memory.db` (`DEK_neuro_owner`):** menyimpan seluruh **data sensitif khusus Owner (`P3`)**, termasuk data pemasok, nomor rekening, nota modal, kebijakan margin (`owner_margin_policies`), antrean audit (`owner_audit_queue`), dan bukti nota (`owner_supplier_receipts` yang saat ini di [sqlcipher_store.rs](file:///home/galang/Documents/atago/AtaGo-Warung/crates/atago-neuro-memory/src/sqlcipher_store.rs#L110-L120)).
   - *Catatan fakta Annex A (`e05c7c9`):* `tenant_party_pii`, `local_party_pii`, dan berkas fisik `owner_vault.db` **belum ada** di repositori (`A.4`, `A.6`) dan baru dibangun pada `H3`/`H5`.
3. **Mekanisme penghapusan & jejak audit bebas PII (`K-1` + `Q5-1`):**
   - Penghapusan PII menggunakan **`DELETE`/pengosongan kolom pada baris mutabel** (`tenant_party_pii` di PG18 dan `local_party_pii` di SQLCipher), bukan mempertahankan PII di tabel aktif dengan bendera *soft-delete*.
   - Setiap operasi `PII_UPSERT` dan `PII_ERASE` mencatat satu baris ke tabel audit *append-only* terpisah (bebas PII mentah) berisi: `tenant_id`, `party_ref`, `envelope_hash` (`BLAKE3` atas byte amplop PII yang memuat `nonce_128`), `actor_id`, `device_id`, `occurred_at_us`, dan `op_kind` (`UPSERT` | `ERASE`).
   - Karena setiap amplop PII **WAJIB** memuat `nonce_128` (nonce/salt acak 128-bit CSPRNG per operasi, `Q5-1`), `envelope_hash` tidak dapat diuji menggunakan serangan *dictionary*/*brute-force* terhadap ruang data berentropi rendah seperti nomor telepon (`0800-0000-0000`) atau nama pendek.
   - ***Crypto-shredding* per-pihak** ditunda; hanya diaktifkan apabila kajian penasihat hukum pada **Bab 14** (`LQ-03`) mewajibkan penghapusan instan dari cadangan database yang belum kedaluwarsa.
4. **Higiene PRAGMA SQLCipher (temuan Annex A `NL-04` & `NL-05`):**
   - Status saat ini di repositori: `crates/atago-vault-sql/src/vacuum.rs` menerapkan `PRAGMA auto_vacuum = INCREMENTAL` dan `PRAGMA temp_store = MEMORY`; `crates/atago-neuro-memory/src/sqlcipher_store.rs:191-194` menerapkan `PRAGMA auto_vacuum = INCREMENTAL`, `PRAGMA journal_mode = WAL`, dan `PRAGMA foreign_keys = ON`. PRAGMA `secure_delete`, `wal_checkpoint`, dan `cipher_*` **tidak ditemukan** pada hasil grep saat ini.
   - **Persyaratan normatif target `H5`:** pada `vault.db` (dan `owner_vault.db` `H3` serta `neuro_*.db`), wajib mengaktifkan **`PRAGMA secure_delete = ON`** agar halaman yang dihapus/`DELETE` segera ditimpa nol, mempertahankan **`PRAGMA temp_store = MEMORY`** dan **`PRAGMA auto_vacuum = INCREMENTAL`**, serta menetapkan kebijakan **`WAL` + `wal_checkpoint(TRUNCATE)`** saat *idle lock*, penutupan vault, dan pasca-`PII_ERASE` agar residu PII tidak bertahan di berkas `-wal`.

---

## 6. Kontrak Amplop PII (Spesifikasi Target `H5`)

> **Peringatan zona beku:** Vektor Emas **`VE-007`** (amplop PII) **belum dikunci** dan dilarang ditulis byte fixture-nya pada irisan `H2-β`. Bab ini mengunci kontrak struktural bagi implementasi `H5`.

1. **Modul murni & pemisahan rantai (`ADR-0176` D5.2):**
   - Verifikasi amplop PII **WAJIB** tinggal di modul murni **`atago_core::pii_envelope`** (bebas SQL, bebas jaringan, bebas jam OS; waktu lewat argumen `clock_now`).
   - Amplop PII **TIDAK melewati `atago_core::admit()`** dan **TIDAK pernah menyentuh `device_prev_hash`** rantai buku besar agar penolakan PII tidak memutus sinkronisasi penjualan.
2. **Domain separation & preimage konseptual (`"ATAGO_PII_V1:"`):**
   - Encoding menggunakan CBOR deterministik (RFC 8949 §4.2.1, tanpa *float*, tanpa *indefinite length*), **tanpa kompresi** (`K-3`).
   - Preimage tanda tangan perangkat + aktor:
     `UTF-8 "ATAGO_PII_V1:" || schema_u8 || op_kind_u8 || tenant_id(16) || device_id(16) || actor_id(16) || party_ref(16) || nonce_128(16) || occurred_at_us_i64_be(8) || body_cbor`
   - Field wajib `nonce_128` (128-bit / `16` byte acak CSPRNG per operasi) memenuhi `Q5-1` agar `envelope_hash = BLAKE3(preimage)` tahan serangan kamus.
   - Tanda tangan Ed25519 perangkat dan aktor diverifikasi dengan **`verify_strict`**; status perangkat wajib `ACTIVE` (tolak `REVOKED`/`STALE`); sertifikat kapabilitas diverifikasi terhadap kunci publik Owner.
3. **Kapabilitas & aturan operasi:**
   - **`PII_UPSERT`:** mewajibkan kapabilitas **`pii_upsert`**. Boleh dibuat secara *offline*, diresolusi secara LWW berdasarkan `(occurred_at_us, envelope_hash)` di atas `tenant_party_pii` dan `local_party_pii`, serta ditolak bila `party_ref` sudah memiliki *tombstone* `PII_ERASE`.
   - **`PII_ERASE`:** mewajibkan kapabilitas **`pii_erase` eksklusif Owner** (dilarang diberikan kepada `Cashier`). Bersifat **wajib *online-only* via Jalur B** agar tidak pernah terjadi *split-brain* dengan *legal hold* piutang di server.
4. **Penegakan *legal hold* `ar_open_invoices`:**
   - Pada Jalur B server, `PII_ERASE` **WAJIB ditolak** dengan `PiiRejectCode::PiiEraseBlockedActiveAr` selama `party_ref` masih memiliki baris terbuka di `ar_open_invoices` (`open_balance_minor > 0`), sampai piutang dilunasi atau dihapusbukukan melalui `ar_ap_adjustment`.
   - Hanya setelah server menerima `PII_ERASE`, mengosongkan kolom PII (`erased_at` diisi), mencatat baris audit `envelope_hash`, dan mengembalikan bukti *tombstone* bertanda tangan server, perangkat Owner boleh mengosongkan `local_party_pii` dan menyebarkan *tombstone* terkonfirmasi tersebut ke LAN (`LanPiiSyncBatch`) serta ke Jalur A server (`Q5-2`).
5. **Enum penolakan terpisah (`PiiRejectCode`):**
   - Tidak menyentuh enum beku `RejectCode` milik `admit()`. Nilai minimal:
     `MalformedEnvelope`, `UnsupportedSchema`, `InvalidNonce`, `InvalidSignature`, `DeviceNotActive`, `MissingCapability`, `EraseMustBeOnline`, `PiiEraseBlockedActiveAr`, `PartyRefErased`, `StaleVersion`, `PayloadTooLarge`.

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

1. **Pengecualian kompresi & *fixed-size bucket padding* (`K-3`):**
   - Mengacu `docs/adr/0164-k2-rkyv-zstd-dict-and-wire-negotiation.md` (§10, §12, §14), framing **`AGZ\x01`** dan kamus `Zstd` bersama hanya diizinkan pada `LanEnvelopeBatch` (`>= LAN_COMPRESS_MIN_BODY_BYTES`) dan halaman cache `rkyv`.
   - **Amplop PII, `LanPiiSyncBatch`, dan balasan `/v1/pii/sync` DILARANG keras dikompres** (bebas framing `AGZ\x01` dan bebas `zstd`) agar kebal terhadap *compression oracle* (*CRIME*/*BREACH*).
   - Setiap amplop PII pada transpor kawat **WAJIB di-*pad* ke ember ukuran tetap** (*fixed-size buckets*): **`256`**, **`512`**, **`1024`**, **`2048`**, atau **`4096` byte** (amplop yang melebihi `4096` byte ditolak `PiiRejectCode::PayloadTooLarge`) untuk menyamarkan panjang presisi nama/nomor/alamat.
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
| `atago.tenant_party_pii` (`H5`) | `P2` / `P3` / `P4` mutabel | `DELETE`/kosongkan kolom saat `PII_ERASE` online-only (terblokir bila `ar_open_invoices > 0`) | Sampai `PII_ERASE`; *tombstone* permanen | `K-1`, `ADR-0176` D5.3 |
| Tabel audit amplop PII (`H5`) | Hanya `envelope_hash` (dengan `nonce_128`), `actor_id`, `device_id`, `occurred_at_us`, `op_kind` (0 PII mentah) | *Append-only* (tanpa PII) | Mengikuti retensi audit (`LQ-01`) | `K-1` + `Q5-1` |
| `local_party_pii` (`vault.db`, `H5`) | Hanya `P2` minimal Kasir (`Q5-3`) | `DELETE`/kosongkan kolom pasca-konfirmasi server + `secure_delete = ON` + `wal_checkpoint(TRUNCATE)` | Sampai *tombstone* diterima via LAN / `/v1/pii/sync` | `Q5-2`, `Q5-3`, Bab 5 |
| `owner_vault.db` (`H3`) & `owner_neuro_memory.db` | `P3` (pemasok, nota modal, `owner_supplier_receipts`, `alias_display`) | Kebijakan Owner + `secure_delete = ON` + `prune` 365 hari (`owner_supplier_receipts` dijaga sesuai `ADR-0175`) | Dikonfirmasi pada `H3` / `LQ-01` | `Q5-3`, Annex A `NL-05` |
| `parked_carts` (`NL-01`) & `tender_sagas` (`NL-02`) | `label` <=64 byte (`MAX_PARKED_CART_LABEL_BYTES`), snapshot tagihan lokal | Dihapus saat selesai/batal/`PinWipe`/`RecoveryDrainOnly` (`H4`) | Sementara (selama keranjang/saga aktif) | Annex A `NL-01`, `NL-02` |
| `atago.ppob_intents` (`NL-08`, `0052`) | `customer_target_masked` (<=64 byte), `target_hash` (32 byte) | **Target `H2-R2`:** scrub `target_hash` operasional setelah status terminal + masa rekonsiliasi selesai | Usulan: `<= 30 hari` pasca-terminal (dikonfirmasi `H2-R2` & `LQ-06`) | `D-3`, Annex A `NL-08` |
| `atago.tenant_ai_dedup_cache` (`NL-09`, `0054`) | `request_blake3`, `reply_cbor` (<=262144 byte) | Kedaluwarsa otomatis berdasarkan `expires_at` | Sesuai TTL `expires_at` (diperiksa `H5`) | Annex A `NL-09` |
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
   4. **Pindai *dump* pelengkap (pola `R2`):** pada uji integrasi `H5`, memindai *dump* `local_events`, `sync_inbox`, dan sampel ekspor Parquet terhadap token PII fiktif uji (`"Warung Contoh"`, `"0800-0000-0000"`) untuk memastikan nol kebocoran lintas jalur.

---

## 14. Pertanyaan Hukum dan Kebijakan Terbuka (Non-Pemblokir)

Sesuai keputusan **`Q6`**, butir berikut **tidak memblokir** ratifikasi RFC ini maupun pengerjaan `H2-γ`/`H2-R1`/`12B-5γ`, dan wajib dikaji bersama penasihat hukum secara paralel sebelum `H5` dan pilot uang sungguhan:

- **`LQ-01` — Konflik retensi pembukuan vs hak hapus UU PDP:** jangka waktu retensi wajib pajak/akuntansi atas `append_only_ledger`, `ledger_entries`, dan arsip WORM (yang hanya memuat `party_ref` + nominal, tanpa nama/telepon), serta apakah pseudonimisasi `party_ref` pasca-`PII_ERASE` cukup memenuhi kewajiban penghapusan data pribadi.
- **`LQ-02` — Dasar hukum *legal hold* piutang aktif (`ar_open_invoices`):** apakah penolakan `PII_ERASE` dengan `PiiEraseBlockedActiveAr` selama `open_balance_minor > 0` sah sebagai pemenuhan hak/kewajiban kontraktual dan penagihan utang menurut UU PDP.
- **`LQ-03` — Retensi cadangan `<= 35 hari` vs *crypto-shredding*:** apakah siklus penghapusan cadangan `<= 35 hari` (plus rotasi arsip WAL) mencukupi batas waktu pemenuhan permintaan hapus data, atau apakah *crypto-shredding* per-pihak wajib diaktifkan.
- **`LQ-04` — Transparansi & persetujuan pengolahan Cloud VLM *opt-in* (`pii_redactor.rs`):** syarat pemberitahuan privasi dan perjanjian pemrosesan data lintas batas (*cross-border transfer*) untuk penyedia Cloud VLM apabila tenant mengaktifkan fitur tersebut.
- **`LQ-05` — Batas penyimpanan data staf/aktor (`P4`, `K-5`):** masa retensi identitas dan riwayat akses staf pasca-berhenti bekerja (pemisahan antara `actor_id` permanen di buku besar vs atribut identitas staf mutabel).
- **`LQ-06` — Masa retensi `target_hash` dan `customer_target_masked` operasional pada `atago.ppob_intents`:** kesesuaian batas usulan `<= 30 hari` pasca-terminal terhadap kebutuhan sengketa biller/PPOB dan aturan perlindungan konsumen.
- **`LQ-07` — Prosedur & SLA penanganan permintaan subjek data (DSAR):** siapa yang berwenang memverifikasi identitas pemohon penghapusan/akses data pada toko ritel kecil, serta batas waktu respons operasional sebelum `PII_ERASE` dieksekusi Owner.
