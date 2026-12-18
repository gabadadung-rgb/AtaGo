# ADR-0162: Arsitektur Eksoskeleton Performa Ekstrem, Upgrade PostgreSQL 18 + MMR + S3 WORM Parquet, dan Sovereign Perimeter Edge (`atago-edge` + `XDP`)

- **Status:** Diratifikasi (menurunkan `docs/SAD-v0.4.7.md` menjadi `docs/SAD-v0.5.0.md`)
- **Tanggal:** 2026-12-10
- **Acuan:** `docs/SAD-v0.5.0.md`, `CLAUDE.md`, `ROADMAP.md`
- **Amandemen Aktif (2026-12-18):** Sebagian rincian implementasi telah diperbarui oleh `ADR-0165` (`mlock`/`VirtualLock` diisolasi di crate nol-dependensi `crates/atago-memlock-sys`) dan `ADR-0171` (mengganti subpartisi `RANGE × HASH` dengan *Cell Sharding* + partisi datar bulanan `RANGE (applied_at)` + tabel kunci global non-partisi `ledger_event_keys`/`ledger_entry_keys` + CAS `tenant_chain_heads`; anti-TOCTOU `DETACH PARTITION CONCURRENTLY` pada `sync_inbox`; `XDP` dibatasi L3/L4 dan validasi `AGZ\x01` dipindah pasca-TLS dengan *allowlist* *webhook* & batas `2 MiB` `/v1/sync/ingest`; serta Parquet terenkripsi per tenant untuk `Client-Side DuckDB`).

---

## 1. Konteks

AtaGO telah menyelesaikan pondasi kriptografi inti (`Langkah 1–7`), lapisan server & auditor (`Fase 8–9`), mesin klien multiplatform (`Fase 10–11`), sinkronisasi LAN P2P (`Fase 12A`), serta kernel universal multi-industri hingga retur parsial penjualan (`Fase 12B-1A` s.d. `12B-3` sub-irisan `3E-3`).

Untuk mencapai standar kualitas produksi jangka panjang tanpa bergantung pada vendor CDN pihak ketiga dan tanpa menambah latensi maupun konsumsi RAM pada perangkat kasir berspesifikasi rendah (RAM 3–4 GB), diperlukan lapisan pembungkus performa (*eksoskeleton*) di sekeliling `atago-core`, peningkatan tata letak fisik PostgreSQL 18, sistem pengarsipan dingin teraudit, serta infrastruktur pertahanan tepi mandiri (*Sovereign Edge*). Seluruh peningkatan ini harus berjalan tanpa mengubah satu byte pun kontrak byte Bagian 4, fungsi murni `atago_core::admit()`, maupun Vektor Emas `001`–`004`.

---

## 2. Keputusan

### 2.1 Eksoskeleton Klien Kelas A & Sinkronisasi LAN (`11A`–`11D`, `12A`)
1. **Zero-Copy `rkyv` Cache & `Zstd Dictionary`:** `projection_cache` lokal menyimpan snapshot katalog, tangga harga, dan saldo stok dalam format `rkyv` bertipe *little-endian* eksplisit (`rkyv::rend::i64_le`, `u64_le`) agar portabel lintas CPU ARM dan x86_64, dibaca lewat validator aman `rkyv::access` (0 `unsafe`, 0 alokasi *heap*). Kompresi `Zstd Dictionary` diterapkan pada bingkai transpor jaringan dan halaman cache lokal.
2. **Compile-Time Zero-HPP (`Typestate Session<Role>`):** `atago-client-engine` memisahkan `Session<Cashier>` dan `Session<Owner>` pada level tipe kompiler Rust sehingga alur kasir mustahil mengakses struktur HPP MAC atau margin secara kompilasi.
3. **RAM Key Locking (`SecretMemoryLocker`):** Halaman kunci kecil (4–16 KiB berisi DEK & benih tanda tangan) dikunci menggunakan `mlock` / `VirtualLock` yang diisolasi secara ketat di `atago-vault-platform` melalui ADR tersendiri agar `atago-core` dan `atago-client-engine` tetap `#![forbid(unsafe_code)]`, dengan degradasi anggun bila kuota `RLIMIT_MEMLOCK` terbatas.
4. **Blackbox Ring Buffer & `SQLCipher auto_vacuum`:** Buffer telemetri biner siklik 1–2 MB di RAM (bebas PIN, DEK, kunci, dan payload mentah) ditulis terenkripsi ke disk hanya saat terjadi *error* atau `QUARANTINE`, disertai `PRAGMA auto_vacuum = INCREMENTAL`.
5. **LAN P2P `IBLT (1-RTT)` + `Merkle-bucket`:** Sketsa *Invertible Bloom Lookup Table* (IBLT) 1-RTT dipasang di depan protokol `Merkle-bucket` (`mTLS 1.3 + X25519MLKEM768`) untuk menyamakan selisih hingga ~500 event dalam 1 putaran paket Wi-Fi, dengan *fallback* otomatis ke `Merkle-bucket` saat jenuh.

### 2.2 Eksoskeleton Ingestion, Worker, & PostgreSQL 18
1. **`tenant_shard_map`:** Tabel direktori perutean sel database (*Cell Sharding*) di `atago-edge` dan `atago-server` untuk penskalaan horizontal multi-klaster PostgreSQL 18.
2. **`LMAX Single-Writer Ring Buffer` & Paralel `verify_strict`:** `atago-admit` mempartisi antrean kerja ke *single-writer ring buffer* per kelompok tenant untuk menghilangkan rebutan kunci baris tanpa `pg_advisory_xact_lock`, serta memparalelkan `ed25519_dalek::verify_strict` lintas inti CPU menggunakan `rayon` (mempertahankan kepatuhan ketat `SAD §4.9`).
3. **Compile-Time KMS Seal (`AdmitResult<KmsSealed>`):** Pembungkus tipe status di `atago-admit` menjamin secara kompilasi bahwa `apply_admitted()` tidak dapat dipanggil tanpa tanda tangan segel KMS, dikombinasikan dengan penyisipan massal `UNNEST`.
4. **Partisi Harian `sync_inbox` & `HASH (tenant_id)`:** `sync_inbox` dipartisi harian (`received_day`, `pg_partman`) dan partisi hari lampau hanya boleh di-`DROP` setelah verifikasi `NOT EXISTS (... WHERE processed_at IS NULL)` agar tanda tangan ML-DSA-65 (`3.309` byte) tidak tersimpan ganda. Tabel transaksi dan proyeksi volume tinggi dipartisi `BY HASH (tenant_id)` dengan `FILLFACTOR = 100` (tabel *append-only*) dan `FILLFACTOR = 70` (tabel mutabel). `append_only_ledger.payload` tetap byte CBOR kanonis mentah dan dipadatkan di tingkat blok oleh TOAST PostgreSQL 18 + Btrfs/ZFS `zstd`.
5. **`daily_account_rollups`, `Checkpoint Epoch V6 + MMR Peaks`, & S3 WORM Parquet:** `atago-projector` memperbarui tabel agregat `daily_account_rollups` secara atomik serta memelihara puncak *Merkle Mountain Range* (MMR) di dalam `Checkpoint Epoch V6`. Partisi buku besar berusia >1 tahun yang telah tersegel di `V6 + MMR` dan terverifikasi `atago-auditor` dapat di-`DETACH PARTITION` (amandemen terukur atas `NO_RAW_LEDGER_DELETE` pada `ADR-0134`) ke berkas **Apache Parquet (`ZSTD-9`)** di **`Garage` / `MinIO`** (*Object Lock `COMPLIANCE`* + `SSE-KMS`) dengan bukti inklusi logaritmik $O(\log N)$ (~500 byte) dan kueri analitik mandiri melalui **`DuckDB`**.

### 2.3 Sovereign Perimeter Edge (`atago-edge` + `XDP`) & Observability
1. **Perimeter Mandiri Tanpa Vendor CDN:** Node perbatasan terpisah menjalankan filter kernel Linux **`eBPF/XDP`** (`aya` pada *crate* terisolasi `atago-xdp`) + **`nftables`** SYN cookies di depan proksi Rust **`atago-edge`** berbasis **`Pingora`** (`rustls` TLS 1.3), terhubung ke *origin* tertutup melalui **`WireGuard` + `mTLS 1.3`**.
2. **PKI Mandiri & Anti-Bot Tanpa Script Eksternal:** **`OpenBao` / `step-ca`** mengelola sertifikat *edge* dan kunci cadangan untuk **SPKI Pinning (`>= 2` pin)**; `atago-edge` menerapkan *GCRA rate limiting*, validasi bingkai awal CBOR/`zstd` (`<= 1 MiB`), dan tantangan **BLAKE3 Proof-of-Work (PoW)** pada rute login Web Kelas B.
3. **Observability & Chaos DST:** Pemantauan produksi menggunakan **`Vector` + `VictoriaMetrics` + `VictoriaLogs`** (tersaring ketat dari rahasia dan payload mentah), sementara `atago-sim` diperluas dengan *Full Deterministic Simulation Testing (Chaos Injection)*.

---

## 3. Alternatif yang Ditolak

- **`ed25519_dalek::verify_batch` standar sebagai *fast-path*:** Ditolak karena menggunakan verifikasi standar (perkalian kofaktor 8) alih-alih `verify_strict` yang diwajibkan `SAD §4.9` (`ADR-0008`), sehingga berisiko meloloskan tanda tangan *malleable*. Diganti dengan eksekusi `verify_strict` paralel melalui `rayon`.
- **Kompresi `Zstd Dictionary` langsung pada `append_only_ledger.payload`:** Ditolak karena mengikat verifikasi hash dan tanda tangan audit historis pada versi kamus eksternal. `payload` tetap byte CBOR mentah; kompresi disk diserahkan ke TOAST PostgreSQL 18 dan Btrfs/ZFS `zstd`.
- **Pemanggilan `unsafe` `rkyv` atau `mlock` di `atago-client-engine`:** Ditolak demi menjaga `#![forbid(unsafe_code)]`; pembacaan `rkyv` wajib memakai validator aman `rkyv::access` dan `mlock` dikurung di `atago-vault-platform`.
- **Ketergantungan CDN Komersial untuk Terminasi TLS Publik:** Ditolak untuk menghilangkan biaya langganan berulang dan mencegah rotasi sertifikat CDN otomatis memutus *SPKI Pinning* pada terminal kasir *offline*.

---

## 4. Konsekuensi & Batas Bukti

- **Konsekuensi Positif:** Nol perubahan pada kontrak byte Bagian 4 dan `admit()`, peningkatan throughput worker, penghematan ruang disk signifikan pada PostgreSQL 18 dan klien RAM 3–4 GB, bukti audit portabel $O(\log N)$, serta kedaulatan penuh atas perimeter jaringan.
- **Konsekuensi Operasional:** Tim mengelola node perimeter `WireGuard` + `atago-edge` + PKI `OpenBao`/`step-ca` secara mandiri, dan implementasi dibagi menjadi 4 tahap terukur di bawah gerbang `scripts/gates.sh` agar setiap irisan tetap mudah diaudit.
- **Batas Bukti:** Dokumen ini mengunci spesifikasi arsitektur pada `SAD-v0.5.0.md`; bukti kompilasi, migrasi SQL, dan pengujian otomatis dicatat pada masing-masing ADR sub-irisan saat kode diimplementasikan.
