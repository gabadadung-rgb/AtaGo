# ADR-0171: Addendum Eksoskeleton Ekstrem (`ADR-0162`) & Ekstensi *Frontier Sovereign Commerce*

- **Status:** Diratifikasi (Addendum aditif atas `ADR-0162` & `docs/SAD-v0.5.0.md`)
- **Tanggal:** 2026-12-17
- **Acuan:** `docs/rfc/exoskeleton-extreme-and-frontier-v1.md`, `docs/adr/0162-exoskeleton-sovereign-edge-and-pg18-architecture.md`, `docs/SAD-v0.5.0.md`, `ROADMAP.md`

---

## 1. Konteks

Gelombang 1 Eksoskeleton Klien (`K1`–`K3`) dan seluruh kernel bisnis POS `12B-1` s.d. `12B-4` (`ADR-0150`–`ADR-0170`) telah tuntas dan lulus 13/13 gerbang, sementara Gelombang 2 (`S1`–`S4`) dan Gelombang 3 (`E1`–`E3`) belum mulai diimplementasikan. Evaluasi *first-principles* atas `ADR-0162` mengidentifikasi bottleneck fisika utama — terutama panggilan RPC KMS per-event, *write-amplification* `rkyv` pada katalog besar `100.000 SKU`, *round-trip* proyektor per-event, dan ketahanan jaringan seluler warung — sekaligus membuka peluang ekstensi *frontier* berdaya ungkit tinggi yang hanya mungkin di atas buku besar kriptografi deterministik AtaGO.

---

## 2. Keputusan

Meratifikasi **`docs/rfc/exoskeleton-extreme-and-frontier-v1.md`** sebagai addendum aditif atas `ADR-0162`:

1. **Eksoskeleton Ekstrem (`K4`, `S1+`–`S4+`, `E1+`, `atago-bench`):**
   - **`K4`:** *2-Layer LSM Catalog* (`rkyv` immutable base `mmap` + *Fixed-Size Delta Overlay*) + *Speculative ML-DSA-65 Signing Pipeline*.
   - **`S1+`:** Menambahkan **`ATAGO_ADMIT_SEAL_V2`** (*Merkle-Batch KMS Seal* aditif di atas `V1`, 1 RTT KMS untuk batch hingga 250 event dalam jendela 2–5 ms) dibungkus `AdmitResult<KmsSealed>`, dipadukan dengan paralel `verify_strict` & SIMD ML-DSA-65. `V1` tetap didukung penuh di SQL dan `atago-auditor`.
   - **`S2+`:** *Shared-Nothing Thread-per-Core* (`LMAX` + *core pinning* + `io_uring` + *Coalesced Micro-Batch `UNNEST` Group-Commit* $\rightarrow$ 1 WAL `fsync` per ratusan event).
   - **`S3+` (Amandemen Partisi `ADR-0162`):** Mengganti `SUBPARTITION BY HASH (tenant_id)` di dalam PG18 dengan ***Cell Sharding* (`tenant_shard_map`) + Partisi Datar Bulanan `PARTITION BY RANGE (created_at)`** (`48` partisi/Cell, nol ledakan *relcache*), mengaktifkan **PostgreSQL 18 Native Async I/O (`io_method = io_uring`)**, `TOAST STORAGE EXTERNAL` (`sig_mldsa65`) + `COMPRESSION lz4` (`payload`), `VACUUM FREEZE` partisi tertutup, set-based `UNNEST` (tanpa loop insert PL/pgSQL), dan indeks `tenant_id`-first + PG18 B-Tree Skip Scan.
   - **`S4+` & Storage Masa Depan Biaya Rendah:** *In-Memory Deterministic Projector* per lane, *Tenant-Clustered Parquet* (`ORDER BY (tenant_id, created_at)`), *Zero-Downtime Checkpoint-V6 Cell Move* (nol `DELETE`), *Scale-to-Zero Tenant Eviction* ke `Garage` WORM (`< 100 ms` rehidrasi), *Content-Addressed Zero-Copy Branching*, serta analitik OLAP multi-tahun berbasis embedded **`DuckDB` di perangkat Owner** (`0%` beban CPU OLAP server).
   - **`E1+`:** Menambahkan **QUIC/HTTP3 (`0-RTT` + Connection Migration)**, *Wire-Chain Delta Framing* (murni lapisan transpor, direkonstruksi penuh sebelum `sync_inbox`/`admit()`), dan **Protocol-Aware `eBPF/XDP` (`AF_XDP`)** validasi magic `AGZ\x01` di NIC.
   - **`atago-bench`:** Menetapkan gerbang benchmark objektif (`criterion` + load harness `atago-sim`) agar setiap optimasi terukur dengan angka nyata.
2. **Ekstensi *Frontier Sovereign Commerce* (`Fase 14`, `F1`–`F4`) & Kait UX (`12B-5`, `Fase 13`):**
   - **`F1` (`atago-mesh-dtn`):** *Self-Organizing Acoustic & RF Mesh* — ultrasonik `16.5–19.5 kHz` khusus handshake `16–32` byte + *proximity proof* (fallback QR, mic *foreground opt-in*) $\rightarrow$ transfer massal BLE 5 / Wi-Fi Direct + *Opaque E2E Encrypted DTN Bundle* (`X25519MLKEM768 + XChaCha20-Poly1305`) + *Spray-and-Wait* (`L = 4`) + *Owner Data-Mule* + mini `BLAKE3 PoW` + batas cache `4 MiB` + *tombstone ACK*.
   - **`F2`:** *Verifiable Credit Passport (`MMR Proof`)* dan *Zero-Knowledge Business Proof (`ZK-Proof`)* untuk verifikasi ambang omzet/margin tanpa membocorkan SKU, HPP, atau PII.
   - **`F3`:** *Trustless B2B QR Invoice Handshake* dan *Offline Multilateral Debt Clearing* (IOU bertanda tangan dua pihak berbatas limit + *graph-cycle obligation netting* integer-only).
   - **`F4`:** *Cryptographic Receipt Proof* (QR thermal anti-void diam-diam) dan *What-If Time-Travel Simulator* deterministik di *sandbox*.
   - **Kait MVP:** *90-Second Panic-Free Phone Rescue* dimasukkan ke `12B-5`, dan *Zero-UI Ambient Warung* (konfirmasi manusia 1-ketuk/suara) menyatu di jalur `atago-neuro v1` (`13A`–`13C`).

---

## 3. Batasan & Alternatif yang Ditolak

- **Mengubah `SAD §4.1`–`§4.3`, `§4.5`–`§4.10`, `admit()`, atau memutus `ATAGO_ADMIT_SEAL_V1`:** Ditolak. Semua perluasan wajib 100% aditif dan menjaga Golden Vectors `001`–`005` tetap utuh.
- **Mengirim amplop ML-DSA-65 (`3.309` byte) langsung lewat gelombang ultrasonik:** Ditolak karena batas fisika bandwidth audio di pasar bising; ultrasonik dikunci khusus *handshake* pendek `16–32` byte dan transfer data wajib pindah ke RF cepat (BLE/Wi-Fi Direct).
- **DTN Gossip tanpa enkripsi *end-to-end* atau *flooding* tanpa batas:** Ditolak demi privasi dagang (`UU PDP`) dan perlindungan baterai/memori perangkat perantara; wajib *Opaque E2E Bundle*, *Spray-and-Wait*, PoW mini, dan kuota `4 MiB`.
- **Menyelipkan `unsafe` (`mmap`, `io_uring`, `XDP`) ke `atago-core` atau `atago-client-engine`:** Ditolak; seluruh primitif level sistem wajib terisolasi di crate pinggiran terpisah.
- **Mempertahankan `SUBPARTITION BY HASH (tenant_id)` di dalam `RANGE (created_at)` pada 1 node PG18:** Ditolak karena memicu ledakan `~3.072` partisi/*relcache* bloat dan mencampur *whale tenant* dengan warung kecil di bucket hash yang sama; digantikan *Cell Sharding* (`tenant_shard_map`) + partisi datar bulanan `RANGE (created_at)` + indeks `tenant_id`-first.
