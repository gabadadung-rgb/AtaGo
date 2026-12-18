# RFC: AtaGO Exoskeleton Extreme & Frontier Sovereign Commerce (`v1`)

- **Status:** Ratified Addendum (`ADR-0171`, extending `ADR-0162` & `docs/SAD-v0.5.0.md`)
- **Date:** 2026-12-17
- **Scope:** Additive extreme-performance upgrades (`K4`, `S1+`–`S4+`, `E1+`, `atago-bench`) and post-pilot frontier extensions (`F1`–`F5`).

---

## 1. Hard Invariants & Zero-Blast-Radius Boundary

Every item in this RFC is **100% additive** and strictly preserves all AtaGO core guarantees:
1. **Frozen Core Contract:** `SAD §4.1`–`§4.3`, `§4.5`–`§4.10`, `atago_core::admit()` (`#1`–`#15`), `Decision`/`RejectCode`, and Golden Vectors `001`–`005` remain untouched byte-for-byte.
2. **Unsafe Isolation:** `atago-core`, `atago-client-engine`, and `atago-neuro-core` remain `#![forbid(unsafe_code)]`. All kernel/FFI primitives (`mmap`, `io_uring`, `mlock`, `eBPF/XDP`, audio/RF drivers) stay isolated in dedicated boundary crates with explicit ADRs.
3. **Zero-HPP & Integer-Only Finance:** No `f32`/`f64` for money or stock (`i64` minor units, `QTY_SCALE = 10_000`); three-layer Zero-HPP isolation (`FORCE RLS`, `atago-ffi`, `Session<Cashier>`) remains absolute.
4. **Backward Compatibility:** Existing `ATAGO_ADMIT_SEAL_V1` rows, migrations `0001`–`0053`, and `K1`–`K3` client vaults remain fully valid without rewrite.

---

## 2. Exoskeleton Extreme Upgrades (`ADR-0162` Addendum)

### 2.1 `K4` — Sub-Millisecond Client (`100.000 SKU` on 2–3 GB RAM Devices)
- **2-Layer LSM Local Catalog:** Separate `rkyv` base snapshot (read-only immutable zero-copy `mmap`, rebuilt only on bulk catalog sync) from a **fixed-size Delta Overlay** (`64-byte` records in RAM/SQLCipher) for live stock/price deltas.
  - *Target:* `100.000` SKU lookup `< 50 µs`; flash eMMC write-amplification reduced by `> 95%`.
- **Speculative ML-DSA-65 Signing Pipeline:** Pre-warm hash context and `LockedKeyPage` (`mlock`) signing pipeline on a background thread during checkout confirmation so post-quantum signing never blocks UI rendering or receipt printing.

### 2.2 `S1+` — `Merkle-Batch KMS Seal V2` (Additive) & SIMD Pre-Verification
- **Problem:** Per-event KMS RPC round-trips (`1–5 ms` each) cap single-node throughput and inflate Cloud KMS costs even with `LMAX` + `rayon`.
- **Additive `ATAGO_ADMIT_SEAL_V2`:** Within a `2–5 ms` micro-window (up to `250` non-`REJECT` events per lane), `atago-admit` builds a deterministic BLAKE3 Merkle Root over `ATAGO_ADMIT_SEAL_V1` leaf preimages and requests **one** HSM/KMS signature, wrapped in compile-time `AdmitResult<KmsSealed>`.
  - `apply_admitted_batch_v2(...)` verifies the batch root signature + leaf membership atomically and persists `seal_version` (`1` | `2`), `seal_batch_root`, and `seal_merkle_proof` per row so `atago-auditor` can independently verify every `V1` and `V2` event.
  - **Partial-failure isolation:** `UNNEST` group-commit transactions MUST be grouped per tenant or use per-tenant `SAVEPOINT`s so a single tenant's `ChainFork` or `ENTRY_ID_COLLISION` never rolls back unrelated tenants' events.
  - *Target:* `50×–250×` KMS throughput gain; `~99%` Cloud KMS cost reduction.
- **Parallel `verify_strict` + SIMD ML-DSA-65:** Pre-verify Ed25519 (`verify_strict`, `SAD §4.9`) and FIPS 204 ML-DSA-65 across CPU cores before entering the single-writer lane.

### 2.3 `S2+` — Shared-Nothing Thread-per-Core (`LMAX` + `io_uring` + Group-Commit)
- Pin one `LMAX` ring lane + L1/L2-hot `tenant_chain_heads` cache + dedicated PG18 connection + async `io_uring` loop per physical CPU core (zero mutex, zero `pg_advisory_xact_lock`).
- **Coalesced Micro-Batch `UNNEST` Group-Commit:** Commit `2–5 ms` worth of admitted events per lane in **one** atomic PostgreSQL 18 `UNNEST` transaction (**1 WAL `fsync`** per hundreds of events, ACID) with per-tenant `SAVEPOINT` isolation and bounded retry yielding to mitigate cross-tenant head-of-line blocking.
- **Multi-Replica Lane Lease Fencing:** Running `>= 2` `atago-admit` replicas during rolling deploys or failover requires explicit shard/lane lease fencing epochs before writing to `tenant_chain_heads`.

### 2.4 `S3+` — Cell-First + Flat Monthly `RANGE` & PostgreSQL 18 Native Async I/O
- **Supersede `RANGE × HASH` Subpartitioning:** Replace `SUBPARTITION BY HASH (tenant_id)` inside PG18 (which explodes to `~3.072` subpartitions/Cell and mixes whales with small warungs) with **Cell Sharding (`tenant_shard_map`, `5.000–10.000` active tenants/Cell or Dedicated Cell for whales)** plus **Flat Monthly `PARTITION BY RANGE (applied_at)`** (`48` partitions total across 4 hot append-only tables, `FILLFACTOR = 100`, `FILLFACTOR = 70` on mutable tables).
- **Global Uniqueness & Anti-Fork Guard Tables:** Because PostgreSQL requires partitioned `UNIQUE`/`PK` indexes to include the partition key (`applied_at`), maintain thin non-partitioned per-Cell guard tables (`ledger_event_keys (tenant_id, event_id, reversal_of, applied_at)` for global PK and `single_reversal_per_parent`; `ledger_entry_keys (tenant_id, entry_id)` for global `ENTRY_ID_COLLISION`) while enforcing global chain anti-fork via explicit Compare-And-Swap on `tenant_chain_heads` (`UPDATE ... WHERE tenant_id = $t AND head_event_hash = $expected_prev` verifying `ROW_COUNT = 1`).
- **Anti-TOCTOU Partition Lifecycle & Self-Contained Park Evidence:** Daily `sync_inbox` drops (`pg_partman`) MUST wait until `received_day < CURRENT_DATE - 2`, run `ALTER TABLE ... DETACH PARTITION CONCURRENTLY`, verify `NOT EXISTS (... WHERE processed_at IS NULL)` on the detached table, export the detached envelope partition to WORM archive (`Garage`/`MinIO`), and only then `DROP TABLE`. `pending_causal_events` and `quarantined_deltas` MUST store self-contained envelope proof columns (`device_prev_hash`, `sig_ed25519`, `sig_mldsa65`, `sig_actor_ed25519`, `approver_actor_id`, `sig_approver_ed25519`) so 90-day recovery does not depend on `sync_inbox`. Monthly ledger `DETACH PARTITION` requires **both** `MAX(seq) <= checkpoint_v6.last_server_seq` **and** `atago-auditor` verification (with incremental epoch-anchored verification in `S4+`).
- Enable **PostgreSQL 18 Native AIO (`io_method = io_uring`)**, chronological `UUIDv7`/`ULID`, `PgBouncer` transaction pooling, and `current_tenant() STABLE`.

### 2.5 `S4+` — In-Memory Deterministic Projector & Cold WORM Parquet
- Run deterministic `atago-projector` state transitions (`PN-Counter`, HPP MAC, `daily_account_rollups`, `MMR Peaks`) in memory per lane with atomic periodic bulk-flushes (`200–500 ms`) to PostgreSQL 18 + `Checkpoint Epoch V6`.
  - Output tables and `Checkpoint V6` digests remain **100% bit-identical** to full ledger replay.
  - *Target:* projection lag `< 50 ms` under peak load; $O(\log N)$ MMR proofs (`~500 B`) + monthly `DETACH PARTITION` (gated by `MAX(seq) <= checkpoint_v6.last_server_seq` + auditor verification) to **per-tenant encrypted Parquet slices** (`s3://worm/<cell>/<yyyy-mm>/<tenant_id>.parquet`, per-tenant key / prefix ACL, `ZSTD-9`) on `Garage`/`MinIO` WORM for Owner `DuckDB` queries. Packed multi-tenant archives (if used internally for cold micro-tenants) MUST NEVER be read directly by clients; server-side extraction per tenant is mandatory.

### 2.6 `E1+` — Sovereign Edge Extreme (`QUIC/HTTP3`, Wire-Chain Framing, Protocol-Aware `XDP`)
- **QUIC / HTTP/3 (`0-RTT` Jalur A Only + Connection Migration):** Keep cashier sync sessions alive across Wi-Fi $\leftrightarrow$ 4G handoffs in `atago-edge` (`Pingora`, subject to early HTTP/3 server maturity verification). **`0-RTT` is allowed only on signed idempotent Jalur A routes (`/v1/sync/ingest`, `/v1/sync/status`) and MUST be rejected with `425 Too Early` on all mutating Jalur B routes (`/v1/b/*`, `/v1/digital-payments/*`, `/v1/ppob/*`).**
- **Transport-Only Wire-Chain Delta Framing:** Elide deterministic repeated `device_id` and chained `device_prev_hash` across consecutive same-device events inside a batch; reconstruct full canonical envelopes prior to `sync_inbox` / `admit()`.
- **L3/L4 `eBPF/XDP` (`AF_XDP`) + Post-TLS Edge Framing Inspection:** Because traffic is encrypted under TLS 1.3 / QUIC, `atago-xdp` operates strictly at **L3/L4** (SYN flood drop, UDP/443 initial packet bounds, IP/ASN rate limits) before `sk_buff` allocation. Frame magic (`AGZ\x01`/zstd) validation and body caps run **after TLS termination in `atago-edge` (`Pingora`)**: `/v1/sync/ingest` accepts up to **`2 MiB`** compressed (clients apply dynamic byte-budget `<= 250` events, `<= 12 MiB` uncompressed, target `<= 1.5 MiB` compressed); general API routes remain `<= 1 MiB`; AI routes remain `655_360 B`; external JSON+HMAC webhook routes (`/v1/webhooks/digital-payments/*`, `/v1/webhooks/ppob/*`, `<= 64 KiB`) sit on an explicit allowlist exempt from `AGZ\x01`/PoW/SPKI checks.

### 2.7 `atago-bench` — Mandatory SLO Benchmark Gate
- Introduce `criterion` micro-benchmarks and an `atago-sim` load harness enforcing reproducible numbers:
  - Client `100k` SKU lookup `< 50 µs`
  - Single-node `atago-admit` sustained `>= 30.000–100.000 TPS` (with `Seal V2` + `UNNEST` group-commit)
  - Projection lag `< 50 ms`
  - Zero fork, zero money loss under `Chaos DST` (`E3`).

### 2.8 Future-Proof Low-Cost Storage & SQL Discipline (PG18 + Object-Store-Native + Client `DuckDB`)
- **PG18 Physical SQL Optimizations (`0054+` / `S3+`):**
  - Set `STORAGE EXTERNAL` on high-entropy signature columns (`sig_mldsa65`) to eliminate wasted TOAST compression CPU (`~15–25%` savings), and `STORAGE EXTENDED` + `COMPRESSION lz4` on CBOR `payload`.
  - Run one-time `VACUUM FREEZE` on closed monthly append-only partitions (`0` ongoing autovacuum load, `0` XID wraparound risk, faster Index-Only Scans).
  - Enforce set-based `INSERT ... SELECT FROM unnest(...)` (no per-row PL/pgSQL insert loops in batch RPCs), `tenant_id`-first composite indexes verified by `EXPLAIN (ANALYZE, BUFFERS)` for `FORCE RLS` + partition pruning, and leverage PG18 native B-Tree Skip Scan.
- **SQLCipher Client Discipline (`K4`):** Keep `WAL`, `page_size = 4096`, bounded RAM page cache (`cache_size = -8000`), and `WITHOUT ROWID` / covering indexes on compact delta-overlay tables to minimize page re-encryption overhead on eMMC flash.
- **Zero-Downtime Live Cell Move & Scale-to-Zero Object-Store-Native Tiering (`100.000+` Tenants at `< Rp 500/warung/mo`):**
  - **Live Cell Move (Zero `DELETE`):** Promote growing whales to a Dedicated Cell (or rebalance Cells) by copying `Checkpoint V6 + MMR` + active epoch delta (`few MB`) and atomically flipping `tenant_shard_map` (`< 1 s`, invisible to offline-first cashiers); old Cell rows remain immutable until routine monthly `DETACH PARTITION` to WORM.
  - **Scale-to-Zero WORM Tiering:** Treat `Garage`/S3 WORM (`Checkpoint V6 + MMR` + Tenant-Clustered Parquet `ZSTD-9`) as durable truth and PG18/NVMe as hot working cache; evict idle tenants after sealing and rehydrate on demand in `< 100 ms`.
  - **Content-Addressed *Git-for-Money* Storage:** Address archived blocks by BLAKE3/`MMR` root hash for `0 ms` zero-copy time-travel branching (`What-If Simulator`, historical audits, training mode) and self-healing bit-rot immunity.
  - **Zero-Server-CPU Analytics:** Run embedded `DuckDB` (WASM/native) directly on the Owner's device (`Session<Owner>`) strictly against **per-tenant encrypted, MMR-verified Parquet objects** fetched via short-lived `tenant_id`-scoped presigned URLs (never multi-tenant shared files), keeping server OLAP CPU near `0%` without weakening `FORCE RLS` or Zero-HPP.

---

## 3. Frontier Sovereign Commerce Extensions (Fase 14 & UX Hooks)

### 3.1 `F1` — Self-Organizing Acoustic & RF Mesh (`atago-mesh-dtn`, Transport Layer Only)
- **Physics-First Split:**
  - **Ultrasonic (`16.5–19.5 kHz`, FSK/Chirp + Reed-Solomon FEC):** Carries only a `16–32 byte` zero-pairing handshake & physical proximity token (`< 1 s`, wall-blocked against remote relay attacks) with automatic QR fallback. Never carries `3.309 B` ML-DSA-65 payloads. Mic activates strictly foreground opt-in with explicit UI indicator.
  - **Fast RF Bulk Transfer (`BLE 5` / `Wi-Fi Direct` / `Wi-Fi Aware`):** Immediately transfers signed `12A` / `IBLT 1-RTT` batches at megabit speeds.
- **Blind / Opaque DTN Gossip & Owner Data-Mule:**
  - Envelopes are E2E-sealed to `atago-server` public keys (`X25519MLKEM768` + `XChaCha20-Poly1305`) so intermediate relay phones (*Trusted Branch Mesh* or opt-in *Community Blind Mule*) learn zero items, amounts, or tenant identities (`UU PDP` safe).
  - **Spray-and-Wait (`L = 4`)** + `IBLT`/Bloom deduplication + mini `BLAKE3 PoW` anti-spam + strict `4 MiB` FIFO relay cache (only when battery `> 30%`) + **server-signed `tombstone ACK`** (so malicious relays cannot purge undelivered financial bundles) purging delivered entries from the `4 MiB` cache.

### 3.2 `F2` — Verifiable Credit Passport (`MMR Proof`) & Zero-Knowledge Business Proof (`ZK-Proof`)
- **Credit Passport (`~50 KiB`):** Export cryptographically verifiable monthly revenue/cashflow summaries anchored to `Checkpoint V6 + MMR Peaks` + KMS seal so banks/distributors verify authenticity in `< 1 s` without PII or granular HPP exposure.
- **ZK Business Proof (Threshold Claims):** Prove statements such as *"net monthly revenue > X, gross margin > Y, unauthorized voids == 0 for 12 consecutive months"* over committed `Checkpoint V6 + MMR` roots over committed ledger entries with **zero disclosure** of SKU list, supplier prices, or customer identities. *Scope note:* ZK proofs attest ledger/MMR integrity only (cannot detect off-ledger cash sales or wash trading) and require an independent `Checkpoint V6` anchor.

### 3.3 `F3` — Offline Multilateral Debt Clearing & Trustless B2B Supply-Chain Handshake
- **Trustless B2B QR Invoice Handshake:** Scanning one distributor QR (*Signed CBOR Invoice*) atomically populates FEFO `stock_in`, HPP MAC, `AP_SUPPLIER` (`3F`), and returnable container exchange (`3H`) with 100% accuracy and zero manual typing.
- **Offline Signed Credit Notes & Multilateral Debt Netting:** Two-party signed offline IOU/credit commitments with explicit per-counterparty limits (`3F` + `F1`), combined with deterministic graph-cycle **Multilateral Debt Netting** (*obligation clearing*) that settles circular B2B/warung debts (`A -> B -> C -> A`) using exact integer accounting without requiring physical cash movement (requiring online sync/settlement locking or reconciliation against concurrent cash payments before finalizing cycle clearing).

### 3.4 `F4` — Cryptographic Receipt Proof & What-If Time-Travel Simulator
- **Anti-Fraud Thermal QR Receipt:** Compact signed commitment (`event_id`, total, device signature; zero PII) printed on thermal receipts so owners or customers can verify inclusion and detect silent post-sale voids (and validate `12B-1B` serial warranties).
- **What-If Time-Travel Simulator:** Sandboxed deterministic replay of real historical ledgers (`atago-core` + `atago-projector`, integer-only, read-only) letting owners test exact counterfactual scenarios (supplier cost shifts, margin adjustments, promo changes) without touching production data.

### 3.5 `F5` — Zero-UI Ambient Warung & 90-Second Panic-Free Phone Rescue
- **Zero-UI Ambient Warung (delivered in `13B` MVP, extended in `13C`):** Hands-free spoken customer orders compiled by `atago-neuro v1` (*Tier-0* + *Vanishing AI* + `SymbolicCritic`) into ready-to-confirm carts (including `3H` container swaps) with voice readout and mandatory 1-confirm human gate.
- **90-Second Panic-Free Phone Rescue (embedded in `12B-5`):** Owner approves replacement device enrollment $\rightarrow$ downloads `rkyv` + `Zstd Dict` base snapshot (`~1–2 MB`) $\rightarrow$ offline 0 ms sales resume in `< 90 s`, while the lost/damaged device is atomically `REVOKED` (preserving any valid final offline events safely in `QUARANTINE`).

---

## 4. Phased Delivery Order (Anti-Overload Discipline)

1. **Pilot MVP First:** `13A` (done) $\rightarrow$ `13B` (Cloud VLM MVP, done) $\rightarrow$ `12B-5` (including *90-Second Phone Rescue*) $\rightarrow$ `13C` (*Sovereign Alien Engine*).
2. **Exoskeleton Extreme Wave:** `K4` + `S1+` (`Seal V2` + `rayon`) + `E3`/`atago-bench` $\rightarrow$ `S2+` + `S3+` + `S4+` $\rightarrow$ `E1+` + `E2`.
3. **Frontier Sovereign Commerce (`Fase 14`):** `F4` (Receipt QR + What-If) $\rightarrow$ `F2` (MMR Credit Passport $\rightarrow$ ZK Proof) $\rightarrow$ `F3` (B2B QR Handshake $\rightarrow$ Multilateral Debt Clearing) $\rightarrow$ `F1` (`atago-mesh-dtn` Acoustic & RF Mesh).
