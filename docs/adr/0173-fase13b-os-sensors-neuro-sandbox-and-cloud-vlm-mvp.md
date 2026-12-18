# ADR-0173: Fase 13B — Sensor OS `(x, y)`, Sandbox `:neuro`, *Proof-Carrying `DraftTicket`*, & Cloud VLM MVP Opt-In

- **Status:** Diterima — Selesai (`13B-α`–`13B-δ` selesai; Fase 13B ditutup)
- **Tanggal:** 2026-12-18
- **Acuan:** `docs/rfc/atago-neuro-v1.md`, `docs/SAD-v0.5.0.md` (`§2.1`, `§3.3`, `§6.1`, `§6.2`, `§8.2`, `§10`, `§12`, `§13`), `docs/adr/0172-fase13a-pure-rust-neuro-symbolic-core-and-vanishing-ai.md`, `ROADMAP.md`, `CLAUDE.md`

---

## 1. Konteks

Setelah `Fase 13A` (`ADR-0172`) menyelesaikan inti neuro-simbolik Pure Rust (`0 MB` ML, `220/220` kasus benchmark emas), AtaGO memerlukan jembatan runtime klien-server sebelum `12B-5` (*onboarding* lapangan dan *auto-katalog* via `DraftTicket::BootstrapAndStockIn`): penutupan audit `13A-γ` terkait *anti-symlink* berkas SQLCipher, *Cluster-Scoped Prior Packs* 8 klaster, kontrak `SensorAdapter` OCR `(x, y)` + pra-proses citra `Luma8 < 2 MB` + STT ambient, *Single-Slot Bounded FSM* *fail-open* `0 ms` + protokol IPC proses terisolasi `:neuro`, *Deferred Encrypted VLM Inbox*, *Interactive Crop-Assist* 1-ketuk, *Structural Allowlist PII Redactor*, serta gerbang Cloud VLM *opt-in* `/v1/b/ai/...` bebas kebocoran katalog/HPP.

## 2. Keputusan

1. **Crate lokal baru `atago-neuro-runtime` (`0` dependensi eksternal baru, `deny.toml` tidak diubah):**
   - Hanya bergantung pada `atago-neuro-core`, `blake3 = "1.8.7"`, dan `zeroize = "1.9.1"` (100% bebas `atago-core`, `openssl`, dan `tokio`).
   - Didaftarkan pada `LOCAL_UNLICENSED` di `scripts/check_deny.sh` dan tercakup oleh `check_core_no_neuro` di `scripts/check_no_foundation.sh`.
2. **Penutupan audit `13A-γ` pada `atago-neuro-memory` (`path_guard.rs`, Pure Safe Rust):**
   - `AppNeuroPaths::from_canonical_app_dir` memvalidasi direktori aplikasi kanonis, menolak `..`, memeriksa `symlink_metadata` tiap segmen jalur, menolak symlink pre-planted pada berkas pendamping `-wal`, `-shm`, dan `-journal`, menegakkan mode `0o600` berkas + sidecar, serta memverifikasi identitas fisik pasca-buka `(dev, ino)` di Unix (`verify_distinct_stores`) untuk mencegah tabrakan *hardlink* `cashier` vs `owner`.
3. ***Cluster-Scoped Prior Packs* (8 klaster bisnis, `atago-neuro-core`):**
   - Paket statis `const` *read-only* tanpa bobot ML untuk 8 klaster (Sembako, Bahan Bangunan, F&B, Farmasi, Bengkel/Elektronik, Wadah Tukar, PPOB, Jasa/Laundry) meliputi alias UoM, slang lokal, dan petunjuk kolom dengan batas panjang normalisasi eksplisit.
4. **Kontrak Sensor `(x, y)`, Pra-Proses `Luma8 < 2 MiB`, STT Ambient, *Bounded FSM*, & IPC `:neuro` (`atago-neuro-runtime`):**
   - Pra-proses non-AI bekerja langsung pada bidang luminansi `Y8` (`Luma8`) dari HAL kamera OS dengan batas memori kerja keras `MAX_PREPROCESS_BYTES = 2_097_152` (dicek sebelum alokasi), kompensasi bayangan integer-only, deteksi baris, dan pembatalan kooperatif per 32 baris via `RuntimeCancelToken`.
   - `BoundedNeuroFsm` menegakkan *single-slot* (`Idle -> SensorActive -> SensorDropped -> HeavyActive -> Evicted`), ikatan `epoch_session_gen`, eviksi *fail-open* `0 ms`, serta *crash-loop guard* (`2×` crash/OOM berturut-turut otomatis turun ke `DegradedManualTier0`).
   - `NeuroIpcFrame` (`AGNR` v1, `BLAKE3`, `Drop` *zeroize*, `Debug` tersensor) membungkus perbatasan IPC proses terisolasi `:neuro` tanpa field `usize`.
5. **Rencana Terkunci Sub-Irisan `13B-β`–`13B-δ`:**
   - `13B-β`: `deferred_neuro_queue` terenkripsi di `OwnerMemoryStore` (`schema v2`), *Structural Allowlist PII Redactor* + verifikasi `preview_digest` terkonfirmasi manusia, integrasi `atago-client-engine` (pemetaan `confirm_draft_ticket` ke `Intent` aktual), `atago-ffi` Zero-HPP, & `atago-agent`.
   - `13B-γ`: Migrasi `0054` (`FORCE RLS`, kunci dedup komposit `(tenant_id, provider_id, schema_version, request_blake3)` + filter `expires_at > now()`, `REVOKE ALL` kasir/API/PUBLIC), `HeavyBrainServerPort` + `MockSimVlm` *fail-closed* `ServerRuntimeProfile::Production`, dan rute CBOR TLS 1.3 `POST /v1/b/ai/*`.
   - `13B-δ`: Kontrak sandbox `:neuro`, Skenario `32` deterministik di `atago-sim`, perluasan `atago-neuro-eval`, dan penutupan `ADR-0173`.

## 3. Alternatif yang Ditolak

- **Menambah crate decoder gambar (`image`, `png`, `jpeg-decoder`) atau `tokio`/`openssl` di `atago-neuro-runtime`:** Ditolak untuk menjaga `0` dependensi eksternal baru, `deny.toml` tetap utuh, dan anggaran memori `< 2 MiB` di perangkat RAM 2–3 GB.
- **Memakai `unsafe` FFI `openat(O_NOFOLLOW)` di `atago-neuro-memory`:** Ditolak karena melanggar `#![forbid(unsafe_code)]`; penolakan symlink per segmen + sidecar `-wal`/`-shm`/`-journal` + verifikasi pasca-buka `(dev, ino)` dalam Pure Safe Rust dipilih sebagai keseimbangan aman.
- **Menaruh `deferred_neuro_queue` di `atago-vault-sql` bersama tabel kasir:** Ditolak agar sesi kasir secara fisik tidak pernah membuka berkas penyimpanan antrean VLM milik Owner.

## 4. Konsekuensi

- Nol perubahan pada `SAD §4`, `atago_core::admit()`, Golden Vectors `001`–`005`, maupun `deny.toml`.
- `atago-neuro-runtime` siap disambungkan ke `atago-client-engine`, `atago-ffi`, dan `atago-agent` pada `13B-β`.

## 5. Bukti

- **`13B-α` (commit `6d3f0ab`):** Crate `atago-neuro-runtime` (`0` dep eksternal baru, bebas `atago-core`/`openssl`/`tokio`), `path_guard.rs` (anti-symlink segmen & `-wal`/`-shm`/`-journal` + pasca-buka `(dev, ino)` Unix), `cluster_priors.rs` (8 klaster *read-only*), `preprocess.rs` (`Luma8 < 2 MiB` + cancel kooperatif), `ambient_stt.rs`, `fsm.rs` (*single-slot* + *crash-loop guard* `2×`), & `ipc_frame.rs` (`AGNR` + `BLAKE3` + `Zeroize`); uji `fase13b_alpha_path_guard` 3/3, `fase13b_alpha_cluster_priors` 2/2, `fase13b_alpha_runtime` 4/4, `atago-neuro-eval` `220/220` + `beta_math_parity` 2/2, `atago-sim` `sim_all` 6/6, serta `./scripts/gates.sh` penuh **13/13 LULUS** (0 peringatan).

- **`13B-β` (commit `46fb999`):** *Structural Allowlist PII Redactor* + *bounded crops* + verifikasi `preview_digest` (`pii_redactor.rs`/`pii_wire.rs`), `OwnerMemoryStore` v2 `owner_deferred_vlm_inbox` terisolasi fisik (`deferred_queue.rs`, upgrade idempoten v1→v2, `CashierMemoryStore` bebas tabel antrean), penghapusan fisik non-symlink `PinWipe` (`purge_neuro_store_files_safely`), integrasi `atago-client-engine` (`neuro_{host,draft_flows,deferred_flows}.rs`, `XChaCha20-Poly1305` kunci turunan `key_page` + nonce CSPRNG 24B + AAD 72B, idempotensi `confirm_draft_ticket`, cek SKU aktif `apply_crop_assist_correction`, kompatibilitas `EngineRuntimeConfig::new`), cermin Zero-HPP `atago-ffi` + `atago-agent` (`/api/v1/neuro/{status,evict}`), `0` dep eksternal baru, seluruh 5 suite `fase13b_beta_*` (7/7) + penjaga `R2` Zero-HPP + `./scripts/gates.sh` penuh **13/13 LULUS** (0 peringatan).


- **`13B-γ` (commit `c747e6d`):** Migrasi PG18 `0054_fase13b_heavy_brain_ai.sql` (`FORCE RLS`, 3 tabel opt-in/kuota/cache dedup komposit `(tenant_id, provider_id, schema_version, request_blake3)` anti *cross-tenant probing*, 4 RPC `SECURITY DEFINER` dengan `SET search_path = pg_catalog, atago`, `ON CONFLICT DO UPDATE` anti-`23505`, cek `output_tokens <= max_output_tokens`, `REVOKE ALL` dari `PUBLIC`/`atago_cashier_reader`/`atago_api_user`), hexagonal `HeavyBrainServerPort` + `MockSimVlm` *fail-closed* `Production`, 3 rute TLS 1.3 CBOR Owner `/v1/b/ai/{policy/upsert,extract-lines,usage/status}` (`max_ai_body_bytes = 655_360`), kodek klien 1:1 `neuro_wire.rs` (paritas bit-identik `request_blake3` & 512 KiB *crops*, bersih `R2` Zero-HPP), `0` crate eksternal baru di `Cargo.lock`, `scripts/test_db_roles.sh` (`0001..0054`), `scripts/test_db_worker.sh` (25/25 suite termasuk `db_heavy_brain_ai`), dan `./scripts/gates.sh` penuh **13/13 LULUS** (0 peringatan).

- **`13B-δ` (commit `c7d61e0`):** Kontrak sandbox proses terisolasi `:neuro` (`SandboxPrivilegeSpec` *fail-closed*, `NeuroSandboxWorker`/`InProcessSimSandboxWorker`, `NeuroSandboxSupervisor` di `atago-neuro-runtime/src/sandbox.rs`, uji `fase13b_delta_sandbox` 2/2), perluasan `atago-neuro-eval` (scanner *source hygiene* 4 crate neuro termasuk `atago-neuro-runtime` tetap `0` float/`unsafe`/`#[allow(`, `220/220` kasus emas 13A utuh, serta `runtime_eval.rs` 5 domain dengan `eval_digest` bit-identik pada `fase13b_delta_runtime_eval` 1/1), Skenario `32` deterministik 2-seed (`13_032` vs `13_033`, `TempDirGuard` RAII, `[dev-dependencies]` saja di `atago-sim`, `ATAGO_S32_NEURO_DIGEST_V1:` bebas nonce acak CSPRNG, `0` byte *plaintext* di disk `neuro_owner.db`, paritas wire 1:1 `MockSimVlm` + tolak `Production`, `DowngradeToCashier`, & `PinWipe`, `scenario_32` 1/1 + `sim_all` 6/6), `0` crate eksternal baru di `Cargo.lock`, `deny.toml` utuh, serta `./scripts/gates.sh` penuh **13/13 LULUS** (0 peringatan).

## 6. Batas Bukti

- *Peak RSS* fisik pada perangkat HP Android RAM 2–3 GB, akurasi kamera ML Kit Android / Apple Vision iOS nyata, latensi STT ambient di lingkungan toko bising, isolasi kill/OOM nyata Android `isolatedProcess=":neuro"`, serta adaptor HTTP vendor Cloud VLM eksternal produksi (di luar `MockSimVlm`) belum terverifikasi di WSL dan wajib diuji pada perangkat fisik / tahap integrasi vendor pasca-`13B`.
