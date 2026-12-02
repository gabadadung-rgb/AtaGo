# Roadmap AtaGO (mengikuti SAD v0.4.7 Bagian 12 & ADR-0122)

> **Acuan Arsitektur:** `docs/SAD-v0.4.7.md` dan `CLAUDE.md` (meratifikasi `ADR-0120`, `ADR-0121`, dan `ADR-0122`).  
> **Prinsip Pengelolaan Utang Teknis:** Tidak ada utang teknis atau batas bukti dari Langkah 1–7 maupun `ADR-0120`–`0121` yang dihapus. Setiap butir terbuka dikunci secara eksplisit ke **Fase Pembayaran** masing-masing pada Bagian 3 agar pekerjaan harian tetap ringan, terukur, dan aman.  
> **Aturan Status:** Status suatu langkah/fase hanya diubah menjadi **Selesai** setelah bukti kompilasi, pengujian, dan seluruh gerbang (`scripts/gates.sh`) lulus 100% (`CLAUDE.md §4`). Satu irisan satu sesi.

---

## 1. Status Pondasi Inti (`Langkah 1–7` & `M-1` Tahap 1)

| Langkah | Isi | Status |
|---|---|---|
| 1 | Vektor emas Bagian 4 (preimage, hash rantai, tanda tangan) | **Selesai** (`fmt`, `clippy`, test hijau) |
| 2 | `admit()` Bagian 5 dan uji Bagian 9 | **Selesai** (`ADR-0051` butir 2 & 4; mencakup `ADR-0111`, `ADR-0117`, `ADR-0118` Butir 1.2, serta penutupan `ADR-0118` Butir 1.1 via `ADR-0123`; `scripts/gates.sh` & `atago-sim` lulus) |
| 2-P | Kesiapan produksi `admit()` | **Selesai** (`--all-features`/`RUSTFLAGS` & `cargo-deny` via `ADR-0124`; penolakan ML-DSA-65 *degenerate* Jalur B via `6aa923b`/`ADR-0125`; target `cargo-fuzz` `#4`–`#15`, `fuzz_targets_smoke`, & CI `2-P` lintas mesin via `ADR-0132` — lari panjang `libFuzzer` nightly berjalan di CI `[B]`) |
| 3 | Mesin jurnal tanpa bagan akun | **Selesai** (`ADR-0052`; `JournalPolicy` & pagar `0019` ditambah di `ADR-0120`) |
| 4 | Vault, kunci aktor, idle lock (tanpa HTTP) | **Selesai** (`ADR-0104`, `ADR-0116`; `12df211`, `85bc16f`; `scripts/gates.sh` lulus; adaptor native OS & `Linux 1B` masuk **Fase 10–11**) |
| 5 | Migrasi skema Bagian 7, uji role, uji harga pokok | **Selesai** (`ADR-0073`, `ADR-0074`, `db/migrations/0001..0009.sql`; dilanjutkan migrasi `0010..0020` hingga `ADR-0121`) |
| 6 | Worker, KMS (atau kunci uji), retry, pending | **Selesai** (`ADR-0131` KMS cloud AWS/GCP & mTLS/CRL, `ADR-0132` fuzzing & CI `2-P`, `ADR-0133` rotasi owner key `0026`, multi-cert, & isolasi tenant; verifikasi live KMS cloud/NTP/S3 & lari panjang `libFuzzer` berlaku di lingkungan eksternal `[B]`) |
| 7 | `atago-sim` hijau | **Selesai** (`ADR-0115`, `ADR-0117`; `21` skenario Bagian 9 + ekstensi v0.4.5 + determinisme `--seed` lulus; `scripts/gates.sh` lulus) |
| M-1 (Tahap 1) | Modul POS pertama (`"sale"`, `"sale_reversal"`), `atago-projector`, `0020`, `server_now_micros`, `rebuild_projection_cache` | **Tahap 1 Selesai** (`ADR-0121`, commit `d53dcc7`; uji negatif E2E `0020` dijadwalkan di **Fase 8A**) |

---

## 2. Roadmap Lanjutan (`Fase 8–12`, Pasca-`M-1` Tahap 1)

| Fase | Sub-Irisan | Fokus Pekerjaan | Kriteria Selesai (*Done*) |
|---|---|---|---|
| **Fase 8: Penutupan Utang Cepat & Pengaman Inti** | **8A** | Uji negatif E2E PostgreSQL `0020` (`M-1`) + pengerasan skrip uji (`ADR-0114`, `ADR-0121`). | **Selesai (`6f5c8d9`, `f6da998`)** untuk E2E `db_projector.rs` + `test_db_projector.sh` (duplikasi *reversal*, ketidakcocokan jurnal, RLS/RBAC, CLI) & uji regresi `pending_causal_reprocess_rejects_epoch_zero_parked_at` + `mut_adr0114_db.sh` (`13/13 gates` lulus & push ke `origin/main`); catatan `test_db_roles.sh` tetap pada Bagian 3. |
| | **8B** | `ADR-0118` Butir `1.1`: batas ukuran payload CBOR, baris `entries`, sertifikat, jumlah & panjang teks aksi, & kedalaman sarang. | **Selesai (`ADR-0123`)**: `atago-core` (uji unit + `admit_size_limits_0118.rs` + `admit_check_12.rs`), `atago-sim`, & `13/13` gerbang `scripts/gates.sh` hijau; Langkah 2 kembali **Selesai**. |
| | **8C** | Perluasan `check_no_foundation.sh` (`--all-features` & `RUSTFLAGS`) + audit `cargo-deny` ketat (`multiple-versions`, `wildcards`, `unknown-git`). | **Selesai (`ADR-0124`)**: sekering `forbid-test-features` di `atago-core`/`atago-admit`, audit manifes & graf `--all-features` per anggota + blokir `RUSTFLAGS`/`.cargo/config*`, kunci kebijakan `deny.toml` + uji `multiple-versions`/`wildcards`/`unknown-git` (`68/68` `test_check_deny.sh`), `atago-sim`, & `13/13` `scripts/gates.sh` hijau (plus pembaruan `curve25519-dalek v5.1.0` atas `RUSTSEC-2026-0620`). |
| **Fase 9: Jalur B, Auditor, Enkripsi Server, & Penutupan Langkah 6 (`2-P`)** | **9A** | Endpoint **Jalur B** di `atago-server` (auth, sesi, enroll/cabut perangkat & aktor, sertifikat, rilis karantina, penolakan ML-DSA-65 *degenerate*, TLS 1.3 + HSTS). | **Selesai** — **9A-1 (`6aa923b`, `ADR-0125`)**, **9A-2 (`ADR-0126`)**, & **9A-3 (`ADR-0127`)**: TLS 1.3 + HSTS, validator Ed25519/ML-DSA-65 *non-degenerate*, `0021`–`0023`, 6 endpoint `/v1/b/{devices,actors,certs}`, 3 endpoint `/v1/b/session/{challenge,login,revoke}`, serta `POST /v1/b/quarantine/release` + antrean rilis karantina `atago-admit` & dukungan `JournalPolicy::Forbidden` (`13/13 gates` & DB E2E hijau). |
| | **9B** | Migrasi `device_kind` (`OFFLINE_VAULT` vs `WEB_VIRTUAL_TERMINAL`) + *FIDO2 assertion witness* + KMS *Virtual Terminal Signer* + **`atago-auditor`** & jangkar WORM S3 (`SSE-KMS`). | **Selesai (`ADR-0128`, `ADR-0129`, `ADR-0130`)**: migrasi `0024`–`0025`, `webauthn` + `vt_signer` + `POST /v1/b/vt/events` & `/v1/b/tenants/vt-policy`, serta `atago-auditor` (`BLAKE3`, segel rotasi, Ed25519 + ML-DSA-65, FIDO2 witness ES256/EdDSA, kontinuitas per-device lintas parked, & jangkar WORM S3 `SSE-KMS`/Object Lock `COMPLIANCE`) teruji penuh di E2E DB & `13/13 gates`. |
| | **9C** | Penutupan `ADR-0098` (KMS cloud produksi AWS/GCP, kebijakan `chrony`/NTP, retensi log S3 min. 5 tahun), `cargo-fuzz` `#4`–`#15` lari panjang, & CI lintas mesin (`2-P`). | **Selesai (`ADR-0131`, `ADR-0132`, `ADR-0133`)** — `9C-1` (AWS/GCP KMS Signer, mTLS+CRL, `check_chrony_ntp.sh`, arsip reject log S3 5+ tahun), `9C-2` (3 target `cargo-fuzz` `#4`–`#15`, `fuzz_targets_smoke`, `ci_verify_2p.sh` & CI GitHub Actions), & `9C-3` (`0026_owner_key_rotation.sql` `ACTIVE`/`GRACE`/`REVOKED`, multi-cert deterministik, `TenantErrorPolicy::QuarantineTenant`, `unknown_actor_rejects`). **Langkah 6 resmi Selesai** dan **`2-P` Kesiapan Produksi `admit()` resmi Selesai**. |
| | **9D** | *Causal Stability*, *Projection Epoch Compaction* (`NO_RAW_LEDGER_DELETE`, `frontier_us` monoton, koordinat ganda `occurred_at_us`/`server_seq`, TTL karantina 90h absolut sejak `occurred_at_us`), & Verifikasi Formal Terbatas (`TLA+` 2 modul + `Kani` murni) (`ADR-0134`: `9D-1` & `9D-2`). | **Selesai (`ADR-0134`)** — **`9D-1` (`a60d167`)**: `AdmitConcurrency.tla` & `CausalStabilityCompaction.tla` + harness `#[cfg(kani)]` murni di `atago-core`/`pncounter` + `scripts/verify_formal_optional.sh` & CI (`[B]` tanpa ubah 13 gerbang); **`9D-2` (`78dba0d`)**: `0027_projection_epoch_checkpoints.sql` (`NO_RAW_LEDGER_DELETE`, `QUARANTINE_EXPIRED`, `REJECTED_STALE_HORIZON`, `DualCoordinateConsistency`), `atago-projector`/`atago-auditor`/`atago-vault-sql` (`checkpoint + tail == full_fold` bit-identik; 7 skrip DB hidup & `13/13 gates` lulus `[A]`). |
| **Fase 10: Modul Bisnis Lanjutan & Inti Klien Terpusat** | **10A** | Definisi payload & proyektor server **`atago-projector`** untuk Katalog & Harga (**`StrictLww`** LWW per atribut di atas fondasi `TimePolicy::StrictLww`/`JournalPolicy::Forbidden`) + pengisian **`atago.item_cost_projections`** (HPP/margin) + pemeriksa pembalikan arah jurnal umum (`ADR-0024` luar `M-1`) & penutupan `ADR-0023`/`0041`/`0088`. | Kasir tidak bisa `SELECT` HPP; proyeksi LWW per atribut & replay dari nol bit-identik. |
| | **10B** | Perluasan `VaultPlatform::Linux` + `LinuxFallbackReason` (`1B`) di `atago-core` & `atago-vault-platform` (TPM 2.0 `/dev/tpmrm0` + fallback `"perlindungan kasual"`). | Tes unit/integrasi Linux hardware vs software (`64 MiB`, cek RAM, `HighValue` *fail-closed*) hijau di `scripts/gates.sh`. |
| | **10C** | Crate **`atago-client-engine`**: mesin state klien tunggal (*Intent* -> `AppViewState` & `ReceiptViewState`), eksekusi *off-main-thread*, sinyal **`SessionLocked`**, dan *SPKI Pinning* (min. 2 pin). | Simulasi alur kasir lengkap (`buka vault -> jual -> void -> cetak ReceiptViewState -> idle lock SessionLocked -> sync -> recovery`) hijau di Rust. |
| **Fase 11: Klien Multiplatform Bertahap (`ADR-0122`, satu platform per siklus)** | **11A** | **Android (Kotlin + Jetpack Compose)** via **`atago-ffi` (`UniFFI`)**: jembatan `Android Keystore` (`StrongBox`/`TEE`), `BiometricPrompt`, keypad PIN zeroize, & HAL printer/scanner. | UI tipis nol logika uang; transaksi offline 0 ms, cetak struk ESC/POS, dan kunci otomatis `SessionLocked` teruji. |
| | **11B** | **Desktop & Web Lokal (`Windows`/`Linux` Rust Native UI dan/atau `Web UI + atago-agent`)**: `Windows CNG/TPM`, `Linux TPM 2.0`, *Local Root CA*/PNA *loopback*, dialog PIN OS/Rust, & HAL USB/Serial/LAN. | Tanpa PIN di DOM/JS; UI lokal terverifikasi Ed25519 + CSP ketat; mTLS/`Noise_XX` bila browser tablet mengakses `atago-agent` di LAN toko. |
| | **11C** | **iOS (Swift + SwiftUI)** via `atago-ffi` (`UniFFI`): `Secure Enclave` (wajib passcode), `LocalAuthentication`, & HAL Bluetooth/LAN. | Konsisten dengan Android di atas `atago-client-engine` yang sama. |
| | **11D** | **Web Kelas B (`Backoffice Owner` & `WEB_VIRTUAL_TERMINAL`)**: `atago-wasm` (*read-only* non-rahasia), WebAuthn/FIDO2 (`userVerification = required`), mode *fail-closed* offline, & kebijakan per *tenant*. | Zero secrets di `IndexedDB`/`OPFS`/`localStorage`; jejak audit terpisah `WEB_VIRTUAL_TERMINAL`. |
| **Fase 12: Ekspansi Toko, LAN P2P, & Modul Lengkap** | **12A** | Sinkronisasi **LAN P2P & *Merkle-bucket*** (`ADR 002`) di atas `mTLS 1.3` / `Noise_XX` (memakai preimage Bagian 4 yang sama). | Sinkronisasi antar-perangkat toko saat internet mati tanpa fork rantai. |
| | **12B** | Modul POS lanjutan (diskon bertingkat, *shift* kasir, QRIS/VA, *payout*, tutup buku, HPP/laporan owner) & adapter hardware ML-DSA-65 (`ADR-0034`, bila OS sudah mendukung). | Tiap modul hanya menambah `event_type`, `body`, & proyeksi tanpa menyentuh `atago-core::admit()`. |
| **Fase 13: Kecerdasan Buatan Terisolasi (`atago-neuro v0`, `docs/rfc/atago-neuro-v0.md`)** | **13A** | `v0-A` Pure Rust Core & Eval: `atago-neuro-core` (`Tier-0` `aho-corasick`/BM25, GBNF, `SymbolicCritic` `qty_scaled = 10_000` bebas *float*, `RoleScopedView` anti-kebocoran HPP, `neuro_episodic_memory` terenkripsi per peran di SQLCipher) + 200+ *Golden Benchmark*. | `0 MB` ML; `0%` *hallucinated SKU*; `100%` valid skema; lolos 13 gerbang workspace tanpa menyentuh `atago-core`. |
| | **13B** | `v0-B` OS Sensors, Epoch Memory, & 1-Tap Draft: `atago-neuro-memory` tersinkron ke `projection_epoch_checkpoints` (`ADR-0134`), `SensorAdapter` dengan koordinat `(x, y)` + pra-proses gambar `< 2 MB`, *fail-open* kasir `0 ms`, & `DraftTicket` konfirmasi 1-ketuk. | Ringkas konteks `<= 256` token (`< 5 ms`); isolasi Kasir vs Owner + eviksi instan `epoch_session_gen`; gagal AI tidak menahan kasir; wajib konfirmasi manusia pra-`admit()`. |
| | **13C** | `v0-C` Optional Edge SLM, Signed OTA, & Cloud Esc: `atago-neuro-runtime` (`~1B Q4_K_M`, atau `1.5B` khusus RAM `>= 6 GB`/Desktop di bawah *Single-Slot FSM*, batal `< 50 ms`), OTA *streaming* `BLAKE3/Ed25519` anti-rollback + `kill_switch_mask`, Cloud Esc `Kelas B` (`/v1/b/ai/...` + *allowlist PII* + ekstrak baris mentah + dedup `BLAKE3` + kuota *tenant* + *Confidence Router*), & opsi 1 QLoRA tersaring `SymbolicCritic`. | HP RAM 3 GB murni di `Tier-0` bebas OOM; *allowlist* PII *default-off*; lulus `atago-neuro-eval` zero-regression sebelum rilis OTA. |

---

## 3. Matriks Utang Teknis & Batas Bukti Aktif (Jadwal Pembayaran Eksplisit)

Daftar ini memastikan **tidak ada satu pun utang teknis lama yang hilang atau terlupakan**:

| Asal (`ADR` / Irisan) | Butir Utang Teknis / Batas Bukti Terbuka | Target Pembayaran |
|---|---|---|
| `ADR-0121` (`d53dcc7`) | Uji negatif E2E PostgreSQL `0020` (duplikasi *reversal*, ketidakcocokan jurnal, RLS/RBAC, & CLI via `db_projector.rs` + `scripts/test_db_projector.sh`). | **Selesai (`6f5c8d9`)** |
| `ADR-0114` (B6) | Uji regresi `pending_causal_reprocess_rejects_epoch_zero_parked_at` & normalisasi skrip mutasi `scripts/mut_adr0114_db.sh` tuntas (`f6da998`); perbaikan `run_expect_fail` & `eval` di `scripts/test_db_roles.sh` masih terbuka. | **Sebagian Selesai (`f6da998`) / Fase 8A** |
| `ADR-0118` Butir `1.1` | Batas resmi ukuran payload CBOR (`65.536` B), kedalaman sarang (`16`), elemen koleksi (`256`), baris `entries` (`128`), sertifikat (`4.096` B), aksi (`64`), dan panjang nama aksi (`64` B UTF-8). | **Selesai (`ADR-0123` / Fase 8B)** |
| `ADR-0045`, `ADR-0046` (`2-P`) | Perluasan `scripts/check_no_foundation.sh` ke `--all-features` & `RUSTFLAGS`; uji perilaku `multiple-versions`, `wildcards`, `unknown-git` di `cargo-deny`. | **Selesai (`ADR-0124` / Fase 8C)** |
| `ADR-0035` (`2-P`) | Penolakan kunci publik `ML-DSA-65` *degenerate* pada *endpoint enrollment* perangkat Jalur B. | **Selesai (Fase 9A-1 / `6aa923b`, `ADR-0125`)** |
| `ADR-0122` (`2B`) | Skema `device_kind` (`OFFLINE_VAULT` vs `WEB_VIRTUAL_TERMINAL`), tabel/log *FIDO2 witness*, & *KMS Virtual Terminal Signer* + pemeriksaan oleh `atago-auditor`. | **Selesai (`ADR-0128`–`0130` / Fase 9B)** |
| `ADR-0098`, `ADR-0102`, `ADR-0103` | Uji langsung KMS cloud produksi (AWS/GCP), kebijakan `chrony`/NTP produksi, konfirmasi hukum retensi S3 min. 5 tahun, serta mTLS/CRL bila diperlukan di produksi. | **Selesai implementasi & uji lokal (`ADR-0131` / Fase 9C-1); verifikasi live KMS/NTP/S3 di produksi `[B]`** |
| `ADR-0050`, `ADR-0051` (`2-P`) | `cargo-fuzz` target `#4`–`#15` & lari panjang (cakupan `shape` mendatar) serta keseragaman determinisme di CI lintas mesin. | **Selesai (`ADR-0132` / Fase 9C-2); lari panjang `libFuzzer` nightly berjalan di CI `[B]`** |
| `ADR-0029`, `ADR-0082`, `ADR-0097`, `ADR-0099` | Telemetri `unknown_actor_rejects` (tanpa mengubah 10 `RejectCode`), aturan seleksi multi-sertifikat deterministik, `0026_owner_key_rotation.sql` (`ACTIVE`/`GRACE`/`REVOKED`) + otoritas DB tanpa restart, & `TenantErrorPolicy` (`HaltAll`/`QuarantineTenant`). | **Selesai (`ADR-0133` / Fase 9C-3)** |
| `ADR-0024`, `ADR-0041`, `ADR-0088` | Rilis karantina terpicu Jalur B selesai (`9A-3` / `ADR-0127`); nasib akhir event `DUPLICATE_REVERSAL` dan `REVOKED_OR_STALE_DEVICE` (bila perangkat kembali `ACTIVE`) serta penegakan ganda antar-batch/konkurensi lanjutan tetap terbuka. | **Sebagian Selesai (`ADR-0127`) / Fase 10A** |
| `ADR-0024`, `ADR-0121` | Pemeriksa pembalikan arah jurnal umum antar-modul di luar `M-1` (diaktifkan sebelum modul transaksi baru kedua). | **Fase 10A** |
| `ADR-0023` | Keputusan resmi atas event non-step-up yang membawa field approver (sementara diabaikan). | **Fase 10A** |
| `ADR-0104`, `ADR-0116`, `ADR-0122` | Pengujian nyata adapter *hardware* Windows CNG/TPM di Windows 11, Linux TPM 2.0/`1B`, Android Keystore, iOS Secure Enclave, & *Local Root CA*/PNA `atago-agent`. | **Fase 10B–11C** |
| `ADR-0034`, `ADR-0093` | Adapter kunci perangkat keras untuk `ML-DSA-65` (menggantikan `MldsaSeedBlob` di RAM selama sesi terbuka) saat keystore OS mendukung pasca-kuantum. | **Fase 12B** |
| `ADR-0120` (Opsi A) | Mutan badan `apply_admitted()` `0019` yang diterima sebagai batas bukti terdokumentasi (`A1`, `A2`, `A3`, `A10`) beserta catatan mutan lama tertimpa `0019` — dicatat tetap utuh tanpa regresi. | **Diarsipkan (Diterima)** |
| `ADR-0055`, `ADR-0059`, `ADR-0064`, `ADR-0065`, `ADR-0134` | Penutupan celah pembuktian berbasis penalaran manual (*vault gate*, *PIN counter*, batas CBOR `atago-core`, *pncounter*, & *epoch compaction*) lewat `Kani` murni + `TLA+` terbatas sebagai gerbang `[B]`. | **Selesai (`a60d167` / Fase 9D-1); verifikasi `TLC`/`Kani` berjalan di CI `[B]`** |

---

## 4. Ringkasan Syarat Produksi `admit()` (`2-P`, SAD §12)

- **Pembanding independen `ml-dsa`:** Terpenuhi untuk kondisi sekarang (`ADR-0043`: Wycheproof, `dilithium-py`, uji acak).
- **`cargo-deny`:** Aktif & diperketat pada `gates.sh` (`ADR-0046`, `ADR-0124`) serta dijalankan lintas mesin di `.github/workflows/ci.yml` (`ADR-0132` / **Fase 9C**).
- **`cargo-fuzz`:** Target `#1`–`#15` lengkap (`fuzz/fuzz_targets/`, `ADR-0050`, `ADR-0132` / **Fase 9C**) + `fuzz_targets_smoke.rs` deterministik pada Rust stabil (`[A]`) & job `nightly-deep-fuzz` (`[B]`).
- **Penolakan ML-DSA-65 *degenerate* di Jalur B:** **Selesai (`6aa923b`, `ADR-0125` / Fase 9A-1)** — dicegah berlapis di `atago-core`, handler `atago-server`, serta `CHECK`/RPC PostgreSQL (`0021`).
- **Perluasan `scripts/check_no_foundation.sh` (`--all-features` & `RUSTFLAGS`):** **Selesai (`ADR-0124`)** — blokir `RUSTFLAGS`/`CARGO_*_RUSTFLAGS`/`.cargo/config*`, audit manifes & `cargo tree --all-features` per anggota, serta sekering kompilasi `forbid-test-features`.
- **Determinisme lintas mesin di CI:** **Selesai (`ADR-0132` / Fase 9C)** melalui `scripts/ci_verify_2p.sh` dan `.github/workflows/ci.yml`.

---

## 5. Jejak Riwayat Langkah 1–7 & `ADR-0111` s.d. `ADR-0122` (Dipertahankan)

Seluruh rincian bukti historis berikut dipertahankan sebagai acuan audit (detail per irisan tetap lengkap di berkas `docs/adr/0001..0122`):

1. **Langkah 1–3 (`ADR-0001`–`0052`):** Kontrak byte Bagian 4 (Vektor Emas `001`–`004`), fungsi murni `admit()` profil `Foundation`/`Production` (`#1`–`#15`, sidik jari Production `e33ea560...0f99`, pengerasan `#10` `32f6057`, `self-reversal` `9405f84`), gerbang `scripts/gates.sh` (`ADR-0046`–`0050`), dan kontrak jurnal awal (`ADR-0052`).
2. **Langkah 4 (`ADR-0054`–`0072`, `0086`, `0093`, `0104`, `0116`):**
   - `atago-core` (`idle_lock.rs`, `pin_guard.rs`, `argon2id.rs`, `vault_blob.rs`, `mldsa_blob.rs`, `signer.rs`, `vault_policy.rs`), `atago-vault-store` (`FilePinStateStore`, `provision_vault_with_options`, `vault_meta.bin` v1 44B / v2 46B), `atago-vault-platform` (`FileDeviceSecret`, `OsEntropy`, `StaticSecurityAdapter`), dan `atago-vault-sql` (`LocalDb`, `GuardedDb`, Ed25519 + *hedged* ML-DSA-65, Skenario 15 ujung-ke-ujung, *single-allocation* `Zeroizing<String>` `build_pragma_key`).
   - Bukti utama: `12df211`, `85bc16f`, `b012688`, `cdcc2bf`, `e5de09c`; `mut 0086` 10/10, `mut 0093` 15/15, `gates.sh` hijau.
3. **Langkah 5 (`ADR-0073`, `ADR-0074`):**
   - Migrasi `0001..0009.sql`, ekstensi C `db/ext/atago_ed25519` (`libsodium`), `apply_admitted()` bersegel `ATAGO_ADMIT_SEAL_V1:`, `FORCE ROW LEVEL SECURITY`, non-superuser runtime roles, keunikan `entry_id`, `uq_ledger_single_reversal_per_parent`, dan isolasi HPP (`item_cost_projections`).
   - Bukti utama: `test_db_roles.sh` (Skenario 10 skema, 12, 13, 14 hijau), `mutation_check_db.sh` 4/4.
4. **Langkah 6 & `atago-server` (`ADR-0075`–`0114`, `0117`, `0118` 1.2):**
   - `atago-admit`: klaim `FOR UPDATE SKIP LOCKED` per perangkat (`e542161`), `apply_plan` + `retry` (`ADR-0080`–`0085`), `pending_reprocess` (`0011`, `ADR-0078`), `pending_sweep` (`0012`, `ADR-0087`), `SystemClock` + `WriterRejectLog` (`ADR-0088`), `ALREADY_APPLIED` pra-`admit()` untuk ledger/pending/karantina (`ADR-0090`, `ADR-0092`), balapan dua loop worker (`ADR-0094`, Skenario 16), konfigurasi & `FileOwnerKeys` (`ADR-0097`, `ADR-0099`, `ADR-0100`), fitur uji terisolasi (`84ccca2`, `ADR-0101`), `OpenBaoSealSigner` (`310736e`, `98cbad6`, `transit_response.rs` `62a351a`), PostgreSQL `verify-full` (`927a3f2`, `ADR-0103`), `approve` tercadang (`52b53ed`, `ADR-0106`), `RoundLogger` + alarm pending & stuck (`b6fe666`, `ADR-0107`, `ADR-0108`, `ADR-0118` 1.2), cek sesi `0013` (`ADR-0109`).
   - Paket A (`ADR-0111`, `7001bf9`, `8fba01c`, `cd39c50`, `737eb42`, `cf430b8`): `OfflinePolicy`, `0014`, rilis karantina bersegel `ATAGO_QUARANTINE_RELEASE_V1:`, penjaga HLC lokal klien.
   - Paket B & Transport Jalur A (`ADR-0112`, `ADR-0113`, `ADR-0114`, `ADR-0117`, `ADR-0118` 1.2): `0015` (`inbox_rejections`, `read_device_horizon`, `read_device_event_statuses`), `atago-server` HTTPS/TLS + `zstd` (`1 MiB`/`4 MiB`), `0016` (`ENTRY_ID_COLLISION`, `NO_JOURNAL_ROWS`), `0017` (`capability_cert_revocations` & `actors.status`), `0018` (batas `10.000` pending/tenant & promosi `STALE -> REVOKED` 90 hari).
   - Bukti utama: `test_db_worker.sh` 141/141, `mut_adr0117.sh` 10/10, `mut_adr0118_1_2.sh` 10/10, `test_db_roles.sh` Uji 1–9 lulus, `gates.sh` hijau.
5. **Langkah 7 (`ADR-0115`, `ADR-0117`):**
   - `crates/atago-sim` deterministik (`SimRng`, `SimClient` SQLCipher nyata, `SimWorld`), lulus **21 skenario** (`01..17` + ekstensi `18..21`), bit-identik untuk `--seed` yang sama (`digest=eeb9ec67...` pada `--seed 42`).
6. **Ratifikasi `SAD v0.4.6`, `ADR-0120`, `M-1` (`ADR-0121`), & `SAD v0.4.7` (`ADR-0122`):**
   - `ADR-0119` & `ADR-0120` (`00e810f`, `db906e6`, `ef4dc76`, `d367fc3`, `98a6d71`, `26e471a`): `JournalPolicy`, migrasi `0019`, `apply_admitted()` 15 parameter, `UNEXPECTED_JOURNAL_ROWS`, kolom *watermark* LWW, dan *role* `atago_projector` (`146/146` worker DB test, `32` baris `OK` proyeksi, `mut_adr0120` 10/10, `mut_adr0120_c3` 5/5).
   - `ADR-0121` (`d53dcc7`): kontrak POS `M-1` (`"sale"`, `"sale_reversal"`, `QTY_SCALE = 10_000`), *crate* `atago-projector`, migrasi `0020` (`projected_events`, `v_active_cashier_catalog`), `server_now_micros`, dan `rebuild_projection_cache` (`gates.sh` + E2E jalur bahagia PostgreSQL `0020` lulus).
   - `ADR-0122` & `SAD-v0.4.7`: arsitektur 5 platform *Shared Rust Core + Thin UI*, Linux `1B`, Web `atago-agent` (*Local Root CA*/PNA) & `WEB_VIRTUAL_TERMINAL` (*KMS Virtual Terminal Signer* + FIDO2 witness), spesifikasi enkripsi 5 *hop*, kontrak *off-main-thread*/HAL/`ReceiptViewState`/`SessionLocked`.

---

> **Langkah Aktif Berikutnya:** **Fase 9C** (`ADR-0131`–`0133`), **Fase 9D (`ADR-0134`: `9D-1` & `9D-2`)**, **Langkah 6**, dan syarat **`2-P` Kesiapan Produksi `admit()`** telah **Selesai** (gerbang formal `TLA+`/`Kani` tetap berjalan di CI `[B]`). Lanjutkan ke **Fase 10A (`ADR-0135`)**: Katalog & Harga `StrictLww` di `atago-projector`, pengisian `atago.item_cost_projections` (HPP/margin terisolasi dari kasir), pemeriksa pembalikan jurnal umum luar `M-1` (`ADR-0024`), serta penutupan `ADR-0023`/`0041`/`0088`. Selanjutnya menyusul **Fase 10B–10C**, **Fase 11 (`11A`–`11D`)**, **Fase 12 (`12A`–`12B`)**, dan **Fase 13 (`13A`–`13C` `atago-neuro v0`, `docs/rfc/atago-neuro-v0.md`)**. Nomor ADR bebas berikutnya adalah **`0135`**.
