# ADR-0172: Fase 13A — Pure Rust Neuro-Symbolic Core & *Vanishing AI* (`0 MB` ML)

- **Status:** Dalam implementasi (`13A-α` aktif; `13A-β`–`13A-δ` menyusul)
- **Tanggal:** 2026-12-17
- **Acuan:** `docs/rfc/atago-neuro-v1.md`, `docs/SAD-v0.5.0.md` (`§3.3`, `§6.1`, `§10`, `§12`, `§13`), `ROADMAP.md`, `CLAUDE.md`

---

## 1. Konteks

Sebelum memasuki `13B` (sensor OS, sandbox `:neuro`, *Interactive Crop-Assist*, dan Cloud VLM *opt-in*) serta `12B-5` (*onboarding* lapangan dan *90-Second Phone Rescue* yang menunggangi `DraftTicket::BootstrapAndStockIn`), AtaGO memerlukan inti neuro-simbolik `Tier-0` Pure Rust (`0 MB` bobot ML, nol float, nol IO jaringan) yang deterministik, kebal *prompt/layout injection*, dan menjaga sterilitas mutlak `atago-core` beserta isolasi Zero-HPP.

## 2. Keputusan

1. **Tiga Crate Baru Tanpa Dependensi Eksternal Baru (`deny.toml` Tidak Diubah):**
   - `atago-neuro-core`: hanya memakai `blake3 = "1.8.7"` dan `zeroize = { version = "1.9.1", default-features = false, features = ["alloc"] }`. Tidak bergantung pada `atago-core` maupun `atago-client-engine` (sehingga bebas `openssl`/`tokio` dan secara kompilasi tidak dapat memanggil `atago_core::admit()`).
   - `atago-neuro-memory`: memakai ulang `rkyv = "0.8.18"` (`alloc`, `bytecheck`, `little_endian`), `rusqlite = "0.43.0"` (`bundled-sqlcipher`), `blake3`, dan `zeroize`.
   - `atago-neuro-eval`: harness *Golden Benchmark* deterministik `>= 200` kasus; `atago-core` hanya dipasang di `[dev-dependencies]` untuk uji paritas konstanta (`INVENTORY_QTY_SCALE`, `MAX_AMOUNT_MINOR`, dan aturan pembulatan pecahan `12B-3`).
   - Ketiga crate lokal baru didaftarkan pada daftar `LOCAL_UNLICENSED` di `scripts/check_deny.sh` tanpa mengubah satu baris pun di `deny.toml`.
2. **Pagar Isolasi `atago-core` di `scripts/check_no_foundation.sh`:**
   - Menambahkan `check_core_no_neuro` dan `self_test_neuro_matcher` untuk memblokir dependensi `atago-core` ke seluruh `atago-neuro-{core,memory,eval,runtime,swarm}` pada build normal/build, `--all-features`, dan semua target.
3. **Disiplin Kompiler Ketat & Zero-Float:**
   - Ketiga crate menegakkan `#![forbid(unsafe_code)]` dan `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo, clippy::unimplemented, clippy::float_arithmetic, clippy::indexing_slicing, clippy::fallible_impl_from)]` tanpa `#[allow(...)]` di `src/`.
4. **Isolasi Zero-HPP, `epoch_session_gen`, & *Proof-Carrying `DraftTicket`* (`13A-α`):**
   - `RoleScopedNeuroBridge<R>` (trait *sealed* `CashierScope` vs `OwnerScope`) memisahkan `CashierContextView` (nol field HPP/margin/payout) dari `OwnerContextView` (`Zeroize` + `Drop` + `Debug` tersensor).
   - Semua *ticket*, *hole*, dan bukti (`FieldProof`) mengikat koordinat integer `0..=10_000`, `confidence_bps` `0..=10_000`, `epoch_session_gen >= 1` (monoton tak boleh dipakai ulang pasca `SessionLocked`/ganti shift), dan `catalog_snapshot_hash`.
   - `DraftTicket::StockIn` dan `DraftTicket::BootstrapAndStockIn` ditolak *fail-closed* pada `RoleScopedNeuroBridge<CashierScope>`; `BootstrapItemDraft::opening_cost_minor` disensor pada `Debug` dan di-*zeroize* saat `Drop`.
   - *Downgrade* `OwnerScope -> CashierScope` langsung me-*zeroize* `OwnerCostEntry`, mewajibkan `epoch_session_gen` baru yang lebih besar, dan memindahkan hanya data katalog aman-kasir.
   - `DraftTotals` menyertakan `tax_minor` sejak awal untuk nota distributor ber-PPN (`13A-β`).
5. **Tiga Penguncian Tambahan Lintas Sub-Irisan:**
   - **`13A-β` (`ocr_solver.rs`):** Persamaan *grand total* menyertakan `tax_minor` dan menjaga paritas aturan pembulatan pecahan terhadap `12B-3` (diverifikasi oleh uji paritas `atago-neuro-eval`).
   - **`13A-γ` (`atago-neuro-memory`):** Menggunakan **2 berkas SQLCipher terpisah secara fisik** (`cashier` vs `owner`) sehingga berkas memori Owner tidak pernah dibuka selama sesi kasir aktif.
   - **`13A-γ` (`dag_codec.rs`):** **0 `usize`** pada seluruh struct `rkyv` (hanya `u16_le`, `u32_le`, `i64_le`, dan array byte tetap) demi portabilitas lintas ARM/x86_64.

## 3. Alternatif yang Ditolak

- **Menaruh kode AI di `atago-core` atau bergantung pada `atago-client-engine`:** Ditolak karena memperbesar *blast radius* ke `admit()` dan menarik dependensi jaringan (`openssl`/`tokio`).
- **Menambah crate eksternal (`aho-corasick`, `regex`, runtime ML/C++):** Ditolak untuk menjaga `deny.toml` tidak berubah, menghindari risiko ReDoS, dan menjaga jejak `0 MB` ML pada `13A`.
- **Satu berkas SQLCipher gabungan untuk memori kasir dan owner:** Ditolak agar sesi kasir tidak pernah membuka berkas yang memuat prior pemasok/biaya milik Owner.
- **Memakai `usize` pada struktur `rkyv`:** Ditolak karena merusak portabilitas biner antara arsitektur 32-bit/64-bit ARM dan x86_64.

## 4. Konsekuensi

- Nol perubahan pada `SAD §4`, `atago_core::admit()`, Golden Vectors `001`–`005`, maupun `deny.toml`.
- Penambahan 3 crate lokal ringan menjaga waktu kompilasi WSL (`CARGO_BUILD_JOBS=2`) tetap kecil dan siap disambungkan ke `13B` melalui `HeavyBrainPort` dan `DraftTicket`.

## 5. Bukti

- **`13A-α` (commit `50c41dc`):** 3 crate baru (`atago-neuro-core`, `atago-neuro-memory`, `atago-neuro-eval`, `0` dependensi eksternal baru, `deny.toml` utuh), `check_core_no_neuro` di `scripts/check_no_foundation.sh`, `LOCAL_UNLICENSED` di `scripts/check_deny.sh`, uji `alpha_isolation` 6/6 + 4/4 `compile_fail` doctest Zero-HPP + `alpha_constants_parity` 1/1, serta `./scripts/gates.sh` penuh **13/13 LULUS** (0 warning).
- **`13A-β` (commit `414493c`):** `math.rs` (paritas *half-up* `12B-3` + tolak negatif/diskon berlebih), `layout_ast.rs` (`0..=10_000` integer + median slope + sweep-line + proyeksi histogram `x`), `ocr_solver.rs` (batas token `24` anti-DoS, `tax_minor`, pembulatan bertanda, *fail-closed* 2-solusi ambigu), `hdc.rs` (`10.000-bit` rotasi eksak mod `10_000` + `POPCNT`), `lexical_index.rs` (Aho-Corasick transisi vektor terurut hemat RAM + BM25 integer + fusi HDC), `critic.rs` (*Zero Hallucinated SKU*, *injection guard*, peringatan deviasi HPP khusus `OwnerScope`), & `router.rs`; uji `beta_engine` 7/7 + `beta_math_parity` 2/2 (210 pasangan `12B-3`) + `./scripts/gates.sh` penuh **13/13 LULUS** (0 warning).
- **`13A-γ` (commit `11ca758`):** `sqlcipher_store.rs` (2 berkas SQLCipher terpisah fisik `cashier` vs `owner`, derivasi kunci domain `BLAKE3`, `PRAGMA key` dalam `Zeroizing<String>`, `PRAGMA auto_vacuum = INCREMENTAL` sebelum `CREATE TABLE` pertama, mode `0600`), `alias_store.rs` (alias episodik per peran + supplier prior khusus Owner ber-`Zeroize` & `Debug` tersensor), `dag.rs` (*Non-Turing Bounded DAG* forward-only, tolak `find.is_empty()`, batas rewrite `256` byte, gas kumulatif `4_096` vs `4_097`), `dag_codec.rs` (`rkyv` `0` field `usize`, header `AGND` `42` byte + `BLAKE3`, salin ke `AlignedVec<16>` sebelum `rkyv::access`), & `crystallizer.rs` (*replay gate* + *auto-demote* `ACTIVE -> SUSPECT` pada drift/miss pertama, `Box<RouteOutcome>`); uji `gamma_store_and_dag` 3/3 + `gamma_crystallizer` 2/2 + `./scripts/gates.sh` penuh **13/13 LULUS** (0 warning).
- *`13A-δ` menyusul.*

## 6. Batas Bukti

- Akurasi OCR foto nota lapangan nyata, performa memori/latensi perangkat Android RAM 3 GB, dan sandbox proses `:neuro` baru diverifikasi pada Fase `13B` bersama OS Sensors (ML Kit / Apple Vision).
