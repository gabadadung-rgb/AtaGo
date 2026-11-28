# ADR-0115: Simulator Deterministik `atago-sim` untuk 17 Skenario SAD Bagian 9 dan Ekstensi v0.4.5

- **Status:** Diterima (2026-11-28)
- **Acuan SAD:** `docs/SAD-v0.4.5.md` Bagian 9, 12; `ADR-0032`; `ADR-0036`; `ADR-0078`; `ADR-0083`; `ADR-0111`; `ADR-0112`; `ADR-0114`

## Konteks

`docs/SAD-v0.4.5.md` Bagian 12 dan `ADR-0032` menugaskan Langkah 7 (`atago-sim`) sebagai pembuktian deterministik ujung-ke-ujung atas seluruh 17 skenario Bagian 9, termasuk skenario balapan dua *worker* pada satu rantai tenant (Skenario 16), penguncian *idle* vault + SQLCipher nyata (Skenario 15), serta alur tambahan yang diratifikasi hingga v0.4.5 (`ADR-0111` jendela *offline* dan rilis karantina bersegel, `ADR-0112` pemulihan rantai klien pasca-`REJECT`, serta `ADR-0114` karantina permanen `ENTRY_ID_COLLISION` dan `NO_JOURNAL_ROWS`).

## Keputusan

1. **Crate simulator tanpa mengubah kode inti maupun migrasi:**
   - Menambahkan crate workspace `crates/atago-sim` ke `Cargo.toml`, `Cargo.lock`, serta daftar `LOCAL_UNLICENSED` pada `scripts/check_deny.sh`.
   - Tidak menambah crate eksternal baru di luar dependensi yang sudah terkunci di `Cargo.lock` (`blake3`, `ed25519-dalek`, `zeroize`), serta membekukan penuh `crates/atago-core` dan `db/migrations/*.sql`.
2. **Determinisme penuh berumpan `--seed <u64>`:**
   - Sumber acak dan entropi (`SimRng`, `DeterministicEntropy`) memakai penurunan deterministik berbasis `blake3` tanpa `getrandom` maupun pembacaan jam dinding sistem.
   - Biner `atago-sim --seed <u64>` mengeksekusi 20 skenario dan menghitung sidik jari `digest` BLAKE3 atas seluruh keluaran ledger, karantina, penolakan, dan antrean *pending*; eksekusi `run_seeded_workload` menguji beban acak multi-perangkat (*offline* + balapan dua *worker* + sapuan yatim) dan menghasilkan `digest` identik bit-demi-bit pada *seed* yang sama serta berbeda pada *seed* berbeda.
3. **Klien nyata dan model *worker* terpadu:**
   - `SimClient` memakai `VaultSession`, `GuardedDb::open_with_dek_mldsa`, `reopen_with_dek_mldsa`, `reconcile_sync_status`, `resign_after_reject`, dan tanda tangan Ed25519 + *hedged* ML-DSA-65 di atas SQLCipher nyata (`atago-vault-sql`).
   - `SimWorld` memanggil langsung `atago_core::admit_with_outcome`, `atago_admit::apply_plan`, `atago_admit::unique`, dan `atago_core::seal`, memodelkan balapan dua *worker* (*split-phase* `prepare_inbox_item` + `commit_prepared` dengan *retry* `ChainFork` maksimal `MAX_CHAIN_RETRIES`), serta memastikan `AdmissionMode::PendingReprocess` memakai `env.prev_hash` dan `parked_at_micros` sesuai `ADR-0078` dan `ADR-0111`.
4. **Cakupan 20 skenario (`tests/sim_all.rs` & CLI):**
   - Skenario `01..17`: seluruh 17 baris `docs/SAD-v0.4.5.md` Bagian 9.
   - Skenario `18`: `ADR-0111` (event *offline* melewati jendela, deteksi rollback jam `-120s`, dan perintah rilis karantina bersegel yang menjaga `device_head_hash` tetap diam serta idempoten).
   - Skenario `19`: `ADR-0114` (`EntryIdCollision` antar-event dikarantina tanpa *retry* rantai; `ADMIT_LEDGER` tanpa baris jurnal dikarantina sebagai `NO_JOURNAL_ROWS`).
   - Skenario `20`: kombinasi 2 perangkat *offline*, `reversal` tiba sebelum induk (`PENDING_CAUSAL` lalu cair memakai `parked_at`), perangkat `STALE`, serta pemulihan rantai SQLCipher `ADR-0112`.

## Konsekuensi dan Batas Bukti

- **Batas peran basis data (Skenario 12 dan 14):** di dalam `atago-sim`, batas peran kasir/pembaca (`SimRole`) dimodelkan di memori tanpa menukar atau menggantikan penegakan PostgreSQL `FORCE ROW LEVEL SECURITY` serta hak akses `REVOKE`/`SECURITY DEFINER`, yang pembuktian nyatanya tetap dipegang oleh `scripts/test_db_roles.sh` dan migrasi `0001..0016`.
- **Status `2-P` (`Syarat produksi admit()`) tetap `Berjalan`:** penyediaan `atago-sim` menutup Langkah 7, tetapi butir `2-P` mengenai target `cargo-fuzz` dalam untuk pemeriksaan `#4..#15` dan verifikasi determinisme lintas mesin pada CI otomatis masih terbuka.
- **Disiplin lint penuh:** seluruh kode `crates/atago-sim` mematuhi `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, clippy::float_arithmetic)]`, dan lulus 13 gerbang `scripts/gates.sh`. Nomor ADR bebas berikutnya `0116`.
