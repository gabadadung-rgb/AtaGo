# ROADMAP: AtaGO Platform

**Acuan Arsitektur Tunggal:** `docs/SAD-v0.5.0.md` (`ADR-0001` s.d. `ADR-0162`)
**Kontrak Bisnis Multi-Industri:** `docs/rfc/multi-industry-kernel-and-sembako-contract.md` (`12B-0 v5` + errata `E-001`..`E-174`)
**Kontrak Sidecar AI:** `docs/rfc/atago-neuro-v0.md`
**Aturan Eksekusi:** Wajib mengikuti siklus 4 tahap `CLAUDE.md` (*Plan Only* $\rightarrow$ *Clean & Defensive Implementation* $\rightarrow$ *Machine Gates `13/13` `scripts/gates.sh`* $\rightarrow$ *Adversarial Self-Review*).

---

## 1. Status Capaian Selesai (Terkunci & Lulus Gerbang)

- [x] **Langkah 1–7 — Pondasi Kriptografi, Buku Besar, & Worker (`ADR-0001`–`ADR-0118`):**
  - Kontrak byte Bagian 4, Vektor Emas `001`–`005`, fungsi murni `atago_core::admit()` (`#1`–`#15`), tanda tangan *approver* `"ATAGO_APPROVE_V1:"`, ML-DSA-65 murni FIPS 204 (`ADR-0093`), vault lokal SQLCipher + Argon2id + XChaCha20-Poly1305, ekstensi PostgreSQL 18 `atago_ed25519`, `FORCE ROW LEVEL SECURITY`, dan `atago-admit` + OpenBao Transit.
- [x] **Modul POS Pertama `M-1` & Kontrak Proyeksi CRDT (`ADR-0119`–`ADR-0121`):**
  - `JournalPolicy` (`0019`), `atago-projector`, `atago.projected_events` (`0020`), `server_now_micros`, dan `rebuild_projection_cache`.
- [x] **Fase 8–9 — Jalur B, Auditor, Causal Stability, & Verifikasi Formal (`ADR-0123`–`ADR-0135`):**
  - Batas ukuran `ADR-0118` 1.1 (`0123`), gerbang `--all-features` / `cargo-deny` (`0124`), Jalur B + `WEB_VIRTUAL_TERMINAL` + FIDO2 witness + `atago-auditor` (`0125`–`0130`), KMS cloud & `cargo-fuzz` CI (`0131`–`0133`), *Causal Stability* + Checkpoint V2 + `TLA+` & `Kani` (`0134`), serta katalog `StrictLww` + penutupan karantina (`0135`).
- [x] **Fase 10–11 — Shared Rust Core & Klien Multiplatform (`ADR-0136`–`ADR-0141`):**
  - `10B` Linux TPM 2.0 / `1B` (`0136`), `10C` `atago-client-engine` (`0137`), `11A` Android Kotlin/Compose + `UniFFI` (`0138`), `11B` Desktop `atago-agent` + Windows CNG (`0139`), `11C` iOS SwiftUI + Secure Enclave (`0140`), dan `11D` Web Kelas B `atago-wasm` (`0141`).
- [x] **Fase 12A — Sinkronisasi LAN P2P (`ADR-0145`–`ADR-0149`):**
  - `mTLS 1.3` + *hybrid post-quantum* `X25519MLKEM768`, protokol sinkronisasi `Merkle-bucket`, *roster-first certificates*, dan *auto-lock* sesi saat shift/vault terkunci.
- [x] **Fase 12B (`12B-0 v5`, `12B-1A`, `12B-1B`, `12B-2`) — Kernel Multi-Industri Dasar (`ADR-0150`–`ADR-0156`):**
  - `12B-1A`: Multi-cabang (`locations`), multi-UoM (`catalog_uoms`), *price book* & promo (`price_books`, `promos`), stok FEFO (`stock_balances`), HPP MAC + *freight allocation* (`stock_cost_balances`, `0032`), Checkpoint Epoch V3 (`E-001`..`E-073`).
  - `12B-1B`: Resep BOM (`item_boms`, `stock_assembly`, `0034`), pelacakan serial 1:1 (`serial_numbers`, `0035`), Checkpoint Epoch V4 (`E-074`..`E-089`).
  - `12B-2`: Siklus shift kasir (`cashier_shifts`), kas/bank/setor-tarik/modal-prive (`treasury_*`), tutup harian (`daily_closes`, `0037`), Checkpoint Epoch V5 + klem `last_server_seq` (`E-090`..`E-109`).
- [x] **Fase 12B-3 (Bagian Awal `3A`–`3C` & `3E-1a`–`3E-3`) (`ADR-0159`–`ADR-0161`):**
  - Kalkulasi harga, diskon, pajak (`NONE`/`INCLUSIVE`/`EXCLUSIVE`), *step-up* `sale_authorized`, validasi `body.ext.container`, pemotongan stok/serial/BOM penjualan *schema 2* (`3A`–`3C`), serta `sale_stock_allocations`, pembatalan penuh `sale_reversal` *schema 2*, dan retur parsial `sales_return` proyektor Opsi A (`3E-1a`–`3E-3`, `E-110`..`E-174`).
- [x] **Ratifikasi Arsitektur `SAD v0.5.0` & `ADR-0162`:**
  - Dokumen arsitektur terintegrasi `docs/SAD-v0.5.0.md` dan `docs/adr/0162-exoskeleton-sovereign-edge-and-pg18-architecture.md`.

---

## 2. Jalur Kerja Aktif: Penuntasan `12B-3` & Eksoskeleton Klien (Gelombang 1)

Urutan eksekusi menggabungkan penguatan tipe klien Kelas A dengan penuntasan seluruh sub-irisan bisnis `12B-3` sebelum beralih ke laporan owner dan optimasi infrastruktur skala besar.

### 2.1 Eksoskeleton Klien Kelas A (`SAD v0.5.0 §6.1`, `ADR-0162`)
- [x] **K1 — Compile-Time Zero-HPP (`Typestate Session<Role>`, `ADR-0163`):**
  - Memisahkan `Session<Cashier>` dan `Session<Owner>` di `atago-client-engine` sehingga akses struktur HPP MAC, nilai modal, dan margin mustahil dikompilasi pada jalur kasir.
- [x] **K2 — Zero-Copy `rkyv` Cache & `Zstd Dictionary`:**
  - Mengubah penyimpanan snapshot `projection_cache` ke format `rkyv` bertipe *little-endian* eksplisit (`rkyv::rend::i64_le`, `u64_le`) lintas ARM & x86_64 menggunakan validator aman `rkyv::access` (0 `unsafe`, 0 alokasi *heap*), disertai kompresi *Zstd Dictionary* pada halaman cache dan bingkai transpor jaringan.
  - **Negosiasi `dict_id` & *Fallback* Zstd Standar (`SAD §0.0`, `§6.1`):** Menyertakan pengenal versi kamus (`dict_id`) secara eksplisit pada *header* bingkai jaringan (`Jalur A` & `LAN P2P`) serta jalur *fallback* otomatis ke kompresi `zstd` standar tanpa kamus agar perangkat yang *offline* berminggu-minggu tetap dapat menyinkronkan data tanpa gagal dekode.
  - [x] **K2-α — rkyv cache foundation (sub-lisir K2, ADR-0164):** Tambah `rkyv 0.8.18` (`default-features=false`, `features=["alloc","bytecheck","little_endian"]`) ke `atago-vault-sql` (langkah 1: `dev-dependencies` + uji asap & uji tolak; langkah 2: pindah ke `dependencies` saat tipe snapshot ditulis), `atago-client-engine` menyusul di K2-β saat benar-benar dipakai; tipe `ArchivedCatalogSnapshot`/`ArchivedCatalogItem` (tanpa HPP) + `ArchivedOwnerSnapshot` (dengan HPP, hanya `Session<Owner>`); tabel SQLCipher `catalog_snapshot_blob` & `owner_snapshot_blob` (double-write; tabel lama tetap untuk rollback); `read_catalog_snapshot`/`read_owner_snapshot` via `rkyv::access` (0 `unsafe`). Drop tabel lama ditunda ke K2-γ.
  - [x] **K2-β — Zstd Dictionary (cache page + Jalur A + LAN P2P):** Kamus `v1` di `crates/atago-zstd-frame/assets/dict_v1.bin` (`ADR-0164 §10`), `ZSTD_DICTS` array (siap rotasi), frame `AGZ\x01` + `dict_id:u32_le` + `uncompressed_len:u32_le` + zstd frame, `supported_dict_ids` di `/v1/sync/status` + LAN handshake, `decompress_zstd_dict_or_plain_bounded`, unifikasi `zstd=0.13.6`, fallback otomatis ke plain zstd.
    - [x] **K2-β1 — Kodek bingkai `atago-zstd-frame` (ADR-0164 §10):** crate netral `crates/atago-zstd-frame` (header `AGZ\x01` + `dict_id:u32_le` + `uncompressed_len:u32_le`, `negotiate_dict_id`, `ZSTD_DICTS`/`supported_dict_ids`, kamus `v1` di `crates/atago-zstd-frame/assets/dict_v1.bin` terkunci BLAKE3, `compress_zstd_dict_or_plain`, `decompress_zstd_dict_or_plain_bounded` dengan batas mutlak 16 MiB), skrip `scripts/train_zstd_dict_v1.sh`, unifikasi `zstd=0.13.6`. Belum dipakai jalur produksi; β2 (halaman cache), β3 (`/v1/sync/status` + Jalur A), dan β4 (handshake LAN) menyusul.
    - [x] **K2-β2 — Kamus untuk halaman cache `rkyv` (ADR-0164):** `catalog_snapshot_blob` & `owner_snapshot_blob` memakai bingkai kamus v1 (`format_version = 2`, level 3, batas 16 MiB, `zeroize`), baca kompatibel `format_version = 1`; uji `k2_alpha_snapshot` (6/6) diperbarui untuk versi tidak sah `99` atas persetujuan; gerbang penuh `13/13` lulus (`0acf81b`).
    - [x] **K2-β3 — Negosiasi kamus di Jalur A (ADR-0164 §12):** `supported_dict_ids` di `/v1/sync/status`, server menerima bingkai kamus maupun zstd standar, klien *fallback* otomatis, batas 64 `dict_id`; gerbang penuh `13/13` dan uji klon bersih lulus (`c0b5ee1`).
    - [x] **K2-β4 — Kamus di handshake LAN (ADR-0164 §13–§14):** selesai dalam irisan B-1 dan B-2.
      - [x] **B-1 — Sapaan LAN mengumumkan `supported_dict_ids`:** modul `lan_hello` (badan `{}` lama tetap sah, batas `MAX_PEER_DICT_IDS`, *fail-closed*), `LanSession::negotiated_dict_id`, `LAN_PROTOCOL_VERSION` tetap; gerbang penuh `13/13` lulus (`b8f2cc3`).
      - [x] **B-2 — Pemakaian kamus hasil negosiasi pada bingkai LAN (ADR-0164 §14):** modul `lan_body_codec` (`wrap_body_for_wire`/`unwrap_body_from_wire`, hanya `LanEnvelopeBatch` ≥ `LAN_COMPRESS_MIN_BODY_BYTES`, *fail-closed*, `zeroize` buffer sementara), `encode_lan_frame_with_dict`/`decode_lan_frame_with_dict` dipakai `LanSession`, validasi CBOR kanonik pasca-dekompresi; uji `k2_beta4_lan_body_codec` (15/15), `lan_transport` (32/32), dan gerbang penuh `13/13` lulus.
  - [x] **K2-γ — Migrasi final + ADR-0164 + roadmap sync (`ADR-0164 §15`):** Alihkan seluruh jalur baca kasir ke `catalog_snapshot_blob` (validasi `rkyv::access` 1x per pemuatan), migrasi satu kali + `DROP` tabel lama `catalog_projection_cache`, regresi `atago-sim` hijau, `check_no_foundation.sh` memverifikasi `atago-core` bebas `rkyv` (62/62 uji skrip), `cargo-deny` final & `./scripts/gates.sh` penuh 13/13 lulus, ADR-0164 ditutup, `[ ]` K2 → `[x]`.
- [x] **K3 — RAM Key Locking (`SecretMemoryLocker`) & *Blackbox Ring Buffer*:**
  - Mengisolasi `mlock` / `VirtualLock` untuk halaman kunci kecil (4–16 KiB berisi DEK & benih tanda tangan) di `atago-vault-platform` via ADR khusus (menjaga `#![forbid(unsafe_code)]` di `atago-core` & `atago-client-engine`) dengan degradasi anggun bila `RLIMIT_MEMLOCK` terbatas.
  - Menambahkan *Blackbox Ring Buffer* biner siklik 1–2 MB di RAM (bebas PIN/DEK/kunci/token/payload mentah) yang ditulis terenkripsi ke disk hanya saat terjadi *error* atau `QUARANTINE`, serta mengaktifkan `SQLCipher PRAGMA auto_vacuum = INCREMENTAL`.
  - [x] **K3-α — RAM Key Locking (`SecretMemoryLocker` & `LockedKeyPage`, `ADR-0165`):** Isolasi FFI `mlock`/`munlock` (Unix) & `VirtualLock`/`VirtualUnlock` (Windows) di crate nol-dependensi `crates/atago-memlock-sys`, menjaga `#![forbid(unsafe_code)]` di `atago-core`, `atago-vault-store`, `atago-vault-platform`, `atago-vault-sql`, dan `atago-client-engine`; halaman kunci rata-halaman 4–16 KiB (`LockedKeyPage` / `SharedLockedKeyPage`) menyimpan DEK aktif, benih Ed25519 aktor, dan benih ML-DSA-65 perangkat tanpa salinan tidak terkunci, degradasi anggun `RLIMIT_MEMLOCK`, *zeroize-before-unlock* pada *idle lock* 5 menit / ganti shift / *wipe* / `Drop`, serta pagar isolasi `atago-core` di `check_no_foundation.sh` (`70/70`).
  - [x] **K3-β — `SQLCipher PRAGMA auto_vacuum = INCREMENTAL` (`ADR-0165` §7–§11):** `INCREMENTAL` diset sebelum tabel pertama pada berkas baru; vault pra-K3 (`NONE`) dibangun ulang satu kali dengan `VACUUM;` (urutan rantai/outbox terbukti utuh, tanpa `VACUUM` penuh pada pembukaan berikutnya, *fail-soft* `Deferred` yang terbaca lewat `GuardedDb::auto_vacuum_outcome`); `incremental_vacuum(128)` berbatas ambang freelist 256 halaman dan throttle 60 detik di tick worker, tanpa menyentuh *idle timer*; uji `k3_beta_auto_vacuum` 9/9 dan gerbang penuh `13/13` lulus.
  - [x] **K3-γ — *Blackbox Ring Buffer* terenkripsi + penutupan K3 (`ADR-0165`):** Buffer telemetri biner siklik 1–2 MiB slot tetap bebas rahasia di `atago-client-engine` dengan *flush* terenkripsi `XChaCha20-Poly1305` hanya saat galat kritis atau `QUARANTINE`, penutupan `ADR-0165`, dan `[ ]` K3 → `[x]`. Selesai: `XChaCha20-Poly1305`, nonce acak 24 byte per flush, kunci turunan `device_secret` (bukan DEK), ring 1 MiB (65.536 × 16 byte), dua slot tetap, thread penulis berbatas 1 dengan throttle 10 detik, *fail-soft*; uji baru 35 (`k3_gamma_blackbox_core` 20/20, `k3_gamma_blackbox_policy` 5/5, 10 uji K3-γ di `k3_alpha_memlock_session` dalam 15/15) dan gerbang penuh `13/13` lulus (`ADR-0165` §12–§16).

### 2.2 Sisa Sub-Irisan `12B-3` (Piutang, Utang, Wadah, `Checkpoint V6 + MMR`, & Simulator)
- [x] **`3F` — Siklus Pelanggan, Uang Muka, Piutang/Kasbon, Utang Pemasok, & Penyesuaian AR/AP (selesai penuh, `ADR-0166`, `SPEC-12B3-010` ditutup):**
  - Implementasi 5 *event type* di `atago-core`, migrasi SQL, dan proyektor Opsi A (`needs_review = true` saat pelunasan mendahului faktur offline): `customer_credit_policy_upsert`, `customer_deposit_in`, `debt_settlement`, `ap_settlement` (`AP_SUPPLIER` & `AP_CONSIGNMENT`), dan `ar_ap_adjustment`.
  - **Utang Spesifikasi Ditutup (`SPEC-12B3-010`):** Mengunci aturan alokasi pelunasan `FIFO_OLDEST_FIRST` vs `SPECIFIC_INVOICES`, *tie-breaker* deterministik saat `occurred_at` berdekatan, serta perlakuan kelebihan bayar (`CUSTOMER_ADVANCE_LIABILITY`).
  - [x] **3F-α — Kontrak inti `customer_credit_policy_upsert` & `customer_deposit_in` (`ADR-0166`, commit `7a56af3`):** `EXT_NS_AR_CREDIT`, `ar_credit_common.rs`, `customer_credit_policy_upsert.rs`, `customer_deposit_in.rs`, `type_registry_3f.rs`, 8 uji kontrak baru, dan gerbang penuh `13/13` lulus (`E-175`–`E-177`).
  - [x] **3F-β — Kontrak inti `debt_settlement` (+ alokasi murni FIFO/SPECIFIC inti `SPEC-12B3-010`), `ap_settlement`, & `ar_ap_adjustment` (`ADR-0166`, commit `93ce9ab`):** `ar_allocation.rs`, `debt_settlement.rs`, `ap_settlement.rs`, `ar_ap_adjustment.rs`, `type_registry_3f.rs` (5/5 tipe `3F`), 11 uji kontrak baru, dan gerbang penuh `13/13` lulus (`E-178`–`E-182`).
  - [x] **3F-γ — Migrasi `0042` (kebijakan kredit, saldo uang muka, riwayat utang pemasok), proyektor kebijakan & DP, serta `test_db_roles.sh` (`ADR-0166`, commit `a078188`):** 4 tabel `FORCE RLS` + `REVOKE ALL` kasir, `ar_credit_writer.rs`, `db_ar_credit_gamma.rs` (4/4 PG18 E2E dalam 13 suite), `test_db_roles.sh` lulus, dan gerbang penuh `13/13` lulus (`E-183`–`E-186`).
  - [x] **3F-δ — Migrasi `0043` (faktur terbuka & alokasi), kait `sale`/`sales_return`/`sale_reversal`, proyektor `debt_settlement` Opsi A, serta `test_db_roles.sh` (`ADR-0166`, commit `32bf323`):** 3 tabel `FORCE RLS` + `REVOKE ALL` kasir, `ar_invoice_writer.rs`, `db_ar_credit_delta.rs` (4/4 PG18 E2E normal & abnormal A1–A5/B1–B4 dalam 14 suite), `test_db_roles.sh` lulus, dan gerbang penuh `13/13` lulus (`E-187`–`E-190`).
  - [x] **3F-ε — Migrasi `0044`, proyektor `ap_settlement` & `ar_ap_adjustment`, sambungan `atago-admit`/`atago-sim`, audit akhir, & penutupan `ADR-0166` / `3F` (commit `ea31a7e`):** `0044` (`CASH_VAULT` *append-only*), `project_ap_settlement` & `project_ar_ap_adjustment`, `register_3f_types` di `atago-admit` & `atago-sim` (Skenario 26 deterministik), `db_ar_credit_epsilon.rs` (4/4 PG18 E2E dalam 15 suite), `test_db_roles.sh` (`0001..0044`), gerbang penuh `13/13` lulus, serta penutupan `ADR-0166`, `SPEC-12B3-010`, dan `E-191`–`E-194`.
- [x] **`3G` / `3H` — Siklus Wadah Tukar (*Returnable Containers*, selesai penuh, `ADR-0167`, `SPEC-12B3-031` / `E-144` ditutup):**
  - Implementasi event siklus wadah (`container_loan_return`, `container_deposit_refund`, `supplier_container_exchange`) dan rekonsiliasi saldo wadah pelanggan/pemasok.
  - **Utang Spesifikasi Ditutup (`SPEC-12B3-031` / `E-144`):** Menutup aturan akuntansi & stok wadah pinjaman/deposit lintas transaksi.
  - [x] **3H-α — Kontrak inti 3 tipe wadah & pemecahan jurnal `sale`/`sale_authorized` schema 2 (`ADR-0167`, commit `63f0dc3`):** `container_common.rs`, `container_loan_return.rs`, `container_deposit_refund.rs`, `supplier_container_exchange.rs`, `type_registry_3h.rs`, pemecahan kredit `CONTAINER_SALES`/`CONTAINER_DEPOSIT` di `sale_journal_match.rs`, 12 uji kontrak baru, dan gerbang penuh `13/13` lulus (`E-195`–`E-198`).
  - [x] **3H-β — Migrasi `0045` (4 tabel wadah `FORCE RLS`), proyektor Opsi A & kait penjualan/retur/pembatalan, `test_db_roles.sh`, serta uji PG18 E2E `db_container.rs` (`ADR-0167`, commit `2509b66`):** 4 tabel `FORCE RLS` + `REVOKE ALL` kasir/API, `container_writer.rs` + kait `sale`/`sale_reversal`/`sales_return`/`worker`, `db_container.rs` (4/4 PG18 E2E dalam 16 suite), `test_db_roles.sh` (`0001..0045`), dan gerbang penuh `13/13` lulus (`E-199`–`E-202`).
  - [x] **3H-γ — Sambungan `register_3h_types` ke `atago-admit` & `atago-sim` (Skenario 27 deterministik), audit akhir, serta penutupan `ADR-0167`, `SPEC-12B3-031`, & `3G`/`3H` (commit `4bf8eed`):** `register_3h_types` di `build_type_registry` (`tenant_loop_pure` 11/11) & `World` (Skenario 27 + determinisme bit-identik `sim_all` 4/4), `test_db_roles.sh` (`0001..0045`), `test_db_projector.sh` (16/16), gerbang penuh `13/13` lulus, serta penutupan `ADR-0167`, `SPEC-12B3-031`, dan `E-203`–`E-205`.
- [x] **`V6 + MMR` — Agregat Harian & Penyegelan Checkpoint Epoch V6 + MMR Peaks (selesai penuh, `ADR-0168`, `SPEC-12B3-009`/`035`/`036` ditutup):**
  - Membuat tabel `atago.daily_account_rollups` (`FORCE RLS` + isolasi HPP dari `atago_cashier_reader`) yang diperbarui atomik oleh `atago-projector`.
  - Meratifikasi format byte normatif **Checkpoint Epoch V6** yang membungkus `snapshot_hash_v5`, seluruh tabel baru `12B-3` (`sale_stock_allocations`, `sales_return_lines`, tabel `3F`–`3H`, `daily_account_rollups`), serta puncak **Merkle Mountain Range (MMR Peaks)** atas `event_hash` hingga `last_server_seq`.
  - **Utang Spesifikasi Ditutup (`SPEC-12B3-009`, `SPEC-12B3-035`, `SPEC-12B3-036`):** Mengunci batas tabel segel `V6` dan kebijakan siklus hidup/pemangkasan aman tabel pertumbuhan tinggi (`sale_stock_allocations`, `sales_return_lines`) pasca-segel.
  - [x] **V6-α — Kontrak inti murni MMR, format byte Checkpoint V6, digest streaming *append-only*, & agregat harian (`ADR-0168`, commit `02d7599` / dok `c67843d`):** `mmr.rs`, `mmr_proof.rs`, `checkpoint_12b3*.rs`, `daily_rollup.rs`, 16 uji kontrak + 4 Vektor Emas independen, dan gerbang penuh `13/13` lulus (`E-206`–`E-210`).
  - [x] **V6-β — Migrasi `0046`/`0047` & proyektor PG18 `daily_account_rollups` + `checkpoint_v6*` (`ADR-0168`, commit `443c297` / dok `c1469f6`):** `0046` (`daily_account_rollups`, `FORCE RLS`, anti-`DELETE`, isolasi HPP), `0047` (kolom V6 + MMR dengan cek `bit_count`, tabel `projection_epoch_checkpoint_v6_rows` immutable + `REVOKE ALL` kasir/API/PUBLIC, trigger larangan turun versi), `daily_rollup_writer.rs` + wiring atomik D7-B1 di `worker.rs`, modul `checkpoint_v6*` (tenant kosong, transisi V5 → V6 *catch-up* → V6 inkremental), `test_db_roles.sh` (`0001..0047`), `test_db_projector.sh` (18/18 suite termasuk `db_daily_rollups` 3/3 & `db_checkpoint_v6` 4/4), dan gerbang penuh `13/13` lulus (`E-211`–`E-214`).
  - [x] **V6-γ — Perbaikan `test_db_roles.sh`, Skenario 28 (`atago-sim`), verifikator `atago-auditor` V6 + MMR, & penutupan penuh `ADR-0168` (commit `0bc2894`):** Perbaikan konteks sesi tenant & batas compaction blok `0047` di `scripts/test_db_roles.sh` (`0001..0047` lulus 100% lokal), Skenario 28 deterministik di `atago-sim` (`scenarios_v6.rs`, `sim_all` 5/5 bit-identik), regresi `atago-admit` (`tenant_loop_pure` 11/11), verifikator fail-closed V6 + MMR + rekonsiliasi `daily_account_rollups == ledger_entries` di `atago-auditor` (`checkpoint_v6_verify.rs`, `checkpoint_v6_db.rs`, `test_db_auditor.sh` lulus), `test_db_projector.sh` (18/18), gerbang penuh `13/13` lulus, serta penutupan `ADR-0168`, `SPEC-12B3-009`/`035`/`036`, dan `E-215`–`E-218`.
- [x] **`3I` — Integrasi UI Tipis Kasir & Uji Deterministik `atago-sim`:**
  - **Verifikasi Invarian Ergonomi Alur Kerja (`SAD §6.2` Butir 5):** Memastikan kontrak perilaku `atago-client-engine` memenuhi jalur tunai reguler maksimal 2 aksi (*pindai/pilih barang* $\rightarrow$ *bayar*), *single-intent* dengan *progressive disclosure* untuk alur khusus (kasbon, retur parsial, pembatalan, wadah tukar), pelestarian keranjang aktif `parked_carts` melintasi *idle lock* 5 menit, serta pemetaan status teknis (`QUARANTINE`, `NEEDS_RECOVERY`, `PENDING_CAUSAL`, `oversell_flag`) menjadi status operasional ringkas dengan satu tindakan pemulihan.
  - Mengikat seluruh alur kasbon, retur parsial, pembatalan, dan wadah ke `atago-client-engine` (`ReceiptViewState` / `AppViewState`) serta menambahkan skenario uji deterministik menyeluruh di `atago-sim`.
  - [x] **3I-α — Persistensi SQLCipher `parked_carts`, diagnostik operasional netral, & ratifikasi `SPEC-12B3-015` (`ADR-0169`, commit `3b728ec`):** Tabel `parked_carts` terikat `(tenant_id, actor_id)` idempoten lintas upgrade vault lama (1 slot `AUTO_IDLE` lintas *idle lock* 5 menit + 16 slot `MANUAL`, isolasi `ShiftChange` antar-kasir, pemutusan `PinWipe`), modul `diagnostics.rs` (4 status teknis → Bahasa Indonesia *no-blame* + 1 tindakan pemulihan) & pembersihan `error.rs`, ratifikasi `E-219`–`E-221`, uji `parked_carts` (2/2) & `fase12b3i_alpha_ergonomics` (7/7), serta `./scripts/gates.sh` penuh 13/13 lulus.
  - [x] **3I-β — Pengikatan alur `schema 2` (*single-intent* kasbon/DP/retur parsial/pembatalan/wadah) & perluasan `ReceiptViewState` (`ADR-0169`, commit `c951117`):** Jalur tunai reguler tetap maks 2 aksi; `CheckoutSaleV2`/`CheckoutSaleWithHooks` (5 metode bayar + `CustomerAdvance`, pajak/diskon/pembulatan/wadah + idempotensi `client_intent_id`), `VoidSale` induk schema 1 & 2, 6 *single-intent* `sales_return`/`3F`/`3H`, proyeksi lokal schema 2 & `pos_type_registry()`, 8 `ReceiptKind` + ESC/POS integer-only bebas HPP (termasuk pemetaan `atago-agent`), errata `E-222`–`E-224`, uji `fase12b3i_beta_cashier_flows` (3/3 + verifikasi `admit()` nyata `Production`), serta `./scripts/gates.sh` penuh 13/13 lulus.
  - [x] **3I-γ — Sinkronisasi kontrak UniFFI `atago-ffi` (Android/iOS, Zero-HPP) (`ADR-0169`, commit `e2f73d5`):** Penyelarasan aditif `types.rs` (5 `FfiPaymentMethodKind` + `CustomerAdvance`, 8 `FfiStepUpReason` + `OpenPriceBelowMin`, 8 `FfiReceiptKind`, `FfiParkedCartSummaryView`, `FfiOperationalAlertView`, `FfiReceiptViewState` lengkap), modul konversi murni 1:1 `convert.rs` integer-only *fail-closed*, pembersihan *slice* tampilan saat `lock_session`/*PIN wipe*, errata `E-225`–`E-226`, uji `fase12b3i_gamma_ffi_contract` (3/3) + `ios_ffi_contract` (4/4), serta `./scripts/gates.sh` penuh 13/13 lulus.
  - [x] **3I-δ — Skenario 29 deterministik menyeluruh di `atago-sim` & penutupan `ADR-0169` (commit `1abea3c`):** `scenarios_3i.rs` + `sim_all.rs` (6/6 lulus, digest BLAKE3 bit-identik per *seed*) menguji lintas `sale`/`sale_authorized` schema 2, `3F`, `sales_return`, `sale_reversal`, `3H`, pemulihan `ClockDrift`/`resign_after_reject`, *idle lock* 5 menit + isolasi aktor `parked_carts` SQLCipher, dan Zero-HPP; errata `E-227`; serta `./scripts/gates.sh` penuh 13/13 lulus.

---

## 3. Fase Bisnis Hilir (`12B-4` & `12B-5`)

- [ ] **`12B-4` — Pembayaran Digital (QRIS / Virtual Account MDR) & Laporan Owner Multi-Cabang:**
  - Pencatatan transaksi pembayaran digital, potongan biaya MDR, serta rekonsiliasi pencairan (*settlement*) ke kas/bank.
  - Kueri & kontrak laporan owner berbasis `daily_account_rollups` dan proyeksi cabang: Laba Rugi (*Income Statement*), Neraca Saldo, Umur Piutang/Utang (*AR/AP Aging*), Valuasi Persediaan FEFO/MAC, dan Audit Shift Kasir.
  - [x] **12B-4α1 — Kanal pembayaran digital/EDC, pembulatan *split-payment*, & *step-up* #25–#27 (`ADR-0170`, commit `d7e2379`):** errata `E-228`–`E-232`, uji `fase12b4_alpha1_contract` (20/20), serta `./scripts/gates.sh` penuh 13/13 lulus.
  - [x] **12B-4α2 — Kontrak & pencocok jurnal `digital_payment_settled` (`D5` + validator `E-229`, `ADR-0170`, commit `d80b5d5`):** `digital_payment_common.rs`, `digital_payment.rs`, `digital_payment_journal_match.rs`, uji `fase12b4_alpha2_contract` (10/10 termasuk matriks 30 kombinasi RFC §4.2 & aturan `E-229`), serta `./scripts/gates.sh` penuh 13/13 lulus (registri event ditunda ke `β` sesuai `R5`).
  - [x] **12B-4α3 — Mesin hitung murni Laporan Owner 1–2 (Laba Rugi & Neraca Saldo), `OwnerReportError`, & penjaga isolasi `R2` (`D6`, `D8`, `R2`, `ADR-0170`, commit `91b2e15`):** `owner_report_common.rs`, `owner_report_income.rs`, `owner_report_trial_balance.rs`, errata `E-233`–`E-235`, uji `fase12b4_alpha3_contract` (8/8 termasuk batas >48 jam `aged_clearing_alerts` & isolasi Zero-HPP 4 crate klien), serta `./scripts/gates.sh` penuh 13/13 lulus.
  - [x] **12B-4α4 — Mesin hitung murni Laporan Owner 3–5 (AR/AP Aging, Valuasi Persediaan FEFO/MAC, Audit Shift Kasir & EDC), paginasi kursor deterministik, & penjaga isolasi `R2` (`D6`, `D8`, `R2`, `ADR-0170`, commit `494ec79` — menuntaskan penuh `12B-4α`):** `owner_report_common.rs` (aditif `CursorPage`/`paginate_sorted`), `owner_report_aging.rs`, `owner_report_inventory.rs`, `owner_report_shift_audit.rs`, errata `E-236`–`E-239`, uji `fase12b4_alpha4_contract` (8/8 termasuk batas umur, FEFO/`'infinity'`, kursor `1..=1000`, `> 48` jam kliring, `SPEC-12B2-002`–`004`, & isolasi Zero-HPP 4 crate klien), serta `./scripts/gates.sh` penuh 13/13 lulus.
- [ ] **`12B-5` — *Onboarding* Lapangan, Migrasi Saldo Awal, & Kesiapan Pilot:**
  - Alur *bootstrapping* toko baru (saldo awal kas, stok/batch awal, saldo awal piutang/utang), mode latihan kasir terisolasi tanpa mengotori buku besar produksi, dan paket kesiapan uji coba lapangan warung/toko.

---

## 4. Eksoskeleton Server, PostgreSQL 18, S3 WORM Parquet, & Sovereign Edge (Gelombang 2 & 3 `ADR-0162`)

### 4.1 Gelombang 2 — Ingestion/Worker, Upgrade PostgreSQL 18, & Arsip Dingin Ter-Audit
- [ ] **`S1` — Compile-Time KMS Seal (`AdmitResult<KmsSealed>`) & Paralel `verify_strict`:**
  - Membungkus hasil `admit()` non-`REJECT` dengan tipe segel KMS wajib (`AdmitResult<KmsSealed>`) sebelum `apply_admitted()` + batch `UNNEST`, serta memparalelkan `ed25519_dalek::verify_strict` lintas inti via `rayon` (tetap mode ketat `SAD §4.9`).
- [ ] **`S2` — `LMAX Single-Writer Ring Buffer` & `tenant_shard_map`:**
  - Mengganti antrean worker dengan *single-writer ring buffer* per kelompok tenant (`hash(tenant_id) % num_ring_lanes`) di `atago-admit` untuk menghapus *lock contention* tanpa `pg_advisory_xact_lock`, serta menambah tabel direktori `tenant_shard_map` untuk *Cell Sharding* multi-klaster PostgreSQL 18.
- [ ] **`S3` — Partisi Bertingkat PostgreSQL 18, `UUIDv7/ULID`, & `PgBouncer`:**
  - Migrasi partisi harian `sync_inbox` (`pg_partman`) dengan pagar wajib `NOT EXISTS (... WHERE processed_at IS NULL)` sebelum `DROP PARTITION` (mencegah duplikasi penyimpanan tanda tangan ML-DSA-65 `3.309` byte).
  - **Dukungan Dekode *Fallback* Zstd (`SAD §7.1`):** Handler `/v1/sync/ingest` menerima baik bingkai *Zstd Dictionary* ber-`dict_id` maupun bingkai `zstd` standar tanpa kamus dari klien *offline* lama secara transparan sebelum menyisipkan batch ke partisi harian `sync_inbox`.
  - *Composite partitioning* `PARTITION BY RANGE (created_at)` + `SUBPARTITION BY HASH (tenant_id)` (`FILLFACTOR = 100`) pada `append_only_ledger`, `ledger_entries` (beserta indeks `uq_ledger_entries_tenant_entry_id`), `projected_events`, dan `sale_stock_allocations`, serta `HASH (tenant_id)` datar (`FILLFACTOR = 70`, *HOT updates*) pada tabel status mutabel, di atas blok disk Btrfs/ZFS `zstd`.
  - Kunci anti-*fork* lintas partisi waktu via *Compare-And-Swap* pada `tenant_chain_heads` (`ROW_COUNT = 1`) + `UNIQUE` per partisi, wajibkan generator `UUIDv7`/`ULID` kronologis (*append-right* B-Tree), serta pasang `PgBouncer` (*transaction pooling* + `SET LOCAL`) dan deklarasikan `current_tenant()` sebagai `STABLE`.
- [ ] **`S4` — Bukti Inklusi MMR $O(\log N)$ & Arsip Dingin S3 WORM Parquet (`Garage`/`MinIO` + `DuckDB`):**
  - Implementasi generator & verifikator bukti inklusi MMR (~500 byte) di `atago-auditor`.
  - *Exporter* arsip partisi buku besar >1 tahun (yang sudah tersegel `Checkpoint V6 + MMR` dan terverifikasi auditor) melalui `ALTER TABLE ... DETACH PARTITION` (amandemen `ADR-0134`, bukan `DELETE`) ke berkas **Apache Parquet (`ZSTD-9`)** di **`Garage` / `MinIO`** (*Object Lock `COMPLIANCE`* + `SSE-KMS`), bebas PII (`UU PDP`), disertai skrip kueri audit mandiri **`DuckDB`**.

### 4.2 Gelombang 3 — Sovereign Perimeter Edge, LAN `IBLT 1-RTT`, `Chaos DST`, & Observability
- [ ] **`E1` — Sovereign Perimeter Edge (`atago-edge` Pingora + `atago-xdp` + `WireGuard` + PKI Mandiri):**
  - Membangun filter kernel Linux `eBPF/XDP` (`aya` pada *crate* terisolasi `atago-xdp`) + `nftables` SYN cookies di node perimeter terpisah.
  - Membangun proksi Rust `atago-edge` berbasis `Pingora` (`rustls` TLS 1.3), PKI mandiri (`OpenBao` / `step-ca`) untuk kontrol penuh **SPKI Pinning (`>= 2` pin)** tanpa ketergantungan vendor CDN, *GCRA rate limiter*, inspektor awal bingkai CBOR/`zstd` (`<= 1 MiB`), dan tantangan **BLAKE3 Proof-of-Work (PoW)** untuk Web Kelas B (tanpa *script* pihak ketiga, menjaga *Strict CSP*).
  - Mengonfigurasi *Zero-Trust Origin Cloaking* (`WireGuard` + `mTLS 1.3`) dengan menutup 100% port publik pada node *origin*.
- [ ] **`E2` — Akselerasi LAN P2P `IBLT (1-RTT)`:**
  - Memasang pertukaran sketsa *Invertible Bloom Lookup Table* (IBLT) 1-RTT di depan protokol `Merkle-bucket` (`12A`) untuk rekonsiliasi $\le 500$ event dalam 1 putaran Wi-Fi, dengan *fallback* otomatis ke `Merkle-bucket` saat sketsa jenuh.
- [ ] **`E3` — Full DST (`Chaos Injection`) & Observability Ringan (`Vector` + `VictoriaMetrics` + `VictoriaLogs`):**
  - Menambahkan injeksi kekacauan deterministik (*clock jump*, partisi jaringan, disk penuh/korup, *crash* KMS/worker) di `atago-sim`.
  - Menyiapkan *pipeline* metrik dan log terstruktur ringan (`Vector` + `VictoriaMetrics` + `VictoriaLogs`) dengan penyaringan ketat bebas PIN/DEK/kunci/token/payload mentah.

---

## 5. Fase 13 — Sidecar AI Terisolasi (`atago-neuro v0`)

- [ ] **`13A` — Mesin Deterministik `Tier-0` & `SymbolicCritic` (`atago-neuro-core`):**
  - Pencarian katalog/intent berbasis `aho-corasick`/BM25 bebas float (`f32`/`f64`), GBNF grammar, `RoleScopedNeuroBridge` (`CashierContextView` vs `OwnerContextView` `ZeroizeOnDrop`), dan `DraftTicket` konfirmasi 1-ketuk manusia.
- [ ] **`13B` — Sensor OCR `(x, y)` Nota Kulakan / Kasbon:**
  - Pra-proses gambar `< 2 MB` + parsing koordinat *bounding box* `(x, y)` dari OCR ke draf transaksi `stock_in` / `ap_settlement` / `debt_settlement` yang divalidasi `SymbolicCritic` (`QTY_SCALE = 10_000`, `amount_minor`).
- [ ] **`13C` — SLM Opsional *Gated* RAM (`~1B Q4_K_M`) & Cloud Escalation Kelas B:**
  - *Single-Slot FSM* (`CancellationToken < 50 ms`) untuk perangkat RAM memadai, *fail-open* penuh ke input manual kasir (`0 ms` lag), dan eskalasi opsional pada Backoffice Kelas B.

---

## 6. Utang Teknis Terbuka, Batas Bukti Fisik, & Kesiapan Rilis

Butir-butir di bawah ini tidak menghalangi pengembangan kode saat ini, tetapi **wajib diselesaikan sebelum rilis produksi penuh**:

1. **Verifikasi Runtime pada Perangkat Keras Fisik (`SAD §14`):**
   - Pengujian langsung pada chip fisik **Linux TPM 2.0** (`/dev/tpmrm0`, `ADR-0136`), **Windows 11 TPM 2.0 CNG** (`ADR-0139`), **Android Keystore (`StrongBox`/`TEE`)** (`ADR-0138`), **iOS Secure Enclave** (`ADR-0140`), serta sinkronisasi LAN Wi-Fi multi-perangkat fisik (`12A`).
2. **Uji Integrasi KMS Cloud Produksi & Penyimpanan WORM (`ADR-0098`, `ADR-0162`):**
   - Validasi konektivitas TLS/mTLS + IAM ke endpoint KMS cloud produksi (AWS KMS / GCP KMS / HashiCorp Vault Enterprise / OpenBao HA) dan bucket `Garage`/`MinIO` dengan kunci retensi *Object Lock `COMPLIANCE`*.
3. **Aktor Tak Dikenal & Kunci Hardware ML-DSA-65 (`ADR-0029`, `ADR-0034`, `ADR-0133`):**
   - Telemetri `unknown_actor_rejects` sudah aktif (`ADR-0133`); evaluasi pemisahan kode tolak khusus dari `BAD_ACTOR_SIG` dan penambahan adapter *hardware-backed* ML-DSA-65 ketika keystore OS/TPM native telah mendukung FIPS 204.
4. **Audit Keamanan Independen & *Penetration Testing*:**
   - Tinjauan kriptografi, audit *RLS / Zero-HPP Isolation*, pengujian penetrasi `atago-edge` (`XDP` + `Pingora` + `WireGuard`), serta uji pemulihan bencana (*disaster recovery drill* dari arsip Parquet WORM + bukti MMR) sebelum pembukaan akses publik.
