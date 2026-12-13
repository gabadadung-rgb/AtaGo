# ADR-0168: Fase 12B-3 — Agregat Harian (`daily_account_rollups`) & Penyegelan Checkpoint Epoch V6 + MMR Peaks

- **Status:** Diterima penuh (`V6-α`: `02d7599`/`c67843d`; `V6-β`: `443c297`/`c1469f6`; `V6-γ`: `0bc2894`)
- **Tanggal:** 2026-12-13
- **Acuan:** `docs/SAD-v0.5.0.md` §3.1, §3.2, §4, §9, §10, §13; `docs/adr/0162-exoskeleton-sovereign-edge-and-pg18-architecture.md`; `docs/adr/0167-fase12b3h-returnable-containers.md` §5; `docs/rfc/12B-0-v5-errata.md` (`E-073`, `E-107`, `E-206`–`E-218`); `ROADMAP.md` §2.2 (`V6 + MMR`); `docs/spec-todo.md` (`SPEC-12B3-009`, `SPEC-12B3-035`, `SPEC-12B3-036`); `CLAUDE.md`.
- **Basis commit:** `00752f9` (`3G`/`3H` penuh); commit kode `V6-α`: `02d7599` (dok: `c67843d`); commit kode `V6-β`: `443c297` (dok: `c1469f6`); commit kode `V6-γ`: `0bc2894`.

---

## 1. Konteks & Strategi Pemecahan

Setelah penutupan `3E`, `3F`, dan `3G`/`3H`, terdapat 13 tabel proyeksi Fase 12B-3 (`0040`–`0045`) yang belum terikat ke segel *checkpoint* apa pun (`SPEC-12B3-009`, `SPEC-12B3-035`), kebijakan pertumbuhan tabel alokasi belum ditetapkan (`SPEC-12B3-036`), tabel agregat harian `atago.daily_account_rollups` belum dibangun, dan akumulator *Merkle Mountain Range* (MMR Peaks) atas `event_hash` belum diimplementasikan.

Pekerjaan dipecah menjadi tiga sub-irisan terisolasi yang masing-masing wajib lulus gerbang penuh `13/13`:

1. **`V6-α` (selesai, `02d7599`):** Kontrak inti murni di `atago-core` (tanpa SQL/jaringan): akumulator MMR (`mmr.rs`), pembuktian inklusi `O(log N)` luring (`mmr_proof.rs`), format byte Checkpoint V6 (`checkpoint_12b3.rs`), sidik jari streaming `O(1)` tabel *append-only* (`checkpoint_12b3_digest.rs`), pembuat baris kanonik untuk 7 tabel mutable (`checkpoint_12b3_rows.rs`) dan 7 tabel *append-only* (`checkpoint_12b3_append_rows.rs`), mesin agregasi `daily_account_rollups` murni (`daily_rollup.rs`), serta 16 uji kontrak & 4 Vektor Emas independen.
2. **`V6-β` (selesai, `443c297`):** Migrasi *append-only* `0046` (`daily_account_rollups`, `FORCE RLS`, trigger anti-`DELETE`, isolasi HPP) dan `0047` (kolom V6 + MMR di `projection_epoch_checkpoints` dengan cek `bit_count(mmr_leaf_count::bit(64)) * 32`, tabel `projection_epoch_checkpoint_v6_rows` dengan `REVOKE ALL` bagi `atago_cashier_reader`, `atago_api_user`, & `PUBLIC`, serta pemicu `forbid_checkpoint_v6_downgrade`), modul proyektor `daily_rollup_writer` + wiring atomik di `worker.rs` (D7-B1), modul `checkpoint_v6*`, pembaruan `scripts/test_db_roles.sh` (`0001..0047`) & `scripts/test_db_projector.sh` (16 → 18 suite), serta suite PG18 E2E `db_daily_rollups` & `db_checkpoint_v6` (termasuk transisi V5 → V6 pertama *catch-up* → V6 kedua inkremental).
3. **`V6-γ` (selesai, `0bc2894`):** Perbaikan konteks sesi tenant & batas compaction di `scripts/test_db_roles.sh` (`0001..0047` terverifikasi lulus penuh via `sudo -v && ./scripts/test_db_roles.sh`), Skenario 28 deterministik di `atago-sim` (`scenarios_v6.rs` + `sim_all.rs` 5/5), regresi `atago-admit` (`tenant_loop_pure` 11/11), verifikator independen V6 + MMR + kecocokan total rollup di `atago-auditor` (`checkpoint_v6_verify.rs`, `checkpoint_v6_db.rs`, `checkpoint_v6_pure.rs`, `db_checkpoint_v6_auditor.rs`, `scripts/test_db_auditor.sh`), audit akhir `SAD §9/§10`, serta penutupan resmi `SPEC-12B3-009`, `SPEC-12B3-035`, `SPEC-12B3-036`, `ADR-0168`, dan butir `V6 + MMR` di `ROADMAP.md`.

---

## 2. Keputusan Pemilik yang Diratifikasi (`D1`–`D13` & 3 Pengaman Wajib)

Seluruh keputusan berikut diratifikasi pemilik pada 2026-12-13:

- **`D1` (Cakupan 14 tabel V6):** Checkpoint V6 menyegel seluruh 13 tabel 12B-3 (`0040`–`0045`) ditambah tabel baru `atago.daily_account_rollups` (`0046`), total 14 tabel. Perubahan status `SOLD` pada `serial_numbers` (`0039`) tetap tersegel melalui lapisan V4.
- **`D2` (Pemisahan 7 tabel mutable vs 7 tabel *append-only* — hasil audit `V6-α` lulus 100%):**
  - **7 tabel mutable (mode snapshot penuh di `projection_epoch_checkpoint_v6_rows`):** `customer_credit_policies`, `customer_advance_balances`, `ar_open_invoices`, `container_location_balances`, `customer_container_balances`, `supplier_container_balances`, dan `daily_account_rollups`.
  - **7 tabel *append-only* (mode sidik jari streaming `O(1)` tanpa duplikasi baris per epoch):** `sale_stock_allocations`, `sales_return_lines`, `customer_advance_movements`, `supplier_ap_settlements`, `ar_settlements`, `ar_settlement_allocations`, dan `container_movements`. Audit migrasi `0040`–`0045` dan seluruh proyektor memastikan ketujuhnya dilindungi pemicu `forbid_epoch_append_only_mutation` (`BEFORE UPDATE OR DELETE`), hak proyektor hanya `SELECT, INSERT`, nol perintah `UPDATE`, dan setiap baris terhubung deterministik ke `append_only_ledger.seq <= epoch.last_server_seq` melalui kolom `event_id` asal (`sale_event_id`, `return_event_id`, `event_id`, atau `settlement_event_id`).
- **`D3` (Format byte Checkpoint Epoch V6):**
  - `BLAKE3("ATAGO_EPOCH_CHECKPOINT_V6:" || CBOR_header || encode_master_row(r_1) || ... || encode_master_row(r_m))`, dengan `r_1..r_m` baris 7 tabel mutable terurut naik ketat oleh `(table_name, key)`.
  - `CBOR_header` adalah map CBOR deterministik (RFC 8949 §4.2.1) memuat `base_v5` (32 byte), `mmr_leaf_count` (`u64`), `mmr_root` (32 byte), jumlah baris untuk ke-7 tabel mutable, serta pasangan `(count, digest)` untuk ke-7 tabel *append-only*.
  - Setiap sidik jari tabel *append-only* dihitung dengan `BLAKE3("ATAGO_V6_APPEND_TABLE_V1:" || len(table_name) u32 BE || table_name || encode_master_row(row_1) || ... || row_count u64 BE)` dalam urutan kunci naik ketat.
- **`D4` (Kontrak hash MMR):**
  - Daun: `BLAKE3("ATAGO_MMR_LEAF_V1:" || event_hash (32))` atas seluruh event tenant di `append_only_ledger` berurutan `seq` naik sampai `last_server_seq` (indeks daun per tenant mulai dari `0`).
  - Simpul dalam: `BLAKE3("ATAGO_MMR_NODE_V1:" || left (32) || right (32))`.
  - Akar: `BLAKE3("ATAGO_MMR_ROOT_V1:" || leaf_count u64 BE || peak_0 (32) || ... || peak_{k-1} (32))` dari gunung tertinggi ke terendah dengan `k == leaf_count.count_ones() <= 64`.
  - Kasus kosong `leaf_count == 0` dikunci eksplisit: `peaks` wajib kosong (`0` byte), `mmr_root = BLAKE3("ATAGO_MMR_ROOT_V1:" || 0u64 BE)`, dan segala puncak non-kosong atau bukti inklusi pada `leaf_count == 0` ditolak.
- **`D5` (Penyimpanan MMR & bukti inklusi):** Hanya `mmr_leaf_count`, `mmr_root`, dan `mmr_peaks` (maksimal `64 * 32 = 2048` byte) yang disimpan pada header epoch; pembuktian inklusi `O(log N)` dibentuk dengan membaca ulang urutan `event_hash` tenant dan diverifikasi sepenuhnya secara luring.
- **`D6` (Kunci & tanggal `daily_account_rollups`):** Kunci utama `(tenant_id, location_id, business_date_utc, account_code)` dengan kolom non-negatif `debit_minor`, `credit_minor`, dan `entry_count` (`BIGINT >= 0`). Tanggal `business_date_utc` diturunkan murni dari `occurred_at_us` dalam zona UTC agar hasil pemutaran ulang dari *ledger* selalu deterministik.
- **`D7-B1` (Kebijakan `location_id` — diratifikasi pasca-audit `V6-α`):**
  - Seluruh **19 jalur berjurnal modern** (`sale`/`sale_authorized` skema 2, `sale_reversal` skema 2 melalui induknya, `sales_return`, serta seluruh tipe berjurnal 12B-1, 12B-2, 3F, dan 3H) **wajib** memiliki `location_id` non-nol (*fail-closed* bila hilang atau UUID nol).
  - Khusus **3 jalur lama/umum** (`sale` skema 1 POS-M1, `sale_reversal` untuk induk skema 1, dan event jurnal umum `other_type` di `worker.rs`) yang tidak membawa `location_id`, mutasi dicatat pada cabang khusus `LEGACY_UNSCOPED_LOCATION_ID = 00000000-0000-0000-0000-000000000000`. Keputusan ini menjaga seluruh uji PG18 lama tetap hijau serta mempertahankan invarian akuntansi eksak `SUM(daily_account_rollups) == SUM(ledger_entries)` di auditor; laporan `12B-4` wajib mengenali UUID nol sebagai transaksi lama/umum tanpa cabang.
- **`D8` (Pembaruan atomik rollup):** Diperbarui langsung oleh kode Rust proyektor dalam transaksi yang sama dengan `projected_events` (menjamin *exactly-once* dan pencegahan *overflow* `i64`).
- **`D9` (Backfill data lama):** Tidak diperlukan karena belum ada data produksi nyata.
- **`D10` (Kebijakan pertumbuhan tabel *append-only*, `SPEC-12B3-036`):** Tidak ada penghapusan baris fisik (*no pruning/DELETE*) pada `sale_stock_allocations`, `sales_return_lines`, maupun 5 tabel *append-only* lainnya agar pemulihan modal saat pembatalan/retur tetap eksak. Pengelolaan pertumbuhan jangka panjang dilakukan melalui partisi + `ALTER TABLE ... DETACH PARTITION` pasca-segel V6 + verifikasi auditor pada Gelombang 2 (`ROADMAP.md §4.1`).
- **`D11` (Pemisahan migrasi):** `0046` khusus `daily_account_rollups` dan `0047` khusus Checkpoint Epoch V6 + MMR Peaks.
- **`D12` (Vektor Emas V6 + MMR):** 4 hash uji independen (dihitung dari referensi Python + BLAKE3 yang terverifikasi silang terhadap Vektor Emas V5 beku) dikunci di `crates/atago-core/tests/checkpoint_v6_golden.rs` dengan 4 entri `hex|...|...` di `scripts/secrets_allowlist.txt`.
- **`D13` (Verifikasi auditor, larangan turun versi, & pengaman peran `0047`):** Auditor memverifikasi segel V6, menghitung ulang MMR dari `append_only_ledger`, dan mencocokkan total `daily_account_rollups` terhadap `ledger_entries`. Di `0047`, pemicu basis data menolak pembuatan epoch tanpa V6 setelah tenant memiliki epoch V6, dan `projection_epoch_checkpoint_v6_rows` wajib `REVOKE ALL` dari `atago_cashier_reader`, `atago_api_user`, dan `PUBLIC` (diverifikasi `scripts/test_db_roles.sh`).

---

## 3. Implementasi & Bukti Verifikasi (`V6-α`, commit `02d7599`)

- **Modul inti baru di `atago-core`:**
  - `crates/atago-core/src/mmr.rs` (`hash_mmr_leaf`, `hash_mmr_node`, `compute_mmr_root`, `encode_mmr_peaks`, `decode_mmr_peaks`, `MmrAccumulator` inkremental `O(log N)`).
  - `crates/atago-core/src/mmr_proof.rs` (`build_mmr_inclusion_proof` dengan ekstraksi saudara *streaming* `O(log N)` memori, `verify_mmr_inclusion_proof` luring).
  - `crates/atago-core/src/checkpoint_12b3.rs` (`CHECKPOINT_V6_SNAPSHOT_TABLES`, `CHECKPOINT_V6_APPEND_TABLES`, `EpochCheckpointV6AppendDigests`, `EpochCheckpointV6State`, `compute_checkpoint_snapshot_hash_v6`).
  - `crates/atago-core/src/checkpoint_12b3_digest.rs` (`AppendOnlyTableHasher` streaming `O(1)` memori dengan penegakan kunci naik ketat & domain per tabel, `compute_append_table_digest`).
  - `crates/atago-core/src/checkpoint_12b3_rows.rs` & `crates/atago-core/src/checkpoint_12b3_append_rows.rs` (pembuat baris kanonik lengkap untuk seluruh 14 tabel V6).
  - `crates/atago-core/src/daily_rollup.rs` (`utc_business_date_from_micros`, `validate_iso_date`, `RollupLocationScope` / `resolve_rollup_location`, `DailyRollupAccumulator` atomik anti-*overflow*).
  - `crates/atago-core/src/constants.rs` (awalan domain V6/MMR, `MAX_MMR_PEAKS = 64`, `LEGACY_UNSCOPED_LOCATION_ID`).
- **Uji otomatis baru (16/16 lulus):**
  - `crates/atago-core/tests/mmr_contract.rs` (6/6: kunci eksplisit `leaf_count = 0`, kecocokan jumlah puncak `popcount`, lanjut inkremental identik per bit, pemisahan domain, bukti inklusi penuh 1..32 daun, serta penolakan mutasi musuh).
  - `crates/atago-core/tests/checkpoint_v6_contract.rs` (7/7: ketaktergantungan urutan, kepekaan terhadap seluruh 14 tabel + `base_v5` + MMR, penolakan tabel asing/ganda/urutan mundur, validasi desimal & tanggal, kebijakan `D7-B1`, dan proteksi *overflow* atomik).
  - `crates/atago-core/tests/checkpoint_v6_golden.rs` (3/3: 4 hash Vektor Emas independen Python + BLAKE3).
- **Gerbang mesin (`V6-α`):** `./scripts/gates.sh` penuh lulus **13/13** (`OK gates`, 0 peringatan) dan `./scripts/gates.sh --fast` lulus.

### 3.1 Implementasi & Bukti Verifikasi (`V6-β`, commit `443c297`)

- **Migrasi *append-only* baru:**
  - `db/migrations/0046_fase12b3_daily_account_rollups.sql` (`ENABLE + FORCE RLS`, `tenant_isolation`, trigger anti-`DELETE` `trg_daily_account_rollups_no_delete`, `SELECT/INSERT/UPDATE` bagi `atago_projector`, `SELECT` bagi `atago_owner_reader`/`atago_auditor`, `REVOKE ALL` dari `atago_cashier_reader`, `atago_api_user`, dan `PUBLIC`).
  - `db/migrations/0047_fase12b3_checkpoint_v6_and_mmr.sql` (kolom `snapshot_hash_v6`, `mmr_leaf_count`, `mmr_root`, `mmr_peaks` dengan `CHECK` ketergantungan V5, *all-or-none*, dan `octet_length(mmr_peaks) = bit_count(mmr_leaf_count::bit(64)) * 32`; tabel immutable `projection_epoch_checkpoint_v6_rows` dengan `FORCE RLS` & `REVOKE ALL` kasir/API/PUBLIC; serta trigger `trg_projection_epoch_checkpoints_no_v6_downgrade`).
- **Modul proyektor baru & pembaruan (`crates/atago-projector`):**
  - `daily_rollup_writer.rs` + wiring atomik di `worker.rs` & `sale_reversal_v2.rs` dalam transaksi yang sama dengan `projected_events` (menegakkan `D7-B1`: ekstraksi `body.ext.<ns>.location_id` non-nol *fail-closed* untuk seluruh jalur modern, dan `LEGACY_UNSCOPED_LOCATION_ID` khusus 3 jalur lama/umum).
  - `checkpoint_v6.rs`, `checkpoint_v6_capture.rs` (7 tabel mutable), `checkpoint_v6_append_capture.rs` (7 tabel *append-only* deterministik `<= epoch.last_server_seq`), `checkpoint_v6_store.rs`, `checkpoint_v6_seal.rs` (tenant kosong, transisi V5 → V6 pertama *catch-up* penuh dari seq 0 → V6 kedua inkremental), serta pagar larangan turun versi V6 di `checkpoint_header.rs`.
- **Uji PG18 & gerbang mesin (`V6-β`):**
  - `./scripts/test_db_projector.sh`: **18/18 suite lulus penuh** (termasuk `db_daily_rollups.rs` 3/3 dan `db_checkpoint_v6.rs` 4/4).
  - `./scripts/gates.sh` penuh lulus **13/13** (`OK gates`, 0 peringatan).

### 3.2 Implementasi & Bukti Verifikasi (`V6-γ`, commit `0bc2894`)

- **Perbaikan `scripts/test_db_roles.sh` (izin `100755`):**
  - Menyetel `SET LOCAL app.current_session_id = '${SESSION_T1}'` serta nilai `frontier_us`/`sealed_at_us` valid sesuai `validate_projection_epoch_checkpoint()` pada blok uji `0047` (`chk_projection_epoch_snapshot_hash_v6_requires_v5`, `chk_projection_epoch_mmr_peaks_len`, penyisipan epoch 1 V6 sah, dan pemicu `forbid_checkpoint_v6_downgrade`), plus uji `CHECK` (`table_name`, `row_key`, `canonical_row`) dan trigger immutable (`UPDATE`/`DELETE` → `42501`) pada `atago.projection_epoch_checkpoint_v6_rows`.
  - Terverifikasi 100% lulus secara lokal melalui `sudo -v && ./scripts/test_db_roles.sh` (`0001..0047`).
- **`atago-sim` — Skenario 28 (`crates/atago-sim/src/scenarios_v6.rs`, `tests/sim_all.rs`):**
  - Simulasi deterministik multi-alur (`sale` skema 1 & `void` pada `LEGACY_UNSCOPED_LOCATION_ID` D7-B1, jalur modern 3H berjurnal & non-jurnal pada 2 lokasi dan 2 tanggal UTC berbeda), verifikasi kesetaraan MMR penuh vs inkremental, bukti inklusi luring untuk seluruh daun, kesetaraan eksak `daily_account_rollups == ledger_entries`, serta `compute_checkpoint_snapshot_hash_v6`.
  - `cargo test -p atago-sim --test sim_all`: **5/5 lulus** (digest bit-identik untuk seed sama `12_028`, berbeda untuk `12_029`).
- **Regresi `atago-admit`:**
  - Registry `atago-admit` tidak berubah; `cargo test -p atago-admit --test tenant_loop_pure`: **11/11 lulus**.
- **`atago-auditor` (`checkpoint_v6_verify.rs`, `checkpoint_v6_db.rs`, `db.rs`, `main.rs`):**
  - Verifikasi fail-closed penuh dalam satu transaksi `REPEATABLE READ` read-only (`atago_auditor` + `FORCE RLS`): menghitung ulang MMR dari `append_only_ledger` (`seq <= last_server_seq`), memverifikasi `mmr_leaf_count`/`mmr_root`/`mmr_peaks`, membungkus `snapshot_hash_v5` + 7 tabel mutable + 7 tabel *append-only* (`<= last_server_seq`) ke `snapshot_hash_v6`, mendeteksi downgrade V6 → V5, dan mencocokkan total `daily_account_rollups` dengan `ledger_entries`.
  - `./scripts/test_db_auditor.sh` (izin `100755`): **LULUS** (preflight hak baca + RLS `atago_auditor` termasuk `daily_account_rollups`, `projection_epoch_checkpoint_v6_rows`, dan 7 tabel *append-only*; `fase10a_verifier` 3/3; `checkpoint_v6_pure` 3/3; `db_auditor` 1/1; `db_checkpoint_v6_auditor` 1/1).
- **Verifikasi proyektor & gerbang mesin penuh (`V6-γ`):**
  - `./scripts/test_db_projector.sh`: **18/18 suite lulus**.
  - Gerbang mesin **13/13 lulus (0 peringatan)**: `fmt`, `secrets`, `produksi`, `clippy --all-targets --features foundation-ed25519 -- -D warnings`, `test`, `test workspace`, `core no getrandom`, `uji core no getrandom`, `uji check_secrets`, `uji gates`, `uji gates strict`, `uji check_deny` (`68/68`), `deny`.

---

## 4. Alternatif yang Ditolak

- **Menyalin ulang 7 tabel *append-only* di setiap epoch (`D2 = A`):** Ditolak karena ruang simpan `checkpoint_v6_rows` akan tumbuh kuadratik ($O(\text{epoch} \times \text{baris})$) sementara ke-7 tabel sudah dikunci permanen oleh pemicu *append-only*.
- **Menghapus/memangkas baris lama `sale_stock_allocations` (`D10 = B`):** Ditolak karena pembatalan atau retur penjualan lama akan kehilangan jejak batch/HPP asli dan terpaksa jatuh ke pemulihan perkiraan (`needs_review`).
- **Memaksa `fail-closed` tanpa pengecualian untuk 3 jalur lama/umum (`D7 = A` polos):** Ditolak karena mematahkan rangkaian uji PG18 lama (`db_projector.rs`) dan mencegah proyeksi event skema 1 yang sah; digantikan oleh `D7-B1` yang tetap *fail-closed* untuk seluruh 19 tipe modern.
- **Melewati rollup untuk 3 jalur lama/umum (`D7 = C`):** Ditolak karena merusak kecocokan eksak `SUM(daily_account_rollups) == SUM(ledger_entries)` pada verifikasi auditor.

---

## 5. Batas yang Diketahui (Pasca-Penutupan `V6 + MMR`)

- Seluruh cakupan `V6-α`, `V6-β`, dan `V6-γ` (`SPEC-12B3-009`, `SPEC-12B3-035`, `SPEC-12B3-036`, dan butir `V6 + MMR` di `ROADMAP.md §2.2`) resmi ditutup.
- Ekspor bukti inklusi MMR via CLI dan pengarsipan dingin S3 WORM Parquet (`ALTER TABLE ... DETACH PARTITION`) tetap dijadwalkan pada Gelombang 2 (`ROADMAP.md §4.1` `S4`).
