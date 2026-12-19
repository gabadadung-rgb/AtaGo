# Annex A — Inventaris Owner/HPP H3-alpha

- **Status:** Draf (H3-alpha, dokumen inventaris saja, 0 kode Rust)
- **Tanggal:** 2026-12-20
- **Acuan:** ADR-0176 Rev.3 D4, ADR-0178, SAD v0.5.1 §6.1/§8.2, CLAUDE.md §5.5
- **Basis commit:** `edaafbb` (branch `main`, pohon kerja bersih sebelum berkas ini dibuat)
- **Cakupan:** Inventaris fakta aktual di repositori untuk pemisahan `owner_vault.db` (USULAN target `DEK_owner`) dari `vault.db` (`DEK_main`). Dokumen ini tidak menetapkan desain atau keputusan baru di luar konteks terkunci D-1..D-11.

---

## A.1 Inventaris berkas SQLCipher & tabel

### Tabel pada `vault.db` (`apply_schema` di `crates/atago-vault-sql/src/lib.rs:141-180`)

| Berkas | Tabel | Kolom sensitif (HPP/margin/valuasi) | Peran | Target H3 | EVID |
| --- | --- | --- | --- | --- | --- |
| `vault.db` | `local_meta` | Tidak ada (`key`, `value`) | Bersama | Tetap di `vault.db` | E-01 |
| `vault.db` | `local_events` | Payload CBOR (`cbor`) — lihat vektor A.3 | Bersama | Tetap di `vault.db` (pagar H3-delta) | E-02 |
| `vault.db` | `sync_outbox` | Tidak ada (`event_id`, `status`, `retry_count`, `reject_code`, `superseded_by`) | Bersama | Tetap di `vault.db` | E-03 |
| `vault.db` | `projection_cache` | Tidak ada (`account_code`, `balance_minor`) | Bersama | Tetap di `vault.db` | E-04 |
| `vault.db` | `peer_replicated_events` | Payload CBOR (`envelope_cbor`) — lihat vektor A.3 | Bersama | Tetap di `vault.db` (pagar H3-delta) | E-05 |
| `vault.db` | `store_roster_cache` | Tidak ada (`tenant_id`, `roster_seq`, `store_tier`, `roster_cbor`) | Bersama | Tetap di `vault.db` | E-06 |
| `vault.db` | `peer_device_heads` | Tidak ada (`device_id`, `current_head`, `last_server_head`, `updated_at_seq`) | Bersama | Tetap di `vault.db` | E-07 |
| `vault.db` | `peer_known_chain_heads` | Tidak ada (`device_id`, `head_hash`) | Bersama | Tetap di `vault.db` | E-08 |
| `vault.db` | `catalog_snapshot_blob` | Tidak ada (`snapshot_id`, `format_version`, `payload`; komentar: carries no cost data) | Bersama/Kasir | Tetap di `vault.db` | E-09 |
| `vault.db` | `owner_snapshot_blob` | `payload` (snapshot `rkyv` Owner; membawa data `cost_price_minor`/`margin_minor`/`payout_minor` pada struct `OwnerCostItemView` — isi biner `OwnerCostRecord` TIDAK DIBACA) | Owner | **Pindah ke `owner_vault.db` (USULAN)** | E-10 |
| `vault.db` | `parked_carts` | Tidak ada kolom HPP di skema (`payload_cbor` TIDAK DIBACA) | Kasir | Tetap di `vault.db` | E-11 |
| `vault.db` | `tender_sagas` | Tidak ada kolom HPP di skema (`net_payable_minor` nilai tagihan; `payload_cbor` TIDAK DIBACA) | Kasir | Tetap di `vault.db` | E-12 |
| `vault.db` | `tenant_preset_state` | Tidak ada (flag preset & `cash_rounding_step_minor`; komentar: carries no cost data) | Bersama | Tetap di `vault.db` | E-13 |
| `vault.db` | `provisional_skus` | Tidak ada (`tenant_id`, `item_id`, `actor_id`, `utc_day_bucket`, `status`, `merged_into_item_id`, `created_at`, `resolved_at`; tanpa kolom `resolved_by`) | Bersama | Tetap di `vault.db` (D-2) | E-14 |
| `vault.db` | `onboarding_steps` | Tidak ada (`tenant_id`, `step`, `status`, `draft_id`, `updated_at`) | Bersama | Tetap di `vault.db` | E-15 |
| `vault.db` | `owner_review_resolutions` | **Tidak ada kolom HPP** (`tenant_id`, `queue`, `item_key`, `resolution`, `resolved_by`, `resolved_at`) | Owner | **Pindah ke `owner_vault.db` (USULAN) demi pemisahan peran** | E-16 |
| `vault.db` | `owner_margin_policies` | `min_margin_bps`, `allow_loss_leader`, `rounding_step_minor`, `volatile_commodity` | Owner | **Pindah ke `owner_vault.db` (USULAN)** | E-17 |
| `vault.db` | `owner_audit_queue` | `stock_value_minor` (juga `stock_qty_scaled`, `priority_tier`, `uom_mode`) | Owner | **Pindah ke `owner_vault.db` (USULAN)** | E-18 |

Catatan: `schema.rs:58-59` juga mendefinisikan `DROP_LEGACY_CATALOG_CACHE` untuk menghapus tabel lama `catalog_projection_cache` saat `apply_schema` dijalankan (`crates/atago-vault-sql/src/lib.rs:179`).

### Tabel pada `cashier_neuro_memory.db` & `owner_neuro_memory.db` (`crates/atago-neuro-memory/src/sqlcipher_store.rs`)

| Berkas | Tabel | Kolom sensitif (HPP/margin/valuasi) | Peran | Target H3 | EVID |
| --- | --- | --- | --- | --- | --- |
| `cashier_neuro_memory.db` | `neuro_meta` | Tidak ada | Kasir | Tetap (sudah terpisah) | E-19 |
| `cashier_neuro_memory.db` | `cashier_alias_edges` | Tidak ada | Kasir | Tetap | E-20 |
| `cashier_neuro_memory.db` | `cashier_dag_rules` | Tidak ada | Kasir | Tetap | E-21 |
| `owner_neuro_memory.db` | `neuro_meta` | Tidak ada | Owner | Kunci master dipindah ke turunan `DEK_owner` (D-5) | E-22 |
| `owner_neuro_memory.db` | `owner_alias_edges` | Tidak ada | Owner | Kunci master dipindah ke turunan `DEK_owner` (D-5) | E-23 |
| `owner_neuro_memory.db` | `owner_supplier_priors` | `price_x_min`, `price_x_max`, `total_x_min`, `default_tax_bps` | Owner | Kunci master dipindah ke turunan `DEK_owner` (D-5) | E-24 |
| `owner_neuro_memory.db` | `owner_dag_rules` | Tidak ada (blob aturan) | Owner | Kunci master dipindah ke turunan `DEK_owner` (D-5) | E-25 |
| `owner_neuro_memory.db` | `owner_deferred_vlm_inbox` | `sealed_payload`, `result_blob` (AEAD) | Owner | Kunci AEAD dipindah ke turunan `DEK_owner` (D-5) | E-26 |
| `owner_neuro_memory.db` | `owner_supplier_receipts` | `receipt_blake3` | Owner | Kunci master dipindah ke turunan `DEK_owner` (D-5) | E-27 |
| `owner_neuro_memory.db` | `owner_supplier_price_history` | `cost_per_base_minor`, `bonus_qty_scaled` | Owner | Kunci master dipindah ke turunan `DEK_owner` (D-5) | E-28 |
| `owner_neuro_memory.db` | `owner_supplier_bonus_guards` | `promo_dismissed_at_us` | Owner | Kunci master dipindah ke turunan `DEK_owner` (D-5) | E-29 |

### Target `owner_vault.db` (USULAN)

Keempat tabel Owner dari `vault.db` (`owner_snapshot_blob`, `owner_review_resolutions`, `owner_margin_policies`, `owner_audit_queue`) ditargetkan berpindah ke berkas terpisah `owner_vault.db` (USULAN) yang dibuka dengan `DEK_owner` melalui `OwnerGuardedDb` (USULAN, D-4). Tabel generik `review_inbox_triggers` (USULAN, D-2) akan berada di `vault.db` tanpa kolom HPP maupun tipe event sensitif.

### PRAGMA aktual (hasil V-18)

| Crate / berkas | `PRAGMA key` | `temp_store` | `auto_vacuum` | `journal_mode` | `secure_delete` | `foreign_keys` |
| --- | --- | --- | --- | --- | --- | --- |
| `crates/atago-vault-sql/src/lib.rs` + `vacuum.rs` | `PRAGMA key = "x'...'";` (E-30) | `MEMORY` fail-closed (E-31) | `INCREMENTAL` untuk berkas baru (E-32) | **TIDAK DITEMUKAN** | **TIDAK DITEMUKAN** | **TIDAK DITEMUKAN** |
| `crates/atago-neuro-memory/src/sqlcipher_store.rs` | `PRAGMA key = "x'...'";` | **TIDAK DITEMUKAN** | `INCREMENTAL` (E-33) | `WAL` (E-33) | **TIDAK DITEMUKAN** | `ON` (E-33) |

---

## A.2 Artefak RAM & hierarki kunci

| Artefak / Fungsi | Lokasi | Perilaku aktual | EVID |
| --- | --- | --- | --- |
| `V2BundleSplit` (`dek_main`, `actor_seed`, `dek_owner`) | `crates/atago-client-engine/src/engine_core/vault_v2_session.rs:154-158` | Memisahkan plaintext bundle unlock V2; `dek_owner` hanya diisi jika `expect_owner` bernilai `true` (`:185-192`). | E-34 |
| `owner_dek_page: Option<SharedLockedKeyPage<DynSecretMemoryLocker>>` | `crates/atago-client-engine/src/engine_core.rs:273` | Halaman terkunci RAM terpisah khusus `DEK_owner`; diisi lewat `populate_owner_dek_page` (`vault_v2_session.rs:297-303`) dan dipanggil dari `vault_v2_unlock.rs:361,382`. | E-35, E-36 |
| `key_page` (menyimpan `DEK_main`) | `crates/atago-client-engine/src/engine_core/vault_v2_session.rs:142` | Di-zeroize dan di-unlock saat `lock_on_shift_change` maupun `clear_ram_session` (`engine_core.rs:2318-2320`). | E-37 |
| `NEURO_STORE_KEY_DOMAIN` | `crates/atago-client-engine/src/engine_core/neuro_host.rs:26` | `"ATAGO_NEURO_STORE_MASTER_V1"` | E-38 |
| `DEFERRED_VLM_KEY_DOMAIN` | `crates/atago-client-engine/src/engine_core/neuro_host.rs:27` | `"ATAGO_NEURO_DEFERRED_VLM_V1"` | E-38 |
| `derive_neuro_store_master_key` | `crates/atago-client-engine/src/engine_core/neuro_host.rs:353-362` | **TEMUAN B-5 (KRITIS):** membaca `self.key_page` (`DEK_main` milik Kasir), bukan `self.owner_dek_page` (`DEK_owner`). | E-39 |
| `derive_deferred_vlm_aead_key` | `crates/atago-client-engine/src/engine_core/neuro_host.rs:364-373` | **TEMUAN B-5 (KRITIS):** membaca `self.key_page` (`DEK_main` milik Kasir), bukan `self.owner_dek_page` (`DEK_owner`). | E-40 |

### Seluruh titik panggil `derive_neuro_store_master_key` & `derive_deferred_vlm_aead_key` (V-13)

| Berkas:baris | Fungsi yang dipanggil |
| --- | --- |
| `crates/atago-client-engine/src/engine_core/neuro_deferred_flows.rs:97` | `derive_deferred_vlm_aead_key` |
| `crates/atago-client-engine/src/engine_core/neuro_deferred_flows.rs:119` | `derive_neuro_store_master_key` |
| `crates/atago-client-engine/src/engine_core/neuro_deferred_flows.rs:147` | `derive_neuro_store_master_key` |
| `crates/atago-client-engine/src/engine_core/neuro_deferred_flows.rs:178` | `derive_neuro_store_master_key` |
| `crates/atago-client-engine/src/engine_core/neuro_deferred_flows.rs:179` | `derive_deferred_vlm_aead_key` |
| `crates/atago-client-engine/src/engine_core/neuro_deferred_flows.rs:209` | `derive_neuro_store_master_key` |
| `crates/atago-client-engine/src/engine_core/neuro_draft_flows.rs:281` | `derive_neuro_store_master_key` |
| `crates/atago-client-engine/src/engine_core/provisional_sku_flows.rs:53` | `derive_neuro_store_master_key` |
| `crates/atago-client-engine/src/engine_core/review_inbox_flows.rs:239` | `derive_neuro_store_master_key` |

---

## A.3 Jalur event & vektor HPP

### (a) Penulisan klien (bebas biaya)

- `encode_catalog_upsert_body` (`crates/atago-client-engine/src/engine_core.rs:2778-2811`) hanya menyertakan `KEY_ACTOR_ID`, `KEY_ITEM_ID`, `KEY_SKU`, `KEY_ITEM_NAME`, `KEY_SELLING_PRICE_MINOR`, dan `KEY_IS_ACTIVE`. Tidak ada `KEY_COST_PRICE_MINOR` maupun `KEY_PAYOUT_MINOR` (E-41).
- `encode_catalog_price_body` (`crates/atago-client-engine/src/engine_core.rs:2813-2835`) hanya menyertakan `KEY_ACTOR_ID`, `KEY_ITEM_ID`, `KEY_SELLING_PRICE_MINOR`, dan `KEY_IS_ACTIVE`. Bebas biaya (E-42).
- Pemanggil `encode_catalog_upsert_body` yang terdeteksi: `engine_core.rs:1583`, `provisional_sku_flows.rs:122`, `review_inbox_flows.rs:260`. Pemanggil `encode_catalog_price_body`: `engine_core.rs:1621`.
- **Status jalur tulis klien:** `TERBUKTI TIDAK ADA` field HPP/biaya yang di-encode oleh dua helper katalog klien tersebut.

### (b) Codec inti yang menerima biaya (`atago-core`)

- `crates/atago-core/src/catalog_lww.rs:29-30` mendefinisikan `KEY_COST_PRICE_MINOR = "cost_price_minor"` dan `KEY_PAYOUT_MINOR = "payout_minor"` serta menerima nilai opsional pada struct/parser (`:79,90,104,202,208,338-339`) (E-43).
- `crates/atago-core/src/stock_movement_common.rs:55` mendefinisikan `KEY_UNIT_COST_MINOR = "unit_cost_minor"` (`:75,123,246,338,387`). Pada helper uji `free_line` (`:449-462`), event gratis yang sah membawa `unit_cost_minor: 0` dan `line_cost_minor: 0` (E-44).
- Berkas modul pergerakan stok inti yang mengandung `unit_cost_minor` (V-7):
  1. `crates/atago-core/src/initial_stock.rs:101`
  2. `crates/atago-core/src/journaled_movement.rs:218`
  3. `crates/atago-core/src/purchase_return.rs:99`
  4. `crates/atago-core/src/stock_adjustment.rs:136`
  5. `crates/atago-core/src/stock_in.rs:102`
  6. `crates/atago-core/src/stock_cost_check.rs:29,52,54`
  7. `crates/atago-core/src/stock_movement_common.rs:55,123`
  (Juga field ringkasan `avg_unit_cost_minor` pada `crates/atago-core/src/checkpoint_12b1a.rs:38` dan `crates/atago-core/src/owner_report_inventory.rs:97`.)
- Hasil V-16 (`EVENT_TYPE_(STOCK_IN|INITIAL_STOCK|PURCHASE_RETURN|STOCK_ADJUSTMENT|CONSIGNMENT_STOCK_IN|STOCK_IN_BONUS)` di `crates/atago-client-engine/src`, `crates/atago-ffi/src`, `crates/atago-agent/src`): **TIDAK DITEMUKAN** pemakaian di klien/ffi/agent.
- **Status codec inti:** `TERBUKTI ADA` (codec menerima biaya opsional/nol). **Status pemakaian konstanta `EVENT_TYPE_*` stok di klien/ffi/agent:** `TERBUKTI TIDAK ADA` (kosong pada V-16).

### (c) Vektor masuk & pembacaan RAM

| Vektor | Lokasi | Status | Bukti |
| --- | --- | --- | --- |
| `peer_replicated_events` & jalur simpan peer | `crates/atago-vault-sql/src/peer_store.rs:116,176,184,257`, `guarded.rs:342,355,394,408` | **TERBUKTI ADA** (jalur tulis menerima `envelope_cbor`; inspeksi isi payload saat simpan TIDAK DIBACA) | E-45 |
| LAN bucket window (`SQL_WINDOW_ROWS`) | `crates/atago-vault-sql/src/lan_bucket_rows.rs:24,31,125` | **TERBUKTI ADA** (membaca dari `peer_replicated_events`) | E-46 |
| `CatalogBase::EpochLww` / `server_tail` | `crates/atago-client-engine/src/engine_core.rs:116,1559-1566,2187-2195`, `vault_v2_unlock.rs:68-76`, `epoch_checkpoint.rs:313,400` | **TERBUKTI ADA** (struct `epoch_checkpoint.rs:313` memiliki `pub cost_price_minor: Option<i64>`); apakah `server_tail` dipersistenkan ke `vault.db` **TIDAK DIBACA** / **TIDAK TERBUKTI** dari V-2 | E-47, E-48 |
| `collect_owner_cost_entries` | `crates/atago-client-engine/src/engine_core/neuro_draft_flows.rs:338-355` | **TERBUKTI TIDAK ADA** kebocoran tulis event dari sini: `item.cost_price_minor` (`:346`) hanya **dibaca** dari `owner.iter_cost_items()` setelah cek `ActiveSession::Owner(owner)` untuk menyusun `Vec<OwnerCostEntry>` konteks neuro Owner | E-49 |

---

## A.4 Konsumen tabel Owner

### Konsumen kode produksi & skema (hasil V-9)

| Path:baris | Tabel / Simbol | Irisan pengubah (sesuai D-3/D-11) |
| --- | --- | --- |
| `crates/atago-vault-sql/src/schema.rs:138` | `owner_snapshot_blob` (`CREATE TABLE`) | Akhir H3-epsilon2 (hapus legacy) |
| `crates/atago-vault-sql/src/snapshot.rs:126,138` | `owner_snapshot_blob` (read/write) | H3-delta (aditif) / H3-epsilon1 |
| `crates/atago-vault-sql/src/schema.rs:289-312` | `owner_review_resolutions` (`CREATE TABLE` + trigger append-only) | Akhir H3-epsilon2 (hapus legacy) |
| `crates/atago-vault-sql/src/review_resolutions.rs:88,125,148` | `owner_review_resolutions` (insert/select) | H3-delta / H3-epsilon1 |
| `crates/atago-vault-sql/src/schema.rs:319` | `owner_margin_policies` (`CREATE TABLE`) | Akhir H3-epsilon2 (hapus legacy) |
| `crates/atago-vault-sql/src/owner_margin_policy.rs:50,63,68,164` | `owner_margin_policies` (upsert/list) | H3-delta / H3-epsilon1 |
| `crates/atago-vault-sql/src/schema.rs:333` | `owner_audit_queue` (`CREATE TABLE`) | Akhir H3-epsilon2 (hapus legacy) |
| `crates/atago-vault-sql/src/owner_audit_queue.rs:143,145,153,157,261,299` | `owner_audit_queue` (delete/insert/select/update) | H3-delta / H3-epsilon1 |
| `crates/atago-vault-sql/src/guarded/onboarding_impl.rs:206-237` | `record_merge_quick_sku_atomic` | H3-epsilon1 / H3-epsilon2 |
| `crates/atago-vault-sql/src/guarded/owner_grosir_impl.rs:40,49,62,80` | wrapper `list_owner_margin_policies`, `replace_owner_audit_queue`, `list_owner_audit_queue`, `update_owner_audit_item_status` | H3-epsilon1 / H3-epsilon2 |
| `crates/atago-client-engine/src/review_inbox.rs:47` | komentar derivasi key BLAKE3 untuk `owner_review_resolutions` | H3-epsilon1 / H3-epsilon2 |
| `crates/atago-client-engine/src/grosir/mod.rs:5` | komentar `TODO(spec)` sinkronisasi `owner_margin_policies` | Tidak berubah / dokumentasi |

### Atomisitas `record_merge_quick_sku_atomic` (V-15)

Di `crates/atago-vault-sql/src/guarded/onboarding_impl.rs:207-237`, tiga operasi dijalankan dalam satu transaksi `BEGIN IMMEDIATE` pada koneksi `db.conn` yang sama:
1. `resolve_provisional_sku_in_conn(&tx, input.resolve)` (`provisional_skus`)
2. `record_signed_in_tx(&tx, ...)` (event `catalog_item_upsert` deaktifasi)
3. `append_review_resolution_in_conn(&tx, input.review)` (`owner_review_resolutions`)

Catatan skema: `provisional_skus` (`crates/atago-vault-sql/src/schema.rs:218-230`) **tidak memiliki kolom `resolved_by`** (hanya `actor_id` pembuat SKU sementara, `status`, `merged_into_item_id`, `created_at`, `resolved_at`). Ketika `owner_review_resolutions` dipindahkan ke `owner_vault.db` (USULAN), transaksi tunggal 3-operasi tersebut lintas dua berkas SQLCipher tidak lagi atomik tanpa mekanisme kompensasi/idempotensi (topik RFC H3-beta).

### Varian `DomainError` eksisting di `atago-core` untuk fail-closed D-3 (V-17)

Agar `atago-core` tetap 0 diff, pemetaan galat fail-closed saat `LocalDb::open` mendeteksi 4 tabel Owner lama di `vault.db` dapat memanfaatkan varian yang sudah ada di `crates/atago-core/src/error.rs`:
- `InvalidSchemaVersion` (`:14`), `VaultLocked` (`:35`), `InvalidVaultBlob` (`:48`), `VaultSealFailed` (`:54`), `VaultWipeFailed` (`:56`), `DatabaseUnavailable` (`:60`), `DatabaseCorrupt` (`:62`), `DatabaseFailed` (`:64`), `InvalidVaultMeta` (`:100`), `InvalidOfflinePolicy` (`:102`).
- Varian `DatabaseCorrupt` (`:62`) atau `InvalidSchemaVersion` (`:14`) / `DatabaseFailed` (`:64`) sudah tersedia tanpa menambah varian baru (E-50).

---

## A.5 Uji terdampak

### Pemakaian Owner V1 vs V2 (hasil V-8)

| Pola pencarian | Jumlah baris | Jumlah berkas | Rincian |
| --- | --- | --- | --- |
| `UnlockOwnerVault(` | **23** | **10** | 3 berkas produksi (`engine_core.rs`: 2, `types.rs`: 2, `worker.rs`: 1) + 7 berkas uji (`fase12b5_alpha_owner_review_and_onboarding.rs`: 1, `fase13b_beta_client_neuro.rs`: 1, `k3_alpha_memlock_session.rs`: 2, `patch_a_b1_regressions.rs`: 1, `support_12b5a/mod.rs`: 1, `typestate_zero_hpp.rs`: 11, `scenario_32/neuro_e2e_flows.rs`: 1) |
| `UnlockOwnerVaultRequest {` | **20** | **8** | 1 berkas produksi (`types.rs`: 2 baris definisi/impl Debug) + 7 berkas uji yang sama (18 pemanggilan konstruktor) |
| `UnlockOwnerVaultV2` | **20** | **8** | 6 berkas produksi + 2 berkas uji (`h1_beta2_vault_v2_wiring.rs`, `scenario_h1_pin_v2/pin_v2_flows.rs`) |

Catatan: selisih `UnlockOwnerVault(` (23) vs `UnlockOwnerVaultRequest {` (20) berasal dari match pattern/debug tuple di produksi (`engine_core.rs:645,683`, `types.rs:788,942`, `worker.rs:971`). Semua 7 berkas uji V1 terdampak oleh D-6 (`OwnerVaultUnavailableV1`, USULAN).

### Berkas uji yang mengharapkan tabel Owner di `vault.db` (V-9 & V-12)

- `crates/atago-vault-sql/tests/fase12b5_alpha_local_tables.rs:55,66` — menghapus lalu memeriksa `COUNT(*) = 4` untuk `('tenant_preset_state','provisional_skus','onboarding_steps','owner_review_resolutions')` (E-51).
- `crates/atago-vault-sql/tests/fase12b5_alpha_local_resolution.rs:181,223,225` — menguji append-only `owner_review_resolutions` lewat `inspect_execute_sql`.
- `crates/atago-vault-sql/tests/k2_beta2_cache_dict.rs:49,128` — membuat dan mengubah `owner_snapshot_blob` langsung.
- `crates/atago-vault-sql/tests/k2_alpha_snapshot.rs:119,126,132,154,161,165,180,185` — menguji `read_owner_snapshot` / `write_owner_snapshot` melalui `GuardedDb`.
- Pemakai `inspect_query_text` / `inspect_query_blob` / `inspect_execute_sql` (V-12): **65 baris** kemunculan di **16 berkas** (`crates/**/*.rs`); definisi ada di `crates/atago-vault-sql/src/lib.rs:94,105,116`.

---

## A.6 Siklus hidup

| Mekanisme | Lokasi | Perilaku aktual | EVID |
| --- | --- | --- | --- |
| Unlock V2 Owner | `crates/atago-client-engine/src/engine_core/vault_v2_unlock.rs:355-422` | `split_unlocked_bundle` mengekstrak `dek_owner` -> `populate_owner_dek_page` -> `self.owner_dek_page = Some(owner_page)`. | E-36 |
| `downgrade_to_cashier` | `crates/atago-client-engine/src/engine_core.rs:528,1495-1508` | Men-take dan `zeroize_and_unlock()` `owner_dek_page`, menurunkan `active_session` ke `Cashier`, memanggil `self.neuro_host.on_downgrade_to_cashier()`. | E-52 |
| `lock_on_shift_change` | `crates/atago-client-engine/src/engine_core/vault_v2_session.rs:140-143` | `self.tracker.force_lock()` dan `self.key_page.zeroize_and_unlock()`. | E-37 |
| `IdleLock` & `idle_timeout_secs` | `crates/atago-core/src/constants.rs:145`, `idle_lock.rs:36,114-115`, `vault_v2_unlock.rs:210` | `IDLE_LOCK_TIMEOUT_SECS = 300`; rentang sah `1..=300` detik; `config.idle_timeout_secs` dipakai `DiskVault::open` (`engine_core.rs:350,1257`) dan `V2IdleTracker::unlocked` (`vault_v2_unlock.rs:210`). | E-53, E-54 |
| `clear_ram_session` & `PinWipe` | `crates/atago-client-engine/src/engine_core.rs:2315-2338`, `neuro_host.rs:119-135` | `clear_ram_session` menaikkan `session_epoch`, mem-wipe `key_page` dan `owner_dek_page`, mengosongkan sesi/cart/receipts, menutup `lan_registry`, lalu memanggil `neuro_host.on_session_locked_or_wipe`. Jika `reason == SessionLockReason::PinWipe`, `purge_neuro_store_files_safely(neuro_dir)` dijalankan. | E-55, E-56 |
| `reconcile_wipe` (crypto-erase) | `crates/atago-vault-store/src/lib.rs:9`, `wipe.rs:22` | Menimpa `vault_dek.blob` dengan 102 byte nol, `sync_all`, lalu menghapus berkas (crypto-erase kunci pembungkus, bukan penimpaan isi SQLCipher). | E-57 |
| `vacuum.rs` | `crates/atago-vault-sql/src/vacuum.rs:17-31,98-101,114-126` | Menegakkan `PRAGMA temp_store = MEMORY` fail-closed dan `PRAGMA auto_vacuum = INCREMENTAL` untuk berkas baru. | E-31, E-32 |
| `PRAGMA journal_mode` / `secure_delete` di `atago-vault-sql/src` | Hasil V-18 | **TIDAK DITEMUKAN** (belum diatur di `atago-vault-sql/src`). | — |

---

## A.7 Batas FFI/agent/wasm

- Hasil V-10 pada `crates/atago-ffi/src`, `crates/atago-agent/src`, `crates/atago-wasm/src`: hanya **1 baris** kecocokan:
  - `crates/atago-ffi/src/clock.rs:20`: `/// Zero-HPP PIN backoff status exposed to thin mobile UIs (never leaks \`DEK_owner\` or slot counts).` (E-58).
- **TABRAKAN token R2:** komentar `DEK_owner` di `atago-ffi/src/clock.rs:20` akan memicu kegagalan penjaga R2 apabila token `DEK_owner` ditambahkan ke `FORBIDDEN_BOUNDARY_TOKENS` di H3-zeta karena `scan_boundary_crates` memindai seluruh baris termasuk komentar `//` (sesuai D-9, komentar tersebut akan disunting di H3-zeta).
- `PinPromptPurpose` (`crates/atago-agent/src/pin_dialog.rs:29-33`) hanya memiliki 3 varian: `InitialProvision`, `UnlockCashier`, dan `StepUpApproval { action_label: String }`. **Tidak ada rute/varian unlock Owner di `atago-agent`** (E-59).

---

## A.8 Penjaga R2 & baseline probe

- **7 token alpha** (`crates/atago-core/tests/fase12b5_alpha_r2_guard.rs:11-19`, E-60):
  `mac_cost`, `last_supplier_cost`, `min_margin_bps`, `cost_per_base_unit`, `OwnerReviewInbox`, `owner_review_inbox`, `owner_review_resolutions`.
- **23 token beta** (`crates/atago-core/tests/fase12b5_beta_r2_guard.rs:12-36`, E-61):
  `owner_margin_policies`, `owner_supplier_receipts`, `owner_supplier_price_history`, `owner_supplier_bonus_guards`, `receipt_blake3`, `price_creep`, `PriceCreep`, `promo_dismissed`, `owner_audit_queue`, `cost_floor`, `CostFloor`, `batch_reprice`, `BatchReprice`, `supplier_creep`, `SupplierCreep`, `bonus_guard`, `BonusGuard`, `rolling_audit`, `RollingAudit`, `DualModeUnitGuidance`, `AuditPriorityTier`, `kulakan_darurat`, `allow_loss_leader`.
- `scan_boundary_crates` (`fase12b5_beta_r2_guard.rs:54-76`, E-62) memindai **semua baris termasuk komentar `//`** (berbeda dengan `scan_grosir_module` di `:93-95` yang melewati komentar `//`).
- `crates/atago-vault-sql/tests/fase10a_lww_cache.rs:68`: hanya menguji `lww_out_of_order_tie_break_and_strict_zero_hpp_in_sqlcipher` — detail assertion baris di bawah `:85` **TIDAK DIBACA** (sesuai arahan konteks: hanya cek nama kolom/skema).
- **Baseline awal probe H3-gamma:** **4 tabel Owner** di `vault.db` (`owner_snapshot_blob`, `owner_review_resolutions`, `owner_margin_policies`, `owner_audit_queue`).

---

## A.9 Temuan (F-1...) & Masukan untuk H3-beta

| ID | Temuan | Tingkat | Irisan penutup | EVID |
| --- | --- | --- | --- | --- |
| F-1 (B-5) | `derive_neuro_store_master_key` & `derive_deferred_vlm_aead_key` saat ini membaca `self.key_page` (`DEK_main` milik Kasir), bukan `self.owner_dek_page` (`DEK_owner`). | **Kritis** | H3-epsilon1 (D-5) | E-39, E-40 |
| F-2 | 4 tabel Owner (`owner_snapshot_blob`, `owner_review_resolutions`, `owner_margin_policies`, `owner_audit_queue`) masih berada di `vault.db` bersama Kasir. | **Kritis** | H3-delta..H3-epsilon2 (D-3) | E-10, E-16..E-18 |
| F-3 | `PRAGMA secure_delete` dan `PRAGMA journal_mode` **TIDAK DITEMUKAN** di `crates/atago-vault-sql/src`; perlu penegakan eksplisit untuk `owner_vault.db` agar 0 sidecar tersisa saat tutup. | **Tinggi** | H3-delta (D-8) | E-31, E-32 |
| F-4 | Vektor masuk `peer_replicated_events` (`store_peer_event` / `store_verified_peer_event`) dan `CatalogBase::EpochLww` / `server_tail` (`epoch_checkpoint.rs:313` memiliki `cost_price_minor`) belum dipagari sadar-nilai; event gratis sah membawa `unit_cost_minor = 0`. | **Tinggi** | H3-delta (D-1) | E-44, E-45, E-48 |
| F-5 | `record_merge_quick_sku_atomic` menggabungkan `provisional_skus`, `catalog_item_upsert`, dan `owner_review_resolutions` dalam 1 transaksi `BEGIN IMMEDIATE`; pemisahan berkas menghilangkan atomisitas tunggal SQLite. | **Tinggi** | H3-beta (desain) / H3-epsilon2 | E-63 |
| F-6 | `provisional_skus` tidak punya kolom `resolved_by`; jejak siapa yang menyelesaikan SKU sementara saat ini hanya ada pada `owner_review_resolutions.resolved_by`. | **Sedang** | H3-beta / H3-epsilon2 | E-14 |
| F-7 | 7 berkas uji memakai jalur Owner V1 (`UnlockOwnerVault(` 23 baris/10 berkas; `UnlockOwnerVaultRequest {` 20 baris/8 berkas) yang akan ditolak (`OwnerVaultUnavailableV1`, USULAN). | **Sedang** | H3-epsilon1 (D-6) | — |
| F-8 | Komentar `DEK_owner` di `crates/atago-ffi/src/clock.rs:20` bertabrakan dengan token R2 baru karena `scan_boundary_crates` memindai komentar `//`. | **Sedang** | H3-zeta (D-9) | E-58, E-62 |
| F-9 | `atago-core/src/error.rs` tidak perlu diubah (0 diff); varian eksisting (`DatabaseCorrupt`, `InvalidSchemaVersion`, `DatabaseFailed`, dll.) tersedia untuk fail-closed D-3. | **Sedang** | H3-epsilon2 | E-50 |
| F-10 | `owner_review_resolutions` tidak memuat kolom HPP tetapi tetap dipindah ke `owner_vault.db` demi isolasi peran. | **Sedang** | H3-delta..H3-epsilon2 | E-16 |
| F-11 | Urutan aman migrasi D-3: H3-delta bersifat aditif (`owner_vault.db` baru di samping `vault.db`), sedangkan penghapusan `CREATE TABLE` legacy & fail-closed `LocalDb::open` dilakukan di akhir H3-epsilon2. | **Tinggi** | H3-delta..H3-epsilon2 (D-3, D-11) | E-01..E-18 |
| F-12 | `atago-agent/src/pin_dialog.rs` tidak memiliki varian unlock Owner (`PinPromptPurpose` hanya `InitialProvision`, `UnlockCashier`, `StepUpApproval`). | **Sedang** | H3-zeta / luar H3 | E-59 |

### Masukan untuk H3-beta

1. Bagaimana kontrak idempotensi/kompensasi untuk `record_merge_quick_sku_atomic` ketika `provisional_skus` (di `vault.db`) dan `owner_review_resolutions` (di `owner_vault.db`) tidak lagi dalam satu `BEGIN IMMEDIATE`?
2. Apakah audit `resolved_by` cukup disimpan di `owner_review_resolutions` pada `owner_vault.db` mengingat `provisional_skus` tidak memiliki kolom `resolved_by`?
3. Varian `DomainError` eksisting mana (`DatabaseCorrupt` vs `InvalidSchemaVersion` vs `DatabaseFailed`) yang dipilih untuk fail-closed `LocalDb::open` bila 4 tabel Owner lama terdeteksi di `vault.db` tanpa mengubah `atago-core`?
4. Bagaimana format tepat kunci `owner_neuro_memory.db` & AEAD deferred VLM dari `DEK_owner || device_id` (D-5), dan apakah perlu versi domain string baru atau tetap?
5. Bagaimana aturan filter sadar-nilai pada vektor masuk peer (`store_verified_peer_event`) dan `server_tail` agar menolak HPP non-nol sambil tetap meloloskan event gratis yang sah (`unit_cost_minor = 0`)?
6. Apakah `server_tail` (`CatalogBase::EpochLww`) pernah ditulis ke `vault.db` di jalur kode lain yang belum dibaca pada H3-alpha?
7. Bagaimana urutan penutupan `owner_vault.db` dan `owner_neuro_memory.db` pada idle lock 120 detik (D-7) dan `downgrade_to_cashier` agar 0 sidecar (`-wal`/`-shm`/`-journal`) tersisa (D-8)?
8. Apakah `PRAGMA journal_mode` untuk `owner_vault.db` harus `DELETE` atau `WAL` dengan checkpoint-truncate sebelum tutup demi jaminan 0 sidecar (D-8)?
9. Bagaimana strategi migrasi 7 berkas uji V1 ke helper V2 di H3-epsilon1 (D-6) dan penanganan `inspect_*` (65 kemunculan / 16 berkas)?
10. Token R2 baru apa saja yang perlu ditambahkan pada H3-zeta (selain menyunting komentar `atago-ffi/src/clock.rs:20`) serta cakupan uji anti-drift token?

---

## A.10 Daftar bukti terverifikasi mesin

<!-- EVID-BEGIN -->
EVID|crates/atago-vault-sql/src/schema.rs|3|8|CREATE TABLE IF NOT EXISTS local_meta
EVID|crates/atago-vault-sql/src/schema.rs|10|16|CREATE TABLE IF NOT EXISTS local_events
EVID|crates/atago-vault-sql/src/schema.rs|24|32|CREATE TABLE IF NOT EXISTS sync_outbox
EVID|crates/atago-vault-sql/src/schema.rs|34|39|CREATE TABLE IF NOT EXISTS projection_cache
EVID|crates/atago-vault-sql/src/schema.rs|63|73|CREATE TABLE IF NOT EXISTS peer_replicated_events
EVID|crates/atago-vault-sql/src/schema.rs|97|106|CREATE TABLE IF NOT EXISTS store_roster_cache
EVID|crates/atago-vault-sql/src/schema.rs|109|116|CREATE TABLE IF NOT EXISTS peer_device_heads
EVID|crates/atago-vault-sql/src/schema.rs|119|125|CREATE TABLE IF NOT EXISTS peer_known_chain_heads
EVID|crates/atago-vault-sql/src/schema.rs|128|134|CREATE TABLE IF NOT EXISTS catalog_snapshot_blob
EVID|crates/atago-vault-sql/src/schema.rs|137|143|CREATE TABLE IF NOT EXISTS owner_snapshot_blob
EVID|crates/atago-vault-sql/src/schema.rs|146|157|CREATE TABLE IF NOT EXISTS parked_carts
EVID|crates/atago-vault-sql/src/schema.rs|165|182|CREATE TABLE IF NOT EXISTS tender_sagas
EVID|crates/atago-vault-sql/src/schema.rs|191|208|CREATE TABLE IF NOT EXISTS tenant_preset_state
EVID|crates/atago-vault-sql/src/schema.rs|212|226|CREATE TABLE IF NOT EXISTS provisional_skus
EVID|crates/atago-vault-sql/src/schema.rs|256|268|CREATE TABLE IF NOT EXISTS onboarding_steps
EVID|crates/atago-vault-sql/src/schema.rs|288|298|CREATE TABLE IF NOT EXISTS owner_review_resolutions
EVID|crates/atago-vault-sql/src/schema.rs|318|329|CREATE TABLE IF NOT EXISTS owner_margin_policies
EVID|crates/atago-vault-sql/src/schema.rs|332|352|CREATE TABLE IF NOT EXISTS owner_audit_queue
EVID|crates/atago-neuro-memory/src/sqlcipher_store.rs|32|38|CREATE TABLE IF NOT EXISTS neuro_meta
EVID|crates/atago-neuro-memory/src/sqlcipher_store.rs|37|46|CREATE TABLE IF NOT EXISTS cashier_alias_edges
EVID|crates/atago-neuro-memory/src/sqlcipher_store.rs|46|57|CREATE TABLE IF NOT EXISTS cashier_dag_rules
EVID|crates/atago-neuro-memory/src/sqlcipher_store.rs|60|65|CREATE TABLE IF NOT EXISTS neuro_meta
EVID|crates/atago-neuro-memory/src/sqlcipher_store.rs|64|73|CREATE TABLE IF NOT EXISTS owner_alias_edges
EVID|crates/atago-neuro-memory/src/sqlcipher_store.rs|73|87|CREATE TABLE IF NOT EXISTS owner_supplier_priors
EVID|crates/atago-neuro-memory/src/sqlcipher_store.rs|87|98|CREATE TABLE IF NOT EXISTS owner_dag_rules
EVID|crates/atago-neuro-memory/src/sqlcipher_store.rs|98|110|CREATE TABLE IF NOT EXISTS owner_deferred_vlm_inbox
EVID|crates/atago-neuro-memory/src/sqlcipher_store.rs|110|118|CREATE TABLE IF NOT EXISTS owner_supplier_receipts
EVID|crates/atago-neuro-memory/src/sqlcipher_store.rs|118|129|CREATE TABLE IF NOT EXISTS owner_supplier_price_history
EVID|crates/atago-neuro-memory/src/sqlcipher_store.rs|131|140|CREATE TABLE IF NOT EXISTS owner_supplier_bonus_guards
EVID|crates/atago-vault-sql/src/lib.rs|125|129|build_pragma_key
EVID|crates/atago-vault-sql/src/vacuum.rs|96|105|enforce_memory_temp_store
EVID|crates/atago-vault-sql/src/vacuum.rs|114|127|prepare_new_file_auto_vacuum
EVID|crates/atago-neuro-memory/src/sqlcipher_store.rs|190|196|PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;
EVID|crates/atago-client-engine/src/engine_core/vault_v2_session.rs|154|160|dek_owner: Option<Zeroizing<[u8; VAULT_DEK_LEN]>>
EVID|crates/atago-client-engine/src/engine_core.rs|270|276|owner_dek_page: Option<SharedLockedKeyPage<DynSecretMemoryLocker>>
EVID|crates/atago-client-engine/src/engine_core/vault_v2_session.rs|297|304|populate_owner_dek_page
EVID|crates/atago-client-engine/src/engine_core/vault_v2_session.rs|139|146|fn lock_on_shift_change
EVID|crates/atago-client-engine/src/engine_core/neuro_host.rs|25|29|NEURO_STORE_KEY_DOMAIN
EVID|crates/atago-client-engine/src/engine_core/neuro_host.rs|353|362|derive_neuro_store_master_key
EVID|crates/atago-client-engine/src/engine_core/neuro_host.rs|364|373|derive_deferred_vlm_aead_key
EVID|crates/atago-client-engine/src/engine_core.rs|2778|2796|fn encode_catalog_upsert_body
EVID|crates/atago-client-engine/src/engine_core.rs|2813|2830|fn encode_catalog_price_body
EVID|crates/atago-core/src/catalog_lww.rs|27|32|KEY_COST_PRICE_MINOR
EVID|crates/atago-core/src/stock_movement_common.rs|448|462|unit_cost_minor: 0
EVID|crates/atago-vault-sql/src/peer_store.rs|255|262|fn store_verified_peer_event
EVID|crates/atago-vault-sql/src/lan_bucket_rows.rs|23|35|SQL_WINDOW_ROWS
EVID|crates/atago-client-engine/src/engine_core.rs|1558|1568|CatalogBase::EpochLww
EVID|crates/atago-core/src/epoch_checkpoint.rs|311|316|pub cost_price_minor: Option<i64>
EVID|crates/atago-client-engine/src/engine_core/neuro_draft_flows.rs|338|355|collect_owner_cost_entries
EVID|crates/atago-core/src/error.rs|58|66|DatabaseCorrupt
EVID|crates/atago-vault-sql/tests/fase12b5_alpha_local_tables.rs|52|69|owner_review_resolutions
EVID|crates/atago-client-engine/src/engine_core.rs|1493|1508|handle_downgrade_to_cashier
EVID|crates/atago-core/src/constants.rs|143|147|IDLE_LOCK_TIMEOUT_SECS: u64 = 300
EVID|crates/atago-client-engine/src/engine_core/vault_v2_unlock.rs|208|213|V2IdleTracker::unlocked
EVID|crates/atago-client-engine/src/engine_core.rs|2315|2335|fn clear_ram_session
EVID|crates/atago-client-engine/src/engine_core/neuro_host.rs|119|135|purge_neuro_store_files_safely
EVID|crates/atago-vault-store/src/wipe.rs|20|25|pub fn reconcile_wipe
EVID|crates/atago-ffi/src/clock.rs|18|22|DEK_owner
EVID|crates/atago-agent/src/pin_dialog.rs|28|34|pub enum PinPromptPurpose
EVID|crates/atago-core/tests/fase12b5_alpha_r2_guard.rs|11|19|owner_review_resolutions
EVID|crates/atago-core/tests/fase12b5_beta_r2_guard.rs|12|22|owner_margin_policies
EVID|crates/atago-core/tests/fase12b5_beta_r2_guard.rs|54|66|fn scan_boundary_crates
EVID|crates/atago-vault-sql/src/guarded/onboarding_impl.rs|205|220|record_merge_quick_sku_atomic
<!-- EVID-END -->

---

## A.11 Batas bukti & TIDAK DIBACA

Daftar berkas/bagian yang tidak sempat dibaca penuh pada irisan H3-alpha ini (**TIDAK DIBACA**):

1. `crates/atago-vault-sql/src/snapshot.rs` — definisi struct biner `OwnerCostRecord` / serialisasi `rkyv` di balik `owner_snapshot_blob`.
2. `crates/atago-vault-sql/src/peer_store.rs` — isi lengkap fungsi `store_peer_event_with_clock` dan `store_verified_peer_event` (apakah ada validasi isi CBOR selain tanda tangan/clock).
3. `crates/atago-client-engine/src/engine_core.rs` (`handle_load_epoch_lww` dan pemrosesan `server_tail` sesudah `:1566`/`:2195`) — apakah `server_tail` dipersistenkan ke `vault.db` atau hanya berada di RAM.
4. `crates/atago-vault-sql/tests/fase10a_lww_cache.rs` baris `86-705` — detail assertion `strict_zero_hpp_in_sqlcipher`.
5. Payload CBOR runtime dari `parked_carts.payload_cbor` dan `tender_sagas.payload_cbor` (hanya skema tabel yang diperiksa).
6. Seluruh 7 berkas uji V1 pada baris pemanggilan `UnlockOwnerVault(` (hanya dihitung dan dipetakan lokasinya oleh V-8).

Perintah baca-saja tambahan yang masih dibutuhkan pada H3-beta (pakai `git grep` / `sed -n`, bukan `rg`):
- `sed -n '1,80p' crates/atago-vault-sql/src/snapshot.rs`
- `sed -n '180,290p' crates/atago-vault-sql/src/peer_store.rs`
- `sed -n '1555,1578p;2175,2210p' crates/atago-client-engine/src/engine_core.rs`
- `git grep -nE 'server_tail|EpochLww' -- crates/atago-vault-sql/src crates/atago-client-engine/src`

Pernyataan jujur: irisan **H3-alpha** ini adalah **0 kode Rust** (hanya satu berkas dokumentasi inventaris baru di repo). Tidak ada perubahan pada `crates/`, `scripts/`, `Cargo.*`, `deny.toml`, `db/`, `docs/adr/`, `ROADMAP.md`, `CLAUDE.md`, `docs/SAD-*.md`, atau `docs/rfc/party-pii-*.md`.
