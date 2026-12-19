# Lampiran A: Inventaris Fakta PII, Teks Bebas, dan Jalur Samping (`party-pii-sidechannel-v1-annex-a-inventory`)

> **Status:** Inventaris fakta (`H2-α`, `ADR-0176` Rev. 3, `ROADMAP.md` baris `H2`).
> **Sifat dokumen:** Fakta saja; tidak memuat rekomendasi desain maupun keputusan arsitektur (keputusan desain merupakan cakupan irisan `H2-β`).
> **Baseline:** commit `203dc7e` (`main`).
> **Tanggal:** 2026-12-19.

---

## A.0 Ruang Lingkup, Perintah Grep, & Batas Bukti

Dokumen ini menginventarisasi:

1. Seluruh konstanta kunci-wire `KEY_*` dan `EXT_NS_*` non-uji di `crates/atago-core/src` (A.1) beserta kandidat literal string inline pada pemetaan CBOR non-uji.
2. Calon pelanggaran terhadap aturan `SAD-v0.5.1.md §8.4` (`TEXT_FREE`, `TEXT_ACCOUNT`, dan `HASH32` tanpa kunci) (A.2).
3. Jalur penyimpanan dan transmisi non-ledger yang berpotensi membawa identitas atau teks bebas (A.3).
4. Status verifikasi atas klaim kunci dari prompt/spesifikasi (`P-1`, `P-2`, `V-5`, `D3d`, asal `customer_id`/`display_name`, keberadaan tabel/berkas `ADR-0176`) (A.4).
5. Temuan spesifikasi `12B-5γ` terkait nama/telepon pelanggan (A.5).
6. Daftar `TIDAK DIBACA` / `TIDAK DITEMUKAN` (A.6).

**Perintah / pola grep utama yang dijalankan pada sesi ini:**

- `git status --short && git log --oneline -n 3` (pohon bersih, `HEAD = 203dc7e`).
- `git grep -nE "MAX_PPOB_TARGET_RAW_BYTES|compute_ppob_target_hash|target_hash" -- crates/atago-core/src/ppob_common.rs crates/atago-core/src/ppob_sale.rs`
- `git grep -nE "KEY_NOTE|MAX_.*NOTE_BYTES|validate_optional_note|validate_required_text|validate_optional_text" -- crates/atago-core/src`
- `git grep -nE "KEY_ORDER_LABEL|KEY_REASON" -- crates/atago-core/src`
- `git grep -n "quick_sku_create" -- crates docs`
- `git grep -n "MAX_PARKED_CART_LABEL_BYTES" -- crates`
- `git grep -n "note" -- crates/atago-core/src/checkpoint_12b2_flow_rows.rs crates/atago-core/src/checkpoint_12b3_append_rows.rs`
- `git grep -n "display_name" -- crates`
- `git grep -n "customer_id" -- crates/atago-client-engine/src`
- `git grep -nE "fresh_uuid_bytes|CustomerSummary|display_name" -- crates/atago-client-engine/src`
- `git grep -niE "secure_delete|journal_mode|wal_checkpoint|temp_store|auto_vacuum|cipher_" -- crates`
- `git grep -nE "PRAGMA" -- crates/atago-vault-sql/src crates/atago-neuro-memory/src`
- `git grep -nE "tracing::|log::|println!|eprintln!|dbg!" -- crates ':!**/tests/**'`
- `git grep -nE "tenant_party_pii|local_party_pii|owner_vault\.db|owner_vault" -- crates db`
- `git grep -nE "CREATE TABLE (IF NOT EXISTS )?(atago\.)?(ppob_intents|ppob_transactions|digital_payment_intents|tenant_ai_dedup_cache)" -- db/migrations`
- `git grep -nE "pub (const|crate) KEY_|const KEY_" -- crates/atago-core/src`
- `git grep -nE "ALLOWED_.*KEYS|fields\.push\(|CborValue::Map\(" -- crates/atago-core/src`
- `git grep -nE "pub const MAX_.*_BYTES|const MAX_.*_BYTES" -- crates/atago-core/src`

**Batas bukti:**

- `rg` tidak diperlukan; seluruh pencarian memakai `git grep` / `grep` dan pembacaan langsung berkas.
- Tabel A.1 mencatat definisi `KEY_*` dan `EXT_NS_*` pada kode non-uji `crates/atago-core/src` (292 baris definisi). Kunci literal inline di luar konstanta ditemukan pada `crates/atago-core/src/tender_saga_takeover.rs:228-314` (pembuatan `bill_snapshot_digest`, termasuk `"order_label"` baris 290 dan `"customer_id"` baris 314) serta pada `crates/atago-core/src/checkpoint_12b2_flow_rows.rs:47-55` dan `crates/atago-core/src/checkpoint_12b3_append_rows.rs:217,239,271` (`"note"`).
- Pengamatan lapangan perangkat fisik, isi runtime SQLCipher/PG18 produksi, dan audit hukum UU PDP berada di luar cakupan sesi ini.

---

## A.1 Tabel Field Kunci-Wire (`crates/atago-core/src`)

Jumlah baris per kelas: `CODE`=36, `HASH32`=4, `ID16`=73, `NUM`=105, `STRUCT`=36, `TEXT_ACCOUNT`=5, `TEXT_FREE`=7, `TEXT_ITEM`=4, `TEXT_REF`=22, `UNKNOWN`=0 (total 292 baris).

| Berkas | Konstanta | Kunci wire | Kelas | Bukti |
| --- | --- | --- | --- | --- |
| `crates/atago-core/src/ap_settlement.rs` | `KEY_SETTLEMENT_ID` | `settlement_id` | ID16 | crates/atago-core/src/ap_settlement.rs:25 (UUID/ULID 16 byte) |
| `crates/atago-core/src/ap_settlement.rs` | `KEY_SUPPLIER_ID` | `supplier_id` | ID16 | crates/atago-core/src/ap_settlement.rs:26 (UUID/ULID 16 byte) |
| `crates/atago-core/src/ap_settlement.rs` | `KEY_LIABILITY_TYPE` | `liability_type` | CODE | crates/atago-core/src/ap_settlement.rs:27 (enum/kode tertutup) |
| `crates/atago-core/src/ap_settlement.rs` | `KEY_PAID_MINOR` | `paid_minor` | NUM | crates/atago-core/src/ap_settlement.rs:28 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/ar_ap_adjustment.rs` | `KEY_ADJUSTMENT_ID` | `adjustment_id` | ID16 | crates/atago-core/src/ar_ap_adjustment.rs:25 (UUID/ULID 16 byte) |
| `crates/atago-core/src/ar_ap_adjustment.rs` | `KEY_PARTY_TYPE` | `party_type` | CODE | crates/atago-core/src/ar_ap_adjustment.rs:26 (enum/kode tertutup) |
| `crates/atago-core/src/ar_ap_adjustment.rs` | `KEY_PARTY_ID` | `party_id` | ID16 | crates/atago-core/src/ar_ap_adjustment.rs:27 (UUID/ULID 16 byte) |
| `crates/atago-core/src/ar_credit_common.rs` | `KEY_CUSTOMER_ID` | `customer_id` | ID16 | crates/atago-core/src/ar_credit_common.rs:31 (UUID/ULID 16 byte) |
| `crates/atago-core/src/ar_credit_common.rs` | `KEY_LOCATION_ID` | `location_id` | ID16 | crates/atago-core/src/ar_credit_common.rs:32 (UUID/ULID 16 byte) |
| `crates/atago-core/src/ar_credit_common.rs` | `KEY_METHOD_CODE` | `method_code` | CODE | crates/atago-core/src/ar_credit_common.rs:33 (enum/kode tertutup) |
| `crates/atago-core/src/ar_credit_common.rs` | `KEY_NOTE` | `note` | TEXT_FREE | crates/atago-core/src/ar_credit_common.rs:34 (teks bebas (maks 256 byte, tanpa karakter kontrol)) |
| `crates/atago-core/src/catalog_lww.rs` | `KEY_ITEM_ID` | `item_id` | ID16 | crates/atago-core/src/catalog_lww.rs:25 (UUID/ULID 16 byte) |
| `crates/atago-core/src/catalog_lww.rs` | `KEY_SKU` | `sku` | TEXT_REF | crates/atago-core/src/catalog_lww.rs:26 (referensi eksternal/SKU/barcode/batch/serial/kode bisnis) |
| `crates/atago-core/src/catalog_lww.rs` | `KEY_ITEM_NAME` | `item_name` | TEXT_ITEM | crates/atago-core/src/catalog_lww.rs:27 (nama barang (MAX_CATALOG_ITEM_NAME_BYTES = 256)) |
| `crates/atago-core/src/catalog_lww.rs` | `KEY_SELLING_PRICE_MINOR` | `selling_price_minor` | NUM | crates/atago-core/src/catalog_lww.rs:28 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/catalog_lww.rs` | `KEY_COST_PRICE_MINOR` | `cost_price_minor` | NUM | crates/atago-core/src/catalog_lww.rs:29 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/catalog_lww.rs` | `KEY_PAYOUT_MINOR` | `payout_minor` | NUM | crates/atago-core/src/catalog_lww.rs:30 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/catalog_lww.rs` | `KEY_IS_ACTIVE` | `is_active` | NUM | crates/atago-core/src/catalog_lww.rs:31 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_ITEM_ID` | `item_id` | ID16 | crates/atago-core/src/catalog_uom_upsert.rs:43 (UUID/ULID 16 byte) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_BASE_UOM_CODE` | `base_uom_code` | CODE | crates/atago-core/src/catalog_uom_upsert.rs:44 (enum/kode tertutup) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_LOCATION_ID` | `location_id` | ID16 | crates/atago-core/src/catalog_uom_upsert.rs:45 (UUID/ULID 16 byte) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_PARENT_PRODUCT_ID` | `parent_product_id` | ID16 | crates/atago-core/src/catalog_uom_upsert.rs:46 (UUID/ULID 16 byte) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_VARIANT_ATTRIBUTES` | `variant_attributes` | TEXT_ITEM | crates/atago-core/src/catalog_uom_upsert.rs:47 (map atribut varian (kunci <=64, nilai <=128 byte)) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_ALLOW_OPEN_PRICE` | `allow_open_price` | NUM | crates/atago-core/src/catalog_uom_upsert.rs:48 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_MIN_UNIT_PRICE_MINOR` | `min_unit_price_minor` | NUM | crates/atago-core/src/catalog_uom_upsert.rs:49 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_TRACK_INVENTORY` | `track_inventory` | NUM | crates/atago-core/src/catalog_uom_upsert.rs:50 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_IS_CONSIGNMENT` | `is_consignment` | NUM | crates/atago-core/src/catalog_uom_upsert.rs:51 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_REQUIRE_SERIAL` | `require_serial` | NUM | crates/atago-core/src/catalog_uom_upsert.rs:52 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_TAX_MODE` | `tax_mode` | CODE | crates/atago-core/src/catalog_uom_upsert.rs:53 (enum/kode tertutup) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_TAX_BPS` | `tax_bps` | NUM | crates/atago-core/src/catalog_uom_upsert.rs:54 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_UOM_OPTIONS` | `uom_options` | STRUCT | crates/atago-core/src/catalog_uom_upsert.rs:55 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_CONTAINER_POLICY` | `container_policy` | STRUCT | crates/atago-core/src/catalog_uom_upsert.rs:56 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_UOM_CODE` | `uom_code` | CODE | crates/atago-core/src/catalog_uom_upsert.rs:59 (enum/kode tertutup) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_BARCODE` | `barcode` | TEXT_REF | crates/atago-core/src/catalog_uom_upsert.rs:60 (referensi eksternal/SKU/barcode/batch/serial/kode bisnis) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_BASE_UNITS_PER_UNIT_SCALED` | `base_units_per_unit_scaled` | NUM | crates/atago-core/src/catalog_uom_upsert.rs:61 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_IS_FRACTIONAL` | `is_fractional` | NUM | crates/atago-core/src/catalog_uom_upsert.rs:62 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_MIN_STEP_SCALED` | `min_step_scaled` | NUM | crates/atago-core/src/catalog_uom_upsert.rs:63 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_UNIT_PRICE_MINOR` | `unit_price_minor` | NUM | crates/atago-core/src/catalog_uom_upsert.rs:64 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_AUTO_UNPACK` | `auto_unpack` | NUM | crates/atago-core/src/catalog_uom_upsert.rs:65 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_PRICE_TIERS` | `price_tiers` | STRUCT | crates/atago-core/src/catalog_uom_upsert.rs:66 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_CUSTOMER_TIER_CODE` | `customer_tier_code` | TEXT_REF | crates/atago-core/src/catalog_uom_upsert.rs:69 (referensi eksternal/SKU/barcode/batch/serial/kode bisnis) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_MIN_QTY_SCALED` | `min_qty_scaled` | NUM | crates/atago-core/src/catalog_uom_upsert.rs:70 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_IS_RETURNABLE` | `is_returnable` | NUM | crates/atago-core/src/catalog_uom_upsert.rs:73 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_DEPOSIT_MINOR` | `deposit_minor` | NUM | crates/atago-core/src/catalog_uom_upsert.rs:74 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/catalog_uom_upsert.rs` | `KEY_SALE_PRICE_MINOR` | `sale_price_minor` | NUM | crates/atago-core/src/catalog_uom_upsert.rs:75 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/constants.rs` | `KEY_SCHEMA` | `schema` | NUM | crates/atago-core/src/constants.rs:44 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/constants.rs` | `KEY_TYPE` | `type` | CODE | crates/atago-core/src/constants.rs:45 (enum/kode tertutup) |
| `crates/atago-core/src/constants.rs` | `KEY_BODY` | `body` | STRUCT | crates/atago-core/src/constants.rs:46 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/constants.rs` | `KEY_ACTOR_ID` | `actor_id` | ID16 | crates/atago-core/src/constants.rs:47 (UUID/ULID 16 byte) |
| `crates/atago-core/src/constants.rs` | `KEY_RELEASE_ID` | `release_id` | ID16 | crates/atago-core/src/constants.rs:93 (UUID/ULID 16 byte) |
| `crates/atago-core/src/constants.rs` | `KEY_ISSUED_AT` | `issued_at` | NUM | crates/atago-core/src/constants.rs:94 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/constants.rs` | `KEY_EVENT_IDS` | `event_ids` | STRUCT | crates/atago-core/src/constants.rs:95 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/constants.rs` | `KEY_ENTRIES` | `entries` | STRUCT | crates/atago-core/src/constants.rs:101 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/constants.rs` | `KEY_ENTRY_ID` | `entry_id` | ID16 | crates/atago-core/src/constants.rs:103 (UUID/ULID 16 byte) |
| `crates/atago-core/src/constants.rs` | `KEY_ACCOUNT_CODE` | `account_code` | CODE | crates/atago-core/src/constants.rs:104 (enum/kode tertutup) |
| `crates/atago-core/src/constants.rs` | `KEY_DIRECTION` | `direction` | CODE | crates/atago-core/src/constants.rs:105 (enum/kode tertutup) |
| `crates/atago-core/src/constants.rs` | `KEY_AMOUNT_MINOR` | `amount_minor` | NUM | crates/atago-core/src/constants.rs:106 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/constants.rs` | `KEY_TENANT_ID` | `tenant_id` | ID16 | crates/atago-core/src/constants.rs:127 (UUID/ULID 16 byte) |
| `crates/atago-core/src/constants.rs` | `KEY_ACTIONS` | `actions` | STRUCT | crates/atago-core/src/constants.rs:128 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/constants.rs` | `KEY_NOT_BEFORE` | `not_before` | NUM | crates/atago-core/src/constants.rs:129 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/constants.rs` | `KEY_NOT_AFTER` | `not_after` | NUM | crates/atago-core/src/constants.rs:130 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/constants.rs` | `KEY_REVERSAL_OF` | `reversal_of` | ID16 | crates/atago-core/src/constants.rs:141 (UUID/ULID 16 byte) |
| `crates/atago-core/src/constants.rs` | `KEY_EVENT_ID` | `event_id` | ID16 | crates/atago-core/src/constants.rs:213 (UUID/ULID 16 byte) |
| `crates/atago-core/src/constants.rs` | `KEY_DEVICE_ID` | `device_id` | ID16 | crates/atago-core/src/constants.rs:214 (UUID/ULID 16 byte) |
| `crates/atago-core/src/constants.rs` | `KEY_DEVICE_PREV_HASH` | `device_prev_hash` | HASH32 | crates/atago-core/src/constants.rs:215 (digest 32 byte kepala rantai perangkat) |
| `crates/atago-core/src/constants.rs` | `KEY_OCCURRED_AT` | `occurred_at` | NUM | crates/atago-core/src/constants.rs:216 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/constants.rs` | `KEY_PAYLOAD` | `payload` | STRUCT | crates/atago-core/src/constants.rs:217 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/constants.rs` | `KEY_SIG_ED25519` | `sig_ed25519` | STRUCT | crates/atago-core/src/constants.rs:218 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/constants.rs` | `KEY_SIG_MLDSA65` | `sig_mldsa65` | STRUCT | crates/atago-core/src/constants.rs:219 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/constants.rs` | `KEY_SIG_ACTOR_ED25519` | `sig_actor_ed25519` | STRUCT | crates/atago-core/src/constants.rs:220 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/constants.rs` | `KEY_SIG_APPROVER_ED25519` | `sig_approver_ed25519` | STRUCT | crates/atago-core/src/constants.rs:221 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/constants.rs` | `KEY_APPROVER_ACTOR_ID` | `approver_actor_id` | ID16 | crates/atago-core/src/constants.rs:222 (UUID/ULID 16 byte) |
| `crates/atago-core/src/constants.rs` | `KEY_DISMISS_ID` | `dismiss_id` | ID16 | crates/atago-core/src/constants.rs:259 (UUID/ULID 16 byte) |
| `crates/atago-core/src/constants.rs` | `KEY_REASON` | `reason` | TEXT_FREE | crates/atago-core/src/constants.rs:260 (teks bebas (dipakai quarantine_release.rs, maks 64 byte untuk dismiss)) |
| `crates/atago-core/src/constants.rs` | `KEY_EXT` | `ext` | STRUCT | crates/atago-core/src/constants.rs:289 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/constants.rs` | `EXT_NS_INVENTORY` | `inventory` | STRUCT | crates/atago-core/src/constants.rs:291 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/constants.rs` | `EXT_NS_STEP_UP` | `step_up` | STRUCT | crates/atago-core/src/constants.rs:293 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/constants.rs` | `EXT_NS_CONTAINER` | `container` | STRUCT | crates/atago-core/src/constants.rs:294 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/constants.rs` | `KEY_REASON_CODE` | `reason_code` | CODE | crates/atago-core/src/constants.rs:302 (enum/kode tertutup) |
| `crates/atago-core/src/constants.rs` | `KEY_THRESHOLD_VALUE` | `threshold_value` | NUM | crates/atago-core/src/constants.rs:303 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/constants.rs` | `KEY_OBSERVED_VALUE` | `observed_value` | NUM | crates/atago-core/src/constants.rs:304 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/constants.rs` | `EXT_NS_SHIFT_CASH` | `shift_cash` | STRUCT | crates/atago-core/src/constants.rs:307 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/constants.rs` | `EXT_NS_SEMBAKO_PACK` | `sembako_pack` | STRUCT | crates/atago-core/src/constants.rs:310 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/constants.rs` | `EXT_NS_RETURNS` | `returns` | STRUCT | crates/atago-core/src/constants.rs:314 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/constants.rs` | `EXT_NS_AR_CREDIT` | `ar_credit` | STRUCT | crates/atago-core/src/constants.rs:317 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/container_common.rs` | `KEY_LOCATION_ID` | `location_id` | ID16 | crates/atago-core/src/container_common.rs:26 (UUID/ULID 16 byte) |
| `crates/atago-core/src/container_common.rs` | `KEY_CUSTOMER_ID` | `customer_id` | ID16 | crates/atago-core/src/container_common.rs:27 (UUID/ULID 16 byte) |
| `crates/atago-core/src/container_common.rs` | `KEY_SUPPLIER_ID` | `supplier_id` | ID16 | crates/atago-core/src/container_common.rs:28 (UUID/ULID 16 byte) |
| `crates/atago-core/src/container_common.rs` | `KEY_SUPPLIER_REF` | `supplier_ref` | TEXT_REF | crates/atago-core/src/container_common.rs:29 (referensi eksternal/SKU/barcode/batch/serial/kode bisnis) |
| `crates/atago-core/src/container_common.rs` | `KEY_METHOD_CODE` | `method_code` | CODE | crates/atago-core/src/container_common.rs:30 (enum/kode tertutup) |
| `crates/atago-core/src/container_common.rs` | `KEY_NOTE` | `note` | TEXT_FREE | crates/atago-core/src/container_common.rs:31 (teks bebas (maks 256 byte, tanpa karakter kontrol)) |
| `crates/atago-core/src/container_common.rs` | `KEY_CONTAINERS` | `containers` | STRUCT | crates/atago-core/src/container_common.rs:32 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/container_common.rs` | `KEY_CONTAINER_ITEM_ID` | `container_item_id` | ID16 | crates/atago-core/src/container_common.rs:33 (UUID/ULID 16 byte) |
| `crates/atago-core/src/container_common.rs` | `KEY_EMPTY_RETURNED_QTY_SCALED` | `empty_returned_qty_scaled` | NUM | crates/atago-core/src/container_common.rs:34 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/container_deposit_refund.rs` | `KEY_REFUND_ID` | `refund_id` | ID16 | crates/atago-core/src/container_deposit_refund.rs:30 (UUID/ULID 16 byte) |
| `crates/atago-core/src/container_deposit_refund.rs` | `KEY_REFUND_MINOR` | `refund_minor` | NUM | crates/atago-core/src/container_deposit_refund.rs:31 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/container_loan_return.rs` | `KEY_RETURN_ID` | `return_id` | ID16 | crates/atago-core/src/container_loan_return.rs:21 (UUID/ULID 16 byte) |
| `crates/atago-core/src/customer_credit_policy_upsert.rs` | `KEY_PRICE_TIER_CODE` | `price_tier_code` | TEXT_REF | crates/atago-core/src/customer_credit_policy_upsert.rs:21 (referensi eksternal/SKU/barcode/batch/serial/kode bisnis) |
| `crates/atago-core/src/customer_credit_policy_upsert.rs` | `KEY_CREDIT_LIMIT_MINOR` | `credit_limit_minor` | NUM | crates/atago-core/src/customer_credit_policy_upsert.rs:22 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/customer_credit_policy_upsert.rs` | `KEY_WARNING_THRESHOLD_BPS` | `warning_threshold_bps` | NUM | crates/atago-core/src/customer_credit_policy_upsert.rs:23 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/customer_credit_policy_upsert.rs` | `KEY_MAX_CONTAINER_LOAN_SCALED` | `max_container_loan_scaled` | NUM | crates/atago-core/src/customer_credit_policy_upsert.rs:24 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/customer_credit_policy_upsert.rs` | `KEY_CREDIT_STATUS` | `credit_status` | CODE | crates/atago-core/src/customer_credit_policy_upsert.rs:25 (enum/kode tertutup) |
| `crates/atago-core/src/daily_close.rs` | `KEY_BUSINESS_DATE_UTC` | `business_date_utc` | NUM | crates/atago-core/src/daily_close.rs:23 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/daily_close.rs` | `KEY_CLOSED_SHIFT_IDS` | `closed_shift_ids` | STRUCT | crates/atago-core/src/daily_close.rs:24 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/daily_close.rs` | `KEY_TOTAL_NET_SALES_MINOR` | `total_net_sales_minor` | NUM | crates/atago-core/src/daily_close.rs:25 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/debt_settlement.rs` | `KEY_ALLOCATION_MODE` | `allocation_mode` | CODE | crates/atago-core/src/debt_settlement.rs:27 (enum/kode tertutup) |
| `crates/atago-core/src/debt_settlement.rs` | `KEY_ALLOW_ADVANCE_CREDIT` | `allow_advance_credit` | NUM | crates/atago-core/src/debt_settlement.rs:28 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/debt_settlement.rs` | `KEY_PAID_MINOR` | `paid_minor` | NUM | crates/atago-core/src/debt_settlement.rs:29 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/debt_settlement.rs` | `KEY_SPECIFIC_INVOICES` | `specific_invoices` | STRUCT | crates/atago-core/src/debt_settlement.rs:30 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/debt_settlement.rs` | `KEY_SALE_EVENT_ID` | `sale_event_id` | ID16 | crates/atago-core/src/debt_settlement.rs:31 (UUID/ULID 16 byte) |
| `crates/atago-core/src/debt_settlement.rs` | `KEY_ALLOCATED_MINOR` | `allocated_minor` | NUM | crates/atago-core/src/debt_settlement.rs:32 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/digital_payment_common.rs` | `EXT_NS_DIGITAL_PAYMENT` | `digital_payment` | STRUCT | crates/atago-core/src/digital_payment_common.rs:23 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/digital_payment_common.rs` | `KEY_LOCATION_ID` | `location_id` | ID16 | crates/atago-core/src/digital_payment_common.rs:29 (UUID/ULID 16 byte) |
| `crates/atago-core/src/digital_payment_common.rs` | `KEY_CLEARING_CHANNEL` | `clearing_channel` | CODE | crates/atago-core/src/digital_payment_common.rs:30 (enum/kode tertutup) |
| `crates/atago-core/src/digital_payment_common.rs` | `KEY_SETTLEMENT_BANK_ACCOUNT` | `settlement_bank_account` | TEXT_ACCOUNT | crates/atago-core/src/digital_payment_common.rs:31 (read_choice(SettlementBankAccount::ALLOWED); diberi kelas lebih berisiko) |
| `crates/atago-core/src/digital_payment_common.rs` | `KEY_SETTLEMENT_MODE` | `settlement_mode` | CODE | crates/atago-core/src/digital_payment_common.rs:32 (enum/kode tertutup) |
| `crates/atago-core/src/digital_payment_common.rs` | `KEY_EXTERNAL_REF` | `external_ref` | TEXT_REF | crates/atago-core/src/digital_payment_common.rs:33 (referensi eksternal/SKU/barcode/batch/serial/kode bisnis) |
| `crates/atago-core/src/digital_payment_common.rs` | `KEY_GROSS_MINOR` | `gross_minor` | NUM | crates/atago-core/src/digital_payment_common.rs:34 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/digital_payment_common.rs` | `KEY_MDR_FEE_MINOR` | `mdr_fee_minor` | NUM | crates/atago-core/src/digital_payment_common.rs:35 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/digital_payment_common.rs` | `KEY_NET_SETTLED_MINOR` | `net_settled_minor` | NUM | crates/atago-core/src/digital_payment_common.rs:36 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/digital_payment_common.rs` | `KEY_INTENT_ID` | `intent_id` | ID16 | crates/atago-core/src/digital_payment_common.rs:37 (UUID/ULID 16 byte) |
| `crates/atago-core/src/digital_payment_common.rs` | `KEY_NOTE` | `note` | TEXT_FREE | crates/atago-core/src/digital_payment_common.rs:38 (teks bebas (maks 256 byte, tanpa karakter kontrol)) |
| `crates/atago-core/src/equity_movement.rs` | `KEY_MOVEMENT_ID` | `movement_id` | ID16 | crates/atago-core/src/equity_movement.rs:24 (UUID/ULID 16 byte) |
| `crates/atago-core/src/equity_movement.rs` | `KEY_DIRECTION` | `direction` | CODE | crates/atago-core/src/equity_movement.rs:25 (enum/kode tertutup) |
| `crates/atago-core/src/equity_movement.rs` | `KEY_ACCOUNT_CODE` | `account_code` | CODE | crates/atago-core/src/equity_movement.rs:26 (enum/kode tertutup) |
| `crates/atago-core/src/item_bom_upsert.rs` | `KEY_PARENT_ITEM_ID` | `parent_item_id` | ID16 | crates/atago-core/src/item_bom_upsert.rs:23 (UUID/ULID 16 byte) |
| `crates/atago-core/src/item_bom_upsert.rs` | `KEY_COMPONENTS` | `components` | STRUCT | crates/atago-core/src/item_bom_upsert.rs:24 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/item_bom_upsert.rs` | `KEY_COMPONENT_ITEM_ID` | `component_item_id` | ID16 | crates/atago-core/src/item_bom_upsert.rs:25 (UUID/ULID 16 byte) |
| `crates/atago-core/src/item_bom_upsert.rs` | `KEY_COMPONENT_BASE_QTY_SCALED` | `component_base_qty_scaled` | NUM | crates/atago-core/src/item_bom_upsert.rs:26 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/location_upsert.rs` | `KEY_LOCATION_ID` | `location_id` | ID16 | crates/atago-core/src/location_upsert.rs:28 (UUID/ULID 16 byte) |
| `crates/atago-core/src/location_upsert.rs` | `KEY_LOCATION_CODE` | `location_code` | TEXT_REF | crates/atago-core/src/location_upsert.rs:29 (referensi eksternal/SKU/barcode/batch/serial/kode bisnis) |
| `crates/atago-core/src/location_upsert.rs` | `KEY_LOCATION_NAME` | `location_name` | TEXT_ITEM | crates/atago-core/src/location_upsert.rs:30 (nama lokasi/cabang (MAX_LOCATION_NAME_BYTES = 256)) |
| `crates/atago-core/src/location_upsert.rs` | `KEY_LOCATION_TYPE` | `location_type` | CODE | crates/atago-core/src/location_upsert.rs:31 (enum/kode tertutup) |
| `crates/atago-core/src/location_upsert.rs` | `KEY_IS_ACTIVE` | `is_active` | NUM | crates/atago-core/src/location_upsert.rs:32 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/location_upsert.rs` | `KEY_DEFAULT_TAX_MODE` | `default_tax_mode` | CODE | crates/atago-core/src/location_upsert.rs:33 (enum/kode tertutup) |
| `crates/atago-core/src/location_upsert.rs` | `KEY_DEFAULT_TAX_BPS` | `default_tax_bps` | NUM | crates/atago-core/src/location_upsert.rs:34 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/pos_m1.rs` | `KEY_ITEMS` | `items` | STRUCT | crates/atago-core/src/pos_m1.rs:38 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/pos_m1.rs` | `KEY_TOTAL_MINOR` | `total_minor` | NUM | crates/atago-core/src/pos_m1.rs:40 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/pos_m1.rs` | `KEY_ITEM_ID` | `item_id` | ID16 | crates/atago-core/src/pos_m1.rs:42 (UUID/ULID 16 byte) |
| `crates/atago-core/src/pos_m1.rs` | `KEY_QTY_SCALED` | `qty_scaled` | NUM | crates/atago-core/src/pos_m1.rs:44 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/pos_m1.rs` | `KEY_UNIT_PRICE_MINOR` | `unit_price_minor` | NUM | crates/atago-core/src/pos_m1.rs:46 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/pos_m1.rs` | `KEY_SUBTOTAL_MINOR` | `subtotal_minor` | NUM | crates/atago-core/src/pos_m1.rs:48 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/ppob_common.rs` | `EXT_NS_PPOB` | `ppob` | STRUCT | crates/atago-core/src/ppob_common.rs:25 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/ppob_deposit_topup.rs` | `KEY_TOPUP_ID` | `topup_id` | ID16 | crates/atago-core/src/ppob_deposit_topup.rs:26 (UUID/ULID 16 byte) |
| `crates/atago-core/src/ppob_deposit_topup.rs` | `KEY_SOURCE_ACCOUNT` | `source_account` | TEXT_ACCOUNT | crates/atago-core/src/ppob_deposit_topup.rs:27 (read_choice(TreasuryAccount::ALLOWED); diberi kelas lebih berisiko) |
| `crates/atago-core/src/ppob_refund.rs` | `KEY_REFUND_METHOD` | `refund_method` | CODE | crates/atago-core/src/ppob_refund.rs:24 (enum/kode tertutup) |
| `crates/atago-core/src/ppob_refund.rs` | `KEY_REFUND_MINOR` | `refund_minor` | NUM | crates/atago-core/src/ppob_refund.rs:25 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/ppob_sale.rs` | `KEY_INTENT_ID` | `intent_id` | ID16 | crates/atago-core/src/ppob_sale.rs:25 (UUID/ULID 16 byte) |
| `crates/atago-core/src/ppob_sale.rs` | `KEY_PRODUCT_CODE` | `product_code` | TEXT_REF | crates/atago-core/src/ppob_sale.rs:26 (referensi eksternal/SKU/barcode/batch/serial/kode bisnis) |
| `crates/atago-core/src/ppob_sale.rs` | `KEY_PRODUCT_KIND` | `product_kind` | CODE | crates/atago-core/src/ppob_sale.rs:27 (enum/kode tertutup) |
| `crates/atago-core/src/ppob_sale.rs` | `KEY_TARGET_HASH` | `target_hash` | HASH32 | crates/atago-core/src/ppob_sale.rs:28 (BLAKE3 tanpa kunci atas prefix+tenant_id+product_code+':'+raw_target) |
| `crates/atago-core/src/ppob_sale.rs` | `KEY_PAYMENT_METHOD` | `payment_method` | CODE | crates/atago-core/src/ppob_sale.rs:29 (enum/kode tertutup) |
| `crates/atago-core/src/ppob_sale.rs` | `KEY_PAYMENT_EXTERNAL_REF` | `payment_external_ref` | TEXT_REF | crates/atago-core/src/ppob_sale.rs:30 (referensi eksternal/SKU/barcode/batch/serial/kode bisnis) |
| `crates/atago-core/src/ppob_sale.rs` | `KEY_SELL_PRICE_MINOR` | `sell_price_minor` | NUM | crates/atago-core/src/ppob_sale.rs:31 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/ppob_sale.rs` | `KEY_CUSTOMER_ADMIN_MINOR` | `customer_admin_minor` | NUM | crates/atago-core/src/ppob_sale.rs:32 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/ppob_settled.rs` | `KEY_SALE_EVENT_ID` | `sale_event_id` | ID16 | crates/atago-core/src/ppob_settled.rs:26 (UUID/ULID 16 byte) |
| `crates/atago-core/src/ppob_settled.rs` | `KEY_BILLER_REF` | `biller_ref` | TEXT_REF | crates/atago-core/src/ppob_settled.rs:27 (referensi eksternal/SKU/barcode/batch/serial/kode bisnis) |
| `crates/atago-core/src/ppob_settled.rs` | `KEY_BILLER_COST_MINOR` | `biller_cost_minor` | NUM | crates/atago-core/src/ppob_settled.rs:28 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/ppob_settled.rs` | `KEY_SN_HASH` | `sn_hash` | HASH32 | crates/atago-core/src/ppob_settled.rs:29 (BLAKE3 tanpa kunci atas prefix+tenant_id+intent_id+raw_sn_or_token) |
| `crates/atago-core/src/price_book_upsert.rs` | `KEY_PRICE_BOOK_ID` | `price_book_id` | ID16 | crates/atago-core/src/price_book_upsert.rs:29 (UUID/ULID 16 byte) |
| `crates/atago-core/src/price_book_upsert.rs` | `KEY_PRICE_BOOK_CODE` | `price_book_code` | TEXT_REF | crates/atago-core/src/price_book_upsert.rs:30 (referensi eksternal/SKU/barcode/batch/serial/kode bisnis) |
| `crates/atago-core/src/price_book_upsert.rs` | `KEY_LOCATION_ID` | `location_id` | ID16 | crates/atago-core/src/price_book_upsert.rs:31 (UUID/ULID 16 byte) |
| `crates/atago-core/src/price_book_upsert.rs` | `KEY_CUSTOMER_ID` | `customer_id` | ID16 | crates/atago-core/src/price_book_upsert.rs:32 (UUID/ULID 16 byte) |
| `crates/atago-core/src/price_book_upsert.rs` | `KEY_IS_ACTIVE` | `is_active` | NUM | crates/atago-core/src/price_book_upsert.rs:33 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/price_book_upsert.rs` | `KEY_ENTRIES` | `entries` | STRUCT | crates/atago-core/src/price_book_upsert.rs:34 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/price_book_upsert.rs` | `KEY_ITEM_ID` | `item_id` | ID16 | crates/atago-core/src/price_book_upsert.rs:37 (UUID/ULID 16 byte) |
| `crates/atago-core/src/price_book_upsert.rs` | `KEY_UOM_CODE` | `uom_code` | CODE | crates/atago-core/src/price_book_upsert.rs:38 (enum/kode tertutup) |
| `crates/atago-core/src/price_book_upsert.rs` | `KEY_UNIT_PRICE_MINOR` | `unit_price_minor` | NUM | crates/atago-core/src/price_book_upsert.rs:39 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/promo_upsert.rs` | `KEY_PROMO_ID` | `promo_id` | ID16 | crates/atago-core/src/promo_upsert.rs:32 (UUID/ULID 16 byte) |
| `crates/atago-core/src/promo_upsert.rs` | `KEY_PROMO_CODE` | `promo_code` | TEXT_REF | crates/atago-core/src/promo_upsert.rs:33 (referensi eksternal/SKU/barcode/batch/serial/kode bisnis) |
| `crates/atago-core/src/promo_upsert.rs` | `KEY_LOCATION_ID` | `location_id` | ID16 | crates/atago-core/src/promo_upsert.rs:34 (UUID/ULID 16 byte) |
| `crates/atago-core/src/promo_upsert.rs` | `KEY_START_AT_UTC` | `start_at_utc` | NUM | crates/atago-core/src/promo_upsert.rs:35 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/promo_upsert.rs` | `KEY_END_AT_UTC` | `end_at_utc` | NUM | crates/atago-core/src/promo_upsert.rs:36 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/promo_upsert.rs` | `KEY_DISCOUNT_TYPE` | `discount_type` | CODE | crates/atago-core/src/promo_upsert.rs:37 (enum/kode tertutup) |
| `crates/atago-core/src/promo_upsert.rs` | `KEY_DISCOUNT_VALUE` | `discount_value` | NUM | crates/atago-core/src/promo_upsert.rs:38 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/promo_upsert.rs` | `KEY_STACKABLE` | `stackable` | NUM | crates/atago-core/src/promo_upsert.rs:39 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/promo_upsert.rs` | `KEY_IS_ACTIVE` | `is_active` | NUM | crates/atago-core/src/promo_upsert.rs:40 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/promo_upsert.rs` | `KEY_TARGET_ITEMS` | `target_items` | STRUCT | crates/atago-core/src/promo_upsert.rs:41 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/promo_upsert.rs` | `KEY_ITEM_ID` | `item_id` | ID16 | crates/atago-core/src/promo_upsert.rs:44 (UUID/ULID 16 byte) |
| `crates/atago-core/src/promo_upsert.rs` | `KEY_UOM_CODE` | `uom_code` | CODE | crates/atago-core/src/promo_upsert.rs:45 (enum/kode tertutup) |
| `crates/atago-core/src/promo_upsert.rs` | `KEY_MIN_QTY_SCALED` | `min_qty_scaled` | NUM | crates/atago-core/src/promo_upsert.rs:46 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/sale_container.rs` | `KEY_CONTAINERS` | `containers` | STRUCT | crates/atago-core/src/sale_container.rs:21 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/sale_container.rs` | `KEY_LOCATION_ID` | `location_id` | ID16 | crates/atago-core/src/sale_container.rs:22 (UUID/ULID 16 byte) |
| `crates/atago-core/src/sale_container.rs` | `KEY_CONTAINER_ITEM_ID` | `container_item_id` | ID16 | crates/atago-core/src/sale_container.rs:23 (UUID/ULID 16 byte) |
| `crates/atago-core/src/sale_container.rs` | `KEY_SOLD_FULL` | `sold_full_qty_scaled` | NUM | crates/atago-core/src/sale_container.rs:24 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/sale_container.rs` | `KEY_EMPTY_RETURNED` | `empty_returned_qty_scaled` | NUM | crates/atago-core/src/sale_container.rs:25 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/sale_container.rs` | `KEY_BOUGHT_OR_DEPOSIT` | `bought_or_deposit_qty_scaled` | NUM | crates/atago-core/src/sale_container.rs:26 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/sale_container.rs` | `KEY_LOAN` | `loan_qty_scaled` | NUM | crates/atago-core/src/sale_container.rs:27 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_CLIENT_INTENT_ID` | `client_intent_id` | ID16 | crates/atago-core/src/sale_v2.rs:37 (UUID/ULID 16 byte) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_LOCATION_ID` | `location_id` | ID16 | crates/atago-core/src/sale_v2.rs:38 (UUID/ULID 16 byte) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_RECEIPT_SEQ` | `receipt_seq` | NUM | crates/atago-core/src/sale_v2.rs:39 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_ORDER_LABEL` | `order_label` | TEXT_FREE | crates/atago-core/src/sale_v2.rs:40 (teks bebas opsional (MAX_ORDER_LABEL_BYTES = 64)) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_POLICY_EPOCH` | `policy_epoch` | NUM | crates/atago-core/src/sale_v2.rs:41 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_PRICE_BOOK_CODE` | `price_book_code` | TEXT_REF | crates/atago-core/src/sale_v2.rs:42 (referensi eksternal/SKU/barcode/batch/serial/kode bisnis) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_CUSTOMER_ID` | `customer_id` | ID16 | crates/atago-core/src/sale_v2.rs:43 (UUID/ULID 16 byte) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_TAX_MODE` | `tax_mode` | CODE | crates/atago-core/src/sale_v2.rs:44 (enum/kode tertutup) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_SERVICE_CHARGE_BPS` | `service_charge_bps` | NUM | crates/atago-core/src/sale_v2.rs:45 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_SERVICE_CHARGE_MINOR` | `service_charge_minor` | NUM | crates/atago-core/src/sale_v2.rs:46 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_TAX_BPS` | `tax_bps` | NUM | crates/atago-core/src/sale_v2.rs:47 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_TAX_MINOR` | `tax_minor` | NUM | crates/atago-core/src/sale_v2.rs:48 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_LINES` | `lines` | STRUCT | crates/atago-core/src/sale_v2.rs:49 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_MANUAL_DISCOUNT_MINOR` | `manual_discount_minor` | NUM | crates/atago-core/src/sale_v2.rs:50 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_ROUNDING_DIRECTION` | `rounding_direction` | CODE | crates/atago-core/src/sale_v2.rs:51 (enum/kode tertutup) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_ROUNDING_MINOR` | `rounding_minor` | NUM | crates/atago-core/src/sale_v2.rs:52 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_PAYMENT_LEGS` | `payment_legs` | STRUCT | crates/atago-core/src/sale_v2.rs:53 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_ITEM_ID` | `item_id` | ID16 | crates/atago-core/src/sale_v2.rs:55 (UUID/ULID 16 byte) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_UOM_CODE` | `uom_code` | CODE | crates/atago-core/src/sale_v2.rs:56 (enum/kode tertutup) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_QTY_SCALED` | `qty_scaled` | NUM | crates/atago-core/src/sale_v2.rs:57 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_BASE_QTY_SCALED` | `base_qty_scaled` | NUM | crates/atago-core/src/sale_v2.rs:58 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_UNIT_PRICE_MINOR` | `unit_price_minor` | NUM | crates/atago-core/src/sale_v2.rs:59 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_LINE_SUBTOTAL_MINOR` | `line_subtotal_minor` | NUM | crates/atago-core/src/sale_v2.rs:60 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_LINE_DISCOUNT_MINOR` | `line_discount_minor` | NUM | crates/atago-core/src/sale_v2.rs:61 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_LINE_NET_MINOR` | `line_net_minor` | NUM | crates/atago-core/src/sale_v2.rs:62 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_SERIAL_NUMBERS` | `serial_numbers` | TEXT_REF | crates/atago-core/src/sale_v2.rs:63 (referensi eksternal/SKU/barcode/batch/serial/kode bisnis) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_METHOD_CODE` | `method_code` | CODE | crates/atago-core/src/sale_v2.rs:65 (enum/kode tertutup) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_AMOUNT_MINOR` | `amount_minor` | NUM | crates/atago-core/src/sale_v2.rs:66 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/sale_v2.rs` | `KEY_EXTERNAL_REF` | `external_ref` | TEXT_REF | crates/atago-core/src/sale_v2.rs:67 (referensi eksternal/SKU/barcode/batch/serial/kode bisnis) |
| `crates/atago-core/src/sales_return.rs` | `KEY_RETURN_ID` | `return_id` | ID16 | crates/atago-core/src/sales_return.rs:33 (UUID/ULID 16 byte) |
| `crates/atago-core/src/sales_return.rs` | `KEY_LOCATION_ID` | `location_id` | ID16 | crates/atago-core/src/sales_return.rs:34 (UUID/ULID 16 byte) |
| `crates/atago-core/src/sales_return.rs` | `KEY_ORIGINAL_SALE_EVENT_ID` | `original_sale_event_id` | ID16 | crates/atago-core/src/sales_return.rs:35 (UUID/ULID 16 byte) |
| `crates/atago-core/src/sales_return.rs` | `KEY_REFUND_METHOD_CODE` | `refund_method_code` | CODE | crates/atago-core/src/sales_return.rs:36 (enum/kode tertutup) |
| `crates/atago-core/src/sales_return.rs` | `KEY_CUSTOMER_ID` | `customer_id` | ID16 | crates/atago-core/src/sales_return.rs:37 (UUID/ULID 16 byte) |
| `crates/atago-core/src/sales_return.rs` | `KEY_LINES` | `lines` | STRUCT | crates/atago-core/src/sales_return.rs:38 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/sales_return.rs` | `KEY_ITEM_ID` | `item_id` | ID16 | crates/atago-core/src/sales_return.rs:40 (UUID/ULID 16 byte) |
| `crates/atago-core/src/sales_return.rs` | `KEY_UOM_CODE` | `uom_code` | CODE | crates/atago-core/src/sales_return.rs:41 (enum/kode tertutup) |
| `crates/atago-core/src/sales_return.rs` | `KEY_QTY_SCALED` | `qty_scaled` | NUM | crates/atago-core/src/sales_return.rs:42 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/sales_return.rs` | `KEY_BASE_QTY_SCALED` | `base_qty_scaled` | NUM | crates/atago-core/src/sales_return.rs:43 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/sales_return.rs` | `KEY_REFUND_MINOR` | `refund_minor` | NUM | crates/atago-core/src/sales_return.rs:44 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/sales_return.rs` | `KEY_RESTOCK` | `restock` | NUM | crates/atago-core/src/sales_return.rs:45 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/sales_return.rs` | `KEY_SERIAL_NUMBERS` | `serial_numbers` | TEXT_REF | crates/atago-core/src/sales_return.rs:46 (referensi eksternal/SKU/barcode/batch/serial/kode bisnis) |
| `crates/atago-core/src/shift_cash_common.rs` | `KEY_LOCATION_ID` | `location_id` | ID16 | crates/atago-core/src/shift_cash_common.rs:25 (UUID/ULID 16 byte) |
| `crates/atago-core/src/shift_cash_common.rs` | `KEY_SHIFT_ID` | `shift_id` | ID16 | crates/atago-core/src/shift_cash_common.rs:26 (UUID/ULID 16 byte) |
| `crates/atago-core/src/shift_cash_common.rs` | `KEY_AMOUNT` | `amount_minor` | NUM | crates/atago-core/src/shift_cash_common.rs:27 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/shift_cash_common.rs` | `KEY_EXPENSE_CATEGORY` | `expense_category` | TEXT_ITEM | crates/atago-core/src/shift_cash_common.rs:28 (kategori pengeluaran (MAX_EXPENSE_CATEGORY_BYTES = 64)) |
| `crates/atago-core/src/shift_cash_common.rs` | `KEY_EXTERNAL_REF` | `external_ref` | TEXT_REF | crates/atago-core/src/shift_cash_common.rs:29 (referensi eksternal/SKU/barcode/batch/serial/kode bisnis) |
| `crates/atago-core/src/shift_cash_common.rs` | `KEY_NOTE` | `note` | TEXT_FREE | crates/atago-core/src/shift_cash_common.rs:30 (teks bebas (maks 256 byte, tanpa karakter kontrol)) |
| `crates/atago-core/src/shift_close.rs` | `KEY_EXPECTED_CASH_MINOR` | `expected_cash_minor` | NUM | crates/atago-core/src/shift_close.rs:20 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/shift_close.rs` | `KEY_COUNTED_CASH_MINOR` | `counted_cash_minor` | NUM | crates/atago-core/src/shift_close.rs:21 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/shift_close.rs` | `KEY_VARIANCE_DIRECTION` | `variance_direction` | CODE | crates/atago-core/src/shift_close.rs:22 (enum/kode tertutup) |
| `crates/atago-core/src/shift_close.rs` | `KEY_VARIANCE_MINOR` | `variance_minor` | NUM | crates/atago-core/src/shift_close.rs:23 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/shift_open.rs` | `KEY_OPENING_CASH_MINOR` | `opening_cash_minor` | NUM | crates/atago-core/src/shift_open.rs:17 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/stock_assembly.rs` | `KEY_ASSEMBLY_ID` | `assembly_id` | ID16 | crates/atago-core/src/stock_assembly.rs:25 (UUID/ULID 16 byte) |
| `crates/atago-core/src/stock_assembly.rs` | `KEY_LOCATION_ID` | `location_id` | ID16 | crates/atago-core/src/stock_assembly.rs:26 (UUID/ULID 16 byte) |
| `crates/atago-core/src/stock_assembly.rs` | `KEY_OUTPUT_ITEM_ID` | `output_item_id` | ID16 | crates/atago-core/src/stock_assembly.rs:27 (UUID/ULID 16 byte) |
| `crates/atago-core/src/stock_assembly.rs` | `KEY_OUTPUT_BASE_QTY_SCALED` | `output_base_qty_scaled` | NUM | crates/atago-core/src/stock_assembly.rs:28 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/stock_assembly.rs` | `KEY_OUTPUT_BATCH_CODE` | `output_batch_code` | TEXT_REF | crates/atago-core/src/stock_assembly.rs:29 (referensi eksternal/SKU/barcode/batch/serial/kode bisnis) |
| `crates/atago-core/src/stock_assembly.rs` | `KEY_OUTPUT_EXPIRY_DATE_UTC` | `output_expiry_date_utc` | NUM | crates/atago-core/src/stock_assembly.rs:30 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/stock_assembly.rs` | `KEY_INPUTS` | `inputs` | STRUCT | crates/atago-core/src/stock_assembly.rs:31 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/stock_assembly.rs` | `KEY_ITEM_ID` | `item_id` | ID16 | crates/atago-core/src/stock_assembly.rs:33 (UUID/ULID 16 byte) |
| `crates/atago-core/src/stock_assembly.rs` | `KEY_USED_BASE_QTY_SCALED` | `used_base_qty_scaled` | NUM | crates/atago-core/src/stock_assembly.rs:34 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/stock_assembly.rs` | `KEY_WASTE_BASE_QTY_SCALED` | `waste_base_qty_scaled` | NUM | crates/atago-core/src/stock_assembly.rs:35 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/stock_assembly.rs` | `KEY_BATCH_CODE` | `batch_code` | TEXT_REF | crates/atago-core/src/stock_assembly.rs:36 (referensi eksternal/SKU/barcode/batch/serial/kode bisnis) |
| `crates/atago-core/src/stock_movement_common.rs` | `KEY_MOVEMENT_ID` | `movement_id` | ID16 | crates/atago-core/src/stock_movement_common.rs:44 (UUID/ULID 16 byte) |
| `crates/atago-core/src/stock_movement_common.rs` | `KEY_LOCATION_ID` | `location_id` | ID16 | crates/atago-core/src/stock_movement_common.rs:45 (UUID/ULID 16 byte) |
| `crates/atago-core/src/stock_movement_common.rs` | `KEY_DIRECTION` | `direction` | CODE | crates/atago-core/src/stock_movement_common.rs:46 (enum/kode tertutup) |
| `crates/atago-core/src/stock_movement_common.rs` | `KEY_ADJUSTMENT_REASON` | `adjustment_reason` | CODE | crates/atago-core/src/stock_movement_common.rs:47 (enum/kode tertutup) |
| `crates/atago-core/src/stock_movement_common.rs` | `KEY_SUPPLIER_ID` | `supplier_id` | ID16 | crates/atago-core/src/stock_movement_common.rs:48 (UUID/ULID 16 byte) |
| `crates/atago-core/src/stock_movement_common.rs` | `KEY_SUPPLIER_REF` | `supplier_ref` | TEXT_REF | crates/atago-core/src/stock_movement_common.rs:49 (referensi eksternal/SKU/barcode/batch/serial/kode bisnis) |
| `crates/atago-core/src/stock_movement_common.rs` | `KEY_FREIGHT_MINOR` | `freight_minor` | NUM | crates/atago-core/src/stock_movement_common.rs:50 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/stock_movement_common.rs` | `KEY_LINES` | `lines` | STRUCT | crates/atago-core/src/stock_movement_common.rs:51 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/stock_movement_common.rs` | `KEY_ITEM_ID` | `item_id` | ID16 | crates/atago-core/src/stock_movement_common.rs:53 (UUID/ULID 16 byte) |
| `crates/atago-core/src/stock_movement_common.rs` | `KEY_BASE_QTY_SCALED` | `base_qty_scaled` | NUM | crates/atago-core/src/stock_movement_common.rs:54 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/stock_movement_common.rs` | `KEY_UNIT_COST_MINOR` | `unit_cost_minor` | NUM | crates/atago-core/src/stock_movement_common.rs:55 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/stock_movement_common.rs` | `KEY_LINE_COST_MINOR` | `line_cost_minor` | NUM | crates/atago-core/src/stock_movement_common.rs:56 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/stock_movement_common.rs` | `KEY_BATCH_CODE` | `batch_code` | TEXT_REF | crates/atago-core/src/stock_movement_common.rs:57 (referensi eksternal/SKU/barcode/batch/serial/kode bisnis) |
| `crates/atago-core/src/stock_movement_common.rs` | `KEY_EXPIRY_DATE_UTC` | `expiry_date_utc` | NUM | crates/atago-core/src/stock_movement_common.rs:58 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/stock_movement_common.rs` | `KEY_SERIAL_NUMBERS` | `serial_numbers` | TEXT_REF | crates/atago-core/src/stock_movement_common.rs:59 (referensi eksternal/SKU/barcode/batch/serial/kode bisnis) |
| `crates/atago-core/src/stock_transfer.rs` | `KEY_TRANSFER_ID` | `transfer_id` | ID16 | crates/atago-core/src/stock_transfer.rs:27 (UUID/ULID 16 byte) |
| `crates/atago-core/src/stock_transfer.rs` | `KEY_FROM_LOCATION_ID` | `from_location_id` | ID16 | crates/atago-core/src/stock_transfer.rs:28 (UUID/ULID 16 byte) |
| `crates/atago-core/src/stock_transfer.rs` | `KEY_TO_LOCATION_ID` | `to_location_id` | ID16 | crates/atago-core/src/stock_transfer.rs:29 (UUID/ULID 16 byte) |
| `crates/atago-core/src/stock_transfer.rs` | `KEY_REASON_CODE` | `reason_code` | CODE | crates/atago-core/src/stock_transfer.rs:31 (enum/kode tertutup) |
| `crates/atago-core/src/stock_transfer.rs` | `KEY_THRESHOLD_VALUE` | `threshold_value` | NUM | crates/atago-core/src/stock_transfer.rs:32 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/stock_transfer.rs` | `KEY_OBSERVED_VALUE` | `observed_value` | NUM | crates/atago-core/src/stock_transfer.rs:33 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/supplier_container_exchange.rs` | `KEY_EXCHANGE_ID` | `exchange_id` | ID16 | crates/atago-core/src/supplier_container_exchange.rs:29 (UUID/ULID 16 byte) |
| `crates/atago-core/src/supplier_container_exchange.rs` | `KEY_SENT_EMPTY_QTY_SCALED` | `sent_empty_qty_scaled` | NUM | crates/atago-core/src/supplier_container_exchange.rs:30 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/supplier_container_exchange.rs` | `KEY_RECEIVED_FULL_QTY_SCALED` | `received_full_qty_scaled` | NUM | crates/atago-core/src/supplier_container_exchange.rs:31 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/supplier_container_exchange.rs` | `KEY_LINE_COST_MINOR` | `line_cost_minor` | NUM | crates/atago-core/src/supplier_container_exchange.rs:32 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/tender_saga_takeover.rs` | `EXT_NS_TENDER_SAGA` | `tender_saga` | STRUCT | crates/atago-core/src/tender_saga_takeover.rs:32 (map/array/blob bersarang atau tanda tangan) |
| `crates/atago-core/src/tender_saga_takeover.rs` | `KEY_SAGA_ID` | `saga_id` | ID16 | crates/atago-core/src/tender_saga_takeover.rs:39 (UUID/ULID 16 byte) |
| `crates/atago-core/src/tender_saga_takeover.rs` | `KEY_LOCATION_ID` | `location_id` | ID16 | crates/atago-core/src/tender_saga_takeover.rs:40 (UUID/ULID 16 byte) |
| `crates/atago-core/src/tender_saga_takeover.rs` | `KEY_FROM_ACTOR_ID` | `from_actor_id` | ID16 | crates/atago-core/src/tender_saga_takeover.rs:41 (UUID/ULID 16 byte) |
| `crates/atago-core/src/tender_saga_takeover.rs` | `KEY_BILL_SNAPSHOT_DIGEST` | `bill_snapshot_digest` | HASH32 | crates/atago-core/src/tender_saga_takeover.rs:42 (digest 32 byte kanonik tagihan TenderSaga) |
| `crates/atago-core/src/tender_saga_takeover.rs` | `KEY_NET_PAYABLE_MINOR` | `net_payable_minor` | NUM | crates/atago-core/src/tender_saga_takeover.rs:43 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/tender_saga_takeover.rs` | `KEY_CAPTURED_TOTAL_MINOR` | `captured_total_minor` | NUM | crates/atago-core/src/tender_saga_takeover.rs:44 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/tender_saga_takeover.rs` | `KEY_CAPTURED_EXTERNAL_LEGS_COUNT` | `captured_external_legs_count` | NUM | crates/atago-core/src/tender_saga_takeover.rs:45 (integer/boolean/timestamp/bps/kuantitas) |
| `crates/atago-core/src/tender_saga_takeover.rs` | `KEY_OUTCOME` | `outcome` | CODE | crates/atago-core/src/tender_saga_takeover.rs:46 (enum/kode tertutup) |
| `crates/atago-core/src/tender_saga_takeover.rs` | `KEY_NOTE` | `note` | TEXT_FREE | crates/atago-core/src/tender_saga_takeover.rs:47 (teks bebas (maks 256 byte, tanpa karakter kontrol)) |
| `crates/atago-core/src/treasury_expense.rs` | `KEY_EXPENSE_ID` | `expense_id` | ID16 | crates/atago-core/src/treasury_expense.rs:24 (UUID/ULID 16 byte) |
| `crates/atago-core/src/treasury_expense.rs` | `KEY_SOURCE_ACCOUNT` | `source_account` | TEXT_ACCOUNT | crates/atago-core/src/treasury_expense.rs:25 (read_choice(TreasuryAccount::ALLOWED); diberi kelas lebih berisiko) |
| `crates/atago-core/src/treasury_transfer.rs` | `KEY_TRANSFER_ID` | `transfer_id` | ID16 | crates/atago-core/src/treasury_transfer.rs:23 (UUID/ULID 16 byte) |
| `crates/atago-core/src/treasury_transfer.rs` | `KEY_FROM_ACCOUNT` | `from_account` | TEXT_ACCOUNT | crates/atago-core/src/treasury_transfer.rs:24 (read_choice(TreasuryAccount::ALLOWED); diberi kelas lebih berisiko) |
| `crates/atago-core/src/treasury_transfer.rs` | `KEY_TO_ACCOUNT` | `to_account` | TEXT_ACCOUNT | crates/atago-core/src/treasury_transfer.rs:25 (read_choice(TreasuryAccount::ALLOWED); diberi kelas lebih berisiko) |

*Catatan literal inline di luar `KEY_*`/`EXT_NS_*` (tidak mengulangi baris tabel A.1):* `crates/atago-core/src/tender_saga_takeover.rs:228-314` (`bill_snapshot_digest` berisi literal `"order_label"` baris 290 dan `"customer_id"` baris 314); `crates/atago-core/src/checkpoint_12b2_flow_rows.rs:55` dan `crates/atago-core/src/checkpoint_12b3_append_rows.rs:217,239,271` (literal `"note"` pada digest checkpoint).

---

## A.2 Baseline Calon Pelanggaran

Daftar kunci kelas `TEXT_FREE`, `TEXT_ACCOUNT`, dan `HASH32` tanpa kunci yang berada pada payload event atau digest terkait. Kolom `Irisan perbaikan usulan` dibiarkan `belum ditetapkan` sesuai batas tugas `H2-α`.

| Kunci | Tipe event | Kelas | Alasan | Tanggal | Irisan perbaikan usulan |
| --- | --- | --- | --- | --- | --- |
| `note` | `ar_ap_adjustment` (`ar_ap_adjustment.rs:40,186,226`) | TEXT_FREE | Teks bebas wajib (`validate_required_text`, `MAX_AR_NOTE_BYTES = 256`); tidak disaring dari nama/telepon | 2026-12-19 | belum ditetapkan |
| `note` | `cash_payout` (`cash_payout.rs:29,87,115`) | TEXT_FREE | Teks bebas opsional (`validate_optional_text`, `MAX_NOTE_BYTES = 256`) | 2026-12-19 | belum ditetapkan |
| `note` | `container_deposit_refund` (`container_deposit_refund.rs:38,162,214`) | TEXT_FREE | Teks bebas opsional (`validate_optional_note`, `MAX_CONTAINER_NOTE_BYTES = 256`) | 2026-12-19 | belum ditetapkan |
| `note` | `container_loan_return` (`container_loan_return.rs:27,102,143`) | TEXT_FREE | Teks bebas opsional (`validate_optional_note`, `MAX_CONTAINER_NOTE_BYTES = 256`) | 2026-12-19 | belum ditetapkan |
| `note` | `customer_deposit_in` (`customer_deposit_in.rs:28,90,118`) | TEXT_FREE | Teks bebas opsional (`validate_optional_note`, `MAX_AR_NOTE_BYTES = 256`) | 2026-12-19 | belum ditetapkan |
| `note` | `digital_payment_settled` (`digital_payment.rs:33,159,203`) | TEXT_FREE | Teks bebas opsional (`MAX_NOTE_BYTES = 256`) | 2026-12-19 | belum ditetapkan |
| `note` | `equity_movement` (`equity_movement.rs:35,121,152`) | TEXT_FREE | Teks bebas opsional (`MAX_NOTE_BYTES = 256`) | 2026-12-19 | belum ditetapkan |
| `note` | `ppob_deposit_topup` (`ppob_deposit_topup.rs:33,77,109`) | TEXT_FREE | Teks bebas opsional (`MAX_NOTE_BYTES = 256`) | 2026-12-19 | belum ditetapkan |
| `note` | `ppob_refund` (`ppob_refund.rs:30,74,109`) | TEXT_FREE | Teks bebas wajib (`MAX_NOTE_BYTES = 256`) | 2026-12-19 | belum ditetapkan |
| `note` | `supplier_container_exchange` (`supplier_container_exchange.rs:38,164,214`) | TEXT_FREE | Teks bebas opsional (`validate_optional_note`, `MAX_CONTAINER_NOTE_BYTES = 256`) | 2026-12-19 | belum ditetapkan |
| `note` | `tender_saga_takeover` (`tender_saga_takeover.rs:47,63,400,474`) | TEXT_FREE | Teks bebas opsional (`validate_optional_note`, `MAX_NOTE_BYTES = 256`) | 2026-12-19 | belum ditetapkan |
| `note` | `treasury_expense` (`treasury_expense.rs:33,96,139`) | TEXT_FREE | Teks bebas opsional (`validate_optional_text`, `MAX_NOTE_BYTES = 256`) | 2026-12-19 | belum ditetapkan |
| `order_label` | `sale` / `sale_authorized` schema 2 (`sale_v2.rs:40,77,473`, `sale_common.rs:18`) | TEXT_FREE | Teks bebas opsional (`MAX_ORDER_LABEL_BYTES = 64`), juga masuk `bill_snapshot_digest` (`tender_saga_takeover.rs:290`) | 2026-12-19 | belum ditetapkan |
| `reason` | Perintah `quarantine_dismiss` (`constants.rs:260`, `quarantine_release.rs:17,108`) | TEXT_FREE | Teks bebas wajib (`MAX_DISMISS_REASON_BYTES = 64`), masuk preimage bertanda tangan Ed25519 | 2026-12-19 | belum ditetapkan |
| `target_hash` | `ppob_sale` (`ppob_common.rs:39,230-249`, `ppob_sale.rs:28,115`) | HASH32 | `BLAKE3` tanpa kunci atas `prefix || tenant_id || product_code || ":" || raw_target` (`MAX_PPOB_TARGET_RAW_BYTES = 64`); rentan pencocokan kamus pada ruang nomor telepon/meter | 2026-12-19 | belum ditetapkan |
| `sn_hash` | `ppob_settled` (`ppob_common.rs:40,252-260`) | HASH32 | `BLAKE3` tanpa kunci atas `prefix || tenant_id || intent_id || raw_sn_or_token` (`MAX_PPOB_SN_RAW_BYTES = 128`) | 2026-12-19 | belum ditetapkan |
| `settlement_bank_account` | `digital_payment_settled` (`digital_payment_common.rs:31`, `digital_payment.rs:180`) | TEXT_ACCOUNT | Terbatas enum `SettlementBankAccount::ALLOWED`; dicatat konservatif karena memuat identitas jenis rekening | 2026-12-19 | belum ditetapkan |
| `source_account` | `ppob_deposit_topup` (`ppob_deposit_topup.rs:27,102`), `treasury_expense` (`treasury_expense.rs:25,118`) | TEXT_ACCOUNT | Terbatas enum `TreasuryAccount::ALLOWED`; dicatat konservatif | 2026-12-19 | belum ditetapkan |
| `from_account` / `to_account` | `treasury_transfer` (`treasury_transfer.rs:24-25,111-112`) | TEXT_ACCOUNT | Terbatas enum `TreasuryAccount::ALLOWED`; dicatat konservatif | 2026-12-19 | belum ditetapkan |

---

## A.3 Inventaris Penyimpanan dan Transmisi Non-Ledger

| ID | Lokasi (file:baris & simbol) | Jenis data | Lapisan | Masuk tanda tangan/hash-chain/WORM/checkpoint? | Proteksi & redaksi saat ini | Risiko | Tingkat | Irisan |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| NL-01 | `crates/atago-vault-sql/src/schema.rs:146-158` (`parked_carts`), `crates/atago-vault-sql/src/parked_carts.rs:27` (`MAX_PARKED_CART_LABEL_BYTES = 64`), `crates/atago-client-engine/src/engine_core/provisional_sku_flows.rs:311-341,391-397` (`stage_order_draft_to_parked_cart`) | Kolom `label` (teks bebas <=64 byte), `payload_cbor` (draf keranjang/WA staging) | SQLCipher | Tidak (0 event buku besar) | Terenkripsi SQLCipher (`vault.db`); tanpa karakter kontrol | Label keranjang WA/open bill dapat memuat nama/nomor telepon pelanggan | Sedang | H2/H5 |
| NL-02 | `crates/atago-vault-sql/src/schema.rs:166-184` (`tender_sagas`) | `status`, `bill_snapshot_digest`, `payload_cbor` | SQLCipher | Tidak secara langsung (`bill_snapshot_digest` ikut saat takeover `tender_saga_takeover`) | Terenkripsi SQLCipher (`vault.db`) | `payload_cbor` menyimpan snapshot tagihan lokal termasuk `order_label` | Sedang | H2/H4 |
| NL-03 | `crates/atago-vault-sql/src/schema.rs:4-340` (`local_meta`, `sync_outbox`, `projection_cache`, `store_roster_cache`, `tenant_preset_state`, `provisional_skus`, `onboarding_steps`, `owner_review_resolutions`, `owner_audit_queue`) | Kolom `TEXT` status/kode/key-value/reject_code | SQLCipher | Tidak | Terenkripsi SQLCipher; sebagian tabel memakai trigger append-only | Kolom `TEXT` yang diperiksa adalah kode/enum/key-value; tidak ada kolom nama/telepon eksplisit | Rendah | H3 |
| NL-04 | `crates/atago-vault-sql/src/lib.rs:44-45,210-220` & `crates/atago-vault-sql/src/vacuum.rs:12-171` | PRAGMA SQLCipher (`key`, `auto_vacuum = INCREMENTAL`, `temp_store = MEMORY`, `incremental_vacuum`) | SQLCipher | Tidak | `PRAGMA key` dalam `Zeroizing<String>`; `temp_store = MEMORY` wajib sebelum `VACUUM` | `secure_delete`, `journal_mode`, `wal_checkpoint`, dan `cipher_*` tidak muncul pada hasil grep `atago-vault-sql/src` | Sedang | H3 |
| NL-05 | `crates/atago-neuro-memory/src/sqlcipher_store.rs:33-140,191-194` (`cashier_alias_edges`, `owner_alias_edges`, `owner_supplier_priors`, `owner_deferred_vlm_inbox`, `owner_supplier_receipts`, `owner_supplier_price_history`, `owner_supplier_bonus_guards`) | `alias_norm`, `alias_display`, `supplier_label`, `sealed_payload`, `result_blob`, `receipt_blake3` | Neuro | Tidak | SQLCipher terpisah per peran; `auto_vacuum = INCREMENTAL`; `journal_mode = WAL`; `foreign_keys = ON` | `supplier_label` dan `alias_display` berupa `TEXT` bebas; tidak ada `secure_delete` maupun `temp_store = MEMORY` pada hasil grep berkas ini | Sedang | H3/H5 |
| NL-06 | `crates/atago-neuro-runtime/src/pii_redactor.rs:24-47,260-310` (`IDENTITY_HEADER_KEYWORDS`, `is_email_token`, `is_sensitive_numeric_token`, `scrub_text_field`) | Teks OCR/VLM baris nota sebelum eskalasi Cloud VLM | Neuro | Tidak | Allowlist zona vertikal + pemangkasan kata kunci identitas/bank (22 kata kunci), email, nomor >=9 digit berawalan `08`/`628`/`+62` atau angka >=10 digit; `Zeroize` pada `Drop`; pratinjau + konfirmasi manusia | Berbasis pola; nama orang tanpa kata kunci header di dalam zona item mungkin lolos | Sedang | H5 |
| NL-07 | `db/migrations/0048_fase12b4_digital_payments.sql:36-70` (`atago.digital_payment_intents`) | `external_ref`, `provider_sub_account_id`, `payment_instruction` (1..=1024 byte) | PG18 | Tidak | `FORCE RLS` (diperiksa di migrasi) | `payment_instruction` dapat memuat kode VA/QRIS yang mengidentifikasi instruksi bayar | Sedang | H5 |
| NL-08 | `db/migrations/0052_fase12b4d_ppob_non_custodial.sql:35-85` (`atago.ppob_intents`, `atago.ppob_transactions`) | `customer_target_masked` (<=64 byte), `target_hash` (32 byte), `inquiry_ref`, `serial_or_token` (<=128 byte) | PG18 | Tidak | `FORCE RLS`, `REVOKE ALL`, trigger anti-mutasi pada `ppob_transactions`; target mentah dimasking `mask_customer_target` | `customer_target_masked` masih menampilkan 4 awal + 4 akhir untuk input >=9 karakter; `target_hash` tanpa kunci | Tinggi | H2/H5 |
| NL-09 | `db/migrations/0054_fase13b_heavy_brain_ai.sql:37-54` (`atago.tenant_ai_dedup_cache`) | `request_blake3` (32 byte), `reply_cbor` (<=262144 byte), `expires_at` | PG18 | Tidak | `FORCE RLS` + TTL `expires_at` | Menyimpan `reply_cbor` hasil AI yang bergantung pada kualitas redaksi klien | Sedang | H5 |
| NL-10 | `crates/atago-admit/src/reject_log.rs:13-66` (`WriterRejectLog`) & `crates/atago-admit/src/round_log.rs:1-100` (`RoundLogger`) | `tenant_id`, `event_id`, `RejectCode`, status putaran/alarm | Log | Tidak | Hanya hex ID 16 byte dan nama kode stabil; tanpa payload, tanda tangan, atau kunci | Risiko PII rendah pada desain saat ini | Rendah | H2 |
| NL-11 | `crates/atago-server/src/ppob_biller_types.rs:79-118,295-313` (`PpobInquiryRequest`, `PpobExecuteRequest`, `mask_customer_target`) | `raw_customer_target` (`String` / `Option<String>`) pada struct dengan `#[derive(Debug)]` | Memori/Log | Tidak | `mask_customer_target` hanya menyamarkan untuk penyimpanan; `derive(Debug)` bawaan tidak menyamarkan | Bila struct dicetak via `{:?}`, `raw_customer_target` tampil utuh | Tinggi | H2/H5 |
| NL-12 | `crates/atago-client-engine/src/receipt.rs:53-79` (`ReceiptViewState`) | `store_name`, `order_label`, `note`, `ppob_details`, `escpos_lines`, `escpos_text` | Receipt | Tidak (dicetak/ditampilkan) | Bebas HPP (Zero-HPP) | `order_label` dan `note` mengalir ke `escpos_lines`/`escpos_text` cetak struk | Sedang | H2/H5 |
| NL-13 | `crates/atago-agent/src/main.rs:198-199` (`println!`) | `ATAGO_AGENT_LISTEN=https://...`, `ATAGO_AGENT_PAIRING_TOKEN=...` | Log/stdout | Tidak | Dicetak ke stdout saat startup untuk pairing lokal | Token pairing muncul di stdout proses agent | Tinggi | H2 |
| NL-14 | `crates/atago-core/src/checkpoint_12b2_flow_rows.rs:25,55` & `crates/atago-core/src/checkpoint_12b3_append_rows.rs:53,70,91,217,239,271` | `note` disalin ke representasi baris checkpoint CBOR | Checkpoint | Ya (hash checkpoint) | Sama dengan nilai `note` pada event | Jika `note` berisi PII, nilainya ikut terikat permanen ke digest checkpoint | Tinggi | H2/H5 |

---

## A.4 Status Klaim Verifikasi

| Klaim | Status | Bukti |
| --- | --- | --- |
| `P-1`: Nama/telepon pelanggan masuk payload ledger terstruktur vs teks bebas (`note`/`order_label`/`reason`) | DIBANTAH (field terstruktur sudah `customer_id`/`party_id` 16 byte); TERBUKTI via teks bebas (`note`/`order_label`/`reason`) | Tidak ada `KEY_*` nama/telepon/alamat terstruktur di A.1; namun `KEY_NOTE` dipakai di 12 tipe event (`MAX_NOTE_BYTES = 256`, `shift_cash_common.rs:34`), `KEY_ORDER_LABEL` di `sale_v2.rs:40` (`MAX_ORDER_LABEL_BYTES = 64`, `sale_common.rs:18`), `KEY_REASON` di `constants.rs:260` (`MAX_DISMISS_REASON_BYTES = 64`, `quarantine_release.rs:17,108`), dan `note` disalin ke checkpoint (`checkpoint_12b2_flow_rows.rs:55`, `checkpoint_12b3_append_rows.rs:217,239,271`). |
| `P-2`: `compute_ppob_target_hash` adalah BLAKE3 tanpa kunci atas `prefix \|\| tenant_id \|\| product_code \|\| ":" \|\| raw_target` dan `target_hash` masuk payload `ppob_sale` | TERBUKTI | `crates/atago-core/src/ppob_common.rs:39` (`MAX_PPOB_TARGET_RAW_BYTES = 64`), `crates/atago-core/src/ppob_common.rs:230-249` (`blake3::Hasher::new()`, `TARGET_HASH_FIELD_SEP` = `":"`), `crates/atago-core/src/ppob_sale.rs:28,115`. |
| `V-5`: Apakah ada field nama/telepon/teks bebas di payload event (`ADR-0176 §4`) | TERBUKTI (ada teks bebas; tidak ada field bernama `phone`/`customer_name`/`address`) | Tidak ada `KEY_*` bernama nama/telepon/alamat di A.1, tetapi ada 3 nama kunci teks bebas (`note`, `order_label`, `reason`), 4 `TEXT_ITEM`, dan 22 `TEXT_REF` serta `target_hash`/`sn_hash` tanpa kunci. |
| `D3d`: `quick_sku_create` diklasifikasikan sebagai `TimePolicy::OfflinePos` | DIBANTAH | `git grep -n "quick_sku_create" -- crates docs` hanya menemukan rujukan di `docs/SAD-v0.5.1.md:22,152` dan `docs/adr/0176-design-hardening-and-field-evidence-gates.md:27,78,154` (0 kemunculan di `crates/`). Implementasi `create_quick_sku` (`crates/atago-client-engine/src/engine_core/provisional_sku_flows.rs:105-177`) menulis `EVENT_TYPE_CATALOG_ITEM_UPSERT`, yang terdaftar sebagai `TimePolicy::StrictLww` (`crates/atago-core/src/catalog_lww.rs:55-68`), dan `is_offline_window_exceeded` (`crates/atago-core/src/clock_drift_check.rs:91-106`) memakai `MIN_OFFLINE_NORMAL_AGE_MICROS` (15 menit) untuk `StrictLww`. |
| Asal `customer_id` produksi dan sumber `display_name` | TIDAK DITEMUKAN (alur pembuatan `customer_id` baru di `atago-client-engine`) | `git grep -n "display_name" -- crates` hanya menemukan `crates/atago-client-engine/src/types.rs:433` (`CustomerSummaryView.display_name`). `git grep -n "fresh_uuid_bytes"` di `crates/atago-client-engine/src` menemukan pembuatan `cart_id`, `item_id`, `return_id`, `refund_id`, `exchange_id`, `leg_id` — tidak ada pembuatan `customer_id`. |
| Keberadaan `tenant_party_pii`, `local_party_pii`, `owner_vault.db` di kode/migrasi | TIDAK DITEMUKAN | `git grep -nE "tenant_party_pii\|local_party_pii\|owner_vault\.db\|owner_vault" -- crates db` hanya mengembalikan `Intent::UnlockOwnerVault` dan `Intent::UnlockOwnerVaultV2` di `crates/atago-client-engine/src/worker.rs:971,977`. |
| Jumlah `run_gate` non-fast pada `scripts/gates.sh` | TERBUKTI (13) | `scripts/gates.sh:78-93`: `fmt`, `secrets`, plus 11 gate cabang `else` (`produksi`, `clippy`, `test`, `test workspace`, `core no getrandom`, `uji core no getrandom`, `uji check_secrets`, `uji gates`, `uji gates strict`, `uji check_deny`, `deny`) = 13. |

---

## A.5 Temuan Spesifikasi `12B-5γ` Terkait Identitas Pelanggan

Pemeriksaan atas `docs/adr/0174-fase12b5-platform-preset-and-pilot-foundation.md`, `docs/adr/0175-preset-sembako-grosir-wholesale-os.md`, `docs/rfc/12B-5-platform-preset-and-pilot-foundation.md`, dan `docs/rfc/12B-5-preset-sembako-grosir-contract.md`:

| Alur `12B-5γ` | Field/penyimpanan identitas pelanggan yang dispesifikasikan | Temuan |
| --- | --- | --- |
| *Titip Sisa* (`fulfillment_tickets` / `fulfillment_handover_events`, `ADR-0174` `P3`, `RFC 12B-5 P3`) | `(ticket_id, handover_id)`, `(line_item_id, qty_delta_scaled, actor_id, device_id, occurred_at_us, sig_ed25519)` | **TIDAK DITEMUKAN** field nama/telepon pelanggan. |
| *Picking Slip* (`PickingSlipView`, `ADR-0175 S4`, `RFC 12B-5 Sembako S4`) | `fulfillment_zone`, `koli_label`, `gross_weight_grams`, `TOTAL KOLI` (ditegaskan bebas harga & bebas HPP) | **TIDAK DITEMUKAN** field nama/telepon pelanggan. |
| Nota / draf pesanan WhatsApp (`ADR-0174 P2`, `RFC 12B-5 P2`) | Disebut pementasan draf pesanan teks/foto WhatsApp pelanggan ke `parked_carts` (tanpa menulis buku besar sebelum checkout) | **TIDAK DITEMUKAN** field khusus nama/telepon pelanggan di spesifikasi; implementasi memakai `parked_carts.label` (A.3 `NL-01`). |
| Antrean verifikasi transfer (`OwnerPaymentVerificationInbox`, `ADR-0174 P4`, `RFC 12B-5 P4`) | Status `AwaitingPaymentCheck -> PendingPickup`, tanda tangan Owner `ATAGO_FULFILLMENT_RELEASE_V1:` (`tenant_id`, `ticket_id`, `sale_id`, `approved_at_us`, `owner_actor_id`) | **TIDAK DITEMUKAN** field nama/telepon pelanggan/rekening pengirim. |

---

## A.6 Daftar `TIDAK DIBACA` / `TIDAK DITEMUKAN`

- **`TIDAK DITEMUKAN` — event type `quick_sku_create` di `crates/`:** hanya ada di `docs/SAD-v0.5.1.md` dan `docs/adr/0176-design-hardening-and-field-evidence-gates.md`.
- **`TIDAK DITEMUKAN` — alur pembuatan `customer_id` baru di `crates/atago-client-engine/src`:** `customer_id` hanya diterima dari request/state eksternal; tidak ada panggilan `fresh_uuid_bytes` untuk `customer_id`.
- **`TIDAK DITEMUKAN` — tabel/berkas `tenant_party_pii`, `local_party_pii`, dan `owner_vault.db` di `crates/` dan `db/`.**
- **`TIDAK DITEMUKAN` — PRAGMA `secure_delete`, `wal_checkpoint`, dan `cipher_*` pada `crates/atago-vault-sql/src` dan `crates/atago-neuro-memory/src`** (`journal_mode = WAL` ditemukan di `crates/atago-neuro-memory/src/sqlcipher_store.rs:194`, tidak ditemukan di `crates/atago-vault-sql/src`).
- **`TIDAK DITEMUKAN` — spesifikasi field nama/telepon pelanggan pada alur `12B-5γ`** (`Titip Sisa`, `Picking Slip`, nota WA, antrean verifikasi transfer) di `ADR-0174`, `ADR-0175`, dan dua RFC `12B-5`.
- **`TIDAK DIBACA` — isi penuh berkas uji di `crates/atago-core/tests/` dan `docs/rfc/12B-0-v5-errata.md` baris selain hasil grep:** tidak diperlukan untuk inventaris kunci-wire produksi `crates/atago-core/src` maupun klaim `E-267` (yang sudah dibaca lewat grep).
