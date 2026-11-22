# ADR-0074: Penutupan TODO(spec) Skema Langkah 5 (Kepala Perangkat, Keunikan entry_id, Reversal Ganda, dan Isolasi Harga Pokok)

- **Status:** Diterima
- **Tanggal:** 2026-11-22
- **Konteks:** SAD v0.4.3 Bagian 7.3, 7.4, 7.5, 8.2, 9.2, dan 14; ADR-0004, ADR-0040, ADR-0041

## Konteks

Empat butir `TODO(spec)` di SAD v0.4.3 Bagian 14 perlu dikunci secara eksplisit sebelum migrasi Langkah 5 dijalankan agar tidak ada asumsi tersembunyi di DDL:
1. Tempat penyimpanan kepala rantai perangkat di sisi server (ADR-0004 K14).
2. Bentuk constraint keunikan `entry_id` antar-event dalam satu tenant (ADR-0040 butir 2).
3. Bentuk kolom, indeks, dan penegakan skema terhadap `DUPLICATE_REVERSAL` (ADR-0041 butir 1–2).
4. Pemisahan fisik dan hak akses antara proyeksi katalog kasir dan proyeksi harga pokok/margin owner (SAD Bagian 8.2 dan Bagian 9.2 butir 14).

## Keputusan

1. **Kepala Rantai Perangkat di `tenant_devices`:**
   - Tabel `atago.tenant_devices` menyimpan kolom `device_head_hash bytea NOT NULL DEFAULT atago.zero_hash32() CHECK (octet_length(device_head_hash) = 32)`.
   - Saat `atago.apply_admitted()` menerapkan `ADMIT_LEDGER`, kolom `device_head_hash` diperbarui atomik di transaksi yang sama dengan kepala perangkat baru (`ATAGO_DEVICE_HEAD_V1:`).

2. **Keunikan `entry_id` Antar-Event dalam Satu Tenant (`uq_ledger_entries_tenant_entry_id`):**
   - Tabel `atago.ledger_entries` menegakkan `CONSTRAINT uq_ledger_entries_tenant_entry_id UNIQUE (tenant_id, entry_id)` yang terpisah secara nama dan definisi dari `CONSTRAINT uq_append_only_ledger_tenant_prev_hash UNIQUE (tenant_id, prev_event_hash)`.
   - Worker Langkah 6 dapat membedakan pelanggaran kedua constraint tersebut secara deterministik tanpa memicu siklus retry rantai.

3. **Penegakan Reversal Tunggal & Karantina `DUPLICATE_REVERSAL`:**
   - Tabel `atago.append_only_ledger` mencatat `reversal_of uuid NULL` dan menegakkan indeks unik parsial `uq_ledger_single_reversal_per_parent ON atago.append_only_ledger (tenant_id, reversal_of) WHERE reversal_of IS NOT NULL`.
   - Tabel `atago.quarantined_deltas` mencatat `quarantine_reason text NOT NULL CHECK (quarantine_reason IN ('REVOKED_OR_STALE_DEVICE', 'DUPLICATE_REVERSAL'))` serta `reversal_of uuid NULL` dengan indeks `idx_quarantined_deltas_tenant_reversal_of`.

4. **Isolasi Proyeksi Harga Pokok (HPP):**
   - Proyeksi kasir (`atago.cashier_catalog_projections`) hanya memuat `item_id`, `sku`, `item_name`, `selling_price_minor`, dan `stock_qty`.
   - Proyeksi harga pokok (`atago.item_cost_projections`) memuat `cost_price_minor`, `margin_minor`, dan `payout_minor`.
   - Role sesi kasir (`atago_cashier_reader`) hanya mendapat `SELECT` pada `atago.cashier_catalog_projections` dan tidak memiliki hak `SELECT` sama sekali pada `atago.item_cost_projections`.

## Konsekuensi

- Butir `TODO(spec)` Langkah 5 pada SAD Bagian 7.5 dan 14 resmi tertutup dan diratifikasi ke dalam SAD v0.4.4.
- Skenario Bagian 9.2 nomor 10 (sisi skema), 12, 13, dan 14 siap diverifikasi secara otomatis oleh `scripts/test_db_roles.sh` dan `scripts/mutation_check_db.sh`.
