# System Architecture Document (SAD) — AtaGO v0.4.4

- **Status:** Berlaku (meratifikasi ADR-0073 dan ADR-0074 di atas SAD v0.4.3)
- **Tanggal:** 2026-11-22

## 1. Hubungan dengan SAD v0.4.3

Dokumen ini memperbarui `docs/SAD-v0.4.3.md` tanpa melonggarkan satu pun invarian pada Bagian 0–13. Seluruh aturan kriptografi, preimage perangkat dan rantai, mesin keputusan murni `admit()`, serta kontrak Langkah 1–4 tetap berlaku penuh.

## 2. Ratifikasi Skema Server & Isolasi Akses (Langkah 5)

1. **Verifikasi Segel Proses (`ATAGO_ADMIT_SEAL_V1:`):**
   - Pada PostgreSQL 18+, fungsi `atago.apply_admitted()` memverifikasi tanda tangan Ed25519 64 byte melalui ekstensi `atago_ed25519` (`crypto_sign_verify_detached` pada `libsodium`) atas preimage `ATAGO_ADMIT_SEAL_V1:<decision>:<tenant_id><device_id><event_id><prev_event_hash><event_hash>`.
2. **Skema Terkunci (`db/migrations/0001..0009.sql`):**
   - `atago.tenant_devices.device_head_hash` (`bytea`, 32 byte, default 32 byte nol) menyimpan kepala rantai perangkat di sisi server.
   - `atago.ledger_entries` menegakkan `uq_ledger_entries_tenant_entry_id UNIQUE (tenant_id, entry_id)` terpisah dari `uq_append_only_ledger_tenant_prev_hash UNIQUE (tenant_id, prev_event_hash)`.
   - `atago.append_only_ledger` menegakkan indeks unik parsial `uq_ledger_single_reversal_per_parent` pada `(tenant_id, reversal_of) WHERE reversal_of IS NOT NULL`.
   - `atago.quarantined_deltas` menyimpan `quarantine_reason` (`REVOKED_OR_STALE_DEVICE` | `DUPLICATE_REVERSAL`) dan `reversal_of`.
3. **Pemisahan Proyeksi Kasir dan Harga Pokok:**
   - `atago.cashier_catalog_projections` dapat dibaca oleh `atago_cashier_reader` dan tidak memuat kolom harga pokok, margin, maupun payout.
   - `atago.item_cost_projections` memuat `cost_price_minor`, `margin_minor`, dan `payout_minor`, dan hanya dapat dibaca oleh `atago_owner_reader` serta `atago_auditor`.
