# ADR-0073: Keputusan Skema Server, Verifikasi Segel libsodium, dan Isolasi Role (Langkah 5)

- **Status:** Diterima
- **Tanggal:** 2026-11-22
- **Konteks:** SAD v0.4.3 Bagian 7.5 dan 12 (Langkah 5)

## Konteks

Langkah 5 membutuhkan migrasi skema PostgreSQL yang menegakkan seluruh invarian buku besar SAD Bagian 1, 4.4, 7, 8.2, dan 13:
1. Tiga kemampuan terpisah (`atago_api_user` hanya `INSERT` ke `sync_inbox`, `atago_core::admit()` murni di luar SQL, dan penulisan buku besar hanya lewat `SECURITY DEFINER` `atago.apply_admitted()` setelah segel Ed25519).
2. Anti-fork struktural tanpa `pg_advisory_xact_lock`, dengan genesis 32 byte nol, `UNIQUE (tenant_id, prev_event_hash)`, dan verifikasi keberadaan induk rantai.
3. Lingkungan target berjalan pada Ubuntu 26.04 dengan **PostgreSQL 18.6**, di mana ekstensi `pgsodium` tidak tersedia pada repositori distribusi maupun matriks dukungan PostgreSQL 18.

## Keputusan

1. **Verifikasi Segel Ed25519 via Ekstensi C Minimal `atago_ed25519` (`libsodium`):**
   - PostgreSQL memverifikasi segel Ed25519 di dalam `atago.apply_admitted()` menggunakan fungsi `atago.atago_ed25519_verify(sig bytea, msg bytea, pubkey bytea) RETURNS boolean` yang membungkus `crypto_sign_verify_detached` milik `libsodium`.
   - Kontrak byte preimage segel SAD Bagian 4.4 tetap utuh tanpa satu byte pun berubah:
     `UTF-8 "ATAGO_ADMIT_SEAL_V1:" || decision || ":" || tenant_id (16) || device_id (16) || event_id (16) || prev_event_hash (32) || event_hash (32)`.
   - Hanya label keputusan sah (`ADMIT_LEDGER`, `PENDING_CAUSAL`, `QUARANTINE`) yang disegel; `REJECT` tidak pernah disegel atau diterima prosedur.

2. **Enam Role Inti + Pemisahan Role Baca Kasir vs Owner:**
   - Seluruh role runtime bersifat non-superuser (`NOSUPERUSER NOCREATEDB NOCREATEROLE`): `atago_migrator` (hanya saat migrasi/CI), `atago_rls_resolver` (pemilik `atago.current_tenant()`, `BYPASSRLS` dengan `SELECT` terbatas hanya pada `atago.sessions`), `atago_auth_user`, `atago_api_user`, `atago_admit`, `atago_auditor`, serta `atago_cashier_reader` dan `atago_owner_reader`.
   - `atago_api_user` hanya memiliki `INSERT` pada `atago.sync_inbox`.
   - `atago_admit` tidak memiliki `INSERT`, `UPDATE`, atau `DELETE` pada `append_only_ledger` maupun `ledger_entries`; hak tulis buku besarnya hanya melalui `EXECUTE` pada `atago.apply_admitted()`.

3. **Isolasi Multi-Tenant dengan `FORCE ROW LEVEL SECURITY`:**
   - Fungsi `atago.current_tenant()` (`SECURITY DEFINER`) membaca `app.current_session_id` dan memvalidasi bahwa sesi aktif (`revoked_at IS NULL AND expires_at > now()`), gagal tertutup (`NULL`) bila tidak sah.
   - Seluruh tabel bertenant mengaktifkan `ENABLE ROW LEVEL SECURITY` dan `FORCE ROW LEVEL SECURITY` dengan kebijakan `tenant_id = atago.current_tenant()`.

## Konsekuensi

- Verifikasi segel Ed25519 di dalam PostgreSQL 18 berjalan deterministik langsung di atas `libsodium` sistem tanpa bergantung pada `pgsodium`.
- Seluruh penulisan buku besar dari jalur HTTP maupun worker dipaksa melewati satu pintu bersegel (`atago.apply_admitted()`).
