# ADR-0133: Rotasi Kunci Pemilik (`ACTIVE`/`GRACE`/`REVOKED`), Seleksi Multi-Sertifikat, dan Isolasi Kesalahan Tenant

- **Status:** Diterima
- **Tanggal:** 2026-12-01
- **Fase:** 9C-3 (`SAD v0.4.7`, `ADR-0029`, `ADR-0082`, `ADR-0099`, `ADR-0100`, `ADR-0111`, `ADR-0125`)

## Konteks

Operasional jangka panjang di produksi membutuhkan rotasi kunci publik pemilik tenant (*owner key*) tanpa memutus event offline maupun memaksa *restart* worker, dukungan beberapa sertifikat kapabilitas aktif/transisi untuk satu aktor (`ADR-0082`), kebijakan isolasi kesalahan per-tenant agar kegagalan satu tenant tidak menghentikan seluruh tenant pada satu worker, serta telemetri penolakan aktor tidak dikenal (`ADR-0029`). Selain itu, tinjauan keamanan terhadap skema awal mengidentifikasi enam celah yang harus ditutup tuntas sebelum implementasi dinyatakan lengkap.

## Keputusan

1. **Tabel & Siklus Hidup `atago.tenant_owner_keys` (`db/migrations/0026_owner_key_rotation.sql`)**
   - Setiap tenant memiliki riwayat kunci berstatus `ACTIVE` -> `GRACE` -> `REVOKED` dengan *partial unique index* `uq_tenant_owner_keys_single_active` (maksimal satu kunci `ACTIVE` per tenant).
   - Dilindungi `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY` berbasis `atago.current_tenant()`, *trigger* immutability/no-delete & transisi status satu arah (`enforce_tenant_owner_key_lifecycle()`), serta `key_version` monotonik per tenant.
   - **Penutupan Celah Otoritas Bootstrap & Anti-Replay:**
     - `admin_register_initial_owner_key(...)` hanya dapat dipanggil oleh `atago_migrator` (untuk tenant baru yang belum punya baris kunci).
     - `lane_b_rotate_owner_key(...)` dan `lane_b_revoke_owner_key(...)` hanya dapat dipanggil oleh `atago_auth_user` dengan sesi Jalur B aktif (`atago.current_lane_b_session()`) milik tenant yang cocok, memverifikasi tanda tangan Ed25519 atas preimage berdomain:
       - `ATAGO_OWNER_KEY_ROTATE_V1:` || `tenant_id` || `current_active_key_id` || `next_key_version` (BE `int8`) || `new_key_id` || `new_ed25519_pub` || `old_to_grace`
       - `ATAGO_OWNER_KEY_REVOKE_V1:` || `tenant_id` || `active_key_id` || `target_key_id` || `target_key_version` (BE `int8`)
     - Kunci yang sudah `REVOKED` tidak dapat dipakai ulang pada tenant yang sama.

2. **Dukungan Multi-Key (`ACTIVE` + `GRACE`) dan Otoritas Database Tanpa Restart**
   - `TrustedOwnerKeys::trusted_owner_pubs` mengembalikan daftar terurut `[ACTIVE, GRACE...]`.
   - `FileOwnerKeys` (`atago-admit`) dan `FileOwnerPubMap` (`atago-server`) mendukung token status opsional ketiga (`active` atau `grace`, default `active`) dengan penegakan satu `active`, anti-duplikat, dan penolakan kunci Ed25519 lemah (`ADR-0099`: zero, identity, small-order, atau titik non-kanonik) via `load_strict_from_path` pada CLI startup (`crates/atago-admit/src/cli.rs`) maupun `atago-server`.
   - Saat tenant sudah memiliki baris di `atago.tenant_owner_keys` (`DbOwnerKeysLookup::Authoritative`), database menjadi sumber kebenaran tunggal sehingga pencabutan `REVOKED` berlaku seketika tanpa *restart* worker/server; jika semua kunci tenant `REVOKED`, sistem gagal tertutup (`OwnerKeyUnavailable`). Tenant yang belum diprovisikan di tabel (`NotProvisioned`) jatuh kembali ke kunci statis konfigurasi secara aman.
   - Penerbitan sertifikat baru (`handle_lane_b_cert_issue`) hanya menerima tanda tangan kunci `ACTIVE`, sedangkan verifikasi event masuk dan rilis karantina (`quarantine_release`, `handle_lane_b_quarantine_release`) menerima `ACTIVE` maupun `GRACE`.

3. **Seleksi Multi-Sertifikat Deterministik (`crates/atago-admit/src/admit_material.rs`)**
   - `read_all_certs` mengambil seluruh sertifikat milik aktor/approver (`ORDER BY issued_at DESC, cert_id ASC`), lalu `select_cert_for_action` memilih sertifikat pertama yang lolos `atago_core::capability_check::check_certificate` terhadap salah satu `owner_pubs` untuk aksi event terkait (`payload_hints_with_action`) dan waktu `inbox.occurred_at_us` (bukan jam dinding server).
   - Jika tidak ada pasangan yang cocok, pekerja tetap meneruskan sertifikat terbaru beserta `owner_pub` primer ke `atago_core::admit::admit()` agar penolakan `#11`/`#12` tetap menjadi hak tunggal *pure core*.
   - **Catatan Transisi `AuthorizeInput`:** `atago_core::admit_stages_authorize::AuthorizeInput` meneruskan satu `owner_pub` bersama untuk `actor_cert` dan `approver.cert`. Oleh karena itu, selama masa transisi `GRACE`, approver step-up harus memegang sertifikat aktif yang ditandatangani oleh kunci owner yang sama dengan sertifikat aktor (atau menerbitkan ulang sertifikat aktor di bawah kunci `ACTIVE` baru sebelum mencabut kunci `GRACE`).

4. **Kebijakan Isolasi Kesalahan Tenant (`worker_config.rs` & `tenant_loop.rs`)**
   - Menambahkan opsi konfigurasi `tenant_error_policy = halt_all | quarantine_tenant` (default `halt_all`).
   - Pada mode `quarantine_tenant`, kesalahan terisolasi milik satu tenant (mis. `OwnerKeyUnavailable`, `SessionNotActive`, `SessionTenantMismatch`, `InvalidDatabaseValue`, `AdmissionInconsistent`, `ReprocessDepthExceeded`, `RejectLogFailed`, atau `DatabasePermissionDenied`) hanya mengeviktasi tenant tersebut agar tenant lain tetap berjalan, sementara kegagalan infrastruktur global (`ClockUnavailable`, `SealSignerUnavailable`, `DatabaseUnavailable`, atau `Io` gagal tulis log ronde) tetap bersifat `Fatal` dan menghentikan worker secara *fail-closed*.

5. **Telemetri `unknown_actor_rejects` (`ADR-0029`)**
   - `BatchReport` mencatat `unknown_actor_rejects` ketika event batch ditolak karena `material.actor.is_none()`, tanpa mengubah kontrak biner maupun 10 `RejectCode` di `atago-core`. `RoundLogger` mencetak `unknown_actor_rejects=<n>` pada baris `ROUND` hanya saat nilainya `> 0`.

## Konsekuensi & Verifikasi

- Seluruh migrasi `0001`–`0026`, RBAC, `FORCE RLS`, trigger immutability/anti-replay, seleksi multi-sertifikat, pencabutan kunci tanpa *restart*, isolasi kesalahan tenant, serta `unknown_actor_rejects` diverifikasi secara lokal (`[A]`) melalui unit test pure (`phase9c_rotation_multicert_isolation_pure`, `lane_b_enrollment`) dan `scripts/test_db_phase9c.sh` (`db_phase9c_rotation_and_multicert`) pada klaster PostgreSQL 18 sementara.
