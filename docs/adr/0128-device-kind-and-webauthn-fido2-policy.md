# ADR-0128: Diskriminator `device_kind`, Kebijakan Tenant `WEB_VIRTUAL_TERMINAL`, & Witness WebAuthn/FIDO2 (Fase 9B-1)

- **Status:** Diratifikasi (2026-12-01)
- **Menggantikan / Memperluas:** `ADR-0125`, `ADR-0126`
- **Bagian SAD Terkait:** `docs/SAD-v0.4.7.md` §1, §2.1, §4.5, §4.8, §5.2, §6.2, §8.1, §9, §10

## Konteks

Pada Fase 9A (`ADR-0125` s.d. `ADR-0127`), seluruh perangkat tenant masih diasumsikan sebagai perangkat lapangan berkunci perangkat keras (`OFFLINE_VAULT`). Memasuki Fase 9B (Mode Terminal Web Virtual), sistem harus membedakan perangkat `OFFLINE_VAULT` dari `WEB_VIRTUAL_TERMINAL` yang penandatanganan event-nya didelegasikan ke KMS/server setelah otentikasi kuat WebAuthn/FIDO2, tanpa menyentuh maupun melemahkan jalur `atago_core::admit()` maupun kontrak biner Bagian 4.

Secara khusus, SAD §6.2 dan §8.1 mewajibkan:
1. Perangkat baru dan perangkat lama tetap dibedakan secara eksplisit melalui `device_kind`, dengan nilai bawaan aman `OFFLINE_VAULT`.
2. Mode `WEB_VIRTUAL_TERMINAL` harus bersifat *opt-in* (`web_virtual_terminal_enabled = false` secara bawaan) hanya untuk tenant bertier `STANDARD`, dan **terkunci mati secara struktural** (`web_virtual_terminal_enabled = false`) untuk tenant bertier `HIGH_VALUE`.
3. Kredensial WebAuthn/FIDO2 aktor (`ES256` P-256 atau `EdDSA` Ed25519) dan bukti witness asersi (`webauthn_assertion_witnesses`) harus memiliki batas validasi kriptografi ketat (`userVerification = required`, anti-rollback `signCount`, binding `rpIdHash`/`origin`/tantangan sekali pakai) serta jejak audit *append-only* untuk diverifikasi oleh `atago-auditor`.

## Keputusan

1. **Migrasi Skema `0024_device_kind_and_fido2_witness.sql`:**
   - Menambahkan kolom `vault_tier_policy text NOT NULL DEFAULT 'STANDARD'` (`'STANDARD' | 'HIGH_VALUE'`) dan `web_virtual_terminal_enabled boolean NOT NULL DEFAULT false` ke `atago.tenants`, disertai constraint `chk_tenants_high_value_vt_disabled` (`vault_tier_policy <> 'HIGH_VALUE' OR web_virtual_terminal_enabled = false`).
   - Menambahkan kolom `device_kind text NOT NULL DEFAULT 'OFFLINE_VAULT'` (`'OFFLINE_VAULT' | 'WEB_VIRTUAL_TERMINAL'`) ke `atago.tenant_devices`.
   - Menambahkan tabel `atago.actor_webauthn_credentials` (mendukung algoritma COSE `-7` / `ES256` dan `-8` / `EdDSA`, `sign_count`, serta pencabutan `revoked_at`) dan tabel `atago.webauthn_assertion_witnesses` (unik per `(tenant_id, event_id, witness_role)` dan `(tenant_id, challenge_id)`, mewajibkan `user_verified = true`, serta dilindungi trigger `trg_webauthn_assertion_witnesses_append_only` yang menolak `UPDATE` dan `DELETE` dengan `ERRCODE 42501`).
   - Kedua tabel baru menerapkan `ENABLE` + `FORCE ROW LEVEL SECURITY` dengan kebijakan isolasi `tenant_id = atago.current_tenant()`, `REVOKE ALL` dari `PUBLIC`, serta hanya memberi `GRANT SELECT` kepada `atago_auditor` dan `atago_owner_reader`.
   - Menambahkan 4 RPC `SECURITY DEFINER` milik `atago_migrator` (`SET search_path = pg_catalog, atago`) yang dipanggil oleh `atago_auth_user` di bawah gerbang sesi aktif `OWNER` (`current_lane_b_session()`):
     - `atago.lane_b_set_tenant_vt_policy`
     - `atago.lane_b_enroll_virtual_terminal`
     - `atago.lane_b_register_webauthn_credential`
     - `atago.lane_b_revoke_webauthn_credential`
   - Menambahkan 1 RPC pre-auth `SECURITY DEFINER` milik `atago_rls_resolver` (`atago.lane_b_issue_vt_fido2_challenge`) yang menggunakan kembali `atago.lane_b_challenges` dengan *flood cap* 16 tantangan per `(tenant_id, device_id, actor_id)` menggunakan `pg_advisory_xact_lock` khusus antrean tantangan dan perilaku anti-enumerasi (`stored boolean`, mengembalikan tetap tantangan sintetis tanpa baris DB apabila tenant `HIGH_VALUE`/nonaktif/beku, perangkat bukan `WEB_VIRTUAL_TERMINAL` aktif ber-lease valid, atau aktor terkunci/tanpa passkey aktif).
2. **Representasi `DeviceKind` di `atago-core` & `atago-admit`:**
   - Menambahkan `pub enum DeviceKind { #[default] OfflineVault, WebVirtualTerminal }` beserta `as_str()` dan `parse()` di `crates/atago-core/src/device_record.rs` tanpa mengubah field `DeviceRecord` maupun signature `atago_core::admit()`.
   - Menambahkan `parse_device_kind()` di `crates/atago-admit/src/lookup_device.rs` dan memvalidasi kolom `device_kind` pada `read_device()`.
3. **Verifikator WebAuthn/FIDO2 Murni & Rute Jalur B di `atago-server`:**
   - Menambahkan `crates/atago-server/src/webauthn.rs` dengan parser COSE deterministik (tanpa menambah crate eksternal baru) untuk `ES256` (P-256 via `openssl`) dan `EdDSA` (Ed25519 via `atago_core::signature`), serta `verify_fido2_assertion` yang wajib memverifikasi bit `UP` (`0x01`) dan `UV` (`0x04`), `rpIdHash = sha256(rp_id)`, `type = "webauthn.get"`, `challenge` base64url no-pad, `origin` persis, penolakan `crossOrigin = true`, peningkatan `signCount` anti-rollback (dengan pengecualian standar WebAuthn `0 -> 0` bagi authenticator tanpa counter), dan tanda tangan kriptografis penuh.
   - Menambahkan rute `POST /v1/b/vt/policy`, `POST /v1/b/vt/devices/enroll`, `POST /v1/b/webauthn/register`, `POST /v1/b/webauthn/revoke`, dan `POST /v1/b/vt/challenge` pada transport TLS 1.3 + HSTS beserta pemetaan `ServerError::WebVirtualTerminalDisabled` (`403 WEB_VIRTUAL_TERMINAL_DISABLED`), `InvalidWebAuthnCredential` (`422`), dan `InvalidFido2Assertion` (`422`).

## Alternatif yang Ditolak

- **Menambahkan crate pihak ketiga baru untuk WebAuthn/COSE (mis. `webauthn-rs` atau `coset`):** Ditolak karena berisiko memicu pelanggaran kebijakan dependensi tunggal `cargo-deny` (`multiple-versions = "deny"`) dan memperluas permukaan kode tidak aman, sedangkan `openssl` dan `atago-core` sudah menyediakan seluruh primitif P-256, SHA-256, dan Ed25519 yang dibutuhkan.
- **Menyimpan kunci privat KMS di tabel perangkat atau melewati validasi `HIGH_VALUE` di level aplikasi saja:** Ditolak; kunci penandatanganan KMS tidak pernah disimpan di DB (`SAD §9`), dan larangan `HIGH_VALUE` dikunci sekaligus oleh *CHECK constraint* PostgreSQL, RPC `SECURITY DEFINER`, serta handler server.

## Konsekuensi

- Tenant eksisting otomatis berstatus `STANDARD` dengan `web_virtual_terminal_enabled = false`, dan seluruh perangkat lama otomatis berstatus `OFFLINE_VAULT`.
- Kontrak `atago_core::admit()` dan seluruh Golden Vector 001–004 tidak berubah sebyte pun.
- Irisan berikutnya (**9B-2**) akan menggunakan tabel `actor_webauthn_credentials`, `lane_b_challenges`, dan `webauthn_assertion_witnesses` bersama `VirtualTerminalSigner` (KMS/OpenBao Transit) untuk memproduksi dan memverifikasi event `WEB_VIRTUAL_TERMINAL` menuju `sync_inbox` dan `atago-admit`.
