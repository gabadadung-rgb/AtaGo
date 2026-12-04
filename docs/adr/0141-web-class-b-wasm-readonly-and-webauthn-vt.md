# ADR-0141: Web Kelas B (`atago-wasm` Read-Only, WebAuthn/FIDO2, & `WEB_VIRTUAL_TERMINAL`)

- **Status:** Diterima (Fase 11D)
- **Tanggal:** 2026-12-04
- **Konteks Terkait:** `SAD §1.9`, `§2.1`, `§4.7`, `§4.8`, `§5.2`, `§6.2`, `§13`; `ADR-0004`, `ADR-0008`, `ADR-0011`, `ADR-0056`, `ADR-0121`, `ADR-0122`, `ADR-0125`, `ADR-0128`, `ADR-0129`

## 1. Konteks & Keputusan Arsitektur

Fase 11D melengkapi rangkaian klien multiplatform (`ADR-0122`) dengan antarmuka **Web Kelas B** untuk **Backoffice Owner** dan **Kasir Online (`WEB_VIRTUAL_TERMINAL`)** di bawah batas kepercayaan peramban (*browser sandbox*):

1. **Zero-Secret Browser (`SAD §1.9`, `§2.1`, `§6.2.1`):**
   - Peramban Kelas B dilarang keras menyimpan kunci privat Ed25519/ML-DSA-65, DEK SQLCipher, token sesi mentah, maupun antrean *event* luring di `localStorage`, `sessionStorage`, `IndexedDB`, `CacheStorage`, atau `OPFS`.
   - Autentikasi sesi menggunakan cookie `HttpOnly; Secure; SameSite=Strict` (`credentials: "include"`), sedangkan seluruh penandatanganan *event* kasir dilakukan secara daring di **server KMS** setelah memverifikasi asersi perangkat keras FIDO2/WebAuthn (`POST /v1/b/vt/events`, `ADR-0129`).

2. **Crate `crates/atago-wasm` (*Read-Only* Non-Rahasia):**
   - Menyediakan verifikasi sertifikat kapabilitas *read-only* (`verify_capability_cert_readonly` dengan status pencabutan eksplisit `is_revoked` & `verify_capability_cert_with_revoked_digests_readonly`), validasi kunci publik Ed25519 (`RFC 8032`), perhitungan deterministik `BLAKE3` (`compute_device_head_readonly`, `compute_chain_hash_readonly`), proyektor struk bilangan bulat (`build_receipt_preview_readonly` dengan skala `QTY_SCALE = 10_000`, nol *floating-point*), pembangun payload POS M-1 (`encode_vt_sale_payload_readonly`, `encode_vt_sale_reversal_payload_readonly`), serta codec CBOR deterministik Jalur B (`lane_b_codec`).
   - Mematuhi `#[deny(unsafe_code)]` (dengan `#[allow(unsafe_code)]` terbatas ketat pada delapan atribut ekspor simbol linker `#[no_mangle] pub extern "C"`), bebas `unwrap`/`expect`/`panic`/`float_arithmetic`/`indexing_slicing`, dan tidak bergantung pada `getrandom` maupun penyimpanan persisten.

3. **Lapisan Antarmuka Web (`apps/web/`) & Mode *Fail-Closed*:**
   - `security_guard.ts` menonaktifkan permukaan penyimpanan persisten browser (`localStorage`, `sessionStorage`, `indexedDB`, `caches`, `navigator.storage.getDirectory`), memaksa transport `HTTPS` di luar *loopback*, dan mengunci UI secara *fail-closed* saat `navigator.onLine === false`.
   - `webauthn_fido2.ts` mewajibkan `userVerification: "required"` pada upacara registrasi maupun asersi FIDO2 serta memverifikasi bit `UV` (`0x04`) di `authenticatorData`.
   - `lane_b_client.ts` & `cbor_deterministic.ts` memakai `bigint` untuk seluruh bilangan bulat dan menyandikan CBOR deterministik (`RFC 8949 §4.2.1`) ke `/v1/b/vt/policy`, `/v1/b/webauthn/register`, `/v1/b/vt/challenge`, dan `/v1/b/vt/events`.
   - Tenant berstatus `HIGH_VALUE` ditolak secara permanen (`HighValueTenantForbidden` / HTTP `403 WEB_VIRTUAL_TERMINAL_DISABLED`, `ADR-0128`), sedangkan transaksi di atas ambang *step-up* mewajibkan dua saksi FIDO2 dengan `actor_id` dan `challenge_id` yang berbeda.

## 2. Konsekuensi & Batas Bukti

- **Terverifikasi pada sesi ini (Ubuntu Linux):**
  - Kompilasi & pengujian unit/kontrak `crates/atago-wasm` (`7/7` lulus), uji integrasi lintas-*crate* `crates/atago-server/tests/wasm_lane_b_server_roundtrip.rs` (`2/2` lulus), `cargo clippy --all-targets -- -D warnings`, `apps/web/tests/web_security_contract_test.py`, serta seluruh `13/13` gerbang workspace `scripts/gates.sh`.
- **Menyusul pada siklus integrasi WebAssembly/Browser:**
  - Kompilasi target `wasm32-unknown-unknown` dengan `wasm-bindgen`/bundling produksi serta pengujian WebAuthn/FIDO2 end-to-end pada peramban fisik akan dijalankan setelah *toolchain* target `wasm32-unknown-unknown` dipasang.
