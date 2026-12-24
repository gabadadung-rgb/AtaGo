# ADR-0183: Pemisahan Crate FFI Pemilik (`atago-owner-ffi`) dan Komposisi Mobile Tunggal (`atago-mobile-ffi`)

- **Status:** Disetujui (S0 Ratified)
- **Tanggal:** 2026-12-24
- **Terkait:** `ADR-0138`, `ADR-0179` (`H3`), `ADR-0180`, `ADR-0182`, `docs/rfc/owner-vault-split-v1.md`

## Konteks

`ADR-0179` (`H3`) menegakkan bahwa seluruh crate batas Kasir (`atago-ffi`, `atago-agent`, `atago-wasm`) tidak boleh memuat simbol maupun alur akses `OwnerVault` (8 token `H3` dipindai oleh `crates/atago-core/tests/h3_owner_vault_r2_guard.rs`). Pada integrasi aplikasi Android `id.atago.pos` (1 APK untuk warung dengan peran Pemilik dan Kasir), jalur unlock sesi Pemilik (`UnlockOwnerVaultV2` + `OwnerSessionProof`), onboarding Pemilik (`register_store_direct`, `prepare_claim_genesis`, `commit_claim_genesis`), dan pemulihan kode Pemilik (`reset_owner_pin_with_recovery`) sempat ditempatkan langsung di `crates/atago-ffi/src/`, yang memicu kegagalan gerbang `h3_r2_boundary_crates_contain_zero_owner_vault_tokens`.

Di sisi lain, memuat dua file `.so` terpisah di satu APK Android tidak aman untuk berbagi `Arc<ClientEngineHandle>` (allocator, runtime Tokio, dan handle SQLCipher terpisah) serta menggandakan ukuran dependensi statis (OpenSSL, SQLCipher, ML-DSA).

## Keputusan

Memisahkan batas sumber crate FFI menjadi **3 crate** dengan tetap mempertahankan distribusi **1 APK** (`1 cdylib`):

1. **`crates/atago-ffi` (murni batas Kasir & operasional POS — `rlib`, `cdylib`, `staticlib`)**
   - Menampung `FfiLiveEngineHandle` (POS, katalog, pencarian AI `atago-neuro`, keranjang, shift, sinkronisasi, `unlock_with_pin` khusus `RoleClass::Cashier` yang *fail-closed* bila diberi slot `RoleClass::Owner`) dan `FfiOnboardingHandle` (alur *join* Kasir, parse QR, status enrollment).
   - Tetap bersih 100% dari token `H3`, `OwnerSessionProof`, `OWNER_HPP_CAPABILITY_ACTION`, dan `reset_owner_pin_with_recovery`.
   - Menyediakan hook Rust non-UniFFI (`#[doc(hidden)]`) yang netral (0 token `H3`) agar crate Pemilik dapat berbagi satu instance `ClientEngineHandle` dan `UnlockableDeviceSigner` tanpa membuka `vault.db` dua kali.
   - Tetap bisa dibangun mandiri bila kelak dirilis APK khusus tablet Kasir tanpa kode Pemilik.

2. **`crates/atago-owner-ffi` (crate khusus otoritas Pemilik — `rlib`)**
   - Bergantung pada `atago-ffi`, `atago-client-engine`, `atago-core`, `uniffi`, dan `zeroize`.
   - Menampung seluruh alur berotoritas Pemilik:
     - `FfiOwnerAccessHandle` (dibungkus di atas `Arc<FfiLiveEngineHandle>` tunggal): `unlock_owner_with_pin` (`UnlockOwnerVaultV2` + `build_owner_session_proof`, *fail-closed* bila slot Kasir) dan `recover_vault_with_code` (`reset_owner_pin_with_recovery` + koordinasi `open_recovery_drain_only`).
     - `FfiOwnerOnboardingHandle`: `register_store_direct`, `prepare_claim_genesis`, `commit_claim_genesis`, dan `persist_owner_pub_anchor`.
   - Dipindai oleh `scan_owner_vault_code_hygiene` di `h3_owner_vault_r2_guard.rs` (0 `f32`/`f64`, 0 `unsafe` pada sumber, 0 `#[allow(`) serta mewarisi `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::float_arithmetic, clippy::indexing_slicing)]`.

3. **`crates/atago-mobile-ffi` (crate komposisi tipis 1 APK — `cdylib`)**
   - Tanpa logika bisnis; hanya menautkan `atago-ffi` + `atago-owner-ffi` menjadi satu pustaka natif `libatago_mobile_ffi.so`.
   - `scripts/build_android_ffi.sh` membangun `atago-mobile-ffi` dan menjalankan `uniffi-bindgen` dengan konfigurasi `uniffi.mobile.toml` untuk menghasilkan paket Kotlin `uniffi.atago_ffi` dan `uniffi.atago_owner_ffi` yang merujuk ke `libatago_mobile_ffi.so` tunggal.

## Batas Keamanan

- Pemisahan ini menegakkan isolasi **level crate, sumber kode, binding UniFFI, dan gerbang CI** tanpa melonggarkan `h3_owner_vault_r2_guard.rs`.
- Pertahanan runtime utama tetap berada pada pemisahan fisik `OwnerVaultDb`, `DEK_owner` di halaman memori terkunci terpisah, bukti kriptografis `OwnerSessionProof`, *zeroization*, dan *idle lock* 120 detik.
- Karena 1 APK berjalan dalam satu proses OS Android, isolasi memori antar-UID OS hanya berlaku bila kelak dibangun sebagai dua aplikasi/perangkat terpisah (yang kini langsung didukung dengan membangun `atago-ffi` tanpa `atago-owner-ffi`).

## Konsekuensi & Rencana Irisan

- **S0:** Ratifikasi `ADR-0183` dan catatan adendum di `docs/rfc/owner-vault-split-v1.md`.
- **S1:** Buat `crates/atago-owner-ffi`, pindahkan seluruh alur Pemilik dari `atago-ffi`, perluas `h3_owner_vault_r2_guard.rs` untuk memeriksa hygiene `atago-owner-ffi/src`, tambah uji negatif *fail-closed* `atago-ffi` menolak unlock Pemilik.
- **S2:** Buat `crates/atago-mobile-ffi`, perbarui `scripts/build_android_ffi.sh`, `Cargo.toml` workspace, dan `scripts/check_deny.sh` (`LOCAL_UNLICENSED`).
- **S3:** Sambungkan lapisan Kotlin Android (`NativeLibraryLoader`, `UniffiLivePorts`, `LiveFfiPorts`) ke `atago_mobile_ffi` + `uniffi.atago_owner_ffi`, uji unit dan perangkat fisik.
- **S4:** Verifikasi penuh `./scripts/gates.sh` (13/13) dan `./scripts/check_deny.sh`, lalu commit.
