# ADR-0140: Klien Tipis iOS SwiftUI via `atago-ffi` (`UniFFI`), `Secure Enclave`, `LocalAuthentication`, dan HAL Periferal (Fase 11C)

- **Status:** Diterima (`Fase 11C`)
- **Tanggal:** 2026-12-04
- **Acuan:** `docs/SAD-v0.4.7.md` (§1, §2.1, §6.1, §6.2, §8.1, §10, §12, §13), `CLAUDE.md`, `ADR-0122`, `ADR-0137`, `ADR-0138`

## Konteks

Setelah `atago-client-engine` (Fase 10C / `ADR-0137`), jembatan Android `atago-ffi` (Fase 11A / `ADR-0138`), dan `atago-agent` + Windows CNG (Fase 11B / `ADR-0139`) selesai, `ROADMAP.md` menjadwalkan **Fase 11C** untuk klien iOS (`Swift + SwiftUI`) di atas kontrak `atago-client-engine` / `atago-ffi` yang sama.

Pada kondisi sebelumnya, `crates/atago-ffi` belum mendukung tipe `staticlib` untuk penautan `.xcframework`, konstruktornya masih *hardcode* label `"StrongBox/TEE"` milik Android, dan belum tersedia lapisan Swift untuk *hardware keystore* iOS (`Secure Enclave` + wajib *passcode*), biometrik `LocalAuthentication`, keypad PIN *zeroize*, serta HAL printer/scanner.

## Keputusan

1. **Perluasan `crates/atago-ffi` tanpa mematahkan Fase 11A:**
   - Menambahkan `"staticlib"` pada `crate-type` di `crates/atago-ffi/Cargo.toml` tanpa menambah dependensi baru ke `Cargo.lock`.
   - Menambahkan tipe `FfiVaultPlatform`, `FfiDevicePasscodeStatus`, `FfiVaultTierPolicy`, `FfiIosSecurityReport`, `FfiIosEngineConfig`, dan *trait callback* `FfiIosKeystoreBridge` (`crates/atago-ffi/src/types.rs` & `src/ios.rs`).
   - Menambahkan `FfiEngineHandle::new_ios(...)` dengan gerbang *fail-closed*: mewajibkan `FfiProtectionLevel::Hardware`, `secure_enclave_supported == true`, `FfiDevicePasscodeStatus::Enabled`, URL server `https://`, serta minimal 2 SPKI pin unik (`MIN_SPKI_PIN_COUNT..=MAX_SPKI_PIN_COUNT`).
   - Menambahkan `unlock_with_pin`, `unlock_with_local_auth`, `record_failed_pin_attempt` (transisi `WipedLocked` + `SessionLocked { PinWipe }` pada percobaan gagal ke-5), `lock_session`, dan `record_activity`, sambil menjaga `FfiEngineHandle::new(...)` Android tetap utuh.
2. **Keamanan `Secure Enclave` & `LocalAuthentication` (`apps/ios/Sources/AtaGoSecurity/`):**
   - `IosSecureEnclaveKeystore` membungkus *device secret* 32-byte memakai kunci P-256 non-ekspor di `Secure Enclave` (`kSecAttrTokenIDSecureEnclave`, `.eciesEncryptionCofactorVariableIVX963SHA256AESGCM`) dengan kelas aksesibilitas Keychain `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`, serta gagal-tertutup (*fail-closed*) apabila *passcode* OS nonaktif atau perangkat tidak memiliki `Secure Enclave`.
   - `IosLocalAuthAdapter` memanfaatkan `LAContext` (`biometryCurrentSet`) hanya sebagai pembuka kunci cepat pasca-aktivasi PIN awal dengan fallback wajib ke keypad PIN; penghitung 5 gagal PIN (*wipe*) tetap dikendalikan Rust.
   - `PinByteBuffer` menyimpan digit PIN pada `[UInt8]` mutable (bebas `Swift.String` *immutable*) yang langsung di-nolkan (*zeroize*) melalui `defer` seusai diserahkan ke FFI.
3. **HAL Tipis & UI SwiftUI Tanpa Logika Bisnis (`apps/ios/Sources/AtaGoHal/` & `AtaGoApp/`):**
   - `EscPosCommandBuilder` hanya merender `ReceiptPrintSnapshot` (cerminan `FfiReceiptViewState`) tanpa aritmetika uang/stok dan membersihkan byte kontrol `< 0x20` dari teks cetak.
   - Transport printer mendukung BLE GATT (`IosBlePrinterTransport`) dan LAN TCP terkonfigurasi eksplisit (`IosLanPrinterTransport`, terisolasi khusus byte cetak struk), serta pemindai kamera/HID (`IosBarcodeScannerHal`).
   - `AtaGoEngineActor` mengisolasi seluruh panggilan FFI ke luar `@MainActor`; `AtaGoAppStateStore` langsung mengunci layar dan me-*wipe* buffer saat menerima `SessionLocked`; `Info.plist` menonaktifkan `NSAllowsArbitraryLoads`.

## Alternatif yang Ditolak

- **Menyimpan *device secret* polos di Keychain tanpa enkripsi `Secure Enclave`:** Ditolak karena tidak membuktikan keterikatan perangkat keras `Secure Enclave` secara aktif (`SAD §6.1`).
- **Mengizinkan *software fallback* pada iOS/simulator:** Ditolak karena melanggar kebijakan *fail-closed* iOS pada `SAD §6.1`.
- **Menghitung total/kembalian struk di Swift atau menyimpan PIN pada `SecureField` `String`:** Ditolak karena melanggar aturan *Zero-Logic UI* dan higiene PIN (`SAD §6.2`, `§13`).
- **Menghapus bungkus DEK saat wajah/sidik jari gagal terbaca:** Ditolak agar kegagalan sensor biometrik tidak menyebabkan *crypto-shredding* tak disengaja; kegagalan biometrik langsung diarahkan ke keypad PIN.

## Konsekuensi

- Klien Android (11A) dan iOS (11C) berbagi kontrak `atago-ffi` & `atago-client-engine` yang sama dengan gerbang *fail-closed* per platform.
- Penautan penuh `.xcframework` di Xcode tetap memerlukan langkah kompilasi `aarch64-apple-ios` pada lingkungan macOS.

## Bukti (Terukur di Terminal Ubuntu Linux)

- `cargo test -p atago-ffi --locked`: lulus (`1/1` uji unit `formatting` + `4/4` uji kontrak `tests/ios_ffi_contract.rs`).
- `cargo test -p atago-sim --locked`: lulus.
- `./scripts/gates.sh`: lulus **13/13 (`OK gates`)** — `fmt`, `secrets`, `produksi`, `clippy`, `test`, `test workspace`, `core no getrandom`, `uji core no getrandom`, `uji check_secrets`, `uji gates`, `uji gates strict`, `uji check_deny` (`68/68`), dan `deny` (`advisories ok, bans ok, licenses ok, sources ok`).
- Audit statis pada `apps/ios/Sources/`: `0` penggunaan `UserDefaults`/`AppStorage`/`http://`/`NSLog`/`print(` dan `0` tipe `Float`/`Double`.

## Batas Bukti

- Pengujian sesi ini berjalan di Ubuntu Linux (tanpa Xcode/macOS SDK maupun perangkat iPhone/iPad fisik); kompilasi modul `SwiftUI`/`Security.framework`/`LocalAuthentication`/`CoreBluetooth` menjadi `.xcframework` serta verifikasi runtime fisik `Secure Enclave`, Face ID/Touch ID, dan printer Bluetooth/LAN fisik belum tercakup pada bukti sesi ini.
