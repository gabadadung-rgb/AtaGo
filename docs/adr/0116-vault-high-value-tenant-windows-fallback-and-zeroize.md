# ADR-0116: Kebijakan Tenant Bernilai Tinggi, Alasan *Fallback* Windows Ter-Audit, dan Higiene *Zeroize* `PRAGMA key`

- **Status:** Diterima (2026-11-28)
- **Acuan SAD:** `docs/SAD-v0.4.5.md` Bagian 6, 8.1, 14; `ADR-0060`; `ADR-0065`; `ADR-0070`; `ADR-0104`

## Konteks

Setelah `ADR-0104` menutup nilai enum platform/tingkat perlindungan, ambang RAM (`1.536 MiB` total / `256 MiB` tersedia), *anti-downgrade* pre-flight, PIN minimal 6 byte, dan `vault_meta.bin`, `docs/SAD-v0.4.5.md` Bagian 14 masih menyisakan butir kebijakan *vault* berikut untuk sisi Rust:
1. Kebijakan *tenant* bernilai tinggi (*high-value tenant*).
2. Pemicu *fallback* Windows CNG/TPM yang dapat diaudit saat mode perangkat lunak (*"perlindungan kasual"*) aktif.
3. Penghapusan sisa salinan heksadesimal mentah pada `format!` saat membangun `PRAGMA key` SQLCipher (`Irisan 4D`, `atago-vault-sql`).

Sementara jembatan *native* Android Keystore (Kotlin) & iOS Secure Enclave (Swift) tetap berada di tahap klien Flutter, serta pengujian adaptor CNG/TPM nyata tetap memerlukan *host* Windows 11.

## Keputusan

1. **Kebijakan *tenant* bernilai tinggi (`VaultTierPolicy::HighValue`) dan opsi kebijakan (`VaultPolicyOptions`):**
   - Menambahkan `VaultTierPolicy` (`Standard` sebagai bawaan, `HighValue` untuk *tenant* bernilai tinggi) dan `VaultPolicyOptions` pada `atago_core::vault_policy`.
   - `VaultTierPolicy::HighValue` mewajibkan `ProtectionLevel::Hardware` pada **seluruh** platform termasuk Windows (mode `Software` / *"perlindungan kasual"* langsung ditolak *fail-closed* dengan `DomainError::HardwareKeystoreRequired`), tanpa membakar jatah 5 percobaan PIN pada `VaultSession::unlock_with_options` dan `DiskVault::unlock_with_options`.
2. **Alasan *fallback* Windows CNG/TPM yang dapat diaudit (`WindowsFallbackReason`):**
   - Menambahkan enum `WindowsFallbackReason` (`TpmAbsentOrDisabled`, `CngPlatformProviderUnavailable`, `TpmKeyStorageFailed`) serta metode bawaan `DeviceSecurityPort::windows_fallback_reason(&self)` dan `StaticSecurityAdapter::with_fallback_reason(...)` (`atago-vault-platform`).
   - Pada `VaultPolicyOptions::strict_standard()` (`require_auditable_fallback = true`), `Windows + Software` tanpa `WindowsFallbackReason` ditolak *fail-closed* (`DomainError::WindowsFallbackReasonRequired`); sebaliknya, klaim alasan *fallback* pada platform non-Windows atau tingkat `Hardware` ditolak (`DomainError::InconsistentProtectionReport`).
3. **Metadata pra-login `vault_meta.bin` versi 2 (46 byte) dan penyimpanan `local_meta`:**
   - Menjaga kompatibilitas penuh format versi 1 (`44` byte untuk `Standard` tanpa *fallback*), serta menulis versi 2 (`46` byte terautentikasi BLAKE3) bila `HighValue` atau `WindowsFallbackReason` hadir. `DiskVault::unlock_with_options` memverifikasi kesamaan `tier_policy` dan `windows_fallback_reason` terhadap `vault_meta.bin` pada tahap *pre-flight* sebelum menghabiskan jatah PIN.
   - `atago-vault-sql` (`record.rs`) menyimpan `protection_tier_policy` dan `protection_windows_fallback` atomik ke `local_meta` bersama laporan perlindungan lainnya.
4. **Higiene *zeroize* RAM pada `PRAGMA key` SQLCipher (`atago-vault-sql`):**
   - Mengganti pasangan `encode_dek_hex` + `Zeroizing::new(format!(...))` di `apply_raw_key` dengan `build_pragma_key`, yang menulis `PRAGMA key = "x'<64-hex>'";` langsung ke satu `Zeroizing<String>` berkapasitas tepat (`capacity() == len()`), tanpa `format!()` dan tanpa realokasi heap sementara.

## Konsekuensi dan Batas Bukti

- Tidak ada perubahan pada byte kontrak `VaultBlob` (102 byte), `Vektor Emas 005`, `admit()`, maupun skema SQL server / migrasi.
- Seluruh unit/integrasi `atago-core`, `atago-vault-platform`, `atago-vault-store`, `atago-vault-sql`, `atago-sim`, serta 13/13 gerbang `scripts/gates.sh` lulus pada WSL Linux.
- **Yang tetap di luar cakupan sesi ini:** eksekusi langsung adaptor Windows CNG/TPM di Windows 11, jembatan *native* Android Keystore (Kotlin) dan iOS Secure Enclave (Swift) pada proyek Flutter (`ADR-0104` butir 6), serta pembuktian tingkat perangkat keras atas penimpaan memori RAM fisik OS di luar batas `#![forbid(unsafe_code)]`. Nomor ADR bebas berikutnya `0117`.
