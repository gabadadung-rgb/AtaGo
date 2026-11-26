# ADR-0104: Kebijakan perlindungan perangkat vault, ambang RAM, dan batas penutupan Langkah 4

## Status
**Diterima** (2026-11-26; menutup `TODO(spec)` SAD v0.4.4 Bagian 6 & Bagian 14 untuk kebijakan tingkat perlindungan vault).

## Konteks
`ADR-0060` menetapkan pilihan kriptografi inti vault (P1-B Argon2id `new_with_secret`, K2 parameter berbeda per tingkat, K3-A XChaCha20-Poly1305, P2-D Android/iOS/Windows, P3 *fail-closed* di Android/iOS serta tingkat perangkat lunak berlabel *"perlindungan kasual"* di Windows, dan P4-C *passcode* wajib di iOS). `ADR-0065` menetapkan bahwa pemeriksaan *pre-flight* dijalankan sebelum `VaultGate::submit_pin` agar kegagalan platform tidak menghabiskan jatah 5 percobaan PIN.

Empat butir spesifikasi masih terbuka di `SAD-v0.4.4.md` Bagian 14:
1. Nilai enum tingkat perlindungan perangkat (`ProtectionLevel`) dan aturan evaluasi saat platform gagal melapor atau tingkat diturunkan secara paksa (*downgrade*).
2. Ambang minimum RAM fisik dan RAM tersedia untuk Argon2id tingkat perangkat lunak (`64 MiB, t=3, p=4`).
3. Tempat penyimpanan laporan tingkat perlindungan dan status *passcode* agar terbaca sebelum login maupun di basis data lokal.
4. Batas panjang minimum PIN saat pembuatan vault serta batas penutupan Langkah 4 untuk jembatan native OS.

## Keputusan

1. **Enum platform, tingkat perlindungan, dan status passcode (`atago-core`):**
   - `VaultPlatform` (`#[non_exhaustive]`): `Android`, `Ios`, `Windows`.
   - `ProtectionLevel` (`#[non_exhaustive]`): `Hardware`, `Software`, `Unavailable`.
   - `DevicePasscodeStatus`: `Enabled`, `Disabled`, `Unknown`.
   - Android dan iOS *fail-closed* (`HardwareKeystoreRequired`) bila tingkat bukan `Hardware`. iOS juga menolak (`DevicePasscodeRequired`) bila status *passcode* bukan `Enabled`.
   - Windows menerima `Hardware` (`19 MiB, t=2, p=1`) maupun `Software` (`64 MiB, t=3, p=4` dengan penanda `is_casual_protection = true` dan label `"perlindungan kasual"`). `Unavailable` selalu ditolak pada semua platform.

2. **Ambang RAM minimum tingkat perangkat lunak (`K2` software tier):**
   - Tingkat perangkat lunak wajib memakai Argon2id `64 MiB, t=3, p=4` dan tidak pernah diturunkan ke `19 MiB`.
   - Perangkat wajib melaporkan statistik memori (`DeviceMemoryMib`) dengan minimum **`1.536 MiB` (1,5 GiB)** RAM fisik total (`MIN_SOFTWARE_VAULT_RAM_MIB`) dan **`256 MiB`** RAM tersedia (`MIN_SOFTWARE_VAULT_AVAIL_RAM_MIB`). Angka 1.536 MiB mengakomodasi perangkat "RAM 2 GB" yang sebagian memorinya dicadangkan firmware/GPU (~1.800–1.950 MiB terbaca OS). Jika di bawah ambang atau tidak terbaca, vault ditolak *fail-closed* (`InsufficientDeviceMemory`).

3. **Anti-*downgrade* pada *pre-flight* (`ADR-0065`):**
   - Sebelum `VaultGate::submit_pin` dipanggil, `verify_blob_kdf_matches_policy` memastikan parameter Argon2id di kepala `vault_dek.blob` sama persis dengan `required_kdf` hasil evaluasi `DeviceSecurityPort`.
   - Jika tidak cocok (misalnya blob perangkat lunak dibuka di Android atau parameter diturunkan), vault mengembalikan `Err(DomainError::ProtectionDowngradeRejected)` pada tahap *pre-flight* tanpa mengurangi jatah 5 percobaan PIN.

4. **Panjang minimum PIN (`MIN_VAULT_PIN_LEN = 6`):**
   - PIN baru saat *provisioning* wajib minimal **6 byte** (`validate_new_pin_length` mengembalikan `PinTooShort`).
   - Saat pembukaan vault (`unlock_with_pin` / `unlock_with_policy`), panjang PIN tidak dipotong sebelum Argon2id agar tidak membuka jalur cepat penghapusan vault maupun merusak kompatibilitas vektor uji lama.

5. **Penyimpanan laporan perlindungan pra-login dan lokal:**
   - Laporan perlindungan disimpan di berkas metadata terautentikasi pra-login (`vault_meta.bin`, Irisan 4F-2) agar layar kunci dapat menampilkan status *"perlindungan kasual"* sebelum PIN dimasukkan, serta disalin ke tabel `local_meta` SQLCipher saat database dibuka.

6. **Batas penutupan Langkah 4 untuk adaptor OS:**
   - **Ditutup di Langkah 4:** Kontrak Rust (`atago-core`, `atago-vault-store`, `atago-vault-sql`, `atago-vault-platform`), titik masuk FFI C-ABI, serta verifikasi adaptor Windows CNG/TPM di host Windows 11.
   - **Dijadwalkan ke tahap klien Flutter (Langkah 8+):** Implementasi jembatan native Android Keystore (Kotlin) dan iOS Secure Enclave (Swift) dikerjakan langsung di kerangka proyek Flutter target (beserta syarat penutup #1–#2 `ADR-0060`).

## Konsekuensi
- Seluruh `TODO(spec)` kebijakan vault di `SAD-v0.4.4.md` Bagian 6 dan 14 terjawab tanpa mengubah kontrak byte 102 byte `VaultBlob` maupun Vektor Emas 005.
- Kelak saat dukungan peramban (*Web App* WASM/OPFS) dirancang, varian baru dapat ditambahkan ke `VaultPlatform` dan `ProtectionLevel` (`#[non_exhaustive]`) melalui ADR tersendiri tanpa merusak pemanggil yang ada.
