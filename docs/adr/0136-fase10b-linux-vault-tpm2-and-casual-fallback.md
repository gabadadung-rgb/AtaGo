# ADR-0136: Perluasan `VaultPlatform::Linux`, Dukungan TPM 2.0 (`/dev/tpmrm0`), dan *Fallback* `"perlindungan kasual"` (`Fase 10B`)

- **Status:** Diterima untuk Spesifikasi Fase 10B
- **Tanggal:** 2026-12-03
- **Komponen:** `atago-core`, `atago-vault-platform`, `atago-vault-store`, `atago-vault-sql`
- **ADR Terkait:** `ADR-0054`–`0072`, `ADR-0104`, `ADR-0116`, `ADR-0122`, `ADR-0135`

## 1. Konteks
`ADR-0122` (Pilihan `1B`) dan `docs/SAD-v0.4.7.md` Bagian 6 & 8.1 mewajibkan dukungan *vault* lokal untuk perangkat kasir **Linux** agar sepadan dengan jaring pengaman Windows (`ADR-0104`, `ADR-0116`):
1. Mode perangkat keras melalui antarmuka TPM 2.0 Linux (`/dev/tpmrm0`, parameter Argon2id `19 MiB`, `t=2, p=1`).
2. Mode perangkat lunak teraudit (*"perlindungan kasual"*) pada `VaultTierPolicy::Standard` ketika TPM 2.0 absen, tidak dapat diakses, atau gagal menyimpan kunci: wajib Argon2id **`64 MiB`, `t=3, p=4`** (anti-*downgrade*), lolos pemeriksaan ambang RAM (`>= 1.536 MiB` fisik total dan `>= 256 MiB` tersedia), izin berkas rahasia `0600` (atau *kernel keyring*), penanda `"perlindungan kasual"` pada metadata pra-login (`vault_meta.bin`), serta pencatatan `LinuxFallbackReason` di `local_meta` agar terlihat oleh pemilik.
3. Kebijakan **`VaultTierPolicy::HighValue`** wajib *fail-closed* (`DomainError::HardwareKeystoreRequired`) apabila perangkat keras TPM 2.0 tidak tersedia.

Selain itu, pengujian lintas mesin/CI tidak selalu memiliki perangkat fisik `/dev/tpmrm0`, sehingga adaptor TPM 2.0 harus mendukung uji deterministik tanpa melemahkan proteksi produksi maupun melanggar batas `#![forbid(unsafe_code)]`, kemurnian `atago-core`, dan `deny.toml`.

## 2. Keputusan Arsitektur

### 2.1 Kontrak Kebijakan Inti (`atago-core`)
1. **Platform & Alasan *Fallback* (`vault_policy.rs`, `ports.rs`, `error.rs`):**
   - Menambahkan `VaultPlatform::Linux` dan enum `LinuxFallbackReason` (`TpmAbsentOrDisabled`, `TpmDevicePermissionDenied`, `TpmKeyStorageFailed`).
   - Menambahkan `DomainError::LinuxFallbackReasonRequired` dengan pesan pengguna bahasa Indonesia netral, serta memperbarui cabang *exhaustive match* pada `payload_shape.rs` dan `capability_check.rs`.
   - Menambahkan metode bawaan `DeviceSecurityPort::linux_fallback_reason(&self) -> Option<LinuxFallbackReason>` dan medan `ProtectionAssessment.linux_fallback_reason`.
2. **Evaluasi Linux (`evaluate_linux`) & Konsistensi Lintas Platform:**
   - `VaultPlatform::Linux` + `ProtectionLevel::Hardware`: memakai parameter hardware (`19 MiB, t=2, p=1`), `is_casual_protection = false`, `linux_fallback_reason = None`.
   - `VaultPlatform::Linux` + `ProtectionLevel::Software`: ditolak *fail-closed* (`HardwareKeystoreRequired`) pada `VaultTierPolicy::HighValue`; pada `Standard`, wajib `64 MiB` (`t=3, p=4`), cek RAM `>= 1.536 MiB` total & `>= 256 MiB` tersedia, menyetel `is_casual_protection = true`, serta mewajibkan `LinuxFallbackReason` saat `require_auditable_fallback = true`.
   - `validate_fallback_consistency` memastikan laporan alasan *fallback* Windows tidak muncul pada Linux/Android/iOS/Hardware, dan `LinuxFallbackReason` hanya hadir pada `Linux + Software`.

### 2.2 Adaptor TPM 2.0 `/dev/tpmrm0` Bebas `unsafe` (`atago-vault-platform`)
1. **Protokol Biner TPM 2.0 Part 3 Langsung (`linux_tpm.rs`):**
   - Mengimplementasikan pembingkaian perintah/respons biner TPM 2.0 Part 3 dalam Pure Safe Rust (`#![forbid(unsafe_code)]`) tanpa menambah dependensi C/TSS eksternal (`TPM2_GetCapability`, `TPM2_CreatePrimary`, `TPM2_Create`, `TPM2_Load`, `TPM2_Unseal`, `TPM2_FlushContext`) di atas trait `Tpm2Transport` (beserta blanket impl `for &T`).
   - `DevTpmRm0Transport` memeriksa node perangkat karakter Unix pada `/dev/tpmrm0` dan mengklasifikasikan galat izin vs absen (`classify_open_io_error`).
   - `LinuxTpmDeviceSecret<T>` membuka berkas *sealed blob* berizin ketat `0600` (tanpa pernah membuat berkas secara diam-diam saat membuka), memegang perantara dan keluaran rahasia 32-byte di dalam `Zeroizing`, serta `provision_linux_tpm_secret` melakukan *sealing* baru secara atomik.
   - `VirtualTpm2Transport` (`#[doc(hidden)]`) menyediakan simulator TPM 2.0 deterministik in-memory untuk pengujian CI/mesin dev tanpa TPM fisik, mencakup pengikatan seed, kegagalan *unseal* lintas perangkat, serta penyuntikan galat izin/penyimpanan.
2. **Deteksi Keamanan Linux (`security.rs`):**
   - `LinuxSecurityAdapter` menyediakan `probe_system`, `probe_with_transport`, `from_probe_result`, dan `with_passcode_status`, yang melaporkan `ProtectionLevel::{Hardware, Software}` beserta `LinuxFallbackReason` yang akurat dan statistik RAM sistem (`/proc/meminfo` pada host atau injeksi deterministik untuk uji).
   - `StaticSecurityAdapter` diperluas dengan `linux_fallback_reason` dan `with_linux_fallback_reason`.

### 2.3 Persistensi Metadata Pra-Login & SQLCipher (`atago-vault-store`, `atago-vault-sql`)
1. **`vault_meta.bin` (`atago-vault-store`):**
   - Menambahkan `TAG_PLATFORM_LINUX = 4` dan tag `4..=6` pada `OFF_FALLBACK` (`[13]`) di header v2 (46 byte terautentikasi BLAKE3), tetap mempertahankan layout v1 (44 byte) untuk `Standard` tanpa *fallback*.
   - `VaultProtectionMeta::is_casual_protection()` mencakup `(VaultPlatform::Linux, ProtectionLevel::Software)` sehingga layar pra-login menampilkan label `"perlindungan kasual"`.
   - `DiskVault::unlock_with_options` memverifikasi kesesuaian `meta.linux_fallback_reason == assessment.linux_fallback_reason` pada tahap *pre-flight* sebelum menghabiskan percobaan PIN.
2. **`local_meta` SQLCipher (`atago-vault-sql`):**
   - `record.rs` memetakan `VaultPlatform::Linux => "linux"`, menyimpan `META_KEY_LINUX_FALLBACK = "protection_linux_fallback"`, dan mengembalikan `StoredProtectionReport.linux_fallback_reason` agar status *fallback* dapat diaudit oleh pemilik.

## 3. Alternatif yang Ditolak
- **Menggunakan *binding* C `tss-esapi` / `libtss2-sys`:** Ditolak karena membutuhkan header sistem `libtss2-dev`, membawa permukaan FFI `unsafe`, dan berisiko memicu konflik versi/`cargo-deny` pada lingkungan build lintas mesin. Pembingkaian biner TPM 2.0 Part 3 langsung di Pure Safe Rust menjaga `#![forbid(unsafe_code)]`, nihil perubahan `Cargo.lock`/`deny.toml`, dan uji port deterministik.
- **Memaksa Linux selalu *fail-closed* tanpa TPM 2.0 pada semua *tier*:** Ditolak sesuai `ADR-0122` pilihan `1B` agar perangkat kasir UMKM Linux tanpa TPM 2.0 tetap dapat berjalan di profil `Standard` dengan perlindungan berlapis (`64 MiB` Argon2id, cek RAM, `0600`, label `"perlindungan kasual"`, dan *fail-closed* penuh pada `HighValue`).

## 4. Konsekuensi
- Bagian Linux TPM 2.0 / `1B` pada utang `ADR-0104`, `ADR-0116`, dan `ADR-0122` di `ROADMAP.md` resmi ditutup untuk implementasi dan pengujian protokol deterministik (`ADR-0136`), sementara pengujian fisik di perangkat target Linux maupun adaptor Windows CNG/TPM, Android Keystore, iOS Secure Enclave, dan `atago-agent` tetap berada pada Fase `11A`–`11C`.
- Tidak ada perubahan pada format 102-byte `VaultBlob`, Vektor Emas `001`–`004`, `atago_core::admit()`, maupun migrasi PostgreSQL `0001..0028`.
- `atago-core` tetap murni tanpa `getrandom` dan lolos seluruh gerbang `scripts/check_core_no_getrandom.sh` serta `scripts/check_no_foundation.sh`.

## 5. Bukti
- `cargo test -p atago-core --features foundation-ed25519 --locked`: seluruh unit & uji murni kebijakan vault Linux (`Hardware`, `Software` `64 MiB`, batas RAM, `HighValue` *fail-closed*, anti-*downgrade*, konsistensi laporan) lulus.
- `cargo test -p atago-vault-platform -p atago-vault-store -p atago-vault-sql --locked`: seluruh uji integrasi `VirtualTpm2Transport`, klasifikasi `/dev/tpmrm0`, `DiskVault`, `vault_meta.bin` v2, dan `GuardedDb` (`local_meta`) lulus.
- `bash scripts/check_exec_modes.sh`: lulus.
- `bash scripts/gates.sh`: **13/13 LULUS** (`fmt`, `secrets`, `produksi`, `clippy --all-targets --features foundation-ed25519 -- -D warnings`, `test`, `test workspace`, `core no getrandom`, `uji core no getrandom`, `uji check_secrets`, `uji gates`, `uji gates strict`, `uji check_deny`, `deny`).
- `cargo run -p atago-sim --locked -- --seed 42`: `OK atago-sim seed=42 scenarios=24 ledger_events=20 retries=7 digest=82c41a4857fbc74c...be8d20b41`.

## 6. Batas Bukti
- Pengujian pada CI dan mesin pengembang tanpa perangkat keras TPM fisik memakai `VirtualTpm2Transport` untuk jalur perintah Part 3 serta berkas sementara/izin node untuk klasifikasi `/dev/tpmrm0`; verifikasi *end-to-end* terhadap chip TPM 2.0 fisik nyata di perangkat keras toko target tetap tercatat sebagai batas `[B]` sampai dieksekusi di perangkat target (`Fase 11B`).
- Jaminan penimpaan memori RAM fisik setelah `drop` oleh allocator/OS di luar batas `#![forbid(unsafe_code)]` tetap menjadi batas `[B]` yang sama seperti `ADR-0064` dan `ADR-0116`.
