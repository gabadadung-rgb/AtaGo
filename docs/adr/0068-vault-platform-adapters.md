# ADR-0068: Adapter platform perangkat lunak (Irisan 4C)

## Status
Diusulkan — 2026-11-21

## Konteks
SAD 4.1 melarang `atago-core` membaca entropi sendiri. Sebagai gantinya, inti menerima rahasia perangkat dan entropi melalui *trait* (port) yang didefinisikan di `atago-core/src/ports.rs`. ADR-0060 membagi tingkat perlindungan menjadi perangkat keras dan perangkat lunak. Irisan 4C bertugas menyediakan adapter perangkat lunak yang nyata untuk `DeviceSecretPort` dan `EntropyPort`.

## Keputusan
Kami membuat crate baru `atago-vault-platform` yang bergantung pada `atago-core` (runtime) dan `atago-vault-store` (dev-dependency). 
Komponen utamanya:
1. **`OsEntropy`**: Mengimplementasikan `EntropyPort` menggunakan `getrandom`. Sumber entropi dapat diinjeksi via `with_source` (khusus untuk tes).
2. **`FileDeviceSecret`**: Mengimplementasikan `DeviceSecretPort` dengan membaca 32 byte dari file. Tidak pernah membuat file baru. File harus berukuran tepat 32 byte dan memiliki mode `0600` (tidak ada bit group/other) di Unix.
3. **`provision_secret`**: Membuat rahasia baru secara atomik menggunakan `create_new`, menulis 32 byte, melakukan `sync_all`, dan `sync_parent_dir`. Jika terjadi kegagalan tulis, file langsung dihapus (fail-closed).

## Aturan dan Edge Case
- **Rahasia sama setiap panggilan**: File dibaca ulang pada setiap pemanggilan `device_secret()` (tanpa cache).
- **Tidak ada kebocoran**: `FileDeviceSecret` memiliki implementasi `Debug` manual yang hanya mencetak *path*, bukan isi rahasia.
- **Asimetri hilang vs berubah**: 
  - Jika file rahasia hilang atau mode-nya salah, *port* mengembalikan `DeviceSecretUnavailable`. Sesuai ADR-0065, ini terjadi di pra-verifikasi sehingga **tidak memakan percobaan PIN**.
  - Jika file berubah isinya, KDF akan menghasilkan KEK yang berbeda, sehingga dekripsi gagal dan mengembalikan `WrongCredentials` (memakan percobaan PIN). Ini adalah desain, bukan *bug*.
- **Gagal setelah `create_new`**: Jika entropi gagal atau penulisan gagal setelah `create_new`, file 0-byte atau setengah jadi akan dihapus untuk mencegah *provisioning* tersangkut di status `EEXIST`.
- **Path dependensi**: Semua path dep di workspace wajib menyertakan `version = "0.1.0"` untuk memenuhi aturan `wildcards = "deny"` di `cargo-deny`.

## Uji Mutasi
Skrip `scripts/mutation_check_vault_platform.sh` menguji 6 mutan utama (VP01-VP06), termasuk pembuatan file diam-diam, cache rahasia, kebocoran `Debug`, dan pengabaian mode file. Seluruh 6 mutan berhasil dibunuh (KILLED).

## Batas Jujur
- Adapter ini adalah tingkat "perangkat lunak". Android Keystore, iOS Keychain, dan TPM Windows **tidak** dapat dibuktikan di WSL.
- Langkah 4 di ROADMAP tetap berstatus **Berjalan** setelah 4C. Adapter perangkat keras menjadi sub-langkah platform tersendiri di masa depan.
- `check_core_no_getrandom.sh` memeriksa graf dependensi, bukan *source code*. `getrandom` via `/dev/urandom` hardcoded tidak terdeteksi oleh gerbang ini.

## Rujukan
SAD 4.1, SAD 6, ADR-0036, ADR-0059, ADR-0060, ADR-0063, ADR-0065, ADR-0066, ADR-0069.
