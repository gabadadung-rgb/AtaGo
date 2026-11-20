# ADR-0061: Dependensi argon2 0.6.0 untuk Argon2id (K4-A)

## Status
**Diusulkan** (2026-11-20). Belum diterima. Tidak ada kode Argon2id di sesi
ini; hanya dependensi, ADR, dan smoke test. Keputusan kontrak byte (P1-B,
K4-A, K2, K3-A) tetap di ADR-0060.

## Konteks
ADR-0060 P1-B memutuskan KEK = Argon2id dengan PIN sebagai password dan
rahasia perangkat sebagai secret parameter (K4-A). ADR-0060 menyatakan
"Memasukkan salah satunya menjadi perubahan terpisah." Dependensi `argon2`
belum ada di `atago-core/Cargo.toml` dan belum ada di `Cargo.lock`.

ADR-0060 butir "Dependensi yang dibutuhkan" mencatat: "Fitur `zeroize`
belum diaktifkan pada percobaan dan belum diputuskan." ADR ini memutuskan.

Probe 2026-11-20: `argon2 0.6.0` memiliki fitur `zeroize = ["dep:zeroize"]`
dan `default = ["alloc", "getrandom", "password-hash"]`. `deny.toml` saat
ini tidak memuat `argon2`; `check_no_foundation.sh` hanya menjaga paket
`atago-core` dan fitur `foundation-ed25519`, tidak menyentuh dependensi.

## Keputusan
1. Tambah `argon2 = { version = "=0.6.0", default-features = false,
   features = ["alloc", "zeroize"] }` ke `[dependencies]` `atago-core`.
   - Pin exact `=0.6.0` mengikuti pola ADR-0034 untuk `ml-dsa`.
   - `default-features = false` menonaktifkan `getrandom` dan
     `password-hash` (SAD §4.1: entropi masuk lewat port).
   - `alloc` dibutuhkan untuk `hash_password_into`.
   - `zeroize` diaktifkan: crate-nya sudah transitif via `ed25519-dalek`
     (biaya nol), state internal Argon2 memuat salinan PIN dan rahasia
     perangkat selama hashing. Fitur ini **tidak mengubah tag keluaran**,
     hanya higiene memori.

2. Tidak menambah `deny.toml` kecuali `scripts/check_deny.sh` gagal
   setelah penambahan. Bila gagal karena lisensi di luar allowlist,
   perubahan `deny.toml` menjadi bagian ADR ini, menggantikan larangan
   ADR-0046 untuk perubahan `deny.toml` (perubahan tetap melalui ADR —
   ADR ini).

3. Smoke test di `crates/atago-core/tests/argon2_dependency.rs`:
   satu uji yang memanggil `Argon2::new_with_secret` dengan input P1-B
   dan memverifikasi tag
   `eadee8192fdf9ac38d25d3378dd7c2d45df7690e9709ce58db960e6e590416bc`.
   Membuktikan dependensi berfungsi sebelum kode Argon2id ditulis.

## Konsekuensi
- `Cargo.lock` bertambah **4 crate**: `argon2 0.6.0`, `blake2 0.11.0`,
  `password-hash 0.6.1`, `phc 0.6.1` (terverifikasi `cargo build`
  2026-11-20; prediksi awal 13-14 di draf ADR ini keliru karena
  menghitung total crate di scratch, bukan selisihnya).
- `getrandom` tetap **0** di `Cargo.lock`: `default-features = false`
  bekerja, entropi tetap masuk lewat port (SAD §4.1).
- `password-hash` dan `phc` masuk ke `Cargo.lock` (lock mencakup
  semua kemungkinan dependensi transitif, termasuk optional), tetapi
  **tidak di-build**. `cargo tree -p atago-core -i password-hash`
  dan `-i phc` kosong: keduanya tidak ada di dependency graph yang
  benar-benar di-build. `default-features = false` bekerja.
- Dependency graph yang benar-benar di-build hanya bertambah
  `argon2` dan `blake2`. Crate lain yang terlihat di log compile
  (`digest`, `base64ct`, `signature`, `shake`, `curve25519-dalek`,
  `ed25519`, `sha2`, `ml-dsa`, `ed25519-dalek`) sudah ada di build
  sebelumnya; hanya di-recompile karena lock berubah.
- `zeroize 1.9.1` tetap satu versi (sudah transitif via `ed25519-dalek`).
- Tidak ada perubahan pada `admit()`, Vektor Emas 001–004, sidik jari
  korpus Foundation atau Production.
- `check_no_foundation.sh` tidak terpengaruh: ia memeriksa `atago-core`
  dan feature `foundation-ed25519`, bukan dependensi.
- `cargo-deny` harus tetap hijau (`bans.multiple-versions = deny`).
  Bila `cargo tree -d` menunjukkan duplikat setelah penambahan, sesi
  berhenti dan ADR ini dibuka kembali untuk mencatat pengecualian.
- Build offline pertama kali butuh jaringan untuk mengunduh crate.
- Implementasi Argon2id (fungsi murni KDF, integrasi ke `VaultGate`,
  zeroize DEK, dst) adalah sesi terpisah.

## Yang tidak dilakukan
- Kode Argon2id (`kdf.rs`, `argon2id.rs`): sesi berikutnya.
- Perubahan `admit()` atau pemeriksaan #1–#15.
- Perubahan `deny.toml` kecuali `check_deny.sh` gagal.
- Perubahan SAD §4 atau §6: ADR-0060 sudah mengikat.
- Penutupan Syarat penutup #4(b) atau #6 ADR-0060.
