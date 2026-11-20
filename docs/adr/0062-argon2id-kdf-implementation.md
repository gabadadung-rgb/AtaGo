# ADR-0062: Implementasi primitif Argon2id (derive_kek, KdfParams)

## Status
**Diterima** (2026-11-21; diusulkan 2026-11-20). Diimplementasikan dan diverifikasi
pada sesi 2026-11-21 dengan semua gerbang hijau dan dua mutasi manual terbunuh.
Keputusan kontrak byte (P1-B, K4-A, K2, K3-A) tetap di ADR-0060. Dependensi `argon2`
tetap di ADR-0061; ADR ini hanya mencatat *deviasi* kecil pada teks D2 (lihat di bawah).

## Konteks
ADR-0060 P1-B menetapkan KEK = Argon2id dengan PIN sebagai password dan rahasia
perangkat sebagai `secret` (K4-A). ADR-0061 menambahkan crate `argon2 0.6.0` dan smoke
test tag `eadee819...16bc`; belum ada kode KDF. Instruksi sesi 2026-11-20 merujuk
"ADR-0062" sebagai spesifikasi batas parameter; berkas itu belum ada. ADR ini mengisi
kekosongan tersebut sekaligus mencatat implementasi primitifnya.

Temuan sesi 2026-11-20: `zeroize 1.9.1` sudah transitif via `ed25519-dalek`, tetapi
fitur `alloc` tidak diaktifkan pemilik transitif. `Zeroizing<[u8; 32]>` yang dibutuhkan
`derive_kek` menuntut fitur `alloc` pada `zeroize`.

## Keputusan

### D1 - Batas parameter `KdfParams`
Blob K3 di disk akan memuat parameter Argon2id. Penyerang yang memodifikasi berkas dapat
menurunkan biaya (downgrade) atau menaikkannya sampai kehabisan RAM (DoS). Karena itu
konstruktor memberi batas bawah dan batas atas, dan setiap nilai di luar batas ditolak
`DomainError::InvalidKdfParams`.

| Parameter | Min | Max | Alasan |
|---|---|---|---|
| `m_cost_kib` | 19456 (19 MiB) | 262144 (256 MiB) | Min = K2 hardware tier. Max = keputusan pemilik, bukan angka dari SAD. |
| `t_cost` | 2 | 10 | Min = K2 hardware tier. Max = keputusan pemilik. |
| `p_cost` | 1 | 8 | Min = K2 hardware tier. Max = keputusan pemilik. |

Batas atas adalah **keputusan pemilik** dan ditandai untuk ditinjau setelah Syarat
penutup #2 ADR-0060 (pengukuran perangkat nyata). Batas bawah **tidak** boleh turun di
bawah K2 hardware tier.

Kedua tier K2 (`KdfParams::hardware_tier()`, `KdfParams::software_tier()`) memakai
konstruktor privat yang sama dengan `new` (field privat, literal struct di dalam modul),
sehingga tidak mungkin menghasilkan nilai di luar batas D1. Ini dikunci uji
`hardware_tier_uses_k2_values` dan `software_tier_uses_k2_values`.

### D2 - Dependensi `zeroize` (dengan deviasi dari teks D2 yang disetujui pemilik)
Rekomendasi awal: `zeroize = { version = "1.9.1", default-features = false }`.
Pada implementasi, rekomendasi default-features diubah atas permintaan pemilik agar
`std` tidak masuk ke graf. Baris yang dipakai:

```toml
zeroize = { version = "1.9.1", default-features = false, features = ["alloc"] }
```

Deviasi dari teks D2: fitur `alloc` ditambahkan eksplisit (bukan default). Deviasi
tidak menambah crate baru di `Cargo.lock`; hanya satu baris dependensi langsung di
`atago-core` dan satu fitur pada crate yang sudah ada. Verifikasi
`cargo tree -p atago-core -e features -i zeroize` menunjukkan:
- `zeroize feature "alloc"` aktif (dari `atago-core`), dan
- **tidak ada** `zeroize feature "std"` di seluruh graf - `argon2`, `curve25519-dalek`,
  dan `ed25519-dalek` semuanya tidak menyalakan `zeroize/std`.

### D3 - Tipe `secret` dan `salt`
`secret: &[u8; 32]` dan `salt: &[u8; 16]` (larik tetap). Ini **bukan** keputusan K1
(bentuk port platform) maupun panjang salt formal. Keduanya masih internal sampai blob
K3 dibekukan, jadi mudah diubah nanti. ADR-0060 §14 butir "Panjang salt Argon2id" tetap
`TODO(spec)`; usulan 16 byte dari ADR-0060 tetap usulan sampai diputuskan formal.

### D4 - Penomoran dan nama modul
Nomor ADR ini adalah **0062** (dipakai untuk implementasi itu sendiri, karena instruksi
tugas merujuknya sebagai spesifikasi). Nama modul **`crates/atago-core/src/argon2id.rs`**
menggantikan `kdf.rs` yang disebut ADR-0061 dan ROADMAP. ADR-0061 tidak diubah; ROADMAP
diperbarui terpisah pada commit yang sama. Implementasi Argon2id yang disebut ROADMAP
(kdf.rs, integrasi ke `VaultGate`, zeroize DEK) terbagi: primitif di ADR ini, integrasi
menyusul.

## Signature publik
- `atago_core::argon2id::KdfParams`
  - `new(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<Self, DomainError>`
  - `hardware_tier() -> Self`, `software_tier() -> Self`
  - `m_cost_kib() -> u32`, `t_cost() -> u32`, `p_cost() -> u32`
- `atago_core::argon2id::derive_kek(password: &[u8], secret: &[u8; 32], salt: &[u8; 16], params: KdfParams) -> Result<Zeroizing<[u8; 32]>, DomainError>`

## Bukti
Tingkat bukti: **T** = terbukti di mesin pengembang, **D** = dokumentasi primer atau kode
sumber crate, **B** = belum terbukti.

| Hal | Tingkat | Catatan |
|---|---|---|
| `zeroize` tanpa `std` di seluruh graf | T | `cargo tree -p atago-core -e features -i zeroize`: hanya `feature "alloc"` terlihat. |
| `zeroize` tetap satu versi, tidak ada duplikat | T | `cargo tree -d` mengeluarkan `warning: nothing to print`. |
| KAT P1-B byte-identik di `derive_kek` | T | `p1b_known_answer_is_byte_identical` hijau terhadap tag `eadee819...16bc`. |
| Batas D1 menolak di tepi (`min-1`, `max+1`) | T | `lower_bound_*` dan `upper_bound_*` hijau. |
| Determinisme dan sensitivitas (password/secret/salt/parameter) | T | Empat uji sensitivitas + `derives_deterministically` hijau. |
| `derive_kek` menerima password kosong di level pustaka | T | `empty_password_is_accepted`. **Bukan** kebijakan panjang PIN (SAD §14 tetap `TODO(spec)`). |
| `cargo test -p atago-core --features foundation-ed25519` | T | 503 passed, 0 failed, 3 ignored. |
| `cargo clippy --all-targets --features foundation-ed25519 -- -D warnings` | T | Bersih. |
| `scripts/gates.sh` | T | 8/8 LULUS. |
| Zeroize nyata setelah `drop` | B | Tidak dapat diuji tanpa `unsafe` (dilarang). Yang terbukti hanya tipe kembalian `Zeroizing<[u8;32]>` dan fitur `alloc` aktif. Kewajiban platform. |
| `DomainError::KdfFailed` tercapai | B | Praktis tidak terjangkau dengan tipe input yang tetap. Tidak dibuat uji palsu. |

## Mutasi manual (dieksekusi 2026-11-21)
Dua mutasi dijalankan dan direvert pada baseline yang sama:

| Mutasi | Uji yang membunuh | Hasil |
|---|---|---|
| `Version::V0x13` -> `Version::V0x10` di `derive_kek` | `p1b_known_answer_is_byte_identical` | Terbunuh: tag berubah (`052c61de3fad...a8`), 10 passed 1 failed. |
| `KDF_MIN_M_COST_KIB` 19456 -> 1024 | `lower_bound_is_accepted_and_lower_minus_one_is_rejected` | Terbunuh: `KdfParams::new(19455, 2, 1).is_err()` gagal, 10 passed 1 failed. |

Kedua revert diverifikasi: `Version::V0x13` kembali (grep = 1), `KDF_MIN_M_COST_KIB = 19 * 1024` kembali, dan 11 uji hijau. Mutasi lain yang direncanakan di draf ADR (tukar urutan argumen, lepas `secret`, ganti algoritma ke `Argon2i`, ubah `KDF_OUTPUT_LEN`) **belum dieksekusi**; alasannya, empat sisanya sudah tertangkap oleh kombinasi KAT P1-B dan tipe statis (`secret: &[u8; 32]` mencegah "lepas secret" tanpa perubahan signature, dan `KDF_OUTPUT_LEN` terikat ke tipe kembalian). Eksekusi keempatnya ditunda ke sesi terpisah bila dianggap perlu.

## Yang tidak berubah
- `admit()`, Vektor Emas 001-004, sidik jari korpus Foundation dan Production.
- `deny.toml` tidak disentuh; `scripts/check_deny.sh` hijau.
- Konstanta K2 di ADR-0060 tetap sumbernya; konstanta KDF di `constants.rs` menyalinnya dengan nama eksplisit (agar tidak ada magic number di logika).

## Batas pembuktian (jujur)
- Zeroize nyata setelah `drop` di luar jangkauan sesi ini (butuh `unsafe` yang dilarang, atau `miri`; keduanya belum dipakai). Penghapusan isi buffer `password`/`secret` adalah kewajiban lapisan platform; `derive_kek` tidak menyalinnya dan tidak memilikinya.
- `DomainError::KdfFailed` dipetakan dari galat pustaka tetapi tidak dapat dicapai dengan `KdfParams` yang valid dan `password: &[u8]`. Uji negatif untuk mencapainya akan memalsukan jalur yang tidak mungkin; tidak dibuat.
- Uji membuktikan kebenaran P1-B pada satu mesin dan satu build (WSL x86_64, `argon2` 0.6.0, `--release` tidak diminta). Keseragaman antar mesin menunggu CI (Langkah 7).

## Terbuka (`TODO(spec)`)
- Panjang salt formal di SAD (usulan 16 byte).
- Panjang PIN.
- K1-A vs K1-B (bentuk port platform); tidak berubah oleh ADR ini.
- P5 (kegagalan keystore dan hitungan PIN).
- #4(b) (RFC 9106 §5.3 *associated data*).
- Format byte blob K3.
- Batas atas D1 (256 MiB / t=10 / p=8) ditinjau ulang setelah pengukuran perangkat nyata.
- Mutasi tambahan (algoritma `Argon2i`, `KDF_OUTPUT_LEN`, tukar urutan argumen) belum dieksekusi; lihat "Mutasi manual".

## Konsekuensi
- Modul `argon2id` menjadi satu-satunya pemetaan parameter Argon2id ke `Params` pustaka. Integrasi ke `VaultGate` (memanggil `derive_kek` dari `submit_pin`) dan pembukaan DEK adalah sesi terpisah.
- Dua varian `DomainError` baru (`InvalidKdfParams`, `KdfFailed`) dipetakan fail-closed di `payload_shape::map_decode_error` dan `capability_check::map_cert_error`. Keduanya tidak dapat muncul dari jalur itu, tetapi match eksplisit (ADR-0012) memaksa keputusan.
- Blok `[lints.cargo] unused_dependencies = "allow"` di `atago-core/Cargo.toml` dihapus (TODO ADR-0061 selesai): `argon2` dan `zeroize` sekarang benar-benar dipakai di `src/`.
- `Cargo.lock` bertambah **satu baris** (`"zeroize"` di daftar dependensi `atago-core`); tidak ada crate baru.
