# ADR-0164: K2-α — Fondasi Cache Zero-Copy `rkyv` 0.8.18

- **Status:** Diterima untuk K2-α langkah 1; K2-α langkah 2, K2-β, dan K2-γ belum dikerjakan.
- **Tanggal:** 2026-12-11
- **Acuan:** `docs/SAD-v0.5.0.md` §0.0, §3.1, §6.1, §7.1; `ROADMAP.md` §2.1 (K2); ADR-0162; ADR-0163; `CLAUDE.md`.
- **Basis commit:** `8fe7b5a` (K1).

## 1. Konteks

K2 mengubah snapshot cache proyeksi lokal ke format `rkyv` little-endian eksplisit yang dibaca lewat validator aman `rkyv::access` (tanpa `unsafe`, tanpa `access_unchecked`). K2 dibagi menjadi irisan K2-α (fondasi cache), K2-β (Zstd Dictionary, `dict_id`, *fallback* zstd standar), dan K2-γ (migrasi akhir dan penutupan). ADR ini mencatat K2-α langkah 1: memasang dan membuktikan perilaku dasar `rkyv` sebelum tipe snapshot sungguhan ditulis.

Selama pengerjaan, gerbang `cargo-deny` gagal karena `serde`, `serde_core`, dan `serde_derive` versi 1.0.229 ditarik (*yanked*) dari crates.io. `scripts/check_deny.sh` menjalankan `cargo deny check -D warnings`, sehingga peringatan *yanked* menjadi galat. Rantai ini sudah ada sejak `8fe7b5a` (`atago-ffi → uniffi → serde`, dan `serde_core` dipakai `atago-core` lewat `serde_json`), bukan berasal dari K2.

## 2. Keputusan

1. **Versi dan fitur:** `rkyv = { version = "0.8.18", default-features = false, features = ["alloc", "bytecheck", "little_endian"] }`.
   - `little_endian` membuat primitif terarsip (`i64`, `u64`) disimpan little-endian di semua arsitektur; nilainya dibaca lewat `.to_native()`.
   - `bytecheck` mengaktifkan `rkyv::access`, yang memvalidasi byte sebelum memberi akses. Validasi diturunkan otomatis oleh `#[derive(Archive)]`; atribut tambahan tidak diperlukan.
2. **Penempatan dependensi:** pada langkah 1, `rkyv` hanya menjadi `dev-dependencies` di `atago-vault-sql` karena baru dipakai oleh uji. `rkyv` dipindah ke `dependencies` di K2-α langkah 2 saat tipe snapshot ditulis, dan ditambahkan ke `atago-client-engine` di K2-β saat benar-benar dipakai. `atago-core` tidak memakai `rkyv`.
3. **Uji asap K2-α langkah 1** (`crates/atago-vault-sql/tests/k2_alpha_rkyv_roundtrip.rs`): pemakaian `AlignedVec`; *round-trip* `to_bytes` → `access`; pemeriksaan byte bahwa `i64`/`u64` tersimpan little-endian; penolakan arsip terpotong; penolakan byte `bool` tidak sah.
4. **Higiene dependensi:** `serde`, `serde_core`, `serde_derive` dinaikkan 1.0.229 → 1.0.230 hanya di `Cargo.lock` (`cargo update -p serde --precise 1.0.230`). Hanya tiga paket ini yang berubah. `deny.toml` dan skrip gerbang tidak diubah.
5. **Pembersihan:** baris `ahash` yang sempat tertulis di manifest oleh skrip yang gagal di tengah jalan dihapus; `ahash`, `const-random`, dan `tiny-keccak` tidak lagi ada di pohon dependensi. `ahash` tidak pernah menjadi bagian desain K2.

## 3. Alternatif yang Ditolak

1. **`rkyv` 0.7.x** — atribut dan API berbeda dari 0.8, dan upaya memakainya dalam sesi ini tidak lolos kompilasi pada toolchain repo (rustc 1.93.1).
2. **`rkyv::access_unchecked`** — memerlukan `unsafe`, melanggar `#![forbid(unsafe_code)]`.
3. **`bincode` / `postcard`** — tidak *zero-copy*; membaca memerlukan dekode dan alokasi.
4. **Menambah pengecualian *yanked* di `deny.toml`** — melonggarkan gerbang; dilarang `CLAUDE.md` §7.
5. **Memasang `rkyv` di `atago-client-engine` sejak langkah 1** — dependensi mati sebelum ada pemakai (`CLAUDE.md` §8).

## 4. Konsekuensi

- **Berubah:** `crates/atago-vault-sql/Cargo.toml` (`dev-dependencies`), uji baru di atas, `Cargo.lock` (keluarga `rkyv` serta keluarga `serde` 1.0.230), teks K2-α di `ROADMAP.md`, ADR ini.
- **Tidak berubah:** kode `atago-core`, kontrak byte SAD §4.1–§4.10, Vektor Emas 001–004, `atago_core::admit()`, `append_only_ledger.payload` (tetap CBOR deterministik mentah), migrasi SQL, `deny.toml`, `scripts/*`.

## 5. Bukti

- `scripts/check_deny.sh`: `advisories ok, bans ok, licenses ok, sources ok` setelah kenaikan serde.
- `scripts/test_check_deny.sh`: `OK test_check_deny`.
- `cargo test -p atago-core --features foundation-ed25519 --locked`: seluruh uji lulus setelah kenaikan serde.
- Hasil uji K2-α langkah 1 dan `scripts/gates.sh` penuh dicatat pada bagian di bawah setelah dijalankan.

## 6. Batas Bukti

- Uji little-endian baru dijalankan di x86_64; belum dijalankan di perangkat ARM.
- Klaim "0 alokasi heap saat membaca" belum diukur; akan diuji di K2-α langkah 2 pada tipe snapshot sungguhan.
- Tipe `ArchivedCatalogSnapshot` / `ArchivedOwnerSnapshot`, tabel SQLCipher baru, pemisahan HPP di cache (Zero-HPP), dan seluruh K2-β (Zstd Dictionary) belum dikerjakan.

## 7. Rencana K2-α Langkah 2

1. Tipe `ArchivedCatalogSnapshot` / `ArchivedCatalogItem` (tanpa HPP) dan `ArchivedOwnerSnapshot` (dengan HPP, hanya untuk `Session<Owner>`).
2. Tabel SQLCipher `catalog_snapshot_blob` dan `owner_snapshot_blob` (tulis ganda; tabel lama tetap sampai K2-γ).
3. `write_snapshot_blob`, `read_catalog_snapshot`, `read_owner_snapshot` lewat `rkyv::access`.
4. Tulis ganda pada varian `rebuild_projection_cache*` serta adaptasi uji cache dan uji Zero-HPP yang ada.

## 8. Catatan Hasil Gerbang

- 2026-12-11: `./scripts/gates.sh` penuh: lulus 13/13 gerbang (kode keluar 0) pada pohon kerja K2-α langkah 1.
- `cargo test -p atago-vault-sql --test k2_alpha_rkyv_roundtrip`: 5 lulus, 0 gagal.
