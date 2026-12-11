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

## 9. Hasil K2-α Langkah 2

### Keputusan tambahan
- Acuan arsitektur untuk irisan ini adalah SAD v0.5.0 (CLAUDE.md masih menunjuk v0.4.7).
- Dua tabel baru `catalog_snapshot_blob` dan `owner_snapshot_blob`, masing-masing satu baris (`snapshot_id = 1`) dengan kolom `format_version` (nilai 1) dan `payload` (tidak kosong). Tabel `catalog_projection_cache` tidak diubah dan tetap dipakai sampai K2-γ.
- Batas ukuran satu BLOB adalah 16 MiB (`MAX_SNAPSHOT_BLOB_BYTES`). Penulisan yang melampauinya ditolak dengan `InvalidLength`; pembacaan BLOB yang melampauinya, berversi lain, atau tidak lolos validasi ditolak dengan `DatabaseCorrupt`. Rebuild berikutnya menimpa BLOB yang rusak.
- BLOB katalog ditulis di `fold_local_events_and_write_cache`, satu titik untuk semua varian `rebuild_projection_cache*`, dalam transaksi yang sama dengan tabel lama. Bila salah satu gagal, keduanya batal. Urutan barang mengikuti `item_id`.
- Data HPP tidak ada di jalur rebuild, sehingga BLOB Owner ditulis dari `atago-client-engine` pada `Intent::LoadOwnerCostItems`: peran Owner diperiksa, disk ditulis lebih dulu, baru RAM sesi diganti. Fungsi `owner_snapshot_from` menuntut `&Session<Owner>`, sehingga kode kasir tidak dapat memanggilnya saat kompilasi.
- `GuardedDb::write_owner_snapshot` dan `read_owner_snapshot` tidak dapat menamai `Session<Owner>` (tipe itu ada di lapisan atas). Kewajiban memeriksa peran ada pada pemanggil dan dicatat di dokumentasi method.
- Pembacaan BLOB Owner tidak memuat apa pun ke RAM sesi secara otomatis. Pemuatan otomatis ditunda ke K2-β.
- BLOB Owner tetap berada di disk saat sesi turun ke Kasir atau vault terkunci.

### Risiko yang diterima
HPP kini dapat tersimpan di SQLCipher yang dibuka dengan DEK yang sama dengan sesi kasir. Pelindung HPP dari alur kasir adalah aturan kode dan typestate di `atago-client-engine`, bukan kunci kriptografi terpisah. Pertimbangan penghapusan BLOB Owner saat turun ke Kasir ditunda ke K2-β.

### Alternatif yang ditolak
- Menyambungkan BLOB Owner ke rebuild: tidak ada data HPP di jalur rebuild.
- `rkyv::access_unchecked`: membutuhkan `unsafe`, dilarang CLAUDE.md §3.
- Menghapus tabel lama sekarang: ditunda ke K2-γ agar rollback tetap mungkin.

### Bukti
- 2026-12-11: `./scripts/gates.sh` penuh: lulus 13/13 gerbang (kode keluar 0) pada pohon kerja K2-α langkah 2.
- `cargo test -p atago-vault-sql --test k2_alpha_snapshot`: 6 lulus, ditambah 1 uji `compile_fail` yang membuktikan tipe katalog tidak memiliki field HPP.
- `cargo test -p atago-client-engine --test typestate_zero_hpp`: 5 lulus (3 lama, 2 baru).
- Uji `pos_m1_cache`, `fase10a_lww_cache`, dan `lan_merged_projection` memeriksa bahwa isi BLOB katalog sama dengan tabel lama; semua ekspektasi lama tidak diubah.

### Batas Bukti
- Klaim "0 alokasi heap" tidak dibuat. Setiap pemuatan menyalin BLOB ke satu `AlignedVec`, dan alokasi tidak diukur (pengukuran membutuhkan `unsafe`).
- `view()` memvalidasi ulang seluruh BLOB pada setiap panggilan. Jalur kasir di K2-β sebaiknya memanggilnya sekali per pemuatan.
- Salinan data di buffer internal SQLite dan cache halaman SQLCipher tidak dapat dinolkan dari kode Rust.
- Belum ada uji beban dengan jumlah barang realistis. Katalog yang melampaui 16 MiB menggagalkan seluruh rebuild (fail-closed).
- Uji atomik hanya mencakup arah "tulis BLOB gagal, tabel lama batal".
- Pagar tipe Zero-HPP hanya berlaku di `atago-client-engine`; pemanggil langsung `GuardedDb` di crate lain tidak terhalang oleh tipe.
- Uji berjalan di mesin pengembangan ini dengan vault uji, bukan pada perangkat keras keystore maupun arsitektur ARM.
- Audit musuh (CLAUDE.md Tahap 4) atas langkah ini adalah tinjauan mandiri oleh pengembang, bukan bukti mesin maupun audit independen; butir-butir di atas adalah hasilnya.
