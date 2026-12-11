# ADR-0164: K2-α — Fondasi Cache Zero-Copy `rkyv` 0.8.18

- **Status:** Diterima dan selesai penuh untuk seluruh K2 (`K2-α` langkah 1–2, `K2-β` langkah 1–4 termasuk B-1 dan B-2, serta `K2-γ`).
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

## 10. Hasil K2-β Langkah 1 (β1: Kodek Bingkai dan Kamus v1)

### Konteks
K2-β menambahkan kompresi Zstd Dictionary pada halaman cache dan bingkai jaringan, dengan `dict_id` eksplisit dan *fallback* ke zstd standar (SAD v0.5.0 §0.0, §6.1, §7.1). Irisan β1 hanya membangun kodek netral, kamus v1, dan buktinya; belum ada jalur produksi yang memakainya. Acuan irisan ini adalah SAD v0.5.0 (CLAUDE.md masih menunjuk v0.4.7).

### Keputusan
1. Crate baru `crates/atago-zstd-frame` dengan `#![forbid(unsafe_code)]` dan pagar `deny` CLAUDE.md §3, serta satu dependensi `zstd = { version = "0.13.6", default-features = false }`. Crate ini tidak bergantung pada `atago-core`, `atago-vault-sql`, maupun `atago-client-engine`, sehingga server dan `atago-vault-sql` (β2) dapat memakainya tanpa siklus.
2. Format bingkai: `AGZ\x01` || `dict_id: u32_le` || `uncompressed_len: u32_le` || frame zstd berkamus (header 12 byte). Masukan yang tidak diawali `AGZ\x01` diperlakukan sebagai zstd standar. `dict_id = 0` dicadangkan dan selalu ditolak.
3. API publik: `negotiate_dict_id(mine, peer) -> Option<u32>` (id bersama terbesar; `None` berarti zstd standar), `ZSTD_DICTS`, `supported_dict_ids()`, `DICT_ID_V1 = 1`, `compress_zstd_dict_or_plain(raw, dict_id, level)`, `decompress_zstd_dict_or_plain_bounded(input, max_uncompressed)`, dan `FRAME_ABSOLUTE_MAX_UNCOMPRESSED_BYTES = 16 MiB` (sama dengan `MAX_SNAPSHOT_BLOB_BYTES`).
4. Urutan pemeriksaan decoder: batas efektif `min(max_uncompressed, 16 MiB)`; header (terpotong, magic, id 0); panjang di header terhadap batas sebelum ada alokasi; keberadaan kamus di registri; dekompresi dengan kapasitas sama dengan panjang header; panjang hasil harus sama persis.
5. Kamus v1 berada di `crates/atago-zstd-frame/assets/dict_v1.bin`: 32.768 byte, ID internal zstd 32768 (rentang privat), BLAKE3 berawalan `69c7c8ca4a42bca3`; nilai lengkap 32 byte dikunci oleh uji `dict_v1_bytes_are_locked_by_blake3` (konstanta `DICT_V1_BLAKE3` di `crates/atago-zstd-frame/tests/dict_registry.rs`). Kamus dilatih dengan `scripts/train_zstd_dict_v1.sh` (`zstd --train -T1 --maxdict=32768 --dictID=32768`, CLI v1.5.7).
6. Sampel latih sepenuhnya sintetis dan dibentuk oleh pengode produksi: halaman rkyv `CatalogSnapshot`/`OwnerSnapshot`, badan ingest `encode_ingest_request_from_stored`, dan batch `encode_envelope_batch`, dengan amplop dari `guard.record` yang ditandatangani Ed25519 dan ML-DSA-65 asli (bukan nol). Komposisi: 300 katalog, 300 Owner, 30 ingest, 30 LAN; sampel jaringan paling banyak 25 event agar tidak terpotong batas baca 128 KiB `zstd --train`. Pembangkit berada di `crates/atago-client-engine/tests/peer_verify_and_ingest.rs` (uji `#[ignore]` `dict_samples_write_training_set`) dan memakai fixture yang sudah ada.
7. Kamus pertama (komposisi 300/100/40/60) diganti sebelum rilis karena memperbesar halaman Owner kecil (230 B dibanding 221 B zstd standar). Kamus itu tidak pernah di-commit maupun dirilis, sehingga aturan bahwa kamus yang terbit tidak boleh dihapus belum berlaku.
8. Lokasi kamus menyimpang dari teks ROADMAP (`crates/atago-client-engine/assets/`) karena kodek dibuat netral. ROADMAP mencatat lokasi sebenarnya.
9. `atago-server` dinaikkan dari `zstd 0.13.3` ke `0.13.6` (manifest saja; `Cargo.lock` sudah mengunci 0.13.6).
10. `scripts/check_deny.sh`: `atago-zstd-frame` ditambahkan ke `LOCAL_UNLICENSED`, mengikuti pola 14 crate workspace lain (semua `publish = false` tanpa medan `license`). Pemeriksaan paket registry tidak berubah. Perubahan ini disetujui pengguna.
11. `.gitignore`: aturan `*.bin` (baris 6) mengabaikan `dict_v1.bin`, sehingga `git add` pada folder crate melewatinya tanpa pesan galat dan commit tidak dapat dikompilasi pada klon bersih (`include_bytes!`). Ditambahkan pengecualian `!crates/atago-zstd-frame/assets/*.bin` tepat setelah aturan itu; berkas `.bin` lain tetap diabaikan. Perubahan ini disetujui pengguna.

### Alternatif yang Ditolak
1. Modul kodek di `atago-client-engine`: server dan `atago-vault-sql` harus bergantung pada engine klien.
2. Pembangkit sampel di `atago-sim`: crate itu tidak bergantung pada pembentuk badan ingest dan LAN, sehingga sampel harus meniru format.
3. Pembangkit sebagai `examples/`: perlu menyalin sekitar 200 baris fixture.
4. Amplop berisi byte isian (pola uji `lan_frames.rs`): kamus akan mempelajari pola yang tidak ada di produksi.
5. Hash acuan dihitung oleh kode yang diuji: penguncian menjadi melingkar.
6. Penguncian dengan SHA-256: menambah dependensi `sha2`.
7. Menghapus medan ID kamus di frame zstd (`dictIDFlag = 0`) untuk menghemat 4 byte: frame berkamus yang kehilangan header dapat didekode tanpa kamus tanpa terdeteksi.
8. Mengecualikan BLOB Owner dari kamus: tidak diperlukan setelah pelatihan ulang.

### Konsekuensi
- Berubah: `Cargo.toml` (anggota), `Cargo.lock` (entri crate baru dan dependensi tambahan, tanpa paket baru), `crates/atago-zstd-frame/**` (baru), `crates/atago-client-engine/Cargo.toml` (dev-dependency `rkyv` dan `atago-zstd-frame`), `crates/atago-client-engine/tests/peer_verify_and_ingest.rs` (tambahan setelah baris 993; 993 baris lama tidak berubah), `crates/atago-server/Cargo.toml`, `scripts/train_zstd_dict_v1.sh` (baru), `scripts/check_deny.sh` (satu nama), `.gitignore` (satu pengecualian untuk `crates/atago-zstd-frame/assets/*.bin`), `ROADMAP.md`, dan ADR ini.
- Tidak berubah: kode produksi crate yang sudah ada, kontrak byte SAD §4, Vektor Emas 001–004, `admit()`, migrasi SQL, `deny.toml`, `append_only_ledger.payload`, serta jalur zstd yang sedang dipakai klien dan server.

### Bukti
- `cargo test -p atago-zstd-frame`: 8 (header) + 14 (negosiasi dan registri) + 17 (kodek) lulus. Semua uji ditulis lebih dulu dan terbukti merah sebelum implementasi.
- Uji `dict_samples_*` dan `dict_v1_*` di `atago-client-engine`: 7 lulus, 1 ignored.
- Frame berkamus yang headernya dibuang ditolak libzstd 1.6.0 (`decoder_rejects_dict_frame_without_header`).
- Kamus buatan CLI 1.5.7 dimuat dan dipakai bolak-balik oleh libzstd 1.6.0 (`zstd-sys 2.2.0+zstd.1.6.0`).
- Pengukuran pada data uji terpisah (barang mulai indeks 10.000.000, event mulai 1.000.000; level 3; total frame termasuk header 12 B):

| Sampel | Kamus v1 | Zstd standar | Hemat |
|---|---|---|---|
| Katalog 5 barang | 243 B | 306 B | 20,6% |
| Owner 5 barang | 191 B | 221 B | 13,6% |
| Katalog 40 barang | 1.594 B | 1.649 B | 3,3% |
| Owner 40 barang | 1.218 B | 1.247 B | 2,3% |
| Ingest 1 event | 3.816 B | 4.058 B | 6,0% |
| Ingest 5 event | 18.497 B | 18.815 B | 1,7% |
| LAN 1 event | 3.798 B | 4.077 B | 6,8% |

- `scripts/check_deny.sh`: OK. `scripts/test_check_deny.sh`: 68 lolos, 0 gagal.
- 2026-12-11: `./scripts/gates.sh` penuh: lulus 13/13 gerbang (kode keluar 0) pada pohon kerja K2-β langkah 1.

### Batas Bukti
- Kodek belum dipakai jalur produksi mana pun. Integrasi halaman cache (β2), `supported_dict_ids` di `/v1/sync/status` dan Jalur A (β3), serta handshake LAN (β4) belum dikerjakan.
- Penghematan diukur pada data sintetis. Nama barang berasal dari kosakata yang sama dengan data latih, sehingga angka katalog cenderung optimis. Pengukuran dilakukan di satu mesin x86_64 dan hanya pada level 3. Manfaat kamus menurun tajam pada data besar (40 barang: 2–3%).
- Jalur zstd standar mengalokasikan buffer sebesar batas efektif sebelum dekompresi (`Decompressor::decompress` zstd 0.13.6; `upper_bound` selalu `None` tanpa fitur `experimental`). Perilaku ini sama dengan jalur sekarang; perbaikan lewat pembacaan *content size* ditunda ke irisan tersendiri.
- Kodek tidak membatasi ukuran masukan terkompresi; batas `MAX_ZSTD_COMPRESSED_BYTES` tetap tanggung jawab pemanggil.
- Setiap panggilan membuat konteks zstd baru dan memuat ulang kamus 32 KiB. Biaya ini belum diukur; kamus siap pakai (`with_prepared_dictionary`) dipertimbangkan bila β2/β3 menunjukkan biayanya berarti.
- Daftar `peer` di `negotiate_dict_id` dapat berasal dari jaringan; panjangnya wajib dibatasi saat parsing di β3/β4.
- Kesamaan byte kamus antar-pelatihan belum dibuktikan karena pelatihan ulang dengan komposisi yang sama tidak dijalankan. Acuannya adalah berkas yang di-commit beserta hash BLAKE3-nya.
- Hash acuan dihitung dengan program kecil berbasis crate `blake3 1.8.7` secara luring (diuji dengan vektor resmi masukan kosong), bukan `b3sum`, karena mesin sempat luring. Keduanya memakai implementasi yang sama; independensinya terletak pada jalur data (berkas dibaca dari disk, sedangkan uji membaca lewat `include_bytes!`).
- Kamus tersusun dari potongan sampel sintetis, termasuk potongan tanda tangan dan id uji. Kamus tidak memuat kunci privat karena benih kunci tidak ada di dalam amplop.
- Pembangkit sampel berada di berkas uji peer-verify yang topiknya berbeda; bagian itu ditandai komentar.
- Audit musuh (CLAUDE.md Tahap 4) atas langkah ini adalah tinjauan mandiri pengembang, bukan bukti mesin maupun audit independen; butir-butir di atas adalah hasilnya.


## 11. Hasil K2-β Langkah 2 (β2: Kamus untuk Halaman Cache)

- **Keputusan:** `atago-vault-sql` memakai `atago-zstd-frame` (`DICT_ID_V1`, level 3, batas 16 MiB) pada `catalog_snapshot_blob` dan `owner_snapshot_blob` dengan `SNAPSHOT_FORMAT_VERSION = 2`. Baris lama `format_version = 1` tetap dibaca tanpa menebak dari byte awal. Buffer sementara Owner di-`zeroize`. Pemuatan otomatis dan penghapusan blob Owner tetap dipisah dari β2.
- **Uji & temuan:** `k2_alpha_snapshot` awalnya gagal 1/6 karena menguji versi tidak sah dengan `format_version = 2`; atas persetujuan pengguna, mutasi uji diubah menjadi `format_version = 99` dan lulus 6/6. Dok-uji `compile_fail` Zero-HPP lulus 1/1.
- **Bukti:** Gerbang penuh `./scripts/gates.sh` lulus `13/13` (`OK gates`); `check_secrets.sh --staged` lulus; commit kode `0acf81b`.

## 12. Hasil K2-β Langkah 3 (β3: Negosiasi Kamus di Jalur A)

### Keputusan
1. Balasan `/v1/sync/status` membawa `supported_dict_ids`: byte string CBOR berisi `u32_le` yang dirapatkan. `schema` balasan tetap 1.
2. Kamus hanya dipakai pada arah permintaan klien ke server. Sebelum ada balasan status yang memuat kamus bersama, klien mengirim zstd standar. Hasil negosiasi disimpan di memori proses, tidak di disk.
3. Server menerima bingkai `AGZ\x01` maupun zstd standar pada rute ingest, status, dan roster.
4. Bila permintaan berkamus ditolak dengan HTTP 400 `INVALID_COMPRESSION` (misalnya server diturunkan versinya), klien menghapus hasil negosiasi dan mengulang sekali dengan zstd standar.
5. Batas daftar `dict_id` adalah 64, didefinisikan satu kali sebagai `MAX_DICT_ID_LIST_LEN` di `atago-zstd-frame`.
6. Daftar yang tidak sah (`dict_id = 0`, panjang bukan kelipatan 4, lebih dari 64, atau tipe CBOR salah) menolak seluruh balasan status (*fail-closed*). Balasan tanpa field tersebut tetap diterima dan memakai zstd standar.
7. `Content-Encoding` tetap `zstd` walaupun isinya bingkai `AGZ\x01`; penerima membedakannya dari magic.
8. `append_only_ledger.payload` tetap CBOR deterministik mentah.

### Alternatif yang Ditolak
1. Nilai `Content-Encoding` baru untuk bingkai kamus: mengubah kontrak wire.
2. Mengabaikan daftar yang rusak lalu turun ke zstd standar: menyembunyikan cacat pada balasan server.

### Konsekuensi
- Berubah: `atago-server` (`wire_cbor.rs`, `zstd_codec.rs`), `atago-client-engine` (`wire_client.rs`, `constants.rs`), `atago-zstd-frame` (`lib.rs`), manifest kedua crate pertama, `Cargo.lock`, dan dua berkas uji baru. `atago-zstd-frame` kini dependensi produksi klien dan server.
- Inspektor bingkai di edge (E1) kelak harus mengenali magic `AGZ\x01` di balik `Content-Encoding: zstd`.

### Bukti
- Uji baru: `k2_beta3_wire_negotiation` (3) dan `k2_beta3_jalur_a_dict` (4).
- 2026-12-11: `./scripts/gates.sh` penuh lulus 13/13; `check_secrets.sh --staged` lulus; commit kode `c0b5ee1`.
- 2026-12-11: uji klon bersih `c0b5ee1` lulus secara luring: `cargo test --locked --offline -p atago-core --features foundation-ed25519` dan `cargo test --locked --offline --workspace --exclude atago-core`. Folder `target` klon ditautkan ke cache build repo.

### Batas Bukti
- Uji klien memakai server tiruan dan uji server memakai konektor tiruan; belum ada uji ujung ke ujung dengan `atago-server` dan PostgreSQL sungguhan untuk jalur kamus.
- Interoperabilitas dengan biner klien atau server rilis lama belum diuji; perilaku lama ditirukan di dalam uji.
- Penghematan byte pada lalu lintas produksi belum diukur.
- Belum diuji pada perangkat ARM.
- Handshake LAN (β4) belum dikerjakan.
- Tinjauan musuh adalah tinjauan mandiri, bukan audit independen.

## 13. Hasil K2-β Langkah 4, Irisan B-1 (Kamus di Sapaan LAN)

### Konteks
β4 membawa negosiasi kamus ke sinkronisasi LAN. Irisan B-1 hanya menangani isi bingkai `lan_hello`: setiap sisi mengumumkan `dict_id` yang didukungnya dan sesi menyimpan hasil negosiasi. Pemakaian hasil itu pada bingkai LAN berada di irisan B-2.

### Keputusan
1. Modul baru `crates/atago-client-engine/src/lan_hello.rs` dengan `encode_hello_body(&[u32]) -> Result<Vec<u8>, LanHelloError>` dan `decode_hello_body(&[u8]) -> Result<Vec<u32>, LanHelloError>`. Pesan galatnya tidak memuat isi bingkai.
2. Badan sapaan lama, map CBOR kosong `{}` (byte `a0`), tetap sah dan berarti tanpa kamus. Build baru menambahkan satu kunci `supported_dict_ids` berisi byte string `u32_le` yang dirapatkan, bentuk yang sama dengan β3 (§12). Daftar lokal kosong dikodekan sebagai `{}`.
3. `LAN_PROTOCOL_VERSION` tidak dinaikkan.
4. Pengurai bersifat *fail-closed*. CBOR wajib deterministik dan sama byte dengan hasil kode ulang. Map hanya boleh kosong atau berisi tepat satu kunci tersebut. Byte string tidak boleh kosong, panjangnya wajib kelipatan 4 dan paling banyak `MAX_PEER_DICT_IDS` id, dan tidak boleh memuat `dict_id = 0`. Pelanggaran membuat `exchange_hello` gagal dengan `InvalidFrame` dan sesi ditutup.
5. `LanSession` menyimpan `negotiated_dict_id: Option<u32>` hasil `negotiate_dict_id`, hanya di memori selama sesi hidup. Nilai awalnya `None`.

### Alternatif yang Ditolak
1. Menaikkan `LAN_PROTOCOL_VERSION`: `receive()` menolak bingkai yang versinya berbeda, sehingga sesi dengan peer lama terputus.
2. Mengabaikan daftar yang rusak lalu turun ke tanpa kamus: menyembunyikan cacat pada peer, alasan yang sama dengan §12 alternatif 2.

### Konsekuensi
- Berubah (hanya `atago-client-engine`): `src/lan_transport.rs` (`exchange_hello` mengirim dan membaca daftar, field dan accessor `negotiated_dict_id`), `src/lib.rs` (modul), `src/lan_hello.rs` (baru), `tests/lan_transport.rs` (3 uji baru di akhir berkas), dan `tests/k2_beta4_lan_hello_codec.rs` (baru).
- `lan_runtime.rs` memanggil `exchange_hello`, sehingga sejak B-1 setiap sapaan LAN dari build baru membawa `supported_dict_ids`. Bingkai LAN belum dikompresi dengan kamus.
- Tidak berubah: kontrak byte SAD §4, Vektor Emas 001–004, `admit()`, migrasi SQL, crate lain, dan uji lama.

### Bukti
- `k2_beta4_lan_hello_codec` lulus 10/10; `lan_transport` lulus 25/25, termasuk 3 uji baru (dua peer baru sepakat `DICT_ID_V1`, peer lama menghasilkan `None`, daftar berisi `dict_id = 0` menutup sesi).
- 2026-12-11: `./scripts/gates.sh` penuh lulus 13/13 (`OK gates`) pada pohon kerja B-1 di atas `998d682`, setelah `cargo clean`; `check_secrets.sh --staged` lulus; commit kode `b8f2cc3`.
- Pemeriksaan terpisah di sandbox: `cargo fmt --check` dan clippy `-D warnings` bersih untuk `atago-client-engine`. Uji bertransport TLS tidak dapat dijalankan di sana (OpenSSL 3.0.13 tanpa `X25519MLKEM768`).

### Catatan Lingkungan
- Percobaan gerbang pertama gagal pada `fuzz_targets_smoke` (`atago-core`) dan `binary_cli` (`atago-admit`), dua crate yang tidak bergantung pada perubahan B-1. Penyebabnya, folder `target` repo memuat hasil kompilasi uji klon bersih §12 (`~/.atago-clean.*`, yang memakai `target` repo lewat `CARGO_TARGET_DIR` atau tautan). Kedua uji membaca `env!("CARGO_MANIFEST_DIR")` yang tertanam saat kompilasi, sehingga mencari berkas di folder klon yang sudah dihapus.
- Bukti: sebelum dibersihkan, 239 berkas dep-info di `target/debug/deps` menyebut `.atago-clean`, termasuk milik kedua uji itu; sesudah `cargo clean` jumlahnya 0 dan gerbang lulus 13/13. Tidak ada uji, gerbang, atau skrip yang diubah.
- Uji klon bersih berikutnya perlu memakai folder `target` sendiri agar tidak mencemari cache build repo.

### Batas Bukti
- Peer lama ditirukan di dalam uji dengan mengirim sapaan `{}` secara manual; interoperabilitas dengan biner rilis lama belum diuji. Klaim bahwa build lama menerima kunci tambahan bersandar pada kode `998d682`, yang tidak membaca isi badan sapaan selain validasi CBOR kanonik di `receive()`.
- `negotiated_dict_id` belum dipakai jalur mana pun; pemakaiannya dan *fallback*-nya berada di B-2, yang rencananya belum disetujui.
- Pengurai daftar `dict_id` kini ada di dua tempat dengan aturan yang hampir sama (`lan_hello.rs` dan `wire_client.rs` dari β3). Bedanya, pengurai LAN menolak byte string kosong, sedangkan pengurai Jalur A menerimanya sebagai daftar kosong. Penyatuan belum dikerjakan karena berada di luar cakupan B-1.
- Uji bertransport TLS hanya dijalankan di satu mesin x86_64; belum pada perangkat ARM.
- Tinjauan musuh adalah tinjauan mandiri, bukan audit independen.

## 14. Hasil K2-β Langkah 4, Irisan B-2 (Pemakaian Kamus pada Bingkai LAN)

### Konteks
Setelah irisan B-1 menyepakati `negotiated_dict_id` di `lan_hello`, irisan B-2 memakai hasil negosiasi tersebut untuk mengompresi badan bingkai `LanEnvelopeBatch` di kawat LAN, tetap mempertahankan kompatibilitas mundur dengan peer lama (tanpa kamus) serta penolakan *fail-closed* terhadap bingkai kamus yang tidak sah.

### Keputusan
1. Modul baru `crates/atago-client-engine/src/lan_body_codec.rs` dengan `wrap_body_for_wire` dan `unwrap_body_from_wire` serta tipe galat `LanBodyError::InvalidBody` (pesan galat tidak pernah memuat byte isi bingkai).
2. Konstanta bernama di `crates/atago-client-engine/src/constants.rs`: `LAN_COMPRESS_MIN_BODY_BYTES = 256`, `LAN_ZSTD_LEVEL = DEFAULT_ZSTD_LEVEL`, dan `LAN_MAX_DECOMPRESSED_BODY_BYTES = LAN_MAX_FRAME_BYTES`.
3. Hanya `LanFrameKind::LanEnvelopeBatch` berukuran `>= LAN_COMPRESS_MIN_BODY_BYTES` yang dikompresi dengan kamus hasil negosiasi (`AGZ\x01`), dan bentuk terkompresi hanya dipakai bila ukurannya benar-benar lebih kecil daripada body polos; bila tidak lebih kecil, buffer sementara di-`zeroize()` dan body polos dikirim apa adanya.
4. Dekoder bersifat *fail-closed*: bingkai berawalan `AGZ\x01` ditolak bila `negotiated_dict_id` adalah `None`, bila jenis bingkai bukan `LanEnvelopeBatch`, bila `dict_id` header berbeda dari `negotiated_dict_id` atau bernilai `0`, atau bila dekompresi melampaui `LAN_MAX_DECOMPRESSED_BODY_BYTES` (diperiksa sebelum alokasi). Body polos tetap diterima setelah negosiasi (misalnya untuk body di bawah ambang batas).
5. `lan_transport.rs` menambahkan `encode_lan_frame_with_dict` dan `decode_lan_frame_with_dict`; fungsi lama `encode_lan_frame` dan `decode_lan_frame` mendelegasikan dengan `None`. Validasi CBOR deterministik/kanonik (`validate_frame`) dijalankan sebelum pembungkusan pada pengiriman dan sesudah pembukaan (`unwrap_body_from_wire`) pada penerimaan. `LanBodyError` dipetakan ke `LanTransportError::InvalidFrame`.
6. `LanSession::send`, `receive`, dan `exchange_frame` (beserta `read_lan_frame_or_close` / `read_lan_frame`) meneruskan `self.negotiated_dict_id`, sehingga seluruh pengiriman `LanEnvelopeBatch` (termasuk `lan_bucket_sync`) otomatis memakai kamus ternegosiasi.

### Alternatif yang Ditolak
1. Mengompresi semua jenis bingkai LAN (termasuk `LanHello` dan bingkai kontrol kecil): menambah kompleksitas dan tidak efektif untuk pesan pendek.
2. Menyimpan kodek pembungkus langsung di dalam `lan_transport.rs`: melanggar pemisahan tanggung jawab (`CLAUDE.md` §2) dan mempersulit pengujian unit terisolasi terhadap batas header/panjang.

### Konsekuensi
- Berubah (hanya `atago-client-engine`): `src/constants.rs`, `src/lib.rs`, `src/lan_body_codec.rs` (baru), `src/lan_transport.rs`, `tests/k2_beta4_lan_body_codec.rs` (baru), dan `tests/lan_transport.rs` (7 uji baru di akhir berkas).
- Tidak berubah: kontrak byte SAD §4, Vektor Emas `001`–`004`, `atago_core::admit()`, `append_only_ledger.payload`, migrasi SQL, dan crate lain.

### Bukti
- `cargo test -p atago-client-engine --test k2_beta4_lan_body_codec`: 15 lulus, 0 gagal.
- `cargo test -p atago-client-engine --test lan_transport`: 32 lulus (25 lama + 7 baru), 0 gagal; 5 uji sinkron terbukti merah (`E0432`) sebelum implementasi `lan_transport.rs`.
- `cargo clippy -p atago-client-engine --all-targets -- -D warnings`: 0 peringatan.
- 2026-12-12: `./scripts/gates.sh` penuh lulus 13/13 (`OK gates`).

### Batas Bukti
- Dua uji TLS ujung-ke-ujung tidak menginspeksi byte terenkripsi di kawat secara langsung; bukti bahwa bingkai benar-benar terkompresi (`AGZ\x01`, lebih kecil) dan penolakan CBOR non-kanonik pasca-dekompresi bertumpu pada 5 uji sinkron `encode_lan_frame_with_dict` / `decode_lan_frame_with_dict` yang dipanggil oleh `LanSession`.
- Peer lama disimulasikan dengan sapaan `{}` dan `negotiated_dict_id == None`; interoperabilitas dengan biner rilis lama belum diuji.
- Penghematan byte di jaringan Wi-Fi LAN multi-perangkat fisik dan arsitektur ARM belum diukur.
- Tinjauan musuh adalah tinjauan mandiri, bukan audit keamanan independen.

## 15. Hasil K2-γ (Migrasi Final, Penghapusan Tabel Lama, & Penutupan K2)

### Konteks
Setelah `K2-α` (fondasi BLOB `rkyv`) dan `K2-β` (kompresi Zstd Dictionary pada halaman cache, Jalur A, dan LAN P2P) selesai, irisan `K2-γ` menutup item **K2** (`ROADMAP.md` §2.1) dengan: (1) mengalihkan seluruh jalur baca katalog kasir ke `catalog_snapshot_blob`, (2) menghentikan tulis ganda dan menghapus (`DROP`) tabel SQLCipher lama `catalog_projection_cache` beserta migrasi satu kali bagi vault lama, (3) memverifikasi regresi `atago-sim`, dan (4) menegakkan pagar isolasi `rkyv` dari `atago-core` di `scripts/check_no_foundation.sh`.

### Keputusan
1. **Pengalihan jalur baca kasir (`crates/atago-vault-sql/src/catalog_read.rs`):** `GuardedDb::catalog_cache_item` dan `GuardedDb::active_cashier_catalog_cache` mempertahankan signature publiknya, tetapi implementasinya dipindah sepenuhnya ke `catalog_snapshot_blob`. Helper internal `snapshot::load_catalog_snapshot_bytes` memuat buffer sekali sehingga setiap pemuatan menjalankan validator aman `rkyv::access` tepat **satu kali** (0 `unsafe`), dengan filter item aktif & lengkap (`sku`, `item_name`, `selling_price_minor` ada dan `is_active = true`) terurut menaik menurut `item_id`.
2. **Penghentian tulis ganda & penghapusan DDL lama:** `CREATE_CATALOG_CACHE`, `write_projection_cache_rows`, `read_catalog_cache_item`, dan `list_active_complete_catalog_cache` dihapus. `fold_local_events_and_write_cache` kini hanya menulis `catalog_snapshot_blob` (format v2 `rkyv` + Zstd Dict v1). `atago-client-engine` tidak memerlukan perubahan kode.
3. **Migrasi satu kali vault lama (`crates/atago-vault-sql/src/legacy_catalog_migration.rs`):** Dijalankan di akhir `apply_schema` dalam transaksi `IMMEDIATE`:
   - Bila `catalog_projection_cache` tidak ada → *no-op*.
   - Bila ada dan `catalog_snapshot_blob` sudah memuat BLOB sah → BLOB dipertahankan identik byte-per-byte.
   - Bila ada tetapi BLOB belum ada atau rusak → seluruh baris tabel lama (`ORDER BY item_id ASC`) dikonversi menjadi `CatalogSnapshot` v2 terkompresi kamus v1; bila terdapat baris rusak (`item_id` ≠ 16 byte), konversi dibatalkan agar vault tetap dapat dibuka (katalog dipulihkan pada *rebuild* berikutnya); bila hasil konversi melampaui `MAX_SNAPSHOT_BLOB_BYTES` (16 MiB), transaksi dibatalkan dengan `InvalidLength`.
   - `DROP TABLE IF EXISTS catalog_projection_cache;` dieksekusi di dalam transaksi yang sama.
4. **Pagar isolasi `rkyv` di `scripts/check_no_foundation.sh`:** Ditambahkan `tree_has_forbidden_rkyv`, `self_test_rkyv_matcher`, dan `check_core_no_rkyv` yang mengaudit `cargo tree --locked -p atago-core --all-features --edges normal,build --target all --prefix none --format '{p}'` pada mode penuh maupun `--fast`, gagal tertutup bila keluaran tidak memuat `atago-core` atau mengandung `rkyv` / `rkyv_derive`.
5. **Keputusan atas 4 catatan tertunda `ADR-0164`:**
   - **Siklus hidup `owner_snapshot_blob` (§9 & §11):** tetap di luar `K2-γ` (irisan tersendiri dengan ADR sendiri) agar tidak mengimprovisasi aturan yang belum ditetapkan `SAD v0.5.0` §8.2 maupun membalik kontrak uji `typestate_zero_hpp`.
   - **Validasi ulang `view()` (§9):** diatasi sebagian di `K2-γ` — jalur baca kasir baru memvalidasi tepat 1x per pemuatan, sedangkan API publik `CatalogSnapshotBytes::view()` dipertahankan agar bebas `unsafe`.
   - **Duplikasi pengurai `dict_id` (`lan_hello.rs` vs `wire_client.rs`, §13):** tetap di luar `K2-γ` (perbedaan semantik byte string kosong perlu diputuskan sebagai kontrak terpisah).
   - **Optimasi Zstd (`with_prepared_dictionary` & alokasi buffer zstd standar, §10):** dikonfirmasi tetap di luar `K2-γ`.

### Alternatif yang Ditolak
1. **Langsung `DROP TABLE catalog_projection_cache` tanpa konversi:** lebih sederhana, tetapi vault lama yang belum pernah di-*rebuild* sejak `K2-α` akan menampilkan katalog kosong saat offline hingga *rebuild* berikutnya.
2. **Gagal membuka vault (`DatabaseCorrupt`) bila satu baris tabel lama rusak saat migrasi:** mengunci seluruh vault termasuk *outbox* hanya karena tabel cache lama yang bukan sumber kebenaran (`SAD §6.1`).
3. **Menghapus atau mengubah signature `GuardedDb::catalog_cache_item` / `active_cashier_catalog_cache`:** memaksa perubahan luas di `atago-client-engine` dan seluruh uji tanpa manfaat fungsional.
4. **Menambahkan `rkyv::access_unchecked` atau struct referensi-diri untuk `view()`:** melanggar `#![forbid(unsafe_code)]`.

### Konsekuensi
- **Berubah:** `crates/atago-vault-sql/src/{schema.rs,lib.rs,snapshot.rs,projection.rs,guarded.rs}`, berkas baru `crates/atago-vault-sql/src/{catalog_read.rs,legacy_catalog_migration.rs}`, uji baru `crates/atago-vault-sql/tests/k2_gamma_legacy_cache_migration.rs`, adaptasi 4 uji lama yang sebelumnya menanyakan tabel lama (`tests/common/mod.rs`, `tests/lan_merged_projection.rs`, `tests/fase10a_lww_cache.rs`, `tests/k2_alpha_snapshot.rs` — atas persetujuan pengguna, tanpa melonggarkan ekspektasi nilai), `scripts/check_no_foundation.sh`, `scripts/test_check_no_foundation.sh`, `ROADMAP.md`, dan ADR ini.
- **Tidak berubah:** `atago-core`, kontrak byte `SAD §4`, Vektor Emas `001`–`004`, `atago_core::admit()`, `append_only_ledger.payload`, migrasi SQL PostgreSQL, `deny.toml`, `scripts/gates.sh`, `scripts/check_deny.sh`, `atago-zstd-frame`, `atago-client-engine`, LAN/Jalur A.

### Bukti
- **Test-First (Red → Green):**
  - `k2_gamma_legacy_cache_migration`: 1 lulus, 8 gagal sebelum implementasi → **9 lulus, 0 gagal** sesudah implementasi.
  - `scripts/test_check_no_foundation.sh`: 52 lulus, 10 gagal sebelum penambahan pagar `rkyv` → **62 lulus, 0 gagal** sesudah penambahan pagar `rkyv`.
- `cargo test -p atago-vault-sql`: seluruh unit test, integration test (termasuk `k2_gamma_legacy_cache_migration`, `k2_alpha_snapshot`, `k2_beta2_cache_dict`, `fase10a_lww_cache`, `lan_merged_projection`, `pos_m1_cache`), dan dok-uji `compile_fail` Zero-HPP lulus 100%.
- `cargo test -p atago-sim`: 2/2 lulus (`sad_section9_all_scenarios_pass` dan determinisme lintas seed).
- `scripts/check_deny.sh` (`advisories ok, bans ok, licenses ok, sources ok`) dan `scripts/test_check_deny.sh` (68/68) lulus.
- 2026-12-12: `./scripts/gates.sh` penuh lulus **13/13 (`OK gates`, 0 peringatan)**.

### Batas Bukti
- **Alokasi heap pada jalur baca:** tidak ada klaim "0 alokasi *heap*" (sejalan dengan §9). Setiap pemanggilan `catalog_cache_item` / `active_cashier_catalog_cache` memuat dan mendekompresi BLOB ke satu `AlignedVec`, memvalidasinya tepat 1x via `rkyv::access`, lalu membangun `LocalCatalogCacheRow` (`String` milik sendiri). Cache RAM antar pemanggilan pada `GuardedDb` belum ada dan berada di luar cakupan K2.
- **Siklus hidup `owner_snapshot_blob`:** tetap berada di disk setelah turun ke `Session<Cashier>` / vault terkunci dan tidak dimuat otomatis ke `Session<Owner>` (irisan terpisah dengan ADR sendiri).
- **Duplikasi pengurai `dict_id` & optimasi Zstd:** `lan_hello.rs` vs `wire_client.rs`, `with_prepared_dictionary`, dan alokasi buffer jalur zstd standar tetap berada di luar cakupan K2.
- **Ruang disk pasca-`DROP`:** halaman tabel lama pada *freelist* SQLCipher tetap terenkripsi DEK dan tidak dinolkan secara eksplisit; pemadatan berkas (`PRAGMA auto_vacuum = INCREMENTAL`) dikerjakan di K3.
- **Lingkungan uji:** pengujian berjalan pada satu mesin x86_64 dengan vault uji, belum pada perangkat ARM maupun keystore perangkat keras fisik.
- **Audit musuh:** tinjauan Tahap 4 adalah tinjauan mandiri pengembang, bukan audit keamanan independen.
