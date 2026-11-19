# ADR-0045: Gerbang build produksi diperluas ke seluruh workspace

## Status
Diterima. Hanya mengubah `scripts/`. Tidak mengubah `crates/`, `Cargo.lock`, `Cargo.toml`, kontrak
byte, maupun Vektor Emas 001 sampai 004.

## Konteks
ADR-0036 butir 6 membuat `scripts/check_no_foundation.sh` agar profil `Foundation` (fitur Cargo
`foundation-ed25519`) tidak ikut build produksi. SAD v0.4.2 bagian 5.4 mencatat kelemahannya:
skrip hanya memeriksa `atago-core`, padahal fitur Cargo bersifat aditif sehingga crate lain di
workspace dapat menyalakan fitur itu pada `atago-core` lewat dependensinya.

Pemeriksaan lama juga punya tiga kelemahan yang ditemukan sesi ini:
1. Mengambil keluaran `cargo tree` dengan `|| true`, jadi kegagalan `cargo tree` menghasilkan
   keluaran kosong dan gerbang tetap hijau.
2. Mencocokkan teks dengan `grep` substring, sehingga nama fitur yang mirip bisa salah cocok.
3. Tidak punya tes sendiri. Uji dirinya hanya membuktikan fitur yang dinyalakan lewat `--features`
   terdeteksi, bukan fitur yang dinyalakan crate lain.

## Keputusan
1. Cakupan: graf dihitung dengan `cargo tree --workspace --edges normal,build --no-dedupe --locked`.
   Crate baru di workspace ikut terperiksa tanpa mengubah skrip. Edge `dev` sengaja tidak dihitung:
   uji memakai `Foundation` secara sah, sedangkan build produksi tidak memuat dev-dependency.
2. Pencocokan memakai token fitur persis `foundation-ed25519` pada baris paket `atago-core`
   (fungsi `graph_has_forbidden`: 0 = ada, 1 = tidak ada, 2 = keluaran tidak dapat dipercaya).
   Keluaran kosong, baris `atago-core` yang tidak ada, atau formatnya tidak dikenal menghasilkan
   GAGAL, bukan lolos.
3. `--locked` wajib. `Cargo.lock` yang usang menggagalkan gerbang.
4. Dua mode: penuh (pemeriksaan graf, uji diri, `cargo build --workspace`, `cargo clippy --workspace`)
   dan `--fast` (tanpa kompilasi). Kode keluar: 0 lolos, 1 gerbang gagal, 2 salah pemakaian.
5. Skrip tetap satu-satunya sumber aturan. CI Langkah 7 memanggil skrip yang sama. Tidak ada
   git hook yang dibuat. Hook lokal bisa dilewati (`--no-verify`) dan tidak ikut ter-clone.
6. Gerbang punya tes sendiri: `scripts/test_check_no_foundation.sh` (32 kasus). Kasus gerbang
   berjalan di salinan sementara dengan crate probe yang menyalakan fitur lewat `[dependencies]`,
   `[build-dependencies]` (harus gagal) dan `[dev-dependencies]` (harus lolos), ditambah lockfile
   usang, graf tanpa `atago-core`, argumen salah, shim `cargo` untuk uji diri graf, dan 16 kasus
   pencocok. Repo asli tidak disentuh.

## Bukti
- Merah lebih dulu: tes dijalankan terhadap skrip lama, hasil 5 lolos dan 23 gagal. Kasus crate
  probe lewat `[dependencies]` dan `[build-dependencies]` lolos palsu pada skrip lama, jadi
  kelemahan SAD 5.4 terbukti nyata.
- Hijau: 32 lolos, 0 gagal. `shellcheck` dan `bash -n` bersih.
- Uji mutasi pada salinan skrip gerbang: 9 mutan (edge build dibuang, cakupan satu paket,
  `--locked` dibuang, pencocok substring, graf kosong dipercaya, keluaran tak dipercaya lolos,
  uji diri graf dimatikan, argumen berlebih diterima, edge dev ikut dihitung). Putaran pertama
  menyisakan 3 yang selamat (celah di tes, bukan di skrip). Setelah tes ditambal, 9 dari 9 terbunuh.
- Pembanding independen: `cargo metadata` melaporkan fitur `atago-core` kosong, sama dengan
  `cargo tree`.
- Biaya mode penuh pada build dingin: 15,62 detik, memori puncak 288.576 KB. Mode `--fast`:
  sekitar 0,1 detik dan 27 MB (tanpa kompilasi).
- `fmt`, `clippy --all-targets --features foundation-ed25519`, dan tes penuh `atago-core` hijau.
  Kode tidak berubah.

## Batas bukti (jujur)
- Gerbang hanya bekerja bila dijalankan. `--all-features`, `RUSTFLAGS`, dan membangun tanpa
  menjalankan skrip melewatinya. Hanya CI Langkah 7 yang dapat memaksanya.
- Gerbang hanya menjaga fitur `foundation-ed25519` pada paket `atago-core`.
- Pencocokan bergantung pada format `cargo tree` dengan `--format '{p} {f}'`. Perubahan format
  gagal tertutup (kode 1), dan dijaga kasus shim serta kasus pencocok. Perilaku `cargo tree`
  pada versi cargo lain belum diuji (hanya cargo 1.100.0).
- Kasus lintas-crate dibuktikan memakai crate probe di salinan sementara, bukan crate nyata.
- Tes membutuhkan `python3`, `tar`, dan dependensi yang sudah ada di cache cargo (berjalan offline).
- Uji mutasi dijalankan manual dan belum menjadi bagian skrip tes.
- Gerbang ini bukan pengganti syarat produksi lain: audit independen `ml-dsa`, `cargo-deny`,
  `cargo-fuzz`, dan penolakan kunci degenerate saat enrollment.

## Konsekuensi
- Butir "perluasan `check_no_foundation.sh` ke seluruh workspace" di ROADMAP terpenuhi untuk
  kondisi sekarang. Penegakan resminya tetap di CI Langkah 7.
- Menambah crate ke workspace tidak memerlukan perubahan skrip.
- Menambah paket lain yang perlu dijaga fitur terlarangnya berarti mengubah `GUARDED_PACKAGE`
  atau menambah konfigurasi, dan butuh ADR baru.

## Teks usulan revisi SAD (dibatch ke v0.4.3)
- Bagian 5.4: hapus kalimat "saat ini hanya memeriksa `atago-core`" dan `TODO(spec)` tentang
  perluasan gerbang. Ganti dengan: "Gerbangnya adalah `scripts/check_no_foundation.sh`, yang
  memeriksa graf fitur normal dan build seluruh workspace dan gagal tertutup bila keluarannya
  tidak dapat dipercaya. Penegakan resminya adalah CI."
