# ADR-0047: Dua gerbang mesin dan revisi kalimat CLAUDE.md Bagian 3

## Status
Diterima. Mengubah satu kalimat di CLAUDE.md. Tidak mengubah `src/`, kontrak byte, maupun Vektor Emas 001 sampai 004.

## Konteks
CLAUDE.md Bagian 3 mewajibkan `cargo clippy --all-targets -- -D warnings` tanpa fitur. ADR-0031 butir 4 menjadikan
`foundation_profile_guard.rs` sengaja gagal dikompilasi tanpa fitur `foundation-ed25519`, supaya tidak ada hijau palsu
karena uji terlewat. ADR-0036 butir 3 kemudian menggantikan butir 4 untuk `admit()` dan tahap D (kini selalu
dikompilasi), dan yang digerbang fitur tinggal `AdmitProfile::Foundation`. Perintah gerbang ADR-0031 butir 5 tetap berlaku.

Akibatnya kalimat CLAUDE.md tidak bisa dipenuhi: clippy `--all-targets` tanpa fitur selalu menghasilkan galat guard yang
disengaja. Bukti dari sesi pengerasan #10: pada HEAD `a87780e`, clippy tanpa fitur merah karena E0599. Tiga berkas uji
(`admit_stages_authorize.rs`, `admit_stages_authorize_journal.rs`, `admit_stages_device.rs`) memakai
`AdmitProfile::Foundation` tanpa gerbang cfg, sejak `9c19f45`. Commit `32f6057` menambah gerbang itu. Setelahnya satu-satunya
galat tanpa fitur adalah guard ADR-0031. Dengan fitur: 48 biner, 383 lulus, 3 diabaikan (pesan commit `32f6057`).

`scripts/check_no_foundation.sh` sudah menjalankan `cargo build --workspace --locked` dan
`cargo clippy --workspace --locked -- -D warnings` tanpa fitur dan tanpa `--all-targets`, sehingga guard uji tidak terpicu.

## Keputusan
1. Ada dua gerbang, bukan satu.
   - Gerbang produksi (tanpa fitur): `scripts/check_no_foundation.sh`. Build dan clippy `--workspace --locked`,
     hanya lib dan bin, ditambah pemeriksaan graf fitur (ADR-0045).
   - Gerbang pengembangan (dengan fitur): `cargo fmt --check`;
     `cargo clippy --all-targets --features foundation-ed25519 -- -D warnings`;
     `cargo test -p atago-core --features foundation-ed25519`.
2. `--all-targets` tanpa fitur bukan gerbang. Galatnya disengaja (ADR-0031).
3. Kalimat CLAUDE.md Bagian 3, butir terakhir, diganti menjadi:
   "Setiap build wajib lolos dua gerbang: gerbang produksi (`scripts/check_no_foundation.sh`) dan gerbang pengembangan
   (`cargo fmt --check`, `cargo clippy --all-targets --features foundation-ed25519 -- -D warnings`, dan
   `cargo test -p atago-core --features foundation-ed25519`), dengan 0 peringatan."
4. Tindak lanjut (belum dikerjakan): satu skrip masuk yang menjalankan kedua gerbang, supaya tidak ada gerbang yang
   terlupa. Penegak resminya CI Langkah 7.

## Konsekuensi
- Kalimat CLAUDE.md sesuai praktik nyata.
- Selama skrip tunggal belum ada, kedua gerbang masih dijalankan manual, dan kegagalan seperti E0599 di `a87780e`
  masih bisa terulang.

## Batas bukti
- Isi `foundation_profile_guard.rs` dan teks ADR-0036 tidak diperiksa sesi ini. Klaim tentang guard bersandar pada
  ADR-0031 dan keluaran clippy yang dilaporkan.
- `--all-features` dan `RUSTFLAGS` tidak tertutup oleh gerbang produksi (ROADMAP, ADR-0045).
- Fitur Cargo bersifat aditif, sehingga crate lain di workspace dapat menyalakannya. Itu ditangani graf ADR-0045.
