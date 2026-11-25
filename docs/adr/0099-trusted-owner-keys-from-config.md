# ADR-0099: Sumber kunci publik owner untuk worker (`TrustedOwnerKeys`)

**Status:** Diterima (2026-11-25). Pemilik menyetujui arah (D2 = B: berkas konfigurasi
read-only, tabel di skema menyusul) dan seluruh butir 1 sampai 6. Diimplementasikan pada
irisan 6G-2 (`crates/atago-admit/src/file_owner_keys.rs`). Butir 6 (hak ubah berkas hanya
operator) tidak dapat dipaksa oleh kode; itu menjadi daftar periksa operasional saat deploy.
**Konteks:** SAD v0.4.4 Bagian 5.5 butir 2, 7.3, 10, dan Bagian 14 (baris "Sumber kunci owner,
pemilihan sertifikat, dan sesi worker").
**Terkait:** ADR-0021, ADR-0073, ADR-0076, ADR-0097, ADR-0098.

## Konteks
`admit()` membutuhkan kunci publik owner tenant untuk memverifikasi tanda tangan sertifikat
kapabilitas (SAD 4.7, 5.5 butir 2). Skema 7.5 tidak punya tempat untuk kunci itu, dan SAD
Bagian 14 mencatat port `TrustedOwnerKeys` sebagai jalan sementara untuk Langkah 6.

Taruhannya dua arah (SAD 5.5 butir 2). Kunci yang keliru membuat sertifikat palsu lolos, atau
membuat event sah ditolak. Karena `REJECT` bersifat permanen (SAD 7.3 butir 2), kunci yang
salah untuk satu tenant menolak event sah tenant itu secara permanen.

Kunci publik bukan rahasia. Yang penting adalah keutuhannya: siapa pun yang dapat mengganti
kunci itu dapat membuat sertifikat palsu lolos.

## Keputusan (usulan rincian)
1. Untuk Langkah 6, kunci publik owner tiap tenant dibaca dari berkas konfigurasi read-only
   oleh implementasi port `TrustedOwnerKeys`. Tanpa migrasi. Tabel di skema (opsi A) ditunda
   dan butuh migrasi serta ADR sendiri.
2. Isi logis berkas: pasangan `tenant_id` (16 byte) dengan kunci publik Ed25519 (32 byte).
   Format fisik berkas diputuskan bersama format konfigurasi lain di ADR biner worker.
3. Berkas dibaca sekali saat proses mulai dan tidak dibaca ulang selama proses berjalan.
   Perubahan kunci membutuhkan proses dimulai ulang, supaya setiap perubahan dapat diaudit.
4. Gagal tertutup. Proses menolak mulai bila ada tenant pada daftar sesi (ADR-0097) yang tidak
   punya kunci, atau kuncinya bukan 32 byte. Tidak ada tenant yang diproses dengan kunci kosong.
5. Bila pencarian kunci gagal saat proses berjalan, itu galat tingkat batch dan `admit()` tidak
   dipanggil. Hasil "tidak ada" tidak boleh dianggap sebagai event sah, dan bukan `REJECT`.
   Nama varian galatnya diputuskan di ADR biner worker.
6. Worker hanya membaca berkas. Hak ubah berkas dibatasi pada operator, dan akun worker hanya
   punya hak baca.

## Alternatif yang ditolak
- Tabel baru di skema sekarang: butuh migrasi dan uji role (Langkah 5 sudah selesai), padahal
  SAD Bagian 14 sudah memberi jalan sementara.
- Kunci diambil dari event atau sertifikat itu sendiri: event tidak boleh membawa kunci yang
  mengesahkan dirinya (SAD 5).
- Dibaca ulang otomatis selama proses berjalan: perubahan di tengah pass sulit diaudit dan dapat
  mengubah keputusan pada event yang sedang diproses.

## Konsekuensi
- Tidak ada perubahan skema, kontrak byte, atau perilaku `admit()`.
- Wajib ada uji: proses menolak mulai tanpa kunci, dengan kunci berpanjang salah, dan tenant
  yang tidak ada pada berkas.
- Siapa yang mengganti berkas menjadi bagian dari model ancaman operasional. Bagian 10 SAD
  tidak mencakup ini secara tegas.

## TODO(spec) yang tetap terbuka
- Rotasi kunci owner. Saat ini satu kunci per tenant. Sertifikat yang ditandatangani kunci lama
  gagal verifikasi dan menjadi `FORBIDDEN_CAPABILITY` permanen. Harus diputuskan sebelum rotasi
  pertama.
- Aturan pemilihan sertifikat (SAD Bagian 14 menyebut sementara "terbaru menurut `issued_at`").
  ADR ini tidak mengubahnya.
- Sesi `WORKER` per tenant diberikan dari luar (ADR-0097) dan tidak diubah di sini.
- Pemindahan ke tabel di skema (migrasi dan ADR sendiri).

## Keputusan rincian irisan 6G-2
- **Format fisik berkas:** berkas teks UTF-8, satu entri per baris dalam bentuk
  `<32 karakter heks tenant_id> <64 karakter heks kunci publik Ed25519>` dipisah spasi atau tab.
  Baris kosong dan baris diawali `#` diabaikan. Kunci ekstra milik tenant di luar daftar worker
  tetap dimuat; `tenant_id` ganda (baik nilainya sama maupun berbeda) ditolak saat mulai.
- **Varian galat saat mulai:** `OwnerKeyConfigError` (`EmptyFile`, `MalformedLine { line }`,
  `InvalidTenantId { line }`, `InvalidPublicKey { line }`, `DuplicateTenantKey { line }`,
  `MissingOwnerKey { tenant_id }`) dibungkus `OwnerKeyLoadError` (`ReadFailed { kind }`,
  `Config(OwnerKeyConfigError)`). Pesan `Display` berbahasa Indonesia yang netral tanpa
  mencetak isi kunci mentah.
- **Perilaku runtime:** `FileOwnerKeys` mengimplementasikan `TrustedOwnerKeys` dari memori
  (`BTreeMap<[u8; 16], [u8; 32]>`), tidak membaca ulang berkas selama proses berjalan, dan
  `gather_material` memetakan `Ok(None)` menjadi `Err(WorkerError::OwnerKeyUnavailable)` tanpa
  memanggil `admit()`.

## Bukti (dijalankan pemilik di WSL, 2026-11-25)
- `crates/atago-admit/src/file_owner_keys.rs` (244 baris) dan `pub mod file_owner_keys;` di
  `lib.rs`. Tanpa perubahan `WorkerError`, skema database, atau `Cargo.toml`.
- Uji: `file_owner_keys_pure` 9 uji dan `file_owner_keys_io` 5 uji, total 14 hijau.
- `cargo clippy -p atago-admit --all-targets -- -D warnings` bersih; `rustfmt` bersih.
- `scripts/mut6g2.sh` (mode `100755`): BASE hijau, 10 mutan (M1 sampai M10) semuanya terbunuh
  oleh uji yang dituju, 0 selamat, 0 tidak sah (`M10` sempat selamat pada lari pertama karena
  `Debug` Rust mencetak byte sebagai angka desimal; asersi uji diperkuat lalu seluruh mutan
  terbunuh). `file_owner_keys.rs` pulih utuh (`sha256`
  `86e86c30...becfd`).
- `scripts/gates.sh` 13/13 hijau (`OK gates`, kode keluar 0).

## Batas bukti (jujur)
- Semua uji hijau sejak lahir setelah kode ditulis; daya tangkap berasal dari mutan buatan tangan.
- Hak akses berkas (`chmod` / kepemilikan operator pada butir 6) tidak diuji oleh kode.
- `scripts/test_db_worker.sh` tidak dijalankan pada irisan ini karena pemuatan berkas tidak
  menyentuh database; integrasi penuh dengan loop worker dikerjakan di irisan 6G-3 dan 6G-4.
