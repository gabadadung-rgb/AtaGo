# ADR-0099: Sumber kunci publik owner untuk worker (`TrustedOwnerKeys`)

**Status:** Diterima (2026-11-25). Pemilik menyetujui arah (D2 = B: berkas konfigurasi
read-only, tabel di skema menyusul) dan seluruh butir 1 sampai 6. Belum ada kode: format
fisik berkas dan nama varian galat diputuskan di irisan 6G-2. Butir 6 (hak ubah berkas hanya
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
- Format fisik berkas dan nama varian galat (ADR biner worker).
- Pemindahan ke tabel di skema (migrasi dan ADR sendiri).
