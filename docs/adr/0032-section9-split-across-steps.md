# ADR-0032: Pembuktian 17 skenario Bagian 9 dibagi menurut langkah pembangunan

## Konteks
SAD v0.4.1 Bagian 9 mendaftar 17 skenario uji. CLAUDE.md Bagian 4 mewajibkan seluruhnya memiliki
pengujian otomatis yang hijau. ADR-0026 butir 6 menjadikan skenario itu syarat penutup irisan D
perakitan `admit()`. Namun fungsi `admit()` bersifat murni (tanpa SQL, jaringan, dan vault), sehingga
hanya sebagian skenario yang dapat dibuktikan di `atago-core` pada Langkah 2. Skenario lain
membutuhkan database, worker, atau vault yang baru dibangun pada Langkah 4 sampai 7. Menguji
skenario itu sekarang berarti menulis kode tiruan yang tidak membuktikan apa-apa.

## Keputusan
1. Skenario 1 sampai 9 dan separuh "ditolak" dari skenario 17 dibuktikan lewat `admit()` publik di
   `tests/admit_section9.rs`. Hasil yang diharapkan ditulis di berkas uji itu sendiri, tidak diambil
   dari `support`, sehingga pembanding dan kode yang diuji tidak berbagi sumber.
2. Skenario 3 (`role = Owner` di `body`, sertifikat tetap kasir) sebelumnya belum punya uji walau
   fixture-nya sudah ada. Kini diuji dan hasilnya `FORBIDDEN_CAPABILITY`.
3. Skenario lain diserahkan kepada langkah yang memiliki mekanismenya:
   - Skenario 10 (dua genesis, dua anak untuk satu induk): Langkah 5 (skema) dan Langkah 6 (retry).
   - Skenario 11 (replay `event_id`, `ALREADY_APPLIED`): Langkah 6. Itu hasil worker, bukan hasil
     `admit()` (ADR-0005).
   - Skenario 12 (insert mentah ke ledger oleh `atago_api_user` atau `atago_admit`), 13 (segel salah)
     dan 14 (sesi kasir membaca harga pokok): Langkah 5.
   - Skenario 15 (idle 5 menit): Langkah 4.
   - Skenario 16 (dua worker, satu tenant): Langkah 6 dan 7.
   - Skenario 17, bagian "kepala tidak bergerak": Langkah 6.
4. Tidak ada skenario yang dihapus atau dilonggarkan. Yang berubah hanya tempat pembuktiannya.
5. `ROADMAP.md` memuat daftar kewajiban ini per langkah. Sebuah langkah tidak boleh ditandai Selesai
   selama skenario yang diserahkan kepadanya belum hijau.

## Konsekuensi
- Syarat CLAUDE.md Bagian 4 ("seluruh 17 skenario hijau") baru terpenuhi penuh setelah Langkah 7.
- `admit()` tetap hanya berlaku pada profil uji `foundation-ed25519`: pemeriksaan #5 (ML-DSA-65)
  belum ada (`TODO(spec)`), dan skenario Bagian 9 belum menguji profil `production`.
- Pada skenario 3, uji memakai tipe `price_change` yang terdaftar tanpa step-up. SAD 5.2 menyebut ubah
  harga sebagai aksi berisiko, tetapi daftar tipe berisiko milik modul. Hasilnya tetap
  `FORBIDDEN_CAPABILITY` karena #11 berjalan sebelum #12. Kebijakan step-up untuk `price_change`
  bukan keputusan pondasi.
- Usulan revisi SAD (dibatch dengan revisi berikutnya): Bagian 9 mendapat kolom "dibuktikan pada
  langkah", sehingga tabel menunjukkan langkah mana yang memegang tiap skenario.
