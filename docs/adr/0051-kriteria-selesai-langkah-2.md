# ADR-0051: Kriteria "Selesai" Langkah 2 dan pemisahan kesiapan produksi `admit()`

## Status
Diterima (2026-11-19), opsi A+ dipilih pemilik. Hanya mengubah dokumen (`ROADMAP.md` dan `CHANGELOG.md`).
Tidak mengubah `src/`, `tests/`, `fuzz/`, kontrak byte, sidik jari ADR-0033 dan ADR-0037, Vektor Emas 001
sampai 004, maupun SAD.

## Konteks
- ROADMAP menahan Langkah 2 pada status "Berjalan" karena `admit()` belum siap produksi. Syarat produksi
  (fuzz, audit independen `ml-dsa`, penolakan kunci degenerate saat enrollment, CI antar mesin) sebagian
  besar baru dapat ditegakkan di Langkah 5 dan Langkah 7. Akibatnya Langkah 2 terbuka tanpa batas jelas,
  dan Langkah 3 sampai 6 tidak punya dasar status yang tegas.
- Status "Selesai (profil uji, belum siap produksi)" ditolak. Keterangan dalam kurung mudah hilang saat
  dikutip, sedangkan CLAUDE.md Bagian 6 menuntut bukti penuh untuk kata "Selesai".
- SAD Bagian 12 mendefinisikan Langkah 2 sebagai "admit() Bagian 5 dan uji Bagian 9". Kesiapan produksi
  tidak termasuk dalam definisi itu. ADR-0032 membagi skenario Bagian 9 menurut langkah.
- ADR-0039 sudah diputuskan arahnya tetapi belum diimplementasikan. Implementasinya mengubah perilaku #9
  dan sidik jari korpus. ADR-0040 butir 2 dan 3 serta ADR-0041 butir 1 dan 2 milik skema dan worker
  (Langkah 5 dan 6), bukan `admit()`.

## Keputusan
1. Dua hal yang sebelumnya tercampur dipisah menjadi dua baris di ROADMAP:
   a. Langkah 2: `admit()` Bagian 5 dan uji Bagian 9, sesuai definisi SAD Bagian 12.
   b. Kesiapan produksi `admit()`: daftar syarat sendiri, ditegakkan di Langkah 7.
2. Langkah 2 berstatus **Selesai**, tanpa keterangan dalam kurung, bila seluruh butir berikut benar:
   1. `scripts/gates.sh` keluar dengan kode 0 (fmt, produksi, clippy, test).
   2. Pemeriksaan #1 sampai #15 ada di `admit()` dengan urutan eksekusi ADR-0027, termasuk #5 pada
      profil Production.
   3. Skenario Bagian 9 nomor 1 sampai 9 dan separuh "ditolak" nomor 17 hijau pada Foundation
      (`admit_section9.rs`) dan Production (`admit_section9_production.rs`).
   4. Sidik jari Foundation `06e89a203b7741fbf48b5ff626710ecf207b4d0d88f53e1247be93b2d2672b92` (ADR-0033)
      dan Production `e33ea560c1503e1a8609c6ed8f29c740e4062082145304f677590c3d97870f99` (ADR-0037)
      lulus tanpa perubahan.
   5. Vektor Emas 001 sampai 004 hijau dan tidak diubah.
   6. Skenario yang diserahkan ke langkah lain tercatat per langkah di ROADMAP (ADR-0032).
   7. Keputusan yang sudah diputuskan tetapi belum diimplementasikan di `admit()` tercatat di ROADMAP.
      Saat ini: ADR-0039.
3. Kesiapan produksi `admit()` berstatus **Berjalan**. Penegak resminya CI Langkah 7. Butirnya mengikuti
   ROADMAP: pembanding independen `ml-dsa`, `cargo-deny`, `cargo-fuzz`, penolakan kunci ML-DSA-65
   degenerate saat enrollment, perluasan gerbang build produksi ke seluruh workspace, dan keseragaman
   antar mesin. Status tiap butir tetap seperti tertulis di ROADMAP dan tidak diubah ADR ini.
4. Klausul pembuka-kembali: perubahan perilaku `admit()` yang disengaja (misalnya implementasi
   ADR-0039) mengubah sidik jari. Perubahan itu hanya boleh lewat ADR baru (ADR-0033 butir 6,
   ADR-0037) dan mengembalikan Langkah 2 ke "Berjalan" sampai butir 2 di atas benar lagi.
5. Arah kriteria `cargo-fuzz` adalah bertahap, sejajar dengan `cargo-deny` (ADR-0046): "terpenuhi untuk
   kondisi sekarang" dapat dicapai tanpa CI, dan penegakan CI dicatat sebagai butir terpisah di Langkah 7.
   Angka kriterianya (lama lari per target, arti "cakupan mendatar", cakupan target dalam untuk #4 sampai
   #15) belum diputuskan dan tidak ditebak di sini (`TODO(spec)`, ADR-0050 bagian Terbuka).

## Bukti
- 2026-11-19: `scripts/gates.sh` keluar 0 dalam 1 menit 24 detik. Empat gerbang LULUS: fmt, produksi,
  clippy, test. Tidak ada berkas uji yang gagal.
- Uji sidik jari Foundation dan Production lulus, termasuk
  `the_decisions_of_the_fixed_corpus_match_the_pinned_fingerprint` dan
  `the_production_corpus_matches_the_pinned_fingerprint`.
- `admit_section9.rs` (10 uji) dan `admit_section9_production.rs` (11 uji) hijau.

## Batas (jujur)
- "Selesai" pada Langkah 2 berarti kriteria butir 2 benar. Itu bukan pernyataan bahwa `admit()` aman
  dipakai di produksi. Pernyataan itu hanya boleh dibuat setelah butir 3 terpenuhi.
- Hijau tercatat dari gerbang yang dijalankan pada 2026-11-19. Keseragaman antar mesin dan antar build
  baru terbukti oleh CI Langkah 7.
- Butir 2.6 dan 2.7 dinilai manusia, bukan mesin. Klausul pembuka-kembali (butir 4) bergantung pada
  disiplin, tidak dipaksakan skrip.
- Pemisahan dua baris ini tidak ada di SAD Bagian 12. SAD tidak diubah oleh ADR ini.

## Konsekuensi
- Langkah 3 dan Langkah 4 boleh dimulai pada Tahap 1 (rencana) sesuai CLAUDE.md Bagian 2.
- ROADMAP: baris Langkah 2 menjadi Selesai, judul "Syarat produksi `admit()` (menahan Langkah 2)"
  menjadi bagian kesiapan produksi yang ditegakkan di Langkah 7, dan kalimat "Langkah 2 tetap Berjalan"
  di riwayat pengerasan #10 diselaraskan.
- Implementasi ADR-0039 membuka kembali Langkah 2 (butir 4).
- Terbuka: apakah SAD v0.4.3 Bagian 12 perlu catatan tentang pemisahan ini.
