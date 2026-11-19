# ADR-0048: Pengerasan pemeriksaan #10 (jurnal seimbang) dengan uji oracle dan mutasi

## Status
Diterima. Hanya menambah uji. Tidak mengubah `src/`, kontrak byte, sidik jari, maupun Vektor Emas 001 sampai 004.
Commit: `32f6057` (gerbang fitur tiga berkas uji) dan `e3f8191` (`admit_check_10_balance.rs`).

## Konteks
Pemeriksaan #10 (`journal_check.rs`, ADR-0019, ADR-0040) menjaga invarian saldo jurnal nol. Ini validasi pada payload
yang sudah didekode, bukan mesin jurnal Langkah 3. Jumlah uji hijau tidak mengukur apakah uji menolak perubahan
perilaku, sehingga kekuatan uji diukur dengan mutasi.

## Keputusan
1. Tambah `tests/admit_check_10_balance.rs` (5 uji): oracle ekshaustif independen, oracle acak, selisih satu pada
   skala besar, baris empat kunci dengan nama kunci salah, dan teks arah harus persis di kedua sisi
   (`direction_must_match_exactly_on_both_sides`).
2. Ukur dengan mutasi pada `journal_check.rs` dan `constants.rs`: 42 mutan (V01 sampai V33 tanpa V11, K1 sampai K10).
   Tiap mutan dijalankan pada seluruh suite dengan fitur, galat kompilasi dipisahkan dari tes merah, dan `src/`
   dipulihkan serta diperiksa bersih setelah tiap mutan.
3. Hasil: 36 terbunuh, 6 selamat, 0 `DIRTY`. Baseline sebelum dan sesudah: 48 biner, 383 lulus, 0 gagal, 3 diabaikan.
4. Satu selamat adalah celah nyata: V33 (`== DIRECTION_CREDIT` menjadi `starts_with`), karena uji lama hanya menjaga
   sisi DEBIT. Ditutup oleh uji arah baru. Mutasi lanjutan W1 sampai W6 (varian `starts_with`, `eq_ignore_ascii_case`,
   `trim`, `contains` pada kedua sisi): semuanya terbunuh. W4 dan W5 juga dibunuh uji lama
   `every_rejected_case_is_unbalanced`.
5. Lima selamat lainnya dinilai setara berdasarkan pembacaan kode, bukan dibuktikan mesin:

| Mutan | Alasan setara |
|---|---|
| V21 (`check_entry_id` dilepas) | `check_unique_entry_ids` berjalan lebih dulu dan menolak `entry_id` cacat dengan kode sama |
| V23 (cek panjang di pemeriksa unik dilepas) | `read_row` memanggil `check_entry_id` yang mengecek panjang dengan kode sama |
| V25 (`!=` jadi `>` pada jumlah kunci) | baris kurang dari empat kunci kehilangan satu kunci wajib, lookup gagal, hasil `Unbalanced` |
| K1 (`JOURNAL_MIN_ENTRIES` 2 jadi 1) | satu baris dengan amount > 0 tidak pernah seimbang. K2 (jadi 0) terbunuh |
| K8 (konstanta DEBIT dan CREDIT ditukar) | saldo hanya dibandingkan dengan nol |

6. Gerbang penuh dua putaran dengan fitur setelah uji baru: `fmt` OK, clippy bersih, 48 biner, 384 lulus, 0 gagal,
   3 diabaikan di kedua putaran. `golden_vector_001_is_accepted`, kedua uji sidik jari, dan `check_no_foundation.sh`
   hijau. `src/` bersih.

## Konsekuensi
- Pemeriksaan #10 punya penjaga oracle dan penjaga simetri arah. Himpunan event sah tidak berubah.
- Lima mutan setara menunjukkan ada pemeriksaan berlapis yang redundan. Itu pertahanan berlapis, bukan cacat.
- Status #10: Selesai untuk cakupan mutan ini. Langkah 2 secara keseluruhan tetap belum Selesai (ROADMAP,
  "Syarat produksi `admit()`").

## Batas bukti
- Mutasi hanya sekuat mutan yang dipilih. V33 ketemu karena kebetulan ada di daftar. Mutan yang tidak terpikirkan
  masih bisa lolos.
- Tidak ada mutan yang hanya dibunuh `admit_check_10_balance.rs`. Uji baru menambah lapis dan menutup sisi CREDIT,
  bukan penjaga unik.
- Lima mutan setara tidak dicoba dibunuh dengan masukan sasaran. Dasarnya penalaran kode.
- K10 (batas atas + 1) hanya dibunuh satu uji (`admit_check_10.rs`) dan V04 hanya dua uji. Cakupannya tipis, bukan celah.
- Luapan `i128` tidak terjangkau dari masukan sah (penalaran: amount paling besar `i64::MAX`), tidak diuji mesin.
- Uji baru ditulis setelah perilaku ada. Bukti negatifnya berasal dari mutasi, bukan red-green dari riwayat git.
- Hanya `journal_check.rs` dan `constants.rs` yang dimutasi. Determinisme dan hasil terbukti di satu mesin dan satu build.
- Laporan mentah mutasi disalin ke `docs/adr/0048-mutation-report.txt` (sebelumnya di `/tmp`, di luar repo).
