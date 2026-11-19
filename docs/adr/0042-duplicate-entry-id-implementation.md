# ADR-0042: Implementasi penolakan `entry_id` ganda (ADR-0040 butir 1)

## Status
Diterima (retrospektif). Implementasi sudah ada di `3a13339` sebelum ADR ini ditulis. Tidak mengubah
kontrak byte, tidak mengubah `src/`, tidak mengubah `tests/`, dan tidak mengubah Vektor Emas 001
sampai 004. Aturan itu sendiri tetap milik ADR-0040; ADR ini hanya mencatat keputusan teknis yang
diambil saat implementasi (CLAUDE.md Bagian 6).

## Konteks
ADR-0040 butir 1 memutuskan `entry_id` ganda di dalam satu event ditolak oleh pemeriksaan #10 sebagai
`UNBALANCED`, menggantikan ADR-0019 butir 10. ADR-0040 Konsekuensi mensyaratkan "Mengubahnya
dikerjakan di ADR implementasi tersendiri". Implementasi dikerjakan di `3a13339` tanpa ADR tersebut,
sehingga Tahap 1 sesi ini menemukan ketidaksesuaian antara status dokumen dan isi repo. ADR ini
ditulis setelah implementasi untuk menutup celah dokumentasi. Ia tidak memutuskan ulang aturan dan
tidak mengubah perilaku.

## Keputusan
1. Pemeriksa baru `check_unique_entry_ids` di `src/journal_check.rs`, dipanggil dari `check_balance`
   tepat setelah cek minimal baris (`JOURNAL_MIN_ENTRIES`) dan sebelum `read_row` dijalankan untuk
   setiap baris. Urutan ini membuat cacat bentuk baris lain (ADR-0019 butir 6) tetap tertangkap oleh
   `read_row`, sementara duplikat tertangkap lebih awal.
2. Penyimpanan: `HashSet<&[u8]>` dengan `with_capacity(rows.len())`. Perbandingan memakai nilai byte,
   bukan identitas pointer.
3. `entry_id` yang sah untuk fungsi ini hanya `CborValue::Bytes(raw)` dengan `raw.len() == UUID_LEN`.
   Bentuk lain (teks, panjang salah) langsung `Unbalanced` dari fungsi ini, sehingga pemeriksa tetap
   self-contained bila `read_row` dilonggarkan di masa depan.
4. Tidak ada `RejectCode` baru. Duplikat menghasilkan `RejectCode::Unbalanced`, sejalan dengan
   ADR-0019 butir 6 dan ADR-0040 butir 1.
5. `read_row`, `check_entry_id`, `check_entries`, dan `check_journal` tidak berubah.
6. Uji di `tests/admit_check_10.rs`:
   - Kasus "duplicate entry_id is not rejected (ADR-0019 item 10)" dipindah dari `accepted_cases()`
     ke `rejected_cases()`.
   - Delapan kasus kurasi: baris 1&2, 1&3, 2&3, 1&4, dua pasangan, sisi sama, alias penyimpanan,
     lintas field.
   - Uji ekivalensi ekshaustif dengan oracle independen (`oracle_has_duplicate_by_value`,
     sort+adjacent), 360 kasus `n=2..=5` beralfabet tiga elemen `{ID_1, ID_2, ID_1_ALIAS}`.
   - Order-invariance, near-miss satu bit (`ID_1_BITFLIP`), non-Bytes (teks), idempotence.
   - `ID_1_ALIAS` byte-equal dengan `ID_1` tetapi di alamat berbeda, untuk menutup bug perbandingan
     pointer.
7. Ruang lingkup: hanya butir 1 ADR-0040. Butir 2 (keunikan antar-event, skema Langkah 5) dan
   butir 3 (perilaku worker, Langkah 6) tidak disentuh.

## Bukti
- Commit `3a13339`: 2 berkas, +190/-9.
- 49 test binary di `atago-core` hijau, 0 gagal (klaim commit message).
- `admit_check_10` 11/11.
- Sidik jari Foundation `06e89a203b7741fbf48b5ff626710ecf207b4d0d88f53e1247be93b2d2672b92`
  (ADR-0033) tidak berubah.
- Sidik jari Production `e33ea560c1503e1a8609c6ed8f29c740e4062082145304f677590c3d97870f99`
  (ADR-0037) tidak berubah.
- `admit_section9` skenario #6 tidak berubah.
- `fmt` OK; `clippy --lib`, `clippy --test admit_check_10`, dan
  `clippy --all-targets --features foundation-ed25519` bersih.

## Batas bukti (jujur)
- Ini bukan red-green murni. Perilaku baru ditambahkan bersamaan dengan ujinya, sehingga uji tidak
  sempat merah karena perilaku lama; merah awal hanya dari perpindahan kasus `accepted -> rejected`.
  Preseden yang sama tercatat di ADR-0037 Batas bukti.
- Uji oracle ekshaustif membuktikan kesesuaian implementasi dengan algoritma berbeda pada domain
  `n=2..=5` beralfabet tiga, bukan bukti penuh untuk semua kemungkinan `entry_id`.
- Sidik jari Production tidak berubah. Itu konsisten dengan prediksi ADR-0040 ("hanya berubah bila
  korpus memuat `entry_id` ganda"). ADR ini tidak menjalankan verifikasi langsung korpus di luar
  klaim commit message; verifikasi ulang dapat dijalankan kapan saja sebagai bukti tambahan.

## Konsekuensi
- ADR-0040 Status diperbarui menjadi "Diputuskan dan diimplementasikan (`3a13339`); rincian di
  ADR-0042."
- Butir 2 dan 3 ADR-0040 tetap `TODO(spec)`, menunggu Langkah 5 dan Langkah 6.
- Revisi SAD Bagian 5.3 dan 14 tetap dibatch ke v0.4.3, tidak diubah di ADR ini.
- Perubahan perilaku `admit()` mengubah himpunan event sah: event dengan `entry_id` ganda tidak lagi
  lolos #10. Sesuai ADR-0033 butir 6 dan ADR-0037 Konsekuensi, penguncian ulang sidik jari hanya
  diperlukan bila nilainya bergeser; di sini tidak bergeser, sehingga tidak ada ADR penguncian ulang.
- Utang dokumentasi terpisah: ADR-0041 butir 3 juga diimplementasikan (`9405f84`) tanpa ADR
  implementasi tersendiri, padahal ADR-0041 Konsekuensi mensyaratkannya. Tidak dikerjakan di ADR ini
  (satu sesi satu langkah, CLAUDE.md Bagian 6); dicatat sebagai temuan.

## Pembaruan (ADR-0044)
Utang dokumentasi pada butir terakhir Konsekuensi di atas ditutup oleh ADR-0044, yang mencatat implementasi ADR-0041 butir 3 (`9405f84`).
