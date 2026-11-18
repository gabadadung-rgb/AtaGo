# ADR-0019: Bentuk body.entries dan pemeriksaan #10 (UNBALANCED)

## Konteks
SAD v0.4.1 bagian 5 baris #10 menulis "Jurnal, jika ada, seimbang dan amount > 0" dengan kode tolak
`REJECT/UNBALANCED`. Bagian 5.3 menulis bentuk baris (`entry_id`, `account_code [A-Z0-9_]{1,32}`,
`DEBIT` atau `CREDIT`, `amount_minor > 0`) dan aturan "jika body.entries ada: minimal dua baris dan selisih
debit-kredit nol". SAD tidak menulis: bentuk `body.entries` di CBOR, nama kunci tiap baris, tipe `entry_id`,
cara arah ditulis, dan kode tolak untuk baris yang cacat bentuk. Isi `body.entries` ikut ditandatangani
(SAD 4.2), sehingga bentuk yang dipilih di sini menjadi kontrak byte: mengubahnya membatalkan tanda tangan
event yang sudah tersimpan di perangkat offline.

## Keputusan
1. `body.entries` adalah array CBOR berpanjang definit. Tiap elemen adalah map dengan tepat empat kunci:
   `entry_id` (bstr 16 byte), `account_code` (teks), `direction` (teks `DEBIT` atau `CREDIT`, huruf besar
   persis), `amount_minor` (integer tak bertanda).
2. Nama kunci `direction` dan tipe `entry_id` (16 byte, sama dengan semua id lain di SAD 4.1) adalah
   keputusan implementasi, bukan kalimat SAD. SAD perlu direvisi agar keduanya tertulis.
3. `account_code` diperiksa per byte: hanya `A` sampai `Z`, `0` sampai `9`, dan `_`, panjang 1 sampai 32.
4. `amount_minor` harus lebih dari 0 dan paling besar `i64::MAX` (uang adalah `i64`, SAD 1 butir 4).
   Nilai negatif tidak dapat dikodekan sebagai integer tak bertanda dan sudah ditolak pembaca CBOR (ADR-0010).
5. Jika `entries` ada: minimal dua baris, dan jumlah seluruh `DEBIT` sama dengan jumlah seluruh `CREDIT`.
   Penjumlahan memakai `i128` sehingga tidak dapat meluap.
6. Seluruh pelanggaran butir 1 sampai 5 menghasilkan `UNBALANCED` di pemeriksaan #10: `entries` bukan
   daftar baris, daftar kosong, kurang dari dua baris, baris bukan map, kunci baris kurang atau lebih dari
   empat, tipe atau panjang field salah, kode akun di luar aturan, arah selain dua nilai itu,
   `amount_minor` 0 atau di atas `i64::MAX`, dan saldo tidak nol. Tidak ada kode tolak baru.
   Pemeriksaan #2 tidak diubah dan tidak menafsirkan isi `entries`.
7. Baris bersifat tertutup (tepat empat kunci). Evolusi bentuk dilakukan lewat kenaikan `schema`, karena
   aturan yang diperketat belakangan akan menolak event sah yang sudah tersimpan (alasan sama dengan ADR-0011).
8. Tanpa `entries` di `body`, pemeriksaan #10 lolos ("jurnal, jika ada").
9. `check_journal` dipanggil setelah #2 lolos. Jika akar atau `body` bukan map, fungsi itu mengembalikan
   `MALFORMED` (kode yang sudah ada, bukan cacat jurnal).
10. `entry_id` ganda dalam satu event tidak ditolak. SAD diam, dan aturan tidak ditambah tanpa SAD.

## Konsekuensi
- Cacat bentuk jurnal tampil sebagai `UNBALANCED`, bukan `MALFORMED`. Diagnosis yang lebih tepat harus
  datang dari uji (satu perubahan per uji dari basis yang valid), bukan dari kode tolak tambahan.
- ADR-0011 butir 2 tetap: isi `body` milik modul. `entries` adalah satu-satunya kunci `body` yang
  ditafsirkan pondasi, karena SAD 5.3 menyebutnya.
- Event berjurnal tidak dapat dibaca pembaca CBOR saat ini (array berisi map). Lihat ADR-0020.
- Terbuka (`TODO(spec)`): `entry_id` ganda. Jika skema v0.3.2 menjadikan `entry_id` unik di
  `ledger_entries`, event dengan `entry_id` ganda lolos `admit()` lalu gagal di `apply_admitted()` dengan
  galat unik yang bukan tabrakan rantai, dan SAD 7.3 belum menentukan perilaku worker untuk itu. Harus
  diputuskan sebelum Langkah 5 dan Langkah 6.
- SAD perlu direvisi: bagian 5.3 (bentuk baris dan nama kunci), dan Bagian 14 (butir 10). Dibatch dengan
  revisi berikutnya.
- Di luar cakupan: trigger saldo di DB (Langkah 5), jurnal reversal (SAD 5.1), template jurnal dan
  nama akun milik modul.

## Penegasan (Tahap D)
- Akar payload yang bukan map, `body` yang tidak ada, dan `body` yang bukan map sama-sama menghasilkan
  `MALFORMED` dari `check_journal`. Itu cacat bentuk milik pemeriksaan #2, bukan cacat jurnal.
- `entries` yang bukan array berisi map (termasuk array teks, angka, dan map) menghasilkan `UNBALANCED`.
