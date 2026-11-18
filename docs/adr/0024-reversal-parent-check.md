# ADR-0024: Induk reversal dan pemeriksaan #13 (PENDING_CAUSAL)

## Konteks
SAD v0.4.1 bagian 5 baris #13 menulis bahwa event reversal yang induknya belum ada menghasilkan
`PENDING_CAUSAL`, dan bagian 5.1 menyebut induk "sudah masuk ledger atau sudah lulus di batch yang sama".
SAD tidak menulis: nama kunci yang menamai induk, tipe dan panjangnya di CBOR, dan kode tolak untuk
bentuk yang cacat. Isi `body` ikut ditandatangani (SAD 4.2), sehingga bentuk yang dipilih di sini menjadi
kontrak byte: mengubahnya membatalkan tanda tangan event yang sudah tersimpan di perangkat offline.
Pencarian induk (ledger atau batch) membutuhkan penyimpanan, sedangkan `atago-core` murni tanpa SQL
(Langkah 1 dan 2), sehingga pencarian itu milik pemanggil.

## Keputusan
1. `body.reversal_of` adalah bstr 16 byte, yaitu `event_id` induk (sama dengan semua id lain di SAD 4.1).
   Nama kunci dan tipenya adalah keputusan implementasi, bukan kalimat SAD. Byte ini beku karena ikut
   ditandatangani.
2. Semua cacat bentuk `reversal_of` menghasilkan `MALFORMED`: bukan bstr (teks, uint, map, daftar), atau
   bstr yang panjangnya bukan 16 byte. Akar atau `body` yang bukan map, dan `body` yang tidak ada, juga
   `MALFORMED` (cacat bentuk milik #2, pola sama dengan `check_journal`, ADR-0019 butir 9). Tidak ada kode
   tolak baru.
3. Tanpa `body.reversal_of`, event bukan reversal dan #13 tidak berlaku (`Ok(None)`).
4. Pemeriksaan dibagi dua fungsi murni di `reversal_check.rs`:
   - `extract_reversal_parent(root) -> Result<Option<EventId>, RejectCode>`: dipanggil setelah #2 lolos.
     Pemanggil memakai hasilnya untuk mencari induk.
   - `check_reversal_parent(parent, ParentLookup) -> CausalCheck`: tanpa galat. `ParentLookup` adalah
     jawaban pemanggil (`Found` atau `NotFound`). Hasil: `NotReversal`, `ParentPresent`, `ParentMissing`.
   `ParentMissing` dipetakan ke `Decision::PendingCausal` oleh perakitan `admit()`, bukan oleh #13.
5. Ekstraktor tidak tahu `event_id` event itu sendiri, jadi `reversal_of` yang sama dengan `event_id`
   sendiri tidak ditolak di sini (diuji sebagai karakterisasi, `TODO(spec)`).
6. Hanya `body.reversal_of` yang dibaca. Kunci bernama sama di akar, di dalam baris `entries`, atau di peta
   bersarang di bawah `body` tidak dikenali (hasil `Ok(None)`), dan nilainya tidak diperiksa.
7. `reversal_of` menjadi kunci `body` kedua yang ditafsirkan pondasi, setelah `entries` (ADR-0019).
   ADR-0011 butir 2 tetap berlaku untuk kunci lain.
8. Bukti byte: `hitung_vektor_reversal_001.py` (encoder independen, dicocokkan dengan `cbor2`) dan fixture
   di `tests/admit_check_13.rs`. Tidak ada vektor emas bernomor: vektor bernomor dipakai untuk byte yang
   ditandatangani (001 sampai 004), dan #13 tidak menyentuh tanda tangan (preseden: jurnal, ADR-0019).
   Vektor bernomor penuh untuk event ber-`reversal_of` ditunda sampai perakitan `admit()`.

## Konsekuensi
- Cacat bentuk `reversal_of` tampil sebagai `MALFORMED`, bukan kode khusus.
- Event ber-`reversal_of` membawa kunci `body` yang diketahui pondasi. Payload tanpa kunci itu (Vektor Emas
  001 sampai 004 dan payload berjurnal) tidak berubah byte-nya.
- Terbuka (`TODO(spec)`), tidak diputuskan di sini:
  - Reversal ganda untuk satu induk membalik jurnal dua kali. Risiko uang; penegakannya di skema
    (Langkah 5). Harus diputuskan sebelum Langkah 5.
  - Arti `Found`: apakah induk berstatus QUARANTINE dihitung? SAD belum menjawab. Kode #13 tidak
    terpengaruh, tetapi pemanggil membutuhkan keputusan ini.
  - `reversal_of` sama dengan `event_id` sendiri akan pending selamanya.
  - Ulangan `admit()` pada event pending (SAD 7.4) bisa menolak event sah lewat #9 (jam lewat 15 menit)
    atau #8 (kepala perangkat).
  - Batas jumlah event pending per tenant belum ditentukan.
  - Pembalikan arah jurnal induk (SAD 5.1): `admit()` tidak punya entri induk sebagai masukan, jadi belum
    jelas siapa yang memverifikasi.
- SAD perlu direvisi: bagian 5.1 (tipe dan nama kunci `reversal_of`) dan Bagian 14. Dibatch dengan revisi
  berikutnya.
- Di luar cakupan: pencarian induk di ledger atau batch (worker, Langkah 6), skema (Langkah 5), perakitan
  `admit()`.
