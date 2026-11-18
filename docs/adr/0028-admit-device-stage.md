# ADR-0028: Tahap perangkat `admit()` (irisan B): #7, #4, #6, #8

## Konteks
ADR-0026 membagi perakitan `admit()` menjadi irisan. Irisan B menjalankan pemeriksaan perangkat dan
tanda tangan dalam urutan ADR-0027: #7, #4, #6, #8. Rencana awal membuat `check_device_stage` menerima
`&Shaped` dan `&ShapeInput` terpisah. Tidak ada yang menjamin keduanya berasal dari event yang sama,
sehingga nilai bukti `Shaped` bisa dipasangkan dengan amplop event lain.

## Keputusan
1. `Shaped` membawa event itu sendiri: byte payload, pohon CBOR, dan field amplop yang sudah bertipe
   (`EventId`, `DeviceId`, `Hash32`, dua tanda tangan Ed25519 sebagai larik 64 byte, serta field approver
   opsional). Konversi dilakukan sekali di `check_shape`, setelah #1 lolos. Kegagalan konversi yang
   secara teori tidak mungkin dipetakan ke `MALFORMED`, tanpa `unwrap` dan tanpa indexing.
2. `check_device_stage(&Shaped, &DeviceStageInput)` tidak menerima `ShapeInput` lagi. Ia membaca event
   hanya dari `Shaped`.
3. `Authenticated<'s, 'a>` menyimpan `&Shaped` dan `&DeviceRecord`. Irisan C membaca event dan rekaman
   perangkat dari satu nilai bukti, bukan dari dua masukan yang bisa tidak cocok.
4. `DeviceRecord` memuat `ed25519_pub` (ADR-0027 butir 1). Kunci ML-DSA-65 menyusul bersama #5.
5. Kunci publik aktor, kepala rantai perangkat, dan `occurred_at` diberikan pemanggil lewat
   `DeviceStageInput`. `admit()` tidak menghitung dan tidak mencari ketiganya (SAD bagian 5, masukan).
6. REVOKED atau STALE dengan kripto sah lolos tahap ini. Statusnya urusan #14. Dengan kripto rusak,
   hasilnya `BAD_DEVICE_SIG` atau `BAD_ACTOR_SIG` (SAD bagian 9).
7. Field approver disimpan di `Shaped` tetapi tidak dipakai di irisan B. Kewajiban dan pemeriksaannya
   milik #12 (irisan C).

## Konsekuensi
- Uji `admit_check_07.rs` dan `admit_check_14.rs` hanya berubah pada fungsi pembantu `record(...)`.
  Isi uji tidak berubah.
- Urutan #7, #4, #6, #8 terbukti di tingkat tahap oleh `tests/admit_stages_device.rs`. Urutan
  keseluruhan baru terbukti di irisan D (ADR-0026 butir 6).
- Terbuka (`TODO(spec)`): #5 (ML-DSA-65) ditunda. `sig_mldsa65` hanya diperiksa panjangnya di #1.
- Terbuka untuk irisan C: `occurred_at` belum menjadi bagian `Shaped`. Karena ia ditandatangani, nilai
  yang salah gagal di #4 sebagai `BAD_DEVICE_SIG`. Irisan C perlu memutuskan apakah `occurred_at`
  dipindahkan ke `ShapeInput` agar #9 membacanya dari `Shaped`.
- Di luar cakupan: SQL, jaringan, worker, dan penyegelan (Langkah 5 dan 6).
