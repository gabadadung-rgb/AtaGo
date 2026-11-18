# ADR-0027: Urutan `admit()`: rekaman perangkat sebelum #4, dan status perangkat sebelum induk reversal

## Konteks
Dua urutan di SAD v0.4.1 bagian 5 tidak dapat dijalankan apa adanya atau menimbulkan akibat yang tidak
dikehendaki. Keduanya tidak menyentuh byte kontrak (bagian 4).
1. Tabel menaruh #4 (tanda tangan perangkat) sebelum #7 (perangkat terdaftar), tetapi kunci publik untuk
   #4 berasal dari rekaman perangkat yang juga menentukan "terdaftar" (ADR-0016, pertanyaan terbuka).
2. Tabel menaruh #13 (induk reversal) sebelum #14 (status perangkat), sehingga reversal tanpa induk dari
   perangkat REVOKED atau STALE menjadi `PENDING_CAUSAL`, bukan `QUARANTINE` (ADR-0025, `TODO(spec)`).
   Pending tidak punya batas jumlah per tenant (ADR-0024).

## Keputusan
1. Rekaman perangkat dicari dan diperiksa lebih dulu: perangkat tanpa rekaman, atau rekaman milik perangkat
   lain, menjadi `UNKNOWN_DEVICE` sebelum tanda tangan apa pun diverifikasi. Urutan eksekusi menjadi
   #1, #2, #3, #7, #4, #5, #6, #8, #9, #10, #11, #12, #14, #13, #15. Kunci publik Ed25519 perangkat dibaca
   dari rekaman itu. Kode tolak tidak berubah, dan kasus "REVOKED dan kripto rusak: REJECT" (SAD 9) tetap
   berlaku karena rekamannya ada dan #4 atau #6 menolak lebih dulu daripada #14.
2. Status perangkat diperiksa sebelum induk reversal: perangkat `Revoked` atau `Stale` langsung
   `QUARANTINE` tanpa melihat induk. Untuk perangkat `Active` hasilnya tidak berubah (reversal tanpa induk
   tetap `PENDING_CAUSAL`). #14 tetap berjalan setelah #12, sehingga kripto, jurnal, kapabilitas, dan
   step-up sudah lulus.
3. Nomor pemeriksaan di tabel SAD tidak diubah demi keterbacaan pustaka dan uji. Yang berubah adalah
   urutan eksekusi pada daftar di butir 1, dan SAD memuat catatan itu (teks usulan di bawah).

## Teks usulan revisi SAD (bagian 5, dibatch dengan revisi berikutnya)
- Di bawah tabel urutan: "Rekaman perangkat dicari sebelum #4, karena kunci publik perangkat berasal dari
  rekaman itu. Perangkat tanpa rekaman ditolak UNKNOWN_DEVICE (#7) sebelum tanda tangan diverifikasi.
  Urutan eksekusi: 1, 2, 3, 7, 4, 5, 6, 8, 9, 10, 11, 12, 14, 13, 15."
- Baris #13: "Reversal yang induknya belum ada, dari perangkat ACTIVE: PENDING_CAUSAL." Baris #14: "Perangkat REVOKED atau
  STALE, kripto, jurnal, kapabilitas, dan step-up sudah lulus: QUARANTINE. Dijalankan sebelum #13."
- Bagian 5.1: tipe `body.reversal_of` (bstr 16 byte, ADR-0024).
- Bagian 8.1: delta sah berikutnya dari perangkat REVOKED atau STALE dikarantina, tidak menjadi pending.

## Konsekuensi
- ADR-0016 (opsi C) dan ADR-0025 (`TODO(spec)` urutan #13 dan #14) ditutup oleh ADR ini.
- `DeviceRecord` perlu memuat kunci publik Ed25519 perangkat (irisan B). Kunci ML-DSA-65 menyusul bersama #5.
- Irisan B memakai urutan #7, #4, #6, #8. Irisan D memakai #14 sebelum #13. Kedua urutan diuji dengan
  kasus dua cacat sekaligus (ADR-0026 butir 6).
- Hanya perangkat ACTIVE yang bisa membuat event pending, sehingga masalah batas pending (ADR-0024)
  menyempit. Batasnya tetap belum ditentukan (`TODO(spec)`).
- Event yang dikarantina karena status perangkat dan induknya belum ada: saat karantina dilepas dan
  `admit()` diulang, event itu bisa menjadi pending. Perilaku pelepasan karantina belum ditulis SAD
  (`TODO(spec)`).
- Di luar cakupan: penulisan `quarantined_deltas` dan `pending_causal_events` (Langkah 5 dan 6).
