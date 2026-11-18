# ADR-0026: Perakitan `admit()` bertahap, tanpa `admit()` parsial

## Konteks
SAD v0.4.1 bagian 5 mewajibkan 15 pemeriksaan berurutan di satu fungsi murni `atago_core::admit()`, berhenti
pada kegagalan pertama. Pemeriksaan #1 sampai #14 sudah ada sebagai fungsi terpisah (kecuali #5, ditunda).
Merakit semuanya sekaligus menyulitkan pelacakan galat, dan `admit()` yang dirakit separuh bisa
mengembalikan `ADMIT_LEDGER` untuk event yang belum diperiksa tanda tangannya.

## Keputusan
1. Perakitan dibagi menjadi irisan, tiap irisan di-commit hijau: A (#1 sampai #3), B (tanda tangan dan
   perangkat: #4, #6, #7, #8), C (#9 sampai #12), D (#13, #14, hasil `ADMIT_LEDGER`, dan skenario Bagian 9).
2. Tidak ada fungsi publik `admit()` sebelum irisan D. Irisan A sampai C hanya mengekspor tahap
   (`check_shape` dan seterusnya) di `admit_stages.rs`.
3. Tahap mengembalikan nilai bukti yang hanya bisa dibangun oleh tahap itu (`Shaped`: medan privat,
   akses lewat metode). Tahap berikutnya menerima nilai bukti tahap sebelumnya, sehingga urutan yang
   salah gagal dikompilasi.
4. Payload didekode sekali. `payload_shape::decode_payload` mengembalikan pohon CBOR bersama
   `PayloadView`, dan `Shaped` membawa keduanya untuk #10 dan #13. `check_payload_bytes` memanggilnya dan
   perilakunya tidak berubah.
5. Masukan tiap tahap adalah struct kecil miliknya (`ShapeInput`). Irisan D menyatukannya menjadi
   `AdmitInput`, jadi tidak ada struct yang diubah setelah dipakai uji.
6. Syarat irisan D (wajib, supaya tidak terlewat): tabel uji "kegagalan pertama menang" dengan kasus dua
   cacat sekaligus untuk setiap pasangan pemeriksaan bertetangga, uji bahwa `check_journal` dan
   `extract_reversal_parent` hanya dipanggil setelah #2 lolos, uji bahwa `approver_actor_id` dibaca dari
   amplop, dan 17 skenario SAD Bagian 9.

## Konsekuensi
- Uji per tahap tidak membuktikan urutan keseluruhan. Urutan #4 sampai #14 baru terbukti di irisan D.
- Dua keputusan urutan menunggu revisi SAD sebelum irisan B dan D: #4 versus #7 (ADR-0016, opsi C) dan
  #13 versus #14 (ADR-0025). Usulannya ada di `usulan-urutan-admit.md`.
- Terbuka (`TODO(spec)`): #5 (ML-DSA-65) ditunda karena pustakanya. `sig_mldsa65` hanya diperiksa
  panjangnya di #1. Profil `production` yang wajib menolak tanda tangan ML-DSA-65 bernilai nol
  (CLAUDE.md 5.3) dan profil uji `foundation-ed25519` belum diimplementasikan.
- Di luar cakupan: SQL, jaringan, worker, dan penyegelan (Langkah 5 dan 6).
