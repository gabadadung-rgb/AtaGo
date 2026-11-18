# ADR-0018: Pemeriksaan #9, drift jam

## Konteks
SAD v0.4.1 bagian 5 baris #9 menulis "Drift > 15 menit" dengan kode tolak `REJECT/CLOCK_DRIFT`. Bagian 1
menulis "drift ±15 menit", dan uji Bagian 9 menolak "15 menit + 1 µs". ADR-0008 menyatakan `occurred_at`
negatif ditolak oleh #9, tetapi alasannya hanya bahwa nilai negatif "selalu" melampaui drift. Alasan itu
benar hanya bila `clock_now` lebih dari 15 menit setelah epoch 1970. Dengan `clock_now` mendekati nol atau
negatif, nilai `occurred_at` negatif yang dekat dengan jam itu akan lolos.

## Keputusan
1. `check_clock_drift(occurred_at, clock_now)` murni. Jam hanya masuk lewat argumen `clock_now`.
2. Drift diukur dua arah (masa depan dan masa lalu) dan batasnya inklusif: selisih tepat 15 menit lolos,
   15 menit + 1 µs ditolak sebagai `CLOCK_DRIFT`.
3. `occurred_at` negatif ditolak sebagai `CLOCK_DRIFT` apa pun nilai `clock_now`. Tidak ada kode tolak baru.
4. Selisih dihitung dengan `abs_diff` pada `i64` sehingga tidak bisa meluap. Batas disimpan sebagai konstanta
   bernama `MAX_CLOCK_DRIFT_MICROS` (15 menit dalam mikrodetik).
5. SAD v0.4.1 bagian 5 diperjelas satu kalimat (butir 3). Byte kontrak Bagian 4 tidak berubah.

## Konsekuensi
- Kebenaran aturan penolakan negatif tidak lagi bergantung pada kebenaran `clock_now` dari pemanggil.
  Kebenaran batas drift itu sendiri tetap bergantung pada `clock_now` yang sah dari pemanggil.
- `TODO(spec)` di `preimage.rs` tentang `occurred_at` negatif ditutup setelah uji negatif hijau (ADR-0008).
- Terbuka, untuk perakitan `admit()`: pembungkus tipe untuk mikrodetik Unix agar `occurred_at` dan
  `clock_now` tidak tertukar, karena keduanya sama-sama `i64`.
- Terbuka, untuk perakitan `admit()` dan Langkah 6: uji Bagian 9 "Jam dimajukan 16 menit: ditolak, kepala
  tidak bergerak". Pemeriksaan ini hanya membuktikan bagian "ditolak".
