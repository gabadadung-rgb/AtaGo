# ADR-0107: Log putaran worker ke stderr

## Konteks

`run_mode` membuang setiap `RoundReport`. Baris macet (`Stuck`), galat sweep, galat pemrosesan
ulang, dan tenant yang dikeluarkan tidak terlihat di mana pun selama worker berjalan. SAD 7.3
butir 2 hanya mewajibkan kode tolak di log worker, dan itu sudah ditulis ke stdout. SAD
Bagian 14 mencatat baris macet tanpa alarm sebagai butir terbuka.

## Keputusan

Keputusan pemilik, 26 November 2026:

1. Log putaran ditulis ke stderr, terpisah dari log kode tolak di stdout.
2. Hanya putaran yang ada isinya yang ditulis. Putaran sepi (tidak ada baris diklaim, tidak
   ada event, sweep kosong tanpa galat, tidak ada eviction) tidak menulis apa pun.
3. Jika log gagal ditulis atau di-flush, proses berhenti dengan kode keluar 1
   (`LoopStopError::RoundLogFailed`). Galat tidak dibuang diam-diam.
4. `STUCK` untuk baris macet yang sama akan muncul lagi setiap kali baris itu diklaim ulang
   (sekitar 2 menit). Penekanan berbasis perubahan status ditunda ke alarm (ADR-0108).
5. Format baris `kunci=nilai`, berisi ID heksa dan nama alasan yang stabil saja, tanpa
   payload, tanda tangan, atau kunci: `ROUND`, `STUCK`, `EVICT`, `SWEEP_ERROR`,
   `REPROCESS_ERROR`. Satu baris di-flush sebelum baris berikutnya ditulis.

## Konsekuensi

- Putaran yang berakhir fatal tidak melaporkan tenant yang sudah selesai pada putaran itu,
  karena `run_round` tidak mengembalikan `processed` pada galat fatal. Galat fatalnya sendiri
  tetap tampil di stderr lewat pesan akhir proses. Mengubahnya perlu perubahan `run_round`
  dan keputusan tersendiri.
- Baris macet yang sama menambah baris log setiap sekitar 2 menit sampai alarm (ADR-0108)
  tersedia.
- Format log bukan kontrak byte SAD Bagian 4 dan tidak menyentuh `admit()` atau preimage.
  Uji `round_log_pure` mengunci formatnya, jadi perubahan format harus disengaja.
- Penyambungan di `run_mode` (sink stderr dan observer) tidak punya uji otomatis tingkat
  proses. Logika yang bisa diuji murni ada di `round_log.rs`.
