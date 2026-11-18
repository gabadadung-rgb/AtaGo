# ADR-0010: Pembaca CBOR ketat dengan cara kode ulang dan bandingkan

## Konteks
Pemeriksaan #2 `admit()` (SAD 5) harus menolak payload yang bukan CBOR deterministik (SAD 4.1, RFC 8949 §4.2.1). Aturan ini harus persis, karena dua implementasi yang berbeda soal bentuk sah akan berbeda soal event mana yang diterima.

## Keputusan
1. `decode_deterministic` di `src/cbor.rs` membaca byte secara longgar ke `CborValue`, mengodekan ulang hasilnya dengan `encode`, lalu membandingkannya dengan byte asli. Beda satu byte berarti `MalformedCbor`.
2. Himpunan nilai yang diterima sama dengan encoder: integer tak bertanda, byte string, teks, daftar teks, dan map berkunci teks. Float, tag, integer negatif, nilai sederhana, dan panjang tak tentu ditolak saat dibaca.
3. Aturan bentuk terpendek dan urutan kunci tidak ditulis dua kali. `encode` tetap satu-satunya penentu bentuk byte yang benar.
4. Batas kedalaman sarang `MAX_NESTING_DEPTH = 16` hanya pengaman tumpukan. SAD belum menetapkannya (`TODO(spec)`).

## Konsekuensi
- Pembaca belum mendukung `body.entries` (SAD 5.3): baris jurnal bertipe map dan jumlah uang yang bisa negatif. Perlu keputusan spesifikasi sebelum pemeriksaan #10.
- Pemeriksaan kunci wajib (`schema` ≥ 1, `type` teks, `body` map, `body.actor_id` 16 byte) dikerjakan di Sub-langkah 3b memakai pembaca ini.
- Mengubah encoder otomatis mengubah apa yang dianggap sah oleh pembaca. Uji Vektor Emas 001 menjaga keduanya.

Diselesaikan oleh ADR-0020: pembaca kini membaca array berisi map (`MapList`), sehingga `body.entries` (ADR-0019) dapat didecode. Aturan jurnalnya sendiri tetap di pemeriksaan #10.
