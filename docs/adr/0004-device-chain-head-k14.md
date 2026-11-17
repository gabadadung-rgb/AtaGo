# ADR-0004: Rumus kepala rantai perangkat (K14) dan peresmian K8

## Konteks
Vektor Emas 001 mengunci event genesis. Rumus `device_prev_hash` untuk event kedua (K14) belum diputuskan, padahal pemeriksaan `admit()` #8 (`DEVICE_CHAIN_GAP`) membutuhkannya. SAD 4.2 menyatakan perangkat tidak menandatangani `prev_event_hash` global, sehingga perangkat tidak bisa memakai `event_hash` sebagai kepalanya sendiri.

## Keputusan
1. `device_prev_hash` event N+1 = `BLAKE3-256( UTF-8 "ATAGO_DEVICE_HEAD_V1:" || preimage perangkat event N )`. Preimage perangkat adalah byte persis yang ditandatangani (SAD 4.2).
2. Prefix hanya berlaku pada hash kepala ini. Preimage yang ditandatangani tetap tanpa prefix (K1 tidak berubah).
3. Genesis perangkat: `device_prev_hash` = 32 byte nol, tanpa hash dan tanpa prefix (K8 diresmikan, bukan lagi hanya keputusan fixture).
4. Kepala perangkat yang diberikan kepada `admit()` = nilai rumus di butir 1 atas event terakhir perangkat itu yang sudah diterima, atau 32 byte nol bila belum ada.
5. Tanda tangan tidak ikut di-hash ke dalam kepala.

## Alternatif yang ditolak
- Memakai `event_hash` global: perangkat tidak memilikinya.
- Tanpa prefix domain: lebih sederhana, tetapi tidak ada pemisah domain antara hash kepala perangkat dan hash lain di sistem. Dipilih prefix agar pemisahan itu dijamin oleh konstruksi, bukan oleh perbedaan format semata.

## Konsekuensi
- Menambah satu aturan byte baru: string prefix `ATAGO_DEVICE_HEAD_V1:` (21 byte) menjadi bagian kontrak beku. Mengubahnya membatalkan semua kepala perangkat yang sudah ada.
- SAD perlu direvisi: K8 dan K14 menjadi kalimat resmi di Bagian 4.
- Vektor Emas 002 wajib dibuat dan dicocokkan sebelum Langkah 2 dianggap mengunci rumus ini.
- Tempat penyimpanan kepala perangkat di sisi server menunggu skema (Langkah 5). Pada Langkah 2 kepala hanya menjadi argumen `admit()`.
- Terbuka (`TODO(spec)`): pemulihan perangkat setelah satu event di-REJECT, karena event berikutnya akan kena `DEVICE_CHAIN_GAP`.
