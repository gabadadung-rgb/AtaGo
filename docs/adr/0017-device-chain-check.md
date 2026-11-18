# ADR-0017: Pemeriksaan #8, device_prev_hash menyambung

## Konteks
SAD v0.4.1 bagian 5 baris #8 menulis "device_prev_hash menyambung (bagian 4.2 dan 4.6)" dengan kode tolak
`REJECT/DEVICE_CHAIN_GAP`. Bagian 4.6 menetapkan bahwa kepala perangkat yang diberikan kepada `admit()`
adalah nilai rumus K14 atas event terakhir perangkat itu yang sudah diterima, atau 32 byte nol bila belum ada.

## Keputusan
1. `check_device_chain(device_prev_hash, device_head)` murni dan hanya membandingkan dua `Hash32`.
2. `admit()` tidak menghitung kepala. Pemanggil memberikannya sesuai bagian 4.6 (`next_device_head`
   tersedia di `device_head.rs`).
3. Perangkat tanpa riwayat memakai kepala nol, sehingga genesis non-nol ditolak oleh perbandingan yang sama.
4. Setiap perbedaan, termasuk satu bit, adalah `DEVICE_CHAIN_GAP`.

## Konsekuensi
- Pencarian dan penyimpanan kepala perangkat menunggu skema (Langkah 5).
- Terbuka (`TODO(spec)`, ADR-0004): pemulihan perangkat setelah satu event di-REJECT, karena event
  berikutnya akan kena `DEVICE_CHAIN_GAP`. Pemeriksaan ini sengaja tidak memuat aturan pemulihan.
- Kebenaran kepala bergantung pada pemanggil: kepala yang keliru membuat event sah ditolak atau event
  palsu lolos pemeriksaan ini. Karena itu uji perakitan `admit()` harus mencakup sumber kepala.
