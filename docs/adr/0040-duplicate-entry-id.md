# ADR-0040: `entry_id` ganda

## Status
Diputuskan dan diimplementasikan (`3a13339`). Rincian implementasi dicatat di ADR-0042. Tidak
mengubah kontrak byte dan tidak mengubah Vektor Emas 001 sampai 004.
Nomor 0039 dicadangkan untuk keputusan event offline lama versus #9, yang masih diusulkan.

## Konteks
ADR-0019 butir 10 membiarkan `entry_id` ganda dalam satu event lolos `admit()`, dan mencatatnya sebagai
`TODO(spec)` (SAD v0.4.2 bagian 5.3 dan 14). Jika skema menjadikan `entry_id` unik, event dengan
`entry_id` ganda lolos `admit()` lalu gagal di `apply_admitted()` dengan galat unik yang bukan tabrakan
rantai, dan SAD 7.3 belum menentukan perilaku worker untuk itu. Kolisi UUID acak tidak wajar terjadi,
sehingga `entry_id` ganda berarti kesalahan pembuat event atau event yang dibuat-buat. Belum ada
perangkat produksi dan belum ada event bertanda tangan yang tersimpan, jadi memperketat aturan sekarang
tidak menolak event sah yang sudah ada (alasan sama dengan ADR-0011, ADR-0019 butir 7, dan ADR-0038).

## Keputusan
1. `entry_id` ganda di dalam satu event ditolak oleh pemeriksaan #10 sebagai `UNBALANCED`, sejalan
   dengan ADR-0019 butir 6 (semua cacat jurnal menjadi satu kode). Tidak ada kode tolak baru. Ini
   menggantikan ADR-0019 butir 10.
2. `entry_id` yang sama pada event berbeda dalam satu tenant tidak boleh ada. `admit()` murni dan tidak
   dapat melihatnya, sehingga penegakannya milik skema (Langkah 5). Bentuk pastinya (indeks, kolom,
   nama constraint) tidak diputuskan di sini karena teks skema v0.3.2 belum tersedia (`TODO(spec)`).
3. Kontrak worker (Langkah 6): galat unik pada `entry_id` wajib dibedakan dari tabrakan rantai
   `(tenant_id, prev_event_hash)`. Galat ini tidak memicu retry rantai.

## Terbuka (`TODO(spec)`)
- Hasil akhir bagi event yang bentrok `entry_id` antar-event: `REJECT` di tingkat worker atau karantina.
  `REJECT` bersifat permanen (SAD 7.3) dan event itu tidak pernah diterima, sehingga event berikutnya
  dari perangkat yang sama kena `DEVICE_CHAIN_GAP` (ADR-0004, ADR-0017). Pemulihan rantai perangkat
  setelah `REJECT` belum diputuskan, jadi pilihan ini ditunda sampai butir itu diputuskan.
- Batas jumlah baris `entries` tetap terbuka (SAD 14, "Batas ukuran").

## Konsekuensi
- Himpunan event sah menyempit: event dengan `entry_id` ganda dalam satu event tidak lagi lolos #10.
- Uji karakterisasi `admit_check_10.rs` ("duplicate entry_id is not rejected", ADR-0019 butir 10)
  sudah diubah: kasus itu dipindah ke `rejected_cases()` dan uji duplikat lain ditambahkan. Rincian
  di ADR-0042.
- Sidik jari ADR-0033 dan ADR-0037 hanya berubah bila korpus memuat `entry_id` ganda. Keduanya
  tetap setelah implementasi `3a13339` (Foundation `06e89a20...2b92`, Production
  `e33ea560...0f99`). Penguncian ulang hanya lewat ADR baru (ADR-0033 butir 6).
- Byte kontrak Bagian 4 tidak berubah.

## Teks usulan revisi SAD (dibatch ke v0.4.3)
- Bagian 5.3: "`entry_id` ganda dalam satu event adalah UNBALANCED."
- Bagian 14: hapus butir `entry_id` ganda setelah skema (Langkah 5) dan perilaku worker (Langkah 6)
  diputuskan.
