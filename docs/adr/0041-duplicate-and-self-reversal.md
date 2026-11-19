# ADR-0041: Reversal ganda dan reversal ke diri sendiri

## Status
Butir 3 diputuskan dan diimplementasikan (`9405f84`); rincian di ADR-0044. Butir 1 dan 2 diputuskan, implementasi belum. Dokumen ini sendiri tidak mengubah `src/`, `tests/`, maupun Vektor Emas 001 sampai 004.

## Konteks
ADR-0024 mencatat dua hal yang belum diputuskan. Pertama, dua event yang membalik induk yang sama
membuat jurnal induk terbalik dua kali, dan itu risiko uang. Dua tablet yang sama-sama membatalkan satu
struk adalah kejadian yang sah dan realistis. Kedua, `reversal_of` yang sama dengan `event_id` event itu
sendiri menjadi `PENDING_CAUSAL` selamanya, karena ekstraktor tidak mengetahui `event_id` (ADR-0024
butir 5). Sekarang `Shaped` membawa `event_id` (ADR-0028), sehingga pemeriksaan kedua dapat dilakukan.
Teks skema v0.3.2 belum tersedia, jadi ADR ini hanya memutuskan kebijakan, bukan kolom atau tabel.

## Keputusan
1. Reversal ganda untuk satu induk dalam satu tenant tidak boleh membalik jurnal dua kali. Reversal
   kedua dan berikutnya dikarantina dengan alasan `DUPLICATE_REVERSAL`, bukan `REJECT`. Alasan: event
   itu sah secara kripto dan kapabilitas, dan karantina menyimpannya untuk ditinjau tanpa memutus rantai
   perangkat. `REJECT` permanen akan membuat event berikutnya dari perangkat itu kena `DEVICE_CHAIN_GAP`.
2. `DUPLICATE_REVERSAL` adalah alasan karantina milik worker dan skema, bukan `RejectCode`. Enum
   ADR-0005 dan sepuluh kode tolak tidak berubah. Penegakannya di skema (Langkah 5) memakai `reversal_of`
   yang dibaca worker lewat `extract_reversal_parent` dari `atago-core`, bukan salinan aturan di handler
   (CLAUDE.md 5.3). Bentuk kolom, indeks, dan penyimpanan alasan karantina tidak diputuskan di sini
   (`TODO(spec)`, menunggu skema v0.3.2).
3. `reversal_of` yang sama dengan `event_id` event itu sendiri adalah `MALFORMED`, pola sama dengan
   cacat bentuk `reversal_of` (ADR-0024 butir 2). Pemeriksaannya dilakukan di posisi yang sama dengan
   pembacaan `reversal_of`, yaitu setelah #14. Jadi perangkat REVOKED atau STALE tetap `QUARANTINE`
   lebih dulu (ADR-0027 butir 2, ADR-0031 butir 2), dan urutan eksekusi tidak berubah. Ini menggantikan
   ADR-0024 butir 5 dan menutup kasus pending selamanya.

## Terbuka (`TODO(spec)`)
- Siapa memverifikasi pembalikan arah jurnal induk (SAD 5.1): `admit()` tidak punya entri induk sebagai
  masukan.
- Penegakan ganda antar-batch dan perilaku worker saat dua reversal untuk induk yang sama diproses
  bersamaan, bergantung pada skema (Langkah 5) dan worker (Langkah 6).
- Pelepasan karantina (ADR-0025, ADR-0027) dan nasib reversal `DUPLICATE_REVERSAL` setelah ditinjau.
- Penolakan `MALFORMED` pada butir 3 bersifat permanen dan memutus rantai perangkat (ADR-0004). Kasus ini
  hanya muncul dari event yang cacat, tetapi pemulihannya ikut menunggu keputusan ADR-0004.

## Konsekuensi
- Butir 3 menyempitkan himpunan event sah dan mengubah `admit()`. Implementasi dan pengujiannya butuh
  ADR sendiri. Sidik jari ADR-0033 dan ADR-0037 hanya berubah bila korpus memuat `reversal_of` yang sama
  dengan `event_id`. Hal itu wajib diperiksa sebelum implementasi.
- Butir 1 dan 2 tidak mengubah `admit()` dan tidak mengubah byte kontrak.
- Teks usulan revisi SAD (dibatch ke v0.4.3): bagian 5.1 (reversal ke diri sendiri adalah MALFORMED),
  bagian 7.3 atau 7.4 (reversal ganda dikarantina), dan bagian 14 (hapus butir reversal yang sudah
  diputuskan).
