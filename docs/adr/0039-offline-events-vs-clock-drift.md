# ADR-0039: Event offline lama dan pemeriksaan #9 (drift jam)

## Status
Diputuskan sebagai arah kebijakan. Implementasi belum siap dan belum boleh dimulai: arah ini
bergantung pada butir spesifikasi lanjutan yang tercantum di bagian "TODO(spec)". ADR ini tidak
mengubah kode, uji, vektor emas, sidik jari korpus, SAD, maupun ROADMAP.

## Konteks
Seorang kasir bekerja ketika internet toko terputus berjam-jam. Tablet tetap mencatat penjualan dan
menandatanganinya dengan jam tablet (SAD Bagian 1 butir 1: jual tidak menunggu jaringan). Saat internet
kembali, server menjalankan `admit()` dan pemeriksaan #9 membandingkan `occurred_at` dengan `clock_now`.

Fakta dari dokumen:
- #9 mengukur selisih dua arah dengan batas inklusif 15 menit. `occurred_at` negatif selalu ditolak
  (ADR-0018, SAD Bagian 5). Kode tolaknya `REJECT/CLOCK_DRIFT`.
- REJECT bersifat permanen: tidak menulis ledger, karantina, maupun pending (SAD 7.3 butir 2).
- Event berikutnya dari perangkat yang sama menunjuk kepala rantai perangkat. Bila satu event di-REJECT,
  event berikutnya terkena `DEVICE_CHAIN_GAP` (ADR-0004, ADR-0017). Pemulihannya belum diputuskan.
- SAD 4.7 dan ADR-0006 butir 4 membandingkan masa berlaku sertifikat dengan `occurred_at`, "supaya event
  offline yang sah tidak ditolak karena telat diproses". Tujuan itu belum tercapai selama #9 menolak
  keterlambatan lebih dari 15 menit.
- Lease perangkat 30 hari, dan perangkat tetap ACTIVE selama lease belum lewat (SAD 8.1). `DeviceRecord`
  belum membawa data lease ke `admit()` (ADR-0016 butir 4).
- Mengubah perilaku #9 mengubah sidik jari korpus. Nilai baru hanya boleh dikunci lewat ADR baru
  (ADR-0033 butir 6, ADR-0037).
- SAD Bagian 14 sudah mencatat pertanyaan ini sebagai terbuka.

Yang tidak tertulis di SAD dan tidak ditebak di sini: berapa lama offline yang sah, bukti waktu selama
perangkat offline, dan siapa yang menyuplai jam pada mode selain normal.

Pertimbangan (bukan fakta SAD): tanda tangan membuktikan asal dan keutuhan data, bukan kapan transaksi
benar-benar terjadi. Jam tablet dapat dimundurkan, sehingga jam tablet tidak boleh menjadi satu-satunya
sumber kebenaran waktu.

## Keputusan
1. Mode normal #9 tidak berubah: batas drift 15 menit, dua arah, inklusif (ADR-0018).
2. `clock_now` hanya berasal dari waktu server. Klien tidak pernah menentukan `clock_now`.
3. Event lama yang kriptografinya sah tidak di-REJECT permanen hanya karena usianya.
4. Event yang melewati jendela offline normal diarahkan ke karantina, bukan otomatis diterima dan bukan
   di-REJECT permanen. Karantina tidak berarti sah dan tidak berarti masuk buku besar. Karantina berarti
   menunggu mekanisme pemeriksaan dan keputusan yang kelak dispesifikasikan.
5. Event dengan `occurred_at` lebih dari 15 menit di masa depan tetap `REJECT/CLOCK_DRIFT`.
6. Kegagalan tanda tangan, rantai perangkat, perangkat tak dikenal, atau validasi lain tetap mengikuti
   aturan yang berlaku. Urutan eksekusi pemeriksaan (SAD Bagian 5, ADR-0027) tidak diubah oleh ADR ini.
7. Target desain: tablet kasir mampu offline sampai 7 hari. Angka ini adalah target, bukan aturan yang
   berlaku, dan bukan batas penerimaan normal. Angka jendela offline normal belum ditetapkan
   (`TODO(spec)`). Selama belum ditetapkan, perilaku yang berlaku tetap 15 menit.
8. ADR ini tidak mengubah kode, uji, vektor emas, atau sidik jari.

## Alternatif yang ditolak
- Opsi A murni (tetap menolak, tanpa jalur lain): tidak dapat dipenuhi bersama SAD Bagian 1 butir 1
  dan lease 30 hari, dan satu event telat memutus seluruh rantai perangkat.
- Mode replay dengan `clock_now` bebas dari pemanggil: praktis menghapus #9 pada mode itu dan
  bertentangan dengan keputusan butir 2.
- Jendela 7 hari langsung sebagai batas penerimaan normal: ditolak karena bukti waktu offline,
  pencabutan sertifikat, dan risiko jam dimundurkan belum dirancang dan diuji.

## Konsekuensi
- Sidik jari korpus dan skenario Bagian 9 nomor 17 tidak berubah, karena tidak ada kode yang diubah.
  Bila kelak implementasi mengubah keputusan pada mode normal, penguncian ulang sidik jari hanya lewat
  ADR baru (ADR-0033 butir 6, ADR-0037). Uji batas 15 menit pada mode normal harus tetap lulus.
- ADR-0032 butir 4 ("tidak ada skenario yang dihapus atau dilonggarkan") perlu catatan: skenario 17
  berlaku pada mode normal. Catatan ini diusulkan, belum berlaku.
- Jendela offline yang lebih lebar memperbesar risiko pemalsuan waktu. Penjaganya saat ini hanya #9,
  pemeriksaan sertifikat terhadap `occurred_at` (ADR-0006), dan #14 yang memakai status perangkat saat
  ini (ADR-0025). Pencabutan sertifikat sebelum `not_after` belum ada, sehingga pelebaran jendela
  sebaiknya tidak dimulai sebelum butir terkait diputuskan.
- Karantina karena usia event adalah alasan karantina baru. Alasan karantina milik worker dan skema
  (ADR-0041), dan skema v0.3.2 belum tersedia sebagai teks, sehingga bentuknya menunggu Langkah 5.
- Pemulihan perangkat setelah REJECT tetap terbuka (ADR-0004). Arah ini hanya mengecilkan satu
  penyebab, yaitu keterlambatan, dan tidak menyelesaikan penyebab REJECT lain.
- ADR ini belum siap diimplementasikan. Poin 3 dan 4 adalah arah kebijakan, bukan kemampuan yang
  sudah ada.

## TODO(spec)
Belum diputuskan dan tidak boleh ditebak di kode:
- Angka jendela offline normal dan perilaku tepat di batasnya.
- Alasan karantina baru untuk event lama dan bentuk penyimpanannya.
- Pelepasan karantina dan nasib event terkarantina (SAD Bagian 14).
- Pencabutan sertifikat sebelum `not_after` (ADR-0006, ADR-0021).
- Bukti waktu selama offline dan penanganan jam tablet yang dimundurkan.
- Status perangkat saat ini versus status saat `occurred_at` (ADR-0025).
- Tablet yang mati berhari-hari dan sertifikat yang kedaluwarsa selama offline.
- Pemulihan rantai perangkat setelah REJECT (ADR-0004, ADR-0017).
- Pengamanan penyimpanan lokal agar transaksi tidak hilang bila penyimpanan rusak.
- Cara `admit()` menerima data lease atau batas offline per perangkat (ADR-0016).
- Arti "sudah diterima" untuk kepala rantai perangkat (ADR-0004, ADR-0017): apakah event yang
  dikarantina karena usia dihitung sebagai diterima. Manfaat rantai tidak putus hanya berlaku bila
  jawabannya ya.
- Posisi karantina karena usia dalam urutan pemeriksaan (ADR-0027): apakah baru berjalan setelah
  tanda tangan, rantai, jurnal, kapabilitas, dan step-up lulus, seperti pola #14, agar event rusak
  yang usianya tua tetap di-REJECT dan tidak ikut dikarantina.

## Usulan revisi SAD (belum berlaku, dibatch ke v0.4.3)
- Bagian 5, #9: jelaskan bahwa aturan 15 menit berlaku pada mode normal.
- Bagian 4.7: selaraskan klaim "event offline tidak ditolak" dengan keputusan ini.
- Bagian 9, baris 17: tegaskan bahwa "ditolak" berlaku pada mode normal.
- Bagian 14: perbarui butir "Event offline lama dan #9" dan tambahkan butir TODO(spec) di atas.
- Catatan pengecualian pada ADR-0032 butir 4.
