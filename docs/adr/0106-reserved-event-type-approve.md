# ADR-0106: Nama tipe `approve` dicadangkan di TypeRegistry

**Status:** Diterima (2026-11-26, pemilik memilih penegakan di `atago-core`).

## Konteks
Aksi yang dibutuhkan sebuah event sama dengan nama tipenya (ADR-0021), sedangkan kapabilitas approver
bernama `approve` (SAD 5.2). Tipe bernama `approve` akan menyatukan hak menerbitkan event itu dengan hak
menyetujui aksi berisiko (ADR-0022). SAD 14 memberi dua jalan: memisahkan ruang nama atau melarang tipe
itu. Sebelumnya larangan hanya ada di `atago-admit`, dalam dua salinan konstanta, sedangkan
`TypeRegistry` di `atago-core` menerima nama tersebut.

## Keputusan
1. Yang dipilih adalah larangan. `TypeRegistry::register_with_policy` (dan `register`, yang meneruskan ke
   sana) menolak nama yang sama persis dengan `APPROVE_ACTION` dengan `DomainError::ReservedEventType`.
   Registri tidak berubah bila ditolak.
2. Pencocokan persis dan peka huruf besar-kecil. `Approve`, `approve ` (berspasi), dan `sale.approve`
   tidak dilarang, karena pencocokan aksi juga persis (ADR-0021).
3. Pemeriksaan nama cadangan berjalan sebelum pemeriksaan daftar skema kosong.
4. `atago-admit` tidak lagi menyimpan string `approve` sendiri. `worker_config.rs` memakai
   `APPROVE_ACTION` dan tetap menolak lebih awal agar nomor baris konfigurasi terlaporkan.
   `tenant_loop.rs` tidak lagi memeriksa sendiri; ia memetakan galat inti ke `ReservedEventTypeName`.
5. Akibat butir 4: di `build_type_registry`, entri `approve` dengan daftar skema kosong atau versi 0 kini
   menghasilkan `InvalidEventType`, bukan `ReservedEventTypeName`. Entri tetap ditolak.
6. Perubahan ini diperlakukan secara konservatif sebagai perubahan yang terkait perilaku `admit()`
   (SAD 12, ADR-0051 butir 4): Langkah 2 terbuka sampai seluruh gerbang lulus kembali. Gerbang sudah
   lulus pada commit `52b53ed`, sehingga Langkah 2 kembali Selesai.

## Konsekuensi
- Registri tidak dapat memuat tipe `approve`, sehingga event bertipe itu ditolak #3 sebagai
  `UNKNOWN_TYPE`. Urutan pemeriksaan, byte kontrak, dan vektor emas tidak berubah. Kedua uji
  determinisme lulus tanpa mengunci ulang sidik jari.
- Bukti: uji merah lebih dulu (2 gagal, 2 lulus) sebelum implementasi; kini 5 uji di
  `type_registry_reserved.rs` hijau. `scripts/mut6h4.sh` 6/6, `scripts/mut6g1.sh` 12/12, dan
  `scripts/mut6g3.sh` 12/12 (jangkar M2 dipindah ke pemetaan galat) terbunuh.
  `scripts/test_db_worker.sh` 116 uji lulus. `scripts/gates.sh` 13/13.
- Batas bukti:
  - Asersi varian diperketat setelah implementasi. Uji `UNKNOWN_TYPE` ditambahkan setelah implementasi
    dan tidak pernah merah sebelum itu; daya tangkapnya ditunjukkan oleh mutan M1 dan M6.
  - Uji `UNKNOWN_TYPE` berada di tingkat `check_known_type` (#3), bukan lewat `admit()` penuh.
  - Mutasi manual.
  - Pada M11 `mut6g3`, uji yang dituju dilaporkan FAILED tetapi baris ringkasan `test result:` tidak
    muncul. Sebabnya belum diverifikasi.
  - `atago-sim` belum ada (Langkah 7), sehingga aturan bahwa perubahan `atago-core` wajib lulus
    simulator belum dapat dipenuhi.
  - Pencarian teks `ADR-0022` di `crates/` dan `scripts/` hanya menemukan komentar di `constants.rs`.
    Uji karakterisasi yang disebut ADR-0022 tidak diverifikasi keberadaannya.
- SAD belum diubah. Ratifikasi (SAD 4.7, 5.2, dan baris `approve` di Bagian 14) menunggu SAD v0.4.5.
  Hal lain soal penamaan aksi tidak diputuskan oleh ADR ini.
