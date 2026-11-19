# ADR-0052: Kontrak mesin jurnal untuk Langkah 3

## Status
Diterima. Menutup Langkah 3 sebagai **kontrak**, bukan komponen kode. Tidak mengubah
kontrak byte, sidik jari korpus, maupun Vektor Emas 001 sampai 004.

## Konteks
SAD v0.4.3 Bagian 12 mencantumkan Langkah 3 "Mesin jurnal tanpa bagan akun" tanpa
definisi API, modul, atau kontrak tambahan. ROADMAP mencatat Langkah 3 "Belum mulai"
tanpa keterangan lebih lanjut.

Dua kalimat ADR yang sudah diterima membatasi cakupan Langkah 3:

- ADR-0019 "Di luar cakupan: trigger saldo di DB (Langkah 5), jurnal reversal
  (SAD 5.1), template jurnal dan nama akun milik modul."
- ADR-0048 Konteks: "Pemeriksaan #10 ... Ini validasi pada payload yang sudah
  didekode, bukan mesin jurnal Langkah 3."

Kalimat ADR-0048 di atas tidak dapat diabaikan: klaim "Langkah 3 = #10" bertabrakan
langsung dengannya. Karena itu Langkah 3 perlu didefinisikan ulang agar konsisten
dengan kedua ADR tersebut dan dengan SAD Bagian 12.

## Keputusan
1. Mesin jurnal pondasi Langkah 3 didefinisikan sebagai **kontrak**, bukan komponen
   kode. Kontrak terdiri dari tiga bagian:
   a. Titik penegakan tunggal = pemeriksaan #10 (`journal_check.rs`), sebagaimana
      didefinisikan ADR-0019, ADR-0040, ADR-0042, dan di-hardening ADR-0048.
   b. Konstruksi sisi modul berada di luar pondasi (ADR-0019). Modul menyusun
      `body.entries` sebelum tanda tangan; pondasi tidak menyediakan builder.
   c. Yang ditunda secara eksplisit: trigger SQL `DEFERRABLE` (Langkah 5), pemeriksa
      arah jurnal reversal (SAD 5.3 `TODO(spec)`), keunikan `entry_id` antar-event
      (Langkah 5), dan kontrak retry worker (Langkah 6). Semua tetap `TODO(spec)`
      dan tidak diimplementasikan di Langkah 3.
2. Kontrak didokumentasikan lewat tiga artefak:
   a. ADR ini, sebagai keputusan tafsir.
   b. Berkas uji `crates/atago-core/tests/journal_contract.rs`, yang memuat fixture
      referensi byte-level dan oracle independen untuk invarian #10.
   c. Doctest pada `check_journal` di `crates/atago-core/src/journal_check.rs`,
      sebagai dokumentasi idiomatik.
3. Tidak ada API publik baru di `atago-core`. `lib.rs` tidak berubah. Logika
   `journal_check.rs` tidak berubah; hanya komentar dokumentasi yang ditambah.
4. ADR-0048 tidak dilanggar: ADR-0048 benar bahwa #10 saja bukan keseluruhan
   mesin; kontrak ini menambahkan bahwa keseluruhan mesin = #10 + konvensi modul
   + penundaan eksplisit.

## Konsekuensi
- ROADMAP Langkah 3 ditutup sebagai "Selesai (ADR-0052: kontrak + fixture referensi
  + doctest; tanpa kode produksi baru)".
- Setiap perubahan pada #10 wajib diiringi pemeriksaan ulang uji di
  `journal_contract.rs` sebagai dokumentasi kontrak.
- Jika di masa depan pondasi membutuhkan builder jurnal (misalnya karena modul
  butuh keamanan tipe), keputusan itu memerlukan ADR baru dan membuka kembali ADR
  ini.
- Item Langkah 5 dan 6 yang terkait jurnal (trigger, keunikan antar-event, kontrak
  retry worker) tetap menjadi pekerjaan Langkah 5 dan 6, bukan Langkah 3.
- Batas bukti: ADR ini adalah keputusan tafsir, bukan temuan empiris. Ia bersandar
  pada teks ADR-0019 dan ADR-0048, bukan pada percobaan baru.
