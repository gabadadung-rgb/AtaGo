# ADR-0037: Sidik jari korpus profil Production dan skenario Bagian 9 pada Production

## Status
Diterima (2026-11-18). Tidak mengubah kontrak byte, tidak mengubah `src/`, dan tidak mengubah
Vektor Emas 001 sampai 004.

## Konteks
ADR-0033 butir 6 mensyaratkan ADR baru sebelum sidik jari keputusan `admit()` dikunci untuk
perilaku baru. ADR-0036 membuat `admit()` memanggil #5 lewat `AdmitProfile`, dan menyerahkan
sidik jari korpus `Production` serta 17 skenario Bagian 9 pada `Production` ke sub-langkah 5c-2.
Tanda tangan ML-DSA-65 terikat pada preimage perangkat. Korpus acak dan korpus cacat Foundation
mengubah payload tanpa menghitung ulang tanda tangan, jadi tanda tangan ML-DSA tidak bisa dipakai
ulang begitu saja.

## Keputusan
1. Dua pilihan dibandingkan. (a) Membatasi korpus Production pada cacat yang tidak mengubah
   payload: murah, tetapi skenario 3, 6, 7 dan pasangan cacat dengan `Unbalanced` atau
   `ReversalNoParent` tidak dapat diuji. (b) Tanda tangan per preimage unik dari `dilithium-py`
   lewat berkas data yang dihasilkan skrip. Dipilih (b).
2. Korpus acak Foundation tidak dimasukkan ke sidik jari Production. Setiap payload acak berhenti
   di #2 atau #4, sebelum #5, sehingga korpus itu tidak menguji #5 dan menandatanganinya hanya
   membuang tenaga. Sebagai gantinya ada uji silang acak (200 putaran) bahwa sebelum #5
   Production dan Foundation memberi keputusan yang sama dan tidak ada yang diterima.
3. Data: `tests/mldsa_5c2_data/mod.rs`, 9 pasangan (preimage, tanda tangan), 64.747 byte,
   dihasilkan `hitung_vektor_mldsa_5c2.py`. Skrip berhenti bila kunci turunan dari seed uji
   publik tidak sama dengan `PUBLIC_KEY_HEX` 5c, atau tanda tangan dasar tidak sama dengan
   `SIG_HEX` 5c. Sembilan preimage: empat varian payload `scenario_with`, tiga fixture jurnal
   bernama, satu `price_change` berperan Owner, dan satu `void` dengan approver di `body`.
4. Korpus cacat memakai tanda tangan dari preimage donor, yaitu himpunan cacat yang sama tanpa
   `BadLength` dan `TrailingByte` (dua cacat yang mengubah byte yang ditandatangani). Tanda tangan
   yang tidak tercatat adalah galat, tidak pernah diganti diam-diam.
5. Komposisi sidik jari Production: 170 keputusan cacat (1 sah, 13 tunggal, 156 pasangan
   berurutan) ditambah 362 keputusan korpus ML-DSA, jadi 532 keputusan. Korpus ML-DSA: satu bit
   pada 6 posisi tetap dan 200 posisi acak tanda tangan, 50 tanda tangan acak, satu bit pada 4
   posisi tetap dan 100 posisi acak kunci publik, ditambah dua kunci degenerate (semua nol, dan
   `rho` asli dengan `t1` nol). Seed tetap. Posisi tetap mengapit batas `c~`, `z`, dan hint.
   Setiap kasus wajib `BAD_DEVICE_SIG`, dengan kontrol event dasar `ADMIT_LEDGER`.
6. Pengodean dan awalan: sama dengan ADR-0033, dengan awalan
   `ATAGO_ADMIT_CORPUS_FINGERPRINT_V1_PRODUCTION:`. Nilai terkunci:
   `e33ea560c1503e1a8609c6ed8f29c740e4062082145304f677590c3d97870f99`
   (dua proses terpisah menghasilkan nilai sama). Sidik jari Foundation `06e89a20...2b92`
   tidak berubah.
7. Skenario Bagian 9 nomor 1 sampai 9 dan separuh "ditolak" nomor 17 dijalankan pada Production
   di `tests/admit_section9_production.rs`, dengan nama uji yang sama seperti
   `admit_section9.rs`. Satu uji penjaga memastikan daftar nama keduanya tidak menyimpang. s09
   mendapat satu kasus tambahan khusus Production: perangkat REVOKED dengan tanda tangan ML-DSA
   nol adalah `REJECT`, bukan `QUARANTINE`.

## Bukti
- Hijau: section9 Production 11 uji (0,37 d, RAM puncak 165 MB), korpus dan sidik jari
  Production 5 uji (15,9 d, 149 MB), data 3 uji (0,30 d, 142 MB).
- Mutasi sisi uji: tanda tangan di data diubah satu karakter (terdeteksi), helper dan builder
  korpus diganti Foundation (terdeteksi), nama skenario diubah (penjaga terdeteksi).
- Mutasi `src/`: #5 dilewati di `check_device_mldsa` dan `Production` dipetakan ke "tidak
  memverifikasi" di `admit_profile.rs`. Keduanya membuat uji Production merah; `src/` dipulihkan
  dan `git diff --exit-code` bersih.

## Batas bukti (jujur)
- Ini bukan red-green murni. Perilaku #5 sudah ada sejak 5c-1, jadi uji baru tidak sempat merah
  karena perilaku. Merah awal hanya karena data belum ada atau sidik jari masih penanda. Bukti
  yang sebenarnya adalah mutasi.
- Mutasi M1 (helper memakai Foundation) hanya menggagalkan s09. Jadi s01 sampai s08 dan s17 pada
  Production membuktikan bahwa tanda tangan ML-DSA yang sah tidak mengubah keputusan, bukan bahwa
  #5 menyala. Bukti #5 menyala: `every_case_reaches_check_5`, korpus ML-DSA, s09,
  `admit_check_05_stage`, dan mutasi pada `src/`.
- Sidik jari bagian ML-DSA lemah karena 362 byte keputusannya identik. Pelindung utamanya adalah
  asersi per kasus.
- #4 dan #5 sama-sama `BAD_DEVICE_SIG`, jadi urutan #4 terhadap #5 tidak terbedakan (ADR-0036).
- Determinisme baru terbukti di satu mesin dan satu build. Keseragaman antar mesin menunggu CI
  (Langkah 7).
- Jumlah kasus acak (200, 50, 100, 200 putaran) dipilih agar posisi byte tersebar, bukan hasil
  analisis cakupan. Itu bukan pengganti `cargo-fuzz`.

## Konsekuensi
- #5 dapat ditandai Selesai di ROADMAP. `admit()` belum siap produksi: audit independen `ml-dsa`,
  `cargo-deny`, `cargo-fuzz`, penolakan kunci degenerate saat enrollment (SAD 8.1), dan perluasan
  gerbang build produksi ke seluruh workspace masih terbuka.
- Perubahan perilaku `admit()` yang disengaja mengubah sidik jari Production. Nilai baru hanya
  boleh dikunci lewat ADR baru.
- Pembuat data tanda tangan memakai `dilithium-py`, bukan `ml-dsa`, sehingga data ini juga
  pembanding independen bagi pustaka produksi.
