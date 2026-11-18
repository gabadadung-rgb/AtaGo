# ADR-0035: Pemeriksaan #5, tanda tangan ML-DSA-65 perangkat (byte kontrak, kunci degenerate, dependensi)

## Status
Diterima (2026-11-18). Butir 1 sampai 3 (mode, konteks, ukuran), butir 7 (penjaga kunci degenerate)
dan butir 11 (pembagian kerja) disetujui pemilik. Butir 1 sampai 3 menyentuh kontrak byte: setelah ada
event bertanda tangan ML-DSA-65 yang tersimpan di perangkat offline, ketiganya tidak bisa diubah.
Butir 8 sudah diisi hasil uji 5b-1. Butir 10a sudah diisi hasil uji 5b-2.

## Konteks
SAD v0.4.1 bagian 5 baris #5: "Produksi: ML-DSA-65 sah atas preimage yang sama", kode tolak
`REJECT/BAD_DEVICE_SIG`. SAD tidak menulis mode algoritma, context string, atau panjang kunci publik.
Tanpa keputusan itu, dua implementasi menerima tanda tangan yang berbeda.

Sudah ada: pustaka `ml-dsa` 0.1.2 dan uji coba 5a (ADR-0034); urutan eksekusi
`#1, #2, #3, #7, #4, #5, #6, #8, ...` (ADR-0027 butir 1); `MLDSA65_SIG_LEN = 3309` di `constants.rs`;
panjang `sig_mldsa65` diperiksa di #1. `admit()` belum menjalankan #5 dan hanya dikompilasi dengan fitur
`foundation-ed25519` (ADR-0031 butir 4).

Temuan 5a: kunci publik semua nol **tidak gagal saat didekode**. `pkDecode` FIPS 204 menerima byte
berpanjang benar, sehingga penolakannya baru terjadi saat verifikasi (ADR-0034).

## Keputusan
1. **Mode.** ML-DSA-65 murni (FIPS 204, ML-DSA.Verify). Bukan HashML-DSA. Sejajar dengan K1: pesan adalah
   preimage perangkat utuh (SAD 4.2), bukan `event_hash`, tanpa prefix domain.
2. **Context string.** Kosong (nol byte). Tanda tangan berkonteks tidak kosong ditolak.
3. **Ukuran.** Kunci publik 1952 byte (32 byte `rho` lalu 1920 byte `t1`). Tanda tangan 3309 byte
   (SAD 4.5). Konstanta baru: `MLDSA65_PUBKEY_LEN = 1952`, `MLDSA65_RHO_LEN = 32`.
4. **Kode tolak.** Setiap kegagalan #5 (kunci tidak valid, tanda tangan tidak cocok, tanda tangan tidak
   terdekode, kunci degenerate) menjadi `BAD_DEVICE_SIG`. Tidak ada kode baru (sikap sama dengan ADR-0014).
5. **Posisi.** Tidak berubah dari ADR-0027: #5 berjalan setelah #4 dan sebelum #6. ADR ini tidak
   mengusulkan urutan baru.
6. **Fungsi.** Dua fungsi murni, tanpa SQL, jaringan, atau jam:
   - `mldsa_signature::verify_mldsa65(&[u8; 1952], &[u8], &[u8; 3309]) -> Result<(), DomainError>`
     (`InvalidPublicKey` atau `BadSignature`).
   - `device_mldsa_sig_check::check_device_mldsa_signature(...) -> Result<(), RejectCode>`
     dengan parameter yang sama seperti `check_device_signature`, hanya kunci dan tanda tangannya berbeda.
   Kode kegagalannya selalu `BadDeviceSig`. `admit()` belum memanggilnya di 5b.
7. **Penjaga kunci degenerate.** `verify_mldsa65` menolak, sebelum verifikasi:
   a. kunci yang bagian `t1`-nya (byte 32 sampai 1951) semua nol, apa pun nilai `rho`;
   b. tanda tangan yang semua byte-nya nol (CLAUDE.md 5.3).
   Alasan: FIPS 204 tidak melarang kunci seperti ini, sama seperti `verify_strict` pada Ed25519 (ADR-0008)
   yang ditambahkan karena standar tidak melarang kunci lemah.
   Batas penjaga ini: ia hanya menutup kasus degenerate yang paling sederhana (`t1` nol seluruhnya). Kunci
   yang dirakit dengan `t1` hampir nol tidak ditangkapnya. Pertahanan yang sebenarnya adalah asal-usul kunci:
   kunci hanya masuk `tenant_devices` lewat enrollment jalur B. `TODO(spec)` (SAD 8.1): enrollment wajib
   menolak kunci degenerate. Ini menjadi prasyarat Langkah 5.
   Risiko yang diterima: rekaman perangkat yang rusak di server membuat event sah dari perangkat offline
   di-`REJECT`, dan `REJECT` bersifat permanen (SAD 7.3). SAD tidak punya kode "tahan dulu" untuk kasus ini
   (masalah yang sama dengan ADR-0012).
8. **Hasil uji pemalsuan (5b-1).** Tanda tangan palsu (z = 0, tanpa hint, c~ dihitung dari hash)
   dirakit oleh `hitung_vektor_mldsa_5b.py` dari FIPS 204. `dilithium-py` 1.5.1 (independen) menerimanya
   untuk kunci dengan `t1 = 0` (baik `rho` asli maupun kunci semua nol) dan menolaknya untuk kunci jujur.
   `ml-dsa` 0.1.2 tanpa penjaga kita juga menerimanya pada kedua kunci itu dan menolaknya pada kunci jujur
   (`tests/mldsa_forgery.rs`, `raw_probe_records_what_ml_dsa_does`, dijalankan 2026-11-18).
   Dua implementasi independen sama-sama menerima, jadi perilaku ini mengikuti FIPS 204 dan bukan cacat
   satu pustaka. Karena itu penjaga butir 7 wajib, dan kunci degenerate harus ditolak sejak enrollment
   (SAD 8.1). Penjaga hanya menutup `t1` semua nol. Kunci dengan `t1` hampir nol tidak diuji untuk
   pemalsuan dan tidak ditutup oleh penjaga.
9. **Dependensi.** `ml-dsa` menjadi dependensi biasa (tidak `optional`), versi dikunci `=0.1.2`,
   `default-features = false`, fitur `alloc`. Fitur sementara `mldsa65` dihapus. Alasan: varian
   `Production` harus selalu ada, dan fitur yang menyalakan kode keamanan produksi membuat build tanpa
   fitur diam-diam kehilangan pemeriksaan itu. Ini menggantikan butir 2 ADR-0034 (catatan ditambahkan di
   sana). Biaya terukur di ADR-0034: 9 paket dikompilasi, sekitar 9 detik, sekitar 200 MB.
10. **Bukti tiga lapis (ADR-0034 butir 3).** Karena `ml-dsa` tidak diaudit independen:
    a. Vektor Wycheproof `mldsa_65_verify_test.json` (210 kasus, 79 sah dan 131 tidak sah), commit
       `65ca494727a52944c204441c860b039e6786b99b` (diunduh 2026-11-18), SHA-256
       `1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034`. Berkas asli disimpan apa
       adanya di `tests/wycheproof/` bersama LICENSE (Apache-2.0) dan `SOURCE.md`; dibaca dengan
       `serde_json` sebagai `dev-dependency` (tidak ada di graf produksi, diperiksa dengan
       `cargo tree -e normal,build`).
       Hasil (`tests/mldsa_wycheproof.rs`, 2026-11-18):
       - `ml-dsa` mentah, tanpa penjaga, selaras dengan Wycheproof pada 205 dari 210 kasus (ketidakcocokan:
         nol). Lima kasus dilewati karena konteksnya lebih dari 255 byte (flag `InvalidContext`),
         dan kode kita tidak pernah meneruskan konteks.
       - `verify_mldsa65` menolak seluruh 131 kasus tidak sah dan menerima 75 dari 79 kasus sah.
       - Penyimpangan sadar tepat empat kasus, dikunci per tcId di uji:
         * tcId 73 dan 161: kunci dengan `t1` semua nol (flag `ZeroPublicKey`, sah menurut Wycheproof),
           ditolak penjaga butir 7. Wycheproof sendiri menyatakan kunci seperti itu memudahkan
           pemalsuan dan bukan urusan algoritma verifikasi.
         * tcId 3 dan 4: tanda tangan sah di bawah konteks tidak kosong, ditolak butir 2.
       Aturan penilaian: tanda tangan diterima hanya bila kasusnya sah, konteksnya kosong, dan kuncinya
       tidak degenerate. Penyimpangan kelima membuat uji gagal.
    b. Pembanding independen: tanda tangan buatan `dilithium-py` atas preimage perangkat yang dirakit dari
       field amplop, termasuk pemalsuan `t1 = 0` dan kunci nol.
    c. Masukan acak dan rusak tidak boleh panik (gaya ADR-0033, `SplitMix64`).
11. **Pembagian kerja.**
    - 5b-1: ADR ini, konstanta, `mldsa_signature.rs`, `device_mldsa_sig_check.rs`, uji `admit_check_05.rs`
      dengan vektor pembanding independen, `mldsa_signature.rs` (uji), `mldsa_forgery.rs` (pemalsuan
      `t1 = 0`, dibuat `hitung_vektor_mldsa_5b.py`), `Cargo.toml`.
    - 5b-2: data dan uji Wycheproof (`tests/mldsa_wycheproof.rs`).
    - 5c (ADR tersendiri): `admit()` memanggil #5.
12. **Profil (arah untuk 5c, belum diimplementasikan di sini).** Profil dipilih lewat argumen
    `AdmitProfile`. Varian `Production` selalu ada dan memverifikasi ML-DSA-65, serta menolak tanda tangan
    nol. Varian `Foundation` hanya ada bila fitur `foundation-ed25519` aktif dan melewati #5, sehingga
    perilakunya sama dengan `admit()` hari ini dan sidik jari ADR-0033 tidak berubah. Sidik jari baru
    dikunci hanya untuk korpus `Production`, lewat ADR baru (ADR-0033 butir 6). Pemakaian `Foundation`
    di build produksi harus dicegah oleh pemeriksaan CI atas graf fitur (`cargo tree -e features`), karena
    fitur Cargo bersifat aditif di seluruh workspace.

## Dampak pada kode yang sudah ada (dikerjakan di 5c, bukan 5b)
- `DeviceRecord` perlu `mldsa65_pub: [u8; 1952]` (ADR-0027 butir 1, ADR-0028 butir 4). Semua pembangun
  `DeviceRecord` di uji ikut berubah (ADR-0028 mencatat fungsi `record(...)`).
- `TypedEnvelope`/`Shaped` perlu membawa `sig_mldsa65` sebagai larik 3309 byte.
- `check_device_stage` perlu menjalankan #5 antara #4 dan #6. Fungsi itu mendekati batas 40 baris
  (CLAUDE.md 2), sehingga langkah verifikasinya dipecah menjadi fungsi pembantu.
- `foundation_profile_guard.rs` dan butir 4 ADR-0031 perlu ditinjau karena `admit()` tidak lagi sepenuhnya
  berada di balik fitur.

## Usulan revisi SAD (belum berlaku)
- Bagian 4.10 (baru): ML-DSA-65 murni, konteks kosong, pesan = preimage perangkat, kunci 1952 byte,
  penjaga kunci degenerate (butir 1 sampai 3 dan 7).
- Bagian 8.1: enrollment menolak kunci perangkat ML-DSA-65 yang degenerate.
- Bagian 14: tambahkan `TODO(spec)` tentang perlindungan kunci ML-DSA-65 di klien (ADR-0034).

## Konsekuensi
- Butir 1 sampai 3 menjadi kontrak beku. Mengubahnya membatalkan tanda tangan ML-DSA-65 yang sudah ada.
- `ml-dsa` tidak diaudit independen. Syarat sebelum produksi (`TODO(spec)`): audit pihak ketiga atau
  korpus pembanding yang lebih luas, `cargo-deny`, dan `cargo-fuzz` (ADR-0034, ADR-0033).
- Satu verifikasi sekitar 4,3 ms dan satu pemuatan kunci sekitar 18 ms pada profil debug (ADR-0034).
  Pemuatan kunci per event perlu dipertimbangkan oleh pemanggil `admit()` di Langkah 6.
- Peringatan `unused dependency ml-dsa` dari 5a hilang begitu `src/` memakai pustaka itu.
- Wycheproof menandai 51 kasus `ZeroPublicKey` (2 sah, 49 tidak sah). Hanya 2 yang sah menyimpang dari
  aturan kita, keduanya disengaja (butir 7).
- Di luar cakupan: `admit()` memanggil #5, profil, skema `mldsa65_pub` di database, dan keystore klien.
