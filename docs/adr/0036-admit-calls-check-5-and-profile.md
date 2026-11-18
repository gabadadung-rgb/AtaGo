# ADR-0036: `admit()` memanggil #5, profil `AdmitProfile`, dan gerbang build produksi

## Konteks
ADR-0035 butir 11 dan 12 menyerahkan pemasangan #5 ke `admit()` dan arah profil ke sub-langkah 5c.
Sebelumnya `admit()` hanya ada dengan fitur `foundation-ed25519` karena #5 belum ada (ADR-0031 butir 4).

## Keputusan
1. `AdmitProfile` (`src/admit_profile.rs`): `Production` selalu ada dan memverifikasi ML-DSA-65.
   `Foundation` hanya ada dengan fitur `foundation-ed25519` dan melewati #5. Tidak ada `Default`.
2. Profil dibawa `AdmitInput.profile` dan diteruskan ke `check_device_stage`.
3. `admit()` dan `admit_stages_decide` tidak lagi digerbang fitur. Yang digerbang hanya `Foundation`.
   Ini menggantikan ADR-0031 butir 4.
4. `DeviceRecord` memuat `mldsa65_pub: [u8; 1952]`. `Shaped` membawa `sig_mldsa65` (3309 byte),
   dikonversi sekali di `check_shape`, setelah #1 lolos.
5. #5 berjalan setelah #4 dan sebelum #6 (ADR-0027 butir 1), memanggil `check_device_mldsa_signature`.
   Setiap kegagalan adalah `BAD_DEVICE_SIG` (ADR-0035 butir 4). Tidak ada kode tolak baru.
6. Gerbang build produksi: `scripts/check_no_foundation.sh` (build dan clippy tanpa fitur, `cargo tree
   -e features` tidak boleh memuat `foundation-ed25519`, dengan uji diri yang membuktikan pemeriksaan
   itu bisa gagal). CI Langkah 7 menjalankan skrip yang sama.

## Bukti
- `tests/admit_check_05_stage.rs`: profil Production dengan tanda tangan ML-DSA dari `dilithium-py`
  (`hitung_vektor_mldsa_5c.py`) atas preimage event dasar. Penerimaan wajib ada pada tiap kontrol.
  Urutan terbukti: #7 sebelum #5, #5 sebelum #6, #8, dan #9. REVOKED dengan kripto sah adalah
  QUARANTINE, dengan ML-DSA rusak adalah REJECT.
- Semua uji lama berjalan di `Foundation`, isinya tidak berubah. Sidik jari ADR-0033
  `06e89a20...2b92` tetap.

## Batas
- #4 dan #5 sama-sama `BAD_DEVICE_SIG`, jadi urutan #4 versus #5 tidak dapat dibedakan lewat kode tolak.
  Yang terbukti hanya urutan #5 terhadap #6, #7, #8, dan #9.
- Pustaka `ml-dsa` belum diaudit independen. Syarat produksi di ADR-0034 dan ADR-0035 tetap terbuka.
- `Foundation` mencegah produksi hanya lewat gerbang skrip, bukan lewat tipe, karena fitur Cargo aditif.

## Konsekuensi
- 5c-2 (ADR sendiri, ADR-0033 butir 6): sidik jari korpus `Production` dan 17 skenario Bagian 9
  dijalankan pada `Production`. #5 baru ditandai Selesai di ROADMAP setelah 5c-2 hijau.
- `foundation_profile_guard.rs` tetap, karena uji `admit()` memakai `Foundation`.
- Gerbang `scripts/check_no_foundation.sh` hanya memeriksa `atago-core`. Fitur Cargo aditif, jadi crate
  lain di workspace dapat menyalakan `foundation-ed25519`. Saat crate itu ada, gerbang diperluas ke
  seluruh workspace (`TODO(spec)`, Langkah 6 dan 7).
- Bukti mutasi: #5 dimatikan sementara membuat uji `admit_check_05_stage` gagal, dipulihkan identik.
