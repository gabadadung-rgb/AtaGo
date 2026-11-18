# ADR-0033: Uji ketahanan dan determinisme admit() (irisan D2)

## Konteks
SAD v0.4.1 Bagian 5 menetapkan `admit()` murni: tanpa SQL, tanpa jaringan, tanpa jam tersembunyi.
Event datang dari jaringan, jadi isinya dapat rusak atau sengaja dibuat berbahaya. Dua sifat perlu
dibuktikan, bukan diandaikan: `admit()` tidak panik dan tidak kehabisan memori untuk masukan apa pun,
dan masukan yang sama selalu menghasilkan keputusan yang sama. ROADMAP "Terbuka dari irisan D2"
mencatat keduanya belum diuji. Laptop pengembangan berRAM 4 GB, dan dependensi baru sengaja ditunda
(ROADMAP, "Terbuka dari irisan D1").

## Keputusan
1. Tiga perubahan, semuanya di `crates/atago-core/tests/`. Tidak ada perubahan di `src/` dan tidak
   ada perubahan pada vektor emas.
   - `support/mod.rs`: fungsi pembantu (mengganti payload, tanda tangan, kunci publik, waktu, dan
     panjang field) dan pembangkit acak `SplitMix64`.
   - `admit_robustness.rs` (11 uji).
   - `admit_determinism.rs` (6 uji, ditambah 1 uji `#[ignore]` yang hanya mencetak sidik jari).
2. Pembangkit acak ditulis sendiri (`SplitMix64`, seed tetap). Tidak ada dependensi baru. Setiap
   masukan acak dapat diulang persis di mesin mana pun.
3. Sifat yang dibuktikan oleh `admit_robustness.rs`:
   - Setiap potongan awal payload sah adalah `MALFORMED` (tiga bentuk payload: jual berjurnal,
     reversal, `void`).
   - Setiap perubahan satu bit pada payload sah menghasilkan `REJECT`, tidak pernah `ADMIT_LEDGER`.
   - Setiap payload satu byte dan dua byte (65.792 kemungkinan) adalah `MALFORMED`.
   - 2.000 payload acak dan 2.000 payload sah yang disunting acak tidak panik dan selalu `REJECT`.
   - 23 bentuk CBOR berbahaya (sarang 100.000 tingkat, panjang yang mengaku maksimum, panjang tak
     tentu, float, tag, kunci ganda) adalah `MALFORMED` tanpa panik.
   - Panjang `event_id` dan `sig_mldsa65` yang salah adalah `MALFORMED`.
   - Tanda tangan acak adalah `BAD_DEVICE_SIG`. Kunci publik perangkat, aktor, dan owner yang acak
     masing-masing menghasilkan `BAD_DEVICE_SIG`, `BAD_ACTOR_SIG`, dan `FORBIDDEN_CAPABILITY`.
   - `clock_now` ekstrem (`i64::MIN`, -1, 0, `i64::MAX`) adalah `CLOCK_DRIFT` tanpa luapan.
   - `occurred_at` ekstrem berhenti di `BAD_DEVICE_SIG`, bukan `CLOCK_DRIFT`, karena #4 berjalan
     sebelum #9 (ADR-0027) dan `occurred_at` ikut preimage yang ditandatangani.
4. Sifat yang dibuktikan oleh `admit_determinism.rs`: hasil sama untuk masukan yang sama (20 kali),
   untuk masukan yang dibangun ulang dari nol, untuk setiap pasangan cacat, dan untuk korpus acak
   seed tetap dalam dua lintasan. Jam hanya masuk lewat argumen: selisih 15 menit tepat lolos di
   kedua arah, dan 15 menit + 1 µs ditolak (SAD Bagian 9, ADR-0018).
5. Sidik jari keputusan. Korpus: satu event sah, 13 cacat tunggal, 156 pasangan cacat berurutan, dan
   1.500 event acak (170 + 1.500 = 1.670 keputusan). Tiap keputusan menjadi satu byte: 0, 1, 2 untuk
   `ADMIT_LEDGER`, `PENDING_CAUSAL`, `QUARANTINE`, dan 16 ditambah posisi pada urutan tabel SAD
   untuk kode REJECT. Hash: BLAKE3 atas prefiks `ATAGO_ADMIT_CORPUS_FINGERPRINT_V1:`, jumlah
   keputusan (u64 big-endian), lalu byte-byte itu. Nilai yang dikunci:
   `06e89a203b7741fbf48b5ff626710ecf207b4d0d88f53e1247be93b2d2672b92`. Nilai ini dicetak oleh uji
   `print_corpus_fingerprint` (`cargo test ... -- --ignored --nocapture`) pada 2026-11-18 dengan
   SAD v0.4.1 dan ADR-0001 sampai ADR-0033, lalu dikunci di `EXPECTED_CORPUS_FINGERPRINT`.
6. Perubahan perilaku `admit()` yang disengaja (misalnya #5 atau profil `production`) mengubah
   sidik jari. Nilai baru hanya boleh dikunci lewat ADR baru yang menjelaskan keputusan mana yang
   berubah dan mengapa. Vektor Emas 001 sampai 004 tetap tidak boleh diubah.

## Konsekuensi
- Tidak ada cacat ditemukan: seluruh uji hijau pada percobaan pertama, `src/` tidak diubah.
- Sidik jari menjaga keputusan tidak berubah diam-diam. Ia tidak membuktikan keputusan itu benar;
  kebenaran aturan dijaga vektor emas, `admit_first_failure_wins`, dan `admit_section9`.
- Determinisme baru terbukti di satu mesin dan satu build (WSL di laptop pengembangan). Keseragaman
  antar mesin dan antar build baru terbukti bila uji yang sama hijau di CI (Langkah 7).
- Uji ketahanan memakan sekitar 21 detik dan uji determinisme sekitar 10 detik dalam mode debug.
  Seluruh `cargo test` dengan fitur `foundation-ed25519` tetap lulus.
- Terbuka (`TODO(spec)`): batas ukuran payload dan jumlah baris `entries` belum ditentukan SAD
  (ADR-0020). Uji ini hanya membuktikan "tidak panik dan tidak kehabisan memori", bukan menetapkan
  batas.
- Terbuka: pencarian acak buatan sendiri lebih lemah daripada `proptest` (pengecilan kasus gagal,
  penjelajahan lebih luas) dan `cargo-fuzz`. `proptest` sebagai `dev-dependency` diajukan sebagai
  langkah tersendiri dengan ADR sendiri. `cargo-fuzz` tetap syarat sebelum produksi.
- `admit()` tetap hanya berlaku pada profil uji `foundation-ed25519`: #5 (ML-DSA-65) dan profil
  `production` belum ada, dan uji ini tidak menguji profil `production`.
