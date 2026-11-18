# ADR-0034: Pustaka ML-DSA-65 untuk pemeriksaan #5

## Status
Diterima (2026-11-18). Syarat produksi terkait dipenuhi lewat pembanding independen, rincian di ADR-0043. Uji coba 5a hijau dan hasil ukur dicatat di bawah. Bentuk akhir fitur
cargo (`mldsa65` bersifat sementara) dan byte kontrak ML-DSA diputuskan di ADR-0035.

## Konteks
SAD v0.4.1 bagian 5 baris #5 mewajibkan tanda tangan ML-DSA-65 diverifikasi pada profil `production`.
Pemeriksaan ini belum ada (ADR-0026, ADR-0031). Selama belum ada, `admit()` hanya berlaku pada profil uji
dan tidak boleh dipakai di produksi. SAD tidak menyebut pustaka.

Kendala: laptop pengembangan berRAM 4 GB (WSL). `atago-core` menegakkan `#![forbid(unsafe_code)]`
(CLAUDE.md bagian 3), tetapi aturan itu hanya berlaku pada kode kita, bukan pada dependensi.

Diperiksa pada 2026-11-18 lewat indeks dan API crates.io, bukan dari ingatan:

| | `ml-dsa` (RustCrypto) | `libcrux-ml-dsa` (Cryspen) |
|---|---|---|
| Versi terbaru | 0.1.2, rilis 2026-10-31 | 0.0.11, rilis 2026-10-07 |
| MSRV | 1.87 | tidak dicantumkan |
| Unduhan | sekitar 6 juta | sekitar 340 ribu |
| Lisensi | Apache-2.0 atau MIT | Apache-2.0 |
| `unsafe` di sumber pustaka | tidak ditemukan oleh `grep` | sekitar 70 kemunculan (jalur SIMD) |
| Dependensi | sedikit | lebih banyak, beberapa dikunci `=` |
| Verifikasi | tidak diaudit independen (pernyataan README); uji Wycheproof dan proptest di repo pustaka | aritmetika medan, NTT, dan serialisasi diverifikasi formal; sisanya tidak |
| API verifikasi | `verify_with_context(M, ctx, &sig) -> bool` | `ml_dsa_65::verify(&vk, msg, ctx, &sig) -> Result` |
| Kestabilan API | 0.1.x | 0.0.x, berubah tiap rilis |

## Keputusan
1. Pustaka produksi: crate `ml-dsa` versi 0.1.2 dengan `default-features = false` dan fitur `alloc`.
   Hanya verifikasi yang dipakai di `atago-core`. Tidak ada `getrandom`, tidak ada `pkcs8`, tidak ada
   penandatanganan di kode produksi. Versi tepat dikunci `Cargo.lock` yang di-commit.
2. Dependensi `ml-dsa` bersifat opsional dan hanya ditarik oleh fitur yang membutuhkan #5, supaya
   build uji biasa tidak menanggung biayanya. Bentuk pastinya diputuskan di ADR-0035.
3. Pembuktian tiga lapis, karena satu pustaka yang belum diaudit tidak cukup:
   a. Vektor resmi: Wycheproof `mldsa_65_verify_test.json` (210 kasus, 79 sah dan 131 tidak sah).
      Cara memasukkannya ke repo diputuskan di sub-langkah 5b.
   b. Pembanding independen: tanda tangan dibuat oleh implementasi lain (`dilithium-py` 1.5.1, Python
      murni, rilis 2026-10-13, mendukung `ctx` dan mode deterministik) lewat skrip bergaya
      `hitung_vektor_*.py`, lalu wajib diterima `ml-dsa`. Kunci publik 1952 byte dan tanda tangan
      3309 byte cocok dengan SAD 4.5.
   c. Masukan acak dan rusak tidak boleh menimbulkan panik (gaya ADR-0033, `SplitMix64`).
4. Bobot uji ada pada penerimaan tanda tangan yang sah, bukan hanya penolakan yang rusak. Event hanya
   lolos bila Ed25519 dan ML-DSA sama-sama sah, jadi celah salah-terima di pustaka tidak menurunkan
   keamanan di bawah Ed25519. Sebaliknya, salah-tolak pada tanda tangan sah menjadi `REJECT` yang
   permanen (SAD 7.3: `processed_at` terisi), sehingga event sah hilang.
5. Tidak ada isu waktu konstan: masukan verifikasi (kunci publik, pesan, tanda tangan) bersifat publik.

## Alternatif yang ditolak
- `libcrux-ml-dsa`: verifikasi formal sebagian itu bernilai, tetapi dependensinya lebih banyak,
  `unsafe` pada jalur SIMD, dan API 0.0.x yang berubah tiap rilis. Beban kompilasinya di RAM 4 GB
  belum diukur. Tetap menjadi cadangan bila `ml-dsa` gagal di uji coba atau ditemukan cacat.
  Boleh dipakai sebagai alat uji di luar `atago-core` (pembanding tambahan).
- `liboqs-python` dan `pqcrypto`: pustaka pembungkus kode C, bukan pustaka Rust murni. `liboqs` cocok
  sebagai pembanding bila diperlukan, bukan sebagai dependensi.

## Konsekuensi
- Risiko terbesar: `ml-dsa` tidak diaudit independen. Syarat sebelum produksi (`TODO(spec)`): audit
  pihak ketiga atau pembanding independen yang lulus pada korpus yang lebih luas. Jalur pembanding independen dipilih dan terpenuhi (ADR-0043).
- Dependensi transitif baru masuk `Cargo.lock`. Syarat sebelum produksi: `cargo-deny` (lisensi,
  advisory, sumber). Tidak dikerjakan sesi ini.
- Fuzzing sungguhan (`cargo-fuzz`) tetap syarat sebelum produksi (ADR-0033).
- Byte kontrak ML-DSA tidak diputuskan di sini: mode (ML-DSA murni, bukan HashML-DSA), context string
  (default usulan: kosong, sejajar K1), panjang kunci publik (1952 byte), kode tolak (`BAD_DEVICE_SIG`),
  dan posisi #5 diputuskan di ADR-0035 dan butuh revisi SAD, karena byte yang sudah ditandatangani
  perangkat offline tidak bisa diubah.
- Terbuka (`TODO(spec)`): keystore perangkat keras pada ponsel umumnya belum mendukung ML-DSA, jadi
  kunci ML-DSA di klien kemungkinan perangkat lunak. SAD 4.5 dan 6 belum menjawab bagaimana kunci itu
  dilindungi. Tidak diputuskan di sini.
- Cara memuat kunci publik `ml-dsa` dari byte belum dikonfirmasi terhadap kode. Dikonfirmasi di
  uji coba 5a.

## Hasil uji coba
Diukur pada 2026-11-18 di laptop pengembangan: `rustc` 1.100.0, `cargo` 1.100.0, WSL, 4 inti,
RAM yang terlihat oleh WSL 1.811 MB dan swap 1.024 MB (bukan 4 GB: batas WSL, bukan batas mesin).

| Ukuran | Hasil |
|---|---|
| `cargo build -p atago-core --features mldsa65` (dependensi baru ikut dikompilasi) | 9,09 detik, memori puncak 202.852 KB |
| `cargo test --test mldsa_spike` (10 uji) | lulus, 0,34 detik uji, memori puncak 190.052 KB |
| Satu verifikasi ML-DSA-65, profil debug | sekitar 4,3 ms |
| Memuat satu kunci publik, profil debug | sekitar 18 ms |
| `cargo test` penuh tanpa `mldsa65` | lulus, 1 menit 0 detik, memori puncak 121.696 KB |
| `cargo test` penuh dengan `mldsa65` | lulus |
| `fmt`, `clippy --all-targets` (dua konfigurasi) | bersih |
| `Cargo.lock` | 14 paket baru tercatat, tidak ada baris yang dihapus atau paket lama yang naik versi. Yang dikompilasi dan baru: 9 (lihat di bawah). Lima lainnya hanya jejak lockfile. |

Paket baru di `Cargo.lock` (14): autocfg 1.5.1, base64ct 1.8.3, cmov 0.5.4, const-oid 0.10.3,
ctutils 0.4.8, der 0.8.3, keccak 0.2.2, ml-dsa 0.1.2, module-lattice 0.2.4, num-traits 0.2.19,
pkcs8 0.11.0, shake 0.1.0, spki 0.8.1, sponge-cursor 0.1.0.

Pemeriksaan graf (`cargo tree -p atago-core --features mldsa65 -e normal`, 2026-11-18):
- Dikompilasi dan baru (9): autocfg, cmov, ctutils, keccak, ml-dsa, module-lattice, num-traits,
  shake, sponge-cursor. `autocfg` dikompilasi tetapi tidak tampil pada graf `-e normal`; alasannya
  tidak diperiksa langsung.
- Hanya tercatat di `Cargo.lock`, tidak ada di graf build (5): pkcs8, spki, der, base64ct,
  const-oid. `cargo tree -i` untuk `pkcs8`, `der`, dan `const-oid` menjawab "nothing to print".
  `Cargo.lock` mencatat `pkcs8` sebagai dependensi `ml-dsa`: jejak dependensi opsional yang
  fiturnya dimatikan.
- Tidak ada `getrandom` dan tidak ada `rand_core` pada graf. Keputusan butir 1 (verifikasi saja)
  terwujud pada graf build, bukan pada isi `Cargo.lock`.

Yang dibuktikan uji coba:
- Tanda tangan yang dibuat `dilithium-py` 1.5.1 (implementasi independen, Python murni) diterima
  `ml-dsa` 0.1.2, dengan konteks kosong. Satu kunci dan satu pesan (preimage Vektor Emas 001).
  Arah sebaliknya (`ml-dsa` menandatangani) tidak diuji karena kode produksi hanya memverifikasi.
- Konteks ditegakkan dua arah: tanda tangan berkonteks `ATAGO` ditolak pada konteks kosong dan
  sebaliknya.
- Ditolak tanpa panik: tanda tangan semua nol, kunci semua nol, satu bit berubah pada tanda tangan
  (sekitar 55 posisi) dan pada pesan (setiap byte ke-7), panjang tanda tangan dan kunci yang salah,
  dan 100 tanda tangan acak (seed tetap).
- Pembanding independen sudah mencakup vektor resmi Wycheproof (210 kasus, ADR-0035 butir 10a). Dikerjakan di
  sub-langkah 5b.

Temuan yang memengaruhi desain: kunci publik semua nol **tidak gagal saat didekode**. `pkDecode`
FIPS 204 menerima byte berpanjang benar, jadi penolakannya baru terjadi saat verifikasi. Pemeriksaan #5
tidak boleh mengandalkan galat dekode kunci sebagai satu-satunya penjaga (dibawa ke ADR-0035).

Catatan: fitur `mldsa65` sementara membuat `cargo` memberi peringatan manifest
`unused dependency ml-dsa` selama belum ada kode `src/` yang memakainya. Peringatan itu hilang di 5b.
