# ADR-0050: Fuzzing `cargo-fuzz` untuk pemeriksaan #1 sampai #3

## Status
Diterima. Hanya menambah folder `fuzz/`. Tidak mengubah `src/`, `tests/`, `deny.toml`, `Cargo.toml` workspace,
kontrak byte, sidik jari ADR-0033 dan ADR-0037, maupun Vektor Emas 001 sampai 004.

## Konteks
ADR-0033 dan ADR-0034 menyebut `cargo-fuzz` sebagai syarat sebelum produksi, sedangkan uji acak buatan sendiri
(`SplitMix64`) lebih lemah dalam penjelajahan dan pengecilan kasus gagal. ROADMAP mencatat `cargo-fuzz` menunggu
Rust nightly dan mesin yang lebih kuat. Mesin baru kini tersedia (16 inti, RAM WSL 7,6 GiB) dan gerbang penuh
hijau di sana (ADR-0047, ADR-0049). Event datang dari jaringan, jadi decoder CBOR dan tahap bentuk (`check_shape`)
adalah permukaan masukan tidak tepercaya yang paling dekat.

## Keputusan
1. Folder `fuzz/` adalah crate terpisah (`atago-fuzz`, `[workspace]` kosong) yang bergantung pada `atago-core`
   lewat path, tanpa fitur `foundation-ed25519`. Nightly dan `cargo-fuzz` hanya dipakai di folder ini. Gerbang
   utama tetap di toolchain stable.
2. Alat yang dipakai: `rustc 1.102.0-nightly (65ce8611f 2026-11-18)`, `cargo-fuzz 0.13.2`, `libfuzzer-sys 0.4.13`
   (dikunci `fuzz/Cargo.lock` yang di-commit). Nightly dipanggil lewat `cargo +nightly fuzz ...`.
3. Target A, `cbor_payload`: byte mentah ke `decode_deterministic` dan `decode_payload`. Kriteria: tidak panik,
   tidak kehabisan memori, tidak berhenti terlalu lama, hasil sama pada dua pemanggilan, dan dua oracle silang:
   jika `decode_deterministic` gagal maka `decode_payload` gagal, dan jika `decode_payload` berhasil maka
   `decode_deterministic` berhasil.
4. Target B, `shape`: `check_shape` dengan masukan terstruktur. Tata letak: 2 byte bendera (bit menyala berarti
   panjang field salah), 8 byte `occurred_at` (i64 big-endian), 1 byte pengisi, lalu payload. Registry berisi satu
   tipe, `sale` schema `[1]` (nilai dari Vektor Emas 001). Kriteria sama dengan Target A, ditambah dua oracle
   yang berasal dari SAD Bagian 5: panjang field tetap yang salah wajib `Err` (#1; bit 6 dan 7 hanya bila approver
   disertakan), dan bila `check_shape` `Ok` maka `decode_payload(payload)` wajib `Ok` (#2). Determinisme
   dibandingkan lewat teks `Debug`, karena `Shaped` tidak diketahui memiliki `PartialEq`.
5. Korpus benih: `fuzz/corpus/cbor_payload/golden_001` (51 byte, disalin dari `docs/vektor-emas-001.md`) dan
   `fuzz/corpus/shape/golden_001` (62 byte: bendera nol, `occurred_at` Vektor Emas 001, pengisi nol, payload yang
   sama). Benih tidak mengubah vektor dan tidak membuat preimage baru. Korpus hasil fuzz dan `fuzz/target` diabaikan git.
6. Perintah lari yang dipakai: `-max_total_time=300 -timeout=5 -rss_limit_mb=2048 -max_len=4096 -seed=1`.

## Bukti
Lari 1 (2026-11-19, WSL, satu mesin, `-seed=1`, 301 detik per target), tanpa crash, hang, atau OOM:

| Target | Eksekusi | `cov` awal ke akhir | `ft` awal ke akhir | Korpus akhir | RSS puncak |
|---|---|---|---|---|---|
| `cbor_payload` | 10.397.472 | 168 ke 475 | 169 ke 1511 | 325 berkas, 24 KB | 535 MB |
| `shape` | 8.516.436 | 402 ke 735 | 403 ke 1663 | 270 berkas, 39 KB | 507 MB |

Bukti bahwa alatnya mampu mendeteksi (bukan hanya tidak melihat apa-apa):
- Benih `shape` menghasilkan `Ok` dari `check_shape` (pemeriksaan sementara `ATAGO_FUZZ_REQUIRE_OK`, keluar 0).
  Benih dengan panjang `event_id` salah menghasilkan `Err(Malformed)` dan pemeriksaan itu gagal (keluar 1).
- Kanari buatan (panic bila empat byte awal sama dengan benih dan byte kelima `0x65`, berbeda dari benih `0x64`)
  ditemukan fuzzer lewat mutasi dalam batas 120 detik, sehingga fuzzer tidak sekadar mengulang benih.
- Probe luapan (`u8` 255 ditambah 1) memicu `attempt to add with overflow`, sehingga pemeriksaan luapan menyala
  pada build `cargo fuzz` (`--debug-assertions` adalah bawaan bila tidak memakai `-O`).
Semua kode sementara itu dipulihkan, dan `diff` terhadap cadangan bersih. Tidak ada perubahan di `src/`.

## Batas (jujur)
- Hanya #1 sampai #3 yang dijangkau. #4 sampai #15 tidak, karena butuh tanda tangan sah. Target dalam ditunda
  ke ADR terpisah.
- 300 detik per target bukan jaminan. `shape` masih menemukan jalur baru di ujung lari (`NEW` terakhir pada
  eksekusi ke 8.438.625 dari 8.516.436), jadi cakupannya belum terbukti mendatar. `NEW` terakhir `cbor_payload`
  belum diperiksa.
- Probe luapan membuktikan pemeriksaan menyala di crate `fuzz/`. Pada kode `atago-core` yang ikut dikompilasi
  belum diukur langsung.
- Oracle #1 pada `shape` berasal dari baris #1 SAD Bagian 5. Bila oracle itu gagal, harus dibaca terhadap SAD dan
  ADR sebelum disebut bug.
- Registry hanya berisi `sale` schema `[1]`. Cabang tipe atau schema lain hanya tercapai sebagai penolakan #3.
- Batas kedalaman CBOR 16 (`MAX_NESTING_DEPTH`, `cbor.rs`) hanya ada di kode dan belum diratifikasi SAD
  (`TODO(spec)`). Target tidak mengandalkan angka itu.
- Pin nightly hanya tercatat di ADR ini. Tidak ada `rust-toolchain.toml`, jadi pinnya tidak dipaksakan mesin.
- `fuzz/` di luar workspace: tidak diperiksa `scripts/check_deny.sh`, tidak masuk graf
  `scripts/check_no_foundation.sh`, dan aturan lint CLAUDE.md Bagian 3 tidak berlaku (target memakai
  `data[0]`). Celah rantai pasok ini diterima pemilik. Dependensi baru `libfuzzer-sys` dan turunannya tercatat
  di `fuzz/Cargo.lock`.
- Fuzzing tidak masuk `scripts/gates.sh` maupun hook pre-push, dan tidak menggantikan CI Langkah 7.
- Korpus hasil fuzz tidak ikut commit. Di mesin lain, lari dimulai dari benih emas.
- Hasil bersih berarti "tidak ada temuan pada batas di atas", bukan bukti `atago-core` bebas cacat.

## Terbuka
- Lari panjang (usulan 30 menit per target, `-seed=2`) ditunda. Hasilnya dicatat sebagai tambahan ADR ini.
- Target dalam untuk #4 sampai #15, dengan ADR sendiri.
- Penegakan `cargo-fuzz` di CI Langkah 7 dan keputusan soal `rust-toolchain.toml` untuk `fuzz/`.

## Konsekuensi
- Permukaan masukan tidak tepercaya pertama punya pemeriksaan otomatis berbasis cakupan, tanpa mengubah kode produksi.
- Memperbarui nightly, `cargo-fuzz`, atau `libfuzzer-sys` adalah perubahan yang dicatat di ADR baru.
- Syarat produksi `cargo-fuzz` (ADR-0033, ADR-0034) belum dianggap terpenuhi. Yang ada baru permulaan yang
  terbukti bisa mendeteksi.
