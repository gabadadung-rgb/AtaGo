# ADR-0095: Jam server dan log kode tolak produksi dibuktikan lewat `process_batch` (Irisan 6F-5)

**Status:** Diterima (2026-11-25), setelah bukti di bawah dijalankan pemilik di WSL.
**Konteks:** Irisan 6F-5, SAD v0.4.4 Bagian 4.7, 5 #9, 5.5, 7.3 butir 2.
**Terkait:** ADR-0085 (D1), ADR-0088, ADR-0094.

## Konteks
ADR-0088 menyediakan `SystemClock` dan `WriterRejectLog` sebagai implementasi produksi port
`ServerClock` dan `RejectLog`. Semua uji loop sampai ADR-0094 memasang `FixedClock` dan
`RecordingLog` tiruan, sehingga keduanya belum pernah dipakai lewat `process_batch`. ROADMAP
mencatat "pemasangan `SystemClock` dan `WriterRejectLog`" sebagai belum dikerjakan. Pemeriksaan
repo (2026-11-25): `crates/atago-admit` tidak punya `main.rs`, `src/bin`, maupun `[[bin]]`;
`Cargo.toml` hanya bergantung pada `atago-core` dan `postgres`; `BatchDeps` sudah menerima
`&dyn ServerClock` dan `&dyn RejectLog`.

Biner worker utuh belum dapat dibuat tanpa menebak: sumber kunci owner, penanda tangan segel
(KMS atau kunci uji), daftar sesi worker per tenant, dan koneksi database masih `TODO(spec)`
(SAD Bagian 14), begitu pula kebijakan NTP dan penyimpanan log audit yang tahan lama.

## Keputusan
1. Cakupan hanya uji. Tidak ada biner, tidak ada perubahan di `src/`, migrasi, vektor emas,
   sidik jari korpus, atau `Cargo.toml`. Pemilik memilih opsi A (pustaka dan uji, tanpa biner).
2. Sink log tidak dipilih di pustaka. Uji memakai penampung memori (`BufWriter<Vec<u8>>`) dan
   sink yang selalu gagal. Stderr atau berkas baru dipilih saat biner dibuat.
3. Fixture Production bertanggal 2026-11-01T00:00:00Z (sama dengan Vektor Emas 001). Dengan jam
   asli setelah tanggal itu ditambah 15 menit, event fixture selalu `REJECT/CLOCK_DRIFT`. Karena
   itu pasangan jam asli dan log asli dibuktikan lewat jalur tolak, bukan jalur sukses.
4. Jam yang rusak (misalnya selalu 0) juga menghasilkan `CLOCK_DRIFT`, jadi uji tolak saja tidak
   membedakannya dari jam asli. Uji kedua membandingkan `processed_at` di database dengan
   jendela `SystemTime` yang dicatat sebelum dan sesudah satu pass, tanpa toleransi.
5. Baris log yang diharapkan disusun di uji dengan helper heksadesimal lokal, bukan lewat
   `format_reject_line`, supaya pembanding dan kode yang diuji tidak berbagi sumber.

## Bukti (dijalankan pemilik di WSL, 2026-11-25)
- `db_process`: 23 uji lulus (20 lama ditambah 3 baru). `reject_log_pure`: 8 uji lulus
  (7 lama ditambah 1 baru). `scripts/test_db_worker.sh` penuh ditutup `WORKER DATABASE TEST PASSED`.
- `scripts/gates.sh`: 13/13 LULUS (`OK gates`), termasuk `deny`. `git diff --check` bersih.
- Uji baru:
  - `real_clock_and_writer_log_reject_a_stale_fixture_event`: `Rejected(CLOCK_DRIFT)`, tepat satu
    baris log berbentuk `REJECT tenant_id=<hex32> event_id=<hex32> code=CLOCK_DRIFT`, penyangga
    sudah kosong (`flush` terjadi sebelum baris ditandai), ledger kosong, kepala perangkat tetap.
  - `real_clock_stamps_processed_at_inside_the_pass_window`: `processed_at` berada dalam jendela
    waktu asli satu pass.
  - `a_failing_writer_leaves_the_row_unmarked`: sink gagal menjadi `Stuck(LogFailed(RejectLogFailed))`,
    `processed_at` tetap kosong, ledger kosong (ADR-0085 D1).
  - `a_poisoned_sink_lock_is_a_log_failure_not_a_panic` (murni): kunci beracun menjadi
    `RejectLogFailed` pada `record_reject` dan `into_inner`.
- `scripts/mut6f5.sh` (mutasi manual). BASE tanpa mutasi selamat di kedua suite; tujuh mutan semuanya terbunuh:

| Mutan | Isi | Dibunuh oleh |
|---|---|---|
| W1 | `SystemClock` selalu `Ok(0)` | `real_clock_stamps_processed_at_inside_the_pass_window` saja; uji tolak tetap hijau |
| W2 | `SystemClock` memakai milidetik | `real_clock_stamps_processed_at_inside_the_pass_window` |
| W3 | `flush` dihapus | `real_clock_and_writer_log_reject_a_stale_fixture_event` |
| W4 | galat tulis ditelan | `a_failing_writer_leaves_the_row_unmarked` |
| W5 | `finish_reject` mengabaikan galat log | `a_failing_writer_leaves_the_row_unmarked` dan `reject_log_failure_does_not_mark_processed` |
| W6 | kunci beracun diabaikan di `record_reject` | `a_poisoned_sink_lock_is_a_log_failure_not_a_panic` |
| W7 | kunci beracun diabaikan di `into_inner` | `a_poisoned_sink_lock_is_a_log_failure_not_a_panic` (asersi) |

- Catatan proses: laporan pertama `mut6f5.sh` salah melabeli semua mutan "galat kompilasi"
  karena pola `^error(\[|:)` ikut menangkap pesan `error: test failed` milik cargo. Pola
  diperbaiki menjadi `^error\[|could not compile` (sama dengan `mut6f4.sh`) dan skrip dijalankan ulang.

## Batas bukti (jujur)
- Uji tidak pernah merah karena perilaku: kode produksi sudah benar saat uji ditulis. Daya
  tangkapnya berasal dari mutan W1 sampai W7, yang dibuat dengan tangan.
- Jalur sukses dengan jam asli tidak terbukti: fixture bertanggal 2026-11-01. Membuktikannya
  butuh fixture baru dengan tanda tangan baru dan di luar irisan ini.
- Uji 1 dan 2 bergantung pada tanggal mesin: jam harus berada setelah 2026-11-01T00:15Z. Di
  mesin dengan jam lebih awal event fixture tidak ditolak dan kedua uji gagal.
- `ClockUnavailable` tidak dapat dipaksa pada jam asli. Jalurnya tetap hanya terbukti lewat jam
  tiruan (ADR-0088) dan fungsi murni `micros_from_system_time`.
- W6 terbunuh, tetapi belum diperiksa apakah merahnya lewat asersi atau lewat panik dari sink
  uji setelah kunci beracun diabaikan. Kedua cara membuktikan mutan terdeteksi.
- Sink yang diuji adalah penampung memori dan sink gagal buatan. Stderr, berkas, dan kegagalan
  disk nyata tidak diuji, begitu pula proses worker yang mati di antara log dan penandaan.
- `SystemClock` tidak diuji lintas mesin atau terhadap sumber jam tersinkronisasi.

## TODO(spec) tetap terbuka
- Biner atau runner worker yang memasang kedua port; SAD Bagian 12 tidak menugaskannya.
- Sumber kunci owner, penanda tangan segel produksi (KMS), dan daftar sesi worker per tenant.
- Kebijakan sinkronisasi jam (NTP) dan batas selisih jam antar-worker.
- Tempat penyimpanan kode tolak yang tahan lama untuk audit, dan sink produksi untuk log aplikasi.

## Konsekuensi
- Pemasangan `SystemClock` dan `WriterRejectLog` lewat `process_batch` terbukti pada jalur tolak
  dan jalur kegagalan log. Pemasangan pada biner tetap belum ada.
- Tidak ada perubahan kontrak byte, skema, atau perilaku `admit()`.
- Skrip baru: `scripts/mut6f5.sh`.
