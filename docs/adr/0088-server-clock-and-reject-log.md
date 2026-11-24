# ADR-0088: Jam server produksi dan log kode tolak (Irisan 6F-1)

**Status:** Diterima (2026-11-24). Pemilik menyetujui rencana 6F-1: log aplikasi (bukan tabel
baru), sink `std::io::Write` tanpa dependensi baru, dan jam yang dapat gagal (`Result`).
`scripts/gates.sh` 13/13.
**Konteks:** Irisan 6F-1, SAD v0.4.4 Bagian 4.7, 5 #9, 5.5, 7.3 butir 2.
**Terkait:** ADR-0085 (D1 dan butir 6), ADR-0087.

## Konteks
ADR-0085 meninggalkan dua port tanpa implementasi produksi: `ServerClock` dan `RejectLog`.
SAD 7.3 butir 2 hanya menyebut "kode tolak di log worker" dan SAD 4.7 mewajibkan `clock_now`
berasal dari server. SAD diam soal bentuk log dan sumber jam.

Saat membaca kode ditemukan cacat pada `SystemClock` yang sudah ada: jam sebelum epoch
menjadi `0` (`unwrap_or_default`) dan luapan `i64` menjadi `i64::MAX` (`unwrap_or`). Jam `0`
membuat #9 menolak setiap event dengan `CLOCK_DRIFT`, dan REJECT itu permanen (SAD 7.3
butir 2). Itu pelanggaran CLAUDE.md ("dilarang membuang error secara diam-diam").

## Keputusan
1. **Jam dapat gagal.** `ServerClock::now_micros` mengembalikan `Result<i64, WorkerError>`.
   Enam pemanggil di `src/` memakai `?`. `SystemClock` memakai fungsi murni
   `micros_from_system_time`: jam sebelum epoch atau di luar `i64` menjadi
   `WorkerError::ClockUnavailable`, tidak pernah `0` dan tidak pernah dijepit.
2. **`ClockUnavailable` adalah galat batch-fatal.** Semua keputusan bergantung pada jam, dan
   nilai yang salah menolak event sah secara permanen. Ini **menambah** daftar tertutup di
   ADR-0085 butir 6 dengan satu varian.
3. **Log kode tolak = log aplikasi, bukan tabel.** `WriterRejectLog<W: Write>` menulis satu
   baris per kode tolak dan `flush` setelah tiap baris, sehingga kode sudah sampai di sink
   sebelum baris ditandai (ADR-0085 D1). Tanpa migrasi, tanpa revisi SAD 7.5, tanpa crate baru.
4. **Bentuk baris.** `REJECT tenant_id=<hex32> event_id=<hex32> code=<NAMA>`. Nama kode dari
   `RejectCode::name()` (sudah ada di `atago-core`). Baris hanya memuat id, tidak pernah
   payload, tanda tangan, atau kunci. Pencatatan ganda (bila `mark_processed` gagal sesudahnya)
   dikenali dari `event_id` yang sama (ADR-0085).
5. **Galat log.** Tulis gagal, `flush` gagal, atau `Mutex` beracun menjadi
   `WorkerError::RejectLogFailed`. Varian ini **bukan** batch-fatal: baris menjadi
   `Stuck(LogFailed)` dan tidak ditandai (ADR-0085 D1).

## Alternatif yang ditolak
- Tabel kode tolak (migrasi 0013): mengubah skema Langkah 5 yang sudah ditutup dan butuh revisi
  SAD 7.5. Dicatat sebagai TODO(spec) bila ada kebutuhan audit.
- Crate `tracing` atau `log`: butuh `cargo deny`, daftar lisensi, dan ADR sendiri.
- Mempertahankan `i64` polos dengan nilai cadangan: nilai cadangan yang salah memicu penolakan
  permanen.
- Jam dari `now()` PostgreSQL: satu sumber untuk semua worker, tetapi menambah satu kueri per
  pass. Tidak dipilih untuk irisan ini.

## Bukti (dijalankan pemilik di WSL, 2026-11-24)
- `scripts/gates.sh`: 13/13 LULUS, `OK gates`, termasuk `deny`.
- Red terkonfirmasi sebelum kode: `E0432`, `E0599`, `E0053`, `E0277`, semuanya dari hal yang
  belum ada.
- Uji murni: `system_clock_pure` 9, `reject_log_pure` 7.
- `scripts/test_db_worker.sh`: `db_pending_causal` 20 (17 lama ditambah 3 baru),
  `db_pending_sweep` 7, `db_process` 11, `db_material` 13, `db_lookup` 15, `db_apply` 8;
  ditutup `WORKER DATABASE TEST PASSED`.
- `scripts/mut6f1.sh`: 14 mutan, semuanya terbunuh.

| Mutan | Isi | Dibunuh oleh |
|---|---|---|
| C1 | luapan `i64` dijepit | `one_microsecond_beyond_i64_is_an_error_not_a_clamp` |
| C2 | jam sebelum epoch menjadi nol | `a_clock_before_the_epoch_is_an_error_not_zero` |
| C3 | `ClockUnavailable` keluar dari daftar fatal | `a_clock_failure_stops_the_whole_batch` |
| C4 | milidetik, bukan mikrodetik | `a_duration_after_the_epoch_becomes_microseconds` |
| L1 | urutan kunci baris log berubah | `each_reject_is_one_line_and_is_flushed` |
| L2 | hex tanpa nol di depan | `the_line_has_a_fixed_shape_with_tenant_before_event` |
| L3 | `flush` dihapus | `a_failed_flush_is_an_error_not_swallowed` |
| L4 | galat tulis ditelan | `a_failed_write_is_an_error_not_swallowed` |
| D1 | galat jam ditelan di klaim | `every_clock_read_is_batch_fatal_*` (3 uji gagal) |
| D2 | galat jam ditelan di keputusan | `every_clock_read_is_batch_fatal_*` (1 uji gagal) |
| D3 | galat jam ditelan di penandaan | `every_clock_read_is_batch_fatal_*` (1 uji gagal) |
| D4 | galat jam ditelan di sapuan | `every_clock_read_is_batch_fatal_*` (3 uji gagal) |
| D5 | galat jam ditelan di pemrosesan ulang | `every_clock_read_is_batch_fatal_*` (2 uji gagal) |
| D6 | galat jam ditelan di pencatatan percobaan | `every_clock_read_is_batch_fatal_*` (1 uji gagal) |

## Batas bukti (jujur)
- Tiga uji `every_clock_read_is_batch_fatal_*` tidak pernah merah karena perilaku: kodenya sudah
  benar saat ditulis. Buktinya adalah D1 sampai D6, yang selamat sebelum uji itu ada lalu
  terbunuh sesudahnya. Pemetaan jumlah uji gagal ke pemanggil cocok dengan rancangan, tetapi
  keluaran mutasi hanya menampilkan jumlah, bukan nama uji.
- Jam yang gagal diuji pada satu pembacaan per putaran, di tiga skenario (yatim diterapkan,
  yatim macet, satu baris inbox baru). Kaskade bertingkat dan cabang lain yang membaca jam
  tidak dijangkau.
- `WriterRejectLog` diuji sendiri dengan sink tiruan. Jalur `Stuck(LogFailed)` di
  `process_batch` diuji dengan `RecordingLog` tiruan (`reject_log_failure_does_not_mark_processed`),
  belum dengan `WriterRejectLog`. `Mutex` beracun tidak punya uji.
- `SystemClock` diuji hanya dengan pemeriksaan kewajaran (setelah November 2023). Jam sistem
  mesin tidak dapat dimundurkan di uji, jadi cabang sebelum epoch hanya terbukti lewat fungsi
  murni.
- Mutasi manual, bukan alat mutasi otomatis.

## TODO(spec)
- Belum ada biner worker yang memasang `SystemClock` dan `WriterRejectLog`; SAD Bagian 12
  tidak menugaskan biner itu ke langkah mana pun. Implementasi produksi kedua port ada dan
  teruji, pemasangannya belum.
- Kebijakan sinkronisasi jam (NTP) dan batas selisih jam antar-worker tidak ada di SAD.
- Tempat penyimpanan kode tolak yang tahan lama untuk audit (tabel) belum diputuskan.

## Konsekuensi
- ADR-0085 butir 6 bertambah satu varian batch-fatal (`ClockUnavailable`). Butir TODO
  "implementasi produksi `RejectLog` dan `ServerClock`" di ADR-0085 terpenuhi untuk
  implementasinya, bukan pemasangannya.
- Modul baru `reject_log.rs`. `ServerClock::now_micros` berubah tanda tangan; dua tiruan jam
  di uji ikut berubah.
- Uji baru: `system_clock_pure.rs`, `reject_log_pure.rs`, 3 uji di `db_pending_causal.rs`.
  Skrip: `scripts/mut6f1.sh`.
