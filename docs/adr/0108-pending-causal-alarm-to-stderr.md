# ADR-0108: Alarm Jumlah dan Umur `PENDING_CAUSAL` ke `stderr`

- **Status:** Diterima (Irisan 6H-5b)
- **Tanggal:** 2026-11-27
- **Konteks Terkait:** ADR-0087, ADR-0088, ADR-0097, ADR-0100, ADR-0107

## Konteks

Antrean `atago.pending_causal_events` menampung delta pembalikan (*reversal*) yang induknya belum tiba di ledger. Tanpa pengawasan ambang batas, antrean yang menumpuk atau mengendap terlalu lama karena induk tidak kunjung dikirim perangkat tidak terlihat oleh operator sampai kapasitas terganggu. Sesuai keputusan pemilik (2026-11-26), worker memerlukan alarm peringatan ke `stderr` tanpa mengubah keputusan penerimaan (`admit()`) maupun memblokir pemrosesan event lain.

## Keputusan

1. **Konfigurasi Wajib Tanpa Nilai Bawaan (`worker.conf`):**
   - `pending_alarm_max_count = <bilangan bulat >= 1>`
   - `pending_alarm_max_age_secs = <bilangan bulat >= 1>`
   - Ketiadaan salah satu atau keduanya, duplikasi kunci, nilai nol/non-numerik, atau nilai detik yang meluap saat dikonversi ke mikrodetik (`checked_mul(1_000_000)`) menolak startup proses (`ConfigError`).

2. **Pengukuran Baca-Saja per Tenant (`pending_alarm.rs`):**
   - Pada akhir setiap pass `process_batch`, worker menjalankan kueri baca-saja `SELECT COUNT(*)::bigint, TRUNC(EXTRACT(EPOCH FROM MIN(parked_at)) * 1000000)::bigint FROM atago.pending_causal_events WHERE tenant_id = ...` di dalam transaksi `VerifiedTx` (`atago_admit` + RLS aktif).
   - Umur *pending* tertua dihitung dari jam server (`ServerClock::now_micros()`) dikurangi `MIN(parked_at)` menggunakan aritmetika bilangan bulat *saturating* (koreksi mundur jam sistem dijepit ke `0`, tanpa aritmetika *floating-point*).
   - Galat baca statistik non-fatal diteruskan di `BatchReport` tanpa membatalkan batch yang sudah diklaim dan tanpa memalsukan status pemulihan alarm.

3. **Mesin Transisi Status & Pelaporan `stderr` (`RoundLogger`):**
   - Kondisi alarm aktif menggunakan batas inklusif: `count >= max_count` (`count`), `oldest_age_secs >= max_age_secs` (`age`), atau keduanya (`count_and_age`).
   - Setiap tenant dimulai dari `Normal`. Baris log hanya ditulis ke `stderr` ketika status berubah (`Normal -> Alarm`, perubahan pemicu antar-alarm, atau `Alarm -> Normal`), sehingga putaran sepi tanpa perubahan status tetap hening.
   - Format baris (tanpa payload, tanda tangan, atau bahan kunci):
     - `PENDING_ALARM tenant=<32-hex> state=alarm trigger=<count|age|count_and_age> count=<n> oldest_age_secs=<s>`
     - `PENDING_ALARM tenant=<32-hex> state=normal count=<n> oldest_age_secs=<s>`
     - `PENDING_ALARM_ERROR tenant=<32-hex> reason=<worker_error_code>`
   - Setiap baris wajib di-`writeln!` dan di-`flush()` satu per satu; kegagalan I/O menghentikan proses secara gagal-tertutup (`LoopStopError::RoundLogFailed`, kode keluar `1`).

## Konsekuensi

- Tidak diperlukan perubahan pada `admit()`, preimage deterministik, vektor emas, maupun migrasi SQL.
- Karena `parked_at` diisi oleh PostgreSQL (`DEFAULT now()`) dan umur dihitung menggunakan `ServerClock` worker, sinkronisasi jam antar-node (misalnya `chrony`, ADR-0097) menjaga akurasi pembacaan umur detik pertama.
