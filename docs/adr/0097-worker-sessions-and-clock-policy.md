# ADR-0097: Kebijakan NTP dan sesi worker per tenant

**Status:** Diusulkan (2026-11-25). Menunggu persetujuan pemilik.
**Konteks:** SAD v0.4.4 Bagian 5 #9, 5.5, 7.2, 12, 14.
**Terkait:** ADR-0085 (butir 6), ADR-0088, ADR-0095, ADR-0096, ADR-0098.

## Konteks
Dua butir Bagian 14 SAD v0.4.4 (`TODO(spec)`) dapat diputuskan tanpa bergantung pada
vendor KMS atau konteks hukum: (1) kebijakan sinkronisasi jam (NTP), dan (2) daftar sesi
worker per tenant. Keduanya adalah prasyarat biner worker (Langkah 6/7) dan tidak
memerlukan perubahan kontrak byte, skema, atau perilaku `admit()`.

`atago-admit` saat ini sudah mendukung keduanya tanpa perubahan kode:
- `SystemClock` (ADR-0088) satu-satunya implementasi `ServerClock` produksi; `ClockUnavailable`
  sudah batch-fatal (ADR-0088, ADR-0085 butir 6).
- `WorkerSession` (ADR-0076) memegang satu `tenant_id`; `VerifiedTx` memverifikasi tenant
  sesi sebelum operasi apa pun (ADR-0076, ADR-0082).
- `claim_batch` menahan antrean per perangkat dengan `NOT EXISTS` (ADR-0085 butir 3).

## Keputusan (usulan)

### 1. Kebijakan NTP
1. **Sumber waktu:** server memakai `chrony` sebagai daemon sinkronisasi utama. Konfigurasi
   minimal: satu pool publik Indonesia (`id.pool.ntp.org`) dan satu sumber sekunder resmi
   (PTB atau BMKG) bila tersedia. `systemd-timesyncd` boleh dipakai hanya bila `chrony` tidak
   dapat dipasang.
2. **Toleransi skew antar-worker:** `MAX_WORKER_CLOCK_SKEW_SECS = 60`. Ini nilai kebijakan,
   bukan nilai baru di kode; #9 (drift 15 menit, SAD Bagian 5) sudah memberikan margin
   jauh lebih besar. Pemeriksaan skew antar-worker tidak ditambahkan di `atago-admit` —
   itu tugas operasional (monitoring NTP), bukan pekerjaan worker.
3. **Jam yang gagal:** `SystemClock::now_micros()` yang gagal (`SystemTime` sebelum epoch
   atau luapan `i64`) menghasilkan `WorkerError::ClockUnavailable` dan pass menjadi
   **batch-fatal** (ADR-0088, ADR-0085 butir 6). Tidak ada fallback diam-diam ke `0` atau
   `i64::MAX`; perilaku ini sudah dikunci oleh uji `every_clock_read_is_batch_fatal_*`
   (ADR-0088) dan mutan W1/W2 (ADR-0095).
4. **Alarm skew:** tanggung jawab operasional, bukan `atago-admit`. Biner worker yang
   dibuat pada Langkah 6/7 cukup mencatat `SystemClock::now_micros()` di awal dan akhir
   pass; pemantauan eksternal (mis. Prometheus, healthcheck) membaca `processed_at` di
   `sync_inbox` untuk mendeteksi penyimpangan jam.

### 2. Daftar sesi worker per tenant
1. **Satu proses worker per tenant** adalah aturan produksi sesuai SAD Bagian 7.2. Skema
   tetap menegakkan anti-fork struktural (`UNIQUE (tenant_id, prev_event_hash)`) bila
   aturan ini dilanggar; ADR-0094 membuktikan jaring pengaman itu lewat
   `two_worker_loops_race_one_chain`.
2. **Satu proses boleh memakai beberapa koneksi paralel** untuk putaran berbeda (mis.
   satu pass berjalan sementara sapuan pending berjalan di pass berikutnya), selama
   `claim_batch` per perangkat menjamin disjoint (ADR-0085 butir 3) dan `WorkerSession`
   memegang tenant yang sama.
3. **Satu worker untuk banyak tenant ditunda.** Menjalankan satu proses untuk semua tenant
   membutuhkan ADR baru yang membuktikan isolasi konteks tenant antar-loop (mis. bahwa
   `WorkerSession` dan `VerifiedTx` tidak bocor lintas iterasi). Saat ini model
   "satu proses satu tenant" adalah pilihan paling aman dan paling sederhana.
4. **Konfigurasi:** biner worker membaca `tenant_id` dan koneksi database dari konfigurasi
   (format belum ditentukan di sini; lihat ADR-0098 untuk sumber kunci dan biner worker).
   Satu instans worker = satu `tenant_id` di konfigurasi.

## Konsekuensi
- Biner worker dapat dibuat dengan `SystemClock` sebagai satu-satunya jam dan mode
  "satu-proses-satu-tenant".
- Tidak ada perubahan kontrak byte, skema, atau perilaku `admit()`.
- Tidak ada perubahan kode `atago-admit`. Semua yang dibutuhkan sudah ada.
- Pekerjaan berikutnya yang menjadi mungkin: biner worker (Langkah 6 atau 7) dengan
  `SystemClock` + `WriterRejectLog` di `main`, satu per tenant, tanpa NTP custom.

## Alternatif yang ditolak
- **"Satu worker untuk semua tenant"** sebagai default: terlalu cepat. Butuh bukti
  isolasi konteks tenant (ADR baru) sebelum diizinkan.
- **"Pemeriksaan skew antar-worker di `atago-admit`"**: di luar tanggung jawab worker.
  #9 sudah cukup; monitoring NTP adalah tugas operasional.
- **"Fallback jam ke `0` saat `SystemClock` gagal"**: sudah ditolak oleh ADR-0088 dan
  dikunci oleh uji `every_clock_read_is_batch_fatal_*`. Mengulanginya di sini akan
  membuka kembali celah yang sudah ditutup.

## TODO(spec) yang tetap terbuka
- Sumber NTP sekunder resmi (PTB vs BMKG) — pilihan operasional, bukan arsitektur.
- Batas skew antar-worker yang lebih ketat bila ditemukan kebutuhan produksi.
- Kebijakan retensi log audit dan tempat penyimpanan (ADR-0098).
- Sumber kunci owner produksi dan penanda tangan segel (ADR-0098).
- Format konfigurasi biner worker (file vs env vs secrets manager) — ditunda ke ADR saat
  biner worker dibuat.
