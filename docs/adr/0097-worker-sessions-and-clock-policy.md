# ADR-0097: Kebijakan NTP dan sesi worker banyak tenant

**Status:** Diterima (2026-11-25). Pemilik menyetujui D1 (model sesi) dan D3 (NTP).
**Konteks:** SAD v0.4.4 Bagian 5 #9, 5.5, 7.2, 7.3, 12, 14.
**Terkait:** ADR-0039, ADR-0076, ADR-0082, ADR-0085 (butir 6), ADR-0088, ADR-0094, ADR-0095, ADR-0096, ADR-0098.

## Revisi (2026-11-25)
Draf awal ADR ini (status Diusulkan) diganti seluruhnya. Perubahan dan alasannya:
- Draf awal menulis bahwa SAD 7.2 menetapkan "satu proses per tenant". Teks SAD 7.2 hanya
  menulis bahwa satu proses tidak memproses tenant yang sama secara paralel. Frasa "satu proses
  per tenant" di ADR-0085, ADR-0090, dan ADR-0092 adalah parafrase dan tidak dikutip lagi di sini.
- Draf awal membolehkan beberapa koneksi paralel untuk tenant yang sama. Itu bertentangan dengan
  SAD 7.2, sehingga dihapus.
- Draf awal menunda satu proses untuk banyak tenant. Arah yang dicatat SAD Bagian 14 adalah daftar
  `(tenant_id, session_id)` dari konfigurasi, jadi model banyak tenant menjadi keputusan di sini.
- Angka `MAX_WORKER_CLOCK_SKEW_SECS = 60` dihapus. Angka itu tidak punya dasar di SAD.

## Konteks
Dua butir Bagian 14 SAD v0.4.4 dapat diputuskan tanpa bergantung pada vendor KMS atau konteks
hukum: kebijakan sinkronisasi jam, dan sesi worker. Keduanya prasyarat biner worker dan tidak
mengubah kontrak byte, skema, atau perilaku `admit()`.

Jam server bukan urusan kecil. Pemeriksaan #9 membandingkan `occurred_at` dengan `clock_now`,
dan `REJECT` bersifat permanen (SAD 7.3 butir 2). Jam server yang maju lebih dari 15 menit
dapat menolak event sah secara permanen. Karena itu sinkronisasi jam adalah kontrol
operasional yang penting, bukan sekadar kebiasaan.

Yang sudah ada di `atago-admit` tanpa perubahan kode:
- `SystemClock` (ADR-0088) adalah satu-satunya `ServerClock` produksi. `ClockUnavailable`
  batch-fatal (ADR-0088, ADR-0085 butir 6).
- `process_batch` menerima satu `WorkerSession` per panggilan, dan `VerifiedTx` memeriksa
  tenant sesi sebelum operasi apa pun (ADR-0076, ADR-0082).
- `claim_batch` menahan antrean per perangkat dengan `NOT EXISTS` (ADR-0085 butir 3).

## Keputusan

### 1. Kebijakan NTP (D3)
1. Server worker memakai `chrony` sebagai daemon sinkronisasi jam. Ini kebijakan operasional,
   bukan perilaku kode.
2. ADR ini tidak menetapkan angka batas skew. Angka diputuskan setelah ada data operasional.
3. `SystemClock::now_micros()` yang gagal menghasilkan `ClockUnavailable` dan pass menjadi
   batch-fatal. Tidak ada fallback diam-diam ke `0` atau `i64::MAX`. Perilaku ini sudah dikunci
   oleh ADR-0088 dan mutan ADR-0095.
4. Pemantauan penyimpangan jam adalah tanggung jawab operasional di luar `atago-admit`.

### 2. Sesi worker banyak tenant (D1)
1. Satu proses worker boleh melayani banyak tenant dari daftar `(tenant_id, session_id)` yang
   dibaca dari konfigurasi, sejalan dengan arah yang dicatat SAD Bagian 14.
2. Tenant diproses berurutan. Dalam satu proses, tidak pernah ada dua pass untuk tenant yang
   sama berjalan bersamaan (SAD 7.2).
3. Setiap pass memakai tepat satu `WorkerSession`. `VerifiedTx` menolak sesi yang tenant-nya
   tidak cocok (ADR-0076, ADR-0082).
4. Menjalankan dua proses untuk tenant yang sama tidak dianjurkan. Jaring pengamannya adalah
   anti-fork struktural (`UNIQUE (tenant_id, prev_event_hash)`), dibuktikan ADR-0094.
5. Format konfigurasi (berkas, variabel lingkungan, atau secrets manager) ditunda ke ADR yang
   menyertai biner worker.

## Konsekuensi
- Biner worker dapat dibuat dengan `SystemClock` dan daftar sesi dari konfigurasi.
- Tidak ada perubahan kontrak byte, skema, atau perilaku `admit()`, dan tidak ada perubahan
  kode `atago-admit`.
- Isolasi antar tenant dalam satu proses berdasarkan desain (satu `WorkerSession` per pass).
  Belum ada uji yang menjalankan dua tenant berurutan dalam satu proses. Uji itu wajib ada
  sebelum biner worker dianggap selesai.

## Alternatif yang ditolak
- Satu proses wajib satu tenant: lebih sederhana, tetapi menyimpang dari daftar sesi yang sudah
  dicatat SAD Bagian 14 dan memaksa satu proses per tenant pada deployment kecil.
- Beberapa koneksi paralel untuk tenant yang sama: bertentangan dengan SAD 7.2.
- Angka skew di ADR: tidak berdasar data, dan menyalin kebijakan operasional ke kontrak.
- Pemeriksaan skew antar-worker di `atago-admit`: di luar tanggung jawab worker.
- Fallback jam ke `0` saat `SystemClock` gagal: sudah ditolak ADR-0088.

## TODO(spec) yang tetap terbuka
- Perilaku loop multi-tenant saat satu tenant mengalami galat batch-fatal (hentikan semua tenant
  atau lanjutkan ke tenant berikutnya) belum diputuskan. Diputuskan di ADR biner worker.
- Alarm dan jalur penanganan baris yang macet (ADR-0085).
- Sumber kunci publik owner dan sesi `WORKER` per tenant yang diberikan dari luar (ADR-0099).
- Sumber kunci privat owner, penanda tangan segel, dan retensi log (ADR-0098).
- Format konfigurasi biner worker.
