# ADR-0098: Keputusan penyimpanan kunci privat owner, penanda tangan segel, dan retensi log audit

**Status:** Diterima (2026-11-26).
**Konteks:** SAD v0.4.4 Bagian 4.4, 4.7, 4.9, 14.
**Terkait:** ADR-0076, ADR-0088, ADR-0097, ADR-0099, ADR-0100, ADR-0101.

## Tingkat bukti
D = dibaca di dokumentasi resmi vendor. U = diuji langsung. B = belum diverifikasi.

## Konteks
Tiga `TODO(spec)` Bagian 14 SAD v0.4.4 memerlukan penetapan operasional pemilik sebelum biner worker `atago-admit` dapat dijalankan di lingkungan produksi. Pemilik menetapkan strategi tahap awal tanpa biaya langganan cloud dan bebas *vendor lock-in*, dengan tetap mempertahankan kompatibilitas migrasi ke layanan KMS cloud (Google Cloud KMS atau AWS KMS) di kemudian hari.

Batasan teknis yang tetap berlaku:
- Tanda tangan sertifikat dan segel wajib memakai Pure Ed25519 (RFC 8032), bukan Ed25519ph (SAD 4.4, 4.7, 4.9).
- Worker mengirim preimage segel utuh (maksimal 147 byte) ke penanda tangan dan menerima tanda tangan 64 byte (SAD 4.4, ADR-0073).
- Kunci privat segel dilarang berada di `worker.conf`, environment variable, disk, atau memori proses worker (SAD 4.4, SAD 13).

## Keputusan

1. **Kunci privat owner (penerbitan sertifikat kapabilitas, jalur B)**
   - **Penyimpanan tahap awal:** Dikelola secara mandiri menggunakan mesin kriptografi terisolasi (**OpenBao Transit** atau kunci terenkripsi offline yang hanya dibuka saat penerbitan sertifikat). Kunci publik 32-byte disalin ke berkas `owner_keys.conf` read-only bagi worker (ADR-0099).
   - **Kebijakan rotasi:** Rotasi dilakukan oleh pemilik secara berkala atau segera bila terjadi indikasi kompromi perangkat/kunci, dengan menerbitkan pasangan kunci Ed25519 baru dan memperbarui `owner_keys.conf`.

2. **Penanda tangan segel produksi (`SealSigner`)**
   - **Implementasi tahap awal:** Menggunakan **OpenBao Transit** (self-hosted, lisensi open-source) dengan tipe kunci `ed25519` yang menerima masukan preimage mentah via jaringan lokal/soket terautentikasi.
   - **Jalur fleksibilitas cloud:** Port `SealSigner` (ADR-0076) dan pemetaan `seal_key_id` pada tabel `atago.server_seal_keys` dipertahankan netral vendor. Apabila di masa depan operasional beralih ke **Google Cloud KMS** (`EC_SIGN_ED25519`, D) atau **AWS KMS** (`ED25519_SHA_512` dengan `MessageType:RAW`, D), migrasi dilakukan dengan menambahkan implementasi `SealSigner` baru, mendaftarkan `key_id` baru di `server_seal_keys`, dan mengganti nilai `seal_key_id` di `worker.conf` tanpa mengubah data historis maupun skema database.
   - **Syarat aktivasi produksi:** Sebelum adapter OpenBao dipakai di produksi, wajib dilakukan uji langsung (status U) bahwa versi OpenBao terpasang menghasilkan Pure Ed25519 atas preimage mentah hingga 147 byte, menulis audit log per operasi *sign*, dan memenuhi latensi pemrosesan batch.

3. **Retensi log kode tolak (`WriterRejectLog`)**
   - **Penyimpanan:** Biner worker tetap menulis `WriterRejectLog` (ADR-0088) ke `stdout`, yang ditangkap oleh pengelola layanan sistem operasi ke berkas lokal dengan rotasi harian dan diarsipkan ke *object storage* berprotokol standar S3 (S3-compatible API, seperti MinIO self-hosted atau paket gratis Cloudflare R2 / Backblaze B2) dengan fitur penguncian objek (*Object Lock*).
   - **Durasi dan format:** Retensi arsip ditetapkan sementara minimal 5 tahun sambil menunggu konfirmasi akhir konsultan hukum/pajak Indonesia, dengan format baris teks terstruktur standar (`tenant_id`, `event_id`, kode tolak) tanpa memuat data pribadi.

## Konsekuensi
- Blokir kebijakan non-teknis pada ADR-0098 selesai; pengembangan dapat berlanjut ke implementasi adapter `SealSigner` produksi untuk OpenBao Transit dan penghapusan status *fail-closed* setelah seluruh uji status U terpenuhi.
- Perpindahan ke vendor cloud di masa depan tetap terbuka tanpa perubahan kontrak kriptografi maupun migrasi skema.
