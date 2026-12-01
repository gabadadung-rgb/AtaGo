# ADR-0131: KMS Agnostik Vendor, TLS 1.3 mTLS/CRL, Arsip Reject Log 5 Tahun, dan Penutupan Checklist ADR-0098

- **Status:** Diterima
- **Tanggal:** 2026-12-01
- **Fase:** 9C-1 (`SAD v0.4.7 §7.5`, `§8.3`, `§8.4`, `ADR-0098`, `ADR-0103`, `ADR-0129`, `ADR-0130`)

## Konteks

Pada Fase 9A dan 9B, pemrosesan segel `atago-admit` dan Virtual Terminal `atago-server` masih terikat pada satu backend OpenBao Transit, validasi TLS masih berbasis CA server tanpa dukungan terpadu untuk otentikasi klien mTLS dan daftar pencabutan sertifikat (CRL), serta retensi log penolakan (`WriterRejectLog`) 5 tahun dan pemeriksaan jam NTP (`chrony`) sesuai `ADR-0098` belum memiliki otomasi dan panduan operasional terstruktur. Selain itu, target deployment nyata dapat menggunakan VM mandiri (mis. OCI Always Free dengan OpenBao/HSM bridge) maupun layanan KMS cloud tanpa ketergantungan vendor tunggal.

## Keputusan

1. **Arsitektur KMS Agnostik Vendor pada `atago-admit`**
   - Mengekstrak trait `AdmitSealSigner` agar proses segel admission tidak terikat pada satu penyedia KMS (`OpenBaoSealSigner`, `RemoteKmsSealSigner`, `AwsKmsSealSigner`, `GcpKmsSealSigner`), dipilih lewat flag CLI `--kms-provider` (`openbao`, `remote`, `aws-kms`, `gcp-kms`).
   - Menambahkan protokol terbuka `ATAGO_KMS_SIGN_V1` pada `RemoteKmsSealSigner` (HTTP/TLS 1.3 `POST` dengan payload `{key_id, algorithm: "Ed25519", preimage_b64}`) yang mewajibkan `https://` serta mTLS klien (`--kms-client-cert` + `--kms-client-key`) untuk host non-loopback.
   - Menyediakan `AwsKmsSealSigner` (SigV4 Ed25519) dan `GcpKmsSealSigner` (OAuth2 Bearer Ed25519) tanpa menambahkan dependensi eksternal baru ke `Cargo.lock` (menggunakan OpenSSL/HMAC/SHA256 yang sudah teraudit di workspace).

2. **TLS 1.3 + mTLS Klien + Validasi CRL Fail-Closed (`#![forbid(unsafe_code)]`)**
   - Menggunakan API aman `openssl` (`X509Crl::from_pem` + `X509Lookup::file().load_crl_file()` + `X509VerifyFlags::CRL_CHECK | CRL_CHECK_ALL`) tanpa blok `unsafe`.
   - Menerapkan dukungan mTLS dan CRL pada:
     - `atago-admit` (`--kms-ca-cert`, `--kms-crl`, `--kms-client-cert`, `--kms-client-key`),
     - `atago-server` listener (`--tls-client-ca`, `--tls-client-crl` dengan `SslVerifyMode::PEER | FAIL_IF_NO_PEER_CERT`) dan klien VT KMS (`--vt-kms-crl`, `--vt-kms-client-cert`, `--vt-kms-client-key`),
     - `atago-auditor` untuk koneksi PostgreSQL (`--db-ssl-crl`) dan klien WORM S3 (`--s3-ca-cert`, `--s3-crl`, `--s3-client-cert`, `--s3-client-key`).
   - Menolak secara fail-closed setiap berkas CRL yang kosong/tidak valid maupun sertifikat yang telah dicabut.

3. **Arsip & Verifikasi `WriterRejectLog` 5 Tahun di WORM S3 (`atago-auditor`)**
   - Menambahkan modul `reject_log_archive` serta subperintah CLI `archive-reject-log` dan `verify-reject-logs` di `atago-auditor`.
   - Mewajibkan retensi WORM Object Lock minimal `1827` hari (`>= 5` tahun) pada pengarsipan JSON kanonik `WriterRejectLog` serta pencocokan ulang integritas digest `sha256` terhadap objek yang tersimpan di S3.

4. **Pemeriksaan Jam `chrony`/NTP & Checklist Operasional `ADR-0098`**
   - Menambahkan `scripts/check_chrony_ntp.sh` (bersama pengujian `scripts/test_check_chrony_ntp.sh`) yang gagal tertutup bila `chronyc` tidak sinkron, `Stratum >= 16`, atau offset melebihi ambang batas (default `100 ms`).
   - Mendokumentasikan daftar periksa produksi terstruktur di `docs/ops/adr-0098-production-checklist.md`.

## Konsekuensi & Batasan Jujur

- Seluruh jalur OpenBao, protokol `ATAGO_KMS_SIGN_V1`, mTLS+CRL (baik klien maupun listener server), arsip/verifikasi `WriterRejectLog`, dan `check_chrony_ntp.sh` terverifikasi secara lokal (`[A]`) melalui unit test, integrasi loopback TLS 1.3, dan mock `chronyc`.
- Pengujian terhadap layanan AWS KMS, GCP Cloud KMS, dan bucket S3 Object Lock cloud sesungguhnya berstatus `[B]` (memerlukan kredensial dan endpoint cloud live pada lingkungan operator).
