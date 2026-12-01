# Checklist Operasional Produksi AtaGO (`ADR-0098` & `ADR-0131`)

Dokumen ini merangkum verifikasi wajib sebelum membawa node produksi (`atago-server`, `atago-admit`, `atago-worker`, `atago-projector`, `atago-auditor`) ke layanan publik.

## 1. Manajemen Kunci Segel & KMS (Agnostik Vendor)

Pilih salah satu backend penandatangan segel Ed25519 tanpa kunci privat mentah di disk node aplikasi:

- **Opsi A — OpenBao Self-Hosted / OCI Always Free VM (Direkomendasikan untuk produksi mandiri):**
  - Jalankan OpenBao Transit Ed25519 di host tepercaya atau loopback dengan TLS 1.3 (`--kms-ca-cert` / `--vt-kms-ca-cert`) serta otentikasi klien mTLS (`--kms-client-cert`, `--kms-client-key` / `--vt-kms-client-cert`, `--vt-kms-client-key`) dan CRL (`--kms-crl` / `--vt-kms-crl`).
  - Pastikan berkas token disimpan dengan mode `0600` dan dibaca via `--kms-token-file` / `--vt-kms-token-file`.
- **Opsi B — Gateway KMS Agnostik Vendor (`RemoteKmsSealSigner` / `ATAGO_KMS_SIGN_V1`):**
  - Gunakan protokol JSON `ATAGO_KMS_SIGN_V1` (`POST <endpoint>` dengan `{key_id, algorithm: "Ed25519", preimage_b64}` -> `{signature_b64, key_id}`).
  - Untuk endpoint non-loopback, wajib `https://` dengan `--kms-ca-cert` serta identitas klien mTLS (`--kms-client-cert` dan `--kms-client-key`), dan disarankan menyertakan `--kms-crl`.
- **Opsi C — AWS KMS / GCP Cloud KMS Langsung (`AwsKmsSealSigner`, `GcpKmsSealSigner`):**
  - Menggunakan kredensial pendek dari IAM/Workload Identity via variabel lingkungan (`ATAGO_AWS_*` / `ATAGO_GCP_*`).
  - Catatan jujur `[B]`: klien `AwsKmsSealSigner` dan `GcpKmsSealSigner` baru terverifikasi terhadap mock HTTPS TLS 1.3 lokal dan belum diuji terhadap endpoint cloud live.

## 2. TLS 1.3, mTLS, dan Pencabutan Sertifikat (CRL)

- **Jalur A & Jalur B (`atago-server`):**
  - Aktifkan TLS 1.3 (`--tls-cert`, `--tls-key`, tolak `--allow-insecure-http`).
  - Untuk endpoint internal/admin yang mewajibkan mTLS klien, sertakan `--tls-client-ca` dan `--tls-client-crl`.
  - Untuk Virtual Terminal (`--vt-kms-endpoint`), sertakan `--vt-kms-ca-cert`, `--vt-kms-client-cert`, `--vt-kms-client-key`, dan `--vt-kms-crl`.
- **Admission (`atago-admit`) & Auditor (`atago-auditor`):**
  - Gunakan `--db-ssl-mode verify-full` beserta `--db-ssl-root-cert` untuk koneksi PostgreSQL 18+ non-loopback (`ADR-0103`).
  - Bila koneksi PostgreSQL atau S3 menggunakan mTLS/CRL, aktifkan `--db-ssl-cert`, `--db-ssl-key`, `--db-ssl-crl` serta `--s3-ca-cert`, `--s3-crl`, `--s3-client-cert`, `--s3-client-key`.
  - Rotasi dan terbitkan CRL secara berkala sebelum `nextUpdate` kedaluwarsa; aplikasi gagal tertutup (*fail-closed*) bila berkas CRL rusak atau tidak dapat dimuat.

## 3. PostgreSQL 18+ & Pemisahan Peran Least-Privilege

- Terapkan seluruh migrasi `db/migrations/0001_*.sql` hingga migrasi terbaru secara terurut.
- Pastikan setiap proses hanya memakai peran masing-masing (`atago_admit`, `atago_worker`, `atago_projector`, `atago_lane_b`, `atago_auditor`) dengan `FORCE ROW LEVEL SECURITY` aktif dan tanpa hak `SUPERUSER`.

## 4. Arsip `WriterRejectLog` 5 Tahun ke WORM S3 (`>= 1827` Hari)

- Jadwalkan `atago-auditor archive-reject-log` secara periodik dengan bucket berfitur WORM Object Lock mode `COMPLIANCE` dan `--worm-retain-days >= 1827` (5 tahun).
- Jadwalkan `atago-auditor verify-reject-logs` untuk memeriksa integritas `sha256` payload arsip JSON terhadap seluruh jangkar S3 secara periodik.

## 5. Sinkronisasi Jam (`chrony`/NTP) & Verifikasi Gate

- Pastikan `chronyd` aktif pada seluruh host aplikasi dan basis data dengan sumber NTP tepercaya.
- Jalankan pemeriksaan jam sebelum startup layanan dan melalui timer berkala:
  - `./scripts/check_chrony_ntp.sh --max-offset-ms 100`
- Jalankan seluruh gerbang verifikasi repositori sebelum rilis:
  - `./scripts/check_secrets.sh`
  - `./scripts/check_exec_modes.sh`
  - `./scripts/gates.sh`
