# ADR-0098: Opsi terbuka untuk kunci privat owner, penanda tangan segel, dan retensi log audit

**Status:** Diusulkan (2026-11-25). **Menunggu keputusan pemilik.** Dokumen ini tidak memutuskan;
ia menyajikan opsi, hasil verifikasi, dan hal yang belum terverifikasi.
**Konteks:** SAD v0.4.4 Bagian 4.4, 4.7, 4.9, 14.
**Terkait:** ADR-0076, ADR-0088, ADR-0097, ADR-0099.

## Revisi (2026-11-25)
Draf awal ADR ini diganti. Perubahan dan alasannya:
- Kunci publik owner yang dibutuhkan worker dipindah ke ADR-0099. Worker dan `admit()` hanya
  butuh kunci publik. Dokumen ini hanya membahas kunci privat owner (penerbitan sertifikat,
  jalur B) dan penanda tangan segel.
- Klaim vendor yang tidak diperiksa dihapus atau ditandai belum terverifikasi: latensi, biaya per
  permintaan, FIPS, dan dukungan Ed25519 pada keystore perangkat, Vault, dan HSM.
- Rekomendasi "arsip WORM 5 tahun" dihapus karena tidak punya dasar. Rujukan "UU KUP" ditandai
  belum dikonfirmasi.
- Ditambahkan temuan kata "digest" di SAD 4.4 (lihat Butir 2).

## Tingkat bukti
D = dibaca di dokumentasi resmi vendor pada 2026-11-25. U = diuji langsung. B = belum
diverifikasi. Tidak ada klaim vendor di bawah yang berstatus U.

## Konteks
Tiga `TODO(spec)` Bagian 14 SAD v0.4.4 bergantung pada keputusan non-teknis (vendor, hukum).
Port `TrustedOwnerKeys` dan `SealSigner` sudah ada (ADR-0076). Yang belum ada adalah
implementasi produksinya.

Fakta SAD yang membatasi pilihan:
- Tanda tangan sertifikat dan segel adalah Ed25519 (SAD 4.7, 4.4) dan diverifikasi mode ketat
  (SAD 4.9). Penanda tangan wajib menghasilkan Ed25519 murni (RFC 8032), bukan Ed25519ph.
- Pesan segel paling besar 147 byte: 20 byte prefix `ATAGO_ADMIT_SEAL_V1:`, string keputusan
  (paling panjang `PENDING_CAUSAL`, 14 byte), satu titik dua, tiga UUID, dan dua hash.
  Batas ukuran pesan tiap vendor belum dicek (B).
- Privat segel tidak boleh ada di env, disk, atau memori jangka panjang worker (SAD 4.4).

## Butir 1: Kunci privat owner (penerbitan sertifikat, jalur B)
Kunci publiknya masuk ke worker lewat ADR-0099. Dokumen ini hanya soal tempat kunci privat.

| Opsi | Kelebihan | Kekurangan | Bukti |
|---|---|---|---|
| Cloud KMS dengan kunci Ed25519 | Kunci tidak diekspor; tanpa infrastruktur sendiri | Kunci di vendor; butuh jaringan; ketergantungan vendor | AWS KMS dan Google Cloud KMS mendukung Ed25519 murni (D). Azure Key Vault belum diperiksa (B). |
| HSM on-prem | Kunci tidak keluar perangkat | Biaya, backup, operasional | Dukungan Ed25519 per produk belum diperiksa (B) |
| Keystore perangkat owner (Android Keystore, iOS Keychain, TPM 2.0) | Sudah ada di perangkat pemilik | Bergantung perangkat; sulit diotomasi | Dukungan Ed25519 belum diperiksa dan perlu dicek lebih dulu, karena tidak semua keystore perangkat mendukung kurva ini (B) |
| HashiCorp Vault | Dikelola sendiri | Operasional rumit, butuh auto-unseal | Dukungan Ed25519 belum diperiksa (B) |

Yang wajib diputuskan pemilik: tempat penyimpanan, kebijakan rotasi, dan siapa yang menjalankan
rotasi. Opsi keystore perangkat tidak boleh dipilih sebelum dukungan Ed25519-nya diverifikasi.

## Butir 2: Penanda tangan segel produksi
Syarat yang wajib dipenuhi vendor:
1. Ed25519 murni atas pesan mentah (bukan digest, bukan Ed25519ph).
2. Batas ukuran pesan di atas 147 byte (B).
3. Log audit per operasi sign (B).
4. Throughput dan latensi cukup untuk satu segel per event (B, belum diukur).

| Opsi | Hasil verifikasi |
|---|---|
| AWS KMS | Mendukung Ed25519 sejak 7 November 2025. Algoritma yang cocok: `ED25519_SHA_512` dengan `MessageType:RAW`. `ED25519_PH_SHA_512` tidak boleh dipakai karena menghasilkan tanda tangan Ed25519ph (D). |
| Google Cloud KMS | `EC_SIGN_ED25519`, mode PureEdDSA, masukan data mentah (D). |
| Azure Key Vault, HSM on-prem, Vault transit | Belum diperiksa (B). |
| Kunci privat di memori worker | Melanggar SAD 4.4. Hanya untuk uji, dilarang produksi. |

Temuan SAD yang perlu diputuskan pemilik (`TODO(spec)`): SAD 4.4 menulis "Worker mengirim digest
ke KMS/HSM" dan Bagian 2 menulis "meminta KMS menandatangani digest". Padahal Postgres
memverifikasi tanda tangan atas preimage segel utuh, dan Ed25519 murni menandatangani pesan,
bukan digest. Bila "digest" berarti hash dari preimage, tanda tangan tidak akan lolos
verifikasi di Postgres. Pembacaan yang konsisten dengan SAD 4.4 bagian verifikasi: yang dikirim
ke KMS adalah preimage utuh. Kata "digest" perlu diluruskan di revisi SAD berikutnya.

Yang wajib diputuskan pemilik: vendor, setelah butir B di atas dicek untuk vendor pilihan.

## Butir 3: Retensi log kode tolak
`WriterRejectLog` adalah log aplikasi (`std::io::Write`, ADR-0088). Isinya hanya `tenant_id`,
`event_id`, dan kode tolak.

| Opsi | Kelebihan | Kekurangan |
|---|---|---|
| Berkas lokal dengan rotasi dan arsip tak-terhapus (object storage dengan penguncian retensi) | Sederhana; `WriterRejectLog` sudah ada | Butuh bucket terkunci |
| Tabel database `reject_log` | Dapat di-query; cocok untuk `atago-auditor` | Mengubah skema; tidak bisa tak-terhapus |
| Sistem log terpusat | Query dan alarm langsung | Operasional tambahan; tidak tak-terhapus |

Yang wajib ditetapkan sebelum memilih:
1. Kewajiban hukum retensi dokumen transaksi di Indonesia. Belum dikonfirmasi. Konsultan
   hukum atau pajak perlu menjawab, termasuk apakah log kode tolak termasuk dokumen yang wajib
   disimpan. ADR ini tidak menyebut angka tahun.
2. Apakah log memuat data pribadi. Isi yang direncanakan tidak memuat data pribadi.
3. Apakah auditor eksternal butuh bukti keutuhan log (misalnya checksum berantai).

Yang wajib diputuskan pemilik: opsi penyimpanan, durasi retensi, dan format audit.

## Konsekuensi
- Tidak ada perubahan kode, skema, atau kontrak byte.
- Butir 2 memblokir biner worker produksi. Biner worker dengan kunci uji tidak diblokir, dan
  harus bertanda jelas bukan untuk produksi (ADR sendiri).
- Butir 3 memblokir konfigurasi `WriterRejectLog` produksi.
- Ketiga butir independen dan dapat diputuskan terpisah.

## Keputusan yang diminta dari pemilik
1. Tempat kunci privat owner dan kebijakan rotasi (Butir 1).
2. Vendor penanda tangan segel (Butir 2), setelah butir B vendor pilihan dicek.
3. Penyimpanan, durasi, dan format audit log (Butir 3), setelah konfirmasi hukum.

## TODO(spec) yang tetap terbuka
- Vendor penanda tangan segel dan kebijakan rotasi kunci owner.
- Arti kata "digest" pada SAD 4.4 dan Bagian 2 (lihat Butir 2).
- Durasi retensi log audit.
- Format konfigurasi biner worker (ADR biner worker).
