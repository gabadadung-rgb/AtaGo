# ADR-0098: Opsi terbuka untuk sumber kunci owner, penanda tangan segel, dan retensi log audit

**Status:** Diusulkan (2026-11-25). **Menunggu keputusan pemilik** — tiga butir di bawah
tidak dapat ditetapkan tanpa konteks infrastruktur (vendor KMS/HSM) dan konteks hukum
(kewajiban retensi). Dokumen ini **tidak** memutuskan; ia menyajikan opsi, konsekuensi, dan
rekomendasi.
**Konteks:** SAD v0.4.4 Bagian 4.4, 4.7, 6, 8.1, 14.
**Terkait:** ADR-0034, ADR-0035, ADR-0076, ADR-0088, ADR-0093, ADR-0095, ADR-0097.

## Konteks
Tiga `TODO(spec)` Bagian 14 SAD v0.4.4 tidak dapat diputuskan di dalam sesi kode karena
bergantung pada keputusan non-teknis:
1. **Sumber kunci owner produksi.** Port `TrustedOwnerKeys` sudah ada (ADR-0076); yang belum
   adalah tempat penyimpanan kunci privat owner dan kebijakan rotasi.
2. **Penanda tangan segel produksi.** `SealSigner` sudah ada (ADR-0076); implementasi
   produksi (KMS/HSM) belum dipilih. SAD 4.4 melarang kunci privat segel di env, disk, atau
   memori jangka panjang worker.
3. **Retensi log kode tolak.** `WriterRejectLog` adalah log aplikasi (`std::io::Write`,
   ADR-0088); tempat penyimpanan dan durasi retensi belum ditentukan. SAD Bagian 14 mencatat
   ini sebagai `TODO(spec)`.

Dokumen ini tidak mengubah kode, skema, atau kontrak byte apa pun.

## Butir 1 — Sumber kunci owner produksi

| Opsi | Kelebihan | Kekurangan | Cocok untuk |
|---|---|---|---|
| HSM on-prem (YubiHSM 2, Nitrokey HSM, atau appliance FIPS 140-3) | Kunci tidak pernah keluar perangkat; audit fisik | Biaya modal; butuh backup HSM; latensi per operasi | Satu lokasi owner |
| Cloud KMS dengan kunci asimetris Ed25519 (AWS KMS, GCP KMS, Azure Key Vault) | Tanpa infrastruktur; SLA ketersediaan; rotasi terkelola | Kunci disimpan vendor; ketergantungan jaringan; vendor lock-in; **dukungan Ed25519 harus diverifikasi** | Deployment awal tanpa ops on-prem |
| Keystore perangkat owner (Android Keystore, iOS Keychain, TPM 2.0) | Sudah tersedia di perangkat pemilik | Bergantung pada perangkat; sulit otomasi | Pemilik tunggal di UMKM |
| HashiCorp Vault dengan auto-unseal KMS cloud | Self-hosted; kontrol penuh; transit engine | Operasional kompleks; butuh auto-unseal | Jaringan dengan tim ops |

**Rekomendasi:** untuk v0.4.4 (UMKM), **keystore perangkat owner** (Android Keystore / iOS
Keychain / TPM) atau **cloud KMS dengan kunci asimetris**. HSM on-prem ditunda sampai ada
kebutuhan audit formal.

**Yang wajib diputuskan pemilik:** pilihan penyimpanan, kebijakan rotasi (mis. setiap 12
bulan), dan siapa yang menjalankan operasi rotasi.

## Butir 2 — Penanda tangan segel produksi

| Opsi | Kelebihan | Kekurangan | Cocok untuk |
|---|---|---|---|
| Cloud KMS dengan operasi Ed25519 Sign (preimage utuh, bukan digest) | Kunci tidak pernah keluar; FIPS 140-2/140-3; audit | Latensi ~10–50 ms per segel; biaya per permintaan; **dukungan Ed25519 belum merata antar vendor** | Produksi skala menengah ke atas |
| HSM on-prem dengan PKCS#11 Ed25519 | Kunci on-prem; tidak ada biaya per permintaan | Butuh ops; throughput terbatas per perangkat | Produksi dengan volume tinggi |
| HashiCorp Vault transit engine Ed25519 | Self-hosted; kontrol penuh | Butuh auto-unseal; throughput terbatas | Bila opsi 1 = Vault |
| Kunci privat Ed25519 di memori proses worker | Sederhana; cepat | **Melanggar SAD 4.4** ("privat segel tidak ada di env, disk, atau memori jangka panjang worker") | **Hanya pengujian; dilarang produksi** |

**Yang wajib diverifikasi vendor sebelum komitmen:**
1. Dukungan **Ed25519 sign atas preimage utuh** (bukan digest), sesuai SAD 4.4.
2. Mode **deterministik** Ed25519 (RFC 8032) atau penerimaan RNG dari klien.
3. Audit log per operasi sign.
4. FIPS 140-2/140-3 atau setara (kebutuhan audit).

**Rekomendasi:** verifikasi dukungan Ed25519 pada AWS KMS dan GCP KMS lebih dulu; jika tidak
tersedia, **HashiCorp Vault transit** sebagai fallback self-hosted. HSM fisik ditunda sampai
ada kebutuhan audit formal.

**Yang wajib diputuskan pemilik:** vendor KMS/HSM, setelah verifikasi dukungan Ed25519.

## Butir 3 — Retensi log kode tolak

| Opsi | Kelebihan | Kekurangan | Cocok untuk |
|---|---|---|---|
| Log aplikasi ke berkas + rotasi 30 hari + arsip WORM (S3 Object Lock, GCS Retention) | Sederhana; `WriterRejectLog` sudah ada; WORM untuk audit | Butuh bucket WORM; biaya penyimpanan | Produksi awal |
| Tabel database `reject_log` di samping `sync_inbox`, retensi 10 tahun | Query-able; integrasi `atago-auditor` | Mengubah skema; tidak bisa WORM | Auditor internal |
| Log ke sistem terpusat (Loki, OpenSearch) dengan retensi 1 tahun | Query real-time; integrasi alert | Butuh ops tambahan; tidak WORM | Jaringan distribusi |

**Yang wajib ditetapkan sebelum pilihan:**
1. **Kewajiban hukum Indonesia:** retensi minimum dokumen transaksi ritel (UU KUP; perlu
   konfirmasi konsultan pajak/hukum).
2. **PDP:** apakah log memuat data pribadi? Saat ini tidak (hanya `tenant_id`, `event_id`,
   `code`), jadi tidak termasuk data pribadi.
3. **Format audit:** apakah auditor eksternal memerlukan checksum berantai (Merkle)?

**Rekomendasi:** mulai dengan **berkas lokal + rotasi 30 hari + arsip WORM 5 tahun**. Setelah
kewajiban retensi hukum dipastikan, naikkan retensi arsip ke angka yang sesuai. Skema tabel
`reject_log` ditunda sampai `atago-auditor` resmi dibuat.

**Yang wajib diputuskan pemilik:** opsi penyimpanan, durasi retensi, dan format audit.

## Konsekuensi
- Tidak ada perubahan kode, skema, atau kontrak byte.
- Pilihan vendor KMS/HSM (butir 2) memblokir pembuatan biner worker produksi.
- Pilihan retensi log (butir 3) memblokir konfigurasi `WriterRejectLog` produksi.
- Butir 1, 2, dan 3 independen; masing-masing dapat diputuskan terpisah.
- Butir 3 membutuhkan konsultan hukum/pajak sebelum dapat diputuskan.

## Keputusan yang diminta dari pemilik
1. Pilihan sumber kunci owner produksi (Butir 1).
2. Pilihan penanda tangan segel produksi (Butir 2), setelah verifikasi dukungan Ed25519 vendor.
3. Kebijakan retensi log audit (Butir 3), setelah konfirmasi kewajiban hukum.

## TODO(spec) yang tetap terbuka
- Vendor KMS/HSM (Butir 2) — ditunda sampai keputusan pemilik.
- Kebijakan rotasi kunci owner (Butir 1) — ditunda sampai keputusan pemilik.
- Durasi retensi log audit (Butir 3) — ditunda sampai konfirmasi kewajiban hukum.
- Format konfigurasi biner worker (file vs env vs secrets manager) — ditunda ke ADR saat
  biner worker dibuat.
