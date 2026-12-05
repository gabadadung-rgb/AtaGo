# ADR-0148: Adaptor Kunci TLS LAN Berbasis Perangkat Keras (Ditunda, Tidak Memblokir Penutupan Fase 12A)

- **Status:** Ditunda (pekerjaan terlacak, bukan keputusan desain final)
- **Tanggal:** 2026-12-06
- **Terkait:** `ADR-0144` (2.3.4), `ADR-0145`, `ADR-0147`, `ROADMAP.md` (Fase 12A)

## 1. Konteks

`ADR-0144` 2.3.4 menetapkan port `LanDeviceTlsKeyPort` dengan metode `build_tls_pkey() -> PKey<Private>`, dan menyebut adaptor `SoftwareEd25519LanTlsKey` (seed `Zeroizing` di RAM) untuk uji dan mode desktop software. Adaptor perangkat keras (OS keystore, TPM, CNG, Secure Enclave) dinyatakan sebagai tanggung jawab HAL per platform.

Kunci yang tidak dapat diekspor tidak dapat dikembalikan sebagai `PKey<Private>` mentah. Karena itu kontrak yang ada hanya bisa dipenuhi adaptor software. Selain itu, sertifikat LAN wajib memakai kunci publik Ed25519 yang sama dengan kunci perangkat di roster (`ADR-0144` 2.3.1); pada platform yang kunci perangkatnya tidak dapat diekspor, kunci itu tidak dapat disalin ke adaptor TLS software tanpa mengubah model keamanannya.

Pekerjaan ini membutuhkan perangkat nyata dan HAL per platform, yang tidak dapat dibuktikan dari repositori ini. Menahan penutupan Fase 12A menunggu pekerjaan itu akan memblokir B4.8b, Fase 12B, dan seterusnya tanpa manfaat keamanan tambahan, karena model kepercayaan LAN bertumpu pada roster, bukan pada tempat kunci disimpan.

## 2. Keputusan

1. **Fase 12A ditutup dengan adaptor software saja** (`SoftwareEd25519LanTlsKey`) untuk mode desktop dan `atago-agent` software, beserta seluruh bukti uji di repositori. Ketiadaan adaptor perangkat keras dicatat sebagai batas bukti, bukan syarat penutupan (keputusan pemilik).
2. **Adaptor perangkat keras menjadi pekerjaan terlacak tersendiri**, per platform (Android Keystore, iOS Secure Enclave, TPM/CNG), dan wajib didahului ADR sendiri sebelum implementasi.
3. **Bentuk kontrak pengganti belum diputuskan** (`TODO(spec)`). Opsi yang perlu dievaluasi, bukan klaim: (a) port berbasis callback tanda tangan yang tidak mengembalikan `PKey<Private>`; (b) pembungkus kunci platform sebagai provider OpenSSL; (c) jalur TLS native platform. Setiap opsi wajib mempertahankan: kunci publik sertifikat sama dengan kunci perangkat di roster, tanpa ekspor PEM, dan grup hybrid `X25519MLKEM768` wajib (`ADR-0145`).
4. **Kontrak `LanDeviceTlsKeyPort` yang ada tidak diubah** pada irisan ini.

## 3. Alternatif yang Ditolak

- **Menahan penutupan 12A sampai adaptor perangkat keras ada:** memblokir pekerjaan lain tanpa manfaat keamanan, karena jangkar kepercayaan adalah roster.
- **Mengekspor kunci perangkat keras ke PEM agar cocok dengan kontrak:** bertentangan dengan `ADR-0144` 2.3.4 dan 2.3.1.
- **Mengubah kontrak port sekarang tanpa perangkat uji:** keputusan desain tanpa bukti nyata; berisiko salah dan harus dibongkar ulang.

## 4. Konsekuensi

- Pada platform yang kunci perangkatnya tidak dapat diekspor, perangkat tidak dapat ikut sinkronisasi LAN sampai adaptor perangkat kerasnya ada. Sinkronisasi lewat server (Jalur A) dan penjualan offline lokal tidak terpengaruh.
- Mode software menyimpan seed di RAM (`Zeroizing`) selama proses hidup; ini risiko yang diterima untuk 12A dan hanya berlaku untuk mode yang secara eksplisit memakainya.
- Bukti perangkat keras nyata (Android/iOS/Desktop/agent) tetap belum ada dan tidak diklaim.

## 5. Bukti

- Pembacaan `ADR-0144` 2.3.1, 2.3.4, dan 2.5 serta `ADR-0145`.
- Adaptor software teruji lewat tes `lan_bucket_sync_engine` dan `lan_transport` yang memakai kunci software.

## 6. Batas Bukti

- Tidak ada adaptor, tes, atau perangkat keras nyata untuk Keystore, TPM, CNG, atau Secure Enclave.
- Kelayakan opsi (a), (b), dan (c) belum dievaluasi.
- Kriteria pembukaan kembali: ada perangkat uji per platform, dan ADR pengganti kontrak telah diterima pemilik.
