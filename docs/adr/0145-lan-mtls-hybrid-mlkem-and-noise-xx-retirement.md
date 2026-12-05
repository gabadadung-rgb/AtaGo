# ADR-0145: Hybrid ML-KEM `X25519MLKEM768` untuk mTLS LAN dan Penutupan Opsi `Noise_XX`

- **Status:** Diterima
- **Tanggal:** 2026-12-05
- **Terkait:** `ADR-0142` (titik keputusan `Noise_XX`), `ADR-0144` (kontrak transpor Tahap B4), `docs/SAD-v0.4.7.md` Bagian 2.1 dan 4.11, `docs/rfc/lan-p2p-bounded-hlc-contract.md`, RFC 9808, FIPS 203, FIPS 204.

## 1. Konteks

`ADR-0144` (B4.3) sudah menutup profil sertifikat, OID identitas, dan binding sesi terhadap roster. Keaslian data jangka panjang sudah post-quantum lewat tanda tangan ganda `Ed25519 + ML-DSA-65` (FIPS 204) di lapisan amplop. Yang belum post-quantum adalah **kerahasiaan transpor**: sesi mTLS 1.3 LAN memakai `X25519` murni sehingga rekaman handshake lama dapat dibuka di masa depan oleh komputer kuantum (*harvest-now-decrypt-later*).

Fakta lingkungan pada tanggal keputusan ini:

- OpenSSL yang dipakai workspace (3.5.5) menyediakan grup hybrid `X25519MLKEM768` (RFC 9808) di *default provider*, tanpa build khusus.
- Krate `openssl 0.10.82` menyediakan `SslContextBuilder::set_groups_list`.
- Kedua ujung sesi LAN adalah perangkat lunak proyek sendiri (`atago-agent` ↔ `atago-agent`), sehingga grup hybrid dapat diwajibkan *fail-closed* tanpa risiko interoperabilitas dengan pihak ketiga.
- SAD Bagian 2.1 membolehkan mTLS 1.3 **atau** `Noise_XX` untuk LAN toko. `ADR-0142` butir 2 menunda keputusan `Noise_XX` ke awal Tahap C dengan syarat persetujuan pemilik **dan** percobaan `snow` lolos `cargo-deny`.
- Payload yang sama juga mengalir pada jalur klien ↔ server (permukaan perekaman lebih besar di sana); SAD Bagian 2.1 menyatakan jalur server "siap hybrid post-quantum `X25519MLKEM768` bila didukung *edge*".

## 2. Keputusan

1. **Grup hybrid wajib di LAN.** Seluruh sesi mTLS 1.3 LAN hanya mengizinkan grup `X25519MLKEM768`: `set_groups_list("X25519MLKEM768")` pada *acceptor* dan *connector*. Tidak ada fallback ke `X25519` murni. Karena krate `openssl 0.10.82` tidak mengekspos grup hasil negosiasi dan crate melarang `unsafe`, kebijakan ini ditegakkan dengan daftar grup eksklusif serta uji integrasi: peer yang hanya menawarkan `X25519` harus gagal, sementara sesi hybrid harus berhasil.
2. **Versi minimum OpenSSL 3.5** pada seluruh target LAN (ML-KEM ada di *default provider*). Jika grup hybrid tidak tersedia, konfigurasi TLS atau handshake gagal tertutup; tidak ada downgrade ke `X25519` murni. Dukungan pada perangkat keras nyata tetap menjadi batas bukti.
3. **`Noise_XX` ditutup.** Titik keputusan `ADR-0142` butir 2 ditutup: Fase 12A memakai mTLS 1.3 + hybrid saja dan adaptor `Noise_XX` tidak dibangun. Opsi ini hanya dapat dibuka kembali lewat ADR baru dengan kebutuhan konkret (misalnya penghematan jejak perangkat tertentu).
4. **Jalur klien ↔ server** menambahkan `X25519MLKEM768` pada daftar grup klien secara oportunistik (negosiasi jatuh ke `X25519` bila *edge* belum mendukung, sesuai SAD Bagian 2.1). Penegakan pada jalur itu adalah irisan tersendiri di luar B4.
5. **Batas keputusan.** Hybrid melindungi kerahasiaan sesi saja. Autentikasi tetap sertifikat `Ed25519` (plus SPKI *pinning* pada jalur server); sertifikat `ML-DSA` adalah ADR tersendiri bila kelak diperlukan. Model trust *roster-first* `ADR-0144`, allowlist cipher `STRICT_TLS13_CIPHERSUITES`, `atago_core::admit()`, kontrak byte, dan skema PostgreSQL tidak berubah.

## 3. Alternatif yang Ditolak

- **ML-KEM murni tanpa `X25519`:** bila ML-KEM kelak terbukti lemah secara klasik, sesi menjadi terang. Hybrid menutup kedua dunia: `X25519` melindungi dari kelemahan klasik hari ini, ML-KEM melindungi dari komputer kuantum masa depan.
- **Menunda post-quantum sampai CRQC nyata:** rekaman hari ini dapat disimpan perekam; menunggu sama artinya membiarkan *harvest-now-decrypt-later*. Biaya hybrid kecil sehingga penundaan tidak sebanding.
- **`Noise_XX` sebagai transpor kedua:** setara keamanan dengan mTLS 1.3, tetapi butuh pustaka `snow` baru, risiko `cargo-deny`, dan desain pengikatan kunci Noise ke identitas perangkat — tidak sebanding dengan manfaatnya.
- **Sertifikat `ML-DSA` sekarang:** pekerjaan besar pada seluruh rantai sertifikat dan keystore platform, sementara CRQC belum ada dan SPKI *pinning* + binding roster masih efektif hari ini. Ditunda, bukan ditolak permanen.

## 4. Konsekuensi

- Handshake LAN bertambah sekitar 1 KB (ciphertext ML-KEM-768); pada jaringan LAN biaya ini tidak berarti.
- Syarat versi OpenSSL minimum 3.5 masuk kontrak build target Android, iOS, Desktop, dan `atago-agent`.
- Irisan B4.4 memuat tiga penegakan negosiasi: TLS ≤1.2 ditolak, cipher di luar allowlist ditolak, dan grup wajib hybrid (uji integrasi memakai server yang hanya menawarkan `X25519` murni → handshake wajib gagal; hybrid → lolos).
- Karena `openssl 0.10.82` tidak mengekspos `SSL_get_negotiated_group` dan `atago-client-engine` melarang `unsafe`, daftar grup LAN produksi adalah `X25519MLKEM768` saja (bukan `X25519MLKEM768:X25519`). Daftar dua-nilai tetap pada jalur klien ↔ server yang oportunistik.
- Tidak ada dependensi baru; 13 gerbang `scripts/gates.sh` tidak berubah.
- `ADR-0142` butir 2 ditandai tersupersesi oleh ADR ini; `ADR-0144` Bagian 2.2 diperbarui dengan syarat grup.

## 5. Bukti

- `openssl version` pada lingkungan: `OpenSSL 3.5.5`; `openssl list -kem-algorithms` memuat `X25519MLKEM768 @ default` (juga `ML-KEM-512/768/1024`, `X448MLKEM1024`, dan `SecP*MLKEM*`).
- RFC 9808 menstandarkan pemakaian ML-KEM pada TLS 1.3; ML-KEM-768 adalah FIPS 203, sejajar ML-DSA-65 (FIPS 204) yang sudah dipakai untuk tanda tangan data.
- Krate `openssl 0.10.82` menyediakan `SslContextBuilder::set_groups_list` (sumber di registry lokal) dan tidak mengekspos `SSL_get_negotiated_group`.
- B4.4: `LAN_TLS13_GROUPS` pada `build_lan_tls_acceptor`/`build_lan_tls_connector`; `OPPORTUNISTIC_TLS13_GROUPS` pada `build_strict_tls13_connector` dan `build_ssl_acceptor_with_mtls`; uji di `tests/lan_transport.rs`.
- SAD v0.4.7 Bagian 2.1 dan 4.11 sudah menyebut `X25519MLKEM768` untuk jalur server dan `ML-DSA-65` untuk otentikasi data.

## 6. Batas Bukti

ADR ini menetapkan keputusan tanpa menjamin:

- verifikasi handshake hybrid pada perangkat keras nyata (Android/iOS/Desktop/agent);
- dukungan grup hybrid oleh *edge* pihak ketiga pada jalur klien ↔ server;
- ketahanan ML-KEM terhadap kriptanalisis masa depan (standar NIST dianggap cukup sampai bukti sebaliknya).
