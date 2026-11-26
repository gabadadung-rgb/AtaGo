# ADR-0103: Fondasi TLS terpadu (`verify-full` PostgreSQL dan `https://` OpenBao Transit)

**Status:** Diusulkan (2026-11-26). Menunggu persetujuan pemilik. Bagian dari Irisan 6G-5b.
**Konteks:** SAD v0.4.4 Bagian 4.4, 13, 14; CLAUDE.md Bagian 5.5.
**Terkait:** ADR-0046, ADR-0077, ADR-0098, ADR-0100, ADR-0101, ADR-0102.

## Konteks
Biner worker `atago-admit` saat ini hanya aman dijalankan satu mesin dengan PostgreSQL dan
OpenBao: sambungan database memakai `postgres::NoTls` (ADR-0101) dan klien OpenBao hanya menerima
`http://` ke loopback (ADR-0102). Sebelum worker dipisah dari host database atau OpenBao,
kedua jalur wajib memakai TLS dengan verifikasi rantai sertifikat dan nama host, dan gagal
tertutup bila verifikasi tidak lengkap.

## Keputusan
1. **Dua irisan terpisah** agar bila ada yang gagal, penyebabnya jelas:
   - **6G-5b-1:** PostgreSQL `verify-full`.
   - **6G-5b-2:** `https://` untuk OpenBao Transit, memakai modul TLS yang sama.
2. **Fondasi TLS:** `openssl` dan `postgres-openssl` hanya pada `crates/atago-admit`, tidak pada
   `atago-core`. Memakai OpenSSL sistem (build dan host produksi memerlukan pustaka OpenSSL).
3. **Mode TLS PostgreSQL (`--db-ssl-mode`, `--db-ssl-root-cert`):**
   - Nilai sah hanya `disable` (bawaan) dan `verify-full`. `prefer`, `require`, `verify-ca`, dan
     nilai lain ditolak saat penguraian (kode keluar 2).
   - `verify-full` wajib disertai `--db-ssl-root-cert`; berkas itu diisi CA root yang dipercaya.
     `--db-ssl-root-cert` tanpa `verify-full` ditolak.
   - `verify-full` dengan `--db-host` berupa soket Unix (diawali `/`) ditolak saat mulai, karena
     TLS tidak berlaku pada soket.
   - `disable` hanya boleh bila `--db-host` adalah soket Unix, `127.0.0.1`, `::1`, atau
     `localhost`. Host lain ditolak saat mulai (kode keluar 2), agar kata sandi tidak terkirim
     tanpa enkripsi karena salah konfigurasi.
4. **OpenBao `https://` (dikerjakan di 6G-5b-2):** `https://` hanya diterima bersama
   `--openbao-ca-cert`; `--openbao-ca-cert` dengan `http://` ditolak; `http://` ke host selain
   loopback tetap ditolak. Rincian ditetapkan di Tahap 1 irisan itu.
5. **Perubahan gerbang rantai pasok (dicatat di sini karena `scripts/check_deny.sh` diubah):**
   crate `openssl` dan turunannya berlisensi `Apache-2.0` tunggal. Satu baris `"Apache-2.0"`
   ditambahkan ke `ALLOWED_EXPRESSIONS` di `scripts/check_deny.sh`. `deny.toml` dan
   `scripts/test_check_deny.sh` tidak berubah (`Apache-2.0` sudah ada di daftar `allow`).
   Paket baru di `Cargo.lock`: `openssl`, `openssl-sys`, `openssl-macros`, `foreign-types`,
   `foreign-types-shared`, `postgres-openssl`, `tokio-openssl`.

## Bukti yang disyaratkan sebelum irisan dinyatakan selesai (status U)
- Uji terhadap kluster PostgreSQL sementara ber-TLS: sambungan sah berhasil; CA salah, nama host
  tidak cocok, dan sertifikat kedaluwarsa masing-masing ditolak.
- Mutasi manual: verifikasi rantai dimatikan dan pencocokan nama host dimatikan harus
  menggagalkan setidaknya satu uji.
- 13 gerbang `scripts/gates.sh` hijau dan `Cargo.lock` hanya berubah sesuai butir 5.

## Bukti (Irisan 6G-5b-1, dijalankan pemilik di WSL, 2026-11-26)
Tingkat: **T** terbukti di mesin pengembang; **B** belum terbukti.

| Hal | Tingkat | Catatan |
|---|---|---|
| `scripts/test_postgres_tls.sh`: 4 uji `db_tls` lulus | T | Fase 1 (sertifikat sah): host cocok + CA benar berhasil; CA salah ditolak; `127.0.0.1` yang tidak ada di sertifikat ditolak. Fase 2 (sertifikat sama kunci dan CA, `-days 0`, lalu `pg_ctl reload`): sertifikat kedaluwarsa ditolak dan galat menyebut `expired`. |
| Uji kedaluwarsa bisa merah | T | Ditulis lebih dulu dan gagal ("seharusnya ditolak") terhadap sertifikat yang masih sah, baru hijau setelah skrip menukar sertifikat. Skrip berhenti bila sertifikat pengganti ternyata tidak kedaluwarsa atau reload tidak tercatat di log PostgreSQL. |
| `scripts/mut6g5b1.sh`: M1, M2, M3 terbunuh | T | M1 (`SslVerifyMode::NONE`) dibunuh `a_wrong_ca_is_refused` dan `a_host_name_not_in_the_certificate_is_refused`. M2 (verifikasi nama host dimatikan) dibunuh `a_host_name_not_in_the_certificate_is_refused`. M3 (`X509VerifyFlags::NO_CHECK_TIME`, rantai tetap diverifikasi) hanya dibunuh `an_expired_server_certificate_is_refused`. Kontrol kode asli hijau, berkas dipulihkan (`cmp` terhadap salinan). |
| `scripts/gates.sh` | T | 13/13 LULUS, `OK gates`, termasuk `deny` (`advisories ok, bans ok, licenses ok, sources ok`). |
| `scripts/test_db_worker.sh` | T | `WORKER DATABASE TEST PASSED`: tidak ada regresi pada jalur soket Unix dan `127.0.0.1`. |
| `scripts/check_exec_modes.sh` | T | OK (47 skrip) setelah `scripts/test_openbao_seal.sh` diperbaiki ke 100755 (commit terpisah `b490cb2`). |
| Verifikasi nama host oleh `postgres-openssl` | T untuk perilaku, B untuk penyebab | Terbukti lewat M2 dan uji nama host. Tidak diperiksa di sumber crate bagaimana callback nama host dipasang. |
| Kesesuaian dengan OpenSSL produksi | B | Hanya diuji dengan OpenSSL 3.5.5 di WSL pengembang. |

## Keputusan Irisan 6G-5b-2 (OpenBao `https://`, 2026-11-26)
Melengkapi butir 4. Keputusan pemilik: `https://` boleh ke host non-loopback asalkan `--openbao-ca-cert` ada.
1. `LocalOpenBaoEndpoint` diganti nama menjadi `OpenBaoEndpoint` dan memuat `scheme`, `connect_target`, `host_header`, serta `tls_server_name` (host tanpa port dan tanpa tanda kurung IPv6, dipakai untuk pencocokan nama pada sertifikat).
2. `parse_openbao_url`: skema selain `http` dan `https` menjadi `InvalidEndpointUrl`. Port bawaan `https` adalah 443. Host hanya huruf, angka, titik, tanda hubung, atau literal `[::1]`. Authority yang memuat `@`, `?`, `#`, atau `=` ditolak. `http://` ke host non-loopback tetap ditolak.
3. Aturan CA: `https://` wajib `--openbao-ca-cert`; `http://` dengan CA ditolak; flag itu tanpa `--openbao-url` ditolak; digabung `--test-seal-key-file` menjadi `ConflictingSealSigners`. Galat `OpenBaoInitError::Tls(TlsConfigError)` berakhir di kode keluar 2 sebelum database disentuh.
4. `TlsTransitTransport` membangun `SslConnector` sekali saat mulai (gagal tertutup bila berkas CA tidak bisa dipakai). Token ditulis hanya setelah handshake lolos. Kegagalan handshake menjadi `TransitTransportError::TlsHandshakeFailed` tanpa detail OpenSSL. `TcpTransitTransport` menolak endpoint `https://` sebelum menyambung.
5. Batas waktu baca dan tulis dipasang pada soket SEBELUM handshake, dan galatnya tidak lagi diabaikan.
6. Modul baru `http_response.rs` (dipindah dari `openbao_seal_signer.rs` agar berkas tidak melewati ~550 baris dan agar parsernya dapat diuji dari `tests/`; ini penyimpangan kecil dari rencana Tahap 1). Aturan HTTP diperketat: tanpa chunked wajib tepat satu `Content-Length` angka murni dan panjang isi harus sama persis; `Content-Length` bersama `Transfer-Encoding` ditolak; encoding selain `chunked` ditolak; chunked wajib berakhir tepat dengan `0\r\n\r\n` tanpa trailer atau sisa; ukuran chunk hanya heksadesimal. Aturan ini berlaku juga untuk jalur `http://` loopback lama.
7. Alasan butir 6: pada crate `openssl` 0.10.82 (`src/ssl/mod.rs`, sekitar baris 3790) galat `SYSCALL` tanpa `io_error` dipetakan menjadi `Ok(0)`, yaitu akhir aliran yang normal. Respons terpotong tidak terdeteksi oleh TLS, sehingga kelengkapan dijaga di tingkat HTTP.
8. Uji lama yang SENGAJA berubah (perubahan kontrak): `openbao_signer_pure.rs`, uji `validates_loopback_urls_and_rejects_remote_http` (sebelumnya `..._or_https_in_6g5a`): baris yang mengharapkan `https://127.0.0.1` ditolak dihapus, nama tipe dan argumen `None` mengikuti perubahan. Tidak ada uji lain yang diubah demi kode.
9. Pemecahan `load_openbao_config` menjadi `is_valid_identifier` dan `read_token_line` (tanpa perubahan perilaku; urutan pemeriksaan tetap).

## Bukti (Irisan 6G-5b-2, dijalankan pemilik di WSL, 2026-11-26)
Tingkat: **T** terbukti di mesin pengembang; **B** belum terbukti.

| Hal | Tingkat | Catatan |
|---|---|---|
| Uji murni | T | `http_response_pure` 11, `openbao_url_pure` 8, `openbao_tls_pure` 5, `cli_openbao_ca_pure` 4, `openbao_scheme_guard_pure` 2 (baru); `openbao_signer_pure` 6 dan `cli_tls_args_pure` 10 tetap hijau. |
| `cargo clippy --all-targets --features foundation-ed25519 -- -D warnings` | T | 0 peringatan. |
| `scripts/test_openbao_seal.sh` (jalur `http://` loopback, OpenBao asli) | T | 2 uji lulus, audit log memuat `transit/sign`. Regresi setelah parser HTTP diperketat. |
| `scripts/test_db_worker.sh` | T | `WORKER DATABASE TEST PASSED`. |
| `scripts/test_openbao_tls.sh`: 4 uji `openbao_tls_live` lulus | T | Server OpenBao v2.7.3 non-dev ber-TLS. Sah berhasil (baris audit `transit/sign` bertambah). CA salah, `127.0.0.1` yang tidak ada di SAN, dan sertifikat kedaluwarsa ditolak `TlsHandshakeFailed`; jumlah baris audit `transit/sign` TIDAK bertambah, jadi token tidak terkirim. Skrip memastikan lewat `openssl s_client` bahwa server benar-benar menyajikan sertifikat kedaluwarsa setelah SIGHUP. |
| `scripts/mut6g5b2.sh`: M1 sampai M6 terbunuh | T | M1 (`SslVerifyMode::NONE`) oleh `a_wrong_ca_is_refused`; M2 (`set_verify_hostname(false)`) oleh `an_address_not_in_the_certificate_is_refused`; M3 (`NO_CHECK_TIME`) oleh `an_expired_server_certificate_is_refused`; M4 (pemeriksaan panjang `Content-Length` dibuang) oleh `body_shorter_...` dan `body_longer_...`; M5 (chunked tanpa 0-chunk diterima) oleh `truncated_chunked_body_is_refused`; M6 (penjaga skema `TcpTransitTransport` dibuang) oleh `plain_tcp_transport_refuses_https_without_connecting`. Kontrol kode asli hijau, tiga berkas sumber pulih identik (`cmp` dan `md5sum`). |
| M6 selamat pada percobaan pertama | T | Celah bukti, bukan celah kode: tidak ada uji yang menyentuh penjaga itu. Ditutup dengan `openbao_scheme_guard_pure.rs` (uji penolakan plus uji kontrol bahwa `http://` memang menyambung). |
| `scripts/gates.sh` | T | 13/13 LULUS, `OK gates`; `Cargo.toml`, `Cargo.lock`, `deny.toml`, dan `scripts/test_check_deny.sh` tidak berubah. |
| `scripts/check_exec_modes.sh` dan hook pre-push untuk skrip baru | B | Dijalankan pada langkah commit. |
| Ukuran fungsi | T untuk `load_openbao_config` dan fungsi baru; B untuk dua lainnya | `finish` (77 baris) dan `fmt` (41 baris) di `cli.rs` sudah melewati ~40 baris sebelum irisan ini (HEAD: 75 dan 41); ditunda ke audit 6G-4. |
| Pemetaan `SYSCALL` menjadi `Ok(0)` | T untuk bacaan sumber, B untuk pemicuan nyata | Dibaca di sumber crate; tidak ada uji yang memicu pemotongan TLS sungguhan. |
| Kesesuaian dengan OpenSSL produksi | B | Hanya OpenSSL 3.5.5 di WSL pengembang. |

## Batas bukti (jujur)
- Ini bukan red-green murni untuk seluruh irisan: kode `tls_config.rs` dan `cli.rs` ada sebelum uji TLS database. Red-green murni hanya berlaku untuk uji kedaluwarsa.
- Mutasi dijalankan manual, bukan dengan alat mutasi otomatis.
- `tls_config.rs` belum dilacak git saat mutasi, sehingga pemulihan dibuktikan lewat `cmp`, bukan `git diff`.
- Hanya sertifikat RSA 2048 dan satu tingkat CA yang diuji. Rantai bertingkat, sertifikat dicabut (CRL/OCSP), dan mTLS tidak diuji.
- Uji memakai kluster sementara di `127.0.0.1` dengan nama `localhost`. Host jarak jauh sungguhan belum diuji.
- Satu mesin dan satu build. Keseragaman antar mesin menunggu CI (Langkah 7).

## Batas bukti (jujur), Irisan 6G-5b-2
- Uji `openbao_tls_live` bukan red-green murni: perilaku TLS sudah ada sebelum ujinya. Merahnya hanya karena server belum disiapkan. Bukti sebenarnya adalah mutasi M1 sampai M6.
- Harapan M6 pada `scripts/mut6g5b2.sh` berupa regex `.` (uji apa pun). Yang meyakinkan adalah nama uji yang tercetak.
- Mutasi dijalankan manual. Hanya sertifikat RSA 2048, satu tingkat CA, dan nama `localhost` di mesin yang sama yang diuji. Rantai bertingkat, CRL/OCSP, dan mTLS tidak diuji. Hanya OpenBao v2.7.3 dan OpenSSL 3.5.5.
- Penjaga skema terbukti untuk `TcpTransitTransport`. Arah sebaliknya (`TlsTransitTransport` menolak `http://`) tidak punya mutan sendiri.
- Satu mesin dan satu build. Keseragaman antar mesin menunggu CI (Langkah 7).

## Alternatif yang ditolak
- `rustls`/`ring`: membawa lisensi di luar daftar `deny.toml` (ISC, MPL-2.0).
- Mode `require` atau `verify-ca`: tidak memastikan identitas server.
- Menambahkan TLS PostgreSQL dan OpenBao dalam satu irisan: menyulitkan isolasi penyebab gagal.

## Konsekuensi
- Biner produksi tertaut ke OpenSSL sistem; versi OpenSSL host produksi ikut menjadi bagian
  jaminan keamanan dan harus dicatat saat penyebaran.
- Uji lama yang memakai `127.0.0.1` atau soket Unix tetap berjalan tanpa perubahan.
- `TcpTransitTransport` (ADR-0102) tidak lagi satu-satunya transport OpenBao: `TlsTransitTransport` dan `SelectedTransport` ditambahkan. Teks ADR-0102 tidak diubah.
## TODO(spec)
- Rotasi dan penerbitan sertifikat server PostgreSQL dan OpenBao di produksi.
- Autentikasi klien (mTLS) tidak dicakup ADR ini.
