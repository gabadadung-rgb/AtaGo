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

## Batas bukti (jujur)
- Ini bukan red-green murni untuk seluruh irisan: kode `tls_config.rs` dan `cli.rs` ada sebelum uji TLS database. Red-green murni hanya berlaku untuk uji kedaluwarsa.
- Mutasi dijalankan manual, bukan dengan alat mutasi otomatis.
- `tls_config.rs` belum dilacak git saat mutasi, sehingga pemulihan dibuktikan lewat `cmp`, bukan `git diff`.
- Hanya sertifikat RSA 2048 dan satu tingkat CA yang diuji. Rantai bertingkat, sertifikat dicabut (CRL/OCSP), dan mTLS tidak diuji.
- Uji memakai kluster sementara di `127.0.0.1` dengan nama `localhost`. Host jarak jauh sungguhan belum diuji.
- Satu mesin dan satu build. Keseragaman antar mesin menunggu CI (Langkah 7).

## Alternatif yang ditolak
- `rustls`/`ring`: membawa lisensi di luar daftar `deny.toml` (ISC, MPL-2.0).
- Mode `require` atau `verify-ca`: tidak memastikan identitas server.
- Menambahkan TLS PostgreSQL dan OpenBao dalam satu irisan: menyulitkan isolasi penyebab gagal.

## Konsekuensi
- Biner produksi tertaut ke OpenSSL sistem; versi OpenSSL host produksi ikut menjadi bagian
  jaminan keamanan dan harus dicatat saat penyebaran.
- Uji lama yang memakai `127.0.0.1` atau soket Unix tetap berjalan tanpa perubahan.
## TODO(spec)
- Rotasi dan penerbitan sertifikat server PostgreSQL dan OpenBao di produksi.
- Autentikasi klien (mTLS) tidak dicakup ADR ini.
