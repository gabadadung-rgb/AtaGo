# ADR-0102: Penanda tangan segel produksi lokal berbasis OpenBao Transit (`OpenBaoSealSigner`)

**Status:** Diterima (2026-11-26). Bagian dari Irisan 6G-5a.
**Konteks:** SAD v0.4.4 Bagian 4.4, 4.9, 7.2 sampai 7.5, 13, 14; CLAUDE.md Bagian 1 sampai 5.
**Terkait:** ADR-0046, ADR-0073, ADR-0076, ADR-0079a, ADR-0098, ADR-0100, ADR-0101.

## Konteks
ADR-0098 menetapkan **OpenBao Transit** sebagai implementasi pertama `SealSigner` produksi untuk menandatangani preimage segel (maksimal 147 byte) dengan Pure Ed25519 (RFC 8032). Hasil uji langsung (status U) pada OpenBao v2.7.3 memverifikasi bahwa endpoint Transit menghasilkan tanda tangan 64-byte yang lolos verifikasi ketat atas masukan mentah (`prehashed=false`), dan perangkat audit wajib dikonfigurasi secara deklaratif pada berkas HCL server OpenBao.

Sementara itu, `deny.toml` (ADR-0046, ADR-0079a) mengunci ketat rantai pasok workspace dan belum memuat crate TLS eksternal. Agar Irisan 6G-5a dapat mengaktifkan penanda tangan segel produksi untuk topologi host-lokal tanpa mengubah `Cargo.lock` maupun `deny.toml`, klien HTTP ke OpenBao diimplementasikan memakai pustaka standar `std::net::TcpStream` dengan batas waktu eksplisit. Dukungan endpoint `https://` lintas host akan dibuka pada Irisan 6G-5b bersamaan dengan koneksi PostgreSQL TLS `verify-full`.

## Keputusan
1. **Kontrak API OpenBao Transit.**
   - Endpoint penandatanganan: `POST /v1/<transit-mount>/sign/<seal_key_id>` (bawaan `transit-mount` adalah `transit`).
   - Header wajib: `Host`, `X-Vault-Token: <token>`, `Content-Type: application/json`, `Content-Length`, dan `Connection: close`.
   - Badan permintaan JSON: `{"input":"<preimage_base64_rfc4648>","prehashed":false}`.
   - Badan respons JSON wajib memuat `data.signature` berawalan `vault:v<N>:` diikuti Base64 standar yang menghasilkan tepat **64 byte** tanda tangan Ed25519.
2. **Argumen CLI dan pembatasan endpoint lokal.**
   - `--openbao-url <URL>`: alamat layanan OpenBao lokal (`http://127.0.0.1:<PORT>`, `http://[::1]:<PORT>`, atau `http://localhost:<PORT>`). Host non-loopback dan skema selain `http://` ditolak saat proses mulai (`EXIT_CONFIG_OR_USAGE = 2`) sampai transport TLS lintas host ditambahkan pada Irisan 6G-5b.
   - `--openbao-token-file <PATH>` (wajib bila `--openbao-url` diberikan): berkas teks UTF-8 satu baris berisi token OpenBao. Token dibungkus `Zeroizing<String>`, dilarang berada di `worker.conf` maupun *environment variable*, dan tidak pernah dicetak pada `Debug` maupun `Display`.
   - `--openbao-mount <NAME>` (opsional, bawaan `transit`): hanya karakter alfanumerik ASCII, `-`, dan `_`.
   - `--openbao-url` / `--openbao-token-file` dilarang digabung dengan `--test-seal-key-file` (`EXIT_CONFIG_OR_USAGE = 2`).
   - Tanpa `--openbao-url` maupun `--test-seal-key-file` (pada build uji), biner tetap gagal-tertutup (`EXIT_CONFIG_OR_USAGE = 2`).
3. **Kebijakan dependensi dan ketahanan jaringan.**
   - `zeroize` dipindahkan dari `[dev-dependencies]` / dependensi opsional menjadi dependensi reguler `crates/atago-admit/Cargo.toml` (versi `1.9.1` yang sudah ada di `Cargo.lock`). Tidak ada crate baru yang ditambahkan.
   - Koneksi TCP memakai batas waktu sambung dan baca/tulis eksplisit; kegagalan jaringan, kode HTTP non-200, atau respons tidak valid dipetakan ke `WorkerError::SealSigningFailed` agar batch dicoba ulang sesuai SAD §7.3.
4. **Uji verifikasi produksi (status U).**
   - `scripts/test_openbao_seal.sh` menyalakan OpenBao dengan audit deklaratif HCL, menjalankan pengujian integrasi `crates/atago-admit/tests/openbao_live.rs` **tanpa** fitur `insecure-test-seal-key`, dan memverifikasi tanda tangan 64-byte serta catatan audit `transit/sign/<key_id>`.

## Alternatif yang ditolak
- Menambahkan `ureq`/`rustls` sebelum kebijakan TLS workspace ditetapkan: memicu penolakan lisensi pada `deny.toml` (`ISC`/`MPL-2.0`) sebelum desain TLS terpadu PostgreSQL + OpenBao siap.
- Mengizinkan `http://` ke host jarak jauh: mengekspos `X-Vault-Token` dalam teks terang di jaringan.

## Konsekuensi
- Biner produksi `atago-admit` (tanpa fitur `insecure-test-seal-key`) dapat dijalankan dengan penanda tangan segel nyata pada deployment host-lokal tanpa menambah satu pun dependensi di `Cargo.lock`.
- Irisan 6G-5b berikutnya akan merancang penambahan fondasi TLS untuk PostgreSQL `verify-full` dan endpoint OpenBao jarak jauh secara terpadu.

## Koreksi (ADR-0105)
Butir yang menyebut `zeroize` "dipindahkan dari `[dev-dependencies]`" keliru: `zeroize` ada di
`[dependencies]` (`default-features = false`, fitur `alloc`) dan tetap ada di `[dev-dependencies]`.
Pembaca respons Transit pada ADR ini diperketat oleh ADR-0105.
