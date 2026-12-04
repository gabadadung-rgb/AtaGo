# ADR-0139: Desktop & Web Lokal (`atago-agent`, TLS 1.3 Loopback, & Windows CNG/TPM)

> **Catatan susulan (4 Desember 2026):** Berkas ini ditulis belakangan untuk melengkapi jejak ADR. Nomor `0139` sudah dipakai oleh `ROADMAP.md` (Fase 11B) dan `ADR-0140`, tetapi berkasnya belum pernah dibuat. Isinya hanya merangkum bukti yang sudah tercatat di `ROADMAP.md` (bagian "Catatan Bukti Implementasi `ADR-0139`") dan commit `8614444`. Tidak ada keputusan baru di sini.

## 1. Konteks

Fase 11B memperluas klien Kelas A ke Windows, Linux, dan Web UI lokal. Sesuai SAD v0.4.7 (Bagian 2.1 dan 6.2, `ADR-0122`), browser tidak boleh memegang rahasia. Semua kripto, SQLCipher, dan PIN hidup di proses Rust lokal bernama `atago-agent`, sedangkan browser hanya menjadi layar.

## 2. Keputusan

- Crate `atago-agent` berisi: TLS 1.3 *loopback*, token *pairing*, manifes UI bertanda tangan Ed25519 dengan CSP ketat, dialog PIN OS/Rust, HAL periferal, dan binari daemon dengan penanganan `Ctrl-C` serta `SIGTERM`.
- Crate FFI `atago-win-cng-sys` dan adapter `windows_cng.rs` di `atago-vault-platform` untuk Windows CNG/TPM.
- `atago-agent` dan `atago-win-cng-sys` didaftarkan sebagai `LOCAL_UNLICENSED` di `scripts/check_deny.sh`.

## 3. Alternatif yang Ditolak

Tidak tercatat pada saat ADR susulan ini ditulis. Tidak ada alternatif yang dikarang.

## 4. Konsekuensi

- Web UI lokal dapat dipakai sebagai kasir offline tanpa menyimpan rahasia di browser.
- Pekerjaan Windows CNG/TPM menambah crate FFI yang memakai kode `unsafe` dan terisolasi dari `atago-core`.

## 5. Bukti

- Commit `8614444` (19 berkas, 5592 baris ditambah, 4 dihapus) dan commit `3d9f1bb` (penanganan `SIGTERM`).
- `scripts/gates.sh` lulus pada saat itu, termasuk `uji check_deny` dengan 68/68 lolos.
- Uji *smoke* binari `atago-agent` di Linux: alamat `https://127.0.0.1` tercetak, akses tanpa otorisasi ditolak dengan status 403, dan penghentian lewat `SIGTERM` berkode keluar 143.
- `cargo test -p atago-agent --locked`: 3/3 skenario lulus.

## 6. Batas Bukti

- Pengujian berjalan di Linux. Verifikasi runtime pada perangkat keras Windows CNG/TPM dan periferal fisik (printer ESC/POS, *scanner*) belum menjadi bagian dari bukti.
- Direktori `ai-assets/` tetap di luar commit dan tidak di-*push*.
