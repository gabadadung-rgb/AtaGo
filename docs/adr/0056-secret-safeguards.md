# ADR-0056: Pagar rahasia di repositori (pemeriksa pola, hook pre-commit, daftar izin)

## Status
Diterima (2026-11-20). Tidak mengubah kontrak byte, `admit()`, sidik jari korpus, maupun Vektor Emas.
Gerbang `secrets` di `scripts/gates.sh` belum ditambahkan (langkah terpisah).

## Konteks
Langkah 4 mulai mendekati kode yang kelak memegang kunci. SAD (Bagian 13) dan CLAUDE.md Bagian 5 butir 5
melarang kunci privat di tabel, migrasi, kode, atau env produksi, tetapi belum ada pagar mekanis.
Rahasia yang sudah masuk riwayat git tidak bisa ditarik tanpa menulis ulang riwayat. Pemindaian awal
(riwayat dan berkas terlacak) tidak menemukan berkas rahasia, blok kunci privat, maupun hex 64 karakter di
luar vektor emas, fixture, uji, dan dokumen.

## Keputusan
1. `scripts/check_secrets.sh` (tanpa dependensi) menolak: blok kunci privat, nama berkas berisiko
   (`.env`, `.env.*`, `*.key`, `*.pem`, `*.p12`, `*.keystore`, `*.jks`), dan untai hex 64 karakter yang tidak
   diizinkan. Mode penuh memeriksa berkas terlacak, mode `--staged` memeriksa isi yang di-stage.
2. Gagal tertutup: daftar izin hilang atau cacat, git gagal, berkas tak terbaca, atau galat `grep`/`tr`
   menghasilkan kode keluar 2, bukan lolos.
3. Daftar izin `scripts/secrets_allowlist.txt` berformat `jenis|nilai|alasan` (`file` atau `hex`). Alasan wajib.
   Blok kunci privat dan nama berkas berisiko tidak bisa diizinkan.
4. Nilai yang ditemukan tidak pernah dicetak, hanya nama berkasnya.
5. Hook `scripts/hooks/pre-commit` menjalankan mode `--staged`, dipasang lewat `scripts/install_hooks.sh`.
6. Seed uji buatan sendiri wajib berlabel `NOT-SECRET` dan tidak boleh dipakai di luar uji.
7. Skrip buatan sendiri dipilih dulu. `gitleaks` ditunda sampai ada token layanan nyata (KMS, pembayaran, CI)
   dan butuh ADR sendiri.

## Alternatif yang ditolak
- `gitleaks` sekarang: menambah dependensi alat, dan akan ribut pada puluhan hex uji yang sah.
- Secret scanning GitHub: repo privat, ketersediaannya bergantung paket akun yang tidak diketahui.

## Konsekuensi
- Menambah hex baru ke berkas uji atau dokumen butuh entri daftar izin, terlihat di diff.
- Tipe pembungkus kunci (tanpa `Clone`, `Debug` tersensor, `zeroize`) bukan bagian ADR ini. Itu bagian vault
  sungguhan dan butuh ADR dependensi sendiri.

## Bukti (mesin)
- Uji ditulis lebih dulu dan terbukti merah (26 kasus, hasil 127), lalu hijau.
- `scripts/test_check_secrets.sh`: 31 kasus lulus.
- Uji menemukan cacat nyata di skrip: pola PEM berawalan `-----` dibaca `grep` sebagai opsi sehingga
  pemeriksaan PEM tidak pernah berjalan, dan galat `grep` ditelan. Keduanya diperbaiki, dan pemindaian hex
  dipindah ke berkas sementara supaya kode keluar `tr` dan `grep` diperiksa.
- Mutasi lewat `scripts/mutation_check_secrets.sh`, laporan `docs/adr/0056-mutation-report.txt`: 24 mutan,
  24 terbunuh. Dua mutan (S02, S10) mula-mula selamat dan ditutup dengan dua uji tambahan.
- Hook terbukti menolak berkas berisi hex 64 karakter tak diizinkan (kode keluar 1) dan meloloskan berkas bersih.

## Batas (jujur)
- `git commit --no-verify` melewati hook. Penegak sebenarnya CI Langkah 7, yang belum ada.
- Kunci yang di-encode, dipecah, atau dihitung dari rumus tidak terdeteksi.
- Hex baru di dalam berkas yang sudah ada di daftar izin lolos (izin per berkas, bukan per nilai).
- Token layanan (kunci cloud, token API) tidak dikenali polanya.
- Rahasia yang sudah di riwayat tidak hilang dengan menghapus berkasnya.
- Mutasi hanya sekuat mutan yang dipilih. Hanya satu mesin.
- Pemeriksaan riwayat awal memakai pola umum, bukan jaminan.
