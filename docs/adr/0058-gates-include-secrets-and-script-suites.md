# ADR-0058: Gerbang secrets dan tiga suite uji skrip masuk ke gates.sh

## Status
Diterima (2026-11-20).

## Konteks
ADR-0056 menambah `scripts/check_secrets.sh`, dan ADR-0057 memperbaiki fixture uji hook. Keduanya
mencatat bahwa pemeriksa rahasia dan suite uji skrip belum dijalankan oleh `scripts/gates.sh`.
Akibatnya aturan CLAUDE.md Bagian 5 butir 5 (tidak ada rahasia di repositori) dan kebenaran skrip
gerbang sendiri hanya terjaga bila seseorang ingat menjalankannya.

## Keputusan
1. `gates.sh` menjalankan 8 gerbang berurutan: fmt, secrets, produksi, clippy, test, uji
   check_secrets, uji gates, uji gates strict. Semua gerbang tetap dijalankan walau satu gagal.
2. Mode `--fast` menjalankan fmt, secrets, dan produksi cepat. Suite skrip, clippy, dan test dilewati.
3. Gerbang secrets dijalankan lewat `env -u SECRETS_ROOT -u SECRETS_ALLOWLIST`, supaya variabel
   lingkungan tidak membelokkan pemeriksaan ke direktori atau daftar izin lain.
4. Empat penimpa perintah baru untuk uji: `GATE_CMD_SECRETS`, `GATE_CMD_TEST_SECRETS`,
   `GATE_CMD_TEST_GATES`, `GATE_CMD_TEST_GATES_STRICT`. Hook `pre-push` membuang keempatnya, dan
   juga `SECRETS_ROOT` dan `SECRETS_ALLOWLIST`, sehingga hook selalu memakai perintah nyata.
5. Fixture `test_gates_strict.sh` memakai tiruan `check_secrets.sh` dan tiga tiruan `test_*.sh`
   yang hanya mencatat panggilan, tidak pernah menyalin suite asli, supaya tidak terjadi rekursi.
   Tiruan `check_secrets.sh` mencatat `SECRETS_ROOT` dan `SECRETS_ALLOWLIST` yang diterimanya, dan
   ada kontrol positif yang membuktikan pencatatan itu bekerja.
6. `CLAUDE.md` Bagian 3 diperbarui agar menyebut 8 gerbang dan mode `--fast`. Baris acuan versi SAD
   dikoreksi dari 0.4.2 menjadi 0.4.3 (nama berkas dan header SAD sudah 0.4.3).

## Konsekuensi
- Gerbang penuh bertambah sekitar 6 detik (tiga suite, diukur di sesi ini).
- Perubahan pada skrip gerbang kini ikut diuji setiap kali gerbang dijalankan.
- Hitungan lama di fixture ikut berubah: 4 menjadi 8 gerbang, dan `check_exec_modes` 7 menjadi 10
  skrip (7 asli ditambah 3 tiruan, angka dari keluaran nyata).

## Bukti (mesin, satu mesin dan satu build)
- Fase merah teramati sebelum kode diubah: `test_gates.sh` 18 kasus merah, `test_gates_strict.sh`
  2 kasus merah.
- `test_check_secrets.sh` 31 lulus, `test_gates.sh` 79 lulus, `test_gates_strict.sh` 103 lulus, semua
  0 gagal.
- `scripts/gates.sh` penuh: 8 LULUS, `OK gates`, kode keluar 0.
- `scripts/mutation_check_gates_strict.sh`: S01 sampai S32, 32 terbunuh, kode keluar 0. Mutan baru
  S23 sampai S32 mencakup `env -u`, tiap `run_gate` baru, dan `unset` baru di `pre-push`.
- `scripts/mutation_check_gates.sh` (putaran 1) dijalankan ulang setelah perubahan: baseline hijau,
  39 mutan, 39 terbunuh, 0 selamat, 0 rusak.

## Batas bukti
- Penegak resmi tetap CI Langkah 7. Semua bukti di atas dari satu mesin pengembangan.
- Suite memakai `cargo` dan `check_no_foundation.sh` tiruan, jadi tidak membuktikan perilaku
  `cargo` nyata. Itu dibuktikan oleh gerbang penuh.
