# ADR-0057: Perbaikan fixture uji hook (pre-commit ikut dipasang)

## Status
Diterima (2026-11-20). Hanya mengubah berkas uji di `scripts/`. Tidak mengubah `install_hooks.sh`,
kedua hook, `gates.sh`, kontrak byte, `admit()`, maupun Vektor Emas.

## Konteks
ADR-0056 membuat `install_hooks.sh` menjalankan `chmod +x` pada `pre-push` dan `pre-commit`.
`new_repo` di `test_gates.sh` dan `test_gates_strict.sh` hanya menyalin `pre-push`, sehingga di repo
sementara `chmod` gagal dan skrip keluar dengan kode 1. Akibatnya kasus pemasangan merah, dan di bawah
`set -e` kedua suite berhenti sebelum mencetak ringkasan. Regresi lolos karena `scripts/gates.sh`
hanya menjalankan uji Rust dan tidak menjalankan suite skrip. Klaim "31 uji lulus" pada ADR-0056
hanya berlaku untuk `test_check_secrets.sh`. Kedua suite gates tidak diuji pada commit itu.

## Keputusan
1. `new_repo` di kedua suite menyalin `pre-commit` dan menulis `check_secrets.sh` tiruan (keluar 0).
   Tiruan diperlukan karena setelah hook terpasang, setiap commit pembantu memanggil `check_secrets.sh`.
   `--no-verify` tidak dipakai agar fixture mewakili kondisi nyata.
2. Kasus baru: `install_hooks.sh` gagal bila `pre-commit` hilang (tanpa mengatur `core.hooksPath`), dan
   hook `pre-commit` yang terpasang memanggil `check_secrets.sh --staged`.
3. Hitungan `OK check_exec_modes` pada suite strict menjadi 7 skrip.
4. Mutan I08 (cabut `pre-commit` dari `chmod`) dan I09 (cabut `pre-push` dari `chmod`) ditambahkan.

## Konsekuensi
- Gerbang untuk suite skrip masih belum ada. Akar masalah yang sama bisa terulang sampai langkah
  berikutnya (ADR terpisah) menambahkannya ke `scripts/gates.sh`.

## Bukti (mesin)
- Fase merah terbukti: `test_gates.sh` dan `test_gates_strict.sh` keluar 1 sebelum perbaikan.
- Setelah perbaikan: `test_gates.sh` 67 lulus, 0 gagal. `test_gates_strict.sh` 88 lulus, 0 gagal.
- `scripts/mutation_check_gates.sh`: 39 mutan (termasuk I08 dan I09), 39 terbunuh.
  `scripts/mutation_check_gates_strict.sh`: 22 mutan, 22 terbunuh.

## Batas (jujur)
- Mutasi hanya sekuat mutan yang dipilih. Satu mesin, satu build.
- `check_secrets.sh` di fixture adalah tiruan. Perilaku aslinya diuji oleh `test_check_secrets.sh`.
- Hook dan suite ini tidak menegakkan apa pun sendiri. Penegak sebenarnya CI Langkah 7.
