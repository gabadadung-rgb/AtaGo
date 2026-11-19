# ADR-0049: Skrip gerbang tunggal dan hook pre-push

## Status
Diterima. Hanya menambah skrip di `scripts/`. Tidak mengubah `src/`, `tests/`, kontrak byte, sidik jari, maupun
Vektor Emas 001 sampai 004.

## Konteks
ADR-0047 menetapkan dua gerbang mesin (produksi dan pengembangan) dan mencatat tindak lanjut terbuka: satu skrip
masuk yang menjalankan keduanya. Gerbang yang harus diingat dan diketik satu per satu mudah terlewat, dan
terlewatnya gerbang pernah terjadi (kasus E0599). Skrip itu sendiri tidak menegakkan apa pun, sehingga dipasangkan
dengan hook pre-push agar gerbang berjalan otomatis sebelum `git push`.

## Keputusan
1. `scripts/gates.sh` menjalankan empat gerbang berurutan: `cargo fmt --check`, `scripts/check_no_foundation.sh`,
   `cargo clippy --all-targets --features foundation-ed25519 -- -D warnings`, dan
   `cargo test -p atago-core --features foundation-ed25519`. Satu gerbang gagal tidak menghentikan yang lain;
   ringkasan LULUS/GAGAL per gerbang dicetak di akhir. Kode keluar: 0 semua lulus, 1 ada yang gagal, 2 salah pakai.
2. `scripts/gates.sh --fast` hanya menjalankan fmt dan `check_no_foundation.sh --fast`, dan selalu mencetak
   "CEPAT: gerbang tidak lengkap". Mode ini bukan pengganti gerbang penuh.
3. `scripts/hooks/pre-push` menolak push bila pohon kerja kotor (termasuk berkas untracked), karena gerbang menguji
   pohon kerja, bukan commit yang di-push. Bila bersih, hook menjalankan `scripts/gates.sh` penuh dan meneruskan
   kode keluarnya. Hook membuang kelima variabel `GATE_CMD_*` dari lingkungan.
4. `scripts/install_hooks.sh` mengatur `core.hooksPath` ke `scripts/hooks`. Idempoten, dan menolak menimpa
   `core.hooksPath` yang sudah menunjuk tempat lain. Hook disimpan di repo sehingga ikut ter-clone; pemasangan
   dilakukan sekali per mesin.
5. Variabel `GATE_CMD_*` hanya ada agar uji bisa menyuntik perintah tiruan.
6. Pemicu tinjauan ulang: bila `git push --no-verify` mulai dipakai rutin karena hook terasa lambat, cakupan hook
   dipersempit lewat ADR baru.

## Konsekuensi
- Gerbang ADR-0047 punya satu pintu masuk untuk dijalankan manual, oleh hook, dan nanti oleh CI Langkah 7.
- Push dari mesin yang sudah memasang hook menunggu gerbang penuh.
- Tindak lanjut terbuka di ADR-0047 ("satu skrip masuk") tertutup. Tidak ada status langkah SAD yang berubah.

## Bukti
- `scripts/test_gates.sh`: 52 kasus lulus. `scripts/test_gates_strict.sh`: 76 kasus lulus. Strict memakai `cargo`
  tiruan di `PATH` yang mencatat argumen, memeriksa stdout dan stderr terpisah, menjalankan hook dengan `gates.sh`
  asli, dan memakai `git push` sungguhan ke remote sementara. Keduanya dijalankan dua putaran dan dengan `env -i`;
  semuanya `exit=0`.
- Mutasi putaran 1 (`mutation_check_gates.sh`): 37 mutan, 37 terbunuh. Putaran 2
  (`mutation_check_gates_strict.sh`, kedua suite): 19 mutan, 19 terbunuh. Total 56 terbunuh, 0 selamat, 0 rusak.
  `PATTERN_ERROR` dan `SYNTAX_ERROR` dihitung rusak, bukan terbunuh.
- Gerbang penuh `scripts/gates.sh` di repo asli: keempat gerbang LULUS, `OK gates`, `exit=0`.

## Batas bukti
- Hook bisa dilewati: `git push --no-verify`, atau belum menjalankan `install_hooks.sh`. Keduanya diuji dan
  diterima sebagai batas. Penegak resminya tetap CI Langkah 7.
- Gerbang tes hanya `atago-core` (ADR-0047). Crate lain di workspace belum ikut diuji.
- Waktu build dingin belum diukur.
- Mutasi hanya sekuat mutan yang dipilih. Beberapa mutan hanya dibunuh satu kasus (misalnya G15 sampai G19, S07
  sampai S10). Mutan yang tidak dimasukkan, seperti `set -e`, `export LC_ALL`, dan `GATE_CMD_PROD_FAST` pada
  hook, tidak dinyatakan setara; hanya belum diuji.
- Uji memakai `cargo` tiruan, jadi tidak membuktikan bahwa `cargo` sungguhan lulus. Itu tugas gerbang penuh.
- `shellcheck` tidak dipakai.
- `scripts/gates.sh` memanggil `scripts/check_no_foundation.sh` langsung, bukan lewat `bash`, sehingga bergantung pada mode `100755` di indeks git. Mode `100644` pada skrip itu baru ketahuan di clone baru (`Permission denied`, kode 126) dan diperbaiki sesudahnya. Uji memakai tiruan skrip itu, jadi tidak menangkap cacat mode.
- Pemasangan hook di repo asli terbukti pada push `ee6737b..17c999c`: gerbang penuh berjalan otomatis dan push diterima. Pada clone baru, mode eksekusi (`100755`) harus ada di indeks git; ini diperbaiki setelah commit awal mencatat `100644`.
