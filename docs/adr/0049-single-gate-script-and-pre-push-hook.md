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
7. `scripts/check_exec_modes.sh` memeriksa indeks git (bukan berkas lokal): setiap berkas terlacak di `scripts/` yang
   diawali `#!` harus bermode `100755`. Pemeriksa gagal bila tidak ada satu pun skrip ber-shebang (bukan lulus diam-diam).
   Kode keluar: 0 semua benar, 1 ada pelanggar, 2 salah pakai atau bukan repositori git. Hook memanggilnya lewat
   `bash scripts/check_exec_modes.sh` (agar mode `100644` pada pemeriksanya sendiri tidak menggagalkan pemanggilan),
   sesudah pengecekan pohon kotor dan sebelum `exec scripts/gates.sh`. `gates.sh` tidak diubah.
8. Pelajaran: mode di indeks harus diverifikasi dengan `git ls-files -s` sebelum commit skrip baru, bukan diasumsikan
   dari `chmod` di disk.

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
- Pemeriksa mode: `scripts/test_check_exec_modes.sh` 32 kasus lulus (putaran 1, putaran 2, dan `env -i`, semuanya
  `exit=0`); `scripts/mutation_check_exec_modes.sh` 17 mutan, 17 terbunuh.
- Setelah pemasangan ke hook: `test_gates.sh` 63 kasus dan `test_gates_strict.sh` 88 kasus lulus (dua putaran dan
  `env -i`, semuanya `exit=0`). Mutasi putaran 1 tetap 37 dari 37; putaran 2 menjadi 22 dari 22 (S20 sampai S22
  ditambahkan: pemeriksa dihapus, hasil diabaikan, keluaran dibuang dan hasil diabaikan). Total 76 mutan terbunuh,
  0 selamat, 0 rusak.
- Pemasangan hook terbukti pada push `bfb5410..460f305` di repo asli: `OK check_exec_modes (15 skrip)` muncul lebih
  dulu dari gerbang penuh.
- Kronologi: commit `be8b7f7` mencatat tiga skrip pemeriksa baru sebagai `100644` karena mode tidak diverifikasi di
  indeks; pemeriksa yang baru dibuat menangkapnya, dan `bfb5410` memperbaikinya (hanya perubahan mode). Commit lama
  tetap di riwayat.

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
- `scripts/gates.sh` memanggil `scripts/check_no_foundation.sh` langsung, bukan lewat `bash`, sehingga bergantung pada mode `100755` di indeks git. Mode `100644` pada skrip itu dulu baru ketahuan di clone baru (`Permission denied`, kode 126). Sejak keputusan 7, hook menangkapnya sebelum gerbang berjalan; uji `gates.sh` sendiri tetap memakai tiruan.
- Pemeriksa mode hanya mencakup `scripts/`, hanya mengenali `#!` di dua byte pertama, dan hanya memeriksa indeks, bukan
  clone nyata. Skrip ber-shebang di luar `scripts/` tidak diperiksa. Skrip yang selalu dipanggil lewat `bash` juga
  ditandai, sehingga sedikit lebih ketat dari kebutuhan.
- `git push --no-verify` dan hook yang belum dipasang tetap melewati pemeriksa mode. Penegak resminya CI Langkah 7.
- Mutan "pemeriksa dipindah ke sesudah `exec`" tidak diuji (alat mutasi hanya mendukung pola satu baris). Urutan itu
  hanya tertangkap tidak langsung oleh kasus `gates.sh` 100644 yang harus keluar 1, bukan 126. Ini belum diuji,
  bukan dinyatakan setara.
- Pemasangan hook di repo asli terbukti pada push `ee6737b..17c999c`: gerbang penuh berjalan otomatis dan push diterima. Pada clone baru, mode eksekusi (`100755`) harus ada di indeks git; ini diperbaiki setelah commit awal mencatat `100644`.
