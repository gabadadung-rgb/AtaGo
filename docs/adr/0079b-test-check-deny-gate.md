# ADR-0079b: Perbaikan uji check_deny yang basi dan pemasangannya di gerbang

Status: Diterima (2026-11-22) setelah `scripts/gates.sh` 13/13 hijau dengan
`uji check_deny` di dalamnya, di atas `f6e3db3` (ADR-0079a).

## Konteks

ADR-0079a mengubah `deny.toml` lewat dua commit (`9b80022`, `9824f96`):

- Tiga ekspresi lisensi baru di `[licenses] allow`: `Zlib`, `blessing`, `WTFPL`.
- Lima entri `[bans] skip` (dua `syn` lama, tiga baru dari ADR-0079a).

`scripts/test_check_deny.sh` mengunci baris efektif `deny.toml` lewat konstanta
`EXPECTED_POLICY`, dan mengunci `readonly FETCH_TIMEOUT_SECS=60` dari
`scripts/check_deny.sh`. Setelah ADR-0079a, `EXPECTED_POLICY` tidak lagi cocok dengan
`deny.toml`, sehingga uji `isi deny.toml sama dengan kebijakan terkunci` gagal. Di
`f6e3db3`, `SKIP_GATE_CASES=1 scripts/test_check_deny.sh` menghasilkan 24 lolos, 1
gagal; satu-satunya kegagalan adalah uji kebijakan `deny.toml` itu.

Uji itu **tidak** dijalankan `scripts/gates.sh`. Karena itu tidak ada gerbang yang
menjadi merah saat ADR-0079a diterima. ADR-0079a secara eksplisit merujuk perbaikan
dan pemasangan uji ini ke ADR-0079b.

## Keputusan

### 1. `EXPECTED_POLICY` diperbarui

`EXPECTED_POLICY` di `scripts/test_check_deny.sh` mengikuti `deny.toml` pasca-ADR-0079a.
Dua perubahan:

- `[licenses] allow` ditambah `"Zlib", "blessing", "WTFPL"` di akhir.
- `[bans] skip = [...]` ditambahkan dengan lima entri, format persis mengikuti
  `deny.toml` termasuk `reason` panjang untuk tiga entri ADR-0079a. Komentar header
  `deny.toml` dan baris `# ADR-0079a` dibuang oleh `effective_lines` sebelum
  dibandingkan.

Perubahan ini **tidak** mengubah perilaku gerbang; ia hanya mengunci ulang apa yang
sudah diputuskan ADR-0079a. Perubahan lebih lanjut pada `deny.toml` tetap harus lewat
ADR baru, sesuai komentar di header `test_check_deny.sh`.

### 2. `scripts/test_check_deny.sh` dipasang sebagai gerbang ke-13

`scripts/gates.sh` mendapat gerbang baru:

| Urutan | Nama gerbang | Perintah bawaan |
|---|---|---|
| 12 | uji check_deny | `scripts/test_check_deny.sh` |
| 13 | deny | `scripts/check_deny.sh` |

Urutan `uji check_deny` sebelum `deny` mengikuti pola “uji dulu, gate sebenarnya
kemudian”. Bila `test_check_deny.sh` merah, `deny` tetap dijalankan (satu gerbang gagal
tidak menghentikan yang lain).

`GATE_CMD_TEST_CHECK_DENY` dapat ditimpa untuk pengujian, sama seperti gerbang lain.

`--fast` tidak menjalankan `uji check_deny` maupun `deny`, sama seperti sekarang.

### 3. `scripts/test_gates.sh` dan `scripts/test_gates_strict.sh` disesuaikan

Kedua uji mengunci urutan dan jumlah gerbang, jadi keduanya diperbarui:

- `test_gates.sh`: ekspektasi urutan menjadi 13 nama; jumlah `LULUS` naik satu di
  setiap cabang; env `XTCD` ditambah untuk memaksa `uji check_deny` gagal.
- `test_gates_strict.sh`: `EXP_FULL` mendapat `test_check_deny:` sebelum `deny:`;
  `new_repo` membuat tiruan `scripts/test_check_deny.sh`; `GATE_CMD_TEST_CHECK_DENY`
  ditambahkan ke daftar `env -u` pada `run_in`.

### 4. `scripts/hooks/pre-push` meng-unset `GATE_CMD_TEST_CHECK_DENY`

`pre-push` meng-unset daftar `GATE_CMD_*` per nama di dalam loop `for v in ...; do
unset "$v"; done`. Tanpa perubahan, `GATE_CMD_TEST_CHECK_DENY` akan bocor dari
lingkungan pemanggil ke hook. Kesalahan konfigurasi atau lingkungan yang tidak bersih
dapat membuat `uji check_deny` lulus tanpa menjalankan `scripts/test_check_deny.sh`
sungguhan. `GATE_CMD_TEST_CHECK_DENY` ditambahkan ke daftar loop itu.
`scripts/test_gates_strict.sh` menguji kebocoran ini (enam `GATE_CMD_*`, bukan lima).

### 5. `scripts/mutation_check_deny.sh` tidak diubah

`mutation_check_deny.sh` memakai `test_check_deny.sh` sebagai basis. Setelah
`test_check_deny.sh` hijau, mutan tetap valid. Tidak ada perubahan pada mutan.

## Alternatif yang tidak dipilih

- Mematikan uji `isi deny.toml terkunci`. Ditolak: uji itu yang mencegah perubahan
  `deny.toml` tanpa ADR. Lebih baik kunci ulang.
- Memasukkan `mutation_check_deny.sh` ke `gates.sh`. Ditolak: terlalu lambat (satu
  putaran uji per mutan, sekitar 22 mutan) dan butuh jaringan. Tetap manual.
- Menjalankan `uji check_deny` sesudah `deny`. Ditolak: bila `test_check_deny.sh` merah
  karena `deny.toml` berubah, kita ingin melihatnya sebelum `check_deny.sh` mencoba
  menguji `deny.toml` itu sendiri. Urutan uji dulu, gate kemudian konsisten dengan
  gerbang lain.

## Konsekuensi

- `scripts/gates.sh` menjalankan 13 gerbang, bukan 12.
- `scripts/test_check_deny.sh` butuh jaringan (unduh basis data advisory) dan `python3`.
  Syarat ini sudah ada pada `deny` sebelum ADR ini; tidak ada persyaratan baru.
- Waktu `gates.sh` bertambah. `--fast` tidak terpengaruh.
- `mutation_check_deny.sh` tetap di luar gerbang; dijalankan manual saat mengubah
  `check_deny.sh`.
- ADR-0077 tetap `Diusulkan`. Amandemennya (status + versi eksak `postgres =0.19.14`)
  menunggu 6B-2 lulus gates, sesuai keputusan pemilik di ADR-0079a.

## Di luar cakupan

- Menambah penegakan `reason` untuk entri `skip` baru di `check_deny.sh` (bukan hanya
  konvensi di ADR-0079a). Bila diperlukan, ADR terpisah.
- Memasukkan `mutation_check_deny.sh` ke gerbang.
- Mengubah cakupan `scripts/check_core_no_getrandom.sh`.
