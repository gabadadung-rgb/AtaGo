# ADR-0055: Gerbang vault (VaultGate): PIN wajib lewat satu pintu, dan sinyal hapus kunci dari RAM

## Status
Diterima (2026-11-20). Butir 1 sampai 7 (gerbang PIN, commit A) dan butir 8 sampai 10 (sinyal hapus
kunci dari RAM, commit B) terbukti oleh gerbang mesin dan mutasi. Penghapusan kunci sungguhan
(zeroize) belum ada.
Tidak mengubah kontrak byte, `admit()`, sidik jari korpus, maupun Vektor Emas 001 sampai 004.

## Konteks
ADR-0054 membuat `IdleLock` dan `PinGuard` sebagai dua modul murni yang belum saling terhubung.
`IdleLock::unlock` berstatus `pub` dan hanya komentar yang menyatakan "panggil setelah PIN benar".
Tidak ada yang mencegah pemanggil membuka vault tanpa lewat `PinGuard`, termasuk setelah
`PinGuard` menyatakan `WipeRequired` (batas lima PIN, SAD 6). Ini aturan keamanan yang hanya hidup
di kebiasaan pemanggil, bukan di kode.

SAD 6 juga mewajibkan DEK terbuka dan kunci aktor dihapus dari RAM saat vault terkunci (idle atau
ganti shift). ADR-0054 hanya menghasilkan keputusan terkunci. Kontrak "hapus kunci sekarang" belum
tertulis di mana pun.

## Keputusan
Commit A (gerbang PIN):
1. `VaultGate` (`src/vault_gate.rs`) memiliki `IdleLock` dan `PinGuard` sebagai medan privat. Satu
   objek, satu pintu masuk.
2. `IdleLock::unlock` menjadi `pub(crate)`. Dari luar crate vault hanya bisa dibuka lewat
   `VaultGate::submit_pin`.
3. `submit_pin(PinAttempt, now)` mengembalikan `Result<SubmitPinOutcome, DomainError>`:
   - `Wrong`: memanggil `PinGuard::record_failure`. Hasil `Rejected { remaining }` atau
     `WipeRequired`. Pada `WipeRequired` vault dikunci paksa.
   - `Correct`: memanggil `PinGuard::record_success`. Jika galat `PinWipeRequired` (batas sudah
     tercapai), galat itu diteruskan dan vault tetap terkunci. Jika sukses, `IdleLock::unlock`
     dipanggil dalam langkah yang sama dan hasilnya `Unlocked`.
4. `Wrong` tidak dihitung sebagai aktivitas dan tidak membuka kunci.
5. `Correct` saat vault sudah terbuka menyegarkan waktu aktivitas (sama dengan `unlock`).
   Keputusan ini wajib dibuktikan oleh uji, bukan diandaikan.
6. Ganti shift dan idle tidak mereset hitungan PIN (ADR-0054 butir 8).
7. `VaultGate` meneruskan `state`, `require_unlocked`, `touch`, `lock_on_shift_change`, dan
   `is_wipe_required`. Perilaku `IdleLock` dan `PinGuard` tidak diubah.

Commit B (sinyal hapus kunci dari RAM):
8. Dua sinyal yang berbeda dan tidak boleh tertukar:
   - `WipeRequired` (`PinGuard`): bungkus DEK yang tersimpan harus dihapus. Final dan terkait batas
     PIN.
   - `take_key_wipe_request()` (`VaultGate`): DEK terbuka dan kunci aktor harus dihapus dari RAM.
     Menyala pada setiap perpindahan terbuka menjadi terkunci (idle, jam mundur, ganti shift, wipe
     PIN).
9. Sinyal RAM berupa penanda yang tertahan sampai diambil, bernilai `true` sekali per perpindahan.
   Vault yang sudah terkunci tidak menyalakannya lagi. `take_key_wipe_request` diberi `#[must_use]`.
10. `submit_pin` mengevaluasi status waktu lebih dulu sebelum memproses PIN, supaya perpindahan
    karena idle yang belum sempat dicek tidak terlewat.

## Alternatif yang ditolak
- Token bukti `PinVerified` (sekali pakai, tanpa `Clone`): menutup satu celah tetapi membuka tiga
  celah kecil yang tidak bisa dicegah tipe: bukti dibuat sebelum wipe lalu dipakai sesudahnya, bukti
  dari pasangan lain dipakai membuka `IdleLock` lain, dan bukti ditahan terlalu lama.
- `unlock` menerima `&PinGuard` dan hanya mengecek belum `WipeRequired`: tidak membuktikan PIN benar.

## Konsekuensi
- Berkas uji di `tests/` dikompilasi sebagai crate terpisah, sehingga tidak bisa memanggil
  `pub(crate)`. `tests/vault_idle_lock.rs` dialihkan lewat `VaultGate`. Isi asersinya tidak berubah.
- Doctest berpasangan (satu valid, satu `compile_fail`) membuktikan bahwa dari luar crate
  `IdleLock::unlock` tidak bisa dipanggil. Doctest ikut berjalan di `scripts/gates.sh` (terlihat
  pada keluaran `Doc-tests atago_core`, 2026-11-20).
- Mutasi vault dijalankan lewat `scripts/mutation_check_vault.sh` dan laporannya di
  `docs/adr/0055-mutation-report.txt`, supaya bisa diulang dengan satu perintah. Mutasi ADR-0054
  dilakukan manual.
- Koreksi ADR-0054 butir 9: varian `ClockOverflow` tidak ada di `error.rs`. Kode memakai
  `InvalidIdleTimeout` untuk kegagalan `checked_mul`.

## Batas (jujur)
- `PinAttempt::Correct` tetap dikirim pemanggil. Tipe tidak bisa memverifikasi PIN. Nilainya kelak
  harus berasal langsung dari hasil pembukaan DEK di vault sungguhan (Argon2id), bukan dari
  perbandingan buatan sendiri.
- `pub(crate)` hanya menutup akses dari luar crate. Modul lain di `atago-core` masih bisa memanggil
  `unlock`. Penjaganya tinjauan kode, bukan tipe.
- Sinyal hapus kunci hanya sinyal. Penghapusan sungguhan (zeroize) milik vault sungguhan dan butuh
  ADR dependensi sendiri.
- Terbuka (`TODO(spec)`): penghitung PIN yang tahan restart aplikasi. Tanpa itu, PIN bisa ditebak
  tanpa batas dengan me-restart aplikasi. Ini celah keamanan nyata.
- Terbuka (`TODO(spec)`): apakah kode vault tetap di `atago-core` atau pindah ke crate sendiri.
  Sementara tetap di `atago-core`.
- Bentuk API belum pernah dipakai vault sungguhan dan bisa berubah.
- `atago-sim` belum ada, sehingga syarat CLAUDE.md bagian 4 tertunda, bukan dilewati.

## Bukti (mesin), commit A
- Uji ditulis lebih dulu dan terbukti merah: `tests/vault_gate.rs` dan `tests/vault_idle_lock.rs`
  gagal kompilasi dengan E0432 (modul `vault_gate` belum ada), lalu hijau setelah kode ditulis.
- `tests/vault_gate.rs` 22 uji, `tests/vault_idle_lock.rs` 16 uji (dialihkan lewat `VaultGate`,
  asersi tidak berubah), `tests/vault_pin_guard.rs` 10 uji (tidak berubah), dan dua doctest di
  `vault_gate.rs` (satu valid, satu `compile_fail`). Baseline mutasi: 51 lulus, 0 gagal.
- `scripts/gates.sh` penuh: fmt, produksi, clippy, dan test lulus.
- Mutasi lewat `scripts/mutation_check_vault.sh`, laporan di `docs/adr/0055-mutation-report.txt`:
  30 mutan (G01 sampai G10 gerbang, I01 sampai I14 idle lock, P01 sampai P06 penghitung PIN).
  Hasil: 29 terbunuh, 1 selamat (P02), 0 tidak terduga, semua `restore=clean`.
- I14 (`unlock` dijadikan `pub` lagi) terbunuh hanya oleh doctest `compile_fail`.
- P02 setara menurut penalaran (sama dengan ADR-0054): `saturating_add` pada `u8` sudah berhenti
  di 255 dan hitungan di atas batas tetap `WipeRequired`.
- Kode galat `E0624` pada `compile_fail` hanya ditegakkan di Rust nightly. Di stable, doctest itu
  lulus untuk kegagalan kompilasi apa pun. Pasangan doctest valid mencegah salah ketik, dan I14
  membuktikan doctest itu memang menjaga `unlock`.

## Batas bukti (jujur), commit A
- Himpunan mutan berbeda dari ADR-0054 (22 mutan manual: 14 idle lock, 8 penghitung PIN). Sekarang
  14 idle lock (mutannya tidak sama persis), 6 penghitung PIN, dan 10 gerbang. Bukan perbandingan
  sebanding satu-satu, dan 22 mutan lama tidak dijalankan ulang.
- Mutasi hanya sekuat mutan yang dipilih. Status setara P02 adalah penalaran, bukan pembuktian formal.
- Uji ditulis lebih dulu, tetapi riwayat git hanya memuat satu commit gabungan.
- Hanya satu mesin dan satu build. Keseragaman antar mesin menunggu CI (Langkah 7).
- Tidak ada uji properti atau fuzz untuk modul ini.
- Modul belum dipakai vault sungguhan. Skenario Bagian 9 nomor 15 baru terbukti di tingkat logika.
- Sinyal hapus kunci dari RAM (butir 8 sampai 10) belum ada. Sampai commit B, pemanggil hanya
  tahu vault terkunci lewat `state` atau `require_unlocked`, tanpa penanda perpindahan.

## Commit B: sinyal hapus kunci dari RAM (butir 8 sampai 10)
Keputusan implementasi (tidak mengubah butir 8 sampai 10):
- Penanda `key_wipe_pending` disimpan di `IdleLock`, bukan dibungkus di lima metode `VaultGate`,
  supaya aturan "terbuka lalu terkunci" hidup di satu modul. `force_lock` menyalakannya hanya bila
  vault sebelumnya terbuka. `state()` memanggil `force_lock` saat idle atau jam mundur.
- `VaultGate::take_key_wipe_request()` (`#[must_use]`) meneruskan ke `IdleLock`. `unlock` tidak
  menghapus penanda, jadi perintah hapus tidak hilang.
- `submit_pin` memanggil `state(now)` lebih dulu (butir 10).
- `TODO(spec)`: idle hanya terdeteksi saat metode gerbang dipanggil, vault sungguhan wajib
  memanggil `state(now)` berkala. Membuka ulang vault sebelum sinyal diambil dibiarkan; memblokirnya
  adalah aturan baru yang belum ada di SAD.

Bukti (mesin):
- `tests/vault_key_wipe.rs`: 15 uji lulus. Tiga biner vault lama tetap hijau (22, 16, 10).
- `scripts/gates.sh`: fmt, produksi, clippy, dan test lulus.
- Mutasi `scripts/mutation_check_vault.sh`: 38 mutan (B01 sampai B08 baru, pola I04, I08, dan I09
  ditulis ulang). Hasil: 37 terbunuh, 1 selamat (P02, setara), 0 tidak terduga, semua `restore=clean`.
  Laporan di `docs/adr/0055-mutation-report.txt`.

Batas bukti (jujur), commit B:
- Urutan test-first tidak terbukti: berkas uji dibuat setelah implementasi (blok fase merah tidak
  dijalankan), sehingga fase merah tidak pernah terlihat. Bukti penggantinya adalah mutasi B01 sampai
  B08 yang semuanya terbunuh oleh uji ini.
- Himpunan mutan berubah (30 menjadi 38), bukan perbandingan satu-satu dengan commit A.
- Sinyal hanya sinyal. Zeroize sungguhan, vault SQLCipher, Argon2id, kunci aktor di keystore, dan
  `record_*` belum ada. Skenario Bagian 9 nomor 15 baru terbukti di tingkat logika.
- Terbuka (`TODO(spec)`): penghitung PIN tahan restart.
- Satu mesin, satu build.

## Pembaruan (ADR-0059)
`VaultGate` kini generik atas `PinAttemptStore`: `VaultGate::new(timeout)` diganti
`VaultGate::open(store, timeout)`, dan `submit_pin` menerima verifier
`FnOnce() -> Result<PinAttempt, DomainError>` sebagai pengganti `PinAttempt` jadi. Hitungan PIN ditulis
sebelum verifikasi dan tahan restart (logika, pada tiruan penyimpanan). Setelah keadaan wipe,
`submit_pin` selalu `Err(PinWipeRequired)`. Butir 1, 2, 4 sampai 10 tetap berlaku. Butir 3 diperbarui
oleh ADR-0059 butir 4 dan 5. "Terbuka (`TODO(spec)`): penghitung PIN tahan restart" kini berarti
penyimpanan nyata (butir 3 Langkah 4).
