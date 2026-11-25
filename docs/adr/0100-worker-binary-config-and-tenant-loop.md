# ADR-0100: Biner worker: konfigurasi, loop multi-tenant, dan kebijakan galat

**Status:** Diterima (2026-11-25). Irisan 6G-1 (penguraian konfigurasi), 6G-2 (pemuat kunci publik
owner, ADR-0099), dan 6G-3 (loop multi-tenant berurutan dan kebijakan galat) terbukti hijau.
Irisan 6G-4 (biner worker dan kunci segel uji) belum dikerjakan.
**Konteks:** SAD v0.4.4 Bagian 4.4, 5.5, 7.2, 7.3, 12, dan Bagian 14; CLAUDE.md Bagian 1 sampai 3.
**Terkait:** ADR-0085, ADR-0088, ADR-0095, ADR-0097, ADR-0098, ADR-0099.

## Konteks
Langkah 6 sudah memiliki pustaka worker (`process_batch`) tetapi belum memiliki biner. ADR-0097
memutuskan satu proses melayani banyak tenant dari daftar `(tenant_id, session_id)` dari
konfigurasi, diproses berurutan. ADR-0097, ADR-0098, dan ADR-0099 menyerahkan tiga hal kepada
ADR biner worker: format konfigurasi, perilaku loop saat satu tenant mengalami galat, dan nama
varian galat konfigurasi.

`process_batch` mengembalikan `Err(WorkerError)` hanya untuk galat tingkat sesi atau koneksi
(`is_batch_fatal`: `SessionNotActive`, `SessionTenantMismatch`, `InvalidWorkerId`,
`DatabaseUnavailable`, `DatabasePermissionDenied`, `ClockUnavailable`) dan untuk galat lain yang
keluar lewat tahap sapuan atau klaim. Klaim baris yang tertahan dilepas otomatis setelah
`CLAIM_STALE_SECS` (SAD 7.2), sehingga proses yang dihentikan paksa tidak kehilangan data.

## Keputusan
1. **Loop berurutan.** Satu putaran memanggil `process_batch` satu kali untuk tiap tenant pada
   daftar, berurutan, tidak pernah paralel untuk tenant yang sama (SAD 7.2, ADR-0097).
2. **Format konfigurasi.** Berkas teks, satu pengaturan per baris, dibaca hanya dengan pustaka
   standar. Baris kosong dan baris berawalan `#` diabaikan. Bentuk baris: `kunci = nilai`.
   - `worker_id`: wajib, satu kali. Nilainya tidak boleh kosong.
   - `seal_key_id`: wajib, satu kali. Id kunci pada `server_seal_keys`.
   - `tenant`: minimal satu, boleh berulang. Nilai: `tenant_id` 32 heks, spasi, `session_id` 32
     heks. `tenant_id` yang sama dua kali ditolak.
   - `event_type`: minimal satu, boleh berulang. Nilai: nama tipe, lalu `schemas=` berisi daftar
     bilangan bulat dipisah koma, lalu `step_up=yes` atau `step_up=no`. `schemas` dan `step_up`
     wajib ada tanpa nilai bawaan. Nama tipe tidak kosong, tanpa spasi, dan bukan `approve`
     sampai SAD memutuskan ruang namanya (SAD Bagian 14). Versi skema 0 ditolak karena `schema`
     wajib bernilai paling sedikit 1 (CLAUDE.md 5.2). Nama tipe ganda ditolak.
   - Kunci yang tidak dikenal, baris tanpa tanda `=`, dan nilai yang salah bentuk membuat proses
     menolak mulai.
   - Daftar tipe kosong membuat proses menolak mulai. Program tidak mengarang nama tipe.
   - Berkas tidak memuat kata sandi atau kunci privat apa pun.
3. **Kunci publik owner.** Dari berkas terpisah yang read-only, mengikuti ADR-0099. Satu baris per
   tenant: `tenant_id` 32 heks, spasi, kunci publik 64 heks. Pemuatnya dikerjakan di irisan 6G-2.
4. **Kebijakan galat per putaran.**
   - `SessionNotActive`, `SessionTenantMismatch`, dan `InvalidWorkerId` yang dikembalikan
     `process_batch` untuk satu tenant mengeluarkan tenant itu dari putaran dan dicatat. Tenant
     lain tetap diproses.
   - Galat lain yang dikembalikan `process_batch` sebagai `Err` menghentikan seluruh proses dengan
     kode keluar bukan nol.
   - Galat konfigurasi memakai tipe sendiri (`ConfigError`) di modul sendiri, bukan varian baru
     `WorkerError`. Pesan untuk pengguna berbahasa Indonesia yang netral dan tidak menyalahkan.
5. **Dua mode.** `--once`: satu `process_batch` per tenant, lalu keluar. Kode keluar bukan nol bila
   ada tenant yang dikeluarkan. Mode loop: ulangi putaran dengan jeda `POLL_INTERVAL_MS`
   (konstanta yang sudah ada, bukan pengaturan konfigurasi). Proses dihentikan dengan `kill`;
   tidak ada penanganan sinyal, karena `unsafe` dilarang dan pustaka baru butuh ADR dan `deny`.
6. **Penanda tangan segel.** Untuk kunci uji hanya lewat fitur Cargo `insecure-test-seal-key`,
   dengan benih dari berkas yang disediakan operator di luar repositori. Tanpa fitur itu program
   menolak mulai dengan pesan bahwa penanda tangan produksi belum ada. Pemindahan
   `ed25519-dalek` dari dev-dependency dan perluasan `scripts/check_no_foundation.sh` dicatat di
   ADR sendiri pada irisan 6G-4.

## Alternatif yang ditolak
- Jeda loop di berkas konfigurasi: sudah ada konstanta bernama, dan nilai tambahan menambah
  permukaan salah ketik.
- Kata sandi database di berkas konfigurasi: berkas konfigurasi bukan tempat rahasia (E5).
- Pustaka penanganan sinyal: butuh dependensi baru, ADR, dan pemeriksaan `deny`.
- Satu tenant yang sesinya tidak aktif menghentikan semua tenant: satu sesi yang kedaluwarsa tidak
  boleh menghentikan tenant lain yang sehat.
- Memberi nilai bawaan pada `step_up`: tipe berisiko dapat lolos tanpa tanda tangan approver kedua
  bila salah isi.

## Konsekuensi
- Tidak ada perubahan skema, kontrak byte, atau perilaku `admit()`.
- Irisan 6G-1 sampai 6G-4 mengikuti ADR ini. Setiap irisan satu commit, dengan bukti `gates.sh`
  13/13 sebelum status berubah.
- Log kode tolak biner masih berupa aliran keluar biasa lewat `WriterRejectLog`. Itu bukan
  penyimpanan tahan lama (ADR-0098).
- Baris inbox yang macet dan perangkat dengan `mldsa65_pub` kosong tetap diklaim ulang tanpa batas
  dan tanpa alarm. ADR ini tidak memperbaikinya.

## Bukti (dijalankan pemilik di WSL, 2026-11-25)
- Irisan 6G-1 hanya menguraikan konfigurasi secara murni: `config_error.rs` (`ConfigError`, 13
  varian), `worker_config.rs` (`parse_worker_config`, `WorkerConfig`, `TenantEntry`,
  `EventTypeEntry`), dan dua baris `pub mod` di `lib.rs`. Tidak ada biner, tidak ada akses berkas,
  tidak ada database, dan tidak ada perubahan `Cargo.toml`.
- Uji: `worker_config_pure` 8 uji dan `worker_config_edge_pure` 11 uji, total 19 hijau. Suite lama
  `errors` tetap hijau 3/3.
- `cargo clippy -p atago-admit --all-targets -- -D warnings` bersih. `rustfmt` bersih pada berkas
  baru.
- `scripts/mut6g1.sh`: BASE hijau, 12 mutan (M1 sampai M12) semuanya terbunuh oleh uji yang dituju,
  0 selamat, 0 tidak sah. `worker_config.rs` pulih utuh (sha256 sebelum dan sesudah sama,
  `a17a9438...77d6`).
- Lari pertama skrip mutasi tidak sah: pola galat kompilasi `^error(\[|:)` ikut cocok dengan baris
  cargo "error: test failed" sehingga semua mutan salah dilabeli tidak sah. Pola diganti
  `^error\[|could not compile` (sama dengan `mut6f6.sh`), lalu skrip dijalankan ulang dari awal.
- `scripts/gates.sh` 13/13 hijau (`OK gates`, kode keluar 0), termasuk `fmt`, `clippy`,
  `test workspace`, dan `deny`. Ini dijalankan sebelum commit, dengan berkas 6G-1 masih belum
  ter-commit. `scripts/test_db_worker.sh` tidak dijalankan: irisan ini tidak menyentuh database.

## Batas bukti (jujur)
- Uji batas (`worker_config_edge_pure`, 11 uji) hijau sejak lahir karena kode sudah ada. Tidak
  pernah merah karena perilaku. Daya tangkapnya hanya berasal dari mutan buatan tangan.
- Mutasi dilakukan manual. Semua mutan hanya menyentuh `worker_config.rs`; `config_error.rs` tidak
  dimutasi.
- Beberapa mutan dibunuh oleh uji yang sama: M4 dan M5 oleh
  `a_malformed_event_type_value_is_refused`, M8 dan M9 oleh `a_malformed_tenant_value_is_refused`.
  Uji itu memeriksa beberapa bentuk salah sekaligus, sehingga dari satu kegagalan tidak terlihat
  bentuk salah mana yang menangkapnya.
- Pengurai menerima heks huruf besar. ADR ini diam soal itu dan tidak mengunci perilakunya.
- Yang terbukti hanya penguraian teks. Pembacaan berkas, hak akses berkas, dan perilaku proses
  belum ada dan belum terbukti.

## Bukti irisan 6G-3 (dijalankan pemilik di WSL, 2026-11-25)
- `crates/atago-admit/src/tenant_loop.rs` (268 baris: `build_type_registry`,
  `is_tenant_evictable`, `TenantEviction`, `TenantBatchOutcome`, `RoundReport`, `LoopStopError`,
  `TenantLoopRunner` dengan `run_round`, `run_once`, `run_loop`, dan `run_polling_loop`) dan
  satu baris `pub mod tenant_loop;` di `lib.rs`. Tanpa biner, database, perubahan `WorkerError`,
  atau perubahan `Cargo.toml`.
- Uji: `tenant_loop_pure` 9 uji hijau (dibuat merah lebih dulu sebelum modul produksi ditulis,
  termasuk urutan berurutan antar-tenant, pengeluaran `SessionNotActive`/`SessionTenantMismatch`/
  `InvalidWorkerId` tanpa coba ulang pada putaran berikutnya, penghentian seketika pada galat
  non-evictable, kode keluar mode `--once`, pengamat `on_round`, serta penghentian loop saat
  seluruh tenant habis dikeluarkan).
- `cargo clippy -p atago-admit --all-targets -- -D warnings` bersih; `rustfmt` bersih.
- `scripts/mut6g3.sh` (mode `100755`): BASE hijau, 12 mutan (M1 sampai M12) semuanya terbunuh
  oleh uji yang dituju, 0 selamat, 0 tidak sah. `tenant_loop.rs` pulih utuh (`sha256`
  `5ae86823...4e628`).
- `scripts/gates.sh` 13/13 hijau (`OK gates`, kode keluar 0).

## Batas bukti irisan 6G-3 (jujur)
- Loop diuji memakai closure tiruan pengganti `process_batch` (murni), belum terhubung ke
  koneksi PostgreSQL nyata maupun biner CLI (dikerjakan di irisan 6G-4).
- `InvalidWorkerId` mengeluarkan tenant satu per satu sesuai pengelompokan butir 4, bukan
  menghentikan seluruh proses pada tenant pertama.
- Gangguan penanda tangan segel (`SealSignerUnavailable`) membuat baris berstatus `Stuck` di
  dalam `BatchReport` dan tidak menghentikan putaran secara otomatis.
- Mutasi dilakukan manual; `Display` pada `LoopStopError` tidak dimutasi.

## TODO(spec) yang tetap terbuka
- Keputusan pemilik (2026-11-25) sudah diimplementasikan pada irisan 6G-3 (`TenantLoopRunner`):
  tenant yang dikeluarkan tidak dicoba lagi sampai proses dimulai ulang, dan bila semua tenant
  sudah dikeluarkan, proses berhenti dengan `LoopStopError::AllTenantsEvicted`. Mencoba ulang
  otomatis hanya lewat ADR baru.
- Sumber sandi dan TLS untuk sambungan database biner, serta peran database yang boleh login.
- Asal baris `server_seal_keys` untuk kunci uji di database nyata.
- Tempat penyimpanan log kode tolak yang tahan lama, vendor penanda tangan segel, dan retensi
  log (ADR-0098).
- Rotasi kunci owner dan aturan pemilihan sertifikat (ADR-0099).
- Ruang nama untuk aksi `approve` (SAD Bagian 14).
