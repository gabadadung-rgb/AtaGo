# ADR-0165: K3 — RAM Key Locking (`SecretMemoryLocker`), `SQLCipher auto_vacuum = INCREMENTAL`, & *Blackbox Ring Buffer*

- **Status:** Diterima penuh (K3-α, K3-β, dan K3-γ selesai; K3 ditutup pada 2026-12-12)
- **Tanggal:** 2026-12-12
- **Acuan:** `docs/SAD-v0.5.0.md` §0.0, §2.1, §6.1, §9, §10, §12; `ROADMAP.md` §2.1 (`K3`); `ADR-0162`; `ADR-0139`; `CLAUDE.md`.
- **Basis commit:** `d71f8dd` (`K2-γ`).

---

## 1. Konteks

`SAD v0.5.0 §6.1` dan `ADR-0162` mewajibkan tiga penguatan operasional pada klien Kelas A (`K3`):
1. **`K3-α` — RAM Key Locking (`SecretMemoryLocker`):** Halaman kunci kecil (4–16 KiB) yang menyimpan DEK aktif dan benih tanda tangan dikunci dari *swap* OS memakai `mlock` (Linux/Android/iOS) atau `VirtualLock` (Windows), diisolasi dari `atago-core` dan `atago-client-engine` (tetap `#![forbid(unsafe_code)]`), dengan degradasi anggun non-rahasia bila kuota `RLIMIT_MEMLOCK` terbatas, serta urutan *zeroize* lalu lepas kunci pada *idle lock* 5 menit atau ganti *shift*.
2. **`K3-β` — `SQLCipher PRAGMA auto_vacuum = INCREMENTAL`:** Memastikan berkas `.db` baru maupun vault lama pasca-`DROP` (`ADR-0164 §15`) menggunakan mode `INCREMENTAL` dan memadatkan *freelist* secara berkala berbatas halaman.
3. **`K3-γ` — *Blackbox Ring Buffer* Terenkripsi:** Buffer telemetri biner siklik 1–2 MiB di RAM bebas rahasia yang hanya ditulis terenkripsi ke disk saat galat kritis atau `QUARANTINE`.

Sesuai persetujuan eksekusi bertahap, bagian di bawah ini mencatat keputusan dan bukti **`K3-α`**.

---

## 2. Keputusan (`K3-α`)

1. **Isolasi FFI OS pada Crate Perbatasan `crates/atago-memlock-sys`:**
   - Mengikuti preseden `atago-win-cng-sys` (`ADR-0139`, `CLAUDE.md §3`), seluruh deklarasi `extern` dan pemanggilan `unsafe` (`mlock`/`munlock` pada `cfg(unix)` untuk Linux/Android/iOS/macOS, serta `VirtualLock`/`VirtualUnlock` dari `kernel32` pada `cfg(windows)`) dikurung eksklusif di crate nol-dependensi `crates/atago-memlock-sys`.
   - Dengan demikian, `atago-core`, `atago-vault-store`, `atago-vault-platform`, `atago-vault-sql`, dan `atago-client-engine` seluruhnya mempertahankan `#![forbid(unsafe_code)]` tanpa melonggarkan pagar kompiler (`CLAUDE.md §7`).
   - `atago-memlock-sys` didaftarkan pada `Cargo.toml` workspace dan `LOCAL_UNLICENSED` di `scripts/check_deny.sh` tanpa mengubah `deny.toml` maupun menambah paket eksternal di `Cargo.lock`.
2. **Abstraksi Aman `SecretMemoryLocker` & `LockedKeyPage` (`crates/atago-vault-platform/src/memlock/`):**
   - Mendefinisikan trait objek-aman `SecretMemoryLocker` (`lock_page` / `unlock_page`), implementasi produksi `OsSecretMemoryLocker`, dan status non-rahasia `MemlockStatus` (`Locked { locked_bytes }`, `Degraded { reason }`, `Unlocked`).
   - `LockedKeyPage` mengalokasikan halaman rata-halaman (`Box<AlignedKeyPage>` dengan alamat virtual stabil lintas perpindahan struct) berukuran **4 KiB (`4_096` byte, `align(4096)`)** pada target 4K dan **16 KiB (`16_384` byte, `align(16384)`)** pada `aarch64`/Apple — berada tepat dalam rentang `4–16 KiB` (`SAD §6.1`) sehingga `munlock` tidak pernah melepas halaman objek *heap* lain.
   - Bila OS mengembalikan kuota habis (`ENOMEM`/`EAGAIN`/`ERROR_WORKING_SET_QUOTA`) atau izin ditolak (`EPERM`/`ERROR_ACCESS_DENIED`), `LockedKeyPage::new_locked` mencatat `MemlockStatus::Degraded { reason }` secara non-rahasia tanpa menggagalkan pembukaan sesi.
   - `LockedKeyPage::zeroize_and_unlock()` wajib menolkan seluruh byte halaman kunci (`Zeroize::zeroize`) **sebelum** memanggil `unlock_page`, bersifat idempoten, dan juga dipanggil pada `Drop`.
3. **Pemindahan Tunggal Rahasia Sesi Tanpa Duplikat Tidak Terkunci:**
   - Menambahkan helper murni `sign_ed25519_with_seed`, `sign_mldsa65_with_seed_hedged`, `into_parts()` pada penanda tangan perangkat lunak (`crates/atago-core/src/signer.rs`), serta `take_dek_for_locked_page()` pada `VaultSession` (`atago-core`) dan `DiskVault` (`atago-vault-store`).
   - `GuardedDb::open_with_mldsa_builder` (`crates/atago-vault-sql/src/guarded.rs`) membungkus pembukaan SQLCipher dan pemindahan benih ML-DSA-65 keluar dari *closure* `with_dek` (menghindari *re-entrant mutex* pada `SharedLockedKeyPage`).
   - `ClientEngineCore` (`crates/atago-client-engine/src/engine_core.rs`) memindahkan DEK aktif, benih Ed25519 aktor, dan benih ML-DSA-65 perangkat ke satu `SharedLockedKeyPage` melalui `LockedActorSigner`, `LockedMldsa65DeviceSigner`, dan `PageBackedVaultSession`. Pada *idle lock* 5 menit, ganti *shift*, *clock rollback*, *wipe* 5 PIN, kegagalan bukti *owner*, maupun `Drop`, halaman kunci langsung di-*zeroize* lalu di-`munlock`.
   - `AppViewState.memlock_status` mengekspos status penguncian non-rahasia ke lapisan UI/diagnostik tanpa mengubah `atago-ffi` maupun kontrak byte Bagian 4.
4. **Pagar Mekanis Isolasi `atago-core` (`scripts/check_no_foundation.sh`):**
   - Menambahkan `tree_has_forbidden_memlock`, `self_test_memlock_matcher`, dan `check_core_no_memlock` yang memastikan `atago-core` (`--all-features --target all`) tidak pernah bergantung pada `atago-memlock-sys` atau `atago-vault-platform`, disertai 8 kasus uji di `scripts/test_check_no_foundation.sh`.

---

## 3. Alternatif yang Ditolak

1. **Mencabut `#![forbid(unsafe_code)]` dari `atago-vault-platform`:** Ditolak karena `CLAUDE.md §3` dan `§7` melarang pelonggaran `#![forbid(unsafe_code)]` pada crate terawasi dan sudah ada preseden isolasi crate `-sys` murni (`atago-win-cng-sys`, `ADR-0139`).
2. **Menyimpan salinan DEK/benih terpisah di `LockedKeyPage` sambil tetap membiarkan salinan aktif di `VaultSession` / `SoftwareEd25519ActorSigner`:** Ditolak karena menyisakan rahasia aktif di memori *heap*/struct yang dapat di-*swap*, melemahkan tujuan `SAD §10`.
3. **Menarik crate eksternal (`libc` / `region` / `memsec`) ke `atago-memlock-sys`:** Ditolak demi dependensi minimal (`CLAUDE.md §8`) dan nol perubahan graf pihak ketiga pada `Cargo.lock` maupun `deny.toml`.
4. **Gagal membuka aplikasi saat `RLIMIT_MEMLOCK` habis:** Ditolak karena melanggar mandat degradasi anggun `SAD v0.5.0 §6.1`.

---

## 4. Konsekuensi

- **Berubah (`K3-α`):** crate baru `crates/atago-memlock-sys`, modul baru `crates/atago-vault-platform/src/memlock/{mod.rs,signers.rs}`, uji baru `crates/atago-vault-platform/tests/memlock_tests.rs` dan `crates/atago-client-engine/tests/k3_alpha_memlock_session.rs`, pembaruan `Cargo.toml`, `Cargo.lock` (hanya entri paket lokal `atago-memlock-sys`), `atago-core/src/{signer.rs,vault_unlock.rs}`, `atago-vault-store/{Cargo.toml,src/session.rs}`, `atago-vault-sql/src/guarded.rs`, `atago-client-engine/src/{lib.rs,types.rs,engine_core.rs,engine_core/lan_sync.rs}`, `scripts/{check_deny.sh,check_no_foundation.sh,test_check_no_foundation.sh}`, `ROADMAP.md`, dan ADR ini.
- **Tidak berubah:** kontrak byte Bagian 4, fungsi murni `atago_core::admit()`, Vektor Emas `001`–`005`, migrasi SQL PostgreSQL, `deny.toml`, dan perilaku `K3-β` / `K3-γ` (terjadwal pada sub-irisan berikutnya).

---

## 5. Bukti (`K3-α`)

- `cargo test -p atago-memlock-sys --offline` & `cargo clippy -p atago-memlock-sys --all-targets --offline -- -D warnings`: 2/2 lulus, 0 peringatan.
- `bash scripts/test_check_no_foundation.sh`: **70/70 lulus** (termasuk 8 kasus baru isolasi `atago-memlock-sys`/`atago-vault-platform` dari `atago-core`).
- `cargo test -p atago-core --test vault_gate_integration --features foundation-ed25519 --offline`: 27/27 lulus.
- `cargo test -p atago-vault-store --offline`: seluruh uji lulus (termasuk `take_dek_for_locked_page_evicts_disk_vault_dek_and_keeps_idle_tracking`).
- `cargo test -p atago-vault-platform --offline`: seluruh uji lulus (termasuk `memlock_tests` 4/4: perataan & stabilitas alamat halaman 4–16 KiB, urutan ketat *zeroize* sebelum `unlock_page`, degradasi anggun `QuotaExceeded`, dan redaksi `Debug`).
- `cargo test -p atago-vault-sql --offline`: seluruh uji lulus.
- `cargo test -p atago-client-engine --test k3_alpha_memlock_session --test typestate_zero_hpp --offline`: `k3_alpha_memlock_session` **4/4 lulus** dan `typestate_zero_hpp` **5/5 lulus**.
- `cargo test -p atago-sim --offline`: **2/2 lulus** (`sad_section9_all_scenarios_pass` dan determinisme lintas seed).
- Seluruh **13/13 gerbang `scripts/gates.sh`** lulus pada perubahan aktif (`fmt`, `secrets`, `produksi` via `scripts/check_no_foundation.sh`, `clippy --all-targets --features foundation-ed25519 -- -D warnings` 0 peringatan, `test` `atago-core`, `test workspace`, `core no getrandom`, `uji core no getrandom`, `uji check_secrets`, `uji gates`, `uji gates strict`, `uji check_deny` 68/68, `deny` `advisories ok, bans ok, licenses ok, sources ok`).

---

## 6. Batas Bukti (`K3-α`)

- Pengujian `mlock` nyata berjalan pada host Linux x86_64 (`PAGESIZE = 4096`, `RLIMIT_MEMLOCK = 8192 KiB`). Jalur `VirtualLock`/`VirtualUnlock` Windows dan halaman `16 KiB` pada perangkat fisik ARM64 (Android/iOS) diverifikasi secara statis & terstruktur, belum dijalankan pada perangkat keras fisik tersebut (`ROADMAP.md §6 #1`).
- Kunci sementara internal pustaka kriptografi/SQLCipher selama panggilan `LocalDb::open` atau `SigningKey::from_bytes` dikelola oleh pustaka hulu (`SQLCipher`, `ml-dsa` dengan fitur `zeroize`, `ed25519-dalek`); `K3-α` mengunci dan menolkan halaman pemegang DEK, benih Ed25519 aktor, dan benih ML-DSA-65 perangkat selama sesi aktif.
- `K3-β` (`SQLCipher PRAGMA auto_vacuum = INCREMENTAL`) dan `K3-γ` (*Blackbox Ring Buffer* 1–2 MiB terenkripsi + penutupan K3) belum dikerjakan pada sub-irisan ini.

---

## 7. Keputusan (`K3-β`)

1. **Penyiapan mode pada `LocalDb::open` (`crates/atago-vault-sql/src/vacuum.rs`):** setelah kunci terverifikasi dan sebelum tabel pertama dibuat, berkas baru (`page_count = 0`) langsung diberi `PRAGMA auto_vacuum = INCREMENTAL`. Setelah `apply_schema` (termasuk `DROP` `K2-γ`), mode dibaca ulang: `INCREMENTAL` tidak diapa-apakan; `FULL` cukup dialihkan dengan pragma; `NONE` (vault pra-K3) dibangun ulang **satu kali** dengan `VACUUM;` di luar transaksi lalu diverifikasi `== INCREMENTAL`. Pembukaan berikutnya tidak menjalankan `VACUUM` penuh lagi.
2. **Fail-soft yang terlihat:** kegagalan `VACUUM` selain `DatabaseCorrupt` (misalnya disk penuh atau berkas sibuk) tidak menggagalkan pembukaan sesi; hasilnya dicatat sebagai `AutoVacuumOutcome::Deferred`, dicoba ulang pada pembukaan berikutnya, dan dapat dibaca melalui `GuardedDb::auto_vacuum_outcome()`. `DatabaseCorrupt` tetap *fail-closed*.
3. **Pemeliharaan berkala berbatas:** `GuardedDb::run_storage_maintenance(&self)` menjalankan satu langkah `PRAGMA incremental_vacuum(N)` hanya bila `freelist_count` mencapai `INCREMENTAL_VACUUM_FREELIST_THRESHOLD_PAGES` (256 halaman), dibatasi `INCREMENTAL_VACUUM_PAGES_PER_STEP` (128 halaman). Metode ini tidak menerima sesi dan tidak menyentuh *idle timer*, sehingga *idle lock* 5 menit tetap berlaku; saat terkunci hasilnya `VaultLocked`.
4. **Penyambungan di klien:** `ClientEngineCore::run_storage_maintenance_tick` (throttle `STORAGE_MAINTENANCE_MIN_INTERVAL_MICROS` = 60 detik, jam dari `TimeSource`, keputusan murni di `storage_maintenance::maintenance_due`) dipanggil pada cabang *tick* worker hanya bila `poll_lock_state` tidak mengunci sesi. Tidak pernah dijalankan di dalam jalur dispatch/`checkout` kasir.
5. **Pengurasan baris pragma:** `incremental_vacuum` mengembalikan satu baris per halaman dan hanya membebaskan halaman saat barisnya dilangkahi; implementasi wajib menguras seluruh baris (`drain_incremental_vacuum`). Uji batas langkah gagal sebelum perbaikan ini dan lulus sesudahnya.
6. **Invarian urutan rantai:** `local_events` dan `sync_outbox` memakai `rowid` implisit dan `recovery.rs` mengurutkan dengan `ORDER BY ... rowid`. Urutan dibuktikan tidak berubah oleh migrasi `VACUUM` lewat uji yang memakai SQL persis `recovery.rs`.

## 8. Alternatif yang Ditolak (`K3-β`)

1. **`VACUUM INTO` lalu *rename* atas berkas asli:** menambah risiko baru (kunci SQLCipher pada berkas keluaran, *rename* atas berkas terbuka di Windows, berkas sementara) lebih besar daripada risiko yang dihindari.
2. **Sidik urutan `rowid` saat runtime sebelum/sesudah `VACUUM`:** `VACUUM` tidak dapat di-*rollback* setelah commit, sehingga hanya memberi rasa aman palsu; invarian dibuktikan oleh uji.
3. **`VACUUM` penuh pada setiap pembukaan:** membebani kasir; pembangunan ulang cukup sekali karena mode persisten.
4. **Menjalankan pemeliharaan di jalur dispatch/`checkout`:** melanggar prinsip *hot path* kasir tanpa hambatan.
5. **Menambah varian `DomainError` baru:** akan menyentuh `atago-core`; varian yang ada (`DatabaseFailed`, `DatabaseUnavailable`, `DatabaseCorrupt`, `VaultLocked`) mencukupi.
6. **Menampilkan `Deferred` di `AppViewState`:** mengubah kontrak UI/FFI; ditunda ke keputusan terpisah.

## 9. Konsekuensi (`K3-β`)

- **Berubah:** `crates/atago-vault-sql/src/{vacuum.rs,lib.rs,guarded.rs}`, `crates/atago-client-engine/src/{storage_maintenance.rs,constants.rs,engine_core.rs,lib.rs,worker.rs}`, uji baru `crates/atago-vault-sql/tests/k3_beta_auto_vacuum.rs`, uji tambahan pada `crates/atago-client-engine/tests/k3_alpha_memlock_session.rs`, `ROADMAP.md`, dan ADR ini.
- **Tidak berubah:** `atago-core`, `atago_core::admit()`, kontrak byte Bagian 4, Vektor Emas `001`–`005`, migrasi SQL (PostgreSQL maupun skema lokal), `deny.toml`, `Cargo.toml`/`Cargo.lock`, `AppViewState`/`atago-ffi`, dan perilaku `K3-γ`.

## 10. Bukti (`K3-β`)

- `cargo test -p atago-vault-sql --test k3_beta_auto_vacuum`: **9/9 lulus** (berkas baru berstatus `INCREMENTAL` sebelum tabel pertama; vault `NONE` dibangun ulang sekali, freelist 0 dan ukuran menyusut; `FULL` beralih tanpa kehilangan urutan; urutan rantai dan outbox identik sebelum/sesudah; pembukaan kedua tidak menulis ulang berkas; DEK salah tidak mengubah berkas; berkas hasil tidak berawalan header *plaintext*; pemeliharaan berbatas ambang dan langkah serta menyusutkan berkas; pemeliharaan ditolak saat terkunci).
- `cargo test -p atago-vault-sql`: seluruh uji lulus (tanpa regresi `K2`/`recovery`/`guarded_db`).
- `cargo test -p atago-client-engine --lib storage_maintenance`: 4/4; `k3_alpha_memlock_session` 5/5 (termasuk uji bahwa *tick* tidak memperpanjang *idle lock*), `typestate_zero_hpp` 5/5, `cashier_flow_and_security` 2/2.
- `cargo test -p atago-sim`: 2/2 lulus.
- Seluruh **13/13 gerbang `scripts/gates.sh`** lulus pada perubahan aktif (`clippy` 0 peringatan, `uji check_deny` 68/68, `deny`: `advisories ok, bans ok, licenses ok, sources ok`).

## 11. Batas Bukti (`K3-β`)

- Durasi satu langkah `incremental_vacuum` (128 halaman) dan `VACUUM` pertama pada berkas lama besar belum diukur pada perangkat nyata RAM 3–4 GB; kebutuhan ruang disk sementara kira-kira sebesar berkas.
- Jalur `Deferred` (disk penuh / `SQLITE_BUSY`) tidak diuji secara injeksi galat; hasilnya hanya dapat dibaca lewat `GuardedDb::auto_vacuum_outcome()` dan belum tampil di UI. Kegagalan satu langkah pemeliharaan di worker dicoba ulang pada interval berikutnya tanpa pemberitahuan ke UI.
- Berkas sementara `VACUUM` diharapkan dienkripsi SQLCipher, tetapi isinya tidak dapat diaudit penuh; yang diuji hanya header berkas hasil.
- Halaman yang dibebaskan tetap terenkripsi DEK dan tidak dinolkan secara eksplisit (sejalan dengan catatan `ADR-0164 §15`).
- Angka 128 halaman / 256 halaman / 60 detik bukan dari SAD; ini keputusan implementasi yang dapat disetel lewat konstanta bernama.
- Tidak diuji pada perangkat fisik ARM64 (halaman 16 KiB), Android/iOS, maupun Windows.
- `K3-γ` (*Blackbox Ring Buffer*) belum dikerjakan.

## 12. K3-γ — Konteks: Blackbox Ring Buffer terenkripsi

SAD v0.5.0 (§0.0, §2.1, §6.1 butir 4, §10, §13) hanya menetapkan: buffer telemetri biner siklik 1–2 MB di RAM; isinya jejak waktu eksekusi dan kode peristiwa internal; dilarang memuat PIN, DEK, kunci privat, token sesi, atau payload transaksi; ditulis terenkripsi ke disk hanya saat galat kritis atau peristiwa masuk `QUARANTINE`. SAD **tidak** menetapkan format record, kunci, algoritma, nonce, lokasi/rotasi/retensi berkas, definisi "galat kritis", pembaca di lapangan, maupun perilaku saat tulis disk gagal. Satu-satunya petunjuk tertulis adalah `ROADMAP.md` K3-γ ("slot tetap", `XChaCha20-Poly1305`).

Seluruh keputusan di §13 adalah asumsi yang disetujui pengguna secara eksplisit sebelum implementasi (rencana A1–A11), bukan teks SAD. Temuan dari kode nyata yang membentuk keputusan:

- Pada `ClockRollback` dan `PinWipe`, DEK sudah tidak ada di RAM (pada `PinWipe` bungkus DEK malah dihapus). Kunci turunan DEK karenanya tidak dapat dipakai untuk menyegel insiden persis saat ia paling dibutuhkan. Yang tersedia tanpa PIN/DEK hanyalah `DeviceSecretPort::device_secret()`.
- `QUARANTINE` hanya dipancarkan di sisi server (`atago_core::admit`). Klien tidak memancarkannya; satu-satunya sinyal karantina di klien adalah himpunan `quarantined_ids` dari pemuatan katalog.
- Inti engine dimiliki satu loop worker, sehingga penulisan ke disk tidak boleh terjadi di jalur kasir.

## 13. K3-γ — Keputusan

1. **Kunci (A1):** `blake3::derive_key("ATAGO_BLACKBOX_V1", device_secret ‖ device_id ‖ tenant_id)`, bukan turunan DEK. Diturunkan malas pada flush pertama lalu disimpan di RAM dalam tipe yang `Debug`-nya tersamar dan di-*zeroize* saat dilepas.
2. **Algoritma (A2):** `XChaCha20-Poly1305`, satu pesan AEAD per flush, nonce 24 byte acak baru dari `EntropyPort` pada tiap flush (ditolak bila sama dengan nonce sebelumnya dalam proses; entropi gagal berarti tidak ada yang ditulis). AAD = magic ‖ versi ‖ `flush_seq` ‖ `device_id` ‖ `tenant_id`. Header 37 byte (`"AGBB"`, versi, `flush_seq` u64 BE, nonce), lalu ciphertext berpanjang tetap, lalu tag 16 byte.
3. **Dependensi (A3):** `chacha20poly1305 =0.11.0` (`default-features = false`, fitur `alloc` dan `zeroize`) ke `atago-client-engine`, fitur sama persis dengan `atago-core`. `Cargo.lock` hanya bertambah satu baris tepi dependensi; tidak ada paket baru. `atago-core` tetap tidak bergantung pada `atago-memlock-sys` maupun `atago-vault-platform`.
4. **Ukuran dan isi (A4, A5):** 1 MiB = 65.536 record × 16 byte. Satu record = waktu monotonik (u64) + kode enum tertutup (u16) + satu angka (u32: ordinal atau jumlah, bukan ID). Tanpa ID event/item/tenant/perangkat dan tanpa string.
5. **Penyimpanan (A6):** dua slot tetap `<dek_blob_path>.blackbox-a` dan `.blackbox-b`, mode `0600` lewat `StdIo`, slot = `flush_seq % 2`, retensi = dua flush terakhir, tanpa rotasi atau penghapusan. `EngineRuntimeConfig` tidak diubah.
6. **Galat kritis (A7):** `DatabaseCorrupt`, `VaultSealFailed`, `SpkiPinMismatch`, `TlsVersionRejected`, serta kunci `ClockRollback` dan `PinWipe`. Galat lain hanya dicatat tanpa flush (termasuk `DatabaseFailed`). Diimplementasikan sebagai fungsi murni di `blackbox_policy.rs`.
7. **Karantina di klien (A8):** ID yang ada di himpunan baru tetapi belum ada di `quarantined_ids` lama (selisih himpunan, jumlahnya dibatasi `BLACKBOX_MAX_QUARANTINE_ARG`). Flush hanya bila ada tambahan; ID yang sama dua kali tidak memicu flush kedua.
8. **Penulisan tanpa menghambat kasir (A9):** `record()` hanya menyalin 16 byte ke buffer tetap. Flush menyalin snapshot lalu menyerahkannya lewat kanal berbatas 1 (`try_send`, digabung bila penulis sibuk) ke thread penulis khusus yang melakukan segel dan tulis. Throttle `BLACKBOX_FLUSH_MIN_INTERVAL_MICROS = 10_000_000` (bukan dari SAD) dengan penanda *dirty* yang dicoba ulang pada tick worker berikutnya. Kegagalan bersifat *fail-soft*: dihitung, ring tidak dikosongkan, dicoba ulang, tidak pernah menulis plaintext. Tanpa varian `DomainError`/`ClientEngineError` baru; statistik lewat `blackbox_stats()` (tidak masuk `AppViewState`/`atago-ffi`); I/O dapat disuntik lewat `set_blackbox_io` untuk uji.
9. **Zeroize (A10):** ring tidak di-*zeroize* saat idle lock (bebas rahasia secara struktural dan dibutuhkan untuk flush pasca-kunci); di-*zeroize* saat `Drop`.
10. **Pembaca (A11):** hanya pustaka `open_blackbox`/`read_latest_slot` untuk uji. Alat diagnostik lapangan di luar cakupan.
11. **Struktur kode:** `blackbox.rs` (ring, snapshot, galat), `blackbox_seal.rs` (kunci, nonce, segel/buka), `blackbox_slots.rs` (dua slot), `blackbox_policy.rs` (aturan murni), `blackbox_runtime.rs` (ring + kunci malas + throttle), `blackbox_writer.rs` (thread penulis), dan `engine_core/blackbox_hooks.rs`. Perubahan di `engine_core.rs` hanya berupa kait tipis (32 baris berubah).

## 14. K3-γ — Alternatif yang Ditolak

- **Kunci turunan DEK:** ditolak karena DEK sudah tidak ada pada `ClockRollback`/`PinWipe`, tepat saat flush diperlukan.
- **Menyimpan ring dalam plaintext atau menulis plaintext saat kunci gagal:** ditolak; bila kunci atau entropi gagal, tidak ada yang ditulis.
- **Flush sinkron di jalur kasir:** ditolak karena menghambat dispatch kasir pada perangkat RAM 3–4 GB.
- **Nonce berbasis penghitung:** ditolak karena penghitung dapat berulang setelah berkas diganti atau dipulihkan; dipilih nonce acak 24 byte yang cukup lebar.
- **Rename atomik antar slot:** tidak tersedia karena trait `StoreIo` tidak memiliki `rename`; dua slot bergilir dengan pembacaan "`flush_seq` tertinggi yang sah" dipakai sebagai gantinya.
- **Menambah field `EngineRuntimeConfig`:** ditolak karena konstruktor di `atago-ffi`/`atago-agent` di luar cakupan irisan.
- **Memicu flush pada setiap `DatabaseFailed`:** ditolak karena berisiko banjir tulis; hanya dicatat.

## 15. K3-γ — Konsekuensi dan Hasil Audit Musuh (Tahap 4)

Diperiksa terhadap SAD §9/§10 dan kode yang diunggah:

- **Ring bebas rahasia:** record hanya memuat waktu, kode tertutup, dan satu angka (kelas galat, alasan kunci, atau jumlah). `Debug` untuk kunci, ring, dan hasil buka hanya menampilkan jumlah atau `<redacted>`. Uji `k3g_sealed_files_are_bounded_and_secret_free` dan `sealed_bytes_do_not_contain_plaintext_records` menjaga hal ini.
- **Nonce unik:** nonce acak baru per flush, ditolak bila sama dengan sebelumnya.
- **Ukuran terbatas:** berkas tersegel berpanjang tetap (`BLACKBOX_SEALED_BYTES`); ring berkapasitas tetap; jumlah karantina dibatasi.
- **Tidak memblokir kasir:** terbukti oleh `k3g_stalled_writer_never_blocks_cashier_dispatch` (penulis sengaja ditahan, `dispatch_local` tetap berjalan).
- **Tulis disk gagal:** `k3g_disk_failure_is_fail_soft_keeps_ring_and_retries`.
- **Konsistensi saat crash/tulis terpotong:** penulisan di tempat tanpa rename dapat merusak slot yang lebih tua; satu slot sah tersisa sampai flush berikutnya (`torn_write_keeps_previous_slot_readable`, `disk_write_error_is_returned_and_previous_slot_survives`). Nomor urut flush dilanjutkan dari slot sah terbaru di disk (`k3g_flush_sequence_continues_after_restart`).
- **Pemicu:** `k3g_clock_rollback_flushes_sealed_blackbox_while_locked`, `k3g_pin_wipe_flushes_blackbox`, `k3g_quarantine_flushes_only_for_ids_not_seen_before`, `k3g_flush_is_throttled_then_retried_on_next_tick`, serta `k3g_ordinary_command_error_is_recorded_without_flush` dan `k3g_idle_and_shift_locks_are_recorded_without_flush` (tanpa flush).
- **Catatan perilaku yang disengaja:** (a) mesin yang baru dibuka belum mengenal ID karantina lama, sehingga muatan katalog pertama dengan ID karantina memicu flush; bersama flush lain setelah restart, slot berisi insiden lama dapat tertimpa (sesuai retensi dua flush terakhir). (b) `SyncCompleted` hanya dicatat bila `rejected_count > 0` agar ring tidak dipenuhi sinkronisasi normal. (c) Kunci turunan perangkat tetap di RAM selama engine hidup, termasuk saat terkunci, karena dibutuhkan untuk flush pasca-kunci; ia tidak dijaga PIN.

## 16. K3-γ — Bukti dan Batas Bukti

**Bukti** (log di mesin pengembang, semua berakhir `### exit=0` kecuali Red yang memang diharapkan gagal; stempel waktu dari `k3gamma-summary.txt`, 2026-12-12):

- Red `k3gamma-g2-red.log`, `exit=101`: galat kompilasi `E0432` (modul `blackbox_policy` belum ada) dan `E0599` (`set_blackbox_io`, `blackbox_stats` belum ada), tanpa salah ketik uji.
- Green `k3gamma-g2-green.log`, `exit=0`: `k3_alpha_memlock_session` 15/15 (5 uji K3-α/β lama + 10 uji K3-γ), `k3_gamma_blackbox_core` 20/20, `k3_gamma_blackbox_policy` 5/5. Total uji baru K3-γ: 35.
- Clippy `k3gamma-g2-clippy.log`, `exit=0` (`-D warnings`, fitur `atago-core/foundation-ed25519`).
- Gerbang penuh `k3gamma-g2-gates.log`, `exit=0`, ringkasan **13/13 LULUS** (fmt, secrets, produksi, clippy, test, test workspace, core no getrandom, uji core no getrandom, uji check_secrets, uji gates, uji gates strict, uji check_deny, deny), selesai 18:20:33.
- Pemindaian baris tambahan patch: 0 `#[allow]`, 0 `unsafe`, 0 `unwrap`/`expect`/`panic!`/`println!`. Kontrak byte Bagian 4, `admit()`, Vektor Emas, migrasi SQL, dan `deny.toml` tidak berubah.

**Batas Bukti (jujur):**

- **R1:** latensi dan perilaku `device_secret()` pada adapter TPM/CNG/Keystore belum dibaca atau diukur. Pemanggilan terjadi sekali, di thread kasir, pada flush pertama saat insiden.
- **R2:** biaya segel 1 MiB pada ARM berdaya rendah belum diukur (segel dilakukan di thread penulis karena alasan ini). Durasi flush pada RAM 3–4 GB belum diukur.
- **R3:** perilaku server untuk event terkarantina di jalur `/v1/sync/status` tidak terlihat penuh (keluaran pencarian `k3gamma-a8.log` terpotong). Yang teramati: parser status klien hanya mengenal `ACKED`/`PENDING`/`MISSING`/`REJECTED`. Karantina di klien karenanya didasarkan pada `quarantined_ids` dari pemuatan katalog, bukan status sinkronisasi.
- Tidak diuji pada perangkat fisik ARM64, Android, iOS, atau Windows.
- Perlindungan kunci setara "perlindungan kasual" dengan `FileDeviceSecret`; hanya melindungi dari pencurian berkas di luar perangkat.
- Ring berada di RAM: peristiwa yang belum di-flush hilang bila proses mati atau daya putus; peristiwa dalam jendela throttle 10 detik baru ditulis pada tick berikutnya. Menurut pembacaan kode, thread penulis tidak di-*join* saat `Drop`, sehingga tulis yang sedang berjalan saat proses berhenti dapat terpotong (ditangani oleh pemilihan slot sah).
- Hanya jalur yang dikait (`dispatch_local`, `record_sync_error`, pengunci sesi, rekonsiliasi, pemuatan katalog, pemeliharaan penyimpanan) yang mencatat galat.
- Belum ada pembaca di lapangan; `open_blackbox` hanya pustaka untuk uji (A11).
- Throttle 10 detik dan ukuran 1 MiB adalah keputusan implementasi, bukan angka SAD.
