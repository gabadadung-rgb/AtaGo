# Roadmap AtaGO (mengikuti SAD v0.4.4 Bagian 12)

> **Catatan (ADR-0065, 2026-11-21):** P5 (keystore gagal bukan PIN salah) dijawab oleh ADR-0065 (diimplementasikan dan diverifikasi, 2026-11-21). Status ADR-0060 tetap Diusulkan.

Aturan: status hanya diubah menjadi **Selesai** setelah bukti kompilasi dan pengujian lulus 100% (CLAUDE.md Bagian 6). Satu langkah satu sesi. Sebuah langkah tidak boleh Selesai selama skenario Bagian 9 yang diserahkan kepadanya belum hijau (ADR-0032).

| Langkah | Isi | Status |
|---|---|---|
| 1 | Vektor emas Bagian 4 (preimage, hash rantai, tanda tangan) | **Selesai** (fmt, clippy, test hijau) |
| 2 | `admit()` Bagian 5 dan uji Bagian 9 | **Selesai** (kriteria ADR-0051 butir 2; `scripts/gates.sh` hijau). Kode #1 sampai #15 lengkap, termasuk #5 pada profil Production (ADR-0037). Skenario Bagian 9 nomor 1 sampai 9 dan separuh nomor 17 hijau pada Foundation dan Production. ADR-0041 butir 3 diimplementasikan (`9405f84`). Dibuka kembali bila perilaku `admit()` berubah, misalnya implementasi ADR-0039 (ADR-0051 butir 4) |
| 2-P | Kesiapan produksi `admit()` | **Berjalan.** Dipisahkan dari Langkah 2 (SAD v0.4.3 Bagian 12, ADR-0051). Butir dan status di "Syarat produksi `admit()`". Penegak resminya CI Langkah 7 |
| 3 | Mesin jurnal tanpa bagan akun | **Selesai** (ADR-0052: kontrak + fixture referensi + doctest; tanpa kode produksi baru). Mesin jurnal pondasi = pemeriksaan #10 (ADR-0019/0040/0042/0048) + konvensi modul (ADR-0019). Yang ditunda eksplisit: trigger SQL (Langkah 5), keunikan `entry_id` antar-event (Langkah 5), kontrak retry worker (Langkah 6), pemeriksa arah jurnal reversal (TODO(spec)) |
| 4 | Vault, kunci aktor, idle lock (tanpa HTTP) | **Berjalan.** Bagian logika murni selesai (ADR-0054): `idle_lock.rs` dan `pin_guard.rs`, 26 uji, 22 mutan (21 terbunuh, 1 setara). ADR-0055 commit A: `vault_gate.rs` (`VaultGate`, PIN satu-satunya pintu membuka vault, `IdleLock::unlock` `pub(crate)`), 48 uji vault dan 2 doctest, 30 mutan lewat `scripts/mutation_check_vault.sh` (29 terbunuh, 1 setara). ADR-0056 (pagar rahasia, di luar kode vault): `scripts/check_secrets.sh`, hook `pre-commit`, daftar izin, 31 uji, 24 mutan (24 terbunuh). Gerbang `secrets` sudah menjadi gerbang di `gates.sh` (ADR-0058). ADR-0057: fixture uji hook diperbaiki (`pre-commit` ikut dipasang), `test_gates.sh` 67 uji, `test_gates_strict.sh` 88 uji, 39 dan 22 mutan terbunuh. Ketiga suite skrip kini menjadi gerbang di `gates.sh` (ADR-0058, 8 gerbang): `test_check_secrets.sh` 31 uji, `test_gates.sh` 79 uji, `test_gates_strict.sh` 103 uji, mutasi 39 dan 32 mutan (semuanya terbunuh). ADR-0055 commit B: sinyal hapus kunci dari RAM (`take_key_wipe_request`, penanda di `IdleLock`), 15 uji, 38 mutan (37 terbunuh, 1 setara). Dependensi `argon2 0.6.0` sudah masuk (ADR-0061, 2026-11-20; 4 crate baru di lock, `getrandom` tetap 0, `zeroize` aktif); primitif Argon2id (`argon2id.rs`: `KdfParams`, `derive_kek`, uji KAT P1-B, ADR-0062) **selesai** dan terverifikasi (503 test, clippy `-D warnings`, 8 gates hijau, dua mutasi terbunuh); integrasi ke `VaultGate` selesai di ADR-0064 (`kdf.rs` yang disebut ADR-0061 diganti `argon2id.rs`). ADR-0063: port `DeviceSecretPort` dan `EntropyPort` (K1-A), blob DEK terbungkus 102 byte (Argon2id + XChaCha20-Poly1305, AAD memuat header, device_id, tenant_id), Vektor Emas 005 dihitung independen oleh `hitung_vektor_005.py`, `seal_vault` dan `open_vault` dengan pemetaan K5 (`vault_blob.rs`, `ports.rs`): 9 uji, 11 mutan terbunuh, `scripts/gates.sh` 8/8. ADR-0064: `VaultSession` (`vault_unlock.rs`) menghubungkan `open_vault` ke `VaultGate::submit_pin` dan memegang DEK (`Zeroizing`, dibuang saat vault terkunci, sinyal hapus kunci diteruskan ke pemanggil): 22 uji integrasi, 14 mutan (12 terbunuh, 2 setara; satu celah, `require_unlocked`, ditutup dengan uji tambahan), `scripts/gates.sh` 8/8. Menambah kepercayaan fungsional, bukan kriptografis (ADR-0060 tetap Diusulkan). Belum ada: adapter platform nyata, ikatan SQLCipher ke VaultSession (crate ada, Irisan 4D), P5 (dijawab dan diimplementasikan, ADR-0065: galat pra-verifikasi tidak menghabiskan percobaan), kunci aktor di keystore, `record_*`, penyimpanan nyata penghitung PIN. Zeroize sungguhan adalah kewajiban lapisan platform (SQLCipher wrapper, port K1, pemegang DEK); ia muncul bersama Argon2id dan SQLCipher, bukan sisa `atago-core` (probe 2026-11-20: `PinAttempt`, `SubmitPinOutcome`, `StoredPinState`, dan `take_key_wipe_request` semuanya signal-only; tidak ada bahan kunci di `atago-core`) (**syarat Selesai Langkah 4**: tanpa penyimpanan nyata, batas lima PIN SAD Bagian 6 belum terbukti tahan restart pada perangkat). ADR-0059: logika penghitung tahan restart (write-ahead lewat port `PinAttemptStore`, `VaultGate<S>`) terbukti pada tiruan penyimpanan: 22 uji persistensi, 51 mutan (49 terbunuh, 2 setara; laporan `docs/adr/0059-mutation-report.txt`), `scripts/gates.sh` 8 gerbang hijau. Irisan 4E-3 (`b012688`, ADR-0086): penandatanganan Ed25519 penuh (perangkat, aktor, approver), zeroize kunci aktor saat idle/shift, validasi `device_id`, `LocalDb` `pub(crate)`, 17 uji hijau, 10/10 mutan terbunuh (`docs/adr/0086-mutation-report.txt`), `scripts/gates.sh` 13/13 hijau. Irisan 4E-3b (`cdcc2bf`, `e5de09c`, ADR-0093): `sig_mldsa65` nyata (*hedged* FIPS 204 via `DeviceMldsaSignerPort` + `EntropyPort`), benih 32-byte terbungkus DEK (`mldsa_blob.rs`), uji ujung-ke-ujung `admit()` profil `Production`, `atago-vault-sql` 20 uji hijau, 15/15 mutan terbunuh (`docs/adr/0093-mutation-report.txt`), `scripts/gates.sh` 13/13 hijau |
| 5 | Migrasi skema Bagian 7, uji role, uji harga pokok | **Selesai** (ADR-0073, ADR-0074, `docs/SAD-v0.4.4.md`). Migrasi `db/migrations/0001..0009` + ekstensi C `db/ext/atago_ed25519` (`libsodium`), `apply_admitted()` bersegel Ed25519 `ATAGO_ADMIT_SEAL_V1:` (Vektor Emas 001), anti-fork `UNIQUE (tenant_id, prev_event_hash)` tanpa `pg_advisory_xact_lock`, keunikan `entry_id` antar-event (`uq_ledger_entries_tenant_entry_id`, ADR-0040 butir 2), karantina `DUPLICATE_REVERSAL` (nilai CHECK di `quarantined_deltas`, tanpa indeks unik; reversal ganda ditolak lebih dulu oleh `uq_ledger_single_reversal_per_parent` di ledger, ADR-0041 butir 1–2), isolasi tenant `FORCE ROW LEVEL SECURITY` berbasis `current_tenant()`, dan isolasi tabel HPP (`atago.item_cost_projections`, tanpa `SELECT` untuk sesi kasir). Skenario Bagian 9 nomor 12, 13, 14, dan sisi skema nomor 10 hijau lewat `scripts/test_db_roles.sh`; `scripts/mutation_check_db.sh` 4/4 mutan terbunuh; `scripts/gates.sh` 12/12 hijau saat Langkah 5 ditutup (kini 13/13 setelah gerbang `deny` ditambahkan) |
| 6 | Worker, KMS (atau kunci uji), retry, pending | **Berjalan.** Irisan 6A, 6B-1, 6B-2, dan 6C-1 selesai; 6B-2 telah di-commit (`e542161`). Fondasi database worker dan pengujian integrasinya lulus sesuai cakupan yang dicatat pada bagian Irisan 6B-2. Pemrosesan event worker secara menyeluruh dan skenario Bagian 9 nomor 10, 11, 16, serta separuh nomor 17 belum terbukti hijau; Irisan 6D-2 (ADR-0084), 6D-3 (ADR-0083, ADR-0085), 6E-1 (ADR-0078), 6E-2 (ADR-0087), 6F-1 (ADR-0088), dan 6F-2 (ADR-0089; skenario 10 dan 17 lewat loop, skenario 11 baru karakterisasi) 6F-2b (ADR-0090; skenario 11 lewat loop untuk event yang sudah di ledger), 6F-2c (ADR-0092; skenario 11 lewat loop untuk pending dan karantina), dan 6F-4 (ADR-0094; skenario 16 penuh dua loop worker berebut satu rantai) serta 6F-5 (ADR-0095; `SystemClock` dan `WriterRejectLog` terbukti lewat `process_batch`, tanpa biner), serta 6F-6 (ADR-0096; jalur sukses `SystemClock` lewat `process_batch` dengan fixture Production segar yang ditandatangani saat uji) selesai, begitu pula 6G-1 (ADR-0100; penguraian konfigurasi worker yang murni, tanpa biner), 6G-2 (ADR-0099; pemuat berkas kunci publik owner, tanpa biner), dan 6G-3 (ADR-0100; loop multi-tenant berurutan dan kebijakan galat, tanpa biner). Langkah 6 belum boleh Selesai (ADR-0032) |
| 7 | `atago-sim` hijau | Belum mulai |

## Syarat produksi `admit()` (ditegakkan di Langkah 7)
- Pembanding independen `ml-dsa` pada korpus lebih luas: **terpenuhi untuk kondisi sekarang** (ADR-0043: Wycheproof, `dilithium-py`, uji acak). Audit pihak ketiga tidak dilakukan; pemicu tinjauan ulang ada di ADR-0043 butir 5.
- `cargo-deny`: **terpenuhi untuk kondisi sekarang** (ADR-0046: `deny.toml` terkunci, `scripts/check_deny.sh`, 56 kasus tes, 22 mutan terbunuh). Penegakan resminya tetap CI Langkah 7. Butuh jaringan dan `git`. Perilaku `multiple-versions`, `wildcards`, dan `unknown-git` belum diuji, hanya isi `deny.toml` yang dikunci.
- `cargo-fuzz`: **dimulai, belum terpenuhi** (ADR-0050). Dua target di `fuzz/` untuk #1 sampai #3 berjalan di mesin baru (Rust nightly `2026-11-18`, `cargo-fuzz 0.13.2`). Lari 300 detik per target bersih, dan alatnya terbukti mendeteksi (benih rusak, kanari, luapan). Terbuka: lari panjang, cakupan `shape` belum terbukti mendatar, target dalam untuk #4 sampai #15 (ADR sendiri), dan penegakan di CI Langkah 7. `proptest` sebagai dev-dependency butuh ADR sendiri.
- Penolakan kunci ML-DSA-65 degenerate saat enrollment jalur B (SAD 8.1, ADR-0035). Implementasinya di Langkah 5.
- Perluasan `scripts/check_no_foundation.sh` ke seluruh workspace (SAD 5.4, ADR-0036): **terpenuhi untuk kondisi sekarang** (ADR-0045: graf normal dan build seluruh workspace, gagal tertutup, 32 kasus tes, 9 mutan terbunuh). Penegakan resminya tetap CI Langkah 7. `--all-features` dan `RUSTFLAGS` tidak tertutup.
- Determinisme baru terbukti di satu mesin dan satu build (WSL laptop pengembangan). Keseragaman antar mesin menunggu CI (Langkah 7).

## Keputusan terbuka (SAD v0.4.4 Bagian 14)
Semuanya `TODO(spec)`. Tidak ada yang boleh ditebak di kode.
- **Vault (ADR-0060).** P1-B, P2-D, P3, P4, K2 per tingkat perlindungan, K3-A diputuskan dan masuk
  SAD §6/§8.1/§14 (**diputuskan, belum diimplementasikan**). P5 dijawab ADR-0065 (diimplementasikan; sebelumnya menunggu bentuk K1; P5-B/C/D
  menuntut amandemen ADR-0059). Butir `TODO(spec)` baru tercantum di SAD §14: nilai enum tingkat
  perlindungan, tempat dan waktu penyimpanan laporan, pemicu fallback Windows, ambang RAM, bentuk label
  terlihat oleh owner, panjang PIN, zeroize, dan tenant bernilai tinggi. Tidak ada kode yang boleh
  menyentuhnya sampai Langkah 4 mencapai titik yang membutuhkannya.
- Event offline lama dan #9: #9 menolak `occurred_at` yang berjarak lebih dari 15 menit dari `clock_now` ke dua arah (ADR-0018), sedangkan REJECT permanen (SAD 7.3). **Arah kebijakan sudah masuk SAD v0.4.3 (Bagian 4.7, 5 #9, 9, 14), implementasi belum siap dan belum boleh dimulai:** mode normal #9 tidak berubah (15 menit, dua arah, inklusif) dan `clock_now` hanya berasal dari waktu server; event lama yang kriptografinya sah tidak di-REJECT permanen hanya karena usianya; event yang melewati jendela offline normal diarahkan ke karantina, yang tidak berarti sah dan tidak berarti masuk buku besar; `occurred_at` lebih dari 15 menit di masa depan tetap `REJECT/CLOCK_DRIFT`; kegagalan tanda tangan, rantai perangkat, perangkat tak dikenal, atau validasi lain tetap mengikuti aturan yang berlaku. Target desain offline sampai 7 hari dicatat sebagai target, bukan batas penerimaan normal. `TODO(spec)`: angka jendela offline normal dan perilaku tepat di batasnya, alasan dan bentuk karantina karena usia, pelepasan karantina, pencabutan sertifikat sebelum `not_after`, bukti waktu offline dan jam tablet yang dimundurkan, status saat ini versus status saat `occurred_at`, arti "sudah diterima" untuk kepala rantai perangkat, posisi karantina karena usia dalam urutan pemeriksaan, pemulihan rantai setelah REJECT, dan cara `admit()` menerima data lease. Implementasi mengubah sidik jari korpus dan hanya boleh lewat ADR baru (ADR-0033 butir 6, ADR-0037).
- Aktor tak dikenal: sementara `BAD_ACTOR_SIG` (ADR-0029). Kode tolak khusus dan `actors.status` belum diputuskan.
- Nama aksi `approve` bertabrakan dengan nama tipe (ADR-0022). Putuskan sebelum tipe pertama didaftarkan, karena nama aksi masuk byte sertifikat yang ditandatangani.
- Pencabutan sertifikat sebelum `not_after` (ADR-0006, 0021).
- Reversal ganda (ADR-0024, ADR-0031, ADR-0041 butir 1 dan 2): reversal kedua dan seterusnya untuk satu induk membalik jurnal dua kali (risiko uang). **Skema Langkah 5 selesai (ADR-0073, ADR-0074, SAD v0.4.4 Bagian 7.5):** tabel `quarantined_deltas` + alasan `DUPLICATE_REVERSAL` (nilai CHECK) siap, tanpa indeks unik di karantina. Reversal kedua ditolak ledger oleh `uq_ledger_single_reversal_per_parent`, lalu worker memanggil `apply_admitted()` dengan QUARANTINE dan alasan itu; eksekusi karantina di worker menunggu Langkah 6. Siapa memverifikasi pembalikan arah jurnal induk masih belum jelas.
- `reversal_of` sama dengan `event_id` sendiri (ADR-0041 butir 3): **diputuskan, diimplementasikan (`9405f84`), dan sudah masuk SAD v0.4.3 (Bagian 5.1); rincian di ADR-0044.** Pemeriksaan `check_reversal_not_self` di `reversal_check.rs`, dipanggil dari `decide_causal` setelah #14 sebelum #13. `reversal_of == event_id` → `MALFORMED`. Pemulihan perangkat setelah `REJECT` masih menunggu ADR-0004.
- Pending dan karantina (ADR-0024, 0025, 0027, 0031): batas jumlah event pending per tenant, ulangan `admit()` pada event pending bisa menolak event sah lewat #9 atau #8, pelepasan karantina saat perangkat kembali ACTIVE, status saat ini versus status saat `occurred_at`, dan batas horizon perangkat STALE.
- `entry_id` ganda (ADR-0040): **butir 1 (ADR-0042) dan butir 2 skema (ADR-0073, ADR-0074, `uq_ledger_entries_tenant_entry_id`) sudah diimplementasikan.** Ganda di dalam satu event ditolak #10 sebagai `UNBALANCED`. Ganda antar-event dalam satu tenant ditolak skema sebagai `unique_violation`, dan galat uniknya tidak boleh memicu retry rantai (kontrak worker, Langkah 6). Terbuka: hasil akhir event yang bentrok antar-event (REJECT di worker atau karantina).
- Batas ukuran payload, jumlah baris `entries`, ukuran sertifikat, jumlah aksi, panjang teks aksi, dan kedalaman sarang.
- Tipe non-step-up yang membawa field approver: sementara diabaikan (ADR-0023). Kunci publik approver sama dengan kunci aktor tidak dilarang.
- Pemulihan perangkat setelah satu event di-REJECT (ADR-0004).
- Perlindungan kunci ML-DSA-65 di klien (ADR-0034): desain perangkat lunak terbungkus DEK dan *hedged signing* sudah diputuskan dan diimplementasikan lewat **ADR-0093** (`cdcc2bf`, `e5de09c`); adapter ML-DSA-65 perangkat keras menunggu dukungan keystore platform dan ratifikasi SAD.
- Skema server (Bagian 7.5) telah diratifikasi di `docs/SAD-v0.4.4.md` (ADR-0073, ADR-0074) dan diimplementasikan di `db/migrations/0001..0009` (Langkah 5 selesai).
- **`atago-server` dan `atago-auditor` tidak ditugaskan ke langkah mana pun di SAD §12.** Belum ada sebagai crate. Koreksi 2026-11-20: klaim sebelumnya bahwa Langkah 5 membutuhkan HTTP keliru. Uji role Langkah 5 (`atago_api_user` INSERT ke `sync_inbox`, tolak INSERT ke ledger, `atago_auditor` hanya SELECT) dijalankan dengan `psql` langsung memakai role yang tepat, bukan proses HTTP. Skenario Bagian 9 nomor 10, 12, 13, 14 semuanya SQL-layer. Penugasan `atago-server` dan `atago-auditor` ditunda sampai modul POS pertama, saat endpoint dan payload-nya sudah diketahui (SAD §12 penutup: "Setelah langkah 7, modul pertama yang sah adalah satu event jual dan satu reversal"). `atago-sim` (Langkah 7) juga tidak membutuhkan HTTP: skenario 16 adalah worker, bukan HTTP. Bukti sesi ini: `grep -rln "atago-server\|atago_server" docs/adr/` kosong; `grep -rln "atago-auditor\|atago_auditor" docs/adr/` kosong; `grep -rn -iE "(langkah|step) ?[0-9].*(server|auditor|http|api|handler)" docs/adr/` kosong; `ls crates/` hanya `atago-core`. Belum diputuskan.
- Vektor Emas 002 tidak punya berkas `docs/`. Menulisnya opsional dan harus disalin dari skrip dan uji yang ada.

- **Sesi dokumen 2026-11-25 (hanya dokumen, tanpa kode, migrasi, vektor emas, atau Cargo).**
  - ADR-0097 **Diterima**: satu proses worker melayani banyak tenant dari daftar `(tenant_id, session_id)` dari konfigurasi, diproses berurutan; `chrony` sebagai kebijakan operasional tanpa angka skew. Tetap `TODO(spec)`: format konfigurasi dan perilaku loop multi-tenant saat satu tenant mengalami galat batch-fatal.
  - ADR-0099 **Diterima** (2026-11-25, diimplementasikan di 6G-2 lewat `FileOwnerKeys`): kunci publik owner untuk worker lewat `TrustedOwnerKeys` dari berkas konfigurasi read-only (D2 = B; tabel di skema menyusul). Tetap `TODO(spec)`: rotasi kunci owner dan aturan pemilihan sertifikat.
  - ADR-0098 **Diusulkan, menunggu pemilik**: kunci privat owner, penanda tangan segel, retensi log kode tolak. Ed25519 murni terbaca di dokumentasi AWS KMS (`ED25519_SHA_512`, `MessageType:RAW`) dan Google Cloud KMS (`EC_SIGN_ED25519`), belum diuji; vendor lain belum diperiksa; kewajiban hukum retensi belum dikonfirmasi. Memblokir biner worker produksi, bukan biner dengan kunci uji.
  - ADR-0096 mendapat koreksi: jalur sukses fixture lama gagal karena #9 terhadap jam asli, bukan karena sertifikat kedaluwarsa (masa berlaku dibandingkan dengan `occurred_at`, SAD 4.7).
  - `docs/usulan-revisi-sad-7-3.md`: lima usulan revisi SAD (U1 sampai U5) menunggu keputusan pemilik. `docs/SAD-v0.4.4.md` tidak diubah.

## Implementasi tertunda dari ADR yang sudah diputuskan
Hanya dokumen yang berubah. Kode belum disentuh.
- ADR-0040 (`entry_id` ganda → `UNBALANCED`): **butir 1 (`3a13339`, ADR-0042) dan butir 2 (skema Langkah 5, ADR-0073/0074) sudah diimplementasikan.** Butir 3 (penanganan galat unik di worker, Langkah 6) tetap tertunda.
- ADR-0041 butir 1 dan 2 (`DUPLICATE_REVERSAL`, bentuk kolom karantina): **bentuk skema sudah diimplementasikan pada Langkah 5 (ADR-0073, ADR-0074)**; perilaku worker menunggu Langkah 6.
- ADR-0041 butir 3 (self-reversal `MALFORMED`): **sudah diimplementasikan (`9405f84`); rincian di ADR-0044.** Uji karakterisasi lama di `admit_reversal.rs` diganti menjadi `a_reversal_of_its_own_event_id_is_malformed`, ditambah uji presedensi #14 dan uji "evidence tidak mengubah hasil". Fixture `reversal_of_self` hanya dipakai `admit_reversal.rs` dan `hitung_vektor_tahap_d.py`; sidik jari tidak berubah (`admit_determinism` dan `admit_determinism_production` hijau tanpa menyentuh berkas terkunci).
- Keputusan ADR-0039, ADR-0040, dan ADR-0041 sudah diratifikasi ke `docs/SAD-v0.4.3.md` (`f897ae6`), dengan penanda "diputuskan, belum diimplementasikan" pada bagian yang menunggu implementasi. Butir Bagian 14 tetap terbuka untuk hal-hal `TODO(spec)` yang belum diputuskan.

## Kontrak untuk Langkah 6 (SAD 5.5)
- `None` pada rekaman aktor, sertifikat aktor, atau material approver berarti "sudah dicari dan memang tidak ada". Galat pencarian database wajib ditangani pemanggil tanpa memanggil `admit()`.
- `ParentLookup::Found` berarti induk sudah APPLIED di ledger, bukan sekadar ada atau dikarantina.
- Batas dan alarm untuk event `PENDING_CAUSAL` yang menggantung.
- Uji Bagian 9 nomor 17 sisi "kepala tidak bergerak".

## Kewajiban skenario Bagian 9 per langkah (ADR-0032)
- Langkah 2 (`admit()`): skenario 1 sampai 9 dan separuh "ditolak" nomor 17. Hijau.
- Langkah 4 (vault): skenario 15, idle 5 menit membuat `record` gagal sampai buka kunci.
- Langkah 5 (skema, role): skenario 12, 13, 14, dan sisi skema skenario 10.
- Langkah 6 (worker): skenario 10 (retry tidak membuat fork), 11 (`ALREADY_APPLIED`), 16 (dua worker, satu rantai), dan separuh nomor 17.
- Langkah 7 (`atago-sim`): skenario 16 dalam simulasi deterministik, dan seluruh 17 skenario dijalankan ulang.

## Riwayat perakitan `admit()` (Langkah 2)
Semua irisan di bawah lulus fmt, clippy, dan test.
- #1 sampai #14 sebagai pemeriksaan tunggal, termasuk Ed25519 mode ketat (ADR-0008) dan #5 (ADR-0034, 0035).
- Irisan A (#1 sampai #3, `check_shape`), B (#7, #4, #6, #8, ADR-0028, 0029), C (#9 sampai #12, ADR-0030), D1 (#14, #13, #15 dan `admit()` publik, ADR-0031), D2 (ADR-0032, 0033).
- Urutan eksekusi ditutup ADR-0027: 1, 2, 3, 7, 4, 5, 6, 8 sampai 12, 14, 13, 15. Sudah tertulis di SAD v0.4.2 Bagian 5.
- #5 pada `admit()` lewat `AdmitProfile` (ADR-0036). Foundation digerbang fitur `foundation-ed25519`, Production selalu dikompilasi.
- D2: tabel "kegagalan pertama menang" (75 pasangan), skenario Bagian 9, uji ketahanan (11 uji), dan determinisme dengan sidik jari keputusan (ADR-0033).
- 5c-2 (ADR-0037): sidik jari Production `e33ea560...0f99` (532 keputusan) dikunci. Perubahan perilaku `admit()` yang disengaja mengubah sidik jari dan hanya boleh dikunci ulang lewat ADR baru.
- D3 (`9405f84`, ADR-0044): ADR-0041 butir 3 — `check_reversal_not_self` di `reversal_check.rs`, dipanggil dari `decide_causal` setelah #14 sebelum #13. `reversal_of == event_id` → `MALFORMED`. `admit_reversal` 7/7; sidik jari tidak berubah.
- Fixture: `hitung_vektor_tahap_c.py` dan `hitung_vektor_tahap_d.py` menulis `tests/vector_tahap_c/mod.rs` dan `tests/vector_tahap_d/mod.rs`.
- Pengerasan #10 (`32f6057`, `e3f8191`, ADR-0048): `admit_check_10_balance.rs` (5 uji), mutasi 42 mutan (36 terbunuh, 5 dinilai setara lewat penalaran, V33 ditutup, W1 sampai W6 terbunuh). Gerbang pengembangan: 48 biner, 384 lulus, 3 diabaikan, dua putaran. #10 Selesai untuk cakupan mutan ini.
- ADR-0047: dua gerbang mesin. Skrip masuk tunggal `scripts/gates.sh` dan hook pre-push dibuat di ADR-0049; penegak resminya tetap CI Langkah 7.

## Irisan 4A: penyimpanan tahan lama penghitung PIN (ADR-0066, Diusulkan)
- Crate `atago-vault-store`: `FilePinStateStore` (dua slot A/B, `pin_state.bin` 8192 byte), `reconcile_wipe` (timpa nol, `sync_all`, hapus), port `StoreIo`. Varian galat baru `DomainError::VaultWipeFailed`.
- Bukti: 36 tes (14 unit, 11 disk nyata, 4 wipe, 7 urutan I/O), tiga mutan `sync_all` terbunuh pada asersi, clippy `-D warnings` bersih, `scripts/gates.sh` 8 gerbang hijau.
- Belum: ADR-0066 masih Diusulkan (menunggu persetujuan pemilik), integrasi dengan `VaultGate` dan `VaultSession` memakai berkas nyata, simulasi crash proses, gerbang `gates.sh` untuk crate ini (clippy dan test saat ini hanya `atago-core`).
- Batas: tag BLAKE3 bukan MAC. Rollback berkas tidak dilawan (ADR-0059). Urutan `sync_all` hanya terbukti lewat catatan panggilan di WSL.
- Langkah 4 tetap **Berjalan**: penyimpanan nyata belum terhubung ke `VaultGate`, dan adapter platform nyata belum ada.
- Syarat sebelum ADR-0066 menjadi Diterima (Irisan 4B): jalankan suite kontrak ADR-0059 terhadap `FilePinStateStore`, putuskan dan uji urutan penyiapan (`persist(0)` sebelum blob ditulis), perluas mutan ke logika slot, ukur `sync` direktori induk, dan tambah simulasi crash proses.

## Irisan 4B: kontrak, penyiapan, crash, dan mutasi penuh vault-store (ADR-0066, ADR-0067)
- Implementasi `provision_vault` (`provision.rs`, urutan tahan crash: `persist(0)` sebelum menulis `vault_dek.blob`) dengan varian galat `DomainError::VaultAlreadyProvisioned` (ADR-0067), serta integrasi sesi disk nyata (`session.rs`).
- Bukti: 53 tes `atago-vault-store` hijau (14 unit, 14 `state_store`, 10 `io_order`, 5 `vault_session_disk`, 4 `crash_simulation`, 4 `wipe`, 2 `store_contract`), 12/12 mutan terbunuh lewat `scripts/mutation_check_vault_store.sh` (`VS01`–`VS12`, laporan `docs/adr/0066-mutation-report.txt`), dan `scripts/gates.sh` 8/8 gerbang hijau.
- Sisa pekerjaan Langkah 4 sebelum status menjadi **Selesai**: adapter platform nyata (`DeviceSecretPort`, `EntropyPort`, penyimpanan kunci privat aktor di keystore), pembungkus penyimpanan terenkripsi **SQLCipher** memakai DEK dari `VaultSession` (dengan *zeroize* saat *idle lock* / ganti *shift*), serta alur `record_*` yang terikat pada sesi vault aktif.

## Irisan 4D: SQLCipher dan skema lokal (ADR-0070, Diusulkan)
- Crate `atago-vault-sql`: `LocalDb::open` memakai DEK 32-byte sebagai raw key (`PRAGMA key = "x'<hex>'"`, `rusqlite` fitur `bundled-sqlcipher`). Hex kunci dibungkus `Zeroizing`. `Drop` menutup koneksi; SQLCipher membersihkan kunci saat koneksi ditutup.
- Skema: `local_meta`, `local_events`, `sync_outbox`, `projection_cache`, plus trigger `BEFORE UPDATE` dan `BEFORE DELETE` pada `local_events`.
- Varian galat baru di `atago-core`: `DatabaseUnavailable` (DEK salah atau berkas tidak terbuka), `DatabaseCorrupt` (kode SQLite 11), `DatabaseFailed` (perintah lain gagal).
- Bukti: 4 tes integrasi (`open_with_correct_dek_succeeds`, `open_with_wrong_dek_fails`, `append_only_trigger_prevents_update_and_delete`, `reopen_with_correct_dek_retains_data`), clippy `-D warnings`, `scripts/gates.sh` 12/12 hijau (2026-11-21).
- Belum: mutasi, ikatan DEK dari `VaultSession` (idle lock dan ganti shift belum menutup berkas ini), `record_*`, dan penerimaan ADR-0070 (masih Diusulkan).
- Batas: `execute` dapat menjalankan SQL di luar `local_events`; pagar append-only hanya trigger tabel itu. Tes trigger memastikan perintah gagal, bukan teks `RAISE`. Sisa salinan hex di buffer sementara `format!` di luar janji ADR.
- Langkah 4 tetap **Berjalan**. Skenario Bagian 9 nomor 15 belum dibuktikan oleh irisan ini.

---

## Laporan Progres Terbaru (2026-11-21)

### Irisan 4C: Adapter Platform (Selesai 100%)
- **Status:** Selesai.
- **Implementasi:** Crate `atago-vault-platform` dibuat.
  - `FileDeviceSecret`: Membaca rahasia perangkat 32-byte dari disk, memvalidasi mode file (0600), dan mencegah kebocoran via `Debug`.
  - `OsEntropy`: Sumber entropi OS (getrandom) dengan dukungan injeksi untuk pengujian.
  - `provision_secret`: Pembuatan file rahasia atomik (`create_new`).
- **Infrastruktur (4C-0):** 
  - Gerbang diperluas dari 8 menjadi 12 gerbang (`scripts/gates.sh`).
  - Menambal cacat lama: *wildcard dependency* di `atago-vault-store` dan *allowlist* lisensi.
  - Menambahkan gerbang `check_core_no_getrandom.sh`.
- **Bukti:** 8 tes integrasi hijau, 6/6 mutan terbunuh (VP01-VP06). ADR-0068 dan ADR-0069 dibuat.

### Irisan 4D: SQLCipher & Skema Lokal (Selesai)
- **Status:** Selesai (2026-11-23). Blocker `deny` sudah ditutup.
- **Implementasi:** Crate `atago-vault-sql` dibuat.
  - `LocalDb::open`: Membuka SQLCipher dengan *Raw Key* 32-byte (hex).
  - Skema SAD Bagian 6: `local_meta`, `local_events`, `sync_outbox`, `projection_cache`.
  - Trigger Append-Only pada `local_events` (menolak `UPDATE` dan `DELETE`).
  - Fail-closed (`DatabaseUnavailable`) jika DEK salah.
- **Bukti:** 4 tes integrasi hijau; `scripts/gates.sh` **13/13** hijau (2026-11-23); `scripts/test_check_deny.sh` **56 lolos, 0 gagal**; `cargo deny check` melaporkan `advisories ok, bans ok, licenses ok, sources ok`.
- **Resolusi blocker `deny` (2026-11-23):** `rusqlite` naik ke `0.43.0` (bukan `0.41.1`); `deny.toml` menambah lisensi `Zlib` dan tiga entri `[bans].skip` beralasan (`getrandom@0.2.17`, `wasi@0.11.1`, `fallible-iterator@0.3.0`) sesuai ADR-0079a; `check_deny.sh` `LICENSE_AUDIT_PY` menambah `"Zlib"` dan crate lokal baru (`atago-vault-sql`, `atago-vault-platform`, `atago-admit`, `atago-vault-store`).

### Langkah 4 (Vault): Tetap Berjalan
- Adapter perangkat keras (Android Keystore, iOS Keychain, TPM) belum dikerjakan (menunggu `TODO(spec)` ADR-0060 di SAD Bagian 14).
- API `record_*` (Irisan 4E-1 sampai 4E-3) selesai di atas perangkat lunak dan SQLCipher; Skenario 15 (idle lock + penghapusan kunci aktor dari RAM) terbukti ujung-ke-ujung.

## Irisan 4E-1: record_event atomik (ADR-0071, Diusulkan)
- Modul `record` di `atago-vault-sql`: `RecordInput` dan `record_event(db, input)`. Satu transaksi: sisip `local_events`, upsert `device_head` (hex-64, `next_device_head`), sisip `sync_outbox` (status 0). Preimage pendek ditolak `InvalidLength`.
- Bukti: 7 tes integrasi (`tests/record_event.rs`), 9 mutan manual (M1 sampai M9): 8 terbunuh, M1 setara perilaku. `cargo fmt --check`, clippy `-D warnings`, dan `scripts/gates.sh` 12/12 hijau (2026-11-21).
- Belum (Irisan 4E-2): pemeriksaan `device_prev_hash` terhadap kepala tersimpan dan `event_id` preimage, gerbang `VaultSession::require_unlocked` (skenario 15), penandatanganan Ed25519 perangkat dan aktor (menunggu kunci aktor di keystore), skrip mutasi permanen di `scripts/`.
- Langkah 4 tetap **Berjalan**.

## Irisan 4E-2: GuardedDb, record_chained, dan Validasi Rantai (ADR-0072, Diusulkan)
- **Status:** Kode & Tes Selesai.
- **Implementasi:** 
  - `GuardedDb` di `atago-vault-sql` membungkus `VaultSession` dan `LocalDb`. Koneksi DB ditutup (Drop) saat vault terkunci, membersihkan kunci SQLCipher dari RAM.
  - `record_event` dihapus. Penulisan hanya via `GuardedDb::record` yang memanggil `record_chained`.
  - `record_chained` memvalidasi panjang preimage, `event_id`, dan `device_prev_hash` terhadap `device_head` tersimpan menggunakan `BEGIN IMMEDIATE`.
  - `record` yang sukses memanggil `touch(now)`.
- **Bukti:** 22 tes integrasi hijau (4 `db_tests`, 18 `guarded_db`). 19 mutan (18 terbunuh, 1 setara GD07). `scripts/gates.sh` 12/12 hijau (2026-11-22).
- **Skenario 15:** Terbukti pada level `GuardedDb` (idle 5 menit membuat record gagal sampai PIN dimasukkan ulang).
- **Batasan Jujur:** Mutasi manual; `LocalDb` mentah masih bisa dibuka; signing Ed25519 dan device_id matching ditunda.
- Langkah 4 tetap **Berjalan**.

## Irisan 4E-3: Penandatanganan Ed25519 Penuh, Siklus Kunci Aktor, dan Pengerasan GuardedDb (ADR-0086, Diterima)
- **Status:** Selesai (`b012688`, 2026-11-23).
- **Implementasi:**
  - `atago-core::signer`: port `DeviceSignerPort` dan `ActorSignerPort` serta implementasi perangkat lunak `SoftwareEd25519DeviceSigner` dan `SoftwareEd25519ActorSigner` dengan benih 32-byte di dalam `Zeroizing<[u8; 32]>` yang dihapus dari RAM saat di-`Drop`.
  - `atago-core::payload::encode_validated_payload` dan `atago-core::preimage::approve_preimage` (`ATAGO_APPROVE_V1:`).
  - `GuardedDb<A>` memegang koneksi SQLCipher (`Option<LocalDb>`) sekaligus kunci aktor aktif (`Option<A>`); keduanya dijatuhkan bersamaan saat *idle lock*, `lock_on_shift_change()`, `take_key_wipe_request()`, atau `Drop`.
  - `record_signed` memvalidasi `device_id` terhadap `local_meta`, menolak *approver* sama dengan aktor (`SameActorAndApprover`), merakit *preimage* perangkat penuh (SAD §4.2), menandatangani Ed25519 (perangkat, aktor, dan *approver* opsional), dan menyimpan amplop CBOR deterministik secara atomik dalam `BEGIN IMMEDIATE`.
  - `LocalDb` dipersempit menjadi `pub(crate)`; skrip mutasi permanen ditambahkan di `scripts/mutation_check_vault_sql.sh`.
- **Bukti:** 17 tes di `atago-vault-sql` hijau (4 unit + 13 integrasi termasuk Skenario 15 ujung-ke-ujung); `scripts/mutation_check_vault_sql.sh` **10/10 mutan terbunuh** (`VSQ01`–`VSQ10`, laporan `docs/adr/0086-mutation-report.txt`); `scripts/gates.sh` **13/13** hijau (2026-11-23).
- **Batasan Jujur:** `sig_mldsa65` diisi 3309 byte nol (`TODO(spec)` SAD §4.10/§14, ADR-0034); adapter keystore perangkat keras menunggu penutupan `TODO(spec)` ADR-0060. Langkah 4 tetap **Berjalan**.

## Irisan 4E-3b: Penandatanganan ML-DSA-65 Nyata dan Benih Terbungkus DEK (ADR-0093, Diterima)
- **Status:** Selesai (`cdcc2bf`, `e5de09c`, 2026-11-24).
- **Implementasi:**
  - `atago-core`: mengaktifkan fitur `zeroize` pada `ml-dsa`; menambah `mldsa_blob.rs` (`MldsaSeedBlob` 73 byte terenkripsi XChaCha20-Poly1305 dengan kunci turunan `blake3::derive_key` dari DEK vault dan AAD `device_id`); menambah *trait* `DeviceMldsaSignerPort` dan `SoftwareMldsa65DeviceSigner` (*hedged* pure FIPS 204 `ctx = &[]` memakai 32 byte acak dari `EntropyPort`, menolak kunci publik *degenerate* `t1 == 0`); menambah `DomainError::{DeviceMldsaKeyUnavailable, MldsaSigningFailed}`.
  - `atago-vault-sql`: `GuardedDb<A, M>` memegang penanda tangan ML-DSA-65 bersama `LocalDb` dan kunci aktor serta menjatuhkan ketiganya bersamaan saat *idle lock*, ganti *shift*, `take_key_wipe_request()`, atau `Drop`; menambah `open_with_dek_mldsa` dan `reopen_with_dek_mldsa` (*fail closed* bila blob hilang); `record_signed` mengisi `sig_mldsa65` 3309 byte nyata.
- **Bukti:** `atago-core` lulus uji unit `mldsa_blob` dan `signer` (termasuk kesetaraan FIPS 204 saat `rnd = 0`) serta `scripts/check_core_no_getrandom.sh` hijau; `atago-vault-sql` 20/20 uji hijau (4 unit + 16 integrasi termasuk `atago_core::admit()` profil `AdmitProfile::Production`, bit-flip/nol `BadDeviceSig`, Skenario 15); `scripts/mutation_check_vault_sql.sh` **15/15 mutan terbunuh** (`VSQ01`–`VSQ15`, laporan `docs/adr/0093-mutation-report.txt`); `scripts/gates.sh` **13/13** hijau (2026-11-24).
- **Batasan Jujur:** Selama sesi vault terbuka sebelum *idle lock* / ganti *shift*, kunci perangkat lunak ML-DSA-65 berada di RAM dalam `Zeroizing` dan tunduk pada model ancaman perlindungan kasual (SAD §8.1); adapter keystore perangkat keras serta penyimpanan penghitung PIN nyata tetap menunggu penutupan `TODO(spec)` ADR-0060 sehingga Langkah 4 tetap **Berjalan**.

## Irisan 6A dan 6B-1: awal worker (ADR-0075, ADR-0076)
- **Irisan 6A** (`185b986`, ADR-0075 Diterima): `seal_preimage`, `extract_journal_rows`, Vektor Emas 006. `scripts/gates.sh` 12/12 hijau.
- **Irisan 6B-1** (`a2ace96`, ADR-0076): crate `atago-admit` berisi konstanta (`CLAIM_BATCH_LIMIT`, `CLAIM_STALE_SECS`, `MAX_CHAIN_RETRIES`, `POLL_INTERVAL_MS`), port `SealSigner` dan `TrustedOwnerKeys`, `WorkerError` lokal, serta `classify_unique_violation` dan `retry_allowed` (hanya `ChainFork` boleh retry, nama tak dikenal menjadi `Other`). Tanpa dependensi. `atago-admit` didaftarkan di `LOCAL_UNLICENSED` pada `scripts/check_deny.sh`.
- **Bukti 6B-1:** 14 uji hijau, 10 dari 10 mutan buatan tangan terbunuh (`unique.rs`, `constants.rs`), clippy `-D warnings` dan fmt bersih, `scripts/gates.sh` 12/12 hijau (2026-11-22).
- **Belum terbukti:** mutasi pada `seal.rs` dan `journal_rows.rs`; kecocokan byte dengan preimage SQL `apply_admitted()` (uji DB Langkah 6); nama `append_only_ledger_pkey` (nama baku PostgreSQL, tingkat B sampai uji `pg_constraint`); port hanya diuji dengan tiruan uji.
- **Terbukti 6B-2:** kecukupan hak kolom untuk `FOR UPDATE SKIP LOCKED` diuji melalui gerbang database 6B-2.
- **TODO(spec):** apakah "maks. 8 kali" menghitung percobaan pertama (kode membacanya sebagai 8 percobaan ulang); nilai `POLL_INTERVAL_MS`; sumber produksi kunci publik owner; pemetaan `mldsa65_pub` NULL pada profil Production (6D).
- **Pekerjaan berikutnya:** Irisan 6B-2 (klien PostgreSQL, sesi worker, `claim_batch`, dan operasi penandaan pemrosesan) telah selesai dan di-commit (`e542161`); rincian serta bukti uji ada pada bagian Irisan 6B-2. Pekerjaan lanjutan mengikuti urutan SAD dan keputusan ADR yang berlaku. ADR-0078 untuk aturan K1 (pemrosesan ulang event pending: kepala perangkat tidak boleh membuat `DEVICE_CHAIN_GAP` palsu) tetap perlu ditangani sebelum 6E. Kunci JSON `p_entries` (`side`, `amount_minor`, `entry_id`, `account_code`) berbeda dari payload CBOR (`direction`), dikerjakan di 6C.
- **Temuan di luar Langkah 6:** `scripts/test_check_deny.sh` tidak dijalankan `gates.sh`, dan kebijakan terkunci di dalamnya basi sejak `807f348` (1 dari 56 uji gagal di HEAD bersih). Perlu ADR sendiri.

## Irisan 6B-2: fondasi database worker (2026-11-23)

- **Implementasi:** commit `e542161` (`feat(atago-admit): implement worker database foundation`). Menambahkan klasifikasi galat PostgreSQL (`pg_error.rs`), pemetaan galat worker (`error.rs`), sesi transaksi worker dengan verifikasi sesi aktif dan kecocokan tenant (`session.rs`), serta operasi klaim batch dan penandaan event diproses (`inbox.rs`).
- **Perilaku klaim:** batch dibatasi 32 event, urutan klaim deterministik berdasarkan `received_at` dan `event_id`, klaim basi memakai ambang waktu, dan penguncian menggunakan `FOR UPDATE SKIP LOCKED`. Penandaan pemrosesan mensyaratkan event masih belum diproses dan klaim dimiliki worker yang sama. Implementasi ini tidak menghapus event dan tidak menulis ledger.
- **Bukti uji unit dan crate:** `cargo test -p atago-admit` — 29 lulus; 17 uji database diabaikan pada jalur biasa karena dijalankan melalui gerbang database khusus.
- **Bukti uji database:** `scripts/test_db_worker.sh` lulus pada PostgreSQL 18.6. Migrasi `0001..0009` diterapkan pada cluster sementara; preflight ekstensi, hak worker, dan RLS lulus; seluruh 17/17 uji integrasi database worker lulus.
- **Gerbang tambahan:** `cargo fmt --all -- --check`, `cargo clippy --all-targets --features foundation-ed25519 -- -D warnings`, `bash -n scripts/test_db_worker.sh`, dan `git diff --check` lulus. Hook `check_secrets` juga lulus saat commit.
- **Status repository saat commit:** `e542161` tercatat sebagai HEAD dan `git status --short` bersih setelah commit.
- **Batas bukti:** ini membuktikan fondasi database worker dalam cakupan implementasi tersebut, bukan keseluruhan worker. Pemeriksaan eksplisit `role_name = 'WORKER'`, integrasi signer/KMS dan sumber kunci Owner, pemrosesan event end-to-end termasuk penerapan ledger, retry penuh, penanganan `ALREADY_APPLIED`, serta alur pending/karantina belum dinyatakan selesai atau teruji.
- **Status irisan:** 6B-2 selesai untuk cakupan di atas. **Langkah 6 tetap Berjalan** sampai kewajiban dan skenario Bagian 9 yang tersisa terbukti hijau.

## Irisan 6C-1: terapkan event dan retry rantai (ADR-0080, 2026-11-23)

- **Implementasi:** `atago-admit` kini bergantung pada `atago-core`. Modul baru: `entries_json` (baris jurnal menjadi `p_entries`), `chain_head`, `apply` (satu percobaan lewat `apply_admitted()`), `retry` (hanya `ChainFork` diulang, maksimal 8 percobaan ulang), `process` (transaksi baru per percobaan), `outcome`.
- **Bukti:** uji murni `entries_json` 6, `retry_loop` 7, `apply_pure` 8; `scripts/gates.sh` 13/13 hijau; `scripts/test_db_worker.sh` 17/17. Mutasi manual 22 dari 23 mutan terbunuh; yang selamat (`read_chain_head` pada genesis) hanya bisa dibuktikan lewat database.
- **Belum terbukti:** uji database untuk alur terapkan (tabrakan rantai nyata, `ALREADY_APPLIED` dengan kepala tidak bergeser, `read_chain_head`), karena butuh penanda tangan uji Ed25519 dan kunci di `server_seal_keys`. Skenario Bagian 9 nomor 10 dan 11 karena itu **belum hijau**.
- **TODO(spec) tetap terbuka:** apakah "maks. 8 kali" menghitung percobaan pertama; hasil akhir event yang bentrok `entry_id` antar-event; event `ADMIT_LEDGER` tanpa `body.entries` (ditolak database `23514`).
- **Berikutnya:** 6C-2 (penanda tangan uji dan uji database skenario 10 dan 11), lalu 6D (membaca data untuk `admit()`, sumber kunci owner), lalu 6E (pending, karantina `DUPLICATE_REVERSAL`, ADR-0078).
- Langkah 6 tetap **Berjalan**.

## Irisan 6C-2: uji database terapkan event (ADR-0081, 2026-11-23)

- **Implementasi:** hanya uji. `tests/db_apply.rs` (8 uji), penanda tangan seal uji dari seed tetap, dan `RacingSigner` yang menyuntik balapan rantai tepat antara baca kepala dan `apply_admitted()`. Dev-dependency `ed25519-dalek` di `atago-admit`.
- **Bukti:** `scripts/gates.sh` 13/13, `scripts/test_db_worker.sh` 17 + 8 hijau, tiga mutan manual terbunuh.
- **Terbukti sekarang:** genesis dan kepala rantai, rantai linear, replay `ALREADY_APPLIED` dengan kepala tidak bergeser, satu tabrakan diulang sekali, anggaran 9 percobaan habis menjadi `RetriesExhausted`, tabrakan `entry_id` tidak diulang, pending dan karantina disegel dengan dua hash nol, segel rusak ditolak database.
- **Skenario Bagian 9:** nomor 10 (sisi retry) dan 11 hijau pada tingkat terapkan. Belum penuh: sisi skema nomor 10 milik Langkah 5, dan jalur loop event (klaim, `admit()`, terapkan, tandai) belum ada sampai 6D.
- **TODO(spec) tetap terbuka:** "maks. 8 kali" menghitung percobaan pertama atau tidak; hasil akhir event yang bentrok `entry_id`; event `ADMIT_LEDGER` tanpa `body.entries`.
- **Berikutnya:** 6D (membaca data untuk `admit()`, sumber kunci owner, penandaan inbox), lalu 6E (pending, karantina `DUPLICATE_REVERSAL`).
- Langkah 6 tetap **Berjalan**.


## Irisan 6D-1: pembaca database untuk admit() (ADR-0082)

- **Implementasi:** `lookup_device.rs` (`read_device`), `lookup_actor.rs` (`read_actor`), `lookup_cert.rs` (`read_latest_cert`), `lookup_parent.rs` (`read_parent_evidence`). Baca-saja lewat `VerifiedTx`. Tanpa migrasi, tanpa perubahan `atago-core`.
- **Bukti:** `lookup_pure` 11 uji, `db_lookup` 15 uji hijau lewat `scripts/test_db_worker.sh` (db_worker 17, db_apply 8); `scripts/gates.sh` 13/13; mutan manual M1 sampai M6 terbunuh oleh asersi perilaku.
- **Catatan:** uji `readers_change_no_table` semula menghitung seluruh tabel lintas tenant dan gagal karena uji paralel; dibatasi ke tenant uji. Kode produksi tidak berubah.
- **TODO(spec) tetap terbuka:** sertifikat terbaru yang lebih sempit dapat menolak event sah permanen; `actors.status` tidak disaring (ADR-0029); baris inbox dengan `mldsa65_pub` NULL diklaim ulang tanpa batas.
- **Belum:** 6D-2 (perakitan `AdmitInput`, pemetaan `Decision` ke `AdmittedEvent`), ADR-0083 dan migrasi kepala perangkat (syarat 6D-3), 6D-3 (loop), ADR-0078 (syarat 6E). Langkah 6 tetap **Berjalan**.

## Irisan 6D-2: perakitan AdmitInput dan pemetaan Decision (ADR-0084)

- **Implementasi:** `admit_material.rs` (`payload_hints`, `AdmitMaterial`, `gather_material`: satu-satunya bagian yang menyentuh database, hanya lewat pembaca 6D-1 dan port kunci owner), `admit_input.rs` (`AdmitContext`, `build_admit_input`, murni, profil selalu `Production`), `apply_plan.rs` (`ApplyPlan`, `Disposition`, `plan_disposition`, murni). Varian galat baru `WorkerError::AdmissionInconsistent`. Tanpa migrasi dan tanpa perubahan `atago-core`. Keputusan D1 sampai D6 dan dua penajaman ada di ADR-0084 (Diterima).
- **Bukti:** `scripts/gates.sh` 13/13; `admit_input_pure` 19, `apply_plan_pure` 15, `db_material` 13 (lewat `scripts/test_db_worker.sh`) lulus; mutasi manual M1 sampai M10 (`scripts/mut6d2.sh`) semuanya terbunuh.
- **Batas bukti:** jalur sukses utuh dari baris inbox sampai `Decision::AdmitLedger` lewat `admit()` profil `Production` belum terbukti, karena check #5 butuh tanda tangan ML-DSA-65 sah dan `atago-admit` tidak punya penanda tangan ML-DSA. Pemetaan `Decision` ke `ApplyPlan` diuji dengan `Decision` yang diberikan langsung. Butuh satu fixture Production terekam yang dipilih bersama (6D-3 atau Langkah 7).
- **TODO(spec) baru:** tenant tanpa kunci owner membuat barisnya tidak diproses dan diklaim ulang tanpa batas atau alarm; sumber produksi kunci owner dan registri tipe belum diputuskan.
- **Belum:** loop klaim dan tandai serta penanganan `AdmissionInconsistent` (6D-3), ADR-0083 (migrasi kepala perangkat), `DUPLICATE_REVERSAL` (6E), ADR-0078 (aturan K1, wajib sebelum 6E).
- **Status irisan:** 6D-2 selesai untuk cakupan di atas. **Langkah 6 tetap Berjalan.**

## Irisan 6D-3: loop batch worker dan kepala perangkat (ADR-0083, ADR-0085)

- **Implementasi:** `batch_ports.rs` (`ServerClock`, `RejectLog`), `process_event.rs` (pemetaan murni hasil per baris), `process_batch.rs` (klaim, baca bahan, `admit()`, terapkan atau tolak, tandai). Migrasi `0010_apply_admitted_device_head.sql` menggeser kepala perangkat pada `PENDING_CAUSAL` dan `QUARANTINE` hanya bila baris benar-benar bertambah (ADR-0083). `claim_batch` mengurutkan `claimed_at NULLS FIRST, received_at, event_id`. Fixture Production dari `scripts/gen_6d3_fixture.py`.
- **Keputusan (ADR-0085, disetujui pemilik):** D1 kode tolak dicatat sebelum baris ditandai; D2 baris macet menghentikan perangkatnya saja; D6 `ADMIT_LEDGER` tanpa jurnal macet; D7 bentrok `entry_id` antar-event macet.
- **Bukti:** `scripts/gates.sh` 13/13; `db_process` 11, `db_material` 13, `db_worker` 18, `db_apply` 8, `db_lookup` 15 (lewat `scripts/test_db_worker.sh`); `process_outcome_pure` 25 dan `production_fixture_pure` 3; `scripts/test_db_roles.sh` hijau termasuk pergeseran kepala; `scripts/mut6d3.sh` 11 dari 11 mutan terbunuh, tanpa galat kompilasi.
- **Perbaikan di luar irisan:** uji `gathering_writes_nothing` (`db_material.rs`) menghitung baris lintas tenant dan gagal karena uji paralel; kini dibatasi ke satu tenant. Tiga entri `hex|` ditambahkan di `scripts/secrets_allowlist.txt` (kunci publik RFC 8032 tes 1 dan 2, serta kunci publik owner uji dari seed NOT-SECRET Vektor Emas 003).
- **Batas bukti:** cabang `EventAlreadyStored` hanya terbukti di uji murni, karena `apply_admitted()` mengembalikan `ALREADY_APPLIED` lebih dulu. `EntryIdCollision` dan `NoJournalRows` tidak punya fixture bertanda tangan untuk uji basis data. Mutan M2 (`reject_log_failure_does_not_mark_processed`) dan M4 (`invalid_device_halts_only_itself`, `stuck_row_halts_rest_of_same_device`) terkonfirmasi lewat nama uji.
- **TODO(spec) tetap terbuka:** nasib akhir event berjurnal kosong dan event dengan `entry_id` bentrok (REJECT atau karantina); asumsi `event_id` naik per perangkat; implementasi produksi `RejectLog` dan `ServerClock`; baris macet diklaim ulang tanpa batas atau alarm. Baris kepala perangkat di SAD Bagian 14 tetap `TODO(spec)` sampai SAD direvisi.
- **Koreksi urutan klaim (2026-11-23, ADR-0085 butir 3):** `NULLS FIRST` terbukti membiarkan baris baru menyalip baris macet satu perangkat (uji merah dulu, lalu hijau). `claim_batch` kini `ORDER BY received_at, event_id` plus `NOT EXISTS` per perangkat. Mutan M1 ditulis ulang, M12 sampai M15 ditambah; 15 dari 15 terbunuh oleh uji yang dituju. Empat uji klaim lama dipindah ke satu perangkat per event. TODO(spec): klaim worker serentak yang belum di-commit tidak terlihat subkueri (penjaga: SAD 7.2); baris macet menahan perangkatnya tanpa batas dan tanpa alarm; `DEVICE_CHAIN_GAP` utuh lewat `admit()` butuh fixture tiga event ber-ML-DSA; segel tidak mencakup `p_new_device_head`.
- **Belum:** 6E (pending, karantina `DUPLICATE_REVERSAL`, ADR-0078), skenario Bagian 9 nomor 10, 11, 16, dan separuh nomor 17 secara menyeluruh. **Langkah 6 tetap Berjalan.**

## Irisan 6E-1: pemrosesan ulang event PENDING_CAUSAL (ADR-0078)

- **Implementasi:** `pending_reprocess.rs` (daftar pending, K1 lewat `for_pending_reprocess`, rekursi sampai `MAX_REPROCESS_DEPTH`), `apply_with_duplicate_reversal_fallback` di `process.rs` (satu fungsi untuk jalur normal dan pemrosesan ulang), migrasi `0011_apply_admitted_nullable_device_head.sql` (kepala NULL hanya sah untuk event yang sedang pending; NULL tidak pernah menggeser kepala). `REJECT` saat pemrosesan ulang menjadi `Stuck(ReprocessRejected)`, pending tetap. Galat dibawa di `reprocess_error` dan `cascade_error`, tidak ditelan.
- **Keputusan (disetujui pemilik):** D3 = A (NULL hanya untuk event pending), D4 = A (sapuan pending yatim dicatat `TODO(spec)`, dikerjakan di 6E-2).
- **Bukti:** `scripts/gates.sh` 13/13; `scripts/test_db_worker.sh` hijau: `db_pending_causal` 10, `db_process` 11, `db_lookup` 15, `db_material` 13, `db_apply` 8; `scripts/mut6e.sh` N1 sampai N10 semuanya terbunuh oleh uji yang gagal sungguhan.
- **Batas bukti:** uji `a_new_pending_with_a_null_head_is_refused` tidak membunuh mutan mana pun. Kaskade pending, `reprocess_error` dan `cascade_error` berisi galat nyata, serta penjaga `device_id` pending tidak terjangkau uji. Induk dan reversal pertama ditanam langsung ke ledger. Mutasi manual.
- **TODO(spec) tetap terbuka:** pending yatim bila worker mati sebelum pemicu (6E-2); batas jumlah pending per tenant; pelepasan karantina `DUPLICATE_REVERSAL` dan karantina perangkat yang kembali ACTIVE; ulangan `admit()` pada pending masih bisa ditolak #9 atau #8 tanpa alarm; baris kepala perangkat di SAD Bagian 14 menunggu revisi SAD.
- **Belum:** 6E-2, skenario Bagian 9 nomor 10, 11, 16, dan separuh nomor 17 secara menyeluruh. **Langkah 6 tetap Berjalan.**

## Irisan 6E-2: sapuan pending yatim dan jeda ulang (ADR-0087)

- **Implementasi:** `pending_sweep.rs` (`sweep_orphan_pendings`, `list_orphan_pendings`, `sweep_cutoff`, `sweep_due`, `SweepReport`), migrasi `0012_pending_last_attempt.sql` (kolom `last_attempt_at_us` dan prosedur `note_pending_attempt`, satu-satunya penulis, `EXECUTE` hanya untuk `atago_admit`), pencatatan percobaan pada hasil `Stuck` di `report_for` (`mark_error` membawa galat), dan `process_batch` menyapu di awal tiap pass (`BatchReport.sweep`). Jeda 2 menit disaring di SQL supaya yatim yang istirahat tidak menghabiskan jatah `SWEEP_LIMIT`.
- **Keputusan (disetujui pemilik):** pilihan B (kolom dan prosedur, bukan hanya mencatat risiko), jeda 2 menit, `SWEEP_LIMIT` = `CLAIM_BATCH_LIMIT`, sapuan di awal pass, galat non-fatal tidak menahan klaim. Tiga keputusan prosedur (waktu negatif ditolak, `GREATEST`, baris hilang bukan galat) belum dikonfirmasi satu per satu.
- **Bukti:** `scripts/gates.sh` 13/13; `scripts/test_db_worker.sh` hijau: `db_pending_causal` 17, `db_pending_sweep` 7, `db_process` 11, `db_material` 13, `db_lookup` 15, `db_apply` 8; `scripts/test_db_roles.sh` hijau; uji murni `pending_sweep_pure` 9 dan `pending_sweep_cutoff_pure` 3; `scripts/mut6e2.sh` S1 sampai S11 semuanya terbunuh oleh uji yang gagal sungguhan (S4b selamat dulu, uji diperkuat, lalu terbunuh).
- **Batas bukti:** baris pending di uji batas dan urutan adalah baris tiruan tanpa `sync_inbox` (hanya penjadwalan, bukan pemrosesan penuh). Galat fatal dari sapuan, `sweep_error` non-fatal, `mark_error` berisi galat nyata, dan kaskade tidak terjangkau uji. Filter tenant pada query sapuan tidak dimutasi. Mutasi manual.
- **TODO(spec) tetap terbuka:** yatim macet permanen (misalnya `CLOCK_DRIFT`) dicoba tiap 2 menit tanpa alarm; `apply_admitted()` tampaknya tidak membandingkan `p_tenant_id` dengan tenant sesi; batas jumlah pending per tenant; pelepasan karantina `DUPLICATE_REVERSAL` dan karantina perangkat yang kembali ACTIVE; revisi SAD 7.4, 7.5, dan Bagian 14 (kolom dan prosedur baru, wewenang pemilik dokumen).
- **Catatan Langkah 5:** migrasi 0012 dibuat setelah Langkah 5 Selesai. Langkah 5 tidak dibuka kembali.
- **Belum:** skenario Bagian 9 nomor 10, 11, 16, dan separuh nomor 17 secara menyeluruh, implementasi produksi `RejectLog` dan `ServerClock`, serta jalur sukses utuh lewat `admit()` profil Production. **Langkah 6 tetap Berjalan.**

## Irisan 6F-1: jam server dan log kode tolak (ADR-0088)

- **Implementasi:** `ServerClock::now_micros` menjadi `Result<i64, WorkerError>`; `SystemClock` tidak lagi menelan galat (sebelumnya jam sebelum epoch menjadi 0 dan luapan menjadi `i64::MAX`, yang membuat #9 menolak event sah secara permanen) dan memakai `micros_from_system_time`; `WorkerError::ClockUnavailable` (batch-fatal) dan `RejectLogFailed` (bukan batch-fatal); `reject_log.rs` dengan `WriterRejectLog<W: Write>` dan `format_reject_line`. Log aplikasi, bukan tabel; tanpa migrasi dan tanpa dependensi baru.
- **Keputusan (disetujui pemilik):** log aplikasi untuk kode tolak, sink `std::io::Write`, jam dapat gagal. Daftar batch-fatal ADR-0085 butir 6 bertambah satu varian.
- **Bukti:** `scripts/gates.sh` 13/13; `system_clock_pure` 9, `reject_log_pure` 7; `scripts/test_db_worker.sh` hijau: `db_pending_causal` 20 (3 uji baru `every_clock_read_is_batch_fatal_*`), `db_pending_sweep` 7, `db_process` 11, `db_material` 13, `db_lookup` 15, `db_apply` 8; `scripts/mut6f1.sh` 14 dari 14 mutan terbunuh (D1 sampai D6 selamat dulu, lalu terbunuh setelah uji ditambahkan).
- **Batas bukti:** tiga uji jam tidak pernah merah karena perilaku (kode sudah benar saat ditulis); jam gagal hanya diuji di tiga skenario dan satu pembacaan per putaran; `WriterRejectLog` belum diuji lewat `process_batch`, dan `Mutex` beracun tidak punya uji; cabang jam sebelum epoch hanya lewat fungsi murni. Mutasi manual.
- **TODO(spec) tetap terbuka:** belum ada biner yang memasang `SystemClock` dan `WriterRejectLog`; kebijakan sinkronisasi jam (NTP); tempat penyimpanan kode tolak yang tahan lama untuk audit.
- **Belum:** uji loop untuk skenario Bagian 9 nomor 10, 11, 16, dan separuh nomor 17 (6F-2 dan 6F-3), KMS produksi dan sumber kunci owner, serta jalur sukses utuh lewat `admit()` profil Production. **Langkah 6 tetap Berjalan.**

## Irisan 6F-2: skenario 10, 11, dan 17 lewat loop (ADR-0089)

- **Implementasi:** hanya uji dan alat uji; tanpa kode produksi dan tanpa migrasi. `db_process.rs` naik ke 16 uji; `scripts/test_db_worker.sh` menerima `ATAGO_DB_TESTS` (nama tidak dikenal ditolak); `scripts/mut6f2.sh` mencetak nama uji yang membunuh tiap mutan.
- **Skenario 17 (kepala tidak bergerak):** jam +15 menit + 1 µs menjadi `REJECT/CLOCK_DRIFT` tercatat di log, baris ditandai, ledger kosong, kepala perangkat tetap; tepat 15 menit tetap diterapkan.
- **Skenario 10 (retry tanpa fork):** satu tabrakan dicoba ulang dan rantai linear; tabrakan di setiap percobaan menjadi `Stuck(RetriesExhausted)`, tanpa menandai baris dan tanpa menggeser kepala.
- **Skenario 11 (replay):** temuan, bukan bukti. Replay setelah crash antara apply dan tandai menghasilkan `REJECT/DEVICE_CHAIN_GAP` di log, bukan `ALREADY_APPLIED` (SAD 7.3 butir 5), karena `admit()` berjalan lebih dulu dan #8 melihat kepala yang sudah bergeser. Ledger dan kepala tetap benar. Pemilik memilih opsi B (periksa `event_id` di ledger sebelum `admit()`), dikerjakan di Irisan 6F-2b (ADR-0090).
- **Bukti:** `scripts/gates.sh` 13/13; `db_process` 16 dan suite lain hijau lewat `scripts/test_db_worker.sh`; `scripts/mut6f2.sh` 5 dari 5 mutan terbunuh (S17-1, S17-2, S10-1, S10-2, S10-3).
- **Batas bukti:** uji skenario 10 dan 17 tidak pernah merah karena perilaku (buktinya mutan); asersi kepala tidak bergerak tanpa mutan sendiri; kepala rantai global tidak dibaca langsung; crash disimulasikan, bukan sungguhan; skenario 11 hanya karakterisasi. Mutasi manual.
- **Belum:** 6F-2b (skenario 11 penuh), 6F-3 (skenario 16, dua worker), skenario 11 untuk event pending dan karantina (TODO(spec)), revisi teks SAD 7.3. **Langkah 6 tetap Berjalan.**

## Irisan 6F-2b: ALREADY_APPLIED sebelum admit() (ADR-0090)

- **Implementasi:** `lookup_event.rs` (`read_event_in_ledger`, baca-saja) dan `finish_if_already_in_ledger` di `process_batch.rs`: baris yang event-nya sudah ada di ledger selesai sebagai `Completion::AlreadyApplied` sebelum `admit()`, tanpa catatan kode tolak. Galat baca menjadi `Stuck` atau batch-fatal, tidak dibaca sebagai "tidak ada". Tanpa migrasi dan tanpa perubahan `atago-core`.
- **Skenario 11 (replay):** hijau lewat loop untuk event yang sudah di ledger. Sebelumnya `REJECT/DEVICE_CHAIN_GAP` (ADR-0089 keputusan 3). Uji merah dulu, lalu hijau.
- **Bukti:** `scripts/gates.sh` 13/13; `scripts/test_db_worker.sh` hijau (`db_lookup` 18, `db_process` 16); `scripts/mut6f2b.sh`: M-a, M-c, M-d terbunuh oleh uji yang dituju, M-b selamat.
- **Batas bukti:** M-b (filter tenant eksplisit) selamat dan konsisten dengan RLS, tidak dibuktikan setara terpisah. Tiga uji `db_lookup` baru tidak pernah merah karena perilaku. Cabang galat baca tidak terjangkau uji. Crash disimulasikan. Mutasi manual.
- **Catatan perbaikan:** tiga uji baru semula gagal karena tag tenant bentrok dengan `db_worker.rs` (cacat fixture, bukan kode produksi); diganti `0x31` sampai `0x34`.
- **TODO(spec) tetap terbuka:** skenario 11 untuk event pending dan karantina; revisi teks SAD 7.3 (urutan periksa ledger sebelum `admit()`, wewenang pemilik dokumen); pemeriksaan dan penerapan tidak atomik (penjaga: SAD 7.2).
- **Belum:** 6F-3 (skenario 16, dua worker), skenario 11 penuh untuk pending dan karantina, biner yang memasang `SystemClock` dan `WriterRejectLog`, KMS produksi dan sumber kunci owner, jalur sukses utuh lewat `admit()` profil Production. **Langkah 6 tetap Berjalan.**

## Irisan 6F-3: dua koneksi berebut satu rantai (ADR-0091)

- **Implementasi:** hanya uji. `two_threads_race_one_chain` di `db_process.rs` (17 uji) dengan `GatedSigner` yang memaksa dua segel pertama bertabrakan; satu thread menjalankan `process_batch`, satu lagi `apply_event_with_retry`. Tanpa kode produksi dan tanpa migrasi.
- **Skenario 16:** satu rantai dari genesis terbukti untuk satu loop dan satu penerap pesaing pada tenant yang sama. Belum dua loop penuh.
- **Bukti:** enam putaran hijau; `scripts/mut6f3.sh` M1 sampai M4 terbunuh (M4 hanya oleh uji klaim lama di `db_worker`, lewat timeout).
- **Batas bukti:** bukan dua loop penuh; uji tidak pernah merah karena perilaku; kepala perangkat tidak diasersi; perangkat sama tidak diuji; mutasi manual.
- **Belum:** skenario 16 penuh dan 17 skenario ulang di Langkah 7 (`atago-sim`), skenario 11 untuk pending dan karantina, pemasangan `SystemClock` dan `WriterRejectLog`, KMS produksi dan sumber kunci owner. **Langkah 6 tetap Berjalan.**


## Irisan 6F-2c: ALREADY_APPLIED untuk pending dan karantina (ADR-0092)

- **Implementasi:** `read_event_already_recorded` di `lookup_event.rs` memeriksa keberadaan `(tenant_id, event_id)` pada `append_only_ledger`, `pending_causal_events`, dan `quarantined_deltas` (baca-saja), dipanggil oleh `finish_if_already_recorded` di `process_batch.rs` sebelum `admit()`. Tanpa migrasi dan tanpa perubahan `atago-core`.
- **Skenario 11 (replay):** hijau lewat loop untuk event di ledger, `pending_causal_events`, maupun `quarantined_deltas` (`AlreadyApplied`, tanpa `RejectLog`, kepala perangkat tetap).
- **Bukti:** `scripts/gates.sh` 13/13; `scripts/test_db_worker.sh` hijau (`db_lookup` 22/22, `db_process` 19/19, `db_pending_causal` 20/20, `db_pending_sweep` 7/7); `scripts/mut6f2c.sh`: M1–M4 terbunuh oleh uji yang dituju, M5 selamat (konsisten dengan RLS).
- **Batas bukti:** M5 selamat dan tidak diuji tanpa RLS; 4 uji `db_lookup` baru tidak pernah merah karena perilaku; cabang galat baca tidak terjangkau uji; crash disimulasikan; mutasi manual.
- **Belum:** skenario 16 penuh dan 17 skenario ulang di Langkah 7 (`atago-sim`), revisi teks SAD 7.3, pemasangan `SystemClock` dan `WriterRejectLog`, KMS produksi dan sumber kunci owner. **Langkah 6 tetap Berjalan.**

## Irisan 6F-4: dua loop worker penuh berebut satu rantai (ADR-0094)

- **Implementasi:** hanya uji dan skrip mutasi; tanpa kode produksi dan tanpa migrasi SQL. `two_worker_loops_race_one_chain` di `crates/atago-admit/tests/db_process.rs` (20 uji) menjalankan dua thread `process_batch` penuh secara paralel pada satu tenant (dua perangkat berbeda, keduanya lolos `admit()` profil `Production` dengan `SoftwareMldsa65DeviceSigner` dari ADR-0093, penyisipan bertahap, pintu tahan `GatedSigner`, 6 putaran berturut-turut, asersi 3 segel, 2 baris ledger linear dari 1 genesis, `processed_at` terisi, dan kedua `device_head_hash` sesuai `next_device_head`). `zeroize` ditambahkan ke `[dev-dependencies]` `atago-admit` tanpa paket baru di `Cargo.lock`.
- **Skenario 16:** penuh hijau di jalur dua loop `process_batch` PostgreSQL (melengkapi 6F-3 yang baru mengadu satu loop dengan satu `apply_event_with_retry`).
- **Bukti:** `scripts/test_db_worker.sh` hijau (`db_process` 20/20, `db_worker` 21/21, `db_apply` 8/8, `db_lookup` 22/22, `db_material` 13/13, `db_pending_causal` 20/20, `db_pending_sweep` 7/7); `scripts/gates.sh` 13/13 hijau; `scripts/mut6f4.sh` M1–M3 terbunuh oleh `two_worker_loops_race_one_chain` (dan uji terkait), M4 selamat di `db_process` dan terbunuh di `db_worker`.
- **Batas bukti:** M4 tidak terbunuh oleh uji baru karena penyisipan bertahap; tanda tangan ML-DSA-65 perangkat kedua bukan uji silang eksternal independen (bertumpu pada ADR-0037/ADR-0043); tabrakan dipicu pintu `Condvar`; uji tidak pernah merah karena perilaku; mutasi manual.
- **Belum:** pemasangan `SystemClock` dan `WriterRejectLog` pada biner, KMS produksi dan sumber kunci owner serta registri tipe, revisi teks SAD 7.3, serta pengulangan 17 skenario dan simulasi deterministik Skenario 16 di Langkah 7 (`atago-sim`). **Langkah 6 tetap Berjalan.**

## Irisan 6F-5: jam server dan log kode tolak produksi lewat `process_batch` (ADR-0095)

- **Implementasi:** hanya uji dan skrip mutasi; tanpa kode produksi, migrasi, dan dependensi baru. `db_process.rs` naik ke 23 uji, `reject_log_pure.rs` ke 8 uji, `scripts/mut6f5.sh` baru. Tidak ada biner: `crates/atago-admit` tidak punya `main.rs`, `src/bin`, maupun `[[bin]]`, dan sumber kunci owner, penanda tangan segel, serta sesi worker masih `TODO(spec)`.
- **Bukti:** `scripts/gates.sh` 13/13; `scripts/test_db_worker.sh` penuh lulus (`WORKER DATABASE TEST PASSED`); `scripts/mut6f5.sh`: BASE selamat, W1 sampai W7 terbunuh (W1 hanya oleh uji jendela `processed_at`, uji tolak tetap hijau).
- **Batas bukti:** uji tidak pernah merah karena perilaku; jalur sukses dengan jam asli tidak terbukti (fixture bertanggal 2026-11-01, sehingga uji bergantung pada tanggal mesin setelah 2026-11-01T00:15Z); `ClockUnavailable` tidak dapat dipaksa pada jam asli; W6 belum dibedakan asersi atau panik sink; sink hanya penampung memori; mutasi manual.
- **Belum:** biner worker, KMS produksi dan sumber kunci owner, kebijakan NTP, tempat penyimpanan log audit yang tahan lama, revisi teks SAD 7.3, serta pengulangan 17 skenario dan simulasi deterministik skenario 16 di Langkah 7 (`atago-sim`). **Langkah 6 tetap Berjalan.**

## Irisan 6F-6: jalur sukses dengan jam asli dan fixture segar (ADR-0096)

- **Implementasi:** hanya uji dan skrip mutasi; tanpa kode produksi, migrasi, vektor emas, sidik jari korpus, dan perubahan `Cargo.toml`. Satu uji baru di `crates/atago-admit/tests/db_process.rs`: `fresh_fixture_success_path_with_real_clock`. Fixture segar sepenuhnya (tenant, perangkat, aktor, owner, sertifikat, sesi) ditandatangani saat uji berjalan dari jam asli; sertifikat berjendela `now ± 1 jam`; ML-DSA-65 lewat `SoftwareMldsa65DeviceSigner`. Helper `truncate_shared_state` hanya dipakai uji ini. `scripts/mut6f6.sh` baru (mode `100755`).
- **Bukti:** `scripts/gates.sh` 13/13 (`OK gates`; gerbang `fmt` sempat gagal pada dua baris uji baru dan ditambal tanpa `cargo fmt` global); `scripts/test_db_worker.sh` penuh `WORKER DATABASE TEST PASSED`; `scripts/mut6f6.sh`: BASE selamat, M1 (`Ok(0)`) dan M3 (tanggal fixture) terbunuh lewat `Rejected(ClockDrift)` pada uji baru, M2 (`Ok(i64::MAX)`) terbunuh lewat `sqlstate 22008` (luapan `timestamptz`); pemulihan `OK: batch_ports.rs sama dengan git`.
- **Batas bukti:** uji tidak pernah merah karena perilaku awal; daya tangkap berasal dari mutan buatan tangan. M1 sampai M3 menyentuh `clock_now` untuk #9, dan M2 membunuh lewat jalur berbeda dari ClockDrift. Tanda tangan ML-DSA-65 dibuat oleh `SoftwareMldsa65DeviceSigner`, bukan alat independen. Tidak diuji lintas mesin atau terhadap jam tersinkron. Uji `real_clock_*` ADR-0095 tetap bergantung pada tanggal mesin.
- **Belum:** ADR-0097 (kebijakan NTP dan sesi worker per tenant) dan ADR-0098 (sumber kunci owner, penanda tangan segel, retensi log audit) berstatus **Diusulkan** dan menunggu keputusan pemilik. Biner worker, KMS produksi, revisi teks SAD 7.3, serta pengulangan 17 skenario dan simulasi deterministik skenario 16 di Langkah 7 (`atago-sim`). **Langkah 6 tetap Berjalan.**

## Irisan 6G-1: ADR-0100 dan penguraian konfigurasi worker (ADR-0100)

- **Implementasi:** hanya penguraian teks yang murni, tanpa biner, akses berkas, database, dan perubahan `Cargo.toml`. `crates/atago-admit/src/config_error.rs` (`ConfigError`, 13 varian), `worker_config.rs` (`parse_worker_config`, `WorkerConfig`, `TenantEntry`, `EventTypeEntry`), dua baris `pub mod` di `lib.rs`, uji `worker_config_pure.rs` (8) dan `worker_config_edge_pure.rs` (11), serta `scripts/mut6g1.sh` (mode `100755`). Format `kunci = nilai` dengan komentar `#`; `worker_id`, `seal_key_id`, `tenant`, dan `event_type` (wajib `schemas=` dan `step_up=`, tanpa nilai bawaan); daftar tipe atau tenant kosong ditolak; nama tipe `approve` ditolak; nilai ganda ditolak.
- **Bukti:** 19 uji hijau, suite lama `errors` 3/3, `cargo clippy -p atago-admit --all-targets -- -D warnings` bersih, `scripts/gates.sh` 13/13 (`OK gates`), `scripts/mut6g1.sh`: BASE hijau, 12 mutan terbunuh, 0 selamat, 0 tidak sah, `worker_config.rs` pulih utuh (sha256 sama). Lari pertama skrip mutasi tidak sah karena pola galat kompilasi terlalu lebar; pola diperbaiki lalu skrip dijalankan ulang dari awal.
- **Batas bukti:** uji batas hijau sejak lahir, daya tangkapnya hanya dari mutan buatan tangan; mutasi hanya pada `worker_config.rs`; beberapa mutan dibunuh oleh uji yang sama (M4 dan M5, M8 dan M9) sehingga bentuk salah yang menangkapnya tidak terlihat; pengurai menerima heks huruf besar dan ADR tidak mengunci perilaku itu; `test_db_worker.sh` tidak dijalankan karena irisan tidak menyentuh database.
- **Keputusan pemilik (2026-11-25):** tenant yang dikeluarkan tidak dicoba lagi sampai proses dimulai ulang; bila semua tenant dikeluarkan, proses berhenti dengan kode keluar bukan nol (belum diimplementasikan, irisan 6G-3). ADR-0099 disetujui seluruhnya.
- **Belum:** 6G-2 (`FileOwnerKeys`), 6G-3 (loop multi-tenant dan kebijakan galat), 6G-4 (kunci segel uji di balik fitur Cargo, perluasan `check_no_foundation.sh`, `main.rs`, `[[bin]]`). Sumber sandi, TLS, dan peran database yang boleh login, asal baris `server_seal_keys`, ADR-0098, rotasi kunci owner, dan ruang nama aksi `approve` tetap `TODO(spec)`. **Langkah 6 tetap Berjalan.**

## Irisan 6G-2: pemuat kunci publik owner dari berkas (ADR-0099)

- **Implementasi:** pemuat berkas kunci publik owner yang gagal-tertutup saat mulai berjalan, tanpa biner, database, perubahan `WorkerError`, atau perubahan `Cargo.toml`. `crates/atago-admit/src/file_owner_keys.rs` (244 baris: `FileOwnerKeys`, `OwnerKeyConfigError`, `OwnerKeyLoadError`), satu baris `pub mod file_owner_keys;` di `lib.rs`, uji `file_owner_keys_pure.rs` (9) dan `file_owner_keys_io.rs` (5), serta `scripts/mut6g2.sh` (mode `100755`). Format berkas teks UTF-8 `<32 heks tenant_id> <64 heks kunci publik Ed25519>` dengan komentar `#`; dibaca sekali ke memori (`BTreeMap`) dan melayani trait `TrustedOwnerKeys`; berkas hilang, kosong, salah bentuk, `tenant_id` ganda (baik kunci sama maupun berbeda), atau tenant konfigurasi tanpa kunci ditolak saat mulai; kunci ekstra milik tenant lain tetap diizinkan; keluaran `Debug` dan `Display` tidak membocorkan byte kunci mentah.
- **Bukti:** 14 uji baru hijau (`file_owner_keys_pure` 9, `file_owner_keys_io` 5), `cargo clippy -p atago-admit --all-targets -- -D warnings` bersih, `rustfmt` bersih, `scripts/gates.sh` 13/13 (`OK gates`, kode keluar 0), dan `scripts/mut6g2.sh`: BASE hijau, 10 mutan (M1 sampai M10) semuanya terbunuh oleh uji yang dituju, 0 selamat, 0 tidak sah, `file_owner_keys.rs` pulih utuh (`sha256` `86e86c30...becfd`). Pada lari mutasi pertama `M10` sempat selamat karena `Debug` bawaan Rust mencetak byte sebagai angka desimal; asersi uji diperkuat lalu seluruh mutan terbunuh.
- **Batas bukti:** semua uji hijau sejak lahir setelah kode ditulis sehingga daya tangkap berasal dari mutan buatan tangan; hak akses berkas di level sistem operasi (`chmod` / kepemilikan operator) tidak diuji oleh kode; `scripts/test_db_worker.sh` tidak dijalankan karena irisan ini tidak menyentuh database.
- **Belum:** 6G-3 (loop multi-tenant berurutan dan kebijakan galat), 6G-4 (kunci segel uji di balik fitur Cargo, perluasan `check_no_foundation.sh`, `main.rs`, `[[bin]]`). Sumber sandi, TLS, dan peran database yang boleh login, asal baris `server_seal_keys`, ADR-0098, rotasi kunci owner, aturan pemilihan sertifikat, dan ruang nama aksi `approve` tetap `TODO(spec)`. **Langkah 6 tetap Berjalan.**

## Irisan 6G-3: loop multi-tenant berurutan dan kebijakan galat (ADR-0097, ADR-0100)

- **Implementasi:** penggerak putaran multi-tenant berurutan dan pembangun `TypeRegistry` dari konfigurasi tanpa biner, koneksi database, perubahan `WorkerError`, atau perubahan `Cargo.toml`. `crates/atago-admit/src/tenant_loop.rs` (268 baris: `build_type_registry`, `is_tenant_evictable`, `TenantEviction`, `TenantBatchOutcome`, `RoundReport`, `LoopStopError`, dan `TenantLoopRunner` dengan `from_config`, `run_round`, `run_once`, `run_loop`, serta `run_polling_loop`), satu baris `pub mod tenant_loop;` di `lib.rs`, uji murni `crates/atago-admit/tests/tenant_loop_pure.rs` (9 uji), serta `scripts/mut6g3.sh` (mode `100755`). Dalam satu putaran, tenant diproses berurutan; galat sesi/identitas (`SessionNotActive`, `SessionTenantMismatch`, `InvalidWorkerId`) hanya mengeluarkan tenant terkait tanpa dicoba ulang sampai proses dimulai ulang, sedangkan galat lain langsung menghentikan putaran (`LoopStopError::Fatal`); mode `--once` keluar dengan galat jika ada tenant dikeluarkan; mode loop mengamati tiap putaran (`on_round`), menjeda `POLL_INTERVAL_MS`, dan berhenti dengan `LoopStopError::AllTenantsEvicted` bila seluruh tenant habis dikeluarkan.
- **Bukti:** 9 uji baru di `tenant_loop_pure` hijau (ditulis merah lebih dulu sebelum kode produksi ada), `cargo clippy -p atago-admit --all-targets -- -D warnings` bersih, `rustfmt` bersih, `scripts/gates.sh` 13/13 (`OK gates`, kode keluar 0), dan `scripts/mut6g3.sh`: BASE hijau, 12 mutan (M1 sampai M12) semuanya terbunuh oleh uji yang dituju, 0 selamat, 0 tidak sah, `tenant_loop.rs` pulih utuh (`sha256` `5ae86823...4e628`).
- **Batas bukti:** putaran diuji memakai closure tiruan pengganti `process_batch` (murni), belum terhubung ke koneksi PostgreSQL nyata maupun biner CLI (dikerjakan di 6G-4); `InvalidWorkerId` mengeluarkan tenant satu per satu sesuai pengelompokan ADR-0100 butir 4; gangguan `SealSignerUnavailable` menghasilkan baris `Stuck` di dalam `BatchReport` tanpa menghentikan putaran; mutasi dilakukan manual dan `Display` pada `LoopStopError` tidak dimutasi.
- **Belum:** 6G-4 (kunci segel uji di balik fitur Cargo `insecure-test-seal-key`, perluasan `scripts/check_no_foundation.sh`, `main.rs`, dan `[[bin]]`). Sumber sandi, TLS, dan peran database yang boleh login, asal baris `server_seal_keys`, ADR-0098, rotasi kunci owner, aturan pemilihan sertifikat, dan ruang nama aksi `approve` tetap `TODO(spec)`. **Langkah 6 tetap Berjalan.**

## Irisan 6G-4: biner worker, kunci segel uji di balik fitur Cargo, dan perbaikan isolasi uji (ADR-0101)

- **Implementasi (dasar dari sesi Gemini, ditambal sesi lanjutan):** biner `atago-admit` dengan `main.rs` dan `[[bin]]`; `cli.rs` (479 baris, pengurai argumen murni: `DuplicateFlag`, `MissingRequiredFlag`, `InvalidPort`, `UnknownFlag`, `UnexpectedPositional`, `EmptyValue`, `MissingValue`, `--help`); `test_seal_signer.rs` (`TestFileSealSigner`, `SealSignerError` tanpa benih, `Debug` manual hanya `key_id`); fitur Cargo `insecure-test-seal-key = ["dep:ed25519-dalek", "dep:zeroize"]` (keduanya `optional`, `default = []`); `scripts/check_no_foundation.sh` diperluas agar fitur uji tidak bocor ke graf produksi; `scripts/test_db_worker.sh` ditambah suite `db_binary`; `scripts/mut6g4.sh` (13 mutan); `docs/adr/0101-insecure-test-seal-key-and-worker-binary.md`.
- **Perbaikan isolasi sesi ini (dua berkas uji):** (a) `tests/cli_args_pure.rs` +5 uji duplikat flag (`--db-host`, `--db-name`, `--db-user` lewat `set_string`; `--db-port` lewat `set_port`; `--once` lewat inline), membunuh M7a, M7c, M7d sehingga `scripts/mut6g4.sh` dari 10/13 menjadi 13/13; (b) `tests/db_binary.rs` `TRUNCATE` diperluas dari 7 ke 12 tabel (+ `atago.sessions`, `atago.actors`, `atago.tenant_devices`, `atago.tenants`, `atago.server_seal_keys`). Akar masalah: `db_worker` (`test_id(0x66)`) menyisipkan sesi `66666666-...` di klaster sementara yang dipakai bersama; `db_binary` (`[0x66u8; 16]`) menyisipkan sesi dengan UUID yang sama tanpa `ON CONFLICT`, melanggar `sessions_pkey`. Asersi tidak dilonggarkan.
- **Allowlist rahasia (sesi ini):** dua entri `file|` di `scripts/secrets_allowlist.txt` untuk seed uji tetap di `tests/db_binary.rs` (byte `0x64`) dan `tests/test_seal_signer_pure.rs` (byte `0x07` dan `0x00`); keduanya berlabel `NOT-SECRET` di berkas uji. `scripts/check_secrets.sh --staged` dan `scripts/check_secrets.sh` (mode full) keduanya bersih; `scripts/test_check_secrets.sh` 31/31.
- **Bukti:** `cargo test -p atago-admit --test cli_args_pure` 9/9; `scripts/mut6g4.sh` 13/13 terbunuh, berkas pulih utuh; `scripts/test_db_worker.sh` `=== WORKER DATABASE TEST PASSED ===` (8 suite, `db_binary` 1 passed); `cargo fmt --all -- --check` bersih; `scripts/check_secrets.sh --staged` dan `scripts/check_secrets.sh` bersih; `scripts/test_check_secrets.sh` 31/31; `scripts/gates.sh` 13/13 LULUS. Commit: `84ccca2`.
- **Batas bukti:** tinjauan manual penuh `cli.rs`, `main.rs`, `test_seal_signer.rs` terhadap batas ~40 baris per fungsi, konstanta bernama, dan larangan `unwrap`/`expect`/`panic` di luar `#[cfg(test)]` belum dilakukan (pagar mekanis hijau, bukan audit manual); `ed25519-dalek` di `atago-admit` tanpa fitur `zeroize` sehingga `SigningKey` mungkin tidak dibersihkan dari RAM (kunci uji berlabel tidak aman; sisa untuk ADR-0101); isolasi suite PostgreSQL yang berbagi satu klaster rapuh; byte `0x66` dipakai bersama `db_worker` dan `db_binary`. Temuan hook `check_secrets` pada commit pertama (dua untai 64-hex di `db_binary.rs` dan `test_seal_signer_pure.rs`) ditutup lewat dua entri `file|` di `scripts/secrets_allowlist.txt` dengan label `NOT-SECRET`. Catatan alur kerja: `gates.sh` mode `secrets` memeriksa index, jadi berkas baru hanya tercakup setelah `git add`; urutan yang benar untuk commit baru adalah `git add` → `gates.sh` → `git commit`.
- **Belum:** Langkah 7 (`atago-sim`), ADR-0098 (Diusulkan), revisi teks SAD 7.3. **Langkah 6 tetap Berjalan.**
