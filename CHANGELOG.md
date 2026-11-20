# Changelog

Format mengikuti [Keep a Changelog](https://keepachangelog.com/). Versi mengikuti SAD v0.4.3.

## [Unreleased]

### Changed (gerbang mesin, ADR-0058)
- `scripts/gates.sh` kini 8 gerbang: fmt, secrets, produksi, clippy, test, uji check_secrets, uji gates, uji gates strict. `--fast`: fmt, secrets, produksi cepat.
- Gerbang secrets memakai `env -u SECRETS_ROOT -u SECRETS_ALLOWLIST`. Empat penimpa baru `GATE_CMD_*`. `pre-push` membuangnya beserta `SECRETS_ROOT` dan `SECRETS_ALLOWLIST`.
- `test_gates.sh` 79 uji, `test_gates_strict.sh` 103 uji, `test_check_secrets.sh` 31 uji. Mutasi: `mutation_check_gates.sh` 39 mutan dan `mutation_check_gates_strict.sh` 32 mutan, semuanya terbunuh.
- `CLAUDE.md` Bagian 3: kalimat gerbang kini menyebut 8 gerbang dan mode `--fast` (ADR-0058).

### Fixed
- `CLAUDE.md`: rujukan versi SAD di baris 4 dikoreksi menjadi 0.4.3 (sebelumnya tertulis 0.4.2).

### Added (vault, sinyal hapus kunci dari RAM, ADR-0055 commit B)
- `VaultGate::take_key_wipe_request()` (`#[must_use]`): true sekali per perpindahan terbuka ke terkunci (idle, jam mundur, ganti shift, batas PIN). Penanda di `IdleLock`, tidak dihapus oleh `unlock`. `submit_pin` mengevaluasi waktu lebih dulu.
- `tests/vault_key_wipe.rs` (15 uji). `scripts/mutation_check_vault.sh`: 38 mutan (37 terbunuh, 1 setara).
- Terbuka: zeroize sungguhan, penghitung PIN tahan restart, deteksi idle berkala oleh vault sungguhan.

### Fixed (fixture uji hook, ADR-0057)
- `test_gates.sh` dan `test_gates_strict.sh`: `new_repo` menyalin `pre-commit` dan `check_secrets.sh` tiruan. Sebelumnya `install_hooks.sh` gagal di repo sementara dan kedua suite berhenti sebelum ringkasan.
- Kasus baru untuk `pre-commit` hilang dan pemanggilan `check_secrets.sh --staged`. Mutan I08 dan I09 ditambahkan.
- Terbuka: suite skrip belum dijalankan oleh `scripts/gates.sh`.

### Added (pagar rahasia, ADR-0056)
- `scripts/check_secrets.sh`: menolak blok kunci privat, nama berkas berisiko (`.env`, `.env.*`, `*.key`, `*.pem`, `*.p12`, `*.keystore`, `*.jks`), dan untai hex 64 karakter yang tidak ada di `scripts/secrets_allowlist.txt`. Mode penuh dan `--staged`. Gagal tertutup, nilai temuan tidak dicetak.
- Hook `scripts/hooks/pre-commit` (dipasang lewat `scripts/install_hooks.sh`).
- `scripts/test_check_secrets.sh` (31 uji) dan `scripts/mutation_check_secrets.sh` (24 mutan, 24 terbunuh), laporan `docs/adr/0056-mutation-report.txt`.
- Uji menemukan dua cacat di skrip sendiri (pola PEM dibaca `grep` sebagai opsi, galat `grep` ditelan). Keduanya diperbaiki.
- Terbuka: gerbang `secrets` di `gates.sh`, `gitleaks` (ditunda sampai ada token layanan), dan penegakan di CI Langkah 7. Hook bisa dilewati dengan `--no-verify`.

### Added (vault, logika murni)
- ADR-0054: `idle_lock.rs` (kunci otomatis 5 menit, ganti shift, jam mundur gagal tertutup, kunci tertahan sampai `unlock`) dan `pin_guard.rs` (lima PIN salah berturut-turut berarti `WipeRequired`, status final). Jam diberikan pemanggil, tanpa I/O dan tanpa dependensi baru.
- `DomainError` mendapat tiga varian: `VaultLocked`, `InvalidIdleTimeout`, `PinWipeRequired`. Dua `match` pemetaan (`payload_shape.rs`, `capability_check.rs`) diperbarui.
- Konstanta baru: `IDLE_LOCK_TIMEOUT_SECS` dan `MAX_PIN_ATTEMPTS`.
- 26 uji baru (`vault_idle_lock` 16, `vault_pin_guard` 10), 22 mutan (21 terbunuh, 1 setara). Skenario Bagian 9 nomor 15 terbukti di tingkat logika saja.
- Langkah 4 berstatus Berjalan, bukan Selesai: vault SQLCipher, Argon2id, zeroize, kunci aktor, `record_*`, dan penghitung PIN tahan restart belum ada.

### Added (vault gate, ADR-0055 commit A)
- `vault_gate.rs`: `VaultGate` memegang `IdleLock` dan `PinGuard`. `submit_pin(PinAttempt, now)` adalah satu-satunya jalan membuka vault. Lima PIN salah berarti `WipeRequired`, vault terkunci, dan PIN benar sesudahnya ditolak (`PinWipeRequired`). PIN salah bukan aktivitas. Ganti shift dan idle tidak mereset hitungan PIN.
- `IdleLock::unlock` menjadi `pub(crate)`, dan `force_lock` ditambahkan (`pub(crate)`). Doctest berpasangan (valid dan `compile_fail`) membuktikan `unlock` tidak bisa dipanggil dari luar crate.
- `tests/vault_gate.rs` (22 uji, baru) dan `tests/vault_idle_lock.rs` (16 uji, dialihkan lewat `VaultGate`, asersi tidak berubah).
- `scripts/mutation_check_vault.sh` (30 mutan, 29 terbunuh, 1 setara P02) dan laporan `docs/adr/0055-mutation-report.txt`.
- Koreksi ADR-0054 butir 9: varian `ClockOverflow` tidak ada. Tidak ada perubahan `admit()`, sidik jari korpus, atau Vektor Emas.
- Terbuka: sinyal hapus kunci dari RAM (commit B), penghitung PIN tahan restart (`TODO(spec)`), dan letak kode vault.

### Changed (kriteria Selesai Langkah 2)
- `ROADMAP.md`: Langkah 2 menjadi **Selesai** menurut kriteria ADR-0051 butir 2 (tanpa keterangan dalam kurung). Baris baru 2-P "Kesiapan produksi `admit()`" berstatus Berjalan. Judul "Syarat produksi `admit()`" menjadi "(ditegakkan di Langkah 7)", dan kalimat "Langkah 2 tetap Berjalan" pada pengerasan #10 dihapus. Klausul pembuka-kembali: perubahan perilaku `admit()` (misalnya implementasi ADR-0039) mengembalikan Langkah 2 ke Berjalan. Tidak ada perubahan `src/`, `tests/`, `fuzz/`, SAD, sidik jari, atau Vektor Emas (ADR-0051).
- ADR-0051: kriteria "Selesai" Langkah 2 dan pemisahan kesiapan produksi `admit()`.

### Added (fuzzing)
- `fuzz/` (crate `atago-fuzz` di luar workspace): dua target `cargo-fuzz`, `cbor_payload` (`decode_deterministic` dan `decode_payload`) dan `shape` (`check_shape`, #1 sampai #3), dengan benih dari Vektor Emas 001 dan `fuzz/Cargo.lock`. Nightly `2026-11-18`, `cargo-fuzz 0.13.2`, `libfuzzer-sys 0.4.13`. Lari 300 detik per target bersih (10.397.472 dan 8.516.436 eksekusi). Alat terbukti mendeteksi lewat benih rusak, kanari, dan probe luapan. Lari panjang ditunda. Tidak ada perubahan `src/`, `tests/`, `deny.toml`, atau Vektor Emas (ADR-0050).
- ADR-0050: fuzzing `cargo-fuzz` untuk #1 sampai #3, dengan batas yang dicatat (hanya #1 sampai #3, di luar `check_deny.sh` dan `gates.sh`, pin nightly belum mekanis, cakupan `shape` belum mendatar).
- `ROADMAP.md`: butir `cargo-fuzz` di syarat produksi `admit()` dikoreksi dari "butuh mesin lebih kuat" menjadi "dimulai, belum terpenuhi" dengan rujukan ADR-0050. Tidak ada status yang berubah menjadi Selesai.

### Added (pemeriksa mode eksekusi)
- `scripts/check_exec_modes.sh` (indeks git: setiap skrip ber-shebang di `scripts/` harus `100755`), `scripts/test_check_exec_modes.sh` (32 kasus) dan `scripts/mutation_check_exec_modes.sh` (17 mutan, 17 terbunuh). Dipanggil `scripts/hooks/pre-push` lewat `bash` sebelum `gates.sh`. `test_gates.sh` menjadi 63 kasus, `test_gates_strict.sh` 88 kasus, mutan putaran 2 menjadi 22. Empat skrip lama dan tiga skrip baru dibetulkan ke `100755` (`fbf7399`, `bfb5410`). Tidak ada perubahan `src/`, `tests/`, atau Vektor Emas (ADR-0049).

### Added (gerbang masuk tunggal)
- `scripts/gates.sh` (fmt, produksi, clippy, test; lanjut semua lalu ringkasan; `--fast` bukan gerbang lengkap), `scripts/hooks/pre-push` (menolak pohon kerja kotor, lalu menjalankan gerbang penuh), dan `scripts/install_hooks.sh` (`core.hooksPath`, idempoten, menolak menimpa path lain). Tidak ada perubahan `src/`, `tests/`, atau Vektor Emas (ADR-0049).
- `scripts/test_gates.sh` (52 kasus), `scripts/test_gates_strict.sh` (76 kasus, `cargo` tiruan, stdout dan stderr terpisah, `git push` sungguhan), `scripts/mutation_check_gates.sh` (37 mutan) dan `scripts/mutation_check_gates_strict.sh` (19 mutan). 56 dari 56 mutan terbunuh.
- ADR-0049: skrip gerbang tunggal dan hook pre-push, dengan batas bukti yang dicatat.

### Added (pengerasan #10)
- `crates/atago-core/tests/admit_check_10_balance.rs` (5 uji: oracle ekshaustif, oracle acak, selisih satu skala besar, nama kunci salah, teks arah persis di kedua sisi). Gerbang fitur `foundation-ed25519` pada tiga berkas uji tahap (`32f6057`, `e3f8191`). Mutasi 42 mutan: 36 terbunuh, 5 dinilai setara berdasarkan penalaran kode, V33 (celah sisi CREDIT) ditutup, W1 sampai W6 terbunuh. Dengan fitur: 48 biner, 384 lulus, 3 diabaikan. Tidak ada perubahan `src/` atau Vektor Emas (ADR-0048).
- ADR-0048: pengerasan pemeriksaan #10 dengan uji oracle dan mutasi, beserta `docs/adr/0048-mutation-report.txt`.

### Changed (gerbang)
- ADR-0047: dua gerbang mesin (produksi tanpa fitur, pengembangan dengan fitur). Kalimat `CLAUDE.md` Bagian 3 direvisi. Skrip masuk tunggal dibuat di ADR-0049.

### Added (gerbang rantai pasok)
- `deny.toml` terkunci, `scripts/check_deny.sh` (cargo-deny 0.21.0 persis, `--locked --workspace --offline -D warnings`, unduhan basis data advisory wajib berhasil: maksimal 3 percobaan, 60 detik per percobaan), `scripts/test_check_deny.sh` (56 kasus), dan `scripts/mutation_check_deny.sh` (22 mutan, 22 terbunuh). Tidak ada perubahan `src/`, uji kripto, atau Vektor Emas 001 sampai 004 (ADR-0046).
- ADR-0046: gerbang rantai pasok `cargo-deny` dan audit lisensi independen. Menutup syarat produksi `cargo-deny` untuk kondisi sekarang; penegakan resmi tetap CI Langkah 7.

### Changed (dokumen)
- ADR-0045: gerbang build produksi diperluas ke seluruh workspace. `scripts/check_no_foundation.sh` memakai graf `--workspace --edges normal,build --locked`, pencocokan token persis, dan gagal tertutup. Skrip tes baru `scripts/test_check_no_foundation.sh` (32 kasus). Tidak ada perubahan di `crates/`.
- `docs/SAD-v0.4.2.md`: meratifikasi ADR 0009 sampai 0037 menjadi kalimat SAD, tanpa mengubah preimage, urutan field, panjang field, atau rumus hash. Butir yang mempersempit himpunan event sah dicatat di ADR-0038.
- ADR-0038: rekonsiliasi SAD v0.4.2 dengan ADR 0009 sampai 0037. ADR-0018, 0022, dan 0029 ditahan di Bagian 14.
- ADR-0039: nomor dicadangkan untuk keputusan event offline lama versus #9. ADR-nya belum ditulis dan keputusan opsi A atau B ditahan.
- ADR-0040: `entry_id` ganda dalam satu event ditolak #10 sebagai `UNBALANCED`, dan `entry_id` ganda antar-event dijaga skema. Diputuskan, implementasi belum, belum diratifikasi ke SAD.
- ADR-0041: reversal ganda untuk satu induk dikarantina dengan alasan `DUPLICATE_REVERSAL`, dan `reversal_of` sama dengan `event_id` sendiri adalah `MALFORMED`. Diputuskan, implementasi belum, belum diratifikasi ke SAD.
- `ROADMAP.md`: butir terbuka untuk ADR-0039, 0040, dan 0041 diperbarui dan ditambah bagian implementasi tertunda. Tidak ada status yang berubah menjadi Selesai. Tidak ada perubahan di `src/`, `tests/`, maupun vektor emas.
- `ROADMAP.md`: ditulis ulang agar terbaca dan butir usang dihapus. Tidak ada status yang berubah menjadi Selesai.
- ADR-0044: mencatat implementasi ADR-0041 butir 3 (`reversal_of` sama dengan `event_id` sendiri menjadi `MALFORMED`, `9405f84`) dan menutup utang dokumentasi di ADR-0042. Memuat teks usulan revisi SAD 5.1 dan Bagian 14 untuk v0.4.3. Status ADR-0041 dan ADR-0042 diperbarui, dan `ROADMAP.md` memuat rujukan ke ADR-0044. Tidak ada perubahan di `src/`, `tests/`, maupun vektor emas.

### Added
- ADR-0063: `ports.rs` (`DeviceSecretPort`, `EntropyPort`), `vault_blob.rs` (`seal_vault`, `open_vault`, `VaultBlob`, `OpenOutcome`), konstanta `VAULT_*`, empat varian `DomainError` (`InvalidVaultBlob`, `DeviceSecretUnavailable`, `EntropyUnavailable`, `VaultSealFailed`), dependensi `chacha20poly1305 =0.11.0` (fitur `alloc`, `zeroize`). Vektor Emas 005 (`hitung_vektor_005.py`, `tests/vault_blob_data/mod.rs`) dan `tests/vault_blob_golden.rs` (9 uji). `admit()`, Vektor Emas 001 sampai 004, dan sidik jari korpus tidak berubah.
- Workspace Rust dengan crate `atago-core` (Langkah 1 SAD v0.4.0 Bagian 12).
- Encoder CBOR deterministik minimal (RFC 8949 §4.2.1), lihat ADR-0002.
- Penyusun payload `{schema, type, body{actor_id}}`.
- Preimage perangkat (123 byte) dan preimage rantai (139 byte) untuk Vektor Emas 001.
- Hash rantai `BLAKE3` dan verifikasi Ed25519 murni (RFC 8032), lihat ADR-0003.
- Uji vektor emas 001 (`crates/atago-core/tests/golden_vector_001.rs`).
- Dokumen acuan: `CLAUDE.md`, `docs/SAD-v0.4.0.md`, `docs/vektor-emas-001.md`.
- ADR-0001 sampai ADR-0003.
- Kepala rantai perangkat `next_device_head` dan konstanta `DEVICE_HEAD_PREFIX`, `GENESIS_DEVICE_HEAD` (ADR-0004, K8 dan K14).
- Uji Vektor Emas 002: kepala perangkat dan event kedua penuh (`golden_vector_002.rs`, `golden_vector_002_event.rs`), dicocokkan dengan `hitung_vektor_002.py`.
- ADR-0004 sampai ADR-0008 (ADR-0005 sampai 0007 baru keputusan tertulis, belum diimplementasikan).
- Uji `signature.rs`: kunci publik lemah (titik identitas) dengan tanda tangan palsu ditolak, RFC 8032 tes 1 diterima, pesan berubah ditolak (ADR-0008).
- Varian `CborValue::TextList` dan fungsi `write_text_list` di `cbor.rs`: array CBOR definit berisi teks, urutan elemen dipertahankan (ADR-0009). Prasyarat Langkah 2 (sertifikat kapabilitas, ADR-0006).
- 6 uji baru untuk `TextList` di `cbor.rs` (suite lib 7 menjadi 13).
- ADR-0009: daftar teks pada encoder CBOR deterministik, dengan `TODO(spec)` soal daftar `actions` kosong dan batas panjang.
- Modul `decision.rs`: enum `Decision` dan `RejectCode` (10 kode, urutan tabel SAD Bagian 5), `RejectCode::name()`, dan `Decision::seal_label()` (REJECT tidak disegel). Implementasi ADR-0005.
- Uji `tests/decision.rs` (5 uji): jumlah dan nama kode REJECT, `ALREADY_APPLIED` bukan kode `admit()`, string segel.
- Modul `envelope.rs`: `RawEnvelope` (field amplop sebagai byte mentah, SAD 4.5) dan `check_fixed_lengths`, pemeriksaan #1 `admit()` (panjang field salah = `MALFORMED`). Field step-up bersifat opsional, kewajibannya urusan pemeriksaan #12.
- Uji `tests/admit_check_01.rs` (3 uji): amplop sah dengan dan tanpa approver, serta panjang salah (0, kurang 1, lebih 1) untuk setiap field.
- `cbor::decode_deterministic` dan `DomainError::MalformedCbor`: pembaca CBOR ketat untuk pemeriksaan #2 `admit()`. Membaca longgar, mengodekan ulang dengan `encode`, lalu membandingkan dengan byte asli (ADR-0010).
- Uji `tests/cbor_decode.rs` (17 uji) dan `tests/cbor_decode_golden.rs` (5 uji, memakai payload Vektor Emas 001).
- `admit_stages.rs`: `check_device_stage`, `DeviceStageInput` dan `Authenticated` (perakitan `admit()` irisan B: #7, #4, #6, #8 berurutan, berhenti pada kegagalan pertama). `Shaped` kini membawa byte payload dan field amplop bertipe (dikonversi sekali setelah #1), sehingga tahap perangkat membaca event hanya dari `Shaped`. `DeviceRecord` memuat `ed25519_pub` (ADR-0027, ADR-0028). Uji `tests/admit_stages_device.rs` (19 uji). `admit_check_07.rs` dan `admit_check_14.rs` hanya menyesuaikan fungsi `record(...)`.
- `occurred_at_micros` masuk `ShapeInput` dan `Shaped`, sehingga #4, #6, dan #9 membaca waktu bertanda tangan dari satu nilai bukti. `actor_record.rs`: `ActorRecord` menggantikan kunci aktor mentah pada `DeviceStageInput`. Rekaman aktor yang tidak ada atau milik `actor_id` lain menjadi `BAD_ACTOR_SIG` (ADR-0029, `TODO(spec)`: kode tolak khusus dan status aktor). `Authenticated` membawa `ActorRecord`. Uji tambahan di `tests/admit_stages_shape.rs` dan `tests/admit_stages_device.rs` (23 uji).

- `admit_stages_authorize.rs`: `check_authorize_stage`, `AuthorizeInput`, `CertificateInput`, `ApproverMaterial` dan `Authorized` (perakitan `admit()` irisan C: #9, #10, #11, #12 berurutan, berhenti pada kegagalan pertama). `Shaped` kini membawa `&TypeRegistry` agar #3 dan #12 memakai registry yang sama. Masukan yang tidak ada gagal tertutup (ADR-0030). Uji `tests/admit_stages_authorize.rs` (7 uji) dan `tests/admit_stages_authorize_journal.rs` (4 uji, fixture dari `hitung_vektor_tahap_c.py`).
- Cargo feature `foundation-ed25519` (bukan default) dan `admit_stages_decide.rs`: `check_decide_stage`, `DecideInput`, `ParentEvidence` (irisan D1: #14 lalu #13 lalu #15). `admit.rs`: `AdmitInput` dan `admit()` publik yang merangkai empat tahap (ADR-0031). Keduanya hanya dikompilasi dengan fitur itu karena #5 (ML-DSA-65) belum ada. Uji `tests/foundation_profile_guard.rs`, `tests/admit_stages_decide.rs` (5 uji), `tests/admit_public.rs` (6 uji), `tests/admit_reversal.rs` (6 uji, fixture dari `hitung_vektor_tahap_d.py`).

- Uji `tests/admit_first_failure_wins.rs` (9 uji) dan `tests/support/mod.rs`: untuk setiap pasangan dari 13 jenis cacat (75 pasangan yang dapat diamati, 3 dikecualikan dengan alasan tertulis), cacat yang lebih awal pada urutan eksekusi menang, apa pun urutan penyuntikannya. Juga menguji bahwa cacat CBOR menyembunyikan jurnal tidak seimbang dan reversal tanpa induk, bahwa perangkat REVOKED berkripto rusak di-REJECT, dan bahwa approver dibaca dari amplop, bukan dari `body` (ADR-0026 butir 6, ADR-0027). Fixture irisan D di `tests/vector_tahap_d/mod.rs` dan `hitung_vektor_tahap_d.py`.
- Uji `tests/admit_section9.rs` (10 uji): skenario Bagian 9 nomor 1 sampai 9 dan separuh "ditolak" nomor 17 lewat `admit()` publik. Skenario 3 (`role = Owner` di `body`) sebelumnya belum punya uji. Skenario 10 sampai 16 dan separuh "kepala tidak bergerak" nomor 17 diserahkan ke Langkah 4 sampai 7 (ADR-0032).
- ADR-0032: pembuktian 17 skenario Bagian 9 dibagi menurut langkah pembangunan.
- Uji `tests/admit_robustness.rs` (11 uji): `admit()` tidak panik dan tidak kehabisan memori untuk masukan rusak atau acak (seed tetap, tanpa dependensi baru): setiap potongan awal payload, setiap perubahan satu bit, semua payload satu dan dua byte, payload acak dan sah yang disunting acak, 23 bentuk CBOR berbahaya, panjang field salah, tanda tangan dan kunci publik acak, serta waktu ekstrem. Hasilnya selalu `REJECT` yang sesuai urutan SAD, tidak pernah `ADMIT_LEDGER`.
- Uji `tests/admit_determinism.rs` (6 uji, ditambah 1 uji `#[ignore]` pencetak): masukan yang sama dan masukan yang dibangun ulang memberi keputusan sama, setiap pasangan cacat dua kali sama, korpus acak seed tetap sama dalam dua lintasan, dan jam hanya masuk lewat argumen (batas 15 menit inklusif). Sidik jari BLAKE3 atas 1.670 keputusan korpus dikunci di `EXPECTED_CORPUS_FINGERPRINT`.
- Fungsi pembantu di `tests/support/mod.rs` (`SplitMix64`, `set_payload`, `set_signatures`, `set_public_keys`, `set_times`, `set_mldsa_len`, `set_event_id_len`, `payload_of`). Tidak ada perubahan di `src/` dan tidak ada perubahan pada vektor emas.
- ADR-0033: uji ketahanan dan determinisme `admit()` (irisan D2).

### Changed
- ADR-0003 diperbarui: mode verifikasi Ed25519 menjadi `verify_strict` menurut ADR-0008.
- `signature.rs` memakai `verify_strict` (ADR-0008). `TODO(spec)` mode verifikasi dihapus. Vektor Emas 001 dan 002 tetap hijau.

### Catatan
- Sejak ADR-0031, gerbang mesin: `cargo clippy --all-targets --features foundation-ed25519 -- -D warnings` dan `cargo test -p atago-core --features foundation-ed25519`.
- Entri di atas baru dianggap sah setelah `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, dan `cargo test` lulus. Lihat `ROADMAP.md`.
- Modul `payload_shape.rs`: `check_required_keys`, admit() #2 bagian kunci wajib, akar tertutup. Implementasi ADR-0011.
- `payload_shape.rs`: larangan kunci `event_id`, `device_prev_hash`, dan awalan `sig_` pada `body` tingkat atas (ADR-0011 butir 3, sub-langkah 3c). Tes karakterisasi 3b dihapus dan diganti `tests/admit_check_02_body_keys.rs`.
- `payload_shape.rs`: `check_payload_bytes` (byte ke bentuk, admit() #2 lengkap). Pemetaan galat decoder eksplisit tanpa `_ =>` (ADR-0012). Uji `tests/admit_check_02_bytes.rs`.
- `type_registry.rs`: `TypeRegistry` dan `check_known_type` (admit() #3, UNKNOWN_TYPE). Tiga varian `DomainError` baru. Schema tak didukung menjadi UNKNOWN_TYPE (ADR-0013). Uji `tests/admit_check_03.rs`.
- `device_sig_check.rs`: `check_device_signature` (admit() #4, BAD_DEVICE_SIG). Kunci tidak valid dan tanda tangan salah sama-sama BAD_DEVICE_SIG (ADR-0014). Uji `tests/admit_check_04.rs`.
- `actor_sig_check.rs`: `check_actor_signature` (admit() #6, BAD_ACTOR_SIG). Kunci tidak valid dan tanda tangan salah sama-sama BAD_ACTOR_SIG (ADR-0015). Uji `tests/admit_check_06.rs`.
- `device_record.rs`, `device_known_check.rs`: `DeviceStatus`, `DeviceRecord`, `check_device_registered` (admit() #7, UNKNOWN_DEVICE). Urutan #4 versus #7 dicatat sebagai pertanyaan terbuka (ADR-0016). Uji `tests/admit_check_07.rs`.
- `device_chain_check.rs`: `check_device_chain` (admit() #8, DEVICE_CHAIN_GAP), perbandingan murni terhadap kepala perangkat dari pemanggil (ADR-0017). Uji `tests/admit_check_08.rs`.
- `clock_drift_check.rs`: `check_clock_drift` (admit() #9, CLOCK_DRIFT), drift dua arah dengan batas inklusif 15 menit, `occurred_at` negatif selalu ditolak (ADR-0018). Uji `tests/admit_check_09.rs`.
- `cbor.rs`: varian `CborValue::MapList` (array berisi map), penulisan dan pembacaan deterministik, untuk `body.entries` (ADR-0020). Uji `tests/cbor_map_list.rs`, byte dari `hitung_vektor_jurnal_001.py`.
- `journal_check.rs`: `check_journal` (admit() #10, UNBALANCED), bentuk baris tertutup empat kunci, saldo dihitung dengan i128, `amount_minor` 1 sampai i64::MAX, kode akun [A-Z0-9_]{1,32} (ADR-0019). Uji `tests/admit_check_10.rs`.
- `reversal_check.rs`: `extract_reversal_parent` dan `check_reversal_parent` (admit() #13, PENDING_CAUSAL), `body.reversal_of` bstr 16 byte, cacat bentuk menjadi MALFORMED, induk tidak ada dipetakan ke `PendingCausal` oleh perakitan `admit()`. Konstanta `KEY_REVERSAL_OF` (ADR-0024). Uji `tests/admit_check_13.rs`, byte dari `hitung_vektor_reversal_001.py`.
- `capability_check.rs`: `required_action`, `check_certificate` dan `check_capability` (admit() #11, FORBIDDEN_CAPABILITY), sertifikat enam kunci, tanda tangan owner mode ketat atas `ATAGO_CAP_CERT_V1:` || byte sertifikat, masa berlaku inklusif terhadap `occurred_at` (ADR-0006, ADR-0021). Uji `tests/admit_check_11.rs` dan `tests/golden_vector_003.rs` (Vektor Emas 003, `hitung_vektor_003.py`).
- `type_registry.rs`: `StepUpPolicy`, `register_with_policy`, `requires_step_up`. `step_up_check.rs`: `check_step_up` (admit() #12, STEP_UP_REQUIRED), tanda tangan approver atas `ATAGO_APPROVE_V1:` || preimage perangkat, approver wajib berbeda dari aktor dan berkapabilitas `approve` (ADR-0007, ADR-0023). Tabrakan nama aksi `approve` dicatat tanpa perubahan kode (ADR-0022). Uji `tests/admit_check_12.rs` dan `tests/golden_vector_004.rs` (Vektor Emas 004, `hitung_vektor_004.py`).
- `device_status_check.rs`: `check_device_status` dan `DeviceStanding` (admit() #14, QUARANTINE), `Stale` dan `Revoked` dikarantina berdasarkan status saat ini, tanpa kode tolak baru (ADR-0025). Uji `tests/admit_check_14.rs`.
- `admit_stages.rs`: `check_shape`, `ShapeInput` dan `Shaped` (perakitan `admit()` irisan A: #1, #2, #3 berurutan, berhenti pada kegagalan pertama). `Shaped` adalah nilai bukti yang membawa pohon CBOR dan `PayloadView`. `payload_shape::decode_payload` mendekode payload sekali dan mengembalikan pohon bersama `PayloadView`. Belum ada `admit()` publik (ADR-0026). Uji `tests/admit_stages_shape.rs`.
