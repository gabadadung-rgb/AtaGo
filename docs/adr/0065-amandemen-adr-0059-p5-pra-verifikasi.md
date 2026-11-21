# ADR-0065: Amandemen ADR-0059 — P5, batas antara pra-verifikasi dan verifikasi

## Status

**Diterima** (2026-11-21). Amandemen ini menjawab P5 pada ADR-0060 dan menutup catatan D4 pada ADR-0063. Implementasi (kode Rust dan uji) lulus `scripts/gates.sh` 8/8 dan mutasi; hasilnya ada di bagian "Hasil implementasi" di bawah. Baris bukti yang masih tingkat B sengaja dipertahankan dan dijelaskan di sana.

Amandemen ini **tidak** mengubah:

- byte blob DEK terbungkus (ADR-0063), layout 102 byte, AAD `ATAGO_VAULT_V1:`;
- Vektor Emas 001 sampai 005, sidik jari korpus, `admit()`;
- `VaultGate::submit_pin`, `VaultGate::sync_to`, `VaultGate::accept_pin`, `VaultGate::reject_pin` (ADR-0059, ADR-0064);
- status ADR-0060, yang tetap **Diusulkan** karena syarat penutup #1 sampai #6 belum terpenuhi.

Amandemen ini **mempersempit** ADR-0059 butir 6 untuk jalur pra-verifikasi, dan **memperbarui** nasib dua uji yang mengunci status quo di ADR-0064. Tidak ada klaim bahwa vault sudah matang; ADR-0060 tetap menjadi dokumen induk yang belum ditutup.

## Konteks

ADR-0059 butir 6 menetapkan bahwa `VaultGate::submit_pin` menulis hitungan lebih dulu (write-ahead) sebelum closure `verify` dijalankan, dan bahwa `Err` dari closure itu tetap menghabiskan satu percobaan. Alasannya: hitungan sudah tertulis, dan rollback akan melanggar sifat monoton `without_a_correct_pin_the_stored_count_never_goes_down`.

ADR-0060 P5 dan ADR-0063 butir 4 (K5) menetapkan sebaliknya untuk kegagalan non-PIN: `open_vault` memetakan ketidakcocokan tag Poly1305 ke `Ok(OpenOutcome::WrongCredentials)` (PIN salah), tetapi kegagalan port perangkat (`DomainError::DeviceSecretUnavailable`), blob cacat (`DomainError::InvalidVaultBlob`), parameter KDF di luar batas (`DomainError::InvalidKdfParams`), atau kegagalan KDF (`DomainError::KdfFailed`) ke `Err(...)`. Bila `Err` dari `open_vault` tetap menghabiskan percobaan, kegagalan sementara keystore (misalnya saat cold boot sebelum perangkat siap) dapat memicu `PinWipeRequired` dan menghapus bungkus DEK milik kasir yang sah tanpa satu pun PIN salah dimasukkan. Itu adalah DoS penghapusan data.

Ketegangan ini adalah P5. Amandemen ini merekonsiliasi keduanya tanpa menyentuh `VaultGate::submit_pin`.

## Keputusan

### 1. Definisi pra-verifikasi

**Pra-verifikasi** adalah seluruh langkah yang berjalan **sebelum** PIN dipakai di Argon2id. Cakupannya:

- `parse_blob(blob)` di `vault_blob.rs`: panjang, versi, algoritma, dan batas KDF D1 (`KdfParams::new`).
- `DeviceSecretPort::device_secret()` di `ports.rs`: pengambilan rahasia perangkat 32 byte.

**Verifikasi** adalah langkah yang berjalan **sesudah** `persist(next)` berhasil. Cakupannya:

- `derive_kek(password, &device_secret, &salt, params)` di `argon2id.rs`.
- `decrypt_dek(&kek, &nonce, &ct, &tag, &aad)` di `vault_blob.rs`.

Batas ini adalah batas **struktural**, bukan batas waktu: PIN tidak dipakai di Argon2id sebelum `persist(next)` berhasil.

### 2. Urutan lima langkah di `VaultSession::unlock_with_pin`

Kontrak resmi, dikunci oleh amandemen ini:

1. **`drop_dek_if_locked(now)`** — DEK kedaluwarsa dibuang **sebelum** pre-flight, agar kegagalan pre-flight tidak meninggalkan DEK di RAM.
2. **`is_wipe_required()`** — bila true, kembalikan `Err(DomainError::PinWipeRequired)` **tanpa** menyentuh port rahasia dan **tanpa** menjalankan `parse_blob`. Ini menjaga uji `after_the_wipe_state_a_correct_pin_never_reaches_open_vault` (`probe.call_count() == 0`, `store.log()` kosong).
3. **Pra-verifikasi**:
   a. `parse_blob(blob)` — `Err(InvalidVaultBlob)` atau `Err(InvalidKdfParams)`.
   b. `DeviceSecretPort::device_secret()` — `Err(DeviceSecretUnavailable)`. Rahasia dipegang sebagai `Zeroizing<[u8; 32]>`.
4. **`gate.submit_pin(|| { derive_kek(...); decrypt_dek(...); judge(...) }, now)`** — write-ahead `persist(next)` berjalan di dalam `submit_pin`, sebelum closure. Rahasia dipegang `Zeroizing` melintasi `persist(next)`; bila `persist` gagal, rahasia di-drop tanpa dipakai. `judge` memetakan `OpenOutcome::Opened` ke `PinAttempt::Correct` dan `OpenOutcome::WrongCredentials` ke `PinAttempt::Wrong`.
5. **`settle(result, opened, now)`** — seperti sekarang. `drop_dek_if_locked(now)` di dalam `settle` tetap dipertahankan (idempoten, tidak menelan `take_key_wipe_request`).

`VaultGate::submit_pin` **tidak berubah**. Invarian "Err dari closure verifier menghitung" dipertahankan untuk galat yang terjadi di dalam closure.

### 3. Tabel klasifikasi `Err`

`open_vault` hanya dapat mengembalikan empat `Err` (terbaca di `vault_blob.rs`).

| `Err` | Tahap | Menghitung? | Catatan |
|---|---|---|---|
| `InvalidVaultBlob` dari `parse_blob` | pra-verifikasi | **Tidak** | Panjang/versi/algoritma salah sebelum PIN dipakai |
| `InvalidKdfParams` dari `parse_blob` (`KdfParams::new`) | pra-verifikasi | **Tidak** | Batas D1 dicek sebelum Argon2id |
| `DeviceSecretUnavailable` dari `device_secret()` | pra-verifikasi | **Tidak** | Inti P5: keystore gagal bukan PIN salah |
| `KdfFailed` dari `derive_kek` | pasca-persist | **Ya** | Fail-closed, tanpa rollback. Lihat butir 8. |
| `InvalidVaultBlob` dari `decrypt_dek` (konversi nonce/tag) | pasca-persist | **Ya** | Praktis tak terjangkau; dihitung bila terjadi |
| `OpenOutcome::WrongCredentials` | pasca-persist | **Ya** | PIN salah |
| `OpenOutcome::Opened` | pasca-persist | Reset ke 0 | PIN benar |
| `Err(PinStoreUnavailable)` dari `persist` | pra/pasca | Tetap seperti ADR-0059 | Di luar P5 |

`InvalidPublicKey`, `BadSignature`, `MalformedCbor`, dan `Err` verifier lain **tidak** berubah: tetap menghitung. Itu galat verifier, bukan galat platform.

### 4. `VaultGate::submit_pin` tidak berubah

`VaultGate::submit_pin` tetap menulis `persist(next)` sebelum `verify()`, dan tetap meneruskan `Err` dari `verify()` setelah `sync_to(next)`. Kontrak ADR-0059 butir 6 dipertahankan untuk closure verifier. Pra-verifikasi adalah tanggung jawab pemanggil (`VaultSession`), yang memanggil `submit_pin` hanya setelah pre-flight berhasil.

Konsekuensinya: kalimat ADR-0064 "`vault_gate.rs` tidak disentuh" **tetap benar**.

### 5. Perubahan pada `vault_blob.rs` — `TODO(spec)`

`open_vault` saat ini memanggil `parse_blob` dan `device_secret()` di dalamnya. Setelah amandemen ini, kedua langkah itu milik `VaultSession`. Sesi kode perlu memilih salah satu:

- (a) menambahkan fungsi baru yang menerima `Parsed` dan `Zeroizing<[u8; 32]>` yang sudah diambil; atau
- (b) memecah `open_vault` menjadi `parse_blob` dan `open_with_secret`.

**Nama dan signature fungsi baru adalah `TODO(spec)` dan ditentukan di sesi kode.** Amandemen ini membekukan **urutan** dan **klasifikasi**, bukan API. *Ditutup 2026-11-21: lihat "Hasil implementasi".*

### 6. Dampak ke ADR lain

| Berkas | Perubahan |
|---|---|
| `docs/adr/0059-pin-attempt-persistence.md` | Catatan status: butir 6 dipersempit oleh ADR-0065 untuk jalur pra-verifikasi. Butir 6 sendiri tidak dihapus. |
| `docs/adr/0060-vault-key-specification.md` | Satu baris: P5 dijawab ADR-0065. **Status tetap Diusulkan.** |
| `docs/adr/0063-vault-port-blob-and-k5.md` | Catatan status: P5 dijawab ADR-0065; kalimat "`Err` tetap menghabiskan satu percobaan" disupersede untuk pra-verifikasi; K5 (`WrongCredentials` untuk tag mismatch) tidak berubah. |
| `docs/adr/0064-vault-gate-open-vault-integration.md` | Catatan status: dua uji yang mengunci status quo diganti per ADR-0065. "`vault_gate.rs` tidak disentuh" tetap benar. |
| `ROADMAP.md` | Baris status P5 ditandai tertutup, merujuk ADR-0065. |
| `docs/SAD-v0.4.3.md` | Baris status P5 (bila ada) ditandai tertutup, merujuk ADR-0065. |

### 7. Nasib uji

**`crates/atago-core/tests/vault_gate_integration.rs`**

| Uji sekarang | Nasib | Assertion |
|---|---|---|
| `platform_error_still_consumes_an_attempt_until_p5_amends_adr_0059` | Ganti nama menjadi `platform_error_does_not_consume_an_attempt` | `store.state() == NotProvisioned`, `store.log().is_empty()`, `probe.call_count() == 1`; setelah platform pulih, PIN benar menghasilkan `Unlocked` |
| `five_platform_errors_reach_the_wipe_state_until_p5_amends_adr_0059` | Ganti nama menjadi `five_platform_errors_do_not_reach_the_wipe_state` | `!is_wipe_required()`; `FixedSecret` + PIN benar menghasilkan `Unlocked` |
| `a_malformed_blob_is_an_error_not_a_wrong_pin_and_still_spends_an_attempt_until_p5` | Ganti nama menjadi `..._and_does_not_spend_an_attempt` | `store.state()` tidak berubah; `probe.call_count() == 0` |
| `out_of_bounds_kdf_params_are_an_error_and_the_secret_port_is_never_called` | Nama tetap | Assertion `store.state()` menjadi tidak berubah; port tetap `0` |
| `the_count_is_durable_before_open_vault_asks_for_the_device_secret` | Ganti menjadi `the_device_secret_is_fetched_before_the_attempt_is_persisted` | Spy melihat `NotProvisioned`; log akhir `[Persist(1), Persist(0)]` |
| `a_wrong_pin_after_two_failures_is_already_stored_as_three_when_open_vault_runs` | Ganti menjadi `the_device_secret_is_fetched_while_the_count_is_still_two` | Spy melihat `failures(2)` |
| `a_failed_reset_after_a_correct_pin_leaves_no_dek_behind` | Tetap | Jalur `persist(0)` gagal, bukan `Err` `open_vault` |
| `after_the_wipe_state_a_correct_pin_never_reaches_open_vault` | **Tetap**, dan menjadi patokan untuk Keputusan 2 langkah 2 | `probe.call_count() == 0`, `store.log()` kosong, `Err(PinWipeRequired)` |
| `the_dek_is_dropped_*`, `a_shift_change_*`, `a_backwards_clock_*`, `require_unlocked_*`, `polling_state_*`, `a_stale_signal_*`, `session_debug_*` | Tetap | Tidak tersentuh |
| **Baru** `unlock_with_pin_at_expired_idle_drops_the_dek_before_pre_flight_fails` | Tambah | Buka sesi dengan PIN benar di `at(0)`; panggil `unlock_with_pin` dengan blob rusak di `at(after_idle())`; harapkan `Err(InvalidVaultBlob)` **dan** `!session.has_dek()` |

**`crates/atago-core/tests/vault_pin_persistence.rs`** — semua tetap. Justru menjadi bukti bahwa invarian gate dipertahankan.

| Uji | Status | Catatan |
|---|---|---|
| `a_verifier_error_still_counts_and_keeps_memory_in_sync` | Tetap | `Err(InvalidPublicKey)` bukan pra-verifikasi; gate tetap menghitung |
| `without_a_correct_pin_the_stored_count_never_goes_down` | Tetap | Tidak ada rollback; monoton terjaga |
| `a_verifier_error_on_the_last_attempt_locks_an_open_vault` | Tetap | Sama alasannya |
| `a_failed_write_ahead_refuses_the_attempt_and_never_runs_the_verifier` | Tetap | `persist(next)` gagal menolak percobaan |
| `a_failed_reset_after_a_correct_pin_*`, `a_failed_reset_on_the_last_attempt_*` | Tetap | `persist(0)` gagal menjadi `PinStoreUnavailable` |

**`crates/atago-core/tests/vault_gate.rs`** — semua tetap.

### 8. `KdfFailed` menghitung

`KdfFailed` terjadi **sesudah** `persist(next)` berhasil. Rollback tidak dipakai (lihat Alternatif ditolak). Bila Argon2id menolak derivasi, hitungan tertahan di `n+1`; itu sama dengan write-ahead bekerja sebagaimana mestinya. Perilakunya konservatif: fail-closed. Praktis tak terjangkau dengan input bertipe (`KdfParams` sudah divalidasi di `parse_blob`).

### 9. `InvalidPublicKey` dan `Err` verifier lain tetap menghitung

Invarian `VaultGate::submit_pin` "Err dari closure verifier menghitung" dipertahankan. Pengecualian hanya untuk galat yang secara struktural terjadi di luar verifikasi PIN, yaitu pra-verifikasi. `InvalidPublicKey`, `BadSignature`, `MalformedCbor`, dan galat verifier lain tetap menghitung.

### 10. `device_secret()` dipanggil tepat sekali per `unlock_with_pin`

Pre-flight memanggil `device_secret()` satu kali. Varian `open_vault` yang dipanggil oleh `submit_pin` tidak boleh memanggilnya lagi; kalau memanggil, uji `the_device_secret_is_fetched_before_the_attempt_is_persisted` gagal dengan asersi `vec![Observation{...}]` yang lebih ketat. Sifat "dipanggil sekali" adalah batasan sesi kode, bukan batasan API.

## Konsekuensi

- Kasir sah tidak lagi kehilangan bungkus DEK karena kegagalan keystore sementara atau blob cacat sebelum PIN dipakai.
- `VaultGate::submit_pin` dan `vault_gate.rs` tidak berubah. ADR-0059 butir 4 dan butir 6 tetap berlaku untuk closure verifier.
- `VaultSession::unlock_with_pin` bertambah lima langkah yang terurut ketat. Dua di antaranya (`drop_dek_if_locked(now)`, `is_wipe_required()`) adalah penjagaan yang tidak boleh ditukar urutannya.
- Sesi kode perlu memecah atau menambah API di `vault_blob.rs`. Nama dan signature adalah `TODO(spec)`.
- Dua uji integrasi yang mengunci status quo diganti. Enam uji lain di berkas yang sama berubah asersinya. Satu uji menjadi patokan. Satu uji baru ditambahkan.
- `vault_pin_persistence.rs` tidak berubah dan justru menjadi bukti bahwa invarian gate dipertahankan.

## Risiko sisa

1. **Korupsi byte terautentikasi** (salt, ciphertext, tag, ikatan device/tenant) menghasilkan `WrongCredentials` dan menghitung. Tidak dapat dibedakan dari PIN salah tanpa MAC terpisah. **Risiko sisa P5**, bukan lingkupnya. Tingkat: **T** (sifat AEAD, terverifikasi di ADR-0063).
2. **Rahasia perangkat korup diam-diam** (bukan `Err`) menghasilkan `WrongCredentials` dan menghitung. Sama alasannya. Tingkat: **T** untuk sifat, **B** untuk frekuensi.
3. **Proses terbunuh antara langkah 3 dan langkah 4**: `Zeroizing` di-drop oleh allocator; hitungan tidak tersentuh. Aman. Tingkat: **B** (analisis, bukan uji).
4. **Kegagalan `persist(next)`** di dalam `gate.submit_pin`: menolak percobaan tanpa menjalankan KDF. Rahasia di-drop. Tidak ada rollback. Di luar P5. Tingkat: **T** (terbaca di `vault_gate.rs`).
5. **`KdfFailed` dan `InvalidVaultBlob` dari `decrypt_dek`** menghitung (fail-closed). Tingkat: **T** (keputusan) dan **B** (perilaku baru, sampai sesi kode).
6. **Rollback store ke nilai lama** tetap tidak dipertahankan (ADR-0059). Tingkat: **T** (dinyatakan).
7. **`PinAttemptStore::persist` gagal** tetap seperti ADR-0059: write-ahead gagal menolak percobaan; reset gagal menetap di `next`. Di luar P5. Tingkat: **T**.

## Bukti

Tingkat: **T** terbukti di mesin pengembang; **B** belum terbukti.

| Klaim | Tingkat | Catatan |
|---|---|---|
| `VaultGate::submit_pin` saat ini menulis `persist(next)` sebelum `verify()` | T | Terbaca di `vault_gate.rs`. |
| `open_vault` memanggil `parse_blob` dan `device_secret()` sebelum Argon2id | T | Terbaca di `vault_blob.rs`. |
| Dua uji integrasi mengunci status quo | T | Terbaca di `vault_gate_integration.rs`. |
| `after_the_wipe_state_a_correct_pin_never_reaches_open_vault` memerlukan `probe.call_count() == 0` | T | Terbaca di `vault_gate_integration.rs`. |
| `settle` adalah satu-satunya tempat `drop_dek_if_locked(now)` dipanggil dari `unlock_with_pin` | T | Terbaca di `vault_unlock.rs`. |
| Sifat AEAD: tag mismatch menghasilkan `WrongCredentials` | T | Terbaca di `vault_blob.rs` (`decrypt_dek`) dan ADR-0063. |
| `Err` pra-verifikasi tidak menghitung setelah amandemen | T | `platform_error_does_not_consume_an_attempt`, `five_platform_errors_do_not_reach_the_wipe_state`, blob cacat dan KDF di luar batas: store tidak berubah. Mutan M4, M4c, M5 terbunuh. |
| Write-ahead untuk PIN asli tetap terjaga lewat urutan baru | T | `the_device_secret_is_fetched_before_the_attempt_is_persisted` (log `[Persist(1), Persist(0)]`), 5a (`persist(next)` gagal: verifier tidak jalan), dan `vault_pin_persistence` 22 uji tidak berubah. |
| `KdfFailed` menghitung (pasca-persist, tanpa rollback) | **B** | Terjadi di dalam closure sehingga menghitung secara konstruksi, tetapi tidak terjangkau lewat API (`KdfParams` sudah tervalidasi). Tidak ada uji dan tidak ada mutan (M8). |
| Uji baru `unlock_with_pin_at_expired_idle_drops_the_dek_before_pre_flight_fails` lulus | T | Lulus. Mutan M2 terbunuh olehnya. |
| `scripts/gates.sh` 8/8 LULUS setelah perubahan | T | 8/8 LULUS (2026-11-21). |
| Mutasi pada `vault_unlock.rs` setelah perubahan | T | Lihat tabel mutasi di bawah. M1 setara, M8 tingkat B, sisanya terbunuh. |
| Zeroize nyata setelah `drop` | **B** | Butuh `unsafe`/`miri`; sama seperti ADR-0063 dan ADR-0064. |

## Hasil implementasi (2026-11-21)

Berkas yang berubah: `src/vault_blob.rs`, `src/vault_unlock.rs`, `tests/vault_gate_integration.rs`. Tidak disentuh: `vault_gate.rs`, `pin_attempt_store.rs`, `vault_pin_persistence.rs`, `vault_gate.rs` (uji), `vault_blob_golden.rs`, `Cargo.toml`, `Cargo.lock`. `cargo tree -d` kosong.

**Penutupan `TODO(spec)` Keputusan 5** (opsi b, semuanya `pub(crate)`, hanya untuk `VaultSession`, tidak naik ke `pub` tanpa ADR):
- `ParsedBlob`, `parse_vault_blob(&[u8]) -> Result<ParsedBlob, DomainError>`.
- `open_parsed(ParsedBlob, password: &[u8], &VaultContext, device_secret: &[u8; KDF_SECRET_LEN]) -> Result<OpenOutcome, DomainError>`; tidak memanggil port.
- `open_vault` tetap publik: `parse_vault_blob` + `device_secret()` + `open_parsed`. Perilakunya tidak berubah (`vault_blob_golden` 9 uji tetap hijau).
- `VaultSession::preflight` (privat) menjalankan urutan Keputusan 2; rahasia dipegang `Zeroizing` dan hanya dipinjamkan ke `open_parsed`.

**Uji.** Selisih dari tabel Keputusan 7: 6 uji berubah, 1 patokan tidak berubah, dan 4 uji baru (bukan 1), yaitu `unlock_with_pin_at_expired_idle_...`, `in_the_wipe_state_a_malformed_blob_reports_pin_wipe_required` (penjaga M7), `unlock_with_pin_with_failed_write_ahead_...`, dan `preflight_failure_on_open_unexpired_vault_keeps_the_dek`. `vault_gate_integration`: 22 menjadi 26. Total uji Rust (fitur `foundation-ed25519`, termasuk doctest): 534 pada `4a62920`, 538 sesudahnya.

**Mutasi** (`vault_unlock.rs`, dijalankan terhadap suite integrasi, berkas dipulihkan dan terkonfirmasi identik):

| Mutan | Hasil | Catatan |
|---|---|---|
| M1 tukar `drop_dek_if_locked` dan cek wipe | Setara | Jika wipe diperlukan, gate sudah terkunci dan DEK sudah dibuang oleh `sync_to`/`settle`. Dinilai lewat penalaran, bukan bukti formal. |
| M2 tanpa `drop_dek_if_locked` di preflight | Terbunuh | uji idle kedaluwarsa |
| M3 `device_secret()` dua kali | Terbunuh | tiga uji `call_count` |
| M4 port sebelum parse | Terbunuh | uji blob cacat dan KDF di luar batas |
| M4c galat parse ditunda ke closure | Terbunuh | empat uji |
| M5 port dipanggil di dalam closure | Terbunuh | dua uji device-secret |
| M6 cek wipe sesudah pra-verifikasi | Terbunuh | patokan dan `in_the_wipe_state_...` |
| M7 cek wipe sesudah parse, sebelum port | Terbunuh | hanya oleh `in_the_wipe_state_...` |
| M8 `KdfFailed` | Tingkat B | tidak terjangkau lewat API |
| M9 closure memanggil `open_vault` | Terbunuh | asersi `call_count() == 1` di dua uji device-secret |

M9 dan M4c pada percobaan pertama bermasalah pada skrip mutan (impor dan nama mutan yang keliru), lalu ditulis ulang; hasil di atas adalah hasil putaran yang sah.

**Batas bukti (jujur).**
- Fase merah: 9 dari 26 uji gagal sebelum kode diubah. `in_the_wipe_state_...` tidak merah karena kode lama menolak wipe-state lebih dulu; ia hanya penjaga mutan M7, bukan red-green.
- Semua bukti memakai `FakeStore` dan tiruan port. Perilaku pada penyimpanan dan platform nyata belum terbukti.
- Zeroize nyata setelah `drop` tetap tingkat B (butuh `unsafe` atau `miri`); satu salinan `[u8; 32]` sementara mungkin ada di tumpukan.
- Mutan dipilih tangan; ini bukan pengganti fuzzing. Satu mesin, satu build.
- ADR-0060 tetap **Diusulkan**; ini tidak menambah kepercayaan kriptografis pada blob atau vault.

## Alternatif ditolak

### P5-A — pertahankan status quo (semua `Err` menghitung)

Ditolak. Kasir sah berisiko kehilangan bungkus DEK dan event offline yang belum ACKED karena kegagalan keystore sementara. DoS penghapusan data.

### P5-C — persist setelah verifikasi

Ditolak. Menghapus write-ahead. Penyerang yang mematikan proses selama Argon2id (sekitar 40 sampai 200 ms per ADR-0060) dapat percobaan gratis. Melanggar ADR-0059 butir 4.

### P5-D — rollback di `VaultGate::submit_pin`

Ditolak. Tiga alasan:

1. **Melanggar monotonisitas.** `without_a_correct_pin_the_stored_count_never_goes_down` di `vault_pin_persistence.rs` mengunci sifat ini. Rollback menurunkannya.
2. **Melanggar "`vault_gate.rs` tidak disentuh"** (ADR-0064). Rollback memerlukan perubahan di `VaultGate::submit_pin`, `sync_to`, atau keduanya.
3. **Rollback bisa gagal.** `persist(prev)` bisa gagal (disk penuh, I/O). Saat itu, janji "platform `Err` tidak menghitung" batal demi fail-closed; hitungan tertahan di `n+1`. Amandemen harus mengakui mode gagal ini. Pendekatan pre-flight tidak punya mode gagal ini.

### Pemisahan berdasarkan jenis `Err` di dalam `VaultGate`

Ditolak. `VaultGate` tidak tahu jenis `Err` yang dikembalikan closure, dan tidak seharusnya tahu. Klasifikasi pra-verifikasi vs pasca-persist adalah tanggung jawab `VaultSession`, yang memegang `parse_blob` dan `device_secret()`.

## Terbuka (`TODO(spec)`)

- Nama dan signature fungsi baru di `vault_blob.rs` (Keputusan 5).
- Panjang PIN.
- Adapter platform nyata (`DeviceSecretPort`, `EntropyPort`).
- SQLCipher.
- Tipe `ids` pada `VaultContext` (ADR-0063 butir 6).
- Syarat penutup ADR-0060 #1 sampai #6. **ADR-0060 tetap Diusulkan.**

## Rujukan

- ADR-0055 (idle lock, sinyal wipe).
- ADR-0059 (write-ahead, hitungan monoton).
- ADR-0060 (spesifikasi kunci vault; P5).
- ADR-0063 (port, blob, K5).
- ADR-0064 (integrasi `open_vault` ke `VaultGate` lewat `VaultSession`).
