# ADR-0094: Dua loop worker penuh berebut satu rantai (Irisan 6F-4)

**Status:** Diterima (2026-11-24).
**Konteks:** Langkah 6, SAD v0.4.4 Bagian 7.2, 7.3 butir 4, Bagian 9.2 baris 16.
**Terkait:** ADR-0085, ADR-0089, ADR-0091, ADR-0093; skrip `scripts/mut6f4.sh`.

## Konteks
ADR-0091 (Irisan 6F-3) menguji balapan dua koneksi pada satu tenant lewat `two_threads_race_one_chain`, tetapi thread kedua memanggil `apply_event_with_retry` secara langsung tanpa `claim_batch`, `admit()` profil `Production`, dan `mark_processed`. Selain itu, satu perangkat tidak dapat diklaim dan diterapkan paralel oleh `claim_batch`, dan bila dua baris sudah berada di `sync_inbox` sebelum worker berjalan, `claim_step` pertama akan mengklaim keduanya sekaligus.

Untuk menutup Skenario 16 Bagian 9.2 secara penuh di jalur PostgreSQL, dibutuhkan dua thread yang keduanya menjalankan `process_batch` utuh secara paralel pada satu tenant dan saling bertabrakan di posisi genesis rantai.

## Keputusan
1. **Uji `two_worker_loops_race_one_chain` di `crates/atago-admit/tests/db_process.rs`** (hanya uji, tanpa perubahan kode produksi atau migrasi SQL):
   - Mengulang **6 putaran** berturut-turut pada satu tenant dengan dua `WorkerSession` dan dua koneksi role `atago_admit` terpisah.
   - Worker A memproses event `C1` (Perangkat 1), sedangkan Worker B memproses event transaksi `sale` seimbang baru untuk **Perangkat 2** yang berbeda (`device_id`, `event_id`, dan `entry_id` terpisah).
2. **Penandatanganan Perangkat 2 di dalam uji (merevisi alternatif ditolak ADR-0091):**
   - Setelah ADR-0093 menyediakan `SoftwareMldsa65DeviceSigner` (*hedged* pure FIPS 204) di `atago-core::signer`, tanda tangan ML-DSA-65 Perangkat 2 dibangun langsung di dalam uji dengan entropi uji deterministik (`FixedEntropy`), tanpa skrip Python `dilithium-py` dan tanpa fixture biner ~64 KB baru.
   - `zeroize` (`1.9.1`, `default-features = false`, `features = ["alloc"]`) ditambahkan ke `[dev-dependencies]` `crates/atago-admit/Cargo.toml` (identik dengan `atago-core`, tanpa menambah paket atau checksum baru di `Cargo.lock`).
   - Tanda tangan aktor Perangkat 2 memakai benih uji publik RFC 8032 test vector 2 (`RFC8032_TEST2_SEED`) yang diverifikasi saat runtime cocok dengan `production_fixture::ACTOR_PUB_HEX`, dan seluruh konstanta uji disimpan sebagai array byte berlabel `NOT-SECRET` agar tetap nol temuan di `scripts/check_secrets.sh`.
3. **Penyisipan bertahap dan pintu tahan (`GatedSigner`):**
   - Baris Perangkat 1 dimasukkan dulu, Worker A dijalankan sampai `wait_until_arrived(&gate, 1)` membuktikan `claim_step` selesai dan segel pertamanya menunggu di pintu sebelum `apply_admitted()`.
   - Baru setelah itu baris Perangkat 2 dimasukkan dan Worker B dijalankan, sehingga keduanya mengklaim masing-masing 1 baris, sama-sama lolos `admit()` profil `Production`, sama-sama membaca kepala rantai nol, dan dilepas serentak ke `apply_admitted()`.
4. **Asersi wajib per putaran:**
   - Kedua `BatchReport` berstatus `claimed == 1`, `events.len() == 1`, `Completion::Applied` + `MarkOutcome::Marked`, tanpa `Stuck`.
   - Jumlah panggilan `sign_seal` tepat `3` (2 segel awal bertabrakan + 1 retry).
   - `append_only_ledger` berisi tepat 2 baris linear dari 1 genesis dengan hash `ledger_event_hash` terverifikasi, kedua baris `sync_inbox` terisi `processed_at`, dan kedua `device_head_hash` (Perangkat 1 serta Perangkat 2) sama dengan `expected_device_head` masing-masing.

## Konsekuensi
- Tanpa migrasi SQL dan tanpa perubahan kode produksi (`src/`).
- `Cargo.lock` hanya menambah 1 baris dependensi `"zeroize"` pada entri workspace `atago-admit` (tanpa crate/versi baru).
- Skenario 16 Bagian 9.2 kini terbukti penuh di jalur dua loop `process_batch` PostgreSQL (20/20 uji `db_process`), sementara aturan produksi SAD 7.2 tetap melarang dua proses worker per tenant (uji ini membuktikan jaring pengaman indeks unik + retry bila aturan itu dilanggar).

## Bukti (dijalankan pemilik di WSL, 2026-11-24)
- `bash scripts/test_db_worker.sh` (`exit_code=0`): `db_worker` 21/21, `db_apply` 8/8, `db_lookup` 22/22, `db_material` 13/13, `db_process` **20/20** (`two_worker_loops_race_one_chain ... ok`), `db_pending_causal` 20/20, `db_pending_sweep` 7/7 (`WORKER DATABASE TEST PASSED`).
- `cargo fmt --all -- --check` dan `cargo clippy --all-targets --features foundation-ed25519 -- -D warnings`: 0 peringatan.
- Pemindaian 64-hex (`db_process.rs`, `crates/atago-admit/Cargo.toml`, `scripts/mut6f4.sh`): 0 temuan.
- `bash scripts/gates.sh`: **13/13 LULUS (`OK gates`)**, termasuk `deny` (`advisories ok, bans ok, licenses ok, sources ok`).
- `bash scripts/mut6f4.sh` (mutasi manual):

| Mutan | Isi | Hasil |
|---|---|---|
| M1 | `MAX_CHAIN_RETRIES` 8 menjadi 0 | Terbunuh (`db_process`: `loop_retries_a_chain_collision_without_forking`, `two_threads_race_one_chain`, `two_worker_loops_race_one_chain`) |
| M2 | `retry_allowed` menolak `ChainFork` | Terbunuh (`db_process`: `loop_marks_stuck_when_every_chain_attempt_forks`, `loop_retries_a_chain_collision_without_forking`, `two_threads_race_one_chain`, `two_worker_loops_race_one_chain`) |
| M3 | gerbang `GatedSigner` dimatikan (3 putaran) | Terbunuh di ketiga putaran (`db_process`: `two_threads_race_one_chain`, `two_worker_loops_race_one_chain`) |
| M4 | `claim_batch` tanpa `SKIP LOCKED` | `db_process` **selamat**; terbunuh di `db_worker`: `concurrent_workers_claim_disjoint_rows_with_skip_locked` (`Timeout`) |

## Batas bukti (jujur)
- M4 (`SKIP LOCKED`) tidak terbunuh oleh `two_worker_loops_race_one_chain` karena penyisipan `sync_inbox` bertahap membuat Worker B baru mengklaim setelah `claim_step` Worker A selesai commit; pembuktian M4 tetap bertumpu pada `db_worker`.
- Tanda tangan ML-DSA-65 Perangkat 2 dibuat di dalam uji memakai `SoftwareMldsa65DeviceSigner` dari `atago-core`, bukan alat kriptografi eksternal independen; uji independen pemeriksaan `#5` tetap bertumpu pada korpus ADR-0037 / ADR-0043 (`dilithium-py` dan Wycheproof).
- Tabrakan dipicu secara deterministik lewat pintu `Condvar` (`GatedSigner`), bukan kebetulan penjadwalan OS.
- Dua worker yang memproses perangkat yang sama tidak diuji paralel karena `claim_batch` menahan antrean per perangkat (ADR-0085 butir 3).
- Uji tidak pernah merah karena perilaku awal (kode pekerja sudah benar); pembuktian daya tangkap berasal dari mutan M1–M3, dengan skrip mutasi manual.

## TODO(spec)
- Apakah batas "maks. 8 kali" retry menghitung percobaan pertama atau hanya ulangan (SAD 7.3 butir 4).
