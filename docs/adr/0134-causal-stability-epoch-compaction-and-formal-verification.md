# ADR-0134: Causal Stability, Projection Epoch Compaction, dan Verifikasi Formal Terbatas (TLA+ & Kani)

- **Status:** Diterima untuk Spesifikasi Fase 9D (`9D-1` & `9D-2`)
- **Tanggal:** 2026-12-01
- **Komponen:** `atago-core`, `atago-projector`, `atago-auditor`, `atago-vault-sql`, `db/migrations/`, `formal/tla/`
- **ADR Terkait:** `ADR-0055`, `ADR-0059`, `ADR-0064`, `ADR-0065`, `ADR-0098`, `ADR-0118`, `ADR-0119`, `ADR-0120`, `ADR-0121`, `0018_pending_cap_and_stale_horizon.sql`

## 1. Konteks
Sebelum modul bisnis Fase 10 (`10A`–`10C`), biaya *replay* `atago-projector` dan `rebuild_projection_cache` (`atago-vault-sql`) masih tumbuh $O(N)$, sementara `ADR-0055/0059/0064/0065` masih mengandalkan penalaran manual. Kontrak `atago_core::admit()`, Golden Vectors `001..004`, 10 `RejectCode`, dan imutabilitas `atago.append_only_ledger` (rantai BLAKE3 + segel KMS + `atago-auditor`) tetap dibekukan tanpa tambahan *overhead* pada *hot path*.

## 2. Keputusan Arsitektur

### 2.1 Pemisahan Tegas: *Projection Compaction* (9D) vs *Ledger Cold Archive* (Pasca-10A)
- **`NO_RAW_LEDGER_DELETE`:** Fase 9D **hanya** membuat *snapshot* tersegel untuk proyeksi turunan (`projection_epoch_checkpoints`). Baris di `atago.append_only_ledger`, `ledger_entries`, dan `projected_events` **dilarang keras** dihapus, di-`UPDATE`, atau di-`TRUNCATE` pada Fase 9D.
- **Prasyarat Arsip Dingin (Non-Goal 9D):** Penghapusan partisi *ledger* lama baru boleh dibuka lewat ADR terpisah pasca-10A setelah ada: (1) *checkpoint* tersegel lolos verifikasi silang `atago-auditor`, (2) arsip WORM S3 (*Object Lock*) lolos verifikasi rantai BLAKE3 + segel oleh `atago-auditor`, dan (3) peninjauan retensi hukum `ADR-0098`.

### 2.2 `stable_frontier_us`, Monotonisitas, Koordinat Ganda, dan Anti-*Stall*
Kandidat batas stabilitas per tenant $T$:

    raw_candidate_frontier_us(T) = min(
        server_now_us - max(offline_window_us(T), 90_DAYS_US),
        min_pending_causal_occurred_at_us(T),
        min_releasable_quarantine_occurred_at_us(T)
    )

1. **Invarian Monotonisitas `stable_frontier_us`:** `new_checkpoint.frontier_us >= prev_checkpoint.frontier_us` wajib selalu terpenuhi. Jika kenaikan `offline_window_us(T)` membuat `raw_candidate_frontier_us(T) < prev_checkpoint.frontier_us`, *sealing checkpoint* baru **ditahan** (*no-op*) hingga kandidat melampaui *frontier* sebelumnya.
2. **Koordinat Ganda (`occurred_at_us` vs `server_seq`):**
   - `occurred_at_us` digunakan untuk menghitung horizon `frontier_us` dan TTL karantina.
   - `server_seq` (urutan masuk server) digunakan sebagai batas potong *replay* (`checkpoint.last_server_seq`) di `atago-projector` dan `atago-vault-sql`.
   - `checkpoint(E)` membekukan lipatan tepat atas seluruh event terterapkan dengan `server_seq <= checkpoint.last_server_seq`, tanpa `pending_causal` atau `releasable_quarantine` aktif di bawahnya.
   - Event *late arrival* yang sah masuk jalur **kompensasi maju (*forward adjustment*)** adalah event yang memenuhi dua syarat sekaligus: `occurred_at_us <= checkpoint.frontier_us` **dan** `server_seq > checkpoint.last_server_seq`. *Checkpoint* tersegel bersifat abadi (tidak pernah ditulis ulang); event tersebut diterapkan maju di epoch aktif sehingga `checkpoint_fold + tail(server_seq > last_server_seq) == full_fold(0..N)` tetap bit-identik. Event dari perangkat `REVOKED` (`> 90 hari`, `0018`) ditolak kecuali lewat jalur pemulihan sah *owner* sebagai *forward adjustment* baru.
3. **Anti-*Frontier Stall* & *Hard Cap* 90 Hari Absolut:**
   - `pending_causal_events` yang melewati horizon 90 hari (`0018`) menjadi terminal `REJECTED_STALE_HORIZON`.
   - `quarantined_deltas` dibatasi `quarantine_ttl_us <= 90 hari` (`7_776_000_000_000 us`) **secara absolut dihitung sejak `occurred_at_us`** (bukan sejak `received_at_us` di server). Perangkat yang baru online di hari ke-89 hanya menyisakan jendela review singkat sebelum entri otomatis dikunci terminal menjadi **`QUARANTINE_EXPIRED` (non-releasable)** agar tidak menahan kemajuan *epoch*.

### 2.3 Verifikasi Formal Terbatas (TLA+ & Kani) + Anti-*Drift*
- **TLA+ (maks. 2 modul di `formal/tla/`, < 200 baris/berkas):** `AdmitConcurrency.tla` (*worker* `SKIP LOCKED`, `pending_causal`, `quarantine_release`) dan `CausalStabilityCompaction.tla` (*frontier* monoton, koordinat ganda `occurred_at_us`/`server_seq`, TTL 90 hari absolut, *forward adjustment*, konvergensi `checkpoint + tail == full_fold`). Setiap perubahan mesin status terkait wajib menyinkronkan berkas `.tla`.
- **Kani (`#[cfg(kani)]`):** Hanya untuk fungsi murni bebas I/O (`atago-core` batas CBOR `128`/`16` & bebas *panic*/overflow; `atago-projector::pncounter`; *counter* `ADR-0055/0059/0065`). Primitif kripto (`Ed25519`, `ML-DSA-65`, `BLAKE3`, `Argon2id`) di-*stub* deterministik khusus `#[cfg(kani)]`, sedangkan `proptest` + Golden Vectors `001..004` tetap menguji kripto nyata di `cargo test`. Kani & TLC berstatus gerbang **`[B]`** tanpa mengubah `Cargo.toml` produksi atau 13 gerbang `scripts/gates.sh`.

## 3. Matriks Penutupan Bukti & Rencana Tahap
- **Matriks Bukti:** `ADR-0055/0059/0065` -> Kani *counter/gate*; `ADR-0064/0118` -> Kani *parser/envelope bounds*; `SAD §7.2–§7.4` & `ADR-0121` -> 2 modul `TLA+` + uji properti bit-identik `checkpoint + tail == full_fold`.
- **`9D-1`:** 2 berkas `.tla` + *harness* `#[cfg(kani)]` (nol perubahan skema DB & *wire bytes* `admit()`).
- **`9D-2`:** Migrasi `0027_projection_epoch_checkpoints.sql` + status `QUARANTINE_EXPIRED`, pembangun *checkpoint* di `atago-projector`, verifikasi silang `atago-auditor`, dan `rebuild_projection_cache(checkpoint + tail)` di `atago-vault-sql`.
