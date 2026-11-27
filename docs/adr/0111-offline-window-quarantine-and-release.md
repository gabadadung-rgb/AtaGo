# ADR-0111: Jendela Offline, Karantina Usia/Rollback, dan Pelepasan Karantina Bersegel

- **Status:** Diterima (Paket A; implementasi kode akan membuka kembali Langkah 2 secara terkendali sesuai ADR-0051 butir 4 sampai seluruh gerbang kembali lulus)
- **Tanggal:** 2026-11-26
- **Mengacu ke:** `docs/SAD-v0.4.5.md` (Bagian 3, 4, 5, 6, 7.4–7.5, 8.1, 9, 10, 12, 14), `ADR-0039`, `ADR-0051`, `ADR-0078`, `ADR-0083`, `ADR-0106`, `ADR-0108`, `ADR-0109`

---

## Konteks

Pada kode saat ini (`clock_drift_check.rs`), pemeriksaan `#9` menolak permanen (`RejectCode::ClockDrift`) setiap event dengan `occurred_at < 0` atau selisih dua arah lebih dari 15 menit (`MAX_CLOCK_DRIFT_MICROS`) terhadap `clock_now`. Di operasional ritel/UMKM (warung) yang sering putus sinyal atau mati lampu harian hingga berhari-hari, penolakan `#9` atas event *offline* masa lalu memutus rantai perangkat (`#8 DEVICE_CHAIN_GAP`).

`ADR-0039` menetapkan arah kebijakan agar event *offline* lama yang kriptografi dan validasinya sah diarahkan ke karantina, bukan `REJECT` permanen, dengan 12 butir `TODO(spec)` pada `SAD v0.4.5` Bagian 14. Pemulihan rantai setelah `REJECT` (butir #8) dipisahkan ke ADR berikutnya (`ADR-0112`) karena membutuhkan protokol respons server (`atago-server`).

---

## Keputusan

Seluruh kontrak byte Bagian 4 (`SAD §4.1`–`§4.10`, `device_prev_hash`, `event_hash`, dan segel `ATAGO_ADMIT_SEAL_V1:`) **tidak diubah**.

### A1. Kebijakan Waktu per Tipe Event (`TypeRegistry` & `OfflinePolicy`)
1. `TypeRegistry` menambah `TimePolicy`:
   - `TimePolicy::StrictLww`: untuk event katalog/harga (`SAD §3`), batas normal masa lalu tetap `15 menit` (`MIN_OFFLINE_NORMAL_AGE_MICROS`).
   - `TimePolicy::OfflinePos`: untuk transaksi operasional kasir/warung, memakai `OfflinePolicy` per tenant (nilai bawaan tipe saat didaftarkan lewat `register`/`register_with_policy` agar kompatibel dengan pemanggil lama, dan dapat disetel eksplisit lewat `register_with_policies`).
2. `OfflinePolicy` divalidasi gagal-tertutup (`OfflinePolicy::new(...) -> Result<Self, DomainError>`):
   - `max_normal_age_micros`: dalam rentang inklusif `15 menit` (`MIN_OFFLINE_NORMAL_AGE_MICROS`) s.d. `7 hari` (`MAX_OFFLINE_NORMAL_AGE_MICROS`), dengan nilai baku `24 jam` (`DEFAULT_OFFLINE_NORMAL_AGE_MICROS`).
   - `rollback_tolerance_micros`: wajib `>= 0` dan `<= MAX_CLOCK_DRIFT_MICROS`, dengan nilai baku `60 detik` (`DEFAULT_ROLLBACK_TOLERANCE_MICROS`).
3. Aturan keras tetap pada `#9`:
   - `occurred_at < 0` selalu `RejectCode::ClockDrift`.
   - `occurred_at > clock_now` dengan selisih `> MAX_CLOCK_DRIFT_MICROS` (`15 menit`, inklusif) selalu `RejectCode::ClockDrift`.
4. Event masa lalu yang melewati batas normal **tidak** di-`REJECT` (tidak ada batas atas `REJECT` masa lalu agar kejadian offline 7–14 hari tidak membuang data atau memutus rantai perangkat).

### A2. Mode Admisi & Anti-Jam Dimundurkan (`AuthorizeInput`)
1. `AuthorizeInput` menerima `offline_policy: OfflinePolicy` dan `admission_mode: AdmissionMode`:
   - `AdmissionMode::Initial { prev_device_occurred_at: Option<i64> }`: pemrosesan pertama dari `sync_inbox`. Jika `prev_device_occurred_at` ada dan `occurred_at < prev - rollback_tolerance_micros`, event ditandai kandidat `QuarantineReason::ClockRollbackSuspected`.
   - `AdmissionMode::PendingReprocess { parked_at_micros: i64 }`: pemrosesan ulang anak `PENDING_CAUSAL`. Evaluasi batas usia memakai `parked_at_micros` (waktu saat server pertama kali menerima `PENDING_CAUSAL`), dan tidak membandingkan ulang dengan event perangkat yang masuk belakangan.

### A3. Urutan Eksekusi `admit()` & `AdmitOutcome`
1. Urutan eksekusi `admit()` menjadi:
   `1 → 2 → 3 → 7 → 4 → 5 → 6 → 8 → 9 (tolak negatif & masa depan > 15m; evaluasi kandidat rollback/usia ke dalam bukti Authorized) → 10 → 11 → 12 → 14a (perangkat REVOKED/STALE) → 14b (ClockRollbackSuspected) → 14c (OfflineWindowExceeded) → 13 (PENDING_CAUSAL) → 15 (ADMIT_LEDGER)`.
2. Enum tertutup `Decision` di `decision.rs` tidak berubah (`AdmitLedger`, `PendingCausal`, `Quarantine`, `Reject(RejectCode)`).
3. Ditambahkan `QuarantineReason` (`RevokedOrStaleDevice`, `ClockRollbackSuspected`, `OfflineWindowExceeded`) dan `AdmitOutcome { decision: Decision, quarantine_reason: Option<QuarantineReason> }`. Fungsi publik `admit_with_outcome(&AdmitInput) -> AdmitOutcome` mengembalikan keputusan beserta alasan karantina, sedangkan `admit(&AdmitInput) -> Decision` mendelegasikan dan mengembalikan `.decision`.
4. `Decision::seal_label()` tetap mengembalikan `"QUARANTINE"` untuk semua alasan karantina.
5. `atago.apply_admitted()` tetap menggeser `tenant_devices.device_head_hash` untuk ketiga alasan karantina di atas saat `ROW_COUNT = 1` (konsisten dengan migrasi `0010`).

### A4. Pelepasan Karantina Bersegel & Tanda Tangan Owner (`0014`)
1. `atago.quarantined_deltas` tetap *immutable*; `CHECK` kolom `quarantine_reason` diperluas dengan `'CLOCK_ROLLBACK_SUSPECTED'` dan `'OFFLINE_WINDOW_EXCEEDED'`.
2. `atago.tenant_devices` menyimpan `last_accepted_occurred_at bigint NULL` yang diperbarui pada `apply_admitted()` (cabang `ADMIT_LEDGER`, `PENDING_CAUSAL`, dan `QUARANTINE`).
3. Perintah rilis (*single* maupun *bulk release*) dari Jalur B oleh pemilik tenant wajib membawa tanda tangan Ed25519 mode ketat (`SAD §4.9`) dari kunci aktor *owner* (berkapabilitas rilis karantina) atas preimage:
   `UTF-8 "ATAGO_QUARANTINE_RELEASE_V1:" || CBOR_deterministik({ schema: 1, tenant_id, release_id, actor_id, issued_at, event_ids })`.
4. Worker memverifikasi tanda tangan perintah rilis *owner* serta memvalidasi ulang kripto, jurnal, kapabilitas, dan status perangkat `#14a` (hanya melewati `#14b`/`#14c`), lalu meminta segel KMS `ATAGO_ADMIT_SEAL_V1:` (`ADMIT_LEDGER`) dan memanggil prosedur atomik `SECURITY DEFINER atago.release_quarantined_to_ledger()`.
5. Prosedur `release_quarantined_to_ledger()` memastikan event berada di `quarantined_deltas` dengan alasan usia/rollback, mencatat `'RELEASED'` di tabel append-only `atago.quarantine_resolutions` (`FORCE ROW LEVEL SECURITY`), menyisipkan jurnal ke `append_only_ledger` + `ledger_entries`, dan **tidak** mengubah `tenant_devices.device_head_hash`.
6. Worker membatasi pemrosesan pelepasan karantina maksimal `16` event per putaran setelah antrean `sync_inbox` selesai.

### A5. Penjaga Jam Lokal di Klien (`atago-vault-sql`)
1. Sebelum menandatangani event di `record_signed`, klien wajib menolak jika waktu `< 0` atau di luar jendela `cert.not_before .. cert.not_after`.
2. Jika jam lokal mundur `<= 15 menit` dibanding `local_meta.last_local_occurred_at`, klien menggunakan HLC monoton maju (`max(physical, last_local) + 1`). Jika mundur `> 15 menit`, penulisan ditahan dan antarmuka memandu kasir mencocokkan jam perangkat.

### A6. Menutup `TODO(spec)` SAD v0.4.5 Bagian 14
Menutup butir #1, #2, #3, #5, #6, #7, #9, #10, #11, dan #12 pada baris *Event offline lama dan #9*. Butir #4 tetap dicatat pada baris *Pencabutan sertifikat*, dan butir #8 dipisahkan ke `ADR-0112`.

---

## Konsekuensi

1. Implementasi pada `atago-core` membuka kembali status **Langkah 2** (`ADR-0051` butir 4) dan memperbarui sidik jari korpus `Production` (`ADR-0037`). Langkah 2 kembali **Selesai** setelah seluruh 13 gerbang `scripts/gates.sh` lulus pada profil `Foundation` dan `Production`.
2. Skenario Bagian 9 nomor 5 dan 17 dipertahankan untuk arah masa depan (`occurred_at > clock_now + 15 menit`) serta mode batas `15 menit`, dan ditambah skenario karantina usia, rollback, `PENDING_CAUSAL` dengan jam perangkat maju, serta pelepasan karantina bersegel.
3. Migrasi `db/migrations/0014` wajib lolos `scripts/test_db_roles.sh` dan `scripts/test_db_worker.sh`.
