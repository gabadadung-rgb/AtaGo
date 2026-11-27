# ADR-0112: Pemulihan Rantai Perangkat Setelah `REJECT` (Protokol Jalur A & Vault Klien)

- **Status:** Diterima (Paket B; menutup sisa butir #8 pada `SAD v0.4.5` Bagian 14)
- **Tanggal:** 2026-11-27
- **Mengacu ke:** `docs/SAD-v0.4.5.md` (Bagian 4.6, 5, 6, 7.1, 7.3, 7.5, 13, 14), `ADR-0004`, `ADR-0017`, `ADR-0083`, `ADR-0109`, `ADR-0111`

---

## Konteks

Pada `SAD v0.4.5`, pemeriksaan `#8` (`DEVICE_CHAIN_GAP`) membandingkan `device_prev_hash` dengan `tenant_devices.device_head_hash` milik perangkat. Ketika satu event offline `E_k` ditolak permanen (`Decision::Reject(code)`), server mengisi `sync_inbox.processed_at` dan **tidak** menggeser `device_head_hash` maupun `last_accepted_occurred_at`. Akibatnya:

1. Event hilir `E_{k+1}, E_{k+2}, ...` yang sudah ditandatangani secara offline terhadap kepala pasca-`E_k` akan terus gagal `#8` (`DEVICE_CHAIN_GAP`).
2. `sync_inbox` hanya mencatat `processed_at` tanpa tabel penolakan terstruktur, sehingga klien tidak mengetahui event mana yang ditolak permanen dan berapa kepala otoritatif server (`device_head_hash` & `last_accepted_occurred_at`).
3. Jika `E_k` ditolak karena `CLOCK_DRIFT` masa depan (`> 15 menit`), `local_meta.last_local_occurred_at` di klien tetap terjebak di masa depan dan memicu `LocalClockSkewTooLarge` pada penulisan berikutnya (`ADR-0111` A5).

---

## Keputusan

Seluruh kontrak byte Bagian 4 (`SAD §4.1`–`§4.10`) dan urutan pemeriksaan `admit()` `#1`–`#15` **tidak berubah**.

### B1. Pemetaan Kanonik `RejectCode` di `atago-core`
1. `RejectCode` menambah `ALL_NAMES` dan `RejectCode::from_name(&str) -> Option<RejectCode>` yang berkorespondensi 1-ke-1 dengan `RejectCode::name()`.
2. `DomainError` menambah varian pemulihan rantai klien dengan pesan Indonesia netral (*no-blame*):
   - `LocalChainRecoveryRequired`
   - `LocalChainRecoveryMismatch`
   - `RecoveryReversalTargetRejected`
   - `RecoverySourceNotRecoverable`

### B2. Skema Server & Hak Minimal (`db/migrations/0015_post_reject_device_recovery.sql`)
1. Menambah tabel *append-only* `atago.inbox_rejections` (`tenant_id`, `event_id`, `device_id`, `reject_code`, `rejected_at`, `PRIMARY KEY (tenant_id, event_id)`) dengan `CHECK` tertutup atas seluruh nilai `RejectCode::name()`, trigger anti-`UPDATE`/`DELETE`, `ENABLE/FORCE ROW LEVEL SECURITY` (`tenant_id = atago.current_tenant()`), serta hak `SELECT` bagi `atago_auditor`.
2. Menambah prosedur `SECURITY DEFINER atago.record_inbox_reject(p_tenant_id, p_event_id, p_device_id, p_reject_code, p_worker_id, p_processed_at_us)` khusus `atago_admit`:
   - Memeriksa `p_tenant_id IS DISTINCT FROM atago.current_tenant()` (`ADR-0109`).
   - Memastikan baris `sync_inbox` berpasangan (`tenant_id`, `event_id`, `device_id`) dan menyisipkan `inbox_rejections` (`ON CONFLICT DO NOTHING`) serta mengisi `sync_inbox.processed_at` (`WHERE processed_at IS NULL AND claimed_by = p_worker_id`) secara atomik dalam satu panggilan.
3. Menambah resolver `SECURITY DEFINER atago.current_api_session()` (pemilik `atago_rls_resolver`) yang memverifikasi sesi aktif belum dicabut, belum kedaluwarsa, dan ber-`role_name = 'API'`, serta mengembalikan `(tenant_id, device_id)` sesi tersebut.
4. Menambah dua fungsi baca `SECURITY DEFINER` milik `atago_migrator` (`GRANT EXECUTE TO atago_api_user`):
   - `atago.read_device_horizon(p_tenant_id, p_device_id)`: mengembalikan `(device_head_hash, last_accepted_occurred_at)` dari `tenant_devices` setelah memastikan `p_tenant_id` cocok dengan `current_tenant()`, sesi cocok melalui `current_api_session()`, dan perangkat terdaftar pada tenant.
   - `atago.read_device_event_statuses(p_tenant_id, p_device_id, p_event_ids)`: membatasi batch hingga `250` `event_id` tanpa elemen `NULL`, menegakkan validasi sesi tenant+perangkat yang sama, lalu mengembalikan status per `event_id`:
     - `ACKED` bila sudah tercatat di `append_only_ledger`, `pending_causal_events`, atau `quarantined_deltas`;
     - `REJECTED` beserta `reject_code` bila tercatat di `inbox_rejections`;
     - `PENDING` bila ada di `sync_inbox` dengan `processed_at IS NULL`;
     - `MISSING` bila belum ada di `sync_inbox` maupun tabel hasil;
     - Gagal-tertutup (`ERRCODE = 'P0001'`) jika `sync_inbox.processed_at IS NOT NULL` namun tidak ditemukan di keempat tabel hasil.
   - `atago_api_user` tetap tidak memiliki hak `SELECT` langsung ke `append_only_ledger`, `ledger_entries`, `item_cost_projections`, `tenant_devices`, `inbox_rejections`, `pending_causal_events`, maupun `quarantined_deltas`.

### B3. Worker `atago-admit`
Pada `finish_reject`, setelah `RejectLog::record_reject` sukses menulis ke log, worker memanggil `atago.record_inbox_reject(...)` alih-alih sekadar mengisi `processed_at`, sehingga `inbox_rejections` dan `processed_at` tidak pernah terpisah.

### B4. Crate `crates/atago-server` (Protokol Jalur A `atago_api_user`)
1. Crate baru `atago-server` ditambahkan ke workspace dengan dependensi normal terkunci di `Cargo.lock` (`atago-core` dan `postgres`; `atago-admit` + `zeroize` hanya di `[dev-dependencies]`) dan didaftarkan pada `LOCAL_UNLICENSED` di `scripts/check_deny.sh` sehingga `deny.toml` tetap utuh dan graf build produksi bebas `foundation-ed25519`.
2. Menyediakan `VerifiedApiTx` (`begin_api_tx` mengikat sesi `app.current_session_id` via `atago.current_api_session()` dengan `role_name = 'API'` dan mengembalikan `(tenant_id, device_id)` aktif), validasi & penerimaan batch `sync_inbox` (`<= 250` event, validasi panjang tetap `SAD §7.1`, `device_id` wajib cocok dengan `session.device_id`, `INSERT ... ON CONFLICT DO NOTHING` idempoten), serta pembacaan status & horizon via `query_device_horizon`, `query_device_event_statuses`, dan `query_sync_recovery_reply` (`atago.read_device_horizon` + `atago.read_device_event_statuses`).
3. **Batas lingkup eksplisit:** lapisan transport HTTP/TLS (`Axum` + dekompresi `zstd`) tidak dimasukkan pada Paket B karena `deny.toml` belum mengizinkan dependensi HTTP/kompresi baru; penambahannya dipisahkan ke ADR pembuka dependensi jaringan.

### B5. Pemulihan Rantai & HLC di Klien (`atago-vault-sql`)
1. `local_events` tetap *append-only* (trigger tidak diubah). `sync_outbox` diperluas dengan migrasi lokal aman (`reject_code TEXT NULL`, `superseded_by BLOB NULL`) dan status tertutup: `PENDING (0)`, `SENT (1)`, `ACKED (2)`, `REJECTED (3)`, `SUPERSEDED (4)`, `NEEDS_RECOVERY (5)`.
2. `GuardedDb::reconcile_sync_status(&SyncStatusReply)`:
   - Menandai event `ACKED` dan `REJECTED(code)`.
   - Menelusuri rantai aktif di `local_events` mundur dari `local_meta.device_head` hingga genesis (`build_active_chain`) sehingga cabang mati `REJECTED`/`SUPERSEDED` pada putaran pemulihan sebelumnya dilewati dengan aman; memeriksa anti-rollback (ekor setelah `horizon.device_head_hash` tidak boleh memuat event `ACKED`).
   - Jika ekor tetap bersih tanpa `REJECTED`, baris `PENDING`/`SENT` tetap dipertahankan tanpa *rebase*; jika ekor memuat `REJECTED`, maka dalam satu transaksi `BEGIN IMMEDIATE`:
     - Menandai seluruh event hilir berstatus `PENDING`/`SENT` pada ekor tersebut sebagai `NEEDS_RECOVERY`.
     - Menyetel `local_meta.device_head` ke `horizon.device_head_hash`.
     - Menyetel `local_meta.last_local_occurred_at` ke `horizon.last_accepted_occurred_at` (atau menghapus kunci jika `None`), memulihkan HLC bila sebelumnya teracuni jam masa depan.
3. Selama masih ada baris berstatus `NEEDS_RECOVERY` atau `REJECTED(DEVICE_CHAIN_GAP)`, `GuardedDb::record()` menolak pencatatan event baru (`DomainError::LocalChainRecoveryRequired`) agar event baru tidak memotong antrean event offline sebelumnya maupun melewati celah rantai perangkat.
4. `GuardedDb::resign_after_reject(...)` memulihkan satu event berstatus `NEEDS_RECOVERY` atau `REJECTED(DEVICE_CHAIN_GAP)` (tidak pernah me-*resign* otomatis akar `REJECT` isi/kripto maupun *reversal* yang menarget event `REJECTED`/`SUPERSEDED`):
   - Memverifikasi `payload.actor_id == actor_signer.actor_id()` dan mencocokkan `StepUpApproval` bila amplop asli membawa `approver_actor_id`.
   - Memakai `event_id` baru yang unik (karena `event_id` lama mungkin sudah `processed_at IS NOT NULL` di `sync_inbox`), `device_prev_hash` rantai pulih, serta `resolve_local_occurred_at` (`ADR-0111` A5).
   - Menulis event baru ke `local_events` + `sync_outbox (PENDING)`, memajukan `local_meta.device_head` & `last_local_occurred_at`, serta menandai baris `sync_outbox` lama sebagai `SUPERSEDED` dengan `superseded_by = new_event_id`.
5. `GuardedDb::abandon_recovery_event(...)` disediakan untuk menandai baris `NEEDS_RECOVERY` atau `REJECTED(DEVICE_CHAIN_GAP)` sebagai `SUPERSEDED` (tanpa menulis event pengganti) bila pemilik/kasir memilih membatalkan pemulihan event hilir tertentu.

---

## Konsekuensi

1. Sisa butir **#8** pada `SAD v0.4.5` Bagian 14 dan entri *Pemulihan perangkat setelah REJECT* (`ADR-0004`, `ADR-0017`) tertutup setelah seluruh irisan B1–B5 lulus gerbang.
2. Tidak ada perubahan pada kontrak byte Bagian 4, vektor emas `001`–`005`, maupun sidik jari determinisme `admit()`.
3. Migrasi `db/migrations/0015_post_reject_device_recovery.sql` wajib lolos `scripts/test_db_roles.sh`, `scripts/test_db_worker.sh`, dan `scripts/gates.sh`.
