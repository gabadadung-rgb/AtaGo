# ADR-0127: Endpoint Rilis Karantina Jalur B, Antrean Tahan-Ulang DB, & Dukungan JournalPolicy::Forbidden (Fase 9A-3)

- **Status:** Diratifikasi (2026-11-30)
- **Menggantikan / Memperluas:** `ADR-0111`, `ADR-0120`, `ADR-0125`, `ADR-0126`
- **Bagian SAD Terkait:** `docs/SAD-v0.4.7.md` §2.1, §3.1, §4, §5, §7.1–7.5, §9, §10, §12, §14

## Konteks

Pada `ROADMAP.md` Fase 9A, Irisan **9A-1 (`ADR-0125`)** dan **9A-2 (`ADR-0126`)** telah menghadirkan transport TLS 1.3 + HSTS, enrollment/pencabutan perangkat-aktor-sertifikat, serta otentikasi sesi `OWNER` Jalur B. Namun dua celah masih menghalangi penutupan resmi **Fase 9A**:
1. Belum tersedia endpoint HTTP Jalur B bagi pemilik (*owner*) untuk mengajukan perintah rilis karantina bersegel (`ATAGO_QUARANTINE_RELEASE_V1:`), dan `atago-server` tidak memegang kunci segel KMS (`atago-admit` yang memegang jalur segel + antrean worker). Diperlukan antrean PostgreSQL yang tahan *crash*, ber-`FORCE RLS` + RBAC ketat, idempoten per `(tenant_id, release_id)`, menghormati pembekuan Jalur B tenant (`tenants.lane_b_frozen_at`), dan kompatibel dengan anggaran rilis worker maksimum `16` item per putaran (`ADR-0111`).
2. `atago.release_quarantined_to_ledger` (`0014`) dan `extract_rows_for_release` (`quarantine_release.rs`) masih memaksa minimal 2 baris jurnal untuk seluruh event rilis karantina tanpa meneruskan `JournalPolicy` (`ADR-0120`), sehingga event non-finansial ber-`JournalPolicy::Forbidden` yang terkarantina waktu/rollback tidak dapat dilepas ke buku besar.

## Keputusan

1. **Migrasi Skema `0023_lane_b_quarantine_release_queue.sql`:**
   - Memperluas `atago.release_quarantined_to_ledger` menjadi 12 parameter dengan `p_journal_policy text DEFAULT 'REQUIRED'` (`'REQUIRED'` mewajibkan >= 2 baris jurnal seimbang, `'FORBIDDEN'` menolak baris jurnal selain NULL/`[]` dan menyetel `append_only_ledger.journal_policy = 'FORBIDDEN'`). Pemanggilan 11 parameter lama di-`DROP` agar tidak ambigu dan tetap kompatibel lewat nilai *default*.
   - Menambahkan dua tabel antrean ber-`ENABLE` + `FORCE ROW LEVEL SECURITY` tanpa hak akses langsung bagi `PUBLIC` maupun `atago_auth_user`/`atago_api_user`:
     - `atago.lane_b_quarantine_release_requests` (`PRIMARY KEY (tenant_id, release_id)`, `1..=64` event unik, status `PENDING | COMPLETED | REJECTED` dengan `chk_lane_b_qr_completion`).
     - `atago.lane_b_quarantine_release_items` (`PRIMARY KEY (tenant_id, release_id, event_id)`, `UNIQUE (tenant_id, release_id, ord)`, status per-item + `chk_lane_b_qri_reject_code`).
     - `atago_auditor` dan `atago_owner_reader` hanya diberi `SELECT` di bawah RLS tenant.
   - Menambahkan 4 RPC `SECURITY DEFINER` milik `atago_migrator` (`SET search_path = pg_catalog, atago`):
     - `atago.lane_b_read_actor_release_material` (`atago_auth_user`): membaca status/kunci aktor dan sertifikat kapabilitas tak-tercabut lewat gerbang `current_lane_b_session()`.
     - `atago.lane_b_enqueue_quarantine_release` (`atago_auth_user`): memvalidasi `current_lane_b_session()`, kesesuaian `actor_id`, keunikan `1..=64` event, batas `64` permintaan `PENDING` per tenant (memakai `pg_advisory_xact_lock` khusus antrean—tidak pernah pada rantai ledger), mendeteksi konflik payload (`23505`) vs replay idempoten, memverifikasi seluruh target ada di `quarantined_deltas` (`P0002` bila hilang) dengan alasan yang boleh dilepas (`CLOCK_ROLLBACK_SUSPECTED` / `OFFLINE_WINDOW_EXCEEDED`), serta langsung menandai `COMPLETED`/`ALREADY_APPLIED` bila seluruh event sudah berada di ledger + resolusi.
     - `atago.worker_claim_quarantine_releases` (`atago_admit`): mengklaim antrean `PENDING` tak-terklaim atau kedaluwarsa (`>= 120` detik), sambil mengembalikan 0 baris secara diam jika `tenants.lane_b_frozen_at IS NOT NULL`.
     - `atago.worker_record_quarantine_release_outcome` (`atago_admit`): melepaskan klaim secara aman pada galat sementara (`p_auth_error IS NULL AND p_item_outcomes IS NULL`), mencatat `REJECTED` pada galat otorisasi permanen, atau memperbarui status item satu per satu—membiarkan permintaan tetap `PENDING` dan melepaskan klaim bila masih ada item `PENDING` atau `DEFERRED_LIMIT_EXCEEDED` akibat anggaran `16` item per putaran.
2. **Endpoint HTTP `POST /v1/b/quarantine/release` di `atago-server`:**
   - Menambahkan `ServerError::InvalidQuarantineRelease` (`422 INVALID_QUARANTINE_RELEASE`), konstanta rute `ROUTE_LANE_B_QUARANTINE_RELEASE`, dekoder/enkoder CBOR deterministik terikat `64 KiB` pada `lane_b_wire.rs`, serta validator `build_quarantine_release_request` & `verify_quarantine_release_request` pada `lane_b_protocol.rs` (batas drift 15 menit via `check_clock_drift`, verifikasi sertifikat `release_quarantine`, dan verifikasi ketat Ed25519 atas `ATAGO_QUARANTINE_RELEASE_V1:`).
   - Handler `handle_lane_b_quarantine_release` bekerja *fail-closed* di atas TLS 1.3 + HSTS, mewajibkan sesi `OWNER` aktif (`VerifiedLaneBTx`), lalu memanggil `enqueue_quarantine_release` secara idempoten.
3. **Penyedot Antrean Worker & `JournalPolicy::Forbidden` di `atago-admit`:**
   - Memperbarui `extract_rows_for_release(inbox, registry)` dan `query_release_sql` (via `SqlReleaseParams`) untuk menegakkan `JournalPolicy::Required` (`>= 2` baris) vs `JournalPolicy::Forbidden` (`0` baris, `entries_json = "[]"`) dan mengirim `$12::text` ke `release_quarantined_to_ledger`.
   - Menambahkan `process_quarantine_release_queue` pada `crates/atago-admit/src/quarantine_release.rs` yang berbagi anggaran rilis per-putaran (`DEFAULT_MAX_RELEASES_PER_ROUND = 16`), membebaskan klaim pada galat sementara (`OwnerKeyUnavailable`, galat DB/clock non-fatal), dan mencatat hasil permohonan ke DB.
   - Menambahkan `QRELEASE` logging ke `crates/atago-admit/src/round_log.rs` (hanya ID hex dan kode status/alasan stabil, senyap saat nihil aktivitas) serta mengintegrasikannya ke `run_tenant_round` dan `run_mode` pada `crates/atago-admit/src/cli.rs` untuk mode `--once` maupun *polling* berkelanjutan.

## Alternatif yang Ditolak

- **Memproses `release_quarantined_to_ledger` dan segel KMS langsung dari handler HTTP `atago-server`:** Ditolak karena `atago-server` tidak memegang kredensial KMS segel (`atago-admit`), berisiko menabrak batas timeout HTTP saat antrean panjang, dan memecah kepemilikan anggaran rilis 16 item per putaran serta mekanisme *cascade* `PENDING_CAUSAL`.
- **Menolak `JournalPolicy::Forbidden` saat rilis karantina:** Ditolak karena event katalog/non-jurnal yang sah dapat terkarantina oleh jendela offline/rollback dan harus dapat dilepas oleh pemilik tanpa memalsukan baris jurnal.

## Konsekuensi

- Alur rilis karantina kini tuntas dari perangkat pemilik (`POST /v1/b/quarantine/release` atas TLS 1.3 + HSTS) hingga eksekusi `atago-admit`, termasuk dukungan `JournalPolicy::Forbidden` dan pemecahan batch besar (> 16 item) lintas putaran worker secara idempoten.
- Pembekuan Jalur B tenant (`lane_b_frozen_at`) memblokir baik pengajuan baru di HTTP maupun pengklaiman antrean tertunda di worker tanpa menghentikan Jalur A (`API`).
- Seluruh **Fase 9A** (`9A-1`–`9A-3`) resmi berstatus **Selesai**.

## Bukti

- `cargo fmt --check`, audit statis nol `#[allow]`/`println!`/`eprintln!` pada `crates/atago-admit/src` & `crates/atago-server/src`, serta `bash scripts/check_exec_modes.sh` -> lulus.
- `bash scripts/gates.sh` -> lulus seluruh `13/13` gerbang (`OK gates`, mencakup 5 unit test baru `quarantine_release::tests` & `round_log::qrelease_tests` di `atago-admit`, `lane_b_quarantine_release` 4 unit + 1 ignored di `atago-server`, `atago-sim`, dan `cargo-deny`).
- `bash scripts/test_db_roles.sh` -> lulus penuh.
- `bash scripts/test_db_lane_b.sh` -> lulus penuh (RBAC/RLS `0021`–`0023` + E2E `lane_b_enrollment`, `lane_b_sessions`, `lane_b_quarantine_release`).
- `bash scripts/test_db_worker.sh` -> lulus seluruh `17` berkas uji DB (termasuk `db_quarantine_release` `12/12` dan `lane_b_quarantine_release` E2E PostgreSQL nyata).

## Batas Bukti

- Keputusan nasib akhir event karantina `DUPLICATE_REVERSAL` serta perangkat `REVOKED_OR_STALE_DEVICE` yang diaktifkan kembali tetap dijadwalkan ke **Fase 10A** sesuai `ROADMAP.md` Bagian 3.
- Eksekusi worker produksi dengan KMS cloud nyata, `chrony`/NTP, dan *housekeeping* global baris antrean/tantangan kedaluwarsa masuk ke **Fase 9C** / langkah operasional produksi.
