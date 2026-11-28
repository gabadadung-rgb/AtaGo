# ADR-0117: Penegakan Status Aktor dan Pencabutan Sertifikat Kapabilitas

- **Status:** Diterima (2026-11-28)
- **Acuan SAD:** `docs/SAD-v0.4.5.md` Bagian 5, 7.5, 8.1, 11.1, 12, 14; `ADR-0006`; `ADR-0021`; `ADR-0023`; `ADR-0029`; `ADR-0051`; `ADR-0111`; `ADR-0112`; `ADR-0115`

## Konteks

`docs/SAD-v0.4.5.md` Bagian 14 masih menyisakan dua butir terbuka pada jalur otorisasi `admit()` dan lapisan DB:
1. Penegakan `actors.status` (`ACTIVE`, `SUSPENDED`, `REVOKED`) yang sebelumnya hanya kolom di skema tanpa dibaca worker maupun diperiksa `admit()` (`ADR-0029`).
2. Pencabutan sertifikat kapabilitas sebelum `not_after` (`ADR-0006`, `ADR-0021`, butir **(4)** dari daftar *Event offline lama dan #9*).

Sesuai `ADR-0051` butir 4, perubahan perilaku `admit()` yang disengaja wajib membuka kembali Langkah 2 secara terkendali melalui ADR baru lalu menutupnya kembali setelah seluruh gerbang lulus.

## Keputusan

1. **Migrasi `db/migrations/0017_actor_status_and_cert_revocations.sql`:**
   - Menambah tabel *append-only* `atago.capability_cert_revocations (tenant_id, cert_id, revoked_by_actor_id, revoked_at)` dengan `PRIMARY KEY (tenant_id, cert_id)`, FK komposit ke `capability_certs` dan `actors` (`ON DELETE RESTRICT`), `ENABLE + FORCE ROW LEVEL SECURITY` (`tenant_id = atago.current_tenant()`), *trigger* `BEFORE UPDATE OR DELETE` penolak mutasi, dan `GRANT SELECT` khusus `atago_admit` serta `atago_auditor`.
2. **Domain & penegakan murni di `atago-core` (`admit()`):**
   - Menambah `ActorStatus { Active, Suspended, Revoked }` pada `ActorRecord` (`actor_record.rs`) dan `CertificateInput<'a> { bytes, owner_sig, revoked }` pada `capability_check.rs` (diekspor ulang di `admit_stages_authorize.rs`).
   - Tahap `#11`: sertifikat dengan `revoked = true` atau aktor dengan `status != ActorStatus::Active` ditolak `RejectCode::ForbiddenCapability` setelah cek `#4`–`#10` dan sebelum `#12`/`#14a`–`#14c`.
   - Tahap `#12`: untuk event *step-up*, *approver* non-`Active` atau ber-sertifikat `revoked = true` ditolak `RejectCode::StepUpRequired`; event *non-step-up* tetap mengabaikan field *approver* (`ADR-0023`).
   - *Preimage*, Vektor Emas `001`–`006`, enum `Decision`, dan *fingerprint* korpus produksi (`e33ea560c1503e1a...97870f99`) tidak berubah.
3. **Pembacaan DB & pelepasan karantina di `atago-admit`:**
   - `lookup_actor` membaca `actors.status` tanpa filter SQL; nilai tak dikenal menjadi `WorkerError::InvalidDatabaseValue`.
   - `lookup_cert` (`read_latest_cert` & `read_all_certs`) menghitung `revoked` lewat `EXISTS(SELECT 1 FROM atago.capability_cert_revocations ...)` tanpa menyembunyikan baris sertifikat di SQL.
   - `quarantine_release::verify_release_command_pure` menolak otorisasi pelepasan dari aktor non-`Active` atau sertifikat `revoked = true`; validasi ulang event karantina turut menolak kasir non-`Active` atau sertifikat dicabut.
4. **Penyelarasan klien & simulator (`atago-vault-sql`, `atago-sim`):**
   - Menambahkan `scenario_21_adr0117_actor_status_and_cert_revocation` (`scenarios=21`) mencakup kasir `Suspended`/`Revoked`, sertifikat kasir & *approver* dicabut, *approver* `Revoked`, pemulihan ke `Active`, serta pemulihan `DEVICE_CHAIN_GAP` pada tablet bersama via `reconcile_sync_status` dan `resign_after_reject` (`ADR-0112`).

## Konsekuensi dan Batas Bukti

- **Bukti:** `scripts/test_db_roles.sh` (`Uji 8`), `scripts/test_db_worker.sh` (termasuk `db_lookup`, `db_quarantine_release`, `db_binary` 1/1, `db_server` 5/5), `scripts/mut_adr0117.sh` (**10/10 mutan terbunuh** M1–M10), `atago-sim` (`2/2`, `--seed 42` -> `scenarios=21`), serta uji terfokus `atago-core`, `atago-admit`, dan `atago-vault-sql` (`guarded_db`, `recovery` 6/6) lulus.
- **Yang di luar cakupan:** aktor yang tidak ada sama sekali di `actors` masih menghasilkan `REJECT/BAD_ACTOR_SIG` pada `#6` (`TODO(spec)`, `ADR-0029`); pencabutan token sesi aktif (`sessions`) dan aturan pemilihan sertifikat terbaru di luar `read_latest_cert` (`TODO(spec)`, `ADR-0082`) tidak diubah; eksekusi DB dilakukan pada klaster PostgreSQL 18 sementara di WSL dan skrip OpenBao tidak dijalankan ulang karena tidak ada perubahan kode OpenBao.
