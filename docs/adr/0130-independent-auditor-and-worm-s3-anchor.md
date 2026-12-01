# ADR-0130: Auditor Independen Read-Only & Jangkar WORM S3 (`atago-auditor`)

- **Status:** Diterima
- **Tanggal:** 2026-12-01
- **Fase:** 9B-3 (`SAD v0.4.7 §7.5`, `§8.3`, `ADR-0098`, `ADR-0128`, `ADR-0129`)

## Konteks

Pada arsitektur AtaGO, proses penerimaan `atago-admit` maupun Jalur B `atago-server` tidak menjadi satu-satunya penentu kebenaran historis. Diperlukan proses auditor independen (**`atago-auditor`**) dengan hak akses **hanya-baca** (`atago_auditor` + `FORCE ROW LEVEL SECURITY` + `BEGIN READ ONLY`) untuk memverifikasi ulang seluruh bukti kriptografi ledger dan menyalurkan jangkar kepala rantai eksternal yang tahan tulis-ulang (*WORM S3 Object Lock*).

## Keputusan

1. **Batas Koneksi & Sesi Hanya-Baca (`atago-auditor::session` & `db`)**
   - Setiap pembacaan snapshot tenant berjalan dalam transaksi eksplisit `SET TRANSACTION READ ONLY` dengan `app.current_session_id` aktif yang diverifikasi cocok terhadap `atago.current_tenant()` (`AUDITOR`).
   - Wajib menggunakan `--db-ssl-mode verify-full` beserta `--db-ssl-root-cert` untuk setiap host DB non-loopback (`ADR-0103`), tanpa kode jalur bypass produksi.

2. **Mesin Verifikasi Kriptografi Independen (`atago-auditor::verifier` & `webauthn_verify`)**
   - **Rantai Global & Segel:** Menghitung ulang hash `BLAKE3` (`chain_preimage` + `compute_event_hash`) berakar pada `zero_hash32`, menyambung `prev_event_hash -> event_hash` dan mencocokkan `tenant_chain_heads`, serta memverifikasi segel Ed25519 `ATAGO_ADMIT_SEAL_V1:ADMIT_LEDGER:` terhadap `server_seal_keys` (menerima kunci historis yang sudah dirotasi `is_active = false`).
   - **Amplop Perangkat & Aktor:** Memverifikasi kecocokan `append_only_ledger` <-> `sync_inbox`, tanda tangan perangkat ganda `Ed25519` dan `ML-DSA-65` (`atago-core`), `sig_actor_ed25519`, serta `sig_approver_ed25519` (`approve_preimage`) yang wajib hadir pada `step_up_types` (`"sale_reversal"`). Kunci historis yang saat ini berstatus `REVOKED` atau kedaluwarsa tetap diterima selama tanda tangan kriptografinya sah.
   - **Kontinuitas Perangkat Tak Bercabang:** Mengumpulkan busur `(device_prev_hash -> next_device_head)` di atas gabungan `append_only_ledger ∪ pending_causal_events ∪ quarantined_deltas` agar rilis karantina/pending di luar urutan `seq` tetap tersambung linier dari nol genesis menuju `tenant_devices.device_head_hash` tanpa cabang (*fork*) atau celah (*gap*).
   - **Jurnal & Reversal:** Memeriksa `JournalPolicyKind::Required` (`>= 2` baris seimbang `DEBIT == CREDIT > 0` dan identik dengan CBOR `entries` bila ada), `JournalPolicyKind::Forbidden` (`0` baris), parent `reversal_of` mendahului reversal, dan larangan duplikasi reversal.
   - **Pemisahan `OFFLINE_VAULT` vs `WEB_VIRTUAL_TERMINAL` (`ADR-0128`, `ADR-0129`):** Event `OFFLINE_VAULT` ditolak bila membawa witness FIDO2, sedangkan event `WEB_VIRTUAL_TERMINAL` wajib memiliki witness FIDO2 `ACTOR` (dan `APPROVER` bila step-up) di `webauthn_assertion_witnesses` yang lolos re-verifikasi `ES256`/`EdDSA`, `UP+UV`, `rpIdHash`, `origin`, keunikan `challenge_bytes`/`challenge_id`, serta `sign_count_after` monotonik sepanjang `ledger.seq ASC` (dengan pengecualian `0 -> 0`) `<= actor_webauthn_credentials.sign_count`.

3. **Jangkar WORM S3 Agnostik Vendor (`atago-auditor::worm_s3`)**
   - Mengimplementasikan `WormAnchorStore` dan klien `S3SigV4WormAnchorStore` (HTTP/TLS 1.3 OpenSSL + `AWS4-HMAC-SHA256`) untuk payload persis **48 byte** `tenant_id (16) || head_event_hash (32)`.
   - Menolak `http://` selain loopback lokal (`https://` wajib). Profil default mengaktifkan `x-amz-server-side-encryption: aws:kms`, `Content-MD5`, serta Object Lock `COMPLIANCE` (`retain_days = 1827` / 5 tahun); tersedia profil `S3Compatible` opsional.
   - Mendukung `verify-worm` (`ListObjectsV2` terpaginasi + `GetObject`) untuk mencocokkan seluruh jangkar historis S3 terhadap `append_only_ledger` guna mendeteksi upaya penulisan ulang atau pemotongan rantai (*rewrite/truncation*).

## Konsekuensi

- Menambahkan crate `crates/atago-auditor` ke workspace dan daftar `LOCAL_UNLICENSED` pada `scripts/check_deny.sh` tanpa mengubah `atago-core` atau menambah ketergantungan eksternal baru ke `Cargo.lock`.
- Seluruh Fase 9B (`ADR-0128`, `ADR-0129`, `ADR-0130`) resmi lengkap dan terverifikasi lewat unit test murni, mock TLS 1.3 loopback, serta E2E PostgreSQL 18 (`scripts/test_db_auditor.sh`).
