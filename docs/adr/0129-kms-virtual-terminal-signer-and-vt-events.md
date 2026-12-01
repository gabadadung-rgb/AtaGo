# ADR-0129: KMS VirtualTerminalSigner dan Eksekusi Event `WEB_VIRTUAL_TERMINAL`

- **Status:** Diterima
- **Tanggal:** 2026-12-01
- **Fase:** 9B-2 (`SAD v0.4.7 §6.2`, `§8.1`, dan `ADR-0128`)

## Konteks

Pada mode `WEB_VIRTUAL_TERMINAL`, browser POS tidak memiliki Secure Enclave atau Keystore lokal yang aman terhadap XSS maupun pencurian sesi, sehingga kunci privat Ed25519 dan ML-DSA-65 perangkat maupun aktor tidak pernah disimpan atau diekspor ke klien web. Sebagai gantinya, setiap pengajuan transaksi dari browser wajib diverifikasi lewat FIDO2/WebAuthn (`userVerification = required`), lalu ditandatangani oleh layanan KMS server (`VirtualTerminalSigner`) tepat di backend sebelum memasuki jalur penerimaan standar `sync_inbox -> atago-admit`.

## Keputusan

1. **Skema & RPC Eksekusi Dua-Fase (`db/migrations/0025_vt_fido2_execution_rpc.sql`)**
   - Menambahkan kolom `atago.tenant_devices.vt_queued_head_hash` (32 byte opsional) untuk melacak kepala rantai perangkat terantre di `sync_inbox` agar beberapa transaksi berurutan dalam satu batch sebelum `atago-admit` berjalan tetap membentuk rantai linier yang sah.
   - Menambahkan dua fungsi `SECURITY DEFINER` milik `atago_rls_resolver` (`SET search_path = pg_catalog, atago`) yang hanya boleh dieksekusi oleh `atago_auth_user`:
     - `atago.lane_b_consume_vt_fido2_assertions`: mengonsumsi 1 (atau 2 untuk step-up) tantangan `lane_b_challenges` sekali pakai secara atomik sebelum verifikasi kriptografi FIDO2, memeriksa lockout/kebijakan tenant/`WEB_VIRTUAL_TERMINAL`/status aktor & kredensial, serta mengembalikan `device_prev_hash` efektif dan `server_now`.
     - `atago.lane_b_commit_vt_event`: menyerialisasikan komit per `(tenant_id, device_id)` via kunci baris `SELECT ... FROM atago.tenant_devices ... FOR UPDATE` (tanpa advisory lock), memvalidasi monotonic `sign_count` WebAuthn, menyimpan saksi `webauthn_assertion_witnesses` append-only (`ACTOR` dan opsional `APPROVER`), menyisipkan event ke `atago.sync_inbox`, dan memperbarui `vt_queued_head_hash`.

2. **Adapter KMS `OpenBaoVirtualTerminalSigner` (`crates/atago-server/src/vt_signer.rs`)**
   - Mendukung endpoint `https://` dengan TLS 1.3 murni (`STRICT_TLS13_CIPHERSUITES`), pinning CA (`--vt-kms-ca-cert`), serta verifikasi nama host sertifikat; endpoint `http://` ditolak kecuali loopback (`127.0.0.1`, `localhost`, `[::1]`).
   - Token KMS dibaca sekali saat startup ke dalam `Zeroizing<String>` dan tidak pernah dicetak ke log atau `Debug`.
   - Parser respons OpenBao Transit menolak JSON dengan field `errors`, escape key/value, kunci duplikat, padding base64 non-kanonik, panjang tanda tangan salah, atau tanda tangan nol semua.
   - Mengonfigurasi CLI `--vt-kms-*` dan `--vt-webauthn-origin` yang wajib menggunakan TLS 1.3 di server (ditolak bila digabung dengan `--allow-insecure-loopback-http`).

3. **Endpoint `POST /v1/b/vt/events` (`crates/atago-server/src/lane_b_vt_events.rs`)**
   - Batas ukuran badan permintaan ditetapkan ketat `MAX_VT_EVENT_BODY_BYTES = 96 KiB` (`payload` maks `64 KiB`), wajib `TLS 1.3`, `Content-Type: application/cbor`, tanpa `Content-Encoding` tambahan.
   - Gagal verifikasi FIDO2 (`ES256`/`EdDSA`, `UV=required`, origin, challenge, `rp_id`, atau `sign_count`) memicu `lane_b_record_login_failure` setelah tantangan terpakai.
   - Bila penandatanganan KMS gagal (`503 VT_KMS_SIGNER_UNAVAILABLE`), fase 2 komit DB tidak dijalankan sehingga tidak pernah tercipta baris saksi atau `sync_inbox` yatim.

4. **Pemisahan Ketat Terhadap `atago-admit`**
   - `atago-admit` (`apply_admitted()`) tidak diubah pada 9B-2: event dari `WEB_VIRTUAL_TERMINAL` masuk ke `sync_inbox` dengan format amplop `SAD 4.5` lengkap (`sig_ed25519`, `sig_mldsa65`, `sig_actor_ed25519`, dan opsional `sig_approver_ed25519`) lalu diproses identik dengan event `OFFLINE_VAULT`. Saat tidak ada lagi baris `sync_inbox` berstatus `processed_at IS NULL` (termasuk setelah pemulihan penolakan), antrean otomatis bertolak kembali dari `tenant_devices.device_head_hash`.

## Konsekuensi

- Pengoperasian terminal web virtual membutuhkan layanan OpenBao Transit aktif beserta token dan origin WebAuthn eksplisit saat startup `atago-server`.
- Jaminan ketidakberubahan `atago-admit` terjaga penuh; jejak bukti FIDO2 diaudit terpisah pada `webauthn_assertion_witnesses` oleh pekerja auditor (Fase 9B-3).
