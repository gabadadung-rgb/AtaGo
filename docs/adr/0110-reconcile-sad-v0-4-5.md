# ADR-0110: Rekonsiliasi SAD v0.4.5 terhadap Keputusan Langkah 4 & Langkah 6 (ADR-0075 s.d. ADR-0109 & U1–U5)

- **Status:** Diterima (2026-11-27)
- **Acuan SAD:** `docs/SAD-v0.4.5.md` (menurunkan langsung `docs/SAD-v0.4.4.md`)
- **Berkas Sumber:** `docs/adr/0075-*.md` s.d. `docs/adr/0109-*.md`, `docs/usulan-revisi-sad-7-3.md` (`U1`–`U5`), serta migrasi `db/migrations/0010_*.sql` s.d. `0013_*.sql`

## Konteks

Sejak penerbitan `docs/SAD-v0.4.4.md`, pengembangan Langkah 4 (brankas perangkat dan kunci klien) dan Langkah 6 (pekerja sinkronisasi `atago-worker` serta prosedur basis data `atago.apply_admitted`) menghasilkan keputusan arsitektur dan revisi operasional baru yang tercatat dalam `ADR-0075` sampai `ADR-0109` serta usulan revisi Bagian 7.3 (`U1`–`U5`). Untuk menjaga `docs/SAD-v0.4.5.md` tetap menjadi satu-satunya dokumen spesifikasi arsitektur yang berdiri sendiri tanpa mengubah dokumen historis (`SAD-v0.4.0` s.d. `SAD-v0.4.4`), seluruh keputusan yang telah diimplementasikan atau diratifikasi dikonsolidasikan ke `SAD-v0.4.5.md`.

## Keputusan

1. **Pembaruan Versi & Riwayat (`Bagian 0`):**
   - Menetapkan `docs/SAD-v0.4.5.md` sebagai versi spesifikasi aktif (`0.4.5 (terintegrasi, berdiri sendiri)`).
   - Menambahkan subbagian `0.0 Apa yang berubah dari v0.4.4` dan menggeser `0.0`–`0.3` lama menjadi `0.1`–`0.4`, dengan setiap penambahan ditandai `(Asal: <berkas ADR>)`.
2. **Pencadangan Nama Aksi `approve` (`Bagian 4.7`, `5.2`, `14`):**
   - Meratifikasi `ADR-0106` (menjawab `ADR-0022`): `TypeRegistry::register_with_policy` menolak pendaftaran tipe event yang sama persis (peka huruf besar-kecil) dengan `approve` (`APPROVE_ACTION`) dengan `DomainError::ReservedEventType`, sehingga event bertipe `approve` ditolak `#3` sebagai `UNKNOWN_TYPE`.
3. **Perlindungan Kunci ML-DSA-65 Klien (`Bagian 4.10`, `14`):**
   - Mencatat implementasi penyimpanan terenkripsi benih ML-DSA-65 32-byte yang dibungkus DEK vault memakai XChaCha20-Poly1035 (`MldsaSeedBlob`, 73 byte, AAD `device_id`) serta penandatanganan *hedged* pure FIPS 204 (`SoftwareMldsa65DeviceSigner`) sesuai `ADR-0093` (menjawab sebagian `ADR-0034`); adapter perangkat keras tetap menunggu dukungan keystore platform.
4. **Kebijakan Perangkat & Pra-Login Vault (`Bagian 6`, `8.1`, `14`):**
   - Meratifikasi `ADR-0104` (menjawab sebagian `ADR-0060`): menetapkan nilai enum `VaultPlatform` (`Android`, `Ios`, `Windows`), `ProtectionLevel` (`Hardware`, `Software`, `Unavailable`), `DevicePasscodeStatus`, ambang RAM minimum tingkat perangkat lunak (`1.536 MiB` fisik total dan `256 MiB` tersedia), penolakan *anti-downgrade* KDF pada tahap *pre-flight* sebelum `VaultGate::submit_pin` (`ADR-0065`), panjang minimum PIN baru `6` byte, serta penyimpanan laporan perlindungan pada berkas metadata pra-login terautentikasi `vault_meta.bin` (44 byte) dan `local_meta` SQLCipher.
5. **Kontrak Klaim & Pemrosesan Worker (`Bagian 7.2`, `7.3` — `U1`, `U2`, `U3`, `entry_id`):**
   - **U3 (`Bagian 7.2`, `ADR-0085` butir 3):** Worker mengklaim baris berurutan menurut `received_at`, lalu `event_id`; baris tidak diklaim bila terdapat baris lebih awal dari perangkat yang sama yang belum selesai dan klaimnya masih segar (`NOT EXISTS`); baris macet (`Stuck`) menahan baris lanjutan perangkatnya dalam *pass* tersebut tanpa memblokir perangkat lain.
   - **U1 (`Bagian 7.3` butir `0.` & `5.`, `ADR-0080`, `ADR-0090`, `ADR-0092`):** Sebelum memanggil `admit()`, worker memeriksa secara baca-saja apakah `(tenant_id, event_id)` sudah tercatat di `append_only_ledger`, `pending_causal_events`, atau `quarantined_deltas`. Bila sudah tercatat, baris ditandai selesai dengan hasil `ALREADY_APPLIED` tanpa memanggil `admit()`, membuat segel, memanggil `apply_admitted()`, menggeser `device_head_hash`, menulis log tolak, atau menghapus baris pending/karantina. `apply_admitted()` mempertahankan idempotensi `event_id` sebagai lapisan pertahanan kedua.
   - **U2 (`Bagian 7.3` butir `2.`, `ADR-0085`):** Kode tolak ditulis ke log aplikasi worker (`stdout`, tanpa payload/kunci) sebelum `processed_at` diisi; jika pencatatan gagal, baris tidak ditandai selesai dan diklaim ulang setelah batas waktu 2 menit (log wajib toleran pencatatan ganda).
   - **Kontrak `entry_id` (`Bagian 7.3`, `ADR-0088`):** Status larangan *retry* rantai ketika terjadi `EntryIdCollision` diperbarui menjadi **diimplementasikan** pada Langkah 6 (worker menghentikan percobaan tanpa memicu *retry* rantai dan menahan baris sebagai macet).
6. **Pemrosesan Ulang Kausal, Sapuan Pending Yatim, & Alarm (`Bagian 7.4`):**
   - Mencatat implementasi eksekusi karantina `DUPLICATE_REVERSAL` di worker pada Langkah 6 (`ADR-0041`).
   - Mencatat aturan pemrosesan ulang kausal (`ADR-0078`): membaca baris asli dari `sync_inbox`, menjalankan `admit()` dengan `device_prev_hash` event pending itu sendiri (aturan K1) agar tidak memicu `DEVICE_CHAIN_GAP` palsu, lalu memanggil `apply_admitted()` dengan `p_new_device_head = NULL` (kedalaman berjenjang maksimum `8`; `REJECT` saat pemrosesan ulang ditahan sebagai macet tanpa menulis `RejectLog`).
   - Mencatat sapuan hingga `32` pending yatim di awal setiap *pass* dengan jeda ulang minimal 2 menit (`SWEEP_RETRY_AFTER_MICROS`) dan pencatatan waktu percobaan gagal via `atago.note_pending_attempt()` (`ADR-0087`).
   - Mencatat alarm peringatan ke `stderr` per tenant pada akhir setiap *pass* berdasarkan ambang wajib `pending_alarm_max_count` dan `pending_alarm_max_age_secs` di `worker.conf`, yang ditulis hanya saat status berubah (`Normal` <-> `Alarm`) (`ADR-0108`).
7. **Pembaruan Skema Migrasi `0010`–`0013` (`Bagian 7.5` — `U4`):**
   - **`0010_apply_admitted_device_head.sql` (`ADR-0083`, `U4`):** `apply_admitted()` memperbarui `tenant_devices.device_head_hash` juga pada cabang `PENDING_CAUSAL` dan `QUARANTINE` menggunakan `p_new_device_head` dari worker, hanya ketika `INSERT ... ON CONFLICT (tenant_id, event_id) DO NOTHING` menyisipkan 1 baris (`ROW_COUNT = 1`).
   - **`0011_apply_admitted_nullable_device_head.sql` (`ADR-0078`):** `p_new_device_head` diperbolehkan `NULL` (32 byte atau `NULL`) **hanya** saat memproses ulang event yang sudah berstatus pending (`p_decision <> 'PENDING_CAUSAL'` dan baris ada di `atago.pending_causal_events`), dan `NULL` tidak pernah mengubah atau mengosongkan `device_head_hash`.
   - **`0012_pending_last_attempt.sql` (`ADR-0087`):** Menambahkan kolom `last_attempt_at_us bigint NULL` pada `atago.pending_causal_events` serta prosedur `SECURITY DEFINER` `atago.note_pending_attempt(p_tenant_id, p_event_id, p_attempted_at_us)` (`REVOKE` dari `PUBLIC`, `GRANT EXECUTE` hanya kepada `atago_admit`, menolak argumen `NULL`/negatif serta ketidakcocokan `atago.current_tenant()`, menggunakan `GREATEST`).
   - **`0013_apply_admitted_session_tenant.sql` (`ADR-0109`):** Menambahkan penjagaan eksplisit `p_tenant_id IS DISTINCT FROM atago.current_tenant()` di gerbang paling atas `atago.apply_admitted()` sebelum verifikasi segel maupun pembacaan/penulisan tabel apa pun (`ERRCODE = 'P0001'`), melengkapi `FORCE ROW LEVEL SECURITY`.
8. **Matriks Bukti Langkah 6, Tabel ADR, Kemajuan Langkah, & Daftar Terbuka (`Bagian 9.2`, `11.1`, `12`, `14`):**
   - Menandai skenario `10`, `11`, `16`, dan `17` sebagai **terbukti** pada Langkah 6 (`ADR-0089`, `ADR-0090`, `ADR-0092`, `ADR-0094`).
   - Memperluas tabel `Bagian 11.1` hingga `0110-reconcile-sad-v0-4-5.md`, meratifikasi `0022` (via `ADR-0106`), serta mempertahankan `0018`, `0029`, dan `0098` berstatus `Belum` di tingkat spesifikasi inti SAD (dengan catatan bahwa kebijakan tahap awal `ADR-0098` sudah diterima sambil menunggu verifikasi produksi KMS/retensi hukum).
   - Memperbarui `Bagian 12` (Langkah 4 selesai; Langkah 6 berjalan) serta merapikan `Bagian 14` dengan menghapus butir `approve` dan kepala rantai `PENDING_CAUSAL`/`QUARANTINE`, serta mempersempit butir vault, sesi/kunci owner (`ADR-0097`, `ADR-0099`), pending/karantina (`ADR-0078`, `ADR-0087`, `ADR-0108`), reversal (`ADR-0041`), dan `entry_id` ganda (`ADR-0088`).

## Konsekuensi

- `docs/SAD-v0.4.5.md` menjadi satu-satunya dokumen arsitektur yang wajib dirujuk oleh seluruh perubahan berikutnya.
- Seluruh dokumen SAD lama (`docs/SAD-v0.4.0.md` s.d. `docs/SAD-v0.4.4.md`) tetap utuh sebagai arsip historis yang tidak boleh diubah.
- Tidak ada perubahan pada spesifikasi byte, canonical CBOR, preimage hash, urutan pemeriksaan `#1`–`#15`, maupun antarmuka Rust/SQL yang sudah teruji.
