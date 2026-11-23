# ADR-0086: Penandatanganan Ed25519 Penuh, Siklus Kunci Aktor, dan Pengerasan GuardedDb (Irisan 4E-3)

## Status
Diterima — 2026-11-23

## Konteks
Irisan 4E-2 (`GuardedDb`, ADR-0072) sudah menegakkan gerbang *idle lock* dan pencocokan kepala rantai lokal (`device_head`), namun masih memiliki empat keterbatasan:
1. Pemanggil masih menyerahkan *preimage* mentah dan byte CBOR jadi tanpa penandatanganan perangkat maupun aktor.
2. Kunci privat aktor belum diikat ke siklus hidup `GuardedDb` untuk dihapus (*zeroize*) dari RAM saat *idle lock* atau ganti *shift* (SAD Bagian 6).
3. `device_id` belum diverifikasi terhadap `local_meta` sebelum pencatatan event.
4. `LocalDb` masih dapat dibuka langsung di luar `GuardedDb`, dan belum tersedia skrip mutasi permanen untuk `atago-vault-sql`.

## Keputusan
1. **Port Penandatangan & Pembersihan Memori (`atago-core::signer`)**: Mendefinisikan *trait* `DeviceSignerPort` dan `ActorSignerPort`, serta implementasi perangkat lunak `SoftwareEd25519DeviceSigner` dan `SoftwareEd25519ActorSigner` dengan benih 32-byte di dalam `Zeroizing<[u8; 32]>` yang dihapus dari RAM saat di-`Drop`.
2. **Pengikatan Kunci Aktor pada `GuardedDb`**: `GuardedDb<A>` memegang koneksi SQLCipher (`Option<LocalDb>`) sekaligus kunci aktor aktif (`Option<A>`). Saat *idle lock* tercapai, `lock_on_shift_change()`, `take_key_wipe_request()`, atau `Drop`, keduanya langsung dijatuhkan bersamaan.
3. **Perakitan *Preimage* & Penandatanganan Atomik (`record_signed`)**: Di dalam transaksi `BEGIN IMMEDIATE`, `record_signed` memvalidasi `device_id` terhadap `local_meta`, membaca `device_head`, merakit *preimage* perangkat penuh (SAD §4.2), menandatangani dengan kunci perangkat (`sig_ed25519`), kunci aktor (`sig_actor_ed25519`), dan kunci *approver* opsional (`sig_approver_ed25519` atas `ATAGO_APPROVE_V1:`, SAD §4.8), lalu menyandikan amplop lengkap sebagai CBOR deterministik (SAD §4.5).
4. **Pembatasan `LocalDb` & Skrip Mutasi Permanen**: `LocalDb` dipersempit menjadi `pub(crate)` sehingga seluruh akses tulis wajib melalui `GuardedDb`. Skrip uji mutasi permanen ditambahkan pada `scripts/mutation_check_vault_sql.sh`.

## Konsekuensi
- Pembuktian Skenario Bagian 9 nomor 15 kini mencakup penutupan koneksi SQLCipher sekaligus penghapusan kunci aktor dari RAM saat batas *idle* 5 menit tercapai.
- Seluruh amplop di `local_events.cbor` terjamin berupa CBOR deterministik yang tanda tangan Ed25519-nya lolos verifikasi ketat (`verify_strict`, SAD §4.9).
- `atago-core` tetap bebas dari `getrandom` dan mematuhi seluruh 13 gerbang mesin `scripts/gates.sh`.

## Batas Jujur
- Kolom `sig_mldsa65` pada amplop lokal diisi 3309 byte nol (`0x00`) karena mekanisme perlindungan kunci ML-DSA-65 di klien masih berstatus `TODO(spec)` pada SAD Bagian 4.10 dan Bagian 14 (ADR-0034).
- Adapter keystore perangkat keras nyata (Android Keystore, iOS Secure Enclave, Windows TPM CNG) tetap menunggu penutupan butir `TODO(spec)` ADR-0060 pada SAD Bagian 14.

## Rujukan
SAD v0.4.4 Bagian 4.1, 4.2, 4.5, 4.6, 4.8, 4.9, 6, 9 (Skenario 15); ADR-0004, ADR-0007, ADR-0008, ADR-0034, ADR-0060, ADR-0070, ADR-0071, ADR-0072.
