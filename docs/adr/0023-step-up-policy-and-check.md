# ADR-0023: Penanda step-up di registri dan pemeriksaan #12

## Konteks
SAD bagian 5 baris #12: tipe step-up tanpa tanda tangan approver yang berkapabilitas `approve` ditolak
`STEP_UP_REQUIRED`. ADR-0007 menetapkan byte tanda tangan approver. SAD 5.2 menyerahkan daftar tipe
berisiko kepada modul, sehingga registri (ADR-0013) perlu menyimpan penandanya. Vektor Emas 004 mengunci byte.

## Keputusan
1. `TypeRegistry` mendapat `StepUpPolicy { NotRequired, Required }`, `register_with_policy(...)`, dan
   `requires_step_up(event_type)`. `register()` lama memanggil `register_with_policy` dengan `NotRequired`.
   Tipe tidak terdaftar menghasilkan `false` (penolakannya milik #3).
2. `capability_check.rs` dipecah: `check_certificate(cert, sig, owner_pub, tenant, actor_id, action,
   occurred_at)` menjawab "sertifikat sah, terikat ke tenant dan aktor ini, dan memberi aksi X".
   `check_capability` memanggilnya. Perilaku #11 tidak berubah.
3. Konstanta baru: `APPROVE_ACTION = "approve"` dan `APPROVE_SIGNATURE_PREFIX = b"ATAGO_APPROVE_V1:"`.
4. `check_step_up(registry, view, context, approver)` di `step_up_check.rs`, murni. Urutan:
   tipe tidak berisiko lolos; tanpa approver ditolak; `approver_actor_id == actor_id` ditolak; sertifikat
   approver lewat `check_certificate` dengan aksi `approve` dan id dari amplop (bukan `body`, ADR-0011);
   tanda tangan atas prefix || preimage perangkat, mode ketat (ADR-0008).
5. Semua kegagalan menjadi `STEP_UP_REQUIRED`. Tidak ada kode tolak baru.

## Terbuka (`TODO(spec)`)
- Tipe tidak berisiko yang membawa field approver: sementara diabaikan. Field approver tidak
  ditandatangani perangkat, jadi menolaknya membuka celah DoS.
- Kunci publik approver sama dengan aktor tidak dilarang SAD (Vektor 004 A6).
- Tabrakan nama aksi `approve` dengan nama tipe (dicatat di ADR-0022).

## Konsekuensi
- Perilaku #1 sampai #11 nol perubahan. Registri aditif.
- Nama tipe `void` dan aksi `approve` hanya fixture.
