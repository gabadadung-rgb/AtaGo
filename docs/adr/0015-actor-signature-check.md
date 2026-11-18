# ADR-0015: Pemeriksaan #6, tanda tangan Ed25519 aktor

## Konteks
SAD bagian 5 baris #6 menulis "Ed25519 aktor sah atas preimage yang sama" dengan kode tolak
`REJECT/BAD_ACTOR_SIG`. Bagian 4.5 menegaskan `sig_actor_ed25519` menandatangani preimage perangkat
yang sama dengan tanda tangan perangkat, sehingga orang dan mesin terikat pada byte yang sama.

## Keputusan
1. `check_actor_signature` merakit `device_preimage` lalu memanggil `verify_ed25519` (ketat, ADR-0008).
   Fungsi murni.
2. Kunci publik aktor yang tidak valid (`InvalidPublicKey`) dan tanda tangan yang tidak cocok
   (`BadSignature`) sama-sama menjadi `BAD_ACTOR_SIG`. Bagian 5 hanya menyediakan satu kode tolak di
   posisi #6, dan menambah kode baru berarti mengubah SAD.
3. Kunci aktor datang sebagai argumen. Pencarian kunci dari `actor_id` di dalam payload adalah urusan
   pemanggil `admit()`, bukan pemeriksaan ini.
4. Panjang kunci dan tanda tangan sudah dijamin pemeriksaan #1.
5. Fungsi ini sengaja tidak berbagi kode dengan `check_device_signature` (ADR-0014): duplikasinya hanya
   beberapa baris, dan kode tolaknya berbeda.

## Konsekuensi
- Tanda tangan perangkat tidak dapat dipakai sebagai tanda tangan aktor, dan sebaliknya (uji `admit_check_06`).
- Pemeriksaan siapa aktornya dan apa haknya tetap milik #11, bukan #6.
