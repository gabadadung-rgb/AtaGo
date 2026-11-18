# ADR-0029: `occurred_at` dibawa `Shaped`, dan rekaman aktor mengikat kunci ke `actor_id`

## Konteks
Irisan B (ADR-0028) menerima `occurred_at` dan kunci publik aktor lewat `DeviceStageInput`, terpisah dari
`Shaped`. Dua akibatnya:
1. #9 (irisan C) bisa menerima `occurred_at` yang berbeda dari yang ditandatangani #4 dan #6, sehingga
   pemeriksaan drift melihat nilai yang tidak pernah ditandatangani.
2. Kunci aktor dari pemanggil tidak terikat ke `actor_id` di payload. SAD bagian 5 mencantumkan "publik
   aktor" sebagai masukan, tetapi tidak ada yang memeriksa bahwa kunci itu milik aktor yang tertulis di
   `body`. SAD tidak punya kode tolak untuk aktor tak dikenal.

## Keputusan
1. `occurred_at_micros: i64` masuk `ShapeInput` dan `Shaped`. #4, #6, dan #9 membacanya dari `Shaped`.
   `check_shape` tidak memeriksa nilainya (negatif adalah urusan #9, ADR-0008, ADR-0018). Byte kontrak
   tidak berubah.
2. `ActorRecord { actor_id, ed25519_pub }` menggantikan `actor_public_key` pada `DeviceStageInput`
   (`actor_record: Option<&ActorRecord>`). `Authenticated` membawanya.
3. Rekaman aktor yang tidak ada, atau yang `actor_id`-nya berbeda dari `actor_id` di payload, menjadi
   `BAD_ACTOR_SIG` pada posisi #6, setelah #4. Alasannya: tidak ada kunci terdaftar yang dapat
   menandatangani untuk aktor itu. Gagal tertutup, tanpa kode tolak baru dan tanpa perubahan `RejectCode`.
4. Urutan tetap #7, #4, #6, #8. Perangkat rusak dan aktor tak dikenal menghasilkan `BAD_DEVICE_SIG`.
   Aktor tak dikenal dan rantai putus menghasilkan `BAD_ACTOR_SIG`.

## Konsekuensi
- Terbuka (`TODO(spec)`): kode tolak khusus untuk aktor tak dikenal (misalnya `UNKNOWN_ACTOR`) dan
  status aktor (SAD 7.5 `actors.status`). Jika SAD menambahkannya, hanya `resolve_actor` yang berubah.
- Pemanggil (worker, Langkah 6) wajib mencari rekaman aktor berdasarkan `actor_id` payload dan tenant.
  Rekaman yang salah tetap ditolak oleh `admit()`.
- Uji `admit_stages_shape.rs` dan `admit_stages_device.rs` menyesuaikan titik pembuatan masukan, dan
  ditambah empat uji untuk rekaman aktor serta satu uji untuk `occurred_at` dibawa `Shaped`.
