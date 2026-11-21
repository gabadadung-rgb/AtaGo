# ADR-0072: GuardedDb dan Validasi Rantai Lokal (Irisan 4E-2)

## Status
Diusulkan — 2026-11-22

## Konteks
Irisan 4E-1 memiliki dua celah:
1. `LocalDb` tetap terbuka dan membawa kunci SQLCipher di RAM meskipun `VaultSession` sudah terkunci (idle/shift change). Ini melanggar semangat SAD §6 ("hapus DEK dari RAM saat idle").
2. `record_event` menulis tanpa membandingkan `device_prev_hash` di preimage dengan kepala rantai (`device_head`) yang tersimpan, sehingga memungkinkan penulisan rantai yang bercabang atau terputus.

## Keputusan
1. **GuardedDb**: Struct baru yang membungkus `VaultSession` dan `Option<LocalDb>`. Saat vault terkunci, `GuardedDb` akan men-drop `LocalDb` sehingga koneksi tertutup dan kunci dibersihkan.
2. **Satu Pintu Masuk**: `record_event` dihapus. Penulisan event hanya bisa melalui `GuardedDb::record`, yang memanggil `record_chained`.
3. **Validasi Rantai**: `record_chained` memvalidasi panjang preimage, mencocokkan `event_id` preimage dengan `RecordInput`, lalu mencocokkan `device_prev_hash` preimage dengan `device_head` tersimpan (genesis = 32 byte nol).
4. **Transaksi IMMEDIATE**: `record_chained` menggunakan `BEGIN IMMEDIATE` untuk mencegah *race condition* saat membaca lalu menulis kepala rantai.
5. **Aktivitas**: `record` yang sukses memanggil `session.touch(now)` untuk memperpanjang waktu idle.
6. **Error Baru**: `EventIdMismatch` dan `LocalDeviceHeadMismatch` ditambahkan di `atago-core`.

## Konsekuensi
- 18 tes di `guarded_db.rs` dan 4 tes di `db_tests.rs` hijau.
- 19 mutan diuji (18 terbunuh, 1 setara/GD07).
- Skenario Bagian 9 nomor 15 (idle 5 menit membuat record gagal) kini terbukti pada tingkat `GuardedDb`.

## Batas Jujur
1. Mutasi dibuat manual, bukan generator otomatis; cakupan hanya sebaik daftar mutan.
2. RC04 membuktikan kunci tulis dipegang sebelum kepala dibaca, bukan ketiadaan balapan di semua jadwal.
3. Idle expiry baru terdeteksi saat metode dipanggil (`sync_lock(now)` atau `record` harus dipanggil periodik).
4. `LocalDb` mentah tetap bisa dibuka dengan DEK dan tidak tercakup gerbang.
5. Penandatanganan Ed25519 perangkat dan aktor ditunda (kunci aktor di keystore belum ada).
6. `device_id` di preimage belum dicocokkan dengan `local_meta`.
7. Mutan GD07 (touch gagal tidak menutup koneksi) dinilai setara karena jalur tersebut tidak terjangkau lewat API publik.

## Rujukan
SAD §4.2, §4.6, §6, §9 (skenario 15), ADR-0004, ADR-0071.
