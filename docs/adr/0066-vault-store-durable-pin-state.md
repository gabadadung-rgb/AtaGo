# ADR-0066: Penyimpanan tahan lama untuk penghitung PIN dan penghapusan blob DEK

## Status
Diusulkan. Format berkas dan semua butir di bawah adalah keputusan desain baru yang menunggu persetujuan pemilik. Tidak ada satu pun yang tertulis di SAD atau ADR sebelumnya. ADR-0059 hanya menyebut "Keystore atau berkas ber-MAC" tanpa format.

## Penamaan
Label F1 sampai F4 di ADR ini dan di kode `atago-vault-store` adalah label lokal. Label K1 sampai K5 milik ADR-0060 dan ADR-0063 (port platform, parameter Argon2id, format blob, penggabungan PIN, pemetaan hasil buka) adalah hal yang berbeda dan tidak dipakai di sini.

## Konteks
ADR-0059 mendefinisikan port `PinAttemptStore` (`load`, `persist`) di `atago-core`. Dasarnya yang masih berlaku:
- Butir 1: rollback atau pengubahan berkas penyimpanan bukan yang dilawan, dan batas lima PIN tidak tahan rollback. Ini risiko sisa.
- Butir 2: hitungan disimpan di luar SQLCipher, di tempat yang bisa dibaca sebelum vault terbuka.
- Butir 3: `persist` durabel saat `Ok`. `NotProvisioned` hanya bila penanda benar-benar tidak ada. Galat I/O adalah `Err`, bukan keadaan.
ADR-0063 menetapkan blob DEK terbungkus sepanjang 102 byte. Implementasi berkas untuk keduanya belum ada.

## Keputusan
1. Crate baru `atago-vault-store` mengimplementasikan `PinAttemptStore` lewat `FilePinStateStore`. `atago-core` tetap bebas I/O dan hanya mendapat satu varian galat baru, `DomainError::VaultWipeFailed`, dengan pesan Indonesia netral.
2. F1, format `pin_state.bin`: dua slot A dan B, masing-masing 4096 byte (total 8192). Isi slot: magic `ATAGOPIN` (8), versi (1), seq u64 big-endian (8), failures (1), tag BLAKE3 atas awalan domain `ATAGO_PIN_STATE_V1:` dan 18 byte header (32), sisanya nol. Seq pertama adalah 1. `persist` pertama menulis 8192 byte sekaligus lalu `sync_all`. `persist` berikutnya menulis slot yang bukan terbaru lalu `sync_all`. `load` memilih slot valid dengan seq tertinggi. Berkas dibuat dengan mode 0600 di Unix.
3. F2, satu slot rusak: `load` memakai slot yang valid. `persist` menimpa slot yang rusak atau yang lebih lama, tidak pernah slot valid yang terbaru. Berkas berukuran selain 8192 byte, atau dua slot rusak, dibaca `load` sebagai `Unreadable`.
4. F3: `vault_dek.blob` ada tetapi `pin_state.bin` tidak ada berarti `Unreadable`. Keduanya tidak ada berarti `NotProvisioned`.
5. `persist` gagal tertutup: berkas berukuran salah atau dua slot rusak menghasilkan `PinStoreUnavailable` tanpa menulis apa pun, sehingga bukti kerusakan tidak ditimpa dan hitungan tidak kembali ke awal.
6. F4, port I/O: semua operasi berkas lewat trait `StoreIo`. Produksi memakai `StdIo`. Karena `load` menerima `&self`, `StoreIo` disimpan dalam `RefCell` dengan akses berurutan.
7. `reconcile_wipe(io, dek_blob_path)`: timpa 102 byte nol, `sync_all`, lalu `remove_file`. Berkas yang tidak ada dianggap sukses (idempoten). Fungsi tidak menerima jalur `pin_state.bin`, sehingga keadaan terkunci tidak bisa terhapus lewat fungsi ini. Jika `write` atau `sync` gagal, `remove` tidak dijalankan, dan hasilnya `VaultWipeFailed`.
8. Dua `match` tanpa cabang `_ =>` (`payload_shape.rs`, `capability_check.rs`) menambahkan varian baru pada cabang yang tidak terjangkau dari jalurnya masing-masing.

## Bukti
- 36 tes di crate ini: 14 unit (slot, io), 11 di disk nyata (`state_store`), 4 (`wipe`), 7 urutan I/O (`io_order`, dengan `TestIo` yang mencatat urutan panggilan dan menyuntik kegagalan).
- Uji mutan (menghapus satu `sync_all` per mutan, gagal pada asersi, bukan kompilasi): `write_slot_in` membuat `later_persists_write_the_older_slot_then_sync` merah. `create_file` membuat `first_persist_is_one_write_then_sync` dan `persist_reports_error_when_sync_fails` merah. `reconcile_wipe` membuat `wipe_does_not_remove_when_sync_fails` dan `wipe_order_is_write_zeros_then_sync_then_remove` merah. Putaran pertama memakai pendeteksi yang salah (mencocokkan `error` umum), sehingga hanya mutan pertama yang sah dihitung. Dua lainnya diulang dengan pendeteksi yang benar. Mutan yang belum dicoba: menukar urutan `write` dan `sync`, dan menulis ke slot yang salah.
- `cargo clippy -p atago-vault-store --all-targets -- -D warnings` bersih. `scripts/gates.sh` hijau (8 gerbang).

## Batas bukti
- Tag BLAKE3 tanpa kunci mendeteksi kerusakan acak, bukan pemalsuan. Ia bukan MAC. Siapa pun yang bisa menulis berkas bisa membuat slot valid. Ini sejalan dengan ADR-0059 butir 1, tetapi perlu diketahui pembaca.
- Urutan `sync_all` hanya terbukti lewat catatan panggilan, dan hanya diuji di WSL. Windows, Darwin, dan mati listrik fisik tidak terbukti.
- Gerbang `scripts/gates.sh` (clippy dan test) hanya mencakup `atago-core`. Crate ini belum dijaga gerbang. Memperluasnya menyentuh `EXP_FULL` di `test_gates_strict.sh`, dan perlu keputusan terpisah.
- Belum dikerjakan: integrasi dengan `VaultGate` dan `VaultSession`, serta simulasi crash proses.

## Terbuka (`TODO(spec)`)
- Wear-levelling pada flash atau SSD berarti berkas yang dihapus belum tentu hilang secara fisik. Jaminan kriptografis bertumpu pada penghapusan rahasia di keystore (ADR-0060).
- Perlindungan terhadap rollback `pin_state.bin` (ADR-0059 butir 1).
- Urutan penyiapan vault pertama kali (belum tertulis, belum diuji): karena F3 menganggap blob tanpa `pin_state.bin` sebagai `Unreadable`, aplikasi yang menulis blob lebih dulu lalu mati sebelum `persist` pertama akan terkunci permanen tanpa PIN salah satu pun. Urutan aman yang diusulkan: `persist(0)` dulu, baru tulis blob. Perlu keputusan dan tes di Irisan 4B.
- `create_file` hanya `sync_all` pada berkasnya, bukan pada direktori induknya. Di Linux, entri berkas baru bisa hilang saat mati listrik walau isinya sudah tersimpan. Belum diukur dan belum diperbaiki.
- Mutan baru mencakup `sync_all`. Logika pemilihan slot (`newest`, `stale`), pengecekan panjang berkas, dan cabang F3 belum dimutasi.
- Simulasi crash proses (mematikan proses di tengah tulis) belum ada.
- Suite kontrak ADR-0059 belum dijalankan terhadap `FilePinStateStore`. Tes di crate ini ditulis sendiri, bukan suite milik `atago-core`. Status `Diterima` menunggu suite itu lulus.

## Konsekuensi
- Penghitung PIN bertahan setelah restart, dan kerusakan satu slot tidak menghapus hitungan.
- Magic, versi, tata letak, dan awalan `ATAGO_PIN_STATE_V1:` menjadi kontrak beku setelah ada berkas yang ditulis. Mengubahnya membuat berkas lama terbaca `Unreadable`, yang berarti terkunci.
- Varian galat baru menambah satu keputusan sadar di setiap `match` tanpa `_ =>`.
