# ADR-0146: Sinkronisasi Delta Merkle-Bucket LAN dan Penutupan Sesi (Fase 12A Tahap B4.7)

- **Status:** Diterima
- **Tanggal:** 2026-12-06
- **Terkait:** `ADR-0142` (butir 6 dan 7), `ADR-0143`, `ADR-0144` (2.5, 2.7, 2.8), `ADR-0145`, `docs/SAD-v0.4.7.md` (Bagian 9 dan 10), `docs/rfc/lan-p2p-bounded-hlc-contract.md` (Bagian 4 dan 7)

## 1. Konteks

B4.1 sampai B4.6 menyediakan transpor mTLS 1.3 + hybrid, sertifikat perangkat, pertukaran roster, dan reconciler roster. Belum ada protokol yang benar-benar memindahkan event antarperangkat. B4.7 menambahkannya tanpa menyentuh `atago_core::admit()`, kontrak byte SAD Bagian 4, migrasi SQL, atau vektor emas `001`-`004`.

## 2. Keputusan

1. **Protokol lockstep satu putaran.** Kedua sisi bertukar `LanBucketSummary` (hanya `bucket_id` dan hash) lalu `LanBucketRequest`. Perangkat ber-`device_id` lebih kecil melayani lebih dulu, kemudian peran bertukar. `device_id` kembar ditolak (`InvalidFrame`). Putaran boleh diulang selama sesi terbuka dan peer terotorisasi.
2. **Batas ukuran.** Amplop 256 KiB (`LAN_MAX_ENVELOPE_BYTES`, keputusan pemilik), frame 8 MiB, 64 event per batch. Total penerimaan per putaran dibatasi `LAN_BUCKET_MAX_EVENTS` dikali jumlah bucket yang diminta; kelebihan menutup sesi dengan `BatchTooLarge`.
3. **Tanda terima.** Satu `LanAck` per batch (id yang diterima + jumlah ditolak), lalu satu `LanError{EnvelopeRejected, event_id}` per amplop ditolak. Tipe frame tetap tujuh. `LanErrorCode` adalah enum tertutup tujuh nilai tanpa teks bebas; peer tidak pernah menerima alasan penolakan.
4. **Pemetaan galat ingest.** `PeerVerifyError` dipetakan hanya ke dua kelas: penolakan envelope saja (putaran lanjut) atau `SessionFatal` (sesi ditutup, peer menerima `Internal`).
5. **Katup bucket.** `LanSyncStoreError::BucketTooLarge` (keputusan pemilik) dibedakan dari galat penyimpanan lain untuk pesan pengguna; peer tetap hanya menerima `Internal`, wire tidak berubah.
6. **Akses penyimpanan dari worker.** Sinkronisasi LAN memakai `RefCell` + `await_preemptible_shared` (`CoreLanSyncStore`). `await_preemptible` asli tidak diubah: pembungkus bersama terbukti menyebabkan stack overflow pada jalur kasir/server. Sinkronisasi LAN tidak memanggil `touch_unlocked`, sehingga tidak memperpanjang idle lock. Proyeksi dibangun ulang sekali per putaran bila ada event masuk.
7. **Pembaca kunci publik ML-DSA** (`ClientEngineHandle::device_mldsa65_public_key`, keputusan pemilik): hanya kunci publik yang keluar; dipakai untuk menyusun roster pada tes dengan tanda tangan nyata.
8. **Penutupan sesi (hasil investigasi).** `session_blocker` hanya dipanggil di awal putaran. Di tengah putaran, penegakan dilakukan `ensure_open` (memeriksa ulang `peer_still_authorized`) pada `send`, `receive`, dan `exchange_frame`. Ditemukan satu jendela: frame yang tiba setelah pemeriksaan awal `receive` tetap diterima. Ditutup dengan pemeriksaan kedua setelah pembacaan di `receive`. Antara pemeriksaan itu dan `ingest_envelope` tidak ada `await`. Lapis kedua adalah `ingest_envelope` produksi (ADR-0143: status perangkat terhadap roster tersimpan).
9. **Semantik `LanSyncReport.sent`:** jumlah event yang DITERIMA peer; yang ditolak ada di `rejected_by_peer`; jumlah ditawarkan = `sent + rejected_by_peer`. Nama `sent` menyesatkan; penggantian nama menunggu keputusan pemilik dan belum dilakukan.
10. **`LanSessionRegistry`** ada dan teruji. Pada B4.7 belum terpasang ke mana pun; pemasangannya ke jalur kunci mesin dilakukan di B4.8a (`ADR-0147`). Pemasangan ke jalur accept produksi menunggu listener (B4.8b).

## 3. Alternatif yang Ditolak

- **Alasan penolakan terperinci ke peer:** membocorkan status roster dan kebijakan; ditolak.
- **Satu `LanError` untuk seluruh batch:** menyulitkan peer memilah event yang valid; ditolak.
- **Mengubah `await_preemptible` agar berbagi `RefCell`:** terbukti merusak jalur kasir/server.
- **`Noise_XX`:** ditutup oleh `ADR-0145`.

## 4. Konsekuensi

- Dua perangkat dengan roster sah dapat saling menyelaraskan event bertanda tangan nyata, termasuk penjualan, tanpa fork rantai.
- Penutupan sesi terjadi di batas frame, bukan di tengah `ingest` satu batch.
- Pemeriksaan tambahan pada `receive` menambah satu pembacaan atomik per frame (biaya diabaikan).

## 5. Bukti

- Tes: `lan_bucket_sync` (22), `lan_bucket_sync_engine` (5), `lan_frames`, `lan_error_bytes`, `lan_sync_store_error`, `device_mldsa_key`, dan `lan_bucket_build` (21, termasuk katup 10.000 baris nyata).
- Uji mutasi (tes merah saat kode/data dirusak, hijau saat dipulihkan): `send_verdict` mengirim `Internal`; `cap` penerimaan digandakan; sertifikat tanpa aksi `sale`; bit amplop tidak dibalik.
- Tes merah lalu hijau: `frame_arriving_after_peer_lost_authorization_is_dropped`.
- Asersi `revoked_peer_mid_round_stops_ingest` diperketat (jenis galat `SessionClosed`, kedua penyimpanan); asersi awal `is_err()` terlalu lemah.
- `cargo clippy -p atago-client-engine --all-targets -- -D warnings` bersih; seluruh tes crate hijau; `./scripts/gates.sh` 13/13.

## 6. Batas Bukti

- Varian `PeerVerifyError` selain sertifikat aktor dicabut dan bit amplop diubah (mis. `PeerStaleOrRevokedBlocked`, `EquivocatingEvent`, `ConflictingEventId`) serta jalur `SessionFatal` hanya terbukti dari struktur kode (`classify_peer_error`, `Failure::fatal`), belum ujung ke ujung di kabel. `OwnDeviceEvent` lewat LAN belum diuji. Cakupan `peer_verify_and_ingest.rs` dan `lan_roster_gossip.rs` tidak diaudit ulang pada irisan ini.
- `CheckoutSaleWithHooks` dan `VoidSale` lewat jalur LAN belum diuji.
- `exchange_frame` (summary dan request) tidak mendapat pemeriksaan sesudah-baca; frame itu tidak mengarah ke `ingest`.
- `collect_page` memindai seluruh bucket sejam pada setiap halaman, tanpa batas waktu pindai sendiri; memori per halaman terbatas, biaya total belum diukur dan dilindungi tak langsung oleh katup 10.000.
- Pemeriksaan wajib pada tes `silent_peer_...` memakai waktu nyata 30 detik.
- Jalur accept produksi, pemasangan registry ke jalur accept itu, bukti perangkat keras nyata (Android/iOS/Desktop/agent; dilacak di `ADR-0148`), OpenSSL >= 3.5 di semua target, dan angka 500 transaksi per jam belum ada.
