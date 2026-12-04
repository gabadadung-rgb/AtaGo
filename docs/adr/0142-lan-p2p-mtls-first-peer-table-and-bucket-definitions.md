# ADR-0142: Sinkronisasi LAN P2P Fase 12A (mTLS Lebih Dulu, Tabel Rekan Lokal, & Definisi Bucket)

> Status: **Diterima untuk Tahap A Fase 12A** (4 Desember 2026). Mengacu ke `docs/rfc/lan-p2p-bounded-hlc-contract.md` dan SAD v0.4.7 (Bagian 2.1, 3, 4.11, ADR SAD 002). Tidak mengubah kontrak byte Bagian 4, Vektor Emas `001`-`004`, maupun `atago_core::admit()`.

## 1. Konteks

Fase 12A membuat perangkat toko saling menyinkronkan data lewat LAN saat internet mati, tanpa fork rantai dan tanpa *clock poisoning*. Setelah membaca kode yang ada, ditemukan:

- Belum ada kode LAN sama sekali. Istilah `peer_replicated_events`, `ATAGO_LAN_BUCKET`, dan `PeerClockAhead` hanya ada di dokumen.
- `TimeSource`, `SessionServerAnchor`, dan `MAX_LOCAL_FORWARD_JUMP_US` sudah ada di `atago-client-engine/src/types.rs` (Fase 11A).
- Seluruh transpor TLS di repositori memakai `openssl` dan `tokio-openssl`. Pustaka Noise (`snow`) belum ada.
- Skema lokal ada di `atago-vault-sql/src/schema.rs` dengan pola `CREATE TABLE IF NOT EXISTS`.
- SAD Bagian 2.1 membolehkan mTLS atau `Noise_XX` untuk LAN, tetapi belum menetapkan yang mana. SAD dan RFC juga belum mendefinisikan `bucket_id`, `event_sig_digest`, dan penerbit sertifikat LAN saat offline.

## 2. Keputusan

1. **Transpor LAN:** mTLS 1.3 memakai `openssl` yang sudah ada. Transpor dibungkus satu antarmuka (port) tipis agar adaptor lain dapat ditambahkan tanpa mengubah logika sinkronisasi. Nama final antarmuka ditetapkan di Tahap B. `http://` dan `ws://` polos tetap dilarang.
2. **`Noise_XX` ditunda dengan titik keputusan eksplisit:** diputuskan di awal Tahap C, setelah jalur mTLS selesai, lulus uji, dan 13 gerbang `scripts/gates.sh` hijau. Noise_XX hanya dikerjakan bila pemilik proyek menyetujui **dan** percobaan penambahan `snow` pada cabang terpisah lolos `cargo-deny`. Bila salah satu tidak terpenuhi, Fase 12A ditutup dengan mTLS saja dan Noise_XX menjadi ADR tersendiri setelah Fase 12A.
3. **Penerbit sertifikat LAN:** sertifikat LAN perangkat diturunkan dari kunci perangkat yang sudah terdaftar di server. Sesama perangkat saling memeriksa lewat daftar perangkat toko yang tersimpan lokal. Tidak ada otoritas sertifikat baru yang harus online.
4. **Tabel rekan:** `peer_replicated_events` berada di database lokal SQLCipher (`atago-vault-sql/src/schema.rs`), kunci unik `(device_id, event_id)`, bersifat *append-only* seperti `local_events`. Event rekan tidak pernah ditulis ke `local_events` dan tidak menyentuh rantai `device_prev_hash` perangkat sendiri. Tidak ada migrasi PostgreSQL baru.
5. **Aturan jam rekan (*Bounded Peer HLC*):** mengikuti RFC Bagian 3 apa adanya, dengan `LAN_PEER_DRIFT_BOUND_MICROS = 300_000_000` (5 menit). Logikanya berupa fungsi murni di `atago-client-engine`, bukan di `atago-core`.
6. **Definisi hash bucket LAN** (melengkapi RFC Bagian 4.3, hanya untuk mencari selisih data):
   - `bucket_id`: potongan waktu per jam, yaitu `occurred_at_us` dibagi `3_600_000_000` (pembagian bulat), ditulis sebagai `i64` *big-endian* 8 byte. Event ber-`occurred_at` negatif tidak pernah masuk bucket karena sudah ditolak sebelumnya.
   - `event_sig_digest`: `BLAKE3-256` atas gabungan berurutan `sig_ed25519 (64) || sig_mldsa65 (3309) || sig_actor_ed25519 (64)`.
   - Hash bucket: `BLAKE3("ATAGO_LAN_BUCKET_V1:" || bucket_id || pasangan (event_id, event_sig_digest) terurut menurut event_id)`.
   - Hash ini tidak menggantikan verifikasi tanda tangan penuh saat data dipindahkan.

## 3. Alternatif yang Ditolak

- **Noise_XX sekarang:** ditolak untuk Tahap A dan B karena butuh pustaka baru, risiko pada `cargo-deny` (`multiple-versions`), dan keputusan desain baru soal pengikatan kunci Noise ke identitas perangkat.
- **Tabel rekan di PostgreSQL server:** ditolak karena data ini hanya dipakai di perangkat, dan menyentuh skema server bertentangan dengan prinsip RFC bahwa `admit()` dan buku besar tidak berubah.
- **Menaruh logika jam rekan di `atago-core`:** ditolak karena `TimeSource` dan `SessionServerAnchor` sudah hidup di `atago-client-engine`.

## 4. Konsekuensi

- Tahap A tidak butuh dependensi baru dan tidak ada jaringan, sehingga seluruhnya dapat diuji murni.
- Antarmuka transpor tipis memungkinkan Noise_XX ditambahkan nanti tanpa membongkar logika sinkronisasi.
- Skema lokal bertambah satu tabel. Vault lama tetap terbuka karena memakai `CREATE TABLE IF NOT EXISTS`.

## 5. Hal yang Belum Diputuskan (`TODO(spec)`)

- **Distribusi daftar perangkat toko:** cara daftar perangkat (termasuk status pencabutan) sampai ke tiap kasir dan dijaga tetap segar belum didefinisikan di SAD maupun RFC. Harus diputuskan sebelum jalur mTLS selesai di Tahap B.
- Nama antarmuka transpor dan batas ukuran pesan LAN ditetapkan di Tahap B.

## 6. Bukti & Batas Bukti

- Dasar keputusan adalah pembacaan SAD v0.4.7, RFC LAN P2P, `ROADMAP.md`, `CLAUDE.md`, serta pemeriksaan kode di `atago-client-engine`, `atago-vault-sql`, dan daftar dependensi pada commit `7eba88c`.
- ADR ini belum memuat bukti implementasi. Bukti akan ditambahkan pada tahap yang menyelesaikan masing-masing butir.
- Direktori `ai-assets/` tetap di luar commit dan tidak di-*push*.
