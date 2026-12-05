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
2. **`Noise_XX` ditunda dengan titik keputusan eksplisit:** diputuskan di awal Tahap C, setelah jalur mTLS selesai, lulus uji, dan 13 gerbang `scripts/gates.sh` hijau. Noise_XX hanya dikerjakan bila pemilik proyek menyetujui **dan** percobaan penambahan `snow` pada cabang terpisah lolos `cargo-deny`. Bila salah satu tidak terpenuhi, Fase 12A ditutup dengan mTLS saja dan Noise_XX menjadi ADR tersendiri setelah Fase 12A. **Titik keputusan ini ditutup oleh `ADR-0145` (2026-12-05): `Noise_XX` tidak dipakai; Fase 12A memakai mTLS 1.3 + hybrid `X25519MLKEM768`.**
3. **Penerbit sertifikat LAN:** sertifikat LAN perangkat diturunkan dari kunci perangkat yang sudah terdaftar di server. Sesama perangkat saling memeriksa lewat daftar perangkat toko yang tersimpan lokal. Tidak ada otoritas sertifikat baru yang harus online.
4. **Tabel rekan:** `peer_replicated_events` berada di database lokal SQLCipher (`atago-vault-sql/src/schema.rs`), kunci unik `(device_id, event_id)`, bersifat *append-only* seperti `local_events`. Event rekan tidak pernah ditulis ke `local_events` dan tidak menyentuh rantai `device_prev_hash` perangkat sendiri. Tidak ada migrasi PostgreSQL baru.
5. **Aturan jam rekan (*Bounded Peer HLC*):** mengikuti RFC Bagian 3 apa adanya, dengan `LAN_PEER_DRIFT_BOUND_MICROS = 300_000_000` (5 menit). Logikanya berupa fungsi murni di `atago-client-engine`, bukan di `atago-core`.
6. **Definisi hash bucket LAN** (melengkapi RFC Bagian 4.3, hanya untuk mencari selisih data):
   - `bucket_id`: potongan waktu per jam, yaitu `occurred_at_us` dibagi `3_600_000_000` (pembagian bulat), ditulis sebagai `i64` *big-endian* 8 byte. Event ber-`occurred_at` negatif tidak pernah masuk bucket karena sudah ditolak sebelumnya.
   - `event_sig_digest`: `BLAKE3-256` atas gabungan berurutan `sig_ed25519 (64) || sig_mldsa65 (3309) || sig_actor_ed25519 (64)`.
   - Hash bucket: `BLAKE3("ATAGO_LAN_BUCKET_V1:" || bucket_id || pasangan (event_id, event_sig_digest) terurut menurut event_id)`.
   - Hash ini tidak menggantikan verifikasi tanda tangan penuh saat data dipindahkan.
7. **Batas jendela dan katup pembangun hash bucket** (konstanta di `atago-client-engine/src/lan_bucket_build.rs`):
   - Lebar jendela maksimal: `MAX_OFFLINE_NORMAL_AGE_MICROS / LAN_BUCKET_SPAN_MICROS + 1 = 169` bucket. Event yang lebih tua dari jendela offline maksimal (7 hari) ditolak server, sehingga bucket di luar jendela itu tidak perlu dibandingkan. Tambahan satu bucket menutup jendela yang tidak jatuh tepat pada batas jam.
   - Katup per bucket: `LAN_PEAK_EVENTS_PER_HOUR (500) x LAN_BUCKET_SAFETY_FACTOR (20) = 10_000` event per jam. Angka 500 adalah perkiraan puncak dari pemilik proyek, bukan turunan SAD. Faktor 20 menyerap event selain penjualan dan beberapa kasir sekaligus. Katup tidak berperan pada kebenaran data; bila terlampaui, hasilnya galat yang jelas dan data tidak dipotong diam-diam.
   - Pembaca database tidak membawa angka batas. Pemanggil wajib memakai `build_lan_buckets`, yang menegakkan kedua batas, dan tidak memanggil pembaca baris langsung dari jalur jaringan.
   - Hanya event lokal berstatus `Pending`, `Sent`, atau `Acked` yang ikut hash. `Rejected`, `Superseded`, dan `NeedsRecovery` tidak ikut. Seluruh baris `peer_replicated_events` ikut, termasuk yang bertanda `clock_warning`.
   - Waktu kolom dan `event_id` setiap baris harus sama dengan isi amplopnya. Bila berbeda, perhitungan gagal tertutup.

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
- **`event_id` kembar lintas tabel:** pembangun hash bucket hanya mendeteksi duplikat di dalam satu bucket. Belum diperiksa apakah penyimpanan rekan menolak `event_id` yang sudah ada di `local_events` bila waktunya berbeda. Diperiksa di Tahap B3.

## 6. Bukti & Batas Bukti

- Dasar keputusan adalah pembacaan SAD v0.4.7, RFC LAN P2P, `ROADMAP.md`, `CLAUDE.md`, serta pemeriksaan kode di `atago-client-engine`, `atago-vault-sql`, dan daftar dependensi pada commit `7eba88c`.
- Bukti implementasi ditambahkan per tahap. Yang sudah ada: Tahap B1 (butir 4, 5, 6, dan 7) pada commit `4683ff6`, `b541dd5`, `8b5350b`, `7a72b5c`, `acf47bd`, dan `8517f7c`; tiap commit lulus 13 gerbang `scripts/gates.sh`. Tes baru: `peer_ingest` (16 lulus), `lan_bucket_rows` (11 lulus), dan `lan_bucket_build` (20 lulus).
- Batas bukti B1: belum ada pemeriksaan tanda tangan, rantai, dan status perangkat (Tahap B3), belum ada jaringan (Tahap B4), dan angka 500 transaksi per jam belum divalidasi di toko nyata.
- Direktori `ai-assets/` tetap di luar commit dan tidak di-*push*.
