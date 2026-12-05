# RFC: Kontrak *Bounded HLC*, Jangkar Jam Monotonik, & Konsistensi LAN P2P

- **Status:** Spesifikasi Kontrak Pra-`Fase 11A` (Eksekusi Penuh di **`Fase 12A`**, Persiapan Ringan `TimeSource` di **`Fase 11A`**)
- **Komponen Terkait:** `atago-client-engine` (`TimeSource`), `atago-vault-sql` (`local_meta` / `record_signed`), protokol sinkronisasi LAN P2P (`Fase 12A`, `ADR 002`)
- **Prinsip Mutlak:** `occurred_at` pada preimage Bagian 4 (`docs/SAD-v0.4.7.md`) **tetap `i64` mikrodetik Unix UTC murni**; tidak ada preimage kedua; `atago_core::admit()` (termasuk `#9` batas `clock_now + 15 menit` dan `#14b`/`#14c`) serta aturan `StrictLww` `(occurred_at, event_id)` **tidak diubah satu byte pun**.

---

## 1. Tujuan & Masalah yang Diselesaikan

Pada lingkungan toko offline dengan beberapa kasir di LAN (`Android <-> Android / Desktop / atago-agent`), penggunaan **HLC (*Hybrid Logical Clock*)** tanpa batas sangat berbahaya:
1. **Serangan / Kecelakaan *Viral Clock Poisoning*:** Jika jam sistem Kasir B meloncat `+2 jam` ke depan lalu Kasir A memajukan HLC lokal mengikuti `max(local, peer_occurred_at)` secara buta, maka saat internet kembali seluruh transaksi kedua perangkat ditolak permanen oleh `admit()` `#9` (`REJECT/CLOCK_DRIFT` untuk `occurred_at > clock_now + 15 menit`).
2. **Larangan *Bit-Packing* HLC:** Memadatkan *logical counter* dengan menggeser bit `occurred_at` (mis. `48-bit ms + 16-bit counter`) dilarang keras karena merusak makna mikrodetik Unix UTC pada `#9` dan perbandingan usia karantina (`OfflinePolicy`).
3. **Pemisahan Rantai Perangkat:** Sinkronisasi LAN P2P tidak boleh mencampur rantai `device_prev_hash` antar-perangkat.

---

## 2. Kontrak Representasi Waktu & Jangkar Monotonik

### 2.1 Format Tunggal HLC (`occurred_at`)
- Tetap memakai **integer `i64` mikrodetik Unix UTC murni** dengan langkah inkremen deterministik `+1 µs` (`HLC_STEP_MICROS = 1`, mendukung hingga `1.000.000` event/detik sebelum menyentuh 1 detik) seperti `resolve_local_occurred_at` (`SAD §6.1`).
- Urutan deterministik *LWW-Register* (`StrictLww`) tetap `(occurred_at_us, event_id)` (`SAD §3.1`).

### 2.2 Model Waktu 3-Sumber & *Monotonic Server Anchor*
Untuk mendeteksi perubahan jam perangkat secara manual atau baterai CMOS habis selama offline:
1. **Jam Fisik OS (`physical_now_us`):** jam dinding perangkat saat event dibuat.
2. **Jangkar Server dalam Sesi (`SessionServerAnchor`):** pasangan `(last_server_now_us, monotonic_instant_at_sync)` disimpan di memori saat sync Jalur A/B atau pembukaan sesi; selama tidak *reboot*, estimasi waktu tepercaya adalah `trusted_anchor_us = last_server_now_us + monotonic_elapsed_us`.
3. **Batas Bawah Persisten (`last_local_occurred_at` di `local_meta`):** bertahan lintas *reboot* perangkat (di mana jam monotonik OS ter-reset).

**Aturan Pengaman Lokal Pra-Penandatanganan:**
- **Mundur terlalu jauh:** jika `physical_now_us + MAX_LOCAL_BACKWARD_SKEW_US < last_local_occurred_at` (`15 menit`), tahan penulisan dengan `LocalClockSkewTooLarge` (`SAD §6.1`).
- **Lompat maju terhadap jangkar sesi aktif:** jika jangkar server aktif ada dan `physical_now_us > trusted_anchor_us + MAX_LOCAL_FORWARD_JUMP_US` (`300_000_000 µs` = `5 menit`), **tahan penulisan** dan minta koreksi jam perangkat sebelum menghasilkan event yang pasti ditolak `#9` (`CLOCK_DRIFT`).

---

## 3. Protokol *Bounded Peer HLC* saat Sinkronisasi LAN P2P (`Fase 12A`)

Didefinisikan konstanta baku eksplisit:
- `LAN_PEER_DRIFT_BOUND_MICROS: i64 = 300_000_000` (`5 menit` — memberi ruang aman `10 menit` di bawah batas `15 menit` milik `admit()` `#9`).
- `LAN_MAX_EVENT_AGE_WARNING_MICROS`: mengacu pada `OfflinePolicy` tenant (`24 jam` baku) untuk membedakan delta segar vs delta lama.

Saat Perangkat `A` menerima amplop event terverifikasi milik Perangkat `B` (`peer_occurred_at`) lewat saluran terenkripsi `mTLS 1.3` dengan grup hybrid `X25519MLKEM768` (`SAD §2.1`, `ADR-0145`; opsi `Noise_XX` ditutup):

1. **Verifikasi Pra-HLC Wajib:**
   - Periksa tanda tangan perangkat `B` (`Ed25519` + `ML-DSA-65`), sertifikat kapabilitas `B`, kontinuitas `device_prev_hash` pada rantai `B`, dan pastikan `device_status(B) == ACTIVE` (`horizon` `ADR 002`: perangkat `STALE`/`REVOKED` ditolak dari proyeksi aktif dengan status `PeerStaleOrRevokedBlocked`).
2. **Evaluasi *Bounded Advance* terhadap `trusted_ref_us = max(trusted_anchor_us_if_active, physical_now_us)`:**
   - **Kasus A — Wajar (`peer_occurred_at <= trusted_ref_us + LAN_PEER_DRIFT_BOUND_MICROS`):**
     Jika `peer_occurred_at > last_local_occurred_at`, majukan secara atomik `last_local_occurred_at = peer_occurred_at` (sehingga event berikutnya dari `A` otomatis mendapat `>= peer_occurred_at + 1` dan menjaga urutan kausal *happens-before*).
   - **Kasus B — Jam Peer Melompat (`peer_occurred_at > trusted_ref_us + LAN_PEER_DRIFT_BOUND_MICROS`):**
     **DILARANG memajukan `last_local_occurred_at` milik `A`.** Simpan event `B` hanya di penyangga replikasi dengan peringatan `PeerClockAheadWarning` (`"Jam perangkat rekan menyimpang > 5 menit"`), sehingga kesalahan jam satu perangkat tidak meracuni seluruh toko.

---

## 4. Isolasi Rantai, *Merkle-Bucket*, & Proyeksi Gabungan Deterministik

1. **Rantai Perangkat Tetap Independen:**
   - Perangkat `A` hanya menandatangani dan menyambung `device_prev_hash` pada rantai `A` sendiri.
   - Amplop dari rekan LAN disimpan terpisah pada tabel `peer_replicated_events` (berkunci unik `(device_id, event_id)`), tidak pernah dicampur ke `local_events` rantai `A`.
2. **Proyeksi Kasir Gabungan (*Idempotent Merged Fold*):**
   - Tampilan kasir lokal (`stok`, `active_ar_minor`, `active_container_loans`, `StrictLww`) dihitung deterministik dari:
     `server_checkpoint_snapshot + local_events(ACKED/PENDING/SENT) + verified_peer_events(belum ACKED pada checkpoint)`,
     dideduplikasi ketat oleh `event_id` agar tidak pernah terhitung ganda saat server sudah meng-ACK event rekan tersebut.
3. ***Merkle-Bucket* Anti-Entropy (`BLAKE3`):**
   - Hash bucket LAN memakai domain terpisah `BLAKE3("ATAGO_LAN_BUCKET_V1:" || bucket_id || sorted_pairs(event_id, event_sig_digest))` hanya untuk efisiensi pencarian selisih delta; keabsahan isi tetap wajib melalui verifikasi tanda tangan kriptografis utuh saat transfer.

---

## 5. Ketergantungan Kausal Lintas-Perangkat & Batas Unggah Server

- Jika event `E2` di perangkat `B` bergantung secara bisnis pada event offline `E1` milik perangkat `A` (mis. `E2` membatalkan `"sale_reversal"` atas transaksi `E1` yang baru dibuat `A` di LAN saat internet mati), `E2` menyertakan referensi `body.ext.lan_causal = { parent_device_id, parent_event_id }`.
- Karena `POST /v1/sync/ingest` Jalur A (`SAD §7.1`) memverifikasi kecocokan `device_id` sesi, secara bawaan setiap perangkat mengunggah rantainya masing-masing (`A` mengunggah `E1`, `B` mengunggah `E2`). Bila `E2` tiba lebih dulu di server, jalur `PENDING_CAUSAL` + `pending_reprocess` (`SAD §5 #13`, `§7.4`) otomatis memarkir `E2` dengan aman hingga `E1` milik `A` terapkan (`APPLIED`).
- Pengaktifan *peer-relay upload* oleh satu perangkat ke server hanya boleh dilakukan nanti lewat ADR khusus `Fase 12A` jika aturan `device_id` sesi Jalur A diperluas secara resmi.

---

## 6. Batas Eksekusi Bertahap (`Fase 11A` vs `Fase 12A`)

- **Pada `Fase 11A` (`ADR-0138`):** Tidak membangun protokol jaringan LAN penuh; cukup menjaga kontrak `TimeSource` di `atago-client-engine` mendukung jangkar monotonik sesi (`SessionServerAnchor`) dan tidak memodifikasi HLC di luar `resolve_local_occurred_at`.
- **Pada `Fase 12A`:** Mengimplementasikan transpor `mTLS 1.3` (hybrid `X25519MLKEM768`, `ADR-0145`), *Merkle-bucket* `ATAGO_LAN_BUCKET_V1:`, `peer_replicated_events`, dan algoritma *Bounded Peer HLC* sesuai RFC ini tanpa menyentuh `atago_core::admit()`.

---

## 7. Kontrak Discovery, Identitas LAN, dan Frame

Kontrak ini diratifikasi oleh `docs/adr/0144-lan-mtls-discovery-and-device-certificate-contract.md`.

### 7.1 Discovery

- Tahap B4 memakai daftar endpoint peer manual, berpasangan `(IPv4/IPv6, port TCP)`.
- Port bawaan adalah `30771/tcp`, dapat dikonfigurasi hanya melalui konfigurasi toko yang disimpan lokal.
- mDNS, UDP broadcast, multicast, dan pencarian subnet tidak digunakan pada B4.
- Alamat peer tidak membuktikan identitas. Identitas harus dibuktikan lewat mTLS certificate dan Store Roster.
- Discovery tidak membawa PIN, DEK, private key, token, roster, atau payload transaksi.

### 7.2 Sertifikat Perangkat LAN

- Sertifikat adalah X.509 Ed25519 dengan subject/SAN `tenant_id`/`device_id`, field masa berlaku mikrodetik, `roster_seq`, serial acak 128-bit, `keyUsage`, `extendedKeyUsage`, dan `basicConstraints=CA:false`.
- Public key certificate harus persis cocok dengan public key Ed25519 perangkat pada roster yang ditandatangani server.
- Certificate X.509 tidak memiliki trust authority LAN baru. Validitas chain tidak cukup; identity peer wajib dibuktikan terhadap roster.
- Private key possession dibuktikan lewat mTLS, dan certificate self-signed harus ditandatangani oleh public key Ed25519 yang sama.
- Device status harus `ACTIVE`; status `STALE` atau `REVOKED` ditolak.
- Tenant dan device certificate harus persis sama dengan tenant/device peer yang dicari.
- Roster lama mengikuti batas freshness ADR-0143 dan tidak memperpanjang masa berlaku certificate secara diam-diam.
- Certificate tidak menjadi root CA baru, tidak memakai OCSP/CRL real-time, dan private key tidak meninggalkan keystore perangkat.
- Subject, SAN, dan field mikrodetik yang bertentangan ditolak.
- Session lama wajib ditutup jika public key device berubah, status menjadi stale/revoked, roster kedaluwarsa, atau shift/vault terkunci.
- Field identitas (`tenant_id`, `device_id`, `roster_seq`, `not_before_us`, `not_after_us`) dibawa oleh satu extension non-critical `2.25.304017474454746061777341186030221089901.1` berisi CBOR deterministic map 6 kunci (`schema: 1`) yang wajib konsisten dengan subject/SAN dan masa berlaku ASN.1; detail diratifikasi di `ADR-0144` §2.3.3.
- Private key perangkat tidak pernah menjadi material transpor PEM; lapisan transpor memakai port `LanDeviceTlsKeyPort` (`ADR-0144` §2.3.4).

### 7.3 Transpor dan Frame

- Transpor antar-device memakai mTLS 1.3 dengan mutual authentication.
- Cipher suite dibatasi `TLS_AES_256_GCM_SHA384` dan `TLS_CHACHA20_POLY1305_SHA256`.
- TLS 1.2 atau lebih rendah, plaintext `http://`/`ws://`, dan autentikasi satu arah ditolak.
- Data frame memakai panjang 4-byte big-endian dan CBOR deterministic.
- Batas utama adalah frame 8 MiB, batch 64 event, handshake 10 detik, read/write 30 detik, dan idle 300 detik.
- Setiap frame membawa `schema >= 1`; float, indefinite-length CBOR, dan field unknown pada jalur fail-closed ditolak.
- Envelope frame membawa `protocol_version`, `session_id`, `sequence`, dan `kind`; frame pertama peer harus `LanHello`.
- Frame aplikasi tidak boleh dikirim sebelum peer lulus mutual TLS dan pemeriksaan tenant/device/roster.
- Prefix 4-byte dibaca dengan batas panjang dan dicek sebelum alokasi; sequence replay/nonmonotonik ditolak.

Frame minimum adalah `LanHello`, `LanRosterSnapshot`, `LanBucketSummary`, `LanBucketRequest`, `LanEnvelopeBatch`, `LanAck`, dan `LanError`.
