# System Architecture Document (SAD): AtaGO Platform

**Versi dokumen:** 0.4.1 (terintegrasi)
**Menggantikan:** SAD v0.4.0. Berkas `docs/SAD-v0.4.0.md` tidak diubah dan dipertahankan sebagai riwayat.
**Status:** Baseline arsitektur + kontrak pondasi, siap implementasi
**Terakhir diperbarui:** November 2026

Dokumen ini adalah satu-satunya sumber arsitektur. Modul POS (layar kasir, katalog, diskon, shift, QRIS, bagan akun toko, laporan bisnis) tidak didefinisikan di sini. Modul nanti hanya menambah event_type, isi body, dan template jurnal.

Setiap kalimat yang baru di v0.4.1 ditandai `(Asal: <berkas ADR>)` supaya bisa ditelusuri ke `docs/adr/`.

---

## 0. Perubahan

### 0.1 Apa yang berubah dari v0.4.0

Semua perubahan bersumber dari keputusan yang sudah dicatat di `docs/adr/`. Tidak ada aturan baru di luar itu.

1. Bagian 4.2: genesis perangkat resmi 32 byte nol (K8). (Asal: 0004-device-chain-head-k14.md)
2. Bagian 4.6 (baru): rumus kepala rantai perangkat untuk event kedua dan seterusnya (K14). (Asal: 0004-device-chain-head-k14.md)
3. Bagian 4.4: string `decision` pada segel dan penegasan bahwa REJECT tidak disegel. (Asal: ADR-0005)
4. Bagian 4.7 (baru): byte sertifikat kapabilitas dan tanda tangan owner. (Asal: ADR-0006)
5. Bagian 4.8 (baru): tanda tangan approver, dan approver wajib berbeda dari aktor. (Asal: ADR-0007)
6. Bagian 4.9 (baru): Ed25519 diverifikasi dengan mode ketat. (Asal: ADR-0008)
7. Bagian 5: masukan admit() memakai sertifikat mentah beserta kunci publik owner tenant, dan admit() memverifikasinya sendiri. Masa berlaku dibandingkan dengan occurred_at, bukan clock_now. (Asal: ADR-0006)
8. Bagian 5: enum tertutup Decision dan 10 kode REJECT. ALREADY_APPLIED adalah hasil worker, bukan hasil admit(). (Asal: ADR-0005)
9. Bagian 9: Vektor Emas 002 dikunci. Vektor 003 dan 004 menyusul.
10. Bagian 14 (baru): daftar hal yang belum diputuskan.

### 0.2 Apa yang berubah dari v0.3.2 (teks v0.4.0, tidak diubah)

Tetap berlaku, tidak dilonggarkan:

- Tiga kemampuan: terima inbox, admit() murni, tulis buku besar hanya lewat apply_admitted().
- Rantai anti-fork struktural, tanpa pg_advisory_xact_lock.
- Double-entry yang dicek saat COMMIT.
- Preimage perangkat: device_id || event_id || device_prev_hash || occurred_at || payload.
- Hash rantai global, urutan SAD asli: BLAKE3(prev_event_hash || device_prev_hash || event_id || payload || occurred_at).
- Segel proses Ed25519 dengan preimage ATAGO_ADMIT_SEAL_V1:.
- Batch maksimal 250, zstd, drift ±15 menit, lease perangkat 30 hari.
- event_id boleh ULID atau UUIDv7, disimpan sebagai UUID 16 byte.

Ditambahkan di v0.4.0 karena sebelumnya masih kebiasaan, bukan hukum:

1. Identitas orang (actor_id) ikut ditandatangani. Kunci perangkat bukan identitas kasir.
2. Kapabilitas jabatan diverifikasi di dalam admit(), berdasarkan sertifikat yang ditandatangani owner, bukan klaim di dalam event.
3. Aksi berisiko butuh tanda tangan aktor kedua. Daftar nominal milik modul; mesin penolakannya milik pondasi.
4. Idle lock menghapus DEK dan kunci aktor dari RAM.
5. Role baca kasir tidak punya SELECT atas harga pokok dan margin.
6. Produksi: segel server lewat KMS/HSM, jangkar WORM di akun lain, atago_migrator tidak menetap, DDoS di edge bukan di Rust.

Profil uji foundation-ed25519 boleh mengisi ML-DSA dengan nol. Profil production menolak nol dan wajib memverifikasi ML-DSA-65. Produksi tidak boleh memakai profil uji.

---

## 1. Tujuan dan invarian

AtaGO adalah sistem operasi bisnis dan POS offline-first untuk ritel/UMKM hingga jaringan distribusi, dengan buku besar yang tidak bisa digerakkan hanya karena seseorang bisa menulis SQL.

1. Eksekusi lokal 0 ms. Jual, void yang sudah diotorisasi secara lokal, dan cetak struk tidak menunggu jaringan, termasuk setelah boot dingin.
2. Dua jalur. Jalur A: CRDT, HLC, eventual consistency. Jalur B: RPC ACID untuk sesi, perangkat, sertifikat kapabilitas, pembayaran digital, payout, dan tutup buku. Auditor boleh membekukan jalur B tanpa menghentikan penerimaan inbox.
3. Tiga kemampuan. atago_api_user hanya menulis sync_inbox. atago_core::admit() memutuskan tanpa SQL. atago_admit menulis hanya lewat SECURITY DEFINER apply_admitted(), setelah segel Ed25519.
4. Buku besar immutable. Koreksi adalah reversal. Uang BIGINT/i64. Stok NUMERIC(18,4). Saldo jurnal nol per event_id saat COMMIT.
5. Anti-fork struktural. prev_event_hash bytea NOT NULL, genesis 32 byte nol, UNIQUE (tenant_id, prev_event_hash), induk wajib ada. tenant_chain_heads hanya penunjuk. Tabrakan diulang, bukan dikunci advisory.
6. Multi-tenant. FORCE ROW LEVEL SECURITY. Tenant diambil dari sesi, bukan dari body klien.
7. Orang dan perangkat terpisah. Perangkat punya kunci hardware. Orang punya kunci aktor yang terbuka hanya setelah PIN atau biometrik. Jabatan tidak dipercaya dari payload yang ditandatangani sendiri.
8. Uji deterministik. atago-sim wajib hijau sebelum kode pondasi masuk produksi.

Mata uang pondasi v0.4.1: IDR, satuan minor = rupiah utuh. Bukan float.

---

## 2. Lima lapis

1. Kasir: Flutter UI, atago-core (CRDT, HLC, admit, jurnal, BLAKE3), keystore (kunci perangkat + kunci aktor), SQLCipher.
2. Edge: TLS 1.3, SPKI pin, zstd, rate limit. CDN/Shield di depan origin.
3. Server: Jalur A inbox saja. Jalur B sesi, perangkat, kapabilitas. atago-admit tanpa port, segel via KMS. atago-auditor baca saja.
4. PostgreSQL 16+: sync_inbox, apply_admitted, append_only_ledger + entries.
5. atago-sim di CI.

Klien menulis SQLCipher lalu mengirim delta. HTTP tidak menggerakkan uang. Worker menarik inbox, menjalankan admit(), meminta KMS menandatangani digest, lalu memanggil apply_admitted().

---

## 3. Jalur data

| Jalur | Isi | Konsistensi |
|---|---|---|
| A, optimistic | Penjualan, void/refund, stok, katalog, harga. Delta maksimal 250 event, zstd, HLC, tanda tangan perangkat + aktor. | Eventual, setelah admit() |
| B, authoritative | Login, sesi, enroll/cabut perangkat, sertifikat kapabilitas, bekukan jalur B, QRIS/VA, payout, tutup buku. | ACID, wajib online |

Struktur CRDT yang tetap:

- Penjualan dan void: himpunan event plus reversal. Bukan edit baris lama.
- Stok: PN-Counter. Oversell memunculkan flag rekonsiliasi, bukan menghapus event.
- Katalog dan harga: LWW berbasis HLC, drift ditolak di atas 15 menit.

Merkle-bucket dan sinkronisasi LAN tetap ada di arsitektur, tetapi tidak boleh memperkenalkan preimage kedua. Keduanya menyusul setelah vektor kanonik v0.4.1 stabil.

---

## 4. Kontrak byte (dibekukan)

Perubahan satu byte di bagian ini membatalkan tanda tangan lama. Hanya boleh lewat revisi dokumen, bukan lewat modul.

### 4.1 Encoding

| Field | Encoding |
|---|---|
| UUID / ULID | 16 byte mentah, urutan network. Bukan string. |
| Hash | 32 byte mentah. |
| occurred_at pada preimage | int64 big-endian, mikrodetik Unix UTC. |
| Bilangan lain pada preimage | Big-endian. |
| Payload | Satu map CBOR deterministik (RFC 8949 §4.2.1). Tanpa float, tanpa indefinite length. |

Kunci payload wajib: schema (integer ≥ 1), type (text, sama dengan event_type), body (map). body wajib memuat actor_id (UUID). body tidak memuat tanda tangan, event_id, atau device_prev_hash.

### 4.2 Preimage perangkat

device_id (16) || event_id (16) || device_prev_hash (32) || occurred_at (8) || payload CBOR

Perangkat tidak menandatangani prev_event_hash global.

Genesis perangkat: untuk event pertama sebuah perangkat, device_prev_hash adalah 32 byte 0x00, tanpa hash dan tanpa prefix. (Asal: 0004-device-chain-head-k14.md, meresmikan K8)

### 4.3 Hash rantai server

Urutan ini mengikuti SAD v0.3.2:

event_hash = BLAKE3( prev_event_hash (32) || device_prev_hash (32) || event_id (16) || payload || occurred_at (8) )

prev_event_hash dari tenant_chain_heads, atau 32 byte nol bila belum ada kepala.

### 4.4 Segel proses

Tidak berubah. Postgres memverifikasi lewat pgsodium:

UTF-8 "ATAGO_ADMIT_SEAL_V1:" || decision || ":" || tenant_id (16) || device_id (16) || event_id (16) || prev_event_hash (32 atau 32 nol) || event_hash (32 atau 32 nol)

String decision yang boleh disegel: `ADMIT_LEDGER`, `PENDING_CAUSAL`, `QUARANTINE`. REJECT tidak pernah disegel karena tidak menulis apa pun. (Asal: ADR-0005)

Produksi: privat segel tidak ada di env, disk, atau memori jangka panjang worker. Worker mengirim digest ke KMS/HSM dan menyimpan tanda tangan yang kembali. Uji lokal boleh memakai kunci di memori proses uji, dan kunci itu tidak boleh dipakai di production.

### 4.5 Amplop

Sama di vault, batch, dan sync_inbox: event_id, device_id, device_prev_hash, occurred_at, payload, sig_ed25519 (64), sig_mldsa65 (3309), sig_actor_ed25519 (64), dan bila event bertipe step-up: sig_approver_ed25519 (64) plus approver_actor_id.

sig_actor_ed25519 menandatangani preimage perangkat yang sama. Dengan begitu orang dan mesin terikat pada byte yang sama.

### 4.6 Kepala rantai perangkat

device_prev_hash untuk event N+1 = BLAKE3-256( UTF-8 "ATAGO_DEVICE_HEAD_V1:" (21 byte) || preimage perangkat event N )

- Preimage perangkat event N adalah byte persis yang ditandatangani (bagian 4.2).
- Tanda tangan tidak ikut di-hash ke dalam kepala.
- Prefix hanya berlaku pada hash kepala ini. Preimage yang ditandatangani tetap tanpa prefix.
- Kepala perangkat yang diberikan kepada admit() adalah nilai rumus ini atas event terakhir perangkat itu yang sudah diterima, atau 32 byte nol bila belum ada.

(Asal: 0004-device-chain-head-k14.md)

### 4.7 Sertifikat kapabilitas

Payload sertifikat adalah satu map CBOR deterministik (aturan bagian 4.1) dengan kunci: `schema`, `tenant_id`, `actor_id`, `actions`, `not_before`, `not_after`.

Tanda tangan owner tenant (Ed25519) dihitung atas: UTF-8 "ATAGO_CAP_CERT_V1:" || byte CBOR payload sertifikat.

Tipe nilai: `schema` integer, `tenant_id` dan `actor_id` bstr 16 byte, `actions` daftar teks, `not_before` dan `not_after` mikrodetik Unix UTC. Prefix `ATAGO_CAP_CERT_V1:` hanya berlaku pada tanda tangan sertifikat.

Masa berlaku: `not_before <= occurred_at <= not_after`, kedua batas inklusif. Pembandingnya adalah `occurred_at` event, bukan `clock_now`, supaya event offline yang sah tidak ditolak karena telat diproses. Batas `occurred_at` dijaga oleh pemeriksaan drift (#9).

Sertifikat yang tanda tangannya salah, bertenant salah, atau di luar masa berlaku menghasilkan `FORBIDDEN_CAPABILITY`. Tidak ada kode baru.

TODO(spec): urutan elemen `actions`, nama aksi, dan cara pencabutan sertifikat sebelum `not_after` sampai ke admit() belum dikunci. Lihat bagian 14. (Asal: ADR-0006)

### 4.8 Tanda tangan approver

sig_approver_ed25519 dihitung atas: UTF-8 "ATAGO_APPROVE_V1:" || preimage perangkat (bagian 4.2).

approver_actor_id wajib berbeda dari actor_id. (Asal: ADR-0007)

### 4.9 Mode verifikasi Ed25519

Semua tanda tangan Ed25519 (perangkat, aktor, approver, dan sertifikat) diverifikasi dengan mode ketat (`verify_strict` pada ed25519-dalek; menolak kunci lemah dan tanda tangan malleable), bukan verifikasi standar. Mode verifikasi menentukan tanda tangan mana yang sah, jadi dua implementasi harus memakai mode yang sama. (Asal: ADR-0008)

---

## 5. admit()

Murni. Tanpa SQL, tanpa jaringan, tanpa jam tersembunyi. Jam adalah argumen clock_now.

Masukan: amplop, publik perangkat, publik aktor, sertifikat kapabilitas mentah (payload CBOR dan tanda tangan owner) beserta kunci publik owner tenant, status perangkat, kepala rantai perangkat, keberadaan induk reversal, clock_now. Untuk event step-up, masukan juga memuat kunci publik approver beserta sertifikat mentah approver. (Asal: ADR-0006; sertifikat dan kunci approver adalah konsekuensi logis ADR-0007, tanpa byte tambahan)

Sertifikat kapabilitas bukan field yang boleh dikarang event. Ia diterbitkan jalur B, ditandatangani kunci owner tenant (bagian 4.7), dan berisi actor_id, daftar aksi yang diizinkan, dan masa berlaku. admit() memverifikasi sendiri tanda tangan owner pada sertifikat mentah. Sertifikat yang tanda tangannya salah, bertenant salah, atau di luar masa berlaku (`not_before <= occurred_at <= not_after`) menghasilkan REJECT/FORBIDDEN_CAPABILITY. Masa berlaku dibandingkan dengan occurred_at, bukan clock_now. (Asal: ADR-0006)

Hasil admit() adalah enum tertutup Decision: ADMIT_LEDGER, PENDING_CAUSAL, QUARANTINE, atau REJECT dengan satu kode. (Asal: ADR-0005)

Urutan, berhenti pada kegagalan pertama:

| # | Cek | Gagal |
|---|---|---|
| 1 | Panjang field tetap | REJECT/MALFORMED |
| 2 | CBOR deterministik + schema, type, body, actor_id | REJECT/MALFORMED |
| 3 | Tipe dikenal | REJECT/UNKNOWN_TYPE |
| 4 | Ed25519 perangkat sah (mode ketat, bagian 4.9) | REJECT/BAD_DEVICE_SIG |
| 5 | Produksi: ML-DSA-65 sah atas preimage yang sama | REJECT/BAD_DEVICE_SIG |
| 6 | Ed25519 aktor sah atas preimage yang sama (mode ketat) | REJECT/BAD_ACTOR_SIG |
| 7 | Perangkat terdaftar pada tenant | REJECT/UNKNOWN_DEVICE |
| 8 | device_prev_hash menyambung (bagian 4.2 dan 4.6) | REJECT/DEVICE_CHAIN_GAP |
| 9 | Drift > 15 menit | REJECT/CLOCK_DRIFT |
| 10 | Jurnal, jika ada, seimbang dan amount > 0 | REJECT/UNBALANCED |
| 11 | Sertifikat aktor sah (tanda tangan owner, tenant, masa berlaku) dan mencakup aksi tipe ini | REJECT/FORBIDDEN_CAPABILITY |
| 12 | Tipe step-up tanpa tanda tangan approver yang berkapabilitas approve, atau approver sama dengan aktor | REJECT/STEP_UP_REQUIRED |
| 13 | Reversal yang induknya belum ada | PENDING_CAUSAL |
| 14 | Perangkat REVOKED atau STALE, kripto sudah lulus | QUARANTINE |
| 15 | Lulus | ADMIT_LEDGER |

Tidak ada aturan khusus untuk occurred_at negatif: nilai negatif selalu melampaui drift 15 menit terhadap clock_now sehingga #9 menolaknya sebagai CLOCK_DRIFT, dan pengodean preimage tidak memeriksanya. Mode ketat pada #4, #6, serta tanda tangan approver dan sertifikat berasal dari ADR-0008.

REJECT tidak menulis ledger, karantina, maupun pending. Delta rusak dari perangkat cabut ditolak, bukan dikarantina.

ALREADY_APPLIED bukan hasil admit(). Itu hasil worker saat event_id sudah ada (bagian 7.3). (Asal: ADR-0005)

admit() tidak menghitung kepala rantai global, tidak memilih nama akun bisnis, dan tidak percaya role yang ditulis di dalam body.

### 5.1 Reversal

body.reversal_of menandai reversal. Induk harus sudah masuk ledger atau sudah lulus di batch yang sama dan diurutkan lebih dulu. Jurnal reversal membalik arah induk dengan amount yang sama. Tidak ada foreign key keras.

### 5.2 Step-up

Pondasi hanya mengenal mesin ini: tipe yang didaftarkan sebagai berisiko wajib membawa tanda tangan aktor kedua yang sertifikatnya berisi approve. Modul pertama yang wajib memakainya: void/refund di atas ambang, diskon manual di atas ambang, ubah harga, dan penyesuaian stok. Angka ambang bukan konstanta pondasi.

Persetujuan hanya di UI, tanpa tanda tangan kedua, tidak sah.

Tanda tangan approver mengikuti bagian 4.8, dan approver_actor_id wajib berbeda dari actor_id. (Asal: ADR-0007)

### 5.3 Mesin jurnal

Baris: entry_id, account_code [A-Z0-9_]{1,32}, DEBIT atau CREDIT, amount_minor > 0. Jika body.entries ada: minimal dua baris dan selisih debit-kredit nol. Dicek lagi oleh trigger DEFERRABLE INITIALLY DEFERRED.

Modul mendaftarkan journal(body) dan menulis hasilnya ke payload sebelum tanda tangan. Server tidak menghitung uang.

Nama akun CASH, SALES, INVENTORY, pajak, dan diskon bukan bagian dokumen ini.

---

## 6. Vault lokal

Satu berkas SQLCipher per perangkat. DEK 256-bit terbungkus. KEK = Argon2id(PIN || secret keystore perangkat). Lima PIN gagal berturut-turut menghapus bungkus DEK.

PIN tidak menandatangani event. PIN hanya membuka kunci aktor orang itu di keystore. Tablet yang dipinjam tanpa PIN orang berikutnya tidak bisa menghasilkan sig_actor_ed25519.

Idle lock. Setelah menganggur 5 menit, atau saat ganti shift, proses menghapus DEK terbuka dan kunci aktor dari RAM. Penjualan berikutnya gagal sampai buka kunci lagi. Nilai 5 menit boleh diturunkan per tenant, tidak boleh dimatikan.

| Tabel lokal | Peran |
|---|---|
| local_meta | device_id, tenant_id, schema_version, kepala rantai perangkat, horizon |
| local_events | Amplop tertandatangani, append-only |
| sync_outbox | PENDING, SENT, ACKED |
| projection_cache | Boleh dihapus dan diisi ulang. Bukan sumber kebenaran. |

record_* dalam satu transaksi lokal: tulis event, geser kepala perangkat (rumus bagian 4.6), masukkan outbox, perbarui cache, kembali ke UI. Jaringan tidak ikut. ACKED berarti inbox sudah menerima, bukan berarti sudah masuk ledger.

---

## 7. Server, inbox, rantai, pending

### 7.1 Jalur A

atago_api_user: sesi sah, tenant dari sesi, dekompresi zstd, tolak batch di atas 250 atau field yang panjangnya salah, INSERT ke sync_inbox. Konflik event_id adalah sukses idempoten. Balasan: ack, missing, horizon. Tidak memanggil admit() dan tidak menyegel.

### 7.2 Klaim worker

sync_inbox tetap bukan uang. UPDATE hanya boleh mengubah claimed_at, claimed_by, dan processed_at. Trigger menolak ubah payload, tanda tangan, atau event_id.

Worker tanpa port mengambil paling banyak 32 baris FOR UPDATE SKIP LOCKED yang belum processed_at dan klaimnya kosong atau lebih tua dari 2 menit. Satu proses tidak memproses tenant yang sama secara paralel. Jika tetap bertabrakan, indeks unik yang menang.

### 7.3 Terapkan

1. admit() di luar transaksi.
2. REJECT: set processed_at, jangan tulis ledger atau karantina. Kode tolak di log worker.
3. Selain itu: baca kepala, hitung event_hash dengan urutan bagian 4.3, minta segel KMS, panggil apply_admitted() dalam satu transaksi.
4. unique_violation pada (tenant_id, prev_event_hash): rollback, baca kepala baru, ulang hash dan segel, maksimal 8 kali.
5. event_id sudah ada: ALREADY_APPLIED, kepala tidak bergeser.

### 7.4 Pending causal

Setelah event berstatus APPLIED, worker mencari pending_causal_events untuk reversal_of itu, menjalankan admit() lagi, dan menghapus baris pending hanya di transaksi yang sama dengan sisipan ledger.

### 7.5 Skema yang mengunci

Skema v0.3.2 tetap: server_seal_keys, sync_inbox, tenant_chain_heads, append_only_ledger, ledger_entries, quarantined_deltas, pending_causal_events, trigger induk, trigger immutability, trigger saldo, dan apply_admitted().

Tambahan v0.4.0:

- sync_inbox.claimed_at, sync_inbox.claimed_by.
- sync_inbox juga menyimpan sig_actor_ed25519 dan, bila ada, sig_approver_ed25519 plus approver_actor_id.
- tenant_devices: PK (tenant_id, device_id), ed25519_pub, mldsa65_pub (wajib di produksi), status, last_seen_at, revoked_at, lease_expires_at.
- actors: PK (tenant_id, actor_id), ed25519_pub, status. Privat aktor tidak pernah masuk database.
- capability_certs: sertifikat yang payload dan tanda tangan owner-nya disimpan append-only. admit() memverifikasi ulang, tidak percaya status cache semata.
- sessions: session_id, tenant_id, device_id, actor_id, expires_at, revoked_at, lane_b_frozen_at.
- projection_offsets: checkpoint replay.
- current_tenant() SECURITY DEFINER: dari app.current_session_id, hanya sesi yang belum dicabut dan belum kedaluwarsa.
- Policy: USING (tenant_id = current_tenant()) dan WITH CHECK yang sama, pada tabel tenant, dengan FORCE ROW LEVEL SECURITY.

apply_admitted() tetap menolak segel yang panjangnya bukan 64, kunci segel nonaktif, perangkat di luar tenant, dan keputusan yang tidak dikenal. Idempoten pada event_id. Hak EXECUTE hanya untuk atago_admit.

Enam role tidak berubah: atago_migrator (bukan runtime), atago_rls_resolver, atago_auth_user, atago_api_user (hanya insert inbox), atago_admit (hanya execute prosedur), atago_auditor (hanya select).

Tempat penyimpanan kepala rantai perangkat di sisi server menunggu skema Langkah 5. (Asal: 0004-device-chain-head-k14.md)

---

## 8. Orang, laporan, dan produksi

### 8.1 Daur perangkat dan aktor

| Aksi | Akibat |
|---|---|
| Enroll perangkat | Publik perangkat di tenant_devices. Privat tetap di keystore. |
| Enroll aktor | Publik aktor. PIN/biometrik mengikat kunci itu ke orang tersebut. |
| Heartbeat atau batch | last_seen_at, lease + 30 hari, status ACTIVE jika tidak REVOKED. |
| Lease lewat | Job membuat STALE. Bukan kasir. |
| Cabut | revoked_at, crypto-shred saat perangkat berikutnya terbuka, delta sah berikutnya dikarantina. |

Sertifikat kapabilitas baru atau pencabutan hak adalah event jalur B. Kasir tidak bisa memperluas haknya sendiri.

### 8.2 Harga pokok

Bukan filter di UI. Role PostgreSQL yang dipakai sesi kasir tidak memiliki SELECT pada tabel atau view yang memuat harga pokok, margin, atau payout. Laporan owner memakai role baca lain. Proyeksi kasir dan proyeksi owner adalah dua konsumen, bukan satu tabel yang disembunyikan di handler.

### 8.3 Jika server produksi dikuasai

| Kontrol | Apa yang dicegah | Apa yang tidak dicegah |
|---|---|---|
| KMS/HSM, kunci tidak bisa diekspor | Menyalin privat segel dari disk atau env | Pemanggilan Sign oleh identitas worker yang sudah diambil alih |
| Auditor mengulang tanda tangan perangkat dan rantai | Segel tanpa perangkat yang sah, rantai putus | Tidak berguna jika prosesnya dimatikan dan tidak ada saksi luar |
| WORM di akun lain | Menulis ulang head_event_hash yang sudah dijangkarkan | Memperpanjang rantai dengan segel KMS yang masih bisa diminta |
| Migrator hanya selama CI | DDL dari kredensial yang menetap di server | Superuser Postgres, yang tetap di luar model ancaman |

WORM: tiap jam dan saat tutup buku, salin tenant_id || head_event_hash ke objek write-once di akun yang tidak bisa dihapus oleh root server aplikasi. Jangkar yang berhenti bertambah adalah sinyal, bukan fitur kasir.

DDoS tidak ditangani di Rust. Origin hanya menerima trafik dari reverse proxy. Di depan proxy ada CDN atau Shield dan rate limit. Kasir tetap menjual dari vault bila origin tidak terjangkau.

Notifikasi ke ponsel owner (void, selisih, perangkat baru) adalah modul operasi. Ia tidak menjadi syarat sahnya admit().

---

## 9. Uji yang mengunci

CI profil foundation gagal jika salah satu butir gagal. UI tidak ikut.

Vektor emas satu event, termasuk actor_id dan kedua tanda tangan Ed25519, disimpan di repo. Byte preimage dan byte event_hash wajib cocok dengan bagian 4.

| Kasus | Hasil |
|---|---|
| Amplop sah, kapabilitas cukup, jurnal seimbang | ADMIT_LEDGER |
| Satu bit payload berubah | BAD_DEVICE_SIG atau BAD_ACTOR_SIG |
| role = Owner di body, sertifikat tetap kasir | FORBIDDEN_CAPABILITY |
| Void berisiko tanpa approver | STEP_UP_REQUIRED |
| Drift 15 menit + 1 µs | CLOCK_DRIFT |
| Debit tidak sama kredit, atau amount 0 | UNBALANCED |
| Reversal sebelum induk | PENDING_CAUSAL, lalu masuk setelah induk |
| REVOKED dan kripto sah | QUARANTINE |
| REVOKED dan kripto rusak | REJECT, bukan karantina |
| Dua genesis atau dua anak untuk satu induk | yang kedua gagal; retry tidak membuat fork |
| Replay event_id | ALREADY_APPLIED |
| atago_api_user atau atago_admit insert mentah ke ledger | ditolak |
| Segel salah | ditolak, nol baris |
| Sesi kasir membaca kolom harga pokok | ditolak atau nol kolom |
| Idle 5 menit | record gagal sampai buka kunci |
| Dua worker, satu tenant | satu rantai dari genesis |
| Jam dimajukan 16 menit | ditolak, kepala tidak bergerak |

atago-sim memakai seed deterministik untuk kombinasi di atas, termasuk dua perangkat offline, reversal yang mendahului sale, dan perangkat STALE.

### 9.1 Vektor emas

| Vektor | Isi | Status |
|---|---|---|
| 001 | Satu event genesis (bagian 4.1 sampai 4.3, 4.5) | Dikunci. `docs/vektor-emas-001.md` |
| 002 | Event kedua, memakai rumus kepala perangkat bagian 4.6 | Dikunci. Diuji oleh `crates/atago-core/tests/golden_vector_002.rs` dan `golden_vector_002_event.rs`. Wajib tetap lolos mode ketat (ADR-0008). (Asal: 0004-device-chain-head-k14.md) |
| 003 | Menyusul | Belum ditulis. Dua kebutuhan sudah tercatat, nomornya belum ditetapkan: byte sertifikat kapabilitas (ADR-0006, setelah encoder mendukung daftar teks) dan event step-up (ADR-0007). |
| 004 | Menyusul | Belum ditulis |

---

## 10. Threat model ringkas

| Ancaman | Hasil |
|---|---|
| Delta palsu lewat API | Mati di admit() |
| Password role API | Paling jauh mengotori inbox |
| Password role admit tanpa hak KMS | apply_admitted() menolak |
| Dump database | Tidak ada privat segel dan tidak ada privat aktor |
| Worker admit diambil alih dan KMS masih bisa Sign | Bisa menyegel, tidak bisa memalsukan tanda tangan perangkat atau aktor. Auditor dan WORM menjadi saksi. |
| PIN kasir diberikan atau tablet terbuka | Idle lock membatasi jendela. Aksi berisiko tetap butuh aktor kedua. Penjualan biasa selama sesi terbuka adalah batas yang diterima. |
| Kasir mengirim ubah harga atau stok | FORBIDDEN_CAPABILITY |
| Superuser Postgres | Di luar model, sama seperti PostgreSQL pada umumnya |
| DDoS origin | Kasir offline tetap jalan. Origin tidak diekspos. |

---

## 11. ADR

Tabel ini tidak diubah dari v0.4.0. Nomor di sini adalah nomor arsitektur SAD, berbeda dari nomor berkas di `docs/adr/`.

| ADR | Keputusan |
|---|---|
| 001 | Satu atago-core untuk server, worker, auditor, simulator, dan Flutter. |
| 002 | LAN dan Merkle-bucket menyusul, memakai preimage yang sama, dengan horizon agar perangkat STALE tidak menyisipkan delta usang. |
| 003 | DEK terbungkus keystore + Argon2id, wipe 5 PIN, cabut mengarah ke karantina bukan buang diam-diam. |
| 004 | Role terpisah, FORCE RLS, event_id idempoten, reversal tanpa FK keras, lease 30 hari. |
| 005 | Tanpa advisory lock. Unik (tenant_id, prev_event_hash), genesis 32 nol, retry hash + segel. |
| 006 | Ed25519 + ML-DSA-65 atas preimage yang sama. ML-DSA wajib di produksi. Batch 250 dan zstd. |
| 007 | atago-sim adalah gerbang CI. |
| 008 | Tiga kemampuan. HMAC di tabel ditolak. ML-DSA tidak diverifikasi di dalam SQL. |
| 009 | actor_id dan kunci aktor ada di preimage lewat payload dan sig_actor_ed25519. Kapabilitas dari sertifikat owner, dicek di admit(). |
| 010 | Tipe berisiko butuh tanda tangan approver. Idle lock menghapus kunci dari RAM. Ambang nominal milik modul. |
| 011 | Produksi menandatangani segel di KMS/HSM. WORM di akun lain. Migrator tidak menetap. |
| 012 | DDoS dan origin firewall ada di edge, tidak di crate Rust. |

### 11.1 Keputusan implementasi (v0.4.1)

Dirujuk dengan nama berkas di `docs/adr/`, bukan dengan nomor SAD di atas, supaya satu nomor tidak punya dua makna. (Asal: keputusan P2 sesi ini)

| Berkas | Isi | Masuk ke bagian |
|---|---|---|
| `0001-adopt-vektor-emas-001-fixture-decisions.md` | Keputusan fixture K1 sampai K14 diikuti apa adanya | 4.1 sampai 4.3, 4.5 |
| `0002-minimal-deterministic-cbor-encoder.md` | Encoder CBOR minimal buatan sendiri | 4.1 |
| `0003-crypto-dependencies.md` | blake3 dan ed25519-dalek | 4.3, 4.9 |
| `0004-device-chain-head-k14.md` | Kepala rantai perangkat dan peresmian K8 | 4.2, 4.6 |
| `0005-admit-decision-enum.md` | Enum Decision, 10 kode REJECT, string decision pada segel | 4.4, 5 |
| `0006-capability-certificate-bytes.md` | Byte sertifikat kapabilitas, sertifikat mentah masuk admit() | 4.7, 5 |
| `0007-approver-signature-preimage.md` | Tanda tangan approver, approver berbeda dari aktor | 4.8, 5.2 |
| `0008-close-todo-spec-negative-time-and-ed25519-mode.md` | Ed25519 mode ketat, occurred_at negatif | 4.9, 5 |

---

## 12. Urutan membangun

1. Vektor emas bagian 4, termasuk hash dengan urutan payload lalu occurred_at.
2. admit() bagian 5 dan uji bagian 9.
3. Mesin jurnal tanpa bagan akun.
4. Vault, kunci aktor, idle lock, tanpa HTTP.
5. Migrasi skema bagian 7 plus uji role dan uji harga pokok.
6. Worker, KMS (atau kunci uji), retry, pending.
7. atago-sim hijau.

Setelah langkah 7, modul pertama yang sah adalah satu event jual dan satu reversal. Bukan aplikasi POS lengkap.

Pondasi selesai bila, tanpa layar: preimage cocok dengan vektor emas, admit() satu-satunya aturan, uang hanya bergerak lewat prosedur bersegel, fork tidak bisa ditulis, role API tidak menyentuh ledger, kasir tidak membaca harga pokok, dan simulator hijau.

---

## 13. Aturan repo (CLAUDE.md)

- Uang tidak boleh float. Stok decimal / NUMERIC(18,4).
- Jangan menyalin aturan admit() ke handler Axum.
- Jangan menyimpan privat segel atau privat aktor di tabel, migrasi, atau env produksi.
- Jangan memakai pg_advisory_xact_lock.
- Jangan UPDATE/DELETE ledger atau ledger_entries.
- Jangan memberi atago_api_user atau sesi kasir hak tulis ledger, atau hak SELECT harga pokok.
- Setiap migrasi wajib lulus uji role. Setiap ubah atago-core wajib lulus atago-sim.
- Modul tidak boleh menambah preimage, algoritma hash, atau jalan tulis selain apply_admitted().

---

## 14. Belum diputuskan

Daftar ini sengaja dibiarkan terbuka. Setiap butir ditandai `TODO(spec)` di kode dan tidak boleh ditebak.

| Butir | Keterangan |
|---|---|
| Urutan elemen `actions` | Belum dikunci. Mempengaruhi byte sertifikat yang ditandatangani. |
| Nama aksi | Nama string aksi (termasuk `approve`) belum dikunci. |
| Pencabutan sertifikat | Cara pencabutan sebelum `not_after` sampai ke admit() belum diputuskan. (Asal: ADR-0006) |
| Encoder CBOR untuk daftar teks | Encoder ADR-0002 belum mendukung array. Perlu perluasan dan ADR pelengkap sebelum sertifikat bisa dikodekan. (Asal: ADR-0006) |
| Pemulihan perangkat setelah REJECT | Event berikutnya akan kena DEVICE_CHAIN_GAP. (Asal: 0004-device-chain-head-k14.md) |
| Skema v0.3.2 | Teks skema bagian 7.5 belum tersedia penuh. Dibutuhkan untuk Langkah 5. |
