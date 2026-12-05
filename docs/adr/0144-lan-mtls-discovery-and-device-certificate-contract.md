# ADR-0144: Kontrak Discovery, Sertifikat, dan Frame mTLS LAN Fase 12A Tahap B4

- **Status:** Diterima untuk Tahap B4
- **Tanggal:** 2026-12-05
- **Terkait:** `docs/SAD-v0.4.7.md` Bagian 2.1 dan 4.11, `docs/rfc/lan-p2p-bounded-hlc-contract.md`, `docs/adr/0142-lan-p2p-mtls-first-peer-table-and-bucket-definitions.md`, `docs/adr/0143-lan-store-roster-distribution-and-peer-verification.md`

## 1. Konteks

Tahap B3 telah menyediakan `StoreRosterSnapshot` offline, salinan perangkat/actor/capability certificate, dan verifikasi peer pra-HLC. Tahap B4 harus menutup tiga kontrak yang masih kosong:

- perangkat menyebutkan alamat peer secara aman;
- identitas mTLS perangkat dibuktikan terhadap roster lokal;
- batas frame, timeout, dan format sesi transpor ditetapkan sebelum implementasi.

Keputusan ini tidak mengubah kontrak byte event, `atago_core::admit()`, tabel PostgreSQL, atau rantai `device_prev_hash`.

## 2. Keputusan

### 2.1 Discovery Awal: Manual, Tidak Broadcast

Discovery B4 memakai daftar endpoint peer yang ditambahkan secara manual melalui konfigurasi lokal. Fase B4 tidak memakai mDNS, UDP broadcast, multicast DNS, SSRF, DNS rebinding, atau pencarian subnet otomatis.

Alamat peer ditulis sebagai pasangan:

- alamat IP IPv4 atau IPv6;
- port TCP LAN.

Alamat dan port bersifat data operasional, bukan rahasia. Pesan discovery tidak boleh membawa PIN, DEK, kunci private, token session, roster CBOR, payload penjualan, atau secret.

Port bawaan adalah `30771/tcp`. Nilai ini dapat diganti oleh konfigurasi toko, tetapi tidak boleh diturunkan ke node yang tidak terdaftar. Default port dan seluruh limit harus berupa konstanta bernama.

Rute discovery yang tidak terverifikasi ditolak:

- hostname eksternal;
- wildcard listener;
- alamat link-local IPv6 kecuali secara eksplisit dinyalakan dan divalidasi;
- endpoint loopback sebagai peer LAN kecuali dipakai hanya oleh test;
- alamat lain yang tidak cocok dengan identitas peer atau tenant.

Mekanisme discovery otomatis dapat dipertimbangkan pada ADR terpisah. Keputusan ini sengaja memilih jalur manual agar fail-closed dan deterministik di Linux, Android, iOS, Desktop, serta `atago-agent`.

Listener hanya boleh memakai alamat loopback pada test atau alamat interface LAN yang dikonfigurasi secara eksplisit. Listener pada wildcard address ditolak. Peer IP harus merupakan alamat unicast atau alamat yang didaftarkan dalam konfigurasi; tidak ada alamat multicast, broadcast, atau hostname eksternal.

### 2.2 Port Transpor Tipis

Implementasi B4 menggunakan `openssl` dan `tokio-openssl` yang sudah ada. Nama port akhirnya:

```rust
pub trait LanTransportPort {
    fn listen(
        &self,
        config: LanTransportConfig,
    ) -> Result<LanListener, LanTransportError>;

    fn connect(
        &self,
        peer: LanPeerAddress,
        identity: LanDeviceIdentity,
    ) -> Result<LanSession, LanTransportError>;
}
```

Jenis async konkret harus diselesaikan pada implementasi B4.1 tanpa mengubah batas port ini.

Nama dan jenis publik final tetap tunduk pada pemeriksaan API Rust workspace. Port ini tidak boleh mengekspos kunci private, DEK, atau payload mentah.

Transpor harus:

- memakai mTLS 1.3;
- hanya menerima cipher suite `TLS_AES_256_GCM_SHA384` atau `TLS_CHACHA20_POLY1305_SHA256`;
- menegosiasikan grup hybrid `X25519MLKEM768` dan menutup sesi bila grup ternegosiasi bukan hybrid (`ADR-0145`);
- menolak TLS 1.2 dan lebih rendah;
- menolak autentikasi satu arah;
- memverifikasi chain, masa berlaku, tenant, `device_id`, dan key peer;
- menolak certificate yang tidak cocok dengan roster lokal;
- tidak memakai `http://`, `ws://`, teks biasa, atau handshake tanpa mutual authentication.

### 2.3 Sertifikat Identitas LAN Perangkat

Sertifikat LAN adalah certificate Ed25519 X.509 yang diturunkan dari kunci Ed25519 perangkat yang sudah terdaftar pada `StoreRosterSnapshot`.

#### 2.3.1 Profil certificate

Certificate memakai:

- subject distinguished name berisi tepat satu entry CN dengan bentuk `atago-device:<device-uuid>` (tidak boleh ada entry subject lain);
- SAN berisi tepat satu URI dengan bentuk `urn:atago:tenant:<tenant-uuid>:device:<device-uuid>` (tidak boleh ada SAN lain);
- satu extension custom non-critical dengan OID `2.25.304017474454746061777341186030221089901.1` yang membawa field identitas CBOR (lihat §2.3.3); extension ini hanya pengganda pemeriksaan, bukan trust authority;
- `keyUsage = digitalSignature` (critical);
- `extendedKeyUsage = clientAuth, serverAuth` (tepat dua, tanpa EKU lain);
- `basicConstraints = critical, CA:false`;
- issuer name sama persis dengan subject name (self-signed);
- serial number acak tepat 128-bit;
- masa berlaku ASN.1 X.509 dalam detik UTC;
- public key Ed25519 tepat sama dengan public key device pada roster;
- extension critical di luar daftar di atas ditolak (`unknown critical extension`).

Nama subject dan SAN hanya boleh berisi versi string canonical dari UUID 16-byte. Certificate yang menyatakan tenant/device lebih dari satu cara atau memakai field yang bertentangan ditolak.

Waktu ASN.1 bukan satu-satunya sumber identitas masa berlaku. Certificate ditolak apabila masa berlaku ASN.1 dan field mikrodetik pada extension OID berbeda atau hasil konversinya tidak tepat.

Certificate tidak boleh memuat public key ML-DSA-65 sebagai alternate public key. ML-DSA-65 tetap menjadi signature event; mTLS LAN memakai Ed25519 sebagai identity key sesuai certificate.

Fingerprint certificate adalah hash SHA-256 atas DER certificate. Private key certificate disimpan hanya pada keystore/OS keystore perangkat; tidak pernah disimpan pada SQLCipher, PostgreSQL, migration, source code, environment variable produksi, log, atau roster.

#### 2.3.2 Trust model roster-first

Sertifikat ditandatangani secara self-signed dengan kunci Ed25519 perangkat. Ini bukan root CA baru dan tidak membentuk rantai certificate authority jarak jauh. Trust anchor untuk handshake adalah:

1. public key Ed25519 perangkat pada roster;
2. cocok dengan public key pada X.509 LAN certificate;
3. `tenant_id` dan `device_id` certificate cocok dengan entri roster;
4. device berstatus `ACTIVE`;
5. certificate masih dalam masa berlaku;
6. `roster_seq` belum kedaluwarsa menurut kebijakan B3.

Verification order adalah fail-closed:

1. validasi certificate DER dan field identitas;
2. validasi field time, key usage, EKU, CA constraint, serial, subject, dan SAN;
3. validasi masa berlaku certificate;
4. verifikasi public key Ed25519 certificate terhadap roster;
5. verifikasi possession private key melalui mTLS handshake;
6. verifikasi tenant/device/status/roster freshness;
7. memverifikasi bahwa certificate self-signed memang ditandatangani oleh public key yang sama;
8. membuka mTLS session.

Tidak ada X.509 CA trust-list yang boleh menegaskan identitas peer secara mandiri. Sebuah leaf certificate yang terverifikasi oleh chain X.509 tetapi tidak cocok dengan roster ditolak. Sebuah leaf yang cocok dengan roster tetapi mempunyai EKU/key usage/field identitas yang salah ditolak.

Device status `STALE` atau `REVOKED` ditolak. Roster yang kedaluwarsa ditolak untuk sinkronisasi masuk menurut ADR-0143.

#### 2.3.3 OID dan Encoding Field Identitas (diratifikasi pada B4.3)

Extension identitas memakai satu OID dari arc privat X.667 (UUID `e4b7a2c1-9f3d-4a6b-8c5e-1d2f3a4b5c6d`):

```text
2.25.304017474454746061777341186030221089901.1
```

Nilai `extnValue` adalah OCTET STRING berisi CBOR deterministic (RFC 8949 §4.2.1) dengan map tepat 6 kunci:

- `schema`: uint, wajib `1`;
- `tenant_id`: byte string 16 byte;
- `device_id`: byte string 16 byte;
- `roster_seq`: uint, wajib `>= 1`;
- `not_before_us`: uint mikrodetik Unix UTC, wajib kelipatan 1.000.000;
- `not_after_us`: uint mikrodetik Unix UTC, wajib kelipatan 1.000.000 dan lebih besar dari `not_before_us`.

Aturan validasi fail-closed:

1. extension wajib hadir tepat satu kali dan non-critical;
2. CBOR wajib decode deterministic tanpa float/indefinite length, dan kunci selain keenam di atas ditolak;
3. `tenant_id`/`device_id` CBOR wajib sama persis dengan subject/SAN;
4. `not_before_us`/`not_after_us` CBOR wajib sama persis dengan masa berlaku ASN.1 yang dikonversi ke mikrodetik.

`roster_seq` pada certificate adalah klaim perangkat tentang snapshot yang menjadi sumber identitasnya. Klaim ini bersifat advisory: jangkar keamanan sebenarnya adalah kecocokan public key, status, dan kesegaran roster lokal (§2.3.2), bukan nilai `roster_seq` itu sendiri. Nilai ini tetap dicatat pada `LanVerifiedSessionIdentity` untuk jejak audit dan penelusuran.

#### 2.3.4 Port Kunci TLS Perangkat (diratifikasi pada B4.3)

Private key perangkat tidak boleh menjadi material transpor dalam bentuk PEM. Lapisan transpor memakai port:

```rust
pub trait LanDeviceTlsKeyPort: Send + Sync {
    fn device_id(&self) -> DeviceId;
    fn build_tls_pkey(&self) -> Result<PKey<Private>, LanTransportError>;
}
```

Adaptor software `SoftwareEd25519LanTlsKey` (seed `Zeroizing` dalam RAM) dipakai untuk uji dan mode desktop software. Adaptor hardware (OS keystore/TPM/CNG/Secure Enclave) adalah tanggung jawab HAL platform masing-masing pada irisan platform; kontrak B4 tidak mengekspor private key ke PEM, SQLCipher, log, atau state jaringan. Port tidak boleh mengekspos seed atau material kunci mentah.

### 2.4 Masa Berlaku Sertifikat LAN

Masa berlaku certificate diturunkan dari snapshot dan kebijakan `store_tier`:

- `Standard`: maksimum 30 hari;
- `HighValue`: maksimum 14 hari.

Waktu tidak boleh maju ke depan melalui peer HLC. Nilai masa berlaku dihitung dari waktu fisik OS dan snapshot server yang masih segar. Penolakan waktu luar window bertambah pada veri­fikasi certificate, tetapi tidak mengubah preimage atau jam event.

Certificate yang masih valid secara mTLS tetapi berasal dari roster lama ditolak apabila snapshot lokal sudah melewati batas keras freshness. Implementasi tidak boleh memperpanjang masa hidup certificate secara diam-diam.

Sertifikat dengan masa berlaku lebih panjang dari batas tier ditolak. Certificate yang tidak menyatakan tenant/device/roster secara utuh ditolak.

### 2.5 Rotasi dan Revokasi

Rotasi device key menghasilkan X.509 baru yang mengikat `device_id` ke public key baru. Certificate lama hanya diterima sampai masa berlaku habis apabila roster lama masih menyimpan key lama dan key lama belum dicabut.

Daftar roster baru:

- memperbarui public key perangkat;
- menandai device lama `STALE` atau `REVOKED`;
- memutus koneksi LAN aktif setelah roster dan snapshot diterapkan;
- menolak certificate lama sebagai peer identity yang tidak lagi cocok.

Tidak ada CRL atau OCSP real-time. Keputusan revokasi berasal dari roster terverifikasi atau kegagalan verifikasi tanda tangan roster/gossip. Revokasi tidak boleh bergantung pada internet saat sinkronisasi LAN berlangsung.

### 2.6 Discovery dan Roster Identity

Alamat peer tidak membuktikan identitas. Handshake hanya sah apabila certificate peer cocok dengan roster snapshot tenant lokal.

Urutan pemutusan sesi adalah fail-closed:

1. pemuatan snapshot roster dan tenant local;
2. pemuatan certificate dan private key device;
3. mutual TLS handshake;
4. verifikasi certificate peer terhadap roster;
5. verifikasi identitas self-signed dan possession private key;
6. pengiriman `LanHello`;
7. penerimaan `LanHello` dan pemeriksaan identity yang sama;
8. penerbitan `LanSession` yang siap frame aplikasi.

Tidak boleh ada `LanRosterSnapshot`, `LanBucketSummary`, `LanEnvelopeBatch`, atau frame aplikasi lain sebelum langkah 8.

Pemutusan TCP handshake setelah certificate diterima tetapi sebelum pemeriksaan roster dianggap kegagalan transport, bukan kegagalan payload. Tidak ada frame yang boleh dikirim ke peer sebelum peer terbukti.

Jumlah sesi aktif untuk satu `(tenant_id, device_id)` dibatasi satu pada satu waktu. Session lama ditutup ketika:

- roster baru menandai device peer `STALE` atau `REVOKED`;
- public key Ed25519 peer berubah;
- certificate kedaluwarsa atau key dibatalkan;
- idle timeout tercapai;
- shift berubah atau vault masuk `SessionLocked`.

Nilai `roster_seq` pada certificate bersifat advisory; perubahan sequence roster tidak dengan sendirinya menutup sesi. Sesudah pertukaran snapshot, certificate peer wajib divalidasi ulang terhadap roster server-signed terbaru. Sesi ditutup jika identity, status, key, masa berlaku, atau freshness tidak lagi sah.

`LanSession` membawa identitas immutabel:

```rust
pub struct LanVerifiedSessionIdentity {
    pub tenant_id: TenantId,
    pub device_id: DeviceId,
    pub certificate_sha256: [u8; 32],
    pub roster_seq: u64,
}
```

Identity yang berubah selama sesi harus ditolak atau memaksa rehandshake. IP atau endpoint yang berubah tidak boleh mengubah `device_id` session.

Sesi peer bertahan dalam identitas:

```text
(tenant_id, device_id, lan_certificate_fingerprint, roster_seq)
```

Peer beridentitas sama pada endpoint/IP berbeda diperbolehkan. Peer dengan identitas berbeda pada endpoint/IP sama ditolak.

Koneksi lintas tenant ditolak meskipun certificate ditandatangani dengan kunci lokal yang sah.

### 2.7 Frame Sesi dan Batas Ukuran

Hubungan TCP dibungkus sebagai frame CBOR deterministic berurutan. Setiap frame diawali panjang 4-byte big-endian, tanpa teks plain atau HTTP.

Setiap frame menggunakan envelope internal:

```rust
pub struct LanFrameEnvelope {
    pub schema: u64,
    pub protocol_version: u32,
    pub session_id: [u8; 16],
    pub sequence: u64,
    pub kind: LanFrameKind,
    pub body_cbor: Vec<u8>,
}
```

`LanHello` wajib membawa tenant, device, certificate fingerprint, protocol version, dan session nonce. Session nonce adalah entropi acak yang tidak boleh direkayasa peer. Frame pertama peer harus tepat `LanHello` dengan session nonce yang cocok.

Urutan frame dikelola secara monotonik selama session. Peer yang mengirim sequence nonmonotonik atau frame replay ditolak dan connection ditutup. Sequence tidak memodifikasi timestamp atau HLC event.

Frame replay tidak boleh mengakibatkan envelope event masuk ke database dua kali. Idempotensi akhir tetap berasal dari `(device_id, event_id)` dan equivalence byte pada `peer_replicated_events`.

Payload CBOR frame harus deterministik. Ukuran 4-byte prefix dibaca ke stack dan tidak boleh menghasilkan alokasi sebelum nilainya kurang dari atau sama dengan `LAN_MAX_FRAME_BYTES`.

Nilai default resmi:

- `LAN_DEFAULT_TCP_PORT: u16 = 30771`;
- `LAN_MAX_FRAME_BYTES: usize = 8_388_608` (8 MiB);
- `LAN_MAX_BATCH_EVENTS: usize = 64`;
- `LAN_HANDSHAKE_TIMEOUT_SECS: u64 = 10`;
- `LAN_READ_TIMEOUT_SECS: u64 = 30`;
- `LAN_WRITE_TIMEOUT_SECS: u64 = 30`;
- `LAN_IDLE_TIMEOUT_SECS: u64 = 300`.

Limit ini adalah konstanta bernama. Nilai yang dikirim melalui frame tidak boleh melebihi batas sebelum alokasi atau parse.

Tipe frame minimum:

- `LanHello`;
- `LanRosterSnapshot`;
- `LanBucketSummary`;
- `LanBucketRequest`;
- `LanEnvelopeBatch`;
- `LanAck`;
- `LanError`.

Setiap frame membawa `schema >= 1`. Payload CBOR frame harus deterministic, tanpa float, indefinite length, atau field yang tidak dikenal pada jalur fail-closed.

Frame `LanEnvelopeBatch` hanya boleh membawa envelope event yang sudah lolos format dan ukuran maksimum SAD. Isi event tidak diverifikasi ulang menjadi `admit()` pada handshake, tetapi setiap envelope wajib melewati `verify_and_ingest_peer_event` sebelum disimpan atau memajukan HLC.

### 2.8 Urutan Sesi

Urutan sesi dasar:

1. `LanHello` mengumumkan tenant, device, certificate fingerprint, dan protocol version.
2. Server menolak tenant/device/certificate yang tidak cocok.
3. Kedua peer bertukar `LanRosterSnapshot` secara dua arah setelah `LanHello`; kirim dan terima dilakukan serentak agar snapshot besar tidak menyebabkan deadlock.
4. Setiap snapshot diverifikasi dengan trusted server roster key dan tenant sesi, lalu dimuat melalui jalur penyimpanan roster yang memberlakukan anti-rollback. Bila snapshot masuk merupakan rollback, roster lokal yang lebih baru tetap menjadi acuan.
5. Setiap peer memvalidasi ulang certificate lawan terhadap roster terbaru yang tersimpan. Peer yang tidak lagi sah menyebabkan sesi ditutup.
6. Setelah gossip roster berhasil, peer bertukar ringkasan bucket untuk rentang offline.
7. Peer meminta batch envelope yang berbeda.
8. Receiver mengirim `LanAck` hanya untuk envelope yang berhasil divalidasi atau sudah hadir secara identik.
9. Envelope ditolak dikembalikan sebagai `LanError` terstruktur tanpa payload sensitif.

Pertukaran roster memakai frame bertipe `LanRosterSnapshot` dengan batas ukuran frame yang sama, maksimal `LAN_MAX_FRAME_BYTES`. Peer tidak boleh mengirim batch tanpa bucket summary yang sah. Peer tidak boleh meminta event di luar window 169 bucket atau melewati `build_lan_buckets`.

## 3. Alternatif yang Ditolak

### 3.1 mDNS/UDP Discovery

Ditolak untuk B4.0/B4.1 karena memerlukan penanganan multicast, roving network namespace, spoofing discovery, dan kebijakan trust tambahan. Data discovery broadcast dapat mengungkap tenant dan pola perangkat. Jalur manual lebih kecil dan dapat audit.

### 3.2 CA LAN Baru yang Online

Ditolak karena menambah authority baru, distribusi CRL, bootstrap trust, dan ketergantungan infrastruktur saat offline. Roster tersign server adalah trust snapshot tunggal yang sudah tersedia.

### 3.3 Certificate CA Root dari PEM Server

Ditolak sebagai bukti identity peer karena tidak mengikat certificate leaf ke `device_id` dan `tenant_id` secara khusus. Leaf certificate self-signed tetap divalidasi dengan public key Ed25519 pada roster.

### 3.4 Menggunakan HTTP atau WebSocket

Ditolak. LAPisan ini tidak memerlukan layanan HTTP dan `http://` atau `ws://` polos dilarang keras pada LAN.

### 3.5 Noise Sekarang

Ditutup oleh `ADR-0145` (2026-12-05). mTLS 1.3 + hybrid `X25519MLKEM768` menjadi satu-satunya jalur produksi Tahap B4; adaptor `Noise_XX` tidak dibangun dan opsi hanya dapat dibuka kembali lewat ADR baru.

## 4. Konsekuensi

- Implementasi transpor dapat dimulai tanpa dependensi baru.
- Sertifikat per-device dapat dibuat pada device dan diverifikasi melalui roster tanpa internet.
- Batas frame memadatkan umpan sinkronisasi dan mencegah alokasi tak terbatas.
- Discovery manual memerlukan konfigurasi endpoint peer yang diterapkan oleh pemilik toko.
- Tidak ada payload rahasia atau discovery secret dalam paket LAN.
- Implementasi harus membedakan lifecycle certificate dari lifecycle event dan HLC.

## 5. Bukti Implementasi Wajib

### 5.1 Temuan Adversarial Implementasi B4.1–B4.2

Audit adversarial terhadap implementasi B4.1–B4.2 pada 2026-12-05 menemukan bahwa transport, parser
certificate, dan tes yang sudah ada adalah fondasi yang valid, tetapi belum membuktikan integrasi
produksi yang lengkap. Temuan berikut menjadi batas bukti dan pekerjaan wajib sebelum B4.1–B4.2
dinyatakan selesai secara end-to-end.

#### Temuan Critical

1. **Binding roster belum terhubung ke handshake.**
   `lan_transport.rs` memverifikasi mutual TLS dan certificate PEM, sedangkan
   `lan_certificate.rs` memverifikasi identity terhadap `StoreRosterSnapshot` sebagai API terpisah.
   Belum ada pemanggilan parser/verifier roster pada jalur pembentukan `LanSession`.
   Akibatnya, X.509 yang lolos TLS belum cukup membuktikan bahwa peer terdaftar, aktif, bertenant
   sama, dan memiliki public key yang cocok dengan roster.

   Wajib ditutup dengan urutan:
   - pemuatan dan validasi roster snapshot;
   - mutual TLS;
   - parse/validasi certificate peer;
   - pencocokan tenant/device/public key/status/freshness;
   - possession private key;
   - pembentukan `LanSession` yang hanya dapat membawa frame setelah semua pemeriksaan lulus.

2. **Private key PEM masih menjadi material transport.**
   `LanTlsMaterials.private_key_pem` membawa private key sebagai `Vec<u8>` di lapisan Rust.
   Bentuk ini tidak memenuhi kontrak produksi yang mewajibkan private key perangkat tetap pada
   OS keystore/Hardware Keystore.

   Implementasi production wajib menggantinya dengan port keystore yang dapat memuat certificate
   dan melakukan signing di perbatasan keystore tanpa mengekspor private key ke PEM, SQLCipher,
   source, log, atau state jaringan.

#### Temuan High

3. **`LanSession` belum membawa verified identity yang immutable.**
   Session saat ini tidak membawa `tenant_id`, `device_id`, certificate fingerprint, atau
   `roster_seq`. TCP/IP endpoint atau self-asserted identity pada `LanHello` belum cukup sebagai
   identity peer.

   `LanSession` wajib membawa identitas yang telah diverifikasi oleh handshake dan menolak perubahan
   identity tanpa rehandshake.

4. **Certificate profile belum lengkap.**
   Implementasi parser saat ini belum memverifikasi semua batas certificate yang diputuskan:
   `CA:false` secara eksplisit, serial 128-bit, exact EKU/key usage, issuer, satu CN/SAN,
   unknown critical extensions, dan field identity tambahan.

   Parser juga belum memvalidasi OID/encoding certificate untuk `roster_seq`,
   `not_before_us`, dan `not_after_us`. OID dan encoding ini tetap `TODO(spec)` dan tidak boleh
   ditentukan diam-diam.

5. **Penutupan revocation dan rotasi belum terintegrasi.**
   Verifier dapat menolak status `STALE`/`REVOKED` dari snapshot yang diberikan, tetapi
   perubahan roster saat sesi aktif belum memutus atau me-rehandshake semua session peer secara
   otomatis.

#### Temuan Medium

6. **Uji loopback tidak memakai leaf/profile produksi Ed25519 yang lengkap.**
   Uji mTLS saat ini membuktikan TLS 1.3, mutual handshake, frame round-trip, dan batas frame,
   tetapi leaf test menggunakan profil P-256 dan tidak memakai binding Subject/SAN tenant/device
   serta verifier roster.

   Uji ini bukan bukti roster-first, possession key Ed25519 perangkat, atau penerbitan certificate.

7. **Discovery listener belum membedakan loopback test dan listener produksi.**
   Penolakan wildcard/multicast/broadcast sudah ada, tetapi rencana wajib membedakan mode test
   loopback dari mode produksi agar loopback tidak menjadi jalur publish LAN produksi.

8. **Gerbang mesin belum membuktikan E2E identity binding.**
   Kelulusan `./scripts/gates.sh` membuktikan format, linter, uji crate/workspace, deny, dan
   determinisme gate. Ia belum membuktikan bahwa `LanSession` membawa verified identity atau bahwa
   certificate diterbitkan dari kunci device yang sama dengan signature event.

#### Dampak Status Irisan

- B4.1 dinyatakan sebagai fondasi transport yang lulus uji crate dan gerbang, tetapi belum menjadi
  transport LAN produksi yang terikat roster.
- B4.2 dinyatakan sebagai parser/verifier parsial yang lulus uji; belum selesai sebagai certificate
  issuance and session identity end-to-end.
- Gerbang hijau tidak mengubah batas bukti tersebut dan tidak boleh digunakan sebagai klaim bahwa
  sinkronisasi LAN identitas peer telah lengkap.

#### Penutupan Temuan pada B4.3 (2026-12-05)

B4.3 menutup temuan berikut; sisanya menunggu irisan B4.4+ atau batas bukti §6:

1. **Critical #1 (binding roster ke handshake) — ditutup.**
   Jalur `accept`/`connect` kini memanggil `parse_lan_certificate` lalu `LanRosterVerifier::verify_peer`
   sebelum `LanSession` terbentuk; `LanSession` hanya dapat membawa frame setelah seluruh pemeriksaan
   tenant/device/kunci/status/kesegaran lulus.
2. **Critical #2 (private key PEM) — ditutup pada lapisan kontrak; adaptor hardware menunggu HAL platform.**
   `private_key_pem` dihapus dari material transpor dan diganti `LanDeviceTlsKeyPort` (§2.3.4).
   Adaptor software memakai seed `Zeroizing`; binding OS keystore/TPM/CNG/Secure Enclave adalah batas
   bukti §6 (verifikasi hardware target).
3. **High #3 (session identity) — ditutup.**
   `LanSession` membawa `LanVerifiedSessionIdentity` yang ditetapkan saat handshake dan tidak dapat
   berubah tanpa rehandshake; `session_id` peer divalidasi stabil sejak `LanHello` pertama.
4. **High #4 (profil certificate) — ditutup.**
   Parser kini memverifikasi `CA:false` critical, serial tepat 128-bit, EKU/key usage persis, issuer=subject,
   tepat satu CN dan satu SAN URI, unknown critical extension ditolak, dan OID identitas (§2.3.3)
   termasuk konsistensi waktu CBOR↔ASN.1.
5. **High #5 (rotasi/revokasi) — ditutup pada lapisan sesi.**
   `LanSession::peer_still_authorized()` mengevaluasi ulang roster (kesegaran + status + kunci) dan
   `LanSession::abort()` menutup sesi; penggerak rotasi otomatis di `ClientEngineCore` menunggu B4.6.
6. **Medium #6 (uji leaf P-256) — ditutup.**
   Uji loopback kini memakai sertifikat Ed25519 self-signed berprofil lengkap yang diterbitkan
   `issue_lan_device_certificate` dan diverifikasi terhadap roster.
7. **Medium #7 (mode loopback) — ditutup.**
   `LanAddressMode::{Production, TestLoopback}`: loopback ditolak pada mode produksi baik untuk
   listener maupun endpoint peer.
8. **Medium #8 (bukti E2E) — sebagian ditutup.**
   Uji E2E loopback membuktikan binding identitas roster pada kedua arah; pembuktian pada hardware
   target tetap batas bukti §6.

## 5.2 Bukti Implementasi Wajib (Lanjutan)

Irisan ini dianggap terbukti apabila:

- konfigurasi port, timeout, cipher, dan ukuran frame memiliki test murni;
- test certificate menerima tenant/device/key aktif yang cocok;
- test menolak tenant salah, device revoked/stale, key mismatch, certificate expired, dan roster terlalu lama;
- test certificate menolak subject/SAN/OID/key usage/EKU/CA constraint/serial yang cacat;
- test peer chain yang X.509-valid tetapi tidak cocok roster ditolak;
- test public key roster cocok tetapi possession private key gagal ditolak;
- test session lama ditutup setelah pencabutan public key atau status device berubah;
- test frame replay dan sequence nonmonotonik ditolak;
- test wildcard listener dan address multicast/broadcast ditolak;
- handshake loopback menggunakan mTLS 1.3 sungguhan;
- TLS ≤1.2 gagal dan cipher suite di luar allowlist gagal;
- partial frame dan frame melebihi batas ditolak sebelum pemrosesan penuh;
- discovery manual tidak memunculkan pesan sensitif;
- semua test lintas platform memakai konstanta yang sama;
- `./scripts/gates.sh` lulus setelah implementasi B4.1–B4.7.

Status per B4.4 (2026-12-05): semua butir di atas terbukti lewat `tests/lan_certificate.rs` dan
`tests/lan_transport.rs` (loopback mTLS 1.3 Ed25519 roster-bound, termasuk uji lawan TLS ≤1.2,
cipher `TLS_AES_128_GCM_SHA256`, dan grup `X25519` murni → handshake gagal; hybrid `X25519MLKEM768`
lolos pada jalur produksi). Grup LAN wajib hybrid-only (`LAN_TLS13_GROUPS`); krate `openssl 0.10.82`
tidak mengekspos `SSL_get_negotiated_group`, sehingga fail-closed ditegakkan lewat daftar grup tanpa
cadangan `X25519` plus uji integrasi (`ADR-0145`). Item "discovery manual tidak memunculkan
pesan sensitif" dibuktikan oleh struktur frame (tidak ada bidang rahasia); gossip roster tidak
menambahkan field rahasia pada envelope frame. Penutupan bukti gerbang B4.1–B4.7 tetap menunggu
irisan B4.7.

Status per B4.5: `LanSession::exchange_roster_snapshot` bertukar snapshot bertipe setelah kedua
arah `LanHello` secara full-duplex, membatasi frame dengan `LAN_MAX_FRAME_BYTES`, dan menutup sesi
pada kegagalan. `ClientEngineHandle::exchange_lan_roster_snapshot` mewajibkan trusted server roster
key, menyimpan snapshot melalui jalur anti-rollback yang ada, mempertahankan roster lokal yang lebih
baru, dan memvalidasi ulang certificate peer terhadap roster tersimpan terbaru. Pencabutan peer
menutup sesi; shift lock membatalkan I/O yang tertunda dan menutup sesi. Bukti terarah: empat test
`tests/lan_roster_gossip.rs` dan empat belas test `tests/lan_transport.rs` lulus; strict Clippy crate
juga lulus. `./scripts/gates.sh` lulus seluruh gerbang hingga `OK gates`; uji dijalankan dengan
override Git `safe.bareRepository=all` khusus proses untuk fixture bare repository, tanpa mengubah
konfigurasi global. Bukti agregat B4.1–B4.7 tetap menunggu B4.7.

Status per B4.6 (2026-12-05): pembaruan roster dinamis kini menyatukan snapshot server, gosip LAN,
dan `LoadStoreRoster` pada satu `DynamicRosterVerifier`. Snapshot yang lolos penyimpanan
`RosterSaveOutcome::Saved` mengganti state verifier bersama semua `LanSession` yang memakai verifier
tersebut; `RollbackRejected` tidak menggantikan verifier atau snapshot yang lebih baru.
`LanSession::revalidate_peer_authorization` dan pemeriksaan `ensure_open` menolak frame lanjutan
setelah rotasi key, revokasi, status stale, atau kedaluwarsa roster. Pengujian terarah mencakup
revokasi aktif, kedaluwarsa clock, wrong-key/stale, shift-lock, serta anti-rollback gosip.
Irisan B4.6 tidak menambah registry koneksi fisik lintas sesi, migrasi SQL, perubahan
`atago_core::admit()`, atau implementasi frame batch/ACK Merkle-bucket; batas tersebut menunggu
B4.7. Bukti agregat B4.1–B4.7 tetap menunggu irisan B4.7.

Status per B4.7 (2026-12-06): `run_lan_bucket_sync` menjalankan satu putaran anti-entropy dua arah
di atas sesi yang sudah bertukar roster: pertukaran `LanBucketSummary` dan `LanBucketRequest`,
lalu perangkat ber-`device_id` lebih kecil melayani lebih dulu dan peran bertukar. Setiap batch
(maksimal 64 amplop, masing-masing maksimal 256 KiB) dijawab satu `LanAck`, disusul satu
`LanError{EnvelopeRejected}` per amplop yang ditolak. Peer hanya melihat kode tertutup dan
`event_id`, tidak pernah alasan penolakan. Penegakan penutupan sesi (`ADR-0144` 2.5) terbukti di
batas frame lewat `ensure_open` pada `send`, `receive`, dan `exchange_frame`; satu jendela pada
`receive` (frame yang tiba setelah pemeriksaan awal) ditutup dengan pemeriksaan kedua sesudah
pembacaan. Bukti: `tests/lan_bucket_sync.rs` (22), `tests/lan_bucket_sync_engine.rs` (5, event
bertanda tangan Ed25519 + ML-DSA-65 nyata, termasuk `CheckoutSale`), `tests/lan_frames.rs`,
`tests/lan_error_bytes.rs`, `tests/lan_sync_store_error.rs`, `tests/device_mldsa_key.rs`; gerbang
13/13 lulus. Irisan ini belum memasang `LanSessionRegistry` ke jalur accept produksi dan belum
membuktikan perangkat keras nyata. Rincian dan batas bukti: `ADR-0146`.

## 6. Batas Bukti

ADR ini menetapkan kontrak tanpa menjamin:

- interoperabilitas hardware LAN fisik;
- verifikasi certificate pada hardware target Android/iOS/Desktop;
- discovery mDNS;
- dukungan Noise_XX: opsi ditutup oleh `ADR-0145`;
- penetapan form UI untuk daftar peer;
- validasi IP di jaringan produksi tanpa konfigurasi pemilik.

Batas ini ditutup pada irisan implementasi B4 atau ADR pascab4 yang sah.
