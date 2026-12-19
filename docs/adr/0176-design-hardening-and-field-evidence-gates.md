# ADR-0176: Penguatan Desain — Kebijakan PIN & Pemulihan, Pemisahan Data Pemilik, PII di Luar Buku Besar, Kelayakan Arsip, Gerbang Bukti Lapangan, & Pembekuan Skala

**Status:** Diusulkan. Tahap 1 siklus `CLAUDE.md` (*Plan Only*): dokumen ini tidak memuat kode. Berlaku setelah diratifikasi pemilik proyek.
**Tanggal:** 2026-12-19
**Menyentuh:** `SAD` §3, §6.1, §7.5, §8.2, §8.4 (baru), §10, §11.1, §12, §13, §14; `ROADMAP` §1, §2.3 (baru), §4, §5, §6, §7, §8 (baru).
**Tidak menyentuh (tetap beku):** kontrak byte `SAD §4`, `atago_core::admit()` urutan `#1`–`#15`, enum `Decision`/`RejectCode`, Vektor Emas `001`–`005`, tanda tangan *approver* `"ATAGO_APPROVE_V1:"`.
**Menambah secara aditif:** dua blob/amplop baru yang masing-masing butuh Vektor Emas baru (`VE-006` blob pemulihan DEK, `VE-007` amplop PII; nomor sementara). Tidak satu pun mengubah byte yang sudah ada.

Angka bertanda **(usulan)** adalah titik awal yang masuk akal, bukan hasil pengukuran. Pemilik proyek mengonfirmasi atau mengubahnya saat meratifikasi.

---

## 1. Konteks: temuan evaluasi → keputusan

| # | Temuan (evaluasi 2026-12-19) | Keputusan |
|---|---|---|
| T1 | Fondasi terus ditinggikan tanpa bukti di perangkat nyata; uji TPM/Keystore/Secure Enclave ditaruh sebagai "utang yang tidak menghalangi" | **D1** Gerbang Bukti Lapangan `G-FIELD` |
| T2 | Tanda `[x]` mencampur "kontrak lulus" dengan "bisa dipakai"; `12B-5β` dan `12B-4` belum tersambung ke aplikasi/vendor | **D2** Status dua tingkat `[K]`/`[T]` |
| T3 | 5 PIN salah menghapus kunci; perangkat tunggal yang offline kehilangan event belum tersinkron secara permanen | **D3** Kebijakan PIN bertahap, Kunci Pemulihan Pemilik, alarm antrean |
| T4 | Zero-HPP di HP hanya dipisah tipe kompiler; data pemilik berada di berkas dan DEK yang sama dengan kasir | **D4** Berkas `owner_vault.db` terpisah dengan kunci terpisah |
| T5 | Buku besar tak bisa dihapus dan arsip WORM `COMPLIANCE` berbenturan dengan hak hapus data pribadi bila nama/telepon masuk payload | **D5** PII di luar buku besar (`party_ref` + tabel samping) |
| T6 | Syarat `DETACH` partisi bulanan bergantung checkpoint per tenant, padahal satu partisi memuat banyak tenant | **D6** Aturan kelayakan arsip + segel berkala |
| T7 | Target 30–100 ribu TPS/node, XDP, swarm LLM, ZK, akustik jauh di atas kebutuhan warung | **D7** Pembekuan skala dengan pemicu terukur |
| T8 | Kode ditulis dan diperiksa AI; audit independen baru "sebelum rilis penuh"; beban operasional besar | **D8** Audit kripto terbatas sebelum pilot + Profil Operasi Pilot |
| T9 | Dokumen tidak sinkron (status `12B-5β`, Vektor Emas `005`, kalimat jendela offline, makna "terkunci") | **D9** Sinkronisasi dokumen (`SAD` v0.5.1) |

Koreksi atas evaluasi awal: kalimat `SAD §3` "timestamp masa lalu `> 15 menit` masuk `QUARANTINE`" berlaku untuk tipe `StrictLww` (katalog/harga) saja. Penjualan (`OfflinePos`) memakai `OfflinePolicy.max_normal_age_micros` (`15 menit`..`7 hari`, baku `24 jam`; `SAD §5 #14c`). Itu bukan kontradiksi desain, hanya kalimat yang ambigu (diperbaiki di D9). Akibat penting yang baru terlihat: jendela offline efektif untuk penjualan adalah **maksimal 7 hari, baku 24 jam**, bukan "berminggu-minggu". Perangkat yang offline lebih lama tidak kehilangan event, tetapi seluruhnya masuk karantina menunggu rilis owner. Karena itu D3d mengikat peringatan ke jendela ini.

---

## 2. Keputusan

### D1 — Gerbang Bukti Lapangan (`G-FIELD`)

1. **Aturan:** tidak ada irisan baru dari §4 (eksoskeleton server/edge), `13C`, atau Fase 14 yang boleh dimulai, dan tidak ada pilot dengan uang sungguhan, sebelum `G-FIELD-1` lulus. `12B-5δ` tidak boleh diratifikasi sebelum `G-FIELD-1` dijalankan. Pilot langsung (*live*) tidak boleh sebelum `G-FIELD-2` lulus.
2. **`G-FIELD-1` (perangkat):** laporan di `docs/field/G-FIELD-1-<tanggal>.md` dengan log mentah terlampir. Perangkat minimum (usulan): 3 HP Android (RAM 2 GB, 3 GB, 4 GB; salah satunya tanpa `StrongBox`), 1 iPhone seri lama, 1 PC Windows 11 ber-TPM 2.0, dan 1 mesin Linux ber-TPM 2.0 bila Linux dipakai kasir.
3. **Daftar verifikasi perangkat keras (`HV`)**, memindahkan `ROADMAP §7` butir 1 menjadi wajib: `HV-1` Linux TPM (`/dev/tpmrm0`), `HV-2` Windows CNG, `HV-3` Android Keystore (`StrongBox` dan jalur `TEE`), `HV-4` iOS Secure Enclave, `HV-5` sinkronisasi LAN `12A` pada 3 perangkat dan 1 *access point* murah (termasuk pengaturan *client isolation* aktif).
4. **Anggaran ukur (usulan)**, dihitung di HP kelas terendah: *cold start* sampai layar kasir `<= 4 dtk`; jalur kritis checkout **tanpa panggilan jaringan** (arti "0 ms" di `SAD §1.1`) dengan latensi lokal sampai struk `<= 300 ms` p95 termasuk dua tanda tangan (Ed25519 + ML-DSA-65); pencarian katalog 20.000 SKU `<= 100 ms` p95; buka kunci Argon2id `<= 1,5 dtk`; puncak memori proses `<= 200 MB`; ukuran vault setelah simulasi 30 hari penjualan dicatat (tanpa batas awal).
5. **Uji sengaja merusak** (wajib dicatat hasilnya): matikan proses saat checkout; baterai habis saat tulis; ubah jam sistem maju dan mundur; PIN salah berulang (D3); pulihkan ke HP baru (*Phone Rescue*, D3c); cabut Wi-Fi saat sinkron LAN.
6. **`G-FIELD-2` (warung):** 14 hari mode bayangan di satu warung, sistem dijalankan paralel dengan pencatatan lama; selisih harian dicatat dan semua selisih punya penjelasan.
7. Catatan jujur: pekerjaan ini membutuhkan perangkat dan manusia; tidak bisa diselesaikan oleh gerbang mesin. Hasil `G-FIELD` boleh membuka kembali keputusan D3, D4, dan D7.

### D2 — Status dua tingkat

`[K]` **Kontrak lulus:** tipe/kontrak, proyektor, dan uji murni lulus `./scripts/gates.sh`.
`[T]` **Terpakai end-to-end:** memenuhi **semuanya**: (a) dapat dipicu lewat *Intent* publik `atago-client-engine` dan tercermin di `atago-ffi`/`atago-agent`; (b) ada uji E2E dengan SQLCipher nyata, `admit()` profil `Production`, dan PG18 tanpa *mock* pada jalur itu; (c) ada skenario `atago-sim` yang memanggil lewat jalur yang sama dengan UI.

`ROADMAP` memakai tanda `[K]`/`[T]` mulai v0.5.1. Butir lama dianggap `[K]` sampai diaudit (irisan `H0`/`H8`). Matriks awal: `12B-4` = `[K]` (adaptor vendor `E-257` belum ada); `12B-5β` = `[K]` (wiring ke `engine_core`/LAN/FFI/agent ada di `12B-5γ`). Sebuah fase baru boleh ditutup di `ROADMAP` hanya bila status `[T]`, kecuali dinyatakan eksplisit sebagai pondasi tanpa fitur pengguna.

### D3 — Kebijakan PIN bertahap, Kunci Pemulihan Pemilik, alarm antrean

**D3a — Jeda bertahap menggantikan hapus-setelah-5.**
Alasan: menghapus bungkus DEK tidak melindungi dari penyalinan berkas (penyalin tetap punya berkasnya), jadi hanya menahan tebakan langsung di perangkat, dan itu bisa dicapai dengan jeda. Biayanya: seseorang bisa memusnahkan data penjualan warung hanya dengan salah PIN.
Jadwal jeda per percobaan gagal berturut-turut (usulan): gagal ke-1–2 tanpa jeda; ke-3 `30 dtk`; ke-4 `2 mnt`; ke-5 `10 mnt`; ke-6 `1 jam`; ke-7 dan seterusnya `4 jam`. Penghitung dan `not_before` disimpan di `PinAttemptStore` (`atago-vault-store`, `ADR-0066`) dengan MAC; anti-*rollback* jam memakai pola `last_local_occurred_at` (jeda dihitung terhadap `max(jam_sistem, jam_terlihat_terakhir)`), sehingga memundurkan jam tidak memperpendek jeda. Berhasil masuk mengatur ulang penghitung.

**D3b — Kapan masih menghapus.** Enum `PinFailurePolicy`: `BackoffOnly` (baku semua tenant) atau `WipeAfter(n)`. Tenant `VaultTierPolicy::HighValue` memakai `WipeAfter(5)` (perilaku lama dipertahankan di sana) dan **tidak** memakai Kunci Pemulihan (D3c) supaya penghapusan benar-benar permanen (*crypto-shred*). Owner boleh memilih `WipeAfter(10)` untuk tenant biasa hanya bila Kunci Pemulihan sudah terdaftar. Perangkat tingkat perangkat lunak (Windows/Linux tanpa TPM) tetap `BackoffOnly`; label "perlindungan kasual" di `vault_meta.bin` tetap.

**D3c — Kunci Pemulihan Pemilik (tenant non-`HighValue`).**
Saat *enroll* owner dibuat `recovery_secret` acak 256-bit, ditampilkan **sekali** (kode Base32 berkelompok + QR, untuk dicetak). Turunan `RK = blake3::derive_key("ATAGO_VAULT_RECOVERY_V1", recovery_secret)`. Vault menyimpan `dek_wrap_recovery = XChaCha20-Poly1305(RK, DEK)` dengan AAD mengikat `tenant_id`, `device_id`, dan versi format (pola AAD `ADR-0060`; blob baru, `VE-006`). Hapus-PIN (D3b) hanya menghapus `dek_wrap_pin`; `dek_wrap_recovery` tetap sehingga data lokal yang belum tersinkron dapat dibuka lagi lewat `vault_recover(recovery_secret, pin_baru)` yang membungkus ulang DEK dengan KEK PIN baru. Tanpa kode pemulihan, berkas tidak bisa dibuka. Kode pemulihan tidak pernah dikirim ke server dan tidak masuk log/`Blackbox`. Dependensi baru: 0 (primitif sudah dipakai di vault).

**D3d — Alarm antrean belum tersinkron.** Umur event `PENDING`/`SENT` tertua dibandingkan `OfflinePolicy.max_normal_age_micros` tenant: `>= 50%` → banner kuning ke kasir ("sambungkan internet atau sinkron LAN"); `>= 80%` → banner merah, dan notifikasi ke sesi owner bila terhubung LAN; `100%` → pesan jelas bahwa event akan masuk karantina saat tiba (tidak hilang, menunggu rilis owner). Dipetakan lewat `diagnostics.rs` (`3I-α`) sebagai status operasional `SYNC_OVERDUE` dengan satu tindakan. **Tidak pernah memblokir penjualan** (invarian `SAD §1.1`).

### D4 — Pemisahan kriptografis data pemilik di perangkat (`owner_vault.db`)

1. **Berkas kedua** `owner_vault.db` (SQLCipher, terpisah fisik; pola yang sama dengan `atago-neuro-memory`, `ADR-0172`). `DEK_owner` acak 256-bit dibungkus KEK `Argon2id(PIN pemilik, rahasia terikat perangkat)`. **Tidak ada** bungkus `DEK_owner` yang dapat dibuka dengan PIN kasir.
2. **Isi `owner_vault.db`:** `owner_snapshot_blob`, `OwnerMemoryStore` (v3, termasuk `owner_supplier_receipts`), `owner_margin_policies` (draf), `owner_audit_queue`, `OwnerReviewInbox`, memori *neuro* peran Owner. **Tetap di vault utama:** `catalog_snapshot_blob` (tanpa HPP), `local_events`, `sync_outbox`, `parked_carts`, `local_meta`.
3. **Typestate:** `Session<Owner>` hanya dapat dibangun bersama *capability* `OwnerVault` yang diperoleh dari pembukaan `owner_vault.db`; `Session<Cashier>` tidak punya jalur ke sana. Uji `compile_fail` ditambah untuk ini (di atas `R2` yang sudah ada).
4. **Kunci Owner di RAM:** `LockedKeyPage` sendiri, *idle lock* sesi Owner `2 menit` (usulan; lebih pendek dari 5 menit kasir), di-*zeroize* saat ganti peran/shift.
5. **Invarian baru:** tidak ada field biaya modal/margin dalam `local_events` maupun vault utama. Ditegakkan oleh pemindai token `R2` yang dijalankan terhadap *dump* vault utama pada uji, bukan hanya terhadap kode sumber.
6. **LAN:** tidak ada pesan yang membawa HPP ke peer berperan `Cashier` (selaras *Role-Bound*); ditambah uji.
7. **Mode pemilik-merangkap-kasir:** pemisahan tidak ada artinya bila orangnya sama. Onboarding **mewajibkan PIN pemilik berbeda dari PIN kasir** begitu aktor kasir kedua didaftarkan; pada mode satu orang tampil label "tanpa pemisahan HPP".
8. **Batas jaminan (masuk `SAD §8.2` dan §10):** melindungi dari pegawai yang memakai aplikasi biasa atau menyalin berkas. **Tidak** melindungi dari perangkat ter-*root* dengan *dump* RAM saat sesi Owner sedang terbuka, atau dari pemilik yang membocorkan PIN-nya.
9. **Migrasi:** tidak ada migrasi data lama. Pemilik proyek mengonfirmasi pada 2026-12-19 bahwa belum pernah ada perangkat yang dipakai berjualan sungguhan (**V-1 terkonfirmasi**); seluruh vault yang ada adalah data uji dan cukup dibangun ulang. Bila kelak ada vault lapangan sebelum `H3` selesai, keputusan ini dibuka kembali.
10. Irisan: `K2-δ` (turunan `ADR-0164`).

### D5 — PII di luar buku besar

1. **Prinsip:** `append_only_ledger.payload`, `ledger_entries`, `projected_events`, `sync_inbox`, arsip Parquet, dan arsip amplop WORM hanya boleh memuat `party_ref` (16 byte acak, **bukan** turunan nama/telepon). Nama, telepon, alamat, nomor identitas, dan teks bebas yang berisi identitas hidup di `tenant_party_pii`, tabel **mutabel**, `FORCE RLS`, di luar rantai hash dan tidak pernah diekspor ke WORM.
2. **Sinkronisasi:** amplop PII sendiri (`PII_UPSERT`/`PII_ERASE`), ditandatangani perangkat + aktor dengan *domain separation* `"ATAGO_PII_V1:"`, diverifikasi di `atago-server`, **bukan** melalui `admit()` dan tidak menulis ledger. Resolusi konflik LWW per field dengan HLC; `PII_ERASE` adalah *tombstone* yang menang. Kontrak byte dirinci di `docs/rfc/party-pii-sidechannel-v1.md` (Tahap 2; `VE-007`). Klien menyimpan PII di vault utama (kasir perlu melihat nama pelanggan kasbon) dan ikut terhapus saat *tombstone* tiba.
3. **Hapus data:** `PII_ERASE` mengosongkan kolom PII (`erased_at` diisi) di server dan klien. Cadangan database yang memuat `tenant_party_pii` berumur maksimal `35 hari` (usulan) sehingga hapus tuntas dalam batas itu. Buku besar tetap memuat `party_ref` + nominal sebagai catatan pembukuan; **konfirmasi hukum (kewajiban retensi pembukuan vs. UU PDP) wajib diminta ke penasihat hukum**, dokumen ini bukan nasihat hukum.
4. **Teks bebas:** inventarisasi semua field teks bebas di `body`/`body.ext.*` (misal keterangan `cash_payout`, memo `treasury_*`, draf WA). Bila berpotensi memuat identitas: dibatasi ke daftar pilihan/kode, atau dipindah ke tabel samping (D5.1).
5. **Gerbang:** pemindai "tidak ada PII/teks bebas di payload ledger" ditambahkan ke salah satu skrip gerbang yang ada (jumlah gerbang tetap `13`).
6. Irisan: `H2` (inventarisasi + RFC), `H5` (implementasi). Hasil `H2` menentukan apakah `12B-5γ` (tiket *fulfillment*, struk *picking*) membutuhkan nama pelanggan; bila ya, `H5` mendahului `12B-5γ`.

### D6 — Kelayakan arsip partisi (spesifikasi; dibangun saat `S3+` dibuka)

1. **Definisi:** partisi bulanan `P` boleh `DETACH` hanya jika untuk **setiap tenant `t` yang memiliki baris di `P`**: ada Checkpoint V6 tersegel dan terverifikasi `atago-auditor` dengan `last_server_seq_t >= max(seq_t di P)`, dan tidak ada `PENDING_CAUSAL`/karantina yang dapat dirilis dengan `occurred_at` pada rentang `P`.
2. **Segel berkala:** pekerjaan `seal_monthly` menyegel V6 untuk **semua** tenant, termasuk yang tidak aktif (checkpoint tanpa event baru), minimal sekali per bulan. Tanpa ini satu tenant tidur menahan partisi tanpa batas.
3. **Batas penahanan:** penahan sah (`PENDING_CAUSAL`, karantina) kedaluwarsa paling lama 90 hari (`QUARANTINE_TTL_DAYS`), jadi penahanan terbatas secara konstruksi. Alarm `ARCHIVE_BLOCKED` bila partisi lebih tua dari `120 hari` (usulan) belum eligible. Jalur pemulihan hanya memperbaiki penyebabnya; **tidak ada** `DELETE`/pemindahan baris dari ledger (dilarang `SAD §13`).
4. **Urutan:** `DETACH` → ekspor per tenant (`SELECT ... WHERE tenant_id = t ORDER BY seq` ke Parquet `ZSTD-9`) → verifikasi (jumlah baris + lipatan hash cocok dengan segmen MMR + *read-back* dan *checksum* di WORM) → baru `DROP`. Sebelum verifikasi selesai, `ATTACH` ulang tetap mungkin.
5. **Asumsi V-2:** `server_seq` monoton per tenant. Bila ternyata global per Cell, definisi (1) menyederhana menjadi satu perbandingan per partisi.

### D7 — Pembekuan skala dan pemicu pembukaan

Dibekukan (tidak boleh dimulai) sampai pemicunya terpenuhi dan `G-FIELD-1` lulus. Tabel lengkap di `ROADMAP §8`.

| Irisan | Pemicu pembukaan (usulan) |
|---|---|
| `K4` | `G-FIELD-1` menunjukkan pencarian katalog atau tanda tangan melewati anggaran di HP terendah, atau katalog pilot `> 20.000` SKU |
| `S1+` (segel V2) | antrean admit p95 `> 5 dtk` selama 3 hari berturut-turut, atau `> 200` tenant aktif |
| `S2+` (thread-per-core) | `S1+` selesai dan lag masih melewati batas, atau `> 1.000` tenant aktif |
| `S3+` (partisi PG18 + AIO) | tabel buku besar `> 100 GB` atau `> 200 juta` baris, atau waktu cadangan/`VACUUM` melewati jendela operasi. Spesifikasi D6 tetap berlaku. `CAS` kepala rantai dan `UUIDv7` (sudah selesai) tidak dibekukan |
| `S4+` (proyektor in-memory, arsip Parquet) | `S3+` aktif dan ada partisi eligible, atau lag proyektor `> 1 dtk` |
| `E1+` (XDP + `atago-edge`) | Web Kelas B dibuka publik, atau serangan nyata terjadi. Pilot memakai reverse proxy TLS 1.3 standar + rate limit + firewall (D8) |
| `E2` (`IBLT`) | `G-FIELD-1` menunjukkan sinkron LAN sering `> 500` selisih event atau lebih dari 1 RTT terasa |
| `E3-b` (`atago-bench` 30k–100k TPS, observabilitas besar) | setelah `S1+`/`S2+` dibuka. **`E3-a` (injeksi kekacauan di `atago-sim`) tidak dibekukan** karena menyangkut kebenaran, bukan skala |
| `13C` | data pilot menunjukkan Cloud VLM terhalang biaya/privasi pada `>= 3` tenant |
| `F1`–`F4` | surat minat tertulis dari pihak luar yang relevan (bank, distributor, atau `>= 3` warung). Catatan: `F2` tidak dapat mendeteksi penjualan di luar buku sehingga nilainya bagi bank rendah; `F1` ultrasonik dicoret kecuali ada kebutuhan terukur karena BLE/Wi-Fi Direct/QR sudah cukup |

Tingkat SLO menggantikan satu angka tunggal (usulan): **T0 pilot** (`<= 50` tenant, p95 lag *ingest→applied* `<= 5 dtk`), **T1** (`<= 500` tenant), **T2** (angka `ADR-0171` saat ini, aspirasi).

### D8 — Audit independen terbatas & Profil Operasi Pilot (POP)

1. **Audit kripto terbatas (`A-1`) sebelum pilot memakai uang sungguhan**, oleh peninjau manusia independen. Lingkup: `SAD §4` (kontrak byte), `admit()` `#1`–`#15`, ekstensi C `atago_ed25519`, pembungkusan DEK/KEK vault dan kebijakan PIN (D3), konfigurasi *hybrid* `X25519MLKEM768`, serta *provenance* dependensi kripto. Pemeriksaan oleh model AI lain atau sesi AI lain **tidak dihitung** independen. Siklus 4 tahap `CLAUDE.md` tetap berjalan sebagai kontrol mutu, bukan sebagai audit.
2. **Tabel *provenance* dependensi** (`docs/security/crypto-provenance.md`): crate, versi terkunci, status audit publik, kebijakan *pin*; khususnya implementasi ML-DSA-65 (`ADR-0093`), Ed25519, ML-KEM, `rustls`, `argon2`, AEAD, `rkyv`, dan *build* SQLCipher. Implementasi buatan sendiri ditandai risiko tertinggi.
3. **POP:** 1 VM (usulan `>= 4 vCPU / 8 GB`): PG18, `atago-server`, `atago-admit`, `atago-projector`, OpenBao satu node, reverse proxy TLS 1.3 standar dengan rate limit, port *origin* tertutup. Tanpa `XDP`/`Pingora`/Cell Sharding/MinIO.
4. **Wajib di POP:** (i) cadangan PG dengan arsip WAL dan **latihan pemulihan terjadwal bulanan**; (ii) cadangan kunci OpenBao (pembagian Shamir dipegang pemilik secara luring) dan latihan pemulihan, karena hilangnya kunci segel berarti sistem tidak bisa menyegel; (iii) **`atago-auditor` dijalankan di mesin terpisah** (saksi luar, `SAD §8.3` mengakui auditor tak berguna tanpa saksi luar) dengan ringkasan checkpoint disimpan di luar server; (iv) *runbook* satu halaman untuk 5 insiden: KMS mati, PG penuh, kunci hilang, perangkat dicuri, tenant minta hapus data.

### D9 — Sinkronisasi dokumen (`SAD` v0.5.1)

Vektor Emas: event `001`–`004`, blob vault `005`. Kalimat `§3` StrictLww vs OfflinePos diperjelas. Status `12B-5β` selesai (`§11.1`, `§14`). Arti "terkunci": **beku** = `SAD §4`, `admit()`, enum, Vektor Emas (ubah hanya lewat versi SAD baru + vektor); **terkunci dengan errata aditif** = kontrak modul `12B-0 v5` (errata `E-nnn` boleh bertambah lewat prosedur yang ada, tidak boleh mengubah byte beku).

---

## 3. Irisan implementasi dan urutan

Urutan: **`H0` → `H1` → `H2` → `H3` → `H4` → `H5` → `12B-5γ` → `12B-5δ`**, dengan `H6`/`H7` paralel (dokumen) dan `H8` sebelum `12B-5δ` ditutup. Setiap irisan mengikuti siklus 4 tahap dan `./scripts/gates.sh` `13/13`.

| Irisan | Isi | Bukti penerimaan (uji mesin) |
|---|---|---|
| `H0` | Sinkron dokumen (D9): `SAD` v0.5.1, `ROADMAP` | selesai bersama ADR ini (hanya dokumen) |
| `H1` | D3a+D3b: jeda bertahap, `PinFailurePolicy` | uji deterministik jam palsu: jeda sesuai jadwal; memundurkan jam tidak memperpendek jeda; `BackoffOnly` tidak pernah menghapus; `HighValue` hapus di percobaan ke-5; Vektor Emas `005` tidak berubah |
| `H2` | D5.1/D5.4: inventaris PII + teks bebas semua tipe event; RFC `party-pii-sidechannel-v1`; pemindai | tabel inventaris lengkap untuk seluruh `type_registry_*`; pemindai gagal bila field PII/teks bebas masuk payload |
| `H3` | D4: `owner_vault.db` + `K2-δ` | kasir tidak bisa membuka `owner_vault.db`; *dump* vault utama bebas token `R2`; `compile_fail` `Session<Owner>` tanpa `OwnerVault`; uji LAN: HPP tak pernah ke peer `Cashier` |
| `H4` | D3c+D3d: Kunci Pemulihan (`VE-006`) + `SYNC_OVERDUE` | pulihkan vault setelah hapus-PIN memakai kode; kode salah gagal; tenant `HighValue` tidak memiliki bungkus pemulihan; banner pada ambang 50/80/100% tanpa memblokir penjualan |
| `H5` | D5.2/D5.3: tabel samping PII, `PII_UPSERT`/`PII_ERASE` (`VE-007`) | PG18 E2E: hapus data menghapus kolom di server dan klien; payload ledger tanpa PII; WORM tanpa PII |
| `H6` | D6: addendum spesifikasi ke `ADR-0171` | dokumen saja sampai `S3+` dibuka |
| `H7` | D8: paket audit `A-1`, tabel *provenance*, POP + *runbook* | dokumen; audit dijadwalkan |
| `H8` | D1 + audit `[K]/[T]`: `G-FIELD-1`, `G-FIELD-2` | laporan lapangan + log; matriks `[K]/[T]` lengkap |

---

## 4. Yang harus diverifikasi di kode/ADR sebelum Tahap 2

| Kode | Asumsi atau pertanyaan | Berkas yang dibutuhkan |
|---|---|---|
| V-1 | Tidak ada vault lapangan; pilot belum berjalan | **Terkonfirmasi pemilik 2026-12-19** |
| V-2 | `server_seq` per tenant atau global per Cell | `ADR-0171`, `docs/rfc/exoskeleton-extreme-and-frontier-v1.md`, skema migrasi `0019`/`0047` |
| V-3 | Di mana `owner_snapshot_blob` dan `OwnerMemoryStore` kini disimpan dan dengan kunci apa | `ADR-0164`, skema SQL `atago-vault-sql`, `ADR-0172`/`0173` |
| V-4 | Kebijakan PIN sekarang dan bentuk blob DEK/AAD | `ADR-0060`, `ADR-0065`, `ADR-0066` |
| V-5 | Apakah ada field nama/telepon/teks bebas di payload event | daftar tipe event dan field `body` (`type_registry_*`, RFC `12B-0 v5`) |
| V-6 | Asal implementasi ML-DSA-65 | `ADR-0093`, `Cargo.lock` |
| V-7 | Apakah `sale`/`sale_authorized` di klien membawa nilai biaya | kontrak `sale` schema 2 (`ADR-0159`) |

---

## 5. Risiko sisa dan non-tujuan

- `D3c` menambah satu rahasia yang harus dijaga pemilik (kode pemulihan). Kode hilang = data belum tersinkron hilang (sama seperti sekarang, tetapi sekarang tidak ada opsi sama sekali).
- `D4` tidak menyelesaikan serangan perangkat ter-*root* saat sesi Owner terbuka; ini dinyatakan, bukan disembunyikan.
- `D5` bergantung pada nasihat hukum yang belum ada; keputusan retensi pembukuan bukan keputusan teknis.
- Semua angka usulan di dokumen ini perlu divalidasi oleh `G-FIELD`.
- Tidak termasuk: perubahan byte beku, perubahan `admit()`, perubahan model ancaman terhadap superuser PostgreSQL.
