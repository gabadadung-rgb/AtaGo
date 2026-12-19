# ADR-0176: Penguatan Desain — Kebijakan PIN & Pemulihan, Pemisahan Data Pemilik, PII di Luar Buku Besar, Kelayakan Arsip, Gerbang Bukti Lapangan, & Pembekuan Skala (Rev. 2)

**Status:** Diusulkan (Rev. 2 — menutup temuan audit desain `D-01`–`D-07` & sinkronisasi lintas dokumen). Tahap 1 siklus `CLAUDE.md` (*Plan Only*): dokumen ini tidak memuat kode. Berlaku setelah diratifikasi pemilik proyek.
**Tanggal:** 2026-12-19
**Menyentuh:** `SAD` §0.00, §2.1, §3, §6.1, §7.5, §8.2, §8.4 (baru), §10, §11, §11.1, §12, §13, §14; `ROADMAP` §1, §2.3 (baru), §3 (`12B-5γ`), §4, §5, §6, §7, §8 (baru); `CLAUDE.md` (sinkron penuh v0.5.1).
**Tidak menyentuh (tetap beku):** kontrak byte `SAD §4`, `atago_core::admit()` urutan `#1`–`#15`, enum `Decision`/`RejectCode`, Vektor Emas `001`–`005`, tanda tangan *approver* `"ATAGO_APPROVE_V1:"`.
**Menambah secara aditif:** format `VaultKeyringV2` (format V1 & `VE-005` tetap utuh) serta dua blob/amplop baru yang masing-masing butuh Vektor Emas baru (`VE-006` blob pemulihan DEK, `VE-007` amplop PII; nomor sementara). Tidak satu pun mengubah byte yang sudah ada.

Angka bertanda **(usulan)** adalah titik awal yang masuk akal, bukan hasil pengukuran. Pemilik proyek mengonfirmasi atau mengubahnya saat meratifikasi.

---

## 1. Konteks: temuan evaluasi → keputusan

| # | Temuan (evaluasi 2026-12-19 + audit desain Rev. 2) | Keputusan |
|---|---|---|
| T1 | Fondasi terus ditinggikan tanpa bukti di perangkat nyata; uji TPM/Keystore/Secure Enclave ditaruh sebagai "utang yang tidak menghalangi" | **D1** Gerbang Bukti Lapangan `G-FIELD` (`G-FIELD-0`, `G-FIELD-1`, `G-FIELD-2`) |
| T2 | Tanda `[x]` mencampur "kontrak lulus" dengan "bisa dipakai"; `12B-5β` dan `12B-4` belum tersambung ke aplikasi/vendor | **D2** Status dua tingkat `[K]`/`[T]` |
| T3 | 5 PIN salah menghapus kunci; model DEK tunggal bentrok dengan multi-aktor; *forward clock jump* menembus backoff berbasis *wall-clock*; semantik Kunci Pemulihan & alarm `StrictLww` rancu | **D3** `VaultKeyringV2` multi-slot, backoff jam monotonik OS, Kunci Pemulihan (`ResetPinAndContinue`/`RecoveryDrainOnly`), & `SYNC_OVERDUE` per `TimePolicy` |
| T4 | Zero-HPP di HP hanya dipisah tipe kompiler; memindahkan `OwnerReviewInbox` ke `owner_vault.db` memutus jalur tulis atomik Kasir (`Patch A2`) dan menabrak isolasi proses `:neuro` | **D4** `owner_vault.db` terpisah + `review_inbox_triggers` (non-HPP di `vault.db`) + `owner_neuro_memory.db` terpisah ber-`DEK_neuro_owner` eksklusif host |
| T5 | Buku besar & WORM berbenturan dengan hak hapus UU PDP; verifikasi PII di `atago-server` melanggar prinsip `atago-core`; `PII_ERASE` tanpa pagar membuka fraud piutang & putus di LAN offline | **D5** PII di luar buku besar (`party_ref` + `tenant_party_pii`), verifikator murni `atago_core::pii_envelope`, `pii_erase` eksklusif Owner + *legal hold* `ar_open_invoices`, replikasi `LanPiiSyncBatch` |
| T6 | Syarat `DETACH` partisi bulanan bergantung checkpoint per tenant, dan pelepasan partisi >1 tahun memutus `sale_reversal`/`sales_return` bila tak ada batas umur | **D6** Aturan kelayakan arsip + segel berkala + `MAX_REVERSAL_AND_RETURN_WINDOW_DAYS = 180` (`180 + 90 < 365`) + retensi `ledger_event_keys` |
| T7 | Target 30–100 ribu TPS/node, XDP, swarm LLM, ZK, akustik jauh di atas kebutuhan warung | **D7** Pembekuan skala dengan pemicu terukur |
| T8 | Kode ditulis/diperiksa AI; beban operasional besar; konflik `SPKI Pinning` Klien Kelas A vs reverse proxy ACME pada pilot | **D8** Audit kripto terbatas `A-1`, Profil Operasi Pilot (POP), listener terpisah Private CA `OpenBao` (2 pin Intermediate CA) + `ATAGO_PIN_BUNDLE_V1:` |
| T9 | Dokumen tidak sinkron (`CLAUDE.md` masih v0.5.0, header/`ADR 003`/`§6.1`/`§14` di SAD, prasyarat `H4` di `12B-5γ`) | **D9** Sinkronisasi penuh 4 berkas (`ADR-0176` Rev. 2, `SAD` v0.5.1, `ROADMAP`, `CLAUDE.md`) |

Koreksi atas evaluasi awal: kalimat `SAD §3` "timestamp masa lalu `> 15 menit` masuk `QUARANTINE`" berlaku untuk tipe `StrictLww` (mutasi katalog/harga eksisting) saja. Penjualan (`OfflinePos`) dan pembuatan *Quick SKU* baru yang *create-only* (`quick_sku_create`, ID unik `QSKU-<8hex>`) memakai `OfflinePolicy.max_normal_age_micros` (`15 menit`..`7 hari`, baku `24 jam`; `SAD §5 #14c`). Akibat penting: jendela offline efektif untuk penjualan adalah **maksimal 7 hari, baku 24 jam**, bukan "berminggu-minggu". Perangkat yang offline lebih lama tidak kehilangan event, tetapi seluruhnya masuk karantina menunggu rilis owner. Karena itu D3d mengikat peringatan dini `SYNC_OVERDUE` ke rasio terketat terhadap jendela masing-masing `TimePolicy`.

---

## 2. Keputusan

### D1 — Gerbang Bukti Lapangan (`G-FIELD`)

1. **Aturan:** tidak ada irisan baru dari §4 (eksoskeleton server/edge), `13C`, atau Fase 14 yang boleh dimulai, dan tidak ada pilot dengan uang sungguhan, sebelum `G-FIELD-1` lulus. `12B-5δ` tidak boleh diratifikasi sebelum `G-FIELD-1` dijalankan. Pilot langsung (*live*) tidak boleh sebelum `G-FIELD-2` lulus.
2. **`G-FIELD-0` (uji asap fisik dini, disarankan sebelum `12B-5γ`):** validasi cepat pada minimal 1 HP Android fisik (Keystore + `elapsedRealtime()` backoff + `owner_vault.db`) dan 2 perangkat LAN Wi-Fi (`12A` mTLS + `LanPiiSyncBatch`) untuk menghindari kejutan OS/keystore sebelum wiring penuh `12B-5γ`.
3. **`G-FIELD-1` (perangkat penuh):** laporan di `docs/field/G-FIELD-1-<tanggal>.md` dengan log mentah terlampir. Perangkat minimum (usulan): 3 HP Android (RAM 2 GB, 3 GB, 4 GB; salah satunya tanpa `StrongBox`), 1 iPhone seri lama, 1 PC Windows 11 ber-TPM 2.0, dan 1 mesin Linux ber-TPM 2.0 bila Linux dipakai kasir.
4. **Daftar verifikasi perangkat keras (`HV`)**, memindahkan `ROADMAP §7` butir 1 menjadi wajib: `HV-1` Linux TPM (`/dev/tpmrm0`), `HV-2` Windows CNG, `HV-3` Android Keystore (`StrongBox` dan jalur `TEE`), `HV-4` iOS Secure Enclave, `HV-5` sinkronisasi LAN `12A` pada 3 perangkat dan 1 *access point* murah (termasuk pengaturan *client isolation* aktif).
5. **Anggaran ukur (usulan)**, dihitung di HP kelas terendah: *cold start* sampai layar kasir `<= 4 dtk`; jalur kritis checkout **tanpa panggilan jaringan** (arti "0 ms" di `SAD §1.1`) dengan latensi lokal sampai struk `<= 300 ms` p95 termasuk dua tanda tangan (Ed25519 + ML-DSA-65); pencarian katalog 20.000 SKU `<= 100 ms` p95; buka kunci Argon2id `<= 1,5 dtk`; puncak memori proses `<= 200 MB`; ukuran vault setelah simulasi 30 hari penjualan dicatat (tanpa batas awal).
6. **Uji sengaja merusak** (wajib dicatat hasilnya): matikan proses saat checkout; baterai habis saat tulis; ubah jam sistem maju (+5 jam) dan mundur serta *reboot* saat backoff PIN aktif; PIN salah berulang (D3); pulihkan vault (`ResetPinAndContinue` & `RecoveryDrainOnly`) dan pulihkan ke HP baru (*Phone Rescue* `P6`); cabut Wi-Fi saat sinkron LAN.
7. **`G-FIELD-2` (warung):** 14 hari mode bayangan di satu warung, sistem dijalankan paralel dengan pencatatan lama; selisih harian dicatat dan semua selisih punya penjelasan.
8. Catatan jujur: pekerjaan ini membutuhkan perangkat dan manusia; tidak bisa diselesaikan oleh gerbang mesin. Hasil `G-FIELD` boleh membuka kembali keputusan D3, D4, dan D7.

### D2 — Status dua tingkat

`[K]` **Kontrak lulus:** tipe/kontrak, proyektor, dan uji murni lulus `./scripts/gates.sh`.
`[T]` **Terpakai end-to-end:** memenuhi **semuanya**: (a) dapat dipicu lewat *Intent* publik `atago-client-engine` dan tercermin di `atago-ffi`/`atago-agent`; (b) ada uji E2E dengan SQLCipher nyata, `admit()` profil `Production`, dan PG18 tanpa *mock* pada jalur itu; (c) ada skenario `atago-sim` yang memanggil lewat jalur yang sama dengan UI.

`ROADMAP` memakai tanda `[K]`/`[T]` mulai v0.5.1. Butir lama dianggap `[K]` sampai diaudit (irisan `H8`). Matriks awal: `12B-4` = `[K]` (adaptor vendor `E-257` belum ada); `12B-5β` = `[K]` (wiring ke `engine_core`/LAN/FFI/agent ada di `12B-5γ`). Sebuah fase baru boleh ditutup di `ROADMAP` hanya bila status `[T]`, kecuali dinyatakan eksplisit sebagai pondasi tanpa fitur pengguna.

### D3 — `VaultKeyringV2`, Kebijakan PIN Jam Monotonik, Kunci Pemulihan Pemilik, & `SYNC_OVERDUE`

**D3a — Kontrak `VaultKeyringV2` (Multi-Aktor) & Jeda Bertahap Jam Monotonik.**
- **Kontrak `VaultKeyringV2` (dikunci sebelum `H1`, aditif atas V1/`VE-005`):** Format V1 dan Vektor Emas `005` tetap utuh. Berkas keyring baru (`format_version = 2`, MAC `blake3::derive_key("ATAGO_KEYRING_MAC_V2:", device_bound_secret)`, tulis atomik *write-temp-fsync-rename*) menyimpan daftar `KeySlot` per `actor_id` dengan `(actor_id: [u8; 16], role_class: Cashier | Owner, slot_status: Active | Revoked, salt: [u8; 16], argon2_params, nonce: [u8; 24], wrapped_bundle: Vec<u8>)`.
- **Derivasi KEK & ikatan perangkat keras wajib pada kedua peran:** `KEK_actor = Argon2id(password = PIN_actor, secret = device_bound_secret, salt = slot.salt, params)` (Hardware `19 MiB t=2 p=1`; Software fallback non-`HighValue` `64 MiB t=3 p=4`, anti-*downgrade*). Enkripsi memakai `XChaCha20-Poly1305` dengan AAD `"ATAGO_KEYSLOT_V2:" || tenant_id(16) || device_id(16) || actor_id(16) || role_class(1) || format_version(2)`.
  - *Plaintext* slot `Cashier`: `DEK_main(32) || actor_ed25519_seed(32)` (tidak pernah memuat `DEK_owner`).
  - *Plaintext* slot `Owner`: `DEK_main(32) || actor_ed25519_seed(32) || DEK_owner(32)`.
- **Penegakan PIN berbeda & pencabutan slot lokal:** Saat `Session<Owner>` mendaftarkan `KeySlot` Kasir pada perangkat yang sama, mesin menguji percobaan *unwrap* `KeySlot` Owner dengan kandidat PIN Kasir secara *in-memory* (segera di-*zeroize*); jika berhasil, pendaftaran ditolak (`CashierPinMustDifferFromOwner`). `Session<Owner>` dapat mencabut `KeySlot` kasir yang berhenti dari `VaultKeyringV2` secara lokal tanpa menghapus `vault.db` atau kehilangan `local_events` tertunda.
- **Jadwal jeda & cakupan penghitung (`PinAttemptStore` v2):** Menghapus bungkus DEK tidak melindungi dari penyalinan berkas, jadi jeda bertahap menggantikan hapus-setelah-5 sebagai baku. Jadwal (usulan): gagal ke-1–2 `0`; ke-3 `30 dtk`; ke-4 `2 mnt`; ke-5 `10 mnt`; ke-6 `1 jam`; ke-7+ `4 jam`. Pada tenant non-`HighValue`, penghitung berlaku **per `actor_id`** (kasir salah PIN tidak mengunci Owner) ditambah **pagar anti-*spray* perangkat** (`MAX_DEVICE_CONSECUTIVE_PIN_FAILURES = 15` gagal lintas slot tanpa sukses memicu jeda global `5 mnt`..`4 jam`). Berhasil masuk mengatur ulang penghitung aktor dan counter *spray*.
- **Anti-*Forward Clock Jump* & Deteksi *Reboot*:** Durasi tunggu **dilarang** dihitung dari selisih *wall-clock* OS (agar memajukan jam +5 jam tidak menembus jeda). Klien memakai `MonotonicClockPort` (`CLOCK_BOOTTIME` Linux, `SystemClock.elapsedRealtime()` Android, `CLOCK_UPTIME_RAW` + `KERN_BOOTTIME` iOS, `GetTickCount64()` Windows) beserta `boot_instance_id: [u8; 16]`. `pin_state.bin` (MAC `blake3::derive_key("ATAGO_PIN_STATE_V2:", device_bound_secret)`) menyimpan `failed_count`, `backoff_duration_ms`, `locked_boot_id`, `lock_started_mono_ms`, dan `last_seen_mono_ms`. Jeda selesai hanya bila `current_boot_id == locked_boot_id`, `current_mono_ms >= last_seen_mono_ms`, dan selisih monotonik `>= backoff_duration_ms`. Jika perangkat di-*reboot* saat jeda aktif, durasi tunggu diulang penuh dari `0` pada `boot_id` baru (kecuali dipersingkat oleh `server_now_micros` TLS 1.3 terjangkar). Jika `VaultKeyringV2` ada tetapi `pin_state.bin` hilang/rusak MAC-nya: **fail-closed** (jeda maksimum `4 jam` pada non-`HighValue`; picu wipe pada `HighValue`).

**D3b — Kapan masih menghapus.** Enum `PinFailurePolicy`: `BackoffOnly` (baku semua tenant) atau `WipeAfter(n)`. Tenant `VaultTierPolicy::HighValue` memakai `WipeAfter(5)` **global per perangkat** (5 gagal beruntun lintas slot memusnahkan seluruh `KeySlot` dan `MldsaSeedBlob` secara permanen) dan **dilarang** memakai Kunci Pemulihan (D3c). Owner non-`HighValue` boleh memilih `WipeAfter(10)` hanya bila Kunci Pemulihan sudah terdaftar. Perangkat tingkat perangkat lunak (Windows/Linux tanpa TPM) tetap `BackoffOnly`; label "perlindungan kasual" di `vault_meta.bin` tetap.

**D3c — Kunci Pemulihan Pemilik (tenant non-`HighValue`, `VE-006`).**
- Saat *enroll* Owner dibuat `recovery_secret` acak 256-bit CSPRNG, ditampilkan **sekali** (Base32 berkelompok ber-*checksum* + QR, untuk dicetak). Turunan `RK = blake3::derive_key("ATAGO_VAULT_RECOVERY_V1", recovery_secret)`.
- `VaultKeyringV2` menyimpan `dek_wrap_recovery = XChaCha20-Poly1305(RK, DEK_main || DEK_owner)` dengan AAD `"ATAGO_RECOVERY_WRAP_V1:" || tenant_id(16) || device_id(16) || format_version(2)` (blob baru, `VE-006`). Sengaja tidak diikat ke `device_bound_secret` karena `recovery_secret` sudah berentropi penuh 256-bit, sehingga tetap bisa memulihkan data bila keystore OS ter-reset sementara berkas DB utuh.
- **Batas jujur:** memulihkan data lokal pada **perangkat yang sama** dan **bukan** cadangan cloud untuk HP hilang/rusak fisik (penggantian HP rusak memakai `90-Second Phone Rescue` `P6`).
- **Dua mode pemulihan:**
  1. **`ResetPinAndContinue`** (lupa PIN tanpa wipe; `MldsaSeedBlob` masih utuh): membuka `DEK_main` + `DEK_owner`, membuat ulang `KeySlot` Owner dengan PIN baru, mereset `PinAttemptStore`, dan melanjutkan operasi normal. (Jika hanya Kasir yang lupa PIN, `Session<Owner>` cukup mereset `KeySlot` Kasir tanpa `recovery_secret`.)
  2. **`RecoveryDrainOnly`** (pasca-`WipeAfter(10)` di mana seluruh `KeySlot`, `MldsaSeedBlob`, `parked_carts`, dan `tender_sagas` telah di-shred, tetapi `vault.db`, `owner_vault.db`, dan `dek_wrap_recovery` dipertahankan terkunci): klien hanya membaca dan mengirim `local_events` tertunda ke server/LAN, **dilarang** menandatangani event baru, dan mewajibkan *re-enroll* perangkat baru setelah `sync_outbox` mencapai `0 PENDING/SENT`.
- Kode pemulihan tidak pernah dikirim ke server dan tidak masuk log/`Blackbox`. Dependensi baru: `0`.

**D3d — Klasifikasi `Quick SKU` & Alarm `SYNC_OVERDUE` Per `TimePolicy`.**
- `quick_sku_create` (`12B-5α`) bersifat *create-only* dengan ID unik `QSKU-<8hex>` (tidak menimpa harga/atribut SKU eksisting), sehingga diklasifikasikan sebagai **`TimePolicy::OfflinePos`** (mengikuti `OfflinePolicy.max_normal_age_micros`, baku `24 jam`). Mutasi katalog/harga eksisting tetap **`TimePolicy::StrictLww`** (`15 menit`). Bila penjualan merujuk SKU yang definisinya tertahan di `QUARANTINE`, proyektor tetap menerapkan penjualan dengan `needs_review = true` (Opsi A).
- Alarm `SYNC_OVERDUE` menghitung rasio maksimum per kebijakan tipe melintasi seluruh antrean `PENDING`/`SENT`: `max((now_us - occurred_at) / window_us(time_policy))` (`StrictLww = 15 menit`, `OfflinePos = OfflinePolicy.max_normal_age_micros`): `>= 50%` → banner kuning ("sambungkan internet atau sinkron LAN"); `>= 80%` → banner merah + notifikasi sesi Owner via LAN; `>= 100%` → pesan jelas bahwa event akan masuk karantina saat tiba (tidak hilang, menunggu rilis Owner). Dipetakan lewat `diagnostics.rs` (`3I-α`) dan **tidak pernah memblokir penjualan** (`SAD §1.1`).

### D4 — Pemisahan kriptografis data pemilik (`owner_vault.db`) & batas `:neuro`

1. **Tiga batas berkas SQLCipher di perangkat Kelas A:**
   - **`vault.db` (`DEK_main`):** `catalog_snapshot_blob` (bebas HPP), `local_events`, `sync_outbox`, `parked_carts`, `local_meta`, **`review_inbox_triggers`** (pemicu tinjauan non-HPP), dan **`local_party_pii`** (cache PII mutabel).
   - **`owner_vault.db` (`DEK_owner`):** `owner_snapshot_blob`, `owner_margin_policies`, `owner_audit_queue`, dan **`owner_review_resolutions`** (status tinjauan & anotasi HPP/margin). `DEK_owner` hanya dibungkus di `KeySlot` Owner dalam `VaultKeyringV2` (mengikat `PIN_owner` + `device_bound_secret`); PIN kasir tidak dapat membukanya.
   - **`owner_neuro_memory.db` (`DEK_neuro_owner`):** tetap berkas SQLCipher terpisah milik `OwnerMemoryStore` (alias episodik Owner, *Deferred Encrypted VLM Inbox*, `owner_supplier_receipts`). Kunci diturunkan di host `atago-client-engine` via `DEK_neuro_owner = blake3::derive_key("ATAGO_NEURO_OWNER_DB_V1:", DEK_owner || device_id)` hanya saat `Session<Owner>` memegang *capability* `OwnerVault`. Proses OS terisolasi `:neuro` **dilarang** menerima `DEK_owner`, `DEK_neuro_owner`, atau membuka berkas DB langsung; `:neuro` hanya menerima *snapshot* baca-saja `OwnerContextView` (`ZeroizeOnDrop` + `epoch_session_gen`) via IPC.
2. **Keutuhan jalur tulis atomik Kasir (`Patch A2`):** Pemicu operasional non-HPP dari `Session<Cashier>` (`create_quick_sku()`, `oversell`, `over_collected = true` di `12B-5γ`) ditulis atomik 1 transaksi `BEGIN IMMEDIATE` ke `review_inbox_triggers` di `vault.db` (bebas 100% dari token `R2`). Saat `Session<Owner>` terbuka, `atago-client-engine` menggabungkan `review_inbox_triggers` + `owner_review_resolutions` + `owner_snapshot_blob` secara idempoten di memori.
3. **Typestate & RAM:** `Session<Owner>` hanya dapat dibangun bersama *capability* `OwnerVault` (`compile_fail` doctest wajib). Kunci Owner memakai `LockedKeyPage` terpisah dengan *idle lock* `2 menit` (usulan), di-*zeroize* saat ganti peran/shift.
4. **Invarian `R2` & LAN:** Tidak ada field biaya modal/margin di `local_events` atau `vault.db` (ditegakkan pemindai token `R2` terhadap *dump* `vault.db` pada uji). Tidak ada pesan LAN membawa HPP ke peer `Cashier`.
5. **Mode pemilik tunggal:** Bila belum ada slot Kasir, UI menampilkan label `"Mode Pemilik Tunggal (Tanpa Pemisahan PIN)"`; saat Kasir pertama didaftarkan, PIN berbeda wajib ditegakkan (`D3a`).
6. **Batas jaminan (`SAD §8.2`, §10):** Melindungi dari pegawai yang memakai aplikasi biasa atau menyalin berkas. **Tidak** melindungi dari perangkat ter-*root* dengan *dump* RAM saat sesi Owner terbuka, atau dari pemilik yang membocorkan PIN-nya.
7. **Migrasi:** Tidak ada migrasi data lama (**V-1 terkonfirmasi** 2026-12-19: belum ada vault lapangan). Irisan: `K2-δ` (turunan `ADR-0164`).

### D5 — PII di luar buku besar

1. **Prinsip:** `append_only_ledger.payload`, `ledger_entries`, `projected_events`, `sync_inbox`, arsip Parquet, dan arsip amplop WORM hanya boleh memuat `party_ref` (16 byte acak, **bukan** turunan nama/telepon). Nama, telepon, alamat, nomor identitas, dan teks bebas yang berisi identitas hidup di `tenant_party_pii`, tabel **mutabel**, `FORCE RLS`, di luar rantai hash dan tidak pernah diekspor ke WORM.
2. **Verifikator Murni di `atago-core` & Otorisasi:** Amplop PII (`PII_UPSERT`/`PII_ERASE`, domain separation `"ATAGO_PII_V1:"`, CBOR deterministik, tidak melewati `admit()`, kontrak byte di `docs/rfc/party-pii-sidechannel-v1.md`, `VE-007`) wajib diverifikasi oleh modul murni **`atago_core::pii_envelope`** (bebas SQL/jaringan, waktu via argumen `clock_now`) — dipanggil oleh `atago-server` maupun peer LAN `12A`, bukan ditulis ulang di *handler* HTTP. Verifikasi mencakup Ed25519 perangkat + aktor (`verify_strict`), status perangkat `ACTIVE` (tolak `REVOKED`/`STALE`), dan sertifikat kapabilitas Owner yang sah dan belum dicabut.
   - `PII_UPSERT` mewajibkan kapabilitas `pii_upsert`.
   - `PII_ERASE` mewajibkan kapabilitas **`pii_erase` eksklusif Owner** (dilarang diberikan ke Kasir).
3. **Hapus data & *Legal Hold* Piutang Aktif (`3F`):** Di sisi server, `PII_ERASE` ditolak dengan `PII_ERASE_BLOCKED_ACTIVE_AR` selama `party_ref` masih memiliki faktur terbuka di `ar_open_invoices` (`open_balance_minor > 0`), sampai piutang dilunasi atau dihapusbukukan (`ar_ap_adjustment`). `PII_ERASE` adalah *tombstone* LWW permanen yang mengosongkan kolom PII (`erased_at` diisi) di `tenant_party_pii` dan `local_party_pii` klien; `PII_UPSERT` berikutnya atas `party_ref` yang sama ditolak, sehingga pelanggan yang kembali wajib diberi `party_ref` 16-byte acak baru. Cadangan database yang memuat `tenant_party_pii` berumur maksimal `35 hari` (usulan). **Konfirmasi hukum (retensi pembukuan + *legal hold* piutang vs. UU PDP) wajib diminta ke penasihat hukum.**
4. **Replikasi Offline LAN P2P (`12A`):** Amplop `PII_UPSERT`/`PII_ERASE` direplikasi antar-perangkat toko saat offline melalui pesan terpisah `LanPiiSyncBatch` di atas kanal `mTLS 1.3 + X25519MLKEM768` (terpisah dari `LanEnvelopeBatch` ledger agar tidak pernah masuk `local_events`/WORM). Peer penerima memverifikasi lewat `atago_core::pii_envelope::verify()` sebelum memperbarui `local_party_pii`.
5. **Teks bebas & gerbang:** Inventarisasi seluruh field teks bebas di `body`/`body.ext.*` (`H2`); batasi ke daftar pilihan/kode atau pindah ke tabel samping. Tambahkan pemindai "tanpa PII/teks bebas di payload ledger" ke skrip gerbang yang ada (jumlah gerbang tetap `13`).
6. Irisan: `H2` (inventarisasi + RFC), `H5` (implementasi). Hasil `H2` menentukan apakah `H5` wajib mendahului `12B-5γ`.

### D6 — Kelayakan arsip partisi & batas umur reversal (spesifikasi; dibangun saat `S3+` dibuka)

1. **Batas umur reversal/retur:** Tetapkan konstanta normatif **`MAX_REVERSAL_AND_RETURN_WINDOW_DAYS = 180`** dengan invarian keras `MAX_REVERSAL_AND_RETURN_WINDOW_DAYS (180) + QUARANTINE_TTL_DAYS (90) < ARCHIVE_MIN_AGE_DAYS (365)`. `sale_reversal` dan `sales_return` hanya diizinkan atas transaksi induk berumur `<= 180 hari`; koreksi atas transaksi lebih tua wajib memakai penyesuaian maju (*forward adjustment*) tanpa menyentuh partisi dingin.
2. **Definisi kelayakan `DETACH`:** Partisi bulanan `P` (`applied_at`) boleh `DETACH` hanya bila: (a) akhir bulan `P` berumur `>= 365 hari`; (b) untuk **setiap tenant `t` yang memiliki baris di `P`**, ada Checkpoint V6 tersegel & terverifikasi `atago-auditor` dengan `last_server_seq_t >= max(seq_t di P)`; dan (c) tidak ada baris aktif di `pending_causal_events` atau `quarantined_deltas` (`<= 90 hari`) yang **merujuk induk (`reversal_of` / `original_sale_event_id`) di dalam `P`**. Tabel non-partisi `ledger_event_keys` tetap mempertahankan `event_id` agar `ALREADY_APPLIED` terjaga pasca-`DETACH`.
3. **Segel berkala & batas penahanan:** Pekerjaan `seal_monthly` menyegel V6 untuk **semua** tenant (termasuk tidak aktif) minimal sebulan sekali. Alarm `ARCHIVE_BLOCKED` menyala bila partisi `> 120 hari` pasca-jatuh-tempo belum eligible. Tidak ada `DELETE` atau pemindahan baris ledger (`SAD §13`).
4. **Urutan:** `DETACH` → ekspor per tenant (`SELECT ... WHERE tenant_id = t ORDER BY seq` ke Parquet `ZSTD-9`) → verifikasi (jumlah baris + lipatan hash terhadap MMR + *read-back* WORM) → `DROP`. Sebelum verifikasi selesai, `ATTACH` ulang tetap mungkin.
5. **Asumsi V-2:** `server_seq` monoton per tenant (diverifikasi sebelum `S3+`).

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
| `F1`–`F4` | surat minat tertulis dari pihak luar yang relevan (bank, distributor, atau `>= 3` warung). Catatan: `F2` tidak dapat mendeteksi penjualan di luar buku sehingga nilainya bagi bank rendah; `F1` ultrasonik dicoret kecuali ada kebutuhan terukur |

Tingkat SLO menggantikan satu angka tunggal (usulan): **T0 pilot** (`<= 50` tenant, p95 lag *ingest→applied* `<= 5 dtk`), **T1** (`<= 500` tenant), **T2** (angka `ADR-0171` saat ini, aspirasi).

### D8 — Audit independen terbatas, Profil Operasi Pilot (POP), & Strategi `SPKI Pinning` Pilot

1. **Audit kripto terbatas (`A-1`) sebelum pilot memakai uang sungguhan**, oleh peninjau manusia independen. Lingkup: `SAD §4`, `admit()` `#1`–`#15`, `atago_core::pii_envelope`, ekstensi C `atago_ed25519`, `VaultKeyringV2` dan kebijakan PIN (D3), konfigurasi *hybrid* `X25519MLKEM768`, serta *provenance* dependensi kripto. Pemeriksaan oleh model AI lain **tidak dihitung** independen.
2. **Tabel *provenance* dependensi** (`docs/security/crypto-provenance.md`): crate, versi terkunci, status audit publik, kebijakan *pin*; khususnya ML-DSA-65 (`ADR-0093`), Ed25519, ML-KEM, `rustls`, `argon2`, AEAD, `rkyv`, dan *build* SQLCipher.
3. **POP & Strategi `SPKI Pinning` Pilot:** 1 VM (usulan `>= 4 vCPU / 8 GB`): PG18, `atago-server`, `atago-admit`, `atago-projector`, OpenBao satu node, reverse proxy TLS 1.3 standar dengan rate limit, port *origin* tertutup. Reverse proxy memisahkan listener Web Kelas B (sertifikat ACME publik) dari listener Klien Kelas A (sertifikat **Private CA `OpenBao`**, sehingga Klien Kelas A mem-pin **2 SPKI Intermediate CA** berumur panjang: aktif + cadangan *pre-generated*, bebas risiko putus akibat rotasi ACME 90 hari).
4. **Prosedur `Pin-Expiry Recovery`:** Jika perangkat luring melewati masa berlaku kedua pin, operasi POS lokal tetap berjalan 0 ms tanpa menurunkan verifikasi TLS; sinkronisasi dipulihkan via pembaruan aplikasi bertanda tangan atau impor *bundle* pin `ATAGO_PIN_BUNDLE_V1:` bertanda tangan Root Pinning Key AtaGO oleh `Session<Owner>` via QR/berkas lokal.
5. **Wajib di POP:** (i) cadangan PG dengan arsip WAL dan **latihan pemulihan terjadwal bulanan**; (ii) cadangan kunci OpenBao (Shamir luring dipegang pemilik) + latihan pemulihan; (iii) **`atago-auditor` dijalankan di mesin terpisah** (saksi luar); (iv) *runbook* satu halaman untuk 6 insiden: KMS mati, PG penuh, kunci hilang, perangkat dicuri, pin kedaluwarsa, dan tenant minta hapus data.

### D9 — Sinkronisasi penuh lintas dokumen (`SAD` v0.5.1, `ROADMAP`, `CLAUDE.md`)

Menyelaraskan seluruh 4 dokumen hukum proyek tanpa kontradiksi: `docs/SAD-v0.5.1.md` (header, `§0.00`, `§2.1`, `§3`, `§6.1`, `§7.5`, `§8.4`, `§10`, `ADR 003`, `§11.1`, `§12`, `§13`, `§14` status `12B-5β` `[K]`), `ROADMAP.md` (`§2.3`, prasyarat `H4` di `12B-5γ`, `§7`), dan `CLAUDE.md` (di-upgrade penuh ke `SAD v0.5.1`). Arti "terkunci": **beku** = `SAD §4`, `admit()`, enum, Vektor Emas; **terkunci dengan errata aditif** = kontrak modul `12B-0 v5`.

---

## 3. Irisan implementasi dan urutan

Urutan: **`H0` → `H1` → `H2` → `H3` → `H4` → `H5` → `G-FIELD-0` → `12B-5γ` → `12B-5δ`**, dengan `H6`/`H7` paralel (dokumen) dan `H8` (`G-FIELD-1` penuh + audit `[K]/[T]`) wajib lulus sebelum `12B-5δ` diratifikasi. Setiap irisan mengikuti siklus 4 tahap `CLAUDE.md` dan `./scripts/gates.sh` `13/13`.

| Irisan | Isi | Bukti penerimaan (uji mesin / lapangan) |
|---|---|---|
| `H0` | Sinkron dokumen penuh (D9): `ADR-0176` Rev. 2, `SAD` v0.5.1, `ROADMAP`, `CLAUDE.md` | selesai pada commit dokumen H0 (0 perubahan kode Rust) |
| `H1` | D3a+D3b: `VaultKeyringV2` (kontrak biner terpadu), `PinAttemptStore` v2 per-aktor + anti-*spray* `15×`, `MonotonicClockPort` + deteksi *reboot* | uji deterministik jam palsu: *forward/backward wall-clock jump* & simulasi *reboot* tidak memperpendek jeda; `pin_state.bin` hilang *fail-closed*; `BackoffOnly` tak pernah hapus; `HighValue` global `5×`; Vektor Emas `005` utuh |
| `H2` | D5.1/D5.4/D3d: inventaris PII + teks bebas semua `type_registry_*`; verifikasi `quick_sku_create` = `OfflinePos`; RFC `party-pii-sidechannel-v1`; pemindai gerbang | tabel inventaris lengkap; RFC mencakup `atago_core::pii_envelope`, `pii_erase`, *legal hold*, `LanPiiSyncBatch`; pemindai gagal bila field PII/teks bebas masuk payload |
| `H3` | D4: `owner_vault.db` (`K2-δ`), pemisahan `review_inbox_triggers` vs `owner_review_resolutions`, `owner_neuro_memory.db` (`DEK_neuro_owner` eksklusif host) | kasir gagal membuka `owner_vault.db`/`owner_neuro_memory.db`; jalur tulis Kasir tetap atomik 1 transaksi; *dump* `vault.db` bebas token `R2`; `compile_fail` `Session<Owner>` tanpa `OwnerVault`; PIN sama ditolak; uji LAN HPP tak ke peer `Cashier` |
| `H4` | D3c+D3d: Kunci Pemulihan (`VE-006`, `DEK_main \|\| DEK_owner`, `ResetPinAndContinue` & `RecoveryDrainOnly`) + `SYNC_OVERDUE` rasio per `TimePolicy` | pulihkan vault pasca lupa PIN & pasca-`WipeAfter(10)` (blokir tanda tangan baru saat `RecoveryDrainOnly`); `HighValue` bebas `dek_wrap_recovery`; banner 50/80/100% (`StrictLww` & `OfflinePos`) tanpa blokir penjualan |
| `H5` | D5.2/D5.3: `atago_core::pii_envelope`, `tenant_party_pii`, `local_party_pii`, `PII_UPSERT`/`PII_ERASE` (`VE-007`), `LanPiiSyncBatch` `12A` | PG18 E2E + LAN: `pii_erase` ditolak untuk Kasir & saat `ar_open_invoices > 0`; hapus sukses mengosongkan server & klien; wajib `party_ref` baru pasca-*tombstone*; ledger & WORM bebas PII |
| `G-FIELD-0` | D1.2: uji asap perangkat fisik dini (1 HP Android + 2 perangkat LAN Wi-Fi) | laporan ringkas Keystore, `elapsedRealtime()` backoff, `owner_vault.db`, dan LAN `12A` sebelum `12B-5γ` |
| `H6` | D6: addendum kelayakan arsip ke `ADR-0171` (`MAX_REVERSAL_AND_RETURN_WINDOW_DAYS = 180`, syarat rujukan induk, `ledger_event_keys`, `seal_monthly`) | dokumen saja sampai `S3+` dibuka |
| `H7` | D8: paket audit `A-1`, `crypto-provenance.md`, POP + strategi `SPKI Pinning` Private CA `OpenBao` + `ATAGO_PIN_BUNDLE_V1:` + *runbook* 6 insiden | dokumen; audit dijadwalkan |
| `H8` | D1 + audit `[K]/[T]`: `G-FIELD-1` penuh, `G-FIELD-2` (14 hari bayangan) | laporan lapangan + log; matriks `[K]/[T]` lengkap |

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

- `D3c` menambah satu rahasia yang harus dijaga pemilik (kode pemulihan). Kode hilang = data belum tersinkron pada perangkat yang terkunci tidak bisa dipulihkan (tetapi tetap tidak lebih buruk dari kondisi tanpa pemulihan).
- `D4` tidak menyelesaikan serangan perangkat ter-*root* saat sesi Owner terbuka; batas ini dinyatakan eksplisit.
- `D5` bergantung pada nasihat hukum untuk retensi pembukuan dan *legal hold* piutang terhadap UU PDP; keputusan teknis tidak menggantikan nasihat hukum.
- `D8` prosedur `ATAGO_PIN_BUNDLE_V1:` memerlukan penyimpanan kunci Root Pinning Key AtaGO secara luring (*air-gapped*).
- Semua angka usulan di dokumen ini wajib divalidasi oleh `G-FIELD`.
- Tidak termasuk: perubahan byte beku `SAD §4`, perubahan `admit()`, perubahan model ancaman terhadap superuser PostgreSQL.
