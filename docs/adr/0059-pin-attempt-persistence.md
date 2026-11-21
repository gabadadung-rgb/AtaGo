# ADR-0059: Penghitung PIN tahan restart (write-ahead) lewat port penyimpanan

> **Catatan (ADR-0065, 2026-11-21):** Butir 6 (Err dari closure verifier menghabiskan satu percobaan) dipersempit untuk jalur pra-verifikasi. Butir 6 sendiri tidak dihapus; ia tetap berlaku untuk closure verifier. Lihat ADR-0065 (diimplementasikan dan diverifikasi, 2026-11-21).

## Status
Diterima (2026-11-20). Logika terbukti pada tiruan penyimpanan. Penyimpanan nyata belum ada, jadi
batas lima PIN belum terbukti tahan restart pada perangkat sungguhan. Tidak mengubah kontrak byte,
`admit()`, sidik jari korpus, maupun Vektor Emas 001 sampai 004. SAD tidak diubah.

## Konteks
SAD v0.4.3 Bagian 6 menulis bahwa lima PIN gagal berturut-turut menghapus bungkus DEK. ADR-0054 dan
ADR-0055 menandai penghitung PIN tahan restart sebagai `TODO(spec)` dan celah keamanan nyata: tanpa
itu, batas lima PIN dapat dilewati dengan me-restart aplikasi. SAD tidak menulis tempat hitungan
disimpan, perilaku saat penyimpanan rusak atau hilang, urutan antara hitungan dan verifikasi, maupun
pemulihan setelah wipe. Bagian 14 SAD v0.4.3 tidak punya butir khusus untuk ini.

Sebelum ADR ini, `PinAttempt::Correct` atau `Wrong` dikirim pemanggil setelah verifikasi selesai
(ADR-0055, "Batas"). Penyerang yang mematikan proses setelah PIN salah tetapi sebelum dicatat tidak
menambah hitungan.

## Keputusan
Semua butir di bawah adalah keputusan implementasi yang disetujui pemilik. Tidak ada yang tertulis di
SAD. Penomoran Q mengikuti pertanyaan di sesi pengerjaan.

1. Model ancaman (Q2). Penyerang fisik pada perangkat tanpa root yang dapat me-restart atau mematikan
   aplikasi dengan paksa dan mencoba PIN berulang. Rollback atau pengubahan berkas penyimpanan bukan
   yang dilawan. Batas lima PIN tidak tahan terhadap rollback berkas, dan ini risiko sisa.
2. Lokasi (Q1). Hitungan disimpan di luar SQLCipher, di penyimpanan yang dapat dibaca sebelum vault
   terbuka. Implementasi nyata (Keystore atau berkas ber-MAC) menunggu butir 3 Langkah 4. Klaim bahwa
   perangkat keras (secure element, TEE) adalah penegak terbaik batas percobaan tidak diverifikasi di
   sesi ini dan bukan dasar keputusan.
3. Port `PinAttemptStore` (`src/pin_attempt_store.rs`) dengan `load` dan `persist`. `StoredPinState`
   memiliki tiga keadaan: `NotProvisioned` (instalasi baru, hitungan nol), `Provisioned { failures }`,
   dan `Unreadable` (penanda ada, hitungan tidak bisa dipakai, dianggap batas tercapai). Kontrak:
   `persist` durabel saat `Ok`; `NotProvisioned` hanya bila penanda benar-benar tidak ada; galat I/O
   adalah `Err`, bukan keadaan (Q6, Q17).
4. Write-ahead (Q5). Urutan `VaultGate::submit_pin`: evaluasi waktu; bila keadaan wipe, `Err(PinWipeRequired)`
   tanpa menjalankan verifier dan tanpa menulis; `persist(hitungan + 1)`; jalankan verifier; bila benar
   `persist(0)` lalu buka; bila salah terapkan hasilnya. Kegagalan `persist` menolak percobaan dan
   verifier tidak dijalankan.
5. API (Q12, Q14, Q16). `VaultGate<S: PinAttemptStore>`, `VaultGate::open(store, timeout_secs)`
   menggantikan `new`, dan `Clone` dihapus. `submit_pin` menerima
   `FnOnce() -> Result<PinAttempt, DomainError>` sebagai pengganti `PinAttempt`. Ini memperbarui
   kontrak `submit_pin` pada ADR-0055 butir 3. Setelah keadaan wipe, `submit_pin` selalu
   `Err(PinWipeRequired)`, termasuk untuk masukan yang dulu menghasilkan `Ok(WipeRequired)`, karena
   verifier yang dijalankan setelah batas menjadi pemandu tebakan PIN.
6. Galat penyimpanan (Q15, Q17). `persist(0)` gagal setelah PIN benar: `Err(PinStoreUnavailable)`,
   vault tidak dibuka, memori disamakan dengan penyimpanan (`hitungan + 1`), dan bila itu mencapai
   batas vault dikunci paksa. `load` gagal: `open` mengembalikan `Err(PinStoreUnavailable)` tanpa wipe.
   Galat verifier: diteruskan, tetap dihitung satu percobaan, memori disamakan.
7. Wipe (poin urutan wipe). Karena write-ahead, hitungan lima sudah durabel sebelum verifikasi
   percobaan kelima, jadi keadaan "wipe diperlukan" tertulis sebelum bungkus DEK boleh dihapus.
   Keadaan itu final dan tahan restart: setelah dimuat, gerbang langsung dalam keadaan wipe.
8. Cakupan (Q3, Q4, Q9, Q10). Restart dan biometrik tidak mereset hitungan, dan biometrik tidak
   dihitung. Satu hitungan per perangkat (kegagalan aktor berbeda dijumlahkan). Konstanta tetap
   `MAX_PIN_ATTEMPTS`, tanpa konfigurasi per tenant. Tidak ada jeda tunggu.
9. Pemulihan (Q8). Event lokal yang belum ACKED tidak terbaca lagi setelah wipe, dan kerugian itu
   diterima secara sadar. Mekanisme pemulihan tetap `TODO(spec)`.
10. `PinGuard` mendapat `from_persisted` (nilai di atas batas dipotong ke batas), `consecutive_failures`
    (hanya baca), dan `count_after_next_failure`. `record_failure` dan `record_success` tidak berubah.
11. Varian galat baru `PinStoreUnavailable` (pesan Indonesia netral), dengan cabang di `payload_shape.rs`
    dan `capability_check.rs` (ADR-0054 butir 9).
12. Tiruan penyimpanan hidup di `tests/pin_store_fakes/`, bukan di `src/`, supaya penyimpanan yang tidak
    durabel tidak ikut ke biner produksi. Suite kontrak `assert_store_contract` wajib diluluskan
    penyimpanan nyata di butir 3.

## Konsekuensi
- Setiap PIN, termasuk yang benar, menulis penyimpanan dua kali (`persist(n+1)`, lalu `persist(0)`).
  Dianggap wajar untuk masukan manual.
- Proses yang mati antara verifikasi sukses dan `persist(0)`, atau galat non-PIN dari verifier,
  terhitung satu percobaan gagal. Kasir yang sah bisa kehilangan satu percobaan.
- Kerusakan penyimpanan yang tidak berbahaya (penanda ada, hitungan rusak) memicu keadaan wipe. Itu
  harga gagal tertutup. Kegagalan menulis reset pada percobaan terakhir juga berujung pada keadaan wipe.
- Tiga tes mengalihkan `VaultGate::new` ke `VaultGate::open` dengan tiruan penyimpanan. Asersi tidak
  berubah dan jumlah ujinya tetap (22, 16, 15).
- Terbuka (`TODO(spec)`):
  - Pembuatan vault wajib memanggil `persist(0)` supaya penanda "sudah diprovisikan" ada sebelum
    percobaan pertama.
  - Dua `VaultGate` pada satu penyimpanan tidak dilindungi. Pemanggil wajib memegang satu gerbang
    per perangkat.
  - Kunci yang dibuka verifier di RAM (DEK) tetap milik pemanggil bila `submit_pin` mengembalikan `Err`.
    Pemanggil wajib meng-zeroize kunci itu (butir 2 Langkah 4).
  - `open` dengan penyimpanan `Unreadable`: gerbang langsung dalam keadaan wipe, tetapi sinyal hapus
    kunci dari RAM tidak menyala karena vault terkunci. Penghapusan bungkus DEK dilakukan pemanggil
    berdasarkan `is_wipe_required()`.
  - Penanda "sudah diprovisikan" yang dihapus bersama hitungannya terlihat seperti instalasi baru.
    Ini diterima di bawah model ancaman butir 1 dan baru bisa ditutup oleh penyimpanan yang terikat
    ke keystore.
  - Mekanisme pemulihan setelah wipe (butir 9).
  - Bagian 6 dan Bagian 14 SAD belum memuat keputusan ini.
- Langkah 4 tetap Berjalan. Penghitung PIN belum boleh dianggap tuntas sebelum ada penyimpanan nyata.

## Bukti (mesin), 2026-11-20
- Fase merah terlihat: `vault_pin_persistence` gagal kompilasi (E0432 pada `pin_attempt_store`, E0107
  pada `VaultGate`), lalu hijau setelah kode.
- `tests/vault_pin_persistence.rs`: 22 uji lulus. `vault_gate` 22, `vault_idle_lock` 16,
  `vault_key_wipe` 15, `vault_pin_guard` 10 lulus. Doctest: 3 lulus.
- `scripts/gates.sh`: 8 gerbang hijau (fmt, secrets, produksi, clippy, test, tiga suite skrip).
- `scripts/mutation_check_vault.sh`: 51 mutan (G01 sampai G13, I01 sampai I14, P01 sampai P08,
  B01 sampai B08, S01 sampai S08). Hasil: 49 terbunuh, 2 selamat setara (P02 dan G11), 0 tidak
  terduga, semua `restore=clean`. Laporan di `docs/adr/0059-mutation-report.txt`.
- Perubahan pada skrip mutasi: G02 kini menghapus `record_success()`, karena versi lama menjadi setara
  (`submit_pin` menolak di keadaan wipe lebih dulu); versi lama pindah menjadi G11 dengan status
  selamat yang diharapkan. G04 dan G05 ditulis ulang untuk bentuk kode baru.

## Batas bukti (jujur)
- Hanya terbukti pada tiruan penyimpanan di memori. Tiruan tidak menguji durabilitas disk. Pada tiruan,
  dua kaitan kerusakan suite kontrak sama-sama menghasilkan `Unreadable`, jadi suite itu baru
  membuktikan kerangkanya sampai penyimpanan nyata ada.
- G11 dan P02 setara menurut penalaran, bukan pembuktian formal. G11: `record_success` tidak bisa gagal
  karena keadaan wipe sudah ditolak sebelumnya.
- Empat uji (`from_persisted_clamps_out_of_range_counts`, `the_next_failure_count_is_one_more_and_capped`,
  dan dua uji penguncian vault terbuka pada percobaan terakhir) ditulis pada fase hijau, setelah kode.
  Bukti penggantinya adalah mutan G12, P07, dan P08 yang terbunuh. Uji lainnya ditulis lebih dulu dan
  terlihat merah.
- Tiga berkas uji lama diadaptasi dengan penulisan ulang mekanis. Isi asersi tidak diubah dan jumlah
  ujinya sama dengan sebelum perubahan.
- Himpunan mutan berubah (38 menjadi 51), bukan perbandingan satu-satu dengan ADR-0055.
- Satu mesin dan satu build. Keseragaman antar mesin menunggu CI (Langkah 7).
- Perilaku terhadap rollback atau pengubahan berkas penyimpanan tidak diuji dan tidak dilindungi.
- Tidak ada uji properti atau fuzz untuk modul ini. `atago-sim` belum ada.
