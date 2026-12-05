# ADR-0147: Penutupan Sesi LAN saat Kunci Vault atau Ganti Shift dan Kepemilikan Materi TLS (Fase 12A Tahap B4.8a)

- **Status:** Diterima
- **Tanggal:** 2026-12-06
- **Terkait:** `ADR-0144` (2.3, 2.4, 2.5, 2.6), `ADR-0145`, `ADR-0146` (butir 8 dan 10), `ADR-0148`, `docs/SAD-v0.4.7.md` (Bagian 2.1), `CLAUDE.md` 5.5 dan 5.6

## 1. Konteks

`ADR-0144` 2.6 mewajibkan sesi LAN ditutup ketika kondisi otorisasi berubah. Sesudah B4.7 ditemukan bahwa penutupan sesi saat `SessionLocked` atau ganti shift belum ditegakkan oleh siapa pun: `poll_lock_state` dan `lock_shift_change` hanya membersihkan RAM dan memancarkan `EngineEvent::SessionLocked`, sehingga sesi LAN yang menganggur di antara putaran tetap hidup setelah vault terkunci. Saat sinkronisasi LAN berjalan, `ensure_open` hanya memeriksa peer, bukan kunci vault lokal.

Selain itu, `ADR-0144` 2.3.4 sudah menetapkan port kunci TLS tanpa ekspor PEM, tetapi belum jelas siapa yang menyusun materi TLS saat runtime, kunci mana yang dipakai, kapan sertifikat diterbitkan ulang, dan apakah sertifikat disimpan. Pertanyaan itu ditandai `TODO(spec)` pada irisan ini.

## 2. Keputusan

1. **Registry dibagi, sesi tetap milik pemanggil.** `LanSessionRegistry` dibuat satu kali pada `ClientEngineHandle::spawn`, lalu salinannya (berbagi `Arc<Mutex<..>>`) diberikan ke `ClientEngineCore` lewat `set_lan_session_registry` dan disimpan di handle. Sesi LAN tetap dimiliki pemanggil; API sinkronisasi (`sync_lan_buckets(session)`) tidak berubah dan `await_preemptible` tidak disentuh.
2. **API baru:** `LanSessionRegistry::close_all()` (menutup semua sesi terdaftar dan mengosongkan slotnya) dan `ClientEngineHandle::register_lan_session(&LanSession) -> LanSessionRegistration`. Sesi yang lebih baru untuk perangkat yang sama tetap menutup yang lebih lama (perilaku registry yang sudah ada).
3. **Titik penutupan tunggal.** `close_all()` dipanggil di akhir `ClientEngineCore::clear_ram_session`. Semua jalur kunci memakai fungsi itu: idle 5 menit dan rollback jam, ganti shift, dan `PinWipe`. Sesi yang sudah ditutup tidak dibuka kembali oleh buka kunci; sesi baru harus melewati handshake dan registrasi ulang.
4. **Kepemilikan materi TLS (menutup `TODO(spec)`).** Crate `atago-client-engine` tidak menerbitkan sertifikat dan tidak menyimpan kunci TLS. Aplikasi (`atago-agent` atau desktop) menyusun materi TLS dan memberikannya ke listener dan connector lewat `LanDeviceTlsKeyPort` (`ADR-0144` 2.3.4). Pada mode software, aplikasi memakai seed perangkat yang sama dengan yang diberikan ke `SoftwareEd25519DeviceSigner`, sehingga kunci publik sertifikat sama dengan kunci Ed25519 perangkat di roster (`ADR-0144` 2.3.1). Tidak ada perubahan pada `DeviceSignerPort`.
5. **Persistensi: hanya di memori.** Sertifikat LAN tidak disimpan di SQLCipher atau di mana pun; ia diterbitkan ulang setiap aplikasi dimulai. Tidak ada tabel atau migrasi baru.
6. **Penerbitan ulang (keputusan pemilik).** Sertifikat diterbitkan saat aplikasi dimulai dan diterbitkan ulang ketika sisa masa berlakunya turun di bawah ambang: 7 hari untuk `Standard` (masa berlaku maksimum 30 hari) dan 3 hari untuk `HighValue` (maksimum 14 hari). Ambang ini akan menjadi konstanta bernama saat diimplementasikan (bukan angka di tengah logika) pada irisan penerbit. Sesuai `ADR-0144` 2.4, masa berlaku tidak boleh diperpanjang diam-diam: perpanjangan berarti menerbitkan sertifikat baru dengan masa berlaku yang dihitung dari waktu fisik OS dan roster yang masih segar.
7. **Adaptor kunci perangkat keras dipisahkan** ke `ADR-0148` dan tidak memblokir penutupan Fase 12A.

## 3. Alternatif yang Ditolak

- **Worker memiliki semua sesi LAN:** mengubah seluruh API sinkronisasi LAN yang sudah teruji dan mendekati jalur `await_preemptible` yang pernah terbukti rapuh (`ADR-0146` butir 6).
- **Menutup sesi di lima tempat di worker:** semua jalur kunci bermuara ke `clear_ram_session`, jadi satu titik lebih sulit terlewat.
- **Crate ini menerbitkan sertifikat sendiri:** kunci perangkat hidup di keystore atau memori aplikasi dan penerbitan bergantung pada platform; memasukkannya ke crate memperluas permukaan rahasia.
- **Menyimpan sertifikat di vault:** menambah tabel dan skema tanpa manfaat, karena penerbitan ulang saat start murah dan sertifikat bukan jangkar kepercayaan (roster adalah jangkarnya, `ADR-0144` 2.3.2).

## 4. Konsekuensi

- Mengunci vault atau mengganti shift menutup sesi LAN secara sinkron; sinkronisasi LAN berikutnya butuh sesi baru.
- Setiap `clear_ram_session` kini mengambil satu kunci mutex registry singkat; biayanya diabaikan.
- Aplikasi bertanggung jawab memanggil `register_lan_session` untuk setiap sesi yang ia terima atau buat. Sesi yang tidak didaftarkan tidak ikut tertutup saat kunci; ini harus dijamin oleh jalur accept produksi di B4.8b.

## 5. Bukti

- `tests/lan_bucket_sync.rs::close_all_closes_registered_sessions_and_frees_the_slot` (suite 23 tes).
- `tests/lan_bucket_sync_engine.rs::shift_change_closes_registered_lan_sessions_and_unlock_does_not_reopen` (suite 6 tes).
- Uji mutasi: baris `close_all()` di `clear_ram_session` dicabut, tes mesin merah dengan pesan "a shift change must close the registered session"; setelah dipulihkan (diverifikasi identik dengan `diff`) tes hijau. Tes sempat merah sebelum baris itu dipasang.
- `cargo clippy -p atago-client-engine --all-targets -- -D warnings` bersih, seluruh tes crate hijau, dan `./scripts/gates.sh` 13/13 lulus pada kode yang di-commit.

## 6. Batas Bukti

- Hanya jalur ganti shift yang dibuktikan ujung ke ujung. Idle 5 menit, rollback jam, dan `PinWipe` memakai `clear_ram_session` yang sama, tetapi belum punya tes sendiri.
- Penutupan sesi LAN saat idle di antara putaran (`ADR-0144` 2.6) belum ada; ia, listener, daftar peer manual, aturan siapa yang mendial, dan jadwal putaran adalah B4.8b.
- Penutupan saat roster atau status perangkat berubah masih bergantung pada `ensure_open` dan reconciler B4.6 (`ADR-0146` butir 8), bukan pada registry.
- Keputusan 4 sampai 6 belum memiliki kode: penerbit sertifikat dan penjadwal penerbitan ulang belum ada, dan `issue_lan_device_certificate` belum punya pemanggil runtime.
- `docs/SAD-v0.4.7.md` baris 183 menyebut mTLS berbasis sertifikat CA internal tenant atau `Noise_XX`, sedangkan `ADR-0144` memakai sertifikat self-signed dengan roster sebagai jangkar kepercayaan dan `ADR-0145` menutup `Noise_XX`. SAD menang bila ada beda tafsir (`CLAUDE.md`); beda "CA internal" versus "self-signed roster-first" belum direkonsiliasi secara formal dan perlu ditegaskan pemilik.
