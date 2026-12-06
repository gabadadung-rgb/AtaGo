# ADR-0149: Listener LAN, Peer Manual, Pemilihan Dial, dan Jadwal Putaran B4.8b

- **Status:** Diterima
- **Tanggal:** 2026-12-06
- **Terkait:** `ADR-0144`, `ADR-0147`, `ADR-0148`, `docs/SAD-v0.4.7.md` Bagian 2.1 dan 6.2

## 1. Konteks

B4.8a menetapkan penutupan sesi saat vault dikunci atau shift berganti, tetapi masih belum menyediakan konfigurasi runtime untuk listener dan daftar peer manual. Jadwal anti-entropy 30 detik serta aturan idle sesi masih perlu ditetapkan agar pemakaian LAN memiliki perilaku deterministik.

## 2. Keputusan

1. Listener hanya menerima alamat interface LAN yang eksplisit dalam mode produksi. Wildcard, multicast, broadcast, dan loopback produksi ditolak.
2. Daftar peer disimpan secara in-memory pada `LanRuntimeConfig`. Setiap peer memuat `device_id` dan `LanPeerAddress`; port bawaan adalah `30771/tcp` melalui konstanta bernama `LAN_DEFAULT_TCP_PORT`.
3. Device dengan raw 16-byte `device_id` lebih kecil menjadi pihak dialer. Device yang lebih besar menerima. Pasangan dengan ID sama ditolak.
4. Interval putaran sinkronisasi LAN bawaan adalah 30 detik melalui `LAN_SYNC_ROUND_INTERVAL_SECS`.
5. Aktivitas frame memperbarui waktu aktivitas sesi. Sesi ditutup setelah `LAN_SESSION_IDLE_TIMEOUT_SECS = 300` detik tanpa aktivitas.
6. Konfigurasi listener dan peer tidak disimpan ke SQLCipher atau tabel lain pada irisan ini. Persistensi memerlukan ADR/skema vault tersendiri.
7. `LanRuntime` mengelola listener, peer dial, accept, sesi, dan putaran sinkronisasi di sisi pemanggil. Konfigurasi LAN berasal dari `EngineRuntimeConfig`; materi TLS, verifier roster, dan port transport tetap disediakan aplikasi.
8. Setiap sesi hasil accept atau dial didaftarkan ke `LanSessionRegistry` sebelum pertukaran hello/roster. Sesi yang baru terbentuk tidak memulai sinkronisasi bucket pada putaran yang sama; ia menunggu putaran scheduler berikutnya agar kedua sisi menyelesaikan roster exchange terlebih dahulu. Registrasi tetap di sisi pemanggil dan tidak mengubah `await_preemptible`.
9. Runtime hanya menerima peer dan menjalankan dial/sinkronisasi saat `VaultUiStatus::Unlocked`. Sesi yang ditutup akibat kunci vault atau ganti shift tidak dibuka ulang otomatis.
10. `LanRuntime::start()` menolak konfigurasi atau `device_id` yang berbeda dari engine. Sebelum bind, runtime memeriksa `device_id` key TLS serta `tenant_id` dan `device_id` sertifikat lokal terhadap identitas engine.

## 3. Alternatif yang Ditolak

- Listener wildcard atau discovery otomatis ditolak karena bertentangan dengan pola fail-closed ADR-0144.
- Pemilihan dial acak atau berbasis urutan konfigurasi ditolak karena dapat menghasilkan dua dialer atau penerima bergantung urutan daftar.
- Jadwal per penulisan ditolak; sinkronisasi dilakukan pada interval anti-entropy tetap.
- Sinkronisasi langsung pada putaran yang sama dengan pembentukan sesi ditolak karena sisi penerima dapat belum menyelesaikan roster exchange.
- Persistensi konfigurasi LAN ke database ditunda karena keputusan tabel dan skema vault belum ada.

## 4. Konsekuensi

- Runtime memiliki konfigurasi in-memory untuk listener, peer, dan mode alamat.
- `LanRuntime::start_for_engine()` memakai konfigurasi dan identitas perangkat yang sama dengan engine; aplikasi tetap menyediakan TLS, verifier, dan port transport, lalu menjalankan runtime sampai sinyal shutdown.
- Putaran 30 detik dapat digunakan sebagai default untuk toko Standard maupun HighValue tanpa mengubah otorisasi atau idle lock vault.
- Peer tidak di-dial dan tidak disinkronkan saat vault terkunci. Penerimaan koneksi saat terkunci ditutup dengan kegagalan `VaultLocked`.
- Shift-lock yang bertepatan dengan sinkronisasi aktif dapat membuat operasi tersebut berakhir dengan `VaultLocked`; runtime melaporkan kegagalan itu dan menutup sesi.
- Sesi idle ditutup pada lapisan sesi setelah batas waktu frame tercapai; tidak ada pembubuhan waktu idle melalui `touch_unlocked`.

## 5. Bukti

- Tes B4.8b membuktikan interval 30 detik, idle 300 detik, port bawaan, aturan dial, penolakan ID sama, listener/dial end-to-end, putaran sync dua sisi, dan penutupan sesi runtime saat shift dikunci.
- Tes runtime menolak konfigurasi/identitas engine yang tidak cocok serta key TLS atau sertifikat lokal dengan tenant/device yang berbeda sebelum listener dijalankan.
- Uji mutasi mengubah aturan dial menjadi `<=` dan tes same-ID menjadi merah; implementasi dipulihkan dan tes hijau.
- `cargo clippy -p atago-client-engine --all-targets -- -D warnings` lulus.
- Seluruh tes crate `atago-client-engine` lulus.
- `GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.bareRepository GIT_CONFIG_VALUE_0=all ./scripts/gates.sh` lulus 13/13.

## 6. Batas Bukti

- Bukti transport/runtime memakai OpenSSL dan loopback/test target; perangkat LAN fisik dan seluruh platform tidak diuji.
- Uji beban nyata belum dilakukan; interval 30 detik belum dibuktikan terhadap target operasional 500 transaksi/jam.
