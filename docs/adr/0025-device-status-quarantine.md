# ADR-0025: Pemeriksaan #14, status perangkat dan QUARANTINE

## Konteks
SAD v0.4.1 bagian 5 baris #14 menulis "Perangkat REVOKED atau STALE, kripto sudah lulus" dengan hasil
`QUARANTINE`. Bagian 8.1 menulis STALE dibuat job saat lease lewat, dan pencabutan membuat "delta sah
berikutnya dikarantina". Bagian 9 menulis "REVOKED dan kripto sah: QUARANTINE" dan "REVOKED dan kripto
rusak: REJECT, bukan karantina". ADR-0016 butir "Konsekuensi" sudah menyatakan #14 membaca `DeviceStatus`
dari rekaman yang sama dengan #7. SAD tidak menulis: status mana yang dipakai (saat ini atau saat event
dibuat), dan bagaimana #14 berinteraksi dengan #13.

## Keputusan
1. `check_device_status(&DeviceRecord) -> DeviceStanding` murni dan tanpa galat. `Active` menjadi `Clear`.
   `Stale` dan `Revoked` menjadi `Quarantine`. Tidak ada kode tolak baru.
2. Status yang dipakai adalah status pada rekaman yang diberikan pemanggil, yaitu status saat ini.
   `DeviceRecord` tidak memuat `revoked_at`, dan SAD tidak membandingkan status dengan `occurred_at`.
3. Fungsi ini tidak membentuk `Decision`. Perakitan `admit()` memetakan `Quarantine` ke
   `Decision::Quarantine` (pola sama dengan #13, ADR-0024 butir 4).
4. `REVOKED dan kripto rusak` tetap REJECT karena #4 dan #6 berjalan lebih dulu. Itu dijamin urutan
   perakitan `admit()`, bukan fungsi ini, dan harus diuji di perakitan (SAD 9).
5. `match` pada `DeviceStatus` di kode produksi tidak memakai `_ =>`, sehingga varian status baru gagal
   kompilasi sampai #14 ditinjau.

## Konsekuensi
- Event sah yang dibuat sebelum perangkat dicabut, tetapi disinkronkan setelahnya, ikut dikarantina.
  Konservatif dan aman untuk uang, tetapi SAD tidak menegaskannya (`TODO(spec)`).
- Terbuka (`TODO(spec)`), tidak diputuskan di sini:
  - Urutan #13 dan #14. Reversal tanpa induk dari perangkat REVOKED lebih dulu menjadi `PENDING_CAUSAL`
    (#13 sebelum #14), padahal seharusnya dikarantina. Event itu baru dikarantina setelah induk datang dan
    `admit()` diulang (SAD 7.4), jadi bisa tertahan di `pending_causal_events`. Menyangkut keamanan uang;
    putuskan sebelum perakitan `admit()`, paling lambat sebelum Langkah 5.
  - Perangkat STALE yang menyinkronkan event lama: batas "horizon" (SAD bagian 11, ADR 002 LAN dan Merkle-bucket) belum ada.
  - Nasib event yang sudah dikarantina bila perangkat kembali ACTIVE lewat heartbeat (SAD 8.1).
- SAD perlu direvisi: bagian 5 baris 14 (status saat ini) dan bagian 8.1. Dibatch dengan revisi berikutnya.
- Di luar cakupan: job pembuat STALE, penulisan `quarantined_deltas` (Langkah 5 dan 6), perakitan `admit()`.

## Status
`TODO(spec)` urutan #13 dan #14 ditutup oleh ADR-0027: #14 berjalan sebelum #13, sehingga perangkat REVOKED atau STALE langsung `QUARANTINE`. Fungsi `check_device_status` tidak berubah.
