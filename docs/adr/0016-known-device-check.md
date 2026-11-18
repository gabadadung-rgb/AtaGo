# ADR-0016: Pemeriksaan #7, perangkat terdaftar pada tenant

## Konteks
SAD bagian 5 baris #7 menulis "Perangkat terdaftar pada tenant" dengan kode tolak
`REJECT/UNKNOWN_DEVICE`. Bagian 5 menyebut "status perangkat" sebagai masukan, dan bagian 8.1 menamai
statusnya: ACTIVE, STALE, REVOKED. Pemeriksaan #14 menangani REVOKED dan STALE sebagai QUARANTINE.

## Keputusan
1. `check_device_registered(device_id, Option<&DeviceRecord>)` murni. Pemanggil yang mencari rekaman.
2. Rekaman tidak ada, atau rekaman milik perangkat lain, menjadi `UNKNOWN_DEVICE`.
3. Rekaman yang cocok lolos apa pun statusnya. REVOKED dan STALE bukan urusan #7.
4. `DeviceRecord` hanya memuat `device_id` dan `status`. Kunci publik dan masa berlaku lease masuk saat
   `admit()` dirakit. STALE ditetapkan job di luar `admit()` (SAD 8.1).

## Pertanyaan terbuka (belum diputuskan)
Urutan tabel menaruh #4 sebelum #7, tetapi kunci publik perangkat untuk #4 berasal dari rekaman yang sama
dengan yang menentukan "terdaftar". SAD tidak menjelaskan perangkat tak dikenal yang tanda tangannya
diperiksa lebih dulu. Opsi A: cari perangkat dulu dan tolak `UNKNOWN_DEVICE` sebelum #4 (perlu revisi
SAD). Opsi B: #4 berjalan dengan kunci yang bisa kosong, ditolak karena membuat #7 mati dan menambah
cabang yang tidak ada di SAD. Diputuskan saat `admit()` dirakit (opsi C); fungsi-fungsi pemeriksaan tidak
berubah apa pun keputusannya.

## Konsekuensi
- Semua pemeriksaan tetap fungsi murni yang berdiri sendiri.
- Pemeriksaan #14 harus membaca `DeviceStatus` dari rekaman yang sama.

## Status
Pertanyaan urutan #4 versus #7 ditutup oleh ADR-0027: rekaman perangkat dicari lebih dulu, `UNKNOWN_DEVICE` sebelum #4.
