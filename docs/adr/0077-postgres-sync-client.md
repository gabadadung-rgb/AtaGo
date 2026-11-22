# ADR-0077: Klien PostgreSQL sinkron untuk worker (irisan 6B-2)

Status: Diusulkan (2026-11-22). Naik ke Diterima setelah dependensi lolos `scripts/check_deny.sh` dan irisan 6B-2 lulus `scripts/gates.sh`.

## Konteks

Worker (SAD 7.2 sampai 7.4) harus membaca `sync_inbox`, mengklaim baris, dan memanggil `apply_admitted()` di PostgreSQL. SAD v0.4.4 tidak menetapkan crate klien database. Keputusan ini diambil pemilik proyek, bukan ketentuan SAD.

## Keputusan

1. Memakai crate `postgres` (rust-postgres, API sinkron). Versi tepat ditetapkan setelah uji coba di salinan sementara, lalu dicatat di ADR ini.
2. Dependensi hanya masuk ke `atago-admit`. `atago-core` tidak boleh bergantung pada klien database.
3. Tidak ada perubahan `deny.toml` tanpa ADR baru. Bila `cargo deny` menolak dependensi (lisensi, versi ganda, advisory), pekerjaan berhenti dan hasilnya dilaporkan.
4. Irisan 6B-2 hanya terhubung ke database uji lokal. TODO(spec): TLS dan transport produksi, sumber kredensial koneksi produksi. Keduanya belum diputuskan dan tidak boleh ditebak.

## Alternatif yang tidak dipilih

- `tokio-postgres` langsung: butuh runtime async di worker, rancangan lebih besar.
- Menunda klien nyata dengan trait dan tiruan: ditolak pemilik proyek agar sesi WORKER, `FOR UPDATE SKIP LOCKED`, dan `current_tenant()` terbukti pada database sungguhan.

## Konsekuensi

- Jumlah paket baru di `Cargo.lock` belum diketahui (saat ini 86 paket). Risiko: versi ganda (`multiple-versions = "deny"`), lisensi di luar daftar `allow`, dan masuknya `getrandom` lewat dependensi kriptografi klien. Semuanya tingkat B sampai uji coba selesai.
- Uji DB nyata menambah syarat lingkungan: PostgreSQL lokal dan ekstensi `atago_ed25519`, seperti `scripts/test_db_roles.sh`.
