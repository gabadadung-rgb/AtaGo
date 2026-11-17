# ADR-0001: Mengadopsi keputusan fixture Vektor Emas 001

## Konteks
SAD v0.4.0 Bagian 4 belum menulis beberapa byte secara lengkap. Tanpa keputusan tambahan, dua implementasi menghasilkan preimage berbeda. Dokumen `docs/vektor-emas-001.md` mengunci keputusan K1 sampai K14 untuk satu event genesis.

## Keputusan
Kode `atago-core` mengikuti K1 sampai K14 apa adanya, antara lain:
- Ed25519 murni atas preimage perangkat utuh (K1), UUID sebagai bstr 16 byte (K2), kunci payload urut menurut encoding (K3), `schema` bentuk terpendek (K4).
- `tenant_id` tidak ikut preimage mana pun (K12).
- Genesis `prev_event_hash` dan `device_prev_hash` sama-sama 32 byte nol (K7, K8).

K8 hanya berlaku pada Vektor Emas 001 dan belum menjadi kalimat SAD. K14 (rumus kepala perangkat event kedua) sengaja belum diputuskan dan tidak diimplementasikan.

## Konsekuensi
- Uji vektor emas menjadi kontrak yang tidak boleh diubah untuk menyesuaikan kode.
- SAD perlu direvisi agar K8 dan K14 menjadi aturan resmi sebelum Langkah 2.
