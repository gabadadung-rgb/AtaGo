# ADR-0022: Tabrakan nama aksi `approve` dengan nama tipe event

## Konteks
ADR-0021 butir 1 menetapkan aksi yang dibutuhkan sebuah event sama dengan nama tipenya
(`required_action`). Kapabilitas approver bernama `approve` (SAD 5.2). Jika kelak ada tipe event bernama
`approve`, sertifikat dengan aksi `approve` memberi hak menerbitkan event itu sekaligus hak menyetujui
aksi berisiko. SAD belum mengunci nama aksi (SAD 14).

## Keputusan
Tidak ada perubahan kode. Tabrakan dicatat sebagai pertanyaan untuk revisi SAD: pisahkan ruang nama aksi
tipe dan aksi persetujuan, atau larang tipe bernama `approve`. Sampai diputuskan, uji karakterisasi
bertanda `TODO(spec)` mencatat perilaku saat ini.

## Konsekuensi
- Pemilik SAD memutuskan. Pondasi tidak menebak.

Diselesaikan oleh ADR-0106: tipe bernama `approve` dilarang di `TypeRegistry`.
