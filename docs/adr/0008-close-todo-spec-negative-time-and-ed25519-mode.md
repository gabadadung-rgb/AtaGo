# ADR-0008: Menutup dua TODO(spec): occurred_at negatif dan mode verifikasi Ed25519

## Konteks
`preimage.rs` menandai `occurred_at` negatif sebagai belum ditentukan. `signature.rs` menandai mode verifikasi Ed25519 (standar atau ketat) sebagai belum ditentukan.

## Keputusan
1. Tidak ada aturan baru untuk `occurred_at` negatif. Nilai negatif selalu melampaui drift 15 menit terhadap `clock_now`, sehingga pemeriksaan #9 menolaknya sebagai `ClockDrift`. Pengodean int64 big-endian tetap tanpa pemeriksaan di preimage.
2. Verifikasi Ed25519 memakai mode ketat (`verify_strict` pada ed25519-dalek) untuk perangkat, aktor, approver, dan sertifikat. Ini menggantikan butir verifikasi standar di ADR-0003.

## Konsekuensi
- Vektor Emas 001 dan 002 memakai vektor RFC 8032 dan wajib tetap lolos pada mode ketat (diperiksa saat implementasi).
- `TODO(spec)` di `preimage.rs` dan `signature.rs` dihapus hanya setelah kode dan uji mengikuti keputusan ini.

Diperjelas oleh ADR-0018: penolakan `occurred_at` negatif oleh #9 berlaku apa pun nilai `clock_now`, tidak hanya karena selisih drift.
