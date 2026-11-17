# ADR-0007: Preimage tanda tangan approver (step-up)

## Konteks
SAD 4.5 menyebut `sig_approver_ed25519` dan `approver_actor_id` tanpa mendefinisikan byte yang ditandatangani. Jika approver menandatangani byte yang sama dengan aktor, satu tanda tangan dapat dipakai untuk dua peran.

## Keputusan
1. Approver menandatangani UTF-8 `"ATAGO_APPROVE_V1:"` || preimage perangkat event (SAD 4.2).
2. `approver_actor_id` wajib berbeda dari `actor_id` event. Jika sama, hasilnya `StepUpRequired`.
3. Prefix hanya berlaku pada tanda tangan approver. Preimage perangkat dan tanda tangan aktor tidak berubah (K1, K10).

## Konsekuensi
- Prefix `ATAGO_APPROVE_V1:` menjadi kontrak beku.
- Butuh Vektor Emas untuk event step-up sebelum pemeriksaan #12 diimplementasikan.
- Kapabilitas `approve` tetap harus ada pada sertifikat approver (SAD 5.2).
