# ADR-0005: Enum hasil admit() dan string keputusan segel

## Konteks
SAD Bagian 5 mendaftar sepuluh kode REJECT dan tiga hasil non-REJECT, tetapi belum mendefinisikan tipe tertutupnya. SAD 4.4 memasukkan string `decision` ke preimage segel tanpa mendefinisikan stringnya.

## Keputusan
1. `admit()` mengembalikan enum tertutup `Decision`: `AdmitLedger`, `PendingCausal`, `Quarantine`, `Reject(RejectCode)`.
2. `RejectCode` memiliki tepat sepuluh varian sesuai tabel SAD Bagian 5: `Malformed`, `UnknownType`, `BadDeviceSig`, `BadActorSig`, `UnknownDevice`, `DeviceChainGap`, `ClockDrift`, `Unbalanced`, `ForbiddenCapability`, `StepUpRequired`.
3. `ALREADY_APPLIED` bukan hasil `admit()`. Itu hasil worker (SAD 7.3 butir 5) dan tidak masuk enum ini.
4. String `decision` pada segel (SAD 4.4) memakai nama SAD apa adanya: `ADMIT_LEDGER`, `PENDING_CAUSAL`, `QUARANTINE`. REJECT tidak disegel (SAD 7.3 butir 2).

## Konsekuensi
- Menambah varian baru berarti merevisi tabel SAD Bagian 5 dan ADR ini.
- String segel menjadi bagian kontrak beku. Mengubahnya membatalkan semua segel lama.
- SAD perlu direvisi agar string pada butir 4 menjadi kalimat resmi di Bagian 4.4.
