# ADR-0067: Varian Galat `DomainError::VaultAlreadyProvisioned`

- **Status:** Diterima
- **Tanggal:** 2026-11-21
- **Terkait:** ADR-0059, ADR-0063, ADR-0066 (Irisan 4B)

## Konteks

Pada Irisan 4B (`provision_vault`), proses penyiapan vault baru harus menolak penimpaan ulang terhadap vault yang sudah terprovisi (`StoredPinState::Provisioned { failures: 0 }` dengan `vault_dek.blob` sudah ada, atau `StoredPinState::Provisioned { failures > 0 }`). Menggunakan `DomainError::PinStoreUnavailable` untuk kasus tersebut keliru secara semantik karena penyimpanan PIN berhasil dibaca dan justru melaporkan status sudah terprovisi, sedangkan `DomainError::VaultSealFailed` berarti proses pembungkusan kriptografis atau penulisan blob gagal.

## Keputusan

Menambahkan varian **`DomainError::VaultAlreadyProvisioned`** pada `crates/atago-core/src/error.rs` dengan teks `Display` netral tanpa menyalahkan pengguna:

> `"Vault sudah terprovisi sebelumnya, sehingga penyiapan ulang tidak dilakukan."`

Matriks keputusan `provision_vault` memetakan:
- `StoredPinState::NotProvisioned` $\rightarrow$ boleh provisioning penuh (`seal_vault` $\rightarrow$ `persist(0)` $\rightarrow$ `write_blob_durable`).
- `StoredPinState::Provisioned { failures: 0 }` tanpa `vault_dek.blob` $\rightarrow$ boleh melanjutkan penulisan blob (*retry* pemulihan pasca-gangguan).
- `StoredPinState::Provisioned { failures: 0 }` dengan `vault_dek.blob` ada, atau `StoredPinState::Provisioned { failures > 0 }` $\rightarrow$ gagal tertutup dengan `Err(DomainError::VaultAlreadyProvisioned)` tanpa menulis ke disk.
- `StoredPinState::Unreadable` (termasuk aturan F3: `vault_dek.blob` yatim tanpa `pin_state.bin`) atau galat `load()` $\rightarrow$ gagal tertutup dengan `Err(DomainError::PinStoreUnavailable)`.

## Bukti

*(Akan diisi dengan hasil verifikasi mesin dan uji mutasi `VS12` pada Tahap 3.)*
