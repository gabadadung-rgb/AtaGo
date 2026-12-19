#!/usr/bin/env bash
set -euo pipefail

REPORT_FILE="docs/adr/0066-mutation-report.txt"
BACKUP_DIR="$(mktemp -d)"

cleanup() {
  if [ -d "$BACKUP_DIR" ]; then
    for meta in "$BACKUP_DIR"/*.meta; do
      [ -e "$meta" ] || continue
      orig_path="$(cat "$meta")"
      base="$(basename "$meta" .meta)"
      if [ -f "$BACKUP_DIR/$base.bak" ]; then
        cp "$BACKUP_DIR/$base.bak" "$orig_path"
      fi
    done
    rm -rf "$BACKUP_DIR"
  fi
}
trap cleanup EXIT INT TERM

backup_file() {
  local target="$1"
  local idx="$2"
  cp "$target" "$BACKUP_DIR/file_${idx}.bak"
  printf '%s' "$target" > "$BACKUP_DIR/file_${idx}.meta"
  sha256sum "$target" | awk '{print $1}' > "$BACKUP_DIR/file_${idx}.sha256"
}

TARGETS=(
  "crates/atago-vault-store/src/state_store.rs"
  "crates/atago-vault-store/src/dek_file.rs"
  "crates/atago-vault-store/src/wipe.rs"
  "crates/atago-vault-store/src/provision.rs"
  "crates/atago-vault-store/src/atomic_io.rs"
  "crates/atago-vault-store/src/vault_v2_store.rs"
)

for i in "${!TARGETS[@]}"; do
  backup_file "${TARGETS[$i]}" "$i"
done

echo "Menjalankan baseline cargo test -p atago-vault-store --no-fail-fast ..."
cargo test -p atago-vault-store --no-fail-fast

python3 - <<'PY'
import hashlib
import subprocess
import sys
from pathlib import Path

mutants = [
    (
        "VS01",
        "crates/atago-vault-store/src/state_store.rs",
        "Some(if x.seq >= y.seq { x } else { y })",
        "Some(if x.seq < y.seq { x } else { y })",
        "newest() memilih slot seq terbaru",
    ),
    (
        "VS02",
        "crates/atago-vault-store/src/state_store.rs",
        "(Some(x), Some(y)) if x.seq >= y.seq => SlotIndex::B,",
        "(Some(x), Some(y)) if x.seq >= y.seq => SlotIndex::A,",
        "stale() menulis ke slot lama bukan slot terbaru",
    ),
    (
        "VS03",
        "crates/atago-vault-store/src/state_store.rs",
        "if len != PIN_STATE_FILE_LEN as u64 {\n            return Ok(StoredPinState::Unreadable);",
        "if false {\n            return Ok(StoredPinState::Unreadable);",
        "load() menolak berkas dengan panjang != 8192",
    ),
    (
        "VS04",
        "crates/atago-vault-store/src/state_store.rs",
        "if len != PIN_STATE_FILE_LEN as u64 {\n            return Err(DomainError::PinStoreUnavailable);",
        "if false {\n            return Err(DomainError::PinStoreUnavailable);",
        "persist() menolak berkas dengan panjang != 8192",
    ),
    (
        "VS05",
        "crates/atago-vault-store/src/state_store.rs",
        "if dek_file::dek_blob_present(&mut *io, &self.inner.dek_blob_path) {",
        "if false {",
        "aturan F3: blob yatim tanpa pin_state.bin -> Unreadable",
    ),
    (
        "VS06",
        "crates/atago-vault-store/src/state_store.rs",
        "io.write_all_at(path, &buffer, 0)?;\n        io.sync_all(path)?;",
        "io.write_all_at(path, &buffer, 0)?;",
        "create_file menyinkronkan isi pin_state.bin sebelum sync_parent_dir",
    ),
    (
        "VS07",
        "crates/atago-vault-store/src/state_store.rs",
        "io.write_all_at(path, &bytes, index.offset())?;\n        io.sync_all(path)",
        "io.write_all_at(path, &bytes, index.offset())?;\n        Ok(())",
        "write_slot_in menyinkronkan slot setelah menulis",
    ),
    (
        "VS08",
        "crates/atago-vault-store/src/state_store.rs",
        "io.sync_all(path)?;\n        io.sync_parent_dir(path)",
        "io.sync_all(path)?;\n        Ok(())",
        "create_file menyinkronkan direktori induk",
    ),
    (
        "VS09",
        "crates/atago-vault-store/src/dek_file.rs",
        "io.sync_all(path)?;\n    io.sync_parent_dir(path)",
        "io.sync_all(path)?;\n    Ok(())",
        "write_blob_durable menyinkronkan direktori induk",
    ),
    (
        "VS10",
        "crates/atago-vault-store/src/wipe.rs",
        "io.sync_all(dek_blob_path)\n        .map_err(|_| DomainError::VaultWipeFailed)?;",
        "let _ = dek_blob_path;",
        "reconcile_wipe menyinkronkan penimpaan nol sebelum remove_blob",
    ),
    (
        "VS11",
        "crates/atago-vault-store/src/wipe.rs",
        "io.sync_parent_dir(dek_blob_path)\n        .map_err(|_| DomainError::VaultWipeFailed)?;",
        "let _ = dek_blob_path;",
        "reconcile_wipe menyinkronkan direktori induk setelah remove_blob",
    ),
    (
        "VS12",
        "crates/atago-vault-store/src/provision.rs",
        "StoredPinState::Provisioned { .. } => Err(DomainError::VaultAlreadyProvisioned),",
        "StoredPinState::Provisioned { .. } => Ok(ProvisionAction::RetryBlobWrite),",
        "provision_vault menolak vault yang sudah terprovisi dengan VaultAlreadyProvisioned",
    ),
    (
        "VS13",
        "crates/atago-vault-store/src/atomic_io.rs",
        "if let Err(err) = io.sync_all(temp_path) {",
        "if let Err(err) = Ok::<(), io::Error>(()) {",
        "write_atomic_durable menyinkronkan berkas temp sebelum rename",
    ),
    (
        "VS14",
        "crates/atago-vault-store/src/atomic_io.rs",
        "io.sync_parent_dir(target)",
        "Ok(())",
        "write_atomic_durable menyinkronkan direktori induk sesudah rename",
    ),
    (
        "VS15",
        "crates/atago-vault-store/src/vault_v2_store.rs",
        "overwrite_zeros(io, &self.path, total_len)?;",
        "let _ = total_len;",
        "FileKeyringV2Store::zero_and_delete menimpa nol sebelum remove",
    ),
    (
        "VS16",
        "crates/atago-vault-store/src/vault_v2_store.rs",
        "io.sync_all(&self.path).map_err(|_| StoreError::IoFailure)?;",
        "let _ = &self.path;",
        "FileKeyringV2Store::zero_and_delete menyinkronkan penimpaan nol sebelum remove",
    ),
    (
        "VS17",
        "crates/atago-vault-store/src/vault_v2_store.rs",
        "if Self::has_legacy_magic_with_io(io, &self.path)? {\n            return Err(StoreError::Corrupt);\n        }",
        "let _ = Self::has_legacy_magic_with_io(io, &self.path)?;",
        "FilePinStateStoreV2::persist_bytes menolak menimpa berkas legacy ATAGOPIN",
    ),
]

killed = 0
survived = 0
compile_errors = 0
lines = ["=== Laporan Uji Mutasi atago-vault-store (ADR-0066) ==="]

for mid, rel_path, old, new, desc in mutants:
    path = Path(rel_path)
    original_bytes = path.read_bytes()
    original_sha = hashlib.sha256(original_bytes).hexdigest()
    original_text = original_bytes.decode("utf-8")

    count = original_text.count(old)
    if count != 1:
        print(f"FATAL [{mid}]: Pola ditemukan {count} kali (harus tepat 1) di {rel_path}", file=sys.stderr)
        sys.exit(2)

    mutated_text = original_text.replace(old, new, 1)
    try:
        path.write_text(mutated_text, encoding="utf-8")
        proc = subprocess.run(
            ["cargo", "test", "-p", "atago-vault-store", "--no-fail-fast"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        out = proc.stdout
        if "could not compile" in out:
            status = "COMPILE_ERROR"
            compile_errors += 1
        elif proc.returncode != 0:
            status = "KILLED"
            killed += 1
        else:
            status = "SURVIVED"
            survived += 1
    finally:
        path.write_bytes(original_bytes)
        restored_sha = hashlib.sha256(path.read_bytes()).hexdigest()
        if restored_sha != original_sha:
            print(f"FATAL [{mid}]: Checksum SHA-256 tidak cocok setelah pemulihan!", file=sys.stderr)
            sys.exit(2)

    line = f"[{mid}] {status:13s} | {rel_path} | {desc}"
    print(line)
    lines.append(line)

summary = f"TOTAL={len(mutants)} KILLED={killed} SURVIVED={survived} COMPILE_ERROR={compile_errors}"
print(summary)
lines.append(summary)

Path("docs/adr/0066-mutation-report.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

if survived > 0 or compile_errors > 0:
    sys.exit(1)
PY
