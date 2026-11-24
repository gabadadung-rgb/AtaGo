#!/usr/bin/env bash
set -euo pipefail

REPORT_FILE="docs/adr/0093-mutation-report.txt"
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
  "crates/atago-vault-sql/src/guarded.rs"
  "crates/atago-vault-sql/src/record.rs"
  "crates/atago-vault-sql/src/lib.rs"
)

for target in "${TARGETS[@]}"; do
  if [ -n "$(git status --porcelain -- "$target")" ]; then
    echo "BERHENTI: berkas target punya perubahan yang belum di-commit. Commit dulu." >&2
    exit 1
  fi
done

for i in "${!TARGETS[@]}"; do
  backup_file "${TARGETS[$i]}" "$i"
done

echo "Menjalankan baseline cargo test -p atago-vault-sql --no-fail-fast ..."
cargo test -p atago-vault-sql --no-fail-fast

python3 - <<'PY'
import hashlib
import subprocess
import sys
from pathlib import Path

mutants = [
    (
        "VSQ01",
        "crates/atago-vault-sql/src/guarded.rs",
        "if let Err(error) = session.require_unlocked(now) {\n            self.purge_secrets();\n            let _ = session.take_key_wipe_request();\n            return Err(error);\n        }",
        "if let Err(error) = session.require_unlocked(now) {\n            return Err(error);\n        }",
        "record() menghapus DB dan kunci saat vault terkunci",
    ),
    (
        "VSQ02",
        "crates/atago-vault-sql/src/guarded.rs",
        "fn purge_secrets(&mut self) {\n        self.db = None;\n        self.actor = None;\n        self.mldsa = None;\n    }",
        "fn purge_secrets(&mut self) {\n        self.db = None;\n    }",
        "purge_secrets() ikut menghapus kunci aktor dan ML-DSA dari RAM",
    ),
    (
        "VSQ03",
        "crates/atago-vault-sql/src/guarded.rs",
        "ensure_or_verify_device_id(&db, device_id)?;",
        "let _ = device_id;",
        "open_verified() menginisialisasi dan memverifikasi device_id di local_meta",
    ),
    (
        "VSQ04",
        "crates/atago-vault-sql/src/guarded.rs",
        "if state == LockState::Locked {\n            self.purge_secrets();\n            let _ = session.take_key_wipe_request();\n        }",
        "if state == LockState::Locked {\n            let _ = state;\n        }",
        "sync_lock() menutup koneksi, kunci aktor, dan ML-DSA saat terkunci",
    ),
    (
        "VSQ05",
        "crates/atago-vault-sql/src/record.rs",
        "if &approval.approver_signer.actor_id() == actor_id {\n            return Err(DomainError::SameActorAndApprover);\n        }",
        "if false {\n            return Err(DomainError::SameActorAndApprover);\n        }",
        "validate_step_up_actor() menolak approver sama dengan aktor",
    ),
    (
        "VSQ06",
        "crates/atago-vault-sql/src/record.rs",
        "if &decoded != expected.as_bytes() {\n        return Err(DomainError::LocalDeviceIdMismatch);\n    }",
        "if false {\n        return Err(DomainError::LocalDeviceIdMismatch);\n    }",
        "verify_stored_device_id() menolak device_id berbeda dari local_meta",
    ),
    (
        "VSQ07",
        "crates/atago-vault-sql/src/record.rs",
        "let occurred_at_u64 =\n        u64::try_from(input.occurred_at_micros).map_err(|_| DomainError::InvalidTimestamp)?;",
        "let occurred_at_u64 = u64::MAX;",
        "record_signed() menolak timestamp negatif",
    ),
    (
        "VSQ08",
        "crates/atago-vault-sql/src/record.rs",
        "upsert_meta(tx, META_KEY_DEVICE_HEAD, next_head_hex)?;",
        "let _ = next_head_hex;",
        "commit_records() memperbarui device_head di local_meta",
    ),
    (
        "VSQ09",
        "crates/atago-vault-sql/src/record.rs",
        "insert_outbox(tx, event_id)",
        "let _ = event_id;\n    Ok(())",
        "commit_records() menambahkan antrean ke sync_outbox",
    ),
    (
        "VSQ10",
        "crates/atago-vault-sql/src/lib.rs",
        "apply_raw_key(&conn, dek)?;",
        "let _ = (&conn, dek);",
        "LocalDb::open() menerapkan kunci enkripsi SQLCipher",
    ),
    (
        "VSQ11",
        "crates/atago-vault-sql/src/guarded.rs",
        "if mldsa.device_id() != device_id {\n            drop(actor);\n            drop(mldsa);\n            return Err(DomainError::LocalDeviceIdMismatch);\n        }",
        "if false {\n            drop(actor);\n            drop(mldsa);\n            return Err(DomainError::LocalDeviceIdMismatch);\n        }",
        "GuardedDb::open() menolak device_id ML-DSA berbeda dari device_id sesi",
    ),
    (
        "VSQ12",
        "crates/atago-vault-sql/src/record.rs",
        "(KEY_SIG_MLDSA65, CborValue::Bytes(&sigs.device_mldsa65)),",
        "(KEY_SIG_MLDSA65, CborValue::Bytes(&[0u8; MLDSA65_SIG_LEN])),",
        "encode_envelope() menyandikan sig_mldsa65 nyata, bukan nol",
    ),
    (
        "VSQ13",
        "crates/atago-vault-sql/src/record.rs",
        "let device_mldsa65 = mldsa_signer.sign_device_preimage_mldsa65(preimage, entropy)?;",
        "let device_mldsa65 = [0u8; MLDSA65_SIG_LEN];",
        "sign_all() menandatangani preimage perangkat dengan ML-DSA-65 + entropi",
    ),
    (
        "VSQ14",
        "crates/atago-vault-sql/src/record.rs",
        "let stored = read_meta_text(&tx, META_KEY_MLDSA_BLOB)?\n        .ok_or(DomainError::DeviceMldsaKeyUnavailable)?;",
        "let stored = read_meta_text(&tx, META_KEY_MLDSA_BLOB)?\n        .ok_or(DomainError::VaultLocked)?;",
        "load_existing_mldsa_signer() gagal tertutup dengan DeviceMldsaKeyUnavailable saat blob hilang",
    ),
    (
        "VSQ15",
        "crates/atago-vault-sql/src/record.rs",
        "upsert_meta(tx, META_KEY_MLDSA_BLOB, &blob_hex)?;",
        "let _ = blob_hex;",
        "provision_mldsa_signer() menyimpan blob ML-DSA-65 terbungkus DEK ke local_meta",
    ),
]

killed = 0
survived = 0
compile_errors = 0
lines = ["=== Laporan Uji Mutasi atago-vault-sql (ADR-0093, Irisan 4E-3b) ==="]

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
            ["cargo", "test", "-p", "atago-vault-sql", "--no-fail-fast"],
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

Path("docs/adr/0093-mutation-report.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

if survived > 0 or compile_errors > 0:
    sys.exit(1)
PY
