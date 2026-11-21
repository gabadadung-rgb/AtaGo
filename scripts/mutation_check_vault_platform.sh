#!/usr/bin/env bash
set -euo pipefail

REPORT_FILE="docs/adr/0068-mutation-report.txt"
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
}

TARGETS=(
  "crates/atago-vault-platform/src/file_secret.rs"
  "crates/atago-vault-platform/src/os_entropy.rs"
  "crates/atago-vault-platform/src/secret_io.rs"
)

for i in "${!TARGETS[@]}"; do
  backup_file "${TARGETS[$i]}" "$i"
done

echo "Menjalankan baseline cargo test -p atago-vault-platform --no-fail-fast ..."
cargo test -p atago-vault-platform --no-fail-fast > /dev/null

python3 - <<'PY'
import hashlib
import subprocess
import sys
from pathlib import Path

mutants = [
    (
        "VP01",
        "crates/atago-vault-platform/src/file_secret.rs",
        "let meta = fs::metadata(&path).map_err(|_| DomainError::DeviceSecretUnavailable)?;",
        "let _ = fs::File::create(&path);\n        let meta = fs::metadata(&path).map_err(|_| DomainError::DeviceSecretUnavailable)?;",
        "open() membuat rahasia baru kalau file hilang",
    ),
    (
        "VP02",
        "crates/atago-vault-platform/src/file_secret.rs",
        "file.read_exact(buf.as_mut()).map_err(|_| DomainError::DeviceSecretUnavailable)?;",
        "getrandom::getrandom(buf.as_mut()).map_err(|_| DomainError::DeviceSecretUnavailable)?;",
        "device_secret() mengembalikan byte berbeda tiap panggilan",
    ),
    (
        "VP03",
        "crates/atago-vault-platform/src/file_secret.rs",
        'f.debug_struct("FileDeviceSecret").field("path", &self.path).finish()',
        'let hex_str = self.device_secret().unwrap().iter().map(|b| format!("{:02x}", b)).collect::<String>();\n        f.debug_struct("FileDeviceSecret").field("path", &self.path).field("secret", &hex_str).finish()',
        "Debug mencetak byte rahasia",
    ),
    (
        "VP04",
        "crates/atago-vault-platform/src/os_entropy.rs",
        "getrandom::getrandom(out).map_err(|_| DomainError::EntropyUnavailable)",
        "let _ = getrandom::getrandom(out); Ok(())",
        "fill gagal menjadi panic/Ok bukan EntropyUnavailable",
    ),
    (
        "VP05",
        "crates/atago-vault-platform/src/file_secret.rs",
        "if meta.permissions().mode() & 0o077 != 0 {",
        "if false {",
        "open tidak memeriksa mode file",
    ),
    (
        "VP06",
        "crates/atago-vault-platform/src/secret_io.rs",
        "opts.write(true).create_new(true);",
        "opts.write(true).create(true);",
        "create_new diganti exists + write",
    ),
]

killed = 0
survived = 0
compile_errors = 0
lines = ["=== Laporan Uji Mutasi atago-vault-platform (ADR-0068) ==="]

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
            ["cargo", "test", "-p", "atago-vault-platform", "--no-fail-fast"],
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

Path("docs/adr/0068-mutation-report.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

if survived > 0 or compile_errors > 0:
    sys.exit(1)
PY
