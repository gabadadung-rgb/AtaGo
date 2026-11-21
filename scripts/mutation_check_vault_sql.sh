#!/usr/bin/env bash
# Permanent mutation check for Irisan 4E-2 (ADR-0072): device_preimage.rs, record.rs, guarded.rs.
# Exit: 0 all as expected, 1 unexpected survivor or compile error, 2 pattern "TIDAK TERPASANG"
# or dirty target files.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

TARGETS=(
  "crates/atago-core/src/device_preimage.rs"
  "crates/atago-vault-sql/src/record.rs"
  "crates/atago-vault-sql/src/guarded.rs"
)

if ! git diff --quiet -- "${TARGETS[@]}" || ! git diff --cached --quiet -- "${TARGETS[@]}"; then
  echo "BERHENTI: berkas target punya perubahan yang belum di-commit. Commit dulu." >&2
  exit 2
fi

restore_from_git() { git checkout -- "${TARGETS[@]}" >/dev/null 2>&1 || true; }
trap restore_from_git EXIT INT TERM

python3 - <<'PY'
import hashlib
import subprocess
import sys
from pathlib import Path

CMD_CORE = ["cargo", "test", "-p", "atago-core", "--features", "foundation-ed25519",
            "--test", "device_preimage_header"]
CMD_SQL = ["cargo", "test", "-p", "atago-vault-sql", "--no-fail-fast"]

DP = "crates/atago-core/src/device_preimage.rs"
RC = "crates/atago-vault-sql/src/record.rs"
GD = "crates/atago-vault-sql/src/guarded.rs"

EVENT_ID_BLOCK = (
    "    if header.event_id.as_bytes() != &input.event_id {\n"
    "        return Err(DomainError::EventIdMismatch);\n"
    "    }\n"
)
HEAD_REFUSAL = "        return Err(DomainError::LocalDeviceHeadMismatch);\n    }\n"

# (id, file, [(old, new), ...], expected KILLED|EQUIVALENT, command, description)
MUTANTS = [
    ("DP01", DP, [("if preimage.len() < DEVICE_PREIMAGE_FIXED_LEN {",
                   "if preimage.len() <= DEVICE_PREIMAGE_FIXED_LEN {")],
     "KILLED", CMD_CORE, "cek panjang: < jadi <="),
    ("DP02", DP, [("field::<UUID_LEN>(preimage, EVENT_ID_OFFSET)",
                   "field::<UUID_LEN>(preimage, 0)")],
     "KILLED", CMD_CORE, "event_id dibaca dari offset 0"),
    ("DP03", DP, [("field::<HASH_LEN>(preimage, DEVICE_PREV_HASH_OFFSET)",
                   "field::<HASH_LEN>(preimage, EVENT_ID_OFFSET)")],
     "KILLED", CMD_CORE, "device_prev_hash dibaca dari offset event_id"),
    ("DP04", DP, [("if preimage.len() < DEVICE_PREIMAGE_FIXED_LEN {", "if false {")],
     "KILLED", CMD_CORE, "cek panjang dibuang (panjang 71 harus tetap ditolak)"),
    ("GD01", GD, [("if let Err(error) = session.require_unlocked(now) {",
                   "if let Err(error) = Ok::<(), DomainError>(()) {")],
     "KILLED", CMD_SQL, "gerbang require_unlocked dibuang"),
    ("GD02", GD, [("self.db = None;\n            return Err(error);", "return Err(error);")],
     "KILLED", CMD_SQL, "koneksi tidak ditutup saat gerbang menolak"),
    ("GD03", GD, [("if session.touch(now).is_err() {", "if false {")],
     "KILLED", CMD_SQL, "touch setelah commit dibuang"),
    ("GD04", GD, [("if state == LockState::Locked {\n            self.db = None;",
                   "if state == LockState::Locked {\n            let _unused = 0;")],
     "KILLED", CMD_SQL, "sync_lock tidak menutup koneksi"),
    ("GD05", GD, [("session.lock_on_shift_change();\n        self.db = None;",
                   "session.lock_on_shift_change();")],
     "KILLED", CMD_SQL, "ganti shift tidak menutup koneksi"),
    ("GD06", GD, [("record_chained(db, input)?;", "crate::record::record_event(db, input)?;")],
     "KILLED", CMD_SQL, "record memakai record_event tanpa cek rantai"),
    ("GD07", GD, [("if session.touch(now).is_err() {\n            self.db = None;",
                   "if session.touch(now).is_err() {\n            let _unused = 0;")],
     "EQUIVALENT", CMD_SQL,
     "touch gagal tidak menutup koneksi: jalur tak terjangkau (now sama dengan yang lolos gerbang)"),
    ("RC01", RC, [("if header.event_id.as_bytes() != &input.event_id {", "if false {")],
     "KILLED", CMD_SQL, "cek event_id dibuang"),
    ("RC02", RC, [("if header.device_prev_hash != stored_head(&tx)? {",
                   "if header.device_prev_hash == stored_head(&tx)? {")],
     "KILLED", CMD_SQL, "perbandingan kepala dibalik"),
    ("RC03", RC, [("None => Ok(Hash32::from_bytes(GENESIS_DEVICE_HEAD)),",
                   "None => Ok(Hash32::from_bytes([0xFF; HASH_LEN])),")],
     "KILLED", CMD_SQL, "genesis tanpa kepala tersimpan bukan nol"),
    ("RC04", RC, [("TransactionBehavior::Immediate", "TransactionBehavior::Deferred")],
     "KILLED", CMD_SQL, "BEGIN IMMEDIATE jadi DEFERRED"),
    ("RC05", RC, [("if !matches!(byte, b'0'..=b'9' | b'a'..=b'f') {",
                   "if !matches!(byte, b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F') {")],
     "KILLED", CMD_SQL, "huruf besar diterima pada kepala tersimpan"),
    ("RC06", RC, [("if text.len() != HEAD_HEX_CHARS {", "if false {")],
     "KILLED", CMD_SQL, "cek panjang 64 karakter dibuang"),
    ("RC07", RC, [("return Err(DomainError::LocalDeviceHeadMismatch);\n    }\n"
                   "    insert_event(&tx, input)?;\n    upsert_head(&tx, &head_hex)?;",
                   "return Err(DomainError::LocalDeviceHeadMismatch);\n    }\n"
                   "    insert_event(&tx, input)?;")],
     "KILLED", CMD_SQL, "kepala baru tidak ditulis"),
    ("RC08", RC, [(EVENT_ID_BLOCK, ""), (HEAD_REFUSAL, HEAD_REFUSAL + EVENT_ID_BLOCK)],
     "KILLED", CMD_SQL, "urutan cek event_id dan kepala ditukar"),
]


def apply(text, pairs):
    for old, new in pairs:
        if text.count(old) != 1 or old == new:
            return None
        text = text.replace(old, new, 1)
    return text


def run(cmd):
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return proc.returncode, proc.stdout


# 1. Validate every pattern before running anything.
bad = []
for mid, rel, pairs, _exp, _cmd, _desc in MUTANTS:
    text = Path(rel).read_text(encoding="utf-8")
    mutated = apply(text, pairs)
    if mutated is None or mutated == text:
        bad.append((mid, rel))
if bad:
    for mid, rel in bad:
        print(f"TIDAK TERPASANG [{mid}]: pola tidak tepat 1 kali atau tidak mengubah apa pun di {rel}",
              file=sys.stderr)
    sys.exit(2)

# 2. Baselines must pass.
for name, cmd in (("core", CMD_CORE), ("sql", CMD_SQL)):
    print(f"baseline {name} ...")
    code, out = run(cmd)
    if code != 0:
        print(out[-3000:], file=sys.stderr)
        print(f"FATAL: baseline {name} tidak hijau", file=sys.stderr)
        sys.exit(1)

# 3. Run mutants.
lines = ["=== Laporan Uji Mutasi Irisan 4E-2 (ADR-0072) ==="]
unexpected = 0
counts = {"KILLED": 0, "SURVIVED": 0, "COMPILE_ERROR": 0}
for mid, rel, pairs, expected, cmd, desc in MUTANTS:
    path = Path(rel)
    original = path.read_bytes()
    sha = hashlib.sha256(original).hexdigest()
    try:
        path.write_text(apply(original.decode("utf-8"), pairs), encoding="utf-8")
        code, out = run(cmd)
    finally:
        path.write_bytes(original)
        if hashlib.sha256(path.read_bytes()).hexdigest() != sha:
            print(f"FATAL [{mid}]: SHA-256 berbeda setelah pemulihan", file=sys.stderr)
            sys.exit(2)
    if "could not compile" in out:
        status = "COMPILE_ERROR"
    elif code != 0:
        status = "KILLED"
    else:
        status = "SURVIVED"
    counts[status] += 1
    ok = (status == "KILLED") or (status == "SURVIVED" and expected == "EQUIVALENT")
    if not ok:
        unexpected += 1
    note = "" if ok else "  <-- TIDAK SESUAI HARAPAN"
    line = f"[{mid}] {status:13s} (harap {expected}) | {rel} | {desc}{note}"
    print(line)
    lines.append(line)

summary = (f"TOTAL={len(MUTANTS)} KILLED={counts['KILLED']} SURVIVED={counts['SURVIVED']} "
           f"COMPILE_ERROR={counts['COMPILE_ERROR']} TIDAK_SESUAI={unexpected}")
print(summary)
lines.append(summary)
Path("docs/adr/0072-mutation-report.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
sys.exit(1 if unexpected else 0)
PY
