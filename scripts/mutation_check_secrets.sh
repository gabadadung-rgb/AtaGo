#!/usr/bin/env bash
# Mutation check for scripts/check_secrets.sh (ADR-0056). Each mutant changes one place in the
# checker, runs scripts/test_check_secrets.sh, then restores the file (verified with sha256).
# Usage: scripts/mutation_check_secrets.sh
# Exit codes: 0 every mutant killed, 1 survivor, 2 a pattern was not found exactly once or the
# baseline is not green.
# Limit: only as strong as the mutants chosen. Runs on one machine.
set -euo pipefail
export LC_ALL=C
cd "$(dirname "${BASH_SOURCE[0]}")/.."
exec python3 - "$@" << 'PY'
import hashlib, pathlib, re, subprocess, sys

ROOT = pathlib.Path.cwd()
TARGET = "scripts/check_secrets.sh"
REPORT = ROOT / "docs/adr/0056-mutation-report.txt"
TEST_CMD = ["bash", "scripts/test_check_secrets.sh"]

MUTANTS = [
    ("S01", 'grep -a -q -E -e "$PEM_PATTERN"', 'grep -a -q -E "$PEM_PATTERN"'),
    ("S02", '      fail "grep gagal (kode $code) saat memeriksa: $1"\n      exit "$EXIT_USAGE"\n', "      :\n"),
    ("S03", "    0 | 1) ;;\n", "    *) ;;\n"),
    ("S04", r'''if ! tr -c '0-9A-Fa-f' '\n' <"$blob" >"$tokens"; then''', "if false; then"),
    ("S05", "readonly HEX_RUN_PATTERN='^[0-9A-Fa-f]{64}$'", "readonly HEX_RUN_PATTERN='^[0-9A-Fa-f]{65}$'"),
    ("S06", "readonly HEX_RUN_PATTERN='^[0-9A-Fa-f]{64}$'", "readonly HEX_RUN_PATTERN='[0-9A-Fa-f]{64}'"),
    ("S07", "readonly HEX_RUN_PATTERN='^[0-9A-Fa-f]{64}$'", "readonly HEX_RUN_PATTERN='^[0-9a-f]{64}$'"),
    ("S08", " | *.pem", ""),
    ("S09", " | *.jks)", ")"),
    ("S10", ".env | .env.* | ", ".env | "),
    ("S11", 'if [[ -n ${allow_files["$1"]:-} ]]; then', 'if [[ -z ${allow_files["$1"]:-} ]]; then'),
    ("S12", 'if [[ -n ${allow_hex["$key"]:-} ]]; then', "if true; then"),
    ("S13", " || [[ -z ${reason//[[:space:]]/} ]]", " || false"),
    ("S14", "if [[ ! -f $allowlist_path ]]; then", "if false; then"),
    ("S15", "--diff-filter=ACMR", "--diff-filter=D"),
    ("S16", "if ((findings > 0)); then", "if ((findings > 1)); then"),
    ("S17", '  check_pem "$path"\n', ""),
    ("S18", '  check_hex "$path"\n', ""),
    ("S19", 'git -C "$root" show ":$1"', 'cat "$root/$1"'),
    ("S20", '    exit "$EXIT_FOUND"\n', "    exit 0\n"),
    ("S21", "if (($# > 1)); then", "if (($# > 2)); then"),
    ("S22", 'if [[ $1 != "--staged" ]]; then', "if false; then"),
    ("S23", 'PRIVATE KEY-----"', 'PRIVATE KEZ-----"'),
    ("S24", 'allow_hex["${value,,}"]=1', ":"),
]


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def run():
    p = subprocess.run(TEST_CMD, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return p.returncode, p.stdout


def red_count(out):
    m = re.search(r"ringkasan: (\d+) lulus, (\d+) gagal", out)
    return int(m.group(2)) if m else -1


path = ROOT / TARGET
original = path.read_text()
original_sha = sha(original)

bad = [m[0] for m in MUTANTS if original.count(m[1]) != 1]
if bad:
    print("BERHENTI: pola tidak ditemukan tepat satu kali untuk:", ", ".join(bad), file=sys.stderr)
    sys.exit(2)

rc, out = run()
if rc != 0:
    print("BERHENTI: baseline tidak hijau.", file=sys.stderr)
    sys.exit(2)

lines = [f"=== mutation_check_secrets.sh ({len(MUTANTS)} mutan: S01-S{len(MUTANTS):02d})",
         "=== baseline", f"exit=0 red={red_count(out)}"]
killed, unexpected = 0, []
try:
    for mid, old, new in MUTANTS:
        path.write_text(original.replace(old, new))
        try:
            rc, out = run()
        finally:
            path.write_text(original)
        clean = "clean" if sha(path.read_text()) == original_sha else "DIRTY"
        if rc != 0:
            status = "KILLED"
            killed += 1
        else:
            status = "SURVIVED"
            unexpected.append(mid)
        if clean != "clean":
            unexpected.append(mid + "-DIRTY")
        line = f"{mid}: {status} exit={rc} red={red_count(out)} restore={clean}"
        lines.append(line)
        print(line, flush=True)
finally:
    path.write_text(original)

lines.append(f"=== ringkasan: {killed} terbunuh, {len(unexpected)} selamat atau tidak terduga dari {len(MUTANTS)} mutan")
if unexpected:
    lines.append("SELAMAT: " + " ".join(unexpected))
REPORT.write_text("\n".join(lines) + "\n")
print(lines[-1] if not unexpected else lines[-2] + "\n" + lines[-1])
sys.exit(1 if unexpected else 0)
PY
