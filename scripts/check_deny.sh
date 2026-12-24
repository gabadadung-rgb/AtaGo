#!/usr/bin/env bash
# Supply-chain gate (ADR-0046): cargo-deny plus an independent license audit.
#
# Usage: scripts/check_deny.sh
# Exit codes: 0 passed, 1 gate failed, 2 wrong usage.
#
# Steps, first failure wins: tool version, deny.toml present, independent license audit of EVERY
# package (cargo-deny skips dev-only crates for licenses), advisory database fetch (must succeed),
# cargo deny check --offline (reuses the database just fetched; its own fetch is not covered by our retries)
# with warnings as errors and the full summary line required.
# Known limits (ADR-0046): only CI (SAD step 7) can enforce it. Needs network for the advisory database.
set -euo pipefail
export LC_ALL=C
export NO_COLOR=1
export CARGO_TERM_COLOR=never

readonly REQUIRED_DENY_VERSION="0.21.0"
readonly DENY_CONFIG="deny.toml"
readonly EXPECTED_SUMMARY="advisories ok, bans ok, licenses ok, sources ok"
readonly EXIT_GATE_FAILED=1
readonly EXIT_USAGE=2
readonly MAX_FETCH_ATTEMPTS=3
readonly FETCH_RETRY_DELAY_SECS=2
readonly FETCH_TIMEOUT_SECS=60
readonly FETCH_KILL_GRACE_SECS=3
readonly EXIT_FETCH_TIMEOUT=124

# Exact license expressions seen in Cargo.lock (all packages, dev included). A new expression needs review.
# Local crates (no source) may lack a license only if they are listed here.
readonly LICENSE_AUDIT_PY='
import json
import sys

ALLOWED_EXPRESSIONS = {
    "(MIT OR Apache-2.0) AND Unicode-3.0",
    "Apache-2.0",
    "Apache-2.0 / MIT",
    "Apache-2.0 OR BSL-1.0 OR MIT",
    "Apache-2.0 OR MIT",
    "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
    "BSD-2-Clause OR Apache-2.0 OR MIT",
    "BSD-3-Clause",
    "BSD-3-Clause AND BSD-2-Clause",
    "CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception",
    "CC0-1.0 OR MIT-0 OR Apache-2.0",
    "MIT",
    "MIT AND BSD-3-Clause",
    "MIT AND BSD-3-Clause AND blessing AND WTFPL",
    "MIT OR Apache-2.0",
    "MIT OR Apache-2.0 OR BSD-1-Clause",
    "MIT OR Apache-2.0 OR LGPL-2.1-or-later",
    "MIT/Apache-2.0",
    "MPL-2.0",
    "Unlicense OR MIT",
    "Zlib",
    "Zlib OR Apache-2.0 OR MIT",
}
LOCAL_UNLICENSED = {"atago-core", "atago-vault-store", "atago-vault-platform", "atago-vault-sql", "atago-admit", "atago-server", "atago-sim", "atago-projector", "atago-auditor", "atago-client-engine", "atago-ffi", "atago-owner-ffi", "atago-mobile-ffi", "atago-wasm", "atago-agent", "atago-win-cng-sys", "atago-memlock-sys", "atago-clock-sys", "atago-zstd-frame", "atago-neuro-core", "atago-neuro-memory", "atago-neuro-eval", "atago-neuro-runtime"}

try:
    packages = json.load(sys.stdin)["packages"]
except (ValueError, KeyError, TypeError):
    print("cargo metadata tidak dapat dibaca.")
    sys.exit(2)
if not isinstance(packages, list) or not packages:
    print("daftar paket kosong.")
    sys.exit(2)

problems = []
for pkg in packages:
    name = pkg.get("name")
    version = pkg.get("version")
    if pkg.get("source") is None:
        if name not in LOCAL_UNLICENSED:
            problems.append(f"{name} {version}: crate lokal belum terdaftar di audit lisensi")
        continue
    lic = pkg.get("license")
    if lic not in ALLOWED_EXPRESSIONS:
        problems.append(f"{name} {version}: lisensi {lic!r} tidak ada di daftar yang dikunci")
for line in problems:
    print(line)
sys.exit(1 if problems else 0)
'

readonly POLICY_AUDIT_PY='
import sys
import tomllib

try:
    with open(sys.argv[1], "rb") as f:
        cfg = tomllib.load(f)
except (OSError, tomllib.TOMLDecodeError) as exc:
    print(f"deny.toml tidak dapat diurai: {exc}")
    sys.exit(1)

problems = []
adv = cfg.get("advisories")
if not isinstance(adv, dict) or adv.get("ignore") != []:
    problems.append("advisories.ignore harus daftar kosong []")

bans = cfg.get("bans")
if not isinstance(bans, dict):
    problems.append("bagian [bans] harus ada")
else:
    if bans.get("multiple-versions") != "deny":
        problems.append("bans.multiple-versions harus bernilai \"deny\"")
    if bans.get("wildcards") != "deny":
        problems.append("bans.wildcards harus bernilai \"deny\"")
    skips = bans.get("skip")
    if not isinstance(skips, list):
        problems.append("bans.skip harus berupa daftar")
    else:
        for idx, item in enumerate(skips):
            reason = item.get("reason") if isinstance(item, dict) else None
            if not isinstance(reason, str) or not reason.strip():
                crate = item.get("crate", f"#{idx}") if isinstance(item, dict) else f"#{idx}"
                problems.append(f"bans.skip[{crate}] wajib memiliki reason tertulis")

sources = cfg.get("sources")
if not isinstance(sources, dict):
    problems.append("bagian [sources] harus ada")
else:
    if sources.get("unknown-registry") != "deny":
        problems.append("sources.unknown-registry harus bernilai \"deny\"")
    if sources.get("unknown-git") != "deny":
        problems.append("sources.unknown-git harus bernilai \"deny\"")
    if sources.get("allow-git") != []:
        problems.append("sources.allow-git harus daftar kosong []")

for line in problems:
    print(line)
sys.exit(1 if problems else 0)
'

usage() {
  echo "Pemakaian: scripts/check_deny.sh (tanpa argumen)" >&2
}

fail() {
  echo "GAGAL: $*" >&2
}

deny_version_ok() {
  [[ $1 == "cargo-deny ${REQUIRED_DENY_VERSION}" ]]
}

summary_ok() {
  grep -qxF -- "$EXPECTED_SUMMARY" <<<"$1"
}

license_audit() { # reads cargo metadata JSON on stdin
  python3 -c "$LICENSE_AUDIT_PY"
}

check_tool_version() {
  local text
  echo "== versi cargo-deny"
  if ! text=$(cargo deny --version 2>&1); then
    fail "cargo-deny tidak dapat dijalankan."
    return "$EXIT_GATE_FAILED"
  fi
  if ! deny_version_ok "$text"; then
    fail "cargo-deny harus versi persis ${REQUIRED_DENY_VERSION} (didapat: '$text')."
    return "$EXIT_GATE_FAILED"
  fi
}

check_config_present() {
  echo "== ${DENY_CONFIG}"
  if [[ ! -s $DENY_CONFIG ]]; then
    fail "${DENY_CONFIG} tidak ada atau kosong."
    return "$EXIT_GATE_FAILED"
  fi
}

check_policy_config() {
  echo "== kebijakan ketat ${DENY_CONFIG}"
  if ! python3 -c "$POLICY_AUDIT_PY" "$DENY_CONFIG"; then
    fail "${DENY_CONFIG} melanggar kebijakan supply-chain minimum (ADR-0124)."
    return "$EXIT_GATE_FAILED"
  fi
}

check_licenses_independently() {
  local meta
  echo "== audit lisensi independen (seluruh paket, termasuk dev)"
  if ! meta=$(cargo metadata --format-version 1 --locked); then
    fail "cargo metadata gagal. Periksa Cargo.toml dan Cargo.lock."
    return "$EXIT_GATE_FAILED"
  fi
  if ! license_audit <<<"$meta"; then
    fail "audit lisensi independen menolak satu paket atau lebih."
    return "$EXIT_GATE_FAILED"
  fi
}

fetch_advisory_db() {
  local out status reason attempt=1
  echo "== unduh basis data advisory (wajib berhasil, maksimal ${MAX_FETCH_ATTEMPTS} percobaan, ${FETCH_TIMEOUT_SECS} detik per percobaan)"
  while true; do
    status=0
    out=$(timeout -k "$FETCH_KILL_GRACE_SECS" "$FETCH_TIMEOUT_SECS" cargo deny --config "$DENY_CONFIG" fetch db 2>&1) || status=$?
    if ((status == 0)); then
      return 0
    fi
    reason=""
    if ((status == EXIT_FETCH_TIMEOUT)); then
      reason=": waktu habis setelah ${FETCH_TIMEOUT_SECS} detik"
    fi
    echo "percobaan ${attempt} dari ${MAX_FETCH_ATTEMPTS} gagal${reason}." >&2
    if ((attempt >= MAX_FETCH_ATTEMPTS)); then
      echo "$out" >&2
      fail "basis data advisory tidak dapat diunduh. Gerbang gagal tertutup."
      return "$EXIT_GATE_FAILED"
    fi
    attempt=$((attempt + 1))
    sleep "$FETCH_RETRY_DELAY_SECS"
  done
}

run_deny_check() {
  local out status=0
  echo "== cargo deny check (peringatan dianggap galat, memakai basis data hasil unduhan)"
  out=$(cargo deny --locked --workspace --offline --config "$DENY_CONFIG" check -D warnings 2>&1) || status=$?
  echo "$out"
  if ((status != 0)); then
    fail "cargo deny check gagal (kode $status)."
    return "$EXIT_GATE_FAILED"
  fi
  if ! summary_ok "$out"; then
    fail "ringkasan cargo deny tidak lengkap ('$EXPECTED_SUMMARY' tidak ditemukan). Ada pemeriksaan yang tidak berjalan."
    return "$EXIT_GATE_FAILED"
  fi
}

main() {
  if (($# > 0)); then
    usage
    return "$EXIT_USAGE"
  fi
  cd "$(dirname "${BASH_SOURCE[0]}")/.."
  check_tool_version || return "$EXIT_GATE_FAILED"
  check_config_present || return "$EXIT_GATE_FAILED"
  check_policy_config || return "$EXIT_GATE_FAILED"
  check_licenses_independently || return "$EXIT_GATE_FAILED"
  fetch_advisory_db || return "$EXIT_GATE_FAILED"
  run_deny_check || return "$EXIT_GATE_FAILED"
  echo "OK check_deny"
}

# Run only when executed; sourcing (the tests do this) just defines the functions.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main "$@"
fi
