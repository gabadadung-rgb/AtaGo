#!/usr/bin/env bash
# Production build gate (ADR-0036, ADR-0045, ADR-0101, ADR-0124).
# Test-only features (foundation-ed25519 on atago-core, insecure-test-seal-key on atago-admit)
# must never appear in a production build graph, manifest propagation, --all-features build, or RUSTFLAGS.
#
# Usage: scripts/check_no_foundation.sh [--fast]
#   (no argument)  rustflags guard, matcher self-test, feature-graph check, manifest & --all-features check,
#                  graph self-test, build, clippy
#   --fast         same, but compiles nothing
# Exit codes: 0 passed, 1 gate failed, 2 wrong usage.
set -euo pipefail
export LC_ALL=C

readonly DEFAULT_FORBIDDEN_FEATURE="foundation-ed25519"
readonly DEFAULT_GUARDED_PACKAGE="atago-core"
readonly ADMIT_FORBIDDEN_FEATURE="insecure-test-seal-key"
readonly ADMIT_GUARDED_PACKAGE="atago-admit"
readonly GUARD_FEATURE="forbid-test-features"
readonly FORBIDDEN_CORE_RKYV_PATTERN='^(rkyv|rkyv_derive) v[0-9]'
readonly FORBIDDEN_CORE_MEMLOCK_PATTERN='^(atago-memlock-sys|atago-vault-platform) v[0-9]'
readonly FORBIDDEN_CORE_CLOCK_PATTERN='^(atago-clock-sys) v[0-9]'
readonly FORBIDDEN_CORE_NEURO_PATTERN='^(atago-neuro-core|atago-neuro-memory|atago-neuro-eval|atago-neuro-runtime|atago-neuro-swarm) v[0-9]'
readonly CORE_TREE_HEADER_PATTERN="^${DEFAULT_GUARDED_PACKAGE} v[0-9]"
readonly TREE_FORMAT='{p} {f}'
readonly EXIT_GATE_FAILED=1
readonly EXIT_USAGE=2

readonly MANIFEST_AUDIT_PY='
import json
import sys

FORBIDDEN = {
    "foundation-ed25519": "atago-core",
    "insecure-test-seal-key": "atago-admit",
}
GUARD_FEATURE = "forbid-test-features"
GUARDED_PKGS = {"atago-core", "atago-admit"}

try:
    meta = json.load(sys.stdin)
    packages = meta["packages"]
except (ValueError, KeyError, TypeError):
    print("cargo metadata tidak dapat dibaca.")
    sys.exit(2)

if not isinstance(packages, list) or not packages:
    print("daftar paket workspace kosong.")
    sys.exit(2)

problems = []
pkg_names = set()
for pkg in packages:
    name = pkg.get("name", "")
    pkg_names.add(name)
    features = pkg.get("features") or {}
    if name in GUARDED_PKGS:
        if GUARD_FEATURE not in features:
            problems.append(f"{name}: fitur pengaman {GUARD_FEATURE} belum dideklarasikan")
        elif GUARD_FEATURE in (features.get("default") or []):
            problems.append(f"{name}: fitur pengaman {GUARD_FEATURE} tidak boleh ada di default")

    for fname, fvals in features.items():
        if fname in FORBIDDEN and name != FORBIDDEN[fname]:
            problems.append(f"{name}: mendefinisikan fitur terlarang {fname}")
        for item in (fvals or []):
            if not isinstance(item, str):
                continue
            if item in FORBIDDEN and not (name == FORBIDDEN[item] and fname == item):
                problems.append(f"{name}: fitur {fname!r} mengaktifkan {item!r}")
            for forb in FORBIDDEN:
                if item.endswith(f"/{forb}"):
                    problems.append(f"{name}: fitur {fname!r} meneruskan {item!r}")

    for dep in (pkg.get("dependencies") or []):
        kind = dep.get("kind")
        if kind == "dev":
            continue
        dep_name = dep.get("name", "")
        for feat in (dep.get("features") or []):
            if feat in FORBIDDEN:
                problems.append(
                    f"{name}: dependensi {dep_name} ({kind or '''normal'''}) menyalakan fitur uji {feat!r}"
                )

for line in problems:
    print(line)
sys.exit(1 if problems else 0)
'

readonly CARGO_CONFIG_AUDIT_PY='
import pathlib
import sys
import tomllib

FORBIDDEN_TOKENS = (
    "--cfg",
    "foundation-ed25519",
    "foundation_ed25519",
    "insecure-test-seal-key",
    "insecure_test_seal_key",
)

for rel in (".cargo/config.toml", ".cargo/config"):
    p = pathlib.Path(rel)
    if not p.exists():
        continue
    raw = p.read_text(encoding="utf-8", errors="replace")
    low = raw.lower()
    for tok in FORBIDDEN_TOKENS:
        if tok in low:
            print(f"{rel}: memuat token terlarang {tok!r}")
            sys.exit(1)
    try:
        data = tomllib.loads(raw)
    except tomllib.TOMLDecodeError as exc:
        print(f"{rel}: TOML tidak dapat diurai ({exc})")
        sys.exit(1)
    build = data.get("build")
    if isinstance(build, dict) and build.get("rustflags"):
        print(f"{rel}: [build].rustflags dilarang pada build produksi")
        sys.exit(1)
    target = data.get("target")
    if isinstance(target, dict):
        for tname, tcfg in target.items():
            if isinstance(tcfg, dict) and tcfg.get("rustflags"):
                print(f"{rel}: [target.{tname}].rustflags dilarang pada build produksi")
                sys.exit(1)
sys.exit(0)
'

usage() {
  echo "Pemakaian: scripts/check_no_foundation.sh [--fast]" >&2
}

fail() {
  echo "GAGAL: $*" >&2
}

collect_rustflags_vars() {
  local v
  for v in RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS; do
    printf '%s
' "$v"
  done
  while IFS= read -r v; do
    [[ $v == *_RUSTFLAGS ]] && printf '%s
' "$v"
  done < <(compgen -v CARGO_TARGET_ || true)
}

check_rustflags_clean() {
  local v
  echo "== audit RUSTFLAGS dan konfigurasi Cargo lokal"
  while IFS= read -r v; do
    [[ -z $v ]] && continue
    if [[ -n ${!v:-} ]]; then
      fail "$v terisi pada lingkungan build produksi. Kosongkan flag compiler sebelum menjalankan gerbang."
      return "$EXIT_GATE_FAILED"
    fi
  done < <(collect_rustflags_vars | sort -u)
  if ! python3 -c "$CARGO_CONFIG_AUDIT_PY"; then
    fail "konfigurasi Cargo lokal (.cargo/config*) memuat rustflags atau flag terlarang."
    return "$EXIT_GATE_FAILED"
  fi
}

graph_has_forbidden() {
  local text=$1
  local pkg=${2:-$DEFAULT_GUARDED_PACKAGE}
  local forbidden=${3:-$DEFAULT_FORBIDDEN_FEATURE}
  local line_pattern="^${pkg} v[^ ]+ \(.+\)( [^ ]+)?\$"
  local line features feature
  local seen=0 found=1
  local -a list
  while IFS= read -r line; do
    [[ $line == "$pkg "* ]] || continue
    line=${line%"${line##*[![:space:]]}"}
    line=${line% (\*)}
    line=${line% (proc-macro)}
    [[ $line =~ $line_pattern ]] || return 2
    seen=1
    features=${BASH_REMATCH[1]# }
    IFS=',' read -r -a list <<<"$features"
    for feature in "${list[@]}"; do
      if [[ $feature == "$forbidden" ]]; then
        found=0
      fi
    done
  done <<<"$text"
  if ((seen == 0)); then
    return 2
  fi
  return "$found"
}

expect_matcher() {
  local label=$1 want=$2 text=$3
  local pkg=${4:-$DEFAULT_GUARDED_PACKAGE}
  local feature=${5:-$DEFAULT_FORBIDDEN_FEATURE}
  local got=0
  graph_has_forbidden "$text" "$pkg" "$feature" || got=$?
  if ((got != want)); then
    fail "uji diri pencocok '$label': diharapkan kode $want, didapat $got."
    return 1
  fi
}

self_test_matcher() {
  local base_core="${DEFAULT_GUARDED_PACKAGE} v0.1.0 (/w/crates/${DEFAULT_GUARDED_PACKAGE})"
  expect_matcher "fitur aktif core" 0 "$base_core $DEFAULT_FORBIDDEN_FEATURE" || return 1
  expect_matcher "fitur tidak ada core" 1 "$base_core" || return 1
  expect_matcher "nama mirip core" 1 "$base_core ${DEFAULT_FORBIDDEN_FEATURE}-extra" || return 1
  expect_matcher "keluaran kosong" 2 "" || return 1

  local base_admit="${ADMIT_GUARDED_PACKAGE} v0.1.0 (/w/crates/${ADMIT_GUARDED_PACKAGE})"
  expect_matcher "fitur aktif admit" 0 "$base_admit $ADMIT_FORBIDDEN_FEATURE"     "$ADMIT_GUARDED_PACKAGE" "$ADMIT_FORBIDDEN_FEATURE" || return 1
  expect_matcher "fitur tidak ada admit" 1 "$base_admit"     "$ADMIT_GUARDED_PACKAGE" "$ADMIT_FORBIDDEN_FEATURE" || return 1
}

resolved_graph() {
  cargo tree --workspace --edges normal,build --prefix none --no-dedupe --locked     --format "$TREE_FORMAT"
}

check_one_pair() {
  local text=$1 pkg=$2 feature=$3 adr=$4 status=0
  grep "^${pkg} " <<<"$text" | sort -u || true
  graph_has_forbidden "$text" "$pkg" "$feature" || status=$?
  case $status in
    0)
      fail "$feature aktif pada graf build produksi ($adr). Fitur ini hanya untuk profil uji."
      return "$EXIT_GATE_FAILED"
      ;;
    1) return 0 ;;
    *)
      fail "keluaran cargo tree tidak dapat dipercaya (baris $pkg tidak ada atau formatnya tidak dikenal)."
      return "$EXIT_GATE_FAILED"
      ;;
  esac
}

check_production_graph() {
  local text
  echo "== graf fitur produksi (normal dan build, seluruh workspace)"
  if ! text=$(resolved_graph); then
    fail "cargo tree tidak dapat menghitung graf fitur. Periksa Cargo.toml dan Cargo.lock."
    return "$EXIT_GATE_FAILED"
  fi
  check_one_pair "$text" "$DEFAULT_GUARDED_PACKAGE" "$DEFAULT_FORBIDDEN_FEATURE" "ADR-0036" || return "$EXIT_GATE_FAILED"
  check_one_pair "$text" "$ADMIT_GUARDED_PACKAGE" "$ADMIT_FORBIDDEN_FEATURE" "ADR-0101" || return "$EXIT_GATE_FAILED"
}

check_workspace_feature_manifests() {
  local meta
  echo "== audit manifes fitur seluruh anggota workspace (anti --all-features)"
  if ! meta=$(cargo metadata --format-version 1 --no-deps --locked); then
    fail "cargo metadata tidak dapat membaca manifes workspace."
    return "$EXIT_GATE_FAILED"
  fi
  if ! python3 -c "$MANIFEST_AUDIT_PY" <<<"$meta"; then
    fail "manifes workspace melanggar aturan isolasi fitur uji (ADR-0124)."
    return "$EXIT_GATE_FAILED"
  fi
}

check_all_features_propagation() {
  local meta pkg text
  local -a pkgs=()
  echo "== graf --all-features per paket workspace (normal dan build)"
  if ! meta=$(cargo metadata --format-version 1 --no-deps --locked); then
    fail "cargo metadata gagal saat memeriksa propagasi --all-features."
    return "$EXIT_GATE_FAILED"
  fi
  mapfile -t pkgs < <(python3 -c 'import json,sys; print("\n".join(p["name"] for p in json.load(sys.stdin)["packages"]))' <<<"$meta")
  if ((${#pkgs[@]} == 0)); then
    fail "daftar paket workspace kosong."
    return "$EXIT_GATE_FAILED"
  fi
  for pkg in "${pkgs[@]}"; do
    if ! text=$(cargo tree --package "$pkg" --all-features --edges normal,build --prefix none --no-dedupe --locked --format "$TREE_FORMAT"); then
      fail "cargo tree --all-features gagal untuk paket $pkg."
      return "$EXIT_GATE_FAILED"
    fi
    if [[ $pkg != "$DEFAULT_GUARDED_PACKAGE" ]] && grep -q "^${DEFAULT_GUARDED_PACKAGE} " <<<"$text"; then
      check_one_pair "$text" "$DEFAULT_GUARDED_PACKAGE" "$DEFAULT_FORBIDDEN_FEATURE" "ADR-0036/--all-features($pkg)" >/dev/null         || { fail "$DEFAULT_FORBIDDEN_FEATURE bocor saat $pkg dibangun dengan --all-features."; return "$EXIT_GATE_FAILED"; }
    fi
    if [[ $pkg != "$ADMIT_GUARDED_PACKAGE" ]] && grep -q "^${ADMIT_GUARDED_PACKAGE} " <<<"$text"; then
      check_one_pair "$text" "$ADMIT_GUARDED_PACKAGE" "$ADMIT_FORBIDDEN_FEATURE" "ADR-0101/--all-features($pkg)" >/dev/null         || { fail "$ADMIT_FORBIDDEN_FEATURE bocor saat $pkg dibangun dengan --all-features."; return "$EXIT_GATE_FAILED"; }
    fi
  done
}

self_test_one_graph() {
  local pkg=$1 feature=$2 text status=0
  if ! text=$(cargo tree --package "$pkg" --features "$feature"     --edges normal,build --prefix none --no-dedupe --locked --format "$TREE_FORMAT"); then
    fail "uji diri graf ($pkg/$feature): cargo tree tidak dapat dijalankan."
    return "$EXIT_GATE_FAILED"
  fi
  graph_has_forbidden "$text" "$pkg" "$feature" || status=$?
  if ((status != 0)); then
    fail "uji diri graf ($pkg/$feature): pemeriksaan tidak mendeteksi fitur yang sengaja dinyalakan (kode $status)."
    return "$EXIT_GATE_FAILED"
  fi
}

self_test_graph() {
  echo "== uji diri graf: fitur yang sengaja dinyalakan harus terdeteksi"
  self_test_one_graph "$DEFAULT_GUARDED_PACKAGE" "$DEFAULT_FORBIDDEN_FEATURE" || return "$EXIT_GATE_FAILED"
  self_test_one_graph "$ADMIT_GUARDED_PACKAGE" "$ADMIT_FORBIDDEN_FEATURE" || return "$EXIT_GATE_FAILED"
}

tree_has_forbidden_rkyv() {
  local text=$1
  if ! grep -qE -- "$CORE_TREE_HEADER_PATTERN" <<<"$text"; then
    return 2
  fi
  if grep -qE -- "$FORBIDDEN_CORE_RKYV_PATTERN" <<<"$text"; then
    return 0
  fi
  return 1
}

expect_rkyv_matcher() {
  local label=$1 want=$2 text=$3 got=0
  tree_has_forbidden_rkyv "$text" || got=$?
  if ((got != want)); then
    fail "uji diri pencocok rkyv '$label': diharapkan kode $want, didapat $got."
    return 1
  fi
}

self_test_rkyv_matcher() {
  local core="atago-core v0.1.0 (/w/crates/atago-core)"
  expect_rkyv_matcher "rkyv aktif" 0 "$core"$'\n'"rkyv v0.8.18" || return 1
  expect_rkyv_matcher "rkyv_derive aktif" 0 "$core"$'\n'"rkyv_derive v0.8.18 (proc-macro)" || return 1
  expect_rkyv_matcher "bersih" 1 "$core"$'\n'"blake3 v1.8.7" || return 1
  expect_rkyv_matcher "nama mirip" 1 "$core"$'\n'"rkyv-extra v0.1.0" || return 1
  expect_rkyv_matcher "kosong" 2 "" || return 1
  expect_rkyv_matcher "tanpa core" 2 "blake3 v1.8.7" || return 1
}

check_core_no_rkyv() {
  local text status=0
  echo "== audit atago-core bebas rkyv (normal dan build, --all-features, semua target)"
  if ! text=$(cargo tree --locked -p "$DEFAULT_GUARDED_PACKAGE" --all-features --edges normal,build --target all --prefix none --format '{p}'); then
    fail "cargo tree gagal saat memeriksa isolasi rkyv pada ${DEFAULT_GUARDED_PACKAGE}."
    return "$EXIT_GATE_FAILED"
  fi
  tree_has_forbidden_rkyv "$text" || status=$?
  case $status in
    0)
      fail "${DEFAULT_GUARDED_PACKAGE} tidak boleh bergantung pada rkyv (ADR-0164 K2-gamma)."
      return "$EXIT_GATE_FAILED"
      ;;
    1) return 0 ;;
    *)
      fail "keluaran cargo tree untuk audit rkyv ${DEFAULT_GUARDED_PACKAGE} tidak dapat dipercaya."
      return "$EXIT_GATE_FAILED"
      ;;
  esac
}

tree_has_forbidden_memlock() {
  local text=$1
  if ! grep -qE -- "$CORE_TREE_HEADER_PATTERN" <<<"$text"; then
    return 2
  fi
  if grep -qE -- "$FORBIDDEN_CORE_MEMLOCK_PATTERN" <<<"$text"; then
    return 0
  fi
  return 1
}

expect_memlock_matcher() {
  local label=$1 want=$2 text=$3 got=0
  tree_has_forbidden_memlock "$text" || got=$?
  if ((got != want)); then
    fail "uji diri pencocok memlock '$label': diharapkan kode $want, didapat $got."
    return 1
  fi
}

self_test_memlock_matcher() {
  local core="atago-core v0.1.0 (/w/crates/atago-core)"
  expect_memlock_matcher "memlock-sys aktif" 0 "$core"$'\n'"atago-memlock-sys v0.1.0" || return 1
  expect_memlock_matcher "vault-platform aktif" 0 "$core"$'\n'"atago-vault-platform v0.1.0" || return 1
  expect_memlock_matcher "bersih" 1 "$core"$'\n'"blake3 v1.8.7" || return 1
  expect_memlock_matcher "nama mirip" 1 "$core"$'\n'"atago-memlock-extra v0.1.0" || return 1
  expect_memlock_matcher "kosong" 2 "" || return 1
  expect_memlock_matcher "tanpa core" 2 "blake3 v1.8.7" || return 1
}

check_core_no_memlock() {
  local text status=0
  echo "== audit atago-core bebas memlock/vault-platform (normal dan build, --all-features, semua target)"
  if ! text=$(cargo tree --locked -p "$DEFAULT_GUARDED_PACKAGE" --all-features --edges normal,build --target all --prefix none --format '{p}'); then
    fail "cargo tree gagal saat memeriksa isolasi memlock pada ${DEFAULT_GUARDED_PACKAGE}."
    return "$EXIT_GATE_FAILED"
  fi
  tree_has_forbidden_memlock "$text" || status=$?
  case $status in
    0)
      fail "${DEFAULT_GUARDED_PACKAGE} tidak boleh bergantung pada atago-memlock-sys atau atago-vault-platform (ADR-0165 K3-alpha)."
      return "$EXIT_GATE_FAILED"
      ;;
    1) return 0 ;;
    *)
      fail "keluaran cargo tree untuk audit memlock ${DEFAULT_GUARDED_PACKAGE} tidak dapat dipercaya."
      return "$EXIT_GATE_FAILED"
      ;;
  esac
}

tree_has_forbidden_clock() {
  local text=$1
  if ! grep -qE -- "$CORE_TREE_HEADER_PATTERN" <<<"$text"; then
    return 2
  fi
  if grep -qE -- "$FORBIDDEN_CORE_CLOCK_PATTERN" <<<"$text"; then
    return 0
  fi
  return 1
}

expect_clock_matcher() {
  local label=$1 want=$2 text=$3 got=0
  tree_has_forbidden_clock "$text" || got=$?
  if ((got != want)); then
    fail "uji diri pencocok clock '$label': diharapkan kode $want, didapat $got."
    return 1
  fi
}

self_test_clock_matcher() {
  local core="atago-core v0.1.0 (/w/crates/atago-core)"
  expect_clock_matcher "clock-sys aktif" 0 "$core"$'\n'"atago-clock-sys v0.1.0" || return 1
  expect_clock_matcher "bersih" 1 "$core"$'\n'"blake3 v1.8.7" || return 1
  expect_clock_matcher "nama mirip" 1 "$core"$'\n'"atago-clock-extra v0.1.0" || return 1
  expect_clock_matcher "kosong" 2 "" || return 1
  expect_clock_matcher "tanpa core" 2 "blake3 v1.8.7" || return 1
}

check_core_no_clock() {
  local text status=0
  echo "== audit atago-core bebas atago-clock-sys (normal dan build, --all-features, semua target)"
  if ! text=$(cargo tree --locked -p "$DEFAULT_GUARDED_PACKAGE" --all-features --edges normal,build --target all --prefix none --format '{p}'); then
    fail "cargo tree gagal saat memeriksa isolasi clock pada ${DEFAULT_GUARDED_PACKAGE}."
    return "$EXIT_GATE_FAILED"
  fi
  tree_has_forbidden_clock "$text" || status=$?
  case $status in
    0)
      fail "${DEFAULT_GUARDED_PACKAGE} tidak boleh bergantung pada atago-clock-sys (ADR-0176 H1-beta1)."
      return "$EXIT_GATE_FAILED"
      ;;
    1) return 0 ;;
    *)
      fail "keluaran cargo tree untuk audit clock ${DEFAULT_GUARDED_PACKAGE} tidak dapat dipercaya."
      return "$EXIT_GATE_FAILED"
      ;;
  esac
}

tree_has_forbidden_neuro() {
  local text=$1
  if ! grep -qE -- "$CORE_TREE_HEADER_PATTERN" <<<"$text"; then
    return 2
  fi
  if grep -qE -- "$FORBIDDEN_CORE_NEURO_PATTERN" <<<"$text"; then
    return 0
  fi
  return 1
}

expect_neuro_matcher() {
  local label=$1 want=$2 text=$3 got=0
  tree_has_forbidden_neuro "$text" || got=$?
  if ((got != want)); then
    fail "uji diri pencocok neuro '$label': diharapkan kode $want, didapat $got."
    return 1
  fi
}

self_test_neuro_matcher() {
  local core="atago-core v0.1.0 (/w/crates/atago-core)"
  expect_neuro_matcher "neuro-core aktif" 0 "$core"$'\n'"atago-neuro-core v0.1.0" || return 1
  expect_neuro_matcher "neuro-memory aktif" 0 "$core"$'\n'"atago-neuro-memory v0.1.0" || return 1
  expect_neuro_matcher "neuro-eval aktif" 0 "$core"$'\n'"atago-neuro-eval v0.1.0" || return 1
  expect_neuro_matcher "neuro-runtime aktif" 0 "$core"$'\n'"atago-neuro-runtime v0.1.0" || return 1
  expect_neuro_matcher "neuro-swarm aktif" 0 "$core"$'\n'"atago-neuro-swarm v0.1.0" || return 1
  expect_neuro_matcher "bersih" 1 "$core"$'\n'"blake3 v1.8.7" || return 1
  expect_neuro_matcher "nama mirip" 1 "$core"$'\n'"atago-neuro-extra v0.1.0" || return 1
  expect_neuro_matcher "kosong" 2 "" || return 1
  expect_neuro_matcher "tanpa core" 2 "blake3 v1.8.7" || return 1
}

check_core_no_neuro() {
  local text status=0
  echo "== audit atago-core bebas atago-neuro-* (normal dan build, --all-features, semua target)"
  if ! text=$(cargo tree --locked -p "$DEFAULT_GUARDED_PACKAGE" --all-features --edges normal,build --target all --prefix none --format '{p}'); then
    fail "cargo tree gagal saat memeriksa isolasi neuro pada ${DEFAULT_GUARDED_PACKAGE}."
    return "$EXIT_GATE_FAILED"
  fi
  tree_has_forbidden_neuro "$text" || status=$?
  case $status in
    0)
      fail "${DEFAULT_GUARDED_PACKAGE} tidak boleh bergantung pada crate atago-neuro-* (ADR-0172)."
      return "$EXIT_GATE_FAILED"
      ;;
    1) return 0 ;;
    *)
      fail "keluaran cargo tree untuk audit neuro ${DEFAULT_GUARDED_PACKAGE} tidak dapat dipercaya."
      return "$EXIT_GATE_FAILED"
      ;;
  esac
}

run_build_and_lint() {
  local v
  local -a unset_args=()
  while IFS= read -r v; do
    [[ -n $v ]] && unset_args+=(-u "$v")
  done < <(collect_rustflags_vars | sort -u)

  echo "== build produksi (workspace, tanpa fitur)"
  if ! env "${unset_args[@]}" cargo build --workspace --locked; then
    fail "build produksi tidak lolos."
    return "$EXIT_GATE_FAILED"
  fi
  echo "== clippy produksi (workspace, tanpa fitur)"
  if ! env "${unset_args[@]}" cargo clippy --workspace --locked -- -D warnings; then
    fail "clippy produksi tidak lolos."
    return "$EXIT_GATE_FAILED"
  fi
}

main() {
  local fast=0
  if (($# > 1)); then
    usage
    return "$EXIT_USAGE"
  fi
  if (($# == 1)); then
    if [[ $1 == "--fast" ]]; then
      fast=1
    else
      usage
      return "$EXIT_USAGE"
    fi
  fi
  cd "$(dirname "${BASH_SOURCE[0]}")/.."
  check_rustflags_clean || return "$EXIT_GATE_FAILED"
  self_test_matcher || return "$EXIT_GATE_FAILED"
  self_test_rkyv_matcher || return "$EXIT_GATE_FAILED"
  self_test_memlock_matcher || return "$EXIT_GATE_FAILED"
  self_test_clock_matcher || return "$EXIT_GATE_FAILED"
  self_test_neuro_matcher || return "$EXIT_GATE_FAILED"
  check_production_graph || return "$EXIT_GATE_FAILED"
  check_workspace_feature_manifests || return "$EXIT_GATE_FAILED"
  check_all_features_propagation || return "$EXIT_GATE_FAILED"
  self_test_graph || return "$EXIT_GATE_FAILED"
  check_core_no_rkyv || return "$EXIT_GATE_FAILED"
  check_core_no_memlock || return "$EXIT_GATE_FAILED"
  check_core_no_clock || return "$EXIT_GATE_FAILED"
  check_core_no_neuro || return "$EXIT_GATE_FAILED"
  if ((fast == 0)); then
    run_build_and_lint || return "$EXIT_GATE_FAILED"
  fi
  echo "OK check_no_foundation"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main "$@"
fi
