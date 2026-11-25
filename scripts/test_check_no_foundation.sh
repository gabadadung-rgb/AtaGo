#!/usr/bin/env bash
# Tests for scripts/check_no_foundation.sh (ADR-0045).
# Every gate case runs on a throwaway copy of the workspace. The real repository is never modified.
# Needs: bash, cargo (offline, dependencies already cached), tar, python3.
set -euo pipefail
export LC_ALL=C

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
readonly REPO_ROOT
readonly GATE_SCRIPT="$REPO_ROOT/scripts/check_no_foundation.sh"
WORK_DIR=$(mktemp -d)
readonly WORK_DIR
trap 'rm -rf "$WORK_DIR"' EXIT
export CARGO_TARGET_DIR="$WORK_DIR/target"
export CARGO_NET_OFFLINE=true

passed=0
failed=0

record() { # record <name> <ok|bad>
  if [[ $2 == ok ]]; then
    passed=$((passed + 1)); echo "  ok    $1"
  else
    failed=$((failed + 1)); echo "  GAGAL $1"
  fi
}

new_copy() {
  local dir
  dir=$(mktemp -d "$WORK_DIR/case.XXXXXX")
  tar -C "$REPO_ROOT" --exclude=target --exclude=.git -cf - Cargo.toml Cargo.lock crates scripts \
    | tar -C "$dir" -xf -
  printf '%s\n' "$dir"
}

# Stops unless the old text occurs exactly once.
replace_once() { # replace_once <file> <old> <new>
  python3 - "$1" "$2" "$3" <<'PY'
import sys
path, old, new = sys.argv[1:4]
text = open(path, encoding="utf-8").read()
count = text.count(old)
if count != 1:
    sys.exit("replace_once: teks lama ditemukan %d kali di %s" % (count, path))
open(path, "w", encoding="utf-8").write(text.replace(old, new))
PY
}

refresh_lock() { # offline lockfile refresh inside the throwaway copy
  (cd "$1" && cargo metadata --offline --format-version 1 >/dev/null)
}

add_probe() { # add_probe <dir> <dependencies|build-dependencies|dev-dependencies>
  local dir=$1 section=$2
  mkdir -p "$dir/crates/probe/src"
  if [[ -d crates/atago-core && ! -e "$dir/crates/atago-core" ]]; then cp -a crates/atago-core "$dir/crates/atago-core"; fi
  if [[ -d crates/atago-admit && ! -e "$dir/crates/atago-admit" ]]; then cp -a crates/atago-admit "$dir/crates/atago-admit"; fi
  cat >"$dir/crates/probe/Cargo.toml" <<EOF
[package]
name = "probe"
version = "0.0.0"
edition = "2021"
publish = false

[$section]
atago-core = { path = "../atago-core", features = ["foundation-ed25519"] }
EOF
  : >"$dir/crates/probe/src/lib.rs"
  printf 'fn main() {}\n' >"$dir/crates/probe/build.rs"
  replace_once "$dir/Cargo.toml" '"crates/atago-admit"' \
  '"crates/atago-admit", "crates/probe"'
}

run_gate() { # prints the exit code of the gate run inside <dir>
  local dir=$1 code=0
  shift
  (cd "$dir" && bash scripts/check_no_foundation.sh "$@") >"$dir/gate.log" 2>&1 || code=$?
  printf '%s\n' "$code"
}

expect_gate() { # expect_gate <name> <dir> <want-code> [gate args...]
  local name=$1 dir=$2 want=$3 got
  shift 3
  got=$(run_gate "$dir" "$@")
  if [[ $got == "$want" ]]; then
    record "$name" ok
  else
    record "$name (diharapkan $want, didapat $got)" bad
    tail -n 12 "$dir/gate.log" | sed 's/^/        | /'
  fi
}

expect_log() { # expect_log <name> <dir> <fixed text>
  if grep -qF -- "$3" "$2/gate.log"; then record "$1" ok; else record "$1" bad; fi
}

matcher_case() { # matcher_case <name> <want-code> <text>
  local name=$1 want=$2 text=$3 got=0
  if ! grep -q 'graph_has_forbidden' "$GATE_SCRIPT"; then
    record "$name (fungsi graph_has_forbidden belum ada)" bad
    return 0
  fi
  bash -c 'source "$1" && graph_has_forbidden "$2"' _ "$GATE_SCRIPT" "$text" >/dev/null 2>&1 || got=$?
  if [[ $got == "$want" ]]; then
    record "$name" ok
  else
    record "$name (diharapkan $want, didapat $got)" bad
  fi
}

echo "== kasus graf fitur (mode --fast, salinan sementara)"

dir=$(new_copy)
expect_gate "repo apa adanya lolos" "$dir" 0 --fast
expect_log "repo apa adanya mencetak OK" "$dir" "OK check_no_foundation"

dir=$(new_copy)
replace_once "$dir/crates/atago-core/Cargo.toml" $'[features]\n' $'[features]\ndefault = ["foundation-ed25519"]\n'
expect_gate "fitur masuk default gagal" "$dir" 1 --fast
expect_log "fitur masuk default mencetak GAGAL" "$dir" "GAGAL"

dir=$(new_copy)
add_probe "$dir" dependencies
refresh_lock "$dir"
expect_gate "crate lain menyalakan fitur lewat [dependencies] gagal" "$dir" 1 --fast
expect_log "lewat [dependencies] mencetak GAGAL" "$dir" "GAGAL"

dir=$(new_copy)
add_probe "$dir" build-dependencies
refresh_lock "$dir"
expect_gate "crate lain menyalakan fitur lewat [build-dependencies] gagal" "$dir" 1 --fast

dir=$(new_copy)
add_probe "$dir" dev-dependencies
refresh_lock "$dir"
expect_gate "crate lain menyalakan fitur hanya lewat [dev-dependencies] lolos" "$dir" 0 --fast

dir=$(new_copy)
add_probe "$dir" dev-dependencies
expect_gate "Cargo.lock usang menggagalkan gerbang, bukan meloloskan" "$dir" 1 --fast
expect_log "Cargo.lock usang ditolak oleh --locked" "$dir" "tidak dapat menghitung graf fitur"

dir=$(new_copy)
# Graph without atago-core: every member that depends on it must go too, or cargo cannot even
# load the workspace. Only the stand-alone probe stays, so the gate sees a graph with no core.
mkdir -p "$dir/crates/probe/src"
printf '[package]\nname = "probe"\nversion = "0.0.0"\nedition = "2021"\npublish = false\n' \
  >"$dir/crates/probe/Cargo.toml"
: >"$dir/crates/probe/src/lib.rs"
for member in atago-core atago-vault-store atago-vault-platform atago-vault-sql atago-admit; do
  rm -rf "$dir/crates/$member"
done
python3 - "$dir/Cargo.toml" <<'EOF_PY'
import pathlib, sys
cp = pathlib.Path(sys.argv[1])
text = cp.read_text()
start = text.index("members = [")
end = text.index("]", start) + 1
cp.write_text(text[:start] + 'members = ["crates/probe"]' + text[end:])
EOF_PY
refresh_lock "$dir"
expect_gate "graf tanpa atago-core menggagalkan gerbang, bukan meloloskan" "$dir" 1 --fast
expect_log "graf tanpa atago-core ditolak sebagai tidak dapat dipercaya" "$dir" "tidak dapat dipercaya"

dir=$(new_copy)
expect_gate "argumen tidak dikenal" "$dir" 2 --bogus
expect_gate "lebih dari satu argumen" "$dir" 2 --fast --fast

echo "== kasus uji diri graf (shim cargo)"
dir=$(new_copy)
real_cargo=$(command -v cargo)
shim_dir=$(mktemp -d "$WORK_DIR/shim.XXXXXX")
cat >"$shim_dir/cargo" <<SHIMEOF
#!/usr/bin/env bash
if [[ "\$1" == tree && " \$* " == *" --features "* ]]; then
  echo "atago-core v0.1.0 (/x/crates/atago-core)"
  exit 0
fi
exec "$real_cargo" "\$@"
SHIMEOF
chmod +x "$shim_dir/cargo"
shim_code=0
(cd "$dir" && PATH="$shim_dir:$PATH" bash scripts/check_no_foundation.sh --fast) >"$dir/gate.log" 2>&1 || shim_code=$?
if [[ $shim_code == 1 ]]; then record "uji diri graf gagal bila fitur tidak tampil" ok
else record "uji diri graf gagal bila fitur tidak tampil (diharapkan 1, didapat $shim_code)" bad; fi
expect_log "uji diri graf mencetak alasan" "$dir" "tidak mendeteksi fitur"

echo "== kasus pencocok (graph_has_forbidden)"
base="atago-core v0.1.0 (/w/crates/atago-core)"
matcher_case "fitur aktif" 0 "$base foundation-ed25519"
matcher_case "fitur di tengah daftar" 0 "$base a,foundation-ed25519,b"
matcher_case "fitur di awal daftar" 0 "$base foundation-ed25519,b"
matcher_case "penanda (*) setelah fitur" 0 "$base foundation-ed25519 (*)"
matcher_case "jalur memuat spasi" 0 "atago-core v0.1.0 (/home/a b/atago-core) foundation-ed25519"
matcher_case "banyak baris, fitur di baris kedua atago-core" 0 \
  $'blake3 v1.8.7 \n'"$base"$'\n'"$base foundation-ed25519"
matcher_case "tanpa fitur" 1 "$base"
matcher_case "tanpa fitur, ada spasi di ujung" 1 "$base "
matcher_case "tanpa fitur, penanda (*)" 1 "$base (*)"
matcher_case "nama mirip: sufiks" 1 "$base foundation-ed25519-extra"
matcher_case "nama mirip: awalan" 1 "$base xfoundation-ed25519"
matcher_case "banyak baris tanpa fitur" 1 $'blake3 v1.8.7 \n'"$base"$'\n'"$base"
matcher_case "keluaran kosong tidak dipercaya" 2 ""
matcher_case "paket lain membawa nama fitur" 2 "blake3 v1.8.7 foundation-ed25519"
matcher_case "baris atago-core tanpa jalur tidak dipercaya" 2 "atago-core v0.1.0 foundation-ed25519"
matcher_case "paket bernama mirip bukan atago-core" 2 "atago-core-extra v0.1.0 (/x) foundation-ed25519"


echo "== kasus graf fitur insecure-test-seal-key pada atago-admit (ADR-0101)"

prepare_admit_copy() {
  local d
  d=$(new_copy)
  mkdir -p "$d/crates"
  cp -a crates/atago-admit "$d/crates/atago-admit"
  if [[ -d crates/atago-core && ! -e "$d/crates/atago-core" ]]; then
    cp -a crates/atago-core "$d/crates/atago-core"
  fi
  echo "$d"
}

dir=$(prepare_admit_copy)
replace_once "$dir/crates/atago-admit/Cargo.toml" 'default = []' 'default = ["insecure-test-seal-key"]'
expect_gate "insecure-test-seal-key masuk default gagal" "$dir" 1 --fast
expect_log "insecure-test-seal-key masuk default mencetak GAGAL" "$dir" "GAGAL"

dir=$(prepare_admit_copy)
mkdir -p "$dir/crates/probe/src"
if [[ -d crates/atago-core && ! -e "$dir/crates/atago-core" ]]; then cp -a crates/atago-core "$dir/crates/atago-core"; fi
if [[ -d crates/atago-admit && ! -e "$dir/crates/atago-admit" ]]; then cp -a crates/atago-admit "$dir/crates/atago-admit"; fi
cat >"$dir/crates/probe/Cargo.toml" <<EOF
[package]
name = "probe"
version = "0.0.0"
edition = "2021"
publish = false

[dependencies]
atago-admit = { path = "../atago-admit", features = ["insecure-test-seal-key"] }
EOF
: >"$dir/crates/probe/src/lib.rs"
replace_once "$dir/Cargo.toml" '"crates/atago-admit"' \
  '"crates/atago-admit", "crates/probe"'
refresh_lock "$dir"
expect_gate "crate lain menyalakan insecure-test-seal-key lewat [dependencies] gagal" "$dir" 1 --fast

dir=$(prepare_admit_copy)
mkdir -p "$dir/crates/probe/src"
if [[ -d crates/atago-core && ! -e "$dir/crates/atago-core" ]]; then cp -a crates/atago-core "$dir/crates/atago-core"; fi
if [[ -d crates/atago-admit && ! -e "$dir/crates/atago-admit" ]]; then cp -a crates/atago-admit "$dir/crates/atago-admit"; fi
cat >"$dir/crates/probe/Cargo.toml" <<EOF
[package]
name = "probe"
version = "0.0.0"
edition = "2021"
publish = false

[dev-dependencies]
atago-admit = { path = "../atago-admit", features = ["insecure-test-seal-key"] }
EOF
: >"$dir/crates/probe/src/lib.rs"
replace_once "$dir/Cargo.toml" '"crates/atago-admit"' \
  '"crates/atago-admit", "crates/probe"'
refresh_lock "$dir"
expect_gate "crate lain menyalakan insecure-test-seal-key hanya lewat [dev-dependencies] lolos" "$dir" 0 --fast

admit_base="atago-admit v0.1.0 (/w/crates/atago-admit)"
got=0
bash -c 'source "$1" && graph_has_forbidden "$2" "atago-admit" "insecure-test-seal-key"' \
  _ "$GATE_SCRIPT" "$admit_base insecure-test-seal-key" >/dev/null 2>&1 || got=$?
if [[ $got == 0 ]]; then record "matcher admit: fitur aktif terdeteksi" ok
else record "matcher admit: fitur aktif terdeteksi (didapat $got)" bad; fi

got=0
bash -c 'source "$1" && graph_has_forbidden "$2" "atago-admit" "insecure-test-seal-key"' \
  _ "$GATE_SCRIPT" "$admit_base" >/dev/null 2>&1 || got=$?
if [[ $got == 1 ]]; then record "matcher admit: tanpa fitur lolos" ok
else record "matcher admit: tanpa fitur lolos (didapat $got)" bad; fi

echo "== ringkasan: lolos $passed, gagal $failed"
((failed == 0))
