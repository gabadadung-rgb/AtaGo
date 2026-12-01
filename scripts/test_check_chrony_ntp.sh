#!/usr/bin/env bash
# Pengujian deterministik untuk scripts/check_chrony_ntp.sh menggunakan mock chronyc.
set -euo pipefail
export LC_ALL=C

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
TARGET="$SCRIPT_DIR/check_chrony_ntp.sh"

TMP_DIR=$(mktemp -d)
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

make_mock() {
  local name="$1"
  local body="$2"
  local path="$TMP_DIR/$name"
  printf '#!/usr/bin/env bash\nset -euo pipefail\n%s\n' "$body" >"$path"
  chmod 0755 "$path"
  printf '%s' "$path"
}

run_expect() {
  local expected_rc="$1"
  shift
  local rc=0
  "$@" >/dev/null 2>&1 || rc=$?
  if ((rc != expected_rc)); then
    echo "GAGAL: mengharapkan kode keluar $expected_rc, mendapat $rc untuk: $*" >&2
    return 1
  fi
}

MOCK_OK=$(make_mock "chronyc_ok" 'cat <<EOF
Reference ID    : A9FEA97B (169.254.169.123)
Stratum         : 2
Ref time (UTC)  : Tue Dec 01 10:00:00 2026
System time     : 0.000123456 seconds fast of NTP time
Leap status     : Normal
EOF')

MOCK_HIGH_OFFSET=$(make_mock "chronyc_high_offset" 'cat <<EOF
Reference ID    : A9FEA97B (169.254.169.123)
Stratum         : 3
System time     : 0.250000000 seconds slow of NTP time
Leap status     : Normal
EOF')

MOCK_UNSYNC=$(make_mock "chronyc_unsync" 'cat <<EOF
Reference ID    : 00000000 ()
Stratum         : 0
System time     : 0.000000000 seconds fast of NTP time
Leap status     : Not synchronised
EOF')

MOCK_STRATUM16=$(make_mock "chronyc_stratum16" 'cat <<EOF
Reference ID    : A9FEA97B (169.254.169.123)
Stratum         : 16
System time     : 0.000500000 seconds fast of NTP time
Leap status     : Normal
EOF')

run_expect 0 env CHRONYC_BIN="$MOCK_OK" "$TARGET"
run_expect 1 env CHRONYC_BIN="$MOCK_HIGH_OFFSET" "$TARGET"
run_expect 0 env CHRONYC_BIN="$MOCK_HIGH_OFFSET" "$TARGET" --max-offset-ms 300
run_expect 1 env CHRONYC_BIN="$MOCK_UNSYNC" "$TARGET"
run_expect 1 env CHRONYC_BIN="$MOCK_STRATUM16" "$TARGET"
run_expect 1 env CHRONYC_BIN="$TMP_DIR/nonexistent_chronyc" "$TARGET"
run_expect 2 env CHRONYC_BIN="$MOCK_OK" "$TARGET" --max-offset-ms abc
run_expect 2 env CHRONYC_BIN="$MOCK_OK" "$TARGET" --unknown-flag

echo "OK test_check_chrony_ntp (8 skenario lulus)"
