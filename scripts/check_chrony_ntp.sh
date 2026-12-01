#!/usr/bin/env bash
# Memeriksa sinkronisasi jam NTP/chrony (ADR-0098, ADR-0131, SAD v0.4.7 §8.4).
# Fail-closed bila chronyc tidak tersedia, belum sinkron, stratum >= 16, atau offset melebihi batas.
#
# Pemakaian: scripts/check_chrony_ntp.sh [--max-offset-ms <angka_positif>]
# Kode keluar: 0 sinkron dalam batas, 1 tidak sinkron / di luar batas, 2 argumen salah.
set -euo pipefail
export LC_ALL=C

readonly EXIT_OK=0
readonly EXIT_OUT_OF_SYNC=1
readonly EXIT_USAGE=2

CHRONYC_BIN="${CHRONYC_BIN:-chronyc}"
max_offset_ms=100
show_help=0

usage() {
  echo "Pemakaian: scripts/check_chrony_ntp.sh [--max-offset-ms <angka_positif>]" >&2
}

parse_args() {
  while (($# > 0)); do
    case "$1" in
      --max-offset-ms)
        if (($# < 2)); then
          usage
          return "$EXIT_USAGE"
        fi
        if [[ ! $2 =~ ^[1-9][0-9]*$ ]]; then
          echo "GAGAL: --max-offset-ms harus bilangan bulat positif (ms)." >&2
          return "$EXIT_USAGE"
        fi
        max_offset_ms="$2"
        shift 2
        ;;
      -h|--help)
        show_help=1
        return "$EXIT_OK"
        ;;
      *)
        echo "GAGAL: argumen tidak dikenal: $1" >&2
        usage
        return "$EXIT_USAGE"
        ;;
    esac
  done
  return "$EXIT_OK"
}

main() {
  local rc=0
  parse_args "$@" || rc=$?
  if ((rc != 0)); then
    return "$rc"
  fi
  if ((show_help == 1)); then
    usage
    return "$EXIT_OK"
  fi

  if ! command -v "$CHRONYC_BIN" >/dev/null 2>&1; then
    echo "GAGAL: utilitas '$CHRONYC_BIN' tidak ditemukan; jam NTP belum terverifikasi." >&2
    return "$EXIT_OUT_OF_SYNC"
  fi

  local tracking_out
  if ! tracking_out=$("$CHRONYC_BIN" tracking 2>&1); then
    echo "GAGAL: perintah '$CHRONYC_BIN tracking' gagal: $tracking_out" >&2
    return "$EXIT_OUT_OF_SYNC"
  fi

  local awk_out
  if ! awk_out=$(
    printf '%s\n' "$tracking_out" | awk -v max_ms="$max_offset_ms" '
      function trim(s) {
        sub(/^[[:space:]]+/, "", s)
        sub(/[[:space:]]+$/, "", s)
        return s
      }
      {
        idx = index($0, ":")
        if (idx == 0) next
        key = trim(substr($0, 1, idx - 1))
        val = trim(substr($0, idx + 1))
        if (key == "Reference ID") ref_id = val
        else if (key == "Stratum") stratum = val
        else if (key == "Leap status") leap = val
        else if (key == "System time") sys_time = val
      }
      END {
        if (ref_id == "" || ref_id ~ /^00000000([[:space:]]|\(|$)/) {
          print "Reference ID kosong atau nol (belum terikat ke sumber NTP)" > "/dev/stderr"
          exit 1
        }
        if (stratum !~ /^[0-9]+$/ || (stratum + 0) < 1 || (stratum + 0) >= 16) {
          print "Stratum tidak valid untuk produksi: " stratum > "/dev/stderr"
          exit 1
        }
        if (leap != "Normal") {
          print "Leap status bukan Normal: " leap > "/dev/stderr"
          exit 1
        }
        n = split(sys_time, parts, /[[:space:]]+/)
        if (n < 2 || parts[1] !~ /^[+-]?[0-9]+(\.[0-9]+)?$/ || parts[2] != "seconds") {
          print "Format System time tidak dikenali: " sys_time > "/dev/stderr"
          exit 1
        }
        sec = parts[1] + 0.0
        if (sec < 0) sec = -sec
        offset_ms = sec * 1000.0
        if (offset_ms > (max_ms + 0.0)) {
          printf "Offset jam %.3f ms melebihi batas %d ms\n", offset_ms, max_ms > "/dev/stderr"
          exit 1
        }
        printf "stratum=%d offset_ms=%.3f max_ms=%d leap=%s", stratum + 0, offset_ms, max_ms, leap
      }
    '
  ); then
    echo "GAGAL: verifikasi jam NTP ditolak." >&2
    return "$EXIT_OUT_OF_SYNC"
  fi

  echo "OK check_chrony_ntp ($awk_out)"
  return "$EXIT_OK"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main "$@"
fi
