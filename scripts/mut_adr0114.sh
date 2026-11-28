#!/usr/bin/env bash
set -Eeuo pipefail
export LC_ALL=C

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/atago-mut-adr0114.XXXXXX")"
trap 'rm -rf -- "$TMP_DIR"' EXIT

tar --exclude='target' --exclude='.git' -cf - -C "$ROOT_DIR" . | tar -xf - -C "$TMP_DIR"
mkdir -p "$TMP_DIR/.orig"
cp "$TMP_DIR/crates/atago-admit/src/apply_plan.rs" "$TMP_DIR/.orig/"
export CARGO_TARGET_DIR="$TMP_DIR/target"

(cd "$TMP_DIR" && cargo test -p atago-admit --test process_outcome_pure >/dev/null)

cp "$TMP_DIR/.orig/apply_plan.rs" "$TMP_DIR/crates/atago-admit/src/apply_plan.rs"
python3 -c 'import sys; from pathlib import Path; p=Path(sys.argv[1]); s=p.read_text(); assert sys.argv[2] in s; p.write_text(s.replace(sys.argv[2], sys.argv[3], 1))'     "$TMP_DIR/crates/atago-admit/src/apply_plan.rs"     "plan_as_quarantine(plan, QuarantineReason::NoJournalRows)"     "plan_as_quarantine(plan, QuarantineReason::EntryIdCollision)"

if (cd "$TMP_DIR" && cargo test -p atago-admit --test process_outcome_pure) >/dev/null 2>&1; then
    echo "BERTAHAN mutan: M5 salah label EntryIdCollision" >&2
    exit 1
fi
echo "  TERBUNUH mutan: M5 salah label EntryIdCollision"
echo "OK mut_adr0114 (mutan murni terbunuh; uji DB memerlukan biner PostgreSQL 18)"
