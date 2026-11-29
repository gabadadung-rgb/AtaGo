#!/usr/bin/env bash
# Mutan ADR-0120 irisan C3. Sah "TERBUNUH" hanya bila ada "test result: FAILED".
set -u
cd "$(dirname "$0")/.."
TESTS="db_journal_policy db_quarantine_collision_empty"
LOGDIR=/tmp/mut_c3
mkdir -p "$LOGDIR"

run_tests() {
    ATAGO_DB_TESTS="$TESTS" bash scripts/test_db_worker.sh > "$1" 2>&1
}

if ! git diff --quiet -- crates/atago-admit/src; then
    echo "ABORT: crates/atago-admit/src tidak bersih"
    exit 1
fi

echo "=== BASELINE ==="
run_tests "$LOGDIR/baseline.log"
if ! grep -q "WORKER DATABASE TEST PASSED" "$LOGDIR/baseline.log"; then
    echo "BASELINE TIDAK HIJAU, berhenti"
    grep -E "^test .*FAILED|panicked|^error" "$LOGDIR/baseline.log" | head -20
    exit 1
fi
grep -E "test result" "$LOGDIR/baseline.log"

killed=0
total=0
mutate() {
    local name="$1" file="$2" old="$3" new="$4"
    total=$((total + 1))
    echo
    echo "=== $name ($file) ==="
    cp "$file" "$LOGDIR/backup.rs"
    if ! python3 - "$file" "$old" "$new" <<'PY'
import sys
path, old, new = sys.argv[1:4]
s = open(path, encoding="utf-8").read()
if s.count(old) != 1:
    sys.exit(1)
open(path, "w", encoding="utf-8").write(s.replace(old, new, 1))
PY
    then
        echo ">>> POLA TIDAK COCOK, tidak ada yang diubah"
        return
    fi
    local log="$LOGDIR/$name.log"
    run_tests "$log"
    if grep -q "test result: FAILED" "$log"; then
        echo ">>> TERBUNUH"
        killed=$((killed + 1))
        grep -E "^test .* FAILED" "$log" | sort -u
    elif grep -q "could not compile" "$log"; then
        echo ">>> GALAT KOMPILASI (tidak sah)"
        grep -E "^error" -A6 "$log" | head -20
    elif grep -q "WORKER DATABASE TEST PASSED" "$log"; then
        echo ">>> SELAMAT (uji tidak menangkap mutan)"
    else
        echo ">>> TANPA HASIL UJI (infrastruktur?)"
        tail -15 "$log"
    fi
    cp "$LOGDIR/backup.rs" "$file"
}

JP=crates/atago-admit/src/journal_plan.rs
AP=crates/atago-admit/src/apply_plan.rs
PR=crates/atago-admit/src/pending_reprocess.rs

mutate M1_rows_meaning_flipped "$JP" \
    "match (plan.journal_policy, plan.rows.is_empty())" \
    "match (plan.journal_policy, !plan.rows.is_empty())"
mutate M2_forbidden_label_wrong "$JP" \
    "JournalPolicy::Forbidden => JOURNAL_POLICY_FORBIDDEN," \
    "JournalPolicy::Forbidden => JOURNAL_POLICY_REQUIRED,"
mutate M3_registry_ignored "$AP" \
    "journal_policy: registry.journal_policy(view.event_type)," \
    "journal_policy: JournalPolicy::Required,"
mutate M4_required_label_wrong "$JP" \
    "JournalPolicy::Required => JOURNAL_POLICY_REQUIRED," \
    "JournalPolicy::Required => JOURNAL_POLICY_FORBIDDEN,"
mutate M5_reprocess_skips_normalize "$PR" \
    "normalize_journal_plan(plan) else {" \
    "Ok::<ApplyPlan, WorkerError>(plan.clone()) else {"

echo
echo "=== RINGKASAN: $killed dari $total mutan TERBUNUH ==="
echo "=== PULIH? (harus kosong) ==="
git diff --stat -- crates
git status --short
