#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

SR_FILE="crates/atago-core/src/sales_return.rs"
JM_FILE="crates/atago-core/src/sales_return_journal_match.rs"
BACKUP_DIR="$(mktemp -d)"

cleanup() {
  cp "$BACKUP_DIR/sales_return.rs" "$SR_FILE"
  cp "$BACKUP_DIR/sales_return_journal_match.rs" "$JM_FILE"
  rm -rf "$BACKUP_DIR"
}
trap cleanup EXIT

cp "$SR_FILE" "$BACKUP_DIR/sales_return.rs"
cp "$JM_FILE" "$BACKUP_DIR/sales_return_journal_match.rs"

killed=0
survived=0

run_mutant() {
  local id="$1"
  local file="$2"
  local old="$3"
  local new="$4"
  cp "$BACKUP_DIR/$(basename "$file")" "$file"
  python3 - "$file" "$old" "$new" << 'PY'
import sys
from pathlib import Path
path = Path(sys.argv[1])
old, new = sys.argv[2], sys.argv[3]
text = path.read_text()
assert old in text, f"Pattern not found in {path}: {old}"
path.write_text(text.replace(old, new, 1))
PY
  if cargo test -p atago-core --test sales_return_contract --locked >/dev/null 2>&1; then
    echo "SURVIVED: $id"
    survived=$((survived + 1))
  else
    echo "KILLED:   $id"
    killed=$((killed + 1))
  fi
}

run_mutant "M01_step_up_optional" "$SR_FILE" \
  "StepUpPolicy::Required," \
  "StepUpPolicy::NotRequired,"
run_mutant "M02_allow_nonzero_threshold" "$SR_FILE" \
  "|| step_up.threshold_value != 0" \
  "|| false"
run_mutant "M03_skip_observed_match" "$SR_FILE" \
  "|| step_up.observed_value != total_refund_minor" \
  "|| false"
run_mutant "M04_allow_ar_without_customer" "$SR_FILE" \
  "RefundMethod::ArCredit | RefundMethod::CustomerAdvance" \
  "RefundMethod::CustomerAdvance"
run_mutant "M05_allow_duplicate_serials" "$SR_FILE" \
  "if !seen_serials.insert(owned.clone()) {" \
  "if false && !seen_serials.insert(owned.clone()) {"
run_mutant "M06_allow_fractional_serials" "$SR_FILE" \
  "if base_qty_scaled.checked_rem(INVENTORY_QTY_SCALE) != Some(0) {" \
  "if false && base_qty_scaled.checked_rem(INVENTORY_QTY_SCALE) != Some(0) {"
run_mutant "M07_wrong_bank_account" "$JM_FILE" \
  "RefundMethod::BankTransfer => ACCOUNT_BANK_TRANSFER," \
  "RefundMethod::BankTransfer => ACCOUNT_CASH_DRAWER,"
run_mutant "M08_skip_credit_match" "$JM_FILE" \
  "if matched.credit_amount != expected_total || total_debit != expected_total {" \
  "if total_debit != expected_total {"
run_mutant "M09_skip_debit_match" "$JM_FILE" \
  "if matched.credit_amount != expected_total || total_debit != expected_total {" \
  "if matched.credit_amount != expected_total {"

echo "Summary: killed=$killed survived=$survived"
test "$survived" -eq 0
