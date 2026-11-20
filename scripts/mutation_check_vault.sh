#!/usr/bin/env bash
# Mutation check for the vault modules (ADR-0055). Repeatable replacement of the manual run in
# ADR-0054. Each mutant changes one place, runs the vault tests and doctests, then restores the file.
# Usage: scripts/mutation_check_vault.sh
# Exit codes: 0 every mutant killed (or expected to survive), 1 unexpected survivor or compile
# error, 2 a mutant pattern was not found exactly once or the baseline is not green.
# Limit: only as strong as the mutants chosen. Runs on one machine.
set -euo pipefail
export LC_ALL=C
cd "$(dirname "${BASH_SOURCE[0]}")/.."
exec python3 - "$@" << 'PY'
import hashlib, pathlib, re, subprocess, sys

ROOT = pathlib.Path.cwd()
REPORT = ROOT / "docs/adr/0059-mutation-report.txt"
GATE = "crates/atago-core/src/vault_gate.rs"
IDLE = "crates/atago-core/src/idle_lock.rs"
PIN = "crates/atago-core/src/pin_guard.rs"
EXPECTED_SURVIVORS = {"P02", "G11"}

BASE = ["cargo", "test", "-p", "atago-core", "--features", "foundation-ed25519", "--no-fail-fast"]
TEST_CMD = BASE + ["--test", "vault_gate", "--test", "vault_idle_lock", "--test", "vault_pin_guard", "--test", "vault_key_wipe", "--test", "vault_pin_persistence"]
DOC_CMD = BASE + ["--doc"]

LOCK_TOUCH = "        self.require_unlocked(now)?;\n        self.last_activity = Some(now.0);\n"
UNLOCK_SIG = "    pub(crate) fn unlock(&mut self, now: MonotonicMicros) {\n        self.last_activity = Some(now.0);\n    }"

MUTANTS = [
    ("G01", GATE, "                self.idle.force_lock();\n", ""),
    ("G02", GATE, "        self.pin.record_success()?;\n", ""),
    ("G03", GATE, "        self.idle.unlock(now);\n", ""),
    ("G04", GATE,
     "            Ok(PinAttempt::Wrong) => Ok(self.reject_pin()),\n            Ok(PinAttempt::Correct) => self.accept_pin(now, next),\n",
     "            Ok(PinAttempt::Wrong) => self.accept_pin(now, next),\n            Ok(PinAttempt::Correct) => Ok(self.reject_pin()),\n"),
    ("G05", GATE, "    pub fn is_wipe_required(&self) -> bool {\n        self.pin.is_wipe_required()\n    }",
     "    pub fn is_wipe_required(&self) -> bool {\n        false\n    }"),
    ("G06", GATE, "        self.idle.lock_on_shift_change();\n", ""),
    ("G07", GATE, "        self.idle.touch(now)\n", "        let _ = now;\n        Ok(())\n"),
    ("G08", GATE, "        self.idle.require_unlocked(now)\n", "        let _ = now;\n        Ok(())\n"),
    ("G09", GATE, "        self.idle.state(now)\n", "        let _ = now;\n        LockState::Unlocked\n"),
    ("G10", GATE,
     "PinOutcome::Rejected { remaining } => SubmitPinOutcome::Rejected { remaining },",
     "PinOutcome::Rejected { remaining } => SubmitPinOutcome::Rejected { remaining: remaining.saturating_add(1) },"),
    ("I01", IDLE, "Some(idle) if idle < self.timeout_micros", "Some(idle) if idle <= self.timeout_micros"),
    ("I02", IDLE, "timeout_secs == 0 || ", ""),
    ("I03", IDLE, "timeout_secs > IDLE_LOCK_TIMEOUT_SECS", "timeout_secs > IDLE_LOCK_TIMEOUT_SECS + 1"),
    ("I04", IDLE,
     "            _ => {\n                self.force_lock();\n                LockState::Locked\n            }",
     "            _ => LockState::Locked,"),
    ("I05", IDLE, LOCK_TOUCH, "        self.last_activity = Some(now.0);\n"),
    ("I06", IDLE, LOCK_TOUCH, "        self.require_unlocked(now)?;\n"),
    ("I07", IDLE, "            LockState::Unlocked => Ok(()),\n",
     "            LockState::Unlocked => {\n                self.last_activity = Some(now.0);\n                Ok(())\n            }\n"),
    ("I08", IDLE, "    pub(crate) fn force_lock(&mut self) {\n        if self.last_activity.take().is_some() {\n            self.key_wipe_pending = true;\n        }\n    }",
     "    pub(crate) fn force_lock(&mut self) {}"),
    ("I09", IDLE, "    pub fn lock_on_shift_change(&mut self) {\n        self.force_lock();\n    }", "    pub fn lock_on_shift_change(&mut self) {}"),
    ("I10", IDLE, UNLOCK_SIG, "    pub(crate) fn unlock(&mut self, now: MonotonicMicros) {\n        let _ = now;\n    }"),
    ("I11", IDLE, UNLOCK_SIG,
     "    pub(crate) fn unlock(&mut self, now: MonotonicMicros) {\n        self.last_activity = Some(now.0.saturating_add(1));\n    }"),
    ("I12", IDLE, ".checked_mul(MICROS_PER_SEC)", ".checked_mul(MICROS_PER_SEC + 1)"),
    ("I13", IDLE, "now.0.checked_sub(last)", "Some(now.0.saturating_sub(last))"),
    ("I14", IDLE, "pub(crate) fn unlock(", "pub fn unlock("),
    ("P01", PIN, "self.consecutive_failures >= MAX_PIN_ATTEMPTS", "self.consecutive_failures > MAX_PIN_ATTEMPTS"),
    ("P02", PIN, "            .saturating_add(1)\n            .min(MAX_PIN_ATTEMPTS);", "            .saturating_add(1);"),
    ("P03", PIN, "        self.consecutive_failures = 0;\n", ""),
    ("P04", PIN, "        if self.is_wipe_required() {\n            return Err(DomainError::PinWipeRequired);\n        }\n", ""),
    ("P05", PIN, ".saturating_add(1)", ".saturating_add(2)"),
    ("P06", PIN, "Some(remaining) if remaining > 0", "Some(remaining) if remaining > 1"),
    ("B01", IDLE, "            self.key_wipe_pending = true;\n", ""),
    ("B02", IDLE, "self.last_activity.take().is_some()", "self.last_activity.take().is_some() || true"),
    ("B03", IDLE, "core::mem::take(&mut self.key_wipe_pending)", "self.key_wipe_pending"),
    ("B04", IDLE, "core::mem::take(&mut self.key_wipe_pending)", "true"),
    ("B05", IDLE, UNLOCK_SIG,
     "    pub(crate) fn unlock(&mut self, now: MonotonicMicros) {\n        self.last_activity = Some(now.0);\n        self.key_wipe_pending = false;\n    }"),
    ("B06", GATE, "        let _ = self.idle.state(now);\n", ""),
    ("B07", GATE, "self.idle.take_key_wipe_request()", "false"),
    ("B08", IDLE,
     "            _ => {\n                self.force_lock();\n                LockState::Locked\n            }",
     "            _ => {\n                self.last_activity = None;\n                LockState::Locked\n            }"),
    ("G11", GATE, "self.pin.record_success()?;", "let _ = self.pin.record_success();"),
    ("G12", GATE, "        if self.pin.is_wipe_required() {\n            self.idle.force_lock();\n        }\n", ""),
    ("G13", GATE, "        if self.pin.is_wipe_required() {\n            return Err(DomainError::PinWipeRequired);\n        }\n", ""),
    ("P07", PIN, "consecutive_failures: consecutive_failures.min(MAX_PIN_ATTEMPTS)", "consecutive_failures: consecutive_failures"),
    ("P08", PIN, ".map_or(MAX_PIN_ATTEMPTS, |n| n.min(MAX_PIN_ATTEMPTS))", ".map_or(MAX_PIN_ATTEMPTS, |n| n)"),
    ("S01", GATE, "        self.store.persist(next)?;\n", ""),
    ("S02", GATE, "        self.store.persist(next)?;\n        match verify() {\n",
     "        let verdict = verify();\n        self.store.persist(next)?;\n        match verdict {\n"),
    ("S03", GATE, "self.store.persist(0)", "Ok::<(), DomainError>(())"),
    ("S04", GATE, "StoredPinState::Unreadable => PinGuard::from_persisted(MAX_PIN_ATTEMPTS),", "StoredPinState::Unreadable => PinGuard::new(),"),
    ("S05", GATE, "                self.sync_to(next);\n                Err(error)", "                Err(error)"),
    ("S06", GATE, "            self.sync_to(next);\n            return Err(error);", "            return Err(error);"),
    ("S07", GATE, "match store.load()? {", "match store.load().unwrap_or(StoredPinState::NotProvisioned) {"),
    ("S08", GATE, "self.store.persist(next)?;", "self.store.persist(self.pin.consecutive_failures())?;"),
]


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def run(cmd):
    p = subprocess.run(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return p.returncode, p.stdout


def parse(out):
    binaries, red, passed, current = [], 0, 0, "?"
    for line in out.splitlines():
        m = re.match(r"\s*Running (\S+)", line)
        if m:
            current = m.group(1)
        if "Doc-tests" in line:
            current = "doctest"
        m = re.search(r"test result: FAILED\. (\d+) passed; (\d+) failed", line)
        if m:
            red += int(m.group(2))
            passed += int(m.group(1))
            binaries.append(current)
        m = re.search(r"test result: ok\. (\d+) passed", line)
        if m:
            passed += int(m.group(1))
    return binaries, red, passed


originals = {}
for rel in {m[1] for m in MUTANTS}:
    originals[rel] = (ROOT / rel).read_text()
hashes = {rel: sha(text) for rel, text in originals.items()}

bad = [m[0] for m in MUTANTS if originals[m[1]].count(m[2]) != 1]
if bad:
    print("BERHENTI: pola tidak ditemukan tepat satu kali untuk:", ", ".join(bad), file=sys.stderr)
    sys.exit(2)

rc1, o1 = run(TEST_CMD)
rc2, o2 = run(DOC_CMD)
_, _, base_passed = parse(o1 + o2)
if rc1 != 0 or rc2 != 0:
    print("BERHENTI: baseline tidak hijau.", file=sys.stderr)
    sys.exit(2)

lines = [f"=== mutation_check_vault.sh ({len(MUTANTS)} mutan: G01-G13, I01-I14, P01-P08, B01-B08, S01-S08)",
         "=== baseline", f"exit=0 passed={base_passed} failed=0"]
unexpected, killed, survived_expected = [], 0, 0
try:
    for mid, rel, old, new in MUTANTS:
        path = ROOT / rel
        path.write_text(originals[rel].replace(old, new))
        try:
            rc1, o1 = run(TEST_CMD)
            rc2, o2 = run(DOC_CMD)
        finally:
            path.write_text(originals[rel])
        clean = "clean" if sha(path.read_text()) == hashes[rel] else "DIRTY"
        out = o1 + o2
        binaries, red, _ = parse(out)
        code = rc1 or rc2
        if "could not compile" in out:
            status = "COMPILE_ERROR"
            unexpected.append(mid)
        elif code != 0:
            status = "KILLED"
            killed += 1
        elif mid in EXPECTED_SURVIVORS:
            status = "SURVIVED (setara, diharapkan)"
            survived_expected += 1
        else:
            status = "SURVIVED"
            unexpected.append(mid)
        if clean != "clean":
            unexpected.append(mid + "-DIRTY")
        lines.append(f"{mid}: {status} exit={code} red={red} restore={clean}")
        lines.append("    binaries: " + " ".join(binaries))
        print(lines[-2], flush=True)
finally:
    for rel, text in originals.items():
        (ROOT / rel).write_text(text)

lines.append(f"=== ringkasan: {killed} terbunuh, {survived_expected} selamat (setara), "
             f"{len(unexpected)} tidak terduga dari {len(MUTANTS)} mutan")
if unexpected:
    lines.append("TIDAK TERDUGA: " + " ".join(unexpected))
REPORT.write_text("\n".join(lines) + "\n")
print(lines[-1] if not unexpected else lines[-2] + "\n" + lines[-1])
sys.exit(1 if unexpected else 0)
PY
