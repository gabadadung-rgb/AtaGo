#!/usr/bin/env bash
# Mutasi manual 6D-2 (ADR-0084). Jalankan dari mana saja; repo di ~/atago.
# Prasyarat: `git add -A` sudah dijalankan agar `git checkout --` mengembalikan versi baru.
set -u
cd ~/atago || exit 1
SRC=crates/atago-admit/src
survived=0

run_pure() { cargo test -p atago-admit --test admit_input_pure --test apply_plan_pure >/tmp/mut.log 2>&1; }
run_db()   { scripts/test_db_worker.sh >/tmp/mut.log 2>&1; }

mutate() {  # $1=nama $2=berkas $3=jenis uji (pure|db) $4=teks lama $5=teks baru
  local name=$1 file=$2 kind=$3 old=$4 new=$5
  python3 - "$file" "$old" "$new" <<'PY'
import sys
path, old, new = sys.argv[1:4]
s = open(path).read()
if s.count(old) != 1:
    sys.exit("POLA TIDAK DITEMUKAN TEPAT SEKALI: " + old)
open(path, "w").write(s.replace(old, new))
PY
  if [ $? -ne 0 ]; then echo "$name: GAGAL MENERAPKAN MUTAN"; git checkout -- "$file"; return; fi
  if [ "$kind" = pure ]; then run_pure; else run_db; fi
  if [ $? -ne 0 ]; then
    echo "$name: TERBUNUH ($(grep -m1 -E '^test .*FAILED|^error(\[|:)' /tmp/mut.log))"
    cp /tmp/mut.log "/tmp/mut-$name.log"
  else
    echo "$name: SELAMAT  <-- periksa"; survived=1
  fi
  git checkout -- "$file"
}

# M1: posisi rantai perangkat diambil dari kolom lain
mutate M1 $SRC/admit_input.rs pure \
  "device_prev_hash: &inbox.prev_hash," "device_prev_hash: &inbox.sig_ed25519,"
# M2: tenant dari baris inbox, bukan dari VerifiedTx
mutate M2 $SRC/admit_material.rs db \
  "let tenant_id = tx.tenant_id();" "let tenant_id = inbox.tenant_id;"
# M3: kepala perangkat selalu nol
mutate M3 $SRC/admit_input.rs pure \
  ".map_or(&UNREAD_DEVICE_HEAD, |found| &found.head)" ".map_or(&UNREAD_DEVICE_HEAD, |_| &UNREAD_DEVICE_HEAD)"
# M4: approver dibuat walau sertifikatnya tidak ada
mutate M4 $SRC/admit_material.rs db \
  "Ok(record.zip(cert))" "Ok(record.zip(cert.or(Some(CertMaterial { cert_cbor: vec![1], owner_sig: [0; 64] }))))"
# M5: rows terisi untuk PendingCausal
mutate M5 $SRC/apply_plan.rs pure \
  "if decision != Decision::AdmitLedger {" "if decision == Decision::Quarantine {"
# M6: Quarantine tanpa quarantine_reason
mutate M6 $SRC/apply_plan.rs pure \
  "quarantine_reason: (decision == Decision::Quarantine)" "quarantine_reason: (decision == Decision::AdmitLedger)"
# M7: kunci owner tidak ada diganti kunci nol
mutate M7 $SRC/admit_material.rs db \
  ".ok_or(WorkerError::OwnerKeyUnavailable)?;" ".unwrap_or([0u8; 32]);"
# M8: reversal_of yang tidak terbaca selalu dianggap None
mutate M8 $SRC/apply_plan.rs pure \
  "Err(_) if decision == Decision::Quarantine => None," "Err(_) => None,"
# M9: PendingCausal tanpa induk tidak lagi dianggap tidak konsisten
mutate M9 $SRC/apply_plan.rs pure \
  "if decision == Decision::PendingCausal && parent.is_none() {" "if false && parent.is_none() {"
# M10: kepala perangkat memakai prev_hash nol
mutate M10 $SRC/apply_plan.rs pure \
  "&Hash32::from_bytes(inbox.prev_hash)," "&Hash32::ZERO,"

echo "--- git status (harus sama seperti sebelum mutasi) ---"
git status --short
exit $survived
