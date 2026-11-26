#!/usr/bin/env bash
# Manual mutation check for the PostgreSQL verify-full tests (Step 6G-5b-1, ADR-0103).
# Each mutant must make scripts/test_postgres_tls.sh fail through a real failing test.
set -uo pipefail
export LC_ALL=C

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TARGET="crates/atago-admit/src/tls_config.rs"
BACKUP="$(mktemp "${TMPDIR:-/tmp}/tls_config.rs.orig.XXXXXX")"
OUT="$(mktemp "${TMPDIR:-/tmp}/mut6g5b1.out.XXXXXX")"
cp "$TARGET" "$BACKUP"

restore() {
    cp "$BACKUP" "$TARGET"
    if cmp -s "$BACKUP" "$TARGET"; then
        echo "PULIH: $TARGET sama dengan salinan asli"
    else
        echo "GAGAL PULIH: $TARGET berbeda dari salinan asli ($BACKUP)" >&2
    fi
    rm -f "$OUT"
}
trap restore EXIT

SURVIVED=0

apply() { # apply <old> <new>
    cp "$BACKUP" "$TARGET"
    OLD="$1" NEW="$2" TARGET="$TARGET" python3 - <<'PY'
import os
p = os.environ["TARGET"]
s = open(p).read()
old, new = os.environ["OLD"], os.environ["NEW"]
assert s.count(old) == 1, "titik mutasi tidak unik/tidak ada: " + repr(old)
open(p, "w").write(s.replace(old, new, 1))
PY
}

run_mutant() { # run_mutant <name> <expected failing tests (regex)>
    local name="$1" expect="$2"
    if ./scripts/test_postgres_tls.sh >"$OUT" 2>&1; then
        echo "SELAMAT (buruk): $name lolos semua uji"
        SURVIVED=1
        return
    fi
    if grep -q "could not compile" "$OUT"; then
        echo "TIDAK SAH: $name tidak dapat dikompilasi"
        SURVIVED=1
        return
    fi
    echo "TERBUNUH: $name. Uji yang gagal:"
    grep -E "^test .* FAILED" "$OUT" | sed 's/^/    /'
    if grep -E "^test .* FAILED" "$OUT" | grep -qE "$expect"; then
        echo "    sesuai harapan ($expect)"
    else
        echo "    TIDAK sesuai harapan ($expect)"
        SURVIVED=1
    fi
}

echo "== M1: verifikasi rantai sertifikat dimatikan"
apply "builder.set_verify(SslVerifyMode::PEER);" "builder.set_verify(SslVerifyMode::NONE);"
run_mutant "M1" "a_wrong_ca_is_refused"

echo "== M2: pencocokan nama host dimatikan"
apply "Ok(MakeTlsConnector::new(ssl_connector))" \
"let mut connector = MakeTlsConnector::new(ssl_connector);
    connector.set_callback(|config, _| {
        config.set_verify_hostname(false);
        Ok(())
    });
    Ok(connector)"
run_mutant "M2" "a_host_name_not_in_the_certificate_is_refused"

echo "== M3: pemeriksaan masa berlaku sertifikat dimatikan (rantai tetap diverifikasi)"
apply "builder.set_verify(SslVerifyMode::PEER);" \
"builder.set_verify(SslVerifyMode::PEER);
    let _ = builder
        .verify_param_mut()
        .set_flags(openssl::x509::verify::X509VerifyFlags::NO_CHECK_TIME);"
run_mutant "M3" "an_expired_server_certificate_is_refused"

cp "$BACKUP" "$TARGET"
echo "== kontrol: kode asli harus hijau"
if ./scripts/test_postgres_tls.sh >"$OUT" 2>&1 && grep -q "POSTGRES TLS TEST PASSED" "$OUT"; then
    echo "OK: kode asli hijau"
else
    echo "GAGAL: kode asli tidak hijau setelah mutasi" >&2
    SURVIVED=1
fi

if [[ "$SURVIVED" -eq 0 ]]; then
    echo "MUTATION CHECK PASSED"
else
    echo "MUTATION CHECK FAILED" >&2
    exit 1
fi
