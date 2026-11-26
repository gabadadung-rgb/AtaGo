#!/usr/bin/env bash
# Manual mutation check for OpenBao https:// and the strict HTTP response reader
# (Step 6G-5b-2, ADR-0103). Each mutant must make a real test fail.
set -uo pipefail
export LC_ALL=C

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TLS_CFG="crates/atago-admit/src/tls_config.rs"
SIGNER="crates/atago-admit/src/openbao_seal_signer.rs"
HTTP_RESP="crates/atago-admit/src/http_response.rs"
FILES=("$TLS_CFG" "$SIGNER" "$HTTP_RESP")
BACKUPS=()
for f in "${FILES[@]}"; do
    b="$(mktemp "${TMPDIR:-/tmp}/mut6g5b2.orig.XXXXXX")"
    cp "$f" "$b"
    BACKUPS+=("$b")
done
OUT="$(mktemp "${TMPDIR:-/tmp}/mut6g5b2.out.XXXXXX")"

restore_all() {
    local i
    for i in "${!FILES[@]}"; do
        cp "${BACKUPS[$i]}" "${FILES[$i]}"
        if cmp -s "${BACKUPS[$i]}" "${FILES[$i]}"; then
            echo "PULIH: ${FILES[$i]} sama dengan salinan asli"
        else
            echo "GAGAL PULIH: ${FILES[$i]} berbeda dari salinan asli (${BACKUPS[$i]})" >&2
        fi
    done
}
cleanup() {
    restore_all
    rm -f "$OUT"
}
trap cleanup EXIT

SURVIVED=0

apply() { # apply <target> <old> <new>
    restore_all >/dev/null
    TARGET="$1" OLD="$2" NEW="$3" python3 -c '
import os
p = os.environ["TARGET"]
s = open(p).read()
old, new = os.environ["OLD"], os.environ["NEW"]
assert s.count(old) == 1, "titik mutasi tidak unik/tidak ada: " + repr(old)
open(p, "w").write(s.replace(old, new, 1))
'
}

run_mutant() { # run_mutant <name> <expected failing tests (regex)> <command...>
    local name="$1" expect="$2"
    shift 2
    if "$@" >"$OUT" 2>&1; then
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

mutate_and_run() { # mutate_and_run <name> <expect> <target> <old> <new> <command...>
    local name="$1" expect="$2" target="$3" old="$4" new="$5"
    shift 5
    if ! apply "$target" "$old" "$new"; then
        echo "GAGAL PASANG: $name (titik mutasi tidak cocok)" >&2
        SURVIVED=1
        return
    fi
    run_mutant "$name" "$expect" "$@"
}

TLS_RUN=(./scripts/test_openbao_tls.sh)
HTTP_RUN=(cargo test -p atago-admit --test http_response_pure --locked)
PURE_RUN=(cargo test -p atago-admit --locked --test openbao_signer_pure --test openbao_url_pure --test openbao_tls_pure --test cli_openbao_ca_pure --test openbao_scheme_guard_pure)

echo "== M1: verifikasi rantai sertifikat dimatikan"
mutate_and_run "M1" "a_wrong_ca_is_refused" "$TLS_CFG" \
    'builder.set_verify(SslVerifyMode::PEER);' \
    'builder.set_verify(SslVerifyMode::NONE);' \
    "${TLS_RUN[@]}"

echo "== M2: pencocokan nama host dimatikan"
mutate_and_run "M2" "an_address_not_in_the_certificate_is_refused" "$SIGNER" \
    '        let mut stream = self
            .connector
            .connect(&endpoint.tls_server_name, tcp)
' \
    '        let mut cfg = self
            .connector
            .configure()
            .map_err(|_| TransitTransportError::TlsHandshakeFailed)?;
        cfg.set_verify_hostname(false);
        let mut stream = cfg
            .connect(&endpoint.tls_server_name, tcp)
' \
    "${TLS_RUN[@]}"

echo "== M3: pemeriksaan masa berlaku sertifikat dimatikan (rantai tetap diverifikasi)"
mutate_and_run "M3" "an_expired_server_certificate_is_refused" "$TLS_CFG" \
    'builder.set_verify(SslVerifyMode::PEER);' \
    'builder.set_verify(SslVerifyMode::PEER);
    let _ = builder
        .verify_param_mut()
        .set_flags(openssl::x509::verify::X509VerifyFlags::NO_CHECK_TIME);' \
    "${TLS_RUN[@]}"

echo "== M4: pemeriksaan panjang Content-Length dibuang"
mutate_and_run "M4" "body_shorter_than_content_length_is_refused|body_longer_than_content_length_is_refused" "$HTTP_RESP" \
    'Framing::Length(expected) if body.len() == expected =>' \
    'Framing::Length(_expected) if true =>' \
    "${HTTP_RUN[@]}"

echo "== M5: chunked tanpa 0-chunk penutup diterima"
mutate_and_run "M5" "truncated_chunked_body_is_refused" "$HTTP_RESP" \
    'let (size_line, after_size) = rest.split_once(LINE_END).ok_or(MALFORMED)?;' \
    'let Some((size_line, after_size)) = rest.split_once(LINE_END) else {
            return Ok(out);
        };' \
    "${HTTP_RUN[@]}"

echo "== M6: penjaga skema TcpTransitTransport dibuang (belum pasti terbunuh)"
mutate_and_run "M6" "." "$SIGNER" \
    '        if endpoint.scheme != EndpointScheme::Http {
            // Plain TCP must never carry the token to an https endpoint.
            return Err(TransitTransportError::NetworkOrTimeout);
        }
' \
    '' \
    "${PURE_RUN[@]}"

restore_all
echo "== kontrol: kode asli harus hijau"
CONTROL_OK=1
"${TLS_RUN[@]}" >"$OUT" 2>&1 && grep -q "OPENBAO TLS TEST PASSED" "$OUT" || CONTROL_OK=0
"${HTTP_RUN[@]}" >"$OUT" 2>&1 || CONTROL_OK=0
"${PURE_RUN[@]}" >"$OUT" 2>&1 || CONTROL_OK=0
if [[ "$CONTROL_OK" -eq 1 ]]; then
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
