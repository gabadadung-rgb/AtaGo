#!/usr/bin/env python3
"""Static & architectural security contract tests for Web Class B (`apps/web/`, ADR-0141)."""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
INDEX_HTML = ROOT / "index.html"


def fail(msg: str) -> None:
    print(f"GAGAL: {msg}", file=sys.stderr)
    sys.exit(1)


def check_zero_browser_secrets() -> None:
    forbidden_dot_access = re.compile(
        r"\b(?:window\.|globalThis\.|self\.|navigator\.storage\.)"
        r"(?:localStorage|sessionStorage|indexedDB|caches|getDirectory)\b"
    )
    forbidden_crypto_ops = re.compile(
        r"\b(?:generateKey|deriveKey|deriveBits|subtle\.sign|subtle\.encrypt|subtle\.decrypt)\b"
    )
    for ts_file in sorted(SRC_DIR.glob("*.ts")):
        content = ts_file.read_text(encoding="utf-8")
        if forbidden_dot_access.search(content):
            fail(f"{ts_file.name}: akses langsung penyimpanan browser terlarang ditemukan")
        if forbidden_crypto_ops.search(content):
            fail(f"{ts_file.name}: operasi kunci privat/simetris WebCrypto terlarang ditemukan")


def check_zero_float_money() -> None:
    forbidden_floats = re.compile(r"\b(?:parseFloat|Number\(|Math\.)\b")
    for ts_file in sorted(SRC_DIR.glob("*.ts")):
        content = ts_file.read_text(encoding="utf-8")
        for line in content.splitlines():
            if "Number(value)" in line or "Number(arg)" in line:
                # Bounded CBOR integer tag conversion after explicit range guard
                continue
            if forbidden_floats.search(line):
                fail(f"{ts_file.name}: aritmetika float/Number terlarang: {line.strip()}")


def check_webauthn_and_csp() -> None:
    webauthn_src = (SRC_DIR / "webauthn_fido2.ts").read_text(encoding="utf-8")
    if webauthn_src.count('userVerification: "required"') < 2:
        fail("webauthn_fido2.ts wajib menyetel userVerification: 'required' pada create() dan get()")
    if "AUTH_DATA_UV_FLAG = 0x04" not in webauthn_src:
        fail("webauthn_fido2.ts wajib memverifikasi bit UV (0x04) pada authenticatorData")

    html_src = INDEX_HTML.read_text(encoding="utf-8")
    if 'http-equiv="Content-Security-Policy"' not in html_src:
        fail("index.html wajib memuat header meta Content-Security-Policy")
    if "'unsafe-inline'" in html_src or "'unsafe-eval'" in html_src:
        fail("index.html tidak boleh mengizinkan unsafe-inline atau unsafe-eval")
    if re.search(r"<script[^>]*>(?!\s*</script>)", html_src):
        fail("index.html tidak boleh memuat inline script")
    if re.search(r"\bstyle\s*=", html_src):
        fail("index.html tidak boleh memuat inline style attribute")


def check_lane_b_wire_alignment() -> None:
    client_src = (SRC_DIR / "lane_b_client.ts").read_text(encoding="utf-8")
    required_paths = [
        "/v1/b/vt/policy",
        "/v1/b/webauthn/register",
        "/v1/b/vt/challenge",
        "/v1/b/vt/events",
    ]
    for path in required_paths:
        if path not in client_src:
            fail(f"lane_b_client.ts kehilangan endpoint {path}")
    if 'credentials: "include"' not in client_src:
        fail("lane_b_client.ts wajib menyetel credentials: 'include' untuk cookie HttpOnly")

    required_wire_keys = [
        "actor_challenge_id",
        "actor_credential_id",
        "actor_authenticator_data",
        "actor_client_data_json",
        "actor_signature",
        "approver_actor_id",
        "approver_challenge_id",
        "approver_credential_id",
        "approver_authenticator_data",
        "approver_client_data_json",
        "approver_signature",
        "actor_witness_id",
        "approver_witness_id",
    ]
    for key in required_wire_keys:
        if f'"{key}"' not in client_src:
            fail(f"lane_b_client.ts kehilangan kunci wire CBOR '{key}'")


def main() -> None:
    check_zero_browser_secrets()
    check_zero_float_money()
    check_webauthn_and_csp()
    check_lane_b_wire_alignment()
    print("OK web_security_contract_test (0 secrets, 0 float money, FIDO2 UV=required, CSP strict)")


if __name__ == "__main__":
    main()
