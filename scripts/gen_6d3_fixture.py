#!/usr/bin/env python3
"""Fills the ML-DSA-65 constants in crates/atago-admit/tests/production_fixture/mod.rs.
Run once from the repo root, then commit the result. Do not edit by hand."""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORE = ROOT / "crates/atago-core/tests"
FIXTURE = ROOT / "crates/atago-admit/tests/production_fixture/mod.rs"


def const_str(text, name):
    m = re.search(r'pub\s+const\s+' + re.escape(name) + r'\s*:\s*&str\s*=\s*"([^"]+)"', text)
    if not m:
        sys.exit(f"missing &str const {name}")
    return m.group(1)


def const_i64(text, name):
    m = re.search(r'pub\s+const\s+' + re.escape(name) + r'\s*:\s*i64\s*=\s*(\d+)\s*;', text)
    if not m:
        sys.exit(f"missing i64 const {name}")
    return int(m.group(1))


def case_in_6tuple(text, name):
    pat = (
        r'\(\s*"' + re.escape(name) + r'"\s*,\s*(true|false)\s*,\s*"([0-9a-f]+)"\s*,\s*'
        r'"([0-9a-f]+)"\s*,\s*"([0-9a-f]+)"\s*,\s*"([0-9a-f]+)"\s*,?\s*\)'
    )
    m = re.search(pat, text, re.MULTILINE)
    if not m:
        sys.exit(f"case {name} not found")
    return m.group(2), m.group(3), m.group(4), m.group(5)


def case_in_5tuple(text, name):
    pat = (
        r'\(\s*"' + re.escape(name) + r'"\s*,\s*"([0-9a-f]+)"\s*,\s*"([0-9a-f]+)"\s*,\s*'
        r'"([0-9a-f]+)"\s*,\s*"([0-9a-f]+)"\s*,?\s*\)'
    )
    m = re.search(pat, text, re.MULTILINE)
    if not m:
        sys.exit(f"case {name} not found")
    return m.group(1), m.group(2), m.group(3), m.group(4)


def signature_for(signed_text, preimage_hex):
    pat = re.compile(r'\(\s*"([0-9a-f]+)"\s*,\s*"([0-9a-f]+)"\s*,?\s*\)')
    for m in pat.finditer(signed_text):
        if m.group(1) == preimage_hex:
            return m.group(2)
    sys.exit(f"preimage not in SIGNED: {preimage_hex[:48]}...")


def preimage(device_hex, event_hex, prev_hex, occurred_us, payload_hex):
    occurred = occurred_us.to_bytes(8, "big", signed=True).hex()
    return device_hex + event_hex + prev_hex + occurred + payload_hex


def main():
    common = (CORE / "common/mod.rs").read_text(encoding="utf-8")
    vc = (CORE / "vector_tahap_c/mod.rs").read_text(encoding="utf-8")
    vd = (CORE / "vector_tahap_d/mod.rs").read_text(encoding="utf-8")
    md = (CORE / "mldsa_5c_data/mod.rs").read_text(encoding="utf-8")
    ms = (CORE / "mldsa_5c2_data/mod.rs").read_text(encoding="utf-8")

    public_key = const_str(md, "PUBLIC_KEY_HEX")
    device_id = const_str(vc, "DEVICE_ID_HEX")
    occurred_us = const_i64(vc, "OCCURRED_AT_US")

    c1_event, c1_payload, c1_sig_dev, c1_sig_act = case_in_6tuple(vc, "balanced")
    r91_event, r91_payload, r91_sig_dev, r91_sig_act = case_in_5tuple(vd, "reversal_valid")

    zero32 = "00" * 32
    c1_pre = preimage(device_id, c1_event, zero32, occurred_us, c1_payload)
    r91_pre = preimage(device_id, r91_event, zero32, occurred_us, r91_payload)

    c1_sig_mldsa = signature_for(ms, c1_pre)
    r91_sig_mldsa = signature_for(ms, r91_pre)

    src = FIXTURE.read_text(encoding="utf-8")
    src = src.replace('pub const MLDSA_PUBLIC_KEY_HEX: &str = "REPLACE_ME";',
                      f'pub const MLDSA_PUBLIC_KEY_HEX: &str = "{public_key}";')
    src = src.replace('pub const C1_SIG_MLDSA_HEX: &str = "REPLACE_ME";',
                      f'pub const C1_SIG_MLDSA_HEX: &str = "{c1_sig_mldsa}";')
    src = src.replace('pub const R91_SIG_MLDSA_HEX: &str = "REPLACE_ME";',
                      f'pub const R91_SIG_MLDSA_HEX: &str = "{r91_sig_mldsa}";')
    FIXTURE.write_text(src, encoding="utf-8")
    print(f"wrote {FIXTURE.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
