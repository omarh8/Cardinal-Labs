#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if [[ -x .venv/bin/python ]]; then
  PY=.venv/bin/python
else
  PY=python3
fi

$PY verify.py
$PY verify.py --fleet

$PY - <<'PY'
"""Verify every attestation: hybrid AND (Ed25519 + ML-DSA-65) and subject digests."""
import base64, json, sys, copy
from pathlib import Path
from attestation import verify_envelope, sha256_file, ROOT, ALG_ED25519, ALG_ML_DSA_65

CONFIGS = ROOT / "configs"
ATTEST = ROOT / "reports" / "attestations"

def resolve_subject(name: str) -> Path:
    candidates = [
        CONFIGS / name,
        CONFIGS / "fleet" / name,
        ROOT / "reports" / name,
        ROOT / "reports" / "fleet" / name,
        ATTEST / name,
    ]
    for c in candidates:
        if c.exists():
            return c
    raise FileNotFoundError(f"subject file not found on disk: {name}")

envelopes = sorted(ATTEST.glob("*.intoto.json"))
if not envelopes:
    print("no attestations found", file=sys.stderr); sys.exit(1)

all_ok = True
for env_path in envelopes:
    env = json.loads(env_path.read_text())
    algs = {s.get("alg") for s in env.get("signatures", [])}
    if algs != {ALG_ED25519, ALG_ML_DSA_65}:
        print(f"MISSING ALG in {env_path.name}: {algs}", file=sys.stderr)
        all_ok = False
        continue
    result = verify_envelope(env)
    ed = result["checks"][ALG_ED25519]
    ml = result["checks"][ALG_ML_DSA_65]
    print(f"OK hybrid-AND  {env_path.name}")
    print(f"  Ed25519   ok={ed['ok']}  verify_ms={ed.get('verify_ms')}  key={ed.get('keyid')}")
    print(f"  ML-DSA-65 ok={ml['ok']}  verify_ms={ml.get('verify_ms')}  sig_bytes={ml.get('signature_bytes')}  key={ml.get('keyid')}")
    for sub in result["statement"]["subject"]:
        path = resolve_subject(sub["name"])
        live = sha256_file(path)
        claimed = sub["digest"]["sha256"]
        match = live == claimed
        if not match:
            all_ok = False
        print(f"  {'OK' if match else 'MISMATCH'} digest  {sub['name']}")
        if sub["name"].endswith((".html", ".pdf", ".png")):
            print(f"  ERROR: mutable report listed as subject: {sub['name']}", file=sys.stderr)
            all_ok = False

if not all_ok:
    sys.exit(1)
print(f"ALL {len(envelopes)} attestations verified with hybrid AND; subject digests match disk.")

print("\n=== Negative tests (expect hybrid AND failure) ===")
sample = json.loads(envelopes[0].read_text())

def expect_fail(label, mutator):
    env = copy.deepcopy(sample)
    mutator(env)
    try:
        verify_envelope(env)
        print(f"FAIL negative test '{label}': verification unexpectedly succeeded", file=sys.stderr)
        sys.exit(1)
    except SystemExit as e:
        msg = str(e)
        if "HYBRID AND FAILED" in msg or "FAILED" in msg or "Invalid" in msg:
            print(f"OK negative  {label}: rejected as expected")
        else:
            print(f"FAIL negative test '{label}': unexpected exit: {msg}", file=sys.stderr)
            sys.exit(1)

def flip_sig(alg):
    def _m(env):
        for s in env["signatures"]:
            if s.get("alg") == alg:
                raw = bytearray(base64.b64decode(s["sig"]))
                raw[0] ^= 0xFF
                s["sig"] = base64.b64encode(bytes(raw)).decode("ascii")
    return _m

expect_fail("tampered Ed25519 signature", flip_sig(ALG_ED25519))
expect_fail("tampered ML-DSA-65 signature", flip_sig(ALG_ML_DSA_65))
print("Negative tests passed.")
PY

echo "OK — reports in reports/ and reports/fleet/"
