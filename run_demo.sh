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
"""Verify all attestations (hybrid AND + digests) and run negative tests."""
from __future__ import annotations

import base64
import copy
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from attestation import (
    ALG_ED25519,
    ALG_ML_DSA_65,
    AttestationError,
    PAYLOAD_TYPE,
    REQUIRED_ALGS,
    ROOT,
    dsse_pae,
    jcs_dumps,
    load_ed25519_private,
    load_mldsa_private,
    sha256_file,
    verify_envelope,
)
from dilithium_py.ml_dsa import ML_DSA_65

CONFIGS = ROOT / "configs"
ATTEST = ROOT / "reports" / "attestations"


def resolve_subject(name: str) -> Path:
    for c in (
        CONFIGS / name,
        CONFIGS / "fleet" / name,
        ROOT / "reports" / name,
        ROOT / "reports" / "fleet" / name,
        ATTEST / name,
    ):
        if c.exists():
            return c
    raise FileNotFoundError(name)


envelopes = sorted(ATTEST.glob("*.intoto.json"))
if not envelopes:
    print("no attestations found", file=sys.stderr)
    sys.exit(1)

all_ok = True
for env_path in envelopes:
    env = json.loads(env_path.read_text())
    algs = [s.get("alg") for s in env.get("signatures", [])]
    if set(algs) != set(REQUIRED_ALGS) or len(algs) != len(REQUIRED_ALGS):
        print(f"ALG SET BAD in {env_path.name}: {algs}", file=sys.stderr)
        all_ok = False
        continue
    try:
        result = verify_envelope(env)
    except AttestationError as e:
        print(f"VERIFY FAIL {env_path.name}: {e}", file=sys.stderr)
        all_ok = False
        continue
    ed = result["checks"][ALG_ED25519]
    ml = result["checks"][ALG_ML_DSA_65]
    print(f"OK hybrid-AND  {env_path.name}")
    print(f"  Ed25519   ok={ed['ok']}  verify_ms={ed.get('verify_ms')}  key={ed.get('keyid')}")
    print(f"  ML-DSA-65 ok={ml['ok']}  verify_ms={ml.get('verify_ms')}  sig_bytes={ml.get('signature_bytes')}  key={ml.get('keyid')}")
    print(f"  freshness issuedAt={result['issuedAt']} expires={result['expires']} nonce={result['nonce'][:8]}…")
    for sub in result["statement"]["subject"]:
        path = resolve_subject(sub["name"])
        live = sha256_file(path)
        match = live == sub["digest"]["sha256"]
        if not match:
            all_ok = False
        print(f"  {'OK' if match else 'MISMATCH'} digest  {sub['name']}")
        if sub["name"].endswith((".html", ".pdf", ".png")):
            print("  ERROR: report listed as subject", file=sys.stderr)
            all_ok = False

if not all_ok:
    sys.exit(1)
print(f"ALL {len(envelopes)} attestations verified with pinned hybrid AND; digests match.")

print("\n=== Negative tests (expect rejection) ===")
sample = json.loads(envelopes[0].read_text())


def expect_fail(label: str, mutator, **kwargs):
    env = copy.deepcopy(sample)
    mutator(env)
    try:
        verify_envelope(env, **kwargs)
        print(f"FAIL negative '{label}': unexpectedly accepted", file=sys.stderr)
        sys.exit(1)
    except AttestationError as e:
        print(f"OK negative  {label}: {e}")


def resign(env, statement: dict):
    """Re-sign statement with valid hybrid keys (for freshness/nonce negatives)."""
    from attestation import sign_statement
    env.clear()
    env.update(sign_statement(statement))


def strip_mldsa(env):
    env["signatures"] = [s for s in env["signatures"] if s.get("alg") != ALG_ML_DSA_65]


def edit_policy_and_strip(env):
    env.setdefault("signaturePolicy", {})
    env["signaturePolicy"]["required"] = [ALG_ED25519]
    strip_mldsa(env)


def change_payload_type(env):
    env["payloadType"] = "application/json"


def expired_record_resign(env):
    statement = json.loads(base64.b64decode(env["payload"]))
    past_iss = datetime.now(timezone.utc) - timedelta(days=3)
    past_exp = datetime.now(timezone.utc) - timedelta(days=2)
    statement["predicate"]["issuedAt"] = past_iss.isoformat().replace("+00:00", "Z")
    statement["predicate"]["expires"] = past_exp.isoformat().replace("+00:00", "Z")
    statement["predicate"]["when"] = statement["predicate"]["issuedAt"]
    resign(env, statement)


def wrong_nonce(env):
    pass


def tamper_payload(env):
    body = json.loads(base64.b64decode(env["payload"]))
    body["predicate"]["run_label"] = "tampered-label"
    env["payload"] = base64.b64encode(jcs_dumps(body)).decode("ascii")


def swap_keys(env):
    body = base64.b64decode(env["payload"])
    pae = dsse_pae(env["payloadType"], body)
    mldsa_sig = ML_DSA_65.sign(load_mldsa_private(), pae)
    ed_sig = load_ed25519_private().sign(pae)
    for s in env["signatures"]:
        if s["alg"] == ALG_ED25519:
            s["sig"] = base64.b64encode(mldsa_sig).decode("ascii")
        elif s["alg"] == ALG_ML_DSA_65:
            s["sig"] = base64.b64encode(ed_sig).decode("ascii")


expect_fail("stripped ML-DSA signature", strip_mldsa)
expect_fail("edited policy + stripped ML-DSA (downgrade attempt)", edit_policy_and_strip)
expect_fail("changed payloadType", change_payload_type)
expect_fail("expired record (valid signatures, past expires)", expired_record_resign)
expect_fail("wrong nonce", wrong_nonce, expected_nonce="deadbeef" + ("00" * 12))
expect_fail("tampered payload", tamper_payload)
expect_fail("swapped keys/signature material", swap_keys)

# Unsigned policy edit alone must not weaken the pin.
env_policy_only = copy.deepcopy(sample)
env_policy_only.setdefault("signaturePolicy", {})["required"] = [ALG_ED25519]
verify_envelope(env_policy_only)
print("OK control   edited unsigned policy alone still verifies under pinned REQUIRED_ALGS")

# max-age: re-sign with issuedAt 2 hours ago, expires tomorrow, max_age=60s
def old_but_unexpired(env):
    statement = json.loads(base64.b64decode(env["payload"]))
    iss = datetime.now(timezone.utc) - timedelta(hours=2)
    exp = datetime.now(timezone.utc) + timedelta(hours=22)
    statement["predicate"]["issuedAt"] = iss.isoformat().replace("+00:00", "Z")
    statement["predicate"]["expires"] = exp.isoformat().replace("+00:00", "Z")
    statement["predicate"]["when"] = statement["predicate"]["issuedAt"]
    resign(env, statement)

expect_fail("max-age exceeded", old_but_unexpired, max_age_seconds=60)

print("Negative tests passed.")
PY

echo "OK — reports in reports/ and reports/fleet/"
