#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
python3 verify.py
python3 verify.py --fleet
python3 - <<'PY'
"""Verify every attestation envelope and recompute each subject digest on disk."""
import base64, json, sys
from pathlib import Path
from attestation import verify_envelope, sha256_file, ROOT

CONFIGS = ROOT / "configs"
ATTEST = ROOT / "reports" / "attestations"

# Map subject filename -> candidate paths on disk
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
    result = verify_envelope(env)
    stmt = result["statement"]
    print(f"OK sig  {env_path.name}  key={result['keyids'][0]}")
    for sub in stmt["subject"]:
        path = resolve_subject(sub["name"])
        live = sha256_file(path)
        claimed = sub["digest"]["sha256"]
        match = live == claimed
        status = "OK digest" if match else "MISMATCH"
        if not match:
            all_ok = False
        print(f"  {status}  {sub['name']}  disk={live[:16]}…  claim={claimed[:16]}…  path={path.relative_to(ROOT)}")
        # Subjects must be inputs only — flag accidental report inclusion
        if sub["name"].endswith((".html", ".pdf", ".png")):
            print(f"  ERROR: mutable report listed as subject: {sub['name']}", file=sys.stderr)
            all_ok = False

if not all_ok:
    sys.exit(1)
print(f"ALL {len(envelopes)} attestations verified; subject digests match disk.")
PY
echo "OK — reports in reports/ and reports/fleet/"
