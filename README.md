# Cardinal Verifier (defense-only lab prototype)

**Cardinal Labs** — Apache License 2.0

A **defense-only, read-only** prototype that verifies whether compensating
controls on a **simulated** industrial plant still match an approved golden
baseline, and packages each run as an [in-toto](https://in-toto.io/)-style
attestation.

It is aimed at research and evaluation for **operational technology (OT) /
ICS** settings that show up across **critical infrastructure**—energy,
utilities, and data-center facilities—where controllers and firmware often
outlive the patch window. The prototype exercises **exported configuration
and controller-state snapshots** from a simulated water-plant model only.
It does **not** talk to real devices.

> Illustrative lab model. No real operator, device, or network is contacted.
> Outputs are illustrations, not field results.

## Purpose

AI-assisted analysis finds flaws in industrial components faster than many
plants can patch. Operators then rely on **compensating controls** (network
write allowlists, protocol write-blocking, integrity monitoring). This
prototype asks a narrow question:

> Given these exported inputs and this approved baseline, do the controls
> still meet these predicates?

Checks (aligned with the Cardinal Labs research agenda):

| ID | Check | Verdict |
|----|--------|---------|
| C1 | Network write allowlist | PASS / FAIL |
| C2 | Protocol write-blocking (Modbus FC 5/6/15/16 on safety tags) | PASS / FAIL |
| C3 | Logic and setpoint integrity vs golden baseline + MOC log | PASS / FAIL |
| C4 | Firmware-signing readiness (scheme + PQC migration flag) | ADVISORY |

Each run emits evidence lines, an HTML/PDF/PNG report, and a **hybrid-signed**
attestation envelope whose **subjects are immutable inputs** (baseline +
state), not the mutable report.

## Post-quantum signatures

Every attestation envelope is dual-signed over **DSSE PAE** of the
**RFC 8785 JCS**-canonical statement body (so `payloadType` is authenticated):

| Algorithm | Role | Library |
|-----------|------|---------|
| **Ed25519** | Classical signature | `cryptography` |
| **ML-DSA-65** (NIST FIPS 204) | Post-quantum signature | `dilithium-py==1.5.1` |

**Verification policy: verifier-pinned hybrid AND.** The verifier always
requires Ed25519 **and** ML-DSA-65, regardless of any unsigned
`signaturePolicy` field on the envelope. The algorithm list is also mirrored
inside the **signed** predicate. Missing, extra, or mismatched signatures
reject. Canonicalization uses `rfc8785==0.1.4`. predicateType is
`https://github.com/omarh8/Cardinal-Labs/attestation/v1`.

**Freshness:** each predicate carries `nonce`, `issuedAt`, and `expires`.
`attestation.py verify` accepts optional `--nonce` and `--max-age` and rejects
expired or wrong-nonce records.

**Why `dilithium-py`:** `liboqs-python` did not install cleanly here (needs
`cmake` + native liboqs). PyPI `oqs` is unrelated. `dilithium-py` 1.5.1 exposes
`ML_DSA_65` directly.

Demo keypairs live under `keys/ed25519/` and `keys/mldsa65/` (private files
mode 0600), are runtime-generated, **DEMO-ONLY**, and never committed.
Typical sizes: ML-DSA-65 pk ≈ 1952 B, sk ≈ 4032 B, sig ≈ 3309 B; Ed25519
sig 64 B.

## Threat model (summary)

- **In scope for the audit:** misconfigured compensating controls relative
  to an approved management-of-change (MOC) baseline—e.g. an over-broad
  Modbus write allowlist, a disabled write-blocking proxy, drifted logic
  fingerprints or setpoints, unapproved change-log entries, and
  quantum-vulnerable firmware-signing schemes flagged for migration planning.
- **Assumed inputs:** exported network/proxy/monitor config and a controller
  state snapshot the operator (or lab) already possesses. The verifier does
  not discover hosts, scan networks, or authenticate to PLCs.
- **Out of scope:** exploitation, traffic injection, attack replay, fuzzing,
  credential guessing, and any interaction with live process equipment.
- **Attestation authenticity:** envelopes are hybrid-signed (Ed25519 +
  ML-DSA-65) over DSSE PAE of a JCS body, with a verifier-pinned AND policy,
  signed algorithm list, nonce, and validity window. A relying party that
  trusts the demo public keys can detect tampering or downgrade attempts;
  this does **not** by itself prove the plant is secure.
- **Claim limit:** an attestation supports only “at this time, given these
  input digests and this baseline, these predicates held.” It does **not**
  claim the site is secure, complete, or unchanged after the run.

## Requirements

```text
cryptography>=42,<47
dilithium-py==1.5.1
rfc8785==0.1.4
```

See `requirements.txt`. Optional for PDF/PNG reports: `google-chrome` /
Chromium and `pdftoppm` (poppler).

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
```

## Quickstart

```bash
# Full dual run + fleet summary + hybrid attestation checks + negative tests
./run_demo.sh

# Or step by step:
python3 verify.py
python3 verify.py --fleet
python3 attestation.py verify reports/attestations/run1_as_found.intoto.json
python3 attestation.py bench   # local Ed25519 / ML-DSA-65 timings
```

Simulated addressing used throughout (unchanged toy model):

- HMI `10.10.20.5`
- PLC `10.10.30.10`
- Golden baseline `MOC-0001`

## Outputs

After `./run_demo.sh`:

| Path | Contents |
|------|----------|
| `reports/verification_report.{html,pdf,png}` | Before/after matrix + hybrid attestation section |
| `reports/fleet/fleet_summary.{html,pdf,png}` | Multi-site summary and lab metrics |
| `reports/attestations/*.intoto.json` | in-toto Statement v1, Ed25519 + ML-DSA-65 signatures |

## Repository layout

```
verify.py           # CLI: dual run and --fleet
attestation.py      # Statement + hybrid DSSE envelope; demo key generation
run_demo.sh         # End-to-end regenerate + hybrid verify + negative tests
requirements.txt    # Pinned cryptography + dilithium-py
configs/            # Golden baseline + as-found / fixed / fleet states
keys/README.md      # Demo key policy (keypairs generated at runtime)
reports/            # Generated artifacts (gitignored)
LICENSE             # Apache-2.0
SECURITY.md         # Responsible disclosure
```

## Limitations

- **Simulated firmware and plant only.** No hardware-in-the-loop, no vendor
  adapters beyond identity maps, no field coverage or error-rate claims.
- **No attacker tooling.** No exploit, packet injection, replay, or scanner
  code is included or required.
- **Read-only by design.** The verifier never opens a session to a PLC; it
  only reads JSON exports you already have.
- **Demo signing keys.** Locally generated Ed25519 + ML-DSA-65 keys under
  `keys/ed25519/` and `keys/mldsa65/` are for lab envelopes only—not a
  production trust root and not for real plant evidence.
- **No sales or pricing content.** This repository is a research prototype,
  not a product brochure.

## Security

See [SECURITY.md](SECURITY.md). Report issues to **omar@cardinallab.io**.

## License

Copyright 2026 Cardinal Labs. Licensed under the Apache License, Version 2.0.
See [LICENSE](LICENSE).
