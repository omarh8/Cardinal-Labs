# Cardinal Verifier (defense-only lab prototype)

**Cardinal Labs** — Apache License 2.0 · `v0.5.1-defense`

**Headline check — C3 weekly drift / MOC:** did anything change on the PLC
that nobody approved?

This **defense-only, read-only** prototype compares a **simulated** plant's
exported controller state to an approved golden baseline, reconciles every
difference with the management-of-change (MOC) log, and packages the run as a
hybrid-signed [in-toto](https://in-toto.io/)-style attestation.

It is aimed at research and evaluation for **OT/ICS** across **critical
infrastructure** (energy, utilities, data centers). The weekly C3 report is
the same *kind* of question operators already ask when they maintain
configuration baselines under programs such as **NERC CIP-010** baseline
monitoring and **process-safety MOC**. This repository does **not** claim
customers, field deployments, or compliance certification.

> Illustrative lab model. No real operator, device, or network is contacted.

![Demo walkthrough (~40s)](docs/demo-walkthrough.gif)

[Sample weekly C3 drift report (PDF)](docs/sample-weekly-drift-report.pdf) —
Site B integrity-gap run, simulated lab data. Regenerate with
`python3 scripts/generate_sample_weekly_report.py`. Walkthrough clip:
`./scripts/demo_walkthrough_clip.sh` (recorded via `docs/demo-walkthrough.tape`).


## What runs (demo order)

| Order | ID | Check | Cadence |
|------:|----|--------|---------|
| 1 | **C3** | Logic & setpoint integrity vs golden baseline + MOC reconciliation | **Weekly headline** |
| 2 | **C2** | Protocol write-blocking (Modbus FC 5/6/15/16 on safety tags) | Same weekly run |
| 3 | C1 | Network write allowlist | Supporting |
| 4 | C4 | Firmware-signing readiness (PQC migration flag) | **Annual advisory** |

C3 lists each drift (logic fingerprint, firmware, setpoints), states whether
an MOC entry matches it, and flags anything unapproved.

## Purpose

AI finds flaws faster than many plants can patch. Compensating controls and
approved baselines are what operators actually live with. This prototype asks:

> Given these exported inputs and this approved baseline, do the controls
> still meet these predicates — and did anything change without an MOC?

## Post-quantum signatures

Every attestation envelope is dual-signed over **DSSE PAE** of an
**RFC 8785 JCS** body:

| Algorithm | Role | Library |
|-----------|------|---------|
| **Ed25519** | Classical | `cryptography` |
| **ML-DSA-65** (FIPS 204) | Post-quantum | `dilithium-py==1.5.1` |

**Verifier-pinned hybrid AND** (unsigned `signaturePolicy` is ignored for
acceptance). predicateType:
`https://github.com/omarh8/Cardinal-Labs/attestation/v1`.
Canonicalization: `rfc8785==0.1.4`. Freshness: signed `nonce`, `issuedAt`,
`expires`. Demo keys under `keys/ed25519/` and `keys/mldsa65/` (0600
privates), runtime-generated, never committed.

## Threat model (summary)

- **In scope:** unapproved PLC logic/setpoint drift vs MOC; misconfigured
  write-blocking or allowlists; advisory PQC firmware-signing posture.
- **Assumed inputs:** exported configs and a controller-state snapshot you
  already have. No PLC sessions, scanning, or traffic injection.
- **Out of scope:** exploits, attack replay, live process interaction.
- **Claim limit:** attestations speak only to predicates at a stated time
  for stated input digests — not “the site is secure.”

## Requirements

```text
cryptography>=42,<47
dilithium-py==1.5.1
rfc8785==0.1.4
```

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
./run_demo.sh
```

## Quickstart

```bash
./run_demo.sh
# or:
python3 verify.py
python3 verify.py --fleet
python3 attestation.py verify reports/attestations/run1_as_found.intoto.json
```

Toy model addressing: HMI `10.10.20.5` · PLC `10.10.30.10` · baseline `MOC-0001`.

## Outputs

| Path | Contents |
|------|----------|
| Console | **C3 weekly drift/MOC report first**, then C2/C1/C4 |
| `reports/verification_report.{html,pdf,png}` | C3-led report + matrix + hybrid attestation section |
| `reports/fleet/fleet_summary.*` | Multi-site summary (definitive PASS/FAIL coverage) |
| `reports/attestations/*.intoto.json` | in-toto v1, Ed25519 + ML-DSA-65 |

## Docs

- [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md) — short operator-facing walkthrough (C3 first)
- [docs/sample-weekly-drift-report.pdf](docs/sample-weekly-drift-report.pdf) — sample weekly C3 report (Site B)
- [docs/demo-walkthrough.gif](docs/demo-walkthrough.gif) — terminal walkthrough (~40s; [mp4](docs/demo-walkthrough.mp4))
- [CHANGELOG.md](CHANGELOG.md)
- [SECURITY.md](SECURITY.md) — report issues to **omar@cardinallab.io**

## Limitations

- Simulated plant/firmware only; no hardware-in-the-loop.
- No attacker tooling; read-only JSON inputs.
- Demo signing keys only — not a production trust root.
- No sales, pricing, customers, or compliance certification claims.

## License

Copyright 2026 Cardinal Labs. Apache License 2.0. See [LICENSE](LICENSE).
