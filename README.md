# Cardinal Labs — Cardinal Verifier (defense-only, read-only)

**Cardinal Labs** — Apache License 2.0 · `v0.7.1-defense`

## Mission

Cardinal Labs is an applied frontier research lab. Our goal is to build a
**from-scratch, full-stack cybersecurity foundation model** that reasons across:

- **Enterprise and workplace** systems
- **Cloud** infrastructure
- **Identity** (human, machine and agentic)
- **Autonomous SOC and root-cause analysis**
- **AI and code security**
- **Critical infrastructure** (OT/ICS, 5G, IoT)

The design principle is *one shared representation, one training loop, many
deterministic verifiers*: model outputs are checked by programs that can be
audited, rather than being trusted because they sound plausible. The model is
meant for **defense only** and is **read-only** by design: it works on exported
configuration, logs and state, and never writes to or sends commands to real
devices, networks or production systems.

## Where this repository fits

This repository is the **first beachhead**: the open-source, defense-only,
read-only **deterministic OT/ICS verifier** (`v0.7.1-defense`). It does four
things to exported controller state: **Export, Compare, Reconcile, Attest**.
It compares a simulated plant's exported state to an approved baseline,
reconciles each difference against the management-of-change (MOC) register,
and seals the run as a hybrid **Ed25519 + ML-DSA-65** signed attestation.

It is the piece of the plan that exists today, and it is meant to serve as:

1. **A ground-truth verification engine.** Its verdicts come from explicit
   predicates and a signed, reproducible record, not from a model's opinion.
2. **A reward oracle for verifiable-reward training (RLVR).** The intended
   scoring is `+1` when a claim is verified, `-1` when it is refuted and
   `0` when it cannot be verified. Unverifiable claims are never rewarded.

### Status — what exists and what does not

| Item | Status |
|---|---|
| OT/ICS verifier (C1–C4 checks, MOC reconciliation, attestation) | **Implemented and shipped** in this repository (`v0.7.1-defense`) |
| Cardinal-Bench synthetic benchmark | **Implemented** (see limits below) |
| `+1` / `-1` / `0` reward interface | **Design only.** The verifier today reports PASS, FAIL and reconciliation reasons; no training loop consumes it |
| Cybersecurity foundation model | **In design and development. Not yet trained.** No weights, checkpoints or model results exist or are claimed |
| Verifiers for enterprise, cloud, identity, SOC/RCA and AI/code security | **Planned.** None are implemented |

This repository contains **no model code and no training code**. Nothing here
claims customers, field deployments, partnerships or compliance
certification.

### Honest limits of v0.7.1

- **The benchmark data is synthetic.** Cardinal-Bench results say nothing
  about real plants.
- **The reference checker shares authors with the verifier.** Agreement between
  the shipped C3 and the benchmark's reference predicate is a consistency
  check between two implementations written by the same authors, not
  independent validation.
- **MOC reconciliation fails closed without a register.** With no register
  supplied, every referenced change is treated as unreconciled
  (`no-moc-register-supplied`).
- **2 of 90 unauthorized-but-referenced changes are still falsely reconciled**
  on Cardinal-Bench: changes made 86 s and 129 s after the record's expiry,
  which fall inside the default 600 s clock tolerance.

---

## Cardinal Verifier (defense-only lab prototype)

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

## One-command demo (new in v0.6.0)

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
./demo            # ~40s narrated story: baseline → change → detect → attest → tamper
./demo --fast     # same story, no pauses
```

1. **Baseline** — a simulated PLC snapshot matches approved baseline `MOC-0001` (C3 PASS).
2. **Change** — a simulated week later: one approved setpoint change (`MOC-0042`),
   plus an unapproved setpoint change and an unapproved logic change (no MOC).
3. **Detect** — C3 reconciles every drift against the MOC log: 2 unapproved, 1 approved.
4. **Attest** — the run is sealed as an in-toto v1 record, signed Ed25519 **AND** ML-DSA-65.
5. **Tamper** — a forged "PASS", a stripped post-quantum signature and an edited
   input snapshot are all **rejected**.

Writes `reports/demo/demo_report.html`. Exit code is 0 only if the story holds
(week 0 PASS, week 1 C3 FAIL, 3/3 tamper attempts rejected). Flags: `--width N`
(narrow terminals), `--video` (one beat per screen), `--timeline t.json`
(beat timestamps), `--no-color`, `--json`. Tests: `python3 -m unittest discover -s tests`.

![Narrated demo (~48s)](docs/demo-story.gif)

Captioned social cuts (landscape 1920×1080 and vertical 1080×1920, with
`.srt` captions) are rendered from the same run with
`python3 scripts/render_social_videos.py --out <dir>` (Pillow + ffmpeg;
deterministic virtual clock, no screen recorder needed).

## Cardinal-Bench: synthetic benchmark (new in v0.7.0)

[`benchmark/`](benchmark/README.md) is an open, reproducible **synthetic**
benchmark for compensating-control verification: 950 labeled cases (fault
classes F1–F12, benign classes B1–B5, clean), fixed seeds, a documented case
schema, six scored detectors (naive diffs, this verifier's C3 and C1–C3, and a
reference Appendix-L MOC reconciliation), and tests that regenerate the data
byte-for-byte and re-derive every committed number.

```bash
.venv/bin/python benchmark/scripts/generate.py && .venv/bin/python benchmark/scripts/run_baselines.py
.venv/bin/python -m unittest discover -s benchmark/tests -v
```

Headline, on synthetic data only: the C3 reconciliation released in v0.7.0
accepted any non-empty MOC reference, so it judged all 90
unauthorized-but-referenced changes approved (and rejected 50 of 150 authorized
ones); the reference reconciliation judged 1 of 90 approved, with residual
errors traced to controller clock offset. **v0.7.1 fixes C3** (next section).
See the benchmark README for the full results and limitations.

## C3 MOC reconciliation fix (new in v0.7.1)

Cardinal-Bench showed that C3 in v0.5.0 to v0.7.0 treated a change as approved
whenever the change-log entry's `moc` field was non-empty. From v0.7.1 a change
is reconciled only when it resolves to a real record in a machine-readable MOC
register ([`moc.py`](moc.py), `configs/moc_register.json` for the demo):

| Must hold | Reason code when it does not |
|---|---|
| the cited record exists and its seal (`digest`) still matches its content | `unknown-reference`, `record-digest-mismatch` |
| record state is `approved`, has an approver, and was approved no later than the change | `record-not-approved`, `record-has-no-approver`, `approved-after-change` |
| `moc` cites a `moc` record, `rik` a replacement-in-kind record | `reference-resolves-to-wrong-record-kind` |
| the change time is inside the validity window (clock tolerance on both edges) | `outside-validity-window` |
| same asset, same object, and a scope target that admits the new value | `asset-not-in-scope`, `object-not-in-scope`, `value-not-admitted-by-scope-target` |
| the source host is a permitted origin | `source-not-a-permitted-origin` |
| a temporary record has not expired while its value is still live | `temporary-record-expired-value-still-live` |

An entry with no reference fails with `no-reference`; with no register at all,
every referenced entry fails closed (`no-moc-register-supplied`). A drift is
reconciled only if the latest log entry for that object was approved and left it
at its live value. The weekly report prints the reason for every unreconciled
entry and drift.

```bash
python3 verify.py --moc-register configs/moc_register.json --moc-tolerance 600
```

`--moc-tolerance` (seconds, default **600**) is the allowed controller-versus-MOC
clock difference. On Cardinal-Bench 300 to 600 s scored identically (2/90 false
reconciliation, 0/150 false rejection); 600 s is the default because it is the
value the v0.7.0 benchmark reported and leaves headroom over the ±300 s offset
the generator draws. Library use: `verify.run_checks(state, baseline, register,
tolerance_s=..., as_of=...)`. The register may also travel in
`state["moc_register"]`.

**How this differs from the benchmark's reference predicate**
(`benchmark/cardinal_bench/reference_c7.py`). The shipped check is separate code
(`moc.py`), takes no labels from the benchmark and is scored on the same data.
It adds checks the reference does not make: the record seal, an approver on the
record, approval no later than the change, `moc`/`rik` kind matching in both
directions, and fail-closed handling of a missing register or unparseable
timestamp. It reports machine-readable reasons, and it reconciles a drift
against the *latest* log entry for the object (the reference uses the latest
entry whose new value equals the live value). It does **not** call the reference
code. **Caveat:** on Cardinal-Bench the two make identical decisions on all
325 entries, because the generator's records never exercise those extra checks.
That agreement is a consistency check between two implementations written by the
same authors against the same Appendix L rules, not independent validation; the
extra checks are covered by unit tests (`tests/test_moc.py`) instead. The seal
detects edits to a record, it does not authenticate the register: a register
must come from the MOC system over a trusted path.

The v0.7.0 C3 remains in `verify.py` as `check_logic_and_setpoint_integrity_v070`
only so the v0.7.0 benchmark rows stay reproducible; `run_checks` does not use
it. Results for the fixed verifier are in
`benchmark/results/results-v1-verifier-0.7.1.{json,md}`, next to the unchanged
v0.7.0 files.

## Predicate specification and test vectors (new in v0.7.0)

[`spec/cardinal-verification-predicate-v1.md`](spec/cardinal-verification-predicate-v1.md)
specifies the in-toto predicate, DSSE profile, JCS canonicalization, hybrid
Ed25519 AND ML-DSA-65 policy and verification procedure.
[`spec/test-vectors/`](spec/test-vectors/) holds 13 vectors produced and checked
by this verifier with **test-only** keys derived from published seeds.

## Earlier walkthrough (v0.5.1)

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
a valid approved MOC record covers it, and flags anything unapproved.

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
| `reports/demo/demo_report.html` | `./demo` story report: drifts vs MOC, checks, hybrid signatures, tamper tests |
| `reports/verification_report.{html,pdf,png}` | C3-led report + matrix + hybrid attestation section |
| `reports/fleet/fleet_summary.*` | Multi-site summary (definitive PASS/FAIL coverage) |
| `reports/attestations/*.intoto.json` | in-toto v1, Ed25519 + ML-DSA-65 |

## Docs

- [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md) — short operator-facing walkthrough (C3 first)
- [docs/sample-weekly-drift-report.pdf](docs/sample-weekly-drift-report.pdf) — sample weekly C3 report (Site B)
- [docs/demo-story.gif](docs/demo-story.gif) — `./demo` narrated story (baseline → change → detect → attest → tamper)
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
