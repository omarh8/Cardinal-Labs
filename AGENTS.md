# AGENTS.md — instructions for coding agents and contributors

This file applies to every automated coding agent (and is a good guide for
people) working in `omarh8/Cardinal-Labs`. Read it before changing anything.

## What this repository is

**Cardinal Verifier** is a **defense-only, read-only** lab prototype from
Cardinal Labs. It compares exported controller state from a **simulated**
plant with an approved golden baseline, reconciles every difference with the
management-of-change (MOC) register (the C3 weekly drift / MOC check), and
seals each run as an in-toto v1 attestation signed with hybrid
Ed25519 **and** ML-DSA-65.

| Path | Contents |
|---|---|
| `verify.py` | C3 (headline), C2, C1 and C4 checks and the weekly report |
| `moc.py` | MOC register reconciliation (v0.7.1) |
| `attestation.py` | DSSE / in-toto attestation, hybrid signing and verification |
| `cardinal_demo.py`, `demo` | Narrated one-command demo |
| `tests/` | Root unit tests (demo, MOC reconciliation, attestation) |
| `benchmark/` | Cardinal-Bench v1 synthetic benchmark, its scripts and tests |
| `spec/` | Predicate specification and test vectors |
| `configs/` | Simulated baselines, states and MOC register |
| `keys/` | Runtime-generated **demo-only** signing keys (gitignored) |
| `.github/workflows/` | CI (`ci.yml`) and secret scanning (`secret-scan.yml`) |

## Setup

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt pytest
```

Python 3.11, 3.12 and 3.13 are tested in CI.

## Running the tests

Run the full suite from the repository root. This covers both `tests/` and
`benchmark/tests/`, including subtests (249 tests and 281 subtests on `main`
after `v0.12.0-defense`; 232 tests and 281 subtests at the `v0.12.0-defense` tag):

```bash
.venv/bin/pytest -q                                          # full test suite
.venv/bin/python benchmark/murder_board.py                   # 60-case synthetic PLC benchmark
./run_demo.sh                                                # end-to-end demo + attestation negative tests
```

The murder board covers 36 faulty cases and 24 safe controls. Expect 60/60
expected verdicts, 0% false positives, and 36/36 counterexample witnesses
confirmed by solver-independent concrete Python replay. Its default run is
local and does not call external model APIs.

When quoting test counts, identify whether the count belongs to a release tag
or to `main`.

## Running the benchmark

```bash
.venv/bin/python benchmark/scripts/generate.py        # regenerate data (must be byte-identical)
.venv/bin/python benchmark/scripts/run_baselines.py   # score all detectors
.venv/bin/python benchmark/scripts/run_v071.py        # score the v0.7.1 verifier
```

Benchmark numbers are measured on synthetic data only. Do not change
committed data, results or test vectors unless the change is intentional and
explained in the commit or PR, and never present synthetic results as field
results.

## Rules

1. **Defense-only.** Do not add exploits, attack procedures, offensive
   tooling, scanning, or traffic injection. Keep the scope in
   [`SECURITY.md`](SECURITY.md).
2. **Read-only.** The code works on exported files. Never write to, connect
   to, or send commands to PLCs, controllers, HMIs, OT networks or any real
   device or network. Do not add device or network connectors that write.
3. **No secrets in code.** Never commit keys, tokens, passwords, customer
   data or plant data. Demo keys are generated at runtime into `keys/` and
   are gitignored; keep it that way. CI runs gitleaks over the full history,
   and GitHub secret scanning with push protection is on.
4. **Small changes.** Keep each change focused and reviewable, with a clear
   commit message or PR description that says what changed and why.
5. **Tests must pass.** Run the full suite and `./run_demo.sh` before
   pushing. Add or update tests for behavior changes. CI must be green.
6. **No invented claims.** Do not add claims about customers, deployments,
   partnerships, certifications or compliance.
7. **Workflows stay minimal.** Keep GitHub Actions permissions at
   `contents: read` and keep actions pinned to full commit SHAs.
8. **Never merge your own work or bypass checks** unless a maintainer asks.

## Security reports

Report vulnerabilities privately to **omar@cardinallab.io** (see
[`SECURITY.md`](SECURITY.md)). Do not open public issues for them.

## Cursor Cloud specific instructions

Cloud agent environments are configured in `.cursor/environment.json`:
`baseInstall` installs `poppler-utils` (needed by `./run_demo.sh`),
`python3-venv`, and gitleaks 8.30.1 (checksum-verified); `install` creates
`.venv` and installs `requirements.txt`. Project rules are in
`.cursor/rules/cardinal-labs.mdc`. If `.venv` is missing, run the install
command above. Use `.venv/bin/python` for the test commands, and
`gitleaks git --redact --no-banner .` for the secret scan.
